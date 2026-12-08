//! Request bodies with a size cap, a total deadline and a minimum transfer rate, read as an
//! inspected prefix followed by a streamed remainder.

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::{Instant, Sleep};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug)]
pub enum BodyError {
    /// More than `max_body_bytes`.
    TooLarge,
    /// The whole body did not arrive within `body_timeout_secs`.
    TimedOut,
    /// Slower than `min_body_rate_bytes` per second after the grace period.
    TooSlow,
    /// The client connection failed (reset, malformed chunking, ...).
    Io(hyper::Error),
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyError::TooLarge => f.write_str("request body too large"),
            BodyError::TimedOut => f.write_str("request body timed out"),
            BodyError::TooSlow => f.write_str("request body too slow"),
            BodyError::Io(e) => write!(f, "request body read failed: {e}"),
        }
    }
}

impl std::error::Error for BodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BodyError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl BodyError {
    pub fn status(&self) -> http::StatusCode {
        match self {
            BodyError::TooLarge => http::StatusCode::PAYLOAD_TOO_LARGE,
            BodyError::TimedOut | BodyError::TooSlow => http::StatusCode::REQUEST_TIMEOUT,
            BodyError::Io(_) => http::StatusCode::BAD_REQUEST,
        }
    }

    /// Finds a `BodyError` anywhere in an error's source chain (e.g. inside a hyper client error).
    pub fn find<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a BodyError> {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
        while let Some(x) = cur {
            if let Some(b) = x.downcast_ref::<BodyError>() {
                return Some(b);
            }
            cur = x.source();
        }
        None
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BodyLimits {
    pub max_bytes: u64,
    /// Total time allowed for the body; None = no deadline.
    pub deadline: Option<Duration>,
    /// Bytes per second the client must average once `grace` has passed; 0 = off.
    pub min_rate: u64,
    pub grace: Duration,
}

/// Wraps the client's body and enforces [`BodyLimits`] on every poll.
pub struct GuardedBody {
    inner: Incoming,
    limits: BodyLimits,
    received: u64,
    start: Instant,
    deadline: Option<Pin<Box<Sleep>>>,
    rate_check: Option<Pin<Box<Sleep>>>,
    failed: bool,
}

impl GuardedBody {
    pub fn new(inner: Incoming, limits: BodyLimits) -> Self {
        let start = Instant::now();
        Self {
            inner,
            deadline: limits
                .deadline
                .map(|d| Box::pin(tokio::time::sleep_until(start + d))),
            rate_check: (limits.min_rate > 0)
                .then(|| Box::pin(tokio::time::sleep_until(start + limits.grace))),
            limits,
            received: 0,
            start,
            failed: false,
        }
    }

    pub fn received(&self) -> u64 {
        self.received
    }

    fn fail(&mut self, e: BodyError) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        use crate::metrics::{ErrorKind, error};
        match e {
            BodyError::TimedOut => error(ErrorKind::BodyTimeout),
            BodyError::TooSlow => error(ErrorKind::BodyTooSlow),
            BodyError::TooLarge | BodyError::Io(_) => {}
        }
        self.failed = true;
        Poll::Ready(Some(Err(e)))
    }
}

impl Body for GuardedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = &mut *self;
        if this.failed {
            return Poll::Ready(None);
        }
        if let Some(d) = this.deadline.as_mut()
            && d.as_mut().poll(cx).is_ready()
        {
            return this.fail(BodyError::TimedOut);
        }
        if let Some(t) = this.rate_check.as_mut() {
            while t.as_mut().poll(cx).is_ready() {
                let secs = this.start.elapsed().as_secs_f64();
                if (this.received as f64) < this.limits.min_rate as f64 * secs {
                    return this.fail(BodyError::TooSlow);
                }
                t.as_mut()
                    .reset(Instant::now() + Duration::from_millis(500));
            }
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    this.received += d.len() as u64;
                    if this.received > this.limits.max_bytes {
                        return this.fail(BodyError::TooLarge);
                    }
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(Some(Err(e))) => this.fail(BodyError::Io(e)),
            Poll::Ready(None) => {
                this.deadline = None;
                this.rate_check = None;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.failed || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The first part of a body, read for inspection.
pub struct Prefix {
    pub data: Bytes,
    pub trailers: Option<HeaderMap>,
    /// The body ended within the prefix (nothing left to stream).
    pub complete: bool,
}

/// Reads until more than `limit` bytes are buffered or the body ends. `data.len() > limit`
/// with `complete == false` means part of the body is still unread in `body`.
pub async fn read_prefix(body: &mut GuardedBody, limit: usize) -> Result<Prefix, BodyError> {
    let hint = body.size_hint().lower() as usize;
    let mut first: Option<Bytes> = None;
    let mut buf = BytesMut::new();
    let mut trailers = None;
    let mut len = 0usize;
    let complete = loop {
        if len > limit {
            break false;
        }
        match body.frame().await {
            None => break true,
            Some(Err(e)) => return Err(e),
            Some(Ok(f)) => match f.into_data() {
                Ok(d) => {
                    len += d.len();
                    // Keep a single frame zero-copy; concatenate only when there are several.
                    if first.is_none() && buf.is_empty() {
                        first = Some(d);
                    } else {
                        if let Some(p) = first.take() {
                            buf.reserve(hint.min(limit.saturating_add(1)).max(len));
                            buf.extend_from_slice(&p);
                        }
                        buf.extend_from_slice(&d);
                    }
                }
                Err(f) => {
                    if let Ok(t) = f.into_trailers() {
                        trailers = Some(t);
                    }
                }
            },
        }
    };
    let data = match first {
        Some(d) => d,
        None => buf.freeze(),
    };
    Ok(Prefix {
        data,
        trailers,
        complete,
    })
}

/// Outgoing request body: the inspected prefix, then the rest of the client's stream.
pub struct PrefixBody {
    prefix: Option<Bytes>,
    rest: GuardedBody,
}

impl PrefixBody {
    pub fn new(prefix: Bytes, rest: GuardedBody) -> Self {
        Self {
            prefix: (!prefix.is_empty()).then_some(prefix),
            rest,
        }
    }
}

impl Body for PrefixBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(p) = self.prefix.take() {
            return Poll::Ready(Some(Ok(Frame::data(p))));
        }
        Pin::new(&mut self.rest)
            .poll_frame(cx)
            .map_err(|e| Box::new(e) as BoxError)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_none() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let p = self.prefix.as_ref().map_or(0, |b| b.len() as u64);
        let r = self.rest.size_hint();
        let mut h = SizeHint::new();
        h.set_lower(r.lower() + p);
        if let Some(u) = r.upper() {
            h.set_upper(u + p);
        }
        h
    }
}

/// A response body that fails once a deadline passes (upstream total timeout).
pub struct DeadlineBody<B> {
    inner: B,
    sleep: Pin<Box<Sleep>>,
    done: bool,
}

impl<B> DeadlineBody<B> {
    pub fn new(inner: B, until: Instant) -> Self {
        Self {
            inner,
            sleep: Box::pin(tokio::time::sleep_until(until)),
            done: false,
        }
    }
}

#[derive(Debug)]
pub struct UpstreamTimedOut;
impl fmt::Display for UpstreamTimedOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("upstream total timeout")
    }
}
impl std::error::Error for UpstreamTimedOut {}

impl<B> Body for DeadlineBody<B>
where
    B: Body<Data = Bytes, Error = BoxError> + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if self.sleep.as_mut().poll(cx).is_ready() {
            crate::metrics::error(crate::metrics::ErrorKind::UpstreamTimeout);
            self.done = true;
            return Poll::Ready(Some(Err(Box::new(UpstreamTimedOut))));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
