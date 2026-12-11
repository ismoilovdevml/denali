//! Cluster endpoints. Served on `cluster.listen` (with optional mutual TLS) and, when the
//! integrator mounts them, on the admin listener.
//!
//! | method | path                   | body / answer                                         |
//! |--------|------------------------|-------------------------------------------------------|
//! | POST   | `/cluster/v1/changes`  | `{from, instance, changes:[{key,value,hlc}]}` -> counts |
//! | GET    | `/cluster/v1/digest`   | `{protocol, node, instance, version, buckets[64], ...}` |
//! | GET    | `/cluster/v1/snapshot` | `?buckets=1,5` optional -> `{node, changes}`          |
//! | GET    | `/cluster/v1/status`   | `cluster::status()`                                   |
//!
//! All need `Authorization: Bearer <cluster token>` (constant-time compare). With
//! `require_client_cert`, requests that did not arrive over verified mutual TLS are refused.

use super::{Cluster, PushRequest, get, store::BUCKETS};
use crate::audit::chain::ct_eq;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const MAX_PUSH_BODY: usize = 16 * 1024 * 1024;
/// A push body must arrive within this (slow-body guard; peers send it in one go).
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Request head timeout, and how long an idle keep-alive connection is kept open.
pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub fn is_cluster_path(path: &str) -> bool {
    path.starts_with("/cluster/")
}

fn reply(status: StatusCode, v: &Value) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(
        serde_json::to_vec(v).unwrap_or_default(),
    )));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}

fn error(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    reply(status, &json!({ "error": msg }))
}

/// Entry point for the admin listener: `if cluster::is_cluster_path(path) { return cluster::handle(req).await }`
/// (map the body with `.map(|b| b.boxed())` if the caller needs a boxed body). The admin listener is
/// plain HTTP, so a node with `require_client_cert` refuses cluster calls here.
pub async fn handle<B>(req: Request<B>) -> Response<Full<Bytes>>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match get() {
        Some(c) => c.handle(req, false).await,
        None => error(
            StatusCode::NOT_FOUND,
            "cluster mode is not enabled on this node",
        ),
    }
}

impl Cluster {
    pub async fn handle<B>(self: &Arc<Self>, req: Request<B>, mtls: bool) -> Response<Full<Bytes>>
    where
        B: Body,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if self.cfg.require_client_cert && !mtls {
            return error(
                StatusCode::FORBIDDEN,
                "this node requires mutual TLS for cluster traffic: use its cluster.listen address",
            );
        }
        let authed = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|t| ct_eq(t.trim().as_bytes(), self.token.as_bytes()));
        if !authed {
            return error(StatusCode::UNAUTHORIZED, "cluster token required");
        }
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or("").to_string();
        match (req.method().clone(), path.as_str()) {
            (Method::GET, "/cluster/v1/digest") => reply(StatusCode::OK, &json!(self.digest())),
            (Method::GET, "/cluster/v1/snapshot") => {
                let buckets = match parse_buckets(&query) {
                    Ok(b) => b,
                    Err(e) => return error(StatusCode::BAD_REQUEST, &e),
                };
                reply(StatusCode::OK, &json!(self.snapshot(buckets)))
            }
            (Method::GET, "/cluster/v1/status") => reply(StatusCode::OK, &json!(self.status())),
            // Federated console searches: this node's own answer to an events / facets query.
            (Method::GET, "/cluster/v1/query") => {
                use http_body_util::BodyExt as _;
                let params = crate::admin::parse_query_pub(&query);
                let what = params
                    .iter()
                    .find(|(k, _)| k == "what")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let rest: String = params
                    .iter()
                    .filter(|(k, _)| k != "what" && k != "scope")
                    .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
                    .collect::<Vec<_>>()
                    .join("&");
                let r = match what.as_str() {
                    "events" => crate::admin::explore::events(&self.state, &rest).await,
                    "facets" => crate::admin::explore::facets(&self.state, &rest).await,
                    _ => return error(StatusCode::BAD_REQUEST, "what must be events or facets"),
                };
                let status = r.status();
                let body = r
                    .into_body()
                    .collect()
                    .await
                    .map(|b| b.to_bytes())
                    .unwrap_or_default();
                let mut resp = Response::new(Full::new(body));
                *resp.status_mut() = status;
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
                resp
            }
            (Method::POST, "/cluster/v1/changes") => {
                let read = Limited::new(req.into_body(), MAX_PUSH_BODY).collect();
                let body = match tokio::time::timeout(BODY_TIMEOUT, read).await {
                    Ok(Ok(b)) => b.to_bytes(),
                    Ok(Err(e)) => {
                        return error(StatusCode::PAYLOAD_TOO_LARGE, &format!("body: {e}"));
                    }
                    Err(_) => {
                        return error(
                            StatusCode::REQUEST_TIMEOUT,
                            &format!("body not received within {} s", BODY_TIMEOUT.as_secs()),
                        );
                    }
                };
                let p: PushRequest = match serde_json::from_slice(&body) {
                    Ok(p) => p,
                    Err(e) => return error(StatusCode::BAD_REQUEST, &format!("json: {e}")),
                };
                if p.instance == self.instance {
                    return error(StatusCode::CONFLICT, "push from this node to itself");
                }
                let r = self.apply_remote_async(p.from, p.changes).await;
                reply(StatusCode::OK, &r)
            }
            _ => error(StatusCode::NOT_FOUND, "no such cluster endpoint"),
        }
    }

    /// Accept loop for `cluster.listen`: at most `max_connections` open connections, TLS from
    /// the live (reloadable) config. On shutdown it stops accepting and waits for the open
    /// connections to finish their request in progress (`Cluster::shutdown` bounds the wait).
    pub(super) async fn serve(self: Arc<Self>, l: TcpListener) {
        let tls = self.server_tls.clone();
        let mtls = tls.is_some() && self.cfg.require_client_cert;
        let slots = Arc::new(Semaphore::new(self.cfg.max_connections.max(1)));
        let graceful = GracefulShutdown::new();
        tracing::info!(addr = ?l.local_addr().ok(), tls = tls.is_some(), mtls, max_connections = self.cfg.max_connections, "cluster listener up");
        let mut last_refusal_log = None::<tokio::time::Instant>;
        loop {
            let (stream, peer) = tokio::select! {
                biased;
                _ = self.stop.cancelled() => break,
                r = l.accept() => match r {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!(error = %e, "cluster accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                drop(stream);
                if last_refusal_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                    last_refusal_log = Some(tokio::time::Instant::now());
                    tracing::warn!(%peer, max_connections = self.cfg.max_connections, "cluster.listen: connection refused, cluster.max_connections reached");
                }
                continue;
            };
            let acceptor = tls.as_ref().map(|t| t.acceptor());
            let watcher = graceful.watcher();
            let me = self.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let svc = {
                    let me = me.clone();
                    hyper::service::service_fn(move |req| {
                        let me = me.clone();
                        async move { Ok::<_, std::convert::Infallible>(me.handle(req, mtls).await) }
                    })
                };
                let mut b = hyper::server::conn::http1::Builder::new();
                // Also the idle limit between keep-alive requests (the timer starts when hyper
                // waits for the next request head).
                b.timer(TokioTimer::new()).header_read_timeout(IDLE_TIMEOUT);
                let r = match acceptor {
                    Some(acc) => {
                        match tokio::time::timeout(HANDSHAKE_TIMEOUT, acc.accept(stream)).await {
                            Ok(Ok(s)) => {
                                watcher
                                    .watch(b.serve_connection(TokioIo::new(s), svc))
                                    .await
                            }
                            Ok(Err(e)) => {
                                tracing::debug!(error = %e, %peer, "cluster TLS handshake failed");
                                return;
                            }
                            Err(_) => return,
                        }
                    }
                    None => {
                        watcher
                            .watch(b.serve_connection(TokioIo::new(stream), svc))
                            .await
                    }
                };
                if let Err(e) = r {
                    tracing::debug!(error = %e, %peer, "cluster connection error");
                }
            });
        }
        drop(l);
        let open = graceful.count();
        if open > 0 {
            tracing::info!(open, "cluster listener closed, draining connections");
        }
        graceful.shutdown().await;
    }
}

fn parse_buckets(query: &str) -> Result<Option<Vec<usize>>, String> {
    let Some(v) = query.split('&').find_map(|kv| kv.strip_prefix("buckets=")) else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for s in v.split(',').filter(|s| !s.is_empty()) {
        let b: usize = s.parse().map_err(|_| format!("bucket {s:?}"))?;
        if b >= BUCKETS {
            return Err(format!("bucket {b} out of range"));
        }
        if !out.contains(&b) {
            out.push(b);
        }
    }
    Ok(Some(out))
}

/// Percent-encode a query component.
fn urlencode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~*!".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_query() {
        assert_eq!(parse_buckets(""), Ok(None));
        assert_eq!(parse_buckets("buckets=1,5,5"), Ok(Some(vec![1, 5])));
        assert!(parse_buckets("buckets=64").is_err());
        assert!(parse_buckets("buckets=x").is_err());
    }
}
