//! Reverse proxy and the per-request decision pipeline.
//!
//! Order: ban list -> internal endpoints -> access lists + custom rules -> bot guard ->
//! detection engine -> anomaly scoring -> mode -> respond (block / challenge / forward).

use crate::core::{
    Action, Category, Event, Finding, Location, Mode, ReqView, TlsInfo, new_event_id, now_ms,
    truncate,
};
use crate::rules::parse_nets;
use crate::state::AppState;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ipnet::IpNet;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type RespBody = BoxBody<Bytes, BoxError>;
type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

pub struct Proxy {
    pub state: Arc<AppState>,
    client: HttpsClient,
    trusted: Vec<IpNet>,
}

impl Proxy {
    pub fn new(state: Arc<AppState>) -> anyhow::Result<Arc<Self>> {
        let cfg = state.cfg.load();
        let trusted = parse_nets(&cfg.server.trusted_proxies)?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_keepalive(Some(Duration::from_secs(60)));
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(256)
            .build(https);
        Ok(Arc::new(Self {
            state,
            client,
            trusted,
        }))
    }

    /// Real client address: the socket peer, or the right-most untrusted hop of
    /// X-Forwarded-For when the peer is a trusted proxy.
    fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        if self.trusted.is_empty() || !self.trusted.iter().any(|n| n.contains(&peer)) {
            return peer;
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            for hop in xff.rsplit(',') {
                if let Ok(ip) = hop.trim().parse::<IpAddr>() {
                    if !self.trusted.iter().any(|n| n.contains(&ip)) {
                        return ip;
                    }
                } else {
                    break;
                }
            }
        }
        if let Some(ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok())
        {
            return ip;
        }
        peer
    }

    pub async fn handle(
        self: Arc<Self>,
        req: Request<Incoming>,
        peer: SocketAddr,
        tls: Option<Arc<TlsInfo>>,
    ) -> Result<Response<RespBody>, Infallible> {
        Ok(self.handle_inner(req, peer, tls).await)
    }

    async fn handle_inner(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
        tls: Option<Arc<TlsInfo>>,
    ) -> Response<RespBody> {
        let t0 = Instant::now();
        let state = &self.state;
        let cfg = state.cfg.load();
        let (mut parts, body) = req.into_parts();
        let client_ip = self.client_ip(peer.ip(), &parts.headers);

        // Body size limits.
        let max = cfg.server.max_body_bytes;
        if let Some(len) = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            && len > max
        {
            return simple(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
        let body = match Limited::new(body, max).collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => return simple(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
        };
        let inspect_len = body.len().min(cfg.server.inspect_body_bytes);
        let uri = parts.uri.clone();
        let path = uri.path().to_string();
        let query = uri.query().unwrap_or("").to_string();
        let decoded_path = percent_decode_lossy(&path);
        let now = now_ms();

        let view = ReqView {
            client_ip,
            method: &parts.method,
            uri: &uri,
            path: &path,
            query: &query,
            headers: &parts.headers,
            body: &body[..inspect_len],
            body_truncated: inspect_len < body.len(),
            tls: tls.as_deref(),
        };

        let geo = state.geo.load().lookup(client_ip);
        let mut findings: Vec<Finding> = Vec::new();
        let mut forced: Option<Action>;
        let mut ban_secs: Option<u64> = None;
        let mut bypass = false;
        let mut block_status: Option<(u16, Option<u64>)> = None;

        if let Some(ban) = state.bans.check(&client_ip, now) {
            forced = Some(Action::Block);
            findings.push(Finding {
                rule_id: "ip-banned".into(),
                category: Category::IpReputation,
                score: 0,
                location: Location::Connection,
                evidence: client_ip.to_string(),
                message: format!("IP is banned: {}", ban.reason),
            });
        } else {
            if let Some(resp) = state.bot.handle_internal(&view, now) {
                return resp.map(full);
            }
            let ro = state.rules.load().evaluate(&view, &decoded_path, &geo);
            bypass = ro.bypass;
            forced = ro.action;
            findings.extend(ro.findings);
            if !bypass && forced != Some(Action::Block) {
                let bv = state.bot.check(&view, now);
                findings.extend(bv.findings);
                if let Some(a) = bv.action {
                    forced = Some(forced.map_or(a, |c| c.max(a)));
                }
                ban_secs = bv.ban_secs;
                if let Some(st) = bv.status {
                    block_status = Some((st, bv.retry_after_secs));
                }
                findings.extend(state.detect.load().inspect(&view));
            }
        }

        let score: u32 = findings.iter().map(|f| f.score).sum();
        let mut action = if bypass {
            Action::Allow
        } else if score >= cfg.waf.block_threshold {
            Action::Block
        } else if score >= cfg.waf.log_threshold || !findings.is_empty() {
            Action::Log
        } else {
            Action::Allow
        };
        if let Some(f) = forced {
            action = action.max(f);
        }
        let mut monitored = false;
        if state.mode() == Mode::Monitor && matches!(action, Action::Block | Action::Challenge) {
            monitored = true;
            action = Action::Log;
        }
        if let Some(secs) = ban_secs
            && !monitored
        {
            let reason = findings
                .iter()
                .find(|f| {
                    matches!(
                        f.category,
                        Category::Trap | Category::Scanner | Category::RateLimit
                    )
                })
                .map(|f| f.message.clone())
                .unwrap_or_else(|| "automatic ban".into());
            state.bans.ban(client_ip, secs, reason);
        }
        let waf_us = t0.elapsed().as_micros() as u64;

        let mut ev = Event {
            id: new_event_id(),
            ts_ms: now,
            client_ip,
            method: parts.method.to_string(),
            host: truncate(view.host(), 255),
            path: truncate(&path, 512),
            query: truncate(&query, 512),
            user_agent: truncate(view.user_agent(), 256),
            ja4: tls.as_ref().and_then(|t| t.ja4.clone()),
            action,
            monitored,
            status: 0,
            score,
            findings,
            waf_us,
            upstream_ms: None,
            bytes_in: body.len() as u64,
            country: geo.country.clone(),
            asn: geo.asn,
            as_org: geo.as_org.clone(),
        };

        let resp = match action {
            Action::Block => match block_status {
                Some((429, retry)) => too_many(&ev.id, retry),
                _ => block_page(&ev.id, &cfg.server.server_header),
            },
            Action::Challenge => {
                let mut r = state.bot.challenge_response(&view, now).map(full);
                if let Ok(v) = HeaderValue::from_str(&ev.id) {
                    r.headers_mut().insert("x-denali-event", v);
                }
                r
            }
            Action::Allow | Action::Log => {
                let upstream = cfg.upstream_for(view.host()).to_string();
                let on_upgrade = parts.extensions.remove::<hyper::upgrade::OnUpgrade>();
                let t1 = Instant::now();
                let r = self
                    .forward(
                        &upstream,
                        parts,
                        body,
                        client_ip,
                        tls.is_some(),
                        on_upgrade,
                        Duration::from_secs(cfg.server.upstream_timeout_secs),
                    )
                    .await;
                ev.upstream_ms = Some(t1.elapsed().as_secs_f64() * 1000.0);
                r
            }
        };
        let mut resp = resp;
        if !matches!(action, Action::Allow | Action::Log) {
            harden(resp.headers_mut());
        }
        ev.status = resp.status().as_u16();
        if !bypass {
            state.bot.observe(client_ip, &path, ev.status, now);
        }
        state.audit.record(ev);
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward(
        &self,
        upstream: &str,
        mut parts: http::request::Parts,
        body: Bytes,
        client_ip: IpAddr,
        is_tls: bool,
        on_upgrade: Option<hyper::upgrade::OnUpgrade>,
        timeout: Duration,
    ) -> Response<RespBody> {
        let pq = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let target = format!("{}{}", upstream.trim_end_matches('/'), pq);
        let Ok(uri) = target.parse::<Uri>() else {
            return simple(StatusCode::BAD_GATEWAY, "bad upstream URL");
        };
        let original_host = parts.headers.get(header::HOST).cloned().or_else(|| {
            parts
                .uri
                .authority()
                .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
        });

        let wants_upgrade = on_upgrade.is_some() && is_upgrade(&parts.headers);
        strip_hop_headers(&mut parts.headers, wants_upgrade);
        let h = &mut parts.headers;
        let xff = match h.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            Some(prev) if !prev.is_empty() => format!("{prev}, {client_ip}"),
            _ => client_ip.to_string(),
        };
        if let Ok(v) = HeaderValue::from_str(&xff) {
            h.insert(HeaderName::from_static("x-forwarded-for"), v);
        }
        if let Ok(v) = HeaderValue::from_str(&client_ip.to_string()) {
            h.insert(HeaderName::from_static("x-real-ip"), v);
        }
        h.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static(if is_tls { "https" } else { "http" }),
        );
        if let Some(host) = original_host {
            h.insert(HeaderName::from_static("x-forwarded-host"), host.clone());
            h.insert(header::HOST, host);
        }
        parts.uri = uri;
        // The upstream connection is always HTTP/1.1 or negotiated by ALPN; never forward h2 pseudo state.
        parts.version = http::Version::HTTP_11;
        let up_req = Request::from_parts(parts, Full::new(body));

        let resp = match tokio::time::timeout(timeout, self.client.request(up_req)).await {
            Err(_) => return simple(StatusCode::GATEWAY_TIMEOUT, "upstream timed out"),
            Ok(Err(e)) => {
                tracing::warn!(error = %e, %upstream, "upstream request failed");
                return simple(StatusCode::BAD_GATEWAY, "upstream unavailable");
            }
            Ok(Ok(r)) => r,
        };

        if resp.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(client_up) = on_upgrade
        {
            let (rparts, rbody) = resp.into_parts();
            let mut up_resp = Response::from_parts(rparts.clone(), rbody);
            let upstream_up = hyper::upgrade::on(&mut up_resp);
            tokio::spawn(async move {
                match tokio::try_join!(client_up, upstream_up) {
                    Ok((c, u)) => {
                        let mut c = TokioIo::new(c);
                        let mut u = TokioIo::new(u);
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                    }
                    Err(e) => tracing::debug!(error = %e, "websocket upgrade failed"),
                }
            });
            return Response::from_parts(rparts, empty());
        }

        let (mut rparts, rbody) = resp.into_parts();
        strip_hop_headers(&mut rparts.headers, false);
        Response::from_parts(rparts, rbody.map_err(|e| Box::new(e) as BoxError).boxed())
    }
}

fn is_upgrade(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE).is_some()
        && h.get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_ascii_lowercase().contains("upgrade"))
            .unwrap_or(false)
}

fn strip_hop_headers(h: &mut HeaderMap, keep_upgrade: bool) {
    // Headers named in Connection are hop-by-hop too.
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .collect();
    if !keep_upgrade {
        for n in named {
            h.remove(n);
        }
        h.remove(header::CONNECTION);
        h.remove(header::UPGRADE);
    }
    for n in [
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        h.remove(n);
    }
}

pub fn full(b: Bytes) -> RespBody {
    Full::new(b).map_err(|e| match e {}).boxed()
}

pub fn empty() -> RespBody {
    full(Bytes::new())
}

pub fn simple(status: StatusCode, msg: &'static str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full(Bytes::from_static(msg.as_bytes())))
        .unwrap()
}

/// Security headers for pages Denali itself generates (block, rate limit, challenge).
fn harden(h: &mut HeaderMap) {
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    if !h.contains_key("content-security-policy") {
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
            ),
        );
    }
}

fn too_many(event_id: &str, retry_after: Option<u64>) -> Response<RespBody> {
    let mut b = Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-denali-event", event_id);
    if let Some(s) = retry_after {
        b = b.header(header::RETRY_AFTER, s.max(1).to_string());
    }
    b.body(full(Bytes::from_static(b"too many requests")))
        .unwrap()
}

fn block_page(event_id: &str, server: &str) -> Response<RespBody> {
    let html = format!(
        "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
<title>403 Forbidden</title><style>body{{font:16px/1.5 system-ui,sans-serif;background:#0f1115;color:#e6e6e6;\
display:grid;place-items:center;height:100vh;margin:0}}main{{max-width:32rem;padding:2rem}}\
h1{{font-size:1.4rem;margin:0 0 .5rem}}code{{background:#1c1f26;padding:.15rem .4rem;border-radius:4px}}\
p{{color:#a0a4ad}}</style></head><body><main><h1>Request blocked</h1>\
<p>This request was stopped by the web application firewall. If you think this is a mistake, \
contact the site owner and quote the reference below.</p><p>Reference: <code>{event_id}</code></p></main></body></html>"
    );
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::SERVER, server)
        .header("x-denali-event", event_id)
        .body(full(Bytes::from(html)))
        .unwrap()
}

/// Single-pass percent decoding; invalid escapes are kept as-is.
pub fn percent_decode_lossy(s: &str) -> String {
    let b = s.as_bytes();
    if !b.contains(&b'%') {
        return s.to_string();
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode() {
        assert_eq!(percent_decode_lossy("/a%20b"), "/a b");
        assert_eq!(percent_decode_lossy("/a%2"), "/a%2");
        assert_eq!(percent_decode_lossy("%2e%2E/"), "../");
        assert_eq!(percent_decode_lossy("%zz"), "%zz");
    }
}
