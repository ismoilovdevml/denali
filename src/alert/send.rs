//! Messages and their delivery to Telegram, Slack and webhooks.
//!
//! Secrets (bot tokens, Slack URLs, HMAC keys) are read from their files at send time, so a
//! rotated file takes effect without a reload. Error texts never contain the request URL: a
//! Telegram URL carries the bot token.

use super::config::{ChannelConfig, ChannelKind, Severity};
use super::eval::{Fire, FireState};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::json;
use std::time::Duration;

pub type HttpClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Who is sending, for the message text.
#[derive(Clone, Debug)]
pub struct Origin {
    pub node: String,
    pub console_url: Option<String>,
}

pub fn client(ch: &ChannelConfig) -> anyhow::Result<HttpClient> {
    let tls = crate::audit::sink::client_tls(ch.ca_file.as_deref())?;
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config((*tls).clone())
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(60))
        .build(https))
}

/// Link to the matching events in the console, when `console_url` is set.
pub fn link(f: &Fire, o: &Origin) -> Option<String> {
    let base = o.console_url.as_deref()?.trim_end_matches('/');
    let mut q = String::new();
    if !f.filter.is_empty() {
        q.push_str(&f.filter);
        q.push('&');
    }
    q.push_str(&format!("from={}&to={}", f.from_ms, f.to_ms));
    if f.event.is_some() {
        // A single event: open it through the explorer's id search over the index or audit log.
        return Some(format!("{base}/#events?{}", f.filter));
    }
    Some(format!("{base}/#events?{q}"))
}

fn label(f: &Fire) -> &'static str {
    match f.state {
        FireState::Resolved => "RESOLVED",
        _ => match f.severity {
            Severity::Critical => "CRITICAL",
            Severity::Warning => "WARNING",
            Severity::Info => "INFO",
        },
    }
}

/// Plain-text message (Telegram, Slack). At most `max` characters.
pub fn text(f: &Fire, o: &Origin, max: usize) -> String {
    let mut s = format!(
        "[{}] {}{} on {}\n{}",
        label(f),
        f.rule,
        match f.state {
            FireState::Firing => "",
            FireState::Repeat => " (still firing)",
            FireState::Resolved => " cleared",
        },
        o.node,
        f.summary
    );
    if !f.filter.is_empty() && f.event.is_none() {
        s.push_str(&format!("\nFilter: {}", f.filter));
    }
    for (name, vals) in &f.top {
        let items: Vec<String> = vals.iter().map(|(v, n)| format!("{v} ({n})")).collect();
        s.push_str(&format!(
            "\nTop {}: {}",
            name.to_lowercase(),
            items.join(", ")
        ));
    }
    if let Some(e) = &f.event {
        s.push_str(&format!("\nEvent {}", e.id));
        if let Some(c) = &e.country {
            s.push_str(&format!(" · {c}"));
        }
        if let Some(a) = e.asn {
            s.push_str(&format!(" · AS{a}"));
        }
    }
    s.push_str(&format!("\n{}", crate::audit::export::rfc3339(f.to_ms)));
    if let Some(l) = link(f, o) {
        s.push_str(&format!("\n{l}"));
    }
    if s.chars().count() > max {
        s = s.chars().take(max.saturating_sub(1)).collect::<String>() + "…";
    }
    s
}

/// The webhook body: the alert as JSON.
pub fn webhook_body(f: &Fire, o: &Origin) -> serde_json::Value {
    json!({
        "type": "denali.alert",
        "node": o.node,
        "alert": f,
        "text": text(f, o, 4000),
        "link": link(f, o),
    })
}

fn test_text(ch: &ChannelConfig, o: &Origin) -> String {
    format!(
        "[TEST] Denali alert channel \"{}\" on {} works. {}",
        ch.name,
        o.node,
        crate::audit::export::rfc3339(crate::core::now_ms())
    )
}

struct Req {
    url: String,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

fn secret(
    inline: &Option<String>,
    file: &Option<String>,
    what: &str,
) -> Result<Option<String>, String> {
    crate::audit::sink::read_secret(inline, file, what).map_err(|e| e.to_string())
}

fn request(ch: &ChannelConfig, f: Option<&Fire>, o: &Origin) -> Result<Req, String> {
    match ch.kind {
        ChannelKind::Telegram => {
            let token = secret(&ch.bot_token, &ch.bot_token_file, "bot_token")?
                .ok_or("telegram bot token is empty")?;
            let text = match f {
                Some(f) => text(f, o, 4000),
                None => test_text(ch, o),
            };
            let body = json!({
                "chat_id": ch.chat_id.clone().unwrap_or_default(),
                "text": text,
                "disable_web_page_preview": true,
            });
            Ok(Req {
                url: format!(
                    "{}/bot{token}/sendMessage",
                    ch.api_url.trim_end_matches('/')
                ),
                body: serde_json::to_vec(&body).unwrap_or_default(),
                headers: vec![],
            })
        }
        ChannelKind::Slack => {
            let url = secret(&ch.url, &ch.url_file, "url")?.ok_or("slack url is empty")?;
            let text = match f {
                Some(f) => text(f, o, 3000),
                None => test_text(ch, o),
            };
            Ok(Req {
                url,
                body: serde_json::to_vec(&json!({ "text": text })).unwrap_or_default(),
                headers: vec![],
            })
        }
        ChannelKind::Webhook => {
            let url = secret(&ch.url, &ch.url_file, "url")?.ok_or("webhook url is empty")?;
            let v = match f {
                Some(f) => webhook_body(f, o),
                None => json!({ "type": "denali.test", "node": o.node, "text": test_text(ch, o) }),
            };
            let body = serde_json::to_vec(&v).unwrap_or_default();
            let mut headers = vec![];
            if let Some(k) = secret(&ch.hmac_secret, &ch.hmac_secret_file, "hmac_secret")? {
                headers.push((
                    "x-denali-signature".into(),
                    crate::audit::sink::sign(&k, &body),
                ));
            }
            Ok(Req { url, body, headers })
        }
    }
}

/// Deliver one message (`f` = None: a test message), with retries. Returns the attempts used.
pub async fn deliver(
    client: &HttpClient,
    ch: &ChannelConfig,
    f: Option<&Fire>,
    o: &Origin,
) -> Result<u32, String> {
    let req = request(ch, f, o)?;
    let attempts = ch.max_attempts.clamp(1, 10);
    let mut wait = Duration::from_secs(1);
    let mut last = String::new();
    for n in 1..=attempts {
        match post(client, ch, &req).await {
            Ok(()) => return Ok(n),
            Err((msg, retry)) => {
                last = msg;
                if !retry || n == attempts {
                    break;
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(30));
            }
        }
    }
    Err(last)
}

async fn post(client: &HttpClient, ch: &ChannelConfig, r: &Req) -> Result<(), (String, bool)> {
    let mut b = http::Request::builder()
        .method(http::Method::POST)
        .uri(&r.url)
        .header("content-type", "application/json")
        .header("user-agent", concat!("denali/", env!("CARGO_PKG_VERSION")));
    for (k, v) in ch.headers.iter() {
        b = b.header(k.as_str(), v.as_str());
    }
    for (k, v) in &r.headers {
        b = b.header(k.as_str(), v.as_str());
    }
    // Never format the URL into an error: it can hold a token.
    let req = b
        .body(Full::new(Bytes::from(r.body.clone())))
        .map_err(|_| ("invalid request (check the URL)".to_string(), false))?;
    let fut = client.request(req);
    let resp = match tokio::time::timeout(Duration::from_secs(ch.timeout_secs.max(1)), fut).await {
        Err(_) => return Err(("timed out".into(), true)),
        Ok(Err(e)) => return Err((format!("connection failed: {}", connect_reason(&e)), true)),
        Ok(Ok(r)) => r,
    };
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&body);
    // Telegram explains failures in `description`.
    let detail = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["description"].as_str().map(str::to_string))
        .unwrap_or_else(|| crate::core::truncate(text.trim(), 200));
    let retry = status.is_server_error() || status.as_u16() == 429 || status.as_u16() == 408;
    Err((format!("HTTP {}: {detail}", status.as_u16()), retry))
}

/// A connection error without the URL.
fn connect_reason(e: &hyper_util::client::legacy::Error) -> String {
    use std::error::Error as _;
    let mut s = String::from(if e.is_connect() { "connect" } else { "request" });
    let mut src = e.source();
    while let Some(x) = src {
        let m = x.to_string();
        if !m.contains("://") {
            s.push_str(": ");
            s.push_str(&m);
        }
        src = x.source();
    }
    s
}
