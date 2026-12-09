//! Event export (CSV / JSON) from the in-memory ring or the on-disk audit log.

use super::{EventFilter, chain};
use crate::core::Event;
use std::io::BufRead;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
}

pub const CSV_HEADER: &str = "time_utc,ts_ms,event_id,action,monitored,status,score,client_ip,country,asn,as_org,method,host,path,query,user_agent,ja4,rules,categories,waf_us,upstream_ms,service\n";

/// Quote a CSV field. Values that a spreadsheet would run as a formula get a leading `'`
/// (paths and user agents are attacker-controlled).
fn csv_field(out: &mut String, v: &str) {
    let risky = v.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let needs_quotes = risky || v.contains([',', '"', '\n', '\r']);
    if needs_quotes {
        out.push('"');
        if risky {
            out.push('\'');
        }
        for c in v.chars() {
            if c == '"' {
                out.push('"');
            }
            out.push(c);
        }
        out.push('"');
    } else {
        out.push_str(v);
    }
}

/// RFC 3339 UTC timestamp with millisecond precision (no time crate needed).
pub fn rfc3339(ts_ms: u64) -> String {
    let secs = ts_ms / 1000;
    let ms = ts_ms % 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant), valid for dates after 1970.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub fn csv_row(ev: &Event) -> String {
    let mut o = String::with_capacity(256);
    let mut rules: Vec<&str> = ev.findings.iter().map(|f| f.rule_id.as_str()).collect();
    rules.dedup();
    let mut cats: Vec<&str> = ev.findings.iter().map(|f| f.category.as_str()).collect();
    cats.sort_unstable();
    cats.dedup();
    let fields: [String; 22] = [
        rfc3339(ev.ts_ms),
        ev.ts_ms.to_string(),
        ev.id.clone(),
        ev.action.as_str().into(),
        ev.monitored.to_string(),
        ev.status.to_string(),
        ev.score.to_string(),
        ev.client_ip.to_string(),
        ev.country.clone().unwrap_or_default(),
        ev.asn.map(|a| a.to_string()).unwrap_or_default(),
        ev.as_org.clone().unwrap_or_default(),
        ev.method.clone(),
        ev.host.clone(),
        ev.path.clone(),
        ev.query.clone(),
        ev.user_agent.clone(),
        ev.ja4.clone().unwrap_or_default(),
        rules.join(" "),
        cats.join(" "),
        ev.waf_us.to_string(),
        ev.upstream_ms
            .map(|m| format!("{m:.3}"))
            .unwrap_or_default(),
        ev.service.clone().unwrap_or_default(),
    ];
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        csv_field(&mut o, f);
    }
    o.push('\n');
    o
}

/// Time window and filter shared by both sources.
#[derive(Clone, Debug, Default)]
pub struct Window {
    pub filter: EventFilter,
    pub from_ms: u64,
    /// 0 = open-ended.
    pub to_ms: u64,
    /// Applied to records read from the audit file, so files written before redaction was on (or
    /// with fewer names) are exported redacted too.
    pub redactor: Option<super::redact::Redactor>,
}

impl Window {
    pub fn matches(&self, ev: &Event) -> bool {
        ev.ts_ms >= self.from_ms
            && (self.to_ms == 0 || ev.ts_ms <= self.to_ms)
            && self.filter.matches(ev)
    }
}

/// Stream request events from the audit log (rotated files first, oldest record first).
/// `emit` returns false to stop. Admin records and unparsable lines are skipped.
/// Returns (lines read, events emitted).
pub fn scan_audit_file(
    path: &Path,
    w: &Window,
    limit: usize,
    mut emit: impl FnMut(&Event) -> bool,
) -> std::io::Result<(u64, u64)> {
    let mut read = 0u64;
    let mut sent = 0u64;
    for file in chain::chain_files(path) {
        let f = match std::fs::File::open(&file) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for line in std::io::BufReader::with_capacity(256 * 1024, f).lines() {
            let line = line?;
            read += 1;
            // Cheap pre-filters before parsing.
            if line.starts_with("{\"action\":") || line.contains("\"kind\":\"admin\"") {
                continue;
            }
            let Ok(mut ev) = serde_json::from_str::<Event>(&line) else {
                continue;
            };
            if let Some(r) = &w.redactor {
                r.event(&mut ev);
            }
            if !w.matches(&ev) {
                continue;
            }
            sent += 1;
            if !emit(&ev) || sent as usize >= limit {
                return Ok((read, sent));
            }
        }
    }
    Ok((read, sent))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(951_782_400_123), "2000-02-29T00:00:00.123Z");
        assert_eq!(rfc3339(1_796_634_681_777), "2026-12-07T09:11:21.777Z");
    }

    #[test]
    fn csv_quotes_and_neutralises_formulas() {
        let mut o = String::new();
        csv_field(&mut o, "=HYPERLINK(\"x\")");
        assert_eq!(o, "\"'=HYPERLINK(\"\"x\"\")\"");
        let mut o = String::new();
        csv_field(&mut o, "a,b\nc");
        assert_eq!(o, "\"a,b\nc\"");
        let mut o = String::new();
        csv_field(&mut o, "/plain/path");
        assert_eq!(o, "/plain/path");
    }
}
