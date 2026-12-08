//! Plain-text tables and value formatting for `denali ctl`.

use serde_json::Value;
use std::io::Write;

/// Column-aligned table with an upper-case header. Cells longer than 80 characters are cut.
pub fn table(out: &mut dyn Write, header: &[&str], rows: &[Vec<String>]) -> std::io::Result<()> {
    const MAX: usize = 80;
    let cut = |s: &str| -> String {
        let s: String = s.chars().filter(|c| !c.is_control()).collect();
        if s.chars().count() > MAX {
            let mut t: String = s.chars().take(MAX - 1).collect();
            t.push('…');
            t
        } else {
            s
        }
    };
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| cut(c)).collect())
        .collect();
    let mut w: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            if i < w.len() {
                w[i] = w[i].max(c.chars().count());
            }
        }
    }
    let line = |cells: Vec<String>| -> String {
        let n = cells.len();
        let mut s = String::new();
        for (i, c) in cells.into_iter().enumerate() {
            s.push_str(&c);
            if i + 1 < n {
                let pad = w[i].saturating_sub(c.chars().count()) + 2;
                s.extend(std::iter::repeat_n(' ', pad));
            }
        }
        s
    };
    writeln!(
        out,
        "{}",
        line(header.iter().map(|h| h.to_uppercase()).collect())
    )?;
    for r in rows {
        writeln!(out, "{}", line(r))?;
    }
    Ok(())
}

pub fn pretty(out: &mut dyn Write, v: &Value) -> std::io::Result<()> {
    writeln!(
        out,
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| "null".into())
    )
}

/// String form of a JSON value for a table cell (`-` for null).
pub fn cell(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `2026-12-08 14:03:11Z` for Unix milliseconds (`-` for null / 0).
pub fn time(ms: &Value) -> String {
    match ms.as_u64() {
        Some(0) | None => "-".into(),
        Some(ms) => {
            let t = crate::audit::export::rfc3339(ms);
            // 2026-12-08T14:03:11.123Z -> 2026-12-08 14:03:11Z
            let t = t.replacen('T', " ", 1);
            match t.split_once('.') {
                Some((a, _)) => format!("{a}Z"),
                None => t,
            }
        }
    }
}

/// `1d 3h`, `5m 10s`.
pub fn dur(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86400,
        secs % 86400 / 3600,
        secs % 3600 / 60,
        secs % 60,
    );
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// `1,234,567`.
pub fn int(v: &Value) -> String {
    crate::audit::report::fmt_int(v.as_u64().unwrap_or(0))
}

/// Parse `90`, `90s`, `15m`, `2h`, `7d`, `2w` into seconds.
pub fn parse_duration(s: &str) -> anyhow::Result<u64> {
    let s = s.trim();
    let (num, unit) = match s.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => (&s[..i], s[i..].trim()),
        None => (s, ""),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| anyhow::anyhow!("{s:?}: expected a duration such as 90s, 15m, 2h, 7d"))?;
    let mult = match unit {
        "" | "s" | "sec" | "secs" => 1,
        "m" | "min" | "mins" => 60,
        "h" | "hour" | "hours" => 3600,
        "d" | "day" | "days" => 86400,
        "w" | "week" | "weeks" => 7 * 86400,
        _ => anyhow::bail!("{s:?}: unknown unit {unit:?} (use s, m, h, d or w)"),
    };
    n.checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("{s:?}: too large"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), 90);
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("2h").unwrap(), 7200);
        assert_eq!(parse_duration("7d").unwrap(), 7 * 86400);
        assert!(parse_duration("x").is_err());
        assert!(parse_duration("5y").is_err());
        assert_eq!(dur(3700), "1h 1m");
        assert_eq!(dur(59), "59s");
    }

    #[test]
    fn tables_align_and_strip_control_chars() {
        let mut out = Vec::new();
        table(
            &mut out,
            &["ip", "reason"],
            &[
                vec!["192.0.2.1".into(), "manual\x1b[31m".into()],
                vec!["2001:db8::1".into(), "x".into()],
            ],
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("IP           REASON\n"), "{s}");
        assert!(!s.contains('\x1b'));
        assert_eq!(time(&json!(0)), "-");
        assert_eq!(time(&json!(1_700_000_000_000u64)), "2023-11-14 22:13:20Z");
        assert_eq!(cell(&Value::Null), "-");
    }
}
