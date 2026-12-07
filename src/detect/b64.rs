//! Base64 and UTF-7 decoding for the "encoded payload" second pass.
//!
//! A value is only decoded when it is entirely base64 (standard or URL-safe, optional padding),
//! and the result is only used when it is printable UTF-8 text. Random tokens, hashes, JWTs (which
//! contain dots) and binary blobs decode to non-text and are ignored, so they stay clean.

const MIN_LEN: usize = 8;
/// Longest value we try to decode (bytes of base64 text).
const MAX_LEN: usize = 256 * 1024;
/// Prefix decoded first to reject non-text cheaply.
const PREFIX: usize = 344;

fn val(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => (c - b'A') as u32,
        b'a'..=b'z' => (c - b'a' + 26) as u32,
        b'0'..=b'9' => (c - b'0' + 52) as u32,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

/// Decode unpadded base64 (either alphabet); trailing partial group is decoded as far as possible.
fn decode(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len() * 3 / 4 + 2);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &c in b {
        acc = (acc << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Printable text: valid UTF-8 (a few stray bytes tolerated) and almost no control characters.
fn printable(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut total = 0usize;
    let mut bad = 0usize;
    let mut nul = 0usize;
    for ch in text.chars() {
        total += 1;
        if ch == '\0' {
            // NUL inside otherwise printable text is a filter-evasion trick, not binary data.
            nul += 1;
        } else if ch == '\u{FFFD}' || (ch.is_control() && !matches!(ch, '\t' | '\n' | '\r')) {
            bad += 1;
        }
    }
    // Short strings must be fully clean; long ones may carry a stray byte or two.
    let ok = nul <= 2
        && if total < 24 {
            bad == 0
        } else {
            bad * 50 <= total
        };
    ok.then(|| text.into_owned())
}

/// Decode `s` if it is a whole base64 value that decodes to text. `plus_spaces`: the value went
/// through form decoding, which turns an unencoded '+' into a space.
pub fn decode_text(s: &str, plus_spaces: bool) -> Option<String> {
    let s = s.trim();
    if s.contains(' ') {
        if !plus_spaces || s.contains("  ") || s.len() > MAX_LEN {
            return None;
        }
        return decode_text(&s.replace(' ', "+"), false);
    }
    if s.len() < MIN_LEN || s.len() > MAX_LEN {
        return None;
    }
    let body = s.trim_end_matches('=');
    if s.len() - body.len() > 2 {
        return None;
    }
    let b = body.as_bytes();
    let (mut std, mut url, mut digit, mut upper, mut lower) = (false, false, false, false, false);
    for &c in b {
        match c {
            b'A'..=b'Z' => upper = true,
            b'a'..=b'z' => lower = true,
            b'0'..=b'9' => digit = true,
            b'+' | b'/' => std = true,
            b'-' | b'_' => url = true,
            _ => return None,
        }
    }
    // Mixed alphabets, impossible lengths, or plain lowercase words are not base64 payloads.
    if std && url || b.len() % 4 == 1 || !(upper && (lower || digit)) {
        return None;
    }
    if b.len() > PREFIX {
        let head = decode(&b[..PREFIX])?;
        printable(&head)?;
    }
    printable(&decode(b)?)
}

/// UTF-7 (RFC 2152) decoding: `+<modified base64 of UTF-16BE>-`, `+-` is a literal plus.
pub fn decode_utf7(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'+' {
            let next = memchr::memchr(b'+', &b[i..])
                .map(|p| i + p)
                .unwrap_or(b.len());
            out.push_str(&s[i..next]);
            i = next;
            continue;
        }
        if b.get(i + 1) == Some(&b'-') {
            out.push('+');
            i += 2;
            continue;
        }
        let start = i + 1;
        let mut j = start;
        while j < b.len() && matches!(b[j], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/') {
            j += 1;
        }
        let units: Vec<u16> = decode(&b[start..j])
            .unwrap_or_default()
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect();
        out.push_str(&String::from_utf16_lossy(&units));
        i = if b.get(j) == Some(&b'-') { j + 1 } else { j };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_payloads() {
        assert_eq!(
            decode_text("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", true).as_deref(),
            Some("<script>alert(1)</script>")
        );
        assert_eq!(
            decode_text("KGFsZXJ0KSgxKQ", true).as_deref(),
            Some("(alert)(1)")
        );
        assert_eq!(
            decode_text("DQpRVUlUDQo", true).as_deref(),
            Some("\r\nQUIT\r\n")
        );
        assert_eq!(
            decode_text("JyBvciAxPTEtLQ", true).as_deref(),
            Some("' or 1=1--")
        );
        assert_eq!(
            decode_text(
                "PGltZyBzcmM9eCBvbmVycm9yPWFsZXJ0KGRvY3VtZW50LmRvbWFpbik L2FsbA",
                true
            )
            .as_deref(),
            Some("<img src=x onerror=alert(document.domain)>/all")
        );
        assert!(
            decode_text(
                "PDxzY3IAaXB0L3NyYz1odHRwOi8veHNzLmNvbS94c3MuanM+PC9zY3JpcHQ",
                true
            )
            .is_some()
        );
    }

    #[test]
    fn ignores_non_text() {
        for s in [
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "9f86d081884c7d659a2feaa0c55ad015",
            "Tashkent",
            "administrator",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "f47ac10b58cc4372a5670e02b2c3d479",
            "Zm9v",
        ] {
            assert_eq!(decode_text(s, true), None, "{s}");
        }
    }

    #[test]
    fn utf7() {
        assert_eq!(decode_utf7("+ADwAIQ-DOCTYPE foo +AFs-"), "<!DOCTYPE foo [");
        assert_eq!(decode_utf7("1 +- 1"), "1 + 1");
    }
}
