//! Value normalization: undo the encodings attackers use to slip past signatures.
//!
//! Order: repeated percent-decoding (incl. `%uXXXX`, overlong UTF-8 dots/slashes) ->
//! JS escapes (`\uXXXX`, `\xXX`) -> HTML entities -> NUL removal -> cheap Unicode folding
//! (fullwidth forms, circled digits, look-alike dots/slashes, invisible characters dropped).
//! The lowercase copy is ASCII-lowercased so byte offsets match the normalized text.

use std::borrow::Cow;

/// Statistics about invisible characters, gathered while folding (used by prompt-injection checks).
#[derive(Clone, Copy, Debug, Default)]
pub struct Invisible {
    /// Unicode tag characters (U+E0000..U+E007F) outside emoji flag sequences.
    pub tag_chars: u32,
    /// Zero-width characters that are not normal joiners (U+200B, U+2060, U+FEFF, U+2061..2064, U+180E).
    pub zw_hard: u32,
    /// Longest run of consecutive zero-width characters of any kind.
    pub zw_run: u32,
    /// Look-alike characters folded to ASCII (fullwidth, circled digits, ...): a sign of evasion.
    pub mapped: u32,
}

pub struct Normalized<'a> {
    pub text: Cow<'a, str>,
    pub lower: Cow<'a, str>,
    pub had_nul: bool,
    pub invisible: Invisible,
}

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

/// One percent-decoding pass. `plus_space` turns `+` into a space (form encoding, first pass only).
/// Also handles the IIS `%uXXXX` form.
pub fn percent_decode(input: &[u8], plus_space: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        // Copy the run up to the next byte that may change in one go.
        let next = if plus_space {
            memchr::memchr2(b'%', b'+', &input[i..])
        } else {
            memchr::memchr(b'%', &input[i..])
        }
        .map_or(input.len(), |p| i + p);
        out.extend_from_slice(&input[i..next]);
        i = next;
        if i == input.len() {
            break;
        }
        let b = input[i];
        if b == b'%' {
            if i + 2 < input.len()
                && let (Some(h), Some(l)) = (hexval(input[i + 1]), hexval(input[i + 2]))
            {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
            if (input.get(i + 1) == Some(&b'u') || input.get(i + 1) == Some(&b'U'))
                && i + 6 <= input.len()
            {
                let h = &input[i + 2..i + 6];
                if h.iter().all(|c| hexval(*c).is_some()) {
                    let v = h
                        .iter()
                        .fold(0u32, |a, c| a * 16 + hexval(*c).unwrap() as u32);
                    if let Some(c) = char::from_u32(v) {
                        push_char(&mut out, c);
                        i += 6;
                        continue;
                    }
                }
            }
            out.push(b);
        } else if b == b'+' && plus_space {
            out.push(b' ');
        } else {
            out.push(b);
        }
        i += 1;
    }
    out
}

/// Decode once (form semantics) into a string. Used by extraction for query/form/cookie values.
pub fn form_decode(s: &str) -> Cow<'_, str> {
    if !s.bytes().any(|b| b == b'%' || b == b'+') {
        return Cow::Borrowed(s);
    }
    let v = percent_decode(s.as_bytes(), true);
    Cow::Owned(bytes_to_string(v))
}

/// Map overlong UTF-8 encodings of `.`, `/`, `\` (classic IIS/Tomcat traversal tricks) and
/// convert lossily.
fn bytes_to_string(mut v: Vec<u8>) -> String {
    if memchr::memchr3(0xC0, 0xC1, 0xE0, &v).is_some() {
        let mut out = Vec::with_capacity(v.len());
        let mut i = 0;
        while i < v.len() {
            match (v[i], v.get(i + 1).copied(), v.get(i + 2).copied()) {
                (0xC0, Some(0xAE), _) => {
                    out.push(b'.');
                    i += 2;
                }
                (0xC0, Some(0xAF), _) => {
                    out.push(b'/');
                    i += 2;
                }
                (0xC1, Some(0x9C), _) | (0xC1, Some(0x1C), _) => {
                    out.push(b'\\');
                    i += 2;
                }
                (0xE0, Some(0x80), Some(0xAE)) => {
                    out.push(b'.');
                    i += 3;
                }
                (0xE0, Some(0x80), Some(0xAF)) => {
                    out.push(b'/');
                    i += 3;
                }
                (b, _, _) => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        v = out;
    }
    match String::from_utf8(v) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// `\uXXXX`, `\u{X..}`, `\xXX` (JS / JSON / C escapes).
fn js_unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if !b
        .windows(2)
        .any(|w| w[0] == b'\\' && matches!(w[1], b'u' | b'x' | b'U' | b'X'))
    {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            let next = memchr::memchr(b'\\', &b[i..]).map_or(b.len(), |p| i + p);
            out.extend_from_slice(&b[i..next]);
            i = next;
            continue;
        }
        if i + 1 < b.len() {
            let n = b[i + 1];
            if (n == b'u' || n == b'U') && b.get(i + 2) == Some(&b'{') {
                if let Some(close) = b[i + 3..].iter().take(8).position(|&c| c == b'}') {
                    let h = &b[i + 3..i + 3 + close];
                    if !h.is_empty() && h.iter().all(|c| hexval(*c).is_some()) {
                        let v = h.iter().fold(0u32, |a, c| {
                            a.saturating_mul(16) + hexval(*c).unwrap() as u32
                        });
                        if let Some(c) = char::from_u32(v) {
                            push_char(&mut out, c);
                            i += 4 + close;
                            continue;
                        }
                    }
                }
            } else if (n == b'u' || n == b'U') && i + 6 <= b.len() {
                let h = &b[i + 2..i + 6];
                if h.iter().all(|c| hexval(*c).is_some()) {
                    let mut v = h
                        .iter()
                        .fold(0u32, |a, c| a * 16 + hexval(*c).unwrap() as u32);
                    let mut adv = 6;
                    // Surrogate pair.
                    if (0xD800..0xDC00).contains(&v)
                        && b.get(i + 6) == Some(&b'\\')
                        && matches!(b.get(i + 7), Some(b'u') | Some(b'U'))
                        && i + 12 <= b.len()
                    {
                        let h2 = &b[i + 8..i + 12];
                        if h2.iter().all(|c| hexval(*c).is_some()) {
                            let lo = h2
                                .iter()
                                .fold(0u32, |a, c| a * 16 + hexval(*c).unwrap() as u32);
                            if (0xDC00..0xE000).contains(&lo) {
                                v = 0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00);
                                adv = 12;
                            }
                        }
                    }
                    if let Some(c) = char::from_u32(v) {
                        push_char(&mut out, c);
                        i += adv;
                        continue;
                    }
                }
            } else if (n == b'x' || n == b'X')
                && i + 4 <= b.len()
                && let (Some(h), Some(l)) = (hexval(b[i + 2]), hexval(b[i + 3]))
            {
                let v = h << 4 | l;
                if v < 0x80 {
                    out.push(v);
                } else {
                    push_char(&mut out, v as char);
                }
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    Some(bytes_to_string(out))
}

fn named_entity(name: &str) -> Option<&'static str> {
    Some(match name {
        "lt" => "<",
        "gt" => ">",
        "amp" => "&",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => " ",
        "tab" => "\t",
        "newline" => "\n",
        "colon" => ":",
        "lpar" => "(",
        "rpar" => ")",
        "sol" => "/",
        "bsol" => "\\",
        "num" => "#",
        "excl" => "!",
        "percnt" => "%",
        "period" => ".",
        "comma" => ",",
        "semi" => ";",
        "equals" => "=",
        "lsqb" | "lbrack" => "[",
        "rsqb" | "rbrack" => "]",
        "lcub" | "lbrace" => "{",
        "rcub" | "rbrace" => "}",
        "grave" => "`",
        "plus" => "+",
        "ast" | "midast" => "*",
        "dollar" => "$",
        "quest" => "?",
        "commat" => "@",
        "verbar" | "vert" => "|",
        "hyphen" | "dash" => "-",
        "lowbar" => "_",
        _ => return None,
    })
}

/// HTML entity decoding: numeric (`&#106;`, `&#x6A;`, semicolon optional, leading zeros) and
/// common named entities (case-insensitive).
fn html_unescape(s: &str) -> Option<String> {
    if !s.contains('&') {
        return None;
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut changed = false;
    let mut last = 0;
    while i < b.len() {
        if b[i] != b'&' {
            i += 1;
            continue;
        }
        let start = i;
        let mut j = i + 1;
        let mut decoded: Option<(char, usize)> = None;
        let mut named: Option<(&'static str, usize)> = None;
        if b.get(j) == Some(&b'#') {
            j += 1;
            let hex = matches!(b.get(j), Some(b'x') | Some(b'X'));
            if hex {
                j += 1;
            }
            let ds = j;
            let mut v: u32 = 0;
            while j < b.len() && j - ds < 10 {
                let d = if hex {
                    hexval(b[j]).map(|x| x as u32)
                } else if b[j].is_ascii_digit() {
                    Some((b[j] - b'0') as u32)
                } else {
                    None
                };
                match d {
                    Some(d) => {
                        v = v
                            .saturating_mul(if hex { 16 } else { 10 })
                            .saturating_add(d);
                        j += 1;
                    }
                    None => break,
                }
            }
            if j > ds {
                if b.get(j) == Some(&b';') {
                    j += 1;
                }
                if let Some(c) = char::from_u32(v) {
                    decoded = Some((c, j));
                }
            }
        } else {
            let ns = j;
            while j < b.len() && j - ns < 10 && b[j].is_ascii_alphanumeric() {
                j += 1;
            }
            if j > ns {
                let name = s[ns..j].to_ascii_lowercase();
                if let Some(rep) = named_entity(&name) {
                    if b.get(j) == Some(&b';') {
                        j += 1;
                    }
                    named = Some((rep, j));
                }
            }
        }
        if let Some((c, end)) = decoded {
            out.push_str(&s[last..start]);
            out.push(c);
            last = end;
            i = end;
            changed = true;
        } else if let Some((rep, end)) = named {
            out.push_str(&s[last..start]);
            out.push_str(rep);
            last = end;
            i = end;
            changed = true;
        } else {
            i += 1;
        }
    }
    if !changed {
        return None;
    }
    out.push_str(&s[last..]);
    Some(out)
}

fn is_zero_width(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{180E}' | '\u{00AD}' | '\u{034F}')
}

/// Fold cheap Unicode look-alikes to ASCII and drop invisible characters, counting them.
fn fold_unicode(s: &str, inv: &mut Invisible) -> Option<String> {
    if s.is_ascii() {
        return None;
    }
    // Unchanged runs are copied as slices; only folded/dropped characters are touched.
    let mut out = String::new();
    let mut last = 0;
    let mut changed = false;
    let mut run = 0u32;
    let mut in_flag = false;
    for (i, c) in s.char_indices() {
        if c.is_ascii() {
            in_flag = false;
            run = 0;
            continue;
        }
        let cp = c as u32;
        let next = i + c.len_utf8();
        if (0xE0000..=0xE007F).contains(&cp) {
            // Emoji subdivision flags (black flag + tag letters + cancel tag) are legitimate.
            if !in_flag {
                inv.tag_chars += 1;
            }
            if cp == 0xE007F {
                in_flag = false;
            }
            out.push_str(&s[last..i]);
            last = next;
            changed = true;
            continue;
        }
        in_flag = cp == 0x1F3F4;
        if is_zero_width(c) {
            run += 1;
            inv.zw_run = inv.zw_run.max(run);
            if !matches!(c, '\u{200C}' | '\u{200D}' | '\u{00AD}') {
                inv.zw_hard += 1;
            }
            out.push_str(&s[last..i]);
            last = next;
            changed = true;
            continue;
        }
        run = 0;
        let mapped = match cp {
            0xFF01..=0xFF5E => char::from_u32(cp - 0xFEE0),
            0x3000 => Some(' '),
            // One-dot leader, small full stop, ideographic and halfwidth full stops (IDNA dots).
            0x2024 | 0xFE52 | 0x2E31 | 0x3002 | 0xFF61 => Some('.'),
            0x2215 | 0x2044 | 0x29F8 => Some('/'),
            0x2216 | 0xFE68 | 0x29F9 => Some('\\'),
            0x2460..=0x2468 => char::from_u32('1' as u32 + cp - 0x2460),
            0x24EA | 0x24FF => Some('0'),
            0x02BC => Some('\''),
            0x00A0 | 0x2000..=0x200A | 0x202F | 0x205F => Some(' '),
            0x2028 | 0x2029 | 0x0085 => Some('\n'),
            _ => None,
        };
        if let Some(m) = mapped {
            out.push_str(&s[last..i]);
            out.push(m);
            last = next;
            changed = true;
            if !m.is_whitespace() {
                inv.mapped += 1;
            }
        }
    }
    if !changed {
        return None;
    }
    out.push_str(&s[last..]);
    Some(out)
}

/// A decodable `%XX` or `%uXXXX` escape exists (a bare "50%" in prose needs no decoding pass).
fn has_escape(b: &[u8]) -> bool {
    memchr::memchr_iter(b'%', b).any(|i| {
        let h = |k: usize| b.get(i + k).is_some_and(|c| c.is_ascii_hexdigit());
        h(1) && h(2) || matches!(b.get(i + 1), Some(b'u' | b'U')) && h(2) && h(3) && h(4) && h(5)
    })
}

/// Any `%`, `&`, `\`, NUL or non-ASCII byte. Vectorized searches: a byte-at-a-time test over
/// random-looking text (base64 blobs) mispredicts every other branch and cost more than all the
/// decoding it guards.
fn needs_work(s: &str) -> bool {
    let b = s.as_bytes();
    !s.is_ascii()
        || memchr::memchr3(b'%', b'&', b'\\', b).is_some()
        || memchr::memchr(0, b).is_some()
}

pub fn normalize(input: &str) -> Normalized<'_> {
    let mut inv = Invisible::default();
    let mut had_nul = false;
    let text: Cow<str> = if !needs_work(input) {
        Cow::Borrowed(input)
    } else {
        let mut cur: Cow<str> = Cow::Borrowed(input);
        for _ in 0..3 {
            if !has_escape(cur.as_bytes()) {
                break;
            }
            let next = bytes_to_string(percent_decode(cur.as_bytes(), false));
            if next == *cur {
                break;
            }
            cur = Cow::Owned(next);
        }
        if let Some(n) = js_unescape(&cur) {
            cur = Cow::Owned(n);
        }
        for _ in 0..2 {
            match html_unescape(&cur) {
                Some(n) => cur = Cow::Owned(n),
                None => break,
            }
        }
        // Entities may have produced fresh percent escapes (`&#37;3c`).
        if has_escape(cur.as_bytes()) {
            let next = bytes_to_string(percent_decode(cur.as_bytes(), false));
            if next != *cur {
                cur = Cow::Owned(next);
            }
        }
        if cur.contains('\0') {
            had_nul = true;
            cur = Cow::Owned(cur.replace('\0', ""));
        }
        if let Some(n) = fold_unicode(&cur, &mut inv) {
            cur = Cow::Owned(n);
        }
        cur
    };
    let lower = if text.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(text.to_ascii_lowercase())
    } else {
        match &text {
            Cow::Borrowed(s) => Cow::Borrowed(*s),
            Cow::Owned(s) => Cow::Owned(s.clone()),
        }
    };
    Normalized {
        text,
        lower,
        had_nul,
        invisible: inv,
    }
}

/// Short excerpt of `s` around `[start, end)` on char boundaries.
pub fn excerpt(s: &str, start: usize, end: usize) -> String {
    let mut a = start.saturating_sub(16).min(s.len());
    while a > 0 && !s.is_char_boundary(a) {
        a -= 1;
    }
    let mut b = (end + 48).max(start + 64).min(s.len());
    while b < s.len() && !s.is_char_boundary(b) {
        b += 1;
    }
    let b = b.max(a);
    let piece: String = s[a..b]
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    crate::core::truncate(&piece, 120)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_layers() {
        assert_eq!(normalize("%253Cscript%253E").lower, "<script>");
        assert_eq!(normalize("%u003cscript%u003e").lower, "<script>");
        assert_eq!(
            normalize("\\u003cimg\\x20src=x\\u003e").lower,
            "<img src=x>"
        );
        assert_eq!(
            normalize("java&#x09;script&colon;alert&lpar;1&rpar;").lower,
            "java\tscript:alert(1)"
        );
        assert_eq!(normalize("&#106&#97&#118&#97").lower, "java");
        assert_eq!(normalize("&amp;lt;b&amp;gt;").lower, "<b>");
        assert_eq!(normalize("ＳＥＬＥＣＴ").lower, "select");
        assert_eq!(normalize("%c0%ae%c0%ae%c0%afetc").lower, "../etc");
        let n = normalize("a%00b");
        assert!(n.had_nul);
        assert_eq!(n.lower, "ab");
        assert_eq!(normalize("plain text").lower, "plain text");
        assert_eq!(normalize("\\ud83d\\ude00").text, "\u{1F600}");
    }

    #[test]
    fn invisible_counts() {
        let s: String = "hi"
            .chars()
            .chain((0..6).map(|i| char::from_u32(0xE0041 + i).unwrap()))
            .collect();
        assert_eq!(normalize(&s).invisible.tag_chars, 6);
        // England flag: black flag + tag letters + cancel tag must not count.
        let flag = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        assert_eq!(normalize(flag).invisible.tag_chars, 0);
    }
}
