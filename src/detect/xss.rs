//! Cross-site scripting: a light HTML tag/attribute scanner plus URI-scheme checks.
//! Plain text that merely contains `<` or the word "script" never matches: a rule needs a real
//! tag start (`<` + letter), an attribute assignment, or a scheme followed by code.

use super::Hit;
use super::rules::Rule;
use regex::Regex;

/// Event handler names accepted outside a tag (attribute break-out). Inside a tag any `on\w+=` counts.
const HANDLERS: &[&str] = &[
    "onabort",
    "onactivate",
    "onafterprint",
    "onanimationend",
    "onanimationiteration",
    "onanimationstart",
    "onauxclick",
    "onbeforeactivate",
    "onbeforecopy",
    "onbeforecut",
    "onbeforeinput",
    "onbeforeprint",
    "onbeforetoggle",
    "onbeforeunload",
    "onbegin",
    "onblur",
    "oncanplay",
    "oncanplaythrough",
    "onchange",
    "onclick",
    "onclose",
    "oncontextmenu",
    "oncopy",
    "oncuechange",
    "oncut",
    "ondblclick",
    "ondrag",
    "ondragend",
    "ondragenter",
    "ondragleave",
    "ondragover",
    "ondragstart",
    "ondrop",
    "ondurationchange",
    "onend",
    "onended",
    "onerror",
    "onfocus",
    "onfocusin",
    "onfocusout",
    "onformdata",
    "onfullscreenchange",
    "onhashchange",
    "oninput",
    "oninvalid",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onload",
    "onloadeddata",
    "onloadedmetadata",
    "onloadstart",
    "onmessage",
    "onmousedown",
    "onmouseenter",
    "onmouseleave",
    "onmousemove",
    "onmouseout",
    "onmouseover",
    "onmouseup",
    "onmousewheel",
    "onpagehide",
    "onpageshow",
    "onpaste",
    "onpause",
    "onplay",
    "onplaying",
    "onpointerdown",
    "onpointerenter",
    "onpointerleave",
    "onpointermove",
    "onpointerout",
    "onpointerover",
    "onpointerrawupdate",
    "onpointerup",
    "onpopstate",
    "onprogress",
    "onratechange",
    "onrepeat",
    "onreset",
    "onresize",
    "onscroll",
    "onscrollend",
    "onsearch",
    "onseeked",
    "onseeking",
    "onselect",
    "onselectionchange",
    "onselectstart",
    "onshow",
    "onstart",
    "onstorage",
    "onsubmit",
    "onsuspend",
    "ontimeupdate",
    "ontoggle",
    "ontouchend",
    "ontouchmove",
    "ontouchstart",
    "ontransitionend",
    "ontransitionrun",
    "ontransitionstart",
    "onunload",
    "onvolumechange",
    "onwaiting",
    "onwheel",
];

const DANGEROUS_TAGS: &[&str] = &[
    "iframe", "frame", "frameset", "object", "embed", "applet", "svg", "math", "base", "isindex",
    "portal",
];

pub struct Xss {
    css: Regex,
    js_ctx: Regex,
    sink: Regex,
}

impl Xss {
    pub fn new() -> Self {
        Xss {
            css: Regex::new(r":\s*expression\s*\(|-moz-binding\s*:|behavior\s*:\s*url\s*\(|@import\s*['\x22]?\s*javascript").unwrap(),
            js_ctx: Regex::new(
                r#"['"`]\s*(?:[-+*/;,|&^%]|\)\s*;?|\}\s*;?)\s*(?:alert|prompt|confirm|eval|print|fetch|settimeout|setinterval|function\s*\(|document\s*\.|window\s*[.\[]|top\s*\[|self\s*\[|this\s*\[|constructor|import\s*\(|location\s*=)"#,
            )
            .unwrap(),
            sink: Regex::new(r"\b(?:alert|prompt|confirm)\s*(?:\(|`)|document\s*\.\s*(?:cookie|domain|write)").unwrap(),
        }
    }

    pub fn scan(&self, lower: &str, paranoia: u8, out: &mut Vec<Hit>) {
        let b = lower.as_bytes();
        if memchr::memchr(b'<', b).is_some() {
            tags(lower, out);
        }
        if memchr::memchr2(b'"', b'\'', b).is_some()
            || memchr::memchr(b'`', b).is_some()
            || lower.contains("on")
        {
            attr_breakout(lower, out);
        }
        if memchr::memchr(b':', b).is_some() {
            schemes(lower, out);
            if let Some(m) = self.css.find(lower) {
                out.push(Hit {
                    rule: Rule::XssCssExpression,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
        if paranoia >= 2 {
            if let Some(m) = self.js_ctx.find(lower) {
                out.push(Hit {
                    rule: Rule::XssJsContext,
                    start: m.start(),
                    end: m.end(),
                });
            }
            if let Some(m) = self.sink.find(lower) {
                out.push(Hit {
                    rule: Rule::XssJsSink,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
    }
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | 0x0b)
}

fn tags(s: &str, out: &mut Vec<Hit>) {
    let b = s.as_bytes();
    let mut i = 0;
    let mut reported = (false, false, false, false);
    while let Some(p) = memchr::memchr(b'<', &b[i..]) {
        let lt = i + p;
        i = lt + 1;
        let mut j = lt + 1;
        if j >= b.len() || !b[j].is_ascii_alphabetic() {
            continue;
        }
        let ns = j;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'-' || b[j] == b':') {
            j += 1;
        }
        let name = &s[ns..j];
        let boundary = j >= b.len() || is_ws(b[j]) || b[j] == b'/' || b[j] == b'>';
        if name == "script" && boundary && !reported.0 {
            out.push(Hit {
                rule: Rule::XssScriptTag,
                start: lt,
                end: j + 1,
            });
            reported.0 = true;
        } else if boundary && DANGEROUS_TAGS.contains(&name) && !reported.1 {
            out.push(Hit {
                rule: Rule::XssDangerousTag,
                start: lt,
                end: j + 1,
            });
            reported.1 = true;
        }
        // Attributes until '>' (or end of value / next '<').
        let end = b[j..]
            .iter()
            .take(1024)
            .position(|&c| c == b'>' || c == b'<')
            .map(|p| j + p)
            .unwrap_or((j + 1024).min(b.len()));
        let attrs = &b[j..end];
        let mut k = 0;
        while k + 3 < attrs.len() {
            let prev_ok = k == 0
                || is_ws(attrs[k - 1])
                || matches!(attrs[k - 1], b'/' | b'"' | b'\'' | b'`' | b';');
            if prev_ok && attrs[k] == b'o' && attrs[k + 1] == b'n' {
                let mut m = k + 2;
                while m < attrs.len() && attrs[m].is_ascii_alphabetic() {
                    m += 1;
                }
                let mut e = m;
                while e < attrs.len() && is_ws(attrs[e]) {
                    e += 1;
                }
                if m - k >= 5 && e < attrs.len() && attrs[e] == b'=' && !reported.2 {
                    out.push(Hit {
                        rule: Rule::XssEventHandler,
                        start: lt,
                        end: j + e + 12,
                    });
                    reported.2 = true;
                }
            }
            if prev_ok && !reported.3 {
                for a in ["srcdoc", "formaction"] {
                    if attrs[k..].starts_with(a.as_bytes()) {
                        let mut e = k + a.len();
                        while e < attrs.len() && is_ws(attrs[e]) {
                            e += 1;
                        }
                        if e < attrs.len() && attrs[e] == b'=' {
                            out.push(Hit {
                                rule: Rule::XssSrcdoc,
                                start: lt,
                                end: j + e + 12,
                            });
                            reported.3 = true;
                        }
                    }
                }
            }
            k += 1;
        }
    }
}

/// `" onmouseover="alert(1)` style: known handler + `=`, after a quote/whitespace, with code-looking value
/// or a preceding quote that closes an attribute.
fn attr_breakout(s: &str, out: &mut Vec<Hit>) {
    let b = s.as_bytes();
    let finder = memchr::memmem::Finder::new(b"on");
    for p in finder.find_iter(b) {
        if p == 0 {
            continue;
        }
        let prev = b[p - 1];
        if !(is_ws(prev) || prev == b'/' || prev == b'"' || prev == b'\'' || prev == b'`') {
            continue;
        }
        let mut m = p + 2;
        while m < b.len() && b[m].is_ascii_alphabetic() {
            m += 1;
        }
        let name = &s[p..m];
        if !HANDLERS.contains(&name) {
            continue;
        }
        let mut e = m;
        while e < b.len() && is_ws(b[e]) {
            e += 1;
        }
        if e >= b.len() || b[e] != b'=' {
            continue;
        }
        let before = &b[p.saturating_sub(40)..p];
        let quote_before = before.iter().any(|&c| c == b'"' || c == b'\'' || c == b'`');
        let val = &b[e + 1..(e + 60).min(b.len())];
        let code = val.iter().any(|&c| c == b'(' || c == b'`')
            || memchr::memmem::find(val, b"javascript").is_some();
        if quote_before || code {
            out.push(Hit {
                rule: Rule::XssAttrBreakout,
                start: p.saturating_sub(4),
                end: (e + 30).min(b.len()),
            });
            return;
        }
    }
}

/// Match `word` at `b[i..]` allowing whitespace/control characters between its letters
/// (browsers strip them from URL schemes). Returns the index after the match.
fn match_obfuscated(b: &[u8], mut i: usize, word: &[u8]) -> Option<usize> {
    for (n, &w) in word.iter().enumerate() {
        if n > 0 {
            while i < b.len() && (b[i] < 0x21 || b[i] == 0x7f) {
                i += 1;
            }
        }
        if i >= b.len() || b[i] != w {
            return None;
        }
        i += 1;
    }
    Some(i)
}

fn schemes(s: &str, out: &mut Vec<Hit>) {
    let b = s.as_bytes();
    for (first, word, data) in [
        (b'j', &b"javascript:"[..], false),
        (b'v', &b"vbscript:"[..], false),
        (b'l', &b"livescript:"[..], false),
        (b'd', &b"data:"[..], true),
    ] {
        let mut i = 0;
        while let Some(p) = memchr::memchr(first, &b[i..]) {
            let at = i + p;
            i = at + 1;
            let Some(end) = match_obfuscated(b, at, word) else {
                continue;
            };
            if data {
                let rest = &s[end..];
                let rest = rest.trim_start();
                let mime_end = rest.find([';', ',']).unwrap_or(rest.len());
                let mime: String = rest[..mime_end]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if matches!(
                    mime.as_str(),
                    "text/html"
                        | "text/javascript"
                        | "application/javascript"
                        | "application/x-javascript"
                        | "text/xml"
                        | "application/xhtml+xml"
                        | "text/vbscript"
                ) || mime == "image/svg+xml"
                    && (rest.contains("<script") || rest.contains("onload"))
                {
                    out.push(Hit {
                        rule: Rule::XssDataUri,
                        start: at,
                        end: end + mime_end,
                    });
                    return;
                }
                continue;
            }
            // What follows the scheme must look like code, not prose ("JavaScript: The Good Parts").
            let mut k = end;
            while k < b.len() && is_ws(b[k]) {
                k += 1;
            }
            let codey = if k >= b.len() {
                false
            } else if b[k].is_ascii_alphabetic() || b[k] == b'_' || b[k] == b'$' {
                let mut m = k;
                while m < b.len() && (b[m].is_ascii_alphanumeric() || b[m] == b'_' || b[m] == b'$')
                {
                    m += 1;
                }
                m < b.len() && matches!(b[m], b'(' | b'.' | b'[' | b'=' | b'`' | b';')
            } else {
                !b[k].is_ascii_digit() && !matches!(b[k], b',' | b'?')
            };
            if codey {
                out.push(Hit {
                    rule: Rule::XssJsUri,
                    start: at,
                    end: (k + 24).min(b.len()),
                });
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(s: &str) -> Vec<&'static str> {
        let x = Xss::new();
        let mut out = Vec::new();
        x.scan(&s.to_ascii_lowercase(), 1, &mut out);
        out.iter().map(|h| h.rule.id()).collect()
    }

    #[test]
    fn attacks() {
        for p in [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "<svg/onload=alert(1)>",
            "\" onmouseover=\"alert(1)",
            "<a href=\"java\tscript:alert(1)\">x</a>",
            "javascript:alert(document.domain)",
            "<iframe srcdoc=\"<script>alert(1)</script>\">",
            "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
            "<div style=\"width: expression(alert(1))\">",
            "<details open ontoggle=alert(1)>",
        ] {
            assert!(!ids(p).is_empty(), "missed {p}");
        }
    }

    #[test]
    fn benign() {
        for p in [
            "a < b and c > d",
            "I <3 this script",
            "JavaScript: The Good Parts",
            "<b>bold</b> and <i>italic</i>",
            "online=yes",
            "the conversion rate is 3:1",
            "data: 12, 13, 14",
            "<div class=\"note\">hello</div>",
        ] {
            assert!(ids(p).is_empty(), "FP on {p}: {:?}", ids(p));
        }
    }
}
