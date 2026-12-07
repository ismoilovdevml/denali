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
    sink_call: Regex,
    split_tag: Regex,
}

impl Xss {
    pub fn new() -> Self {
        Xss {
            css: super::re(
                r":\s*expression\s*\(|-moz-binding\s*:|behavior\s*:\s*url\s*\(|@import\s*['\x22]?\s*javascript",
            ),
            js_ctx: super::re(
                r#"['"`]\s*(?:[-+*/;,|&^%]|\)\s*;?|\}\s*;?)\s*(?:alert|prompt|confirm|eval|print|fetch|settimeout|setinterval|function\s*\(|document\s*\.|window\s*[.\[]|top\s*\[|self\s*\[|this\s*\[|constructor|import\s*\(|location\s*=)"#,
            ),
            sink: super::re(
                r"\b(?:alert|prompt|confirm)\s*(?:\(|`)|document\s*\.\s*(?:cookie|domain|write)",
            ),
            // Only call shapes that do not occur in prose: a sink called with a probe-like argument,
            // .call/.apply, parenthesised or optional calls, tagged templates, bracket property access
            // on document/window, eval of decoded strings, and Function-constructor invocation.
            sink_call: super::re(concat!(
                r#"\b(?:alert|prompt|confirm)\s*(?:\?\.\s*)?\(\s*(?:document|window|self|top|parent|this|location|globalthis|frames|[0-9]+\s*\)|/[^/\n]{1,40}/\s*\)|`)"#,
                r#"|\b(?:alert|prompt|confirm|eval)\s*\.\s*(?:call|apply|bind)\s*\("#,
                r#"|\(\s*(?:alert|prompt|confirm|eval)\s*\)\s*\(|\b(?:alert|prompt|confirm)\s*\?\.\s*\("#,
                r#"|(?:^|[^`\w])(?:alert|prompt|confirm)`[^`\s]{0,40}`"#,
                r#"|\b(?:document|window|self|top|parent|frames|globalthis)\s*\[\s*['"`]"#,
                r#"|\b(?:eval|settimeout|setinterval|function|execscript)\s*\(\s*(?:atob|unescape|decodeuri(?:component)?|string\.fromcharcode|escape)\s*\("#,
                r#"|constructor\s*\(\s*['"`][^'"`]{1,200}['"`]\s*\)\s*\("#
            )),
            split_tag: super::re(r"<[a-z]{1,3}>"),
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
        if memchr::memchr2(b'(', b'`', b).is_some() || memchr::memchr(b'[', b).is_some() {
            if let Some(m) = self.sink_call.find(lower) {
                out.push(Hit {
                    rule: Rule::XssSinkCall,
                    start: m.start(),
                    end: m.end(),
                });
            } else if let Some((st, en)) = global_bracket_call(lower) {
                out.push(Hit {
                    rule: Rule::XssSinkCall,
                    start: st,
                    end: en,
                });
            }
        }
        // Tag-splitting obfuscation: `o<x>nfocus=alert<x>(1)`.
        if memchr::memchr(b'<', b).is_some() && self.split_tag.is_match(lower) {
            let stripped = self.split_tag.replace_all(lower, "");
            let mut extra = Vec::new();
            attr_breakout(&stripped, &mut extra);
            if let Some(m) = self.sink_call.find(&stripped) {
                extra.push(Hit {
                    rule: Rule::XssSinkCall,
                    start: m.start(),
                    end: m.end(),
                });
            }
            // Offsets refer to the stripped text; point the evidence at the value start instead.
            out.extend(extra.into_iter().map(|h| Hit {
                rule: h.rule,
                start: 0,
                end: lower.len().min(80),
            }));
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

/// `this['al'+'ert'](...)`, `self[/*x*/'alert'](...)`, `globalThis[/al/.source+/ert/.source](...)`,
/// JSFuck `window[(![]+[])[+!+[]]...](...)`: a computed member of a global object, built from
/// strings, concatenation or regex sources, that is immediately called.
fn global_bracket_call(s: &str) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    for name in [
        "this",
        "self",
        "window",
        "globalthis",
        "top",
        "parent",
        "frames",
        "document",
        "content",
    ] {
        for p in memchr::memmem::find_iter(b, name.as_bytes()) {
            if p > 0 && (b[p - 1].is_ascii_alphanumeric() || matches!(b[p - 1], b'_' | b'$' | b'.'))
            {
                continue;
            }
            let mut i = p + name.len();
            while i < b.len() && is_ws(b[i]) {
                i += 1;
            }
            if b.get(i) != Some(&b'[') {
                continue;
            }
            // Bracket-match the member expression (bounded), then require a call.
            let mut depth = 0i32;
            let mut j = i;
            let lim = b.len().min(i + 4096);
            let mut built = false;
            while j < lim {
                match b[j] {
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    b'\'' | b'"' | b'`' | b'+' | b'/' | b'!' => built = true,
                    _ => {}
                }
                j += 1;
            }
            if j >= lim || !built {
                continue;
            }
            let mut k = j + 1;
            while k < b.len() && is_ws(b[k]) {
                k += 1;
            }
            if b.get(k) == Some(&b'(') {
                return Some((p, k + 1));
            }
        }
    }
    None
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
        // `<script` must open a real tag: `>`, `/`, or attributes that reach a `>` or load a
        // source. "binary<script is incorrect" and a bare "1<script" search are prose.
        let script_tag = name == "script"
            && boundary
            && (j < b.len() && matches!(b[j], b'>' | b'/') || {
                // Attributes up to the closing `>`: names and values, no prose punctuation
                // ("<script  ability, but it > the ...").
                let rest = &b[j..b.len().min(j + 512)];
                let region: &[u8] = match rest.iter().position(|&c| c == b'>' || c == b'<') {
                    Some(e) if rest[e] == b'>' => &rest[..e],
                    _ => &[],
                };
                let closed = !region.is_empty() || rest.first() == Some(&b'>');
                closed && (region.contains(&b'=') || !region.contains(&b','))
                    || memchr::memmem::find(rest, b"src").is_some()
            });
        if script_tag && !reported.0 {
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
                ) || mime == "image/svg+xml" && {
                    let uri = &rest[..rest.find(char::is_whitespace).unwrap_or(rest.len())];
                    uri.contains("<script") || uri.contains("onload")
                } {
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
            // `javascript:void(0)`, `javascript:;` are the standard inert link targets.
            let code_end = b[k..]
                .iter()
                .position(|&c| matches!(c, b'"' | b'\'' | b'>' | b'<' | b'`'))
                .map_or(b.len(), |p| k + p);
            let code: String = s[k..code_end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let inert = matches!(
                code.trim_end_matches(';'),
                "" | "void(0)" | "void0" | "void(null)" | "void(0);void(0)" | "undefined" | "false"
            );
            let codey = if k >= b.len() || inert {
                false
            } else if k == end && b[k].is_ascii_alphabetic() {
                // "javascript:alert..." with nothing in between is code, prose puts a space there.
                true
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
            "this['\\x61\\x6c\\x65\\x72\\x74'](this['\\x64\\x6f\\x63\\x75\\x6d\\x65\\x6e\\x74']['\\x64\\x6f\\x6d\\x61\\x69\\x6e']);//",
            "self[/*foo*/'alert'/*bar*/](self[/*foo*/'document'/*bar*/]['domain']);//",
            "globalthis[/al/.source+/ert/.source](/xss/.source);//",
            "';this['ale'+'rt'](this['doc'+'ument']['dom'+'ain']);//",
            "window[(+{}+[])[+!![]]+(![]+[])[!+[]+!![]]]((+{}+[])[+!![]])",
            "<img src=x onerror=location=atob`amf2yxnjcmlwddphbgvydchkb2n1bwvudc5kb21haw4p`>",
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
            "binary<script is incorrect",
            "compiled languages <script  ability, but it > the capabilities of regular expressions",
            "1<script",
            "{\"href\":\"javascript:void(0);\"}",
            "<a href=\"javascript:;\">menu</a>",
            "window[name](args) and this[key]",
        ] {
            assert!(ids(p).is_empty(), "FP on {p}: {:?}", ids(p));
        }
    }
}
