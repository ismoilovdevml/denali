//! Request body preparation before extraction: `Content-Encoding` decoding (gzip, deflate, br,
//! zstd, stacked) behind a zip-bomb guard, content sniffing for spoofed `Content-Type`s, and the path
//! normalizer used for `llm_paths` and exclusions.

use super::rules::Rule;
use crate::core::ReqView;
use std::borrow::Cow;
use std::io::Read;

/// The ratio cap only applies once the output is past this size: small bodies compress well.
const RATIO_FLOOR: usize = 64 * 1024;

/// Largest zstd window accepted. RFC 9659 caps the window of the `zstd` HTTP content coding at
/// 8 MiB; the decoder reserves the declared window up front, so a larger one is refused before
/// any memory is taken (a 6-byte header could otherwise ask for 128 MiB).
const ZSTD_MAX_WINDOW: u64 = 8 * 1024 * 1024;

/// Frames (data or skippable) accepted in one zstd body. Real encoders emit one, parallel ones a
/// few per MiB; thousands of empty frames would only burn CPU on decoder set-up.
const ZSTD_MAX_FRAMES: u32 = 256;

/// Error payload for [`ZSTD_MAX_FRAMES`]: corrupt even when the body was cut short.
#[derive(Debug)]
struct TooManyFrames;

impl std::fmt::Display for TooManyFrames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "more than {ZSTD_MAX_FRAMES} zstd frames")
    }
}

impl std::error::Error for TooManyFrames {}

pub struct Body<'a> {
    pub bytes: Cow<'a, [u8]>,
    /// The inspected bytes are a prefix of the real body (proxy inspect limit or decode cap).
    pub truncated: bool,
    /// Decoding problem worth a finding: (rule, evidence).
    pub issue: Option<(Rule, String)>,
}

/// Content codings in the order they were applied (`Content-Encoding: gzip, br` = gzip first).
fn codings(req: &ReqView) -> Vec<String> {
    let mut v = Vec::new();
    for h in req.headers.get_all("content-encoding") {
        let s = String::from_utf8_lossy(h.as_bytes()).to_ascii_lowercase();
        for c in s.split(',') {
            let c = c.trim();
            if !c.is_empty() && c != "identity" {
                v.push(c.to_string());
            }
        }
    }
    v
}

enum Fail {
    Unsupported,
    Corrupt,
    TooLarge,
}

/// zlib-wrapped (RFC 1950) or raw (RFC 1951) deflate: clients disagree on what "deflate" means.
fn is_zlib(b: &[u8]) -> bool {
    b.len() >= 2
        && b[0] & 0x0f == 8
        && b[0] >> 4 <= 7
        && (u16::from(b[0]) << 8 | u16::from(b[1])) % 31 == 0
}

/// zstd body as a `Read`: every frame in turn (RFC 8878 allows several, like multi-member gzip),
/// skippable frames skipped. The single-frame `StreamingDecoder` alone would stop after the first
/// frame and leave the rest of the body uninspected.
struct ZstdFrames<'a> {
    rest: &'a [u8],
    frames: u32,
    cur: Option<ruzstd::decoding::StreamingDecoder<&'a [u8], ruzstd::decoding::FrameDecoder>>,
}

impl Read for ZstdFrames<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
        loop {
            if let Some(d) = &mut self.cur {
                let n = d.read(buf)?;
                if n > 0 || buf.is_empty() {
                    return Ok(n);
                }
                // Frame done: carry on after the bytes it consumed.
                self.rest = self.cur.take().map(|d| d.into_inner()).unwrap_or_default();
            }
            if self.rest.is_empty() {
                return Ok(0);
            }
            self.frames += 1;
            if self.frames > ZSTD_MAX_FRAMES {
                return Err(std::io::Error::other(TooManyFrames));
            }
            match ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                self.rest,
                ZSTD_MAX_WINDOW,
            ) {
                Ok(d) => self.cur = Some(d),
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let skip = 8usize.saturating_add(length as usize);
                    if skip > self.rest.len() {
                        return Err(std::io::Error::other("truncated skippable zstd frame"));
                    }
                    self.rest = &self.rest[skip..];
                }
                Err(e) => return Err(std::io::Error::other(e)),
            }
        }
    }
}

/// Decode one layer, reading at most `limit + 1` bytes of output.
fn decode_one(
    coding: &str,
    input: &[u8],
    limit: usize,
    truncated: bool,
) -> Result<Vec<u8>, (Fail, Vec<u8>)> {
    let reader: Box<dyn Read + '_> = match coding {
        "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(input)),
        "deflate" if is_zlib(input) => Box::new(flate2::read::ZlibDecoder::new(input)),
        "deflate" => Box::new(flate2::read::DeflateDecoder::new(input)),
        "br" => Box::new(brotli_decompressor::Decompressor::new(input, 8192)),
        "zstd" => Box::new(ZstdFrames {
            rest: input,
            frames: 0,
            cur: None,
        }),
        _ => return Err((Fail::Unsupported, Vec::new())),
    };
    let mut out = Vec::with_capacity(input.len().saturating_mul(4).min(limit + 1));
    let res = reader.take(limit as u64 + 1).read_to_end(&mut out);
    if out.len() > limit {
        out.truncate(limit);
        return Err((Fail::TooLarge, out));
    }
    match res {
        Ok(_) => Ok(out),
        // A body cut at the inspect limit ends mid-stream: keep what decoded.
        Err(e) if truncated && !e.get_ref().is_some_and(|x| x.is::<TooManyFrames>()) => Ok(out),
        Err(_) => Err((Fail::Corrupt, out)),
    }
}

/// Decode one complete content coding (gzip, deflate, br, zstd), at most `limit` bytes of output.
/// None when the coding is unknown, the data is corrupt or the output is larger than `limit`.
pub fn decode_bytes(coding: &str, input: &[u8], limit: usize) -> Option<Vec<u8>> {
    decode_one(coding, input, limit, false).ok()
}

pub fn decode<'a>(req: &ReqView<'a>, max_out: usize, ratio: u32) -> Body<'a> {
    let raw = Body {
        bytes: Cow::Borrowed(req.body),
        truncated: req.body_truncated,
        issue: None,
    };
    if req.body.is_empty() {
        return raw;
    }
    let list = codings(req);
    if list.is_empty() {
        return raw;
    }
    let mut cur: Cow<'a, [u8]> = Cow::Borrowed(req.body);
    let mut truncated = req.body_truncated;
    for coding in list.iter().rev() {
        let limit = max_out.min(
            cur.len()
                .saturating_mul(ratio.max(1) as usize)
                .max(RATIO_FLOOR),
        );
        match decode_one(coding, &cur, limit, truncated) {
            Ok(v) => cur = Cow::Owned(v),
            Err((fail, partial)) => {
                let (rule, what) = match fail {
                    Fail::Unsupported => (
                        Rule::ProtoUndecodable,
                        format!("unsupported content-encoding: {coding}"),
                    ),
                    Fail::Corrupt => (Rule::ProtoUndecodable, format!("corrupt {coding} stream")),
                    Fail::TooLarge => (
                        Rule::ProtoDecodeCap,
                        format!(
                            "{coding} body inflates past {limit} bytes from {} (cap {max_out}, ratio {ratio})",
                            cur.len()
                        ),
                    ),
                };
                // Inspect what we have: the raw bytes for an unknown coding, else the decoded prefix.
                let bytes = if partial.is_empty() {
                    cur
                } else {
                    Cow::Owned(partial)
                };
                return Body {
                    bytes,
                    truncated: true,
                    issue: Some((rule, what)),
                };
            }
        }
        if cur.len() >= limit {
            truncated = true;
        }
    }
    Body {
        bytes: cur,
        truncated,
        issue: None,
    }
}

/// What the body really is, after looking at the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyType {
    Form,
    Multipart,
    Json,
    Xml,
    /// Binary upload: only file-content checks run.
    File,
    /// Free text: inspected as one value.
    Text,
}

/// Magic bytes of real binary formats: these stay on the file path whatever the declared type.
fn binary_magic(b: &[u8]) -> bool {
    const MAGIC: &[&[u8]] = &[
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"%PDF-",
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\x1f\x8b",
        b"BZh",
        b"\xfd7zXZ\0",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a\x07",
        b"\0asm",
        b"\x7fELF",
        b"OggS",
        b"fLaC",
        b"ID3",
        b"wOFF",
        b"wOF2",
        b"II*\0",
        b"MM\0*",
        b"8BPS",
        b"SQLite format 3\0",
        b"\xca\xfe\xba\xbe",
        b"\x28\xb5\x2f\xfd",
        b"\0\0\x01\0",
    ];
    if MAGIC.iter().any(|m| b.starts_with(m)) {
        return true;
    }
    // RIFF (WebP, WAV, AVI) and ISO BMFF (MP4, HEIC, AVIF: `....ftyp`).
    b.len() >= 12 && (b.starts_with(b"RIFF") || &b[4..8] == b"ftyp")
}

/// Text that a parser could take for JSON / XML / form data: valid UTF-8, no NUL, almost no
/// control characters in the first KiB.
fn looks_text(b: &[u8]) -> bool {
    let head = &b[..b.len().min(1024)];
    let s = match std::str::from_utf8(head) {
        Ok(s) => s,
        // A multi-byte character cut by the 1 KiB window is fine.
        Err(e) if e.error_len().is_none() && e.valid_up_to() + 4 > head.len() => {
            std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or("")
        }
        Err(_) => return false,
    };
    let ctrl = s
        .bytes()
        .filter(|&c| c < 0x20 && !matches!(c, b'\t' | b'\r' | b'\n'))
        .count();
    !s.contains('\0') && ctrl * 100 <= s.len()
}

fn looks_form(b: &[u8]) -> bool {
    let key = b
        .iter()
        .take(129)
        .take_while(|c| c.is_ascii_alphanumeric() || b"_-.[]%$".contains(c))
        .count();
    key > 0 && key <= 128 && b.get(key) == Some(&b'=') && looks_text(b)
}

fn first_byte(b: &[u8]) -> u8 {
    b.iter()
        .find(|c| !c.is_ascii_whitespace())
        .copied()
        .unwrap_or(0)
}

fn looks_xml(b: &[u8]) -> bool {
    let start = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(0);
    let t = &b[start..];
    (t.starts_with(b"<?xml")
        || t.starts_with(b"<!")
        || t.len() > 2 && t[0] == b'<' && (t[1].is_ascii_alphabetic() || t[1] == b'_'))
        && looks_text(t)
}

/// Effective body type: the declared `Content-Type` when it names a structured format, otherwise
/// sniffed from the bytes. Real binaries (by magic number) always stay binary.
pub fn body_type(ct_lower: &str, b: &[u8]) -> BodyType {
    if ct_lower.contains("x-www-form-urlencoded") {
        return BodyType::Form;
    }
    if ct_lower.contains("multipart/form-data") {
        return BodyType::Multipart;
    }
    // A real binary never starts with `name=`; an ASCII magic (`ID3`, `GIF89a`) in front of form
    // data is a spoof.
    if binary_magic(b) && !looks_form(b) {
        return BodyType::File;
    }
    if ct_lower.contains("json") {
        return BodyType::Json;
    }
    if ct_lower.contains("xml") {
        return BodyType::Xml;
    }
    let first = first_byte(b);
    if (first == b'{' || first == b'[') && looks_text(b) {
        return BodyType::Json;
    }
    if first == b'<' && looks_xml(b) {
        return BodyType::Xml;
    }
    if looks_form(b) {
        return BodyType::Form;
    }
    let binary = ct_lower.starts_with("image/")
        || ct_lower.starts_with("audio/")
        || ct_lower.starts_with("video/")
        || ct_lower.starts_with("font/")
        || ct_lower.contains("octet-stream")
        || ct_lower.contains("protobuf")
        || ct_lower.contains("grpc")
        || ct_lower.contains("zip")
        || ct_lower.contains("pdf");
    if binary || !looks_text(b) && !ct_lower.starts_with("text/") {
        BodyType::File
    } else {
        BodyType::Text
    }
}

fn hexval(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|v| v as u8)
}

/// Path as a router sees it: percent-decoded (twice at most), `\` as `/`, empty and `.` segments
/// dropped, `..` resolved. Always starts with `/`. Used for `llm_paths` and exclusions, never for
/// detection (raw paths keep their evidence).
pub fn normalize_path(raw: &str) -> String {
    let mut bytes = raw.as_bytes().to_vec();
    for _ in 0..2 {
        if !bytes.contains(&b'%') {
            break;
        }
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(h), Some(l)) = (hexval(bytes[i + 1]), hexval(bytes[i + 2]))
            {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        bytes = out;
    }
    let s = String::from_utf8_lossy(&bytes).replace('\\', "/");
    let mut segs: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            _ => segs.push(seg),
        }
    }
    let mut out = String::with_capacity(s.len() + 1);
    for seg in &segs {
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() || s.ends_with('/') && !segs.is_empty() {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        for (a, b) in [
            ("/api/chat", "/api/chat"),
            ("//api//chat", "/api/chat"),
            ("/api/./chat", "/api/chat"),
            ("/v1/../api/chat", "/api/chat"),
            ("/%61pi%2fchat", "/api/chat"),
            ("/api\\chat", "/api/chat"),
            ("/x/%252e%252e/api/chat", "/api/chat"),
            ("/../../etc", "/etc"),
            ("/", "/"),
            ("", "/"),
            ("/a/", "/a/"),
        ] {
            assert_eq!(normalize_path(a), b, "{a}");
        }
    }

    #[test]
    fn sniff() {
        assert_eq!(
            body_type("application/octet-stream", b"{\"a\":1}"),
            BodyType::Json
        );
        assert_eq!(body_type("image/png", b"a=1&b=2"), BodyType::Form);
        assert_eq!(body_type("", b"<?xml version='1.0'?><a/>"), BodyType::Xml);
        assert_eq!(
            body_type("image/png", b"\x89PNG\r\n\x1a\n{\"a\":1}"),
            BodyType::File
        );
        assert_eq!(body_type("application/json", b"%PDF-1.7 {"), BodyType::File);
        assert_eq!(body_type("text/plain", b"hello world"), BodyType::Text);
        assert_eq!(
            body_type("application/octet-stream", b"hello world"),
            BodyType::File
        );
        assert_eq!(
            body_type("application/octet-stream", b"\0\x01\x02{"),
            BodyType::File
        );
        assert_eq!(body_type("application/json", b"[1,2]"), BodyType::Json);
    }
}
