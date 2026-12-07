//! JA4 TLS client fingerprint from a raw ClientHello record.
//! STUB: owned by the bot workstream.

use crate::core::TlsInfo;

/// Parse a raw TLS record (starting with 0x16) that holds a ClientHello.
/// Returns None if the bytes are not a complete ClientHello.
pub fn parse_client_hello(_record: &[u8]) -> Option<TlsInfo> {
    None
}

/// Bytes needed to hold the full first TLS record, if the 5-byte header is present.
pub fn record_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    Some(5 + u16::from_be_bytes([buf[3], buf[4]]) as usize)
}
