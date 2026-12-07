//! Host header helpers.

/// Host without the port, brackets removed for IPv6 literals:
/// `example.com:8080` -> `example.com`, `[::1]:8080` -> `::1`, `[::1]` -> `::1`.
/// A bare IPv6 address without brackets (not valid in a Host header) is returned whole.
pub fn host_without_port(host: &str) -> &str {
    let h = host.trim();
    if let Some(rest) = h.strip_prefix('[') {
        return rest.split_once(']').map(|(ip, _)| ip).unwrap_or(rest);
    }
    match h.split_once(':') {
        // More than one colon: a bare IPv6 literal, not host:port.
        Some((_, port)) if port.contains(':') => h,
        Some((name, _)) => name,
        None => h,
    }
}

/// Lower-cased host without port, for routing and rule matching.
pub fn normalized_host(host: &str) -> String {
    host_without_port(host)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ports() {
        assert_eq!(host_without_port("example.com"), "example.com");
        assert_eq!(host_without_port("example.com:8080"), "example.com");
        assert_eq!(host_without_port("[::1]:8080"), "::1");
        assert_eq!(host_without_port("[::1]"), "::1");
        assert_eq!(host_without_port("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_without_port("2001:db8::1"), "2001:db8::1");
        assert_eq!(host_without_port("10.0.0.1:80"), "10.0.0.1");
        assert_eq!(normalized_host("WWW.Example.COM.:443"), "www.example.com");
    }
}
