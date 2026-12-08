//! Just enough X.509 (DER) to answer the operator questions `denali check` asks about a
//! certificate: who it is for (subject CN, DNS / IP SANs), when it expires, whether it is a CA.
//! Signatures are not verified here; rustls does that when the certificate is used.

use std::net::IpAddr;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertInfo {
    pub subject_cn: Option<String>,
    pub issuer_cn: Option<String>,
    /// DNS names and IP addresses from the subjectAltName extension.
    pub sans: Vec<String>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
}

impl CertInfo {
    /// "CN=a.example.com, SAN a.example.com, www.a.example.com".
    pub fn describe(&self) -> String {
        let mut s = match &self.subject_cn {
            Some(cn) => format!("CN={cn}"),
            None => "no CN".to_string(),
        };
        if !self.sans.is_empty() {
            let shown: Vec<&str> = self.sans.iter().take(4).map(|s| s.as_str()).collect();
            s.push_str(&format!(", SAN {}", shown.join(", ")));
            if self.sans.len() > 4 {
                s.push_str(&format!(" (+{} more)", self.sans.len() - 4));
            }
        }
        s
    }

    /// Whole days from `now` until expiry (negative once expired).
    pub fn days_left(&self, now: i64) -> i64 {
        (self.not_after - now).div_euclid(86_400)
    }

    /// Does the certificate cover `host` (SAN, else CN; `*.example.com` covers one label)?
    pub fn covers(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let names: Vec<String> = if self.sans.is_empty() {
            self.subject_cn.iter().cloned().collect()
        } else {
            self.sans.clone()
        };
        names
            .iter()
            .any(|n| name_matches(&n.to_ascii_lowercase(), &host))
    }
}

/// `pattern` is a certificate name; `host` a configured host (which may itself be `*.x`).
fn name_matches(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(h) = host.strip_prefix("*.") {
            return h == suffix;
        }
        if let Some((first, rest)) = host.split_once('.') {
            return !first.is_empty() && rest == suffix;
        }
    }
    false
}

/// One DER TLV: (tag, content, rest).
fn tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (l0 as usize, rest)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Cursor over consecutive TLVs.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (t, c, r) = tlv(self.0)?;
        self.0 = r;
        Some((t, c))
    }
}

const SEQ: u8 = 0x30;
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

pub fn parse(der: &[u8]) -> Option<CertInfo> {
    let (tag, cert, _) = tlv(der)?;
    if tag != SEQ {
        return None;
    }
    let (tag, tbs, _) = tlv(cert)?;
    if tag != SEQ {
        return None;
    }
    let mut der = Der(tbs);
    let mut next = || der.next();
    let mut t = next()?.0;
    if t == 0xa0 {
        t = next()?.0; // explicit version
    }
    if t != 0x02 {
        return None; // serial
    }
    let _sig_alg = next()?;
    let (_, issuer) = next()?;
    let (tv, validity) = next()?;
    if tv != SEQ {
        return None;
    }
    let (_, subject) = next()?;
    let _spki = next()?;
    let mut info = CertInfo {
        subject_cn: name_cn(subject),
        issuer_cn: name_cn(issuer),
        ..Default::default()
    };
    let (t1, nb, r) = tlv(validity)?;
    let (t2, na, _) = tlv(r)?;
    info.not_before = asn1_time(t1, nb)?;
    info.not_after = asn1_time(t2, na)?;
    while let Some((t, c)) = next() {
        if t == 0xa3 {
            parse_extensions(c, &mut info);
        }
    }
    Some(info)
}

fn name_cn(name: &[u8]) -> Option<String> {
    let mut rest = name;
    while let Some((_, set, r)) = tlv(rest) {
        rest = r;
        let mut s = set;
        while let Some((_, atv, r2)) = tlv(s) {
            s = r2;
            let (t, oid, val) = tlv(atv)?;
            if t == 0x06 && oid == OID_CN {
                let (_, v, _) = tlv(val)?;
                return Some(String::from_utf8_lossy(v).into_owned());
            }
        }
    }
    None
}

fn parse_extensions(explicit: &[u8], info: &mut CertInfo) {
    let Some((_, exts, _)) = tlv(explicit) else {
        return;
    };
    let mut rest = exts;
    while let Some((_, ext, r)) = tlv(rest) {
        rest = r;
        let Some((0x06, oid, mut after)) = tlv(ext) else {
            continue;
        };
        // Optional `critical BOOLEAN`, then the OCTET STRING value.
        if let Some((0x01, _, r)) = tlv(after) {
            after = r;
        }
        let Some((0x04, value, _)) = tlv(after) else {
            continue;
        };
        if oid == OID_SAN {
            if let Some((_, names, _)) = tlv(value) {
                let mut n = names;
                while let Some((t, v, r)) = tlv(n) {
                    n = r;
                    match t {
                        0x82 => info.sans.push(String::from_utf8_lossy(v).into_owned()),
                        0x87 => match v.len() {
                            4 => info
                                .sans
                                .push(IpAddr::from(<[u8; 4]>::try_from(v).unwrap()).to_string()),
                            16 => info
                                .sans
                                .push(IpAddr::from(<[u8; 16]>::try_from(v).unwrap()).to_string()),
                            _ => {}
                        },
                        _ => {}
                    }
                }
            }
        } else if oid == OID_BASIC_CONSTRAINTS
            && let Some((_, bc, _)) = tlv(value)
            && let Some((0x01, b, _)) = tlv(bc)
        {
            info.is_ca = b.first().is_some_and(|&x| x != 0);
        }
    }
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) to Unix seconds.
fn asn1_time(tag: u8, v: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(v).ok()?;
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let num = |i: usize| -> Option<i64> { rest.get(i..i + 2)?.parse().ok() };
    let (mo, d, h, mi, se) = (num(0)?, num(2)?, num(4)?, num(6)?, num(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Unix seconds to `YYYY-MM-DD` (UTC).
pub fn date(ts: i64) -> String {
    let z = ts.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Every certificate in a PEM bundle, parsed. Err = unreadable PEM.
/// One certificate of a bundle: DER bytes and what could be decoded.
pub type PemCert = (Vec<u8>, Option<CertInfo>);

pub fn pem_certs(pem: &[u8]) -> Result<Vec<PemCert>, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut out = Vec::new();
    for c in CertificateDer::pem_slice_iter(pem) {
        let c = c.map_err(|e| e.to_string())?;
        let info = parse(c.as_ref());
        out.push((c.as_ref().to_vec(), info));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_days_and_times() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(asn1_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(asn1_time(0x18, b"20380119031408Z"), Some(2_147_483_648));
        assert_eq!(asn1_time(0x17, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(asn1_time(0x17, b"bad"), None);
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(
            date(days_from_civil(2024, 2, 29) * 86_400 + 5),
            "2024-02-29"
        );
        assert_eq!(date(2_147_483_648), "2038-01-19");
    }

    #[test]
    fn wildcard_matching() {
        let c = CertInfo {
            sans: vec!["*.example.com".into(), "example.com".into()],
            ..Default::default()
        };
        assert!(c.covers("a.example.com"));
        assert!(c.covers("Example.com."));
        assert!(c.covers("*.example.com"));
        assert!(!c.covers("a.b.example.com"));
        assert!(!c.covers("example.org"));
    }

    #[test]
    fn parses_rcgen_certificate() {
        let mut p = rcgen::CertificateParams::new(vec!["a.test".into(), "b.test".into()]).unwrap();
        p.subject_alt_names
            .push(rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()));
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "a.test");
        p.not_before = rcgen::date_time_ymd(2026, 1, 2);
        p.not_after = rcgen::date_time_ymd(2027, 3, 4);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        let info = parse(cert.der()).expect("parsed");
        assert_eq!(info.subject_cn.as_deref(), Some("a.test"));
        assert_eq!(info.sans, vec!["a.test", "b.test", "127.0.0.1"]);
        assert_eq!(info.not_before, days_from_civil(2026, 1, 2) * 86_400);
        assert_eq!(info.not_after, days_from_civil(2027, 3, 4) * 86_400);
        assert!(!info.is_ca);
        assert!(info.covers("b.test"));
    }
}
