//! Optional IP geolocation (country + ASN) from MaxMind-format databases.
//! Works with the free DB-IP Lite files (CC BY 4.0) and with MaxMind GeoLite2.
//!
//! ```toml
//! [geoip]
//! country_db = "/var/lib/denali/geoip/dbip-country-lite.mmdb"
//! asn_db = "/var/lib/denali/geoip/dbip-asn-lite.mmdb"
//! ```

use maxminddb::{Reader, geoip2};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoConfig {
    pub country_db: Option<String>,
    pub asn_db: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeoInfo {
    /// ISO 3166-1 alpha-2, upper case.
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
}

#[derive(Default)]
pub struct Geo {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    pub source: String,
}

fn open(path: &Option<String>, what: &str) -> anyhow::Result<Option<Reader<Vec<u8>>>> {
    match path.as_deref().filter(|p| !p.is_empty()) {
        None => Ok(None),
        Some(p) => Reader::open_readfile(p)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("geoip.{what} {p}: {e}")),
    }
}

/// Addresses that never have a public location.
fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_documentation()
                || v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64) // CGNAT 100.64/10
        }
        IpAddr::V6(v) => {
            let s = v.segments()[0];
            !(v.is_loopback()
                || v.is_unspecified()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80)
        }
    }
}

impl Geo {
    pub fn open(cfg: &GeoConfig) -> anyhow::Result<Self> {
        let country = open(&cfg.country_db, "country_db")?;
        let asn = open(&cfg.asn_db, "asn_db")?;
        let source = [country.as_ref(), asn.as_ref()]
            .iter()
            .flatten()
            .map(|r| r.metadata().database_type.clone())
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Self {
            country,
            asn,
            source,
        })
    }

    pub fn enabled(&self) -> bool {
        self.country.is_some() || self.asn.is_some()
    }

    pub fn lookup(&self, ip: IpAddr) -> GeoInfo {
        let mut out = GeoInfo::default();
        if !self.enabled() || !is_public(&ip) {
            return out;
        }
        if let Some(r) = &self.country
            && let Ok(res) = r.lookup(ip)
            && let Ok(Some(c)) = res.decode::<geoip2::Country>()
        {
            out.country = c
                .country
                .iso_code
                .or(c.registered_country.iso_code)
                .map(|s| s.to_ascii_uppercase());
        }
        if let Some(r) = &self.asn
            && let Ok(res) = r.lookup(ip)
            && let Ok(Some(a)) = res.decode::<geoip2::Asn>()
        {
            out.asn = a.autonomous_system_number;
            out.as_org = a.autonomous_system_organization.map(str::to_string);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_and_private_are_empty() {
        let g = Geo::default();
        assert_eq!(g.lookup("8.8.8.8".parse().unwrap()), GeoInfo::default());
        assert!(!is_public(&"10.1.2.3".parse().unwrap()));
        assert!(!is_public(&"100.64.0.1".parse().unwrap()));
        assert!(!is_public(&"fd00::1".parse().unwrap()));
        assert!(is_public(&"8.8.8.8".parse().unwrap()));
        assert!(is_public(&"2001:4860::8888".parse().unwrap()));
    }

    #[test]
    fn bad_path_is_an_error() {
        let cfg = GeoConfig {
            country_db: Some("/nonexistent/x.mmdb".into()),
            asn_db: None,
        };
        assert!(Geo::open(&cfg).is_err());
    }
}
