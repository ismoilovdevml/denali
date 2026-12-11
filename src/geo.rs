//! Optional IP geolocation (country + ASN) from MaxMind-format databases.
//! Works with the free DB-IP Lite files (CC BY 4.0) and with MaxMind GeoLite2. When `country_db` is
//! a City database (`dbip-city-lite`, `GeoLite2-City`), events also carry an approximate location,
//! which places the threat-map points where the clients are instead of on country centres.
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
    /// Named networks (`[[geoip.network]]`): clients inside are shown under this name on the threat
    /// map instead of a /24 (or a country). Checked in order, before the private-range breakdown.
    #[serde(rename = "network")]
    pub networks: Vec<NamedNetwork>,
}

/// One `[[geoip.network]]`: a name for a set of address ranges ("office", "vpn", "servers").
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NamedNetwork {
    pub name: String,
    /// IPs or CIDRs, IPv4 or IPv6.
    pub cidrs: Vec<String>,
}

impl GeoConfig {
    /// Named networks need a unique, non-empty name (at most 64 characters) and valid CIDRs.
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::HashSet::new();
        for n in &self.networks {
            let name = n.name.trim();
            if name.is_empty() || name.len() > 64 {
                anyhow::bail!("geoip.network: name must be 1 to 64 characters");
            }
            if !seen.insert(name.to_ascii_lowercase()) {
                anyhow::bail!("geoip.network {name:?} is defined twice");
            }
            if n.cidrs.is_empty() {
                anyhow::bail!("geoip.network {name:?} has no cidrs");
            }
            crate::rules::parse_nets(&n.cidrs)
                .map_err(|e| anyhow::anyhow!("geoip.network {name:?}: {e}"))?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GeoInfo {
    /// ISO 3166-1 alpha-2, upper case.
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    /// Approximate location (City databases only).
    pub loc: Option<crate::core::GeoLoc>,
    /// Threat feeds listing the IP (`[[intel.feed]]` names).
    pub intel: Vec<std::sync::Arc<str>>,
}

/// The parts of a City record read on every request (no subdivisions, no names).
#[derive(Deserialize, Default)]
struct CityLite<'a> {
    #[serde(borrow, default)]
    country: IsoOnly<'a>,
    #[serde(borrow, default)]
    registered_country: IsoOnly<'a>,
    #[serde(default)]
    location: LocLite,
}
#[derive(Deserialize, Default)]
struct IsoOnly<'a> {
    #[serde(borrow, default)]
    iso_code: Option<&'a str>,
}
#[derive(Deserialize, Default)]
struct LocLite {
    #[serde(default)]
    latitude: Option<f64>,
    #[serde(default)]
    longitude: Option<f64>,
}
#[derive(Deserialize, Default)]
struct CityName<'a> {
    #[serde(borrow, default)]
    city: CityNames<'a>,
}
#[derive(Deserialize, Default)]
struct CityNames<'a> {
    #[serde(borrow, default)]
    names: EnName<'a>,
}
#[derive(Deserialize, Default)]
struct EnName<'a> {
    #[serde(borrow, default)]
    en: Option<&'a str>,
}

#[derive(Default)]
pub struct Geo {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    /// `country` is a City database: decode the location as well.
    city: bool,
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
pub fn is_public(ip: &IpAddr) -> bool {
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
        let city = country.as_ref().is_some_and(|r| {
            r.metadata()
                .database_type
                .to_ascii_lowercase()
                .contains("city")
        });
        Ok(Self {
            country,
            asn,
            city,
            source,
        })
    }

    /// English city name of `ip` (City databases only): filled into the events that are kept, not
    /// looked up for every request.
    pub fn city_name(&self, ip: IpAddr) -> Option<String> {
        if !self.city || !is_public(&ip) {
            return None;
        }
        let r = self.country.as_ref()?;
        let c = r.lookup(ip).ok()?.decode::<CityName>().ok()??;
        c.city.names.en.map(|n| n.chars().take(64).collect())
    }

    pub fn enabled(&self) -> bool {
        self.country.is_some() || self.asn.is_some()
    }

    pub fn lookup(&self, ip: IpAddr) -> GeoInfo {
        let mut out = GeoInfo::default();
        if !self.enabled() || !is_public(&ip) {
            return out;
        }
        if self.city
            && let Some(r) = &self.country
            && let Ok(res) = r.lookup(ip)
            && let Ok(Some(c)) = res.decode::<CityLite>()
        {
            // Only the code and the position on every request; the city name is looked up for
            // the events that are kept (`city_name`).
            out.country = c
                .country
                .iso_code
                .or(c.registered_country.iso_code)
                .map(|s| s.to_ascii_uppercase());
            if let (Some(lat), Some(lon)) = (c.location.latitude, c.location.longitude)
                && lat.is_finite()
                && lon.is_finite()
                && (-90.0..=90.0).contains(&lat)
                && (-180.0..=180.0).contains(&lon)
            {
                out.loc = Some(crate::core::GeoLoc {
                    lat: lat as f32,
                    lon: lon as f32,
                    city: None,
                });
            }
        } else if let Some(r) = &self.country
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
    fn named_networks_parse_and_validate() {
        let cfg: crate::config::Config = toml::from_str(
            r#"
            [server]
            upstream = "http://127.0.0.1:8080"
            [[geoip.network]]
            name = "office"
            cidrs = ["192.168.10.0/24", "2001:db8:10::/48"]
            [[geoip.network]]
            name = "servers"
            cidrs = ["10.20.0.0/16", "10.30.1.5"]
            "#,
        )
        .unwrap();
        assert_eq!(cfg.geoip.networks.len(), 2);
        assert_eq!(cfg.geoip.networks[1].cidrs[1], "10.30.1.5");
        cfg.geoip.validate().unwrap();
        let bad = |nets: Vec<NamedNetwork>| {
            GeoConfig {
                networks: nets,
                ..Default::default()
            }
            .validate()
            .unwrap_err()
            .to_string()
        };
        let n = |name: &str, cidrs: &[&str]| NamedNetwork {
            name: name.into(),
            cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
        };
        assert!(bad(vec![n("x", &["10.0.0.0/33"])]).contains("bad IP/CIDR"));
        assert!(bad(vec![n("", &["10.0.0.0/8"])]).contains("name"));
        assert!(bad(vec![n("x", &[])]).contains("no cidrs"));
        assert!(bad(vec![n("A", &["10.0.0.0/8"]), n("a", &["10.1.0.0/16"])]).contains("twice"));
    }

    #[test]
    fn bad_path_is_an_error() {
        let cfg = GeoConfig {
            country_db: Some("/nonexistent/x.mmdb".into()),
            ..Default::default()
        };
        assert!(Geo::open(&cfg).is_err());
    }
}
