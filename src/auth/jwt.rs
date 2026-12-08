//! Compact JWS (JWT) signature verification with `ring`, for OIDC ID tokens.
//!
//! Only asymmetric algorithms on an allow-list (RS256, ES256, EdDSA/Ed25519). `none`, all HMAC
//! algorithms and anything else are refused before a key is even looked at, so the classic
//! "alg: none" and "HS256 with the public key as the secret" confusions cannot happen.
//! The key type of the JWK must match the algorithm, a JWK `alg` must equal the header's, and
//! `use` / `key_ops` must allow verification. RSA keys under 2048 bits are refused by `ring`.

use super::config::JwsAlg;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature;
use serde::Deserialize;
use serde_json::{Map, Value};

pub const MAX_TOKEN_LEN: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    #[serde(default)]
    pub key_ops: Option<Vec<String>>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Value>,
}

impl JwkSet {
    /// Parse the set, skipping entries we cannot use (other key types, encryption keys).
    pub fn usable(&self) -> Vec<Jwk> {
        self.keys
            .iter()
            .filter_map(|v| serde_json::from_value::<Jwk>(v.clone()).ok())
            .filter(|k| k.use_.as_deref().is_none_or(|u| u == "sig"))
            .collect()
    }
}

impl Jwk {
    /// Whether this key can verify `alg`.
    pub fn fits(&self, alg: JwsAlg) -> bool {
        let kty_ok = match alg {
            JwsAlg::RS256 => self.kty == "RSA",
            JwsAlg::ES256 => self.kty == "EC" && self.crv.as_deref() == Some("P-256"),
            JwsAlg::EdDSA => self.kty == "OKP" && self.crv.as_deref() == Some("Ed25519"),
        };
        let alg_ok = self
            .alg
            .as_deref()
            .is_none_or(|a| JwsAlg::parse(a) == Some(alg));
        let use_ok = self.use_.as_deref().is_none_or(|u| u == "sig");
        let ops_ok = self
            .key_ops
            .as_ref()
            .is_none_or(|ops| ops.iter().any(|o| o == "verify"));
        kty_ok && alg_ok && use_ok && ops_ok
    }

    fn verify(&self, alg: JwsAlg, msg: &[u8], sig: &[u8]) -> bool {
        let b = |s: &Option<String>| s.as_deref().and_then(|v| URL_SAFE_NO_PAD.decode(v).ok());
        match alg {
            JwsAlg::RS256 => {
                let (Some(n), Some(e)) = (b(&self.n), b(&self.e)) else {
                    return false;
                };
                signature::RsaPublicKeyComponents { n: &n, e: &e }
                    .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                    .is_ok()
            }
            JwsAlg::ES256 => {
                let (Some(x), Some(y)) = (b(&self.x), b(&self.y)) else {
                    return false;
                };
                if x.len() != 32 || y.len() != 32 {
                    return false;
                }
                let mut point = Vec::with_capacity(65);
                point.push(0x04);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &point)
                    .verify(msg, sig)
                    .is_ok()
            }
            JwsAlg::EdDSA => {
                let Some(x) = b(&self.x) else { return false };
                if x.len() != 32 {
                    return false;
                }
                signature::UnparsedPublicKey::new(&signature::ED25519, &x)
                    .verify(msg, sig)
                    .is_ok()
            }
        }
    }
}

/// Parsed but not yet verified token.
pub struct Unverified<'a> {
    pub alg: JwsAlg,
    pub kid: Option<String>,
    signing_input: &'a str,
    sig: Vec<u8>,
    payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum JwtError {
    Malformed(&'static str),
    /// Header `alg` not on the allow-list (includes `none` and HS*).
    AlgNotAllowed,
    /// No key in the JWKS with this `kid` / type.
    NoKey,
    BadSignature,
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JwtError::Malformed(w) => write!(f, "malformed token: {w}"),
            JwtError::AlgNotAllowed => f.write_str("signature algorithm not allowed"),
            JwtError::NoKey => f.write_str("no matching signing key"),
            JwtError::BadSignature => f.write_str("bad signature"),
        }
    }
}

/// Split and decode a compact JWS; check the header against the allow-list.
pub fn parse<'a>(token: &'a str, allowed: &[JwsAlg]) -> Result<Unverified<'a>, JwtError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(JwtError::Malformed("too long"));
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Malformed(
            "not a compact JWS (encrypted tokens are not supported)",
        ));
    };
    let dec = |x: &str| {
        URL_SAFE_NO_PAD
            .decode(x)
            .map_err(|_| JwtError::Malformed("base64url"))
    };
    let header: Map<String, Value> =
        serde_json::from_slice(&dec(h)?).map_err(|_| JwtError::Malformed("header JSON"))?;
    let alg = header
        .get("alg")
        .and_then(|a| a.as_str())
        .and_then(JwsAlg::parse)
        .filter(|a| allowed.contains(a))
        .ok_or(JwtError::AlgNotAllowed)?;
    if header.contains_key("crit") {
        return Err(JwtError::Malformed("unsupported critical header"));
    }
    // Keys must come from the IdP's JWKS, never from the token itself.
    for k in ["jwk", "jku", "x5u", "x5c"] {
        if header.contains_key(k) {
            return Err(JwtError::Malformed(
                "embedded or remote key reference in header",
            ));
        }
    }
    let kid = header.get("kid").and_then(|k| k.as_str()).map(String::from);
    Ok(Unverified {
        alg,
        kid,
        signing_input: &token[..h.len() + 1 + p.len()],
        sig: dec(s)?,
        payload: dec(p)?,
    })
}

impl Unverified<'_> {
    /// Keys from `keys` that this token may be verified with.
    pub fn candidates<'k>(&self, keys: &'k [Jwk]) -> Vec<&'k Jwk> {
        keys.iter()
            .filter(|k| k.fits(self.alg))
            .filter(|k| match &self.kid {
                Some(kid) => k.kid.as_deref() == Some(kid.as_str()),
                None => true,
            })
            .collect()
    }

    /// Verify against `keys`; on success return the claims object.
    pub fn verify(self, keys: &[Jwk]) -> Result<Map<String, Value>, JwtError> {
        let cands = self.candidates(keys);
        if cands.is_empty() {
            return Err(JwtError::NoKey);
        }
        let msg = self.signing_input.as_bytes();
        if !cands.iter().any(|k| k.verify(self.alg, msg, &self.sig)) {
            return Err(JwtError::BadSignature);
        }
        serde_json::from_slice(&self.payload).map_err(|_| JwtError::Malformed("claims JSON"))
    }
}

#[cfg(test)]
pub(crate) mod testkeys {
    //! In-test signing keys (generated per run) and a JWT signer.
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
    use serde_json::json;

    pub enum Signer {
        Rsa(RsaKeyPair),
        Ec(EcdsaKeyPair),
        Ed(Ed25519KeyPair),
    }

    pub struct TestKey {
        pub kid: String,
        pub alg: &'static str,
        pub signer: Signer,
        pub jwk: Value,
    }

    fn b64(b: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(b)
    }

    impl TestKey {
        pub fn ed25519(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pk8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let kp = Ed25519KeyPair::from_pkcs8(pk8.as_ref()).unwrap();
            let jwk = json!({"kty":"OKP","crv":"Ed25519","kid":kid,"use":"sig","alg":"EdDSA",
                "x": b64(kp.public_key().as_ref())});
            Self {
                kid: kid.into(),
                alg: "EdDSA",
                signer: Signer::Ed(kp),
                jwk,
            }
        }

        pub fn es256(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
            let pk8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            let kp = EcdsaKeyPair::from_pkcs8(alg, pk8.as_ref(), &rng).unwrap();
            let p = kp.public_key().as_ref();
            let jwk = json!({"kty":"EC","crv":"P-256","kid":kid,"use":"sig",
                "x": b64(&p[1..33]), "y": b64(&p[33..65])});
            Self {
                kid: kid.into(),
                alg: "ES256",
                signer: Signer::Ec(kp),
                jwk,
            }
        }

        /// RSA at the crate's default size (2048 bits or more), generated with the pure-Rust
        /// `rsa` crate (ring cannot generate RSA).
        pub fn rs256(kid: &str) -> Self {
            use rsa::Generate;
            use rsa::pkcs8::EncodePrivateKey;
            use rsa::traits::PublicKeyParts;
            let k = rsa::PrivateKey::generate();
            let der = k.to_pkcs8_der().unwrap();
            let kp = RsaKeyPair::from_pkcs8(der.as_bytes()).unwrap();
            let jwk = json!({"kty":"RSA","kid":kid,"use":"sig","alg":"RS256",
                "n": b64(&k.n().to_be_bytes_trimmed_vartime()),
                "e": b64(&k.e().to_be_bytes_trimmed_vartime())});
            Self {
                kid: kid.into(),
                alg: "RS256",
                signer: Signer::Rsa(kp),
                jwk,
            }
        }

        pub fn sign_with_header(&self, header: &Value, claims: &Value) -> String {
            let input = format!(
                "{}.{}",
                b64(&serde_json::to_vec(header).unwrap()),
                b64(&serde_json::to_vec(claims).unwrap())
            );
            let rng = SystemRandom::new();
            let sig = match &self.signer {
                Signer::Rsa(k) => {
                    let mut s = vec![0u8; k.public().modulus_len()];
                    k.sign(&signature::RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut s)
                        .unwrap();
                    s
                }
                Signer::Ec(k) => k.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec(),
                Signer::Ed(k) => k.sign(input.as_bytes()).as_ref().to_vec(),
            };
            format!("{input}.{}", b64(&sig))
        }

        pub fn sign(&self, claims: &Value) -> String {
            self.sign_with_header(
                &json!({"alg": self.alg, "kid": self.kid, "typ": "JWT"}),
                claims,
            )
        }

        pub fn jwk(&self) -> Jwk {
            serde_json::from_value(self.jwk.clone()).unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkeys::TestKey;
    use super::*;
    use serde_json::json;

    const ALL: &[JwsAlg] = &[JwsAlg::RS256, JwsAlg::ES256, JwsAlg::EdDSA];

    #[test]
    fn verifies_each_alg_and_rejects_tampering() {
        for k in [
            TestKey::ed25519("e"),
            TestKey::es256("p"),
            TestKey::rs256("r"),
        ] {
            let t = k.sign(&json!({"sub": "alice"}));
            let claims = parse(&t, ALL).unwrap().verify(&[k.jwk()]).unwrap();
            assert_eq!(claims["sub"], "alice", "{}", k.alg);
            // Flip a payload character: signature must fail.
            let mut parts: Vec<String> = t.split('.').map(String::from).collect();
            parts[1] = URL_SAFE_NO_PAD.encode(br#"{"sub":"mallory"}"#);
            let forged = parts.join(".");
            assert_eq!(
                parse(&forged, ALL).unwrap().verify(&[k.jwk()]).err(),
                Some(JwtError::BadSignature),
                "{}",
                k.alg
            );
            // Not on the allow-list for this provider.
            let only_other: Vec<JwsAlg> = ALL
                .iter()
                .copied()
                .filter(|a| Some(*a) != JwsAlg::parse(k.alg))
                .collect();
            assert_eq!(parse(&t, &only_other).err(), Some(JwtError::AlgNotAllowed));
        }
    }

    #[test]
    fn rejects_none_hmac_and_embedded_keys() {
        let k = TestKey::ed25519("e");
        let claims = json!({"sub": "alice"});
        let b = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let none = format!("{}.{}.", b(&json!({"alg":"none"})), b(&claims));
        assert_eq!(parse(&none, ALL).err(), Some(JwtError::AlgNotAllowed));
        let hs = format!(
            "{}.{}.AAAA",
            b(&json!({"alg":"HS256","kid":"e"})),
            b(&claims)
        );
        assert_eq!(parse(&hs, ALL).err(), Some(JwtError::AlgNotAllowed));
        let emb = k.sign_with_header(&json!({"alg":"EdDSA","jwk": k.jwk}), &claims);
        assert!(matches!(parse(&emb, ALL), Err(JwtError::Malformed(_))));
        let jku = k.sign_with_header(&json!({"alg":"EdDSA","jku":"https://evil/"}), &claims);
        assert!(matches!(parse(&jku, ALL), Err(JwtError::Malformed(_))));
        let crit = k.sign_with_header(&json!({"alg":"EdDSA","crit":["exp"]}), &claims);
        assert!(matches!(parse(&crit, ALL), Err(JwtError::Malformed(_))));
        assert!(matches!(parse("a.b", ALL), Err(JwtError::Malformed(_))));
        assert!(matches!(
            parse("a.b.c.d.e", ALL),
            Err(JwtError::Malformed(_))
        ));
        assert!(matches!(
            parse(&"a".repeat(MAX_TOKEN_LEN + 1), ALL),
            Err(JwtError::Malformed(_))
        ));
    }

    #[test]
    fn key_selection() {
        let a = TestKey::es256("a");
        let b = TestKey::es256("b");
        let t = a.sign(&json!({"sub": "x"}));
        // Wrong kid only: no key.
        assert_eq!(
            parse(&t, ALL).unwrap().verify(&[b.jwk()]).err(),
            Some(JwtError::NoKey)
        );
        // Same kid but someone else's key material: bad signature.
        let mut imposter = b.jwk();
        imposter.kid = Some("a".into());
        assert_eq!(
            parse(&t, ALL).unwrap().verify(&[imposter]).err(),
            Some(JwtError::BadSignature)
        );
        // Key type must match the algorithm, even with the right kid.
        let ed = TestKey::ed25519("a");
        assert_eq!(
            parse(&t, ALL).unwrap().verify(&[ed.jwk()]).err(),
            Some(JwtError::NoKey)
        );
        // A JWK pinned to another alg is not used.
        let mut pinned = a.jwk();
        pinned.alg = Some("RS256".into());
        assert_eq!(
            parse(&t, ALL).unwrap().verify(&[pinned]).err(),
            Some(JwtError::NoKey)
        );
        // An encryption key is not used.
        let mut enc = a.jwk();
        enc.use_ = Some("enc".into());
        assert_eq!(
            parse(&t, ALL).unwrap().verify(&[enc]).err(),
            Some(JwtError::NoKey)
        );
        // No kid in the token: every fitting key is tried.
        let nokid = a.sign_with_header(&json!({"alg":"ES256"}), &json!({"sub":"x"}));
        assert!(
            parse(&nokid, ALL)
                .unwrap()
                .verify(&[b.jwk(), a.jwk()])
                .is_ok()
        );
        // JWKS parsing skips junk entries.
        let set: JwkSet = serde_json::from_value(json!({"keys": [
            {"kty":"oct","k":"AAAA"}, {"nonsense": true}, a.jwk, {"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"}
        ]}))
        .unwrap();
        let usable = set.usable();
        assert!(usable.iter().any(|k| k.kid.as_deref() == Some("a")));
        assert!(usable.iter().all(|k| k.use_.as_deref() != Some("enc")));
    }
}
