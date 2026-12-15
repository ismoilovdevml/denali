//! Stateless proof-of-work challenge and the signed pass cookie.
//!
//! Challenge token (sent in the page): `<issued_s>.<difficulty>.<rand_hex>.<mac_hex>` where
//! mac = HMAC-SHA256(secret, "c1|" ip-key "|" ua-hash "|" issued "|" difficulty "|" rand).
//! The browser finds a decimal nonce such that SHA-256(token || nonce) starts with
//! `difficulty` zero bits and calls `/.denali/challenge/verify?c=<token>&n=<nonce>&r=<path>`.
//!
//! Pass cookie: `denali_pass=<expires_s>.<mac_hex>` with
//! mac = HMAC-SHA256(secret, "p1|" ip-key "|" ua-hash "|" expires)[..16].

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub type HmacSha256 = Hmac<Sha256>;

/// Browser signals the page sends with its solution (`e=`): driven by WebDriver
/// (`navigator.webdriver`) or a headless browser.
pub const ENV_AUTOMATION: u32 = 1 | 2;
/// Softer anomalies, only counted: no `navigator.languages`, or a Chrome UA without
/// `window.chrome`.
pub const ENV_ODD: u32 = 4 | 8;

pub const COOKIE_NAME: &str = "denali_pass";
pub const VERIFY_PATH: &str = "/.denali/challenge/verify";

/// Keyed signer; clone of a pre-keyed HMAC per use so the key schedule runs once.
#[derive(Clone)]
pub struct Signer {
    mac: HmacSha256,
}

impl Signer {
    pub fn new(secret: &[u8]) -> Self {
        Self {
            mac: <HmacSha256 as KeyInit>::new_from_slice(secret)
                .expect("HMAC accepts any key length"),
        }
    }

    fn sign(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut m = self.mac.clone();
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                m.update(b"|");
            }
            m.update(p);
        }
        let out = m.finalize().into_bytes();
        let mut r = [0u8; 32];
        r.copy_from_slice(&out[..32]);
        r
    }

    pub fn issue_token(
        &self,
        ipk: &str,
        uah: &str,
        issued_s: u64,
        difficulty: u8,
        rand: [u8; 8],
    ) -> String {
        let rh = hex::encode(rand);
        let mac = self.sign(&[
            b"c1",
            ipk.as_bytes(),
            uah.as_bytes(),
            issued_s.to_string().as_bytes(),
            difficulty.to_string().as_bytes(),
            rh.as_bytes(),
        ]);
        format!("{issued_s}.{difficulty}.{rh}.{}", hex::encode(mac))
    }

    /// Check MAC, age and proof of work. Returns the difficulty on success.
    pub fn verify_solution(
        &self,
        token: &str,
        nonce: &str,
        ipk: &str,
        uah: &str,
        now_s: u64,
        ttl_s: u64,
    ) -> Result<u8, &'static str> {
        if token.len() > 160
            || nonce.is_empty()
            || nonce.len() > 20
            || !nonce.bytes().all(|c| c.is_ascii_digit())
        {
            return Err("malformed");
        }
        let mut it = token.split('.');
        let (Some(iss), Some(dif), Some(rh), Some(mac), None) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            return Err("malformed");
        };
        let issued: u64 = iss.parse().map_err(|_| "malformed")?;
        let difficulty: u8 = dif.parse().map_err(|_| "malformed")?;
        let mac = hex::decode(mac).map_err(|_| "malformed")?;
        let want = self.sign(&[
            b"c1",
            ipk.as_bytes(),
            uah.as_bytes(),
            iss.as_bytes(),
            dif.as_bytes(),
            rh.as_bytes(),
        ]);
        if !ct_eq(&mac, &want) {
            return Err("bad signature");
        }
        if issued > now_s + 5 || now_s - issued.min(now_s) > ttl_s {
            return Err("expired");
        }
        if leading_zero_bits(&pow_hash(token, nonce)) < difficulty as u32 {
            return Err("insufficient work");
        }
        Ok(difficulty)
    }

    pub fn pass_cookie_value(&self, ipk: &str, uah: &str, expires_s: u64) -> String {
        let mac = self.sign(&[
            b"p1",
            ipk.as_bytes(),
            uah.as_bytes(),
            expires_s.to_string().as_bytes(),
        ]);
        format!("{expires_s}.{}", hex::encode(&mac[..16]))
    }

    pub fn pass_valid(&self, value: &str, ipk: &str, uah: &str, now_s: u64) -> bool {
        let Some((exp, mac)) = value.split_once('.') else {
            return false;
        };
        let Ok(expires) = exp.parse::<u64>() else {
            return false;
        };
        if expires < now_s || mac.len() != 32 {
            return false;
        }
        let Ok(mac) = hex::decode(mac) else {
            return false;
        };
        let want = self.sign(&[b"p1", ipk.as_bytes(), uah.as_bytes(), exp.as_bytes()]);
        ct_eq(&mac, &want[..16])
    }
}

/// Id of a challenge token for single-use tracking: the first 64 bits of its MAC.
pub fn token_id(token: &str) -> Option<u64> {
    let mac = token.rsplit('.').next()?;
    u64::from_str_radix(mac.get(..16)?, 16).ok()
}

/// Solved tokens already redeemed, kept until they could no longer verify anyway (bounded).
///
/// Two generations rotate every `ttl + 10 s`: an id stays at least one full window after its
/// last possible use. When the current generation is full the verifier fails closed ("busy")
/// instead of forgetting ids; each slot costs the client one solved proof of work.
pub struct UsedTokens {
    inner: parking_lot::Mutex<UsedInner>,
    cap: usize,
}

#[derive(Default)]
struct UsedInner {
    cur: std::collections::HashSet<u64>,
    prev: std::collections::HashSet<u64>,
    rotated_s: u64,
}

impl UsedTokens {
    pub fn new(cap: usize) -> Self {
        Self {
            inner: parking_lot::Mutex::new(UsedInner::default()),
            cap: cap.max(1),
        }
    }

    /// Ok on first use; Err("already used") on replay; Err("busy, try again") when full.
    pub fn claim(&self, id: u64, now_s: u64, ttl_s: u64) -> Result<(), &'static str> {
        let mut g = self.inner.lock();
        if now_s >= g.rotated_s.saturating_add(ttl_s + 10) {
            g.prev = std::mem::take(&mut g.cur);
            g.rotated_s = now_s;
        }
        if g.cur.contains(&id) || g.prev.contains(&id) {
            return Err("already used");
        }
        if g.cur.len() >= self.cap {
            return Err("busy, try again");
        }
        g.cur.insert(id);
        Ok(())
    }

    pub fn len(&self) -> usize {
        let g = self.inner.lock();
        g.cur.len() + g.prev.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn pow_hash(token: &str, nonce: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.update(nonce.as_bytes());
    h.finalize().into()
}

pub fn leading_zero_bits(h: &[u8]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// Short hash of the User-Agent so tokens and cookies are bound to the client software.
pub fn ua_hash(ua: &str) -> String {
    hex::encode(&Sha256::digest(ua.as_bytes())[..8])
}

/// The address prefix a token/cookie is bound to (e.g. "203.0.113.0/24").
pub fn ip_binding(ip: IpAddr, v4_prefix: u8, v6_prefix: u8) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let bits = v4_prefix.min(32) as u32;
            let mask: u32 = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            format!("{}/{bits}", std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_binding(IpAddr::V4(v4), v4_prefix, v6_prefix);
            }
            let bits = v6_prefix.min(128) as u32;
            let mask: u128 = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            format!("{}/{bits}", std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Find `name=value` in a Cookie header.
pub fn cookie_value<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    cookie_header.split(';').find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then_some(v.trim())
    })
}

fn html_attr(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

const STYLE: &str = "body{font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f6f7f9;color:#1d232b;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}main{max-width:32rem;padding:2rem;background:#fff;border-radius:12px;box-shadow:0 1px 4px rgba(0,0,0,.08)}h1{font-size:1.25rem;margin:0 0 .5rem}p{margin:.5rem 0}small{color:#5b6573}progress{width:100%}";

/// Proof-of-work solver page script. Starts one Web Worker per core (at most 8, from
/// [`WORKER_PATH`], a synchronous SHA-256 with a precomputed midstate); each searches a disjoint
/// nonce stride and posts progress. Without Worker support (or if a worker fails to load), it
/// falls back to WebCrypto per digest in secure contexts, then to a small pure-JS SHA-256.
const SCRIPT: &str = r#"(function(){
var el=document.getElementById('denali-c'),st=document.getElementById('denali-s'),bar=document.getElementById('denali-p');
var c=el.getAttribute('data-c'),d=+el.getAttribute('data-d'),r=el.getAttribute('data-r'),v=el.getAttribute('data-v'),wp=el.getAttribute('data-w');
var fin=false,fb=false,ws=[],cnt=[],exp=Math.pow(2,d),t0=Date.now();
function stop(){for(var i=0;i<ws.length;i++)ws[i].terminate();ws=[]}
function env(){var f=0,n=navigator,u=n.userAgent||'';try{if(n.webdriver)f|=1;if(/HeadlessChrome|PhantomJS/.test(u))f|=2;if(!n.languages||!n.languages.length)f|=4;if(/Chrome\//.test(u)&&!/Edg\/|OPR\/|SamsungBrowser|; wv\)/.test(u)&&!window.chrome)f|=8}catch(e){}return f}
function done(n){if(fin)return;fin=true;stop();if(bar)bar.value=100;st.textContent='Verified, continuing...';location.replace(v+'?c='+encodeURIComponent(c)+'&n='+n+'&e='+env()+'&r='+encodeURIComponent(r))}
function prog(h){var p=Math.min(99,Math.floor(100*(1-Math.exp(-h/exp))));if(bar)bar.value=p;st.textContent='Checking your browser... '+p+'%'}
function lz(b){var n=0;for(var i=0;i<b.length;i++){var x=b[i];if(x===0){n+=8;continue}while(!(x&128)){n++;x<<=1}return n}return n}
var K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];
function sha256(m){var l=m.length,nb=((l+9+63)>>6)<<6,p=new Uint8Array(nb);p.set(m);p[l]=128;var bl=l*8;p[nb-4]=bl>>>24;p[nb-3]=bl>>>16&255;p[nb-2]=bl>>>8&255;p[nb-1]=bl&255;
var h=[1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225],w=new Array(64);
for(var o=0;o<nb;o+=64){for(var i=0;i<16;i++)w[i]=(p[o+4*i]<<24|p[o+4*i+1]<<16|p[o+4*i+2]<<8|p[o+4*i+3])|0;
for(i=16;i<64;i++){var a=w[i-15],b=w[i-2];w[i]=(((a>>>7|a<<25)^(a>>>18|a<<14)^(a>>>3))+w[i-7]+((b>>>17|b<<15)^(b>>>19|b<<13)^(b>>>10))+w[i-16])|0}
var A=h[0],B=h[1],C=h[2],D=h[3],E=h[4],F=h[5],G=h[6],H=h[7];
for(i=0;i<64;i++){var t1=(H+((E>>>6|E<<26)^(E>>>11|E<<21)^(E>>>25|E<<7))+((E&F)^(~E&G))+K[i]+w[i])|0,t2=(((A>>>2|A<<30)^(A>>>13|A<<19)^(A>>>22|A<<10))+((A&B)^(A&C)^(B&C)))|0;H=G;G=F;F=E;E=(D+t1)|0;D=C;C=B;B=A;A=(t1+t2)|0}
h[0]=h[0]+A|0;h[1]=h[1]+B|0;h[2]=h[2]+C|0;h[3]=h[3]+D|0;h[4]=h[4]+E|0;h[5]=h[5]+F|0;h[6]=h[6]+G|0;h[7]=h[7]+H|0}
var out=new Uint8Array(32);for(i=0;i<8;i++){out[4*i]=h[i]>>>24;out[4*i+1]=h[i]>>>16&255;out[4*i+2]=h[i]>>>8&255;out[4*i+3]=h[i]&255}return out}
var enc=new TextEncoder(),base=0,B=256;
var sub=window.crypto&&window.crypto.subtle;
function stepWC(){var ps=[];for(var i=0;i<B;i++)ps.push(sub.digest('SHA-256',enc.encode(c+(base+i))));
Promise.all(ps).then(function(hs){for(var i=0;i<hs.length;i++){if(lz(new Uint8Array(hs[i]))>=d)return done(base+i)}base+=B;prog(base);stepWC()},function(){sub=null;stepJS()})}
function stepJS(){var end=base+2048;for(;base<end;base++){if(lz(sha256(enc.encode(c+base)))>=d)return done(base)}prog(base);setTimeout(stepJS,0)}
function fallback(){if(fb||fin)return;fb=true;stop();if(sub&&sub.digest)stepWC();else stepJS()}
function start(){var n=Math.min(Math.max(navigator.hardwareConcurrency|0,1),8);
try{for(var i=0;i<n;i++)(function(i){var w=new Worker(wp);
w.onmessage=function(e){var m=e.data;if(m.ok)return done(m.n);cnt[i]=m.h;var s=0;for(var j=0;j<n;j++)s+=cnt[j]||0;prog(s)};
w.onerror=function(ev){if(ev&&ev.preventDefault)ev.preventDefault();fallback()};
w.postMessage({c:c,d:d,s:i,k:n});ws.push(w)})(i)}catch(e){fallback()}}
if(typeof Worker==='function'&&wp)start();else fallback();
})();"#;

/// Worker script served at [`WORKER_PATH`] (see `data/pow-worker.js`).
pub const WORKER_JS: &str = include_str!("data/pow-worker.js");
pub const WORKER_PATH: &str = "/.denali/challenge/worker.js";
/// CSP for the worker script response itself: it needs nothing but to run.
pub const WORKER_CSP: &str = "default-src 'none'";

/// Page assets and the CSP that pins them by hash (no inline code runs except ours).
pub struct PageAssets {
    pub csp: String,
}

impl PageAssets {
    pub fn new() -> Self {
        use base64::Engine;
        let b64 = |s: &str| {
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(s.as_bytes()))
        };
        let csp = format!(
            "default-src 'none'; script-src 'sha256-{}'; worker-src 'self'; child-src 'self'; style-src 'sha256-{}'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            b64(SCRIPT),
            b64(STYLE)
        );
        Self { csp }
    }
}

impl Default for PageAssets {
    fn default() -> Self {
        Self::new()
    }
}

pub fn render_page(token: &str, difficulty: u8, redirect: &str) -> String {
    render_page_with(
        token,
        difficulty,
        redirect,
        &crate::branding::challenge_texts(None, crate::branding::Lang::En),
    )
}

/// The challenge page in a language and with a name (`[[branding]]`).
pub fn render_page_with(
    token: &str,
    difficulty: u8,
    redirect: &str,
    t: &crate::branding::ChallengeTexts,
) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>{}</title><style>{STYLE}</style></head><body><main id=\"denali-c\" data-c=\"{}\" data-d=\"{}\" data-r=\"{}\" data-v=\"{}\" data-w=\"{}\"><h1>{}</h1><p id=\"denali-s\">{}</p><progress id=\"denali-p\" max=\"100\" value=\"0\"></progress><noscript><p>{}</p></noscript><p><small>{}</small></p></main><script>{SCRIPT}</script></body></html>",
        t.lang,
        t.title,
        html_attr(token),
        difficulty,
        html_attr(redirect),
        VERIFY_PATH,
        WORKER_PATH,
        t.heading,
        t.body,
        t.noscript,
        t.protected_by
    )
}

pub fn render_failure(redirect: &str, why: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Verification failed</title><style>{STYLE}</style></head><body><main><h1>Verification failed</h1><p>{}</p><p><a href=\"{}\">Try again</a></p></main></body></html>",
        html_attr(why),
        html_attr(redirect)
    )
}

#[cfg(test)]
pub fn script_source() -> &'static str {
    SCRIPT
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solve(token: &str, difficulty: u8) -> String {
        (0u64..)
            .map(|n| n.to_string())
            .find(|n| leading_zero_bits(&pow_hash(token, n)) >= difficulty as u32)
            .unwrap()
    }

    #[test]
    fn token_round_trip_and_tamper() {
        let s = Signer::new(b"k");
        let ipk = "203.0.113.0/24";
        let uah = ua_hash("UA");
        let t = s.issue_token(ipk, &uah, 1000, 8, [1; 8]);
        let n = solve(&t, 8);
        assert_eq!(s.verify_solution(&t, &n, ipk, &uah, 1010, 300), Ok(8));
        // Wrong IP binding / UA / expired / future / bad nonce / tampered difficulty.
        assert_eq!(
            s.verify_solution(&t, &n, "198.51.100.0/24", &uah, 1010, 300),
            Err("bad signature")
        );
        assert_eq!(
            s.verify_solution(&t, &n, ipk, &ua_hash("other"), 1010, 300),
            Err("bad signature")
        );
        assert_eq!(
            s.verify_solution(&t, &n, ipk, &uah, 1301, 300),
            Err("expired")
        );
        assert_eq!(
            s.verify_solution(&t, &n, ipk, &uah, 900, 300),
            Err("expired")
        );
        let tampered = t.replacen(".8.", ".0.", 1);
        assert_eq!(
            s.verify_solution(&tampered, "0", ipk, &uah, 1010, 300),
            Err("bad signature")
        );
        assert_eq!(
            s.verify_solution(&t, "12a", ipk, &uah, 1010, 300),
            Err("malformed")
        );
        assert_eq!(
            s.verify_solution("x.y", "1", ipk, &uah, 1010, 300),
            Err("malformed")
        );
        // Another secret cannot verify.
        assert!(
            Signer::new(b"k2")
                .verify_solution(&t, &n, ipk, &uah, 1010, 300)
                .is_err()
        );
        // A nonce that does not meet the difficulty fails (find one deterministically).
        let bad = (0u64..)
            .map(|n| n.to_string())
            .find(|n| leading_zero_bits(&pow_hash(&t, n)) < 8)
            .unwrap();
        assert_eq!(
            s.verify_solution(&t, &bad, ipk, &uah, 1010, 300),
            Err("insufficient work")
        );
    }

    #[test]
    fn cookie_round_trip() {
        let s = Signer::new(b"k");
        let v = s.pass_cookie_value("203.0.113.0/24", "abcd", 5000);
        assert!(s.pass_valid(&v, "203.0.113.0/24", "abcd", 4999));
        assert!(!s.pass_valid(&v, "203.0.113.0/24", "abcd", 5001), "expired");
        assert!(!s.pass_valid(&v, "198.51.100.0/24", "abcd", 10), "other ip");
        assert!(!s.pass_valid(&v, "203.0.113.0/24", "ffff", 10), "other ua");
        let forged_exp = v.replacen("5000", "9999", 1);
        assert!(
            !s.pass_valid(&forged_exp, "203.0.113.0/24", "abcd", 10),
            "extended expiry"
        );
        assert!(!s.pass_valid("garbage", "203.0.113.0/24", "abcd", 10));
        assert!(!s.pass_valid("1.zz", "203.0.113.0/24", "abcd", 0));
    }

    #[test]
    fn used_tokens_are_single_use_and_bounded() {
        let s = Signer::new(b"k");
        let t = s.issue_token("ip", "ua", 1000, 8, [7; 8]);
        let id = token_id(&t).unwrap();
        let u = UsedTokens::new(2);
        assert_eq!(u.claim(id, 1000, 300), Ok(()));
        assert_eq!(u.claim(id, 1001, 300), Err("already used"));
        // Still remembered after one rotation (until the token can no longer verify).
        assert_eq!(u.claim(9, 1000 + 310, 300), Ok(()));
        assert_eq!(u.claim(id, 1000 + 311, 300), Err("already used"));
        assert_eq!(u.claim(10, 1000 + 311, 300), Ok(()));
        // Full: fail closed.
        assert_eq!(u.claim(11, 1000 + 312, 300), Err("busy, try again"));
        // Two windows later everything is forgotten.
        assert_eq!(u.claim(id, 1000 + 2 * 310 + 1, 300), Ok(()));
        assert!(token_id("x.y").is_none());
    }

    /// Native solver cost per difficulty (the same loop a scripted attacker would write).
    /// `cargo test --release --lib bench_pow_native -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_pow_native() {
        let s = Signer::new(b"bench");
        let n = 4_000_000u64;
        let t = std::time::Instant::now();
        let mut acc = 0u32;
        for i in 0..n {
            acc ^= leading_zero_bits(&pow_hash(
                "1800000000.18.0011223344556677.00",
                &i.to_string(),
            ));
        }
        std::hint::black_box(acc);
        let rate = n as f64 / t.elapsed().as_secs_f64();
        println!("native rust sha256 (1 core): {:.2} M hashes/s", rate / 1e6);
        for d in [16u8, 18, 20, 22] {
            let tokens = 16u64;
            let t = std::time::Instant::now();
            let mut tried = 0u64;
            for k in 0..tokens {
                let tok = s.issue_token("ip", "ua", 1_800_000_000 + k, d, k.to_le_bytes());
                tried += solve(&tok, d).parse::<u64>().unwrap() + 1;
            }
            let ms = t.elapsed().as_secs_f64() * 1000.0 / tokens as f64;
            println!(
                "difficulty {d}: expected {:.0} ms (2^{d}/rate), measured mean {ms:.0} ms over {tokens} tokens ({} hashes avg)",
                (1u64 << d) as f64 / rate * 1000.0,
                tried / tokens
            );
        }
    }

    #[test]
    fn helpers() {
        assert_eq!(leading_zero_bits(&[0, 0, 0x10]), 19);
        assert_eq!(leading_zero_bits(&[0x80]), 0);
        assert_eq!(leading_zero_bits(&[0; 4]), 32);
        assert_eq!(
            ip_binding("203.0.113.77".parse().unwrap(), 24, 64),
            "203.0.113.0/24"
        );
        assert_eq!(
            ip_binding("2001:db8::1:2:3:4".parse().unwrap(), 24, 48),
            "2001:db8::/48"
        );
        assert_eq!(
            cookie_value("a=1; denali_pass=x.y ;b=2", "denali_pass"),
            Some("x.y")
        );
        assert_eq!(cookie_value("a=1", "denali_pass"), None);
        let p = render_page("1.2.ab.cd", 16, "/a?x=\"><script>");
        assert!(p.contains("data-r=\"/a?x=&quot;&gt;&lt;script&gt;\""));
        assert!(!PageAssets::new().csp.contains("unsafe"));
    }
}
