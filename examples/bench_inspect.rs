//! Time `Engine::inspect` on one request body, without the CPU budget, for profiling:
//! `cargo run --release --example bench_inspect -- <content-type> <body-file> [iterations]`
//! Prints the median / min time per inspection and the findings of the last run.
use denali::config::Config;
use denali::core::ReqView;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let ct = args.next().unwrap_or_else(|| "application/json".into());
    let file = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("body file required"))?;
    let iters: usize = args.next().map_or(Ok(20), |s| s.parse())?;
    let body = std::fs::read(&file)?;
    let mut cfg = Config::default();
    cfg.detect.cpu_budget_ms = 0.0;
    let engine = denali::detect::Engine::new(&cfg.detect);
    let uri: http::Uri = "/api/upload".parse()?;
    let mut hm = http::HeaderMap::new();
    hm.insert(http::header::CONTENT_TYPE, ct.parse()?);
    hm.insert(http::header::HOST, "bench.local".parse()?);
    hm.insert(http::header::USER_AGENT, "Mozilla/5.0 bench".parse()?);
    let view = ReqView {
        client_ip: "127.0.0.1".parse()?,
        method: &http::Method::POST,
        uri: &uri,
        path: uri.path(),
        query: "",
        headers: &hm,
        body: &body,
        body_truncated: false,
        tls: None,
    };
    let mut times = Vec::with_capacity(iters);
    let mut findings = Vec::new();
    for _ in 0..iters.max(1) {
        let t = Instant::now();
        findings = engine.inspect(&view);
        times.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "{file}: {} bytes, median {:.2} ms, min {:.2} ms, {:.1} MB/s",
        body.len(),
        times[times.len() / 2],
        times[0],
        body.len() as f64 / 1e3 / times[times.len() / 2]
    );
    for f in &findings {
        println!(
            "  {} score={} {:?} {}",
            f.rule_id,
            f.score,
            f.location,
            f.evidence.chars().take(80).collect::<String>()
        );
    }
    Ok(())
}
