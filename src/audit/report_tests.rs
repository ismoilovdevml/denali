//! Report rendering: bounded event table, XLSX formula protection, PDF structure.

use super::report::*;
use super::*;
use crate::core::{Category, Finding, Location};
use std::io::Read;

fn ev(i: u64, action: Action, score: u32) -> Event {
    Event {
        id: format!("r{i:05}"),
        ts_ms: 1_796_634_681_000 + i,
        client_ip: "203.0.113.5".parse().unwrap(),
        method: "GET".into(),
        host: "shop.example".into(),
        path: "=HYPERLINK(\"http://evil\")".into(),
        query: "q=-2+3".into(),
        user_agent: "@curl".into(),
        ja4: None,
        action,
        monitored: false,
        status: 403,
        score,
        findings: vec![Finding {
            rule_id: "xss-1".into(),
            category: Category::Xss,
            score,
            location: Location::Query("q".into()),
            evidence: "<script>".into(),
            message: "script tag".into(),
        }],
        waf_us: 10,
        upstream_ms: None,
        bytes_in: 0,
        country: Some("DE".into()),
        asn: None,
        as_org: None,
        loc: None,
        service: None,
        forensics: None,
    }
}

fn sample(n_events: u64) -> Report {
    let mut top = TopEvents::new(50);
    for i in 0..n_events {
        top.offer(&ev(
            i,
            if i % 5 == 0 {
                Action::Block
            } else {
                Action::Log
            },
            (i % 17) as u32,
        ));
    }
    let scanned = top.scanned;
    Report {
        title: "Denali security report".into(),
        instance: "edge-1 – Zürich".into(),
        period: "24h".into(),
        period_label: "Last 24 hours".into(),
        from_ms: 1_796_548_281_000,
        to_ms: 1_796_634_681_000,
        generated_ms: 1_796_634_681_000,
        version: "0.1.1".into(),
        kpis: vec![
            (
                "Requests inspected".into(),
                "12,345".into(),
                "Last 24 hours".into(),
            ),
            (
                "Threats blocked".into(),
                "321".into(),
                "2.60% of requests".into(),
            ),
        ],
        attacks: vec![("sqli".into(), 10), ("=cmd|' /C calc'!A0".into(), 3)],
        countries: vec![("DE".into(), 7)],
        bots: vec![("GPTBot".into(), 4)],
        services: vec![("backend".into(), 6)],
        ips: vec![("203.0.113.5".into(), 9)],
        events: top.into_rows(),
        events_source: "events in memory".into(),
        events_scanned: scanned,
        notes: vec!["A note (with parentheses) and a backslash \\ in it.".into()],
    }
}

#[test]
fn top_events_is_bounded_and_ordered() {
    let r = sample(10_000);
    assert_eq!(r.events.len(), 50);
    assert_eq!(r.events_scanned, 10_000);
    // Blocks first, highest score first, newest first among equals.
    assert!(r.events.iter().all(|e| e.action == "block"));
    assert_eq!(r.events[0].score, 16);
    let keys: Vec<(u32, u64)> = r.events.iter().map(|e| (e.score, e.ts_ms)).collect();
    let mut sorted = keys.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(keys, sorted);
    // Allowed (not monitored) events never enter the table.
    let mut t = TopEvents::new(5);
    t.offer(&ev(1, Action::Allow, 0));
    assert!(t.into_rows().is_empty());
}

fn unzip(data: &[u8]) -> std::collections::BTreeMap<String, String> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(data)).unwrap();
    let mut out = std::collections::BTreeMap::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let mut s = String::new();
        if f.read_to_string(&mut s).is_ok() {
            out.insert(f.name().unwrap().to_string(), s);
        }
    }
    out
}

#[test]
fn xlsx_has_every_sheet_and_no_live_formulas() {
    let data = xlsx::render(&sample(300)).unwrap();
    assert_eq!(&data[..2], b"PK");
    let files = unzip(&data);
    let wb = &files["xl/workbook.xml"];
    for name in [
        "Summary",
        "Attacks",
        "Countries",
        "Bots",
        "Top IPs",
        "Services",
        "Top events",
    ] {
        assert!(wb.contains(&format!("name=\"{name}\"")), "sheet {name}");
    }
    for (name, body) in &files {
        if name.starts_with("xl/worksheets/") {
            assert!(!body.contains("<f>"), "{name} contains a formula");
        }
    }
    let strings = &files["xl/sharedStrings.xml"];
    assert!(
        strings.contains("&apos;=HYPERLINK") || strings.contains("'=HYPERLINK"),
        "path neutralised"
    );
    assert!(
        strings.contains("&apos;=cmd") || strings.contains("'=cmd"),
        "category neutralised"
    );
    assert!(!strings.contains(">=HYPERLINK"));
    assert!(strings.contains("Zürich"));
}

#[test]
fn pdf_is_well_formed() {
    let data = pdf::render(&sample(300));
    assert!(data.starts_with(b"%PDF-1.4\n"));
    assert!(data.ends_with(b"%%EOF\n"));
    // One char per byte so string offsets are file offsets.
    let text: String = data
        .iter()
        .map(|&b| if b < 128 { b as char } else { '?' })
        .collect();
    // xref offsets point at the objects they name.
    let sx = text.rfind("startxref\n").unwrap();
    let xref_at: usize = text[sx + 10..].lines().next().unwrap().parse().unwrap();
    assert!(text[xref_at..].starts_with("xref\n0 "));
    let mut lines = text[xref_at..].lines().skip(1);
    let count: usize = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    lines.next(); // free entry
    for n in 1..count {
        let off: usize = lines.next().unwrap()[..10].parse().unwrap();
        assert!(
            data[off..].starts_with(format!("{n} 0 obj").as_bytes()),
            "object {n} at {off}"
        );
    }
    // Stream lengths are right.
    for (i, _) in text.match_indices("/Length ") {
        let len: usize = text[i + 8..].split(' ').next().unwrap().parse().unwrap();
        let start = text[i..].find("stream\n").unwrap() + i + 7;
        assert_eq!(&data[start + len..start + len + 10], b"\nendstream");
    }
    let pages = text.matches("/Type /Page ").count();
    assert!(pages >= 2, "50 events spill onto a second page ({pages})");
    assert!(text.contains(&format!("/Count {pages}")));
    assert!(text.contains(&format!("(Page {pages} of {pages})")));
    assert!(text.contains("(Denali security report)"));
    assert!(text.contains("(Internal services \\(service clients\\))"));
    assert!(text.contains("(backend)"));
    assert!(text.contains("\\(with parentheses\\)") && text.contains("backslash \\\\ in"));
    assert!(text.contains("Z\\374rich"), "Latin-1 as WinAnsi octal");
}

#[test]
fn pdf_fit_cuts_to_width() {
    let s = "a".repeat(500);
    let f = pdf::fit(&s, pdf::Font::Regular, 8.0, 100.0);
    assert!(pdf::text_width(&f, pdf::Font::Regular, 8.0) <= 100.0);
    assert!(f.ends_with('…'));
    assert_eq!(pdf::fit("short", pdf::Font::Regular, 8.0, 100.0), "short");
}
