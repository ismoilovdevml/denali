//! Security report for a period: key figures, top attacks, countries, AI agents, offending IPs and the
//! most severe events, rendered as XLSX ([`xlsx`]) or PDF ([`super::pdf`]).
//!
//! Memory is bounded: the event table is a fixed-size heap filled while the ring or the audit log is
//! streamed, and every other table is capped.

use super::export::rfc3339;
use crate::core::{Action, Event};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

pub const MAX_EVENTS: usize = 1000;
pub const DEFAULT_EVENTS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Period {
    Hour,
    Day,
    Week,
    Month,
}

impl Period {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "1h" => Period::Hour,
            "" | "24h" => Period::Day,
            "7d" => Period::Week,
            "30d" => Period::Month,
            _ => return None,
        })
    }
    pub fn span_ms(self) -> u64 {
        match self {
            Period::Hour => 3_600_000,
            Period::Day => 86_400_000,
            Period::Week => 7 * 86_400_000,
            Period::Month => 30 * 86_400_000,
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Period::Hour => "1h",
            Period::Day => "24h",
            Period::Week => "7d",
            Period::Month => "30d",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Period::Hour => "Last hour",
            Period::Day => "Last 24 hours",
            Period::Week => "Last 7 days",
            Period::Month => "Last 30 days",
        }
    }
    /// Statistics series that covers the period.
    pub fn series(self) -> &'static str {
        match self {
            Period::Hour => "10s",
            Period::Day => "1m",
            Period::Week => "1h",
            Period::Month => "1d",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EventRow {
    pub time: String,
    pub ts_ms: u64,
    pub id: String,
    pub action: String,
    pub score: u32,
    pub status: u16,
    pub client_ip: String,
    pub country: String,
    pub method: String,
    pub host: String,
    pub request: String,
    pub rules: String,
    pub categories: String,
}

impl EventRow {
    pub fn from_event(e: &Event) -> Self {
        let mut rules: Vec<&str> = e.findings.iter().map(|f| f.rule_id.as_str()).collect();
        rules.dedup();
        let mut cats: Vec<&str> = e.findings.iter().map(|f| f.category.as_str()).collect();
        cats.sort_unstable();
        cats.dedup();
        let req = if e.query.is_empty() {
            e.path.clone()
        } else {
            format!("{}?{}", e.path, e.query)
        };
        Self {
            time: rfc3339(e.ts_ms),
            ts_ms: e.ts_ms,
            id: e.id.clone(),
            action: if e.monitored {
                format!("{} (monitor)", e.action.as_str())
            } else {
                e.action.as_str().into()
            },
            score: e.score,
            status: e.status,
            client_ip: e.client_ip.to_string(),
            country: e.country.clone().unwrap_or_default(),
            method: e.method.clone(),
            host: crate::core::truncate(&e.host, 120),
            request: crate::core::truncate(&req, 300),
            rules: rules.join(" "),
            categories: cats.join(" "),
        }
    }
}

/// Keeps the `n` most severe events (action, then score, then newest) seen so far.
pub struct TopEvents {
    n: usize,
    heap: BinaryHeap<Reverse<(u8, u32, u64, u64)>>,
    rows: std::collections::HashMap<u64, EventRow>,
    seq: u64,
    pub scanned: u64,
}

impl TopEvents {
    pub fn new(n: usize) -> Self {
        Self {
            n: n.clamp(1, MAX_EVENTS),
            heap: BinaryHeap::new(),
            rows: Default::default(),
            seq: 0,
            scanned: 0,
        }
    }

    pub fn offer(&mut self, e: &Event) {
        self.scanned += 1;
        if e.action == Action::Allow && !e.monitored {
            return;
        }
        let rank = match e.action {
            Action::Block => 3,
            Action::Challenge => 2,
            Action::Log => 1,
            Action::Allow => 0,
        } + u8::from(e.monitored);
        let key = (rank, e.score, e.ts_ms, self.seq);
        if self.heap.len() >= self.n {
            if let Some(Reverse(min)) = self.heap.peek()
                && key <= *min
            {
                return;
            }
            if let Some(Reverse(min)) = self.heap.pop() {
                self.rows.remove(&min.3);
            }
        }
        self.heap.push(Reverse(key));
        self.rows.insert(self.seq, EventRow::from_event(e));
        self.seq += 1;
    }

    /// Most severe first.
    pub fn into_rows(self) -> Vec<EventRow> {
        let mut keys: Vec<(u8, u32, u64, u64)> = self.heap.into_iter().map(|r| r.0).collect();
        keys.sort_unstable_by(|a, b| b.cmp(a));
        let mut rows = self.rows;
        keys.into_iter().filter_map(|k| rows.remove(&k.3)).collect()
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    pub title: String,
    pub instance: String,
    pub period: String,
    pub period_label: String,
    pub from_ms: u64,
    pub to_ms: u64,
    pub generated_ms: u64,
    pub version: String,
    /// (label, value, note)
    pub kpis: Vec<(String, String, String)>,
    /// (category, findings)
    pub attacks: Vec<(String, u64)>,
    /// (country code, hostile requests)
    pub countries: Vec<(String, u64)>,
    /// (agent, requests)
    pub bots: Vec<(String, u64)>,
    /// (service client name, requests): `[[bot.service_clients]]`, the "internal service" class.
    pub services: Vec<(String, u64)>,
    /// (ip, hostile requests)
    pub ips: Vec<(String, u64)>,
    pub events: Vec<EventRow>,
    pub events_source: String,
    pub events_scanned: u64,
    pub notes: Vec<String>,
}

/// Neutralise text a spreadsheet would run as a formula (attacker-controlled paths, user agents).
pub fn safe_cell(v: &str) -> String {
    if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{v}")
    } else {
        v.to_string()
    }
}

pub fn fmt_int(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// XLSX rendering.
pub mod xlsx {
    use super::*;
    use rust_xlsxwriter::{Color, Format, FormatAlign, Workbook, Worksheet, XlsxError};

    fn table(
        ws: &mut Worksheet,
        title: &str,
        head: &[&str],
        rows: &[Vec<Cell>],
        bold: &Format,
        hdr: &Format,
    ) -> Result<(), XlsxError> {
        ws.write_string_with_format(0, 0, safe_cell(title), bold)?;
        for (c, h) in head.iter().enumerate() {
            ws.write_string_with_format(2, c as u16, *h, hdr)?;
        }
        for (r, row) in rows.iter().enumerate() {
            for (c, cell) in row.iter().enumerate() {
                let (r, c) = (r as u32 + 3, c as u16);
                match cell {
                    Cell::Text(s) => {
                        ws.write_string(r, c, safe_cell(s))?;
                    }
                    Cell::Num(n) => {
                        ws.write_number(r, c, *n)?;
                    }
                }
            }
        }
        if !rows.is_empty() {
            ws.autofilter(2, 0, rows.len() as u32 + 2, head.len() as u16 - 1)?;
        }
        ws.set_freeze_panes(3, 0)?;
        Ok(())
    }

    pub enum Cell {
        Text(String),
        Num(f64),
    }

    /// (sheet name, title, column heads, rows)
    type Sheet<'a> = (&'a str, &'a str, [&'a str; 2], &'a Vec<(String, u64)>);

    fn pairs(v: &[(String, u64)]) -> Vec<Vec<Cell>> {
        v.iter()
            .map(|(k, n)| vec![Cell::Text(k.clone()), Cell::Num(*n as f64)])
            .collect()
    }

    pub fn render(r: &Report) -> Result<Vec<u8>, XlsxError> {
        let mut wb = Workbook::new();
        let bold = Format::new().set_bold().set_font_size(14);
        let hdr = Format::new()
            .set_bold()
            .set_font_color(Color::White)
            .set_background_color(Color::RGB(0x4A3F8F))
            .set_align(FormatAlign::Left);
        let label = Format::new().set_bold();
        {
            let ws = wb.add_worksheet();
            ws.set_name("Summary")?;
            ws.write_string_with_format(0, 0, safe_cell(&r.title), &bold)?;
            ws.write_string(
                1,
                0,
                safe_cell(&format!("{} · {}", r.period_label, r.instance)),
            )?;
            ws.write_string(
                2,
                0,
                format!("{} to {}", rfc3339(r.from_ms), rfc3339(r.to_ms)),
            )?;
            ws.write_string(
                3,
                0,
                format!(
                    "Generated {} by Denali {}",
                    rfc3339(r.generated_ms),
                    r.version
                ),
            )?;
            ws.write_string_with_format(5, 0, "Key figure", &hdr)?;
            ws.write_string_with_format(5, 1, "Value", &hdr)?;
            ws.write_string_with_format(5, 2, "Note", &hdr)?;
            for (i, (k, v, n)) in r.kpis.iter().enumerate() {
                let row = 6 + i as u32;
                ws.write_string_with_format(row, 0, safe_cell(k), &label)?;
                ws.write_string(row, 1, safe_cell(v))?;
                ws.write_string(row, 2, safe_cell(n))?;
            }
            for (row, n) in (7 + r.kpis.len() as u32..).zip(r.notes.iter()) {
                ws.write_string(row, 0, safe_cell(n))?;
            }
            ws.set_column_width(0, 34)?;
            ws.set_column_width(1, 20)?;
            ws.set_column_width(2, 60)?;
        }
        let sheets: [Sheet; 5] = [
            (
                "Attacks",
                "Top attack types (findings; low-signal bot hints excluded)",
                ["Category", "Findings"],
                &r.attacks,
            ),
            (
                "Countries",
                "Top source countries (hostile requests)",
                ["Country", "Requests"],
                &r.countries,
            ),
            (
                "Bots",
                "AI agents (requests)",
                ["Agent", "Requests"],
                &r.bots,
            ),
            (
                "Top IPs",
                "Top offending IPs (hostile requests)",
                ["IP", "Requests"],
                &r.ips,
            ),
            (
                "Services",
                "Internal services (service clients, requests)",
                ["Service client", "Requests"],
                &r.services,
            ),
        ];
        for (name, title, head, data) in sheets {
            let ws = wb.add_worksheet();
            ws.set_name(name)?;
            table(ws, title, &head, &pairs(data), &bold, &hdr)?;
            ws.set_column_width(0, 40)?;
            ws.set_column_width(1, 14)?;
        }
        {
            let ws = wb.add_worksheet();
            ws.set_name("Top events")?;
            let head = [
                "Time (UTC)",
                "Action",
                "Score",
                "Status",
                "Client IP",
                "Country",
                "Method",
                "Host",
                "Request",
                "Rules",
                "Categories",
                "Event id",
            ];
            let rows: Vec<Vec<Cell>> = r
                .events
                .iter()
                .map(|e| {
                    vec![
                        Cell::Text(e.time.clone()),
                        Cell::Text(e.action.clone()),
                        Cell::Num(e.score as f64),
                        Cell::Num(e.status as f64),
                        Cell::Text(e.client_ip.clone()),
                        Cell::Text(e.country.clone()),
                        Cell::Text(e.method.clone()),
                        Cell::Text(e.host.clone()),
                        Cell::Text(e.request.clone()),
                        Cell::Text(e.rules.clone()),
                        Cell::Text(e.categories.clone()),
                        Cell::Text(e.id.clone()),
                    ]
                })
                .collect();
            table(
                ws,
                &format!(
                    "Most severe events, {} ({} of {} scanned, source: {})",
                    r.period_label.to_lowercase(),
                    r.events.len(),
                    r.events_scanned,
                    r.events_source
                ),
                &head,
                &rows,
                &bold,
                &hdr,
            )?;
            for (c, w) in [24, 16, 7, 7, 18, 8, 8, 22, 60, 22, 18, 30]
                .iter()
                .enumerate()
            {
                ws.set_column_width(c as u16, *w)?;
            }
        }
        wb.save_to_buffer()
    }
}
