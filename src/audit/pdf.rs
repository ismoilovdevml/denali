//! Minimal PDF 1.4 writer (no dependencies) and the report layout.
//!
//! Uses the standard Type 1 fonts (Helvetica, Helvetica-Bold) with WinAnsiEncoding, so nothing is
//! embedded and the file stays small. Characters outside WinAnsi print as `?`. Text widths come from
//! the Helvetica metrics, so table cells are cut to fit with an ellipsis.

use super::export::rfc3339;
use super::report::{Report, fmt_int};
use std::fmt::Write as _;

/// Helvetica advance widths (1/1000 em) for ASCII 32..=126.
const HELV: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
/// Helvetica-Bold advance widths for ASCII 32..=126.
const HELV_B: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

/// WinAnsi byte for a char (`?` when there is none).
fn win_ansi(c: char) -> u8 {
    match c {
        ' '..='~' => c as u8,
        '\u{a0}'..='\u{ff}' => c as u32 as u8,
        '…' => 0x85,
        '–' => 0x96,
        '—' => 0x97,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '€' => 0x80,
        '™' => 0x99,
        _ => b'?',
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Font {
    Regular,
    Bold,
}

impl Font {
    fn name(self) -> &'static str {
        match self {
            Font::Regular => "F1",
            Font::Bold => "F2",
        }
    }
}

/// Width of `s` in points at `size`.
pub fn text_width(s: &str, font: Font, size: f64) -> f64 {
    let t = match font {
        Font::Regular => &HELV,
        Font::Bold => &HELV_B,
    };
    let units: u32 = s
        .chars()
        .map(|c| {
            let b = win_ansi(c);
            if (32..=126).contains(&b) {
                t[(b - 32) as usize] as u32
            } else if b == 0x85 {
                1000
            } else {
                556
            }
        })
        .sum();
    units as f64 * size / 1000.0
}

/// Cut `s` with a trailing ellipsis so it fits in `max` points.
pub fn fit(s: &str, font: Font, size: f64, max: f64) -> String {
    if text_width(s, font, size) <= max {
        return s.to_string();
    }
    let ell = text_width("…", font, size);
    let mut out = String::new();
    let mut w = 0.0;
    for c in s.chars() {
        let cw = text_width(c.encode_utf8(&mut [0; 4]), font, size);
        if w + cw + ell > max {
            break;
        }
        w += cw;
        out.push(c);
    }
    out.push('…');
    out
}

/// PDF literal string: WinAnsi bytes, `\ ( )` escaped, non-ASCII as octal.
fn pdf_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('(');
    for c in s.chars() {
        let b = win_ansi(c);
        match b {
            b'\\' | b'(' | b')' => {
                o.push('\\');
                o.push(b as char);
            }
            32..=126 => o.push(b as char),
            _ => {
                let _ = write!(o, "\\{b:03o}");
            }
        }
    }
    o.push(')');
    o
}

pub type Rgb = (f64, f64, f64);

pub const A4: (f64, f64) = (595.28, 841.89);

/// A document under construction: one content stream per page.
pub struct Doc {
    pages: Vec<String>,
    pub width: f64,
    pub height: f64,
}

impl Default for Doc {
    fn default() -> Self {
        Self::new()
    }
}

impl Doc {
    pub fn new() -> Self {
        Self {
            pages: Vec::new(),
            width: A4.0,
            height: A4.1,
        }
    }

    pub fn add_page(&mut self) {
        self.pages.push(String::with_capacity(8 * 1024));
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    fn cur(&mut self) -> &mut String {
        if self.pages.is_empty() {
            self.add_page();
        }
        self.pages.last_mut().expect("a page exists")
    }

    /// Text with its baseline at (x, y) from the bottom-left corner.
    pub fn text(&mut self, x: f64, y: f64, s: &str, font: Font, size: f64, color: Rgb) {
        let c = self.cur();
        let _ = writeln!(
            c,
            "BT /{} {size:.2} Tf {:.3} {:.3} {:.3} rg {x:.2} {y:.2} Td {} Tj ET",
            font.name(),
            color.0,
            color.1,
            color.2,
            pdf_str(s)
        );
    }

    /// Text on page `page` (0-based), e.g. footers written once the page count is known.
    #[allow(clippy::too_many_arguments)]
    pub fn text_on(
        &mut self,
        page: usize,
        x: f64,
        y: f64,
        s: &str,
        font: Font,
        size: f64,
        color: Rgb,
    ) {
        if let Some(c) = self.pages.get_mut(page) {
            let _ = writeln!(
                c,
                "BT /{} {size:.2} Tf {:.3} {:.3} {:.3} rg {x:.2} {y:.2} Td {} Tj ET",
                font.name(),
                color.0,
                color.1,
                color.2,
                pdf_str(s)
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn line_on(
        &mut self,
        page: usize,
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
        width: f64,
        color: Rgb,
    ) {
        if let Some(c) = self.pages.get_mut(page) {
            let _ = writeln!(
                c,
                "{:.3} {:.3} {:.3} RG {width:.2} w {x1:.2} {y1:.2} m {x2:.2} {y2:.2} l S",
                color.0, color.1, color.2
            );
        }
    }

    pub fn rect(&mut self, x: f64, y: f64, w: f64, h: f64, fill: Rgb) {
        let c = self.cur();
        let _ = writeln!(
            c,
            "{:.3} {:.3} {:.3} rg {x:.2} {y:.2} {w:.2} {h:.2} re f",
            fill.0, fill.1, fill.2
        );
    }

    pub fn line(&mut self, x1: f64, y1: f64, x2: f64, y2: f64, width: f64, color: Rgb) {
        let c = self.cur();
        let _ = writeln!(
            c,
            "{:.3} {:.3} {:.3} RG {width:.2} w {x1:.2} {y1:.2} m {x2:.2} {y2:.2} l S",
            color.0, color.1, color.2
        );
    }

    /// Serialize: catalog, page tree, two fonts, pages with their content, info, xref, trailer.
    pub fn finish(self, title: &str) -> Vec<u8> {
        let mut out: Vec<u8> =
            Vec::with_capacity(self.pages.iter().map(|p| p.len() + 300).sum::<usize>() + 2048);
        let mut offsets: Vec<usize> = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");
        let n_pages = self.pages.len().max(1);
        let pages = if self.pages.is_empty() {
            vec![String::new()]
        } else {
            self.pages
        };
        // Object numbers: 1 catalog, 2 pages, 3 F1, 4 F2, 5 info, then (page, content) pairs.
        let page_obj = |i: usize| 6 + 2 * i;
        let obj = |out: &mut Vec<u8>, offsets: &mut Vec<usize>, body: &[u8]| {
            offsets.push(out.len());
            let n = offsets.len();
            out.extend_from_slice(format!("{n} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        };
        obj(&mut out, &mut offsets, b"<< /Type /Catalog /Pages 2 0 R >>");
        let kids: Vec<String> = (0..n_pages)
            .map(|i| format!("{} 0 R", page_obj(i)))
            .collect();
        obj(
            &mut out,
            &mut offsets,
            format!(
                "<< /Type /Pages /Kids [{}] /Count {n_pages} >>",
                kids.join(" ")
            )
            .as_bytes(),
        );
        obj(
            &mut out,
            &mut offsets,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        obj(
            &mut out,
            &mut offsets,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
        );
        let now = rfc3339(crate::core::now_ms());
        let date = format!(
            "D:{}{}{}{}{}{}Z",
            &now[0..4],
            &now[5..7],
            &now[8..10],
            &now[11..13],
            &now[14..16],
            &now[17..19]
        );
        obj(
            &mut out,
            &mut offsets,
            format!(
                "<< /Title {} /Producer {} /CreationDate {} >>",
                pdf_str(title),
                pdf_str(concat!("Denali ", env!("CARGO_PKG_VERSION"))),
                pdf_str(&date)
            )
            .as_bytes(),
        );
        for (i, content) in pages.iter().enumerate() {
            obj(
                &mut out,
                &mut offsets,
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.2} {:.2}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
                    self.width,
                    self.height,
                    page_obj(i) + 1
                )
                .as_bytes(),
            );
            let mut body = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
            body.extend_from_slice(content.as_bytes());
            body.extend_from_slice(b"\nendstream");
            obj(&mut out, &mut offsets, &body);
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).as_bytes(),
        );
        for o in &offsets {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                offsets.len() + 1
            )
            .as_bytes(),
        );
        out
    }
}

const INK: Rgb = (0.13, 0.12, 0.2);
const MUTED: Rgb = (0.33, 0.30, 0.40);
const BRAND: Rgb = (0.29, 0.247, 0.56);
const ACCENT: Rgb = (0.76, 0.27, 0.165);
const RULE: Rgb = (0.85, 0.84, 0.89);
const ZEBRA: Rgb = (0.965, 0.96, 0.98);
const WHITE: Rgb = (1.0, 1.0, 1.0);
const MARGIN: f64 = 40.0;

struct Layout {
    doc: Doc,
    y: f64,
}

impl Layout {
    fn new_page(&mut self) {
        self.doc.add_page();
        self.y = self.doc.height - MARGIN;
    }

    fn need(&mut self, h: f64) {
        if self.y - h < MARGIN + 24.0 {
            self.new_page();
        }
    }

    fn heading(&mut self, s: &str) {
        self.need(40.0);
        self.y -= 18.0;
        self.doc.text(MARGIN, self.y, s, Font::Bold, 12.5, INK);
        self.y -= 8.0;
    }

    /// Table with a header row; columns are (title, width, right-aligned).
    fn table(&mut self, cols: &[(&str, f64, bool)], rows: &[Vec<String>], size: f64) {
        let row_h = size + 6.0;
        let draw_head = |l: &mut Layout| {
            let w: f64 = cols.iter().map(|c| c.1).sum();
            l.doc.rect(MARGIN, l.y - row_h + 2.0, w, row_h, BRAND);
            let mut x = MARGIN;
            for (t, cw, right) in cols {
                let t = fit(t, Font::Bold, size, cw - 6.0);
                let tx = if *right {
                    x + cw - 3.0 - text_width(&t, Font::Bold, size)
                } else {
                    x + 3.0
                };
                l.doc
                    .text(tx, l.y - row_h + 6.0, &t, Font::Bold, size, WHITE);
                x += cw;
            }
            l.y -= row_h;
        };
        self.need(row_h * 2.0 + 4.0);
        draw_head(self);
        if rows.is_empty() {
            self.y -= row_h;
            self.doc.text(
                MARGIN + 3.0,
                self.y + 6.0,
                "Nothing recorded.",
                Font::Regular,
                size,
                MUTED,
            );
            return;
        }
        for (i, r) in rows.iter().enumerate() {
            if self.y - row_h < MARGIN + 24.0 {
                self.new_page();
                draw_head(self);
            }
            let w: f64 = cols.iter().map(|c| c.1).sum();
            if i % 2 == 1 {
                self.doc.rect(MARGIN, self.y - row_h + 2.0, w, row_h, ZEBRA);
            }
            let mut x = MARGIN;
            for ((_, cw, right), cell) in cols.iter().zip(r) {
                let t = fit(cell, Font::Regular, size, cw - 6.0);
                let tx = if *right {
                    x + cw - 3.0 - text_width(&t, Font::Regular, size)
                } else {
                    x + 3.0
                };
                self.doc
                    .text(tx, self.y - row_h + 6.0, &t, Font::Regular, size, INK);
                x += cw;
            }
            self.y -= row_h;
        }
    }
}

/// Render the report as PDF bytes.
pub fn render(r: &Report) -> Vec<u8> {
    let mut l = Layout {
        doc: Doc::new(),
        y: 0.0,
    };
    l.new_page();
    let w = l.doc.width;
    let h = l.doc.height;
    // Title band.
    l.doc.rect(0.0, h - 96.0, w, 96.0, BRAND);
    l.doc
        .text(MARGIN, h - 48.0, &r.title, Font::Bold, 22.0, WHITE);
    l.doc.text(
        MARGIN,
        h - 70.0,
        &format!(
            "{} · {} to {} UTC · {}",
            r.period_label,
            rfc3339(r.from_ms)[..16].replace('T', " "),
            rfc3339(r.to_ms)[..16].replace('T', " "),
            r.instance
        ),
        Font::Regular,
        10.5,
        WHITE,
    );
    l.y = h - 96.0 - 16.0;

    // KPI tiles, three per row.
    let tile_w = (w - 2.0 * MARGIN - 2.0 * 10.0) / 3.0;
    let tile_h = 58.0;
    for (i, (k, v, note)) in r.kpis.iter().enumerate() {
        if i % 3 == 0 {
            l.need(tile_h + 10.0);
            if i > 0 {
                l.y -= tile_h + 10.0;
            }
        }
        let x = MARGIN + (i % 3) as f64 * (tile_w + 10.0);
        let top = l.y;
        l.doc.rect(x, top - tile_h, tile_w, tile_h, ZEBRA);
        l.doc.rect(
            x,
            top - tile_h,
            3.0,
            tile_h,
            if i == 1 { ACCENT } else { BRAND },
        );
        l.doc.text(
            x + 10.0,
            top - 18.0,
            &fit(k, Font::Regular, 8.5, tile_w - 16.0),
            Font::Regular,
            8.5,
            MUTED,
        );
        l.doc.text(
            x + 10.0,
            top - 38.0,
            &fit(v, Font::Bold, 17.0, tile_w - 16.0),
            Font::Bold,
            17.0,
            INK,
        );
        l.doc.text(
            x + 10.0,
            top - 51.0,
            &fit(note, Font::Regular, 7.0, tile_w - 16.0),
            Font::Regular,
            7.0,
            MUTED,
        );
    }
    if !r.kpis.is_empty() {
        l.y -= tile_h + 6.0;
    }

    let full = w - 2.0 * MARGIN;
    let pairs = |v: &[(String, u64)]| -> Vec<Vec<String>> {
        v.iter()
            .map(|(k, n)| vec![k.clone(), fmt_int(*n)])
            .collect()
    };
    for (title, head, data) in [
        (
            "Top attack types (low-signal bot hints excluded)",
            ["Category", "Findings"],
            &r.attacks,
        ),
        (
            "Top source countries",
            ["Country", "Hostile requests"],
            &r.countries,
        ),
        ("AI agents", ["Agent", "Requests"], &r.bots),
        (
            "Top offending IPs",
            ["Client IP", "Hostile requests"],
            &r.ips,
        ),
        (
            "Internal services (service clients)",
            ["Service client", "Requests"],
            &r.services,
        ),
    ] {
        // Only deployments that configure service clients get that table.
        if title.starts_with("Internal services") && data.is_empty() {
            continue;
        }
        l.heading(title);
        l.table(
            &[(head[0], full - 120.0, false), (head[1], 120.0, true)],
            &pairs(data),
            9.0,
        );
    }

    l.heading(&format!(
        "Most severe events ({} of {} scanned, {})",
        r.events.len(),
        fmt_int(r.events_scanned),
        r.events_source
    ));
    let cols = [
        ("Time (UTC)", 70.0, false),
        ("Action", 50.0, false),
        ("Score", 30.0, true),
        ("Client", 92.0, false),
        ("Request", full - 70.0 - 50.0 - 30.0 - 92.0 - 85.0, false),
        ("Rules", 85.0, false),
    ];
    let rows: Vec<Vec<String>> = r
        .events
        .iter()
        .map(|e| {
            vec![
                e.time[5..19].replace('T', " "),
                e.action.clone(),
                e.score.to_string(),
                if e.country.is_empty() {
                    e.client_ip.clone()
                } else {
                    format!("{} {}", e.client_ip, e.country)
                },
                format!("{} {}{}", e.method, e.host, e.request),
                e.rules.clone(),
            ]
        })
        .collect();
    l.table(&cols, &rows, 7.5);

    if !r.notes.is_empty() {
        l.heading("Notes");
        for n in &r.notes {
            // Wrap at the page width.
            let mut line = String::new();
            for word in n.split(' ') {
                let cand = if line.is_empty() {
                    word.to_string()
                } else {
                    format!("{line} {word}")
                };
                if text_width(&cand, Font::Regular, 8.5) > full && !line.is_empty() {
                    l.need(12.0);
                    l.y -= 12.0;
                    l.doc.text(MARGIN, l.y, &line, Font::Regular, 8.5, MUTED);
                    line = word.to_string();
                } else {
                    line = cand;
                }
            }
            if !line.is_empty() {
                l.need(12.0);
                l.y -= 12.0;
                l.doc.text(MARGIN, l.y, &line, Font::Regular, 8.5, MUTED);
            }
        }
    }

    // Footers now that the page count is known.
    let n = l.doc.page_count();
    let foot = format!(
        "Denali {} · generated {} UTC",
        r.version,
        rfc3339(r.generated_ms)[..16].replace('T', " ")
    );
    for p in 0..n {
        l.doc.line_on(p, MARGIN, 30.0, w - MARGIN, 30.0, 0.5, RULE);
        l.doc
            .text_on(p, MARGIN, 18.0, &foot, Font::Regular, 7.5, MUTED);
        let pg = format!("Page {} of {n}", p + 1);
        l.doc.text_on(
            p,
            w - MARGIN - text_width(&pg, Font::Regular, 7.5),
            18.0,
            &pg,
            Font::Regular,
            7.5,
            MUTED,
        );
    }
    l.doc.finish(&r.title)
}
