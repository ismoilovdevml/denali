//! Known JA4 fingerprints: which TLS stacks are browsers and which are tools.
//!
//! Built in: the JA4 rows of FoxIO's `ja4plus-mapping.csv` (see `data/ja4plus-mapping.csv` for the
//! source, commit and date) plus the hashes in [`BROWSER_CIPHER_HASHES`] / [`TOOL_CIPHER_HASHES`]
//! (local captures, documented there). Operators extend it with `bot.ja4_db` (a file in the same
//! CSV format, e.g. a newer FoxIO mapping) and `bot.ja4_tools` (inline JA4 or JA4_b -> label).
//!
//! Lookups are by full JA4 first, then by JA4_b (the sorted cipher-suite hash), which is stable
//! across extension-order randomisation and minor client updates. A JA4_b that belongs to a
//! browser is never indexed as a tool.

use super::agents::{BROWSER_CIPHER_HASHES, Family, TOOL_CIPHER_HASHES, ja4_parts};
use std::collections::HashMap;

const BUILTIN_CSV: &str = include_str!("data/ja4plus-mapping.csv");

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ja4Kind {
    Browser(Family),
    Tool(String),
}

#[derive(Clone, Debug, Default)]
pub struct Ja4Db {
    full: HashMap<String, Ja4Kind>,
    cipher: HashMap<String, Ja4Kind>,
}

/// Split one CSV line; double-quoted fields may contain commas and `""` escapes.
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn family_of(label: &str) -> Option<Family> {
    let l = label.to_ascii_lowercase();
    if l.contains("chrom") || l.contains("edge") {
        Some(Family::Chromium)
    } else if l.contains("firefox") {
        Some(Family::Firefox)
    } else if l.contains("safari") {
        Some(Family::Safari)
    } else {
        None
    }
}

impl Ja4Db {
    /// FoxIO mapping rows + local captures.
    pub fn builtin() -> Self {
        let mut db = Self::default();
        db.load_csv(BUILTIN_CSV).expect("built-in JA4 table parses");
        for (h, fam) in BROWSER_CIPHER_HASHES {
            db.cipher.insert((*h).to_string(), Ja4Kind::Browser(*fam));
        }
        for (h, name) in TOOL_CIPHER_HASHES {
            db.add_tool_cipher(h, name);
        }
        db
    }

    /// Built-in table, then the optional file, then inline `ja4_tools` entries.
    pub fn build(file: &str, inline: &HashMap<String, String>) -> Self {
        let mut db = Self::builtin();
        if !file.trim().is_empty() {
            match std::fs::read_to_string(file.trim()) {
                Ok(text) => match db.load_csv(&text) {
                    Ok(n) => tracing::info!(path = file, rows = n, "JA4 table loaded"),
                    Err(e) => tracing::warn!(path = file, error = %e, "JA4 table not loaded"),
                },
                Err(e) => tracing::warn!(path = file, error = %e, "JA4 table not readable"),
            }
        }
        for (k, label) in inline {
            let k = k.trim();
            if ja4_parts(k).is_some() {
                db.full.insert(k.to_string(), Ja4Kind::Tool(label.clone()));
            } else if k.len() == 12 {
                db.cipher
                    .insert(k.to_string(), Ja4Kind::Tool(label.clone()));
            }
        }
        db
    }

    fn add_tool_cipher(&mut self, b: &str, label: &str) {
        match self.cipher.get_mut(b) {
            Some(Ja4Kind::Browser(_)) => {}
            Some(Ja4Kind::Tool(l)) => merge_label(l, label),
            None => {
                self.cipher
                    .insert(b.to_string(), Ja4Kind::Tool(label.to_string()));
            }
        }
    }

    /// Parse CSV text with a header row naming a `ja4` column (FoxIO `ja4plus-mapping.csv` format).
    /// `#` lines are comments. Returns the number of rows with a valid JA4.
    pub fn load_csv(&mut self, text: &str) -> Result<usize, String> {
        let mut lines = text
            .lines()
            .map(str::trim_end)
            .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
        let header: Vec<String> = csv_fields(lines.next().ok_or("empty file")?)
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let col = |name: &str| header.iter().position(|h| h == name);
        let ja4_col = col("ja4").ok_or("no `ja4` column in the header row")?;
        let label_cols: Vec<usize> = ["application", "library", "device"]
            .iter()
            .filter_map(|n| col(n))
            .collect();
        let mut n = 0;
        for line in lines {
            let f = csv_fields(line);
            let Some(ja4) = f.get(ja4_col).map(|s| s.trim()) else {
                continue;
            };
            let Some((_, b, _)) = ja4_parts(ja4) else {
                continue;
            };
            let label = label_cols
                .iter()
                .filter_map(|&i| f.get(i).map(|s| s.trim()))
                .find(|s| !s.is_empty())
                .unwrap_or("unknown TLS client")
                .to_string();
            n += 1;
            if let Some(fam) = family_of(&label) {
                self.full.insert(ja4.to_string(), Ja4Kind::Browser(fam));
                self.cipher.insert(b.to_string(), Ja4Kind::Browser(fam));
                continue;
            }
            match self.full.get_mut(ja4) {
                Some(Ja4Kind::Tool(l)) => merge_label(l, &label),
                Some(Ja4Kind::Browser(_)) => {}
                None => {
                    self.full
                        .insert(ja4.to_string(), Ja4Kind::Tool(label.clone()));
                }
            }
            self.add_tool_cipher(b, &label);
        }
        // A cipher hash first seen as a tool and later as a browser is a browser.
        Ok(n)
    }

    fn lookup(&self, ja4: &str) -> Option<&Ja4Kind> {
        if let Some(k) = self.full.get(ja4) {
            return Some(k);
        }
        let (_, b, _) = ja4_parts(ja4)?;
        self.cipher.get(b)
    }

    /// Name of the non-browser TLS stack, if the JA4 belongs to one.
    pub fn tool(&self, ja4: &str) -> Option<&str> {
        match self.lookup(ja4)? {
            Ja4Kind::Tool(l) => Some(l),
            Ja4Kind::Browser(_) => None,
        }
    }

    /// Browser family whose TLS stack produced this JA4, if known.
    pub fn browser(&self, ja4: &str) -> Option<Family> {
        match self.lookup(ja4)? {
            Ja4Kind::Browser(f) => Some(*f),
            Ja4Kind::Tool(_) => None,
        }
    }

    pub fn len(&self) -> usize {
        self.full.len() + self.cipher.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn merge_label(have: &mut String, add: &str) {
    if have.split(" / ").any(|l| l == add) || have.split(" / ").count() >= 3 {
        return;
    }
    have.push_str(" / ");
    have.push_str(add);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_foxio_rows() {
        let db = Ja4Db::builtin();
        // Browsers from the FoxIO mapping, by full JA4 and by cipher hash.
        assert_eq!(
            db.browser("t13d1516h2_8daaf6152771_02713d6af862"),
            Some(Family::Chromium)
        );
        assert_eq!(
            db.browser("q13d0312h3_55b375c5d22e_06cda9e17597"),
            Some(Family::Chromium)
        );
        assert_eq!(
            db.browser("t13d1715h2_5b57614c22b0_000000000000"),
            Some(Family::Firefox)
        );
        assert_eq!(
            db.browser("t13d2014h2_a09f3c656075_14788d8d241b"),
            Some(Family::Safari)
        );
        // Tools: Cobalt Strike over winhttp, SoftEther, IcedID, Python, local curl capture.
        assert_eq!(
            db.tool("t12d210800_76e208dd3e22_16bbda4055b2"),
            Some("Cobalt Strike v4.9.1 beacon")
        );
        assert!(
            db.tool("t13d880900_fcb5b95cb75a_b0d3b4ac2a14")
                .unwrap()
                .contains("SoftEther")
        );
        assert_eq!(
            db.tool("t13d201100_2b729b4bf6f3_9e7b989ebec8"),
            Some("IcedID")
        );
        assert_eq!(
            db.tool("t13d181000_85036bcba153_d41ae481755e"),
            Some("Python")
        );
        assert!(db.tool("t13d311000_0d8feac7bc37_000000000000").is_some());
        // Shared cipher hash: every label is kept (WinINET is also used by honest Windows apps).
        let l = db.tool("t12d190800_d83cc789557e_7af1ed941c26").unwrap();
        assert!(l.contains("WinINET") && l.contains("GoLang"), "{l}");
        // A browser is never a tool and vice versa.
        assert_eq!(db.tool("t13d1516h2_8daaf6152771_02713d6af862"), None);
        assert_eq!(db.browser("t13d181000_85036bcba153_d41ae481755e"), None);
        assert!(db.len() > 40);
    }

    #[test]
    fn loader_formats_and_errors() {
        let mut db = Ja4Db::default();
        let n = db
            .load_csv(
                "# comment\nNotes,ja4,Application\n\"a, quoted\",t13d1111h2_aaaaaaaaaaaa_bbbbbbbbbbbb,\"Acme \"\"Scraper\"\"\"\nx,not-a-ja4,Foo\n,t13d1516h2_cccccccccccc_dddddddddddd,Brave (Chromium)\n",
            )
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            db.tool("t13d1111h2_aaaaaaaaaaaa_bbbbbbbbbbbb"),
            Some("Acme \"Scraper\"")
        );
        assert_eq!(
            db.browser("t13d1516h2_cccccccccccc_ffffffffffff"),
            Some(Family::Chromium)
        );
        assert!(Ja4Db::default().load_csv("a,b,c\n1,2,3\n").is_err());
        assert!(Ja4Db::default().load_csv("").is_err());
        // Inline entries and a missing file do not break the build.
        let inline = HashMap::from([("eeeeeeeeeeee".to_string(), "MyBot".to_string())]);
        let db = Ja4Db::build("/nonexistent/ja4.csv", &inline);
        assert_eq!(
            db.tool("t13d0101h2_eeeeeeeeeeee_000000000000"),
            Some("MyBot")
        );
    }
}
