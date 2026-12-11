//! Branded block and challenge pages (`[[branding]]`): per host a name, logo, accent colour,
//! support contact, custom message and language (English, Uzbek, Russian, or the visitor's
//! `Accept-Language`). Every value is HTML-escaped; the challenge page keeps its strict CSP, so it
//! takes the texts and name only (no logo or colour).

use serde::{Deserialize, Serialize};

/// `[[branding]]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BrandingConfig {
    /// Hosts this applies to (exact or `*.example.com`); empty = every host without its own entry.
    pub hosts: Vec<String>,
    /// Organisation name shown on the pages ("Protected by …").
    pub name: Option<String>,
    /// Logo on the block page: an https URL or a path on the site (`/static/logo.svg`).
    pub logo_url: Option<String>,
    /// Accent colour, `#rrggbb`.
    pub accent: Option<String>,
    pub support_email: Option<String>,
    pub support_url: Option<String>,
    /// Extra sentence on the block page.
    pub message: Option<String>,
    /// "en", "uz", "ru" or "auto" (from the visitor's Accept-Language; default).
    pub language: Option<String>,
}

impl BrandingConfig {
    pub fn validate(list: &[BrandingConfig]) -> anyhow::Result<()> {
        for b in list {
            if let Some(l) = &b.logo_url
                && !(l.starts_with("https://") || (l.starts_with('/') && !l.starts_with("//")))
            {
                anyhow::bail!("branding.logo_url {l:?}: an https URL or a path starting with /");
            }
            if let Some(u) = &b.support_url
                && !(u.starts_with("https://") || u.starts_with("http://"))
            {
                anyhow::bail!("branding.support_url {u:?}: http(s) URL");
            }
            if let Some(a) = &b.accent
                && !(a.len() == 7
                    && a.starts_with('#')
                    && a[1..].bytes().all(|c| c.is_ascii_hexdigit()))
            {
                anyhow::bail!("branding.accent {a:?}: #rrggbb");
            }
            if let Some(l) = &b.language
                && !matches!(l.as_str(), "en" | "uz" | "ru" | "auto")
            {
                anyhow::bail!("branding.language {l:?}: en, uz, ru or auto");
            }
        }
        Ok(())
    }
}

/// The entry for `host`: one listing it, else one without hosts.
pub fn pick<'a>(list: &'a [BrandingConfig], host: &str) -> Option<&'a BrandingConfig> {
    list.iter()
        .find(|b| {
            b.hosts
                .iter()
                .any(|h| crate::audit::host_stats::host_matches(h, host))
        })
        .or_else(|| list.iter().find(|b| b.hosts.is_empty()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Uz,
    Ru,
}

/// The page language: the entry's, or the visitor's first supported Accept-Language.
pub fn lang(b: Option<&BrandingConfig>, accept_language: &str) -> Lang {
    match b.and_then(|b| b.language.as_deref()) {
        Some("en") => return Lang::En,
        Some("uz") => return Lang::Uz,
        Some("ru") => return Lang::Ru,
        _ => {}
    }
    for part in accept_language.split(',') {
        let tag = part
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match tag.split('-').next().unwrap_or("") {
            "uz" => return Lang::Uz,
            "ru" => return Lang::Ru,
            "en" => return Lang::En,
            _ => {}
        }
    }
    Lang::En
}

/// Texts of the challenge page.
pub struct ChallengeTexts {
    pub lang: &'static str,
    pub title: &'static str,
    pub heading: &'static str,
    pub body: &'static str,
    pub noscript: &'static str,
    pub protected_by: String,
}

pub fn challenge_texts(b: Option<&BrandingConfig>, l: Lang) -> ChallengeTexts {
    let name = b.and_then(|b| b.name.as_deref()).unwrap_or("Denali");
    let (lang, title, heading, body, noscript, by) = match l {
        Lang::En => (
            "en",
            "Checking your browser",
            "One moment, please",
            "Checking your browser. This takes a second or two and happens once.",
            "<strong>JavaScript is required.</strong> This site protects itself from automated scraping by asking your browser to solve a small computation. Please enable JavaScript and reload the page.",
            "Protected by",
        ),
        Lang::Uz => (
            "uz",
            "Brauzer tekshirilmoqda",
            "Bir daqiqa, iltimos",
            "Brauzeringiz tekshirilmoqda. Bu bir-ikki soniya oladi va faqat bir marta bo‘ladi.",
            "<strong>JavaScript kerak.</strong> Bu sayt avtomatik yig‘ishdan himoyalanish uchun brauzeringizdan kichik hisob-kitob bajarishni so‘raydi. JavaScript’ni yoqing va sahifani yangilang.",
            "Himoya:",
        ),
        Lang::Ru => (
            "ru",
            "Проверка браузера",
            "Минутку, пожалуйста",
            "Проверяем ваш браузер. Это займёт секунду-две и происходит один раз.",
            "<strong>Нужен JavaScript.</strong> Сайт защищается от автоматического сбора данных и просит браузер выполнить небольшое вычисление. Включите JavaScript и обновите страницу.",
            "Защищено",
        ),
    };
    ChallengeTexts {
        lang,
        title,
        heading,
        body,
        noscript,
        protected_by: format!("{by} {}", esc(name)),
    }
}

pub fn esc(s: &str) -> String {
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

/// The block page.
pub fn block_html(event_id: &str, b: Option<&BrandingConfig>, l: Lang) -> String {
    page_html(event_id, b, l, false)
}

/// The page for a response withheld by `[dlp]` (status 502).
pub fn withheld_html(event_id: &str, b: Option<&BrandingConfig>, l: Lang) -> String {
    page_html(event_id, b, l, true)
}

fn page_html(event_id: &str, b: Option<&BrandingConfig>, l: Lang, withheld: bool) -> String {
    let (lang, title, body, reference, contact) = match l {
        Lang::En => (
            "en",
            "Request blocked",
            "This request was stopped by the web application firewall. If you think this is a mistake, contact the site owner and quote the reference below.",
            "Reference",
            "Contact",
        ),
        Lang::Uz => (
            "uz",
            "So‘rov bloklandi",
            "Bu so‘rov veb-ilova xavfsizlik devori tomonidan to‘xtatildi. Agar bu xato deb hisoblasangiz, sayt egasiga murojaat qiling va quyidagi raqamni ko‘rsating.",
            "Murojaat raqami",
            "Aloqa",
        ),
        Lang::Ru => (
            "ru",
            "Запрос заблокирован",
            "Этот запрос остановлен межсетевым экраном веб-приложений. Если вы считаете, что это ошибка, свяжитесь с владельцем сайта и укажите код ниже.",
            "Код обращения",
            "Связаться",
        ),
    };
    let (code, title, body) = if withheld {
        match l {
            Lang::En => (
                502,
                "Response withheld",
                "The page contained data that must not leave the site, so it was not sent. Contact the site owner and quote the reference below.",
            ),
            Lang::Uz => (
                502,
                "Javob yuborilmadi",
                "Sahifada saytdan tashqariga chiqmasligi kerak bo‘lgan ma’lumot bor edi, shuning uchun u yuborilmadi. Sayt egasiga murojaat qiling va quyidagi raqamni ko‘rsating.",
            ),
            Lang::Ru => (
                502,
                "Ответ не отправлен",
                "Страница содержала данные, которые не должны покидать сайт, поэтому она не была отправлена. Свяжитесь с владельцем сайта и укажите код ниже.",
            ),
        }
    } else {
        (403, title, body)
    };
    let accent = b.and_then(|b| b.accent.as_deref()).unwrap_or("#3b82f6");
    let logo = b
        .and_then(|b| b.logo_url.as_deref())
        .map(|u| format!("<img src=\"{}\" alt=\"\" height=40>", esc(u)))
        .unwrap_or_default();
    let name = b
        .and_then(|b| b.name.as_deref())
        .map(|n| format!("<div class=n>{}</div>", esc(n)))
        .unwrap_or_default();
    let message = b
        .and_then(|b| b.message.as_deref())
        .map(|m| format!("<p>{}</p>", esc(m)))
        .unwrap_or_default();
    let mut contacts = Vec::new();
    if let Some(e) = b.and_then(|b| b.support_email.as_deref()) {
        contacts.push(format!(
            "<a href=\"mailto:{}?subject={}\">{}</a>",
            esc(e),
            esc(&format!("{reference} {event_id}")).replace(' ', "%20"),
            esc(e)
        ));
    }
    if let Some(u) = b.and_then(|b| b.support_url.as_deref()) {
        contacts.push(format!("<a href=\"{}\">{}</a>", esc(u), esc(u)));
    }
    let contact = if contacts.is_empty() {
        String::new()
    } else {
        format!("<p>{contact}: {}</p>", contacts.join(" · "))
    };
    format!(
        "<!doctype html><html lang={lang}><head><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
<title>{code} · {title}</title><style>body{{font:16px/1.5 system-ui,sans-serif;background:#0f1115;color:#e6e6e6;\
display:grid;place-items:center;min-height:100vh;margin:0}}main{{max-width:34rem;padding:2rem;border-top:3px solid {accent}}}\
h1{{font-size:1.4rem;margin:.75rem 0 .5rem}}code{{background:#1c1f26;padding:.15rem .4rem;border-radius:4px}}\
p{{color:#a0a4ad}}a{{color:{accent}}}.n{{font-weight:600;color:#e6e6e6}}img{{display:block}}</style></head><body><main>\
{logo}{name}<h1>{title}</h1><p>{body}</p>{message}<p>{reference}: <code>{}</code></p>{contact}</main></body></html>",
        esc(event_id)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_language_host_and_escapes() {
        let list = vec![
            BrandingConfig {
                hosts: vec!["shop.example.uz".into()],
                name: Some("Shop <UZ>".into()),
                language: Some("uz".into()),
                support_email: Some("help@shop.uz".into()),
                accent: Some("#ff0000".into()),
                ..Default::default()
            },
            BrandingConfig {
                name: Some("Default Co".into()),
                ..Default::default()
            },
        ];
        let b = pick(&list, "SHOP.example.uz:443");
        assert_eq!(b.unwrap().name.as_deref(), Some("Shop <UZ>"));
        assert_eq!(
            pick(&list, "other.example").unwrap().name.as_deref(),
            Some("Default Co")
        );
        assert_eq!(
            lang(b, "ru-RU,ru;q=0.9"),
            Lang::Uz,
            "the entry's language wins"
        );
        assert_eq!(lang(None, "de-DE, ru;q=0.8, en;q=0.5"), Lang::Ru);
        assert_eq!(lang(None, "fr"), Lang::En);
        let html = block_html("abc<1>", b, Lang::Uz);
        assert!(
            html.contains("So‘rov bloklandi")
                && html.contains("Shop &lt;UZ&gt;")
                && html.contains("abc&lt;1&gt;")
        );
        assert!(html.contains("mailto:help@shop.uz") && html.contains("#ff0000"));
        assert!(!html.contains("<UZ>"));
        let t = challenge_texts(b, Lang::Ru);
        assert_eq!(t.lang, "ru");
        assert_eq!(t.protected_by, "Защищено Shop &lt;UZ&gt;");
        assert!(
            BrandingConfig::validate(&[BrandingConfig {
                accent: Some("red".into()),
                ..Default::default()
            }])
            .is_err()
        );
        assert!(
            BrandingConfig::validate(&[BrandingConfig {
                logo_url: Some("javascript:alert(1)".into()),
                ..Default::default()
            }])
            .is_err()
        );
        assert!(
            BrandingConfig::validate(&[BrandingConfig {
                logo_url: Some("//evil".into()),
                ..Default::default()
            }])
            .is_err()
        );
    }
}
