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

/// Where a blocked request was going and who sent it: shown on the page so the visitor can
/// quote it to support.
#[derive(Clone, Copy, Default)]
pub struct Visit<'a> {
    pub host: &'a str,
    pub client_ip: &'a str,
}

/// The block page.
pub fn block_html(event_id: &str, b: Option<&BrandingConfig>, l: Lang, v: Visit) -> String {
    page_html(event_id, b, l, false, v)
}

/// The page for a response withheld by `[dlp]` (status 502).
pub fn withheld_html(event_id: &str, b: Option<&BrandingConfig>, l: Lang, v: Visit) -> String {
    page_html(event_id, b, l, true, v)
}

/// The one script of the block page: copy the reference (the clipboard API needs HTTPS; on a plain
/// HTTP page the reference is selected and copied the old way).
const PAGE_SCRIPT: &str = "document.getElementById('cp').addEventListener('click',function(){var b=this,el=document.getElementById('ref');function ok(){b.textContent=b.dataset.ok;setTimeout(function(){b.textContent=b.dataset.label},1500)}function sel(){var s=window.getSelection(),g=document.createRange();g.selectNodeContents(el);s.removeAllRanges();s.addRange(g);try{if(document.execCommand('copy'))ok()}catch(e){}}if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(el.textContent).then(ok,sel)}else{sel()}});";

/// Content security policy of the block and withheld pages: inline styles, the logo, and the copy
/// script by hash; nothing else.
pub fn page_csp() -> &'static str {
    static CSP: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        use base64::Engine as _;
        use sha2::Digest as _;
        let h = base64::engine::general_purpose::STANDARD
            .encode(sha2::Sha256::digest(PAGE_SCRIPT.as_bytes()));
        format!(
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' https: data:; script-src 'sha256-{h}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
    });
    &CSP
}

/// The Denali mark: a peak on a shield.
const MARK: &str = "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" aria-hidden=\"true\"><path d=\"M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5z\" fill=\"currentColor\" opacity=\".18\"/><path d=\"M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5z\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linejoin=\"round\"/><path d=\"m6.5 15.5 3.6-5.6 1.9 2.6 1.6-2.2 3.9 5.2z\" fill=\"currentColor\"/></svg>";

struct Texts {
    lang: &'static str,
    title: &'static str,
    lead: &'static str,
    explain: &'static str,
    todo: &'static str,
    steps: &'static [&'static str],
    reference: &'static str,
    time: &'static str,
    ip: &'static str,
    site: &'static str,
    copy: &'static str,
    copied: &'static str,
    retry: &'static str,
    home: &'static str,
    contact: &'static str,
    by: &'static str,
}

fn texts(l: Lang, withheld: bool) -> Texts {
    match (l, withheld) {
        (Lang::En, false) => Texts {
            lang: "en",
            title: "Request blocked",
            lead: "Denali Web Application Firewall stopped this request to {host}.",
            explain: "It looked like an attack on the site. If you were doing something ordinary, this may be a mistake; the steps below usually help.",
            todo: "What you can do",
            steps: &[
                "Wait a minute, then try again.",
                "Turn off VPN, proxies or browser extensions and retry.",
                "Still blocked? Send the reference below to the site owner.",
            ],
            reference: "Reference",
            time: "Time",
            ip: "Your IP",
            site: "Site",
            copy: "Copy",
            copied: "Copied",
            retry: "Try again",
            home: "Homepage",
            contact: "Contact",
            by: "Protected by Denali Web Application Firewall",
        },
        (Lang::En, true) => Texts {
            title: "Response withheld",
            lead: "Denali Web Application Firewall withheld the answer from {host}.",
            explain: "The page contained data that must not leave the site, such as card numbers or keys, so it was not sent.",
            steps: &[
                "Try again later.",
                "If you need this page, send the reference below to the site owner.",
            ],
            ..texts(Lang::En, false)
        },
        (Lang::Uz, false) => Texts {
            lang: "uz",
            title: "So‘rov bloklandi",
            lead: "Denali veb-ilova xavfsizlik devori {host} saytiga yuborilgan bu so‘rovni to‘xtatdi.",
            explain: "So‘rov saytga hujumga o‘xshadi. Agar oddiy amal bajarayotgan bo‘lsangiz, bu xato bo‘lishi mumkin: quyidagi qadamlar odatda yordam beradi.",
            todo: "Nima qilish mumkin",
            steps: &[
                "Bir daqiqa kuting va qayta urinib ko‘ring.",
                "VPN, proksi yoki brauzer kengaytmalarini o‘chirib, qayta urinib ko‘ring.",
                "Hali ham bloklanyaptimi? Quyidagi murojaat raqamini sayt egasiga yuboring.",
            ],
            reference: "Murojaat raqami",
            time: "Vaqt",
            ip: "IP manzilingiz",
            site: "Sayt",
            copy: "Nusxalash",
            copied: "Nusxalandi",
            retry: "Qayta urinish",
            home: "Bosh sahifa",
            contact: "Aloqa",
            by: "Denali veb-ilova xavfsizlik devori himoyasida",
        },
        (Lang::Uz, true) => Texts {
            title: "Javob yuborilmadi",
            lead: "Denali veb-ilova xavfsizlik devori {host} saytining javobini to‘xtatib qoldi.",
            explain: "Sahifada saytdan tashqariga chiqmasligi kerak bo‘lgan ma’lumot (masalan, karta raqamlari yoki kalitlar) bor edi, shuning uchun u yuborilmadi.",
            steps: &[
                "Keyinroq qayta urinib ko‘ring.",
                "Bu sahifa kerak bo‘lsa, quyidagi murojaat raqamini sayt egasiga yuboring.",
            ],
            ..texts(Lang::Uz, false)
        },
        (Lang::Ru, false) => Texts {
            lang: "ru",
            title: "Запрос заблокирован",
            lead: "Межсетевой экран веб-приложений Denali остановил этот запрос к {host}.",
            explain: "Запрос был похож на атаку на сайт. Если вы делали что-то обычное, это может быть ошибкой: шаги ниже обычно помогают.",
            todo: "Что можно сделать",
            steps: &[
                "Подождите минуту и попробуйте снова.",
                "Отключите VPN, прокси или расширения браузера и повторите.",
                "Всё ещё заблокировано? Отправьте код ниже владельцу сайта.",
            ],
            reference: "Код обращения",
            time: "Время",
            ip: "Ваш IP",
            site: "Сайт",
            copy: "Копировать",
            copied: "Скопировано",
            retry: "Повторить",
            home: "На главную",
            contact: "Связаться",
            by: "Под защитой межсетевого экрана Denali",
        },
        (Lang::Ru, true) => Texts {
            title: "Ответ не отправлен",
            lead: "Межсетевой экран веб-приложений Denali задержал ответ сайта {host}.",
            explain: "Страница содержала данные, которые не должны покидать сайт (например, номера карт или ключи), поэтому она не была отправлена.",
            steps: &[
                "Попробуйте позже.",
                "Если страница нужна, отправьте код ниже владельцу сайта.",
            ],
            ..texts(Lang::Ru, false)
        },
    }
}

/// UTC time of an event from its id (`core::new_event_id` starts with 12 hex digits of Unix ms).
fn event_time(event_id: &str) -> Option<String> {
    let ms = u64::from_str_radix(event_id.get(..12)?, 16).ok()?;
    let t = crate::audit::export::rfc3339(ms);
    Some(format!("{} UTC", t.get(..19)?.replace('T', " ")))
}

fn page_html(
    event_id: &str,
    b: Option<&BrandingConfig>,
    l: Lang,
    withheld: bool,
    v: Visit,
) -> String {
    let t = texts(l, withheld);
    let code = if withheld { 502 } else { 403 };
    let accent = b.and_then(|b| b.accent.as_deref()).unwrap_or("#2563eb");
    let host = crate::net::host::normalized_host(v.host);
    let host_html = if host.is_empty() {
        "this site".to_string()
    } else {
        format!("<b>{}</b>", esc(&host))
    };
    let lead = esc(t.lead).replace("{host}", &host_html);
    let org = b.and_then(|b| b.name.as_deref()).map(esc);
    let brand = match (b.and_then(|b| b.logo_url.as_deref()), &org) {
        (Some(u), _) => format!(
            "<img class=logo src=\"{}\" alt=\"{}\">",
            esc(u),
            org.clone().unwrap_or_default()
        ),
        (None, Some(n)) => format!("<span class=org>{n}</span>"),
        (None, None) => format!("<span class=den>{MARK}<span>Denali</span></span>"),
    };
    let message = b
        .and_then(|b| b.message.as_deref())
        .map(|m| format!("<p class=msg>{}</p>", esc(m)))
        .unwrap_or_default();
    let mut contacts = Vec::new();
    if let Some(e) = b.and_then(|b| b.support_email.as_deref()) {
        contacts.push(format!(
            "<a href=\"mailto:{}?subject={}\">{}</a>",
            esc(e),
            esc(&format!("{} {event_id}", t.reference)).replace(' ', "%20"),
            esc(e)
        ));
    }
    if let Some(u) = b.and_then(|b| b.support_url.as_deref()) {
        contacts.push(format!("<a href=\"{}\">{}</a>", esc(u), esc(u)));
    }
    let contact = if contacts.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=contact>{}: {}</p>",
            t.contact,
            contacts.join(" · ")
        )
    };
    let steps: String = t.steps.iter().map(|s| format!("<li>{s}</li>")).collect();
    let mut facts = String::new();
    if let Some(time) = event_time(event_id) {
        facts.push_str(&format!("<div><dt>{}</dt><dd>{time}</dd></div>", t.time));
    }
    if !v.client_ip.is_empty() {
        facts.push_str(&format!(
            "<div><dt>{}</dt><dd>{}</dd></div>",
            t.ip,
            esc(v.client_ip)
        ));
    }
    if !host.is_empty() {
        facts.push_str(&format!(
            "<div><dt>{}</dt><dd>{}</dd></div>",
            t.site,
            esc(&host)
        ));
    }
    let big_mark = MARK.replace("width=\"20\" height=\"20\"", "width=\"30\" height=\"30\"");
    let footer = match &org {
        Some(n) => format!("{n} · {MARK}<span>{}</span>", t.by),
        None => format!("{MARK}<span>{}</span>", t.by),
    };
    format!(
        "<!doctype html><html lang={lang}><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
<meta name=robots content=noindex><title>{code} · {title}</title><style>\
:root{{--bg:#eef1f6;--card:#fff;--ink:#101828;--muted:#5b6577;--line:#e4e8ef;--soft:#f5f7fb;--accent:{accent}}}\
@media (prefers-color-scheme:dark){{:root{{--bg:#0b0f17;--card:#121826;--ink:#e8ecf3;--muted:#9aa4b5;--line:#243044;--soft:#0f1522}}}}\
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;\
padding:24px 16px;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif}}\
main{{width:100%;max-width:520px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:28px 28px 24px;\
box-shadow:0 12px 32px rgba(16,24,40,.08);border-top:4px solid var(--accent)}}\
.top{{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}}\
.den{{display:inline-flex;align-items:center;gap:7px;font-weight:700;letter-spacing:.2px;color:var(--accent)}}.den span{{color:var(--ink)}}\
.org{{font-weight:700}}.logo{{max-height:36px;max-width:180px}}\
.badge{{font:600 12px/1 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--accent);border:1px solid var(--line);background:var(--soft);padding:6px 9px;border-radius:999px}}\
.icon{{width:60px;height:60px;border-radius:14px;display:grid;place-items:center;background:var(--soft);color:var(--accent);margin-bottom:14px}}\
h1{{font-size:24px;line-height:1.25;margin:0 0 8px}}p{{margin:0 0 12px;color:var(--muted)}}.lead{{color:var(--ink)}}.msg{{color:var(--ink);font-weight:500}}\
h2{{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:18px 0 8px}}\
ol{{margin:0 0 6px;padding-left:20px;color:var(--ink)}}li{{margin:3px 0}}\
.ref{{margin-top:18px;border:1px solid var(--line);background:var(--soft);border-radius:12px;padding:14px 16px}}\
.ref .k{{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}}\
.ref .v{{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:4px}}\
#ref{{font:600 15px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all;user-select:all}}\
button,.btn{{font:600 14px system-ui,sans-serif;border-radius:10px;padding:10px 16px;cursor:pointer;text-decoration:none;display:inline-block;text-align:center}}\
#cp{{padding:6px 10px;font-size:13px;background:var(--card);color:var(--ink);border:1px solid var(--line)}}\
dl{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px 16px;margin:12px 0 0}}dl div{{min-width:0}}\
dt{{font-size:12px;color:var(--muted)}}dd{{margin:0;font:13px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}}\
.actions{{display:flex;gap:10px;margin-top:20px}}.actions .btn{{flex:1}}\
.primary{{background:var(--accent);color:#fff;border:1px solid var(--accent)}}.ghost{{background:transparent;color:var(--ink);border:1px solid var(--line)}}\
.contact a,a{{color:var(--accent)}}footer{{display:flex;align-items:center;gap:7px;color:var(--muted);font-size:13px}}footer svg{{color:var(--accent)}}\
</style></head><body><main role=main>\
<div class=top>{brand}<span class=badge>{code}</span></div>\
<div class=icon>{big_mark}</div><h1>{title}</h1><p class=lead>{lead}</p><p>{explain}</p>{message}\
<h2>{todo}</h2><ol>{steps}</ol>{contact}\
<div class=ref><div class=k>{reference}</div><div class=v><span id=ref>{id}</span>\
<button id=cp type=button data-label=\"{copy}\" data-ok=\"{copied}\">{copy}</button></div><dl>{facts}</dl></div>\
<div class=actions><a class=\"btn ghost\" href=\"/\">{home}</a><a class=\"btn primary\" href=\"\">{retry}</a></div>\
</main><footer>{footer}</footer><script>{PAGE_SCRIPT}</script></body></html>",
        lang = t.lang,
        title = t.title,
        explain = t.explain,
        todo = t.todo,
        reference = t.reference,
        copy = t.copy,
        copied = t.copied,
        home = t.home,
        retry = t.retry,
        id = esc(event_id),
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
        let html = block_html(
            "abc<1>",
            b,
            Lang::Uz,
            Visit {
                host: "shop.example.uz",
                client_ip: "203.0.113.9",
            },
        );
        assert!(
            html.contains("So‘rov bloklandi")
                && html.contains("Shop &lt;UZ&gt;")
                && html.contains("abc&lt;1&gt;")
        );
        assert!(html.contains("mailto:help@shop.uz") && html.contains("#ff0000"));
        assert!(!html.contains("<UZ>"));
        assert!(
            html.contains("Denali veb-ilova xavfsizlik devori") && html.contains("203.0.113.9")
        );
        // Without branding the page names Denali at the top; the time comes from the event id.
        let plain = block_html(
            "019b2a3c4d5e0011223344556677",
            None,
            Lang::En,
            Visit::default(),
        );
        assert!(plain.contains(">Denali</span>") && plain.contains("Protected by Denali"));
        assert!(plain.contains(" UTC</dd>"), "{plain}");
        // The copy script is the one the policy allows.
        let script = plain
            .split("<script>")
            .nth(1)
            .unwrap()
            .split("</script>")
            .next()
            .unwrap();
        use base64::Engine as _;
        use sha2::Digest as _;
        let h = base64::engine::general_purpose::STANDARD
            .encode(sha2::Sha256::digest(script.as_bytes()));
        assert!(page_csp().contains(&h));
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
