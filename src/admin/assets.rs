//! The web console, embedded in the binary. Served under `/assets/` (plus `/` and `/favicon.svg`).

macro_rules! assets {
    ($($path:literal => $ctype:literal),* $(,)?) => {
        /// (served path below /assets/, bytes, content type)
        pub static ASSETS: &[(&str, &[u8], &str)] = &[
            $(($path, include_bytes!(concat!("../../assets/dashboard/", $path)), $ctype)),*
        ];
    };
}

assets! {
    "css/app.css" => "text/css; charset=utf-8",
    "js/app.js" => "text/javascript; charset=utf-8",
    "js/lib.js" => "text/javascript; charset=utf-8",
    "js/charts.js" => "text/javascript; charset=utf-8",
    "js/geo.js" => "text/javascript; charset=utf-8",
    "js/scopes.js" => "text/javascript; charset=utf-8",
    "js/views/overview.js" => "text/javascript; charset=utf-8",
    "js/views/threatmap.js" => "text/javascript; charset=utf-8",
    "js/views/bots.js" => "text/javascript; charset=utf-8",
    "js/views/analytics.js" => "text/javascript; charset=utf-8",
    "js/views/rules.js" => "text/javascript; charset=utf-8",
    "js/views/reports.js" => "text/javascript; charset=utf-8",
    "js/views/settings.js" => "text/javascript; charset=utf-8",
    "js/views/nodes.js" => "text/javascript; charset=utf-8",
    "img/w_sunrise.svg" => "image/svg+xml",
    "img/w_ocean.svg" => "image/svg+xml",
    "img/w_hawaii.svg" => "image/svg+xml",
    "img/w_cosmos.svg" => "image/svg+xml",
    "img/w_hills.svg" => "image/svg+xml",
    "img/w_cyber.svg" => "image/svg+xml",
    "img/worldmap.svg" => "image/svg+xml",
    "fonts/PlusJakartaSans-Variable.woff2" => "font/woff2",
    "fonts/JetBrainsMono-Variable.woff2" => "font/woff2",
    "fonts/OFL-PlusJakartaSans.txt" => "text/plain; charset=utf-8",
    "fonts/OFL-JetBrainsMono.txt" => "text/plain; charset=utf-8",
}

pub const INDEX_HTML: &[u8] = include_bytes!("../../assets/dashboard/index.html");
pub const FAVICON: &[u8] = include_bytes!("../../assets/dashboard/favicon.svg");

pub fn get(path: &str) -> Option<(&'static [u8], &'static str)> {
    ASSETS.iter().find(|a| a.0 == path).map(|a| (a.1, a.2))
}

pub fn total_bytes() -> usize {
    ASSETS.iter().map(|a| a.1.len()).sum::<usize>() + INDEX_HTML.len() + FAVICON.len()
}
