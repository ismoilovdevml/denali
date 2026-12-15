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
    "js/map.js" => "text/javascript; charset=utf-8",
    "js/agents.js" => "text/javascript; charset=utf-8",
    "js/anomaly.js" => "text/javascript; charset=utf-8",
    "js/world.js" => "text/javascript; charset=utf-8",
    "js/scopes.js" => "text/javascript; charset=utf-8",
    "js/investigate.js" => "text/javascript; charset=utf-8",
    "js/views/events.js" => "text/javascript; charset=utf-8",
    "js/views/hosts.js" => "text/javascript; charset=utf-8",
    "js/views/health.js" => "text/javascript; charset=utf-8",
    "js/views/traffic.js" => "text/javascript; charset=utf-8",
    "js/views/alerts.js" => "text/javascript; charset=utf-8",
    "js/views/apis.js" => "text/javascript; charset=utf-8",
    "js/views/overview.js" => "text/javascript; charset=utf-8",
    "js/views/threatmap.js" => "text/javascript; charset=utf-8",
    "js/views/bots.js" => "text/javascript; charset=utf-8",
    "js/views/analytics.js" => "text/javascript; charset=utf-8",
    "js/views/rules.js" => "text/javascript; charset=utf-8",
    "js/views/reports.js" => "text/javascript; charset=utf-8",
    "js/views/settings.js" => "text/javascript; charset=utf-8",
    "js/views/nodes.js" => "text/javascript; charset=utf-8",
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

#[cfg(test)]
mod tests {
    /// Every file under assets/dashboard is embedded: a module the console imports but the list
    /// misses is a 404 and a blank page.
    #[test]
    fn every_dashboard_file_is_embedded() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/dashboard");
        let mut stack = vec![root.clone()];
        let mut missing = Vec::new();
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let rel = p
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel == "index.html" || rel == "favicon.svg" || rel.ends_with(".md") {
                    continue;
                }
                if super::get(&rel).is_none() {
                    missing.push(rel);
                }
            }
        }
        assert!(
            missing.is_empty(),
            "add to ASSETS in src/admin/assets.rs: {missing:?}"
        );
    }
}
