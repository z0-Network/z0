//! Operator settings of the explorer: `explorer.toml` (see `explorer.toml.example`). Every key is
//! optional; a missing file or key keeps its default.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub site_name: String,
    pub website: String,
    pub docs: String,
    pub pool: String,
    pub social_image: String,
    pub social_description: String,
    pub social_alt: String,
    pub social_handle: String,
    /// Parent chain tickers to transaction URL templates containing `{txid}`.
    pub parent_explorers: BTreeMap<String, String>,
    /// Display labels of the founder reward profiles (`core1`, `core2`).
    pub founder_profile: BTreeMap<String, String>,
    pub sync_seconds: u64,
    pub max_blocks: usize,
    pub max_snapshots: usize,
}

impl Default for Settings {
    fn default() -> Self {
        let map = |items: &[(&str, &str)]| items.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Self {
            site_name: "z0".into(),
            website: "https://z0.network/".into(),
            docs: "https://z0.network/docs/".into(),
            pool: "https://pool.z0.network/".into(),
            social_image: "https://z0.network/assets/z0-og-explorer.png".into(),
            social_description: "Blocks, payments, mining, staking and supply of the z0 network. Public facts only.".into(),
            social_alt: "z0 Explorer. Every block. Public facts only.".into(),
            social_handle: "@z0network".into(),
            parent_explorers: map(&[("DGB", "https://digiexplorer.info/tx/{txid}"), ("DOGE", "https://dogechain.info/tx/{txid}")]),
            founder_profile: map(&[("core1", "Core 1"), ("core2", "Core 2")]),
            sync_seconds: 10,
            max_blocks: 120_000,
            max_snapshots: 20_000,
        }
    }
}

impl Settings {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut s = Self::default();
        let mut table = String::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = |e: &str| format!("explorer.toml line {}: {e}", i + 1);
            if let Some(t) = line.strip_prefix('[') {
                table = t.strip_suffix(']').ok_or_else(|| at("a table header must end with ]"))?.trim().to_string();
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(|| at("expected key = value"))?;
            let (key, value) = (key.trim(), value.trim());
            let text = || unquote(value).ok_or_else(|| at(&format!("{key} must be a quoted text")));
            let number = || value.replace('_', "").parse::<u64>().map_err(|_| at(&format!("{key} must be a whole number")));
            match (table.as_str(), key) {
                ("", "site_name") => s.site_name = text()?,
                ("links", "website") => s.website = text()?,
                ("links", "docs") => s.docs = text()?,
                ("links", "pool") => s.pool = text()?,
                ("social", "image") => s.social_image = text()?,
                ("social", "description") => s.social_description = text()?,
                ("social", "alt") => s.social_alt = text()?,
                ("social", "x_handle") => s.social_handle = text()?,
                ("parent_explorers", ticker) => {
                    let url = text()?;
                    if !url.starts_with("https://") || !url.contains("{txid}") {
                        return Err(at(&format!("the {ticker} link must start with https:// and contain {{txid}}")));
                    }
                    s.parent_explorers.insert(ticker.to_string(), url);
                }
                ("founder_profile", code @ ("core1" | "core2")) => {
                    s.founder_profile.insert(code.to_string(), text()?);
                }
                ("sync", "interval_seconds") => s.sync_seconds = number()?.max(1),
                ("sync", "max_blocks") => s.max_blocks = number()?.max(1) as usize,
                ("sync", "max_snapshots") => s.max_snapshots = number()?.max(1) as usize,
                (t, k) => return Err(at(&format!("unknown setting {}{k}", if t.is_empty() { String::new() } else { format!("{t}.") }))),
            }
        }
        if s.site_name.trim().is_empty() {
            return Err("explorer.toml: site_name must not be empty".into());
        }
        Ok(s)
    }

    /// Reads the file; a file that does not exist gives the defaults.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => Self::parse(&t).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// The label of a founder reward profile code.
    pub fn founder_label(&self, code: &str) -> Option<&str> {
        self.founder_profile.get(code).map(String::as_str)
    }
}

fn unquote(v: &str) -> Option<String> {
    let inner = v.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                _ => return None,
            }
        } else if c == '"' {
            return None;
        } else {
            out.push(c);
        }
    }
    Some(out)
}

static CURRENT: RwLock<Option<Arc<Settings>>> = RwLock::new(None);

/// The settings in effect: the defaults until [`install`] is called.
pub fn current() -> Arc<Settings> {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_else(|| Arc::new(Settings::default()))
}

pub fn install(settings: Settings) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(settings));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_overrides_what_it_names_and_nothing_else() {
        let s = Settings::parse(
            "site_name = \"Demo\"\n# comment\n[links]\nwebsite = \"https://example.org/\"\n[founder_profile]\ncore2 = \"Second\"\n[sync]\ninterval_seconds = 3\nmax_blocks = 50_000\n[parent_explorers]\nLTC = \"https://ltc.example/tx/{txid}\"\n",
        )
        .unwrap();
        assert_eq!((s.site_name.as_str(), s.website.as_str(), s.docs.as_str()), ("Demo", "https://example.org/", Settings::default().docs.as_str()));
        assert_eq!((s.founder_label("core1"), s.founder_label("core2")), (Some("Core 1"), Some("Second")));
        assert_eq!((s.sync_seconds, s.max_blocks, s.max_snapshots), (3, 50_000, 20_000));
        assert_eq!(s.parent_explorers.len(), 3);
    }

    #[test]
    fn a_missing_file_gives_the_defaults() {
        let s = Settings::load(Path::new("/nonexistent/explorer.toml")).unwrap();
        assert_eq!(s, Settings::default());
        assert_eq!((s.founder_label("core1"), s.founder_label("core2")), (Some("Core 1"), Some("Core 2")));
    }

    #[test]
    fn mistakes_are_refused() {
        for bad in ["site_name = Demo", "[links]\nweb = \"x\"", "[parent_explorers]\nDGB = \"http://x/{txid}\"", "[sync]\nmax_blocks = many", "site_name = \"\""] {
            assert!(Settings::parse(bad).is_err(), "{bad}");
        }
    }
}
