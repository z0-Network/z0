//! Optional operator configuration `<datadir>/z0d.json` (node policy only; consensus parameters
//! stay in network.json):
//!
//! ```json
//! {
//!   "proxy": "127.0.0.1:9050",
//!   "peers": [
//!     { "addr": "203.0.113.7:9931", "pubkey": "<64-hex identity fingerprint>" },
//!     { "addr": "abcdef...xyz.onion:9931" }
//!   ],
//!   "dandelion": { "enabled": true, "epoch_secs": 600, "fluff_probability": 0.25,
//!                  "embargo_base_secs": 15, "embargo_mean_extra_secs": 3 }
//! }
//! ```
//!
//! * `proxy`: SOCKS5 proxy for every outbound peer connection (Tor's SocksPort). `--proxy` on the
//!   command line overrides it.
//! * `peers`: outbound peers to keep connected, added to the command-line peers. `pubkey` pins
//!   the peer: the connection is refused unless the peer proves that identity (the fingerprint
//!   z0d logs at start, or the full hex ML-DSA-87 public key). Inbound peers are never pinned.
//! * `dandelion`: payment relay parameters (`crate::dandelion`); all fields optional.
//! * `seeds` (same form as `peers`): bootstrap peers, used only while the node knows too few
//!   others (`crate::p2p` discovery). `discovery` (default true), `outbound` (default 8),
//!   `advertise` (`auto`, `off` or `host:port`) and `upnp` (default false) as the z0d options
//!   of the same names.
//! * `archive` (default false) and `prune_depth`: as `--archive` and `--prune-depth`
//!   (`crate::prune`); `prune_depth` also prunes under the finalized height.

use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use crate::dandelion::DandelionParams;
use crate::p2p::PeerTarget;
use crate::transport::{fingerprint, parse_fingerprint, IDENTITY_KEY_BYTES};

pub const CONFIG_FILE: &str = "z0d.json";

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub addr: String,
    /// Identity fingerprint (64 hex) or full ML-DSA-87 public key (hex).
    #[serde(default)]
    pub pubkey: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DandelionConfig {
    pub enabled: Option<bool>,
    pub epoch_secs: Option<u64>,
    pub fluff_probability: Option<f64>,
    pub embargo_base_secs: Option<u64>,
    pub embargo_mean_extra_secs: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub dandelion: DandelionConfig,
    /// Bootstrap peers, dialed only while too few other peers are known (`--seed`).
    #[serde(default)]
    pub seeds: Vec<PeerConfig>,
    /// Learn and dial peers from the address book (default true; `--no-discovery`).
    #[serde(default)]
    pub discovery: Option<bool>,
    /// Outbound peers to keep from the address book (default 8; `--outbound`).
    #[serde(default)]
    pub outbound: Option<usize>,
    /// `auto`, `off` or `host:port` (`--advertise`).
    #[serde(default)]
    pub advertise: Option<String>,
    /// Ask the router to open the P2P port (`--upnp`).
    #[serde(default)]
    pub upnp: Option<bool>,
    /// Keep every block with its proofs (`--archive`; default false: `crate::prune`).
    #[serde(default)]
    pub archive: Option<bool>,
    /// Blocks below the tip before proofs may be dropped (`--prune-depth`).
    #[serde(default)]
    pub prune_depth: Option<u64>,
}

fn targets(list: &[PeerConfig]) -> Result<Vec<PeerTarget>, String> {
    list.iter()
        .map(|p| {
            let mut t = PeerTarget::parse(&p.addr)?;
            if let Some(k) = &p.pubkey {
                let k = k.trim();
                t.pin = Some(if k.len() == 2 * IDENTITY_KEY_BYTES {
                    fingerprint(&hex::decode(k).map_err(|_| format!("peer {}: pubkey is not hex", p.addr))?)
                } else {
                    parse_fingerprint(k)?
                });
            }
            Ok(t)
        })
        .collect()
}

impl NodeConfig {
    pub fn seed_targets(&self) -> Result<Vec<PeerTarget>, String> {
        targets(&self.seeds)
    }

    /// `<dir>/z0d.json`, or the defaults if it does not exist.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(CONFIG_FILE);
        match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn peer_targets(&self) -> Result<Vec<PeerTarget>, String> {
        targets(&self.peers)
    }

    pub fn dandelion_params(&self) -> Result<DandelionParams, String> {
        let d = DandelionParams::default();
        let c = &self.dandelion;
        let p = DandelionParams {
            enabled: c.enabled.unwrap_or(d.enabled),
            epoch: c.epoch_secs.map_or(d.epoch, Duration::from_secs),
            fluff_probability: c.fluff_probability.unwrap_or(d.fluff_probability),
            embargo_base: c.embargo_base_secs.map_or(d.embargo_base, Duration::from_secs),
            embargo_mean_extra: c.embargo_mean_extra_secs.map_or(d.embargo_mean_extra, Duration::from_secs),
        };
        if !(0.0..=1.0).contains(&p.fluff_probability) {
            return Err("dandelion.fluff_probability must be within 0..=1".into());
        }
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parses_pins_proxy_and_dandelion() {
        let id = crate::transport::Identity::generate().unwrap();
        let json = serde_json::json!({
            "proxy": "127.0.0.1:9050",
            "peers": [
                {"addr": "10.0.0.1:9931", "pubkey": hex::encode(id.fingerprint())},
                {"addr": "10.0.0.2:9931", "pubkey": hex::encode(id.public_key())},
                {"addr": "x.onion:9931"}
            ],
            "dandelion": {"fluff_probability": 0.2, "epoch_secs": 60}
        });
        let c: NodeConfig = serde_json::from_value(json).unwrap();
        let t = c.peer_targets().unwrap();
        assert_eq!(t[0].pin, Some(id.fingerprint()));
        assert_eq!(t[1].pin, Some(id.fingerprint()), "a full public key pins its fingerprint");
        assert_eq!(t[2].pin, None);
        let d = c.dandelion_params().unwrap();
        assert_eq!((d.fluff_probability, d.epoch, d.embargo_base), (0.2, Duration::from_secs(60), Duration::from_secs(15)));
        assert!(serde_json::from_value::<NodeConfig>(serde_json::json!({"allowlist": []})).is_err());
        let bad: NodeConfig = serde_json::from_value(serde_json::json!({"dandelion": {"fluff_probability": 2.0}})).unwrap();
        assert!(bad.dandelion_params().is_err());
        assert_eq!(NodeConfig::load(Path::new("/nonexistent-z0")).unwrap(), NodeConfig::default());
        let d: NodeConfig = serde_json::from_value(serde_json::json!({
            "seeds": [{"addr": "seed1.example:9931", "pubkey": hex::encode(id.fingerprint())}],
            "discovery": false, "outbound": 4, "advertise": "off", "upnp": true
        }))
        .unwrap();
        assert_eq!(d.seed_targets().unwrap()[0].pin, Some(id.fingerprint()));
        assert_eq!((d.discovery, d.outbound, d.advertise.as_deref(), d.upnp), (Some(false), Some(4), Some("off"), Some(true)));
        let p: NodeConfig = serde_json::from_value(serde_json::json!({"archive": true, "prune_depth": 50000})).unwrap();
        assert_eq!((p.archive, p.prune_depth), (Some(true), Some(50000)));
    }
}
