//! Pool share pages: the pools listed in `pool-share.json` (docs/explorer.md "Pool share"),
//! their z0 blocks from z0d `getpoolshare`, the treasury revenue per parent coin and the share
//! due, by week (Monday 00:00 UTC).
//!
//! The explorer has no parent-chain nodes. Whether a parent block stayed on its chain and
//! matured comes from the status file of scripts/pool-share.sh --status-out, read again when
//! it changes. A parent block missing from it is `waiting`. The share due is
//! `floor(treasury * share_bps / 10000)` over the week's matured rows of one coin.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{json, Value};
use z0_wallet::WalletError;

use crate::Explorer;

pub const COINS: [&str; 4] = ["DGB", "DOGE", "LTC", "QTC"];
const WEEK: u64 = 7 * 86_400;
/// Heights read again on every sync, so a reorganization below the tip is picked up.
const REREAD: u64 = 100;

pub struct Payment {
    pub week: String,
    pub coin: String,
    pub amount: u64,
    pub txid: String,
}

pub struct Pool {
    pub name: String,
    pub address: String,
    pub paid: Vec<Payment>,
}

pub struct Config {
    pub share_bps: u64,
    pub weeks: u64,
    /// Coin -> transaction link with `{txid}`.
    pub explorers: BTreeMap<String, String>,
    pub decimals: BTreeMap<String, u32>,
    pub pools: Vec<Pool>,
    /// Output of scripts/pool-share.sh --status-out.
    pub status_file: Option<PathBuf>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("pool-share.json: {e}"))?;
        let text_of = |x: &Value, k: &str| x[k].as_str().map(str::to_string).ok_or_else(|| format!("pool-share.json: `{k}` must be text"));
        let mut explorers: BTreeMap<String, String> = crate::config::current().parent_explorers.clone();
        for (c, u) in v["explorers"].as_object().into_iter().flatten() {
            let u = u.as_str().ok_or("pool-share.json: an explorer link must be text")?;
            if !u.starts_with("https://") || !u.contains("{txid}") {
                return Err(format!("pool-share.json: the {c} explorer link must start with https:// and contain {{txid}}"));
            }
            explorers.insert(c.clone(), u.to_string());
        }
        let mut decimals: BTreeMap<String, u32> = [("DGB", 8), ("DOGE", 8), ("LTC", 8), ("QTC", 12)].iter().map(|(c, d)| (c.to_string(), *d)).collect();
        for (c, d) in v["decimals"].as_object().into_iter().flatten() {
            decimals.insert(c.clone(), d.as_u64().filter(|d| *d <= 18).ok_or("pool-share.json: decimals must be 0 to 18")? as u32);
        }
        let mut pools = Vec::new();
        for p in v["pools"].as_array().ok_or("pool-share.json: `pools` must be a list")? {
            let mut paid = Vec::new();
            for x in p["paid"].as_array().into_iter().flatten() {
                let week = text_of(x, "week")?;
                if week_start_of(&week).is_none() {
                    return Err(format!("pool-share.json: week {week} is not a Monday as YYYY-MM-DD"));
                }
                let txid = text_of(x, "txid")?;
                if txid.is_empty() || !txid.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return Err(format!("pool-share.json: txid {txid} must be letters and digits"));
                }
                paid.push(Payment { week, coin: text_of(x, "coin")?, amount: x["amount"].as_u64().ok_or("pool-share.json: `amount` must be a whole number")?, txid });
            }
            pools.push(Pool { name: p["name"].as_str().unwrap_or("").to_string(), address: text_of(p, "address")?, paid });
        }
        Ok(Self {
            share_bps: v["share_bps"].as_u64().unwrap_or(0),
            weeks: v["weeks"].as_u64().unwrap_or(4).clamp(1, 52),
            explorers,
            decimals,
            pools,
            status_file: v["status_file"].as_str().map(PathBuf::from),
        })
    }

    fn link(&self, coin: &str, txid: &str) -> Option<String> {
        self.explorers.get(coin).map(|u| u.replace("{txid}", txid))
    }
}

/// The rows of `getpoolshare` by z0 height, from the first block of the oldest week shown.
#[derive(Default)]
pub struct Cache {
    pub first: Option<(u64, u64)>,
    pub rows: BTreeMap<u64, Vec<Value>>,
    /// Long address of each configured address.
    pub long: BTreeMap<String, String>,
    pub status: Status,
}

/// The status file as last read: parent hash -> entry.
#[derive(Default)]
pub struct Status {
    stamp: Option<(std::time::SystemTime, u64)>,
    pub updated: Option<u64>,
    pub parents: BTreeMap<String, Value>,
}

impl Status {
    fn reload(&mut self, path: &std::path::Path) {
        let Ok(meta) = std::fs::metadata(path) else { return };
        let stamp = (meta.modified().unwrap_or(std::time::UNIX_EPOCH), meta.len());
        if self.stamp == Some(stamp) {
            return;
        }
        self.stamp = Some(stamp);
        let Some(v) = std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) else { return };
        self.updated = v["updated"].as_u64();
        self.parents = v["parents"].as_object().into_iter().flatten().map(|(h, e)| (h.to_ascii_lowercase(), e.clone())).collect();
    }

    /// (status, treasury amount, entry) of one row.
    fn of(&self, row: &Value) -> (&'static str, Option<u64>, Value) {
        let e = row["parent_hash"].as_str().and_then(|h| self.parents.get(&h.to_ascii_lowercase()));
        let e = e.filter(|e| e["chain"] == row["parent_chain"]).cloned().unwrap_or(Value::Null);
        let status = match e["status"].as_str() {
            Some("matured") => "matured",
            Some("orphaned") => "orphaned",
            _ => "waiting",
        };
        (status, row["treasury_amount"].as_u64().or(e["amount"].as_u64()), e)
    }
}

/// Monday 00:00 UTC of the week holding `t`.
pub fn week_start(t: u64) -> u64 {
    let day = t / 86_400;
    (day - (day + 3) % 7) * 86_400
}

pub fn week_label(t: u64) -> String {
    crate::html::utc(week_start(t))[..10].to_string()
}

fn week_start_of(label: &str) -> Option<u64> {
    let p: Vec<u64> = label.split('-').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let &[y, m, d] = p.as_slice() else { return None };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || y < 1970 {
        return None;
    }
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468;
    let t = days * 86_400;
    (week_start(t) == t && week_label(t) == label).then_some(t)
}

fn share(amount: u64, bps: u64) -> u64 {
    (u128::from(amount) * u128::from(bps) / 10_000) as u64
}

#[derive(Default, Clone)]
struct Sums {
    treasury: BTreeMap<String, u64>,
    pending: BTreeMap<String, u64>,
    waiting: u64,
}

impl Sums {
    fn add(&mut self, status: &str, amount: Option<u64>, coin: &str) {
        match (status, amount) {
            ("matured", Some(a)) => *self.treasury.entry(coin.to_string()).or_default() += a,
            ("matured", None) => *self.pending.entry(coin.to_string()).or_default() += 1,
            ("waiting", _) => self.waiting += 1,
            _ => {}
        }
    }

    /// Matured treasury and share due per coin, matured rows without an amount per coin, and
    /// the rows still waiting.
    fn json(&self, bps: u64) -> Value {
        let get = |m: &BTreeMap<String, u64>| -> BTreeMap<&str, u64> { COINS.iter().map(|c| (*c, m.get(*c).copied().unwrap_or(0))).collect() };
        let t = get(&self.treasury);
        let d: BTreeMap<&str, u64> = t.iter().map(|(c, a)| (*c, share(*a, bps))).collect();
        json!({"treasury": t, "due": d, "pending": get(&self.pending), "waiting": self.waiting})
    }
}

impl Explorer {
    fn first_height_at(&self, time: u64, tip: u64) -> Result<u64, WalletError> {
        let at = |h: u64| -> Result<u64, WalletError> { Ok(self.call("getblocksummary", json!({"from": h, "count": 1}))?["blocks"][0]["time"].as_u64().unwrap_or(0)) };
        let (mut lo, mut hi) = (1, tip + 1);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if at(mid)? < time {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    /// Bring the pool share rows up to the tip. Without a config it does nothing.
    pub fn pool_sync(&self) -> Result<(), WalletError> {
        let Some(cfg) = &self.pool_share else { return Ok(()) };
        if let Some(path) = &cfg.status_file {
            self.pool_cache.lock().unwrap().status.reload(path);
        }
        let tip = self.call("getinfo", json!({}))?["height"].as_u64().unwrap_or(0);
        let since = week_start(self.now()).saturating_sub((cfg.weeks - 1) * WEEK);
        let mut cache = self.pool_cache.lock().unwrap();
        for p in &cfg.pools {
            if !cache.long.contains_key(&p.address) {
                if let Ok(r) = self.call("resolveaddress", json!({"address": p.address})) {
                    if let Some(a) = r["address"].as_str() {
                        cache.long.insert(p.address.clone(), a.to_string());
                    }
                }
            }
        }
        let first = match cache.first {
            Some((t, h)) if t == since => h,
            _ => {
                let h = self.first_height_at(since, tip)?;
                cache.first = Some((since, h));
                h
            }
        };
        cache.rows = cache.rows.split_off(&first);
        let mut from = cache.rows.keys().next_back().map_or(first, |h| (h + 1).saturating_sub(REREAD).max(first));
        while from <= tip {
            let r = self.call("getpoolshare", json!({"from_height": from, "to_height": tip}))?;
            let mut got: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
            for row in r["rows"].as_array().into_iter().flatten() {
                got.entry(row["height"].as_u64().unwrap_or(0)).or_default().push(row.clone());
            }
            let last = r["to_height"].as_u64().unwrap_or(tip);
            cache.rows.retain(|h, _| *h < from || *h > last);
            cache.rows.extend(got);
            match r["next_height"].as_u64() {
                Some(n) if n > from => from = n,
                _ => break,
            }
        }
        let _ = cache.rows.split_off(&(tip + 1));
        Ok(())
    }

    fn pool_by(&self, key: &str) -> Option<&Pool> {
        let cfg = self.pool_share.as_ref()?;
        let cache = self.pool_cache.lock().unwrap();
        cfg.pools.iter().find(|p| p.address == key || cache.long.get(&p.address).is_some_and(|l| l == key))
    }

    /// The configured pool's rows with a known parent coin, oldest first, each with its status,
    /// treasury amount and status file entry.
    fn pool_rows(&self, pool: &Pool) -> Vec<(Value, &'static str, Option<u64>, Value)> {
        let cache = self.pool_cache.lock().unwrap();
        let long = cache.long.get(&pool.address).cloned().unwrap_or_else(|| pool.address.clone());
        cache
            .rows
            .values()
            .flatten()
            .filter(|r| r["pool_address"].as_str() == Some(long.as_str()) && r["parent_chain"].is_string())
            .map(|r| {
                let (status, amount, entry) = cache.status.of(r);
                (r.clone(), status, amount, entry)
            })
            .collect()
    }

    fn checked(&self) -> Value {
        json!(self.pool_cache.lock().unwrap().status.updated)
    }

    fn paid_json(&self, cfg: &Config, p: &Payment) -> Value {
        json!({"week": p.week, "coin": p.coin, "amount": p.amount, "decimals": cfg.decimals.get(&p.coin), "txid": p.txid, "url": cfg.link(&p.coin, &p.txid)})
    }

    pub fn page_pools(&self) -> Result<Value, WalletError> {
        let (info, supply) = (self.call("getinfo", json!({}))?, self.call("getsupply", json!({}))?);
        let _ = self.pool_sync();
        let week = week_label(self.now());
        let Some(cfg) = &self.pool_share else {
            return Ok(json!({"chrome": self.chrome_public(&info, &supply), "configured": false, "week": week, "share_bps": Value::Null, "checked": Value::Null, "coins": COINS, "decimals": {}, "pools": []}));
        };
        let pools: Vec<Value> = cfg
            .pools
            .iter()
            .map(|p| {
                let mut s = Sums::default();
                let mut heights = std::collections::BTreeSet::new();
                for (r, status, amount, _) in self.pool_rows(p).iter().filter(|r| week_label(r.0["time"].as_u64().unwrap_or(0)) == week) {
                    heights.insert(r["height"].as_u64());
                    s.add(status, *amount, r["parent_chain"].as_str().unwrap_or(""));
                }
                let mut v = s.json(cfg.share_bps);
                let paid: BTreeMap<&str, u64> = COINS.iter().map(|c| (*c, p.paid.iter().filter(|x| x.coin == *c).map(|x| x.amount).sum())).collect();
                v["name"] = json!(p.name);
                v["address"] = json!(p.address);
                v["blocks"] = json!(heights.len());
                v["paid"] = json!(paid);
                v
            })
            .collect();
        Ok(json!({"chrome": self.chrome_public(&info, &supply), "configured": true, "week": week, "share_bps": cfg.share_bps, "checked": self.checked(), "coins": COINS, "decimals": cfg.decimals, "pools": pools}))
    }

    pub fn page_pool(&self, key: &str) -> Result<Value, WalletError> {
        let (info, supply) = (self.call("getinfo", json!({}))?, self.call("getsupply", json!({}))?);
        let _ = self.pool_sync();
        let (Some(cfg), Some(pool)) = (&self.pool_share, self.pool_by(key)) else {
            return Err(WalletError::Node("pool not found".into()));
        };
        let rows = self.pool_rows(pool);
        let mut weeks: BTreeMap<String, (Sums, std::collections::BTreeSet<u64>)> = BTreeMap::new();
        let now = self.now();
        for i in 0..cfg.weeks {
            weeks.entry(week_label(week_start(now).saturating_sub(i * WEEK))).or_default();
        }
        for p in &pool.paid {
            weeks.entry(p.week.clone()).or_default();
        }
        for (r, status, amount, _) in &rows {
            let w = weeks.entry(week_label(r["time"].as_u64().unwrap_or(0))).or_default();
            w.1.insert(r["height"].as_u64().unwrap_or(0));
            w.0.add(status, *amount, r["parent_chain"].as_str().unwrap_or(""));
        }
        let weeks: Vec<Value> = weeks
            .iter()
            .rev()
            .map(|(w, (s, heights))| {
                let mut v = s.json(cfg.share_bps);
                v["week"] = json!(w);
                v["blocks"] = json!(heights.len());
                v["paid"] = json!(pool.paid.iter().filter(|p| &p.week == w).map(|p| self.paid_json(cfg, p)).collect::<Vec<_>>());
                v
            })
            .collect();
        let blocks: Vec<Value> = rows
            .iter()
            .rev()
            .map(|(r, status, amount, e)| {
                json!({
                    "height": r["height"], "z0_hash": r["z0_hash"], "time": r["time"], "family": r["family"], "coin": r["parent_chain"], "position": r["position"],
                    "parent_hash": r["parent_hash"], "status": status, "confirmations": e["confirmations"], "maturity": e["maturity"], "treasury": amount,
                    "share": amount.filter(|_| *status == "matured").map(|a| share(a, cfg.share_bps)),
                })
            })
            .collect();
        let long = self.pool_cache.lock().unwrap().long.get(&pool.address).cloned();
        Ok(json!({
            "chrome": self.chrome_public(&info, &supply),
            "name": pool.name,
            "address": pool.address,
            "long_address": long,
            "share_bps": cfg.share_bps,
            "checked": self.checked(),
            "coins": COINS,
            "decimals": cfg.decimals,
            "weeks": weeks,
            "blocks": blocks,
        }))
    }
}
