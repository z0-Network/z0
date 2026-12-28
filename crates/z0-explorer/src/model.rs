//! Page models: for every page, the JSON that the HTML is rendered from and that
//! `/api/page/<name>` serves. Everything comes from z0d's read-only public RPC, the compiled-in
//! emission schedule (`z0-core`) and the explorer's own history store.
//!
//! Only public chain data: a payment is its id, fee, sizes, reference height, nullifiers and
//! output commitments. Reward notes are public (role, amount, recipient address).

use serde_json::{json, Value};
use z0_core::{BaseSchedule, EmissionParams, ISSUANCE_CAP_ATOMIC};
use z0_wallet::WalletError;

use crate::history::{BlockRec, Snapshot};
use crate::{addr, is_hex64, Explorer};

/// Proof families in display order.
pub const FAMILIES: [(&str, &str); 3] = [("sha256d", "SHA256d"), ("scrypt", "Scrypt"), ("qpow", "QPoW")];

/// Blocks fetched at first start (the charts fill in from here on).
pub const BACKFILL_BLOCKS: u64 = 6_000;
/// Most blocks one `sync` call fetches.
pub const SYNC_BATCH_BLOCKS: u64 = 3_000;
/// Seconds between history snapshots.
pub const SNAPSHOT_SECONDS: u64 = 300;
/// Most bonds the Staking page aggregates (the registry is paged, 1000 per call).
pub const MAX_BONDS_SCANNED: u64 = 50_000;

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

/// Burns listed per page on the treasury and supply pages.
const BURNS_PER_PAGE: u64 = 20;

pub fn emission_by_name(name: &str) -> Option<&'static EmissionParams> {
    match name {
        "dev" => Some(EmissionParams::dev()),
        "main" => Some(EmissionParams::main()),
        "test" => Some(EmissionParams::test()),
        _ => None,
    }
}

/// The profile badge: (key, label, note). Main shows none; test and dev keep theirs so their
/// coins are not mistaken for real ones. z0d does not report its profile name yet, so it is
/// derived from the emission profile (`getsupply.emission`) and the network name.
pub fn profile_badge(_network: &str, emission: &str) -> (&'static str, &'static str, &'static str) {
    match emission {
        "main" => ("main", "", ""),
        "test" => ("test", "TESTNET", "test network: coins have no value"),
        _ => ("dev", "DEV", "dev network: coins have no value"),
    }
}

/// The badge of a profile name as z0d reports it (`getinfo` `profile`).
pub fn profile_badge_named(profile: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match profile {
        "main" | "test" => profile_badge("", profile),
        "dev" => profile_badge("", ""),
        _ => return None,
    })
}

/// Expected hashes to find a block at a big-endian hex target: 2^256 / (target + 1).
pub fn expected_hashes(target_hex: &str) -> Option<f64> {
    let bytes = addr::unhex(target_hex)?;
    if bytes.is_empty() || bytes.len() > 40 {
        return None;
    }
    let t = bytes.iter().fold(0f64, |acc, b| acc * 256.0 + f64::from(*b));
    Some(2f64.powi(256) / (t + 1.0))
}

fn base_period(em: &EmissionParams) -> u64 {
    match em.base {
        BaseSchedule::PeriodTable { period_blocks, .. } => period_blocks,
        BaseSchedule::Geometric { interval_blocks, .. } => interval_blocks,
    }
}

/// The split of a base subsidy at `height`: (miner, staking budget, development). 60/30/10,
/// 60/40 once the development share has ended.
pub fn split(em: &EmissionParams, height: u64, subsidy: u64) -> (u64, u64, u64) {
    let a = em.allocation(height, z0_core::Amount::from_atomic(subsidy));
    (a.miner().atomic(), a.staking_budget().atomic(), a.development_maintenance().atomic())
}

/// The base periods from the one holding `height`, `count` of them: (period, first height).
/// A reset starts a period of its own and the periods after it count from the reset height.
pub fn period_starts(em: &EmissionParams, height: u64, count: usize) -> Vec<(u64, u64)> {
    let period = base_period(em);
    let reset = em.base_reset.map(|r| r.height);
    let at = |first: u64| match reset {
        Some(r) if first >= r => ((first - r) / period, first),
        _ => ((first - 1) / period, first),
    };
    let mut first = match reset {
        Some(r) if height >= r => r + (height - r) / period * period,
        _ => height.saturating_sub(1) / period * period + 1,
    };
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(at(first));
        first = match reset {
            Some(r) if first < r && first + period > r => r,
            _ => first + period,
        };
    }
    out
}

/// The next base-subsidy change after the tip: the next interval step, or the reset when it
/// comes first. After a reset the steps count from the reset height.
pub fn reduction(em: &EmissionParams, height: u64) -> Value {
    let period = base_period(em);
    let starts = period_starts(em, height, 2);
    let (k, next_height) = (starts[0].0, starts[1].1);
    let current = em.base_subsidy(height.max(1)).atomic();
    let next = em.base_subsidy(next_height).atomic();
    let blocks_left = next_height - height;
    json!({
        "schedule": match em.base { BaseSchedule::Geometric { .. } => "geometric", BaseSchedule::PeriodTable { .. } => "period-table" },
        "interval_blocks": period,
        "period": k,
        "current_subsidy": current,
        "next_subsidy": next,
        "next_height": next_height,
        "blocks_left": blocks_left,
        "seconds_left": blocks_left * em.block_target_seconds,
        "percent": if current > 0 { Some((current as f64 - next as f64) / current as f64 * 100.0) } else { None },
        "changes": next != current,
    })
}

/// Estimated staking APR in percent: the yearly staking budget over the eligible weight.
pub fn staking_apr(em: &EmissionParams, height: u64, eligible_weight: u64) -> Value {
    let per_block = split(em, height + 1, em.base_subsidy(height + 1).atomic()).1;
    let blocks_per_year = 365 * 86_400 / em.block_target_seconds;
    let percent = (eligible_weight > 0).then(|| per_block as f64 * blocks_per_year as f64 / eligible_weight as f64 * 100.0);
    json!({
        "percent": percent,
        "staking_budget_per_block": per_block,
        "blocks_per_year": blocks_per_year,
        "eligible_weight": eligible_weight,
        "basis": "yearly staking budget at today's subsidy divided by the eligible bonded weight; reached only by a bond that attests in every epoch (unclaimed budget is never issued), and it falls as the subsidy reduces or more weight bonds",
    })
}

impl Explorer {
    /// Bring the history store up to the node's best chain and take a snapshot when one is due.
    /// Returns the number of blocks added. Called by the server's background thread.
    pub fn sync(&self) -> Result<usize, WalletError> {
        let info = self.call("getinfo", json!({}))?;
        let tip = u(&info["height"]);
        // Reorg check: drop stored blocks that are no longer on the best chain.
        for _ in 0..200 {
            let Some((h, id)) = self.history.lock().unwrap().last().map(|b| (b.height, b.id.clone())) else { break };
            let same = h <= tip && self.call("getblocksummary", json!({"from": h, "count": 1}))?["blocks"][0]["id"].as_str() == Some(id.as_str());
            if same {
                break;
            }
            self.history.lock().unwrap().rewind(h);
        }
        let mut next = match self.history.lock().unwrap().last() {
            Some(b) => b.height + 1,
            None => tip.saturating_sub(BACKFILL_BLOCKS - 1),
        };
        let stop = tip.min(next.saturating_add(SYNC_BATCH_BLOCKS - 1));
        let mut added = 0;
        while next <= stop {
            let from = stop.min(next + 99);
            let page = self.call("getblocksummary", json!({"from": from, "count": from - next + 1}))?;
            let mut rows: Vec<Value> = page["blocks"].as_array().cloned().unwrap_or_default();
            rows.reverse();
            if rows.first().map(|r| u(&r["height"])) != Some(next) || rows.len() as u64 != from - next + 1 {
                break; // the tip moved under us; the next sync continues
            }
            for r in rows {
                let height = u(&r["height"]);
                let mut payment_ids = Vec::new();
                if u(&r["payments"]) > 0 {
                    if let Ok(b) = self.call("getblockinfo", json!({"height": height})) {
                        payment_ids = b["payments"].as_array().map(|a| a.iter().filter_map(|p| p["id"].as_str().map(str::to_string)).collect()).unwrap_or_default();
                    }
                }
                self.history.lock().unwrap().push_block(BlockRec {
                    height,
                    id: r["id"].as_str().unwrap_or("").to_string(),
                    time: u(&r["time"]),
                    family: r["family"].as_str().map(str::to_string),
                    payments: u(&r["payments"]),
                    stake: u(&r["stake"]),
                    size: u(&r["size"]),
                    fees: u(&r["fees"]),
                    miner: r["miner"].as_u64(),
                    target: r["target_hex"].as_str().map(str::to_string),
                    payment_ids,
                });
                added += 1;
            }
            next = from + 1;
        }
        let now = self.now();
        let due = self.history.lock().unwrap().last_snapshot().is_none_or(|s| now >= s.time + SNAPSHOT_SECONDS);
        if due {
            let supply = self.opt("getsupply", json!({}));
            let staking = self.opt("getstakinginfo", json!({}));
            self.history.lock().unwrap().push_snapshot(Snapshot {
                time: now,
                height: tip,
                finalized: u(&info["finalized_height"]),
                mempool: u(&info["mempool"]),
                eligible_weight: u(&staking["eligible_weight"]),
                bonds: u(&staking["bonds"]),
                issued: u(&supply["issued"]),
                burned: u(&supply["burned"]),
            });
        }
        Ok(added)
    }

    /// What every page header shows.
    fn chrome(&self, info: &Value, supply: &Value) -> Value {
        let network = info["network"].as_str().unwrap_or("");
        let emission = supply["emission"].as_str().unwrap_or("");
        // The node's own profile when it reports one; else derived from the names.
        let (key, label, note) = info["profile"].as_str().and_then(profile_badge_named).unwrap_or_else(|| profile_badge(network, emission));
        json!({"network": network, "profile": key, "badge": label, "profile_note": note, "emission": emission, "height": info["height"], "now": self.now()})
    }

    pub(crate) fn chrome_public(&self, info: &Value, supply: &Value) -> Value {
        self.chrome(info, supply)
    }

    fn base(&self) -> Result<(Value, Value, Option<&'static EmissionParams>), WalletError> {
        let info = self.call("getinfo", json!({}))?;
        let supply = self.call("getsupply", json!({}))?;
        let em = emission_by_name(supply["emission"].as_str().unwrap_or("dev"));
        Ok((info, supply, em))
    }

    fn history_cover(&self) -> Value {
        let now = self.now();
        let h = self.history.lock().unwrap();
        match (h.first(), h.last()) {
            (Some(a), Some(b)) => json!({
                "blocks": h.len(),
                "from_height": a.height,
                "to_height": b.height,
                "from_time": a.time,
                "covers_seconds": now.saturating_sub(a.time),
                // The whole last day is known when the window starts before it or at the chain start.
                "covers_24h": a.time + 86_400 <= now || a.height <= 1,
            }),
            _ => json!({"blocks": 0, "covers_seconds": 0, "covers_24h": false}),
        }
    }

    /// The families this network mines: those seen in the history or named by an active
    /// anchor chain; all three under mainnet rules.
    fn families(&self, anchors: &Value, em: Option<&EmissionParams>) -> Vec<&'static str> {
        let h = self.history.lock().unwrap();
        let since = self.now().saturating_sub(7 * 86_400);
        let recent = h.blocks_since(since);
        let seen: Vec<&'static str> = FAMILIES
            .iter()
            .filter(|(key, _)| {
                em.is_some_and(|e| e.has_premine_or_founders_hint())
                    || recent.iter().any(|b| b.family.as_deref() == Some(*key))
                    || anchors["chains"].as_array().is_some_and(|c| c.iter().any(|x| x["active"] == true && x["families"].as_array().is_some_and(|f| f.iter().any(|n| n.as_str() == Some(*key)))))
            })
            .map(|(key, _)| *key)
            .collect();
        // Nothing known yet (no history, no registry): list every family rather than none.
        if seen.is_empty() { FAMILIES.iter().map(|f| f.0).collect() } else { seen }
    }

    fn algorithm_stats(&self, info: &Value, anchors: &Value, em: Option<&EmissionParams>) -> Vec<Value> {
        let now = self.now();
        // Blocks since genesis per family, when z0d names its `family_blocks` entries.
        let total = |key: &str| -> Option<u64> {
            let i = info["family_names"].as_array()?.iter().position(|n| n.as_str() == Some(key))?;
            info["family_blocks"][i].as_u64()
        };
        // Spacing in force for each family (30 s x active families on main), when z0d reports
        // it; else the emission profile's value with every family mining.
        let spacing = |key: &str| -> Option<u64> {
            let i = info["family_names"].as_array()?.iter().position(|n| n.as_str() == Some(key))?;
            info["family_spacing_seconds"][i].as_u64()
        };
        let families = self.families(anchors, em);
        let h = self.history.lock().unwrap();
        let day = h.blocks_since(now.saturating_sub(86_400));
        let window = match h.first() {
            Some(a) if a.height > 1 => now.saturating_sub(a.time).min(86_400),
            Some(_) => now.saturating_sub(day.first().map_or(now, |b| b.time)).clamp(1, 86_400),
            None => 0,
        };
        let total_day = day.iter().filter(|b| b.family.is_some()).count() as u64;
        families
            .iter()
            .map(|key| {
                let mine: Vec<&&BlockRec> = day.iter().filter(|b| b.family.as_deref() == Some(*key)).collect();
                let n = mine.len() as u64;
                let hour = mine.iter().filter(|b| b.time + 3600 >= now).count();
                let work: Option<f64> = (n > 0).then(|| mine.iter().map(|b| b.target.as_deref().and_then(expected_hashes)).sum::<Option<f64>>()).flatten();
                let last = h.blocks().rev().find(|b| b.family.as_deref() == Some(*key));
                let difficulty = last.and_then(|b| b.target.as_deref()).and_then(expected_hashes);
                json!({
                    "family": key,
                    "label": FAMILIES.iter().find(|f| f.0 == *key).map(|f| f.1),
                    "blocks_24h": n,
                    "blocks_1h": hour,
                    "share_24h_percent": (total_day > 0).then(|| n as f64 * 100.0 / total_day as f64),
                    "average_spacing_seconds": (n > 0 && window > 0).then(|| window as f64 / n as f64),
                    "target_spacing_seconds": spacing(key).or(em.map(|e| e.family_block_target_seconds())),
                    "blocks_total": total(key),
                    "last_height": last.map(|b| b.height),
                    "last_time": last.map(|b| b.time),
                    // Expected hashes per block at the family's latest target, and the rate that
                    // found the last day's blocks. Null until z0d reports block targets.
                    "difficulty": difficulty,
                    "hashrate": work.filter(|_| window > 0).map(|w| w / window as f64),
                })
            })
            .collect()
    }

    fn block_time(&self, em: Option<&EmissionParams>) -> Value {
        let now = self.now();
        let h = self.history.lock().unwrap();
        let last = h.last_n(101);
        let recent = (last.len() >= 2).then(|| (last[last.len() - 1].time.saturating_sub(last[0].time)) as f64 / (last.len() - 1) as f64);
        let day = h.blocks_since(now.saturating_sub(86_400));
        let day_avg = (day.len() >= 2).then(|| (day[day.len() - 1].time.saturating_sub(day[0].time)) as f64 / (day.len() - 1) as f64);
        json!({"target_seconds": em.map(|e| e.block_target_seconds), "recent_seconds": recent, "recent_blocks": last.len().saturating_sub(1), "day_seconds": day_avg, "day_blocks": day.len()})
    }

    /// Hourly block counts per family for the last `hours`.
    fn blocks_per_hour(&self, hours: u64) -> Vec<Value> {
        let now = self.now();
        let start = (now / 3600 + 1 - hours) * 3600;
        let h = self.history.lock().unwrap();
        let mut buckets = vec![[0u64; 3]; hours as usize];
        let mut work = vec![[Some(0f64); 3]; hours as usize];
        for b in h.blocks_since(start) {
            let (Some(f), i) = (FAMILIES.iter().position(|x| Some(x.0) == b.family.as_deref()), ((b.time - start) / 3600) as usize) else { continue };
            if i < buckets.len() {
                buckets[i][f] += 1;
                work[i][f] = work[i][f].zip(b.target.as_deref().and_then(expected_hashes)).map(|(a, w)| a + w);
            }
        }
        let known = h.first().map_or(now, |b| if b.height <= 1 { 0 } else { b.time });
        buckets
            .iter()
            .zip(&work)
            .enumerate()
            .map(|(i, (c, w))| {
                let t = start + 3600 * i as u64;
                json!({
                    "time": t,
                    // Hours before the history window are unknown, not zero.
                    "known": t + 3600 > known,
                    "sha256d": c[0], "scrypt": c[1], "qpow": c[2],
                    "hashrate": {"sha256d": w[0].filter(|_| c[0] > 0).map(|x| x / 3600.0), "scrypt": w[1].filter(|_| c[1] > 0).map(|x| x / 3600.0), "qpow": w[2].filter(|_| c[2] > 0).map(|x| x / 3600.0)},
                })
            })
            .collect()
    }

    /// Daily payment and stake transaction counts for the last `days`.
    fn activity_per_day(&self, days: u64) -> Vec<Value> {
        let now = self.now();
        let start = (now / 86_400 + 1 - days) * 86_400;
        let h = self.history.lock().unwrap();
        let mut buckets = vec![(0u64, 0u64, 0u64); days as usize];
        for b in h.blocks_since(start) {
            let i = ((b.time - start) / 86_400) as usize;
            if i < buckets.len() {
                buckets[i].0 += b.payments;
                buckets[i].1 += b.stake;
                buckets[i].2 += u64::from(b.family.is_some());
            }
        }
        let known = h.first().map_or(now, |b| if b.height <= 1 { 0 } else { b.time });
        buckets.iter().enumerate().map(|(i, (p, s, n))| json!({"time": start + 86_400 * i as u64, "known": start + 86_400 * (i as u64 + 1) > known, "payments": p, "stake": s, "blocks": n})).collect()
    }

    pub fn page_home(&self) -> Result<Value, WalletError> {
        let (info, supply, em) = self.base()?;
        let height = u(&info["height"]);
        let finality = self.opt("getfinality", json!({}));
        let staking = self.opt("getstakinginfo", json!({}));
        let anchors = self.opt("getanchorstate", json!({}));
        let mempool = self.opt("getmempool", json!({}));
        let latest = self.call("getblocksummary", json!({"count": 12}))?;
        let finalized = u(&info["finalized_height"]);
        let weight = u(&staking["eligible_weight"]);
        let issued = u(&supply["issued"]);
        let burned = u(&supply["burned"]);
        let payments: Vec<Value> = self.history.lock().unwrap().latest_payments(10).into_iter().map(|(id, h, t)| json!({"id": id, "height": h, "time": t})).collect();
        Ok(json!({
            "chrome": self.chrome(&info, &supply),
            "tip": {"height": height, "id": info["tip"], "time": latest["blocks"][0]["time"]},
            "finality": {
                "finalized_height": finalized,
                "blocks_behind_tip": height.saturating_sub(finalized),
                "mode": finality["mode"],
                "enabled": finality["enabled"],
                "active": finality["active"],
                "justified_height": finality["justified_height"],
                "depth_hint_height": finality["depth_hint_height"],
            },
            "block_time": self.block_time(em),
            "algorithms": self.algorithm_stats(&info, &anchors, em),
            "history": self.history_cover(),
            "staking": {
                "enabled": staking["enabled"],
                "epoch": em.map(|e| e.staking_epoch(height)),
                "eligible_weight": weight,
                "bonds": staking["bonds"],
                "apr": em.map(|e| staking_apr(e, height, weight)),
            },
            "supply": {
                "cap": supply["max_supply"].as_u64().unwrap_or(ISSUANCE_CAP_ATOMIC),
                "issued": issued,
                "burned": burned,
                "circulating": issued.saturating_sub(burned),
                "issued_percent": issued as f64 * 100.0 / ISSUANCE_CAP_ATOMIC as f64,
            },
            "reduction": em.map(|e| reduction(e, height)),
            "mempool": {"count": mempool["count"].as_u64().or(info["mempool"].as_u64()), "bytes": mempool["bytes"]},
            "latest_blocks": self.tag_blocks(&latest["blocks"]),
            "latest_payments": payments,
            "charts": {"blocks_per_hour": self.blocks_per_hour(48), "activity_per_day": self.activity_per_day(14)},
        }))
    }

    /// Block rows with `transactions` (payments and stake transactions) and `pool`: the name the
    /// pool writes into the parent coinbase, else the configured pool whose payout address the
    /// block pays, `Solo` for any other address, null when the node does not say.
    fn tag_blocks(&self, blocks: &Value) -> Value {
        let mut rows: Vec<Value> = blocks.as_array().cloned().unwrap_or_default();
        for r in &mut rows {
            r["transactions"] = json!(u(&r["payments"]) + u(&r["stake"]));
        }
        if rows.is_empty() {
            return Value::Array(rows);
        }
        let heights: Vec<u64> = rows.iter().map(|r| u(&r["height"])).collect();
        let (lo, hi) = (*heights.iter().min().unwrap(), *heights.iter().max().unwrap());
        let mut tags: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
        let headers = self.opt("getheaders", json!({"from": lo.max(1), "count": (hi - lo.max(1) + 1).min(500)}));
        for x in headers["headers"].as_array().into_iter().flatten() {
            if let (Some(h), Some(name)) = (x["height"].as_u64(), x["seal"].as_str().and_then(coinbase_pool)) {
                tags.insert(h, name);
            }
        }
        let share = self.opt("getpoolshare", json!({"from_height": lo, "to_height": hi}));
        let mut paid: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
        for x in share["rows"].as_array().into_iter().flatten() {
            if let (Some(h), Some(a)) = (x["height"].as_u64(), x["pool_address"].as_str()) {
                paid.entry(h).or_insert_with(|| a.to_string());
            }
        }
        let known = share["rows"].is_array();
        let names = self.pool_long_names();
        for r in &mut rows {
            let h = u(&r["height"]);
            if let Some(name) = tags.get(&h) {
                r["pool"] = json!(name);
                continue;
            }
            r["pool"] = match paid.get(&h) {
                Some(a) => json!(names.iter().find(|(_, l)| l == a).map_or("Solo", |(n, _)| n.as_str())),
                None if known && h > 0 => json!("Solo"),
                None => Value::Null,
            };
        }
        Value::Array(rows)
    }

    /// The configured pools with their long payout addresses (short ones resolved once).
    fn pool_long_names(&self) -> Vec<(String, String)> {
        self.pool_names
            .iter()
            .map(|(name, a)| {
                // The node is asked without the lock held, so a slow answer holds up no other page.
                let known = self.pool_long.lock().unwrap().get(a).cloned();
                let long = known.or_else(|| {
                    let l = self.opt("resolveaddress", json!({"address": a}))["address"].as_str().map(str::to_string)?;
                    self.pool_long.lock().unwrap().insert(a.clone(), l.clone());
                    Some(l)
                });
                (name.clone(), long.unwrap_or_else(|| a.clone()))
            })
            .collect()
    }

    pub fn page_blocks(&self, from: Option<u64>, count: u64) -> Result<Value, WalletError> {
        let (info, supply, _) = self.base()?;
        let count = count.clamp(1, 100);
        let page = self.call("getblocksummary", json!({"from": from, "count": count}))?;
        let finality = self.opt("getfinality", json!({}));
        let first = page["blocks"][0]["height"].as_u64().unwrap_or(0);
        let last = page["blocks"].as_array().and_then(|a| a.last()).map_or(0, |b| u(&b["height"]));
        let tip = u(&page["tip_height"]);
        Ok(json!({
            "chrome": self.chrome(&info, &supply),
            "tip_height": tip,
            "finalized_height": page["finalized_height"],
            "justified_height": finality["justified_height"],
            "depth_hint_height": finality["depth_hint_height"],
            "count": count,
            "blocks": self.tag_blocks(&page["blocks"]),
            "newer_from": (first < tip).then(|| tip.min(first + count)),
            "older_from": last.checked_sub(1),
        }))
    }

    pub fn page_block(&self, key: &str) -> Result<Value, WalletError> {
        let block = self.block(key)?;
        let (info, supply, em) = self.base()?;
        let height = u(&block["height"]);
        let finality = self.opt("getfinality", json!({}));
        let justified = finality["justified_height"].as_u64();
        let state = if block["final"] == true {
            "final"
        } else if justified.is_some_and(|j| height <= j) {
            "justified"
        } else if finality["depth_hint_height"].as_u64().is_some_and(|d| height <= d) {
            "settled"
        } else {
            "pending"
        };
        let subsidy = em.filter(|_| height > 0).map(|e| e.base_subsidy(height).atomic());
        let scheduled = subsidy.zip(em).map(|(s, e)| {
            let (m, st, d) = split(e, height, s);
            json!({"base_subsidy": s, "miner": m, "staking_budget": st, "development": d, "founder_each": em.map(|e| e.founder_reward(height).atomic())})
        });
        let rewards_total: u64 = block["rewards"].as_array().map(|a| a.iter().map(|r| u(&r["amount"])).sum()).unwrap_or(0);
        Ok(json!({
            "chrome": self.chrome(&info, &supply),
            "block": block,
            "finality_state": state,
            "previous": height.checked_sub(1),
            "next": (height < u(&info["height"])).then_some(height + 1),
            "rewards_total": rewards_total,
            // Scheduled figures for this height (the ledger clips them only at the cap).
            "scheduled": scheduled,
        }))
    }

    /// A payment id, an output commitment or a nullifier: public facts only.
    pub fn page_tx(&self, key: &str) -> Result<Value, WalletError> {
        if !is_hex64(key) {
            return Err(WalletError::Format("expected a 64-byte hex payment id, commitment or nullifier".into()));
        }
        let k = key.to_ascii_lowercase();
        let (info, supply, _) = self.base()?;
        let chrome = self.chrome(&info, &supply);
        let in_history = self.history.lock().unwrap().payment_height(&k);
        // Beyond the history window: the node's payment index (`gettxstatus {id}`).
        let in_block = in_history.or_else(|| {
            let st = self.opt("gettxstatus", json!({"id": k}));
            if st["found"] == true && st["kind"] == "payment" { st["height"].as_u64() } else { None }
        });
        if let Some(h) = in_block {
            let block = self.call("getblockinfo", json!({"height": h}))?;
            if let Some(p) = block["payments"].as_array().and_then(|a| a.iter().find(|p| p["id"] == k.as_str())) {
                return Ok(json!({"chrome": chrome, "type": "payment", "key": k, "payment": p, "block": {"height": h, "id": block["id"], "time": block["time"], "final": block["final"], "confirmations": block["confirmations"]}}));
            }
        }
        let pool = self.opt("getmempool", json!({}));
        if let Some(e) = pool["entries"].as_array().and_then(|a| a.iter().find(|e| e["id"] == k.as_str())) {
            return Ok(json!({"chrome": chrome, "type": "mempool_payment", "key": k, "entry": e}));
        }
        let mut v = self.tx(&k)?;
        v["chrome"] = chrome;
        Ok(v)
    }

    pub fn page_mining(&self) -> Result<Value, WalletError> {
        let (info, supply, em) = self.base()?;
        let anchors = self.opt("getanchorstate", json!({}));
        let now = self.now();
        let chains: Vec<Value> = anchors["chains"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|c| {
                        let age = c["tip_time"].as_u64().map(|t| now.saturating_sub(t));
                        let max_age = c["max_tip_age"].as_u64();
                        let health = if c["implemented"] == false {
                            "not implemented"
                        } else if c["active"] != true {
                            "inactive"
                        } else if c["tip_height"].is_null() {
                            "no relayed tip"
                        } else if age.zip(max_age).is_some_and(|(a, m)| m > 0 && a > m) {
                            "stale"
                        } else {
                            "fresh"
                        };
                        json!({
                            "id": c["id"], "name": c["name"], "ticker": c["ticker"], "families": c["families"],
                            "parent": c["parent"], "cochild_aux_chain_id": c["cochild_aux_chain_id"],
                            "active": c["active"], "implemented": c["implemented"],
                            "tip_height": c["tip_height"], "tip_hash": c["tip_hash"], "tip_time": c["tip_time"],
                            "tip_age_seconds": age, "max_tip_age": max_age, "freshness_n": c["freshness_n"],
                            "next_bits": c["next_bits"], "pooled_headers": c["pooled_headers"], "health": health,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let intervals: Vec<Value> = {
            let h = self.history.lock().unwrap();
            let last = h.last_n(121);
            last.windows(2).map(|w| json!({"height": w[1].height, "seconds": w[1].time.saturating_sub(w[0].time), "family": w[1].family})).collect()
        };
        Ok(json!({
            "chrome": self.chrome(&info, &supply),
            "block_time": self.block_time(em),
            "algorithms": self.algorithm_stats(&info, &anchors, em),
            "history": self.history_cover(),
            // Totals since genesis, in the node's family order, named by `family_names`.
            "family_blocks_total": info["family_blocks"],
            "family_names": info["family_names"],
            "miner_share_per_block": em.map(|e| { let h = u(&info["height"]) + 1; split(e, h, e.base_subsidy(h).atomic()).0 }),
            "anchoring": {"enabled": anchors["enabled"], "required_from": anchors["required_from"], "dev_qpow_unanchored": anchors["dev_qpow_unanchored"], "chains": chains},
            "charts": {"blocks_per_hour": self.blocks_per_hour(48), "block_intervals": intervals},
        }))
    }

    pub fn page_staking(&self) -> Result<Value, WalletError> {
        let (info, supply, em) = self.base()?;
        let height = u(&info["height"]);
        let staking = self.call("getstakinginfo", json!({}))?;
        let finality = self.opt("getfinality", json!({}));
        // The public bond registry, aggregated by denomination and status.
        let mut groups: Vec<(u64, [u64; 4])> = Vec::new();
        let (mut from, mut total, mut scanned, mut slashed) = (0u64, 0u64, 0u64, 0u64);
        while scanned < MAX_BONDS_SCANNED {
            let Ok(page) = self.call("getbonds", json!({"from": from, "count": 1000})) else { break };
            total = u(&page["total"]);
            slashed = page["slashed"].as_array().map_or(0, |a| a.len() as u64);
            let list = page["bonds"].as_array().cloned().unwrap_or_default();
            for b in &list {
                let d = u(&b["denomination"]);
                let s = ["pending", "active", "locked", "exitable"].iter().position(|x| b["status"] == *x).unwrap_or(0);
                match groups.iter_mut().find(|g| g.0 == d) {
                    Some(g) => g.1[s] += 1,
                    None => {
                        let mut c = [0u64; 4];
                        c[s] = 1;
                        groups.push((d, c));
                    }
                }
            }
            scanned += list.len() as u64;
            from += list.len() as u64;
            if list.is_empty() || from >= total {
                break;
            }
        }
        groups.sort();
        let bonds: Vec<Value> = groups
            .iter()
            .map(|(d, c)| {
                let count: u64 = c.iter().sum();
                json!({"denomination": d, "count": count, "weight": d * count, "pending": c[0], "active": c[1], "locked": c[2], "exitable": c[3]})
            })
            .collect();
        let bonded: u64 = groups.iter().map(|(d, c)| d * c.iter().sum::<u64>()).sum();
        let weight = u(&staking["eligible_weight"]);
        let epoch_blocks = em.map_or(u(&staking["epoch_blocks"]).max(1), |e| e.staking_epoch_blocks);
        let window_epoch = staking["attestation_window"]["epoch"].as_u64();
        let tallies: Vec<Value> = staking["tallies"]
            .as_array()
            .map(|a| {
                a.iter()
                    .rev()
                    .take(14)
                    .map(|t| {
                        // The epoch's eligible weight as z0d reports it per tally; from an
                        // older z0d only the open window's (the current eligible weight).
                        let w = t["eligible_weight"].as_u64().or_else(|| (t["epoch"].as_u64() == window_epoch).then_some(weight));
                        let part = w.filter(|w| *w > 0).map(|w| u(&t["weight"]) as f64 * 100.0 / w as f64);
                        json!({"epoch": t["epoch"], "count": t["count"], "weight": t["weight"], "eligible_weight": w, "participation_percent": part})
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Recent checkpoints (finality), newest first.
        let mut checkpoints = Vec::new();
        if finality["enabled"] == true {
            let top = finality["justified_slot"].as_u64().or(finality["final_slot"].as_u64());
            if let Some(top) = top {
                for slot in (top.saturating_sub(7)..=top).rev() {
                    if let Ok(c) = self.call("getcheckpoint", json!({"slot": slot})) {
                        checkpoints.push(c);
                    }
                }
            }
        }
        let series: Vec<Value> = self.history.lock().unwrap().snapshots().rev().take(288).map(|s| json!({"time": s.time, "eligible_weight": s.eligible_weight, "bonds": s.bonds})).collect::<Vec<_>>().into_iter().rev().collect();
        Ok(json!({
            "chrome": self.chrome(&info, &supply),
            "enabled": staking["enabled"],
            "verifier": staking["verifier"],
            "epoch": {
                "number": height / epoch_blocks,
                "blocks": epoch_blocks,
                "block_in_epoch": height % epoch_blocks,
                "blocks_left": epoch_blocks - height % epoch_blocks,
                // What the node itself reports (an older z0d reports the dev epoch on every
                // profile).
                "node_epoch": staking["epoch"],
                "node_epoch_blocks": staking["epoch_blocks"],
                "attestation_window": staking["attestation_window"],
            },
            "weight": {"eligible": weight, "next_epoch_eligible": staking["next_epoch_eligible_weight"], "bonded": bonded},
            "bonds": {"total": total, "scanned": scanned, "slashed": slashed, "by_denomination": bonds},
            "budget": {"open_epochs": staking["open_epochs"], "reserved": staking["reserved_staking"], "claims_issued": supply["issued_by"]["staking_claims"]},
            "tallies": tallies,
            "pool": staking["pool"],
            "apr": em.map(|e| staking_apr(e, height, weight)),
            "finality": {
                "enabled": finality["enabled"], "active": finality["active"], "mode": finality["mode"],
                "tip_height": height,
                "finalized_height": info["finalized_height"],
                "blocks_behind_tip": height.saturating_sub(u(&info["finalized_height"])),
                "justified_slot": finality["justified_slot"], "justified_height": finality["justified_height"],
                "final_slot": finality["final_slot"], "checkpoint_final_height": finality["checkpoint_final_height"],
                "depth_final_height": finality["depth_final_height"], "finality_depth": finality["finality_depth"],
                "period": finality["period"], "period_keys": finality["period_keys"], "denominator": finality["denominator"],
                "registration": finality["registration"], "vote_pool": finality["vote_pool"], "params": finality["params"],
                "checkpoints": checkpoints,
            },
            "charts": {"weight": series},
        }))
    }

    pub fn page_supply(&self) -> Result<Value, WalletError> {
        let (info, supply, em) = self.base()?;
        let height = u(&info["height"]);
        let issued = u(&supply["issued"]);
        let burned = u(&supply["burned"]);
        let by = &supply["issued_by"];
        let roles: Vec<Value> = [
            ("miners", "Miners", u(&by["miner"])),
            ("stakers", "Stakers (claims)", u(&by["staking_claims"])),
            ("development", "Development", u(&by["development"])),
            ("premine", "Premine (launch reserve)", u(&by["premine"])),
        ]
        .iter()
        .map(|(k, l, a)| json!({"role": k, "label": l, "amount": a, "percent_of_issued": (issued > 0).then(|| *a as f64 * 100.0 / issued as f64)}))
        .collect();
        let schedule = em.map(|e| {
            let per_year = 365 * 86_400 / e.block_target_seconds;
            let end = e.emission_end_height();
            let points: Vec<Value> = (0..=120u64)
                .map(|i| {
                    let h = per_year * 30 / 120 * i;
                    let s = e.scheduled_issuance_through(h);
                    let (base, f, p) = (s.base.atomic(), s.founders[0].atomic() + s.founders[1].atomic(), s.premine.atomic());
                    json!({"height": h, "years": i as f64 * 0.25, "total": (base + f + p).min(ISSUANCE_CAP_ATOMIC), "base": base, "founders": f, "premine": p})
                })
                .collect();
            let period = base_period(e);
            let through_tip = e.scheduled_issuance_through(height);
            let scheduled_through_tip = through_tip.base.atomic() + through_tip.founders[0].atomic() + through_tip.founders[1].atomic() + through_tip.premine.atomic();
            let steps: Vec<Value> = period_starts(e, height, 12)
                .into_iter()
                .enumerate()
                .map(|(i, (j, first))| {
                    let s = e.base_subsidy(first).atomic();
                    let (m, st, d) = split(e, first, s);
                    json!({"period": j, "first_height": first, "base_subsidy": s, "miner": m, "staking_budget": st, "development": d, "founder_each": e.founder_reward(first).atomic(), "current": i == 0, "seconds_until": first.saturating_sub(height) * e.block_target_seconds})
                })
                .collect();
            json!({
                "name": e.name,
                "block_target_seconds": e.block_target_seconds,
                "blocks_per_year": per_year,
                "interval_blocks": period,
                "premine": e.genesis_premine_atoms,
                "founder_reward_each": e.founder_reward_atoms,
                "founder_reward_blocks": e.founder_reward_blocks,
                "emission_end_height": end,
                "scheduled_through_tip": scheduled_through_tip,
                "points": points,
                "steps": steps,
            })
        });
        let actual = self.opt("getissuance", json!({"points": 120}));
        Ok(json!({
            "chrome": self.chrome(&info, &supply),
            "height": height,
            "cap": supply["max_supply"].as_u64().unwrap_or(ISSUANCE_CAP_ATOMIC),
            "issued": issued,
            "burned": burned,
            "circulating": issued.saturating_sub(burned),
            "burns": self.burns(&supply, 0),
            "remaining": supply["remaining"],
            "reserved_staking": supply["reserved_staking"],
            "issued_percent": issued as f64 * 100.0 / ISSUANCE_CAP_ATOMIC as f64,
            "roles": roles,
            "fees": supply["fees"],
            "consistent": supply["consistent"],
            "reduction": em.map(|e| reduction(e, height)),
            "schedule": schedule,
            "issuance_history": actual["points"],
        }))
    }

    /// Burns as the Supply and Treasury pages show them: the supply's burned total, both kinds
    /// as separate subtotals, the burn address and the newest burns (`getburns`).
    fn burns(&self, supply: &Value, from: u64) -> Value {
        let burns = self.opt("getburns", json!({"from": from, "count": BURNS_PER_PAGE}));
        let recent = if from == 0 { self.opt("getburns", json!({"count": 1000})) } else { burns.clone() };
        let supported = burns["supported"] == true;
        let series = self.burn_series(supply, &recent["burns"]);
        json!({
            "series": series.iter().map(|(h, b)| json!([h, b])).collect::<Vec<_>>(),
            "supported": supported,
            "burned": supply["burned"],
            "outputs": burns["outputs"],
            "registrations": burns["registrations"],
            "count": burns["count"],
            "burn_address": burns["burn_address"],
            "fees_burned": supply["fees"]["burned"],
            "fee_destination": supply["fees"]["destination"],
            "burn_transactions": if supported {
                json!(format!("{} on the chain", burns["count"].as_u64().unwrap_or_else(|| burns["burns"].as_array().map_or(0, Vec::len) as u64)))
            } else {
                json!("not on this network: burns need notes of version 3 (docs/issuance.md, Burns)")
            },
            "burn_list": burns["burns"],
            "page": {"from": from, "count": BURNS_PER_PAGE, "total": burns["count"]},
        })
    }

    /// Total burned by height: per block the fees the miner did not receive (the fee floor and
    /// registration burns), plus burn outputs. What the history does not cover sits at its start,
    /// so the last point is the burned supply.
    fn burn_series(&self, supply: &Value, list: &Value) -> Vec<(u64, u64)> {
        let Some(em) = emission_by_name(supply["emission"].as_str().unwrap_or("dev")) else { return Vec::new() };
        let mut per_block: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
        let history = self.history.lock().unwrap();
        for b in history.blocks() {
            let Some(miner) = b.miner else { continue };
            if b.height == 0 || b.fees == 0 {
                continue;
            }
            let base = split(em, b.height, em.base_subsidy(b.height).atomic()).0;
            let burned = b.fees.saturating_sub(miner.saturating_sub(base));
            if burned > 0 {
                *per_block.entry(b.height).or_default() += burned;
            }
        }
        for x in list.as_array().into_iter().flatten() {
            if x["kind"] == "output" {
                if let (Some(h), Some(a)) = (x["height"].as_u64(), x["amount"].as_u64()) {
                    *per_block.entry(h).or_default() += a;
                }
            }
        }
        let total = u(&supply["burned"]);
        let counted: u64 = per_block.values().sum();
        let mut sum = total.saturating_sub(counted);
        let start = history.first().map_or(0, |b| b.height);
        let mut out = vec![(start, sum)];
        for (h, a) in per_block {
            sum += a;
            out.push((h, sum));
        }
        out
    }

    pub fn page_treasury(&self, burns_from: u64) -> Result<Value, WalletError> {
        let (info, supply, _) = self.base()?;
        let anchors = self.opt("getanchorstate", json!({}));
        let chains: Vec<Value> = anchors["chains"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|c| {
                        let hex = c["treasury_script_hex"].as_str().unwrap_or("");
                        let ticker = c["ticker"].as_str().unwrap_or("");
                        let (kind, address) = addr::describe_script(ticker, &addr::unhex(hex).unwrap_or_default());
                        json!({
                            "id": c["id"], "name": c["name"], "ticker": ticker, "families": c["families"], "active": c["active"],
                            "treasury_script_hex": hex, "script_kind": kind, "address": address,
                            "treasury_share_ppm": c["treasury_share_ppm"],
                            "treasury_share_percent": c["treasury_share_ppm"].as_u64().map(|p| p as f64 / 10_000.0),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(json!({
            "chrome": self.chrome(&info, &supply),
            "anchoring_enabled": anchors["enabled"],
            "chains": chains,
            // Pre-registry treasury values the node still reports (dev mining rules).
            "legacy": {"sha256d_treasury_script": info["sha256d_treasury_script"], "quantus_treasury_preimage": info["quantus_treasury_preimage"]},
            "burns": self.burns(&supply, burns_from),
            // Null from a z0d without registry updates (docs/governance.md).
            "registry": self.registry(&info),
            "balances": self.treasury_balances(),
        }))
    }

    /// The balances file of scripts/treasury-balances.py, or null when none is configured, it
    /// cannot be read or it is more than two hours old.
    fn treasury_balances(&self) -> Value {
        let Some(path) = &self.treasury_balances else { return Value::Null };
        let Ok(text) = std::fs::read_to_string(path) else { return Value::Null };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { return Value::Null };
        let updated = v["updated"].as_u64().unwrap_or(0);
        if !v["chains"].is_object() || updated + 7200 < self.now() {
            return Value::Null;
        }
        json!({"updated": updated, "age_seconds": self.now().saturating_sub(updated), "chains": v["chains"]})
    }

    pub fn page_network(&self) -> Result<Value, WalletError> {
        let (info, supply, em) = self.base()?;
        let finality = self.opt("getfinality", json!({}));
        let anchors = self.opt("getanchorstate", json!({}));
        Ok(json!({
            "chrome": self.chrome(&info, &supply),
            "network": info["network"],
            "chain_id": info["chain_id"],
            "protocol_version": info["protocol_version"],
            // Null from a z0d older than these fields (docs/explorer.md).
            "node_version": info["version"],
            "profile": info["profile"],
            "peers": info["peers"],
            "explorer_version": env!("CARGO_PKG_VERSION"),
            "genesis_time": info["genesis_time"],
            "height": info["height"],
            "tip": info["tip"],
            "payments_enabled": info["payments"],
            "payment_window": info["payment_window"],
            "anchor_window": info["anchor_window"],
            "validation_tag": info["validation_tag"],
            "aux_chain_id": info["aux_chain_id"],
            "rules": em.map(|e| json!({
                "emission": e.name, "block_target_seconds": e.block_target_seconds, "pow_families": e.pow_families,
                "family_block_target_seconds": e.family_block_target_seconds(), "staking_epoch_blocks": e.staking_epoch_blocks,
                "reward_maturity_blocks": e.reward_maturity_blocks,
                // Null from a z0d older than the active-family spacing rule.
                "active_families": info["active_families"],
            })),
            "finality": {"enabled": finality["enabled"], "active": finality["active"], "mode": finality["mode"], "params": finality["params"], "finality_depth": finality["finality_depth"]},
            "anchoring": {"enabled": anchors["enabled"], "required_from": anchors["required_from"], "chains": anchors["chains"].as_array().map(|a| a.iter().map(|c| json!({"name": c["name"], "ticker": c["ticker"], "active": c["active"]})).collect::<Vec<_>>())},
            "payment_suites": self.opt("getpaymentsuites", json!({}))["suites"],
            "stake_suites": self.opt("getstakesuites", json!({}))["suites"],
            "registry": self.registry(&info),
            "history": self.history_cover(),
        }))
    }

    /// `getregistry` with a time estimate for each pending change (blocks left times the block
    /// time target). Null when the node does not serve it.
    fn registry(&self, info: &Value) -> Value {
        let mut r = self.opt("getregistry", json!({}));
        if !r.is_object() {
            return Value::Null;
        }
        let spacing = info["block_target_seconds"].as_u64().unwrap_or(30);
        if let Some(pending) = r["pending"].as_array_mut() {
            for p in pending {
                let left = p["blocks_left"].as_u64().unwrap_or(0);
                p["eta_seconds"] = json!(left * spacing);
            }
        }
        r
    }
}

/// Whether a profile is a mainnet-rules one (all three families mine from genesis).
trait MainnetHint {
    fn has_premine_or_founders_hint(&self) -> bool;
}

impl MainnetHint for EmissionParams {
    fn has_premine_or_founders_hint(&self) -> bool {
        self.genesis_premine_atoms > 0 || self.founder_reward_atoms > 0
    }
}

/// The pool name in a block seal's parent coinbase: the text a pool writes into its scriptSig,
/// such as `/z0-pool/solopool.site/` (solopool.site) or `/miners.science/`. Our own pool's bare
/// `/z0-pool/` is "z0 pool". None for a Quantus seal or a coinbase without readable text.
pub(crate) fn coinbase_pool(seal_hex: &str) -> Option<String> {
    use z0_mining::btc::{Tx, TxForm};
    let bytes = crate::addr::unhex(seal_hex)?;
    let aux = match z0_mining::Seal::from_bytes(&bytes)? {
        z0_mining::Seal::AuxPow(a) | z0_mining::Seal::ScryptAuxPow(a) => a,
        z0_mining::Seal::Qpow(_) => return None,
    };
    let tx = [TxForm::Segwit, TxForm::Dogecoin, TxForm::Legacy].into_iter().find_map(|f| Tx::from_bytes(&aux.coinbase_tx, f).ok())?;
    pool_tag(&tx.inputs.first()?.script_sig)
}

fn pool_tag(script: &[u8]) -> Option<String> {
    // The merge-mining commitment holds 32 random bytes that can look like text.
    let mut raw = script.to_vec();
    if let Some(at) = raw.windows(4).position(|w| w == [0xfa, 0xbe, 0x6d, 0x6d]) {
        raw.drain(at..(at + 44).min(raw.len()));
    }
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' ');
    let mut best: &[u8] = &[];
    for start in (0..raw.len()).filter(|&i| raw[i] == b'/') {
        let (mut i, mut end) = (start + 1, None);
        loop {
            let seg = raw[i..].iter().take_while(|&&b| word(b)).count();
            if seg < 2 || raw.get(i + seg) != Some(&b'/') {
                break;
            }
            i += seg + 1;
            end = Some(i);
        }
        if let Some(end) = end.filter(|&e| e - start > best.len()) {
            best = &raw[start..end];
        }
    }
    let text = if best.is_empty() {
        let run = raw.split(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))).filter(|r| r.len() >= 4 && r.ends_with(b"/")).max_by_key(|r| r.len())?;
        String::from_utf8_lossy(run).into_owned()
    } else {
        String::from_utf8_lossy(best).into_owned()
    };
    let parts: Vec<&str> = text.split('/').map(str::trim).filter(|p| !p.is_empty()).collect();
    let name = match parts.as_slice() {
        [] => return None,
        ["z0-pool"] => "z0 pool",
        [.., last] if parts.len() > 1 && parts[0] == "z0-pool" => last,
        [first, ..] => first,
    };
    Some(name.chars().take(32).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn pool_names_come_from_the_coinbase_text() {
        let sig = |text: &str| [&[3u8, 0x40, 0x3c, 0x7a, 0x01, 0x2a, 0x47, 0x01][..], text.as_bytes(), &[0, 1, 2]].concat();
        assert_eq!(pool_tag(&sig("/z0-pool/solopool.site/")).as_deref(), Some("solopool.site"));
        assert_eq!(pool_tag(&sig("/z0-pool/")).as_deref(), Some("z0 pool"));
        assert_eq!(pool_tag(&sig("/miners.science/")).as_deref(), Some("miners.science"));
        assert_eq!(pool_tag(&sig("mmU/")).as_deref(), Some("mmU"));
        assert_eq!(pool_tag(&[3, 0x40, 0x3c, 0x7a, 1, 2]), None);
        let commitment = hex::decode("04bc3e7901fabe6d6dbd7ebfaa3a20ea655a13e5d7096c3ee06ec7218f45534385043e76372f10105e04000000000000002f7a302d706f6f6c2f0000190f05020000").unwrap();
        assert_eq!(pool_tag(&commitment).as_deref(), Some("z0 pool"));
    }

    use super::*;

    #[test]
    fn schedule_figures() {
        let main = EmissionParams::main();
        // docs/issuance.md: the reset at 72,000 comes first, then steps of 87,600 from it.
        let r = reduction(main, 1000);
        assert_eq!((u(&r["next_height"]), u(&r["blocks_left"]), u(&r["current_subsidy"]), u(&r["next_subsidy"])), (72_000, 71_000, 1_337_671_661, 892_000_000));
        assert!((r["percent"].as_f64().unwrap() - 33.317).abs() < 0.001);
        assert_eq!(u(&reduction(main, 71_999)["blocks_left"]), 1);
        assert_eq!(u(&reduction(main, 72_000)["next_height"]), 159_600);
        assert_eq!(u(&reduction(main, 159_600)["next_height"]), 247_200);
        assert_eq!(u(&reduction(main, 0)["next_height"]), 72_000);
        assert_eq!(period_starts(main, 1000, 3), [(0, 1), (0, 72_000), (1, 159_600)]);
        assert_eq!(period_starts(main, 72_000, 2), [(0, 72_000), (1, 159_600)]);
        assert_eq!(period_starts(main, 200_000, 1), [(1, 159_600)]);
        // Height 1 split.
        assert_eq!(split(main, 1, 1_337_671_661), (802_602_997, 401_301_498, 133_767_166));
        assert_eq!(split(main, 3_153_601, 1_000), (600, 400, 0));
        // APR: budget per block * blocks per year / weight.
        let apr = staking_apr(main, 0, 1_000_000 * 100_000_000);
        let want = 401_301_498f64 * 1_051_200.0 / 1e14 * 100.0;
        assert!((apr["percent"].as_f64().unwrap() - want).abs() < 1e-9);
        assert!(staking_apr(main, 0, 0)["percent"].is_null());
    }

    #[test]
    fn badges_and_targets() {
        assert_eq!(profile_badge("z0-dev", "dev").0, "dev");
        assert_eq!(profile_badge("my-net", "dev").0, "dev");
        assert_eq!(profile_badge("z0-main", "main").1, "");
        assert_eq!(profile_badge("z0-main", "main").2, "");
        assert_eq!(profile_badge_named("main").unwrap().1, "");
        assert_eq!(profile_badge_named("dev").unwrap().1, "DEV");
        assert_eq!(profile_badge("z0-test", "test").0, "test");
        // 2^224 target: 2^32 expected hashes.
        let t = format!("{:0>64}", format!("1{}", "0".repeat(56)));
        assert!((expected_hashes(&t).unwrap() - 4_294_967_296.0).abs() < 1.0);
        assert!(expected_hashes("zz").is_none());
    }
}
