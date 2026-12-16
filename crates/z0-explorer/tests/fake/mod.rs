//! A fake z0d for page tests: a deterministic chain described by a few numbers, answering the
//! read-only RPC methods the explorer uses in the shapes `z0-node` answers them
//! (`crates/z0-node/src/rpc.rs`, `explorer.rs`). No node, no proofs, no disk.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use z0_core::EmissionParams;
use z0_wallet::{NodeRpc, WalletError};

pub const Z0: u64 = 100_000_000;

/// The published treasury addresses (docs/parent-anchoring.md section 3) as output scripts.
pub const DGB_SCRIPT: &str = "0014793a6950cd8b390923dbde45e8d1d01357a764f2";
pub const DGB_ADDRESS: &str = "dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9";
pub const DOGE_SCRIPT: &str = "76a9146f0eb21fc9ac9463d96da8dc42e08862c5798af4" /* + 88ac */;
pub const DOGE_ADDRESS: &str = "DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj";

/// The Quantus treasury: its account id and SS58 address.
pub const QTC_ACCOUNT: &str = "3471d7e76f686b1a8fa5e36d8f6f7a13597e5b7b08adb8d03cc3098f4e4014cb";
pub const QTC_ADDRESS: &str = "qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD";

/// The burn address the fake reports (any text: the explorer shows it as it is).
pub const BURN_ADDRESS: &str = "z0main1burnburnburnburnburnburnburnburnburnburnburnburn";

/// Pools in `getpoolshare` rows (long addresses) and a short form of pool A.
pub const POOL_A: &str = "z0main1poolaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const POOL_A_SHORT: &str = "z0s1poolashort";
pub const POOL_B: &str = "z0main1poolbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const POOL_C: &str = "z0main1poolcccccccccccccccccccccccccccccccccccccccccc";
/// Treasury amount of every DigiByte parent (277 DGB) and Dogecoin co-child (10,000 DOGE).
pub const DGB_REWARD: u64 = 27_700_000_000;
pub const DOGE_REWARD: u64 = 1_000_000_000_000;

pub struct Chain {
    pub network: &'static str,
    pub emission: &'static EmissionParams,
    pub genesis_time: u64,
    pub spacing: u64,
    /// Family of block h: `families[h % len]`.
    pub families: Vec<&'static str>,
    /// The tip (tests move it to simulate new blocks and reorgs).
    pub height: AtomicU64,
    /// Bumping this changes the id of every block above `fork_from` (a reorg).
    pub fork: AtomicU64,
    pub fork_from: AtomicU64,
    pub finality_lag: u64,
    /// Staking checkpoints configured (`getfinality.enabled`).
    pub checkpoints: bool,
    pub anchoring: bool,
    /// (denomination in Z0, status).
    pub bonds: Vec<(u64, &'static str)>,
    /// Report `target_hex` per block (a node with the field the explorer is waiting for).
    pub targets: bool,
    /// Report the explorer fields of a newer z0d: `version`, `profile`, `family_names`, `peers`,
    /// block `anchors` and `proof_suite`, profile epochs, tally eligible weights,
    /// `gettxstatus {id}` and `getburns`.
    pub fields: bool,
    /// Burns the node reports with `fields`: (height, kind, atoms), oldest first. Empty = a
    /// network without burns (`supported: false`).
    pub burns: Vec<(u64, &'static str, u64)>,
    pub stake_enabled: bool,
    pub mempool: u64,
    /// Blocks at multiples of 14 carry their payments aggregated under one root proof, and
    /// payments name their suite (a node with aggregation rules).
    pub aggregated: bool,
}

impl Chain {
    /// The dev network as it runs today: dev emission, two families, depth finality, no
    /// anchoring registry.
    pub fn dev(height: u64) -> Self {
        Self {
            network: "z0-dev",
            emission: EmissionParams::dev(),
            genesis_time: 1_900_000_000,
            spacing: 60,
            families: vec!["sha256d", "qpow"],
            height: AtomicU64::new(height),
            fork: AtomicU64::new(0),
            fork_from: AtomicU64::new(u64::MAX),
            finality_lag: 30,
            checkpoints: false,
            anchoring: false,
            bonds: vec![(1_000, "active"), (1_000, "active"), (10_000, "pending")],
            targets: false,
            fields: false,
            burns: vec![],
            stake_enabled: true,
            mempool: 3,
            aggregated: false,
        }
    }

    /// Main (`z0-main`, mainnet rules): emission v2, 30 s blocks, three families, checkpoint
    /// finality, DigiByte / Dogecoin / Quantus anchoring.
    pub fn main(height: u64) -> Self {
        Self {
            network: "z0-main",
            emission: EmissionParams::main(),
            genesis_time: 1_900_000_000,
            spacing: 30,
            families: vec!["sha256d", "scrypt", "qpow"],
            height: AtomicU64::new(height),
            fork: AtomicU64::new(0),
            fork_from: AtomicU64::new(u64::MAX),
            finality_lag: 70,
            checkpoints: true,
            anchoring: true,
            bonds: vec![(1_000, "active"), (1_000, "active"), (1_000, "locked"), (10_000, "active"), (10_000, "exitable"), (100_000, "active"), (100_000, "pending")],
            targets: false,
            fields: false,
            burns: vec![],
            stake_enabled: true,
            mempool: 0,
            aggregated: false,
        }
    }

    pub fn tip(&self) -> u64 {
        self.height.load(Ordering::SeqCst)
    }

    pub fn time(&self, h: u64) -> u64 {
        self.genesis_time + self.spacing * h
    }

    pub fn now(&self) -> u64 {
        self.time(self.tip()) + 7
    }

    pub fn id(&self, h: u64) -> String {
        let fork = if h >= self.fork_from.load(Ordering::SeqCst) { self.fork.load(Ordering::SeqCst) } else { 0 };
        format!("{:0120x}{:08x}", 0xb10c_0000_0000u64 + h, fork)
    }

    pub fn family(&self, h: u64) -> &'static str {
        self.families[(h % self.families.len() as u64) as usize]
    }

    pub fn payments(&self, h: u64) -> u64 {
        if h > 0 && h % 7 == 0 { 2 } else { 0 }
    }

    /// What the node reports as burned: the burns it lists (none without `fields`).
    pub fn burned(&self) -> u64 {
        if self.fields { self.burns.iter().map(|b| b.2).sum() } else { 0 }
    }

    pub fn payment_id(&self, h: u64, i: u64) -> String {
        format!("{:0128x}", 0xfa_0000_0000u64 + h * 16 + i)
    }

    fn split(&self, h: u64) -> (u64, u64, u64) {
        let s = self.emission.base_subsidy(h).atomic();
        let staking = s / 10 * 3 + (s % 10) * 3 / 10;
        (s - staking - s / 10, staking, s / 10)
    }

    fn profile(&self) -> &'static str {
        if self.network == "z0-dev" { "dev" } else { self.emission.name }
    }

    fn epoch_blocks(&self) -> u64 {
        if self.fields { self.emission.staking_epoch_blocks } else { 1440 }
    }

    /// (height, index) of a payment id this chain has.
    fn find_payment(&self, id: &str) -> Option<(u64, u64)> {
        let v = u64::from_str_radix(id.get(id.len().checked_sub(16)?..)?, 16).ok()?.checked_sub(0xfa_0000_0000)?;
        let (h, i) = (v / 16, v % 16);
        (id.len() == 128 && h <= self.tip() && i < self.payments(h) && self.payment_id(h, i) == id).then_some((h, i))
    }

    fn eligible(&self) -> u64 {
        self.bonds.iter().filter(|b| b.1 == "active" || b.1 == "locked").map(|b| b.0 * Z0).sum()
    }

    fn finalized(&self) -> u64 {
        self.tip().saturating_sub(self.finality_lag)
    }

    fn summary_row(&self, h: u64) -> Value {
        if h == 0 {
            return json!({"height": 0, "id": self.id(0), "family": null, "time": self.genesis_time, "miner": 0, "development": 0, "payments": 0, "stake": 0, "fees": 0, "size": 0});
        }
        let (miner, _, dev) = self.split(h);
        let mut row = json!({"height": h, "id": self.id(h), "family": self.family(h), "time": self.time(h), "miner": miner, "development": dev, "payments": self.payments(h), "stake": u64::from(h % 11 == 0), "fees": self.payments(h) * 1000, "size": 1200 + 400 * self.payments(h)});
        if self.targets {
            // 2^224: 2^32 expected hashes per block.
            row["target_hex"] = json!(format!("{:0>64}", format!("1{}", "0".repeat(56))));
        }
        row
    }

    fn block_info(&self, p: &Value) -> Result<Value, String> {
        let h = match (p["height"].as_u64(), p["id"].as_str()) {
            (Some(h), None) => h,
            (None, Some(id)) => (0..=self.tip()).rev().take(5000).find(|h| self.id(*h) == id).ok_or("unknown block id on the best chain")?,
            _ => return Err("give exactly one of height or id".into()),
        };
        if h > self.tip() {
            return Err("height above the tip".into());
        }
        let fin = json!({"confirmations": self.tip() - h + 1, "tip_height": self.tip(), "finalized_height": self.finalized(), "final": h <= self.finalized()});
        let mut b = if h == 0 {
            json!({"height": 0, "id": self.id(0), "family": null, "time": self.genesis_time, "size": 0, "rewards": [], "payments": [], "stake": []})
        } else {
            let (miner, _, dev) = self.split(h);
            let fees = self.payments(h) * 1000;
            let mut rewards = vec![
                json!({"role": "miner", "amount": miner + fees, "address": format!("z0test1miner{}", h % 3), "commitment": format!("{:0128x}", 0xc0_0000_0000u64 + h * 4)}),
                json!({"role": "development", "amount": dev, "address": "z0test1development", "commitment": format!("{:0128x}", 0xc0_0000_0000u64 + h * 4 + 1)}),
            ];
            let founder = self.emission.founder_reward(h).atomic();
            if founder > 0 {
                for i in 0..2u64 {
                    rewards.push(json!({"role": "founder", "profile": format!("core{}", i + 1), "amount": founder, "address": format!("z0test1founder{}", i + 1), "commitment": format!("{:0128x}", 0xc0_0000_0000u64 + h * 4 + 2 + i)}));
                }
            }
            let payments: Vec<Value> = (0..self.payments(h))
                .map(|i| json!({
                    "id": self.payment_id(h, i), "fee": 1000, "statement_bytes": 4321, "proof_bytes": 98_765, "reference_height": h - 1,
                    "nullifiers": [format!("{:0128x}", 0x0f_0000_0000u64 + h * 16 + i)],
                    "commitments": [format!("{:0128x}", 0xcc_0000_0000u64 + h * 16 + i), format!("{:0128x}", 0xcd_0000_0000u64 + h * 16 + i)],
                }))
                .collect();
            let mut stake: Vec<Value> = (0..u64::from(h % 11 == 0)).map(|_| json!({"kind": "attestation", "statement_bytes": 700, "proof_bytes": 55_000})).collect();
            let mut payments = payments;
            let mut b = json!({"height": h, "id": self.id(h), "parent": self.id(h - 1), "family": self.family(h), "time": self.time(h), "size": 1200 + 400 * self.payments(h), "payment_fees": fees});
            if self.fields {
                let suite = if self.checkpoints { 2 } else { 1 };
                payments.iter_mut().chain(stake.iter_mut()).for_each(|x| x["proof_suite"] = json!(suite));
                b["anchors"] = if self.anchoring {
                    json!([{"chain": 2, "chain_name": "Dogecoin", "kind": "cochild", "parent_hash": "d0".repeat(32), "parent_height": 6_000_000 + h}])
                } else {
                    json!([])
                };
            }
            if self.aggregated && !payments.is_empty() {
                let folded = h % 14 == 0;
                for p in &mut payments {
                    p["suite_name"] = json!("PA2-V1");
                    if folded {
                        p["proof_suite"] = json!(0x8002);
                        p["proof_bytes"] = json!(0);
                        p["aggregated"] = json!(true);
                        p["leaf_suite"] = json!(2);
                    }
                }
                if folded {
                    b["aggregate"] = json!({"version": 1, "root_suite": 9, "root_suite_name": "ROOT-V1", "count": payments.len(), "root_proof_bytes": 120_000});
                }
            }
            b["rewards"] = json!(rewards);
            b["payments"] = json!(payments);
            b["stake"] = json!(stake);
            b
        };
        b.as_object_mut().unwrap().extend(fin.as_object().unwrap().clone());
        Ok(b)
    }

    fn issued_at(&self, h: u64) -> (u64, u64, u64, u64, u64) {
        let e = self.emission;
        let base = e.base_issued_through(h).atomic();
        // Miner 60%, development 10%, and a tenth of the staking budget claimed.
        (base / 10 * 6, base / 10, base / 100 * 3, e.genesis_premine_atoms, 2 * e.founder_reward_through(h).atomic())
    }

    fn supply(&self) -> Value {
        let h = self.tip();
        let (miner, dev, claims, premine, founders) = self.issued_at(h);
        let issued = miner + dev + claims + premine + founders;
        let cap = 63_000_000 * Z0;
        json!({
            "height": h, "unit": "atoms (1 Z0 = 100000000)", "emission": self.emission.name, "max_supply": cap, "issued": issued,
            "issued_by": {"miner": miner, "development": dev, "staking_claims": claims, "premine": premine, "founders": [founders / 2, founders / 2]},
            "premine": premine,
            "founders": {"each": founders / 2, "total": founders, "per_founder_total": self.emission.founder_reward_atoms, "blocks": self.emission.founder_reward_blocks},
            "reserved_staking": self.split(h.max(1)).1 * 100,
            "open_staking_epochs": [],
            "unreserved_capacity": cap - issued,
            "remaining": cap - issued,
            "fees": {"total": 14_000, "paid_to_miners": 14_000, "burned": 0, "destination": "miner"},
            "supply_burned": self.burned(), "burned": self.burned(), "circulating": issued - self.burned(), "outstanding": issued, "consistent": true,
        })
    }

    fn staking_info(&self) -> Value {
        let h = self.tip();
        // An older z0d: the dev constant whatever the profile; with `fields`, the profile's.
        let l = self.epoch_blocks();
        let epoch = (h + 1) / l;
        let w = self.eligible();
        let tallies = if self.fields {
            json!([{"epoch": epoch.saturating_sub(1), "count": 3, "weight": w / 2, "eligible_weight": w}, {"epoch": epoch, "count": 2, "weight": w / 2, "eligible_weight": w}])
        } else {
            json!([{"epoch": epoch.saturating_sub(1), "count": 3, "weight": w}, {"epoch": epoch, "count": 2, "weight": w / 2}])
        };
        json!({
            "enabled": self.stake_enabled, "verifier": "sa2", "height": h, "epoch": h / l, "epoch_blocks": l, "next_height": h + 1,
            "attestation_window": {"epoch": epoch, "first_height": epoch * l + 60, "last_height": (epoch + 1) * l - 1},
            "checkpoint_id": null, "snapshot_anchor": null, "eligible_weight": w, "next_epoch_eligible_weight": w + 10_000 * Z0,
            "attestation_context": null,
            "open_epochs": [{"epoch": epoch.saturating_sub(1), "budget": 5_000 * Z0, "claimed": 1_250 * Z0, "unclaimed": 3_750 * Z0}, {"epoch": epoch, "budget": 700 * Z0, "claimed": 0, "unclaimed": 700 * Z0}],
            "reserved_staking": 4_450 * Z0, "total_issued": self.supply()["issued"], "bonds": self.bonds.len(), "slashed": 0,
            "tallies": tallies,
            "pool": 1,
        })
    }

    fn finality(&self) -> Value {
        let tip = self.tip();
        if !self.checkpoints {
            return json!({"enabled": false, "mode": "depth", "finalized_height": self.finalized(), "finality_depth": self.finality_lag});
        }
        let interval = 30;
        let final_slot = self.finalized() / interval;
        json!({
            "enabled": true, "active": true, "params": {"checkpoint_interval": interval, "key_period_blocks": 2880}, "tip_height": tip, "mode": "checkpoint",
            "justified_slot": final_slot + 1, "justified_height": (final_slot + 1) * interval, "final_slot": final_slot,
            "checkpoint_final_height": final_slot * interval, "depth_final_height": tip.saturating_sub(120), "depth_hint_height": tip.saturating_sub(20), "finalized_height": self.finalized(),
            "period": tip / 2880, "period_keys": 5, "denominator": self.eligible(), "vote_target": null,
            "registration": [{"period": tip / 2880 + 1, "duty_id": "ab".repeat(32), "first_height": (tip / 2880) * 2880, "last_height": (tip / 2880 + 1) * 2880 - 1, "deadline_height": (tip / 2880 + 1) * 2880 - 1, "registered": 4}],
            "vote_pool": 2,
        })
    }

    fn checkpoint(&self, p: &Value) -> Result<Value, String> {
        if !self.checkpoints {
            return Err("finality is not configured on this network".into());
        }
        let f = self.finality();
        let (fs, js) = (f["final_slot"].as_u64().unwrap(), f["justified_slot"].as_u64().unwrap());
        let slot = p["slot"].as_u64().unwrap_or(fs);
        let w = self.eligible();
        Ok(json!({
            "slot": slot, "height": slot * 30, "block_id": self.id(slot * 30), "checkpoint_id": "cd".repeat(64),
            "justified": slot <= js, "justified_by_height": slot * 30 + 20, "final": slot <= fs,
            "links": if slot == 0 { json!([]) } else { json!([{"source_slot": slot - 1, "target_slot": slot, "period": 0, "weight": w / 4 * 3, "count": 4, "denominator": w, "quorum": true}]) },
        }))
    }

    fn anchor_state(&self) -> Value {
        if !self.anchoring {
            return json!({"enabled": false});
        }
        let now = self.now();
        let chain = |id: u64, name: &str, ticker: &str, families: Value, script: String, tip: Option<(u64, u64)>| {
            json!({
                "id": id, "name": name, "ticker": ticker, "families": families, "parent": true, "cochild_aux_chain_id": null, "active": true, "implemented": true,
                "tip_hash": format!("{:064x}", 0xa0_0000u64 + id), "tip_height": tip.map(|t| t.0), "tip_time": tip.map(|t| t.1), "next_bits": "1a0fffff",
                "freshness_n": 6, "max_tip_age": 3600, "treasury_script_hex": script, "treasury_share_ppm": 1_000_000, "bip34": true, "pooled_headers": 12,
            })
        };
        json!({"enabled": true, "required_from": 0, "dev_qpow_unanchored": true, "next_height": self.tip() + 1, "chains": [
            chain(1, "DigiByte", "DGB", json!(["sha256d", "scrypt"]), DGB_SCRIPT.into(), Some((24_654_000, now - 40))),
            // A header feed that stopped two hours ago.
            chain(2, "Dogecoin", "DOGE", json!(["scrypt"]), format!("{DOGE_SCRIPT}88ac"), Some((6_100_000, now - 7200))),
            chain(3, "Quantus", "QTC", json!(["qpow"]), QTC_ACCOUNT.into(), None),
        ]})
    }

    /// Pool of block h: A, B and a pool nobody lists, in runs of three blocks.
    pub fn pool_of(&self, h: u64) -> &'static str {
        [POOL_A, POOL_B, POOL_C][(h / 3 % 3) as usize]
    }

    /// `getpoolshare` rows of block h: SHA256d on a DigiByte parent, Scrypt on Litecoin (pool B) or an
    /// unregistered parent with a Dogecoin co-child, QPoW on Quantus (amount from the node).
    pub fn pool_rows(&self, h: u64) -> Vec<Value> {
        let row = |chain: Value, id: Value, position: &str, hash: String, amount: Option<u64>| {
            json!({"height": h, "z0_hash": self.id(h), "time": self.time(h), "family": self.family(h), "pool_address": self.pool_of(h),
                "parent_chain": chain, "parent_chain_id": id, "position": position, "parent_hash": hash, "parent_height": 100 + h,
                "treasury_amount": amount, "amount_source": if amount.is_some() { "coinbase" } else { "from parent node" }})
        };
        match self.family(h) {
            "sha256d" => vec![row(json!("DGB"), json!(1), "parent", format!("{:064x}", 0xd6b0_0000u64 + h), Some(DGB_REWARD))],
            "scrypt" => vec![
                if self.pool_of(h) == POOL_B {
                    row(json!("LTC"), json!(4), "parent", format!("{:064x}", 0x1c00_0000u64 + h), Some(625_000_000))
                } else {
                    row(Value::Null, Value::Null, "parent", format!("{:064x}", 0x1c00_0000u64 + h), Some(1))
                },
                row(json!("DOGE"), json!(2), "cochild", format!("{:064x}", 0xd06e_0000u64 + h), Some(DOGE_REWARD)),
            ],
            _ => vec![row(json!("QTC"), json!(3), "parent", format!("{:064x}", 0x9c00_0000u64 + h), None)],
        }
    }

    pub fn handle(&self, method: &str, p: &Value) -> Result<Value, String> {
        let tip = self.tip();
        match method {
            "getinfo" => {
                let mut info = json!({
                    "network": self.network, "chain_id": "1d".repeat(32), "protocol_version": 1, "height": tip, "tip": self.id(tip),
                    "family_blocks": self.families.iter().map(|_| tip / self.families.len() as u64).collect::<Vec<_>>(), "genesis_time": self.genesis_time,
                    "quantus_treasury_preimage": "ee".repeat(32), "sha256d_treasury_script": "76a914000000000000000000000000000000000000000088ac", "aux_chain_id": 0x7A30,
                    "payments": true, "mempool": self.mempool, "finalized_height": self.finalized(), "payment_window": 20, "anchor_window": 100, "validation_tag": "7a".repeat(32),
                    "staking": {"enabled": self.stake_enabled}, "finality": self.finality(),
                });
                if self.fields {
                    info["version"] = json!("0.1.0 (v0.1.0-7-gabc1234)");
                    info["profile"] = json!(self.profile());
                    info["family_names"] = json!(self.families);
                    // Every family mining: each spaced block time x families.
                    info["active_families"] = json!(self.families.len());
                    info["family_spacing_seconds"] = json!(self.families.iter().map(|_| self.spacing * self.families.len() as u64).collect::<Vec<_>>());
                    info["peers"] = json!({"count": 3, "inbound": 1, "outbound": 2});
                }
                Ok(info)
            }
            "getburns" if self.fields => {
                let total = |kind: &str| self.burns.iter().filter(|b| b.1 == kind).map(|b| b.2).sum::<u64>();
                let from = p["from"].as_u64().unwrap_or(0) as usize;
                let count = p["count"].as_u64().unwrap_or(100).min(1000) as usize;
                let list: Vec<Value> = self
                    .burns
                    .iter()
                    .rev()
                    .skip(from)
                    .take(count)
                    .map(|(h, kind, amount)| json!({"height": h, "payment_id": self.payment_id(*h, 1), "kind": kind, "amount": amount, "final": true}))
                    .collect();
                Ok(json!({
                    "supported": !self.burns.is_empty(),
                    "burned": self.burned(),
                    "supply_burned": self.burned(),
                    "outputs": total("output"),
                    "registrations": total("registration"),
                    "count": self.burns.len(),
                    "burn_address": if self.burns.is_empty() { Value::Null } else { json!(BURN_ADDRESS) },
                    "burns": list,
                }))
            }
            "getblocksummary" => {
                let from = p["from"].as_u64().unwrap_or(tip).min(tip);
                let count = p["count"].as_u64().unwrap_or(20).clamp(1, 100);
                let rows: Vec<Value> = (0..count).filter_map(|k| from.checked_sub(k)).map(|h| self.summary_row(h)).collect();
                Ok(json!({"tip_height": tip, "finalized_height": self.finalized(), "blocks": rows}))
            }
            "getblockinfo" => self.block_info(p),
            "getsupply" => Ok(self.supply()),
            "getissuance" => {
                let points = p["points"].as_u64().unwrap_or(200).clamp(2, 1000);
                let mut hs: Vec<u64> = (0..points).map(|k| k * tip / (points - 1)).collect();
                hs.dedup();
                let list: Vec<Value> = hs.iter().map(|h| { let (m, d, c, pm, f) = self.issued_at(*h); json!({"height": h, "issued": m + d + c + pm + f, "miner": m, "development": d, "premine": pm, "founders": f, "staking_claims": c, "payment_fees": 0}) }).collect();
                Ok(json!({"tip_height": tip, "max_supply": 63_000_000 * Z0, "points": list}))
            }
            "getstakinginfo" => Ok(self.staking_info()),
            "getbonds" => {
                let from = p["from"].as_u64().unwrap_or(0) as usize;
                let count = p["count"].as_u64().unwrap_or(1000).clamp(1, 1000) as usize;
                let list: Vec<Value> = self.bonds.iter().enumerate().skip(from).take(count).map(|(i, (d, st))| json!({"commitment": format!("{:0128x}", 0xb0_0000u64 + i as u64), "denomination": d * Z0, "term_epochs": 30, "creation_epoch": 0, "activation_epoch": 1, "unlock_epoch": 31, "exit_epoch": 38, "height": 10 + i, "status": st})).collect();
                Ok(json!({"total": self.bonds.len(), "from": from, "bonds": list, "slashed": []}))
            }
            "getfinality" => Ok(self.finality()),
            "getcheckpoint" => self.checkpoint(p),
            "getpaymentsuites" => {
                let mut suites = vec![json!({"suite": 1, "name": "OpenVM", "kind": "openvm", "protocol_version": 1, "activation_height": 0, "sunset_height": if self.checkpoints { json!(0) } else { Value::Null }, "digest": "11".repeat(64), "active_next": !self.checkpoints})];
                if self.checkpoints {
                    suites.push(json!({"suite": 2, "name": "PA2-V1", "kind": "payment-air", "protocol_version": 1, "activation_height": 0, "sunset_height": null, "manifest_sha3_512": "22".repeat(64), "params_id": "pa2", "active_next": true}));
                }
                Ok(json!({"next_height": tip + 1, "suites": suites}))
            }
            "getstakesuites" => Ok(json!({"next_height": tip + 1, "suites": [{"suite": 2, "name": "SA2-V1", "kind": "stake-air", "manifest_sha3_512": "33".repeat(64), "params_id": "sa2-main", "protocol_version": 1, "activation_height": 0, "sunset_height": null, "active_next": true}]})),
            "getanchorstate" => Ok(self.anchor_state()),
            "resolveaddress" => {
                let a = p["address"].as_str().unwrap_or("");
                Ok(json!({"found": true, "address": if a == POOL_A_SHORT { POOL_A } else { a }}))
            }
            "getpoolshare" => {
                let from = p["from_height"].as_u64().unwrap_or(1).max(1);
                let to = p["to_height"].as_u64().unwrap_or(tip).min(tip);
                let last = to.min(from + 499);
                let rows: Vec<Value> = (from..=last).flat_map(|h| self.pool_rows(h)).collect();
                Ok(json!({"from_height": from, "to_height": last, "tip_height": tip, "next_height": (last < to).then_some(last + 1), "rows": rows}))
            }
            // A newer z0d: the registry key set, one scheduled treasury change and its history.
            "getregistry" if self.fields => {
                let pending = json!({"sequence": 0, "action": "set_treasury", "detail": {"target": "sha256d", "script": "a914".to_string() + &"5c".repeat(20) + "87"}, "inclusion_height": 1, "activation_height": tip + 100, "blocks_left": 99, "cancelled_at": null, "status": "pending", "id": "77".repeat(64)});
                Ok(json!({
                    "height": tip, "next_height": tip + 1,
                    "governance": {"threshold": 2, "keys": ["a1".repeat(32), "b2".repeat(32), "c3".repeat(32)], "delay": 20_160, "next_sequence": 1},
                    "treasury": {"sha256d_script": "a914".to_string() + &"7a".repeat(20) + "87", "quantus_rewards_preimage": "7a".repeat(32)},
                    "anchor_chains": [],
                    "pending": [pending.clone()],
                    "history": [pending],
                }))
            }
            "getmempool" => {
                let ids: Vec<String> = (0..self.mempool).map(|i| format!("{:0128x}", 0xee_0000u64 + i)).collect();
                Ok(json!({"count": self.mempool, "bytes": self.mempool * 100_000, "ids": ids, "entries": ids.iter().map(|id| json!({"id": id, "reference_height": tip})).collect::<Vec<_>>()}))
            }
            "gettxstatus" => {
                // One known reward commitment (block 5's miner note); everything else is unknown.
                let known = format!("{:0128x}", 0xc0_0000_0000u64 + 5 * 4);
                if let (true, Some(id)) = (self.fields, p["id"].as_str()) {
                    return Ok(match self.find_payment(id) {
                        Some((h, _)) => json!({"found": true, "kind": "payment", "height": h, "block_id": self.id(h), "in_mempool": false, "confirmations": tip - h + 1, "tip_height": tip, "finalized_height": self.finalized(), "final": h <= self.finalized()}),
                        None => json!({"found": false, "kind": "payment", "in_mempool": false, "reference_height": null}),
                    });
                }
                if p["commitment"].as_str() == Some(known.as_str()) {
                    return Ok(json!({"found": true, "kind": "reward_output", "height": 5, "block_id": self.id(5), "confirmations": tip - 4, "tip_height": tip, "finalized_height": self.finalized(), "final": 5 <= self.finalized()}));
                }
                Ok(if p.get("commitment").is_some() { json!({"found": false, "kind": "output"}) } else { json!({"found": false, "kind": "spend", "in_mempool": false, "spent": false}) })
            }
            _ => Err("unknown method".into()),
        }
    }
}

/// The transport the explorer is given: counts calls and can be switched off (node down).
pub struct FakeNode(pub Arc<Chain>, pub Arc<AtomicU64>);

impl NodeRpc for FakeNode {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.handle(method, &params).map_err(WalletError::Node)
    }
}
