//! Public chain data for explorers and exchanges: supply, transaction status, block details and
//! issuance history. Every method is read-only and reveals only what the chain already
//! publishes: reward openings (public by design), statement sizes, fees, nullifiers and output
//! commitments. Nothing here can see payment amounts or parties.
//!
//! Methods (dispatched from `rpc::handle_with`):
//! * `getsupply` -> `{height, max_supply, issued, issued_by: {miner, development,
//!   staking_claims}, reserved_staking, open_staking_epochs, unreserved_capacity, remaining,
//!   fees: {total, paid_to_miners, burned}, outstanding, consistent}` in atoms. Everything comes
//!   from ledger state: `issued`, `reserved_staking` and the fee total from `total_issued`,
//!   `epoch_supply` and `total_fees`; the miner and development issuance of each block from the
//!   budget the ledger computes for it (`epoch_supply_at(h - 1).block_budget(h)`); staking
//!   claims are `issued - miner - development`. The public coinbase openings are checked
//!   against it: the development notes must equal the development issuance, and whatever a
//!   miner note carries above the miner issuance is fees paid to the miner (zero while fees
//!   are burned). `consistent` reports both checks.
//! * `gettxstatus` {commitment} | {nullifier} | {id} -> `{found, kind, height, block_id,
//!   confirmations, tip_height, finalized_height, final, in_mempool}`. `kind` is `reward_output`
//!   or `output` for a commitment, `spend` for a payment nullifier, `payment` for a payment id
//!   (best chain or mempool; a mempool payment adds `reference_height`).
//! * `getblockinfo` {height} | {id} -> one block: header fields, `target_hex` (the family PoW
//!   target the block met, big-endian as in `getblocktemplate`), size (as stored, proofs
//!   included), `proofs_dropped` (the block is kept in digest form: `proof_bytes` are 0), `anchors` (from the seal's
//!   anchor list: `[{chain, chain_name, kind: "parent"|"cochild", parent_hash, parent_height}]`,
//!   `parent_hash` in the byte order of `getanchorstate` `tip_hash`, `parent_height` null when
//!   the header is not relayed), coinbase openings (role, amount, recipient address), and per
//!   payment `{id, fee, proof_suite, statement_bytes, proof_bytes, reference_height,
//!   nullifiers, commitments, suite_name}`, per stake transaction `{kind, proof_suite,
//!   statement_bytes, proof_bytes}`. A block with aggregated payments adds `aggregate`
//!   `{version, root_suite, root_suite_name, count, root_proof_bytes}`, and each aggregated
//!   payment `aggregated: true` and its `leaf_suite` (`proof_suite` stays as in the block).
//! * `getblocksummary` {from?, count? (1..=100, default 20)} -> newest first, one line per block
//!   (with `target_hex`).
//! * `getburns` {from?, count? (<= 1000)} -> `{supported, burned, supply_burned, outputs,
//!   registrations, fees, count, burn_address, burns: [{height, payment_id, kind, amount,
//!   final}]}` newest first. `kind` is `output` (a note to the burn address with a public
//!   opening), `registration` (the burn part of the fee of a payment that registers addresses)
//!   or `fee` (the fee floors of a block's payments, one record per block). `burned` is
//!   `getsupply` `burned` and equals `outputs + registrations + fees`, the sums over the whole
//!   list. `supported` is false on a chain with note version 2, which has no burns.
//! * `getregistrybucket` {bucket (0..4096)} -> `{bucket, registered, root, entries: [{handle,
//!   capability, height, index, final}]}`: every registered capability whose handle starts
//!   with these 12 bits, ascending by handle. `registered` and `root` describe the whole
//!   registry.
//! * `resolveaddress` {address (short or long) | handle} -> `{found, handle, tag, capability,
//!   address, height, index, final}` or `{found: false, handle, tag}`. A caller checks that
//!   the capability hashes to the handle (`z0_relation::registry_handle`) and waits for
//!   `final` before paying.
//! * `getissuance` {points? (2..=1000, default 200)} -> `{tip_height, points: [{height, issued,
//!   miner, development, staking_claims, payment_fees}]}` sampled evenly over the chain.
//! * `getdevfund` {from?, count? (<= 1000)} -> `{total, receipts, list: [{height, amount,
//!   commitment}]}` newest first: the development fund's coinbase notes (public by design).
//!
//! The per-block figures are kept in a process-wide cache keyed by genesis id and checked
//! against the best chain's block ids on every call, so a reorg rewinds it.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{json, Value};
use z0_ledger::issuance::{RewardOpening, RewardRole};
use z0_ledger::{decode_block_body, BlockId, PaymentTx};
use z0_mining::anchor::{AnchorProof, BlockSeal};
use z0_mining::header::ChildHeader;
use z0_mining::parents::ProofFamily;
use z0_mining::Seal;
use z0_relation::{Digest64, PaymentStatement};

use crate::Node;

#[derive(Clone)]
struct BlockRec {
    id: BlockId,
    /// Issuance of this block's coinbase (the ledger's budget for it).
    miner: u64,
    development: u64,
    /// What the coinbase notes carry: the miner note (issuance plus any fees paid to the
    /// miner) and the development note.
    miner_paid: u64,
    development_paid: u64,
    payment_fees: u64,
    nullifiers: Vec<Digest64>,
    payment_ids: Vec<Digest64>,
    dev_notes: Vec<(Digest64, u64)>,
}

struct Index {
    genesis: BlockId,
    blocks: Vec<BlockRec>,
    /// Cumulative (miner issuance, development issuance, payment fees, fees paid to miners,
    /// coinbase mismatches) through each height.
    cumulative: Vec<(u64, u64, u64, u64, u64)>,
    by_nullifier: HashMap<Digest64, u64>,
    /// Payment id -> height on the best chain (one entry per mined payment).
    by_payment: HashMap<Digest64, u64>,
}

impl Default for BlockRec {
    fn default() -> Self {
        Self {
            id: [0; 64],
            miner: 0,
            development: 0,
            miner_paid: 0,
            development_paid: 0,
            payment_fees: 0,
            nullifiers: Vec::new(),
            payment_ids: Vec::new(),
            dev_notes: Vec::new(),
        }
    }
}

impl Default for Index {
    fn default() -> Self {
        Self { genesis: [0; 64], blocks: Vec::new(), cumulative: Vec::new(), by_nullifier: HashMap::new(), by_payment: HashMap::new() }
    }
}

static CACHE: Mutex<Vec<Index>> = Mutex::new(Vec::new());

fn family_name(f: ProofFamily) -> &'static str {
    match f {
        ProofFamily::Sha256dAuxPow => "sha256d",
        ProofFamily::QuantusQpow => "qpow",
        ProofFamily::ScryptAuxPow => "scrypt",
    }
}

fn record(n: &Node, h: u64) -> Option<BlockRec> {
    if h == 0 {
        return Some(BlockRec { id: n.chain().ledger().genesis_id(), ..BlockRec::default() });
    }
    let (id, body, digest) = n.best_body_digests_at(h)?;
    let mut r = BlockRec { id, ..BlockRec::default() };
    let budget = n.chain().ledger().epoch_supply_at(h - 1)?.block_budget(h).ok()?;
    r.miner = budget.miner().atomic();
    r.development = budget.development_maintenance().atomic();
    let openings = n.chain().ledger().expand_reward_openings(&body.reward_openings).unwrap_or_else(|_| body.reward_openings.clone());
    for (i, raw) in openings.iter().enumerate() {
        let Ok(o) = RewardOpening::from_bytes(raw) else { continue };
        match o.role {
            RewardRole::Miner => r.miner_paid += o.amount,
            RewardRole::Development => {
                r.development_paid += o.amount;
                if let Some(c) = body.reward_outputs.get(i) {
                    r.dev_notes.push((*c, o.amount));
                }
            }
            // Refused by consensus in the coinbase (staking is paid by claims).
            RewardRole::Staking => {}
            // Emission v2: exact by consensus, reported from the profile (`supply`).
            RewardRole::Founder | RewardRole::LaunchReserve => {}
            // Paid out of credits that were counted when they were issued.
            RewardRole::Claim => {}
        }
    }
    for (p, d) in body.payments.iter().zip(&digest.payments) {
        r.payment_ids.push(z0_ledger::payment_id_from_digests(&d.statement, &d.proof, d.reference_height, d.suite));
        if let Ok(s) = PaymentStatement::from_bytes(&p.statement) {
            r.payment_fees += s.native_fee.atomic();
            r.nullifiers.extend(s.input_nullifiers.iter().copied());
        }
    }
    Some(r)
}

/// Run `f` on the cache entry of this node's chain, brought up to its best chain.
fn with_index<T>(n: &Node, f: impl FnOnce(&Index) -> T) -> T {
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let genesis = n.chain().ledger().genesis_id();
    let pos = match cache.iter().position(|i| i.genesis == genesis) {
        Some(p) => p,
        None => {
            cache.push(Index { genesis, ..Index::default() });
            cache.len() - 1
        }
    };
    let idx = &mut cache[pos];
    let tip = n.height();
    // Rewind past any block that is no longer on the best chain.
    while let Some(top) = idx.blocks.last() {
        let h = (idx.blocks.len() - 1) as u64;
        let same = h <= tip && if h == 0 { top.id == genesis } else { n.best_block_id_at(h) == Some(top.id) };
        if same {
            break;
        }
        let gone = idx.blocks.pop().expect("non-empty");
        idx.cumulative.pop();
        for nf in gone.nullifiers {
            idx.by_nullifier.remove(&nf);
        }
        for id in gone.payment_ids {
            idx.by_payment.remove(&id);
        }
    }
    while (idx.blocks.len() as u64) <= tip {
        let h = idx.blocks.len() as u64;
        let Some(r) = record(n, h) else { break };
        let prev = idx.cumulative.last().copied().unwrap_or((0, 0, 0, 0, 0));
        let to_miner = r.miner_paid.saturating_sub(r.miner);
        let mismatch = u64::from(r.miner_paid < r.miner || r.development_paid != r.development);
        idx.cumulative.push((prev.0 + r.miner, prev.1 + r.development, prev.2 + r.payment_fees, prev.3 + to_miner, prev.4 + mismatch));
        for nf in &r.nullifiers {
            idx.by_nullifier.insert(*nf, h);
        }
        for id in &r.payment_ids {
            idx.by_payment.insert(*id, h);
        }
        idx.blocks.push(r);
    }
    f(idx)
}

fn hex64(v: Option<&Value>, what: &str) -> Result<Digest64, String> {
    v.and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{what}: expected 64-byte hex"))
}

fn opt_u64(p: &Value, k: &str) -> Result<Option<u64>, String> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{k} must be a number")),
    }
}

fn supply(n: &Node) -> Value {
    let l = n.chain().ledger();
    let s = l.epoch_supply();
    let issued = l.total_issued();
    let (miner, development, _, to_miners, mismatches) = with_index(n, |i| i.cumulative.last().copied().unwrap_or_default());
    // Emission v2: the premine is genesis issuance; each founder note is exact by consensus
    // (cap clipping cannot reach the founders' period), so both follow from the profile.
    let emission = l.emission();
    let premine = l.issued_at(0).unwrap_or(0);
    let founder_each = emission.founder_reward_through(n.height()).atomic();
    let claims = issued.checked_sub(miner + development + premine + 2 * founder_each);
    let fees = u64::try_from(l.total_fees()).unwrap_or(u64::MAX);
    let cap = z0_ledger::z0_core::ISSUANCE_CAP_ATOMIC;
    json!({
        "height": n.height(),
        "unit": "atoms (1 Z0 = 100000000)",
        "emission": emission.name,
        "max_supply": cap,
        "issued": issued,
        "issued_by": {
            "miner": miner,
            "development": development,
            "staking_claims": claims.unwrap_or(0),
            "premine": premine,
            "founders": [founder_each, founder_each],
        },
        "premine": premine,
        "founders": {"each": founder_each, "total": 2 * founder_each, "per_founder_total": emission.founder_reward_atoms, "blocks": emission.founder_reward_blocks},
        "reserved_staking": s.reserved_staking().atomic(),
        "open_staking_epochs": s.open_epochs().map(|e| json!({"epoch": e.epoch(), "budget": e.budget().atomic(), "claimed": e.claimed().atomic()})).collect::<Vec<_>>(),
        "unreserved_capacity": s.unreserved_capacity().atomic(),
        "remaining": cap - issued,
        // Fees are measured, not assumed: `paid_to_miners` is what miner notes carry above the
        // miner issuance, `burned` the rest (fees burned before the fees-to-miner rule).
        // Once the fees-to-miner rule is final on every network, `burned` only applies to heights
        // before its activation.
        "fees": {
            "total": fees,
            "paid_to_miners": to_miners,
            "burned": fees.saturating_sub(to_miners),
            // Fees go to the miner (consensus rule, e58ed44); `burned` covers only older blocks.
            "destination": "miner",
        },
        "supply_burned": s.cumulative_burned().atomic(),
        // Burned supply (never re-issued; issuance.md "Burns"). Same as `supply_burned`.
        "burned": s.cumulative_burned().atomic(),
        // In circulation: issued minus burned. The cap is on `issued`.
        "circulating": issued.saturating_sub(s.cumulative_burned().atomic()),
        // The address whose notes no one can spend (null on a chain without burns).
        "burn_address": burn_address(n),
        // Burned fees leave circulation; fees paid to miners stay in it.
        "outstanding": issued.saturating_sub(fees.saturating_sub(to_miners)),
        // Ledger issuance splits into miner + development + claims, and every coinbase pays
        // exactly its development issuance and at least its miner issuance.
        "consistent": claims.is_some() && mismatches == 0,
    })
}

fn finality(n: &Node, height: u64) -> Value {
    let tip = n.height();
    let fin = n.finalized_height();
    json!({"confirmations": tip.saturating_sub(height) + 1, "tip_height": tip, "finalized_height": fin, "final": height <= fin})
}

fn merge(mut a: Value, b: Value) -> Value {
    if let (Some(a), Value::Object(b)) = (a.as_object_mut(), b) {
        a.extend(b);
    }
    a
}

fn tx_status(n: &Node, p: &Value) -> Result<Value, String> {
    if let Some(c) = p.get("commitment") {
        let c = hex64(Some(c), "commitment")?;
        let leaves = n.leaves()?;
        let ledger = n.chain().ledger();
        let Some(leaf) = leaves.find(ledger, &c) else { return Ok(json!({"found": false, "kind": "output"})) };
        // The first height whose leaf count passes this leaf.
        let (mut lo, mut hi) = (0u64, n.height());
        while lo < hi {
            let mid = (lo + hi) / 2;
            if leaves.count_at(ledger, mid).is_some_and(|k| k > leaf) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        let (id, reward) = match n.best_block_lean_at(lo) {
            Some((id, stored, _)) => (id, decode_block_body(&stored.body).is_some_and(|(b, _)| b.reward_outputs.contains(&c))),
            None => return Err("leaf index and block store disagree".into()),
        };
        let base = json!({"found": true, "kind": if reward { "reward_output" } else { "output" }, "height": lo, "block_id": hex::encode(id)});
        return Ok(merge(base, finality(n, lo)));
    }
    if let Some(id) = p.get("id") {
        let id = hex64(Some(id), "id")?;
        let pooled = n.mempool().get(&id).map(|tx| tx.reference_height);
        return Ok(match with_index(n, |i| i.by_payment.get(&id).copied()) {
            Some(h) => {
                let block = n.best_block_id_at(h).map(hex::encode);
                merge(json!({"found": true, "kind": "payment", "height": h, "block_id": block, "in_mempool": pooled.is_some()}), finality(n, h))
            }
            None => json!({"found": false, "kind": "payment", "in_mempool": pooled.is_some(), "reference_height": pooled}),
        });
    }
    let nf = hex64(p.get("nullifier"), "give commitment, nullifier or id; nullifier")?;
    let in_mempool = n.mempool().spends(&nf);
    match with_index(n, |i| i.by_nullifier.get(&nf).copied()) {
        Some(h) => {
            let id = n.best_block_id_at(h).map(hex::encode);
            Ok(merge(json!({"found": true, "kind": "spend", "height": h, "block_id": id, "in_mempool": in_mempool}), finality(n, h)))
        }
        None => Ok(json!({"found": false, "kind": "spend", "in_mempool": in_mempool, "spent": n.chain().ledger().is_spent(&nf)})),
    }
}

/// The family PoW target a block met, big-endian hex (as `getblocktemplate` `target_hex`).
fn target_hex(header: &ChildHeader) -> String {
    let mut be = header.target;
    be.reverse();
    hex::encode(be)
}

/// The anchors of a block seal: chain, kind and the anchored parent-chain block (the block the
/// seal's parent header or co-child header extends). Empty without an anchor section.
fn anchors_json(n: &Node, seal: &[u8]) -> Vec<Value> {
    let Some(BlockSeal { seal, anchors: Some(section) }) = BlockSeal::from_bytes(seal) else { return Vec::new() };
    let registry = n.chain().anchoring();
    section
        .anchors
        .iter()
        .map(|a| {
            let chain = a.chain();
            let (kind, prev): (&str, Option<[u8; 32]>) = match (a, &seal) {
                (AnchorProof::Parent { .. }, Seal::Qpow(q)) => ("parent", Some(q.header.parent_hash)),
                (AnchorProof::Parent { .. }, Seal::AuxPow(x) | Seal::ScryptAuxPow(x)) => ("parent", x.parent_header[4..36].try_into().ok()),
                (AnchorProof::CoChild { child_header, .. }, _) => ("cochild", child_header[4..36].try_into().ok()),
                (AnchorProof::Vacant { .. }, _) => ("vacant", None),
            };
            let height = prev.and_then(|h| n.chain().relay_node(chain, &h)).map(|x| x.height);
            // Display order of `getanchorstate` `tip_hash`.
            let display = prev.map(|mut h| {
                h.reverse();
                hex::encode(h)
            });
            json!({
                "chain": chain,
                "chain_name": registry.and_then(|r| r.chain(chain)).map(|c| c.name.clone()),
                "kind": kind,
                "parent_hash": display,
                "parent_height": height,
            })
        })
        .collect()
}

fn block_info(n: &Node, p: &Value) -> Result<Value, String> {
    let height = match (opt_u64(p, "height")?, p.get("id")) {
        (Some(h), None) => h,
        (None, Some(id)) => {
            let id = hex64(Some(id), "id")?;
            (0..=n.height()).rev().find(|h| n.chain().ledger().block_at(*h) == Some(id)).ok_or("unknown block id on the best chain")?
        }
        _ => return Err("give exactly one of height or id".into()),
    };
    if height > n.height() {
        return Err("height above the tip".into());
    }
    if height == 0 {
        return Ok(merge(
            json!({"height": 0, "id": hex::encode(n.chain().ledger().genesis_id()), "family": Value::Null, "time": n.params().genesis_time, "target_hex": Value::Null, "anchors": [], "size": 0, "rewards": [], "payments": [], "stake": []}),
            finality(n, 0),
        ));
    }
    let (id, stored) = n.best_block_at(height).ok_or("block not found")?;
    let header = ChildHeader::from_bytes(&stored.header).ok_or("bad header")?;
    let (body, stake) = decode_block_body(&stored.body).ok_or("bad body")?;
    let (size, stripped) = n
        .best_ref_at(height)
        .and_then(|(_, r)| Some(((r.len as usize).saturating_sub(crate::store::HEAD - z0_mining::header::HEADER_BYTES), n.block_reader().read_head(r).ok()?.2)))
        .unwrap_or((stored.header.len() + stored.seal.len() + stored.body.len(), false));
    // The id binds the proof, which a block kept in digest form no longer carries.
    let digests = n.best_body_digests_at(height).map(|(_, _, d)| d.payments);
    let payment_id = |i: usize, tx: &PaymentTx| match digests.as_ref().and_then(|d| d.get(i)) {
        Some(d) => z0_ledger::payment_id_from_digests(&d.statement, &d.proof, d.reference_height, d.suite),
        None => crate::mempool::payment_id(tx),
    };
    let chain_id = n.params().chain().chain_id;
    let openings = n.chain().ledger().expand_reward_openings(&body.reward_openings).unwrap_or_else(|_| body.reward_openings.clone());
    let founders = n.params().v2_capabilities().ok().flatten().map(|(_, f)| f);
    let founder_profile = |cap: &[u8]| founders.as_ref().and_then(|f| f.iter().position(|c| c[..] == *cap)).map(|i| format!("core{}", i + 1));
    let rewards: Vec<Value> = openings
        .iter()
        .zip(&body.reward_outputs)
        .map(|(raw, c)| match RewardOpening::from_bytes(raw) {
            Ok(o) => json!({
                "role": match o.role { RewardRole::Miner => "miner", RewardRole::Development => "development", RewardRole::Staking => "staking", RewardRole::Founder => "founder", RewardRole::LaunchReserve => "launch-reserve", RewardRole::Claim => "claim" },
                "amount": o.amount,
                "name": match o.role {
                    RewardRole::Founder => founder_profile(&o.capability).map(|p| format!("Core {}", &p[4..])).unwrap_or_else(|| "Founder".into()),
                    RewardRole::Miner => "Miner".into(),
                    RewardRole::Development => "Treasury".into(),
                    RewardRole::Staking => "Staking".into(),
                    RewardRole::LaunchReserve => "Launch reserve".into(),
                    RewardRole::Claim => "Claim".into(),
                },
                "profile": if o.role == RewardRole::Founder { founder_profile(&o.capability) } else { None },
                "address": z0_address::encode(&o.capability, chain_id).ok(),
                "commitment": hex::encode(c),
            }),
            Err(_) => json!({"role": "unreadable", "commitment": hex::encode(c)}),
        })
        .collect();
    let suite_name = |suite: u16| match suite {
        z0_ledger::DEFAULT_PROOF_SUITE => Some("OpenVM".to_string()),
        _ => n.payment_suites().iter().find(|s| s.suite == suite).map(|s| s.name.clone()),
    };
    let payments: Vec<Value> = body
        .payments
        .iter()
        .enumerate()
        .map(|(i, tx): (usize, &PaymentTx)| {
            let s = PaymentStatement::from_bytes(&tx.statement).ok();
            let leaf = z0_ledger::aggregate::leaf_suite(tx.proof_suite);
            let mut p = json!({
                "id": hex::encode(payment_id(i, tx)),
                "fee": s.as_ref().map(|s| s.native_fee.atomic()),
                "proof_suite": tx.proof_suite,
                "statement_bytes": tx.statement.len(),
                "proof_bytes": tx.proof.len(),
                "reference_height": tx.reference_height,
                "nullifiers": s.as_ref().map(|s| s.input_nullifiers.iter().map(hex::encode).collect::<Vec<_>>()),
                "commitments": s.as_ref().map(|s| s.outputs.iter().map(|o| hex::encode(o.commitment)).collect::<Vec<_>>()),
                "suite_name": suite_name(leaf.unwrap_or(tx.proof_suite)),
            });
            if let Some(leaf) = leaf {
                p["aggregated"] = json!(true);
                p["leaf_suite"] = json!(leaf);
            }
            p
        })
        .collect();
    let stake: Vec<Value> = stake.iter().map(|t| json!({"kind": t.kind.name(), "proof_suite": t.proof_suite, "statement_bytes": t.statement.len(), "proof_bytes": t.proof.len()})).collect();
    let family = n.chain().work_params().families.get(header.family as usize).map(|f| family_name(f.family));
    let fees = with_index(n, |i| i.blocks.get(height as usize).map(|b| b.payment_fees));
    let root_name = n.params().aggregation_pins().ok().flatten().map(|p| p.name);
    let aggregate = body.aggregate.as_ref().map(|a| {
        json!({
            "version": a.version,
            "root_suite": a.root_suite,
            "root_suite_name": root_name,
            "count": a.count,
            "root_proof_bytes": a.root_proof.len(),
        })
    });
    let mut info = merge(
        json!({
            "height": height,
            "id": hex::encode(id),
            "parent": hex::encode(header.parent),
            "family": family,
            "time": header.time,
            "target_hex": target_hex(&header),
            "anchors": anchors_json(n, &stored.seal),
            "size": size,
            "proofs_dropped": stripped,
            "payment_fees": fees,
            "rewards": rewards,
            "payments": payments,
            "stake": stake,
        }),
        finality(n, height),
    );
    if let Some(a) = aggregate {
        info["aggregate"] = a;
    }
    Ok(info)
}

fn block_summary(n: &Node, p: &Value) -> Result<Value, String> {
    let tip = n.height();
    let from = opt_u64(p, "from")?.unwrap_or(tip).min(tip);
    let count = opt_u64(p, "count")?.unwrap_or(20).clamp(1, 100);
    let recs: Vec<(u64, u64, u64)> = with_index(n, |i| (0..count).filter_map(|k| from.checked_sub(k)).filter_map(|h| i.blocks.get(h as usize).map(|b| (b.miner_paid, b.development_paid, b.payment_fees))).collect());
    let mut out = Vec::new();
    for (k, (miner, dev, fees)) in recs.into_iter().enumerate() {
        let h = from - k as u64;
        if h == 0 {
            out.push(json!({"height": 0, "id": hex::encode(n.chain().ledger().genesis_id()), "family": Value::Null, "time": n.params().genesis_time, "target_hex": Value::Null, "miner": 0, "development": 0, "payments": 0, "stake": 0, "fees": 0, "size": 0}));
            continue;
        }
        let Some((id, stored, size)) = n.best_block_lean_at(h) else { continue };
        let header = ChildHeader::from_bytes(&stored.header);
        let body = decode_block_body(&stored.body);
        out.push(json!({
            "height": h,
            "id": hex::encode(id),
            "family": header.as_ref().and_then(|hd| n.chain().work_params().families.get(hd.family as usize)).map(|f| family_name(f.family)),
            "time": header.as_ref().map(|hd| hd.time),
            "target_hex": header.as_ref().map(target_hex),
            "miner": miner,
            "development": dev,
            "payments": body.as_ref().map_or(0, |(b, _)| b.payments.len()),
            "stake": body.as_ref().map_or(0, |(_, s)| s.len()),
            "fees": fees,
            "size": size,
        }));
    }
    Ok(json!({"tip_height": tip, "finalized_height": n.finalized_height(), "blocks": out}))
}

fn issuance(n: &Node, p: &Value) -> Result<Value, String> {
    let tip = n.height();
    let points = opt_u64(p, "points")?.unwrap_or(200).clamp(2, 1000);
    let mut heights: Vec<u64> = (0..points).map(|k| k * tip / (points - 1)).collect();
    heights.dedup();
    let l = n.chain().ledger();
    let cum = with_index(n, |i| heights.iter().map(|h| i.cumulative.get(*h as usize).copied().unwrap_or_default()).collect::<Vec<_>>());
    let list: Vec<Value> = heights
        .iter()
        .zip(cum)
        .map(|(h, (miner, dev, fees, _, _))| {
            let issued = l.issued_at(*h).unwrap_or(0);
            let premine = l.issued_at(0).unwrap_or(0);
            let founders = 2 * l.emission().founder_reward_through(*h).atomic();
            json!({"height": h, "issued": issued, "miner": miner, "development": dev, "premine": premine, "founders": founders, "staking_claims": issued.saturating_sub(miner + dev + premine + founders), "payment_fees": fees})
        })
        .collect();
    Ok(json!({"tip_height": tip, "max_supply": z0_ledger::z0_core::ISSUANCE_CAP_ATOMIC, "points": list}))
}

fn dev_fund(n: &Node, p: &Value) -> Result<Value, String> {
    let from = opt_u64(p, "from")?.unwrap_or(0) as usize;
    let count = opt_u64(p, "count")?.unwrap_or(100).clamp(1, 1000) as usize;
    Ok(with_index(n, |i| {
        let all: Vec<(u64, Digest64, u64)> =
            i.blocks.iter().enumerate().rev().flat_map(|(h, b)| b.dev_notes.iter().map(move |(c, a)| (h as u64, *c, *a))).collect();
        json!({
            "total": i.cumulative.last().map_or(0, |c| c.1),
            "receipts": all.len(),
            "list": all.iter().skip(from).take(count).map(|(h, c, a)| json!({"height": h, "amount": a, "commitment": hex::encode(c)})).collect::<Vec<_>>(),
        })
    }))
}

/// The burn address of this chain: the burn capability as an ordinary address. `None` on a
/// chain with note version 2, which has no burns.
fn burn_address(n: &Node) -> Option<String> {
    let ledger = n.chain().ledger();
    if ledger.note_version() != z0_relation::TAGGED_NOTE_VERSION {
        return None;
    }
    let chain_id = ledger.params().chain_id;
    z0_address::encode(&z0_relation::burn_capability(chain_id).to_bytes(), chain_id).ok()
}

/// `getburns`: the ledger's burn index of the best chain, newest first.
fn burns(n: &Node, p: &Value) -> Result<Value, String> {
    let ledger = n.chain().ledger();
    let all = ledger.burns();
    let from = opt_u64(p, "from")?.unwrap_or(0) as usize;
    let count = opt_u64(p, "count")?.unwrap_or(100).min(1000) as usize;
    let total = |kind: z0_ledger::BurnKind| all.iter().filter(|b| b.kind == kind).map(|b| b.amount).sum::<u64>();
    let fin = n.finalized_height();
    let list: Vec<Value> = all
        .iter()
        .rev()
        .skip(from)
        .take(count)
        .map(|b| {
            json!({
                "height": b.height,
                "payment_id": hex::encode(b.payment),
                "kind": match b.kind {
                    z0_ledger::BurnKind::Output => "output",
                    z0_ledger::BurnKind::Registration => "registration",
                    z0_ledger::BurnKind::Fee => "fee",
                },
                "amount": b.amount,
                "final": b.height <= fin,
            })
        })
        .collect();
    Ok(json!({
        "supported": ledger.note_version() == z0_relation::TAGGED_NOTE_VERSION,
        "burned": ledger.total_burned(),
        "supply_burned": ledger.total_burned(),
        "outputs": total(z0_ledger::BurnKind::Output),
        "registrations": total(z0_ledger::BurnKind::Registration),
        "fees": total(z0_ledger::BurnKind::Fee),
        "count": all.len(),
        "burn_address": burn_address(n),
        "burns": list,
    }))
}

fn registry_entry(n: &Node, handle: &z0_relation::RegistryHandle, e: &z0_ledger::RegistryEntry) -> Value {
    json!({
        "handle": hex::encode(handle),
        "capability": hex::encode(&e.capability),
        "height": e.height,
        "index": e.index,
        // At or below the anchor height: as deep as a note must be to be spent (the finality
        // depth, or the final checkpoint once checkpoints run).
        "final": e.height <= n.anchor_height(),
        "settled": e.height <= n.anchor_height(),
    })
}

/// `getregistrybucket`: the registered capabilities of one 12-bit handle prefix.
fn registry_bucket(n: &Node, p: &Value) -> Result<Value, String> {
    let bucket = opt_u64(p, "bucket")?.filter(|b| *b < 4096).ok_or("bucket: a number below 4096")? as u16;
    let ledger = n.chain().ledger();
    let (registered, root) = ledger.registry_snapshot();
    let entries: Vec<Value> = ledger.registry_bucket(bucket).iter().map(|(h, e)| registry_entry(n, h, e)).collect();
    Ok(json!({"bucket": bucket, "registered": registered, "root": hex::encode(root), "entries": entries}))
}

/// `resolveaddress`: the capability registered under a short address, the handle of a long
/// address, or a handle.
fn resolve_address(n: &Node, p: &Value) -> Result<Value, String> {
    let ledger = n.chain().ledger();
    let chain_id = ledger.params().chain_id;
    let (handle, tag): (z0_relation::RegistryHandle, Option<[u8; 4]>) = match (p.get("address").and_then(Value::as_str), p.get("handle").and_then(Value::as_str)) {
        (Some(text), None) if z0_address::short::is_short_address(text) => {
            let short = z0_address::short::ShortAddress::decode(text, &chain_id).map_err(|e| format!("address: {e}"))?;
            (short.handle, short.tag)
        }
        (Some(text), None) => {
            let capability = z0_address::decode(text, chain_id).map_err(|e| format!("address: {e}"))?;
            (z0_relation::registry_handle(&chain_id, &capability), None)
        }
        (None, Some(h)) => (hex::decode(h).ok().and_then(|b| b.try_into().ok()).ok_or("handle: expected 32-byte hex")?, None),
        _ => return Err("give address (a short or a long address) or handle".into()),
    };
    let tag = tag.map(hex::encode);
    let Some(e) = ledger.registered(&handle) else {
        return Ok(json!({"found": false, "handle": hex::encode(handle), "tag": tag}));
    };
    Ok(merge(
        json!({"found": true, "tag": tag, "address": z0_address::encode(&e.capability, chain_id).ok()}),
        registry_entry(n, &handle, e),
    ))
}

/// Dispatch one explorer method; `None` if `method` is not one.
pub fn method(n: &Node, method: &str, p: &Value) -> Option<Result<Value, String>> {
    Some(match method {
        "getsupply" => Ok(supply(n)),
        "gettxstatus" => tx_status(n, p),
        "getblockinfo" => block_info(n, p),
        "getblocksummary" => block_summary(n, p),
        "getissuance" => issuance(n, p),
        "getdevfund" => dev_fund(n, p),
        "getburns" => burns(n, p),
        "getregistrybucket" => registry_bucket(n, p),
        "resolveaddress" => resolve_address(n, p),
        "getregistry" => Ok(registry(n)),
        _ => return None,
    })
}

/// `getregistry`: the governance key set, the registry in force for the next block (treasuries
/// and anchor chains), pending updates with their countdown, and every included update.
fn registry(n: &Node) -> serde_json::Value {
    use z0_ledger::governance::{key_fingerprint, ActionKind, UpdateRecord};
    use z0_mining::governance::{decode_set_treasury, TreasuryTarget};
    let chain = n.chain();
    let tip = chain.ledger().tip_id();
    let height = n.height();
    let next = height + 1;
    let registry = chain.tip_registry();
    let state = chain.governance(&tip).cloned().unwrap_or_default();
    let governance = chain.ledger().governance_params().map(|p| {
        let (keys, threshold) = state.keys_at(p, next);
        serde_json::json!({
            "threshold": threshold,
            "keys": keys.iter().map(|k| hex::encode(key_fingerprint(k))).collect::<Vec<_>>(),
            "delay": p.delay,
            "next_sequence": state.next_sequence(),
        })
    });
    let describe = |u: &UpdateRecord| -> serde_json::Value {
        let detail = match u.kind {
            ActionKind::SetTreasury => match decode_set_treasury(&u.payload) {
                Some((TreasuryTarget::Sha256d, b)) => serde_json::json!({"target": "sha256d", "script": hex::encode(b)}),
                Some((TreasuryTarget::Quantus, b)) => serde_json::json!({"target": "quantus", "script": hex::encode(b)}),
                Some((TreasuryTarget::Anchor(id), b)) => serde_json::json!({"target": "anchor", "chain": id, "script": hex::encode(b)}),
                None => serde_json::Value::Null,
            },
            ActionKind::AddChain => serde_json::from_slice::<crate::anchoring::AnchorChainPins>(&u.payload)
                .map(|c| serde_json::json!({"chain": c.id, "name": c.name, "ticker": c.ticker, "format": c.format}))
                .unwrap_or(serde_json::Value::Null),
            ActionKind::DisableEntry | ActionKind::EnableEntry => serde_json::json!({"chain": u.payload.first()}),
            ActionKind::RotateKeys => z0_ledger::governance::decode_key_set(&u.payload)
                .map(|(keys, t)| serde_json::json!({"threshold": t, "keys": keys.iter().map(|k| hex::encode(key_fingerprint(k))).collect::<Vec<_>>()}))
                .unwrap_or(serde_json::Value::Null),
            ActionKind::Cancel => serde_json::json!({"sequence": u.payload.as_slice().try_into().ok().map(u64::from_be_bytes)}),
        };
        let status = if u.kind == ActionKind::Cancel {
            "cancel"
        } else if u.cancelled_at.is_some() {
            "cancelled"
        } else if u.activation_height <= next {
            "applied"
        } else {
            "pending"
        };
        serde_json::json!({
            "sequence": u.sequence,
            "action": u.kind.name(),
            "detail": detail,
            "inclusion_height": u.inclusion_height,
            "activation_height": u.activation_height,
            "blocks_left": u.activation_height.saturating_sub(next),
            "cancelled_at": u.cancelled_at,
            "status": status,
            "id": hex::encode(u.id),
        })
    };
    // Null on a network without an anchor registry.
    let anchors: serde_json::Value = registry
        .anchoring
        .as_deref()
        .map(|a| {
            a.chains
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.id,
                        "name": c.name,
                        "ticker": c.ticker,
                        "active": c.active_at(next),
                        "activation": c.activation,
                        "deactivation": c.deactivation,
                        "treasury_script": hex::encode(&c.treasury.script),
                        "treasury_share_ppm": c.treasury.share_ppm,
                    })
                })
                .collect::<Vec<_>>()
                .into()
        })
        .unwrap_or(serde_json::Value::Null);
    serde_json::json!({
        "height": height,
        "next_height": next,
        "governance": governance,
        "treasury": {
            "sha256d_script": hex::encode(&registry.treasury.sha256d_script),
            "quantus_rewards_preimage": hex::encode(registry.treasury.quantus_rewards_preimage),
        },
        "anchor_chains": anchors,
        "pending": state.pending_at(next).map(describe).collect::<Vec<_>>(),
        "history": state.updates().iter().rev().map(describe).collect::<Vec<_>>(),
    })
}
