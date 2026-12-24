//! `getpoolshare`: per z0 block, the pool that sealed it and the parent blocks its seal names,
//! with what each parent coinbase pays the treasury. Read-only. Whether a parent block is on
//! its chain's main chain and mature is for the parent nodes to say (scripts/pool-share.sh).
//!
//! The pool is the recipient of the block's pool note: the miner note a template pays to its
//! `payout`, told apart from the `payouts` entries by its serial
//! (`z0_ledger::issuance::pool_note_serial` with the parent block id as seed). A block with one
//! miner note names that note's recipient. A block whose payouts take the whole miner amount
//! has no pool note, and its rows carry `pool_address` null.

use serde_json::{json, Value};
use z0_ledger::decode_block_body;
use z0_ledger::issuance::{pool_note_serial, RewardOpening, RewardRole};
use z0_mining::anchor::{AnchorProof, BlockSeal};
use z0_mining::auxpow::coinbase_outputs;
use z0_mining::header::{sha256d, ChildHeader};
use z0_mining::parents::ProofFamily;
use z0_mining::registry::AnchorParams;
use z0_mining::Seal;

use crate::Node;

/// Most blocks one call reads; `next_height` continues.
pub const MAX_BLOCKS: u64 = 500;

struct Parent {
    chain: Option<u8>,
    ticker: Option<String>,
    position: &'static str,
    hash: String,
    height: Option<u64>,
    amount: Option<u64>,
}

fn family_name(f: ProofFamily) -> &'static str {
    match f {
        ProofFamily::Sha256dAuxPow => "sha256d",
        ProofFamily::QuantusQpow => "qpow",
        ProofFamily::ScryptAuxPow => "scrypt",
    }
}

fn display(mut h: [u8; 32]) -> String {
    h.reverse();
    hex::encode(h)
}

fn opt_u64(p: &Value, k: &str) -> Result<Option<u64>, String> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{k} must be a whole number")),
    }
}

/// The capability a `pool` parameter names: a short address (registered), a long address, a
/// hex capability or, on dev networks, a label.
fn pool_capability(n: &Node, text: &str) -> Result<Vec<u8>, String> {
    let chain_id = n.params().chain().chain_id;
    if z0_address::short::is_short_address(text) {
        let short = z0_address::short::ShortAddress::decode(text, &chain_id).map_err(|e| format!("pool: {e}"))?;
        return n.chain().ledger().registered(&short.handle).map(|e| e.capability.clone()).ok_or_else(|| "pool: short address not registered".into());
    }
    n.payout_capability(text).map_err(|e| format!("pool: {e:?}"))
}

/// The pool note's recipient among a block's expanded openings.
fn pool_of(openings: &[Vec<u8>], height: u64, seed: &[u8]) -> Option<Vec<u8>> {
    let miners: Vec<RewardOpening> = openings.iter().filter_map(|raw| RewardOpening::from_bytes(raw).ok()).filter(|o| o.role == RewardRole::Miner).collect();
    let serial = pool_note_serial(height, seed);
    if let Some(o) = miners.iter().find(|o| o.serial == serial) {
        return Some(o.capability.clone());
    }
    (miners.len() == 1).then(|| miners[0].capability.clone())
}

/// What `coinbase` pays to any of `scripts`, or None when it cannot be read.
fn paid_to(coinbase: &[u8], scripts: &[&[u8]]) -> Option<u64> {
    let outputs = coinbase_outputs(coinbase).ok()?;
    outputs.iter().filter(|(_, s)| scripts.contains(&s.as_slice())).try_fold(0u64, |sum, (v, _)| sum.checked_add(*v))
}

/// The parent chain of a seal without a declared parent anchor: the only registry entry that
/// takes this family in the parent position at `height`.
fn only_parent_chain(anchoring: Option<&AnchorParams>, family: ProofFamily, height: u64) -> Option<u8> {
    let mut it = anchoring?.chains.iter().filter(|c| c.positions.parent && c.active_at(height) && c.families.contains(&family));
    let first = it.next()?;
    it.next().is_none().then_some(first.id)
}

fn parents(n: &Node, header: &ChildHeader, seal: &[u8]) -> Vec<Parent> {
    let Some(BlockSeal { seal, anchors }) = BlockSeal::from_bytes(seal) else { return Vec::new() };
    let registry = n.chain().registry_at(&header.parent, header.height).unwrap_or_else(|| n.chain().tip_registry());
    let anchoring = registry.anchoring.as_deref();
    let anchors = anchors.map(|s| s.anchors).unwrap_or_default();
    let soap = registry.treasury.sha256d_script.clone();
    let treasury = |chain: Option<u8>, coinbase: &[u8]| {
        let own = chain.and_then(|id| anchoring?.chain(id)).map(|c| c.treasury.script.clone());
        let mut scripts: Vec<&[u8]> = vec![soap.as_slice()];
        if let Some(s) = own.as_deref() {
            scripts.push(s);
        }
        paid_to(coinbase, &scripts)
    };
    let height_after = |chain: Option<u8>, prev: &[u8; 32]| chain.and_then(|id| n.chain().relay_node(id, prev)).map(|x| x.height + 1);
    let declared = anchors.iter().find_map(|a| match a {
        AnchorProof::Parent { chain } => Some(*chain),
        _ => None,
    });
    // Under the aux lock a seal anchored on co-children alone has a free parent.
    let free = declared.is_none() && anchors.iter().any(|a| matches!(a, AnchorProof::CoChild { .. }));
    let chain = declared.or_else(|| (!free).then(|| only_parent_chain(anchoring, seal.family(), header.height)).flatten());
    let mut out = Vec::new();
    match &seal {
        Seal::Qpow(q) => out.push(Parent {
            chain,
            ticker: None,
            position: "parent",
            hash: hex::encode(z0_qpow::relay::sealed_hash(&q.header, &q.nonce)),
            height: Some(u64::from(q.header.number)),
            amount: None,
        }),
        Seal::AuxPow(a) | Seal::ScryptAuxPow(a) => {
            let prev: [u8; 32] = a.parent_header[4..36].try_into().expect("80-byte header");
            out.push(Parent {
                chain,
                ticker: None,
                position: "parent",
                hash: display(sha256d(&a.parent_header)),
                height: height_after(chain, &prev),
                amount: treasury(chain, &a.coinbase_tx),
            });
        }
    }
    for a in &anchors {
        if let AnchorProof::CoChild { chain, child_header, child_coinbase, .. } = a {
            let prev: [u8; 32] = child_header[4..36].try_into().expect("80-byte header");
            out.push(Parent {
                chain: Some(*chain),
                ticker: None,
                position: "cochild",
                hash: display(sha256d(child_header)),
                height: height_after(Some(*chain), &prev),
                amount: treasury(Some(*chain), child_coinbase),
            });
        }
    }
    for p in &mut out {
        p.ticker = p.chain.and_then(|id| anchoring?.chain(id)).map(|c| c.ticker.clone());
    }
    out
}

/// `getpoolshare` {from_height?, to_height?, from_time?, to_time?, pool?}.
pub fn method(n: &Node, p: &Value) -> Result<Value, String> {
    let tip = n.height();
    let from = opt_u64(p, "from_height")?.unwrap_or(1).max(1);
    let to = opt_u64(p, "to_height")?.unwrap_or(tip).min(tip);
    let (from_time, to_time) = (opt_u64(p, "from_time")?, opt_u64(p, "to_time")?);
    let pool = match p.get("pool") {
        None | Some(Value::Null) => None,
        Some(v) => Some(pool_capability(n, v.as_str().ok_or("pool must be an address")?)?),
    };
    let chain_id = n.params().chain().chain_id;
    let last = if to >= from { to.min(from + MAX_BLOCKS - 1) } else { from.saturating_sub(1) };
    let mut rows = Vec::new();
    for height in from..=last {
        let (id, stored, _) = n.best_block_lean_at(height).ok_or("block not found")?;
        let header = ChildHeader::from_bytes(&stored.header).ok_or("bad header")?;
        if from_time.is_some_and(|t| header.time < t) || to_time.is_some_and(|t| header.time > t) {
            continue;
        }
        let (body, _) = decode_block_body(&stored.body).ok_or("bad body")?;
        let openings = n.chain().ledger().expand_reward_openings(&body.reward_openings).unwrap_or_else(|_| body.reward_openings.clone());
        let owner = pool_of(&openings, height, &header.parent);
        if pool.is_some() && owner != pool {
            continue;
        }
        let address = owner.as_ref().and_then(|c| z0_address::encode(c, chain_id).ok());
        let family = n.chain().work_params().families.get(header.family as usize).map(|f| family_name(f.family));
        for parent in parents(n, &header, &stored.seal) {
            rows.push(json!({
                "height": height,
                "z0_hash": hex::encode(id),
                "time": header.time,
                "family": family,
                "pool_address": address,
                "parent_chain": parent.ticker,
                "parent_chain_id": parent.chain,
                "position": parent.position,
                "parent_hash": parent.hash,
                "parent_height": parent.height,
                "treasury_amount": parent.amount,
                "amount_source": if parent.amount.is_some() { "coinbase" } else { "from parent node" },
            }));
        }
    }
    Ok(json!({
        "from_height": from,
        "to_height": last,
        "tip_height": tip,
        "next_height": (last < to).then_some(last + 1),
        "rows": rows,
    }))
}
