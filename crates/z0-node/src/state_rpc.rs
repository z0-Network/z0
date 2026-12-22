//! RPC answers for the state commitments (`z0_ledger::commitment`, `z0_ledger::history`):
//!
//! * `getstateproof` {height?: (tip - 1)} -> the fields of the chain state after the active
//!   block at `height`, its `commitment`, and `committed_by`: the id of the block above it
//!   (whose body root binds the commitment), null at the tip. Kept for the newest blocks from
//!   the commitment height on.
//! * `gethistoryproof` {height, leaves?: (tip)} -> `{height, id, leaves, siblings, peaks,
//!   root}`: the path of the block at `height` to the history root over blocks
//!   `0..leaves`, the root in the state after block `leaves - 1`.

use std::sync::Mutex;

use serde_json::{json, Value};
use z0_ledger::{ChainState, HistoryProof};

use crate::node::{lock_node, Node};

fn hex64(v: &Value, k: &str) -> Result<[u8; 64], String> {
    v.get(k).and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{k}: expected 64-byte hex"))
}

fn num(v: &Value, k: &str) -> Result<u64, String> {
    v.get(k).and_then(Value::as_u64).ok_or_else(|| format!("{k}: expected a number"))
}

fn height(p: &Value, k: &str) -> Result<Option<u64>, String> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{k} must be a height")),
    }
}

pub fn chain_state_json(s: &ChainState, chain_id: &[u8; 32]) -> Value {
    json!({
        "height": s.height,
        "id": hex::encode(s.id),
        "note_root": hex::encode(s.note_root),
        "note_count": s.note_count,
        "origin_root": hex::encode(s.origin_root),
        "origin_count": s.origin_count,
        "nullifier_acc": hex::encode(s.nullifier_acc),
        "nullifier_count": s.nullifier_count,
        "fees": s.fees.to_string(),
        "issued": s.issued,
        "burned": s.burned,
        "epoch": s.epoch,
        "open_epochs": s.open_epochs.iter().map(|(e, b, c)| json!([e, b, c])).collect::<Vec<_>>(),
        "stake_acc": hex::encode(s.stake_acc),
        "registry_root": hex::encode(s.registry_root),
        "registry_count": s.registry_count,
        "anchor_height": s.anchor_height,
        "final_height": s.final_height,
        "history_root": hex::encode(s.history_root),
        "commitment": hex::encode(s.commitment(chain_id)),
    })
}

/// The state fields of a `getstateproof` answer. The caller holds them to a commitment it
/// trusts; the answer's own `commitment` is not read.
pub fn parse_chain_state(v: &Value) -> Result<ChainState, String> {
    let open = v.get("open_epochs").and_then(Value::as_array).ok_or("open_epochs: expected a list")?;
    let open_epochs = open
        .iter()
        .map(|t| match t.as_array().map(|a| a.iter().map(Value::as_u64).collect::<Option<Vec<_>>>()) {
            Some(Some(a)) if a.len() == 3 => Ok((a[0], a[1], a[2])),
            _ => Err("open_epochs: expected [epoch, budget, claimed]".to_string()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ChainState {
        height: num(v, "height")?,
        id: hex64(v, "id")?,
        note_root: hex64(v, "note_root")?,
        note_count: num(v, "note_count")?,
        origin_root: hex64(v, "origin_root")?,
        origin_count: num(v, "origin_count")?,
        nullifier_acc: hex64(v, "nullifier_acc")?,
        nullifier_count: num(v, "nullifier_count")?,
        fees: v.get("fees").and_then(Value::as_str).and_then(|s| s.parse().ok()).ok_or("fees: expected a decimal string")?,
        issued: num(v, "issued")?,
        burned: num(v, "burned")?,
        epoch: num(v, "epoch")?,
        open_epochs,
        stake_acc: hex64(v, "stake_acc")?,
        registry_root: hex64(v, "registry_root")?,
        registry_count: num(v, "registry_count")?,
        anchor_height: num(v, "anchor_height")?,
        final_height: num(v, "final_height")?,
        history_root: hex64(v, "history_root")?,
    })
}

pub fn get_state_proof(node: &Mutex<Node>, params: &Value) -> Result<Value, String> {
    let n = lock_node(&node);
    let ledger = n.chain().ledger();
    let from = ledger.state_commitments_from().ok_or("this network has no state commitments")?;
    let tip = ledger.tip_height();
    let h = match height(params, "height")? {
        Some(h) => h,
        None => tip.checked_sub(1).ok_or("no block above the genesis yet")?,
    };
    if h > tip || h + 1 < from {
        return Err(format!("states are committed from height {} to the tip {tip}", from.saturating_sub(1)));
    }
    let state = ledger.chain_state(h).ok_or_else(|| format!("the state after height {h} is no longer kept"))?;
    let mut v = chain_state_json(&state, &ledger.params().chain_id);
    v["committed_by"] = json!(ledger.block_at(h + 1).map(hex::encode));
    Ok(v)
}

pub fn history_proof_json(p: &HistoryProof, id: &[u8; 64], root: &[u8; 64]) -> Value {
    json!({
        "height": p.index,
        "id": hex::encode(id),
        "leaves": p.leaves,
        "siblings": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
        "peaks": p.peaks.iter().map(hex::encode).collect::<Vec<_>>(),
        "root": hex::encode(root),
    })
}

/// A `gethistoryproof` answer as a proof; the caller recomputes the root (`root_for`).
pub fn parse_history_proof(v: &Value) -> Result<HistoryProof, String> {
    let list = |k: &str| -> Result<Vec<[u8; 64]>, String> {
        v.get(k)
            .and_then(Value::as_array)
            .ok_or(format!("{k}: expected a list"))?
            .iter()
            .map(|x| x.as_str().and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok()).ok_or(format!("{k}: expected 64-byte hex")))
            .collect()
    };
    Ok(HistoryProof { index: num(v, "height")?, leaves: num(v, "leaves")?, siblings: list("siblings")?, peaks: list("peaks")? })
}

pub fn get_history_proof(node: &Mutex<Node>, params: &Value) -> Result<Value, String> {
    let n = lock_node(&node);
    let ledger = n.chain().ledger();
    let tip = ledger.tip_height();
    let h = height(params, "height")?.ok_or("missing height")?;
    let leaves = height(params, "leaves")?.unwrap_or(tip.max(1));
    if leaves > tip + 1 || h >= leaves {
        return Err(format!("height must be below leaves, leaves at most {}", tip + 1));
    }
    let id = ledger.block_at(h).ok_or("no block at that height")?;
    let proof = ledger.history_proof(h, leaves).ok_or("block history unreadable")?;
    let root = ledger.history_root(leaves).ok_or("block history unreadable")?;
    Ok(history_proof_json(&proof, &id, &root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_height_at_the_numeric_limit_is_refused() {
        let dir = std::env::temp_dir().join(format!("z0-state-rpc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut params = crate::NetworkParams::dev(1_700_000_000);
        params.state_commitments = Some(1);
        let node = Mutex::new(Node::open_with(&dir, params).unwrap().0);
        for h in [u64::MAX, u64::MAX - 1] {
            let e = get_state_proof(&node, &json!({"height": h})).unwrap_err();
            assert!(e.contains("to the tip 0"), "{e}");
            assert!(get_history_proof(&node, &json!({"height": h})).is_err());
            assert!(get_history_proof(&node, &json!({"height": 0, "leaves": h})).is_err());
        }
        assert_eq!(lock_node(&node).height(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
