//! Transfer history per address, for exchanges and the wallet RPC.
//!
//! Incoming: every note the wallet holds (payments found by trial decryption, reward notes),
//! attributed to the address it paid (`ScanState::address_of`), except the change outputs of
//! the wallet's own payments. Outgoing: the payments the wallet sent (`ScanState::sent`); the
//! height is that of the block that spent the input note.
//!
//! Confirmations count the block itself (`tip - height + 1`). `final` is `height <=` the node's
//! finalized height at the last sync. `safe` is final, or at least the credit depth deep
//! ([`CREDIT_DEPTH`] unless the caller sets another): what an exchange credits on, also while
//! the chain has no finality (finalized height 0) or finality has stalled.

use serde_json::{json, Value};

use crate::scan::NoteRole;
use crate::Wallet;

/// Confirmations after which a transfer is safe to credit without finality: 20 blocks, ten
/// minutes at 30 s a block, the depth of the chain's anchor.
pub const CREDIT_DEPTH: u64 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub direction: Direction,
    pub amount: u64,
    pub fee: u64,
    /// Subaddress index (0 = primary) for incoming; 0 for outgoing.
    pub address_index: u32,
    /// The receiving address (incoming) or the recipient address (outgoing), when known.
    pub address: Option<String>,
    pub label: String,
    pub height: Option<u64>,
    pub confirmations: u64,
    pub is_final: bool,
    /// Final, or at least the credit depth deep.
    pub safe: bool,
    /// Incoming: note commitment. Outgoing: the recipient output's commitment.
    pub commitment: String,
    /// Outgoing: payment id.
    pub id: Option<String>,
    /// Incoming: `payment`, `miner`, `development` or `staking`.
    pub kind: &'static str,
    pub spent: bool,
}

impl Transfer {
    pub fn to_json(&self) -> Value {
        json!({
            "type": match self.direction { Direction::In => "in", Direction::Out => "out" },
            "amount": self.amount,
            "fee": self.fee,
            "subaddress": self.address_index,
            "address": self.address,
            "label": self.label,
            "height": self.height,
            "confirmations": self.confirmations,
            "final": self.is_final,
            "safe": self.safe,
            "commitment": self.commitment,
            "id": self.id,
            "kind": self.kind,
            "spent": self.spent,
        })
    }
}

fn role(r: NoteRole) -> &'static str {
    match r {
        NoteRole::Miner => "miner",
        NoteRole::Development => "development",
        NoteRole::Staking => "staking",
        NoteRole::Payment => "payment",
        NoteRole::Founder => "founder",
        NoteRole::LaunchReserve => "launch-reserve",
    }
}

/// Transfers at or above `min_height` (outgoing ones not mined yet are included when
/// `min_height` is 0), oldest first, safe at [`CREDIT_DEPTH`].
pub fn list(wallet: &Wallet, incoming: bool, outgoing: bool, min_height: u64) -> Vec<Transfer> {
    list_at_depth(wallet, incoming, outgoing, min_height, CREDIT_DEPTH)
}

/// [`list`] with `safe` at `depth` confirmations (0: only final transfers are safe).
pub fn list_at_depth(wallet: &Wallet, incoming: bool, outgoing: bool, min_height: u64, depth: u64) -> Vec<Transfer> {
    let s = wallet.scan();
    let tip = s.cursor().map_or(0, |c| c.height);
    let conf = |h: u64| if h <= tip { tip - h + 1 } else { 0 };
    let safe = |h: u64| h <= s.finalized || (depth > 0 && conf(h) >= depth);
    let change: std::collections::BTreeSet<&str> = s.sent.iter().flat_map(|p| p.change_outputs.iter().map(String::as_str)).collect();
    let mut out = Vec::new();
    if incoming {
        for n in s.notes.iter().filter(|n| n.height >= min_height && !change.contains(n.commitment.as_str())) {
            let index = s.address_index(&n.commitment);
            let label = wallet.addresses().iter().find(|a| a.index == index).map(|a| a.label.clone()).unwrap_or_default();
            out.push(Transfer {
                direction: Direction::In,
                amount: n.amount,
                fee: 0,
                address_index: index,
                address: wallet.address_of(index),
                label,
                height: Some(n.height),
                confirmations: conf(n.height),
                is_final: n.height <= s.finalized,
                safe: safe(n.height),
                commitment: n.commitment.clone(),
                id: None,
                kind: role(n.role),
                spent: n.spent_height.is_some(),
            });
        }
    }
    if outgoing {
        for p in &s.sent {
            let height = p.inputs.iter().filter_map(|c| s.notes.iter().find(|n| &n.commitment == c)).filter_map(|n| n.spent_height).max();
            if height.map_or(min_height > 0, |h| h < min_height) {
                continue;
            }
            let address = hex::decode(&p.recipient).ok().and_then(|c| crate::address::display_address(&c));
            out.push(Transfer {
                direction: Direction::Out,
                amount: p.amount,
                fee: p.fee,
                address_index: 0,
                address,
                label: p.to.clone(),
                height,
                confirmations: height.map_or(0, conf),
                is_final: height.is_some_and(|h| h <= s.finalized),
                safe: height.is_some_and(safe),
                commitment: p.commitment.clone(),
                id: Some(p.id.clone()),
                kind: "payment",
                spent: false,
            });
        }
    }
    out.sort_by_key(|t| (t.height.unwrap_or(u64::MAX), t.direction == Direction::Out));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{BlockRef, Note};

    fn note(commitment: &str, height: u64) -> Note {
        Note {
            commitment: commitment.into(),
            height,
            block_id: String::new(),
            index: 0,
            role: NoteRole::Payment,
            amount: 5,
            serial: String::new(),
            blinding: String::new(),
            spent_height: None,
            opening: Some(String::new()),
            key: None,
        }
    }

    /// Without finality a deposit becomes safe at the credit depth; a final one is safe at once.
    #[test]
    fn a_deposit_is_safe_when_final_or_deep_enough() {
        let mut w = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        w.scan_mut().notes = vec![note("aa", 81), note("bb", 82), note("cc", 100)];
        w.scan_mut().recent = vec![BlockRef { height: 100, id: String::new() }];
        let safe = |w: &Wallet, depth: u64| list_at_depth(w, true, false, 0, depth).iter().map(|t| (t.confirmations, t.is_final, t.safe)).collect::<Vec<_>>();
        assert_eq!(safe(&w, 20), [(20, false, true), (19, false, false), (1, false, false)]);
        assert_eq!(list(&w, true, false, 0).iter().map(|t| t.safe).collect::<Vec<_>>(), [true, false, false], "the default depth");
        assert_eq!(safe(&w, 0), [(20, false, false), (19, false, false), (1, false, false)], "depth 0: final only");
        w.scan_mut().finalized = 82;
        assert_eq!(safe(&w, 0), [(20, true, true), (19, true, true), (1, false, false)]);
        assert_eq!(list(&w, true, false, 0)[0].to_json()["safe"], true);
    }
}
