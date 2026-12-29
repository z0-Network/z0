//! The withdrawal journal as an exchange reads it: every job of the wallet server is a record
//! in the wallet file ([`JobRecord`]), and [`state`] names where it stands in six words that do
//! not depend on how the job got there.
//!
//! * `queued`: accepted, waiting for notes (merges) or for a free prover.
//! * `proving`: its proof is being made, or it is being handed to the node.
//! * `sent`: the node took the payment; not mined, or mined and not yet safe.
//! * `confirmed`: mined and safe ([`crate::transfers::is_safe`]): final, or the credit depth deep
//!   while finality is off or stalled.
//! * `failed`: nothing was paid; the inputs are free again. Pay again under a new request id.
//! * `unknown`: the payment went out and the node's answer was lost. The chain decides it
//!   (mined, or its window passes with the inputs unspent); never pay it again before.

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::node::NodeRpc;
use crate::scan::{JobRecord, ScanState};

/// Every state [`state`] gives.
pub const STATES: [&str; 6] = ["queued", "proving", "sent", "confirmed", "failed", "unknown"];

/// Blocks on top of the job's payment, its own block counted (0: not mined).
pub fn confirmations(j: &JobRecord, scan: &ScanState) -> u64 {
    let tip = scan.cursor().map_or(0, |c| c.height);
    j.mined_height.filter(|h| *h <= tip).map_or(0, |h| tip - h + 1)
}

/// Where job `j` stands, with `depth` confirmations counting as safe while finality is off.
pub fn state(j: &JobRecord, scan: &ScanState, depth: u64) -> &'static str {
    match j.status.as_str() {
        "preparing" | "consolidating" => "queued",
        "proving" | "sending" | "splitting" => "proving",
        "submitted" => {
            let safe = j.mined_height.is_some_and(|h| crate::transfers::is_safe(scan, h, depth));
            if safe {
                "confirmed"
            } else {
                "sent"
            }
        }
        "unconfirmed" => "unknown",
        _ => "failed",
    }
}

/// How the chain has decided a job's payment so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// In a block at this height.
    Mined(u64),
    /// Not mined yet, still able to be.
    Waiting,
    /// Its window passed with every input unspent: it can never be mined.
    Expired,
    /// The wallet cannot tell yet (a rescan has not found its inputs again).
    Unknown,
}

/// What the scanned chain says of the wallet's payments, for many of them at a time.
pub struct Outcomes<'a> {
    /// By payment id: the height of a pending send.
    pending: HashMap<&'a str, Option<u64>>,
    /// By payment id: the inputs.
    sent: HashMap<&'a str, &'a [String]>,
    /// By commitment: the height the note was spent at.
    notes: HashMap<&'a str, Option<u64>>,
}

impl<'a> Outcomes<'a> {
    pub fn new(scan: &'a ScanState) -> Self {
        let mut all = Self { pending: HashMap::new(), sent: HashMap::new(), notes: HashMap::new() };
        for p in &scan.pending {
            all.pending.entry(&p.id).or_insert(p.mined_height);
        }
        for s in &scan.sent {
            all.sent.entry(&s.id).or_insert(&s.inputs);
        }
        for n in &scan.notes {
            all.notes.entry(&n.commitment).or_insert(n.spent_height);
        }
        all
    }

    /// Payment `id`: from its pending send while there is one, else from its inputs (all known:
    /// spent means mined, unspent means its window passed).
    pub fn of(&self, id: &str) -> Outcome {
        if let Some(mined) = self.pending.get(id) {
            return mined.map_or(Outcome::Waiting, Outcome::Mined);
        }
        let Some(inputs) = self.sent.get(id).filter(|i| !i.is_empty()) else { return Outcome::Unknown };
        let Some(spent) = inputs.iter().map(|c| self.notes.get(c.as_str()).copied()).collect::<Option<Vec<_>>>() else { return Outcome::Unknown };
        match spent.into_iter().flatten().max() {
            Some(h) => Outcome::Mined(h),
            None => Outcome::Expired,
        }
    }
}

/// Payments among `ids` that the node knows (`gettxstatus {id}`), with their height when they
/// are in a block (`None`: in its mempool). A payment it does not know, or an error, is left
/// out: that decides nothing.
pub fn known_to_node(rpc: &mut dyn NodeRpc, ids: &[String]) -> Vec<(String, Option<u64>)> {
    ids.iter()
        .filter_map(|id| {
            let v = rpc.call("gettxstatus", json!({"id": id})).ok()?;
            if v.get("found").and_then(Value::as_bool) == Some(true) {
                return Some((id.clone(), v.get("height").and_then(Value::as_u64)));
            }
            (v.get("in_mempool").and_then(Value::as_bool) == Some(true)).then(|| (id.clone(), None))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{BlockRef, Note, NoteRole, PendingSpend, SentPayment};
    use crate::WalletError;

    fn job(status: &str, mined: Option<u64>) -> JobRecord {
        JobRecord { kind: "transfer".into(), status: status.into(), mined_height: mined, payment_id: Some("p".into()), ..JobRecord::default() }
    }

    fn scan_at(tip: u64, finalized: u64) -> ScanState {
        let mut s = ScanState::default();
        s.recent = vec![BlockRef { height: tip, id: String::new() }];
        s.finalized = finalized;
        s
    }

    #[test]
    fn a_job_reads_as_one_of_six_states() {
        let s = scan_at(100, 0);
        let st = |status: &str, mined: Option<u64>, depth: u64| state(&job(status, mined), &s, depth);
        assert_eq!(st("preparing", None, 20), "queued");
        assert_eq!(st("consolidating", None, 20), "queued");
        assert_eq!(st("proving", None, 20), "proving");
        assert_eq!(st("sending", None, 20), "proving");
        assert_eq!(st("submitted", None, 20), "sent");
        assert_eq!(st("submitted", Some(82), 20), "sent", "19 confirmations");
        assert_eq!(st("submitted", Some(81), 20), "confirmed", "20 confirmations");
        assert_eq!(st("submitted", Some(81), 0), "sent", "depth 0 waits for finality");
        assert_eq!(state(&job("submitted", Some(99)), &scan_at(100, 99), 0), "confirmed", "final");
        assert_eq!(st("unconfirmed", None, 20), "unknown");
        assert_eq!(st("failed", None, 20), "failed");
        assert_eq!(confirmations(&job("submitted", Some(81)), &s), 20);
        assert_eq!(confirmations(&job("submitted", None), &s), 0);
        assert!(["queued", "proving", "sent", "confirmed", "failed", "unknown"].iter().all(|x| STATES.contains(x)));
    }

    fn note(c: &str, spent: Option<u64>) -> Note {
        Note {
            commitment: c.into(),
            height: 5,
            block_id: String::new(),
            index: 0,
            role: NoteRole::Payment,
            amount: 5,
            serial: String::new(),
            blinding: String::new(),
            spent_height: spent,
            opening: Some(String::new()),
            key: None,
        }
    }

    fn sent(id: &str, input: &str) -> SentPayment {
        SentPayment { id: id.into(), commitment: "cc".into(), opening: String::new(), recipient: String::new(), to: String::new(), amount: 5, fee: 0, inputs: vec![input.into()], change_outputs: vec![], created_unix: 1 }
    }

    #[test]
    fn the_chain_decides_a_payment() {
        let mut s = scan_at(100, 0);
        s.pending.push(PendingSpend {
            id: "p1".into(),
            inputs: vec!["n1".into()],
            nullifiers: vec![],
            outputs: vec![],
            amount: 5,
            fee: 0,
            change: 0,
            to: String::new(),
            reference_height: 90,
            valid_until_height: 200,
            created_unix: 1,
            mined_height: None,
            registration: false,
        });
        s.sent = vec![sent("p1", "n1"), sent("p2", "n2"), sent("p3", "n3"), sent("p4", "n4")];
        s.notes = vec![note("n1", None), note("n2", Some(95)), note("n3", None)];
        assert_eq!(Outcomes::new(&s).of("p1"), Outcome::Waiting);
        s.pending[0].mined_height = Some(97);
        assert_eq!(Outcomes::new(&s).of("p1"), Outcome::Mined(97));
        assert_eq!(Outcomes::new(&s).of("p2"), Outcome::Mined(95));
        assert_eq!(Outcomes::new(&s).of("p3"), Outcome::Expired);
        assert_eq!(Outcomes::new(&s).of("p4"), Outcome::Unknown, "its input is not known");
        assert_eq!(Outcomes::new(&s).of("p5"), Outcome::Unknown);
    }

    struct Status;
    impl NodeRpc for Status {
        fn call(&mut self, method: &str, p: Value) -> Result<Value, WalletError> {
            assert_eq!(method, "gettxstatus");
            match p["id"].as_str().unwrap() {
                "mined" => Ok(json!({"found": true, "kind": "payment", "height": 41, "in_mempool": false})),
                "waiting" => Ok(json!({"found": false, "kind": "payment", "in_mempool": true, "reference_height": 40})),
                "gone" => Ok(json!({"found": false, "kind": "payment", "in_mempool": false, "reference_height": null})),
                _ => Err(WalletError::Node("down".into())),
            }
        }
    }

    #[test]
    fn the_node_is_asked_about_payments_of_unknown_fate() {
        let ids: Vec<String> = ["mined", "waiting", "gone", "error"].iter().map(|s| s.to_string()).collect();
        assert_eq!(known_to_node(&mut Status, &ids), [("mined".to_string(), Some(41)), ("waiting".to_string(), None)]);
    }
}
