//! Keeping received funds ready: while the wallet is signed in and nobody uses it, many small
//! received payments (pool payouts, bonuses) are merged into fewer, larger notes, one merge at
//! a time, so that a later payment needs no merges first.
//!
//! A merge is a payment to this wallet itself with up to 8 inputs (the zero fee tier plus the
//! chain's fee floor). It never takes the exact note of a queued or prepared bond, never runs
//! while payments are queued or another proof is made, and it gives way to anything the user
//! starts.

use serde::{Deserialize, Serialize};
use z0_wallet::consolidate::{merging, plan_tidy_skipping};
use z0_wallet::scan::{Note, ScanState};

use crate::format;

/// Settings of the background merges (`tidy` in the settings file).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TidySettings {
    pub enabled: bool,
    /// Start when the wallet holds more than this many spendable notes...
    pub above: usize,
    /// ...and merge until it holds this many.
    pub down_to: usize,
    /// Minutes without use before a merge starts.
    pub idle_minutes: u32,
}

impl Default for TidySettings {
    fn default() -> Self {
        Self { enabled: true, above: 16, down_to: 6, idle_minutes: 2 }
    }
}

/// Merges in flight above which no new one starts until some are final.
pub const MAX_IN_FLIGHT: usize = 12;

/// Notes smaller than this cost about as much to merge as they hold, and are left as they are.
pub const DUST: u64 = 3 * z0_wallet::FEE_FLOOR.1;

/// Whether `n` may be merged: not the exact note of a bond (`reserved` amounts) and not dust.
fn free(n: &Note, reserved: &[u64]) -> bool {
    n.amount > DUST && !reserved.contains(&n.amount)
}

/// Spendable notes the background merges may take.
pub fn free_notes(scan: &ScanState, reserved: &[u64]) -> usize {
    scan.notes.iter().filter(|n| scan.is_spendable(n) && free(n, reserved)).count()
}

/// The next merge: up to `merge_inputs` of the smallest free notes, when the wallet holds more
/// than `above` of them, or more than `down_to` while a run of merges is going on (`active`).
pub fn next_merge(scan: &ScanState, reserved: &[u64], s: &TidySettings, merge_inputs: usize, active: bool) -> Option<Vec<Note>> {
    let in_flight = scan.pending.iter().filter(|p| p.to == z0_wallet::consolidate::MERGE_LABEL && p.mined_height.is_none()).count();
    if !s.enabled || in_flight >= MAX_IN_FLIGHT {
        return None;
    }
    let count = free_notes(scan, reserved);
    let keep = s.down_to.max(1);
    if count <= if active { keep } else { s.above.max(keep) } {
        return None;
    }
    plan_tidy_skipping(scan, keep, merge_inputs, 1, &|n| !free(n, reserved)).into_iter().next()
}

/// The Balance page's line about the background merges (empty: nothing to say).
pub fn status(scan: &ScanState, running: Option<usize>) -> String {
    let confirming = merging(scan);
    match running {
        Some(n) => format!("Combining {n} small payments into one larger note in the background."),
        None if confirming > 0 => format!("{} {} of combined payments is confirming.", format::amount(confirming), z0_wallet::TICKER),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_wallet::scan::{BlockRef, NoteRole, PendingSpend};

    const COIN: u64 = z0_wallet::ATOMS_PER_COIN;

    fn scan(amounts: &[u64]) -> ScanState {
        let mut s = ScanState::default();
        s.notes = amounts
            .iter()
            .enumerate()
            .map(|(i, a)| Note {
                commitment: format!("{i:0128x}"),
                height: 10,
                block_id: String::new(),
                index: 0,
                role: NoteRole::Payment,
                amount: *a,
                serial: String::new(),
                blinding: String::new(),
                spent_height: None,
                opening: Some(String::new()),
                key: None,
            })
            .collect();
        s.finalized = 100;
        s.recent.push(BlockRef { height: 100, id: "00".repeat(64) });
        s
    }

    fn submit(s: &mut ScanState, group: &[Note]) {
        s.pending.push(PendingSpend {
            id: format!("merge-{}", group[0].commitment),
            inputs: group.iter().map(|n| n.commitment.clone()).collect(),
            nullifiers: vec![],
            outputs: vec![],
            amount: group.iter().map(|n| n.amount).sum(),
            fee: 0,
            change: 0,
            to: z0_wallet::consolidate::MERGE_LABEL.into(),
            reference_height: 100,
            valid_until_height: 200,
            created_unix: 0,
            mined_height: None,
            registration: false,
        });
    }

    #[test]
    fn many_small_payouts_merge_eight_at_a_time_down_to_a_few() {
        let s = TidySettings::default();
        let mut amounts: Vec<u64> = (0..40).map(|i| COIN / 10 + i * COIN / 100).collect();
        amounts.push(500 * COIN);
        let mut w = scan(&amounts);
        let first = next_merge(&w, &[], &s, 8, false).unwrap();
        assert_eq!(first.len(), 8);
        assert!(first.iter().all(|n| n.amount < COIN), "the smallest notes first");
        let mut merges = 0;
        let mut active = false;
        while let Some(g) = next_merge(&w, &[], &s, 8, active) {
            assert!(g.len() >= 2 && g.len() <= 8);
            submit(&mut w, &g);
            merges += 1;
            active = true;
        }
        assert_eq!(merges, 5, "41 notes: five merges of 8 leave the large one");
        assert!(free_notes(&w, &[]) <= s.down_to);
        assert!(status(&w, None).contains("is confirming"), "{}", status(&w, None));
        assert_eq!(status(&w, Some(8)), "Combining 8 small payments into one larger note in the background.");
    }

    #[test]
    fn few_notes_bond_notes_and_dust_are_left_alone() {
        let s = TidySettings::default();
        assert!(next_merge(&scan(&[COIN; 16]), &[], &s, 8, false).is_none(), "16 notes are not many");
        assert!(next_merge(&scan(&[COIN; 17]), &[], &s, 8, false).is_some());
        assert!(next_merge(&scan(&[COIN; 10]), &[], &s, 8, true).is_some(), "a run goes on down to 6");
        let off = TidySettings { enabled: false, ..TidySettings::default() };
        assert!(next_merge(&scan(&[COIN; 40]), &[], &off, 8, false).is_none());
        // The exact notes of queued bonds stay; so do notes too small to be worth a merge.
        let bond = 1_000 * COIN + 400_000;
        let mut amounts = vec![bond; 10];
        amounts.extend([DUST; 10]);
        amounts.extend([COIN; 9]);
        let w = scan(&amounts);
        assert_eq!(free_notes(&w, &[bond]), 9);
        assert!(next_merge(&w, &[bond], &s, 8, false).is_none());
        let g = next_merge(&w, &[], &s, 8, false).unwrap();
        assert!(g.iter().all(|n| n.amount > DUST));
        assert!(next_merge(&w, &[bond], &s, 8, true).unwrap().iter().all(|n| n.amount == COIN));
        // No more than MAX_IN_FLIGHT merges wait at once.
        let mut w = scan(&[COIN; 200]);
        for _ in 0..MAX_IN_FLIGHT {
            let g = next_merge(&w, &[], &s, 8, true).unwrap();
            submit(&mut w, &g);
        }
        assert!(next_merge(&w, &[], &s, 8, true).is_none());
        assert_eq!(status(&scan(&[COIN]), None), "");
    }

    #[test]
    fn old_settings_files_get_the_defaults() {
        let s: TidySettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, TidySettings::default());
        let s: TidySettings = serde_json::from_str(r#"{"enabled":false}"#).unwrap();
        assert!(!s.enabled && s.above == 16);
    }
}
