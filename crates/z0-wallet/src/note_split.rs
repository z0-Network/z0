//! Keeping a hot wallet's notes many enough for steady withdrawals.
//!
//! A payment spends one note and its change waits for the spend depth, so a wallet with k
//! spendable notes makes about k withdrawals per anchor wait. [`plan_splits`] picks large notes
//! to split in two (a payment of half the note to the wallet itself, the rest as change) while
//! the wallet holds fewer than the kept number of notes of at least the minimum size.
//! `z0-wallet-rpc --keep-notes N` runs it when no job is under way.

use crate::scan::{Note, ScanState};

/// The label of a split's payment to the wallet itself (shown in `pending`).
pub const SPLIT_LABEL: &str = "split";

/// Notes counted towards the kept number: unspent, not locked by a payment, at least
/// `min_note`, and spendable now or a payment note on its way to the spend depth.
pub fn usable_notes(scan: &ScanState, min_note: u64) -> usize {
    scan.notes.iter().filter(|n| n.amount >= min_note.max(1) && n.spent_height.is_none() && !scan.is_pending(n) && (scan.is_spendable(n) || !n.is_reward())).count()
}

/// Up to `most` splits that bring the wallet towards `keep` usable notes: the largest spendable
/// notes that leave two notes of at least `min_note` after the fee `floor`, each with the
/// amount of its payment to the wallet (the change is the rest, never smaller).
pub fn plan_splits(scan: &ScanState, keep: usize, min_note: u64, floor: u64, most: usize) -> Vec<(Note, u64)> {
    let have = usable_notes(scan, min_note);
    if have >= keep {
        return vec![];
    }
    let min_note = min_note.max(1);
    let Some(least) = min_note.checked_mul(2).and_then(|m| m.checked_add(floor)) else { return vec![] };
    let mut big: Vec<&Note> = scan.spendable_notes().filter(|n| n.amount >= least).collect();
    big.sort_by(|a, b| b.amount.cmp(&a.amount).then_with(|| a.commitment.cmp(&b.commitment)));
    big.into_iter().take((keep - have).min(most)).map(|n| (n.clone(), (n.amount - floor) / 2)).collect()
}

/// Whether a payment of `need` atoms in at most `max_inputs` notes can be made once the notes
/// on their way are spendable: payment notes and change below the spend depth, and the change
/// of the wallet's payments not mined yet. Notes a payment or a job holds do not count.
pub fn payable_soon(scan: &ScanState, need: u64, max_inputs: usize) -> bool {
    let locked = scan.locked();
    let mut amounts: Vec<u64> = scan.notes.iter().filter(|n| n.spent_height.is_none() && !locked.contains(n.commitment.as_str()) && (!n.is_reward() || scan.is_spendable(n))).map(|n| n.amount).collect();
    amounts.extend(scan.pending.iter().filter(|p| p.mined_height.is_none() && p.change > 0).map(|p| p.change));
    amounts.sort_unstable_by(|a, b| b.cmp(a));
    amounts.iter().take(max_inputs).fold(0u64, |s, a| s.saturating_add(*a)) >= need
}

/// Whether a split of this wallet is still on its way: with the node and not settled.
pub fn splits_in_flight(scan: &ScanState) -> bool {
    scan.pending.iter().any(|p| p.to == SPLIT_LABEL && crate::consolidate::unsettled(scan, p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{BlockRef, NoteRole, PendingSpend};

    fn note(commitment: &str, height: u64, amount: u64) -> Note {
        Note {
            commitment: commitment.into(),
            height,
            block_id: String::new(),
            index: 0,
            role: NoteRole::Payment,
            amount,
            serial: String::new(),
            blinding: String::new(),
            spent_height: None,
            opening: Some(String::new()),
            key: None,
        }
    }

    fn scan(notes: Vec<Note>) -> ScanState {
        let mut s = ScanState::default();
        s.notes = notes;
        s.recent = vec![BlockRef { height: 100, id: String::new() }];
        s.anchor = 80;
        s
    }

    #[test]
    fn the_largest_notes_are_split_until_enough_are_kept() {
        let s = scan(vec![note("aa", 10, 1_000), note("bb", 10, 50), note("cc", 10, 400), note("dd", 90, 300)]);
        // dd is on its way to the spend depth and counts; bb is below the minimum.
        assert_eq!(usable_notes(&s, 100), 3);
        assert!(plan_splits(&s, 3, 100, 4, 8).is_empty());
        let plan = plan_splits(&s, 5, 100, 4, 8);
        assert_eq!(plan.iter().map(|(n, a)| (n.commitment.as_str(), *a)).collect::<Vec<_>>(), [("aa", 498), ("cc", 198)]);
        assert_eq!(plan_splits(&s, 9, 100, 4, 1).len(), 1, "at most as many as asked");
        // A note too small to leave two of the minimum is not split.
        assert_eq!(plan_splits(&s, 9, 199, 4, 8).iter().map(|(n, _)| n.commitment.as_str()).collect::<Vec<_>>(), ["aa"]);
    }

    #[test]
    fn locked_and_spent_notes_are_neither_counted_nor_split() {
        let mut s = scan(vec![note("aa", 10, 1_000), note("bb", 10, 1_000)]);
        s.notes[1].spent_height = Some(50);
        s.pending.push(PendingSpend {
            id: "p".into(),
            inputs: vec!["aa".into()],
            nullifiers: vec![],
            outputs: vec![],
            amount: 1,
            fee: 0,
            change: 0,
            to: SPLIT_LABEL.into(),
            reference_height: 99,
            valid_until_height: 300,
            created_unix: 1,
            mined_height: None,
            registration: false,
        });
        assert_eq!(usable_notes(&s, 1), 0);
        assert!(plan_splits(&s, 4, 1, 4, 8).is_empty());
        assert!(splits_in_flight(&s));
    }

    #[test]
    fn notes_on_their_way_make_a_payment_payable_soon() {
        // cc is spendable, dd below the spend depth, aa locked by a payment whose change is 600.
        let mut s = scan(vec![note("aa", 10, 1_000), note("cc", 10, 300), note("dd", 90, 500)]);
        assert!(payable_soon(&s, 1_000, 1));
        s.pending.push(PendingSpend {
            id: "p".into(),
            inputs: vec!["aa".into()],
            nullifiers: vec![],
            outputs: vec![],
            amount: 396,
            fee: 0,
            change: 600,
            to: String::new(),
            reference_height: 99,
            valid_until_height: 300,
            created_unix: 1,
            mined_height: None,
            registration: false,
        });
        assert!(!payable_soon(&s, 1_000, 1), "the locked note does not count");
        assert!(payable_soon(&s, 600, 1), "its change does");
        assert!(payable_soon(&s, 1_100, 2));
        assert!(!payable_soon(&s, 1_101, 2));
        assert!(payable_soon(&s, 1_400, 8));
        // Once mined the change is a note of its own, counted once.
        s.pending[0].mined_height = Some(99);
        s.notes[0].spent_height = Some(99);
        s.notes.push(note("ee", 99, 600));
        assert!(payable_soon(&s, 1_400, 8) && !payable_soon(&s, 1_401, 8));
    }
}
