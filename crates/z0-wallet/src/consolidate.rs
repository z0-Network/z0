//! Consolidation: merge many small notes into a few large ones (payments to this wallet itself).
//!
//! A payment spends at most [`MAX_MULTI_INPUTS`] notes (the largest pinned shape, 8 -> 2; dev key
//! packages pin only up to 4). A miner's wallet holds hundreds of reward notes, so a large
//! payment, or the one exact note a bond needs, may need more notes than one payment can spend.
//! The wallet then merges notes first: each merge spends `merge_inputs` notes (4 -> 1 or 8 -> 1;
//! the second output is the usual zero-value change) to this wallet's own address. Once the
//! merges are final, the payment fits.
//!
//! * [`plan_for_payment`]: the fewest merges (of the largest notes) after which a payment of
//!   `need` atoms fits in `max_inputs` inputs; `enough = false` when one round is not enough
//!   (the merged notes are merged again in the next round).
//! * [`plan_tidy`]: when the wallet holds more than `many` spendable notes, merges of the
//!   smallest ones (the wallet-rpc's background consolidation, `z0-wallet consolidate`).
//! * [`plan_payable_skipping`]: the fewest merges of the smallest notes that keep all the
//!   wallet holds payable in one payment (the desktop wallet's background merges).
//! * [`run_merges`]: prepare (under the prover slot), prove, submit and record each merge.
//! * [`consolidate_for_payment`]: rounds of merges, waiting for each round to become final,
//!   until the payment fits (`z0-wallet send` and the wallet-rpc `transfer` do this
//!   automatically).
//!
//! Privacy: a merge is a payment with several inputs, so its input count is public; all its
//! value goes to this wallet. Fees: the merges pay `fee` each (the zero tier by default).

use relation::WalletKeys;
use z0_relation as relation;

use crate::node::{sync, NodeRpc};
use crate::prover_slot::ProverSlot;
use crate::scan::{Note, PendingSpend, ScanState};
use crate::send::{prepare_send_notes, select_inputs, submit_and_record, PreparedSend, SendRequest, INPUT_SHAPES, MAX_MULTI_INPUTS};
use crate::{format_amount, Wallet, WalletError};

/// The `to` label of a merge in `pending` (how the wallet tells its merges in flight).
pub const MERGE_LABEL: &str = "consolidation";
/// Spendable notes above which [`plan_tidy`] merges (the background consolidation).
pub const DEFAULT_MANY_NOTES: usize = 32;
/// Most rounds [`consolidate_for_payment`] runs: with 4 -> 1 merges, enough for a payment
/// from about 250,000 small notes.
pub const MAX_ROUNDS: u32 = 8;

/// Most rounds of merges of `merge_inputs` notes: [`MAX_ROUNDS`] for 4 or more, more rounds
/// for the smaller merges of a machine short of memory (as many notes in the end).
pub fn max_rounds(merge_inputs: usize) -> u32 {
    match merge_inputs {
        0..=2 => 2 * MAX_ROUNDS + 2,
        3 => 3 * MAX_ROUNDS / 2 + 1,
        _ => MAX_ROUNDS,
    }
}

/// The largest pinned input count in `2..=n`.
pub fn shape_at_most(n: usize) -> Option<usize> {
    INPUT_SHAPES.iter().rev().copied().find(|&s| (2..=n).contains(&s))
}

/// Merges of one round.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergePlan {
    pub groups: Vec<Vec<Note>>,
    /// After these merges the payment fits (false: another round will be needed).
    pub enough: bool,
}

fn spendable_desc(scan: &ScanState) -> Vec<Note> {
    let mut v: Vec<Note> = scan.notes.iter().filter(|n| scan.is_spendable(n) && n.amount > 0).cloned().collect();
    v.sort_by(|a, b| b.amount.cmp(&a.amount).then_with(|| a.commitment.cmp(&b.commitment)));
    v
}

/// Whether notes of these amounts (largest first) pay `need` with at most `max_inputs` inputs
/// at a pinned input count.
fn fits(desc: &[u64], need: u64, max_inputs: usize) -> bool {
    let mut sum = 0u64;
    for (i, a) in desc.iter().enumerate() {
        sum = sum.saturating_add(*a);
        if sum >= need {
            let k = i + 1;
            return INPUT_SHAPES.iter().any(|&s| s >= k && s <= max_inputs && s <= desc.len());
        }
    }
    false
}

/// The merges after which a payment of `need` atoms fits in `max_inputs` inputs (see the module
/// docs). Empty when it already fits; an error when the wallet cannot cover `need` at all.
pub fn plan_for_payment(scan: &ScanState, need: u64, max_inputs: usize, merge_inputs: usize) -> Result<MergePlan, WalletError> {
    plan_for_payment_with_floor(scan, need, max_inputs, merge_inputs, (0, 0))
}

/// [`plan_for_payment`] counting each merged note at its total less the merge's fee floor
/// (`floor`: atoms per payment, atoms per input and output), so that a payment close to all the
/// wallet holds needs no extra round for the fees.
pub fn plan_for_payment_with_floor(scan: &ScanState, need: u64, max_inputs: usize, merge_inputs: usize, floor: (u64, u64)) -> Result<MergePlan, WalletError> {
    let cost = |inputs: usize| floor.0.saturating_add(floor.1.saturating_mul((inputs + crate::send::OUTPUTS) as u64));
    if select_inputs(scan, need, max_inputs).is_ok() {
        return Ok(MergePlan { groups: vec![], enough: true });
    }
    let notes = spendable_desc(scan);
    let total: u64 = notes.iter().map(|n| n.amount).sum();
    if total < need {
        return Err(WalletError::Format(format!("insufficient spendable funds: need {}, spendable {}", format_amount(need), format_amount(total))));
    }
    let m = shape_at_most(merge_inputs.min(MAX_MULTI_INPUTS)).ok_or_else(|| WalletError::Format("a merge needs at least 2 inputs".into()))?;
    let amounts: Vec<u64> = notes.iter().map(|n| n.amount).collect();
    let (sizes, enough) = plan_round(&amounts, need, max_inputs, m, &cost);
    let mut used = 0;
    let groups = sizes
        .into_iter()
        .map(|k| {
            used += k;
            notes[used - k..used].to_vec()
        })
        .collect();
    Ok(MergePlan { groups, enough })
}

/// One round of [`plan_for_payment_with_floor`] over amounts sorted largest first: the sizes of
/// the merges, taken in order from the front, and whether the payment fits after them. A merged
/// note counts at its total less `cost` of its size. The next largest merges are added until
/// the payment fits, or until the merged notes alone cover it (the next round merges those, and
/// the other notes are left as they are).
fn plan_round(desc: &[u64], need: u64, max_inputs: usize, m: usize, cost: &dyn Fn(usize) -> u64) -> (Vec<usize>, bool) {
    let mut sizes = Vec::new();
    let mut outputs: Vec<u64> = Vec::new();
    let mut used = 0;
    let mut merged = 0u64;
    while let Some(take) = shape_at_most((desc.len() - used).min(m)) {
        let total = desc[used..used + take].iter().fold(0u64, |s, a| s.saturating_add(*a));
        merged = merged.saturating_add(total).saturating_sub(cost(take));
        let out = total.saturating_sub(cost(take));
        let at = outputs.partition_point(|o| *o >= out);
        outputs.insert(at, out);
        outputs.truncate(max_inputs);
        sizes.push(take);
        used += take;
        // Only the largest `max_inputs` amounts can make the payment.
        let mut top: Vec<u64> = outputs.iter().chain(desc[used..].iter().take(max_inputs)).copied().collect();
        top.sort_unstable_by(|a, b| b.cmp(a));
        top.truncate(max_inputs);
        if fits_top(&top, sizes.len() + desc.len() - used, need, max_inputs) {
            return (sizes, true);
        }
        if merged >= need {
            break;
        }
    }
    (sizes, false)
}

/// [`fits`] from the largest `max_inputs` amounts (`top`, largest first) of `len` notes.
fn fits_top(top: &[u64], len: usize, need: u64, max_inputs: usize) -> bool {
    let mut sum = 0u64;
    for (i, a) in top.iter().enumerate() {
        sum = sum.saturating_add(*a);
        if sum >= need {
            let k = i + 1;
            return INPUT_SHAPES.iter().any(|&s| s >= k && s <= max_inputs && s <= len);
        }
    }
    false
}

/// The most one payment of at most `max_inputs` notes can spend now: the largest spendable
/// notes at the largest pinned input count.
pub fn payable_now(scan: &ScanState, max_inputs: usize) -> u64 {
    let notes = spendable_desc(scan);
    let k = INPUT_SHAPES.iter().rev().copied().find(|&s| s <= max_inputs.max(1) && s <= notes.len()).unwrap_or(0);
    notes[..k].iter().fold(0u64, |s, n| s.saturating_add(n.amount))
}

/// The error of a payment of `need` atoms that no single spendable note covers while the
/// spendable notes together do, when the wallet cannot combine them (`why`). `None` otherwise.
pub fn several_notes_blocked(scan: &ScanState, need: u64, why: &str) -> Option<WalletError> {
    let notes = spendable_desc(scan);
    let total = notes.iter().fold(0u64, |s, n| s.saturating_add(n.amount));
    let largest = notes.first().map_or(0, |n| n.amount);
    (largest < need && total >= need).then(|| {
        WalletError::Format(format!(
            "no single note covers {} (the largest is {}); the wallet holds it in {} smaller notes, and {why}",
            format_amount(need),
            format_amount(largest),
            notes.len()
        ))
    })
}

/// The most one payment of at most `max_inputs` notes can send once small notes are merged
/// (`merge_inputs` at a time): the largest amount for which the rounds of
/// [`plan_for_payment_with_floor`], each merge paying its fee floor, end with a payment that
/// fits, its own floor for `max_inputs` inputs included. `floor` is the chain's fee floor:
/// atoms per payment, atoms per input and output.
pub fn sendable_after_merges(scan: &ScanState, max_inputs: usize, merge_inputs: usize, floor: (u64, u64)) -> u64 {
    let cost = |inputs: usize| floor.0.saturating_add(floor.1.saturating_mul((inputs + crate::send::OUTPUTS) as u64));
    let notes: Vec<u64> = spendable_desc(scan).iter().map(|n| n.amount).collect();
    let pay = INPUT_SHAPES.iter().rev().copied().find(|&s| s <= max_inputs.max(1)).unwrap_or(1);
    let m = shape_at_most(merge_inputs.min(MAX_MULTI_INPUTS));
    let delivers = |amount: u64| {
        let need = amount.saturating_add(cost(pay));
        let mut desc = notes.clone();
        for _ in 0..=max_rounds(merge_inputs) {
            if fits(&desc, need, max_inputs) {
                return true;
            }
            let Some(m) = m else { return false };
            if desc.iter().fold(0u64, |s, a| s.saturating_add(*a)) < need {
                return false;
            }
            let (sizes, _) = plan_round(&desc, need, max_inputs, m, &cost);
            let mut next = Vec::with_capacity(desc.len());
            let mut used = 0;
            for k in sizes {
                let total = desc[used..used + k].iter().fold(0u64, |s, a| s.saturating_add(*a));
                // A merge worth no more than its fee floor cannot be made.
                if total <= cost(k) {
                    return false;
                }
                next.push(total - cost(k));
                used += k;
            }
            if used == 0 {
                return false;
            }
            next.extend_from_slice(&desc[used..]);
            next.sort_unstable_by(|a, b| b.cmp(a));
            desc = next;
        }
        false
    };
    if !delivers(1) {
        return 0;
    }
    let (mut lo, mut hi) = (1u64, notes.iter().fold(0u64, |s, a| s.saturating_add(*a)).saturating_add(1));
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if delivers(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Atoms in this wallet's merges that are not final yet.
pub fn merging(scan: &ScanState) -> u64 {
    scan.pending.iter().filter(|p| p.to == MERGE_LABEL && unsettled(scan, p)).fold(0u64, |s, p| s.saturating_add(p.amount))
}

/// Whether pending send `p` still holds a payment back: not mined yet, or its block is above
/// the height whose notes can be spent. A mined send stays pending until it is final, which
/// can take days (before the first stake checkpoint) or never come (a network without them).
pub(crate) fn unsettled(scan: &ScanState, p: &PendingSpend) -> bool {
    p.mined_height.is_none_or(|h| h > scan.spendable_height())
}

/// Why a payment of `need` atoms cannot be made at this moment although the wallet holds
/// enough, with what one payment can spend now. `None` when it fits or the wallet is short.
pub fn not_payable_yet(scan: &ScanState, need: u64, max_inputs: usize) -> Option<WalletError> {
    if select_inputs(scan, need, max_inputs).is_ok() {
        return None;
    }
    let spendable = spendable_desc(scan).iter().fold(0u64, |s, n| s.saturating_add(n.amount));
    let merging = merging(scan);
    if spendable.saturating_add(merging) < need {
        return None;
    }
    let payable = format_amount(payable_now(scan, max_inputs));
    let need = format_amount(need);
    Some(WalletError::Format(match merging {
        0 => format!("payable now: {payable} in one payment of up to {max_inputs} notes, {need} needed; merge notes first (consolidate)"),
        m => format!("payable now: {payable} in one payment of up to {max_inputs} notes, {need} needed; {} is in merges that are not final yet", format_amount(m)),
    }))
}

/// Merges of the smallest spendable notes when the wallet holds more than `many` of them: up to
/// `max_groups` groups of `merge_inputs`, just enough to come back to `many` notes.
pub fn plan_tidy(scan: &ScanState, many: usize, merge_inputs: usize, max_groups: usize) -> Vec<Vec<Note>> {
    plan_tidy_skipping(scan, many, merge_inputs, max_groups, &|_| false)
}

/// [`plan_tidy`] among the spendable notes that `skip` does not hold back (the exact note of a
/// bond, dust).
pub fn plan_tidy_skipping(scan: &ScanState, many: usize, merge_inputs: usize, max_groups: usize, skip: &dyn Fn(&Note) -> bool) -> Vec<Vec<Note>> {
    let mut notes = spendable_desc(scan);
    notes.retain(|n| !skip(n));
    notes.reverse();
    let Some(m) = shape_at_most(merge_inputs.min(MAX_MULTI_INPUTS)) else { return vec![] };
    let mut count = notes.len();
    let mut groups = Vec::new();
    let mut used = 0;
    while count > many && groups.len() < max_groups {
        let Some(take) = shape_at_most((notes.len() - used).min(m)) else { break };
        groups.push(notes[used..used + take].to_vec());
        used += take;
        count -= take - 1;
    }
    groups
}

/// Whether `count` notes can all be spent by one payment of at most `max_inputs` inputs: a
/// pinned input count within the limit (5 and 7 have no shape).
pub fn payable_at_once(count: usize, max_inputs: usize) -> bool {
    count == 0 || (count <= max_inputs && INPUT_SHAPES.contains(&count))
}

/// The merge sizes of one round that keep `count` notes payable in one payment of at most
/// `max_inputs` inputs, when `free` of them can be merged now (the others are merges still
/// confirming). Nothing up to `max_inputs` notes: a count without a shape (5, 7) waits for
/// the next payment received rather than costing a merge of its own. Above that, the fewest
/// merges that make the notes fit in this round, leaving as few as possible; when no round
/// can, only full merges of `merge_inputs`, the same ones a payment of everything would need.
pub fn round_sizes(free: usize, count: usize, max_inputs: usize, merge_inputs: usize) -> Vec<usize> {
    let Some(m) = shape_at_most(merge_inputs.min(MAX_MULTI_INPUTS)) else { return vec![] };
    if count <= max_inputs {
        return vec![];
    }
    // Notes each merge size removes, and the sums g merges can remove.
    let cuts: Vec<usize> = INPUT_SHAPES.iter().filter(|s| (2..=m).contains(*s)).map(|s| s - 1).collect();
    let mut reach = vec![vec![true]];
    // g merges leave at least `count - free + g` notes: past `max_inputs` merges nothing fits.
    for g in 1..=(free / 2).min(max_inputs) {
        let prev = &reach[g - 1];
        let mut next = vec![false; prev.len() + m - 1];
        for r in (0..prev.len()).filter(|&r| prev[r]) {
            for c in &cuts {
                next[r + c] = true;
            }
        }
        let best = (0..next.len()).rev().find(|&r| next[r] && r + g <= free && r < count && payable_at_once(count - r, max_inputs));
        reach.push(next);
        if let Some(mut r) = best {
            let mut sizes = Vec::with_capacity(g);
            for left in (0..g).rev() {
                let c = *cuts.iter().rev().find(|&&c| c <= r && reach[left].get(r - c).copied().unwrap_or(false)).expect("a reachable sum splits");
                sizes.push(c + 1);
                r -= c;
            }
            return sizes;
        }
    }
    vec![m; free / m]
}

/// The merges of this round that keep the spendable notes `skip` does not hold back (the
/// exact note of a bond, dust) payable in one payment of at most `max_inputs` inputs:
/// [`round_sizes`] over the smallest notes first. `to_come`: merged notes not spendable yet.
pub fn plan_payable_skipping(scan: &ScanState, max_inputs: usize, merge_inputs: usize, to_come: usize, skip: &dyn Fn(&Note) -> bool) -> Vec<Vec<Note>> {
    let mut notes = spendable_desc(scan);
    notes.retain(|n| !skip(n));
    notes.reverse();
    let mut used = 0;
    round_sizes(notes.len(), notes.len() + to_come, max_inputs, merge_inputs)
        .into_iter()
        .map(|k| {
            used += k;
            notes[used - k..used].to_vec()
        })
        .collect()
}

/// This wallet's merges that are not final yet.
pub fn unsettled_merges(scan: &ScanState) -> impl Iterator<Item = &PendingSpend> {
    scan.pending.iter().filter(move |p| p.to == MERGE_LABEL && unsettled(scan, p))
}

/// The payment of a merge: the group's total minus `fee` and the chain's fee `floor` for the
/// merge's shape ([`crate::send::fee_floor`]), to this wallet's own address.
pub fn merge_request(wallet: &Wallet, group: &[Note], fee: u64, floor: u64) -> Result<SendRequest, WalletError> {
    let total = group.iter().try_fold(0u64, |s, n| s.checked_add(n.amount)).ok_or_else(|| WalletError::Format("merge total overflows".into()))?;
    let amount = fee
        .checked_add(floor)
        .and_then(|f| total.checked_sub(f))
        .filter(|a| *a > 0)
        .ok_or_else(|| WalletError::Format("the merge fee is not below the notes' total".into()))?;
    Ok(SendRequest { recipient: wallet.capability().to_vec(), label: MERGE_LABEL.into(), amount, fee })
}

/// Turns a prepared payment into `(proof, proof suite)` (the external prover).
pub type MergeProve<'a> = dyn FnMut(&PreparedSend) -> Result<(Vec<u8>, u16), WalletError> + 'a;

/// A step of the merges, for a progress display ([`run_merges_with`],
/// [`consolidate_for_payment_with`]). `Display` gives the line the command-line tools print.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeEvent {
    /// A round of `merges` merges starts, `notes` notes in all, so that a payment of `need`
    /// fits in `max_inputs` inputs; `more`: another round will follow.
    Round { round: u32, merges: usize, notes: usize, need: u64, max_inputs: usize, merge_inputs: usize, more: bool },
    /// Merge `step` of `steps`: `notes` notes into one of `amount`.
    Merge { step: usize, steps: usize, notes: usize, amount: u64 },
    /// Another proof holds the prover slot.
    SlotBusy,
    /// A merge's witness left the payment window while it was proved (why): proving again.
    Rebuild(String),
    /// The round is submitted: waiting for its notes to be final.
    Waiting,
}

impl std::fmt::Display for MergeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Round { round, merges, need, max_inputs, merge_inputs, more, .. } => write!(
                f,
                "the payment of {} needs more than {max_inputs} notes: round {round}, {merges} merge(s) of up to {merge_inputs} notes{}",
                format_amount(*need),
                if *more { " (another round will follow)" } else { "" }
            ),
            Self::Merge { step, steps, notes, amount } => write!(f, "merge {step}/{steps}: {notes} notes -> one note of {}", format_amount(*amount)),
            Self::SlotBusy => f.write_str("another proof holds the prover slot: waiting for it"),
            Self::Rebuild(why) => write!(f, "{why}: building a new witness and proving again"),
            Self::Waiting => f.write_str("waiting for the merges to be mined and final"),
        }
    }
}

/// Prepare (the prover slot taken first, so waiting for it never ages the witness), prove,
/// submit and record one merge per group; the caller saves the wallet. Returns the payment ids.
/// A proof whose reference height left the payment window is rebuilt once.
#[allow(clippy::too_many_arguments)]
pub fn run_merges(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    groups: &[Vec<Note>],
    fee: u64,
    slot: &ProverSlot,
    prove: &mut MergeProve<'_>,
    notice: &mut dyn FnMut(&str),
) -> Result<Vec<String>, WalletError> {
    run_merges_with(wallet, keys, rpc, groups, fee, slot, prove, &mut |e| notice(&e.to_string()))
}

/// [`run_merges`] reporting each step as a [`MergeEvent`].
#[allow(clippy::too_many_arguments)]
pub fn run_merges_with(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    groups: &[Vec<Note>],
    fee: u64,
    slot: &ProverSlot,
    prove: &mut MergeProve<'_>,
    event: &mut dyn FnMut(&MergeEvent),
) -> Result<Vec<String>, WalletError> {
    let mut ids = Vec::new();
    for (i, g) in groups.iter().enumerate() {
        let floor = crate::send::fee_floor(wallet, &crate::node::node_info(rpc)?, g.len())?;
        let req = merge_request(wallet, g, fee, floor)?;
        event(&MergeEvent::Merge { step: i + 1, steps: groups.len(), notes: g.len(), amount: req.amount });
        let mut attempt = 0;
        let (prepared, proof, suite) = loop {
            let guard = slot.acquire(&mut || event(&MergeEvent::SlotBusy))?;
            let prepared = prepare_send_notes(wallet, keys, rpc, &req, g.clone())?;
            let (proof, suite) = prove(&prepared)?;
            drop(guard);
            let info = crate::node::node_info(rpc)?;
            match crate::stake::check_fresh(prepared.reference_height, info.height, info.payment_window, 0, None) {
                Ok(()) => break (prepared, proof, suite),
                Err(why) if attempt == 0 => {
                    attempt += 1;
                    event(&MergeEvent::Rebuild(why.to_string()));
                }
                Err(why) => return Err(WalletError::Node(format!("merge proof is stale: {why}"))),
            }
        };
        // A merge whose answer was lost is waited for like the others, until mined or expired.
        let s = submit_and_record(wallet, rpc, &prepared, &proof, suite, crate::wallet_rpc::now_unix())?.into_submitted();
        ids.push(s.id);
    }
    Ok(ids)
}

/// Whether merges of this wallet are still in flight (submitted, not final or expired).
pub fn merges_in_flight(scan: &ScanState) -> bool {
    scan.pending.iter().any(|p| p.to == MERGE_LABEL && unsettled(scan, p))
}

/// Run rounds of merges until a payment of `need` atoms fits in `max_inputs` inputs: each round
/// is proven and submitted, then the wallet waits (polling every `poll_secs`, saving through
/// `save`) until the merged notes are final. Returns the merges made. Gives up after
/// [`max_rounds`] rounds or when the node does not move for `stall_secs`.
#[allow(clippy::too_many_arguments)]
pub fn consolidate_for_payment(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    need: u64,
    max_inputs: usize,
    merge_inputs: usize,
    fee: u64,
    slot: &ProverSlot,
    prove: &mut MergeProve<'_>,
    notice: &mut dyn FnMut(&str),
    save: &mut dyn FnMut(&Wallet) -> Result<(), WalletError>,
    poll_secs: u64,
    stall_secs: u64,
) -> Result<usize, WalletError> {
    let mut event = |e: &MergeEvent| notice(&e.to_string());
    consolidate_for_payment_with(wallet, keys, rpc, need, max_inputs, merge_inputs, fee, slot, prove, &mut event, save, poll_secs, stall_secs)
}

/// [`consolidate_for_payment`] reporting each step as a [`MergeEvent`].
#[allow(clippy::too_many_arguments)]
pub fn consolidate_for_payment_with(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    need: u64,
    max_inputs: usize,
    merge_inputs: usize,
    fee: u64,
    slot: &ProverSlot,
    prove: &mut MergeProve<'_>,
    event: &mut dyn FnMut(&MergeEvent),
    save: &mut dyn FnMut(&Wallet) -> Result<(), WalletError>,
    poll_secs: u64,
    stall_secs: u64,
) -> Result<usize, WalletError> {
    let mut made = 0;
    let mut round = 0;
    let mut last = (0u64, std::time::Instant::now());
    loop {
        sync(wallet, rpc)?;
        crate::receive::receive(wallet, keys, rpc)?;
        save(wallet)?;
        if merges_in_flight(wallet.scan()) {
            let h = wallet.scan().cursor().map_or(0, |c| c.height);
            if h != last.0 {
                last = (h, std::time::Instant::now());
            } else if last.1.elapsed().as_secs() > stall_secs {
                return Err(WalletError::Node(format!("the node stayed at height {h} for {stall_secs} s while merges were pending")));
            }
            std::thread::sleep(std::time::Duration::from_secs(poll_secs));
            continue;
        }
        let floor = crate::node::node_info(rpc)?.fee_floor.unwrap_or((0, 0));
        let plan = plan_for_payment_with_floor(wallet.scan(), need, max_inputs, merge_inputs, floor)?;
        if plan.groups.is_empty() {
            return Ok(made);
        }
        round += 1;
        let most = max_rounds(merge_inputs);
        if round > most {
            return Err(WalletError::Format(format!("the payment still needs more than {max_inputs} notes after {most} rounds of merges")));
        }
        event(&MergeEvent::Round {
            round,
            merges: plan.groups.len(),
            notes: plan.groups.iter().map(Vec::len).sum(),
            need,
            max_inputs,
            merge_inputs,
            more: !plan.enough,
        });
        made += run_merges_with(wallet, keys, rpc, &plan.groups, fee, slot, prove, event)?.len();
        save(wallet)?;
        event(&MergeEvent::Waiting);
        last = (0, std::time::Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{BlockRef, NoteRole};

    fn note(i: usize, amount: u64) -> Note {
        Note {
            commitment: format!("{i:0128x}"),
            height: 10,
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

    /// Thousands of pool payouts between 0.01 and 0.05 Z0: the rounds of merges end with a
    /// payment of at most 4 notes, well within [`MAX_ROUNDS`].
    #[test]
    fn thousands_of_tiny_notes_merge_in_rounds() {
        let cent = crate::ATOMS_PER_COIN / 100;
        let mut amounts: Vec<u64> = (0..4000).map(|i| (1 + i as u64 % 5) * cent).collect();
        let need = 100 * crate::ATOMS_PER_COIN;
        let mut rounds = 0;
        loop {
            let s = scan(&amounts);
            let plan = plan_for_payment(&s, need, 4, 4).unwrap();
            if plan.groups.is_empty() {
                break;
            }
            rounds += 1;
            assert!(rounds <= MAX_ROUNDS, "round {rounds}");
            let mut merged: Vec<u64> = Vec::new();
            let mut gone = std::collections::BTreeSet::new();
            for g in &plan.groups {
                merged.push(g.iter().map(|n| n.amount).sum::<u64>() - crate::send::FEE_FLOOR.0 - crate::send::FEE_FLOOR.1 * (g.len() as u64 + 1));
                gone.extend(g.iter().map(|n| n.commitment.clone()));
            }
            amounts = s.notes.iter().filter(|n| !gone.contains(&n.commitment)).map(|n| n.amount).chain(merged).collect();
        }
        assert!(rounds >= 5, "{rounds} rounds");
        assert!(select_inputs(&scan(&amounts), need, 4).is_ok());
    }

    fn scan(amounts: &[u64]) -> ScanState {
        let mut s = ScanState::default();
        s.notes = amounts.iter().enumerate().map(|(i, a)| note(i, *a)).collect();
        s.finalized = 100;
        s.recent.push(BlockRef { height: 100, id: "00".repeat(64) });
        s
    }

    #[test]
    fn no_merge_when_the_payment_fits() {
        let s = scan(&[10; 20]);
        assert_eq!(plan_for_payment(&s, 40, 4, 4).unwrap(), MergePlan { groups: vec![], enough: true });
        assert!(plan_for_payment(&s, 201, 4, 4).is_err(), "more than the wallet has");
    }

    #[test]
    fn merges_the_largest_notes_until_the_payment_fits() {
        // 30 notes of 10 and two of 50: 160 needs 6 inputs at most 4 -> merge.
        let mut amounts = vec![10; 30];
        amounts.extend([50, 50]);
        let s = scan(&amounts);
        let p = plan_for_payment(&s, 160, 4, 4).unwrap();
        assert!(p.enough);
        // One 4 -> 1 merge of the largest notes (50+50+10+10 = 120) + three notes of 10 = 150 < 160;
        // two merges (120, 40) + two notes of 10 = 180 >= 160.
        assert_eq!(p.groups.len(), 2);
        assert!(p.groups.iter().all(|g| g.len() == 4));
        assert_eq!(p.groups[0].iter().map(|n| n.amount).sum::<u64>(), 120);
        // 8 -> 1 merges (mainnet shapes) need fewer.
        let p8 = plan_for_payment(&s, 160, 8, 8).unwrap();
        assert!(p8.groups.is_empty(), "8 inputs cover it directly");
        let p8 = plan_for_payment(&scan(&[10; 40]), 300, 8, 8).unwrap();
        assert!(p8.enough);
        assert!(p8.groups.iter().all(|g| g.len() == 8));
        assert_eq!(p8.groups.len(), 4, "four merges of 80 + four notes of 10 = 360");
    }

    #[test]
    fn several_rounds_when_one_is_not_enough() {
        // 1000 needs 100 notes of 10: with 4 -> 1 merges a round yields at most 4 * 16 = 160
        // in the 4 largest notes.
        let s = scan(&[10; 120]);
        let p = plan_for_payment(&s, 1000, 4, 4).unwrap();
        assert!(!p.enough);
        assert_eq!(p.groups.len(), 25, "merges of 40 until they hold the 1000; the other notes stay");
        // More than the merges of a round can hold together: every note is merged.
        assert_eq!(plan_for_payment(&s, 1200, 4, 4).unwrap().groups.len(), 30);
    }

    const COIN: u64 = crate::ATOMS_PER_COIN;

    fn total(s: &ScanState) -> u64 {
        s.notes.iter().filter(|n| n.spent_height.is_none()).map(|n| n.amount).sum()
    }

    /// What the chain does with a merge once it is final: the inputs are spent and one note of
    /// their total less the fee exists.
    fn settle(s: &mut ScanState, group: &[Note], fee: u64, serial: &mut usize) {
        let mut sum = 0u64;
        for g in group {
            let n = s.notes.iter_mut().find(|n| n.commitment == g.commitment && n.spent_height.is_none()).expect("an unspent note of this wallet");
            n.spent_height = Some(50);
            sum = sum.checked_add(n.amount).unwrap();
        }
        *serial += 1;
        s.notes.push(note(*serial, sum.checked_sub(fee).unwrap()));
    }

    fn pending_merge(group: &[Note], fee: u64) -> crate::scan::PendingSpend {
        crate::scan::PendingSpend {
            id: format!("merge-{}", group[0].commitment),
            inputs: group.iter().map(|n| n.commitment.clone()).collect(),
            nullifiers: vec![],
            outputs: vec![],
            amount: group.iter().map(|n| n.amount).sum::<u64>() - fee,
            fee,
            change: 0,
            to: MERGE_LABEL.into(),
            reference_height: 100,
            valid_until_height: 200,
            created_unix: 0,
            mined_height: None,
            registration: false,
        }
    }

    /// A pool wallet of 300 reward notes of 8 Z0 pays 1,397 Z0: two rounds of 8 -> 1 merges,
    /// then one payment of 8 notes. No atom is made or lost on the way.
    #[test]
    fn three_hundred_reward_notes_pay_1397() {
        for fee in [0u64, 1_000] {
            let mut s = scan(&[8 * COIN; 300]);
            let start = total(&s);
            let need = 1397 * COIN + fee;
            assert_eq!(payable_now(&s, 8), 64 * COIN);
            assert!(select_inputs(&s, need, 8).is_err());
            let (mut serial, mut merges, mut rounds, mut fees) = (1000, 0, 0, 0u64);
            loop {
                let plan = plan_for_payment(&s, need, 8, 8).unwrap();
                if plan.groups.is_empty() {
                    break;
                }
                rounds += 1;
                assert!(rounds <= MAX_ROUNDS);
                let mut seen = std::collections::BTreeSet::new();
                for g in &plan.groups {
                    assert!(INPUT_SHAPES.contains(&g.len()) && g.len() > 1);
                    assert!(g.iter().all(|n| s.is_spendable(n) && seen.insert(n.commitment.clone())), "a note is merged once");
                }
                for g in &plan.groups {
                    let before = total(&s);
                    settle(&mut s, g, fee, &mut serial);
                    assert_eq!(before, total(&s) + fee, "inputs = output + fee");
                    fees += fee;
                    merges += 1;
                }
            }
            assert_eq!((rounds, merges), (2, 24), "22 merges of 64 Z0, then 2 merges of 512 Z0");
            let inputs = select_inputs(&s, need, 8).unwrap();
            assert_eq!(inputs.len(), 8);
            let spent: u64 = inputs.iter().map(|n| n.amount).sum();
            let change = spent - need;
            assert_eq!(spent, 1397 * COIN + fee + change, "inputs = amount + fee + change");
            assert_eq!(start, total(&s) + fees, "only the merge fees left the wallet");
            assert!(not_payable_yet(&s, need, 8).is_none());
        }
    }

    /// Notes of a merge in flight are locked: no other merge, tidy pass or payment takes them,
    /// and a payment that has to wait is told what can be paid now.
    #[test]
    fn notes_in_a_running_merge_are_not_planned_or_paid_again() {
        let mut s = scan(&[8 * COIN; 300]);
        let need = 1397 * COIN;
        let first = plan_for_payment(&s, need, 8, 8).unwrap();
        assert_eq!((first.groups.len(), first.enough), (22, false));
        let locked: std::collections::BTreeSet<String> = first.groups.iter().flatten().map(|n| n.commitment.clone()).collect();
        assert_eq!(locked.len(), 176);
        for g in &first.groups {
            s.pending.push(pending_merge(g, 0));
        }
        assert!(merges_in_flight(&s));
        assert_eq!(merging(&s), 1408 * COIN);
        let free = |notes: &[Note]| notes.iter().all(|n| !locked.contains(&n.commitment));
        assert!(plan_for_payment(&s, 600 * COIN, 8, 8).unwrap().groups.iter().all(|g| free(g)));
        assert!(plan_tidy(&s, 32, 8, 100).iter().all(|g| free(g)));
        assert!(free(&select_inputs(&s, 64 * COIN, 8).unwrap()));
        assert_eq!(payable_now(&s, 8), 64 * COIN);
        // 124 notes of 8 Z0 are free: the payment waits for the merges and says so.
        let e = not_payable_yet(&s, need, 8).unwrap().to_string();
        assert!(e.contains("payable now: 64.00000000 Z0") && e.contains("1408.00000000 Z0 is in merges"), "{e}");
        assert!(not_payable_yet(&s, 64 * COIN, 8).is_none());
        assert!(not_payable_yet(&s, 2401 * COIN, 8).is_none(), "more than the wallet holds: not a matter of waiting");
        // No merge in flight and too many notes needed: merge first.
        let e = not_payable_yet(&scan(&[8 * COIN; 300]), need, 8).unwrap().to_string();
        assert!(e.contains("payable now: 64.00000000 Z0") && e.contains("merge notes first"), "{e}");
        // One input per payment: the largest note.
        assert_eq!(payable_now(&s, 1), 8 * COIN);
        assert_eq!(payable_now(&scan(&[]), 8), 0);
    }

    /// What the wallet shows as sendable is what the merges and the payment then send: for
    /// many mixes of notes, a payment of exactly that amount gets through every round.
    #[test]
    fn the_sendable_amount_is_what_the_merges_deliver() {
        let floor = crate::send::FEE_FLOOR;
        let cost = |k: usize| floor.0 + floor.1 * (k as u64 + 2);
        let mut seed = 7u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed >> 33
        };
        for case in 0..60 {
            let count = 1 + next() as usize % 120;
            let amounts: Vec<u64> = (0..count)
                .map(|_| match next() % 4 {
                    0 => 1 + next() % (COIN / 100),
                    1 => 1 + next() % (8 * COIN),
                    _ => 1 + next() % (2 * COIN),
                })
                .collect();
            for (pay, merge) in [(2, 8), (2, 3), (1, 2), (8, 8), (4, 4)] {
                let mut s = scan(&amounts);
                let amount = sendable_after_merges(&s, pay, merge, floor);
                assert!(amount <= amounts.iter().sum::<u64>(), "case {case}");
                if amount == 0 {
                    continue;
                }
                let need = amount + cost(pay);
                let (mut serial, mut rounds) = (10_000, 0);
                loop {
                    let plan = plan_for_payment_with_floor(&s, need, pay, merge, floor).unwrap_or_else(|e| panic!("case {case} ({pay}, {merge}): {e}"));
                    if plan.groups.is_empty() {
                        break;
                    }
                    rounds += 1;
                    assert!(rounds <= max_rounds(merge), "case {case} ({pay}, {merge})");
                    for g in &plan.groups {
                        settle(&mut s, g, cost(g.len()), &mut serial);
                    }
                }
                let inputs = select_inputs(&s, need, pay).unwrap();
                assert!(inputs.iter().map(|n| n.amount).sum::<u64>() >= amount + cost(inputs.len()), "case {case}");
            }
        }
        // One note: itself less the payment's floor. None: nothing.
        assert_eq!(sendable_after_merges(&scan(&[5 * COIN]), 2, 8, floor), 5 * COIN - cost(2));
        assert_eq!(sendable_after_merges(&scan(&[]), 2, 8, floor), 0);
        // 43 payouts of 8 Z0, merges of 8: about the total less a few merge floors.
        let s = scan(&[8 * COIN; 43]);
        let most = sendable_after_merges(&s, 2, 8, floor);
        assert!(most < 344 * COIN - 6 * cost(8) && most > 344 * COIN - 10 * cost(8), "{most}");
        assert!(sendable_after_merges(&s, 2, 3, floor) < sendable_after_merges(&s, 2, 8, floor), "smaller merges pay more floors");
    }

    #[test]
    fn merge_events_print_the_lines_of_the_command_line_tools() {
        let round = MergeEvent::Round { round: 2, merges: 3, notes: 24, need: 330 * COIN, max_inputs: 2, merge_inputs: 8, more: true };
        assert_eq!(round.to_string(), "the payment of 330.00000000 Z0 needs more than 2 notes: round 2, 3 merge(s) of up to 8 notes (another round will follow)");
        let merge = MergeEvent::Merge { step: 1, steps: 3, notes: 8, amount: 64 * COIN };
        assert_eq!(merge.to_string(), "merge 1/3: 8 notes -> one note of 64.00000000 Z0");
        assert_eq!(MergeEvent::SlotBusy.to_string(), "another proof holds the prover slot: waiting for it");
        assert_eq!(MergeEvent::Waiting.to_string(), "waiting for the merges to be mined and final");
        assert_eq!(MergeEvent::Rebuild("stale".into()).to_string(), "stale: building a new witness and proving again");
    }

    /// Bonus and pool payouts of up to 8 Z0 hold 343 Z0 and a payment of 330 Z0 waits for
    /// them: with memory for one input only, merges of three notes still get there.
    #[test]
    fn a_wallet_of_small_payouts_pays_with_one_input_of_memory() {
        let mut amounts: Vec<u64> = (0..42).map(|i| 8 * COIN - (i % 7) * COIN / 100).collect();
        amounts.push(8 * COIN + 2_602_997);
        let mut s = scan(&amounts);
        let need = 330 * COIN + 400_000;
        assert!(select_inputs(&s, need, 1).is_err());
        let e = several_notes_blocked(&s, need, "the memory limit is too small").unwrap().to_string();
        assert!(e.contains("43 smaller notes") && e.contains("8.02602997 Z0") && e.contains("memory limit"), "{e}");
        assert!(several_notes_blocked(&s, 8 * COIN, "x").is_none(), "one note covers it");
        assert!(several_notes_blocked(&s, 400 * COIN, "x").is_none(), "more than the wallet holds");
        let mut cfg = crate::ProverConfig::pa2(crate::Pa2Config {
            exe: "pa2-prover".into(),
            suite: 2,
            kind: "pa2-d2-pqzk".into(),
            keys: "keys".into(),
            manifest_sha3_512: "ab".repeat(64),
            cache: "cache".into(),
        });
        cfg.memory_limit = None;
        let (pay, merge) = (cfg.several_inputs(2), cfg.several_inputs(8));
        assert!(pay >= 2 && merge >= 2);
        let (mut serial, mut rounds) = (1000, 0);
        for (pay, merge) in [(pay, merge), (2, crate::prover::TIGHT_INPUTS), (2, 2)] {
            let mut t = s.clone();
            loop {
                let plan = plan_for_payment(&t, need, pay, merge).unwrap();
                if plan.groups.is_empty() {
                    break;
                }
                rounds += 1;
                assert!(rounds <= max_rounds(merge), "{rounds} rounds of {merge}");
                for g in &plan.groups {
                    settle(&mut t, g, crate::send::FEE_FLOOR.0 + crate::send::FEE_FLOOR.1 * (g.len() as u64 + 2), &mut serial);
                }
            }
            assert!(select_inputs(&t, need, pay).is_ok());
            rounds = 0;
        }
        s.notes.truncate(0);
        assert!(several_notes_blocked(&s, 1, "x").is_none());
        assert!(max_rounds(2) > max_rounds(3) && max_rounds(3) > max_rounds(8));
    }

    /// A machine whose prover memory fits only the 2 -> 2 shape pays with 2 -> 1 merges to
    /// itself, round after round, then a payment of at most two notes.
    #[test]
    fn small_prover_memory_pays_in_steps_of_two_inputs() {
        let mut cfg = crate::ProverConfig::pa2(crate::Pa2Config {
            exe: "pa2-prover".into(),
            suite: 2,
            kind: "pa2-d2-pqzk".into(),
            keys: "keys".into(),
            manifest_sha3_512: "ab".repeat(64),
            cache: "cache".into(),
        });
        cfg.memory_limit = Some(crate::prover::PA2_PEAK_BYTES[2].1 - 1);
        let cap = cfg.max_inputs();
        assert_eq!(cap, 2);
        let mut s = scan(&[8 * COIN; 12]);
        let need = 80 * COIN;
        let start = total(&s);
        let (mut serial, mut rounds) = (1000, 0);
        loop {
            let plan = plan_for_payment(&s, need, cap, cap).unwrap();
            if plan.groups.is_empty() {
                break;
            }
            rounds += 1;
            assert!(rounds <= MAX_ROUNDS);
            assert!(plan.groups.iter().all(|g| g.len() == 2), "merges are 2 -> 1 payments to self");
            for g in &plan.groups {
                settle(&mut s, g, 0, &mut serial);
            }
        }
        assert_eq!(rounds, 3);
        let inputs = select_inputs(&s, need, cap).unwrap();
        assert!(inputs.len() <= 2);
        assert!(inputs.iter().map(|n| n.amount).sum::<u64>() >= need);
        assert_eq!(total(&s), start, "merges without fees move no value out");
    }

    #[test]
    fn tidy_merges_the_smallest_notes_down_to_the_threshold() {
        let mut amounts = vec![1; 40];
        amounts.push(1000);
        let s = scan(&amounts);
        assert!(plan_tidy(&s, 41, 8, 10).is_empty());
        let g = plan_tidy(&s, 32, 8, 10);
        // 41 notes -> 34 -> 27: two 8 -> 1 merges of the smallest.
        assert_eq!(g.len(), 2);
        assert!(g.iter().flatten().all(|n| n.amount == 1));
        assert_eq!(plan_tidy(&s, 32, 8, 1).len(), 1, "max groups");
        // Unpinned counts are rounded down (5 notes, merge 8 -> a 4 -> 1 merge).
        assert_eq!(plan_tidy(&scan(&[1; 5]), 1, 8, 10).iter().map(|g| g.len()).collect::<Vec<_>>(), vec![4]);
        assert_eq!(shape_at_most(7), Some(6));
        assert_eq!(shape_at_most(1), None);
    }

    /// Merge rounds until nothing is left to merge, each round final before the next: (rounds,
    /// merges, merge sizes, what is left).
    fn combine(s: &ScanState, max_inputs: usize, merge_inputs: usize, skip: &dyn Fn(&Note) -> bool) -> (usize, usize, Vec<usize>, ScanState) {
        let (mut t, mut serial, mut rounds, mut sizes) = (s.clone(), 1000, 0, Vec::new());
        loop {
            let groups = plan_payable_skipping(&t, max_inputs, merge_inputs, 0, skip);
            if groups.is_empty() {
                return (rounds, sizes.len(), sizes, t);
            }
            rounds += 1;
            assert!(rounds <= 10);
            for g in &groups {
                sizes.push(g.len());
                settle(&mut t, g, 0, &mut serial);
            }
        }
    }

    fn free_count(s: &ScanState, skip: &dyn Fn(&Note) -> bool) -> usize {
        s.notes.iter().filter(|n| s.is_spendable(n) && n.amount > 0 && !skip(n)).count()
    }

    #[test]
    fn nothing_is_merged_while_one_payment_spends_everything() {
        for count in 0..=8 {
            assert!(round_sizes(count, count, 8, 8).is_empty(), "{count} notes");
        }
        assert!(payable_at_once(0, 8) && payable_at_once(6, 8) && payable_at_once(8, 8));
        assert!(!payable_at_once(5, 8) && !payable_at_once(7, 8) && !payable_at_once(8, 4) && !payable_at_once(9, 8));
        assert!(plan_payable_skipping(&scan(&[COIN; 8]), 8, 8, 0, &|_| false).is_empty());
        assert!(plan_payable_skipping(&scan(&[COIN; 4]), 4, 4, 0, &|_| false).is_empty(), "dev pins 4");
    }

    #[test]
    fn the_fewest_merges_of_the_smallest_notes_leave_a_payable_count() {
        // One note too many: the eight smallest become one, two notes are left.
        assert_eq!(round_sizes(9, 9, 8, 8), vec![8]);
        assert_eq!(round_sizes(15, 15, 8, 8), vec![8]);
        // One merge would leave 5 (no shape): two, and two notes left.
        assert_eq!(round_sizes(12, 12, 8, 8), vec![8, 4]);
        assert_eq!(round_sizes(16, 16, 8, 8), vec![8, 8]);
        assert_eq!(round_sizes(22, 22, 8, 8), vec![8, 8]);
        assert_eq!(round_sizes(9, 9, 4, 4), vec![4, 4]);
        for count in 9..=64 {
            let sizes = round_sizes(count, count, 8, 8);
            let left = count - sizes.iter().map(|s| s - 1).sum::<usize>();
            assert!(sizes.iter().all(|s| INPUT_SHAPES.contains(s) && *s >= 2) && sizes.iter().sum::<usize>() <= count);
            if payable_at_once(left, 8) {
                assert!(sizes.len() >= (count - 8).div_ceil(7) && sizes.len() <= (count - 8).div_ceil(7) + 1, "{count} -> {sizes:?}");
            } else {
                assert_eq!(sizes, vec![8; count / 8], "no round makes {count} fit: full merges");
            }
        }
        let mut amounts: Vec<u64> = (1..=11).map(|i| i * COIN).collect();
        amounts.push(500 * COIN);
        let s = scan(&amounts);
        let groups = plan_payable_skipping(&s, 8, 8, 0, &|_| false);
        assert_eq!(groups.iter().map(Vec::len).collect::<Vec<_>>(), vec![8, 4]);
        assert_eq!(groups[0].iter().map(|n| n.amount / COIN).collect::<Vec<_>>(), (1..=8).collect::<Vec<_>>());
        let (_, merges, _, t) = combine(&scan(&[COIN; 9]), 8, 8, &|_| false);
        assert_eq!((merges, free_count(&t, &|_| false)), (1, 2));
        // A payment of everything then needs one proof.
        let all = total(&t) - crate::send::FEE_FLOOR.0 - crate::send::FEE_FLOOR.1 * 4;
        assert_eq!(select_inputs(&t, all, 8).unwrap().len(), 2);
    }

    #[test]
    fn merges_still_confirming_count_as_the_notes_they_become() {
        // Seven merges confirming and two new payments: the two make eight.
        assert_eq!(round_sizes(2, 9, 8, 8), vec![2]);
        // Too few free notes to help: wait for the merges.
        assert!(round_sizes(1, 9, 8, 8).is_empty());
        assert!(round_sizes(4, 12, 8, 8).is_empty());
        assert!(round_sizes(5, 7, 8, 8).is_empty());
        let s = scan(&[COIN; 6]);
        assert!(plan_payable_skipping(&s, 8, 8, 2, &|_| false).is_empty());
        assert_eq!(plan_payable_skipping(&s, 8, 8, 3, &|_| false).iter().map(Vec::len).collect::<Vec<_>>(), vec![6]);
    }

    /// Hundreds of pool payouts: rounds of full merges, as many as a payment of everything
    /// would need, then a count one payment spends.
    #[test]
    fn many_payouts_merge_in_rounds_of_full_merges() {
        for (count, rounds_max) in [(100usize, 2), (300, 3), (1000, 4)] {
            let amounts: Vec<u64> = (0..count).map(|i| COIN / 10 + i as u64).collect();
            let (rounds, merges, sizes, t) = combine(&scan(&amounts), 8, 8, &|_| false);
            let left = free_count(&t, &|_| false);
            assert!(payable_at_once(left, 8), "{count}: {left} left");
            assert!(rounds <= rounds_max, "{count}: {rounds} rounds");
            assert!(merges <= (count - 8).div_ceil(7) + rounds, "{count}: {merges} merges {sizes:?}");
            assert!(sizes.iter().filter(|s| **s < 8).count() <= rounds, "{count}: {sizes:?}");
            assert_eq!(total(&t), amounts.iter().sum::<u64>());
        }
        let (_, merges, _, _) = combine(&scan(&[COIN; 100]), 8, 8, &|_| false);
        assert_eq!(merges, 14, "92 notes too many, seven per merge");
        // Four notes per merge where the key package pins no more.
        let (_, _, sizes, t) = combine(&scan(&[COIN; 40]), 4, 4, &|_| false);
        assert!(sizes.iter().all(|s| *s <= 4) && payable_at_once(free_count(&t, &|_| false), 4), "{sizes:?}");
    }

    #[test]
    fn dust_and_bond_notes_are_left_out() {
        let bond = 1_000 * COIN + 400_000;
        let dust = 3 * crate::send::FEE_FLOOR.1;
        let skip = |n: &Note| n.amount == bond || n.amount <= dust;
        let mut amounts = vec![bond; 6];
        amounts.extend([dust; 6]);
        amounts.extend([COIN; 8]);
        let s = scan(&amounts);
        assert!(plan_payable_skipping(&s, 8, 8, 0, &skip).is_empty(), "eight free notes fit");
        amounts.extend([2 * COIN; 4]);
        let s = scan(&amounts);
        let groups = plan_payable_skipping(&s, 8, 8, 0, &skip);
        assert!(!groups.is_empty());
        assert!(groups.iter().flatten().all(|n| !skip(n)));
        assert!(groups[0].iter().all(|n| n.amount == COIN), "the smallest free notes first");
        let (_, _, _, t) = combine(&s, 8, 8, &skip);
        assert!(payable_at_once(free_count(&t, &skip), 8));
        assert_eq!(t.notes.iter().filter(|n| n.amount == bond && n.spent_height.is_none()).count(), 6);
        assert_eq!(t.notes.iter().filter(|n| n.amount == dust && n.spent_height.is_none()).count(), 6);
    }
}
