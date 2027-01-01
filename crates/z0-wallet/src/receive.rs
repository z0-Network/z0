//! Receiving payments: trial decryption of payment outputs, and learning our nullifiers.
//!
//! Every payment output carries an ML-KEM + AES-GCM envelope (`z0-crypto`) of its note
//! opening, encrypted to the recipient's key and bound to the output's commitment and index
//! (`output_encryption_context`). With the keys unlocked, [`receive`] tries to open every output
//! of the blocks `sync` marked (`ScanState::undecrypted`) with
//! `PaymentStatement::recover_recipient_output`, which also checks the decrypted opening against
//! our capability, our nullifier secret and the published commitment. Each success is a new
//! payment note (a payment to us, or our own change).
//!
//! It also derives the nullifier of every note we hold (needs the nullifier secret), so later
//! syncs can see the note spent without the keys. The user's own node is asked (`isspent`)
//! about notes whose spend we could not have seen. A third-party node (light mode) is never
//! given a nullifier: the blocks scanned since each newly learned note are downloaded again and
//! searched locally.
//!
//! Cost: one ML-KEM decapsulation per output of every payment on the chain (milliseconds each),
//! however many subaddresses the wallet has: the decrypted opening's nullifier binding selects
//! the subaddress (`crate::subaddress`), whose capability and nullifier secret then pass the
//! full `NoteOpening::recover_recipient` check.
//!
//! A watch-only wallet ([`receive_watch`]) runs the same scan from its view key. Without the
//! nullifier secret (an incoming-only view key) it checks the opening against the address and
//! the published commitment, and learns no nullifiers.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use z0_relation::{NoteOpening, NullifierSecret, PaymentStatement, WalletKeys};

use crate::headers::{get_headers, HeaderItem};
use crate::node::{get_blocks, node_info, NodeRpc, BATCH};
use crate::scan::{hex64, payments_digest, statements_digest, Note, NoteRole, ScanBlock, SpendSearch};
use crate::send::{rebuild_opening_for, spent_or_pending};
use crate::subaddress::ViewSet;
use crate::{Wallet, WalletError};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiveReport {
    /// Blocks with payments trial-decrypted.
    pub blocks: usize,
    /// Payment notes found (received, or our own change).
    pub new_notes: usize,
    /// Atoms in them.
    pub received: u64,
    /// Nullifiers derived for notes that had none.
    pub nullifiers_learned: usize,
    /// Notes the node reports spent that the scan had not seen spent.
    pub spent_found: usize,
    /// Blocks still to check when the time limit of [`receive_until`] stopped it (0: done).
    pub left: u64,
}

/// The amount of a recipient-v2 note opening (`NoteOpening::private_opening_bytes` framing:
/// domain, version, chain, creation version, asset, amount, ...), if the asset is native.
pub fn opening_amount(bytes: &[u8]) -> Option<u64> {
    let mut fields = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() && fields.len() < 6 {
        let len = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        fields.push(bytes.get(at + 4..at + 4 + len)?);
        at += 4 + len;
    }
    if fields.len() < 6 || fields[4] != [0u8; 32] {
        return None;
    }
    Some(u64::from_be_bytes(fields[5].try_into().ok()?))
}

/// Trial-decrypt the outputs of every marked block, learn missing nullifiers and check unspent
/// notes with the node. The caller saves the wallet.
pub fn receive(wallet: &mut Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc) -> Result<ReceiveReport, WalletError> {
    receive_until(wallet, keys, rpc, None)
}

/// [`receive`], stopping once `until` has passed with blocks left to check
/// ([`ReceiveReport::left`]). What was checked is kept in the scan state: save the wallet and
/// call again to go on from there.
pub fn receive_until(wallet: &mut Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, until: Option<Instant>) -> Result<ReceiveReport, WalletError> {
    let view = ViewSet::for_wallet(wallet, keys)?;
    receive_with(wallet, &view, Some(keys), rpc, until)
}

/// [`receive`] for a watch-only wallet, from its view key.
pub fn receive_watch(wallet: &mut Wallet, rpc: &mut dyn NodeRpc) -> Result<ReceiveReport, WalletError> {
    let view = crate::viewkey::view_set(wallet)?;
    receive_with(wallet, &view, None, rpc, None)
}

/// `spend_keys`: the unsealed spending keys when available (staking claim notes are owned by
/// keys derived from them; a view key cannot learn their nullifiers).
fn receive_with(wallet: &mut Wallet, view: &ViewSet, spend_keys: Option<&WalletKeys>, rpc: &mut dyn NodeRpc, until: Option<Instant>) -> Result<ReceiveReport, WalletError> {
    let chain = wallet.chain_id();
    let info = node_info(rpc)?;
    if info.chain_id != chain || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    let mut report = ReceiveReport::default();
    let known_addresses = wallet.addresses().len();
    let checked = rpc.verified().is_some_and(|v| v.rules.chain_id == chain);
    if checked && !bind_marks(wallet, rpc)? {
        // Marked by an older version too long ago to check: scan again.
        report.left = wallet.scan().undecrypted.len() as u64;
        wallet.scan_mut().reset();
        if until.is_some() {
            return Ok(report);
        }
        report.left = 0;
        crate::node::sync(wallet, rpc)?;
    }
    let heights: BTreeSet<u64> = wallet.scan().undecrypted.iter().copied().collect();
    let late = || until.is_some_and(|t| Instant::now() >= t);
    let mut fetched = Vec::new();
    let mut kept = std::mem::take(&mut wallet.scan_mut().kept);
    kept.retain(|h, _| heights.contains(h));
    let missing = heights.iter().copied().filter(|h| !kept.contains_key(h)).collect();
    let mut windows = fetch_windows(&missing).into_iter().peekable();
    while !kept.is_empty() || windows.peek().is_some() {
        let mut done = Vec::new();
        fetched.clear();
        while let Some((h, (id, payments))) = (fetched.len() < WINDOW as usize).then(|| kept.pop_first()).flatten() {
            fetched.push((h, id, payments));
        }
        let (mut at, to) = if fetched.is_empty() { windows.next().expect("one is left") } else { (1, 0) };
        while at <= to {
            let (_, blocks) = get_blocks(rpc, at, to - at + 1)?;
            if blocks.is_empty() {
                break;
            }
            at += blocks.len() as u64;
            fetched.extend(blocks.into_iter().filter(|b| missing.contains(&b.height)).map(|b| (b.height, b.id, b.payment_statements)));
        }
        for (h, id, payments) in &fetched {
            let h = *h;
            // Only blocks still on the chain we scanned; otherwise the next sync rewinds them.
            if wallet.scan().id_at(h) != Some(hex::encode(id).as_str()) && wallet.scan().id_at(h).is_some() {
                continue;
            }
            match wallet.scan().marked_payments.get(&h) {
                Some(d) if *d != statements_digest(payments) => {
                    return Err(WalletError::Node(format!("the node's block {h} does not have the payments this wallet scanned; use another node")));
                }
                None if checked => continue,
                _ => {}
            }
            report.blocks += 1;
            for raw in payments {
                let Ok(s) = PaymentStatement::from_bytes(raw) else { continue };
                // The node validated the statement's tag when it connected the block; prefer the
                // tag it reports for the chain when it does.
                let tag = info.validation_tag.unwrap_or(s.validation_tag);
                if s.chain_id != chain {
                    continue;
                }
                for (j, out) in s.outputs.iter().enumerate() {
                    let Some((index, bytes, fields, _)) = view.open_output(&s, j, tag) else { continue };
                    let commitment = hex::encode(out.commitment);
                    if wallet.scan().notes.iter().any(|n| n.commitment == commitment) {
                        continue;
                    }
                    if fields.asset_id != [0u8; 32] {
                        continue;
                    }
                    let amount = fields.amount;
                    // A zero-value output is shape padding (our own change when there was none, or a
                    // sender's): nothing to spend, so it is not tracked.
                    if amount == 0 {
                        continue;
                    }
                    report.new_notes += 1;
                    report.received = report.received.saturating_add(amount);
                    wallet.scan_mut().notes.push(Note {
                        height: h,
                        block_id: hex::encode(id),
                        index: j as u32,
                        role: NoteRole::Payment,
                        amount,
                        commitment: commitment.clone(),
                        serial: String::new(),
                        blinding: String::new(),
                        opening: Some(hex::encode(&*bytes)),
                        spent_height: None,
                        key: None,
                    });
                    if index != 0 {
                        wallet.scan_mut().address_of.insert(commitment, index);
                        if wallet.is_tagged() {
                            // A tag in the lookahead window (a restore): remember the subaddress.
                            wallet.add_found_tagged(index, fields.tag);
                        } else if wallet.address_capability(index).is_none() {
                            // Found in the lookahead window (a restore): remember the subaddress.
                            if let Some(id) = view.idents.values().find(|i| i.index == index) {
                                wallet.add_found_address(index, id.capability.to_bytes());
                            }
                        }
                    }
                }
            }
            done.push(h);
        }
        wallet.scan_mut().undecrypted.retain(|h| !done.contains(h));
        wallet.scan_mut().marked_payments.retain(|h, _| !done.contains(h));
        // Blocks the node could not serve stay marked and do not end the step.
        if (!kept.is_empty() || windows.peek().is_some()) && !done.is_empty() && late() {
            wallet.scan_mut().kept = kept;
            report.left = wallet.scan().undecrypted.len() as u64;
            break;
        }
    }
    // (Not in a note version 3 wallet: its rewards pay the one capability the sync knows.)
    if wallet.addresses().len() != known_addresses && !wallet.is_tagged() {
        // New subaddresses were found in the lookahead window (a restore from the phrase). The
        // earlier sync could not match reward notes paying them: rescan once from the birthday
        // with the completed address list (the second pass finds no new address).
        // The rescan restores the payment notes found above from their kept openings, so the
        // second pass finds only the rest: they count once, here.
        wallet.scan_mut().reset();
        crate::node::sync(wallet, rpc)?;
        let mut second = receive_with(wallet, view, spend_keys, rpc, until)?;
        second.new_notes += report.new_notes;
        second.received = second.received.saturating_add(report.received);
        return Ok(second);
    }
    if report.left > 0 {
        return Ok(report);
    }

    // Nullifiers of notes that have none yet: (commitment, nullifier, note height, unspent).
    let mut learned: Vec<(String, String, u64, bool)> = Vec::new();
    // A note whose keys cannot be derived (no prover for a claim's binding) does not hold the
    // others back; the error is returned once they are done.
    let mut failed = None;
    let missing: Vec<Note> = wallet.scan().notes.iter().filter(|n| !wallet.scan().nullifiers.contains_key(&n.commitment)).cloned().collect();
    for n in &missing {
        if n.key.is_some() && failed.is_some() {
            continue;
        }
        let owned = (|| -> Result<Option<(NoteOpening, NullifierSecret)>, WalletError> {
            // Staking claims are owned by their own derived keys (`crate::stake`): only with the
            // spending keys (not from a view key).
            if n.key.is_some() {
                let Some(keys) = spend_keys else { return Ok(None) };
                let Some((k, cap)) = crate::stake::claim_owner(wallet, keys, n)? else { return Ok(None) };
                let nf = NullifierSecret::from_backup(k.nullifier_secret().export_backup());
                return Ok(Some((rebuild_opening_for(wallet.chain_id(), wallet.protocol_version(), &cap, &nf, n)?, nf)));
            }
            let index = wallet.scan().address_index(&n.commitment);
            let Some(ident) = view.ident_for(index) else { return Ok(None) };
            let Some(secret) = &ident.nullifier else { return Ok(None) };
            let secret = NullifierSecret::from_backup(secret.export_backup());
            Ok(Some((rebuild_opening_for(wallet.chain_id(), wallet.protocol_version(), &ident.capability, &secret, n)?, secret)))
        })();
        let (opening, secret) = match owned {
            Ok(Some(o)) => o,
            Ok(None) => continue,
            Err(e) => {
                failed.get_or_insert(e);
                continue;
            }
        };
        let nf = opening.nullifier(&secret).map_err(|e| WalletError::Keys(format!("nullifier: {e:?}")))?;
        learned.push((n.commitment.clone(), hex::encode(nf), n.height, n.spent_height.is_none()));
    }

    if rpc.third_party() {
        // A public node must not see our nullifiers: look for the newly learned ones in the
        // blocks scanned since their notes, here. Notes whose nullifier was already known were
        // checked by every block scanned since.
        let spends = match find_spends(wallet, rpc, &learned, until)? {
            Search::Done(found) => found,
            Search::Partial(left) => {
                report.left = left;
                return Ok(report);
            }
            // The node's chain changed under us: learn these next time, after the sync rewinds.
            Search::Moved => return Ok(report),
        };
        wallet.scan_mut().spend_search = None;
        for (commitment, nf, _, _) in learned {
            if let Some(h) = spends.get(&nf) {
                if let Some(n) = wallet.scan_mut().notes.iter_mut().find(|n| n.commitment == commitment && n.spent_height.is_none()) {
                    n.spent_height = Some(*h);
                    report.spent_found += 1;
                }
            }
            wallet.scan_mut().nullifiers.insert(commitment, nf);
            report.nullifiers_learned += 1;
        }
        return failed.map_or(Ok(report), Err);
    }
    wallet.scan_mut().spend_search = None;
    for (commitment, nf, _, _) in learned {
        wallet.scan_mut().nullifiers.insert(commitment, nf);
        report.nullifiers_learned += 1;
    }

    // Own node: ask about every unspent note (e.g. spent by another copy of this wallet).
    let unspent: Vec<(usize, [u8; 64])> = wallet
        .scan()
        .notes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.spent_height.is_none())
        .filter_map(|(i, n)| wallet.scan().nullifiers.get(&n.commitment).and_then(|h| hex64(h, "nullifier").ok()).map(|nf| (i, nf)))
        .collect();
    if !unspent.is_empty() {
        let nfs: Vec<[u8; 64]> = unspent.iter().map(|(_, nf)| *nf).collect();
        let answers = spent_or_pending(rpc, &nfs)?;
        let tip = wallet.scan().cursor().map_or(0, |c| c.height);
        for ((i, _), (spent, _)) in unspent.iter().zip(answers) {
            if spent {
                // The exact block is not known; the scanned tip is an upper bound.
                wallet.scan_mut().notes[*i].spent_height = Some(tip);
                report.spent_found += 1;
            }
        }
    }
    failed.map_or(Ok(report), Err)
}

/// Give the marked blocks without a payment digest theirs, from headers that hash to the
/// scanned block ids. False when the id of one is no longer kept.
fn bind_marks(wallet: &mut Wallet, rpc: &mut dyn NodeRpc) -> Result<bool, WalletError> {
    let scan = wallet.scan();
    let bare: BTreeSet<u64> = scan.undecrypted.iter().copied().filter(|h| !scan.marked_payments.contains_key(h)).collect();
    if bare.iter().any(|h| scan.id_at(*h).is_none()) {
        return Ok(false);
    }
    for (from, to) in fetch_windows(&bare) {
        let (_, items) = get_headers(rpc, from, to - from + 1)?;
        for item in items.iter().filter(|i| bare.contains(&i.header.height)) {
            let h = item.header.height;
            if wallet.scan().id_at(h) == Some(header_id(item).as_str()) {
                let digest = payments_digest(item.body.payments.iter().map(|p| p.statement));
                wallet.scan_mut().marked_payments.insert(h, digest);
            }
        }
    }
    Ok(true)
}

/// The block id (hex) a header and its body digests hash to.
fn header_id(item: &HeaderItem) -> String {
    hex::encode(z0_ledger::block_id_of_digest(&item.header.parent, item.header.height, &item.body))
}

/// Most blocks of one window of [`fetch_windows`].
const WINDOW: u64 = 64;
/// Blocks without payments a window may span between two marked ones.
const WINDOW_GAP: u64 = 8;

/// The marked heights as windows `(from, to)` of one `getblocks` each: neighbours closer than
/// [`WINDOW_GAP`] share a window (the blocks between have no payments and are small), at most
/// [`WINDOW`] blocks long.
fn fetch_windows(heights: &BTreeSet<u64>) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for &h in heights {
        match out.last_mut() {
            Some((from, to)) if h - *to <= WINDOW_GAP && h - *from < WINDOW => *to = h,
            _ => out.push((h, h)),
        }
    }
    out
}

/// Where [`find_spends`] ended.
enum Search {
    /// Nullifier (hex) to the height that spends it.
    Done(BTreeMap<String, u64>),
    /// Stopped at the time limit with this many blocks left.
    Partial(u64),
    /// A block differs from the scanned chain (a reorg the next sync rewinds).
    Moved,
}

/// Heights at which the scanned blocks after the unspent `learned` notes spend their nullifiers
/// (hex), found by downloading those blocks (all blocks look alike to the node). How far it got
/// is kept in [`ScanState::spend_search`](crate::ScanState::spend_search).
fn find_spends(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, learned: &[(String, String, u64, bool)], until: Option<Instant>) -> Result<Search, WalletError> {
    let wanted: BTreeSet<&str> = learned.iter().filter(|l| l.3).map(|l| l.1.as_str()).collect();
    let (Some(first), Some(tip)) = (learned.iter().filter(|l| l.3).map(|l| l.2 + 1).min(), wallet.scan().cursor().map(|c| c.height)) else {
        return Ok(Search::Done(BTreeMap::new()));
    };
    let mut s = wallet.scan().spend_search.clone().unwrap_or(SpendSearch { next: first, ..SpendSearch::default() });
    for (commitment, _, height, _) in learned.iter().filter(|l| l.3) {
        if !s.notes.contains(commitment) {
            s.next = s.next.min(height + 1);
            s.notes.push(commitment.clone());
        }
    }
    while s.next <= tip {
        let (_, blocks) = get_blocks(rpc, s.next, BATCH.min(tip - s.next + 1))?;
        if blocks.is_empty() {
            return Ok(Search::Moved);
        }
        for b in &blocks {
            if wallet.scan().id_at(b.height).is_some_and(|id| id != hex::encode(b.id)) {
                return Ok(Search::Moved);
            }
            for nf in spent_nullifiers(b) {
                let nf = hex::encode(nf);
                if wanted.contains(nf.as_str()) {
                    s.found.entry(nf).or_insert(b.height);
                }
            }
        }
        s.next += blocks.len() as u64;
        wallet.scan_mut().spend_search = Some(s.clone());
        if s.next <= tip && until.is_some_and(|t| Instant::now() >= t) {
            return Ok(Search::Partial(tip - s.next + 1));
        }
    }
    Ok(Search::Done(s.found))
}

/// Note nullifiers a block publishes: payment inputs and bond creation inputs.
fn spent_nullifiers(b: &ScanBlock) -> Vec<[u8; 64]> {
    let mut out: Vec<[u8; 64]> = b.payment_statements.iter().filter_map(|raw| PaymentStatement::from_bytes(raw).ok()).flat_map(|s| s.input_nullifiers).collect();
    for (kind, raw) in &b.stake_statements {
        if *kind == 1 {
            if let Ok(s) = z0_stake::BondCreateStatement::from_bytes(raw) {
                out.extend(s.input_nullifiers);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_core::Amount;
    use z0_relation::{NoteOpening, NoteParameters, NotePolicy, NATIVE_ASSET_ID};

    #[test]
    fn amount_from_opening() {
        let keys = WalletKeys::generate().unwrap();
        let cap = keys.recipient_capability([5; 32]).unwrap();
        let o = NoteOpening::new_recipient(
            NoteParameters { chain_id: [5; 32], creation_version: 1, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(123_456), serial: [1; 32], policy: NotePolicy::Payment },
            &cap,
            [2; 32],
        )
        .unwrap();
        assert_eq!(opening_amount(&o.private_opening_bytes()), Some(123_456));
        assert_eq!(opening_amount(&[0, 0, 0, 9, 1]), None);
        assert_eq!(opening_amount(&[]), None);
    }

    /// A scripted node that records every request.
    struct FakeNode {
        chain_id: [u8; 32],
        blocks: Vec<ScanBlock>,
        third: bool,
        log: Vec<String>,
    }

    impl NodeRpc for FakeNode {
        fn call(&mut self, method: &str, p: serde_json::Value) -> Result<serde_json::Value, WalletError> {
            use serde_json::json;
            self.log.push(format!("{method} {p}"));
            match method {
                "getinfo" => Ok(json!({"network": "z0-dev", "chain_id": hex::encode(self.chain_id), "protocol_version": 1, "height": self.blocks.len() - 1})),
                "getblocks" => {
                    let (from, count) = (p["from"].as_u64().unwrap() as usize, p["count"].as_u64().unwrap() as usize);
                    let hx = |l: &[Vec<u8>]| l.iter().map(hex::encode).collect::<Vec<_>>();
                    let list: Vec<_> = self
                        .blocks
                        .iter()
                        .skip(from)
                        .take(count)
                        .map(|b| {
                            json!({"height": b.height, "id": hex::encode(b.id), "parent": hex::encode(b.parent),
                                "reward_outputs": b.reward_outputs.iter().map(hex::encode).collect::<Vec<_>>(),
                                "reward_openings": hx(&b.reward_openings), "payment_statements": hx(&b.payment_statements)})
                        })
                        .collect();
                    Ok(json!({"tip_height": self.blocks.len() - 1, "blocks": list}))
                }
                "isspent" => {
                    let all: BTreeSet<String> = self.blocks.iter().flat_map(spent_nullifiers).map(hex::encode).collect();
                    let asked: Vec<bool> = p["nullifiers"].as_array().unwrap().iter().map(|n| all.contains(n.as_str().unwrap())).collect();
                    Ok(json!({"spent": asked, "pending": asked.iter().map(|_| false).collect::<Vec<_>>()}))
                }
                _ => Err(WalletError::Node("unknown method".into())),
            }
        }

        fn third_party(&self) -> bool {
            self.third
        }
    }

    fn push_block(chain: &mut Vec<ScanBlock>, chain_id: [u8; 32], miner: &[u8], dev: &[u8], payments: Vec<Vec<u8>>) {
        let rule = z0_ledger::issuance::SplitIssuance { chain_id, protocol_version: 1, development_capability: dev.to_vec() };
        let h = chain.len() as u64;
        let mut id = [7; 64];
        id[..8].copy_from_slice(&h.to_be_bytes());
        let parent = chain.last().map_or([0; 64], |b| b.id);
        let (o, op) = rule.rewards_for(h, 0, miner, &id).unwrap();
        chain.push(ScanBlock { height: h, id, parent, reward_outputs: o, reward_openings: op, payment_statements: payments, stake_statements: vec![] });
    }

    /// A payment spending `nf` to someone else.
    fn spend(chain_id: [u8; 32], nf: [u8; 64], to: &z0_relation::RecipientCapability) -> Vec<u8> {
        let c = [1u8; 64];
        let ctx = z0_relation::output_encryption_context(chain_id, 1, [0; 32], 0, &c).unwrap();
        let (envelope, _) = z0_crypto::seal_for_relation(to.recipient_public_key(), &ctx, b"not ours").unwrap();
        PaymentStatement {
            chain_id,
            protocol_version: 1,
            validation_tag: [0; 32],
            anchor: [0; 64],
            input_nullifiers: vec![nf],
            outputs: vec![z0_relation::PaymentOutput { commitment: c, envelope }],
            native_fee: Amount::from_atomic(0),
            attachment: None,
        }
        .canonical_bytes()
        .unwrap()
    }

    /// A payment of `amount` to `to`.
    fn pay(chain_id: [u8; 32], to: &z0_relation::RecipientCapability, amount: u64) -> Vec<u8> {
        let note = NoteParameters { chain_id, creation_version: 1, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(amount), serial: [3; 32], policy: NotePolicy::Payment };
        let opening = NoteOpening::new_recipient(note, to, [4; 32]).unwrap();
        let c = opening.commitment();
        let ctx = z0_relation::output_encryption_context(chain_id, 1, [0; 32], 0, &c).unwrap();
        let (envelope, _) = z0_crypto::seal_for_relation(to.recipient_public_key(), &ctx, &opening.private_opening_bytes()).unwrap();
        let mut s = PaymentStatement::from_bytes(&spend(chain_id, [9; 64], to)).unwrap();
        s.outputs = vec![z0_relation::PaymentOutput { commitment: c, envelope }];
        s.canonical_bytes().unwrap()
    }

    #[test]
    fn a_payment_counts_only_when_its_block_was_scanned_with_it() {
        let pass = b"passphrase!";
        let w = crate::Wallet::create("z0-dev", pass, crate::KdfParams::insecure_for_tests()).unwrap();
        let keys = w.unlock(pass).unwrap();
        let chain_id = w.chain_id();
        let me = keys.recipient_capability(chain_id).unwrap();
        let them = WalletKeys::generate().unwrap().recipient_capability(chain_id).unwrap();
        let them_b = them.to_bytes();
        let ours = pay(chain_id, &me, 500);
        let run = |scanned: Vec<u8>, served: Vec<u8>, reopened: bool| {
            let mut w = w.clone();
            let mut chain = Vec::new();
            push_block(&mut chain, chain_id, &them_b, &them_b, vec![]);
            push_block(&mut chain, chain_id, &them_b, &them_b, vec![scanned]);
            let mut node = FakeNode { chain_id, blocks: chain, third: true, log: vec![] };
            crate::node::sync(&mut w, &mut node).unwrap();
            node.blocks[1].payment_statements = vec![served];
            if reopened {
                w.scan_mut().kept.clear();
            }
            let r = receive(&mut w, &keys, &mut node);
            (r.map(|r| r.received), w.scan().notes.len(), w.scan().undecrypted.clone(), w.scan().marked_payments.len())
        };
        for reopened in [false, true] {
            let (r, notes, marked, digests) = run(ours.clone(), ours.clone(), reopened);
            assert_eq!((r.unwrap(), notes, marked, digests), (500, 1, vec![], 0));
        }
        // The payments held since the scan count, not what the node serves later.
        let (r, notes, marked, digests) = run(ours.clone(), spend(chain_id, [8; 64], &them), false);
        assert_eq!((r.unwrap(), notes, marked, digests), (500, 1, vec![], 0));
        let (r, notes, ..) = run(spend(chain_id, [8; 64], &them), ours.clone(), false);
        assert_eq!((r.unwrap(), notes), (0, 0));
        let (r, notes, marked, digests) = run(spend(chain_id, [8; 64], &them), ours, true);
        assert!(r.unwrap_err().to_string().contains("block 1 does not have the payments"));
        assert_eq!((notes, marked, digests), (0, vec![1], 1));
    }

    #[test]
    fn marked_blocks_are_fetched_in_windows() {
        let set = |h: &[u64]| h.iter().copied().collect::<BTreeSet<u64>>();
        assert!(fetch_windows(&set(&[])).is_empty());
        assert_eq!(fetch_windows(&set(&[5])), [(5, 5)]);
        assert_eq!(fetch_windows(&set(&[5, 6, 9, 13, 30, 31])), [(5, 13), (30, 31)]);
        let run: Vec<u64> = (100..300).collect();
        assert_eq!(fetch_windows(&set(&run)), [(100, 163), (164, 227), (228, 291), (292, 299)]);
    }

    #[test]
    fn a_search_in_steps_finds_what_one_run_finds() {
        let pass = b"passphrase!";
        let mut w = crate::Wallet::create("z0-dev", pass, crate::KdfParams::insecure_for_tests()).unwrap();
        let keys = w.unlock(pass).unwrap();
        let other = WalletKeys::generate().unwrap();
        let chain_id = w.chain_id();
        let them = other.recipient_capability(chain_id).unwrap();
        let (me, them_b) = (w.capability().to_vec(), them.to_bytes());
        let mut chain = Vec::new();
        push_block(&mut chain, chain_id, &them_b, &them_b, vec![]);
        push_block(&mut chain, chain_id, &me, &them_b, vec![]);
        let mut node = FakeNode { chain_id, blocks: chain, third: false, log: vec![] };
        crate::node::sync(&mut w, &mut node).unwrap();
        receive(&mut w, &keys, &mut node).unwrap();
        let note = w.scan().notes.iter().find(|n| n.height == 1).unwrap().commitment.clone();
        let nf: [u8; 64] = hex::decode(&w.scan().nullifiers[&note]).unwrap().try_into().unwrap();
        // Payments all along the chain; our note is spent in the last block.
        for h in 2..700u64 {
            let pay = if h % 5 == 0 { vec![spend(chain_id, [h as u8; 64], &them)] } else { vec![] };
            push_block(&mut node.blocks, chain_id, &them_b, &them_b, pay);
        }
        push_block(&mut node.blocks, chain_id, &them_b, &them_b, vec![spend(chain_id, nf, &them)]);
        let mut fresh = w.clone();
        fresh.scan_mut().reset();
        fresh.scan_mut().nullifiers.clear();
        let mut public = FakeNode { chain_id, blocks: node.blocks, third: true, log: vec![] };
        crate::node::sync(&mut fresh, &mut public).unwrap();
        let mut whole = fresh.clone();
        let once = receive(&mut whole, &keys, &mut public).unwrap();
        assert_eq!((once.left, once.spent_found), (0, 1));

        let (mut lefts, mut searching, mut found) = (vec![], 0, 0);
        loop {
            public.log.clear();
            let r = receive_until(&mut fresh, &keys, &mut public, Some(Instant::now())).unwrap();
            // Each step is short, and what it did is in the state the caller saves.
            assert!(public.log.iter().filter(|l| l.starts_with("getblocks")).count() <= 2, "{:?}", public.log);
            fresh = {
                let scan = serde_json::from_str(&serde_json::to_string(fresh.scan()).unwrap()).unwrap();
                *fresh.scan_mut() = scan;
                fresh
            };
            searching += usize::from(fresh.scan().spend_search.is_some());
            found += r.spent_found;
            if r.left == 0 {
                break;
            }
            lefts.push(r.left);
            assert!(lefts.len() < 100, "{lefts:?}");
        }
        assert!(lefts.len() > 5 && searching > 0, "{lefts:?} {searching}");
        assert_eq!(found, 1);
        assert_eq!(fresh.scan(), whole.scan());
    }

    #[test]
    fn light_mode_finds_spends_without_sending_nullifiers() {
        let pass = b"passphrase!";
        let mut w = crate::Wallet::create("z0-dev", pass, crate::KdfParams::insecure_for_tests()).unwrap();
        let keys = w.unlock(pass).unwrap();
        let other = WalletKeys::generate().unwrap();
        let chain_id = w.chain_id();
        let them = other.recipient_capability(chain_id).unwrap();
        let (me, them_b) = (w.capability().to_vec(), them.to_bytes());
        let mut chain = Vec::new();
        for miner in [&them_b, &me, &them_b] {
            push_block(&mut chain, chain_id, miner, &them_b, vec![]);
        }
        // Learn the nullifier of our note at height 1, then forget it.
        let mut node = FakeNode { chain_id, blocks: chain, third: false, log: vec![] };
        crate::node::sync(&mut w, &mut node).unwrap();
        receive(&mut w, &keys, &mut node).unwrap();
        let note = w.scan().notes.iter().find(|n| n.height == 1).unwrap().commitment.clone();
        let nf_hex = w.scan().nullifiers[&note].clone();
        let nf: [u8; 64] = hex::decode(&nf_hex).unwrap().try_into().unwrap();
        w.scan_mut().nullifiers.clear();
        // Block 3 spends it (another copy of the wallet); block 4 is empty.
        push_block(&mut node.blocks, chain_id, &them_b, &them_b, vec![spend(chain_id, nf, &them)]);
        push_block(&mut node.blocks, chain_id, &them_b, &them_b, vec![]);

        // Third-party node: found at its exact height, the nullifier never sent.
        let mut light = w.clone();
        let mut public = FakeNode { chain_id, blocks: node.blocks.clone(), third: true, log: vec![] };
        crate::node::sync(&mut light, &mut public).unwrap();
        let r = receive(&mut light, &keys, &mut public).unwrap();
        assert_eq!((r.nullifiers_learned, r.spent_found), (1, 1));
        assert_eq!(light.scan().notes.iter().find(|n| n.commitment == note).unwrap().spent_height, Some(3));
        assert!(public.log.iter().all(|l| !l.starts_with("isspent") && !l.contains(&nf_hex)), "{:?}", public.log);
        // Known nullifiers are not searched again.
        public.log.clear();
        assert_eq!(receive(&mut light, &keys, &mut public).unwrap().spent_found, 0);
        assert!(public.log.iter().all(|l| !l.starts_with("getblocks")), "{:?}", public.log);

        // Own node: asked directly.
        node.log.clear();
        crate::node::sync(&mut w, &mut node).unwrap();
        let r = receive(&mut w, &keys, &mut node).unwrap();
        assert_eq!(r.spent_found, 1);
        assert!(node.log.iter().any(|l| l.starts_with("isspent") && l.contains(&nf_hex)));
    }
}
