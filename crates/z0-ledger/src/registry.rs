//! Payment attachments: the address registry (docs/short-addresses.md) and public burns
//! (docs/issuance.md "Burns").
//!
//! A payment statement may carry a public attachment (`z0_relation::PaymentAttachment`): up to
//! 32 entries, each a registration or a burn. Both need a chain with note version 3
//! (`Ledger::set_note_version`); on any other chain an attachment is refused.
//!
//! **Registrations.** The ledger adds each capability under its handle
//! (`z0_relation::registry_handle`): handle -> capability, first come, for ever.
//!
//! * the registry is on from `RegistryParams::activation_height`; before it (and on a ledger
//!   without registry parameters) a registration is refused;
//! * every entry decodes as a canonical version 3 capability of this chain, ML-KEM key check
//!   included (`PaymentAttachment::from_bytes`);
//! * no handle is registered already on the branch or earlier in the block: the first entry
//!   wins and is never replaced;
//! * at most `max_per_block` registrations per block, over all its payments;
//! * the payment's public fee is at least `count x burn`. That part is burned, not paid to the
//!   miner: the ledger takes it out of the block's fees and adds it to the burned counter.
//!
//! **Miner registration.** A block whose miner opening carries the full capability registers
//! it for free, after the block's payments, when the handle is new and the block has room
//! under `max_per_block` (`RegistryState::stage_miner`). One per block, paid for with the
//! block's proof of work.
//!
//! Anyone may register any valid capability. A handle is the hash of the capability, so the
//! entry is the same whoever pays for it.
//!
//! **Burns.** A burn entry is the public opening (amount, serial, blinding) of one output of
//! the payment. The ledger rebuilds the note to the chain's burn capability
//! (`z0_relation::burn_capability`: no one holds a key for it) from the opening and requires
//! exactly the commitment of the output at that index. The proof already showed that the
//! payment's inputs cover every output, so the amount existed and can never be spent again;
//! the ledger adds it to the burned counter. An opening for another capability, amount, serial
//! or blinding gives another commitment and is refused. An output that pays the burn
//! capability without a burn entry is an ordinary output the ledger cannot see into: those
//! coins are lost without being counted, which is why wallets only send to the burn address
//! as a burn.
//!
//! **Counter and index.** `burned` is one counter (`EpochSupplyState::cumulative_burned`):
//! registration burns and burn outputs. Burned coins never restore issuance capacity.
//! Every burn is listed (`BurnRecord`: height, payment, kind, amount), and the amounts of the
//! list add up to the counter. A disconnected block's records, entries and tree leaves are
//! removed, so a competing branch (or anyone, later) can register the same capability again
//! under the same handle.
//!
//! **Commitment.** The registry is the map and an append-only tree of
//! `H(handle, capability, height)` in registration order (the depth-32 SHA3-512 frontier of
//! the note tree). Root, count and the burned total enter `state_digest`, so a checkpoint that
//! signs the digest signs them. Lookups need no Merkle proof: whoever reads a capability
//! checks it against the handle.

use std::collections::{HashMap, HashSet};

use z0_relation::{ChainId, CommitmentFrontier, Digest64, PaymentAttachment, RecipientCapability, RegistryHandle, MAX_FRONTIER_BATCH, TAGGED_CAPABILITY_VERSION};

/// Registry rules of a chain. Set once, before any block (`Ledger::set_registry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryParams {
    /// First block height that may carry registrations.
    pub activation_height: u64,
    /// Atoms burned per registered capability.
    pub burn: u64,
    /// Most registrations in one block.
    pub max_per_block: u32,
}

impl RegistryParams {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20);
        out.extend_from_slice(&self.activation_height.to_be_bytes());
        out.extend_from_slice(&self.burn.to_be_bytes());
        out.extend_from_slice(&self.max_per_block.to_be_bytes());
        out
    }
}

/// One registered capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryEntry {
    /// Canonical version 3 capability bytes; they hash to the handle.
    pub capability: Vec<u8>,
    /// Height of the block that registered it.
    pub height: u64,
    /// Position in registration order, from 0.
    pub index: u64,
}

/// What was burned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BurnKind {
    /// A burn output: a note to the burn capability with a public opening.
    Output,
    /// The burn part of a registering payment's fee.
    Registration,
    /// The fee floors of one block's payments (`FeeFloor`), as one record with a zero
    /// `payment`.
    Fee,
}

/// One burn on the active branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BurnRecord {
    pub height: u64,
    /// `payment_id` of the payment that burned.
    pub payment: Digest64,
    pub kind: BurnKind,
    /// Atoms. For a registration: `count x burn` of that payment.
    pub amount: u64,
}

/// Why a payment's attachment is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryReject {
    /// The chain has no attachments (note version 2), or it has no registry, or the registry
    /// is not active at this height.
    NotActive,
    /// Not a canonical attachment for this chain.
    Decode,
    /// The handle is registered already.
    AlreadyRegistered(RegistryHandle),
    /// The handle appears earlier in this block.
    RepeatedInBlock(RegistryHandle),
    /// More than `max_per_block` registrations in the block.
    TooManyInBlock,
    /// The payment's fee does not cover `count x burn`.
    BurnNotCovered { needed: u64, fee: u64 },
    /// The burn entry names an output the payment does not have.
    BurnOutputMissing(u8),
    /// The burn opening does not give the commitment of that output: not a note of this amount
    /// to the burn capability with this serial and blinding.
    BurnMismatch(u8),
}

/// What the ledger needs to know of the payment whose attachment is staged.
pub(crate) struct AttachedPayment<'a> {
    pub(crate) id: Digest64,
    pub(crate) creation_version: u32,
    pub(crate) fee: u64,
    /// Output commitments, in statement order.
    pub(crate) outputs: &'a [Digest64],
}

pub(crate) struct RegistryState {
    entries: HashMap<RegistryHandle, RegistryEntry>,
    tree: CommitmentFrontier,
    burns: Vec<BurnRecord>,
}

/// What a block adds, collected while its payments are staged.
#[derive(Default)]
pub(crate) struct RegistryStage {
    new: Vec<(RegistryHandle, Vec<u8>)>,
    seen: HashSet<RegistryHandle>,
    /// `(payment id, kind, atoms)` in block order.
    burns: Vec<(Digest64, BurnKind, u64)>,
    /// Atoms of the block's fees that are burned for registrations (they do not reach the
    /// miner).
    pub(crate) fee_burned: u64,
    /// Atoms of the block's burn outputs.
    pub(crate) output_burned: u64,
    /// The part of `fee_burned` that is fee floors.
    floor_burned: u64,
    /// How many of `new` are free registrations (`crate::freereg`): they do not count against
    /// `max_per_block`.
    free: usize,
}

pub(crate) struct RegistryUndo {
    handles: Vec<RegistryHandle>,
    tree: Option<Box<CommitmentFrontier>>,
    burns_before: usize,
}

impl RegistryStage {
    #[cfg(test)]
    pub(crate) fn registrations(&self) -> usize {
        self.new.len()
    }

    /// The handles staged so far, in order.
    pub(crate) fn handles(&self) -> Vec<RegistryHandle> {
        self.new.iter().map(|(h, _)| *h).collect()
    }

    /// Everything the block burns.
    pub(crate) fn burned(&self) -> Option<u64> {
        self.fee_burned.checked_add(self.output_burned)
    }

    /// Burn a payment's fee floor out of its fee. `None`: overflow.
    pub(crate) fn add_fee_floor(&mut self, atoms: u64) -> Option<()> {
        self.fee_burned = self.fee_burned.checked_add(atoms)?;
        self.floor_burned = self.floor_burned.checked_add(atoms)?;
        Some(())
    }
}

impl RegistryState {
    pub(crate) fn new(chain_id: ChainId) -> Self {
        Self { entries: HashMap::new(), tree: CommitmentFrontier::new(chain_id), burns: Vec::new() }
    }

    pub(crate) fn get(&self, handle: &RegistryHandle) -> Option<&RegistryEntry> {
        self.entries.get(handle)
    }

    pub(crate) fn len(&self) -> u64 {
        self.tree.snapshot().leaf_count()
    }

    pub(crate) fn root(&self) -> Digest64 {
        self.tree.snapshot().root()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&RegistryHandle, &RegistryEntry)> {
        self.entries.iter()
    }

    pub(crate) fn burns(&self) -> &[BurnRecord] {
        &self.burns
    }

    /// Check one payment's attachment against the branch state and what the block staged so
    /// far, and stage it. `attachments` says whether the chain has attachments at all (note
    /// version 3). Nothing is staged on a refusal.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage(
        &self,
        params: Option<&RegistryParams>,
        attachments: bool,
        chain_id: ChainId,
        height: u64,
        attachment: &[u8],
        payment: &AttachedPayment<'_>,
        stage: &mut RegistryStage,
    ) -> Result<(), RegistryReject> {
        if !attachments {
            return Err(RegistryReject::NotActive);
        }
        let parsed = PaymentAttachment::from_bytes(attachment, chain_id).map_err(|_| RegistryReject::Decode)?;

        // Registrations.
        let handles = parsed.registration_handles();
        let mut needed = 0u64;
        if !handles.is_empty() {
            let params = params.filter(|p| height >= p.activation_height).ok_or(RegistryReject::NotActive)?;
            if stage.new.len() - stage.free + handles.len() > params.max_per_block as usize {
                return Err(RegistryReject::TooManyInBlock);
            }
            needed = params.burn.checked_mul(handles.len() as u64).ok_or(RegistryReject::BurnNotCovered { needed: u64::MAX, fee: payment.fee })?;
            if payment.fee < needed {
                return Err(RegistryReject::BurnNotCovered { needed, fee: payment.fee });
            }
            for h in &handles {
                if self.entries.contains_key(h) {
                    return Err(RegistryReject::AlreadyRegistered(*h));
                }
                if stage.seen.contains(h) {
                    return Err(RegistryReject::RepeatedInBlock(*h));
                }
            }
        }

        // Burns.
        let burns = parsed.burns();
        let mut output_total = 0u64;
        for b in &burns {
            let output = payment.outputs.get(usize::from(b.output_index)).ok_or(RegistryReject::BurnOutputMissing(b.output_index))?;
            let expected = b.commitment(chain_id, payment.creation_version).map_err(|_| RegistryReject::BurnMismatch(b.output_index))?;
            if expected != *output {
                return Err(RegistryReject::BurnMismatch(b.output_index));
            }
            // Outputs are bounded by the supply cap, which is far below u64::MAX.
            output_total = output_total.checked_add(b.amount).ok_or(RegistryReject::BurnMismatch(b.output_index))?;
        }
        let fee_burned = stage.fee_burned.checked_add(needed).ok_or(RegistryReject::BurnNotCovered { needed: u64::MAX, fee: payment.fee })?;
        let output_burned = stage.output_burned.checked_add(output_total).ok_or(RegistryReject::Decode)?;

        // All checks passed: stage.
        for (h, c) in handles.into_iter().zip(parsed.registrations()) {
            stage.seen.insert(h);
            stage.new.push((h, c.to_bytes()));
        }
        if needed != 0 {
            stage.burns.push((payment.id, BurnKind::Registration, needed));
        }
        for b in &burns {
            stage.burns.push((payment.id, BurnKind::Output, b.amount));
        }
        stage.fee_burned = fee_burned;
        stage.output_burned = output_burned;
        Ok(())
    }

    /// Stage the free registration of a block's miner: the capability of its full miner
    /// opening, after the block's payments, no burn. Skipped below the activation height, for
    /// a capability that is not a version 3 capability of this chain, for a handle registered
    /// on the branch or staged by a payment of the block, and when the block's registrations
    /// already reach `max_per_block`. Returns whether it was staged.
    pub(crate) fn stage_miner(&self, params: Option<&RegistryParams>, chain_id: ChainId, height: u64, capability: &RecipientCapability, stage: &mut RegistryStage) -> bool {
        let Some(params) = params.filter(|p| height >= p.activation_height) else {
            return false;
        };
        if capability.version() != TAGGED_CAPABILITY_VERSION || capability.chain_id() != chain_id || stage.new.len() - stage.free >= params.max_per_block as usize {
            return false;
        }
        let h = capability.registry_handle();
        if self.entries.contains_key(&h) || stage.seen.contains(&h) {
            return false;
        }
        stage.seen.insert(h);
        stage.new.push((h, capability.to_bytes()));
        true
    }

    /// Stage a block's free registrations after its payments: an entry whose handle a payment
    /// of the block registers already is skipped. The ledger checked each against the branch
    /// and the block's earlier free registrations.
    pub(crate) fn stage_free(&self, entries: &[(RegistryHandle, Vec<u8>)], stage: &mut RegistryStage) {
        for (h, c) in entries {
            if self.entries.contains_key(h) || !stage.seen.insert(*h) {
                continue;
            }
            stage.new.push((*h, c.clone()));
            stage.free += 1;
        }
    }

    /// Apply a block's staged registrations and burns. Cannot fail on a staged block: the tree
    /// holds 2^32 leaves and a block adds at most `max_per_block`. On an error nothing changed.
    pub(crate) fn apply(&mut self, height: u64, stage: RegistryStage) -> Result<RegistryUndo, &'static str> {
        let burns_before = self.burns.len();
        let mut undo = RegistryUndo { handles: Vec::new(), tree: None, burns_before };
        if !stage.new.is_empty() {
            let before = self.tree.clone();
            let leaves: Vec<Digest64> = stage.new.iter().map(|(h, c)| leaf(h, c, height)).collect();
            for chunk in leaves.chunks(MAX_FRONTIER_BATCH) {
                if self.tree.append_batch(chunk).is_err() {
                    self.tree = before;
                    return Err("registry tree is full");
                }
            }
            let mut index = before.snapshot().leaf_count();
            for (h, capability) in stage.new {
                self.entries.insert(h, RegistryEntry { capability, height, index });
                undo.handles.push(h);
                index += 1;
            }
            undo.tree = Some(Box::new(before));
        }
        self.burns.extend(stage.burns.into_iter().map(|(payment, kind, amount)| BurnRecord { height, payment, kind, amount }));
        if stage.floor_burned != 0 {
            self.burns.push(BurnRecord { height, payment: [0; 64], kind: BurnKind::Fee, amount: stage.floor_burned });
        }
        Ok(undo)
    }

    pub(crate) fn revert(&mut self, undo: RegistryUndo) {
        for h in &undo.handles {
            self.entries.remove(h);
        }
        if let Some(tree) = undo.tree {
            self.tree = *tree;
        }
        self.burns.truncate(undo.burns_before);
    }
}

/// Tree leaf of one entry.
pub fn leaf(handle: &RegistryHandle, capability: &[u8], height: u64) -> Digest64 {
    crate::hash(b"z0.ledger.registry-leaf.v1", &[handle, capability, &height.to_be_bytes()])
}

crate::snap_struct!(RegistryState { entries, tree, burns });
crate::snap_struct!(RegistryUndo { handles, tree, burns_before });
crate::snap_struct!(RegistryEntry { capability, height, index });
crate::snap_struct!(BurnRecord { height, payment, kind, amount });
crate::snap_units!(BurnKind { Output, Registration, Fee });

#[cfg(test)]
mod tests {
    use super::*;
    use z0_relation::{burn_capability, AttachmentEntry, BurnOpening, NullifierSecret, RecipientCapability};

    const CHAIN: ChainId = [7; 32];
    const PARAMS: RegistryParams = RegistryParams { activation_height: 5, burn: 1_000, max_per_block: 3 };

    fn kem() -> Vec<u8> {
        z0_crypto::RecipientKey::generate().unwrap().public_key().to_vec()
    }

    fn cap(kem: &[u8], n: u8, chain: ChainId) -> RecipientCapability {
        RecipientCapability::new_v3(chain, [n; 64], kem, &NullifierSecret::from_bytes([n; 32])).unwrap()
    }

    fn regs(caps: &[RecipientCapability]) -> Vec<u8> {
        PaymentAttachment::new(caps[0].chain_id(), caps.iter().cloned().map(AttachmentEntry::Registration).collect()).unwrap().to_bytes()
    }

    fn pay(id: u8, fee: u64, outputs: &[Digest64]) -> AttachedPayment<'_> {
        AttachedPayment { id: [id; 64], creation_version: 1, fee, outputs }
    }

    fn try_stage(state: &RegistryState, height: u64, attachment: &[u8], p: &AttachedPayment<'_>, stage: &mut RegistryStage) -> Result<(), RegistryReject> {
        state.stage(Some(&PARAMS), true, CHAIN, height, attachment, p, stage)
    }

    #[test]
    fn registrations_are_first_come_limited_paid_and_reverted() {
        let k = kem();
        let (a, b, c, d) = (cap(&k, 1, CHAIN), cap(&k, 2, CHAIN), cap(&k, 3, CHAIN), cap(&k, 4, CHAIN));
        let mut state = RegistryState::new(CHAIN);
        let empty_root = state.root();

        // Not active: a version 2 chain, no parameters, or below the activation height.
        let mut stage = RegistryStage::default();
        assert_eq!(state.stage(Some(&PARAMS), false, CHAIN, 9, &regs(&[a.clone()]), &pay(1, 1_000, &[]), &mut stage), Err(RegistryReject::NotActive));
        assert_eq!(state.stage(None, true, CHAIN, 9, &regs(&[a.clone()]), &pay(1, 1_000, &[]), &mut stage), Err(RegistryReject::NotActive));
        assert_eq!(try_stage(&state, 4, &regs(&[a.clone()]), &pay(1, 1_000, &[]), &mut stage), Err(RegistryReject::NotActive));
        // The fee must cover the burn of every entry.
        assert_eq!(
            try_stage(&state, 5, &regs(&[a.clone(), b.clone()]), &pay(1, 1_999, &[]), &mut stage),
            Err(RegistryReject::BurnNotCovered { needed: 2_000, fee: 1_999 })
        );
        // Wrong chain, version 2 capability, junk.
        assert_eq!(try_stage(&state, 5, &regs(&[cap(&k, 1, [8; 32])]), &pay(1, 9_000, &[]), &mut stage), Err(RegistryReject::Decode));
        let v2 = RecipientCapability::new(CHAIN, &vec![0u8; z0_crypto::AUTHORIZATION_KEY_BYTES], &k, &NullifierSecret::from_bytes([1; 32])).unwrap().to_bytes();
        let mut raw = vec![1u8, 1, 1];
        raw.extend_from_slice(&(v2.len() as u16).to_be_bytes());
        raw.extend_from_slice(&v2);
        assert_eq!(try_stage(&state, 5, &raw, &pay(1, 9_000, &[]), &mut stage), Err(RegistryReject::Decode));
        assert_eq!(try_stage(&state, 5, &[], &pay(1, 9_000, &[]), &mut stage), Err(RegistryReject::Decode));
        assert_eq!((stage.registrations(), stage.burned()), (0, Some(0)));

        // Payments of one block: a+b, then a again (refused), then c, then d (over the limit).
        assert_eq!(try_stage(&state, 5, &regs(&[a.clone(), b.clone()]), &pay(1, 2_500, &[]), &mut stage), Ok(()));
        assert_eq!(try_stage(&state, 5, &regs(&[a.clone()]), &pay(2, 1_000, &[]), &mut stage), Err(RegistryReject::RepeatedInBlock(a.registry_handle())));
        assert_eq!(try_stage(&state, 5, &regs(&[c.clone()]), &pay(3, 1_000, &[]), &mut stage), Ok(()));
        assert_eq!(try_stage(&state, 5, &regs(&[d.clone()]), &pay(4, 1_000, &[]), &mut stage), Err(RegistryReject::TooManyInBlock));
        assert_eq!((stage.registrations(), stage.fee_burned, stage.output_burned), (3, 3_000, 0));
        let undo5 = state.apply(5, stage).unwrap();
        assert_eq!(state.len(), 3);
        assert_ne!(state.root(), empty_root);
        let e = state.get(&b.registry_handle()).unwrap();
        assert_eq!((e.capability.clone(), e.height, e.index), (b.to_bytes(), 5, 1));
        assert_eq!(z0_relation::registry_handle(&CHAIN, &e.capability), b.registry_handle());
        assert_eq!(state.iter().count(), 3);
        // One record per registering payment, for the whole of its burn.
        assert_eq!(
            state.burns(),
            [
                BurnRecord { height: 5, payment: [1; 64], kind: BurnKind::Registration, amount: 2_000 },
                BurnRecord { height: 5, payment: [3; 64], kind: BurnKind::Registration, amount: 1_000 },
            ]
        );

        // A later block: a registered handle is refused for ever; a new one is added after it.
        let root5 = state.root();
        let mut stage = RegistryStage::default();
        assert_eq!(try_stage(&state, 6, &regs(&[d.clone(), a.clone()]), &pay(5, 9_000, &[]), &mut stage), Err(RegistryReject::AlreadyRegistered(a.registry_handle())));
        assert_eq!(stage.registrations(), 0);
        assert_eq!(try_stage(&state, 6, &regs(&[d.clone()]), &pay(5, 1_000, &[]), &mut stage), Ok(()));
        let undo6 = state.apply(6, stage).unwrap();
        assert_eq!((state.len(), state.get(&d.registry_handle()).unwrap().index, state.burns().len()), (4, 3, 3));

        // An empty block changes nothing and its undo restores nothing.
        let root6 = state.root();
        let undo7 = state.apply(7, RegistryStage::default()).unwrap();
        assert_eq!(state.root(), root6);
        state.revert(undo7);
        assert_eq!((state.root(), state.len(), state.burns().len()), (root6, 4, 3));

        // Reorg: block 6 goes, d can be registered again (same handle, another height and leaf).
        state.revert(undo6);
        assert_eq!((state.root(), state.len(), state.burns().len()), (root5, 3, 2));
        assert!(state.get(&d.registry_handle()).is_none());
        let mut stage = RegistryStage::default();
        assert_eq!(try_stage(&state, 9, &regs(&[d.clone()]), &pay(6, 1_000, &[]), &mut stage), Ok(()));
        state.apply(9, stage).unwrap();
        assert_ne!(state.root(), root6);
        assert_eq!(state.get(&d.registry_handle()).unwrap().height, 9);
        let _ = undo5;
    }

    #[test]
    fn the_tree_is_the_frontier_of_the_entry_leaves() {
        let k = kem();
        let caps: Vec<_> = (1..=11u8).map(|n| cap(&k, n, CHAIN)).collect();
        let params = RegistryParams { activation_height: 0, burn: 0, max_per_block: 32 };
        let mut state = RegistryState::new(CHAIN);
        let mut stage = RegistryStage::default();
        assert_eq!(state.stage(Some(&params), true, CHAIN, 3, &regs(&caps), &pay(1, 0, &[]), &mut stage), Ok(()));
        state.apply(3, stage).unwrap();
        let mut expected = CommitmentFrontier::new(CHAIN);
        for c in &caps {
            expected.append_batch(&[leaf(&c.registry_handle(), &c.to_bytes(), 3)]).unwrap();
        }
        assert_eq!((state.root(), state.len()), (expected.snapshot().root(), 11));
        // No burn of zero atoms is recorded.
        assert!(state.burns().is_empty());
    }

    #[test]
    fn burns_must_open_the_named_output_to_the_burn_capability() {
        let k = kem();
        let opening = |index: u8, amount: u64| BurnOpening { output_index: index, amount, serial: [index; 32], blinding: [0xB0 | index; 32] };
        let burn_att = |list: &[BurnOpening]| PaymentAttachment::new(CHAIN, list.iter().copied().map(AttachmentEntry::Burn).collect()).unwrap().to_bytes();
        let (x, y) = (opening(1, 700), opening(2, 50));
        let other_output: Digest64 = [9; 64];
        let outputs = [other_output, x.commitment(CHAIN, 1).unwrap(), y.commitment(CHAIN, 1).unwrap()];
        let mut state = RegistryState::new(CHAIN);
        let mut stage = RegistryStage::default();

        // Burns need a version 3 chain but no registry rules.
        assert_eq!(state.stage(None, false, CHAIN, 1, &burn_att(&[x]), &pay(1, 0, &outputs), &mut stage), Err(RegistryReject::NotActive));
        // The opening must give exactly the output's commitment.
        for (bad, why) in [
            (BurnOpening { amount: 701, ..x }, "amount"),
            (BurnOpening { serial: [0; 32], ..x }, "serial"),
            (BurnOpening { blinding: [0; 32], ..x }, "blinding"),
            (BurnOpening { output_index: 0, ..x }, "another output"),
            (BurnOpening { output_index: 2, ..x }, "the other burn output"),
        ] {
            assert_eq!(
                state.stage(None, true, CHAIN, 1, &burn_att(&[bad]), &pay(1, 0, &outputs), &mut stage),
                Err(RegistryReject::BurnMismatch(bad.output_index)),
                "{why}"
            );
        }
        // Another creation version is another commitment.
        let p2 = AttachedPayment { id: [1; 64], creation_version: 2, fee: 0, outputs: &outputs };
        assert_eq!(state.stage(None, true, CHAIN, 1, &burn_att(&[x]), &p2, &mut stage), Err(RegistryReject::BurnMismatch(1)));
        // An output that does not exist.
        assert_eq!(state.stage(None, true, CHAIN, 1, &burn_att(&[opening(3, 1)]), &pay(1, 0, &outputs), &mut stage), Err(RegistryReject::BurnOutputMissing(3)));
        // A note of the same amount, serial and blinding to an ordinary capability is not a burn.
        let note = z0_relation::NoteOpening::new_recipient(
            z0_relation::NoteParameters {
                chain_id: CHAIN,
                creation_version: 1,
                asset_id: z0_relation::NATIVE_ASSET_ID,
                amount: z0_core::Amount::from_atomic(700),
                serial: x.serial,
                policy: z0_relation::NotePolicy::Payment,
            },
            &cap(&k, 1, CHAIN),
            x.blinding,
        )
        .unwrap();
        let wrong_capability = [other_output, note.commitment()];
        assert_eq!(state.stage(None, true, CHAIN, 1, &burn_att(&[x]), &pay(1, 0, &wrong_capability), &mut stage), Err(RegistryReject::BurnMismatch(1)));
        assert_ne!(burn_capability(CHAIN).to_bytes(), cap(&k, 1, CHAIN).to_bytes());
        // One refused burn refuses the whole attachment: nothing staged so far.
        assert_eq!(state.stage(None, true, CHAIN, 1, &burn_att(&[x, BurnOpening { amount: 51, ..y }]), &pay(1, 0, &outputs), &mut stage), Err(RegistryReject::BurnMismatch(2)));
        assert_eq!(stage.burned(), Some(0));

        // Two burn outputs in one payment, and a registration with a burn in another.
        assert_eq!(state.stage(None, true, CHAIN, 8, &burn_att(&[x, y]), &pay(1, 0, &outputs), &mut stage), Ok(()));
        let c = cap(&k, 5, CHAIN);
        let mixed = PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Registration(c.clone()), AttachmentEntry::Burn(BurnOpening { output_index: 0, ..y })]).unwrap().to_bytes();
        let outputs2 = [y.commitment(CHAIN, 1).unwrap()];
        // A registration in the attachment needs the registry even when the burn is fine.
        assert_eq!(state.stage(None, true, CHAIN, 8, &mixed, &pay(2, 5_000, &outputs2), &mut stage), Err(RegistryReject::NotActive));
        assert_eq!(try_stage(&state, 8, &mixed, &pay(2, 5_000, &outputs2), &mut stage), Ok(()));
        assert_eq!((stage.fee_burned, stage.output_burned, stage.burned()), (1_000, 800, Some(1_800)));
        let undo = state.apply(8, stage).unwrap();
        assert_eq!(
            state.burns(),
            [
                BurnRecord { height: 8, payment: [1; 64], kind: BurnKind::Output, amount: 700 },
                BurnRecord { height: 8, payment: [1; 64], kind: BurnKind::Output, amount: 50 },
                BurnRecord { height: 8, payment: [2; 64], kind: BurnKind::Registration, amount: 1_000 },
                BurnRecord { height: 8, payment: [2; 64], kind: BurnKind::Output, amount: 50 },
            ]
        );
        assert_eq!(state.burns().iter().map(|b| b.amount).sum::<u64>(), 1_800);
        assert_eq!(state.len(), 1);
        // Reorg: the records and the registration go.
        state.revert(undo);
        assert!(state.burns().is_empty() && state.len() == 0 && state.get(&c.registry_handle()).is_none());
    }
}
