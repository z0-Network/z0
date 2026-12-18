//! Anchor proofs and the seal rule (docs/parent-anchoring.md 3.3, rules R1 and R3-R5).
//!
//! A seal with anchoring carries an `AnchorSection`: the relayed headers (R2, `relay`) and an
//! anchor list. Each anchor names a registry entry and a position:
//! - `Parent`: the AuxPoW parent header is a block of that chain; its `prev_hash` is the anchor;
//! - `CoChild`: another chain's block (Dogecoin) sits in the same merged-mining tree as z0; the
//!   proof carries its header, tree slot and path, and its coinbase with the coinbase branch.
//!
//! R1: every anchor names an active entry that lists the seal's family and that position.
//! R3: the anchor is on the relayed best branch at most `freshness_n` below its tip, its time is
//!     within `max_tip_age` of the z0 header time, and its required target is at or below the
//!     floor (difficulty above the floor).
//! R4: the header's `bits` are exactly the chain's required bits at the anchor; a co-child's
//!     version carries its chain id (and the AuxPoW flag for Dogecoin), its hash sits at
//!     `expected_chain_index(nonce, chain id, depth)` under the SAME tree root, nonce and size
//!     as z0's own slot, and the two slots differ.
//! R5: the anchor's coinbase pays the entry's treasury script its share of max(coinbase total,
//!     subsidy at anchor + 1), and its BIP34 height is anchor + 1.
//! Every declared anchor must pass R3-R5, and no chain may be declared twice. An AuxPoW seal
//! (SHA256d or Scrypt) that declares anchors must declare exactly one `Parent`: the parent
//! coinbase always pays its own chain's treasury, and a co-child only adds its own coinbase to
//! that. From `required_from`, a seal without anchors is invalid (QPoW is exempt under
//! `dev_qpow_unanchored`).
//!
//! The merged-mining lock (`AuxLock`, a hard fork at its height). Every anchor chain the seal's
//! work also mines must be declared and pay its treasury; other chains stay free.
//! - An AuxPoW seal declares exactly one `Parent`, or with `free_parents` none and at least one
//!   `CoChild`. A seal with only co-children has a free parent, which must not be a block of an
//!   anchor chain of the seal's family (`HiddenParent`): a Dogecoin block carries Dogecoin's
//!   chain id in its version, any other block meets its chain's target, so the parent's work
//!   hash must stay above twice the target the chain's relayed tip requires (the floor when
//!   that tip is old).
//! - The slot each undeclared co-child chain of the family takes in z0's tree (from the tree
//!   nonce and size) holds z0 itself, or lies in a sibling subtree of z0's branch made of zero
//!   leaves, or a `Vacant` proof in the seal shows it: a zero leaf, or an 80-byte header
//!   without that chain's id in its version, which that chain refuses (`HiddenChild`). Other
//!   chains in the tree are free.
//!   The tree commitment is the only one: the scriptSig carries exactly one marker, and a
//!   chain that finds a marker reads its root right after it.
//!
//! Shares stay valid: nothing here asks the seal's hash to meet the anchor chain's target, and
//! no z0 reward depends on a parent block being found, published or confirmed.
//!
//! Binding: the relay batches and the anchor declarations (kind and chain of each anchor) are
//! committed in the z0 header's body root (`header::body_root_anchored`). The co-child proof's
//! contents are bound by the work itself: the child header hash is in the tree root that the
//! parent coinbase commits to, and the child coinbase is merkle-bound to the child header.

use sha3::{Digest as _, Sha3_512};

use crate::auxpow::{coinbase_outputs, coinbase_script_sig, expected_chain_index, merged_mining_commitment, merkle_root, AuxPow, MAX_CHAIN_BRANCH, MAX_COINBASE_BRANCH, MAX_COINBASE_BYTES};
use crate::chain::Seal;
use crate::header::{sha256d, ChildHeader};
use crate::parents::{push_script_num, ProofFamily};
use crate::registry::{AnchorChain, AnchorParams, AnchorTreasury, HeaderFormat, Position, AUXPOW_VERSION_FLAG};
use crate::relay::{compact_to_target, decode_batches, encode_batches, parse_header, BranchRelay, DgbAlgo, ParsedHeader, RelayBatch, RelayError, RelayStore};
use crate::treasury::PPM;
use crate::U320;

/// Seal wire tag of an anchored seal (`BlockSeal`); tags 0..=2 are the plain family seals.
pub const ANCHORED_SEAL_TAG: u8 = 3;
pub const MAX_ANCHORS: usize = 8;
/// A free parent's work hash must stay above this many times the target an anchor chain's
/// relayed tip requires next.
pub const FREE_PARENT_SLACK: u64 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorProof {
    Parent { chain: u8 },
    CoChild {
        chain: u8,
        child_header: [u8; 80],
        chain_index: u32,
        chain_branch: Vec<[u8; 32]>,
        child_coinbase: Vec<u8>,
        coinbase_branch: Vec<[u8; 32]>,
    },
    /// The slot an undeclared co-child chain takes in z0's tree, and what it holds instead.
    /// Not declared in the header: the branch to the committed root binds it.
    Vacant { chain: u8, leaf: SlotLeaf, chain_branch: Vec<[u8; 32]> },
}

/// The leaf of a vacant co-child slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotLeaf {
    /// The all-zero hash: no block.
    Empty,
    /// The header of another chain's block (its SHA256d is the leaf).
    Header([u8; 80]),
}

impl SlotLeaf {
    pub fn hash(&self) -> [u8; 32] {
        match self {
            SlotLeaf::Empty => [0; 32],
            SlotLeaf::Header(h) => sha256d(h),
        }
    }
}

impl AnchorProof {
    pub fn chain(&self) -> u8 {
        match self {
            AnchorProof::Parent { chain } | AnchorProof::CoChild { chain, .. } | AnchorProof::Vacant { chain, .. } => *chain,
        }
    }

    /// (kind, chain): what the z0 header commits to.
    pub fn declaration(&self) -> (u8, u8) {
        match self {
            AnchorProof::Parent { chain } => (0, *chain),
            AnchorProof::CoChild { chain, .. } => (1, *chain),
            AnchorProof::Vacant { chain, .. } => (2, *chain),
        }
    }
}

/// The merged-mining lock (see the module notes), a hard fork from `height`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuxLock {
    pub height: u64,
    /// A seal may anchor on co-children alone, with a free parent.
    pub free_parents: bool,
}

impl AuxLock {
    pub fn active_at(&self, height: u64) -> bool {
        height >= self.height
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnchorSection {
    pub relay: Vec<RelayBatch>,
    pub anchors: Vec<AnchorProof>,
}

impl AnchorSection {
    pub fn is_empty(&self) -> bool {
        self.relay.is_empty() && self.anchors.is_empty()
    }

    /// What the header binds: parents and co-children. A `Vacant` proof is bound by the work
    /// (its branch leads to the committed tree root), so templates never name it.
    pub fn declarations(&self) -> Vec<(u8, u8)> {
        self.anchors.iter().filter(|a| !matches!(a, AnchorProof::Vacant { .. })).map(AnchorProof::declaration).collect()
    }

    /// Declared anchors first, in the order the header binds, then at most one `Vacant` proof
    /// per chain in ascending chain order. The body root does not bind the vacant proofs, so
    /// this is the one order a relayed copy may carry.
    pub fn is_canonical(&self) -> bool {
        let first_vacant = self.anchors.iter().position(|a| matches!(a, AnchorProof::Vacant { .. })).unwrap_or(self.anchors.len());
        let (declared, vacant) = self.anchors.split_at(first_vacant);
        declared.iter().all(|a| !matches!(a, AnchorProof::Vacant { .. }))
            && vacant.iter().all(|a| matches!(a, AnchorProof::Vacant { .. }))
            && vacant.windows(2).all(|w| w[0].chain() < w[1].chain())
    }

    /// The digest bound into the z0 body root (None for an empty section).
    pub fn digest(&self) -> Option<[u8; 64]> {
        anchor_digest(&self.relay, &self.declarations())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_batches(&self.relay, &mut out);
        out.push(self.anchors.len() as u8);
        for a in &self.anchors {
            match a {
                AnchorProof::Parent { chain } => out.extend_from_slice(&[0, *chain]),
                AnchorProof::CoChild { chain, child_header, chain_index, chain_branch, child_coinbase, coinbase_branch } => {
                    out.extend_from_slice(&[1, *chain]);
                    out.extend_from_slice(child_header);
                    out.extend_from_slice(&chain_index.to_le_bytes());
                    out.push(chain_branch.len() as u8);
                    chain_branch.iter().for_each(|h| out.extend_from_slice(h));
                    out.extend_from_slice(&(child_coinbase.len() as u32).to_le_bytes());
                    out.extend_from_slice(child_coinbase);
                    out.push(coinbase_branch.len() as u8);
                    coinbase_branch.iter().for_each(|h| out.extend_from_slice(h));
                }
                AnchorProof::Vacant { chain, leaf, chain_branch } => {
                    out.extend_from_slice(&[2, *chain]);
                    match leaf {
                        SlotLeaf::Empty => out.push(0),
                        SlotLeaf::Header(h) => {
                            out.push(1);
                            out.extend_from_slice(h);
                        }
                    }
                    out.push(chain_branch.len() as u8);
                    chain_branch.iter().for_each(|h| out.extend_from_slice(h));
                }
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut at = 0;
        let relay = decode_batches(bytes, &mut at)?;
        let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
            let s = bytes.get(*at..at.checked_add(n)?)?;
            *at += n;
            Some(s)
        };
        let n = take(&mut at, 1)?[0] as usize;
        if n > MAX_ANCHORS {
            return None;
        }
        let mut anchors = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = take(&mut at, 1)?[0];
            let chain = take(&mut at, 1)?[0];
            anchors.push(match kind {
                0 => AnchorProof::Parent { chain },
                1 => {
                    let child_header = take(&mut at, 80)?.try_into().ok()?;
                    let chain_index = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?);
                    let m = take(&mut at, 1)?[0] as usize;
                    if m > MAX_CHAIN_BRANCH {
                        return None;
                    }
                    let chain_branch = (0..m).map(|_| take(&mut at, 32).map(|s| s.try_into().unwrap())).collect::<Option<_>>()?;
                    let len = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?) as usize;
                    if len > MAX_COINBASE_BYTES {
                        return None;
                    }
                    let child_coinbase = take(&mut at, len)?.to_vec();
                    let k = take(&mut at, 1)?[0] as usize;
                    if k > MAX_COINBASE_BRANCH {
                        return None;
                    }
                    let coinbase_branch = (0..k).map(|_| take(&mut at, 32).map(|s| s.try_into().unwrap())).collect::<Option<_>>()?;
                    AnchorProof::CoChild { chain, child_header, chain_index, chain_branch, child_coinbase, coinbase_branch }
                }
                2 => {
                    let leaf = match take(&mut at, 1)?[0] {
                        0 => SlotLeaf::Empty,
                        1 => SlotLeaf::Header(take(&mut at, 80)?.try_into().ok()?),
                        _ => return None,
                    };
                    let m = take(&mut at, 1)?[0] as usize;
                    if m > MAX_CHAIN_BRANCH {
                        return None;
                    }
                    let chain_branch = (0..m).map(|_| take(&mut at, 32).map(|s| s.try_into().unwrap())).collect::<Option<_>>()?;
                    AnchorProof::Vacant { chain, leaf, chain_branch }
                }
                _ => return None,
            });
        }
        (at == bytes.len()).then_some(Self { relay, anchors })
    }
}

/// Digest of a relay section and anchor declarations for the body root; None when both are
/// empty (the block then has exactly the pre-anchoring body root).
pub fn anchor_digest(relay: &[RelayBatch], declared: &[(u8, u8)]) -> Option<[u8; 64]> {
    if relay.is_empty() && declared.is_empty() {
        return None;
    }
    let mut h = Sha3_512::new();
    h.update(b"z0.mining.anchors.v1");
    let mut r = Vec::new();
    encode_batches(relay, &mut r);
    h.update((r.len() as u64).to_le_bytes());
    h.update(&r);
    h.update([declared.len() as u8]);
    for (kind, chain) in declared {
        h.update([*kind, *chain]);
    }
    Some(h.finalize().into())
}

/// A block's seal: the family seal plus, with anchoring, its anchor section. Without a section
/// the wire bytes are exactly the plain seal's (pre-anchoring blocks are unchanged).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockSeal {
    pub seal: Seal,
    pub anchors: Option<AnchorSection>,
}

impl From<Seal> for BlockSeal {
    fn from(seal: Seal) -> Self {
        Self { seal, anchors: None }
    }
}

impl BlockSeal {
    /// Wire form: the plain seal, or tag 3 | u32 LE inner length | plain seal | section.
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.anchors {
            None => self.seal.to_bytes(),
            Some(s) => {
                let inner = self.seal.to_bytes();
                let mut out = vec![ANCHORED_SEAL_TAG];
                out.extend_from_slice(&(inner.len() as u32).to_le_bytes());
                out.extend_from_slice(&inner);
                out.extend_from_slice(&s.to_bytes());
                out
            }
        }
    }

    /// Strict inverse: an anchored seal must have a non-empty section.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.first() != Some(&ANCHORED_SEAL_TAG) {
            return Seal::from_bytes(bytes).map(Self::from);
        }
        let len = u32::from_le_bytes(bytes.get(1..5)?.try_into().ok()?) as usize;
        let inner = bytes.get(5..5usize.checked_add(len)?)?;
        let seal = Seal::from_bytes(inner)?;
        let section = AnchorSection::from_bytes(&bytes[5 + len..])?;
        (!section.is_empty()).then_some(Self { seal, anchors: Some(section) })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorError {
    /// The network has no anchoring but the seal carries an anchor section.
    NotEnabled,
    Relay(RelayError),
    TooManyAnchors,
    /// From `required_from`: no anchor declared.
    Missing,
    /// An AuxPoW seal declares anchors but none in the parent position, or more than one.
    NoParent,
    /// The same chain declared twice.
    Duplicate(u8),
    UnknownChain(u8),
    Inactive(u8),
    FamilyNotAnchored(u8),
    PositionNotAllowed(u8),
    NotImplemented(&'static str),
    /// Parent position on a seal that has no AuxPoW parent header, or a malformed header.
    BadAnchorHeader,
    /// The anchor block is not relayed in this branch.
    UnknownAnchor,
    /// The anchor is not on the relayed best branch within `freshness_n` of its tip.
    Stale,
    /// The anchor's time is more than `max_tip_age` before the z0 header time.
    TipTooOld,
    /// The chain's required difficulty at the anchor is below the registered floor.
    BelowFloor,
    WrongBits { got: u32, want: u32 },
    /// A co-child header without the entry's chain id (or AuxPoW flag).
    ChildVersion,
    /// The co-child does not sit at its slot under z0's tree root, or shares z0's slot.
    ChildSlot,
    /// A Dogecoin parent-position header carries the AuxPoW flag or the wrong chain id.
    ParentVersion,
    CoinbaseMerkle,
    Coinbase,
    EmptyCoinbase,
    Underpaid { paid: u64, required: u64 },
    Bip34,
    /// A `Vacant` proof below the lock height.
    VacantBeforeLock,
    /// Vacant proofs before a declared anchor, out of chain order or repeated.
    NotCanonical,
    /// The slot this co-child chain takes in z0's tree is neither declared nor shown vacant.
    HiddenChild(u8),
    /// A `Vacant` proof that does not lead to z0's tree root, or for a slot z0 itself holds.
    VacantSlot,
    /// The leaf of a vacant slot is a header carrying that chain's id.
    SlotHoldsChain(u8),
    /// The undeclared parent could be a block of this anchor chain.
    HiddenParent(u8),
}

impl From<RelayError> for AnchorError {
    fn from(e: RelayError) -> Self {
        AnchorError::Relay(e)
    }
}

/// Context of one z0 block for anchor checks.
pub struct AnchorCtx<'a> {
    pub params: &'a AnchorParams,
    pub store: &'a RelayStore,
    pub branch: &'a BranchRelay,
    pub header: &'a ChildHeader,
    pub aux_chain_id: u32,
    /// Below `WorkParams::treasury_end_height`: parent coinbases must pay the treasury (R5).
    pub treasury_due: bool,
    /// Miner share of parent rewards at this height (`WorkParams::parent_miner_ppm`).
    pub miner_ppm: u64,
    /// The merged-mining lock in force at this height, if any.
    pub lock: Option<AuxLock>,
}

/// R1 and R3-R5 for the seal's anchors, on the branch view after this block's relay section.
/// Returns true when the network-wide SOAP script does not govern the parent coinbase: a
/// PARENT-position anchor passed (its own treasury rule, R5, applied), or under the lock the
/// anchors passed and an undeclared parent is free.
pub fn check_anchors(ctx: &AnchorCtx<'_>, seal: &Seal, anchors: &[AnchorProof]) -> Result<bool, AnchorError> {
    if anchors.len() > MAX_ANCHORS {
        return Err(AnchorError::TooManyAnchors);
    }
    let family = seal.family();
    let height = ctx.header.height;
    if anchors.is_empty() {
        let exempt = family == ProofFamily::QuantusQpow && ctx.params.dev_qpow_unanchored;
        if height >= ctx.params.required_from && !exempt {
            return Err(AnchorError::Missing);
        }
        return Ok(false);
    }
    // R1, strict for every declared anchor.
    let mut entries = Vec::with_capacity(anchors.len());
    for (i, a) in anchors.iter().enumerate() {
        let id = a.chain();
        if matches!(a, AnchorProof::Vacant { .. }) && ctx.lock.is_none() {
            return Err(AnchorError::VacantBeforeLock);
        }
        // One entry per chain; a Dogecoin parent may also show its co-child slot vacant.
        let pair = |b: &AnchorProof| matches!((a, b), (AnchorProof::Parent { .. }, AnchorProof::Vacant { .. }) | (AnchorProof::Vacant { .. }, AnchorProof::Parent { .. }));
        if anchors[..i].iter().any(|b| b.chain() == id && !pair(b)) {
            return Err(AnchorError::Duplicate(id));
        }
        let index = ctx.params.index(id).ok_or(AnchorError::UnknownChain(id))?;
        let chain = &ctx.params.chains[index];
        if !chain.active_at(height) {
            return Err(AnchorError::Inactive(id));
        }
        if !chain.families.contains(&family) {
            return Err(AnchorError::FamilyNotAnchored(id));
        }
        let position = match a {
            AnchorProof::Parent { .. } => Position::Parent,
            AnchorProof::CoChild { .. } | AnchorProof::Vacant { .. } => match chain.positions.cochild {
                Some(aux_chain_id) => Position::CoChild { aux_chain_id },
                None => return Err(AnchorError::PositionNotAllowed(id)),
            },
        };
        if !chain.positions.allows(position) {
            return Err(AnchorError::PositionNotAllowed(id));
        }
        if let Some(why) = chain.unimplemented() {
            return Err(AnchorError::NotImplemented(why));
        }
        entries.push((index, chain));
    }
    let parents = anchors.iter().filter(|a| matches!(a, AnchorProof::Parent { .. })).count();
    let cochildren = anchors.iter().filter(|a| matches!(a, AnchorProof::CoChild { .. })).count();
    let free_parent = ctx.lock.is_some_and(|l| l.free_parents) && parents == 0 && cochildren > 0;
    if family != ProofFamily::QuantusQpow && parents != 1 && !free_parent {
        return Err(AnchorError::NoParent);
    }
    // R3-R5: every declared anchor must pass.
    for (a, (index, chain)) in anchors.iter().zip(entries) {
        match a {
            AnchorProof::Parent { .. } => check_parent(ctx, index, chain, seal)?,
            AnchorProof::CoChild { child_header, chain_index, chain_branch, child_coinbase, coinbase_branch, .. } => {
                check_cochild(ctx, index, chain, seal, child_header, *chain_index, chain_branch, child_coinbase, coinbase_branch)?
            }
            AnchorProof::Vacant { .. } => {}
        }
    }
    if ctx.lock.is_some() {
        if let Some(aux) = aux_of(seal) {
            check_slots(ctx.params, ctx.header.height, family, aux, anchors)?;
            if free_parent {
                check_free_parent(ctx, family, aux)?;
            }
        }
    }
    Ok(parents > 0 || free_parent)
}

/// Under the lock: the slot of every undeclared co-child chain of the family in z0's tree.
/// The aux lock's slot rule alone (it needs no relay state): every co-child chain of `family`
/// in `params` that `anchors` does not declare is shown absent from the seal's tree.
pub fn check_slots(params: &AnchorParams, height: u64, family: ProofFamily, aux: &AuxPow, anchors: &[AnchorProof]) -> Result<(), AnchorError> {
    let (root, _, nonce) = merged_mining_commitment(&aux.coinbase_tx).map_err(|_| AnchorError::ChildSlot)?;
    let depth = aux.chain_branch.len() as u32;
    for chain in params.chains.iter().filter(|c| c.active_at(height) && c.families.contains(&family)) {
        let Some(child_id) = chain.positions.cochild else { continue };
        if anchors.iter().any(|a| matches!(a, AnchorProof::CoChild { chain: id, .. } if *id == chain.id)) {
            continue;
        }
        let slot = expected_chain_index(nonce, child_id, depth);
        let shown = anchors.iter().find_map(|a| match a {
            AnchorProof::Vacant { chain: id, leaf, chain_branch } if *id == chain.id => Some((leaf, chain_branch)),
            _ => None,
        });
        let visible = slot == aux.chain_index || empty_subtree(&aux.chain_branch, aux.chain_index, slot);
        match shown {
            None if visible => {}
            None => return Err(AnchorError::HiddenChild(chain.id)),
            Some(_) if visible => return Err(AnchorError::VacantSlot),
            Some((leaf, branch)) => {
                if branch.len() as u32 != depth || merkle_root(leaf.hash(), branch, slot) != root {
                    return Err(AnchorError::VacantSlot);
                }
                if let SlotLeaf::Header(h) = leaf {
                    if u32::from_le_bytes(h[0..4].try_into().unwrap()) >> 16 == child_id {
                        return Err(AnchorError::SlotHoldsChain(chain.id));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Whether z0's own branch shows `slot` empty: the sibling subtree that holds it is the tree
/// of zero leaves.
fn empty_subtree(branch: &[[u8; 32]], z0_index: u32, slot: u32) -> bool {
    let level = (31 - (z0_index ^ slot).leading_zeros()) as usize;
    let mut zero = [0u8; 32];
    for _ in 0..level {
        zero = sha256d(&[zero, zero].concat());
    }
    branch.get(level) == Some(&zero)
}

/// Under the lock, a parent no anchor declares must not be a block of an anchor chain of the
/// seal's family: the work would then pay that chain's miner.
fn check_free_parent(ctx: &AnchorCtx<'_>, family: ProofFamily, aux: &AuxPow) -> Result<(), AnchorError> {
    let h = ParsedHeader::from_80(aux.parent_header);
    let (pow, algo) = match family {
        ProofFamily::Sha256dAuxPow => (crate::auxpow::PowHash::Sha256d, DgbAlgo::Sha256d),
        ProofFamily::ScryptAuxPow => (crate::auxpow::PowHash::Scrypt, DgbAlgo::Scrypt),
        ProofFamily::QuantusQpow => return Ok(()),
    };
    let work = U320::from_le_bytes(&pow.hash(&aux.parent_header));
    let height = ctx.header.height;
    for (index, chain) in ctx.params.chains.iter().enumerate() {
        if !chain.positions.parent || !chain.active_at(height) || !chain.families.contains(&family) {
            continue;
        }
        let possible = match chain.format {
            HeaderFormat::DogeAuxPow => h.version >> 16 == chain.positions.cochild.unwrap_or(crate::registry::DOGE_AUX_CHAIN_ID),
            HeaderFormat::DgbMultiAlgo { .. } => DgbAlgo::from_version(h.version) == Some(algo) && work <= reach(ctx, index, chain, h.version),
            HeaderFormat::Bitcoin80(_) => work <= reach(ctx, index, chain, h.version),
            HeaderFormat::QuantusSubstrate => false,
        };
        if possible {
            return Err(AnchorError::HiddenParent(chain.id));
        }
    }
    Ok(())
}

/// The easiest target a block of `chain` can have now: `FREE_PARENT_SLACK` times what its
/// relayed tip requires next while that tip is within `max_tip_age`, else the floor.
fn reach(ctx: &AnchorCtx<'_>, index: usize, chain: &AnchorChain, version: u32) -> U320 {
    let tip = ctx.branch.tip(index, chain);
    let recent = ctx.store.get(chain.id, &tip).is_some_and(|n| ctx.header.time.saturating_sub(n.time) <= chain.max_tip_age);
    recent
        .then(|| ctx.store.required_bits(chain, &tip, version, None).ok())
        .flatten()
        .and_then(compact_to_target)
        .and_then(|t| t.checked_mul_u64(FREE_PARENT_SLACK))
        .unwrap_or(chain.floor_target)
}

/// R3: the anchor's relay node, if fresh and healthy.
fn fresh_and_healthy<'s>(ctx: &AnchorCtx<'s>, index: usize, chain: &AnchorChain, anchor: &[u8; 32], version: u32) -> Result<&'s crate::relay::RelayNode, AnchorError> {
    if !ctx.branch.contains(chain, anchor) {
        return Err(AnchorError::UnknownAnchor);
    }
    let node = ctx.store.get(chain.id, anchor).ok_or(AnchorError::UnknownAnchor)?;
    ctx.branch.depth_below_tip(ctx.store, chain, index, anchor, chain.freshness_n).ok_or(AnchorError::Stale)?;
    if ctx.header.time.saturating_sub(node.time) > chain.max_tip_age {
        return Err(AnchorError::TipTooOld);
    }
    if let crate::registry::DifficultyRule::QuantusStorageProof { min_difficulty } = chain.difficulty {
        let d = z0_qpow::relay::U512::from_big_endian(&node.next_difficulty.ok_or(AnchorError::UnknownAnchor)?);
        if d < z0_qpow::relay::U512::from(min_difficulty) {
            return Err(AnchorError::BelowFloor);
        }
        return Ok(node);
    }
    // The health floor never counts a testnet minimum-difficulty block (no time given).
    let want = ctx.store.required_bits(chain, anchor, version, None)?;
    let target = compact_to_target(want).ok_or(AnchorError::Relay(RelayError::BadTarget))?;
    if target > chain.floor_target {
        return Err(AnchorError::BelowFloor);
    }
    Ok(node)
}

fn exact_bits(ctx: &AnchorCtx<'_>, chain: &AnchorChain, h: &ParsedHeader) -> Result<(), AnchorError> {
    let want = ctx.store.required_bits(chain, &h.prev, h.version, Some(h.time))?;
    if h.bits != want {
        return Err(AnchorError::WrongBits { got: h.bits, want });
    }
    Ok(())
}

fn aux_of(seal: &Seal) -> Option<&AuxPow> {
    match seal {
        Seal::AuxPow(a) | Seal::ScryptAuxPow(a) => Some(a),
        Seal::Qpow(_) => None,
    }
}

fn check_parent(ctx: &AnchorCtx<'_>, index: usize, chain: &AnchorChain, seal: &Seal) -> Result<(), AnchorError> {
    if let Seal::Qpow(q) = seal {
        // Quantus: the seal's unsealed header extends the anchor (its `parent_hash`), with the
        // next number; the anchor is fresh and its proven difficulty is above the floor; the
        // rewards preimage pays the registry's treasury account (R5).
        if chain.format != HeaderFormat::QuantusSubstrate {
            return Err(AnchorError::ParentVersion);
        }
        let node = fresh_and_healthy(ctx, index, chain, &q.header.parent_hash, 0)?;
        if q.header.number as u64 != node.height + 1 {
            return Err(AnchorError::ParentVersion);
        }
        if !ctx.treasury_due {
            return Ok(());
        }
        return check_quantus_treasury(&chain.treasury, q, ctx.miner_ppm);
    }
    let aux = aux_of(seal).ok_or(AnchorError::ParentVersion)?;
    if chain.format == HeaderFormat::QuantusSubstrate {
        return Err(AnchorError::ParentVersion);
    }
    let h = ParsedHeader::from_80(aux.parent_header);
    if chain.format == HeaderFormat::DogeAuxPow {
        // A Dogecoin block mined directly as z0's parent: no AuxPoW of its own, DOGE chain id.
        if h.version & AUXPOW_VERSION_FLAG != 0 || h.version >> 16 != chain.positions.cochild.unwrap_or(crate::registry::DOGE_AUX_CHAIN_ID) {
            return Err(AnchorError::ParentVersion);
        }
    }
    if let HeaderFormat::DgbMultiAlgo { .. } = chain.format {
        // The parent's DigiByte algo must be the seal family's work function.
        let want = match seal.family() {
            ProofFamily::Sha256dAuxPow => crate::relay::DgbAlgo::Sha256d,
            ProofFamily::ScryptAuxPow => crate::relay::DgbAlgo::Scrypt,
            ProofFamily::QuantusQpow => return Err(AnchorError::ParentVersion),
        };
        if crate::relay::DgbAlgo::from_version(h.version) != Some(want) {
            return Err(AnchorError::ParentVersion);
        }
    }
    let node = fresh_and_healthy(ctx, index, chain, &h.prev, h.version)?;
    exact_bits(ctx, chain, &h)?;
    parent_coinbase(ctx, chain, &aux.coinbase_tx, node.height + 1)
}

#[allow(clippy::too_many_arguments)]
fn check_cochild(
    ctx: &AnchorCtx<'_>,
    index: usize,
    chain: &AnchorChain,
    seal: &Seal,
    child_header: &[u8; 80],
    chain_index: u32,
    chain_branch: &[[u8; 32]],
    child_coinbase: &[u8],
    coinbase_branch: &[[u8; 32]],
) -> Result<(), AnchorError> {
    let aux = aux_of(seal).ok_or(AnchorError::PositionNotAllowed(chain.id))?;
    let aux_chain_id = chain.positions.cochild.ok_or(AnchorError::PositionNotAllowed(chain.id))?;
    let h = parse_header(match chain.format {
        HeaderFormat::DogeAuxPow => HeaderFormat::Bitcoin80(crate::auxpow::PowHash::Scrypt),
        f => f,
    }, child_header)?;
    if h.version >> 16 != aux_chain_id || (chain.format == HeaderFormat::DogeAuxPow && h.version & AUXPOW_VERSION_FLAG == 0) {
        return Err(AnchorError::ChildVersion);
    }
    // R4 slot: same tree (root, size, nonce) as z0's slot, a different slot, the derived index.
    let (root, size, nonce) = merged_mining_commitment(&aux.coinbase_tx).map_err(|_| AnchorError::ChildSlot)?;
    let depth = chain_branch.len() as u32;
    if depth != aux.chain_branch.len() as u32
        || u64::from(size) != 1u64 << depth
        || chain_index == aux.chain_index
        || chain_index != expected_chain_index(nonce, aux_chain_id, depth)
        || merkle_root(h.hash, chain_branch, chain_index) != root
    {
        return Err(AnchorError::ChildSlot);
    }
    let node = fresh_and_healthy(ctx, index, chain, &h.prev, h.version)?;
    exact_bits(ctx, chain, &h)?;
    if child_coinbase.len() > MAX_COINBASE_BYTES || coinbase_branch.len() > MAX_COINBASE_BRANCH {
        return Err(AnchorError::Coinbase);
    }
    if merkle_root(sha256d(child_coinbase), coinbase_branch, 0) != child_header[36..68] {
        return Err(AnchorError::CoinbaseMerkle);
    }
    parent_coinbase(ctx, chain, child_coinbase, node.height + 1)
}

/// R5 while the treasury is due, after it only the coinbase height (BIP34).
fn parent_coinbase(ctx: &AnchorCtx<'_>, chain: &AnchorChain, coinbase: &[u8], height: u64) -> Result<(), AnchorError> {
    if ctx.treasury_due {
        return check_treasury(&chain.treasury, chain.bip34, coinbase, height, ctx.miner_ppm);
    }
    coinbase_outputs(coinbase).map_err(|_| AnchorError::Coinbase)?;
    check_bip34(chain.bip34, coinbase, height)
}

fn check_bip34(bip34: bool, coinbase: &[u8], height: u64) -> Result<(), AnchorError> {
    if bip34 {
        let script = coinbase_script_sig(coinbase).map_err(|_| AnchorError::Coinbase)?;
        let mut expect = Vec::new();
        push_script_num(&mut expect, height as i64);
        if !script.starts_with(&expect) {
            return Err(AnchorError::Bip34);
        }
    }
    Ok(())
}

/// R5 on one coinbase at chain height `height`.
/// `miner_ppm` is the parent miners' share at the z0 height; the treasury needs the rest.
pub fn check_treasury(t: &AnchorTreasury, bip34: bool, coinbase: &[u8], height: u64, miner_ppm: u64) -> Result<(), AnchorError> {
    let outputs = coinbase_outputs(coinbase).map_err(|_| AnchorError::Coinbase)?;
    check_bip34(bip34, coinbase, height)?;
    let total: u64 = outputs.iter().map(|(v, _)| v).sum();
    let floor = t.subsidy.map(|s| s.at(height)).unwrap_or(0);
    let base = total.max(floor);
    if base == 0 {
        return Err(AnchorError::EmptyCoinbase);
    }
    let paid_to = |script: &[u8]| outputs.iter().filter(|(_, s)| s == script).map(|(v, _)| *v as u128).sum::<u128>();
    let ppm = match &t.reduced {
        Some(r) if paid_to(&r.marker_script) * PPM as u128 >= total as u128 * r.marker_min_ppm as u128 => r.treasury_ppm.min(t.share_ppm),
        _ => t.share_ppm,
    };
    let required = crate::treasury::treasury_due_amount(base, ppm, miner_ppm);
    let paid = paid_to(&t.script) as u64;
    if paid < required {
        return Err(AnchorError::Underpaid { paid, required });
    }
    Ok(())
}

/// R5 for a Quantus anchor: the block's rewards preimage pays the entry's treasury account
/// (`script` = the 32-byte account id, e.g. decoded from the treasury's SS58 address). Used once
/// Quantus anchors exist; the dev's QPoW rule meanwhile compares the preimage itself.
/// On the miners' heights (`treasury::quantus_miner_slot`) any account is accepted.
pub fn check_quantus_treasury(t: &AnchorTreasury, seal: &z0_qpow::QuantusSeal, miner_ppm: u64) -> Result<(), AnchorError> {
    if crate::treasury::quantus_miner_slot(seal.header.number as u64, miner_ppm) {
        return Ok(());
    }
    match z0_qpow::rewards_account(&seal.header.rewards_preimage) {
        Some(account) if account[..] == t.script[..] => Ok(()),
        _ => Err(AnchorError::Underpaid { paid: 0, required: 1 }),
    }
}
