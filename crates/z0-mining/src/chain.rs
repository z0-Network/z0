//! Header chain and fork choice over the ledger.
//!
//! `submit` validates, in order:
//! 1. known parent, version, family, height;
//! 2. timestamp: strictly after the upper median of up to 11 predecessors and no earlier than
//!    the family's minimum spacing after the nearest ancestor of the same family
//!    (`work::family_min_time`); more than `future_limit` ahead of local UTC (300 s on main
//!    and test, 7200 s on dev) is DEFERRED, not invalid;
//! 3. the target equals the family's ASERT value at the block's reference time
//!    (`work::reference_time`: the parent's time, or the block's own time less the stall
//!    grace when the chain was silent), never the candidate's claim;
//! 4. body root and header commitment;
//! 5. the seal, which must be of the header's family, against that target;
//! 6. the treasury rule: the parent block pays the z0 treasury all of its miner revenue (SOAP, 100%;
//!    see `treasury`).
//!
//! Then the ledger stores the block, and connects it if it extends the tip.
//!
//! Proof families (both at launch): SHA256d AuxPoW (eCash and other
//! Bitcoin-format parents) and Quantus QPoW. Each family has its own target schedule; see `work`.
//!
//! Fork choice: the sum of `work::block_weight` over the chain. A block weighs its work relative
//! to its family's reference work, scaled by the geometric mean of the family references, and
//! a quarter of that while its family holds more than six of the latest twelve blocks. A side branch
//! replaces the tip with a higher score, or with an equal score and the smaller block id, so
//! every node resolves a tie the same way; from the parent split height two QPoW tips of equal
//! score go first by the higher Quantus height of their seals (`headers::tie_rank`). Only
//! through the ledger's full re-validation, and
//! never across finalized history. With one family the score orders like cumulative work.
//!
//! Detached blocks (`set_side_depth`, off by default): a block whose parent's body the ledger
//! does not hold, or whose parent is an active block more than the side depth below the tip,
//! is checked as far as its header goes and recorded with its score, but the ledger does not
//! take its body. Old fork points are cheap to mine on (ASERT eases with time), so a deep
//! branch gets bodies only once its score beats the tip: `missing_bodies` lists what to offer
//! again after `want`. Nothing here is finality; any branch above the ledger's finalized
//! height can still win. At most `MAX_DETACHED` detached headers are kept, the lightest
//! dropped first, and none that forks below what the ledger can still disconnect.
//!
//! Parent anchoring (docs/parent-anchoring.md; OFF unless `set_anchoring`): after step 6, the
//! block's relay section is applied to its branch's relay view (R2, `relay`) and the seal's
//! anchors are checked (R1, R3-R5, `anchor`). A block stamped several block spacings after
//! its parent may relay that many times the per-block header limit (`work::relay_budget`), so
//! the view catches up after a silence. The relay section and anchor declarations are
//! bound into the body root. Without anchoring, blocks and their bytes carry none of this.
//!
//! State commitments (from `Chain::set_state_commitments`): the body root also binds the commitment
//! of the chain state after the parent (`header::committed_body_root`). It is checked after
//! the seal, against the parent's state as the ledger knows it, or connects the parent's
//! branch on trial to learn it. A detached block whose parent's state is unknown is held to
//! it only when its body is taken.
//!
//! Open: header and seal persistence across restarts (the ledger journal stores bodies only),
//! orphan block handling, peer networking.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use z0_ledger::{
    Accepted, BlockBody, BlockId, BodyDigest, ChainParams, Ledger, LedgerError, PaymentProofVerifier, RewardPolicy,
    StakeProofVerifier, StakeTx,
};
use z0_qpow::{QuantusSeal, SealError};

use crate::anchor::{anchor_digest, check_anchors, AnchorCtx, AnchorError, AuxLock, BlockSeal};
use crate::auxpow::{AuxPow, AuxPowError};
use crate::big::U320;
use crate::header::{body_root_anchored, body_root_from_digests, body_root_of_digest, committed_body_root, ChildHeader, TxDigests, HEADER_VERSION};
use crate::headers;
use crate::governance::{ChainSpecCodec, Registry, RegistryRules};
use crate::registry::AnchorParams;
use z0_ledger::governance::{GovernanceParams, GovernanceReject, GovernanceState};
use crate::relay::{read_views, BranchRelay, RelayBatch, RelayNode, RelayStore, RelayWriter};
use crate::parents::ProofFamily;
use crate::treasury::{self, TreasuryError};
use crate::work::{expected_target, family_min_time, family_spacing_at, is_active, median_time, reference_time, relay_budget, work, FamilyState, WorkParams, MEDIAN_WINDOW};

/// A block's proof of work, one variant per proof family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seal {
    /// SHA256d AuxPoW (eCash and other SHA256d parents).
    AuxPow(AuxPow),
    Qpow(QuantusSeal),
    /// Scrypt AuxPoW (Litecoin parent; Dogecoin and others are sibling children).
    ScryptAuxPow(AuxPow),
}

impl Seal {
    pub fn family(&self) -> ProofFamily {
        match self {
            Seal::AuxPow(_) => ProofFamily::Sha256dAuxPow,
            Seal::Qpow(_) => ProofFamily::QuantusQpow,
            Seal::ScryptAuxPow(_) => ProofFamily::ScryptAuxPow,
        }
    }

    /// Wire form: tag byte (0 AuxPoW, 1 QPoW) followed by the family's own encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Seal::AuxPow(a) => [vec![0u8], a.to_bytes()].concat(),
            Seal::Qpow(q) => [vec![1u8], q.to_bytes().to_vec()].concat(),
            Seal::ScryptAuxPow(a) => [vec![2u8], a.to_bytes()].concat(),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first()? {
            (0, rest) => AuxPow::from_bytes(rest).ok().map(Seal::AuxPow),
            (1, rest) => QuantusSeal::from_bytes(rest).map(Seal::Qpow),
            (2, rest) => AuxPow::from_bytes(rest).ok().map(Seal::ScryptAuxPow),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
    UnknownParent,
    BadVersion,
    /// Header family byte is not an active family of this network.
    BadFamily,
    /// Seal belongs to a different family than the header declares.
    SealFamilyMismatch,
    BadHeight,
    TimeNotAfterMedian,
    /// Header time too close to the nearest ancestor of the same family.
    FamilySpacing,
    /// Local quarantine: retry when the local clock catches up. Not a consensus invalidity.
    Deferred,
    WrongTarget,
    BodyRootMismatch,
    HeaderCommitmentMismatch,
    AuxPow(AuxPowError),
    Qpow(SealError),
    /// Parent block does not pay the z0 treasury its share.
    Treasury(TreasuryError),
    /// Parent anchoring: relay section or anchor rule failed.
    Anchor(AnchorError),
    Ledger(LedgerError),
    WorkOverflow,
    /// A registry update in the block was refused (`z0_ledger::governance`).
    Governance(GovernanceReject),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// Extended the tip.
    Extended,
    /// Valid header on a side branch that does not beat the tip (stored).
    SideBranch,
    /// Side branch beat the tip (higher score, or equal score and smaller id); the ledger
    /// reorganized to it.
    Reorganized,
    /// Side branch scored higher but failed full validation; tip unchanged.
    ReorgRejected(LedgerError),
}

#[derive(Clone, Debug)]
struct HeaderNode {
    parent: BlockId,
    height: u64,
    time: u64,
    /// Each family's schedule in the ancestry, this block inclusive.
    families: Vec<FamilyState>,
    /// Cumulative work of each family, this block inclusive.
    family_work: Vec<U320>,
    /// Reference work of each family (`work::next_reference`), this block inclusive.
    references: Vec<U320>,
    /// Family index of this block (0 at the genesis, which belongs to no family).
    family: usize,
    /// Family indexes of the latest blocks, this one last (`headers::Ancestry::recent`).
    recent: Vec<u8>,
    /// Height of each family's latest block in the ancestry (0 before its first).
    last_heights: Vec<u64>,
    /// Sum of `work::block_weight` over the ancestry, this block inclusive.
    score: U320,
    /// `headers::tie_rank` of this block: orders equal scores.
    rank: u32,
    /// Parent-relay view after this block (anchoring only).
    relay: Option<Arc<BranchRelay>>,
    /// Registry updates of this branch, this block inclusive.
    gov: Arc<GovernanceState>,
}

impl HeaderNode {
    fn ancestry(&self) -> headers::Ancestry<'_> {
        headers::Ancestry {
            height: self.height,
            time: self.time,
            families: &self.families,
            family_work: &self.family_work,
            references: &self.references,
            family: self.family,
            recent: &self.recent,
            score: self.score,
        }
    }
}

/// The last reorganization of the active chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reorg {
    /// Height of the common ancestor.
    pub fork_height: u64,
    /// Active blocks that were disconnected.
    pub depth: u64,
}

z0_ledger::snap_struct!(Reorg { fork_height, depth });

const CHECKPOINT_MAGIC: [u8; 8] = *b"z0chain3";
/// Checkpoints written before the tie rank; their headers rank 0.
const CHECKPOINT_MAGIC_V2: [u8; 8] = *b"z0chain2";

/// Most block ids marked wanted at once.
const MAX_WANTED: usize = 1 << 16;

/// Most detached headers kept. A branch longer than the node can reorganize is of no use.
pub const MAX_DETACHED: usize = 1 << 16;

/// One family on the tip, for operators (`Chain::tip_lanes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneState {
    pub blocks: u64,
    pub last_height: u64,
    pub last_time: u64,
    pub next_target: U320,
}

pub struct Chain {
    ledger: Ledger,
    work: WorkParams,
    headers: HashMap<BlockId, HeaderNode>,
    /// Side blocks deeper than this below the tip are detached; `None`: never.
    side_depth: Option<u64>,
    /// Blocks whose bodies are accepted wherever they fork (a branch that beat the tip).
    wanted: HashSet<BlockId>,
    /// Detached headers by block weight, lightest first.
    detached: BTreeSet<(U320, BlockId)>,
    last_reorg: Option<Reorg>,
    /// Blocks that hold a relay view, by height (the genesis block is not listed).
    views: std::collections::BTreeMap<u64, Vec<BlockId>>,
    /// Parent anchoring: the registry and the shared store of validated relayed headers.
    anchoring: Option<(AnchorParams, RelayStore)>,
    /// Genesis registry and update payload rules (`set_governance`); `None`: no updates.
    rules: Option<Arc<RegistryRules>>,
    /// Headers below this height (but the genesis) are dropped: the ledger archived them.
    pruned_below: u64,
    /// The merged-mining lock (`set_aux_lock`); `None`: not scheduled.
    aux_lock: Option<AuxLock>,
}

impl Chain {
    pub fn new(
        ledger_params: ChainParams,
        work_params: WorkParams,
        verifier: Box<dyn PaymentProofVerifier>,
        rewards: Box<dyn RewardPolicy>,
    ) -> Result<Self, &'static str> {
        work_params.validate()?;
        let genesis = Self::genesis_header(&work_params);
        let ledger = Ledger::new(ledger_params, genesis.commitment(), verifier, rewards);
        let n = work_params.families.len();
        let mut headers = HashMap::new();
        headers.insert(
            ledger.genesis_id(),
            HeaderNode {
                parent: [0; 64],
                height: 0,
                time: work_params.genesis_time,
                families: vec![FamilyState::genesis(work_params.genesis_time); n],
                family_work: vec![U320::ZERO; n],
                references: work_params.families.iter().map(|f| work(f.initial_target)).collect(),
                family: 0,
                recent: Vec::new(),
                last_heights: vec![0; n],
                score: U320::ZERO,
                rank: 0,
                relay: None,
                gov: Arc::new(GovernanceState::default()),
            },
        );
        Ok(Self {
            ledger,
            work: work_params,
            headers,
            side_depth: None,
            wanted: HashSet::new(),
            detached: BTreeSet::new(),
            last_reorg: None,
            views: Default::default(),
            anchoring: None,
            rules: None,
            pruned_below: 0,
            aux_lock: None,
        })
    }

    /// Emission v2 genesis (`Ledger::set_genesis_emission`): the profile's supply and the
    /// premine notes in the genesis block. Only before the first block; the genesis header is
    /// kept under the new genesis id. Returns the new genesis id.
    pub fn set_genesis_emission(
        &mut self,
        emission: &'static z0_ledger::z0_core::EmissionParams,
        outputs: Vec<z0_relation::Digest64>,
        openings: Vec<Vec<u8>>,
    ) -> Result<BlockId, LedgerError> {
        if self.headers.len() != 1 {
            return Err(LedgerError::Rewards("the genesis emission is set before the first block".into()));
        }
        let old = self.ledger.genesis_id();
        let id = self.ledger.set_genesis_emission(emission, outputs, openings)?;
        let genesis = self.headers.remove(&old).expect("genesis header");
        self.headers.insert(id, genesis);
        Ok(id)
    }

    /// Another emission profile without a premine (`Ledger::set_emission`), before the first
    /// block. The genesis id does not change.
    pub fn set_emission(&mut self, emission: &'static z0_ledger::z0_core::EmissionParams) -> Result<(), LedgerError> {
        if self.headers.len() != 1 {
            return Err(LedgerError::Rewards("the emission is set before the first block".into()));
        }
        self.ledger.set_emission(emission)
    }

    /// The genesis header commitment (the ledger's genesis `header_commitment`), which seeds
    /// the emission v2 premine notes.
    pub fn genesis_commitment(work: &WorkParams) -> [u8; 64] {
        Self::genesis_header(work).commitment()
    }

    /// Turn on parent anchoring with this registry. Only before the first block (a network's
    /// rules are fixed from genesis; activation heights stage the entries).
    pub fn set_anchoring(&mut self, params: AnchorParams) -> Result<(), &'static str> {
        if self.headers.len() != 1 || self.anchoring.is_some() {
            return Err("anchoring is set once, before the first block");
        }
        params.validate(self.work.aux_chain_id)?;
        let genesis = self.ledger.genesis_id();
        self.headers.get_mut(&genesis).expect("genesis").relay = Some(Arc::new(BranchRelay::genesis(&params)));
        let store = RelayStore::new(&params);
        self.anchoring = Some((params, store));
        Ok(())
    }

    pub fn anchoring(&self) -> Option<&AnchorParams> {
        self.anchoring.as_ref().map(|(p, _)| p)
    }

    /// Schedule the merged-mining lock. After `set_anchoring`, before the first block.
    pub fn set_aux_lock(&mut self, lock: AuxLock) -> Result<(), &'static str> {
        if self.headers.len() != 1 || self.aux_lock.is_some() {
            return Err("the aux lock is set once, before the first block");
        }
        if self.anchoring.is_none() || lock.height == 0 {
            return Err("the aux lock needs anchoring and a height above the genesis");
        }
        self.aux_lock = Some(lock);
        Ok(())
    }

    pub fn aux_lock(&self) -> Option<AuxLock> {
        self.aux_lock
    }

    /// Owner-signed registry updates (docs/governance.md): the genesis key set and, for
    /// add-chain updates, the node's chain spec format. After `set_anchoring` (the genesis
    /// registry is copied) and before the first block.
    pub fn set_governance(&mut self, params: GovernanceParams, codec: Option<Arc<dyn ChainSpecCodec>>) -> Result<(), LedgerError> {
        if self.headers.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        let rules = RegistryRules {
            treasury: self.work.treasury.clone(),
            anchoring: self.anchoring().cloned(),
            aux_chain_id: self.work.aux_chain_id,
            codec,
        };
        self.ledger.set_governance(params, Box::new(rules.clone()))?;
        self.rules = Some(Arc::new(rules));
        Ok(())
    }

    /// Registry updates of the branch ending at `id`.
    pub fn governance(&self, id: &BlockId) -> Option<&GovernanceState> {
        self.headers.get(id).map(|n| n.gov.as_ref())
    }

    /// The registry in force for a block at `height` on the branch ending at `id` (genesis
    /// values without governance).
    pub fn registry_at(&self, id: &BlockId, height: u64) -> Option<Registry<'_>> {
        let node = self.headers.get(id)?;
        Some(match &self.rules {
            Some(rules) => rules.at(&node.gov, height),
            None => Registry {
                treasury: std::borrow::Cow::Borrowed(&self.work.treasury),
                anchoring: self.anchoring().map(std::borrow::Cow::Borrowed),
            },
        })
    }

    /// The registry in force for the next block on the tip.
    pub fn tip_registry(&self) -> Registry<'_> {
        let tip = self.ledger.tip_id();
        self.registry_at(&tip, self.headers[&tip].height + 1).expect("the tip has a header")
    }

    /// Anchor registry for the block after `id`.
    fn anchors_after(&self, id: &BlockId) -> Option<std::borrow::Cow<'_, AnchorParams>> {
        let node = self.headers.get(id)?;
        match &self.rules {
            Some(rules) => rules.at(&node.gov, node.height + 1).anchoring,
            None => self.anchoring().map(std::borrow::Cow::Borrowed),
        }
    }

    /// The parent-relay view after block `id` (anchoring only).
    pub fn relay_view(&self, id: &BlockId) -> Option<&BranchRelay> {
        self.headers.get(id)?.relay.as_deref()
    }

    /// A validated relayed header (or checkpoint) of anchor chain `chain`.
    pub fn relay_node(&self, chain: u8, hash: &[u8; 32]) -> Option<&RelayNode> {
        self.anchoring.as_ref()?.1.get(chain, hash)
    }

    /// Best relayed tip of anchor chain `chain` after block `id`: (hash, node).
    pub fn relay_tip(&self, id: &BlockId, chain: u8) -> Option<([u8; 32], &RelayNode)> {
        let params = self.anchors_after(id)?;
        let store = &self.anchoring.as_ref()?.1;
        let index = params.index(chain)?;
        let tip = self.relay_view(id)?.tip(index, &params.chains[index]);
        Some((tip, store.get(chain, &tip)?))
    }

    /// The exact bits anchor chain `chain` requires for a block with `version` on `prev`
    /// (relayed or checkpoint; `version` selects the DigiByte algo).
    pub fn relay_required_bits(&self, chain: u8, prev: &[u8; 32], version: u32) -> Option<u32> {
        let params = self.anchors_after(&self.ledger.tip_id())?;
        let store = &self.anchoring.as_ref()?.1;
        store.required_bits(params.chain(chain)?, prev, version, None).ok()
    }

    /// Admit a relay header of `chain` from a node's feed: parse it and check the chain-intrinsic
    /// rules (parent known, exact bits, work, median time). Returns its link hash.
    pub fn prevalidate_relay(&mut self, chain: u8, raw: &[u8]) -> Result<[u8; 32], AnchorError> {
        let entry = self
            .anchors_after(&self.ledger.tip_id())
            .ok_or(AnchorError::NotEnabled)?
            .chain(chain)
            .ok_or(AnchorError::UnknownChain(chain))?
            .clone();
        let store = &mut self.anchoring.as_mut().ok_or(AnchorError::NotEnabled)?.1;
        store.add_checkpoint(&entry);
        Ok(store.prevalidate(&entry, raw)?.hash)
    }

    /// As `prevalidate_relay`, for a header as its chain's node serialises it. Returns the
    /// relay encoding, which is what a block must carry.
    pub fn admit_relay(&mut self, chain: u8, raw: &[u8]) -> Result<Vec<u8>, AnchorError> {
        let format = self
            .anchors_after(&self.ledger.tip_id())
            .ok_or(AnchorError::NotEnabled)?
            .chain(chain)
            .ok_or(AnchorError::UnknownChain(chain))?
            .format;
        let relay = crate::relay::canonical_header(format, raw)?;
        self.prevalidate_relay(chain, &relay)?;
        Ok(relay)
    }

    /// Order `candidates` (raw relay headers of `chain`) into a batch extending the relay view
    /// of block `id` in a block with header time `time`: only headers not yet relayed there
    /// whose parent is relayed or earlier in the batch, whose time the block may carry and
    /// which the relay window admits, at most the chain's per-block cap times the relay budget
    /// of that time. Validity is not checked (submission does).
    pub fn plan_relay(&self, id: &BlockId, chain: u8, candidates: &[Vec<u8>], time: u64) -> Vec<Vec<u8>> {
        let Some(params) = self.anchors_after(id) else { return vec![] };
        let (Some(entry), Some(view)) = (params.chain(chain), self.relay_view(id)) else { return vec![] };
        let cap = entry.max_headers_per_block as usize * self.relay_budget(id, time).unwrap_or(1) as usize;
        let parsed: Vec<(usize, crate::relay::ParsedHeader)> = candidates
            .iter()
            .enumerate()
            .filter_map(|(i, raw)| crate::relay::parse_header(entry.format, raw).ok().map(|h| (i, h)))
            .filter(|(_, h)| !view.contains(entry, &h.hash))
            // A Quantus header's time is known from its proof, recorded at admission.
            .filter(|(_, h)| self.relay_node(chain, &h.hash).map_or(h.time, |n| n.time) <= time.saturating_add(crate::work::FUTURE_LIMIT))
            .collect();
        // The window as submission will see it, header by header.
        let mut top = view.top(entry);
        let tip = params.index(chain).map(|i| view.tip(i, entry));
        let mut best = tip.and_then(|t| self.relay_node(chain, &t)).map(|n| (n.height, n.work));
        let mut known: HashMap<[u8; 32], u64> = HashMap::new();
        let mut out = Vec::new();
        let mut progress = true;
        while progress && out.len() < cap {
            progress = false;
            for (i, h) in &parsed {
                if out.len() >= cap {
                    break;
                }
                if known.contains_key(&h.hash) {
                    continue;
                }
                let Some(parent) = known.get(&h.prev).copied().or_else(|| view.height_of(entry, &h.prev)) else { continue };
                let height = parent + 1;
                if best.is_some_and(|b| crate::relay::check_window(top, b.0, height).is_err()) {
                    continue;
                }
                known.insert(h.hash, height);
                top = top.max(height);
                if let (Some(node), Some(b)) = (self.relay_node(chain, &h.hash), best.as_mut()) {
                    if node.work > b.1 {
                        *b = (height, node.work);
                    }
                }
                out.push(candidates[*i].clone());
                progress = true;
            }
        }
        out
    }

    /// Whether a block on `id` may still relay `raw`, an admitted header of `chain`: not relayed
    /// there and not below the relay window. One too far ahead may become relayable later.
    pub fn relay_pending(&self, id: &BlockId, chain: u8, raw: &[u8]) -> bool {
        let Some(params) = self.anchors_after(id) else { return false };
        let (Some(entry), Some(view)) = (params.chain(chain), self.relay_view(id)) else { return false };
        let Ok(h) = crate::relay::parse_header(entry.format, raw) else { return false };
        !view.contains(entry, &h.hash) && self.relay_node(chain, &h.hash).is_some_and(|n| n.height + crate::relay::RELAY_WINDOW > view.top(entry))
    }

    /// The genesis header: no work, empty body, genesis time, family 0's initial target recorded.
    pub fn genesis_header(work: &WorkParams) -> ChildHeader {
        let empty = BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
        ChildHeader {
            version: HEADER_VERSION,
            family: 0,
            parent: [0; 64],
            height: 0,
            body_root: crate::header::body_root(&empty),
            time: work.genesis_time,
            target: work.families[0].initial_target.to_le_bytes().unwrap(),
        }
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// See `Ledger::record_epochs`.
    pub fn record_epochs(&mut self, on: bool) {
        self.ledger.record_epochs(on);
    }

    /// See `Ledger::forget_epoch_blocks_below`.
    pub fn forget_epoch_blocks_below(&mut self, height: u64) {
        self.ledger.forget_epoch_blocks_below(height);
    }

    /// See `Ledger::set_body_source`.
    pub fn set_body_source(&mut self, source: Box<dyn z0_ledger::BodySource>, keep: u64) {
        self.ledger.set_body_source(source, keep);
    }

    /// Keep the ledger's data below the reorg horizon in `dir` (`Ledger::set_archive`).
    pub fn set_archive(&mut self, dir: &std::path::Path) -> Result<(), LedgerError> {
        self.ledger.set_archive(dir)
    }

    /// Verify stake transactions with `verifier` (default: refused). Only before any block.
    pub fn set_stake_verifier(&mut self, verifier: Box<dyn StakeProofVerifier>) -> Result<(), LedgerError> {
        self.ledger.set_stake_verifier(verifier)
    }

    /// Staking-checkpoint finality (S2a), before the first block (see `Ledger::set_finality`).
    pub fn set_finality(&mut self, params: z0_ledger::finality::FinalityParams) -> Result<(), LedgerError> {
        self.ledger.set_finality(params)
    }

    /// The chain's note version, before the first block and the genesis emission (see
    /// `Ledger::set_note_version`).
    pub fn set_note_version(&mut self, version: u16) -> Result<(), LedgerError> {
        self.ledger.set_note_version(version)
    }

    /// Consensus size limits, before the first block (see `Ledger::set_block_limits`).
    pub fn set_block_limits(&mut self, limits: z0_ledger::BlockLimits) -> Result<(), LedgerError> {
        self.ledger.set_block_limits(limits)
    }

    /// Operator tool: forget the invalid mark of block `id` (see `Ledger::reconsider_block`).
    pub fn reconsider_block(&mut self, id: &BlockId) -> bool {
        self.ledger.reconsider_block(id)
    }

    /// Operator tool: forget every invalid mark (see `Ledger::reconsider_all`).
    pub fn reconsider_all(&mut self) -> usize {
        self.ledger.reconsider_all()
    }

    /// Depth rule for anchor finality, before the first block (see `Ledger::set_finality_depth`).
    pub fn set_finality_depth(&mut self, depth: Option<u64>) -> Result<(), LedgerError> {
        self.ledger.set_finality_depth(depth)
    }

    /// From `height` on every header commits to the chain state after its parent; before the
    /// first block.
    pub fn set_state_commitments(&mut self, height: u64) -> Result<(), LedgerError> {
        self.ledger.set_state_commitments(height)
    }

    /// Address registry rules, before the first block (see `Ledger::set_registry`).
    pub fn set_registry(&mut self, params: z0_ledger::RegistryParams) -> Result<(), LedgerError> {
        self.ledger.set_registry(params)
    }

    /// Free registration rules, before the first block (see `Ledger::set_free_registration`).
    pub fn set_free_registration(&mut self, params: z0_ledger::freereg::FreeRegParams) -> Result<(), LedgerError> {
        self.ledger.set_free_registration(params)
    }

    /// Fee floor of payments, before the first block (see `Ledger::set_fee_floor`).
    pub fn set_fee_floor(&mut self, floor: z0_ledger::FeeFloor) -> Result<(), LedgerError> {
        self.ledger.set_fee_floor(floor)
    }

    /// Reward accounts, before the first block (see `Ledger::set_reward_accounts`).
    pub fn set_reward_accounts(&mut self, params: z0_ledger::accounts::RewardAccountParams) -> Result<(), LedgerError> {
        self.ledger.set_reward_accounts(params)
    }

    /// Payment proof suites (AG-1), before the first block (see `Ledger::set_payment_suites`).
    pub fn set_payment_suites(&mut self, suites: Vec<z0_ledger::PaymentSuite>) -> Result<(), LedgerError> {
        self.ledger.set_payment_suites(suites)
    }

    /// Aggregated payments, before the first block (see `Ledger::set_aggregation`).
    pub fn set_aggregation(&mut self, rules: Option<z0_ledger::aggregate::AggregationRules>) -> Result<(), LedgerError> {
        self.ledger.set_aggregation(rules)
    }

    /// Stake proof suites >= 2 (AG-1), before the first block (see `Ledger::set_stake_suites`).
    pub fn set_stake_suites(&mut self, suites: Vec<z0_ledger::StakeSuite>) -> Result<(), LedgerError> {
        self.ledger.set_stake_suites(suites)
    }

    pub fn work_params(&self) -> &WorkParams {
        &self.work
    }

    fn total(work: &[U320]) -> U320 {
        work.iter().fold(U320::ZERO, |a, w| a.checked_add(*w).expect("checked on insert"))
    }

    /// Total raw work of the tip (all families summed); informational, not the fork-choice score.
    pub fn tip_work(&self) -> U320 {
        Self::total(&self.headers[&self.ledger.tip_id()].family_work)
    }

    /// Fork-choice score of block `id`: the sum of the block weights of its ancestry.
    pub fn score(&self, id: &BlockId) -> Option<U320> {
        self.headers.get(id).map(|n| n.score)
    }

    /// Fork-choice order: the higher score, then the tie rank, then the smaller block id.
    fn beats(&self, id: &BlockId, other: &BlockId) -> bool {
        let (a, b) = (&self.headers[id], &self.headers[other]);
        headers::beats(&a.score, a.rank, id, &b.score, b.rank, other)
    }

    /// Per-family block counts of the tip.
    pub fn tip_family_blocks(&self) -> Vec<u64> {
        self.headers[&self.ledger.tip_id()].families.iter().map(|f| f.blocks).collect()
    }

    /// Families active at the tip (`work::is_active`), 0..=3.
    pub fn tip_active_families(&self) -> u64 {
        let tip = &self.headers[&self.ledger.tip_id()];
        tip.families.iter().filter(|f| is_active(&self.work, f, tip.time)).count() as u64
    }

    /// Spacing in force for the next block of each family on the tip, in seconds.
    pub fn tip_family_spacing(&self) -> Vec<u64> {
        let tip = &self.headers[&self.ledger.tip_id()];
        (0..tip.families.len()).map(|f| family_spacing_at(&self.work, &tip.families, tip.time, f)).collect()
    }

    pub fn cumulative_work(&self, id: &BlockId) -> Option<U320> {
        self.headers.get(id).map(|n| Self::total(&n.family_work))
    }

    /// Index of `family` in this network's active families.
    pub fn family_index(&self, family: ProofFamily) -> Option<usize> {
        self.work.families.iter().position(|f| f.family == family)
    }

    /// Mark the active block at `height` final (`Ledger::finalize`). The node calls it with the
    /// height of a final checkpoint only. The relay views of blocks below the final one are
    /// released: no block can attach there. The relay store is cut below what a view on top of
    /// the final block can read.
    pub fn finalize(&mut self, height: u64) -> Result<(), LedgerError> {
        let before = self.ledger.finalized_height();
        self.ledger.finalize(height)?;
        if height > before {
            let kept = self.views.split_off(&height);
            let released = std::mem::replace(&mut self.views, kept);
            let genesis = (before == 0).then(|| self.ledger.genesis_id());
            for id in released.into_values().flatten().chain(genesis) {
                if let Some(node) = self.headers.get_mut(&id) {
                    node.relay = None;
                }
            }
            self.prune_relay_store(height);
        }
        self.drop_stale_detached();
        Ok(())
    }


    /// Bound what the ledger keeps for reorganizations: undo data above `undo_below`, bodies of
    /// side blocks above `side_below`. Neither finalizes anything.
    pub fn prune(&mut self, undo_below: u64, side_below: u64) {
        self.ledger.prune_reorg_data(undo_below);
        self.ledger.prune_side_blocks(side_below);
        self.drop_stale_detached();
        self.prune_headers();
    }

    /// Drop the headers below the ledger's archive (they can never be a parent again), in steps.
    fn prune_headers(&mut self) {
        const STEP: u64 = 256;
        let cut = self.ledger.archive_base();
        if cut < self.pruned_below + STEP {
            return;
        }
        if self.ledger.finalized_height() < cut {
            self.prune_relay_store(cut);
        }
        let genesis = self.ledger.genesis_id();
        self.headers.retain(|id, n| n.height >= cut || *id == genesis);
        self.views = self.views.split_off(&cut);
        self.headers.shrink_to(self.headers.len() * 5 / 4);
        self.pruned_below = cut;
    }

    /// The chain's state for a node checkpoint (`Ledger::snapshot`); `None` without a working
    /// ledger archive. Relay views and governance states shared by headers are written once.
    pub fn snapshot(&self) -> Option<Vec<u8>> {
        use z0_ledger::snap::Snap;
        let ledger = self.ledger.snapshot()?;
        let mut relay = RelayWriter::default();
        let mut govs: Vec<&GovernanceState> = Vec::new();
        let mut gov_index: HashMap<*const GovernanceState, u64> = HashMap::new();
        let mut headers = Vec::new();
        self.headers.len().put(&mut headers);
        for (id, n) in &self.headers {
            id.put(&mut headers);
            n.parent.put(&mut headers);
            n.height.put(&mut headers);
            n.time.put(&mut headers);
            n.families.put(&mut headers);
            n.family_work.put(&mut headers);
            n.references.put(&mut headers);
            n.family.put(&mut headers);
            n.recent.put(&mut headers);
            n.last_heights.put(&mut headers);
            n.score.put(&mut headers);
            n.rank.put(&mut headers);
            n.relay.as_ref().map(|v| relay.view(v)).put(&mut headers);
            let g = *gov_index.entry(Arc::as_ptr(&n.gov)).or_insert_with(|| {
                govs.push(&n.gov);
                govs.len() as u64 - 1
            });
            g.put(&mut headers);
        }
        let mut out = CHECKPOINT_MAGIC.to_vec();
        ledger.put(&mut out);
        relay.finish().put(&mut out);
        govs.len().put(&mut out);
        for g in govs {
            g.put(&mut out);
        }
        out.extend_from_slice(&headers);
        self.side_depth.put(&mut out);
        self.wanted.put(&mut out);
        self.detached.put(&mut out);
        self.last_reorg.put(&mut out);
        self.views.put(&mut out);
        match &self.anchoring {
            Some((_, store)) => {
                1u8.put(&mut out);
                store.put(&mut out);
            }
            None => 0u8.put(&mut out),
        }
        self.pruned_below.put(&mut out);
        Some(out)
    }

    /// Put back a [`Chain::snapshot`] on a chain configured like the one that wrote it and
    /// holding only its genesis (`Ledger::restore`). On an error the chain is unusable.
    pub fn restore(&mut self, bytes: &[u8], dir: &std::path::Path) -> Result<(), String> {
        use z0_ledger::snap::{Reader, Snap};
        if self.headers.len() != 1 {
            return Err("checkpoint: the chain is not fresh".into());
        }
        let r = &mut Reader::new(bytes);
        let ranked = match r.bytes(8) {
            Some(m) if m == CHECKPOINT_MAGIC => true,
            Some(m) if m == CHECKPOINT_MAGIC_V2 => false,
            _ => return Err("checkpoint: not a chain snapshot".into()),
        };
        let bad = |what: &str| format!("checkpoint: {what}");
        let ledger: Vec<u8> = Snap::take(r).ok_or_else(|| bad("truncated"))?;
        let views = read_views(&Vec::<u8>::take(r).ok_or_else(|| bad("relay views"))?).ok_or_else(|| bad("relay views"))?;
        let govs: Vec<Arc<GovernanceState>> = Vec::<GovernanceState>::take(r).ok_or_else(|| bad("governance states"))?.into_iter().map(Arc::new).collect();
        let n = usize::take(r).filter(|n| *n <= r.left()).ok_or_else(|| bad("headers"))?;
        let mut headers = HashMap::with_capacity(n);
        for _ in 0..n {
            let header = (|| {
                let id = BlockId::take(r)?;
                let node = HeaderNode {
                    parent: Snap::take(r)?,
                    height: Snap::take(r)?,
                    time: Snap::take(r)?,
                    families: Snap::take(r)?,
                    family_work: Snap::take(r)?,
                    references: Snap::take(r)?,
                    family: Snap::take(r)?,
                    recent: Snap::take(r)?,
                    last_heights: Snap::take(r)?,
                    score: Snap::take(r)?,
                    rank: if ranked { Snap::take(r)? } else { 0 },
                    relay: match <Option<u64> as Snap>::take(r)? {
                        Some(i) => Some(views.get(usize::try_from(i).ok()?)?.clone()),
                        None => None,
                    },
                    gov: govs.get(usize::try_from(u64::take(r)?).ok()?)?.clone(),
                };
                Some((id, node))
            })()
            .ok_or_else(|| bad("headers"))?;
            headers.insert(header.0, header.1);
        }
        let side_depth = Snap::take(r).ok_or_else(|| bad("side depth"))?;
        let wanted = Snap::take(r).ok_or_else(|| bad("wanted blocks"))?;
        let detached = Snap::take(r).ok_or_else(|| bad("detached headers"))?;
        let last_reorg = Snap::take(r).ok_or_else(|| bad("last reorganization"))?;
        let views = Snap::take(r).ok_or_else(|| bad("views"))?;
        let store: Option<RelayStore> = match u8::take(r) {
            Some(0) if self.anchoring.is_none() => None,
            Some(1) if self.anchoring.is_some() => Some(Snap::take(r).ok_or_else(|| bad("relay store"))?),
            _ => return Err(bad("anchoring differs")),
        };
        let pruned_below = Snap::take(r).ok_or_else(|| bad("pruned height"))?;
        if !r.is_done() {
            return Err(bad("trailing bytes"));
        }
        // An older snapshot has no tie ranks: usable only for headers below the tie rank height.
        let from = self.work.tie_rank_height;
        if !ranked && from > 0 && headers.values().any(|n| n.height >= from) {
            return Err(bad("written without tie ranks past the tie rank height"));
        }
        let fits = |l: &Ledger| headers.get(&l.tip_id()).is_some_and(|n| n.height == l.tip_height()) && headers.contains_key(&l.genesis_id());
        self.ledger.restore(&ledger, dir, fits).map_err(|e| e.to_string())?;
        self.headers = headers;
        self.side_depth = side_depth;
        self.wanted = wanted;
        self.detached = detached;
        self.last_reorg = last_reorg;
        self.views = views;
        if let (Some((_, s)), Some(store)) = (&mut self.anchoring, store) {
            *s = store;
        }
        self.pruned_below = pruned_below;
        Ok(())
    }

    /// The header of `parent`; a parent the ledger archived is below the reorg horizon.
    fn parent_node(&self, parent: &BlockId) -> Result<&HeaderNode, ChainError> {
        match self.headers.get(parent) {
            Some(n) => Ok(n),
            None if self.ledger.archived_height_of(parent).is_some() => Err(ChainError::Ledger(LedgerError::BelowReorgHorizon)),
            None => Err(ChainError::UnknownParent),
        }
    }

    /// Headers held, for operators.
    pub fn headers_held(&self) -> usize {
        self.headers.len()
    }

    /// Detached headers at or below the height the ledger can disconnect to cannot win.
    fn drop_stale_detached(&mut self) {
        let base = self.ledger.reorg_base();
        let headers = &mut self.headers;
        self.detached.retain(|(_, id)| match headers.get(id) {
            Some(n) if n.height <= base => {
                headers.remove(id);
                false
            }
            Some(_) => true,
            None => false,
        });
    }

    /// Number of detached headers held.
    pub fn detached_len(&self) -> usize {
        self.detached.len()
    }

    /// Run the fork choice again for a side block whose branch is now held in full.
    pub fn reconsider(&mut self, id: &BlockId) -> Submitted {
        let old_tip = self.ledger.tip_id();
        if *id == old_tip || !self.headers.contains_key(id) || !self.ledger.has_block(id) {
            return Submitted::SideBranch;
        }
        let outcome = self.choose(*id, &old_tip);
        if outcome == Submitted::Reorganized {
            self.note_reorg(&old_tip);
        }
        outcome
    }

    fn choose(&mut self, id: BlockId, old_tip: &BlockId) -> Submitted {
        let higher = self.beats(&id, old_tip);
        if self.ledger.finality_params().is_some() {
            return self.finality_fork_choice(id, higher);
        }
        if !higher {
            return Submitted::SideBranch;
        }
        match self.ledger.reorganize_to(id) {
            Ok(()) => Submitted::Reorganized,
            Err(e) => Submitted::ReorgRejected(e),
        }
    }

    /// Detach side blocks that fork more than `depth` below the tip (see the module docs).
    pub fn set_side_depth(&mut self, depth: Option<u64>) {
        self.side_depth = depth;
    }

    /// Whether the header of `id` passed the header checks (its body may not be held).
    pub fn has_header(&self, id: &BlockId) -> bool {
        self.headers.contains_key(id)
    }

    /// Whether block `id` is known by header only.
    pub fn is_detached(&self, id: &BlockId) -> bool {
        self.headers.contains_key(id) && !self.ledger.has_block(id)
    }

    /// Whether `id` would replace the tip by score (higher, or equal and the smaller id).
    pub fn beats_tip(&self, id: &BlockId) -> bool {
        let tip = self.ledger.tip_id();
        *id != tip && self.headers.contains_key(id) && self.beats(id, &tip)
    }

    /// Parent and height of a known header.
    pub fn header_link(&self, id: &BlockId) -> Option<(BlockId, u64)> {
        self.headers.get(id).map(|n| (n.parent, n.height))
    }

    /// The blocks of the branch ending at `id` whose bodies the ledger does not hold, oldest
    /// first. Empty when the whole branch is held.
    pub fn missing_bodies(&self, id: &BlockId) -> Vec<BlockId> {
        let mut out = Vec::new();
        let mut cursor = *id;
        while let Some(n) = self.headers.get(&cursor) {
            if self.ledger.block_at(n.height) == Some(cursor) {
                break;
            }
            if !self.ledger.has_block(&cursor) {
                out.push(cursor);
            }
            cursor = n.parent;
        }
        out.reverse();
        out
    }

    /// Height at which the branch ending at `id` leaves the active chain.
    pub fn fork_height(&self, id: &BlockId) -> Option<u64> {
        let mut cursor = *id;
        loop {
            let n = self.headers.get(&cursor)?;
            if self.ledger.block_at(n.height) == Some(cursor) {
                return Some(n.height);
            }
            cursor = n.parent;
        }
    }

    /// Accept the bodies of these blocks wherever they fork (their branch beat the tip).
    pub fn want(&mut self, ids: &[BlockId]) {
        if self.wanted.len() + ids.len() > MAX_WANTED {
            self.wanted.clear();
        }
        self.wanted.extend(ids.iter().copied());
    }

    pub fn is_wanted(&self, id: &BlockId) -> bool {
        self.wanted.contains(id)
    }

    /// The last reorganization, if any since the chain was built.
    pub fn last_reorg(&self) -> Option<Reorg> {
        self.last_reorg
    }

    fn detach(&self, parent: &BlockId, parent_height: u64, id: &BlockId) -> bool {
        let Some(depth) = self.side_depth else { return false };
        if !self.ledger.has_block(parent) {
            return true;
        }
        if self.wanted.contains(id) || self.ledger.block_at(parent_height) != Some(*parent) {
            return false;
        }
        self.ledger.tip_height() - parent_height > depth
    }

    fn note_reorg(&mut self, old_tip: &BlockId) {
        let old_height = self.headers[old_tip].height;
        if let Some(fork_height) = self.fork_height(old_tip) {
            self.last_reorg = Some(Reorg { fork_height, depth: old_height - fork_height });
        }
    }

    fn prune_relay_store(&mut self, final_height: u64) {
        let Some(id) = self.ledger.block_at(final_height) else { return };
        let (Some(params), Some(view)) = (self.anchors_after(&id), self.relay_view(&id)) else { return };
        let tops: Vec<(u8, [u8; 32], u64)> = params.chains.iter().map(|c| (c.id, c.checkpoint.hash, view.top(c))).collect();
        if let Some((_, store)) = &mut self.anchoring {
            for (chain, checkpoint, top) in tops {
                store.prune(chain, &checkpoint, top);
            }
        }
    }

    /// Parent headers held by the relay store.
    pub fn relay_headers_stored(&self) -> usize {
        self.anchoring.as_ref().map_or(0, |(_, store)| store.count())
    }

    /// Relayed header hashes held by all relay views together (shared layers counted once).
    pub fn relay_entries_retained(&self) -> usize {
        let mut seen = std::collections::HashSet::new();
        self.headers.values().filter_map(|n| n.relay.as_deref()).map(|v| v.count_entries(&mut seen)).sum()
    }

    /// Header time of the tip.
    pub fn tip_time(&self) -> u64 {
        self.headers[&self.ledger.tip_id()].time
    }

    /// Each family on the tip: its block count, the height and header time of its latest block
    /// and the target of its next one.
    pub fn tip_lanes(&self) -> Vec<LaneState> {
        let tip = &self.headers[&self.ledger.tip_id()];
        (0..tip.families.len())
            .map(|f| LaneState {
                blocks: tip.families[f].blocks,
                last_height: tip.last_heights[f],
                last_time: tip.families[f].time,
                next_target: expected_target(&self.work, f, &tip.families, tip.time),
            })
            .collect()
    }

    /// Up to 11 predecessor times of a candidate whose parent is `parent`.
    fn predecessor_times(&self, parent: &BlockId) -> Vec<u64> {
        let mut times = Vec::with_capacity(MEDIAN_WINDOW);
        let mut cursor = Some(*parent);
        while let Some(id) = cursor {
            if times.len() == MEDIAN_WINDOW {
                break;
            }
            let Some(node) = self.headers.get(&id) else { break };
            times.push(node.time);
            cursor = (node.height > 0).then_some(node.parent);
        }
        times
    }

    /// Earliest valid header time of a block of family index `family` extending `parent`:
    /// after the median of the predecessors and the family's minimum spacing. A template
    /// takes the later of this and the local clock.
    pub fn min_time(&self, parent: &BlockId, family: usize) -> Result<u64, ChainError> {
        let node = self.headers.get(parent).ok_or(ChainError::UnknownParent)?;
        if family >= self.work.families.len() {
            return Err(ChainError::BadFamily);
        }
        let after_median = median_time(&self.predecessor_times(parent)) + 1;
        let spaced = family_min_time(&self.work, &node.families, node.time, family, node.height + 1);
        Ok(after_median.max(spaced.unwrap_or(0)))
    }

    /// Relayed headers a block stamped `time` on `parent` may carry for each header of a
    /// chain's per-block limit (`work::relay_budget`).
    pub fn relay_budget(&self, parent: &BlockId, time: u64) -> Option<u32> {
        self.headers.get(parent).map(|n| relay_budget(&self.work, n.time, time))
    }

    /// Header for a candidate block of family index `family` extending `parent`, at `time`.
    pub fn template(&self, parent: &BlockId, family: usize, body: &BlockBody, time: u64) -> Result<ChildHeader, ChainError> {
        self.template_full(parent, family, body, &[], time)
    }

    /// As `template`, with a stake section bound into the body root.
    pub fn template_full(&self, parent: &BlockId, family: usize, body: &BlockBody, stake: &[StakeTx], time: u64) -> Result<ChildHeader, ChainError> {
        self.template_anchored(parent, family, body, stake, &[], &[], time)
    }

    /// As `template_full`, binding a parent-anchoring section: the relay batches and the anchor
    /// declarations `(kind, chain)` (kind 0 parent, 1 co-child) the seal will carry.
    #[allow(clippy::too_many_arguments)]
    pub fn template_anchored(
        &self,
        parent: &BlockId,
        family: usize,
        body: &BlockBody,
        stake: &[StakeTx],
        relay: &[RelayBatch],
        declared: &[(u8, u8)],
        time: u64,
    ) -> Result<ChildHeader, ChainError> {
        self.template_from_digests(parent, family, body, stake, &[], &[], relay, declared, time)
    }

    /// As [`Chain::template_anchored`] with the statement and proof digests of the payments and
    /// stake transactions supplied (one pair each, in order), so that no proof is hashed; with
    /// the digests of a different count the transactions are hashed here.
    #[allow(clippy::too_many_arguments)]
    pub fn template_from_digests(
        &self,
        parent: &BlockId,
        family: usize,
        body: &BlockBody,
        stake: &[StakeTx],
        payment_digests: &[TxDigests],
        stake_digests: &[TxDigests],
        relay: &[RelayBatch],
        declared: &[(u8, u8)],
        time: u64,
    ) -> Result<ChildHeader, ChainError> {
        let digest = anchor_digest(relay, declared);
        if digest.is_some() && self.anchoring.is_none() {
            return Err(ChainError::Anchor(AnchorError::NotEnabled));
        }
        let node = self.headers.get(parent).ok_or(ChainError::UnknownParent)?;
        if family >= self.work.families.len() {
            return Err(ChainError::BadFamily);
        }
        let target = expected_target(&self.work, family, &node.families, reference_time(&self.work, node.time, time));
        let base = body_root_from_digests(body, stake, payment_digests, stake_digests, digest.as_ref()).unwrap_or_else(|| body_root_anchored(body, stake, digest.as_ref()));
        let body_root = self.fold_state(parent, node.height + 1, &base).ok_or(ChainError::Ledger(LedgerError::UnknownBlock))?;
        Ok(ChildHeader {
            version: HEADER_VERSION,
            family: family as u8,
            parent: *parent,
            height: node.height + 1,
            body_root,
            time,
            target: target.to_le_bytes().unwrap(),
        })
    }

    fn commits_state(&self, height: u64) -> bool {
        self.ledger.state_commitments_from().is_some_and(|f| height >= f)
    }

    fn fold_state(&self, parent: &BlockId, height: u64, base: &[u8; 64]) -> Option<[u8; 64]> {
        if !self.commits_state(height) {
            return Some(*base);
        }
        self.ledger.state_commitment_after(parent).map(|c| committed_body_root(base, &c))
    }

    /// The body root `header` must carry for a body whose own root (`body_root_of_digest`) is
    /// `base`: `base` below the state commitment height, else bound with the commitment of the
    /// parent's state. `None` when that state is not known without connecting blocks.
    pub fn expected_body_root(&self, header: &ChildHeader, base: &[u8; 64]) -> Option<[u8; 64]> {
        self.fold_state(&header.parent, header.height, base)
    }

    /// As `expected_body_root` for a block being submitted: a parent whose state is unknown is
    /// connected on trial. `None` for a detached block whose parent's state is not known here.
    fn committed_root(&mut self, header: &ChildHeader, base: &[u8; 64], detached: bool) -> Result<Option<[u8; 64]>, ChainError> {
        if let Some(root) = self.expected_body_root(header, base) {
            return Ok(Some(root));
        }
        if detached {
            return Ok(None);
        }
        if !self.ledger.has_block(&header.parent) {
            return Err(ChainError::Ledger(LedgerError::UnknownParent));
        }
        let state = self.ledger.state_commitment_by_trial(&header.parent).map_err(ChainError::Ledger)?;
        Ok(Some(committed_body_root(base, &state)))
    }

    pub fn submit(
        &mut self,
        header: &ChildHeader,
        seal: &Seal,
        body: BlockBody,
        local_utc: u64,
    ) -> Result<(BlockId, Submitted), ChainError> {
        self.submit_full(header, seal, body, vec![], local_utc)
    }

    /// As `submit`, for a block with a stake section.
    /// Fork choice with staking-checkpoint finality (finality design section 2.4): never below the
    /// final height (the ledger refuses it), then the highest justified checkpoint, then the
    /// most work. Justification is only known after connecting a branch, so a side branch that
    /// has more work or carries votes is connected on trial and kept only if
    /// `(justified slot, score)` beats that of the old tip (equal on both: the smaller id);
    /// otherwise the old tip is restored.
    fn finality_fork_choice(&mut self, id: BlockId, higher: bool) -> Submitted {
        if !higher && !self.ledger.branch_carries_votes(&id) {
            return Submitted::SideBranch;
        }
        let old_tip = self.ledger.tip_id();
        let old = self.ledger.justified_slot().unwrap_or(0);
        if let Err(e) = self.ledger.reorganize_to(id) {
            return if higher { Submitted::ReorgRejected(e) } else { Submitted::SideBranch };
        }
        let new = self.ledger.justified_slot().unwrap_or(0);
        let better = match new.cmp(&old) {
            Ordering::Equal => higher,
            o => o == Ordering::Greater,
        };
        if better {
            return Submitted::Reorganized;
        }
        // The old tip was valid a moment ago, so switching back fails only on a bug. A peer can
        // trigger this path, so it never aborts the node: `reorganize_to` leaves a fully
        // validated active branch on failure (the new one, or a prefix of it), and the ledger
        // does not mark the old blocks invalid for a refusal that is not their fault.
        match self.ledger.reorganize_to(old_tip) {
            Ok(()) => Submitted::SideBranch,
            Err(_) if self.ledger.tip_id() == id => Submitted::Reorganized,
            Err(e) => Submitted::ReorgRejected(e),
        }
    }

    pub fn submit_full(
        &mut self,
        header: &ChildHeader,
        seal: &Seal,
        body: BlockBody,
        stake: Vec<StakeTx>,
        local_utc: u64,
    ) -> Result<(BlockId, Submitted), ChainError> {
        self.submit_block(header, &BlockSeal { seal: seal.clone(), anchors: None }, body, stake, local_utc)
    }

    /// The checks of `submit_block` that need only the header and the seal, without the body:
    /// parent known, header rules, expected target and proof of work. A block that passes
    /// carries real work at the difficulty its parent demands; whether its body, anchors and
    /// treasury output are valid is only known after `submit_block`.
    pub fn check_work(&self, header: &ChildHeader, block_seal: &BlockSeal, local_utc: u64) -> Result<(), ChainError> {
        if block_seal.anchors.is_some() && self.anchoring.is_none() {
            return Err(ChainError::Anchor(AnchorError::NotEnabled));
        }
        let parent = self.parent_node(&header.parent)?;
        let (_, target) = headers::check_header(&self.work, &parent.ancestry(), &self.predecessor_times(&header.parent), header, block_seal.seal.family(), local_utc)?;
        headers::check_seal(&self.work, header, &block_seal.seal, &target)
    }

    /// `check_work` plus the seal rules of `submit_block` (anchors and treasury output): what a
    /// node checks before it passes an announced block on. Relayed headers of the section that
    /// pass are kept, as `submit_block` keeps them.
    pub fn check_seal(&mut self, header: &ChildHeader, block_seal: &BlockSeal, local_utc: u64) -> Result<(), ChainError> {
        self.check_work(header, block_seal, local_utc)?;
        let parent = self.parent_node(&header.parent)?.clone();
        self.seal_rules(&parent, header, block_seal).map(|_| ())
    }
    /// The seal rules that need the parent's branch but not the body: the relay section (R2),
    /// the anchors (R1, R3-R5) and the treasury output. Returns the relay view after this block.
    /// The anchor list must be in its canonical form (`AnchorSection::is_canonical`), which the
    /// body root does not bind.
    fn seal_rules(&mut self, parent: &HeaderNode, header: &ChildHeader, block_seal: &BlockSeal) -> Result<Option<Arc<BranchRelay>>, ChainError> {
        let seal = &block_seal.seal;
        let section = block_seal.anchors.as_ref();
        if section.is_some_and(|s| !s.is_canonical()) {
            return Err(ChainError::Anchor(AnchorError::NotCanonical));
        }
        // The registry in force at this height on the parent's branch (genesis plus applied
        // registry updates; an update of this block activates `delay` blocks later at the
        // earliest), then this block's own updates for its children.
        let registry = match &self.rules {
            Some(rules) => rules.at(&parent.gov, header.height),
            None => Registry {
                treasury: std::borrow::Cow::Borrowed(&self.work.treasury),
                anchoring: self.anchoring.as_ref().map(|(p, _)| std::borrow::Cow::Borrowed(p)),
            },
        };
        let lock = self.aux_lock.filter(|l| l.active_at(header.height));
        let treasury_params = registry.treasury.into_owned();
        let anchor_params = registry.anchoring.map(std::borrow::Cow::into_owned);
        // Parent anchoring: relay section (R2), then the anchors (R1, R3-R5).
        let mut parent_anchored = false;
        let relay = match (&mut self.anchoring, anchor_params.as_ref()) {
            (Some((_, store)), Some(params)) => {
                for c in &params.chains {
                    store.add_checkpoint(c);
                }
                let before = parent.relay.as_ref().expect("every node has a relay view under anchoring");
                let (batches, anchors) = section.map(|s| (&s.relay[..], &s.anchors[..])).unwrap_or((&[], &[]));
                let budget = relay_budget(&self.work, parent.time, header.time);
                let view = before.apply(params, store, header.height, header.time, budget, batches).map_err(|e| ChainError::Anchor(AnchorError::Relay(e)))?;
                let ctx = AnchorCtx { params, store, branch: &view, header, aux_chain_id: self.work.aux_chain_id, treasury_due: self.work.treasury_due(header.height), miner_ppm: self.work.parent_miner_ppm(header.height), lock };
                parent_anchored = check_anchors(&ctx, seal, anchors).map_err(ChainError::Anchor)?;
                Some(if batches.is_empty() { before.clone() } else { Arc::new(view) })
            }
            _ => None,
        };
        // The network-wide SOAP rule, unless a parent-position anchor passed: then the parent
        // IS a registry chain and its per-chain treasury rule (R5) already governed this
        // coinbase (one treasury script per chain). Under the aux lock an undeclared parent is
        // not an anchor chain's block and its coinbase is the miner's. Without anchoring:
        // always. Neither from the treasury end height on.
        if !parent_anchored && self.work.treasury_due(header.height) {
            let miner_ppm = self.work.parent_miner_ppm(header.height);
            match seal {
                Seal::AuxPow(a) => treasury::check_sha256d(&treasury_params, a, miner_ppm),
                Seal::Qpow(q) => treasury::check_quantus(&treasury_params, q, miner_ppm),
                Seal::ScryptAuxPow(a) => treasury::check_sha256d(&treasury_params, a, miner_ppm),
            }
            .map_err(ChainError::Treasury)?;
        }
        Ok(relay)
    }

    /// As `submit_full`, for a block seal that may carry a parent-anchoring section.
    pub fn submit_block(
        &mut self,
        header: &ChildHeader,
        block_seal: &BlockSeal,
        body: BlockBody,
        stake: Vec<StakeTx>,
        local_utc: u64,
    ) -> Result<(BlockId, Submitted), ChainError> {
        let digest = BodyDigest::of(&body, &stake);
        self.submit_block_digested(header, block_seal, body, stake, digest, local_utc)
    }

    /// As `submit_block`, with the body's digest form computed by the caller (outside any lock):
    /// body root, block id and proof checks use its statement and proof digests, so no proof is
    /// hashed here. `digest` must be `BodyDigest::of(&body, &stake)`.
    pub fn submit_block_digested(
        &mut self,
        header: &ChildHeader,
        block_seal: &BlockSeal,
        body: BlockBody,
        stake: Vec<StakeTx>,
        digest: BodyDigest,
        local_utc: u64,
    ) -> Result<(BlockId, Submitted), ChainError> {
        let seal = &block_seal.seal;
        let section = block_seal.anchors.as_ref();
        if section.is_some() && self.anchoring.is_none() {
            return Err(ChainError::Anchor(AnchorError::NotEnabled));
        }
        let parent = self.parent_node(&header.parent)?.clone();
        // The ledger refuses these further down; their parent's relay view may be released.
        if parent.height < self.ledger.finalized_height() {
            return Err(ChainError::Ledger(LedgerError::AtOrBelowFinalized));
        }
        let (fam, target) = headers::check_header(&self.work, &parent.ancestry(), &self.predecessor_times(&header.parent), header, seal.family(), local_utc)?;
        let base = body_root_of_digest(&digest, section.and_then(|s| s.digest()).as_ref());
        let committing = self.commits_state(header.height);
        if !committing && header.body_root != base {
            return Err(ChainError::BodyRootMismatch);
        }
        if body.header_commitment != header.commitment() {
            return Err(ChainError::HeaderCommitmentMismatch);
        }
        headers::check_seal(&self.work, header, seal, &target)?;
        let detached_id = z0_ledger::block_id_of_digest(&header.parent, header.height, &digest);
        let detached = self.detach(&header.parent, parent.height, &detached_id);
        if committing && self.committed_root(header, &base, detached)?.is_some_and(|root| root != header.body_root) {
            return Err(ChainError::BodyRootMismatch);
        }
        let gov = if stake.iter().any(|t| t.kind == z0_ledger::StakeKind::RegistryUpdate) {
            Arc::new(self.ledger.governance_after(&parent.gov, header.height, &stake).map_err(ChainError::Governance)?)
        } else {
            parent.gov.clone()
        };
        let relay = self.seal_rules(&parent, header, block_seal)?;

        let headers::Advance { families, family_work, references, recent, weight, score } = headers::advance(&self.work, &parent.ancestry(), header, fam, target)?;

        // The tip before the ledger possibly moves it.
        let old_tip = self.ledger.tip_id();
        let has_view = relay.is_some();
        let mut last_heights = parent.last_heights.clone();
        last_heights[fam] = header.height;
        let node = HeaderNode {
            parent: header.parent,
            height: header.height,
            time: header.time,
            families,
            family_work,
            references,
            family: fam,
            recent,
            last_heights,
            score,
            rank: headers::tie_rank(&self.work, header.height, seal),
            relay,
            gov,
        };
        if detached {
            if self.headers.contains_key(&detached_id) {
                return Err(ChainError::Ledger(LedgerError::DuplicateBlock));
            }
            // Nothing that cannot be reorganized to is kept, not even a header.
            let fork = self.fork_height(&header.parent);
            if fork.is_none_or(|f| f < self.ledger.finalized_height()) {
                return Err(ChainError::Ledger(LedgerError::AtOrBelowFinalized));
            }
            if fork.is_some_and(|f| f < self.ledger.reorg_base()) {
                return Err(ChainError::Ledger(LedgerError::BelowReorgHorizon));
            }
            if self.detached.len() >= MAX_DETACHED {
                // Full: only a heavier header displaces the lightest one.
                match self.detached.first().copied() {
                    Some((w, lightest)) if w < weight => {
                        self.detached.remove(&(w, lightest));
                        self.headers.remove(&lightest);
                    }
                    _ => return Err(ChainError::Deferred),
                }
            }
            self.detached.insert((weight, detached_id));
            if has_view {
                self.views.entry(header.height).or_default().push(detached_id);
            }
            self.headers.insert(detached_id, node);
            return Ok((detached_id, Submitted::SideBranch));
        }
        let (id, accepted) = self.ledger.accept_block_digested(header.parent, body, stake, digest).map_err(ChainError::Ledger)?;
        self.wanted.remove(&id);
        self.detached.remove(&(weight, id));
        if has_view && !self.headers.contains_key(&id) {
            self.views.entry(header.height).or_default().push(id);
        }
        self.headers.insert(id, node);
        let outcome = match accepted {
            Accepted::Connected => Submitted::Extended,
            Accepted::StoredSideBranch => self.choose(id, &old_tip),
        };
        if outcome == Submitted::Reorganized {
            self.note_reorg(&old_tip);
        }
        Ok((id, outcome))
    }
}
