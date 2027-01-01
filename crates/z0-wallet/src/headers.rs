//! Light mode: the wallet follows the header chain itself.
//!
//! A public node is not trusted for the chain. For every block the wallet asks for the header,
//! the seal and the body in digest form (`getheaders`) and checks, with the functions the node
//! uses (`z0_mining::headers`):
//!
//! * linkage: the block id is recomputed from the parent id, the height and the body digests,
//!   and the header names that parent, back to the genesis id of the wallet's network;
//! * the header's body root is recomputed from the body digests, so the header binds every
//!   reward output, statement and proof digest of the block (from the state commitment height
//!   bound with the state commitment the node gives with it);
//! * version, family, height, the time rules (median of 11, family spacing, not ahead of this
//!   computer's clock by more than the network's limit);
//! * the target is the one the difficulty rule derives from the ancestry, per family;
//! * the seal is a proof of work for this header at that target.
//!
//! What a block's contents are checked against: a block from `getblocks` is used only when its
//! id, parent, reward outputs and the SHA3-512 of every payment and stake statement equal the
//! digests bound by a header checked this way ([`check_block`]). A note, a spend of one of the
//! wallet's notes or a payment therefore counts only inside a block with checked work. The
//! binding is a hash list (reward outputs and one digest pair per transaction), not a tree:
//! the header format has no Merkle root over the body.
//!
//! With several nodes ([`light_sync`]) each is followed in turn and the chain with the most
//! work is kept (`z0_mining::headers::beats`); a node that shows another chain, lags or serves
//! data that fails a check is named in a warning.
//!
//! Not checked (docs/wallet.md, "Light mode: what is checked"): the validity of block bodies
//! (payment and stake proofs, issuance, double spends), the treasury rule, parent anchoring,
//! registry updates and stake checkpoints. Below the state commitment height a header does not
//! commit to the checkpoint state, so the finalized and anchor heights are the nodes' word: the
//! lowest one reported, never above the wallet's own tip. From that height every header
//! commits to the chain state after its parent (`z0_ledger::commitment`): the wallet asks each
//! node for that state below its tip (`getstateproof`), takes the anchor and final heights
//! from the first one that hashes to the commitment the checked tip binds, and names a node
//! whose state does not.

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_ledger::issuance::RewardOpening;
use z0_ledger::{block_id_of_digest, BlockId, BodyDigest, ChainState, TxDigest};
use z0_mining::chain::{ChainError, Seal};
use z0_mining::header::{body_root_of_digest, committed_body_root, ChildHeader};
use z0_mining::headers::{beats, check_header, check_seal, HeaderState};
use z0_mining::work::{WorkParams, MEDIAN_WINDOW};

use crate::node::{get_blocks, node_info, NodeRpc, SyncReport};
use crate::scan::{Apply, ScanBlock};
use crate::{Wallet, WalletError};

/// Checked headers kept for reorganizations (and saved in the wallet file).
pub const RETAINED_HEADERS: usize = 1024;
/// Headers asked for per `getheaders` call (a public node answers at most 200).
pub const HEADER_BATCH: u64 = 200;
/// Blocks asked for per request: few enough that a node never cuts the answer short, so that the
/// next requests can go out before this one is answered.
pub const BLOCK_BATCH: u64 = 50;
/// A tip older than this gets a warning: the node may be behind or withholding blocks.
pub const STALE_TIP_SECS: u64 = 1800;
/// A node this many blocks behind the best checked tip gets a warning.
pub const LAG_BLOCKS: u64 = 4;
/// The chain state is read from the header this many blocks below the tip, so one invalid
/// block mined at the tip cannot move the anchor and final heights.
pub const STATE_CONFIRMATIONS: u64 = 3;
/// Header states that ship with a wallet, in the network's directory: one hex state a line,
/// oldest first.
pub const START_FILE: &str = "headers.start";
/// States written to a [`START_FILE`].
pub const START_STATES: usize = 64;
/// How far below the tip a [`START_FILE`] ends, so that no reorganization reaches it. With
/// [`START_STATES`] it stays within [`RETAINED_HEADERS`].
pub const START_DEPTH: u64 = 900;
/// A new wallet scans from this long before it was made, for clocks that disagree.
const NEW_WALLET_MARGIN_SECS: u64 = 2 * 3600;
/// And always this many blocks below the checked tip, whatever its clock says.
const NEW_WALLET_MARGIN_BLOCKS: u64 = 240;

/// What the wallet holds every header to: the network's work rules and its genesis block.
/// From the network's `genesis.json` (or a dev `network.json`), never from a node.
#[derive(Clone, Debug)]
pub struct LightRules {
    pub work: WorkParams,
    pub genesis: BlockId,
    /// The reward outputs of the genesis block (the premine notes; none on dev rules).
    pub genesis_outputs: Vec<[u8; 64]>,
    pub chain_id: [u8; 32],
    /// Blocks a reward note ages before it can be spent (the emission profile's).
    pub reward_maturity: u64,
    pub timing: crate::ChainTiming,
    /// The finality rules, for the votes a wallet sends through a public node.
    pub finality: Option<z0_ledger::finality::FinalityParams>,
    pub genesis_time: u64,
    /// First height whose header commits to the chain state after its parent; 0: none.
    pub state_commit_height: u64,
    /// Checked states that ship with the wallet ([`START_FILE`]), oldest first. A wallet with
    /// nothing to find below them follows the headers from there instead of the genesis.
    pub start: Vec<HeaderState>,
}

impl LightRules {
    pub fn from_params(params: &z0_node::NetworkParams) -> Result<Self, WalletError> {
        let bad = |e: z0_node::NodeError| WalletError::Format(format!("network rules: {e:?}"));
        let rewards = z0_node::node::issuance(params).map_err(bad)?.into_policy();
        let chain = z0_node::node::genesis_chain(params, params.chain(), Box::new(RefusePayments), rewards).map_err(bad)?;
        Ok(Self {
            work: params.work(),
            genesis: chain.ledger().genesis_id(),
            genesis_outputs: chain.ledger().genesis_body().reward_outputs.clone(),
            chain_id: params.chain().chain_id,
            reward_maturity: params.emission().reward_maturity_blocks,
            timing: crate::ChainTiming::of(params.emission()),
            finality: params.finality_params().map_err(WalletError::Format)?,
            genesis_time: params.genesis_time,
            state_commit_height: chain.ledger().state_commitments_from().unwrap_or(0),
            start: Vec::new(),
        })
    }

    pub fn commits_state(&self, height: u64) -> bool {
        self.state_commit_height > 0 && height >= self.state_commit_height
    }

    /// The rules of the network whose `genesis.json` or `network.json` is in `dir`, with the
    /// header start next to it if there is one.
    pub fn load(dir: &std::path::Path) -> Result<Self, WalletError> {
        let params = z0_node::NetworkParams::load(dir)?.ok_or_else(|| WalletError::Format(format!("{}: no genesis.json or network.json", dir.display())))?;
        let rules = Self::from_params(&params)?;
        Ok(match std::fs::read_to_string(dir.join(START_FILE)) {
            Ok(text) => rules.with_start(&text),
            Err(_) => rules,
        })
    }

    /// With the states of a [`START_FILE`]. A text that is not a chain under these rules is
    /// ignored: the wallet then starts at the genesis.
    pub fn with_start(mut self, text: &str) -> Self {
        let lines: Vec<String> = text.split_whitespace().map(str::to_string).collect();
        if lines.len() >= MEDIAN_WINDOW {
            if let Some(chain) = HeaderChain::restore(self.clone(), &lines) {
                self.start = chain.states;
            }
        }
        self
    }
}

struct RefusePayments;

impl z0_ledger::PaymentProofVerifier for RefusePayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &z0_relation::TransportContext) -> Result<(), String> {
        Err("the wallet verifies no payment proofs".into())
    }
}

/// One `getheaders` entry.
#[derive(Clone, Debug)]
pub struct HeaderItem {
    pub header: ChildHeader,
    pub seal: Seal,
    /// Digest of the block's anchor section, if it has one.
    pub anchors: Option<[u8; 64]>,
    pub body: BodyDigest,
    /// The state commitment the body root binds (from the state commitment height).
    pub state: Option<[u8; 64]>,
    /// The id the node claims (used only to find a fork point; the wallet computes its own).
    pub claimed_id: BlockId,
}

/// A block whose header passed every check, with the body digests the header binds.
#[derive(Clone, Debug)]
pub struct Checked {
    pub state: HeaderState,
    pub body: BodyDigest,
}

/// Consecutive checked blocks on top of a block the wallet already holds.
#[derive(Clone, Debug)]
pub struct Branch {
    /// Height of the block the branch starts on.
    pub base: u64,
    pub blocks: Vec<Checked>,
}

fn node_err(m: impl Into<String>) -> WalletError {
    WalletError::Node(m.into())
}

/// Why a header was refused, in plain words.
fn refusal(height: u64, e: &ChainError) -> WalletError {
    let why = match e {
        ChainError::WrongTarget => "it claims a difficulty the rules do not give it".to_string(),
        ChainError::AuxPow(_) | ChainError::Qpow(_) => "its proof of work does not meet the difficulty".to_string(),
        ChainError::TimeNotAfterMedian | ChainError::FamilySpacing => "its time breaks the time rules".to_string(),
        ChainError::Deferred => "its time is ahead of this computer's clock".to_string(),
        ChainError::BodyRootMismatch => "its contents do not match the header".to_string(),
        other => format!("{other:?}"),
    };
    node_err(format!("the node served an invalid header at height {height}: {why}"))
}

fn hex_n<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], WalletError> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| WalletError::Format(format!("getheaders: {k}")))
}

fn digest_list(v: &Value, k: &str) -> Result<Vec<[u8; 64]>, WalletError> {
    let bad = || WalletError::Format(format!("getheaders: {k}"));
    v.get(k).and_then(Value::as_array).ok_or_else(bad)?.iter().map(|x| x.as_str().and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok()).ok_or_else(bad)).collect()
}

fn aggregate_digest(v: &Value) -> Result<Option<z0_ledger::aggregate::AggregateDigest>, WalletError> {
    let Some(a) = v.get("aggregate").filter(|a| !a.is_null()) else { return Ok(None) };
    let bad = || WalletError::Format("getheaders: aggregate".into());
    let num = |f: &str| a.get(f).and_then(Value::as_u64).ok_or_else(bad);
    Ok(Some(z0_ledger::aggregate::AggregateDigest {
        version: u8::try_from(num("version")?).map_err(|_| bad())?,
        root_suite: u16::try_from(num("root_suite")?).map_err(|_| bad())?,
        count: u32::try_from(num("count")?).map_err(|_| bad())?,
        proof: a.get("proof").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok()).ok_or_else(bad)?,
    }))
}

fn tx_list(v: &Value, k: &str) -> Result<Vec<TxDigest>, WalletError> {
    let bad = || WalletError::Format(format!("getheaders: {k}"));
    let num = |t: &Value, f: &str| t.get(f).and_then(Value::as_u64).ok_or_else(bad);
    v.get(k)
        .and_then(Value::as_array)
        .ok_or_else(bad)?
        .iter()
        .map(|t| {
            Ok(TxDigest {
                kind: u8::try_from(num(t, "kind")?).map_err(|_| bad())?,
                statement: hex_n(t, "statement")?,
                proof: hex_n(t, "proof")?,
                reference_height: num(t, "reference_height")?,
                suite: u16::try_from(num(t, "suite")?).map_err(|_| bad())?,
            })
        })
        .collect()
}

/// Parse one `getheaders` answer: (node tip height, entries in height order).
pub fn parse_headers(v: &Value) -> Result<(u64, Vec<HeaderItem>), WalletError> {
    let bad = |k: &str| WalletError::Format(format!("getheaders: {k}"));
    let tip = v.get("tip_height").and_then(Value::as_u64).ok_or_else(|| bad("tip_height"))?;
    let list = v.get("headers").and_then(Value::as_array).ok_or_else(|| bad("headers"))?;
    let mut out = Vec::with_capacity(list.len());
    for e in list {
        let raw = e.get("header").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).ok_or_else(|| bad("header"))?;
        let header = ChildHeader::from_bytes(&raw).ok_or_else(|| bad("header"))?;
        let seal = e.get("seal").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).and_then(|b| Seal::from_bytes(&b)).ok_or_else(|| bad("seal"))?;
        let anchors = match e.get("anchors") {
            None | Some(Value::Null) => None,
            Some(_) => Some(hex_n(e, "anchors")?),
        };
        let body = BodyDigest {
            header_commitment: header.commitment(),
            reward_outputs: digest_list(e, "reward_outputs")?,
            reward_openings: digest_list(e, "reward_openings")?,
            payments: tx_list(e, "payments")?,
            stake: tx_list(e, "stake")?,
            aggregate: aggregate_digest(e)?,
        };
        let state = match e.get("state") {
            None | Some(Value::Null) => None,
            Some(_) => Some(hex_n(e, "state")?),
        };
        out.push(HeaderItem { header, seal, anchors, body, state, claimed_id: hex_n(e, "id")? });
    }
    Ok((tip, out))
}

/// Headers `from..` (at most `count`) of the node's best chain.
pub fn get_headers(rpc: &mut dyn NodeRpc, from: u64, count: u64) -> Result<(u64, Vec<HeaderItem>), WalletError> {
    let (tip, items) = parse_headers(&rpc.call("getheaders", json!({"from": from, "count": count}))?)?;
    for (i, item) in items.iter().enumerate() {
        if item.header.height != from + i as u64 {
            return Err(WalletError::Format("getheaders returned headers out of order".into()));
        }
    }
    Ok((tip, items))
}

/// The header chain the wallet has checked: the last [`RETAINED_HEADERS`] states, oldest first.
#[derive(Clone, Debug)]
pub struct HeaderChain {
    rules: LightRules,
    states: Vec<HeaderState>,
}

impl HeaderChain {
    /// At the genesis block.
    pub fn new(rules: LightRules) -> Self {
        let genesis = HeaderState::genesis(&rules.work, rules.genesis);
        Self { rules, states: vec![genesis] }
    }

    /// Where a wallet that scans from `birthday` begins: at the shipped states when they all
    /// lie below it, otherwise at the genesis block.
    pub fn begin(rules: LightRules, birthday: u64) -> Self {
        match rules.start.last() {
            Some(s) if s.height < birthday => Self { states: rules.start.clone(), rules },
            _ => Self::new(rules),
        }
    }

    /// The text of a [`START_FILE`] ending at `height`; `None` when too few states are kept.
    pub fn start_text(&self, height: u64) -> Option<String> {
        let kept: Vec<&HeaderState> = self.states.iter().filter(|s| s.height > 0 && s.height <= height).collect();
        let last = &kept[kept.len().saturating_sub(START_STATES)..];
        (last.len() >= MEDIAN_WINDOW).then(|| last.iter().map(|s| hex::encode(s.to_bytes()) + "\n").collect())
    }

    /// From the states a wallet file holds ([`Self::saved`]); `None` when they are not a
    /// chain under these rules (the caller starts again at the genesis).
    pub fn restore(rules: LightRules, saved: &[String]) -> Option<Self> {
        let from = rules.work.tie_rank_height;
        // Version 3 states carry no tie rank: kept only below the tie rank height.
        let decode = |b: Vec<u8>| HeaderState::from_bytes(&b).filter(|s| b[0] != 3 || from == 0 || s.height < from);
        let states: Vec<HeaderState> = saved.iter().map(|s| hex::decode(s).ok().and_then(decode)).collect::<Option<_>>()?;
        let first = states.first()?;
        let n = rules.work.families.len();
        let linked = states.windows(2).all(|w| w[1].parent == w[0].id && w[1].height == w[0].height + 1);
        let shaped = states.iter().all(|s| s.families.len() == n);
        let rooted = first.height > 0 || first.id == rules.genesis;
        (linked && shaped && rooted).then_some(Self { rules, states })
    }

    pub fn saved(&self) -> Vec<String> {
        self.states.iter().map(|s| hex::encode(s.to_bytes())).collect()
    }

    pub fn rules(&self) -> &LightRules {
        &self.rules
    }

    pub fn tip(&self) -> &HeaderState {
        self.states.last().expect("never empty")
    }

    /// Height of the oldest state kept.
    pub fn oldest(&self) -> u64 {
        self.states[0].height
    }

    pub fn state_at(&self, height: u64) -> Option<&HeaderState> {
        self.states.get(usize::try_from(height.checked_sub(self.oldest())?).ok()?)
    }

    pub fn id_at(&self, height: u64) -> Option<BlockId> {
        self.state_at(height).map(|s| s.id)
    }

    /// Check `items` (consecutive heights) as a branch on a block the wallet holds. Every
    /// header is held to the rules in the module docs; the first failure refuses the branch.
    pub fn check_branch(&self, items: &[HeaderItem], now: u64) -> Result<Branch, WalletError> {
        let first = items.first().ok_or_else(|| node_err("the node sent no headers"))?;
        let base = first.header.height.checked_sub(1).ok_or_else(|| node_err("the node sent a header at height 0"))?;
        let unlinked = || node_err(format!("the node's header at height {} does not continue a block this wallet has checked", first.header.height));
        let start = self.state_at(base).filter(|s| s.id == first.header.parent).ok_or_else(unlinked)?;
        // Header times up to the parent, newest first, as far as they are kept.
        let mut times: Vec<u64> = (self.oldest()..=base).rev().take(MEDIAN_WINDOW).filter_map(|h| self.state_at(h)).map(|s| s.time).collect();
        if times.len() < MEDIAN_WINDOW && self.oldest() > 0 {
            return Err(node_err(format!("the node's chain leaves this wallet's chain more than {} blocks back; rescan to follow it", RETAINED_HEADERS - MEDIAN_WINDOW)));
        }
        let work = &self.rules.work;
        let mut parent = start.clone();
        let mut blocks = Vec::with_capacity(items.len());
        for item in items {
            let h = &item.header;
            if h.parent != parent.id {
                return Err(node_err(format!("the node's header at height {} does not name the block before it", h.height)));
            }
            let (fam, target) = check_header(work, &parent.ancestry(), &times, h, item.seal.family(), now).map_err(|e| refusal(h.height, &e))?;
            if body_root_of(&self.rules, item) != Some(h.body_root) {
                return Err(refusal(h.height, &ChainError::BodyRootMismatch));
            }
            check_seal(work, h, &item.seal, &target).map_err(|e| refusal(h.height, &e))?;
            let id = block_id_of_digest(&h.parent, h.height, &item.body);
            let state = parent.child(work, id, h, &item.seal, fam, target).map_err(|e| refusal(h.height, &e))?;
            times.insert(0, h.time);
            times.truncate(MEDIAN_WINDOW);
            blocks.push(Checked { state: state.clone(), body: item.body.clone() });
            parent = state;
        }
        Ok(Branch { base, blocks })
    }

    /// Whether `branch` is the better chain: more work than the tip, or equal and the smaller
    /// id (the node's own order).
    pub fn prefers(&self, branch: &Branch) -> bool {
        let (tip, new) = (self.tip(), &branch.blocks.last().expect("a branch has blocks").state);
        beats(&new.score, new.rank, &new.id, &tip.score, tip.rank, &tip.id)
    }

    /// Drop the states above `height`.
    pub fn rewind_to(&mut self, height: u64) {
        let keep = usize::try_from(height.saturating_sub(self.oldest()) + 1).unwrap_or(usize::MAX);
        self.states.truncate(keep.max(1));
    }

    /// Append a checked block on the tip.
    pub fn push(&mut self, state: HeaderState) {
        debug_assert_eq!(state.parent, self.tip().id);
        self.states.push(state);
        if self.states.len() > RETAINED_HEADERS {
            let extra = self.states.len() - RETAINED_HEADERS;
            self.states.drain(..extra);
        }
    }
}

/// The body root `item`'s header must carry: from the state commitment height bound with the state
/// commitment the node gave with it.
fn body_root_of(rules: &LightRules, item: &HeaderItem) -> Option<[u8; 64]> {
    let base = body_root_of_digest(&item.body, item.anchors.as_ref());
    if rules.commits_state(item.header.height) {
        return item.state.map(|s| committed_body_root(&base, &s));
    }
    Some(base)
}

/// The state after block `height - 1` of the checked chain as `rpc` serves it, held to the
/// commitment the checked header at `height` binds. `Ok(Err(why))`: the node served a state
/// that header does not commit to. A state of another block at that height is what a node
/// gives when its tip moved between the two calls: it is asked once more, then not used, and
/// the node is not called false.
fn proven_state(rpc: &mut dyn NodeRpc, chain: &HeaderChain, height: u64) -> Result<Result<ChainState, String>, WalletError> {
    let (_, items) = get_headers(rpc, height, 1)?;
    let item = items.first().ok_or_else(|| node_err(format!("the node returned no header at height {height}")))?;
    if Some(block_id_of_digest(&item.header.parent, height, &item.body)) != chain.id_at(height) {
        return Err(node_err(format!("the node's block at height {height} is not the one this wallet checked")));
    }
    let Some(state) = item.state.filter(|_| body_root_of(chain.rules(), item) == Some(item.header.body_root)) else {
        return Ok(Err(format!("the state it gives with block {height} is not the one the block commits to")));
    };
    let mut ask = || -> Result<ChainState, WalletError> {
        let v = rpc.call("getstateproof", json!({"height": height - 1}))?;
        z0_node::state_rpc::parse_chain_state(&v).map_err(|e| WalletError::Format(format!("getstateproof: {e}")))
    };
    let ours = |s: &ChainState| s.height == height - 1 && Some(s.id) == chain.id_at(height - 1);
    let mut s = ask()?;
    if !ours(&s) {
        s = ask()?;
        if !ours(&s) {
            return Err(node_err(format!("its chain state at height {} is of another block (its chain moved)", height - 1)));
        }
    }
    if s.commitment(&chain.rules().chain_id) != state {
        return Ok(Err(format!("its chain state after height {} is not the one block {height} commits to", height - 1)));
    }
    Ok(Ok(s))
}

/// Hold a block from `getblocks` to its checked header: id, parent, reward outputs and the
/// digest of every payment and stake statement. Each reward opening must be the carried one
/// or recompute to its output, so a node cannot drop or swap an opening.
pub fn check_block(checked: &Checked, b: &ScanBlock, chain_id: [u8; 32], protocol_version: u32) -> Result<(), WalletError> {
    let bad = |what: &str| node_err(format!("the node's block {} does not match its checked header: {what}", b.height));
    let (state, body) = (&checked.state, &checked.body);
    if b.height != state.height || b.id != state.id || b.parent != state.parent {
        return Err(bad("another block"));
    }
    if b.reward_outputs != body.reward_outputs {
        return Err(bad("reward outputs"));
    }
    check_openings(b, &body.reward_openings, chain_id, protocol_version).map_err(bad)?;
    let digest = |raw: &[u8]| -> [u8; 64] { Sha3_512::digest(raw).into() };
    if b.payment_statements.len() != body.payments.len() || b.payment_statements.iter().zip(&body.payments).any(|(raw, d)| digest(raw) != d.statement) {
        return Err(bad("payments"));
    }
    if b.stake_statements.len() != body.stake.len() || b.stake_statements.iter().zip(&body.stake).any(|((kind, raw), d)| *kind != d.kind || digest(raw) != d.statement) {
        return Err(bad("stake transactions"));
    }
    Ok(())
}

fn check_openings(b: &ScanBlock, carried: &[[u8; 64]], chain_id: [u8; 32], protocol_version: u32) -> Result<(), &'static str> {
    if b.reward_openings.len() != b.reward_outputs.len() || carried.len() != b.reward_outputs.len() {
        return Err("reward openings");
    }
    for ((raw, output), digest) in b.reward_openings.iter().zip(&b.reward_outputs).zip(carried) {
        let as_carried = <[u8; 64]>::from(Sha3_512::digest(raw)) == *digest;
        let recomputes = || RewardOpening::from_bytes(raw).ok().and_then(|o| o.commitment(chain_id, protocol_version).ok()) == Some(*output);
        if !as_carried && !recomputes() {
            return Err("reward openings");
        }
    }
    Ok(())
}

/// One node of a light sync.
pub struct Server<'a> {
    /// Its URL, for messages.
    pub name: String,
    pub rpc: &'a mut dyn NodeRpc,
}

/// The rules and the nodes of a client that follows headers itself ([`NodeRpc::verified`]).
pub struct Verified<'a> {
    pub rules: &'a LightRules,
    pub servers: Vec<Server<'a>>,
}

/// What one node showed during a sync.
struct View {
    tip_height: u64,
    finalized: u64,
    /// The newest height a payment may anchor at, as the node reported it.
    anchor: u64,
    /// Why its chain was not followed, if it was not.
    other_chain: Option<String>,
    /// The checked tip after following it.
    seen: Option<(u64, BlockId)>,
    /// First height of the branch the wallet moved to because of this node.
    moved_from: Option<u64>,
}

const LESS_WORK: &str = "with less work than the one this wallet follows";

fn owned_capabilities(wallet: &Wallet) -> Vec<(u32, Vec<u8>)> {
    crate::node::owned_capabilities(wallet)
}

/// Where the scan of a wallet made here can start when nothing else is known: above the shipped
/// states (they are older than the wallet), else above the genesis block.
fn new_wallet_floor(rules: &LightRules, created_unix: u64) -> u64 {
    rules.start.last().filter(|s| s.time.saturating_add(NEW_WALLET_MARGIN_SECS) < created_unix).map_or(1, |s| s.height + 1)
}

/// Find the first block a new wallet has to scan, from the headers `rpc` gives, each checked:
/// blocks well older than the wallet are passed over once the chain reaches the time the wallet
/// was made, and never the newest [`NEW_WALLET_MARGIN_BLOCKS`]. A chain that ends before that
/// time shows that this computer's clock was ahead, and nothing is passed over. Leaves `chain`
/// below the block found; `false`: `until` passed first (what was passed is kept).
fn find_start(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, chain: &mut HeaderChain, now: u64, report: &mut SyncReport, until: Option<std::time::Instant>) -> Result<bool, WalletError> {
    same_network(wallet, rpc)?;
    let created = wallet.scan().created_unix;
    let mut ahead = chain.clone();
    let mut young: Option<u64> = None;
    loop {
        let from = ahead.tip().height + 1;
        let (tip, items) = get_headers(rpc, from, HEADER_BATCH)?;
        report.tip_height = tip;
        if items.is_empty() {
            if tip >= from {
                return Err(node_err(format!("the node returned no header at height {from} below its tip {tip}")));
            }
            break;
        }
        starts_at_genesis(chain.rules(), &items[0])?;
        for b in ahead.check_branch(&items, now)?.blocks {
            if young.is_none() && b.state.time.saturating_add(NEW_WALLET_MARGIN_SECS) < created {
                wallet.scan_mut().passed = b.state.height + 1;
                chain.push(b.state.clone());
            } else {
                young.get_or_insert(b.state.height);
            }
            ahead.push(b.state);
        }
        if young.is_some_and(|y| ahead.tip().height >= y + NEW_WALLET_MARGIN_BLOCKS) {
            break;
        }
        if young.is_none() && until.is_some_and(|t| std::time::Instant::now() >= t) {
            return Ok(false);
        }
    }
    let floor = new_wallet_floor(chain.rules(), created);
    let scan = wallet.scan_mut();
    scan.passed = match young {
        Some(y) => y.min(ahead.tip().height.saturating_sub(NEW_WALLET_MARGIN_BLOCKS - 1)).max(floor),
        None => {
            scan.created_unix = 0;
            floor
        }
    };
    let first = scan.first_height();
    if chain.oldest() < first {
        chain.rewind_to(first - 1);
    } else {
        *chain = HeaderChain::begin(chain.rules().clone(), first);
    }
    Ok(true)
}

/// Scan `blocks` (checked, consecutive, on the header tip) and move the header chain with
/// them. Blocks below the first one the wallet scans only move the header chain.
fn apply_checked(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, chain: &mut HeaderChain, blocks: &[Checked], report: &mut SyncReport) -> Result<(), WalletError> {
    let (chain_id, pv) = (wallet.chain_id(), wallet.protocol_version());
    let owned = owned_capabilities(wallet);
    let addresses: Vec<(u32, &[u8])> = owned.iter().map(|(i, c)| (*i, c.as_slice())).collect();
    let mut at = 0;
    while at < blocks.len() {
        let height = blocks[at].state.height;
        if height < wallet.scan().first_height() {
            chain.push(blocks[at].state.clone());
            at += 1;
            continue;
        }
        let (_, got) = get_blocks(rpc, height, ((blocks.len() - at) as u64).min(BLOCK_BATCH))?;
        if got.is_empty() {
            return Err(node_err(format!("the node returned no block at height {height}")));
        }
        for b in got.iter().take(blocks.len() - at) {
            check_block(&blocks[at], b, chain_id, pv)?;
            match wallet.scan_mut().apply_addresses(b, &addresses, chain_id, pv) {
                Apply::Applied(s) => {
                    report.scanned_blocks += 1;
                    report.new_notes += s.new_notes;
                    report.forged_ignored += s.forged;
                    report.spent_notes += s.spent;
                }
                Apply::Mismatch => return Err(node_err(format!("block {} does not continue the scanned chain", b.height))),
            }
            chain.push(blocks[at].state.clone());
            at += 1;
        }
    }
    Ok(())
}

/// Every header `from..=to` of the node's chain.
fn fetch_range(rpc: &mut dyn NodeRpc, from: u64, to: u64) -> Result<Vec<HeaderItem>, WalletError> {
    let mut out = Vec::new();
    while from + out.len() as u64 <= to {
        let next = from + out.len() as u64;
        let (_, items) = get_headers(rpc, next, (to - next + 1).min(HEADER_BATCH))?;
        if items.is_empty() {
            return Err(node_err(format!("the node returned no header at height {next}")));
        }
        out.extend(items.into_iter().take((to - next + 1) as usize));
    }
    Ok(out)
}

/// The scan of the genesis block: its reward outputs are the network's own.
fn scan_genesis(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, chain: &HeaderChain, report: &mut SyncReport) -> Result<(), WalletError> {
    if wallet.scan().cursor().is_some() || wallet.scan().first_height() > 0 {
        return Ok(());
    }
    let rules = chain.rules();
    let (_, got) = get_blocks(rpc, 0, 1)?;
    let b = got.first().ok_or_else(|| node_err("the node returned no genesis block"))?;
    if b.id != rules.genesis || b.reward_outputs != rules.genesis_outputs || !b.payment_statements.is_empty() || !b.stake_statements.is_empty() {
        return Err(node_err("the node's genesis block is not this network's"));
    }
    let (chain_id, pv) = (wallet.chain_id(), wallet.protocol_version());
    let owned = owned_capabilities(wallet);
    let addresses: Vec<(u32, &[u8])> = owned.iter().map(|(i, c)| (*i, c.as_slice())).collect();
    match wallet.scan_mut().apply_addresses(b, &addresses, chain_id, pv) {
        Apply::Applied(s) => {
            report.scanned_blocks += 1;
            report.new_notes += s.new_notes;
            report.forged_ignored += s.forged;
            Ok(())
        }
        Apply::Mismatch => Err(node_err("the genesis block does not start the scan")),
    }
}

/// The node's state, when it is on the wallet's network.
fn same_network(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<crate::node::NodeInfo, WalletError> {
    let info = node_info(rpc)?;
    if info.chain_id != wallet.chain_id() || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain {
            wallet: format!("{} (protocol {})", wallet.network(), wallet.protocol_version()),
            node: format!("{} (protocol {})", info.network, info.protocol_version),
        });
    }
    Ok(info)
}

fn starts_at_genesis(rules: &LightRules, first: &HeaderItem) -> Result<(), WalletError> {
    if first.header.height == 1 && first.header.parent != rules.genesis {
        return Err(node_err("the node's chain does not start at this network's genesis block"));
    }
    Ok(())
}

/// Follow one node: extend the checked chain with its headers, or move to its branch when
/// that branch has more work. Returns what the node showed.
fn follow(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, chain: &mut HeaderChain, now: u64, report: &mut SyncReport, until: Option<std::time::Instant>) -> Result<View, WalletError> {
    let info = same_network(wallet, rpc)?;
    scan_genesis(wallet, rpc, chain, report)?;
    let mut view = View { tip_height: info.height, finalized: info.finalized_height, anchor: info.anchor_height, other_chain: None, seen: None, moved_from: None };
    // Where the node stands against the checked chain.
    let ours = chain.tip().height;
    let probe = ours.min(info.height);
    if probe >= 1 && probe >= chain.oldest() {
        let (tip, items) = get_headers(rpc, probe, 1)?;
        view.tip_height = tip;
        let theirs = items.first().ok_or_else(|| node_err(format!("the node returned no header at height {probe}")))?;
        if Some(theirs.claimed_id) != chain.id_at(probe) {
            return follow_fork(wallet, rpc, chain, now, report, view, probe);
        }
    }
    // The same chain: take what it has above the tip, batch by batch.
    loop {
        let from = chain.tip().height + 1;
        let (tip, items) = get_headers(rpc, from, HEADER_BATCH)?;
        view.tip_height = tip;
        if items.is_empty() {
            if tip >= from {
                return Err(node_err(format!("the node returned no header at height {from} below its tip {tip}")));
            }
            view.seen = Some((chain.tip().height.min(tip), chain.id_at(chain.tip().height.min(tip)).unwrap_or(chain.tip().id)));
            return Ok(view);
        }
        starts_at_genesis(chain.rules(), &items[0])?;
        if items[0].header.parent != chain.tip().id {
            // Its chain changed under the sync.
            return follow_fork(wallet, rpc, chain, now, report, view, chain.tip().height.min(tip));
        }
        let branch = chain.check_branch(&items, now)?;
        apply_checked(wallet, rpc, chain, &branch.blocks, report)?;
        if until.is_some_and(|t| std::time::Instant::now() >= t) && chain.tip().height < tip {
            report.partial = true;
            view.seen = Some((chain.tip().height, chain.tip().id));
            return Ok(view);
        }
    }
}

/// The node has another block than the wallet at `probe`: find where its chain leaves the
/// checked one, check its branch, and move to it only when it has more work.
fn follow_fork(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, chain: &mut HeaderChain, now: u64, report: &mut SyncReport, mut view: View, probe: u64) -> Result<View, WalletError> {
    let mut back = 8u64;
    let (first, mut items) = loop {
        let lowest = chain.oldest() + 1;
        let start = probe.saturating_sub(back - 1).max(lowest);
        let items = fetch_range(rpc, start, probe)?;
        match items.iter().position(|i| Some(i.claimed_id) != chain.id_at(i.header.height)) {
            Some(0) if start > lowest => back = back.saturating_mul(8),
            Some(0) if chain.oldest() > 0 => {
                view.other_chain = Some(format!("shows a chain that left this wallet's more than {RETAINED_HEADERS} blocks ago"));
                return Ok(view);
            }
            Some(i) => break (i, items),
            None => return Err(node_err("the node's answers about its chain do not agree")),
        }
    };
    let mut branch_items: Vec<HeaderItem> = items.split_off(first);
    let fork = branch_items[0].header.height - 1;
    let (tip, _) = get_headers(rpc, probe, 1)?;
    view.tip_height = tip;
    if tip > probe {
        branch_items.extend(fetch_range(rpc, probe + 1, tip)?);
    }
    let branch = chain.check_branch(&branch_items, now)?;
    if !chain.prefers(&branch) {
        view.other_chain = Some(format!("shows another chain from height {} {LESS_WORK}", fork + 1));
        return Ok(view);
    }
    let scan = wallet.scan_mut();
    if scan.cursor().is_some_and(|c| c.height > fork) {
        if scan.oldest().is_some_and(|o| o <= fork) {
            report.rewound_blocks += scan.rewind_to(fork);
        } else if scan.first_height() > fork {
            // Every scanned block is above the fork.
            report.rewound_blocks += scan.next_height() - scan.first_height();
            scan.reset();
        } else {
            scan.reset();
            *chain = HeaderChain::begin(chain.rules().clone(), scan.first_height());
            return Err(node_err("the chain changed below the scanned blocks this wallet keeps; sync again to rescan"));
        }
    }
    chain.rewind_to(fork);
    apply_checked(wallet, rpc, chain, &branch.blocks, report)?;
    view.moved_from = Some(fork + 1);
    view.seen = Some((chain.tip().height, chain.tip().id));
    Ok(view)
}

/// The error of a sync in which no node could be followed.
fn not_followed(mut failures: Vec<(String, WalletError)>) -> WalletError {
    let all: Vec<String> = failures.iter().map(|(n, e)| format!("{n}: {e}")).collect();
    match failures.len() {
        1 => failures.remove(0).1,
        _ => node_err(format!("no node could be followed ({})", all.join("; "))),
    }
}

/// Bring the wallet to the best chain its nodes show, checking every header and every block
/// (module docs). The first node that can be followed is enough; the others are followed
/// too, and what they show differently is reported in [`SyncReport::warnings`]. `now`: Unix
/// seconds of this computer. The caller saves the wallet.
pub fn light_sync(wallet: &mut Wallet, servers: &mut [Server<'_>], rules: &LightRules, now: u64) -> Result<SyncReport, WalletError> {
    light_sync_until(wallet, servers, rules, now, None)
}

/// [`light_sync`], stopping once `until` has passed (the report is then `partial`, and the
/// nodes after the one followed are left for the next sync).
pub fn light_sync_until(wallet: &mut Wallet, servers: &mut [Server<'_>], rules: &LightRules, now: u64, until: Option<std::time::Instant>) -> Result<SyncReport, WalletError> {
    if rules.chain_id != wallet.chain_id() {
        return Err(WalletError::Format("the network rules are for another chain than this wallet".into()));
    }
    let mut report = SyncReport::default();
    if crate::node::on_another_chain(wallet.scan(), rules.genesis_time, now) {
        report.rewound_blocks += wallet.scan().next_height();
        wallet.scan_mut().start_new_chain(rules.genesis_time);
        report.new_chain = true;
    }
    report.new_chain |= wallet.scan_mut().drop_before_genesis(rules.genesis_time) > 0;
    let scan = wallet.scan_mut();
    let floor = new_wallet_floor(rules, scan.created_unix);
    let new = scan.cursor().is_none() && scan.created_unix > 0;
    if new {
        scan.passed = scan.passed.max(floor);
    }
    let mut chain = match HeaderChain::restore(rules.clone(), &wallet.scan().headers) {
        Some(c) => c,
        None => HeaderChain::begin(rules.clone(), wallet.scan().first_height()),
    };
    // The scan and the header chain move together. A wallet that was synced without header
    // checks starts again: nothing it holds was checked.
    let in_step = match wallet.scan().cursor() {
        Some(c) => hex::encode(chain.tip().id) == c.id && chain.tip().height == c.height,
        None => chain.tip().height < wallet.scan().first_height().max(1),
    };
    let tip_hex = hex::encode(chain.tip().id);
    if !in_step && wallet.scan().id_at(chain.tip().height) == Some(tip_hex.as_str()) {
        // Scanned past the checked tip through a trusted node: scan that part again.
        report.rewound_blocks += wallet.scan_mut().rewind_to(chain.tip().height);
    } else if !in_step {
        report.rewound_blocks += wallet.scan().next_height().saturating_sub(wallet.scan().first_height());
        wallet.scan_mut().reset();
        chain = HeaderChain::begin(rules.clone(), wallet.scan().first_height());
    }
    let mut views: Vec<(String, View)> = Vec::new();
    let mut failures: Vec<(String, WalletError)> = Vec::new();
    if new {
        let mut found = None;
        for s in servers.iter_mut() {
            match find_start(wallet, s.rpc, &mut chain, now, &mut report, until) {
                Ok(f) => {
                    found = Some(f);
                    break;
                }
                Err(e) => failures.push((s.name.clone(), e)),
            }
        }
        match found {
            Some(true) => failures.clear(),
            Some(false) => {
                wallet.scan_mut().headers = chain.saved();
                report.partial = true;
                report.verified = true;
                return Ok(report);
            }
            None => {
                let scan = wallet.scan_mut();
                scan.passed = 0;
                scan.headers.clear();
                return Err(not_followed(failures));
            }
        }
    }
    for s in servers.iter_mut() {
        match follow(wallet, s.rpc, &mut chain, now, &mut report, until) {
            Ok(v) => views.push((s.name.clone(), v)),
            Err(e) => failures.push((s.name.clone(), e)),
        }
        wallet.scan_mut().headers = chain.saved();
        if report.partial {
            break;
        }
    }
    if views.is_empty() {
        return Err(not_followed(failures));
    }
    let tip = chain.tip().clone();
    if !report.partial && wallet.scan().created_unix > 0 && wallet.scan().cursor().is_some() {
        let scan = wallet.scan_mut();
        scan.created_unix = 0;
        if scan.passed > floor && now > tip.time.saturating_add(NEW_WALLET_MARGIN_SECS) {
            // The clock runs ahead of the chain, so it cannot say which blocks are older than
            // the wallet: scan them all.
            scan.passed = floor;
            scan.reset();
            scan.headers.clear();
            let rewound = report.rewound_blocks + report.scanned_blocks;
            let mut again = light_sync_until(wallet, servers, rules, now, until)?;
            again.rewound_blocks += rewound;
            again.new_chain |= report.new_chain;
            return Ok(again);
        }
    }
    for (name, e) in &failures {
        report.warnings.push(format!("{name} was not used: {e}"));
    }
    // A node followed earlier whose tip a later node's branch replaced.
    for i in 0..views.len() {
        let Some((height, id)) = views[i].1.seen else { continue };
        if views[i].1.other_chain.is_none() && chain.id_at(height).is_some_and(|ours| ours != id) {
            let from = views[i + 1..].iter().filter_map(|(_, v)| v.moved_from).filter(|f| *f <= height).min();
            views[i].1.other_chain = Some(match from {
                Some(f) => format!("shows another chain from height {f} {LESS_WORK}"),
                None => format!("shows another chain {LESS_WORK}"),
            });
        }
    }
    for (name, v) in &views {
        if let Some(why) = &v.other_chain {
            report.warnings.push(format!("{name} {why}. Payments shown here may be missing there; wait for the nodes to agree before relying on a new payment."));
        } else if v.tip_height + LAG_BLOCKS < tip.height {
            report.warnings.push(format!("{name} is {} blocks behind the other nodes", tip.height - v.tip_height));
        }
    }
    if !report.partial && tip.height > 0 && now > tip.time.saturating_add(STALE_TIP_SECS) {
        report.warnings.push(format!("the newest block is {} minutes old: the nodes may be behind or holding blocks back", (now - tip.time) / 60));
    }
    // From the state commitment height each header commits to the state below it: the anchor and
    // final heights come from a header buried under STATE_CONFIRMATIONS blocks, never from what a
    // node says.
    let at = tip.height.saturating_sub(STATE_CONFIRMATIONS);
    let committed = at > 0 && rules.commits_state(at);
    let mut proven: Option<ChainState> = None;
    if committed {
        for s in servers.iter_mut() {
            if !views.iter().any(|(name, v)| *name == s.name && v.other_chain.is_none()) {
                continue;
            }
            match proven_state(s.rpc, &chain, at) {
                Ok(Ok(state)) => {
                    proven.get_or_insert(state);
                }
                Ok(Err(why)) => report.warnings.push(format!("{} gives a false chain state: {why}. Do not use this node.", s.name)),
                Err(e) => report.warnings.push(format!("{} did not prove the chain state: {e}", s.name)),
            }
        }
        if proven.is_none() {
            report.warnings.push(format!("no node proved the chain state at height {at}: the spendable and final heights stay where they were"));
        }
    }
    // Below that height final is the nodes' word: the lowest one among the nodes on this
    // chain, never above the scanned tip.
    let reported = match (committed, &proven) {
        (false, _) => views.iter().filter(|(_, v)| v.other_chain.is_none()).map(|(_, v)| v.finalized).min().unwrap_or(0),
        (true, Some(s)) => s.final_height.max(wallet.scan().finalized),
        (true, None) => wallet.scan().finalized,
    };
    let scanned_tip = wallet.scan().cursor().map_or(0, |c| c.height);
    let scan = wallet.scan_mut();
    if reported.min(scanned_tip) < scan.finalized && scan.finalized <= scanned_tip {
        report.warnings.push(format!("the nodes now report height {} as final, below {} reported before", reported.min(scanned_tip), scan.finalized));
    }
    scan.finalized = reported.min(scanned_tip);
    // Payments become spendable at the anchor height, which on a chain without finality runs
    // well ahead of the final height. Take the lowest one among the nodes on this chain.
    let anchor = match (committed, &proven) {
        (false, _) => views.iter().filter(|(_, v)| v.other_chain.is_none()).map(|(_, v)| v.anchor).min().unwrap_or(0),
        (true, Some(s)) => s.anchor_height.max(scan.anchor),
        (true, None) => scan.anchor,
    };
    scan.anchor = anchor.min(scanned_tip);
    scan.reward_maturity = rules.reward_maturity;
    if rules.genesis_time != 0 {
        scan.genesis_time = rules.genesis_time;
    }
    let (expired, completed) = scan.settle_pending(scanned_tip);
    report.expired_pending = expired;
    report.completed_pending = completed;
    report.tip_height = tip.height;
    report.verified = true;
    Ok(report)
}
