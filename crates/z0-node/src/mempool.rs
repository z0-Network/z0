//! In-memory private-payment mempool.
//!
//! Every payment names its reference height r: the height whose context (origin snapshot,
//! `parent_height = r`) the proof was made against. It may be included in any block whose parent
//! p satisfies r <= p <= r + payment_window (see `z0_ledger`). Admission follows
//! pipeline/verifier/src/admission.rs, cheapest first, against ONE view of the node's tip:
//!   1. size bounds (statement <= MAX_STATEMENT_BYTES, proof <= the node's policy bound),
//!   2. canonical statement decoding,
//!   3. chain id, protocol version and validation tag equal to this chain's,
//!   4. input nullifiers: not repeated, not spent on the active branch, not pending in the pool,
//!   5. reference height within the payment window of the tip,
//!   6. anchor eligible (final, at or below r, within the anchor window of the tip),
//!   7. context built ONLY from the ledger (`Ledger::context_at(anchor, r)`), i.e. exactly what
//!      block connection will hand the verifier,
//!   8. proof verification against that context (done by the caller, outside the node lock),
//!   9. insertion, after re-checking 1-7 against the then-current tip.
//!
//! Entries stay valid across new tips while r stays in the window and the checks still pass.
//! Every new tip or reorg re-checks all entries (`prune`): expired, mined, double-spent or
//! re-organized-away (different snapshot at r) entries are dropped; templates re-check against
//! their parent (`select`). A context match is exact: verification is a deterministic function of
//! (statement, proof, context), so it is not repeated for templates.
//!
//! Dandelion (): a payment this node is relaying along the stem is
//! *embargoed*: admitted (so its nullifiers are pending and it is verified) but left out of
//! block templates until it is fluffed, so mining it does not reveal a stem node.
//!
//! Bounds: entry count, total bytes, per-proof bytes and bytes per template. Entries
//! are ranked by fee rate (fee per byte of statement and proof). When full, the lowest-rate
//! entries are evicted (newest first among equal rates), and only for a strictly higher rate.
//! A minimum relay fee rate ([`MempoolLimits::min_fee_per_mib`]) refuses cheap floods before
//! the proof is verified. Its default is 0: the wallet's default fee tier is `zero`
//! (`z0_wallet::send::FEE_TIERS`, `z0_wallet::stake::DEFAULT_STAKE_FEE`), and fees are burned,
//! so a non-zero floor would refuse every default payment. Operators may raise it
//! (`z0d --min-relay-fee`); the byte bound and fee-rate eviction hold either way.

use std::collections::{HashMap, HashSet};
use std::fmt;

use z0_ledger::{Ledger, PaymentTx, MAX_BLOCK_PAYMENTS, MAX_PROOF_BYTES};
use z0_mining::header::TxDigests;
use z0_relation::{Digest64, PaymentAttachment, PaymentStatement, RegistryHandle, TransportContext, MAX_STATEMENT_BYTES};

pub type PaymentId = Digest64;

/// Node policy bounds (not consensus).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MempoolLimits {
    pub max_entries: usize,
    /// Total statement + proof bytes held.
    pub max_bytes: usize,
    /// Largest proof admitted (an 8x8 proof is about 487 MB).
    pub max_proof_bytes: usize,
    /// Payment bytes per block template.
    pub template_bytes: usize,
    /// Smallest fee admitted, in atoms per MiB of statement and proof (rounded up; 0: none).
    pub min_fee_per_mib: u64,
}

impl Default for MempoolLimits {
    fn default() -> Self {
        Self { max_entries: 1024, max_bytes: 1 << 30, max_proof_bytes: 512 << 20, template_bytes: 512 << 20, min_fee_per_mib: 0 }
    }
}

/// Blocks' worth of payments the mempool holds on a chain with a block byte limit: 128 MiB
/// at 32 MiB blocks, about four minutes of full blocks. Beyond, fee rate decides.
pub const MEMPOOL_BLOCKS: usize = 4;

impl MempoolLimits {
    /// The limits for a chain: with a consensus block byte limit (main, test) the pool holds
    /// [`MEMPOOL_BLOCKS`] full blocks (128 MiB at 32 MiB blocks) and a template one block;
    /// without (dev rules) the defaults.
    pub fn for_block_limits(limits: &z0_ledger::BlockLimits) -> Self {
        match limits.max_block_bytes {
            Some(block) => Self { max_bytes: MEMPOOL_BLOCKS * block, template_bytes: block, ..Self::default() },
            None => Self::default(),
        }
    }

    /// The smallest fee admitted for a payment of `bytes` statement and proof bytes.
    pub fn min_fee(&self, bytes: usize) -> u64 {
        let fee = (u128::from(self.min_fee_per_mib) * bytes as u128).div_ceil(1 << 20);
        u64::try_from(fee).unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentRefusal {
    /// This node has no payment verifier configured.
    Disabled,
    /// No payment suite with this id is configured and active for the next block.
    UnknownProofSuite,
    StatementTooLarge,
    ProofTooLarge,
    StatementDecode,
    /// The statement form or its attachment (burns, address registrations) is refused by the
    /// chain's rules (`Ledger::check_attachment`).
    Attachment(String),
    /// An admitted payment registers the same address handle.
    RegistrationPending,
    NotCanonical,
    WrongChain,
    NullifierRepeated,
    NullifierSpent,
    /// Another admitted payment already spends this nullifier.
    NullifierPending,
    /// Reference height above the tip or older than the payment window.
    ReferenceOutOfWindow,
    AnchorNotEligible,
    Duplicate,
    Proof(String),
    /// The chain changed at or below the reference height (or the window passed) while the
    /// proof was being verified.
    ChainChanged,
    MempoolFull,
    /// The fee is below this node's minimum relay fee rate.
    FeeTooLow,
    /// An output note commitment repeats within the payment or already exists on chain (the
    /// ledger refuses such blocks).
    DuplicateCommitment,
}

impl fmt::Display for PaymentRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => write!(f, "payments are not enabled on this node"),
            Self::UnknownProofSuite => write!(f, "no payment suite with this id is active for the next block"),
            Self::StatementTooLarge => write!(f, "statement too large"),
            Self::ProofTooLarge => write!(f, "proof too large"),
            Self::StatementDecode => write!(f, "statement does not decode"),
            Self::NotCanonical => write!(f, "statement not canonical"),
            Self::WrongChain => write!(f, "statement not for this chain/protocol/validation tag"),
            Self::NullifierRepeated => write!(f, "nullifier repeated in statement"),
            Self::NullifierSpent => write!(f, "nullifier already spent"),
            Self::NullifierPending => write!(f, "nullifier already spent by a pending payment"),
            Self::ReferenceOutOfWindow => write!(f, "reference height above the tip or outside the payment window"),
            Self::AnchorNotEligible => write!(f, "anchor not eligible for this reference height at the tip"),
            Self::Duplicate => write!(f, "payment already in the mempool"),
            Self::Attachment(e) => write!(f, "statement attachment refused: {e}"),
            Self::RegistrationPending => write!(f, "a payment in the mempool registers the same address"),
            Self::Proof(e) => write!(f, "proof rejected: {e}"),
            Self::ChainChanged => write!(f, "chain changed during verification; resubmit"),
            Self::MempoolFull => write!(f, "mempool full"),
            Self::FeeTooLow => write!(f, "fee below this node's minimum relay fee"),
            Self::DuplicateCommitment => write!(f, "output commitment already exists"),
        }
    }
}

/// Compare the fee rates `fee_a / bytes_a` and `fee_b / bytes_b` exactly.
fn rate_cmp(fee_a: u64, bytes_a: usize, fee_b: u64, bytes_b: usize) -> std::cmp::Ordering {
    (u128::from(fee_a) * bytes_b.max(1) as u128).cmp(&(u128::from(fee_b) * bytes_a.max(1) as u128))
}

/// SHA3-512 identity of a payment (statement, proof and reference height).
pub fn payment_id(tx: &PaymentTx) -> PaymentId {
    z0_ledger::payment_id(tx)
}

/// A payment that passed steps 1-7 and awaits proof verification against `context`.
pub struct Checked {
    pub id: PaymentId,
    pub tx: PaymentTx,
    pub context: TransportContext,
    digests: TxDigests,
    nullifiers: Vec<Digest64>,
    handles: Vec<RegistryHandle>,
    fee: u64,
}

struct Entry {
    tx: PaymentTx,
    /// Statement and proof digests, hashed once at admission (block relay reuses them).
    digests: TxDigests,
    context: TransportContext,
    nullifiers: Vec<Digest64>,
    /// Address handles the payment registers.
    handles: Vec<RegistryHandle>,
    fee: u64,
    seq: u64,
}

impl Entry {
    fn bytes(&self) -> usize {
        self.tx.statement.len() + self.tx.proof.len()
    }
}

/// Steps 1-7 for inclusion on top of the ledger tip; no mempool state involved.
pub fn check_against_tip(
    ledger: &Ledger,
    tx: &PaymentTx,
    max_proof_bytes: usize,
) -> Result<(PaymentStatement, TransportContext), PaymentRefusal> {
    if tx.statement.len() > MAX_STATEMENT_BYTES {
        return Err(PaymentRefusal::StatementTooLarge);
    }
    // Local policy, the fixed cap, and the network's consensus limit for the proof's suite.
    if tx.proof.len() > max_proof_bytes.min(MAX_PROOF_BYTES).min(ledger.block_limits().payment_proof_limit(tx.proof_suite)) {
        return Err(PaymentRefusal::ProofTooLarge);
    }
    let parsed = PaymentStatement::from_bytes(&tx.statement).map_err(|_| PaymentRefusal::StatementDecode)?;
    if parsed.canonical_bytes().map_err(|_| PaymentRefusal::StatementDecode)? != tx.statement {
        return Err(PaymentRefusal::NotCanonical);
    }
    let params = ledger.params();
    if parsed.chain_id != params.chain_id
        || parsed.protocol_version != params.protocol_version
        || parsed.validation_tag != params.validation_tag
    {
        return Err(PaymentRefusal::WrongChain);
    }
    if ledger.payment_verifier(parsed.protocol_version, tx.proof_suite, ledger.tip_height() + 1).is_none() {
        return Err(PaymentRefusal::UnknownProofSuite);
    }
    ledger.check_attachment(tx, &parsed, ledger.tip_height() + 1).map_err(|e| PaymentRefusal::Attachment(format!("{e:?}")))?;
    let mut seen = HashSet::new();
    for n in &parsed.input_nullifiers {
        if !seen.insert(*n) {
            return Err(PaymentRefusal::NullifierRepeated);
        }
        if ledger.is_spent(n) {
            return Err(PaymentRefusal::NullifierSpent);
        }
    }
    let mut outputs = HashSet::new();
    for o in &parsed.outputs {
        if !outputs.insert(o.commitment) || ledger.has_commitment(&o.commitment) {
            return Err(PaymentRefusal::DuplicateCommitment);
        }
    }
    let (tip, r) = (ledger.tip_height(), tx.reference_height);
    if !ledger.reference_in_window(tip, r) {
        return Err(PaymentRefusal::ReferenceOutOfWindow);
    }
    if !ledger.is_eligible_anchor_at(&parsed.anchor, tip, r) {
        return Err(PaymentRefusal::AnchorNotEligible);
    }
    let context = ledger.context_at(parsed.anchor, r).ok_or(PaymentRefusal::ReferenceOutOfWindow)?;
    Ok((parsed, context))
}

/// Whether an admitted entry is still valid for the block on top of the current tip.
fn still_valid(ledger: &Ledger, e: &Entry) -> bool {
    let (tip, r) = (ledger.tip_height(), e.tx.reference_height);
    ledger.reference_in_window(tip, r)
        && ledger.payment_verifier(e.context.protocol_version, e.tx.proof_suite, tip + 1).is_some()
        && ledger.context_at(e.context.anchor, r).as_ref() == Some(&e.context)
        && ledger.is_eligible_anchor_at(&e.context.anchor, tip, r)
        && !e.nullifiers.iter().any(|n| ledger.is_spent(n))
        && !e.handles.iter().any(|h| ledger.registered(h).is_some())
}

/// The address handles a (checked) statement registers.
fn registered_handles(statement: &PaymentStatement) -> Vec<RegistryHandle> {
    statement
        .attachment
        .as_deref()
        .filter(|a| !a.is_empty())
        .and_then(|a| PaymentAttachment::from_bytes(a, statement.chain_id).ok())
        .map(|a| a.registration_handles())
        .unwrap_or_default()
}

pub struct Mempool {
    limits: MempoolLimits,
    entries: HashMap<PaymentId, Entry>,
    pending: HashMap<Digest64, PaymentId>,
    /// Address handles admitted payments register.
    registering: HashMap<RegistryHandle, PaymentId>,
    bytes: usize,
    seq: u64,
    /// Admitted payments still on the Dandelion stem: not in templates.
    embargoed: HashSet<PaymentId>,
    /// Changes with every admission, removal, embargo and fee change: what a template
    /// selection was made from.
    revision: u64,
}

impl Mempool {
    pub fn new(limits: MempoolLimits) -> Self {
        Self { limits, entries: HashMap::new(), pending: HashMap::new(), registering: HashMap::new(), bytes: 0, seq: 0, embargoed: HashSet::new(), revision: 0 }
    }

    /// Changes whenever the set of payments a template may take changes.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The statement and proof digests of `txs`, from admission where a payment is held with
    /// the same bytes, hashed here otherwise (a payment selected without its proof, say).
    pub fn digests_for(&self, txs: &[PaymentTx]) -> Vec<TxDigests> {
        let by_statement: HashMap<&[u8], &Entry> = self.entries.values().map(|e| (e.tx.statement.as_slice(), e)).collect();
        txs.iter()
            .map(|tx| match by_statement.get(tx.statement.as_slice()) {
                Some(e) if e.tx.proof == tx.proof => e.digests,
                _ => TxDigests::of(&tx.statement, &tx.proof),
            })
            .collect()
    }

    /// Mark an admitted payment as on the stem (: kept out of templates) or fluffed.
    /// Returns false if the payment is not in the pool.
    pub fn set_embargoed(&mut self, id: &PaymentId, on: bool) -> bool {
        if !self.entries.contains_key(id) {
            return false;
        }
        let changed = if on { self.embargoed.insert(*id) } else { self.embargoed.remove(id) };
        if changed {
            self.revision += 1;
        }
        true
    }

    pub fn is_embargoed(&self, id: &PaymentId) -> bool {
        self.embargoed.contains(id)
    }

    /// An admitted payment.
    pub fn get(&self, id: &PaymentId) -> Option<&PaymentTx> {
        self.entries.get(id).map(|e| &e.tx)
    }

    /// An admitted payment that is off the stem: one this node announces and sends on request.
    pub fn get_fluffed(&self, id: &PaymentId) -> Option<&PaymentTx> {
        self.get(id).filter(|_| !self.embargoed.contains(id))
    }

    /// Every admitted payment with its statement and proof digests, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = (&PaymentTx, &TxDigests)> {
        self.entries.values().map(|e| (&e.tx, &e.digests))
    }

    pub fn limits(&self) -> &MempoolLimits {
        &self.limits
    }

    /// Set the minimum relay fee rate (atoms per MiB; `z0d --min-relay-fee`).
    pub fn set_min_fee_per_mib(&mut self, atoms: u64) {
        self.limits.min_fee_per_mib = atoms;
        self.revision += 1;
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn contains(&self, id: &PaymentId) -> bool {
        self.entries.contains_key(id)
    }

    /// Whether an admitted payment spends `nullifier`.
    pub fn spends(&self, nullifier: &Digest64) -> bool {
        self.pending.contains_key(nullifier)
    }

    /// Ids in template order (fee descending, then arrival).
    pub fn ids(&self) -> Vec<PaymentId> {
        self.ordered().into_iter().map(|(id, _)| *id).collect()
    }

    /// (id, reference height) in template order.
    pub fn entries(&self) -> Vec<(PaymentId, u64)> {
        self.ordered().into_iter().map(|(id, e)| (*id, e.tx.reference_height)).collect()
    }

    /// Fee rate descending (fee per statement + proof byte), then arrival.
    fn ordered(&self) -> Vec<(&PaymentId, &Entry)> {
        let mut v: Vec<_> = self.entries.iter().collect();
        v.sort_by(|a, b| rate_cmp(b.1.fee, b.1.bytes(), a.1.fee, a.1.bytes()).then(a.1.seq.cmp(&b.1.seq)));
        v
    }

    /// Steps 1-7 plus the mempool's own duplicate, pending-nullifier and fee checks (cheap: all
    /// run before the proof is verified).
    pub fn precheck(&self, ledger: &Ledger, tx: PaymentTx) -> Result<Checked, PaymentRefusal> {
        let (parsed, context) = check_against_tip(ledger, &tx, self.limits.max_proof_bytes)?;
        let size = tx.statement.len() + tx.proof.len();
        if parsed.native_fee.atomic() < self.limits.min_fee(size) {
            return Err(PaymentRefusal::FeeTooLow);
        }
        if size > self.limits.max_bytes {
            return Err(PaymentRefusal::MempoolFull);
        }
        let digests = TxDigests::of(&tx.statement, &tx.proof);
        let id = z0_ledger::payment_id_from_digests(&digests.statement, &digests.proof, tx.reference_height, tx.proof_suite);
        if self.entries.contains_key(&id) {
            return Err(PaymentRefusal::Duplicate);
        }
        if parsed.input_nullifiers.iter().any(|n| self.pending.contains_key(n)) {
            return Err(PaymentRefusal::NullifierPending);
        }
        let handles = registered_handles(&parsed);
        if handles.iter().any(|h| self.registering.contains_key(h)) {
            return Err(PaymentRefusal::RegistrationPending);
        }
        Ok(Checked { id, tx, context, digests, nullifiers: parsed.input_nullifiers, handles, fee: parsed.native_fee.atomic() })
    }

    /// Inserts a payment whose proof the caller verified against `checked.context`.
    /// Re-checks against the current tip; evicts lower-fee entries if full.
    pub fn insert(&mut self, ledger: &Ledger, checked: Checked) -> Result<PaymentId, PaymentRefusal> {
        let context = match check_against_tip(ledger, &checked.tx, self.limits.max_proof_bytes) {
            Ok((_, context)) => context,
            Err(PaymentRefusal::ReferenceOutOfWindow) => return Err(PaymentRefusal::ChainChanged),
            Err(e) => return Err(e),
        };
        if context != checked.context {
            return Err(PaymentRefusal::ChainChanged);
        }
        if self.entries.contains_key(&checked.id) {
            return Err(PaymentRefusal::Duplicate);
        }
        if checked.nullifiers.iter().any(|n| self.pending.contains_key(n)) {
            return Err(PaymentRefusal::NullifierPending);
        }
        if checked.handles.iter().any(|h| self.registering.contains_key(h)) {
            return Err(PaymentRefusal::RegistrationPending);
        }
        let size = checked.tx.statement.len() + checked.tx.proof.len();
        if checked.fee < self.limits.min_fee(size) {
            return Err(PaymentRefusal::FeeTooLow);
        }
        if size > self.limits.max_bytes || self.limits.max_entries == 0 {
            return Err(PaymentRefusal::MempoolFull);
        }
        // Decide every eviction before changing anything.
        let mut victims = Vec::new();
        let (mut count, mut bytes) = (self.entries.len(), self.bytes);
        let mut worst_first = self.ordered();
        worst_first.reverse();
        for (id, e) in worst_first {
            if count < self.limits.max_entries && bytes + size <= self.limits.max_bytes {
                break;
            }
            // Only a strictly higher fee rate evicts.
            if rate_cmp(e.fee, e.bytes(), checked.fee, size) != std::cmp::Ordering::Less {
                return Err(PaymentRefusal::MempoolFull);
            }
            victims.push(*id);
            count -= 1;
            bytes -= e.bytes();
        }
        for id in victims {
            self.remove(&id);
        }
        self.seq += 1;
        let entry = Entry { tx: checked.tx, digests: checked.digests, context: checked.context, nullifiers: checked.nullifiers, handles: checked.handles, fee: checked.fee, seq: self.seq };
        for n in &entry.nullifiers {
            self.pending.insert(*n, checked.id);
        }
        for h in &entry.handles {
            self.registering.insert(*h, checked.id);
        }
        self.bytes += entry.bytes();
        self.entries.insert(checked.id, entry);
        self.revision += 1;
        Ok(checked.id)
    }

    fn remove(&mut self, id: &PaymentId) {
        self.embargoed.remove(id);
        self.revision += 1;
        if let Some(e) = self.entries.remove(id) {
            self.bytes -= e.bytes();
            for n in &e.nullifiers {
                self.pending.remove(n);
            }
            for h in &e.handles {
                self.registering.remove(h);
            }
        }
    }

    /// Payments for a block on top of the ledger tip: still valid, disjoint nullifiers, within
    /// the block payment limit and the template byte budget; fee descending, then arrival.
    pub fn select(&self, ledger: &Ledger) -> Vec<PaymentTx> {
        self.select_counting(ledger, |_| false)
    }

    /// As `select`, counting the payments `folded` names by their statements alone: their
    /// proofs leave the block under a root proof.
    pub fn select_counting(&self, ledger: &Ledger, folded: impl Fn(&PaymentTx) -> bool) -> Vec<PaymentTx> {
        let mut out = Vec::new();
        let mut used = HashSet::new();
        let mut used_outputs: HashSet<Digest64> = HashSet::new();
        let mut bytes = 0usize;
        // Registrations a block may still take (the ledger refuses a block above the limit).
        let mut registrations_left = ledger.registry_params().map_or(0, |p| p.max_per_block as usize);
        for (id, e) in self.ordered() {
            if out.len() == MAX_BLOCK_PAYMENTS {
                break;
            }
            if self.embargoed.contains(id) || e.handles.len() > registrations_left {
                continue;
            }
            let size = if folded(&e.tx) { e.tx.statement.len() } else { e.bytes() };
            if bytes + size > self.limits.template_bytes
                || !still_valid(ledger, e)
                || e.nullifiers.iter().any(|n| used.contains(n))
            {
                continue;
            }
            // Never put two payments creating the same note commitment, or one that already
            // exists on chain, into a template: the ledger would refuse the whole block.
            let outs: Vec<Digest64> = PaymentStatement::from_bytes(&e.tx.statement)
                .map(|s| s.outputs.iter().map(|o| o.commitment).collect())
                .unwrap_or_default();
            if outs.iter().any(|c| used_outputs.contains(c) || ledger.has_commitment(c)) {
                continue;
            }
            used_outputs.extend(outs);
            registrations_left -= e.handles.len();
            used.extend(e.nullifiers.iter().copied());
            bytes += size;
            out.push(e.tx.clone());
        }
        out
    }

    /// Drop every entry that is mined, expired or no longer valid on top of the current tip
    /// (after a new tip, a reorg or a finality change). Returns how many were dropped.
    pub fn prune(&mut self, ledger: &Ledger) -> usize {
        let stale: Vec<PaymentId> = self.entries.iter().filter(|(_, e)| !still_valid(ledger, e)).map(|(id, _)| *id).collect();
        for id in &stale {
            self.remove(id);
        }
        stale.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Sha3_512};
    use std::sync::OnceLock;
    use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
    use z0_relation::{output_encryption_context, PaymentOutput, WalletKeys};

    const CHAIN: [u8; 32] = [0x31; 32];
    const TAG: [u8; 32] = [0x42; 32];
    const WINDOW: u64 = 3;

    /// TEST DOUBLE: accepts a proof iff it equals SHA3-512(statement || context bytes).
    struct ContextBound;
    fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
        let mut h = Sha3_512::new();
        h.update(statement);
        h.update(z0_ledger::encode_context(c));
        h.finalize().to_vec()
    }
    impl PaymentProofVerifier for ContextBound {
        fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
            (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "bad proof".into())
        }
    }
    struct NoRewards;
    impl RewardPolicy for NoRewards {
        fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
            Ok(0)
        }
    }

    fn ledger() -> Ledger {
        let params = ChainParams { chain_id: CHAIN, protocol_version: 1, validation_tag: TAG, anchor_window: 100, payment_window: WINDOW };
        Ledger::new(params, [0; 64], Box::new(ContextBound), Box::new(NoRewards))
    }

    /// Extend the tip with a block that also creates a note, so the origin tree moves on.
    fn extend(l: &mut Ledger, n: u8, payments: Vec<PaymentTx>) {
        let tip = l.tip_id();
        let body = BlockBody { header_commitment: [n; 64], reward_outputs: vec![[0xE0 ^ n; 64]], payments, reward_openings: vec![], aggregate: None };
        l.accept_block(tip, body).unwrap();
    }

    fn statement(anchor: Digest64, nullifiers: &[u8], fee: u64) -> Vec<u8> {
        static KEY: OnceLock<Vec<u8>> = OnceLock::new();
        let key = KEY.get_or_init(|| WalletKeys::generate().unwrap().recipient_key().public_key().to_vec());
        let c = [0xC0 + nullifiers[0]; 64];
        let ctx = output_encryption_context(CHAIN, 1, TAG, 0, &c).unwrap();
        PaymentStatement {
            chain_id: CHAIN,
            protocol_version: 1,
            validation_tag: TAG,
            anchor,
            input_nullifiers: nullifiers.iter().map(|n| [*n; 64]).collect(),
            outputs: vec![PaymentOutput { commitment: c, envelope: z0_crypto::seal(key, &ctx, &[7u8; 410]).unwrap() }],
            native_fee: z0_core::Amount::from_atomic(fee),
            attachment: None,
        }
        .canonical_bytes()
        .unwrap()
    }

    /// A payment proven now (reference height = tip), anchored at genesis.
    fn tx(l: &Ledger, nullifiers: &[u8], fee: u64) -> PaymentTx {
        let anchor = l.note_root_at(0).unwrap();
        let statement = statement(anchor, nullifiers, fee);
        let proof = proof_for(&statement, &l.expected_context(anchor));
        PaymentTx { statement, proof, reference_height: l.tip_height(), proof_suite: z0_ledger::DEFAULT_PROOF_SUITE }
    }

    /// Admit like the node does: precheck, verify against the bound context, insert.
    fn admit_tx(pool: &mut Mempool, l: &Ledger, tx: PaymentTx) -> Result<PaymentId, PaymentRefusal> {
        let checked = pool.precheck(l, tx)?;
        ContextBound.verify(&checked.tx.statement, &checked.tx.proof, &checked.context).map_err(PaymentRefusal::Proof)?;
        pool.insert(l, checked)
    }

    fn admit(pool: &mut Mempool, l: &Ledger, nullifiers: &[u8], fee: u64) -> Result<PaymentId, PaymentRefusal> {
        admit_tx(pool, l, tx(l, nullifiers, fee))
    }

    #[test]
    fn refusals_before_verification() {
        let mut l = ledger();
        extend(&mut l, 1, vec![]);
        let mut pool = Mempool::new(MempoolLimits::default());
        let anchor = l.note_root_at(0).unwrap();
        let mut long = tx(&l, &[1], 3);
        long.statement.push(0);
        assert!(matches!(pool.precheck(&l, long), Err(PaymentRefusal::StatementDecode | PaymentRefusal::NotCanonical)));
        let mut foreign = tx(&l, &[1], 3);
        foreign.statement = statement([9; 64], &[1], 3);
        assert_eq!(pool.precheck(&l, foreign).err(), Some(PaymentRefusal::AnchorNotEligible));
        assert_eq!(pool.precheck(&l, tx(&l, &[2, 2], 3)).err(), Some(PaymentRefusal::NullifierRepeated));
        let mut ahead = tx(&l, &[1], 3);
        ahead.reference_height = 2;
        assert_eq!(pool.precheck(&l, ahead).err(), Some(PaymentRefusal::ReferenceOutOfWindow));
        let small = Mempool::new(MempoolLimits { max_proof_bytes: 8, ..Default::default() });
        let mut big = tx(&l, &[1], 3);
        big.proof = vec![0; 9];
        assert_eq!(small.precheck(&l, big).err(), Some(PaymentRefusal::ProofTooLarge));
        // A proof for the right statement but another reference height's context.
        let mut wrong = tx(&l, &[1], 3);
        wrong.proof = proof_for(&wrong.statement, &l.context_at(anchor, 0).unwrap());
        assert!(matches!(admit_tx(&mut pool, &l, wrong), Err(PaymentRefusal::Proof(_))));
        // Duplicate (same bytes; sealing is randomized, so reuse them) and pending conflict.
        let t = tx(&l, &[1], 3);
        admit_tx(&mut pool, &l, t.clone()).unwrap();
        assert_eq!(pool.precheck(&l, t).err(), Some(PaymentRefusal::Duplicate));
        assert_eq!(admit(&mut pool, &l, &[1], 4).err(), Some(PaymentRefusal::NullifierPending));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn outputs_that_duplicate_an_existing_note_are_refused() {
        let mut l = ledger();
        // Block 1's reward output is [0xE0 ^ 1; 64] = [0xE1; 64]; a payment whose first
        // nullifier byte is 0x21 creates the same commitment ([0xC0 + 0x21; 64]).
        extend(&mut l, 1, vec![]);
        assert!(l.has_commitment(&[0xE1; 64]));
        let mut pool = Mempool::new(MempoolLimits::default());
        assert_eq!(pool.precheck(&l, tx(&l, &[0x21], 1)).err(), Some(PaymentRefusal::DuplicateCommitment));
        // A fresh commitment is admitted as before.
        assert!(admit(&mut pool, &l, &[0x22], 1).is_ok());
    }

    #[test]
    fn valid_payments_survive_new_tips_until_the_window_ends() {
        let mut l = ledger();
        let mut pool = Mempool::new(MempoolLimits::default());
        admit(&mut pool, &l, &[1], 3).unwrap(); // reference height 0
        for n in 1..=WINDOW {
            extend(&mut l, n as u8, vec![]);
            assert_eq!(pool.prune(&l), 0, "still valid at parent {n}");
            assert_eq!(pool.select(&l).len(), 1);
        }
        // Parent WINDOW + 1: the reference is too old.
        extend(&mut l, 9, vec![]);
        assert!(pool.select(&l).is_empty());
        assert_eq!(pool.prune(&l), 1);
        assert!(pool.is_empty() && pool.bytes() == 0);
    }

    #[test]
    fn selected_old_reference_connects_and_mined_entries_are_pruned() {
        let mut l = ledger();
        let mut pool = Mempool::new(MempoolLimits::default());
        admit(&mut pool, &l, &[1], 3).unwrap();
        extend(&mut l, 1, vec![]);
        extend(&mut l, 2, vec![]);
        admit(&mut pool, &l, &[2], 5).unwrap(); // reference height 2
        let picked = pool.select(&l);
        assert_eq!(picked.len(), 2);
        assert_eq!(picked[0].reference_height, 2, "higher fee first");
        assert_eq!(picked[1].reference_height, 0);
        extend(&mut l, 3, picked);
        assert_eq!(l.total_fees(), 8);
        assert_eq!(pool.prune(&l), 2);
    }

    #[test]
    fn spent_elsewhere_is_refused_and_pruned() {
        let mut l = ledger();
        let mut pool = Mempool::new(MempoolLimits::default());
        let other = tx(&l, &[1], 3);
        admit(&mut pool, &l, &[1], 3).unwrap();
        admit(&mut pool, &l, &[2], 3).unwrap();
        // A different payment with the same nullifier is mined elsewhere.
        extend(&mut l, 1, vec![other]);
        assert_eq!(pool.prune(&l), 1);
        assert_eq!(pool.len(), 1);
        assert_eq!(admit(&mut pool, &l, &[1], 3).err(), Some(PaymentRefusal::NullifierSpent));
    }

    #[test]
    fn chain_change_during_verification_is_refused_only_if_it_touches_the_reference() {
        let mut l = ledger();
        let mut pool = Mempool::new(MempoolLimits::default());
        // A new tip during verification: still inside the window, the context is unchanged.
        let checked = pool.precheck(&l, tx(&l, &[1], 3)).unwrap();
        extend(&mut l, 1, vec![]);
        pool.insert(&l, checked).unwrap();
        // The window passes during verification.
        let checked = pool.precheck(&l, tx(&l, &[2], 3)).unwrap();
        for n in 2..=2 + WINDOW as u8 {
            extend(&mut l, n, vec![]);
        }
        assert_eq!(pool.insert(&l, checked).err(), Some(PaymentRefusal::ChainChanged));
    }

    #[test]
    fn eviction_by_fee_and_bytes() {
        let l = ledger();
        let mut pool = Mempool::new(MempoolLimits { max_entries: 2, ..Default::default() });
        let low = admit(&mut pool, &l, &[1], 1).unwrap();
        let mid = admit(&mut pool, &l, &[2], 2).unwrap();
        // Equal or lower fee than the worst entry: refused, nothing evicted.
        assert_eq!(admit(&mut pool, &l, &[3], 1).err(), Some(PaymentRefusal::MempoolFull));
        assert_eq!(pool.len(), 2);
        let high = admit(&mut pool, &l, &[4], 5).unwrap();
        assert!(!pool.contains(&low) && pool.contains(&mid) && pool.contains(&high));
        assert_eq!(pool.ids(), vec![high, mid]);
        // The evicted entry's nullifier is no longer pending.
        admit(&mut pool, &l, &[1], 9).unwrap();
        assert_eq!(pool.len(), 2);

        // Byte bound: room for exactly two entries of this size.
        let one = {
            let mut p = Mempool::new(MempoolLimits::default());
            admit(&mut p, &l, &[1], 1).unwrap();
            p.bytes()
        };
        let mut pool = Mempool::new(MempoolLimits { max_bytes: 2 * one + one / 2, ..Default::default() });
        admit(&mut pool, &l, &[1], 1).unwrap();
        admit(&mut pool, &l, &[2], 1).unwrap();
        assert_eq!(admit(&mut pool, &l, &[3], 1).err(), Some(PaymentRefusal::MempoolFull));
        admit(&mut pool, &l, &[3], 2).unwrap();
        assert_eq!(pool.len(), 2);
        assert!(pool.bytes() <= 2 * one + one / 2);
    }

    #[test]
    fn eviction_is_by_fee_rate_and_the_minimum_relay_fee_is_checked_before_the_proof() {
        let l = ledger();
        let mut pool = Mempool::new(MempoolLimits { max_entries: 2, ..Default::default() });
        let small = admit(&mut pool, &l, &[1], 10).unwrap();
        // Same fee, one more nullifier: a larger payment, so a lower fee rate.
        let large = admit(&mut pool, &l, &[2, 3], 10).unwrap();
        assert_eq!(pool.ids(), vec![small, large], "templates take the higher rate first");
        // Full: an equal rate to the worst entry is refused, a higher one evicts it.
        assert_eq!(admit(&mut pool, &l, &[4, 5], 10).err(), Some(PaymentRefusal::MempoolFull));
        let c = admit(&mut pool, &l, &[6], 10).unwrap();
        assert!(pool.contains(&small) && pool.contains(&c) && !pool.contains(&large));
        assert!(!pool.spends(&[2; 64]), "the evicted entry's nullifiers are released");

        // Default: no fee floor, so the wallet's default `zero` fee tier is admitted.
        assert_eq!(MempoolLimits::default().min_fee_per_mib, 0);
        let mut pool = Mempool::new(MempoolLimits::default());
        admit(&mut pool, &l, &[7], 0).unwrap();
        // With a floor, a payment below it is refused by the precheck (no proof verification).
        let mut pool = Mempool::new(MempoolLimits { min_fee_per_mib: 1 << 30, ..Default::default() });
        let t = tx(&l, &[8], 3);
        let need = pool.limits().min_fee(t.statement.len() + t.proof.len());
        assert!(need > 3);
        assert_eq!(pool.precheck(&l, t).err(), Some(PaymentRefusal::FeeTooLow));
        admit(&mut pool, &l, &[9], need).unwrap();
        // A chain with a block byte limit bounds the pool by blocks' worth of bytes.
        let limits = z0_ledger::BlockLimits { max_block_bytes: Some(32 << 20), ..Default::default() };
        let m = MempoolLimits::for_block_limits(&limits);
        assert_eq!((m.max_bytes, m.template_bytes), (MEMPOOL_BLOCKS * (32 << 20), 32 << 20));
    }

    #[test]
    fn select_respects_template_budget() {
        let l = ledger();
        let mut pool = Mempool::new(MempoolLimits::default());
        admit(&mut pool, &l, &[1], 1).unwrap();
        admit(&mut pool, &l, &[2], 7).unwrap();
        let one = pool.bytes() / 2;
        assert_eq!(pool.select(&l).len(), 2);
        pool.limits.template_bytes = one;
        let picked = pool.select(&l);
        assert_eq!(picked.len(), 1);
        assert_eq!(PaymentStatement::from_bytes(&picked[0].statement).unwrap().native_fee.atomic(), 7);
    }

    #[test]
    fn folded_payments_are_counted_without_their_proofs() {
        let l = ledger();
        let mut pool = Mempool::new(MempoolLimits::default());
        admit(&mut pool, &l, &[1], 1).unwrap();
        admit(&mut pool, &l, &[2], 7).unwrap();
        pool.limits.template_bytes = pool.bytes() - 1;
        assert_eq!(pool.select(&l).len(), 1);
        // Without proofs both statements fit the same budget.
        assert_eq!(pool.select_counting(&l, |_| true).len(), 2);
        assert_eq!(pool.select_counting(&l, |_| false), pool.select(&l));
    }

    #[test]
    fn embargoed_payments_stay_out_of_templates_until_fluffed() {
        let l = ledger();
        let mut pool = Mempool::new(MempoolLimits::default());
        let a = admit(&mut pool, &l, &[1], 1).unwrap();
        let b = admit(&mut pool, &l, &[2], 7).unwrap();
        assert!(pool.set_embargoed(&b, true));
        assert!(!pool.set_embargoed(&[9; 64], true), "not in the pool");
        let picked = pool.select(&l);
        assert_eq!(picked.len(), 1);
        assert_eq!(payment_id(&picked[0]), a);
        assert!(pool.spends(&[2; 64]), "an embargoed payment still holds its nullifiers");
        assert!(pool.get(&b).is_some() && pool.is_embargoed(&b));
        pool.set_embargoed(&b, false);
        assert_eq!(pool.select(&l).len(), 2);
    }
}
