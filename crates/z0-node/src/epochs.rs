//! Epoch roots on the node: the root packages a node holds, the check of a block in digest form
//! against the root of its epoch, and the dev root kind.
//!
//! A package is a root with what it attests: the block ids of the epoch with their entries
//! (kind, suite, statement digest and context of every attested proof) and the statement of
//! every entry. A node verifies a package as soon as it has it, from the package alone. A block
//! of the epoch is then taken in digest form only if every payment proof it drops is among the
//! payment entries listed for its id, in order, with the contexts the ledger is about to hand
//! their verifiers; its stake proofs come with it and are verified as usual. Every other block, and
//! every block of an epoch without a verified root, comes whole. Nothing is taken on trust and
//! checked later, so nothing is ever undone: a root that does not match a block only ends the
//! digest form for the rest of its epoch.
//!
//! Package encoding: `u32` length and the root (`EpochRoot::encode`), `u32` block count (the
//! epoch length), then per block its id, a `u32` entry count and per entry: kind `u8`, suite
//! `u16`, statement digest, `u32` length and context, `u32` length and statement. Integers are
//! big-endian; decoding is exact.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha3::{Digest, Sha3_512};
use z0_ledger::epoch::{EpochBlock, EpochEntry, EpochLeafKey, EpochRoot, EpochRootProver, EpochRootVerifier, EpochRules, PAYMENT, ROOT_VERSION};
use z0_ledger::{BlockId, ChainParams};
use z0_relation::Digest64;

use crate::node::lock_node;

/// Directory of the held packages, under the node directory: one `<start>.root` per epoch.
pub const DIR: &str = "epochs";

/// Largest package taken from a peer or a file.
pub const MAX_PACKAGE_BYTES: usize = 32 << 20;
const MAX_CONTEXT_BYTES: usize = 4096;
const MAX_STATEMENT_BYTES: usize = 1 << 20;

/// Blocks per epoch: one day at 30 s on main and test, short on dev.
pub const LENGTH: u64 = 2880;
pub const DEV_LENGTH: u64 = 20;
/// Blocks below the tip before an epoch counts as final while finality does not run.
pub const FINAL_DEPTH: u64 = 1440;
pub const DEV_FINAL_DEPTH: u64 = 5;

/// The root suite of the dev kind, and the largest proof the real kind may have.
pub const DEV_ROOT_SUITE: u16 = 0xD0;
const DEV_DOMAIN: &[u8] = b"z0.node.dev-epoch-root.v1";

/// A root with the blocks and statements it attests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub root: EpochRoot,
    pub blocks: Vec<EpochBlock>,
    /// The statement of every entry, in block order.
    pub statements: Vec<Vec<u8>>,
}

impl Package {
    pub fn encode(&self) -> Vec<u8> {
        let root = self.root.encode();
        let mut out = Vec::with_capacity(root.len() + 8 + self.blocks.len() * 68 + self.statements.iter().map(|s| s.len() + 300).sum::<usize>());
        out.extend_from_slice(&(root.len() as u32).to_be_bytes());
        out.extend_from_slice(&root);
        out.extend_from_slice(&(self.blocks.len() as u32).to_be_bytes());
        let mut statements = self.statements.iter();
        for b in &self.blocks {
            out.extend_from_slice(&b.id);
            out.extend_from_slice(&(b.entries.len() as u32).to_be_bytes());
            for e in &b.entries {
                out.push(e.kind);
                out.extend_from_slice(&e.suite.to_be_bytes());
                out.extend_from_slice(&e.statement);
                out.extend_from_slice(&(e.context.len() as u32).to_be_bytes());
                out.extend_from_slice(&e.context);
                let s = statements.next().map(Vec::as_slice).unwrap_or_default();
                out.extend_from_slice(&(s.len() as u32).to_be_bytes());
                out.extend_from_slice(s);
            }
        }
        out
    }

    /// Inverse of [`encode`](Self::encode); `None` for anything else.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PACKAGE_BYTES {
            return None;
        }
        let mut r = Cursor(bytes);
        let len = r.u32()? as usize;
        let root = EpochRoot::decode(r.take(len)?)?;
        let count = r.u32()? as u64;
        if count != root.end.checked_sub(root.start)? {
            return None;
        }
        let (mut blocks, mut statements) = (Vec::new(), Vec::new());
        for height in root.start..root.end {
            let id: BlockId = r.take(64)?.try_into().ok()?;
            let n = r.u32()? as usize;
            let mut entries = Vec::with_capacity(n.min(r.0.len() / 80));
            for _ in 0..n {
                let kind = r.take(1)?[0];
                let suite = u16::from_be_bytes(r.take(2)?.try_into().ok()?);
                let statement: Digest64 = r.take(64)?.try_into().ok()?;
                let len = r.u32()? as usize;
                let context = r.take(len.min(MAX_CONTEXT_BYTES + 1)).filter(|c| c.len() <= MAX_CONTEXT_BYTES)?.to_vec();
                let len = r.u32()? as usize;
                let bytes = r.take(len).filter(|s| s.len() <= MAX_STATEMENT_BYTES)?;
                if Sha3_512::digest(bytes).as_slice() != statement {
                    return None;
                }
                statements.push(bytes.to_vec());
                entries.push(EpochEntry { kind, suite, statement, context });
            }
            blocks.push(EpochBlock { height, id, entries });
        }
        (r.0.is_empty() && statements.len() as u64 == u64::from(root.count)).then_some(Self { root, blocks, statements })
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = b;
        Some(a)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
}

/// A verified package: its bytes to serve, and every block id of the epoch with the entries it
/// attests for that block.
struct Held {
    bytes: Arc<Vec<u8>>,
    claims: HashMap<BlockId, Vec<EpochEntry>>,
}

/// The epoch roots of a node: the rules of its network (none: no roots), the verified
/// packages it holds and the epochs whose root did not match the chain.
pub struct EpochRoots {
    rules: Option<EpochRules>,
    params: ChainParams,
    final_depth: u64,
    dir: Option<PathBuf>,
    held: Mutex<BTreeMap<u64, Held>>,
    failed: Mutex<BTreeSet<u64>>,
}

impl EpochRoots {
    /// Roots under `rules`, with the packages in `dir`/[`DIR`] that still verify.
    pub fn new(rules: Option<EpochRules>, params: ChainParams, final_depth: u64, dir: Option<&Path>) -> Self {
        let roots = Self { rules, params, final_depth, dir: dir.map(|d| d.join(DIR)), held: Mutex::default(), failed: Mutex::default() };
        if let (Some(d), true) = (&roots.dir, roots.enabled()) {
            for entry in std::fs::read_dir(d).into_iter().flatten().flatten() {
                let name = entry.file_name();
                let Some(start) = name.to_str().and_then(|n| n.strip_suffix(".root")).and_then(|n| n.parse::<u64>().ok()) else { continue };
                match std::fs::read(entry.path()).map_err(|e| e.to_string()).and_then(|b| roots.verify(&b)) {
                    Ok((s, held)) if s == start => {
                        roots.held.lock().unwrap().insert(s, held);
                    }
                    Ok(_) => eprintln!("z0d: epoch root {}: not the epoch its name says; ignored", entry.path().display()),
                    Err(e) => eprintln!("z0d: epoch root {}: {e}; ignored", entry.path().display()),
                }
            }
        }
        roots
    }

    /// No roots: what a network without epoch rules has.
    pub fn off(params: ChainParams) -> Self {
        Self::new(None, params, FINAL_DEPTH, None)
    }

    pub fn enabled(&self) -> bool {
        self.rules.is_some()
    }

    pub fn rules(&self) -> Option<&EpochRules> {
        self.rules.as_ref()
    }

    pub fn length(&self) -> u64 {
        self.rules.as_ref().map_or(0, |r| r.length)
    }

    /// The first height of the epoch of `height`, and the first height after it.
    pub fn epoch_of(&self, height: u64) -> Option<(u64, u64)> {
        self.rules.as_ref().map(|r| r.epoch_of(height))
    }

    /// The highest height under which epochs are final: the finalized height while finality
    /// runs, otherwise [`FINAL_DEPTH`] below the tip.
    pub fn final_height(&self, tip: u64, finalized: u64) -> u64 {
        if finalized > 0 {
            finalized
        } else {
            tip.saturating_sub(self.final_depth)
        }
    }

    fn verify(&self, bytes: &[u8]) -> Result<(u64, Held), String> {
        let rules = self.rules.as_ref().ok_or("this network has no epoch roots")?;
        let p = Package::decode(bytes).ok_or("the package does not decode")?;
        let mut offsets = Vec::with_capacity(p.blocks.len());
        let mut before = 0usize;
        for b in &p.blocks {
            offsets.push(before);
            before += b.entries.len();
        }
        let statement = |h: u64, i: usize| {
            let k = usize::try_from(h.checked_sub(p.root.start)?).ok()?;
            p.statements.get(offsets.get(k)? + i).cloned()
        };
        rules.check(&self.params, &p.root, &p.blocks, &statement).map_err(|e| format!("{e:?}"))?;
        let claims = p.blocks.iter().map(|b| (b.id, b.entries.clone())).collect();
        Ok((p.root.start, Held { bytes: Arc::new(bytes.to_vec()), claims }))
    }

    /// Verify `bytes` as a package and hold it; it is stored if this node has a directory.
    /// Returns the epoch's first height.
    pub fn accept(&self, bytes: &[u8]) -> Result<u64, String> {
        let (start, held) = self.verify(bytes)?;
        if let Some(d) = &self.dir {
            let path = d.join(format!("{start}.root"));
            let tmp = d.join(format!("{start}.root.tmp"));
            std::fs::create_dir_all(d)
                .and_then(|_| std::fs::write(&tmp, bytes))
                .and_then(|_| std::fs::rename(&tmp, &path))
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        self.failed.lock().unwrap().remove(&start);
        self.held.lock().unwrap().insert(start, held);
        Ok(start)
    }

    /// The package of the epoch starting at `start`, if held.
    pub fn package(&self, start: u64) -> Option<Arc<Vec<u8>>> {
        self.held.lock().unwrap().get(&start).map(|h| h.bytes.clone())
    }

    pub fn holds(&self, start: u64) -> bool {
        self.held.lock().unwrap().contains_key(&start)
    }

    /// The first heights of the epochs whose package is held.
    pub fn held(&self) -> Vec<u64> {
        self.held.lock().unwrap().keys().copied().collect()
    }

    /// Whether the root of the epoch of `height` is still to be found: roots are on, none is
    /// held and none failed.
    pub fn wanted(&self, height: u64) -> Option<u64> {
        let (start, _) = self.epoch_of(height)?;
        (!self.holds(start) && !self.failed.lock().unwrap().contains(&start)).then_some(start)
    }

    /// Whether the root of the epoch of `height` did not match the chain ([`fail`](Self::fail)).
    pub fn failed(&self, height: u64) -> bool {
        self.epoch_of(height).is_some_and(|(start, _)| self.failed.lock().unwrap().contains(&start))
    }

    /// The entries the held root of the epoch of `height` attests for block `id`: `Some` (maybe
    /// empty) if a root is held for that epoch.
    pub fn claims(&self, height: u64, id: &BlockId) -> Option<Vec<EpochEntry>> {
        let (start, _) = self.epoch_of(height)?;
        let held = self.held.lock().unwrap();
        held.get(&start).map(|h| h.claims.get(id).cloned().unwrap_or_default())
    }

    /// Whether a held root lists block `id` in the epoch of `height`: the block is on the chain
    /// that root attests.
    pub fn attests(&self, height: u64, id: &BlockId) -> bool {
        let Some((start, _)) = self.epoch_of(height) else { return false };
        self.held.lock().unwrap().get(&start).is_some_and(|h| h.claims.contains_key(id))
    }

    /// The root of the epoch starting at `start` did not match the chain: drop it, and take
    /// that epoch's blocks whole from now on.
    pub fn fail(&self, start: u64) {
        self.held.lock().unwrap().remove(&start);
        self.failed.lock().unwrap().insert(start);
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_file(d.join(format!("{start}.root")));
        }
    }

    /// The package of `blocks` (one epoch of the active chain, recorded by the ledger) with
    /// the entries the rules cover, proved by `prover`. `statement(height, digest)` and
    /// `proof(height, digest)` read an entry's statement and proof from the block store.
    pub fn produce(
        &self,
        blocks: Vec<EpochBlock>,
        prover: &dyn EpochRootProver,
        statement: &dyn Fn(u64, &Digest64) -> Option<Vec<u8>>,
        proof: &dyn Fn(u64, &Digest64) -> Option<Vec<u8>>,
    ) -> Result<Package, String> {
        let rules = self.rules.as_ref().ok_or("this network has no epoch roots")?;
        let blocks: Vec<EpochBlock> = blocks
            .into_iter()
            .map(|mut b| {
                b.entries.retain(|e| e.kind == PAYMENT);
                b
            })
            .collect();
        if let Some((b, e)) = blocks.iter().flat_map(|b| b.entries.iter().map(move |e| (b, e))).find(|(_, e)| rules.leaf_key(e.kind, e.suite).is_none()) {
            return Err(format!("block {} has a payment of suite {}, which no root key covers", b.height, e.suite));
        }
        let (digest, count) = rules.statement_digest(&self.params, &blocks).map_err(|e| format!("{e:?}"))?;
        let entries: Vec<&EpochEntry> = blocks.iter().flat_map(|b| &b.entries).collect();
        let place: Vec<u64> = blocks.iter().flat_map(|b| b.entries.iter().map(move |_| b.height)).collect();
        let statements = entries.iter().zip(&place).map(|(e, h)| statement(*h, &e.statement).ok_or(format!("no statement at height {h}"))).collect::<Result<Vec<_>, _>>()?;
        let proofs = entries.iter().zip(&place).map(|(e, h)| proof(*h, &e.statement).ok_or(format!("no proof at height {h}"))).collect::<Result<Vec<_>, _>>()?;
        let root_proof = prover.prove(&digest, &entries, &statements, &proofs)?;
        let (first, last) = (blocks.first().ok_or("an empty epoch")?, blocks.last().ok_or("an empty epoch")?);
        let root = EpochRoot { version: ROOT_VERSION, root_suite: rules.root_suite, start: first.height, end: last.height + 1, last: last.id, count, proof: root_proof };
        Ok(Package { root, blocks, statements })
    }
}

/// Roots for every epoch of `node` that became final since `next` (the first epoch start not
/// looked at yet), made by `prover` and held. An epoch whose blocks were not all recorded (the
/// node connected some of them before it recorded) or whose proofs are gone is skipped.
/// Returns the next epoch start to look at, and what was made or skipped.
pub fn produce_final(node: &Mutex<crate::node::Node>, prover: &dyn EpochRootProver, mut next: u64) -> (u64, Vec<Result<u64, String>>) {
    let epochs = lock_node(node).epochs();
    let length = epochs.length();
    let mut out = Vec::new();
    if length == 0 {
        return (next, out);
    }
    loop {
        let (start, end) = (next, next + length);
        let blocks = {
            let mut n = lock_node(node);
            if end - 1 > epochs.final_height(n.height(), n.finalized_height()) {
                break;
            }
            n.take_epoch_blocks(start, end)
        };
        next = end;
        let Some(blocks) = blocks.filter(|_| !epochs.holds(start)) else { continue };
        let heights: BTreeSet<u64> = blocks.iter().filter(|b| b.entries.iter().any(|e| e.kind == PAYMENT)).map(|b| b.height).collect();
        let mut txs: HashMap<(u64, Digest64), (Vec<u8>, Vec<u8>)> = HashMap::new();
        for h in heights {
            let stored = lock_node(node).best_block_whole(h);
            for tx in stored.and_then(|b| z0_ledger::decode_block_body(&b.body)).map(|(body, _)| body.payments).unwrap_or_default() {
                txs.insert((h, Sha3_512::digest(&tx.statement).into()), (tx.statement, tx.proof));
            }
        }
        let statement = |h: u64, d: &Digest64| txs.get(&(h, *d)).map(|t| t.0.clone());
        let proof = |h: u64, d: &Digest64| txs.get(&(h, *d)).map(|t| t.1.clone()).filter(|p| !p.is_empty());
        let made = epochs.produce(blocks, prover, &statement, &proof).and_then(|p| epochs.accept(&p.encode()));
        out.push(made.map_err(|e| format!("epoch {start}: {e}")));
    }
    (next, out)
}

/// The payment entries a block in digest form drops, as its own chain would record them, or
/// `None` if it drops anything else (a stake proof) or a context is unknown. `context(i)` is the
/// encoded context of payment `i`.
pub fn dropped_payments(
    payments: &[z0_ledger::PaymentTx],
    stake: &[z0_ledger::StakeTx],
    digest: &z0_ledger::BodyDigest,
    context: &dyn Fn(usize) -> Option<Vec<u8>>,
) -> Option<Vec<EpochEntry>> {
    let empty: Digest64 = Sha3_512::digest([]).into();
    if drops_stake(stake, digest) {
        return None;
    }
    let mut out = Vec::new();
    for (i, (tx, d)) in payments.iter().zip(&digest.payments).enumerate() {
        if tx.proof.is_empty() && d.proof != empty {
            out.push(EpochEntry { kind: PAYMENT, suite: tx.proof_suite, statement: d.statement, context: context(i)? });
        }
    }
    Some(out)
}

/// Whether this digest form drops a stake proof. No block sent under an epoch root does
/// ([`crate::stripped::encode_payments`] keeps them), so one that does is the sender's doing,
/// not the root's.
pub fn drops_stake(stake: &[z0_ledger::StakeTx], digest: &z0_ledger::BodyDigest) -> bool {
    let empty: Digest64 = Sha3_512::digest([]).into();
    stake.iter().zip(&digest.stake).any(|(t, d)| t.proof.is_empty() && d.proof != empty)
}

/// Whether every entry of `dropped` (from [`dropped_payments`]) is among the payment entries
/// `claims` lists, in order: a block may keep proofs the root attests, but not drop one the
/// root does not.
pub fn covered(dropped: &[EpochEntry], claims: &[EpochEntry]) -> bool {
    let mut claims = claims.iter().filter(|e| e.kind == PAYMENT);
    dropped.iter().all(|d| claims.by_ref().any(|c| c == d))
}

/// The dev root kind: the proof is a hash of the statement digest. It proves nothing and is
/// only ever used on a dev network.
pub struct DevRoot;

impl DevRoot {
    fn proof(digest: &Digest64) -> Vec<u8> {
        let mut h = Sha3_512::new();
        h.update(DEV_DOMAIN);
        h.update(digest);
        h.finalize().to_vec()
    }

    /// The dev rules: every payment suite of `suites` covered.
    pub fn rules(suites: &[u16]) -> EpochRules {
        let key: Digest64 = Sha3_512::digest(DEV_DOMAIN).into();
        EpochRules {
            root_suite: DEV_ROOT_SUITE,
            length: DEV_LENGTH,
            max_proof_bytes: 64,
            leaves: suites.iter().map(|&suite| EpochLeafKey { stake: false, suite, key }).collect(),
            verifier: Box::new(DevRoot),
        }
    }
}

impl EpochRootVerifier for DevRoot {
    fn verify(&self, digest: &Digest64, _: &[&EpochEntry], _: &dyn Fn(usize) -> Option<Vec<u8>>, proof: &[u8]) -> Result<(), String> {
        (proof == Self::proof(digest).as_slice()).then_some(()).ok_or_else(|| "dev root proof does not match".into())
    }
}

impl EpochRootProver for DevRoot {
    fn prove(&self, digest: &Digest64, _: &[&EpochEntry], _: &[Vec<u8>], _: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        Ok(Self::proof(digest))
    }
}

/// The epoch rules of a network, or `None` when it has none: the dev kind on a dev network,
/// the pinned key package of main and test ([`crate::profile::rules::ER_MAIN`], `ER_TEST`) in
/// a pqzk build when the node has it. This is the one place the pinned keys enter the node.
pub fn rules_for(
    params: &crate::NetworkParams,
    dir: &Path,
    suites: &[(u16, Arc<dyn z0_ledger::PaymentProofVerifier>)],
    stake: &[(u16, Arc<dyn z0_ledger::StakeProofVerifier>)],
) -> Result<Option<EpochRules>, String> {
    if params.is_dev() {
        let mut ids: Vec<u16> = vec![z0_ledger::DEFAULT_PROOF_SUITE];
        ids.extend(suites.iter().map(|(s, _)| *s));
        ids.dedup();
        return Ok(Some(DevRoot::rules(&ids)));
    }
    let pins = match crate::profile::Profile::of(params)? {
        crate::profile::Profile::Main => crate::profile::rules::ER_MAIN,
        crate::profile::Profile::Test => crate::profile::rules::ER_TEST,
        crate::profile::Profile::Dev => None,
    };
    let Some(pins) = pins else { return Ok(None) };
    Ok(real_rules(&pins, dir, suites, stake))
}

/// The rules of the key package `pins` in the node directory `dir`, or `None` (with a line on
/// stderr) when it is not there or does not load: the node then syncs as without roots.
#[cfg(feature = "pqzk")]
fn real_rules(
    pins: &crate::profile::rules::RootKeyPackage,
    dir: &Path,
    suites: &[(u16, Arc<dyn z0_ledger::PaymentProofVerifier>)],
    stake: &[(u16, Arc<dyn z0_ledger::StakeProofVerifier>)],
) -> Option<EpochRules> {
    const MAX_ROOT_PROOF_BYTES: usize = 4 << 20;
    let keys = dir.join(pins.keys);
    if !keys.join("manifest.txt").is_file() {
        eprintln!("z0d: epoch roots {}: no key package in {}; syncing without them", pins.name, keys.display());
        return None;
    }
    let sources = crate::epoch_mixed::LeafSources { payments: suites.iter().cloned().collect(), stake: stake.iter().cloned().collect() };
    match crate::epoch_mixed::load(&keys, pins.manifest_sha3_512, sources) {
        Ok((leaves, verifier)) => Some(EpochRules { root_suite: crate::epoch_mixed::ROOT_SUITE, length: LENGTH, max_proof_bytes: MAX_ROOT_PROOF_BYTES, leaves, verifier }),
        Err(e) => {
            eprintln!("z0d: epoch roots {}: the key package in {} is refused ({e}); syncing without them", pins.name, keys.display());
            None
        }
    }
}

#[cfg(not(feature = "pqzk"))]
fn real_rules(
    pins: &crate::profile::rules::RootKeyPackage,
    _: &Path,
    _: &[(u16, Arc<dyn z0_ledger::PaymentProofVerifier>)],
    _: &[(u16, Arc<dyn z0_ledger::StakeProofVerifier>)],
) -> Option<EpochRules> {
    eprintln!("z0d: epoch roots {}: this build verifies none (built without pqzk); syncing without them", pins.name);
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> ChainParams {
        crate::NetworkParams::dev(1_900_000_000).chain()
    }

    fn package(start: u64, length: u64) -> Package {
        let statement = b"a statement".to_vec();
        let entry = EpochEntry { kind: PAYMENT, suite: 1, statement: Sha3_512::digest(&statement).into(), context: vec![7; 236] };
        let blocks: Vec<EpochBlock> =
            (start..start + length).map(|h| EpochBlock { height: h, id: [h as u8; 64], entries: if h == start + 1 { vec![entry.clone()] } else { vec![] } }).collect();
        let rules = DevRoot::rules(&[1]);
        let (digest, count) = rules.statement_digest(&params(), &blocks).unwrap();
        let root = EpochRoot { version: ROOT_VERSION, root_suite: DEV_ROOT_SUITE, start, end: start + length, last: blocks.last().unwrap().id, count, proof: DevRoot::proof(&digest) };
        Package { root, blocks, statements: vec![statement] }
    }

    #[test]
    fn a_package_round_trips_and_refuses_other_bytes() {
        let p = package(DEV_LENGTH, DEV_LENGTH);
        let bytes = p.encode();
        assert_eq!(Package::decode(&bytes), Some(p.clone()));
        assert_eq!(Package::decode(&bytes[..bytes.len() - 1]), None);
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(Package::decode(&longer), None);
        let mut other = p.clone();
        other.statements[0][0] ^= 1;
        assert_eq!(Package::decode(&other.encode()), None, "a statement that is not the listed digest");
    }

    #[test]
    fn a_verified_package_is_held_and_its_claims_are_per_block() {
        let roots = EpochRoots::new(Some(DevRoot::rules(&[1])), params(), DEV_FINAL_DEPTH, None);
        let p = package(DEV_LENGTH, DEV_LENGTH);
        assert_eq!(roots.wanted(DEV_LENGTH + 3), Some(DEV_LENGTH));
        assert_eq!(roots.accept(&p.encode()), Ok(DEV_LENGTH));
        assert_eq!(roots.wanted(DEV_LENGTH + 3), None);
        assert_eq!(roots.claims(DEV_LENGTH + 1, &p.blocks[1].id).unwrap(), p.blocks[1].entries);
        assert_eq!(roots.claims(DEV_LENGTH + 2, &p.blocks[2].id), Some(vec![]));
        assert_eq!(roots.claims(1, &p.blocks[1].id), None, "another epoch");
        assert!(roots.attests(DEV_LENGTH + 2, &p.blocks[2].id));
        assert!(!roots.attests(DEV_LENGTH + 2, &[9; 64]), "a block of another chain");
        assert!(!roots.attests(1, &p.blocks[1].id));
        roots.fail(DEV_LENGTH);
        assert_eq!(roots.claims(DEV_LENGTH + 1, &p.blocks[1].id), None);
        assert_eq!(roots.wanted(DEV_LENGTH + 3), None, "a failed epoch is synced whole");
    }

    #[test]
    fn a_tampered_package_is_refused() {
        let roots = EpochRoots::new(Some(DevRoot::rules(&[1])), params(), DEV_FINAL_DEPTH, None);
        let mut p = package(0, DEV_LENGTH);
        p.root.proof[0] ^= 1;
        assert!(roots.accept(&p.encode()).is_err());
        let mut p = package(0, DEV_LENGTH);
        p.blocks[1].entries[0].context[0] ^= 1;
        assert!(roots.accept(&p.encode()).is_err(), "another context");
        let mut p = package(0, DEV_LENGTH);
        p.blocks[3].id[0] ^= 1;
        assert!(roots.accept(&p.encode()).is_err(), "another block");
        let p = package(3, DEV_LENGTH);
        assert!(roots.accept(&p.encode()).is_err(), "not an epoch");
        let off = EpochRoots::off(params());
        assert!(off.accept(&package(0, DEV_LENGTH).encode()).is_err());
        assert!(roots.held().is_empty());
    }

    #[test]
    fn only_the_listed_payments_are_covered() {
        let e = |s: u8| EpochEntry { kind: PAYMENT, suite: 2, statement: [s; 64], context: vec![s; 4] };
        let stake = EpochEntry { kind: 3, suite: 2, statement: [9; 64], context: vec![] };
        assert!(covered(&[e(1), e(2)], &[e(1), stake.clone(), e(2)]));
        assert!(covered(&[], &[]));
        assert!(covered(&[e(1)], &[e(1), e(2)]), "a kept proof the root attests");
        assert!(covered(&[], &[e(1)]), "every proof kept");
        assert!(!covered(&[e(1), e(2)], &[e(2), e(1)]), "another order");
        assert!(!covered(&[e(1), e(2)], &[e(1)]), "a payment without its claim");
        assert!(!covered(&[e(1), e(1)], &[e(1), e(2)]), "a dropped proof claimed twice");
        let mut other = e(1);
        other.context[0] ^= 1;
        assert!(!covered(&[e(1)], &[other]), "another context");
    }

    #[test]
    fn statements_are_read_per_block() {
        let roots = EpochRoots::new(Some(DevRoot::rules(&[1])), params(), DEV_FINAL_DEPTH, None);
        let mut p = package(0, DEV_LENGTH);
        let more: Vec<Vec<u8>> = (0..3u8).map(|i| vec![0x51 + i; 9]).collect();
        let entry = |s: &Vec<u8>| EpochEntry { kind: PAYMENT, suite: 1, statement: Sha3_512::digest(s).into(), context: vec![8; 236] };
        p.blocks[3].entries = vec![entry(&more[0]), entry(&more[1])];
        p.blocks[5].entries = vec![entry(&more[2])];
        p.statements = [p.statements[0].clone()].into_iter().chain(more).collect();
        let rules = DevRoot::rules(&[1]);
        let (digest, count) = rules.statement_digest(&params(), &p.blocks).unwrap();
        p.root.count = count;
        p.root.proof = DevRoot::proof(&digest);
        assert_eq!(roots.accept(&p.encode()), Ok(0));
        assert_eq!(roots.claims(5, &p.blocks[5].id).unwrap(), p.blocks[5].entries);
    }

    #[test]
    fn epochs_are_final_under_the_finalized_height_or_deep_enough() {
        let roots = EpochRoots::new(Some(DevRoot::rules(&[1])), params(), DEV_FINAL_DEPTH, None);
        assert_eq!(roots.final_height(100, 0), 100 - DEV_FINAL_DEPTH);
        assert_eq!(roots.final_height(100, 90), 90);
        assert_eq!(roots.final_height(2, 0), 0);
        assert_eq!(roots.epoch_of(DEV_LENGTH * 3 + 4), Some((DEV_LENGTH * 3, DEV_LENGTH * 4)));
        let top = u64::MAX - u64::MAX % DEV_LENGTH;
        assert_eq!(roots.epoch_of(u64::MAX), Some((top, u64::MAX)), "a height a peer names at the top of the range");
        assert_eq!(roots.claims(u64::MAX, &[0; 64]), None);
    }

    #[test]
    fn main_and_test_without_the_pinned_key_package_sync_without_roots() {
        let dir = std::env::temp_dir().join(format!("z0-epochs-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = crate::NetworkParams::dev(1_900_000_000);
        p.network = "z0-main".into();
        for name in ["main", "test"] {
            p.profile = Some(crate::profile::ProfilePins { name: name.into(), launch_reserve: String::new(), founders: [String::new(), String::new()], dev_options: vec![] });
            assert!(rules_for(&p, &dir, &[], &[]).unwrap().is_none(), "{name} without a package");
        }
        if let Some(pins) = crate::profile::rules::ER_MAIN {
            let keys = dir.join(pins.keys);
            std::fs::create_dir_all(&keys).unwrap();
            std::fs::write(keys.join("manifest.txt"), b"epoch-roots 1\nfan-in 4\n").unwrap();
            p.profile = Some(crate::profile::ProfilePins { name: "main".into(), launch_reserve: String::new(), founders: [String::new(), String::new()], dev_options: vec![] });
            assert!(rules_for(&p, &dir, &[], &[]).unwrap().is_none(), "a package that is not the pinned one");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
