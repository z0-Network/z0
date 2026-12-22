//! Epoch roots under the release key package (`z0_recursion::epoch`): one tree over every
//! payment and stake proof of an epoch, a subtree per proof shape, the subtrees joined in the
//! package's fixed shape order (`z0_recursion::mixed`).
//!
//! The node checks a root natively and without the proofs: for every entry it rebuilds the
//! public values the proof carries from the statement and the context of its own replay, finds
//! the entry's shape, and compares the root's public values with the statement of those leaves.
//! A root binds the package through its keys; the leaf key of every covered suite is the
//! package pin. An epoch without entries attests nothing and its root's proof is
//! [`EMPTY_PROOF`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use openvm_stark_backend::p3_field::{PrimeCharacteristicRing, PrimeField32};
use openvm_stark_backend::proof::Proof;
use openvm_stark_sdk::config::pq::PqCpuEngine;
use payment_air_zk::suite::SuiteVerifier;
use sha3::{Digest, Sha3_512};
use stake_air_zk::suite::StakeProgram;
use z0_ledger::epoch::{decode_context, EpochEntry, EpochLeafKey, EpochRootProver, EpochRootVerifier, PAYMENT};
use z0_ledger::{decode_stake_context, PaymentProofVerifier, StakeContext, StakeKind, StakeProofVerifier};
use z0_recursion::circuit::SC;
use z0_recursion::digest::tree_depth;
use z0_recursion::epoch::{load_verifier, payment_shape, stake_shape, Program, EPOCH_MAX_DEPTH, EPOCH_PARAMS, EPOCH_SHAPES};
use z0_recursion::mixed::{verify_mixed_root, MixedKeys};
use z0_recursion::tree::{prove_mixed_tree_cached, Proven, Shape, Vk};
use z0_relation::Digest64;

type F = openvm_stark_sdk::p3_baby_bear::BabyBear;

/// The root suite of roots under a release key package.
pub const ROOT_SUITE: u16 = 2;

/// The proof of the root of an epoch without entries.
pub const EMPTY_PROOF: &[u8] = b"z0 epoch root: no entries";

/// The verifiers the leaves' public values come from, by suite.
#[derive(Clone, Default)]
pub struct LeafSources {
    pub payments: HashMap<u16, Arc<dyn PaymentProofVerifier>>,
    pub stake: HashMap<u16, Arc<dyn StakeProofVerifier>>,
}

/// The stake program of a statement of `kind`, as the package names it.
fn stake_program(kind: StakeKind, statement: &[u8]) -> Result<String, String> {
    Ok(match kind {
        StakeKind::BondCreate => {
            let s = z0_stake::BondCreateStatement::from_bytes(statement).map_err(|e| format!("statement: {e:?}"))?;
            format!("create{}", s.input_nullifiers.len())
        }
        StakeKind::BondExit => "exit".into(),
        StakeKind::Unbond => "unbond".into(),
        StakeKind::Attestation => "attest".into(),
        _ => return Err(format!("{kind:?} is not attested")),
    })
}

/// The shape and public values of the leaf of `entry`, whose statement is `statement`.
pub fn leaf(entry: &EpochEntry, statement: &[u8], sources: &LeafSources) -> Result<(usize, Vec<F>), String> {
    if Sha3_512::digest(statement)[..] != entry.statement[..] {
        return Err("the statement is not the entry's".into());
    }
    let (shape, values) = if entry.kind == PAYMENT {
        let s = SuiteVerifier::shape_of(statement)?;
        let shape = payment_shape(entry.suite, s.n_in, s.n_out).ok_or_else(|| format!("no shape for payments {}x{} of suite {}", s.n_in, s.n_out, entry.suite))?;
        let v = sources.payments.get(&entry.suite).ok_or_else(|| format!("no verifier of payment suite {}", entry.suite))?;
        let context = decode_context(&entry.context).ok_or("context")?;
        (shape, v.public_values(statement, &context)?)
    } else {
        let kind = StakeKind::from_byte(entry.kind).ok_or("unknown stake kind")?;
        let program = stake_program(kind, statement)?;
        let shape = stake_shape(entry.suite, &program).ok_or_else(|| format!("no shape for stake {program} of suite {}", entry.suite))?;
        let v = sources.stake.get(&entry.suite).ok_or_else(|| format!("no verifier of stake suite {}", entry.suite))?;
        let context = decode_stake_context(kind, &entry.context).ok_or("context")?;
        (shape, v.public_values(kind, statement, &context)?)
    };
    if values.is_empty() {
        return Err("no public values".into());
    }
    let values = values.into_iter().map(|x| (x < F::ORDER_U32).then(|| F::from_u32(x))).collect::<Option<Vec<F>>>();
    Ok((shape, values.ok_or("a public value out of range")?))
}

/// The root verifier of a key package.
pub struct MixedVerifier<K> {
    pub keys: K,
    pub sources: LeafSources,
}

impl<K: MixedKeys + Send + Sync> EpochRootVerifier for MixedVerifier<K> {
    /// `digest` is not read: the leaves are rebuilt from the same entries the digest is.
    fn verify(&self, _digest: &Digest64, entries: &[&EpochEntry], statement: &dyn Fn(usize) -> Option<Vec<u8>>, proof: &[u8]) -> Result<(), String> {
        if entries.is_empty() {
            return (proof == EMPTY_PROOF).then_some(()).ok_or_else(|| "an epoch without entries has the empty root".into());
        }
        let mut leaves = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            let bytes = statement(i).ok_or_else(|| format!("entry {i}: no statement"))?;
            leaves.push(leaf(e, &bytes, &self.sources).map_err(|err| format!("entry {i}: {err}"))?);
        }
        verify_mixed_root(&self.keys, &leaves, proof).map_err(|e| format!("root: {e:?}"))
    }
}

/// The leaf keys and the root verifier of the package in `dir`, pinned by `pin` (the SHA3-512
/// of its manifest); only the verifier part of the package is read.
pub fn load(dir: &Path, pin: &str, sources: LeafSources) -> Result<(Vec<EpochLeafKey>, Box<dyn EpochRootVerifier>), String> {
    let keys = load_verifier(dir, pin, &EPOCH_SHAPES).map_err(|e| format!("{e:?}"))?;
    let key: Digest64 = hex::decode(pin).ok().and_then(|b| b.try_into().ok()).ok_or("the pin is not a SHA3-512 digest")?;
    let mut leaves: Vec<EpochLeafKey> = Vec::new();
    for s in &EPOCH_SHAPES {
        for &suite in s.suites {
            if !leaves.iter().any(|l| l.stake == s.stake && l.suite == suite) {
                leaves.push(EpochLeafKey { stake: s.stake, suite, key });
            }
        }
    }
    Ok((leaves, Box::new(MixedVerifier { keys: keys.keys, sources })))
}

/// Memory a producer of real roots needs: the upper joining nodes of a tree peak at about 17 GB.
pub const PRODUCER_MEMORY: u64 = 24 << 30;

/// The stake program and statement of an entry's proof under the concrete stake verifier.
fn stake_expected(
    v: &stake_air_zk::verifier::StakeVerifier,
    kind: StakeKind,
    statement: &[u8],
    context: &StakeContext,
) -> Result<(StakeProgram, payment_air_zk::verifier::ExpectedStatement), String> {
    match (kind, context) {
        (StakeKind::BondCreate, StakeContext::Create(c)) => v.expected_bond_create(statement, c),
        (StakeKind::BondExit, StakeContext::Exit(c)) => v.expected_bond_exit(statement, c),
        (StakeKind::Unbond, StakeContext::Unbond(c)) => v.expected_unbond(statement, c),
        (StakeKind::Attestation, StakeContext::Attestation(c, duty)) => v.expected_attestation_for_duty(statement, c, &duty.unwrap_or_else(z0_stake::checkpoint_duty_id)),
        _ => Err(format!("no {kind:?} proof against this context")),
    }
}

/// Makes roots under a key package: the whole proof of every entry from its wire bytes
/// (`SuiteVerifier::full_proof`, `StakeVerifier::full_proof`), then the mixed tree, on a thread
/// pool of its own at the lowest priority. The dummy subtree tops of shapes without proofs are
/// read from `tops` (`<shape>_<depth>.bin`, as the package build writes them) when there.
pub struct Producer {
    payments: HashMap<u16, Arc<SuiteVerifier>>,
    stake: HashMap<u16, Arc<stake_air_zk::verifier::StakeVerifier>>,
    shapes: Vec<(Vk, Proof<SC>)>,
    tops: Option<PathBuf>,
    pool: rayon::ThreadPool,
}

impl Producer {
    /// A producer under the package in `dir` (with its dummy proofs), pinned by `pin`, whose
    /// inner keys are those of `payments` and `stake`; every shape needs its key.
    pub fn new(
        dir: &Path,
        pin: &str,
        payments: Vec<(u16, Arc<SuiteVerifier>)>,
        stake: Vec<(u16, Arc<stake_air_zk::verifier::StakeVerifier>)>,
        threads: usize,
    ) -> Result<Self, String> {
        let keys = z0_recursion::epoch::load(dir, pin, &EPOCH_SHAPES).map_err(|e| format!("{e:?}"))?;
        let (payments, stake): (HashMap<_, _>, HashMap<_, _>) = (payments.into_iter().collect(), stake.into_iter().collect());
        let mut shapes = Vec::with_capacity(EPOCH_SHAPES.len());
        for (s, dummy) in EPOCH_SHAPES.iter().zip(&keys.dummies) {
            let vk = match s.program {
                Program::Payment { inputs, outputs } => {
                    let suite = s.suites.iter().find_map(|id| payments.get(id)).ok_or_else(|| format!("{}: no payment suite of its keys", s.name))?;
                    let shape = payment_air_zk::payment::Shape::new(inputs, outputs).ok_or("a payment shape")?;
                    suite.shape(shape)?.inner.vk.clone()
                }
                Program::Stake(name) => {
                    let suite = s.suites.iter().find_map(|id| stake.get(id)).ok_or_else(|| format!("{}: no stake suite of its keys", s.name))?;
                    let program = StakeProgram::parse(name).ok_or("a stake program")?;
                    suite.program(program).ok_or_else(|| format!("{}: no key of the program", s.name))?.vk.clone()
                }
            };
            if payment_air_zk::suite::sha3_hex(&payment_air_zk::suite::encode_vk(&vk)) != s.key {
                return Err(format!("{}: the node's key is not the package's", s.name));
            }
            let mut reader = &dummy[..];
            let dummy = Proof::<SC>::decode_with_links(&mut reader, Some(&vk.inner)).map_err(|e| format!("{}: dummy proof: {e}", s.name))?;
            shapes.push((vk, dummy));
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads.max(1))
            .thread_name(|i| format!("epoch-root-{i}"))
            .start_handler(|_| lowest_priority())
            .build()
            .map_err(|e| e.to_string())?;
        let tops = Some(dir.join("tops")).filter(|t| t.is_dir());
        Ok(Self { payments, stake, shapes, tops, pool })
    }

    /// The shape and whole proof of an entry with its statement and wire proof.
    fn full(&self, entry: &EpochEntry, statement: &[u8], proof: &[u8]) -> Result<(usize, Proof<SC>), String> {
        if entry.kind == PAYMENT {
            let v = self.payments.get(&entry.suite).ok_or_else(|| format!("no verifier of payment suite {}", entry.suite))?;
            let context = decode_context(&entry.context).ok_or("context")?;
            let (s, _, full) = v.full_proof(statement, proof, &context)?;
            let shape = payment_shape(entry.suite, s.n_in, s.n_out).ok_or_else(|| format!("no shape for payments {}x{}", s.n_in, s.n_out))?;
            return Ok((shape, full));
        }
        let kind = StakeKind::from_byte(entry.kind).ok_or("unknown stake kind")?;
        let v = self.stake.get(&entry.suite).ok_or_else(|| format!("no verifier of stake suite {}", entry.suite))?;
        let context = decode_stake_context(kind, &entry.context).ok_or("context")?;
        let (program, expected) = stake_expected(v, kind, statement, &context)?;
        let shape = stake_shape(entry.suite, &program.name()).ok_or_else(|| format!("no shape for stake {}", program.name()))?;
        Ok((shape, v.full_proof(program, proof, &expected)?))
    }
}

impl EpochRootProver for Producer {
    fn prove(&self, _digest: &Digest64, entries: &[&EpochEntry], statements: &[Vec<u8>], proofs: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        if statements.len() != entries.len() || proofs.len() != entries.len() {
            return Err("one statement and one proof per entry".into());
        }
        if entries.is_empty() {
            return Ok(EMPTY_PROOF.to_vec());
        }
        let mut full = Vec::with_capacity(entries.len());
        let mut counts = vec![0usize; EPOCH_SHAPES.len()];
        for (i, e) in entries.iter().enumerate() {
            let (shape, proof) = self.full(e, &statements[i], &proofs[i]).map_err(|err| format!("entry {i}: {err}"))?;
            counts[shape] += 1;
            full.push((shape, proof));
        }
        if let Some(s) = counts.iter().position(|&n| tree_depth(n, EPOCH_PARAMS.fan_in) > EPOCH_MAX_DEPTH) {
            return Err(format!("{} proofs of {}: deeper than the package's keys", counts[s], EPOCH_SHAPES[s].name));
        }
        let shapes: Vec<Shape> = self.shapes.iter().map(|(vk, dummy)| Shape { vk, dummy }).collect();
        let cached = |shape: usize, depth: usize| {
            let file = self.tops.as_ref()?.join(format!("{}_{depth}.bin", EPOCH_SHAPES[shape].name));
            Proven::from_file(&std::fs::read(file).ok()?)
        };
        let root = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.pool.install(|| prove_mixed_tree_cached::<PqCpuEngine<SC>>(&EPOCH_PARAMS, &shapes, &cached, full))
        }));
        root.map(|r| r.root.bytes()).map_err(|_| "the root prover failed".into())
    }
}

#[cfg(target_os = "linux")]
fn lowest_priority() {
    // SAFETY: changes the nice value of the calling thread only.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
}

#[cfg(not(target_os = "linux"))]
fn lowest_priority() {}

/// Total memory of this machine in bytes, if known.
pub fn total_memory() -> Option<u64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = info.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kb * 1024)
}

/// The producer of the network of `params` in the node directory `dir`: the key package with
/// its dummy proofs, and the node's payment and stake suite keys.
pub fn producer(params: &crate::NetworkParams, dir: &Path, threads: usize) -> Result<Producer, String> {
    let pins = match crate::profile::Profile::of(params)? {
        crate::profile::Profile::Main => crate::profile::rules::ER_MAIN,
        crate::profile::Profile::Test => crate::profile::rules::ER_TEST,
        crate::profile::Profile::Dev => None,
    };
    let pins = pins.ok_or("this network has no epoch root key package")?;
    let cache = dir.join(crate::node::VERIFIER_CACHE);
    let mut payments = Vec::new();
    for p in &params.payment_suites {
        if let Some(mode) = payment_air_zk::suite::kind_mode(&p.kind) {
            let v = SuiteVerifier::load_cached(&dir.join(&p.keys), &p.manifest_sha3_512, mode, Some(&cache)).map_err(|e| format!("payment suite {}: {e}", p.suite))?;
            payments.push((p.suite, Arc::new(v)));
        }
    }
    let mut stake = Vec::new();
    for p in params.stake_suites.iter().filter(|p| p.kind == stake_air_zk::suite::KIND) {
        let v = stake_air_zk::suite::load_cached(&dir.join(&p.keys), &p.manifest_sha3_512, 20, Some(&cache)).map_err(|e| format!("stake suite {}: {e}", p.suite))?;
        stake.push((p.suite, Arc::new(v)));
    }
    Producer::new(&dir.join(pins.keys), pins.manifest_sha3_512, payments, stake, threads)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};
    use z0_recursion::mixed::mixed_statement;
    use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

    const CHAIN: [u8; 32] = [3; 32];
    const TAG: [u8; 32] = [4; 32];

    fn statement(n_in: usize, n_out: usize, seed: u8) -> Vec<u8> {
        static KEY: OnceLock<Vec<u8>> = OnceLock::new();
        let key = KEY.get_or_init(|| WalletKeys::generate().unwrap().recipient_key().public_key().to_vec());
        let outputs = (0..n_out)
            .map(|o| {
                let c = [seed ^ (0xC0 + o as u8); 64];
                let ctx = output_encryption_context(CHAIN, 1, TAG, o as u32, &c).unwrap();
                PaymentOutput { commitment: c, envelope: z0_crypto::seal(key, &ctx, &[7u8; 410]).unwrap() }
            })
            .collect();
        PaymentStatement {
            chain_id: CHAIN,
            protocol_version: 1,
            validation_tag: TAG,
            anchor: [seed; 64],
            input_nullifiers: (0..n_in).map(|i| [seed.wrapping_add(i as u8 + 1); 64]).collect(),
            outputs,
            native_fee: z0_ledger::z0_core::Amount::from_atomic(100_000),
            attachment: None,
        }
        .canonical_bytes()
        .unwrap()
    }

    fn payment(suite: u16, statement: &[u8]) -> EpochEntry {
        let context = TransportContext { chain_id: CHAIN, protocol_version: 1, validation_tag: TAG, anchor: [1; 64], origin_count: 5, origin_root: [6; 64], parent_height: 7 };
        EpochEntry { kind: PAYMENT, suite, statement: Sha3_512::digest(statement).into(), context: z0_ledger::encode_context(&context) }
    }

    /// An attestation entry with a context of the right length.
    fn attestation(statement: &[u8]) -> EpochEntry {
        EpochEntry { kind: StakeKind::Attestation as u8, suite: 2, statement: Sha3_512::digest(statement).into(), context: vec![9; 220] }
    }

    /// Public values: the statement's first bytes and a tag of the verifier.
    struct Payments;

    impl PaymentProofVerifier for Payments {
        fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
            Ok(())
        }

        fn public_values(&self, statement: &[u8], context: &TransportContext) -> Result<Vec<u32>, String> {
            Ok(Sha3_512::digest(statement)[..4].iter().map(|b| *b as u32).chain([context.parent_height as u32]).collect())
        }
    }

    struct Stake;

    impl StakeProofVerifier for Stake {
        fn verify_bond_create(&self, _: &[u8], _: &[u8], _: &z0_stake::TransportBondCreateContext) -> Result<(), String> {
            Ok(())
        }

        fn verify_bond_exit(&self, _: &[u8], _: &[u8], _: &z0_stake::TransportBondExitContext) -> Result<(), String> {
            Ok(())
        }

        fn verify_attestation(&self, _: &[u8], _: &[u8], _: &z0_stake::TransportAttestationContext) -> Result<(), String> {
            Ok(())
        }

        fn public_values(&self, kind: StakeKind, statement: &[u8], context: &StakeContext) -> Result<Vec<u32>, String> {
            assert!(matches!((kind, context), (StakeKind::Attestation, StakeContext::Attestation(_, None))));
            Ok(vec![statement[0] as u32, 77])
        }
    }

    /// Root keys whose only root proof is the statement it was made for; every shape takes
    /// leaves of the lengths the fakes above give.
    struct Keys {
        made: Mutex<Option<Vec<F>>>,
    }

    impl MixedKeys for Keys {
        fn fan_in(&self) -> usize {
            4
        }

        fn max_depth(&self) -> usize {
            2
        }

        fn shapes(&self) -> usize {
            EPOCH_SHAPES.len()
        }

        fn leaf_len(&self, shape: usize) -> usize {
            if EPOCH_SHAPES[shape].stake {
                2
            } else {
                5
            }
        }

        fn dummy(&self, shape: usize) -> &[F] {
            static DUMMIES: OnceLock<Vec<Vec<F>>> = OnceLock::new();
            &DUMMIES.get_or_init(|| (0..EPOCH_SHAPES.len()).map(|s| vec![F::from_u32(s as u32); if EPOCH_SHAPES[s].stake { 2 } else { 5 }]).collect())[shape]
        }

        fn verify(&self, _depth: usize, proof: &[u8]) -> Result<Vec<F>, String> {
            (proof == b"proof").then(|| self.made.lock().unwrap().clone().unwrap()).ok_or_else(|| "refused".into())
        }
    }

    fn verifier() -> MixedVerifier<Keys> {
        let mut sources = LeafSources::default();
        for suite in [2, 3, 4] {
            sources.payments.insert(suite, Arc::new(Payments));
        }
        sources.stake.insert(2, Arc::new(Stake));
        MixedVerifier { keys: Keys { made: Mutex::new(None) }, sources }
    }

    type Entry = (EpochEntry, Vec<u8>);

    /// Makes the root of `made` and checks `checked` against it.
    fn check(v: &MixedVerifier<Keys>, made: &[Entry], checked: &[Entry]) -> Result<(), String> {
        let leaves: Vec<(usize, Vec<F>)> = made.iter().map(|(e, s)| leaf(e, s, &v.sources).unwrap()).collect();
        *v.keys.made.lock().unwrap() = Some(mixed_statement(&v.keys, &leaves).unwrap().1);
        let refs: Vec<&EpochEntry> = checked.iter().map(|(e, _)| e).collect();
        v.verify(&[0; 64], &refs, &|i| checked.get(i).map(|(_, s)| s.clone()), b"proof")
    }

    #[test]
    fn payments_and_stake_proofs_go_to_the_leaves_of_their_shapes() {
        let v = verifier();
        let (a, b, c) = (statement(1, 2, 1), statement(2, 2, 2), b"attest".to_vec());
        let entries = [(payment(3, &a), a.clone()), (payment(2, &b), b.clone()), (attestation(&c), c.clone())];
        let shapes: Vec<usize> = entries.iter().map(|(e, s)| leaf(e, s, &v.sources).unwrap().0).collect();
        assert_eq!(shapes, [payment_shape(3, 1, 2).unwrap(), payment_shape(2, 2, 2).unwrap(), stake_shape(2, "attest").unwrap()]);
        assert_eq!(check(&v, &entries, &entries), Ok(()));
        // Suites 3 and 4 share the shape of a 1x2 payment, suite 2 does not.
        assert_eq!(leaf(&payment(4, &a), &a, &v.sources).unwrap().0, shapes[0]);
        assert_ne!(leaf(&payment(2, &a), &a, &v.sources).unwrap().0, shapes[0]);
    }

    #[test]
    fn a_root_over_other_entries_is_refused() {
        let v = verifier();
        let (a, b) = (statement(1, 2, 1), statement(1, 2, 2));
        let (ea, eb) = ((payment(3, &a), a.clone()), (payment(3, &b), b.clone()));
        let entries = [ea.clone(), eb.clone()];
        assert_eq!(check(&v, &entries, &entries), Ok(()));
        assert!(check(&v, &entries, &[ea.clone()]).is_err(), "a missing entry");
        assert!(check(&v, &entries, &[eb.clone(), ea.clone()]).is_err(), "another order within a shape");
        let mut other = eb.clone();
        let last = other.0.context.len() - 1;
        other.0.context[last] ^= 1;
        assert!(check(&v, &entries, &[ea.clone(), other]).is_err(), "another context");
        assert!(check(&v, &entries, &[ea.clone(), (eb.0.clone(), a.clone())]).is_err(), "a statement that is not the entry's");
        let refs: Vec<&EpochEntry> = entries.iter().map(|(e, _)| e).collect();
        assert!(v.verify(&[0; 64], &refs, &|i| entries.get(i).map(|(_, s)| s.clone()), b"other").is_err(), "another proof");
    }

    #[test]
    fn entries_without_a_shape_or_a_verifier_are_refused() {
        let v = verifier();
        let wide = statement(5, 5, 1);
        assert!(leaf(&payment(3, &wide), &wide, &v.sources).unwrap_err().contains("no shape"));
        let a = statement(1, 4, 1);
        assert!(leaf(&payment(3, &a), &a, &v.sources).unwrap_err().contains("no shape"), "1x4 is a suite 4 shape");
        assert!(leaf(&payment(4, &a), &a, &v.sources).is_ok());
        let b = statement(1, 2, 1);
        assert!(leaf(&payment(5, &b), &b, &v.sources).is_err());
        let mut short = attestation(b"x");
        short.context.pop();
        assert_eq!(leaf(&short, b"x", &v.sources).unwrap_err(), "context");
        let evidence = EpochEntry { kind: StakeKind::Evidence as u8, ..attestation(b"x") };
        assert!(leaf(&evidence, b"x", &v.sources).is_err());
    }

    #[test]
    fn an_empty_epoch_has_the_empty_root_only() {
        let v = verifier();
        assert_eq!(v.verify(&[0; 64], &[], &|_| None, EMPTY_PROOF), Ok(()));
        assert!(v.verify(&[0; 64], &[], &|_| None, b"proof").is_err());
    }

    #[test]
    #[cfg(not(feature = "one-day"))]
    fn main_pins_the_package_of_this_build() {
        assert_eq!(crate::profile::rules::ER_MAIN.unwrap().manifest_sha3_512, z0_recursion::epoch::EPOCH_KEYS_MAIN);
    }

    /// The verifier part of the release package (`Z0_EPOCH_KEYS`, a package directory) loads
    /// and covers every suite of its shapes:
    ///   cargo test -p z0-node --features pqzk --lib epoch_mixed -- --ignored
    #[test]
    #[ignore]
    fn the_release_package_loads_without_its_dummy_proofs() {
        let from = std::path::PathBuf::from(std::env::var("Z0_EPOCH_KEYS").expect("set Z0_EPOCH_KEYS"));
        let dir = std::env::temp_dir().join(format!("z0-epoch-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes = 0;
        for f in std::fs::read_dir(&from).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()) {
            if f == "manifest.txt" || f.starts_with("values_") || f.starts_with("root_") {
                bytes += std::fs::copy(from.join(&f), dir.join(&f)).unwrap();
            }
        }
        let t = std::time::Instant::now();
        let (leaves, _) = load(&dir, z0_recursion::epoch::EPOCH_KEYS_MAIN, LeafSources::default()).unwrap();
        eprintln!("verifier part: {bytes} bytes, loaded in {:.2} s", t.elapsed().as_secs_f64());
        let mut covered: Vec<(bool, u16)> = leaves.iter().map(|l| (l.stake, l.suite)).collect();
        covered.sort();
        assert_eq!(covered, [(false, 2), (false, 3), (false, 4), (true, 2)]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_producer_without_a_package() {
        let dir = std::env::temp_dir().join(format!("z0-epoch-producer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Producer::new(&dir, z0_recursion::epoch::EPOCH_KEYS_MAIN, Vec::new(), Vec::new(), 1).is_err());
        let dev = crate::NetworkParams::dev(1_900_000_000);
        assert!(matches!(producer(&dev, &dir, 1), Err(e) if e.contains("no epoch root key package")));
        std::fs::remove_dir_all(&dir).unwrap();
        #[cfg(target_os = "linux")]
        assert!(total_memory().is_some_and(|m| m > 1 << 30));
    }

    /// The producer over the whole release package (`Z0_EPOCH_KEYS`, with its dummy proofs) and
    /// the main suite keys (`Z0_NETWORK`): every inner key the node holds is the package's,
    /// every dummy decodes under it, and an epoch without entries gets the empty proof.
    ///   cargo test --release -p z0-node --features pqzk --lib epoch_mixed -- --ignored
    #[test]
    #[ignore]
    fn the_producer_takes_the_release_package_and_the_main_keys() {
        let from = std::path::PathBuf::from(std::env::var("Z0_EPOCH_KEYS").expect("set Z0_EPOCH_KEYS"));
        let network = std::path::PathBuf::from(std::env::var("Z0_NETWORK").expect("set Z0_NETWORK"));
        let pin = |d: &Path| payment_air_zk::suite::sha3_hex(&std::fs::read(d.join("manifest.txt")).unwrap());
        let (mut payments, mut stake): (Vec<(u16, Arc<SuiteVerifier>)>, Vec<(u16, Arc<stake_air_zk::verifier::StakeVerifier>)>) = (Vec::new(), Vec::new());
        let mut loaded: Vec<PathBuf> = Vec::new();
        for s in &EPOCH_SHAPES {
            let dir = network.join(s.file).parent().unwrap().to_path_buf();
            if loaded.contains(&dir) {
                continue;
            }
            loaded.push(dir.clone());
            if s.stake {
                let v = Arc::new(stake_air_zk::suite::load(&dir, &pin(&dir), 20).unwrap());
                stake.extend(s.suites.iter().map(|id| (*id, v.clone())));
            } else {
                let kind = if s.suites.contains(&2) { "pa2-d2-pqzk" } else { "pa2-d2g-pqzk" };
                let v = Arc::new(SuiteVerifier::load(&dir, &pin(&dir), payment_air_zk::suite::kind_mode(kind).unwrap()).unwrap());
                payments.extend(s.suites.iter().map(|id| (*id, v.clone())));
            }
        }
        let t = std::time::Instant::now();
        let p = Producer::new(&from, z0_recursion::epoch::EPOCH_KEYS_MAIN, payments, stake, 2).unwrap();
        eprintln!("producer of {} shapes loaded in {:.1} s", p.shapes.len(), t.elapsed().as_secs_f64());
        assert_eq!(p.shapes.len(), EPOCH_SHAPES.len());
        assert_eq!(p.prove(&[0; 64], &[], &[], &[]).unwrap(), EMPTY_PROOF);
        let e = EpochEntry { kind: PAYMENT, suite: 9, statement: [0; 64], context: Vec::new() };
        assert!(p.prove(&[0; 64], &[&e], &[Vec::new()], &[Vec::new()]).unwrap_err().contains("suite 9"));
    }

    #[test]
    fn a_package_that_is_not_there_or_not_pinned_is_refused() {
        let dir = std::env::temp_dir().join(format!("z0-epoch-mixed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir, z0_recursion::epoch::EPOCH_KEYS_MAIN, LeafSources::default()).is_err());
        std::fs::write(dir.join("manifest.txt"), b"epoch-roots 1\n").unwrap();
        assert!(matches!(load(&dir, z0_recursion::epoch::EPOCH_KEYS_MAIN, LeafSources::default()), Err(e) if e.contains("Pin")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
