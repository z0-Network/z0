//! The pinned key packages of main (PA2-MAIN and SA2-MAIN, `profile::rules`) end to end: real
//! proofs for every payment shape asked for and every stake program, accepted by a node in
//! blocks, and the refusals that must hold under exactly these keys.
//!
//! The chain is a dev network with mainnet rules (`z0d genesis --network dev`: the emission,
//! epoch 2880, reward maturity 20,160, note version 3 and suite kinds of main) whose suite pins
//! are main's own: the test refuses key directories whose manifests do not hash to
//! `rules::PA2_MAIN` / `rules::SA2_MAIN`. Blocks are QPoW at the easiest target, 90 s apart by
//! header time. Nothing here uses `test-hooks` or the dev-native stake verifier.
//!
//! Accepted, each mined into a block and replayed after a restart:
//! * payments 1x2 (the premine), 2x2 (change + a matured miner reward), 8x2 (eight rewards);
//! * bond creation with one input and with two (one a miner reward at its first mature
//!   height), attestation + claim, session-key registration and a vote with that key, an unbond
//!   request, an attestation against a non-empty ended set, and the bond exit;
//! * the wallet's own bond creation (`create_bond_timed`: a note of the d2 owner binding, the
//!   local relation check, `sa2-prover`).
//!
//! Refused, by the node's admission (the ledger's verifier):
//! * a proof of one statement offered for another (every earlier proof against each new
//!   statement, across programs, shapes and the two families);
//! * a statement with one bit changed in a field only the proof binds;
//! * the statement with another chain id, by the node and by the suite verifier alone (the
//!   packages of other networks carry the same verifying keys for most programs);
//! * valid proofs made for the test network's chain id (a payment 1x2 and an unbond request,
//!   both keys byte-identical in the test network's packages), by the node, and by the verifier
//!   once the chain id in the statement is changed to this chain's;
//! * a proof with one bit changed, at three places;
//! * a bond creation proven with the same key for another reward maturity (the maturity is the
//!   verifier's value, not the key's), and each stake proof under the key of another package
//!   (`Z0_SA2_TEST_KEYS`) where that key differs; payment keys likewise (`Z0_PA2_TEST_KEYS`);
//! * a two-input creation whose reward input is not yet 20,160 blocks old, up to one block
//!   before (the prover refuses to make the proof).
//!
//! Stake proofs are made in process (stake-air's prover library), except the wallet's bond
//! (`sa2-prover`); payment proofs by the `pa2-prover` executable through the wallet. One proof
//! at a time.
//!
//!   Z0_PA2_KEYS=<pa2-main package>  Z0_SA2_KEYS=<sa2-main package>
//!   Z0_PA2_PROVER=<pa2-prover of the pqzk build>  Z0_SA2_PROVER=<sa2-prover of the pqzk build>
//!   Z0_KEYS_CACHE=<dir for proving keys>        (optional; generated on first use, kept)
//!   Z0_PA2_TEST_KEYS, Z0_SA2_TEST_KEYS          (optional; other packages of the same kinds)
//!   Z0_E2E_REPORT=<file>                        (optional; one JSON line per measurement)
//!   cargo test --release -p z0-node --features pqzk --test mainnet_keys_e2e -- --ignored --nocapture
//!
//! About 32,000 blocks and 19 proofs; peak memory is the 8x2 payment proof in `pa2-prover`.
#![cfg(feature = "pqzk")]

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use stake_fixtures::{attest_duty_ended, bond_exit, unbond, use_epoch_blocks, use_note_version_3, Bond, Net, COIN, FEE};
use z0_ledger::finality::{VoteLink, VoteSigner};
use z0_ledger::{StakeKind, StakeTx};
use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted};
use z0_node::anchoring::{approved_registry, AnchoringPins, ID_DOGE};
use z0_node::node::TemplateInfo;
use z0_node::params::dev_capability_for;
use z0_node::profile::{self, rules, GenesisOptions, Profile};
use z0_node::{rpc, Node};
use z0_crypto::seal_for_relation;
use z0_relation::{
    encode_private_transport_input, output_encryption_context, Digest64, InputWitness, MerklePath, NoteOpening, NoteParameters, NotePolicy,
    OriginKindClaim, OriginRecord, OutputWitness, PaymentOutput, PaymentStatement, PaymentWitness, RecipientCapability, TransportContext,
    TransportOriginWitness, WalletKeys, NATIVE_ASSET_ID,
};
use z0_stake::{
    checkpoint_duty_id, encode_private_transport_bond_create,
    session_key_duty_id, BondCreateStatement, BondCreateWitness, StakeParams, TransportAttestationContext, TransportBondCreateContext,
    TransportBondExitContext, TransportStakeOriginWitness, TransportUnbondContext,
};
use z0_wallet::node::unwrap_response;
use z0_wallet::sa2_prover::Sa2Config;
use z0_wallet::stake::{self as wallet_stake, StakeTiming};
use z0_wallet::stake_prover::StakeProver;
use z0_wallet::{
    prove, receive, record_pending, sync, CapabilityForm, KdfParams, NodeRpc, Note, NoteRole, OwnerBinder, Pa2Config, ProverConfig, SendRequest, Wallet, WalletError,
};
use zeroize::Zeroizing;

const T0: u64 = 1_900_000_000;
/// One family mining: its schedule is 90 s until the other two leave the active window.
const SPACING: u64 = 90;
const L: u64 = 2880;
const MATURITY: u64 = 20_160;
const K: u64 = 360;
const SUITE: u16 = 2;
const PASS: &[u8] = b"mainnet keys e2e";
/// The key period registered for: the first whose registration epoch is 2.
const PERIOD: u64 = 18;
/// Height of the miner reward the two-input creation spends.
const REWARD_HEIGHT: u64 = 80;

fn var(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("set {name} (see the module docs)")))
}

fn opt(name: &str) -> Option<PathBuf> {
    std::env::var(name).ok().filter(|s| !s.is_empty()).map(PathBuf::from)
}

fn pin(dir: &Path) -> String {
    hex::encode(Sha3_512::digest(std::fs::read(dir.join("manifest.txt")).unwrap_or_else(|e| panic!("{}/manifest.txt: {e}", dir.display()))))
}

fn same_file(a: &Path, b: &Path, name: &str) -> bool {
    std::fs::read(a.join(name)).unwrap() == std::fs::read(b.join(name)).unwrap()
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-mainkeys-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Measurements and refusals, printed and appended to `Z0_E2E_REPORT`.
struct Report(Option<PathBuf>, usize);

impl Report {
    fn line(&self, v: Value) {
        eprintln!("{v}");
        if let Some(p) = &self.0 {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
            writeln!(f, "{v}").unwrap();
        }
    }

    fn refused(&mut self, case: &str, r: Result<Value, String>) -> String {
        let e = r.err().unwrap_or_else(|| panic!("{case}: accepted"));
        self.1 += 1;
        self.line(json!({"refused": case, "error": e}));
        e
    }
}

fn status_kb(pid: &str, key: &str) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines().find(|l| l.starts_with(key))?.split_whitespace().nth(1)?.parse().ok()
}

/// Peak resident memory of this process since the last reset, in MiB.
fn own_peak_mib(reset: bool) -> u64 {
    if reset {
        let _ = std::fs::write("/proc/self/clear_refs", "5");
    }
    status_kb("self", "VmHWM:").unwrap_or(0) / 1024
}

/// Peak resident memory of this process's prover children while it lives, in MiB.
struct ChildPeak(Arc<AtomicBool>, std::thread::JoinHandle<u64>);

impl ChildPeak {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, me) = (stop.clone(), std::process::id().to_string());
        let h = std::thread::spawn(move || {
            let mut peak = 0;
            while !flag.load(Ordering::Relaxed) {
                for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
                    let pid = e.file_name().to_string_lossy().into_owned();
                    if !pid.bytes().all(|b| b.is_ascii_digit()) {
                        continue;
                    }
                    let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/status")) else { continue };
                    let field = |k: &str| s.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).unwrap_or_default().to_string();
                    if field("PPid:") == me && ["pa2-prover", "sa2-prover"].iter().any(|n| field("Name:").starts_with(n)) {
                        peak = peak.max(field("VmHWM:").parse::<u64>().unwrap_or(0));
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            peak / 1024
        });
        Self(stop, h)
    }

    fn stop(self) -> u64 {
        self.0.store(true, Ordering::Relaxed);
        self.1.join().unwrap()
    }
}

struct InProcess<'a>(&'a Mutex<Node>);

impl NodeRpc for InProcess<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        unwrap_response(rpc::handle(self.0, &json!({"method": method, "params": params})))
    }
}

fn call(node: &Mutex<Node>, method: &str, params: Value) -> Result<Value, String> {
    let r = rpc::handle(node, &json!({"method": method, "params": params}));
    match r.get("error") {
        Some(e) => Err(e.as_str().unwrap_or_default().to_string()),
        None => Ok(r["result"].clone()),
    }
}

fn net(n: &Node) -> Net {
    let c = n.params().chain();
    Net { chain: c.chain_id, protocol: c.protocol_version, tag: c.validation_tag }
}

fn mine(node: &Mutex<Node>, payout: &str) -> TemplateInfo {
    let mut n = node.lock().unwrap();
    let time = T0 + SPACING * (n.height() + 1);
    let t = n.template(ProofFamily::QuantusQpow, payout, time).unwrap();
    let header = z0_qpow::test_header(t.height as u8, TreasuryParams::dev().quantus_rewards_preimage);
    let seal = Seal::Qpow(z0_qpow::mine(header, t.commitment, &t.target_be, 1 << 26).expect("qpow seal"));
    assert_eq!(n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
    t
}

fn mine_to(node: &Mutex<Node>, height: u64, payout: &str) {
    while node.lock().unwrap().height() < height {
        mine(node, payout);
    }
}

fn height(node: &Mutex<Node>) -> u64 {
    node.lock().unwrap().height()
}

fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[at] ^= 1;
    b
}

/// `statement` with one bit of `field` changed.
fn tamper(statement: &[u8], field: &[u8]) -> Vec<u8> {
    let at = statement.windows(field.len()).position(|w| w == field).expect("the field is in the statement");
    flip(statement, at + field.len() - 1)
}

/// The chain id of the test network (`z0-test`), whose packages carry main's keys for every
/// payment shape and every stake program but `attest`.
fn test_network() -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..7].copy_from_slice(b"z0-test");
    c
}

/// `bytes` with each occurrence of the chain id `from` replaced by `to`.
fn rechain(bytes: &[u8], from: &[u8; 32], to: &[u8; 32]) -> Vec<u8> {
    let mut b = bytes.to_vec();
    let mut i = 0;
    while i + 32 <= b.len() {
        if b[i..i + 32] == from[..] {
            b[i..i + 32].copy_from_slice(to);
            i += 32;
        } else {
            i += 1;
        }
    }
    b
}

/// A 1x2 payment by `keys` on the chain of `net`, spending a note of a one-note tree and origin
/// snapshot made here: the statement, its context and the pa2-prover input.
fn payment_elsewhere(keys: &WalletKeys, binding: Digest64, net: &Net, amount: u64) -> (Vec<u8>, TransportContext, Zeroizing<Vec<u8>>) {
    let cap = keys.recipient_capability_v3(net.chain, Some(binding)).unwrap();
    let params = |amount: u64, serial: u8| NoteParameters {
        chain_id: net.chain,
        creation_version: net.protocol,
        asset_id: NATIVE_ASSET_ID,
        amount: z0_core::Amount::from_atomic(amount),
        serial: [serial; 32],
        policy: NotePolicy::Payment,
    };
    let input = NoteOpening::new_recipient(params(amount, 0x71), &cap, [0x72; 32]).unwrap();
    let commitment = input.commitment();
    let (anchor, siblings) = z0_ledger::paths::note_path(&net.chain, &[commitment], 0).unwrap();
    let record = OriginRecord::new(net.chain, commitment, input.encoding_version(), net.protocol, net.tag, 1, OriginKindClaim::Ordinary);
    let (origin_root, origin_siblings) = z0_ledger::paths::origin_path(&net.chain, &[record.commitment()], 0).unwrap();
    let context = TransportContext { chain_id: net.chain, protocol_version: net.protocol, validation_tag: net.tag, anchor, origin_count: 1, origin_root, parent_height: 10 };
    let (mut outputs, mut output_witnesses) = (vec![], vec![]);
    for (j, value) in [amount / 2, amount - amount / 2 - FEE].into_iter().enumerate() {
        let opening = NoteOpening::new_recipient(params(value, 0x73 + j as u8), &cap, [0x75 + j as u8; 32]).unwrap();
        let c = opening.commitment();
        let ctx = output_encryption_context(net.chain, net.protocol, net.tag, j as u32, &c).unwrap();
        let (envelope, encryption) = seal_for_relation(cap.recipient_public_key(), &ctx, &opening.private_opening_bytes()).unwrap();
        outputs.push(PaymentOutput { commitment: c, envelope });
        output_witnesses.push(OutputWitness { opening, recipient_public_key: cap.recipient_public_key().to_vec(), encryption });
    }
    let nf = z0_wallet::subaddress::nullifier_secret(keys.nullifier_secret(), 0);
    let statement = PaymentStatement {
        chain_id: net.chain,
        protocol_version: net.protocol,
        validation_tag: net.tag,
        anchor,
        input_nullifiers: vec![input.nullifier(&nf).unwrap()],
        outputs,
        native_fee: z0_core::Amount::from_atomic(FEE),
        attachment: Some(vec![]),
    };
    let (auth, msg) = (statement.authorization_context().unwrap(), statement.authorization_message().unwrap());
    let owner = keys.authorization_key();
    let witness = PaymentWitness {
        inputs: vec![InputWitness {
            opening: input,
            nullifier_secret: nf,
            membership: MerklePath::new(0, siblings).unwrap(),
            owner_public_key: owner.public_key(),
            authorization: owner.sign(&auth, &msg).unwrap(),
        }],
        outputs: output_witnesses,
    };
    let origin = TransportOriginWitness::new(record, 0, origin_siblings).unwrap();
    let transport = encode_private_transport_input(&statement, &context, &witness, &[origin]).unwrap();
    let prover_input = Zeroizing::new(format!("{{\"input\":[\"0x01{}\"]}}", hex::encode(&*transport)).into_bytes());
    (statement.canonical_bytes().unwrap(), context, prover_input)
}

fn submit_payment(node: &Mutex<Node>, statement: &[u8], proof: &[u8], reference: u64) -> Result<Value, String> {
    call(node, "submitpayment", json!({"statement_hex": hex::encode(statement), "proof_hex": hex::encode(proof), "reference_height": reference, "proof_suite": SUITE}))
}

fn submit_stake(node: &Mutex<Node>, tx: &StakeTx) -> Result<Value, String> {
    let method = match tx.kind {
        StakeKind::BondCreate => "submitbond",
        StakeKind::BondExit => "submitexit",
        StakeKind::Unbond => "submitunbond",
        _ => "submitattestation",
    };
    call(node, method, json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": hex::encode(&tx.proof), "reference_height": tx.reference_height, "proof_suite": tx.proof_suite}))
}

/// The ledger context a stake transaction is verified against.
enum Ctx {
    Create(TransportBondCreateContext),
    Exit(TransportBondExitContext),
    Unbond(TransportUnbondContext),
    Attest(TransportAttestationContext, [u8; 32]),
}

/// A stake transaction with its private transport as `tx.proof`, and a public field that only
/// the proof binds.
struct Built {
    tx: StakeTx,
    ctx: Ctx,
    bound: Vec<u8>,
}

fn note_path(n: &Node, c: &Digest64, anchor_height: u64) -> (u64, Vec<Digest64>) {
    let p = n.leaves().unwrap().note_path(n.chain().ledger(), c, anchor_height).unwrap();
    (p.leaf_index, p.siblings)
}

/// A bond creation spending the wallet's `notes` at the tip.
fn create(node: &Mutex<Node>, w: &Wallet, bond: &mut Bond, notes: &[&Note], fee: u64) -> Result<Built, String> {
    let n = node.lock().unwrap();
    let c = net(&n);
    let l = n.chain().ledger();
    let r = n.height();
    let a = n.anchor_height().min(r);
    let context = l.bond_create_context(l.note_root_at(a).unwrap(), r).unwrap();
    bond.creation_epoch = (r + 1) / L;
    let keys = w.unlock(PASS).unwrap();
    let capability = RecipientCapability::from_bytes(w.capability(), c.chain).unwrap();
    let nf = || z0_wallet::subaddress::nullifier_secret(keys.nullifier_secret(), 0);
    let openings: Vec<_> = notes.iter().map(|x| z0_wallet::send::rebuild_opening(w, &keys, x).unwrap()).collect();
    let note = bond.note(&c);
    let statement = BondCreateStatement {
        chain_id: c.chain,
        protocol_version: c.protocol,
        validation_tag: c.tag,
        anchor: context.anchor,
        input_nullifiers: openings.iter().map(|o| o.nullifier(&nf()).unwrap()).collect(),
        bond_commitment: note.commitment(),
        denomination: z0_core::Amount::from_atomic(bond.denomination),
        term_epochs: bond.term,
        creation_epoch: bond.creation_epoch,
        native_fee: z0_core::Amount::from_atomic(fee),
    };
    let (auth, msg) = (statement.authorization_context().unwrap(), statement.authorization_message().unwrap());
    let mut origins = vec![];
    let mut inputs = vec![];
    for o in openings {
        let commitment = o.commitment();
        let (leaf_index, siblings) = note_path(&n, &commitment, a);
        let p = n.leaves().unwrap().origin_path(l, &commitment, r)?;
        let kind = if p.leaf.reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
        let record = OriginRecord::new(c.chain, commitment, o.encoding_version(), p.leaf.creation_protocol, c.tag, p.leaf.height, kind);
        origins.push(TransportStakeOriginWitness::new(record, p.index, p.siblings).map_err(|e| format!("{e:?}"))?);
        inputs.push(InputWitness {
            opening: o,
            nullifier_secret: nf(),
            membership: MerklePath::new(leaf_index, siblings).unwrap(),
            owner_public_key: keys.authorization_key().public_key(),
            authorization: keys.authorization_key().sign(&auth, &msg).unwrap(),
        });
    }
    let capabilities = vec![capability; inputs.len()];
    let witness = BondCreateWitness { inputs, bond: note };
    let transport = encode_private_transport_bond_create(&statement, &context, &witness, &capabilities, &origins).map_err(|e| format!("{e:?}"))?;
    let tx = StakeTx { kind: StakeKind::BondCreate, statement: statement.canonical_bytes().unwrap(), proof: transport.to_vec(), reference_height: r, proof_suite: SUITE };
    Ok(Built { tx, ctx: Ctx::Create(context), bound: statement.bond_commitment.to_vec() })
}

/// An attestation of the next block's context for `duty` by `bond`.
fn attestation(node: &Mutex<Node>, bond: &Bond, fresh: u8, duty: [u8; 32]) -> Built {
    let n = node.lock().unwrap();
    let c = net(&n);
    let l = n.chain().ledger();
    let context = l.attestation_context().expect("inside the attestation window");
    let (leaf_index, siblings) = note_path(&n, &bond.commitment(&c), context.epoch * L);
    let ended = l.ended_tags(context.epoch);
    let (mut tx, st) = attest_duty_ended(&c, bond, leaf_index, siblings, &context, fresh, duty, Some(&ended));
    tx.proof_suite = SUITE;
    Built { tx, ctx: Ctx::Attest(context, duty), bound: st.equivocation_tag.to_vec() }
}

fn unbond_request(node: &Mutex<Node>, bond: &Bond) -> Built {
    let n = node.lock().unwrap();
    let c = net(&n);
    let l = n.chain().ledger();
    let r = n.height();
    let a = n.anchor_height().min(r);
    let (leaf_index, siblings) = note_path(&n, &bond.commitment(&c), a);
    let context = l.unbond_context(l.note_root_at(a).unwrap(), r).unwrap();
    let mut tx = unbond(&c, bond, leaf_index, siblings, &context);
    tx.proof_suite = SUITE;
    Built { tx, ctx: Ctx::Unbond(context), bound: bond.exit_tag(&c).to_vec() }
}

fn exit(node: &Mutex<Node>, bond: &Bond) -> Built {
    let n = node.lock().unwrap();
    let c = net(&n);
    let l = n.chain().ledger();
    let r = n.height();
    let a = n.anchor_height().min(r);
    let (leaf_index, siblings) = note_path(&n, &bond.commitment(&c), a);
    let context = l.bond_exit_context(l.note_root_at(a).unwrap(), r).unwrap();
    let (mut tx, output) = bond_exit(&c, bond, leaf_index, siblings, &context, FEE);
    tx.proof_suite = SUITE;
    Built { tx, ctx: Ctx::Exit(context), bound: output.to_vec() }
}

/// The stake keys of one package: prover and verifier.
struct StakeKeys {
    prover: stake_air_zk::prover::StakeProver,
    verifier: stake_air_zk::verifier::StakeVerifier,
    chain: Vec<u8>,
    /// Main's verifier with the keys of another package where they differ, and those programs.
    foreign: Option<(stake_air_zk::verifier::StakeVerifier, Vec<String>)>,
}

/// The verifying keys of `other` that differ from `main`'s, in a verifier with main's parameters.
fn foreign_keys(other: &Path, main: &Path) -> (stake_air_zk::verifier::StakeVerifier, Vec<String>) {
    let params = stake_air_zk::suite::manifest_params(main, &pin(main)).unwrap();
    let mut v = stake_air_zk::verifier::StakeVerifier::with_params(params);
    v.key_mode = stake_air_zk::suite::manifest_key_mode(main, &pin(main)).unwrap();
    let mut differing = vec![];
    for line in std::fs::read_to_string(other.join("manifest.txt")).unwrap().lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(program) = f.first().and_then(|n| stake_air_zk::suite::StakeProgram::parse(n)) else { continue };
        let bytes = std::fs::read(other.join(f[2])).unwrap();
        if std::fs::read(main.join(f[2])).ok().as_ref() != Some(&bytes) {
            let vk = payment_air_zk::suite::decode_vk(&bytes).unwrap();
            stake_air_zk::suite::add_verifier(&mut v, program, vk, stake_air_zk::prove::LOG_STACKED).unwrap();
            differing.push(program.name());
        }
    }
    (v, differing)
}

fn verify_with(v: &stake_air_zk::verifier::StakeVerifier, tx: &StakeTx, ctx: &Ctx) -> Result<(), String> {
    let (s, p) = (&tx.statement, &tx.proof);
    match ctx {
        Ctx::Create(c) => v.verify_bond_create(s, p, c),
        Ctx::Exit(c) => v.verify_bond_exit(s, p, c),
        Ctx::Unbond(c) => v.verify_unbond(s, p, c),
        Ctx::Attest(c, d) => v.verify_attestation_for_duty(s, p, c, d),
    }
}

impl StakeKeys {
    fn load(keys: &Path, cache: &Path, chain: &[u8]) -> Self {
        let log = stake_air_zk::prove::LOG_STACKED;
        let manifest = pin(keys);
        let verifier = stake_air_zk::suite::load(keys, &manifest, log).unwrap();
        Self { prover: stake_air_zk::prover::StakeProver { keys: keys.into(), manifest_sha3_512: manifest, cache: cache.into(), log_stacked_height: log }, verifier, chain: chain.into(), foreign: None }
    }

    /// The transaction with its transport replaced by a proof.
    fn prove(&self, what: &str, b: &Built, report: &Report) -> Result<StakeTx, String> {
        let duty = match &b.ctx {
            Ctx::Attest(_, d) if *d != checkpoint_duty_id() => Some(*d),
            _ => None,
        };
        own_peak_mib(true);
        let started = Instant::now();
        let mut phases = vec![];
        let proof = self.prover.prove(&b.tx.proof, duty, &mut |p| phases.push(json!([p.phase, p.elapsed_s])))?;
        let (seconds, peak) = (started.elapsed().as_secs_f64(), own_peak_mib(false));
        let tx = StakeTx { proof, ..b.tx.clone() };
        let t = Instant::now();
        self.verify(&tx, &b.ctx)?;
        let verify_ms = t.elapsed().as_secs_f64() * 1e3;
        // The same keys serve other networks: the proof must not hold for another chain id.
        let elsewhere = StakeTx { statement: tamper(&tx.statement, &self.chain), ..tx.clone() };
        let e = self.verify(&elsewhere, &b.ctx).err().unwrap_or_else(|| panic!("{what}: the proof holds for another chain id"));
        report.line(json!({"refused": format!("{what}: the verifier, statement of another chain id"), "error": e}));
        if let Some((foreign, differing)) = &self.foreign {
            let program = stake_air_zk::suite::StakeProgram::of_input(&b.tx.proof).map(|p| p.name()).unwrap_or_default();
            if differing.contains(&program) {
                let e = verify_with(foreign, &tx, &b.ctx).err().unwrap_or_else(|| panic!("{what}: the proof holds under the other package's key"));
                report.line(json!({"refused": format!("{what}: the verifier with the other package's {program} key"), "error": e}));
            } else {
                report.line(json!({"skipped": format!("{what}: the other package's {program} key"), "reason": "it is byte-identical"}));
            }
        }
        report.line(json!({
            "proved": what, "family": "stake", "proof_bytes": tx.proof.len(), "statement_bytes": tx.statement.len(), "prove_s": seconds,
            "peak_mib": peak, "verify_ms": verify_ms, "phases": phases, "prover": "in process",
        }));
        Ok(tx)
    }

    fn verify(&self, tx: &StakeTx, ctx: &Ctx) -> Result<(), String> {
        verify_with(&self.verifier, tx, ctx)
    }
}

/// What the refusals of one new statement need: earlier proofs and the report.
struct Checks {
    report: Report,
    /// Every accepted proof so far, payment and stake.
    proofs: Vec<(String, Vec<u8>)>,
    chain: Vec<u8>,
}

impl Checks {
    /// Refusals around a proven stake transaction, then its acceptance into a block.
    fn stake(&mut self, node: &Mutex<Node>, what: &str, b: &Built, tx: &StakeTx, payout: &str) -> Value {
        for (other, proof) in self.proofs.clone() {
            self.report.refused(&format!("{what} statement with the {other} proof"), submit_stake(node, &StakeTx { proof, ..tx.clone() }));
        }
        self.report.refused(&format!("{what}: its transport as the proof"), submit_stake(node, &b.tx));
        self.report.refused(&format!("{what}: one statement bit changed"), submit_stake(node, &StakeTx { statement: tamper(&tx.statement, &b.bound), ..tx.clone() }));
        for at in [16, tx.proof.len() / 2, tx.proof.len() - 1] {
            self.report.refused(&format!("{what}: proof byte {at} changed"), submit_stake(node, &StakeTx { proof: flip(&tx.proof, at), ..tx.clone() }));
        }
        self.report.refused(&format!("{what}: statement of another chain id"), submit_stake(node, &StakeTx { statement: tamper(&tx.statement, &self.chain), ..tx.clone() }));
        self.report.refused(&format!("{what}: as suite 1"), submit_stake(node, &StakeTx { proof_suite: 1, ..tx.clone() }));
        let t = Instant::now();
        let r = submit_stake(node, tx).unwrap_or_else(|e| panic!("{what}: {e}"));
        let admit = t.elapsed().as_secs_f64() * 1e3;
        let m = mine(node, payout);
        assert_eq!((m.stake.len(), m.stake[0].proof_suite), (1, SUITE), "{what}: the block carries it");
        self.report.line(json!({"accepted": what, "height": m.height, "block_bytes": m.body_bytes().len(), "admit_ms": admit}));
        self.proofs.push((what.into(), tx.proof.clone()));
        r
    }
}

/// A payment-air prover configuration for one key package.
fn pa2(exe: &Path, keys: &Path, cache: &Path, work: &Path) -> ProverConfig {
    let p = Pa2Config { exe: exe.into(), suite: SUITE, kind: rules::PAYMENT_SUITE.1.into(), keys: keys.into(), manifest_sha3_512: pin(keys), cache: cache.into() };
    ProverConfig { nice: None, work_dir: Some(work.into()), device: Some("cpu".into()), ..ProverConfig::pa2(p) }
}

/// Give freed heap pages back to the system, where the allocator has a call for it.
fn release_freed_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" {
            fn malloc_trim(pad: usize) -> i32;
        }
        // SAFETY: glibc's malloc_trim only releases free heap pages.
        unsafe { malloc_trim(0) };
    }
}

/// Resident memory of this process now, in MiB.
fn own_rss_mib() -> u64 {
    status_kb("self", "VmRSS:").unwrap_or(0) / 1024
}

fn pa2_prove(cfg: &ProverConfig, input: &[u8]) -> (Vec<u8>, f64, u64, Vec<String>) {
    z0_wallet::prover::stop_pa2_server();
    // The in-process stake proofs leave gigabytes in the allocator; the 8x2 proof needs them.
    release_freed_memory();
    eprintln!("{}", json!({"test_rss_mib_before_payment_proof": own_rss_mib()}));
    let watch = ChildPeak::start();
    let mut lines: Vec<String> = vec![];
    let out = prove(cfg, input, &mut |p| {
        if lines.last() != Some(&p.last_line) {
            lines.push(p.last_line.clone());
        }
    }, &AtomicBool::new(false))
    .unwrap();
    let peak = watch.stop();
    z0_wallet::prover::stop_pa2_server();
    (out.proof, out.elapsed.as_secs_f64(), peak, lines)
}

struct Payments<'a> {
    node: &'a Mutex<Node>,
    path: PathBuf,
    cfg: ProverConfig,
    other: Option<(ProverConfig, bool)>,
    verifier: payment_air_zk::suite::SuiteVerifier,
    payout: String,
}

impl Payments<'_> {
    /// The wallet pays itself `amount` from `notes`: refusals, acceptance into a block, and
    /// the outputs found after finality.
    fn pay(&self, checks: &mut Checks, w: &mut Wallet, shape: &str, notes: Vec<Note>, amount: u64) {
        let node = self.node;
        let keys = w.unlock(PASS).unwrap();
        let req = SendRequest { recipient: w.capability().to_vec(), label: "self".into(), amount, fee: FEE };
        let p = z0_wallet::send::prepare_send_notes(w, &keys, &mut InProcess(node), &req, notes).unwrap();
        let what = format!("payment {shape}");
        let (proof, seconds, peak, lines) = pa2_prove(&self.cfg, &p.prover_input);
        let t = Instant::now();
        self.verifier.verify(&p.statement, &proof, &p.context).unwrap();
        let verify_ms = t.elapsed().as_secs_f64() * 1e3;
        let elsewhere = tamper(&p.statement, &checks.chain);
        let e = self.verifier.verify(&elsewhere, &proof, &p.context).err().unwrap_or_else(|| panic!("{what}: the proof holds for another chain id"));
        checks.report.line(json!({"refused": format!("{what}: the verifier, statement of another chain id"), "error": e}));
        checks.report.refused(&format!("{what}: statement of another chain id"), submit_payment(node, &elsewhere, &proof, p.reference_height));
        checks.report.line(json!({
            "proved": what, "family": "payment", "proof_bytes": proof.len(), "statement_bytes": p.statement.len(), "prove_s": seconds,
            "peak_mib": peak, "verify_ms": verify_ms, "phases": lines, "prover": "pa2-prover, server started for this proof",
        }));
        let r = p.reference_height;
        for (other, bad) in checks.proofs.clone() {
            checks.report.refused(&format!("{what} statement with the {other} proof"), submit_payment(node, &p.statement, &bad, r));
        }
        let field = hex::decode(&p.outputs[0]).unwrap();
        checks.report.refused(&format!("{what}: one statement bit changed"), submit_payment(node, &tamper(&p.statement, &field), &proof, r));
        for at in [16, proof.len() / 2, proof.len() - 1] {
            checks.report.refused(&format!("{what}: proof byte {at} changed"), submit_payment(node, &p.statement, &flip(&proof, at), r));
        }
        if let (Some((other, same)), "1x2") = (&self.other, shape) {
            // With one verifying key in both packages a proof of an ordinary input is the same
            // statement under either; only differing keys can be told apart here.
            if *same {
                checks.report.line(json!({"skipped": format!("{what}: proof under the other key package"), "reason": "its verifying key is byte-identical"}));
            } else {
                let (bad, ..) = pa2_prove(other, &p.prover_input);
                checks.report.refused(&format!("{what}: proof under the other key package"), submit_payment(node, &p.statement, &bad, r));
            }
        }
        let t = Instant::now();
        let s = z0_wallet::send::submit_suite(&mut InProcess(node), &p, &proof, SUITE).unwrap_or_else(|e| panic!("{what}: {e}"));
        let admit = t.elapsed().as_secs_f64() * 1e3;
        record_pending(w, &p, &s, 0);
        w.save(&self.path).unwrap();
        let m = mine(node, &self.payout);
        assert_eq!(m.body.payments.len(), 1, "{what}: the block carries it");
        checks.report.line(json!({"accepted": what, "height": m.height, "block_bytes": m.body_bytes().len(), "admit_ms": admit}));
        checks.proofs.push((what, proof));
        mine_to(node, m.height + rules::FINALITY_DEPTH + 1, &self.payout);
        sync(w, &mut InProcess(node)).unwrap();
        let found = receive(w, &keys, &mut InProcess(node)).unwrap();
        assert_eq!((found.new_notes, found.received), (2, amount + p.change), "{shape}: both outputs found");
        sync(w, &mut InProcess(node)).unwrap();
    }
}

fn spendable(w: &Wallet, f: impl Fn(&Note) -> bool) -> Note {
    w.scan().notes.iter().find(|n| f(n) && w.scan().is_spendable(n)).cloned().expect("a spendable note")
}

#[test]
#[ignore = "real proofs under the pinned mainnet keys (see the module docs)"]
fn pinned_mainnet_keys_prove_and_verify_every_statement() {
    let (pa2_keys, sa2_keys) = (var("Z0_PA2_KEYS"), var("Z0_SA2_KEYS"));
    assert_eq!(pin(&pa2_keys), rules::PA2_MAIN.manifest_sha3_512, "Z0_PA2_KEYS is not the PA2-MAIN package this build pins");
    assert_eq!(pin(&sa2_keys), rules::SA2_MAIN.manifest_sha3_512, "Z0_SA2_KEYS is not the SA2-MAIN package this build pins");
    let exe = var("Z0_PA2_PROVER");
    let sa2_exe = var("Z0_SA2_PROVER");
    let d = dir("node");
    let work = dir("work");
    let cache = opt("Z0_KEYS_CACHE").unwrap_or_else(|| work.join("cache"));

    // A wallet with the d2 owner binding, as on main.
    let binding = |pk: &[u8]| payment_air_zk::prover::owner_binding(payment_air_zk::payment::KeyMode::D2, pk).map_err(WalletError::Format);
    let wpath = work.join("wallet.json");
    let (mut w, _) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(Some((rules::PAYMENT_SUITE.1, &binding)))).unwrap();
    w.save_new(&wpath).unwrap();
    let mine_hex = w.capability_hex().to_string();
    // The binder z0-wallet sets on a d2 chain: the pa2-prover's own `binding`.
    let owner_pk = w.unlock(PASS).unwrap().authorization_key().public_key();
    let own_binding = binding(&owner_pk).unwrap();
    w.set_owner_binder(OwnerBinder::prover(exe.clone(), rules::PAYMENT_SUITE.1.into()));
    assert_eq!(w.owner_binder().unwrap().binding(&owner_pk).unwrap(), own_binding, "pa2-prover binding");

    // The chain: mainnet rules, main's suite pins, a throwaway genesis whose premine pays the wallet.
    let mut chains = approved_registry(0);
    chains.retain(|c| c.id == ID_DOGE);
    let o = GenesisOptions {
        genesis_time: T0,
        premine: mine_hex.clone(),
        anchoring: Some(AnchoringPins { required_from: 0, dev_qpow_unanchored: true, chains }),
        dev_options: vec!["no-quantus-anchor".into(), "regtest-parents".into()],
        pa2_keys: Some(pa2_keys.display().to_string()),
        sa2_keys: Some(sa2_keys.display().to_string()),
        target_bits: Some(255),
        ..GenesisOptions::default()
    };
    let p = profile::genesis_params(Profile::Dev, &o).unwrap();
    let (pay, stake) = profile::main_suites(Profile::Main).unwrap();
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    assert!(same(&p.payment_suites[0].manifest_sha3_512, &pay.manifest_sha3_512) && same(&p.stake_suites[0].manifest_sha3_512, &stake.manifest_sha3_512));
    assert_eq!((p.payment_suites[0].kind.as_str(), p.stake_suites[0].kind.as_str()), (pay.kind.as_str(), stake.kind.as_str()));
    assert_eq!((p.payment_suites[0].params_id.as_str(), p.stake_suites[0].params_id.as_str()), (rules::PARAMS_ID, rules::PARAMS_ID));
    let main = z0_core::EmissionParams::main();
    assert_eq!((p.emission().staking_epoch_blocks, p.emission().reward_maturity_blocks), (main.staking_epoch_blocks, main.reward_maturity_blocks));
    assert_eq!((main.staking_epoch_blocks, main.reward_maturity_blocks, p.note_version()), (L, MATURITY, 3));
    std::fs::write(d.join(Profile::Dev.file()), serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    let node = Mutex::new(Node::open(&d, T0).unwrap().0);
    {
        let n = node.lock().unwrap();
        assert!(n.payments_enabled() && n.stake_enabled());
        assert_eq!(n.chain().ledger().stake_params(), StakeParams { epoch_blocks: L, reward_maturity_blocks: MATURITY, note_version: 3 });
    }
    let c = net(&node.lock().unwrap());
    let other = hex::encode(dev_capability_for(c.chain, "miner", rules::NOTE_VERSION));
    use_note_version_3();
    use_epoch_blocks(L);
    let mut checks = Checks { report: Report(opt("Z0_E2E_REPORT"), 0), proofs: vec![], chain: c.chain.to_vec() };

    let mut sa2 = StakeKeys::load(&sa2_keys, &cache.join("sa2"), &checks.chain);
    sa2.foreign = opt("Z0_SA2_TEST_KEYS").map(|k| foreign_keys(&k, &sa2_keys));
    if let Some((_, differing)) = &sa2.foreign {
        checks.report.line(json!({"other_stake_package_differs_in": differing}));
    }
    // The creation, exit and unbond keys again under a longer reward maturity: the keys do not
    // depend on it, so only the verifier's own value can tell such a proof from main's.
    let longer = work.join("sa2-longer");
    std::fs::create_dir_all(&longer).unwrap();
    let mut manifest = format!("params {L} {} 3\nbinding d2\n", 2 * MATURITY);
    for line in std::fs::read_to_string(sa2_keys.join("manifest.txt")).unwrap().lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() == 3 && f[0] != "attest" {
            std::fs::copy(sa2_keys.join(f[2]), longer.join(f[2])).unwrap();
            manifest += &format!("{line}\n");
        }
    }
    std::fs::write(longer.join("manifest.txt"), manifest).unwrap();
    let sa2_longer = StakeKeys::load(&longer, &cache.join("sa2"), &checks.chain);
    let pays = Payments {
        node: &node,
        path: wpath.clone(),
        cfg: pa2(&exe, &pa2_keys, &cache.join("pa2"), &work),
        other: opt("Z0_PA2_TEST_KEYS").map(|k| (pa2(&exe, &k, &cache.join("pa2-other"), &work), same_file(&k, &pa2_keys, "vk_1x2.bin"))),
        verifier: payment_air_zk::suite::SuiteVerifier::load(&pa2_keys, &pin(&pa2_keys), payment_air_zk::payment::KeyMode::D2).unwrap(),
        payout: other.clone(),
    };
    z0_wallet::check_suite(&pays.cfg, &mut InProcess(&node)).expect("the wallet's manifest is the node's");

    // Rewards to the wallet at heights 1..=9 and REWARD_HEIGHT.
    mine_to(&node, 9, &mine_hex);
    mine_to(&node, REWARD_HEIGHT - 1, &other);
    mine(&node, &mine_hex);
    mine_to(&node, REWARD_HEIGHT + rules::FINALITY_DEPTH + 1, &other);
    sync(&mut w, &mut InProcess(&node)).unwrap();

    // Payment 1x2: the premine pays the exact input of the first bond.
    let d100 = 100 * COIN;
    let premine = spendable(&w, |n| n.role == NoteRole::LaunchReserve);
    pays.pay(&mut checks, &mut w, "1x2", vec![premine], d100 + FEE);

    // Valid proofs for the test network's chain id under the same keys, refused here.
    let t = Net { chain: test_network(), ..c };
    let keys = w.unlock(PASS).unwrap();
    let (statement, ctx, input) = payment_elsewhere(&keys, own_binding, &t, d100);
    let (proof, seconds, peak, _) = pa2_prove(&pays.cfg, &input);
    pays.verifier.verify(&statement, &proof, &ctx).expect("the proof holds for z0-test");
    checks.report.line(json!({"proved": "payment 1x2 for z0-test", "family": "payment", "proof_bytes": proof.len(), "prove_s": seconds, "peak_mib": peak}));
    checks.report.refused("payment 1x2 proven for z0-test, submitted here", submit_payment(&node, &statement, &proof, height(&node)));
    let here = TransportContext { chain_id: c.chain, ..ctx.clone() };
    let e = pays.verifier.verify(&rechain(&statement, &t.chain, &c.chain), &proof, &here).err().expect("a z0-test proof holds for this chain id");
    checks.report.line(json!({"refused": "payment 1x2 proven for z0-test: the verifier, chain id changed to this chain's", "error": e}));
    checks.proofs.push(("payment 1x2 for z0-test".into(), proof));

    let other_bond = Bond { seed: 0x60, denomination: d100, creation_epoch: 0, term: 0 };
    let (anchor, siblings) = z0_ledger::paths::note_path(&t.chain, &[other_bond.commitment(&t)], 0).unwrap();
    let uctx = TransportUnbondContext { chain_id: t.chain, protocol_version: t.protocol, validation_tag: t.tag, anchor, parent_height: 3 * L + 100 };
    let b = Built { tx: StakeTx { proof_suite: SUITE, ..unbond(&t, &other_bond, 0, siblings, &uctx) }, ctx: Ctx::Unbond(uctx.clone()), bound: vec![] };
    let started = Instant::now();
    let proof = sa2.prover.prove(&b.tx.proof, None, &mut |_| ()).unwrap();
    let tx = StakeTx { proof, ..b.tx.clone() };
    sa2.verify(&tx, &b.ctx).expect("the proof holds for z0-test");
    checks.report.line(json!({"proved": "unbond request for z0-test", "family": "stake", "proof_bytes": tx.proof.len(), "prove_s": started.elapsed().as_secs_f64()}));
    checks.report.refused("unbond request proven for z0-test, submitted here", submit_stake(&node, &tx));
    let moved = StakeTx { statement: rechain(&tx.statement, &t.chain, &c.chain), ..tx.clone() };
    let e = sa2.verify(&moved, &Ctx::Unbond(TransportUnbondContext { chain_id: c.chain, ..uctx })).err().expect("a z0-test proof holds for this chain id");
    checks.report.line(json!({"refused": "unbond request proven for z0-test: the verifier, chain id changed to this chain's", "error": e}));
    checks.proofs.push(("unbond request for z0-test".into(), tx.proof));

    // Bond creation with one input (an ordinary origin).
    let mut bond1 = Bond { seed: 0x40, denomination: d100, creation_epoch: 0, term: 0 };
    let exact = spendable(&w, |n| n.amount == d100 + FEE);
    let b = create(&node, &w, &mut bond1, &[&exact], FEE).unwrap();
    let tx = sa2.prove("bond creation, 1 input", &b, &checks.report).unwrap();
    checks.stake(&node, "bond creation, 1 input", &b, &tx, &other);
    let bond = call(&node, "getbond", json!({"commitment": hex::encode(bond1.commitment(&c))})).unwrap();
    assert_eq!(bond["activation_epoch"].as_u64(), Some(bond1.activation()), "{bond}");
    assert_eq!(bond1.activation(), bond1.creation_epoch + 1, "main bonds activate one epoch after creation");

    // The wallet's own bond creation: a note of the d2 binding, proven by sa2-prover.
    let big = w.scan().notes.iter().filter(|n| n.role == NoteRole::Payment && w.scan().is_spendable(n)).max_by_key(|n| n.amount).cloned().unwrap();
    pays.pay(&mut checks, &mut w, "1x2, input of the wallet's bond", vec![big], d100 + FEE);
    let sp = StakeProver::sa2(Sa2Config {
        exe: sa2_exe,
        suite: SUITE,
        keys: sa2_keys.clone(),
        manifest_sha3_512: pin(&sa2_keys),
        cache: cache.join("sa2-exe"),
        nice: None,
        work_dir: Some(work.clone()),
    });
    let keys = w.unlock(PASS).unwrap();
    let timing = StakeTiming { epoch_margin: 30, window_margin: 0, attempts: 1, ..StakeTiming::default() };
    let (watch, started) = (ChildPeak::start(), Instant::now());
    let created = wallet_stake::create_bond_timed(&mut w, &keys, &mut InProcess(&node), &wpath, d100, 0, FEE, Some(&sp), &timing, &mut |_| {}, &mut |m| eprintln!("{m}"))
        .unwrap_or_else(|e| panic!("the wallet's bond creation: {e}"));
    let (seconds, peak) = (started.elapsed().as_secs_f64(), watch.stop());
    w.save(&wpath).unwrap();
    let m = mine(&node, &other);
    assert_eq!((m.stake.len(), m.stake[0].proof_suite), (1, SUITE), "the block carries the wallet's bond");
    let tx = m.stake[0].clone();
    checks.report.line(json!({
        "proved": "bond creation, 1 input, by the wallet", "family": "stake", "proof_bytes": tx.proof.len(), "statement_bytes": tx.statement.len(),
        "prove_s": seconds, "peak_mib": peak, "prover": "sa2-prover through z0-wallet (witness, local relation check, proof)",
    }));
    checks.report.line(json!({"accepted": "bond creation, 1 input, by the wallet", "height": m.height, "block_bytes": m.body_bytes().len()}));
    let bond = call(&node, "getbond", json!({"commitment": created.commitment})).unwrap();
    assert_eq!(bond["activation_epoch"].as_u64(), Some(created.activation_epoch), "{bond}");
    checks.report.refused("bond creation by the wallet, again", submit_stake(&node, &tx));
    checks.proofs.push(("bond creation by the wallet".into(), tx.proof));

    // Epoch 2: attestation + claim, then the session-key registration for PERIOD.
    mine_to(&node, 2 * L + 59, &other);
    let b = attestation(&node, &bond1, 0x80, checkpoint_duty_id());
    let tx = sa2.prove("attestation + claim", &b, &checks.report).unwrap();
    let issued = node.lock().unwrap().chain().ledger().total_issued();
    let r = checks.stake(&node, "attestation + claim", &b, &tx, &other);
    let claim = r["claim_amount"].as_u64().unwrap();
    assert!(claim > 0);
    let after = node.lock().unwrap().chain().ledger().total_issued();
    assert!(after >= issued + claim, "the claim is issued");

    let b = attestation(&node, &bond1, 0x90, session_key_duty_id(PERIOD));
    let next = attestation(&node, &bond1, 0x90, session_key_duty_id(PERIOD + 1));
    let tx = sa2.prove("session-key registration", &b, &checks.report).unwrap();
    checks.report.refused("registration for the next period with this period's proof", submit_stake(&node, &StakeTx { proof: tx.proof.clone(), ..next.tx.clone() }));
    checks.stake(&node, "session-key registration", &b, &tx, &other);
    let keys = call(&node, "getvotekeys", json!({"period": PERIOD})).unwrap();
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1, "the session key is registered: {keys}");

    // A vote signed with the registered key.
    mine_to(&node, PERIOD * K + 10, &other);
    let t = call(&node, "getvotetarget", json!({})).unwrap();
    let link = VoteLink::from_bytes(&hex::decode(t["link_hex"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(link.period, PERIOD);
    let sig = VoteSigner::from_seed(&Zeroizing::new([0x90; 32])).sign(&c.chain, &link).unwrap();
    call(&node, "submitvote", json!({"link_hex": hex::encode(link.to_bytes()), "key_index": keys["keys"][0]["index"], "signature_hex": hex::encode(sig)})).unwrap();
    mine(&node, &other);
    checks.report.line(json!({"finality": call(&node, "getfinality", json!({})).unwrap()}));

    // Epoch 3: the unbond request. The exit opens at epoch 3 + 1 + 7.
    mine_to(&node, 3 * L + 100, &other);
    let b = unbond_request(&node, &bond1);
    let tx = sa2.prove("unbond request", &b, &checks.report).unwrap();
    checks.stake(&node, "unbond request", &b, &tx, &other);

    // The rewards of heights 1..=9 mature: payments 2x2 and 8x2.
    mine_to(&node, 9 + MATURITY + 1, &other);
    sync(&mut w, &mut InProcess(&node)).unwrap();
    let d1000 = 1000 * COIN;
    let reward = w.scan().notes.iter().find(|n| n.role == NoteRole::Miner && n.height == REWARD_HEIGHT).cloned().unwrap();
    let change = spendable(&w, |n| n.role == NoteRole::Payment);
    let first = spendable(&w, |n| n.role == NoteRole::Miner && n.height == 1);
    pays.pay(&mut checks, &mut w, "2x2", vec![change, first], d1000 + FEE - reward.amount);
    let eight: Vec<Note> = (2..=9).map(|h| spendable(&w, |n| n.role == NoteRole::Miner && n.height == h)).collect();
    pays.pay(&mut checks, &mut w, "8x2", eight, 50 * COIN);

    // Bond creation with two inputs, one a reward that main's maturity does not yet allow.
    let mut bond2 = Bond { seed: 0x50, denomination: d1000, creation_epoch: 0, term: 0 };
    let part = spendable(&w, |n| n.amount == d1000 + FEE - reward.amount);
    assert!(height(&node) < REWARD_HEIGHT + MATURITY - 2, "the reward is still immature");
    let b = create(&node, &w, &mut bond2, &[&part, &reward], FEE).unwrap();
    let e = sa2.prove("bond creation with an immature reward", &b, &checks.report).err().expect("the prover refuses an immature reward");
    checks.report.line(json!({"refused": "bond creation with an immature reward: the prover under the pinned keys", "error": e, "reference_height": b.tx.reference_height}));
    // One block before the reward's 20,160th the prover still refuses; one later it proves.
    mine_to(&node, REWARD_HEIGHT + MATURITY - 2, &other);
    let b = create(&node, &w, &mut bond2, &[&part, &reward], FEE).unwrap();
    let e = sa2.prove("bond creation one block before maturity", &b, &checks.report).err().expect("the prover refuses one block early");
    checks.report.line(json!({"refused": "bond creation one block before the reward matures: the prover under the pinned keys", "error": e, "reference_height": b.tx.reference_height}));
    mine(&node, &other);
    let b = create(&node, &w, &mut bond2, &[&part, &reward], FEE).unwrap();
    assert_eq!(b.tx.reference_height + 1, REWARD_HEIGHT + MATURITY);
    checks.report.line(json!({"first_mature_reference_height": b.tx.reference_height, "reward_height": REWARD_HEIGHT, "maturity": MATURITY}));
    let tx = sa2.prove("bond creation, 2 inputs", &b, &checks.report).unwrap();
    checks.stake(&node, "bond creation, 2 inputs", &b, &tx, &other);

    // The maturity enters the creation proof as the public threshold p + 1 - maturity, which
    // exists only past the first 20,160 blocks. Here a proof made for 40,320 with the same key
    // (an ordinary input, so it can be made) must not hold under main's verifier.
    let big = w.scan().notes.iter().filter(|n| n.role == NoteRole::Payment && w.scan().is_spendable(n)).max_by_key(|n| n.amount).cloned().unwrap();
    let mut probe = Bond { seed: 0x70, denomination: d100, creation_epoch: 0, term: 0 };
    let b = create(&node, &w, &mut probe, &[&big], big.amount - d100).unwrap();
    assert!(b.tx.reference_height + 1 > MATURITY);
    let proof = sa2_longer.prover.prove(&b.tx.proof, None, &mut |_| ()).unwrap_or_else(|e| panic!("the package with the longer maturity does not prove: {e}"));
    let bad = StakeTx { proof, ..b.tx.clone() };
    sa2_longer.verify(&bad, &b.ctx).unwrap();
    let e = sa2.verify(&bad, &b.ctx).err().expect("a proof for another maturity holds under main's verifier");
    checks.report.line(json!({"refused": "bond creation: the verifier, proof for a maturity of 40,320 under the same key", "error": e, "reference_height": b.tx.reference_height}));
    checks.report.refused("bond creation: proof for a maturity of 40,320 under the same key", submit_stake(&node, &bad));

    // Epoch 9: the second bond attests against the ended set that holds the first.
    mine_to(&node, 9 * L + 59, &other);
    assert_eq!(node.lock().unwrap().chain().ledger().ended_tags(9).len(), 1);
    let b = attestation(&node, &bond2, 0xA0, checkpoint_duty_id());
    let tx = sa2.prove("attestation + claim, non-empty ended set", &b, &checks.report).unwrap();
    checks.stake(&node, "attestation + claim, non-empty ended set", &b, &tx, &other);

    // Epoch 11: the first bond exits.
    mine_to(&node, 11 * L - 2, &other);
    let early = exit(&node, &bond1);
    mine(&node, &other);
    let b = exit(&node, &bond1);
    let tx = sa2.prove("bond exit", &b, &checks.report).unwrap();
    checks.report.refused("bond exit one block early with the exit proof", submit_stake(&node, &StakeTx { proof: tx.proof.clone(), ..early.tx.clone() }));
    checks.stake(&node, "bond exit", &b, &tx, &other);
    checks.report.refused("bond exit again", submit_stake(&node, &tx));

    // Restart: the replay rebuilds the same state from the stored blocks.
    let (digest, tip) = {
        let n = node.lock().unwrap();
        (n.chain().ledger().state_digest(), n.height())
    };
    drop(pays);
    drop(node);
    let started = Instant::now();
    let n = Node::open(&d, T0).unwrap().0;
    assert_eq!((n.chain().ledger().state_digest(), n.height()), (digest, tip));
    checks.report.line(json!({"replay_s": started.elapsed().as_secs_f64(), "height": tip, "proofs": checks.proofs.len(), "refusals": checks.report.1}));
    drop(n);
    let _ = (std::fs::remove_dir_all(&d), std::fs::remove_dir_all(&work));
}
