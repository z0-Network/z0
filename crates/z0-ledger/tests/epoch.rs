//! Epoch roots: the entries a recording ledger keeps per block, the statement digest over an
//! epoch and the checks of a root against the blocks, with a stub root verifier that accepts
//! exactly one proof per digest.

#[path = "suite_fixture/mod.rs"]
mod suite_fixture;

use std::sync::{Arc, Mutex};

use sha3::{Digest, Sha3_512};
use suite_fixture::*;
use z0_ledger::aggregate::{AggregateSection, AggregationRules, LeafKey, RootProofVerifier, AGGREGATED, SECTION_VERSION};
use z0_ledger::epoch::{EpochBlock, EpochEntry, EpochLeafKey, EpochReject, EpochRoot, EpochRootVerifier, EpochRules, PAYMENT, ROOT_VERSION};
use z0_ledger::{encode_context, BlockBody, Ledger, PaymentSuite, PaymentTx};

const SUITE2_TAG: &[u8] = b"z0.ledger.test-proof.suite-2";
const KEY1: [u8; 64] = [0x11; 64];
const KEY2: [u8; 64] = [0x22; 64];
const ROOT_SUITE: u16 = 12;
const LENGTH: u64 = 4;

fn stub_proof(digest: &[u8; 64]) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"stub-epoch-root");
    h.update(digest);
    h.finalize().to_vec()
}

/// Accepts the stub proof of the digest and keeps the statements it was handed.
#[derive(Default, Clone)]
struct StubRoot(Arc<Mutex<Vec<Vec<u8>>>>);

impl EpochRootVerifier for StubRoot {
    fn verify(&self, digest: &[u8; 64], entries: &[&EpochEntry], statement: &dyn Fn(usize) -> Option<Vec<u8>>, proof: &[u8]) -> Result<(), String> {
        let mut seen = Vec::new();
        for (i, e) in entries.iter().enumerate() {
            let s = statement(i).ok_or("statement missing")?;
            if <[u8; 64]>::from(Sha3_512::digest(&s)) != e.statement {
                return Err("statement does not match its entry".into());
            }
            seen.push(s);
        }
        *self.0.lock().unwrap() = seen;
        (proof == stub_proof(digest).as_slice()).then_some(()).ok_or_else(|| "root does not attest these entries".into())
    }
}

fn rules(verifier: StubRoot) -> EpochRules {
    EpochRules {
        root_suite: ROOT_SUITE,
        length: LENGTH,
        max_proof_bytes: 1000,
        leaves: vec![EpochLeafKey { stake: false, suite: 1, key: KEY1 }, EpochLeafKey { stake: false, suite: 2, key: KEY2 }],
        verifier: Box::new(verifier),
    }
}

struct NoRoot;
impl RootProofVerifier for NoRoot {
    fn verify(&self, _: &[u8; 64], _: u32, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

/// Suites 1 and 2, aggregation of suite 2 from height 1 (accepting any root), recording from
/// block 1, which has rewards and is final.
fn setup() -> (Ledger, [u8; 64]) {
    let mut l = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    l.set_finality_depth(Some(0)).unwrap();
    l.set_payment_suites(vec![
        PaymentSuite { suite: 1, protocol_version: PROTOCOL, activation_height: 0, sunset_height: None, verifier: Box::new(BoundVerifier(SUITE1_TAG)) },
        PaymentSuite { suite: 2, protocol_version: PROTOCOL, activation_height: 0, sunset_height: None, verifier: Box::new(BoundVerifier(SUITE2_TAG)) },
    ])
    .unwrap();
    l.set_aggregation(Some(AggregationRules {
        root_suite: 9,
        activation_height: 1,
        sunset_height: None,
        max_root_proof_bytes: 1000,
        leaves: vec![LeafKey { suite: 2, key: KEY2 }],
        verifier: Box::new(NoRoot),
    }))
    .unwrap();
    l.record_epochs(true);
    let g = l.genesis_id();
    l.accept_block(g, BlockBody { reward_outputs: vec![[1; 64], [2; 64]], ..body(1, vec![]) }).unwrap();
    l.finalize(1).unwrap();
    let a = l.note_root_at(1).unwrap();
    (l, a)
}

fn body(n: u64, payments: Vec<PaymentTx>) -> BlockBody {
    BlockBody { header_commitment: header(n), reward_outputs: vec![], payments, reward_openings: vec![], aggregate: None }
}

fn pay(l: &Ledger, a: [u8; 64], suite: u16, n: u8) -> PaymentTx {
    let st = statement(a, &[nul(n)], &[[n.wrapping_add(100); 64]], 3);
    let tag = if suite == 1 { SUITE1_TAG } else { SUITE2_TAG };
    let proof = bound_proof(tag, &st, &l.context_at(a, 1).unwrap());
    PaymentTx { statement: st, proof, reference_height: 1, proof_suite: suite }
}

fn next(l: &mut Ledger, payments: Vec<PaymentTx>) {
    let n = l.tip_height() + 1;
    l.accept_block(l.tip_id(), body(n, payments)).unwrap();
}

/// Blocks 2 and 3 with payments of suites 1 and 2: epoch 0 (heights 0-3) and the statements by
/// (height, index).
fn epoch_zero() -> (Ledger, Vec<(u64, Vec<u8>)>) {
    let (mut l, a) = setup();
    let (p1, p2, p3) = (pay(&l, a, 1, 1), pay(&l, a, 2, 2), pay(&l, a, 2, 3));
    next(&mut l, vec![p1.clone(), p2.clone()]);
    next(&mut l, vec![p3.clone()]);
    let statements = vec![(2, p1.statement), (2, p2.statement), (3, p3.statement)];
    (l, statements)
}

fn lookup(statements: &[(u64, Vec<u8>)]) -> impl Fn(u64, usize) -> Option<Vec<u8>> + '_ {
    move |h, i| statements.iter().filter(|(sh, _)| *sh == h).nth(i).map(|(_, s)| s.clone())
}

fn root_over(r: &EpochRules, l: &Ledger, blocks: &[EpochBlock]) -> EpochRoot {
    let (digest, count) = r.statement_digest(l.params(), blocks).unwrap();
    EpochRoot { version: ROOT_VERSION, root_suite: ROOT_SUITE, start: blocks[0].height, end: blocks[0].height + LENGTH, last: blocks.last().unwrap().id, count, proof: stub_proof(&digest) }
}

#[test]
fn a_recording_ledger_keeps_every_proof_carrying_payment_with_its_context() {
    let (l, statements) = epoch_zero();
    let blocks = l.epoch_blocks(0, LENGTH).expect("every block of the epoch recorded");
    assert_eq!(blocks.iter().map(|b| (b.height, b.id)).collect::<Vec<_>>(), (0..LENGTH).map(|h| (h, l.block_at(h).unwrap())).collect::<Vec<_>>());
    assert!(blocks[0].entries.is_empty() && blocks[1].entries.is_empty());
    let context = encode_context(&l.context_at(l.note_root_at(1).unwrap(), 1).unwrap());
    let entry = |suite, s: &[u8]| EpochEntry { kind: PAYMENT, suite, statement: Sha3_512::digest(s).into(), context: context.clone() };
    assert_eq!(blocks[2].entries, vec![entry(1, &statements[0].1), entry(2, &statements[1].1)]);
    assert_eq!(blocks[3].entries, vec![entry(2, &statements[2].1)]);
    assert_eq!(l.epoch_blocks(0, LENGTH + 1), None, "height 4 is not connected");
}

#[test]
fn a_root_over_the_epoch_checks_and_sees_its_statements_in_block_order() {
    let (l, statements) = epoch_zero();
    let verifier = StubRoot::default();
    let r = rules(verifier.clone());
    let blocks = l.epoch_blocks(0, LENGTH).unwrap();
    let root = root_over(&r, &l, &blocks);
    assert_eq!(root.count, 3);
    let decoded = EpochRoot::decode(&root.encode()).unwrap();
    let digest = r.check(l.params(), &decoded, &blocks, &lookup(&statements)).unwrap();
    assert_eq!(digest, r.statement_digest(l.params(), &blocks).unwrap().0);
    assert_eq!(*verifier.0.lock().unwrap(), statements.iter().map(|(_, s)| s.clone()).collect::<Vec<_>>());
}

#[test]
fn a_root_is_refused_for_anything_but_its_epoch() {
    let (l, statements) = epoch_zero();
    let r = rules(StubRoot::default());
    let blocks = l.epoch_blocks(0, LENGTH).unwrap();
    let root = root_over(&r, &l, &blocks);
    let check = |root: &EpochRoot, blocks: &[EpochBlock]| r.check(l.params(), root, blocks, &lookup(&statements));
    assert_eq!(check(&EpochRoot { version: 2, ..root.clone() }, &blocks), Err(EpochReject::UnknownVersion));
    assert_eq!(check(&EpochRoot { root_suite: 9, ..root.clone() }, &blocks), Err(EpochReject::WrongRootSuite));
    assert_eq!(check(&EpochRoot { end: LENGTH + 1, ..root.clone() }, &blocks), Err(EpochReject::NotAnEpoch));
    assert_eq!(check(&EpochRoot { start: 1, end: LENGTH + 1, ..root.clone() }, &blocks), Err(EpochReject::NotAnEpoch));
    assert_eq!(check(&EpochRoot { last: blocks[2].id, ..root.clone() }, &blocks), Err(EpochReject::WrongBlocks));
    assert_eq!(check(&root, &blocks[..3]), Err(EpochReject::WrongBlocks));
    let mut swapped = blocks.clone();
    swapped.swap(1, 2);
    assert_eq!(check(&root, &swapped), Err(EpochReject::WrongBlocks));
    assert_eq!(check(&EpochRoot { count: 2, ..root.clone() }, &blocks), Err(EpochReject::CountMismatch));
    assert_eq!(check(&EpochRoot { proof: vec![], ..root.clone() }, &blocks), Err(EpochReject::ProofSize));
    assert_eq!(check(&EpochRoot { proof: vec![0; 1001], ..root.clone() }, &blocks), Err(EpochReject::ProofSize));
    let mut flipped = root.clone();
    flipped.proof[0] ^= 1;
    assert!(matches!(check(&flipped, &blocks), Err(EpochReject::Root(_))));
    // the same root over changed entries: another context, another suite, one entry fewer
    let mut other = blocks.clone();
    other[3].entries[0].context[0] ^= 1;
    assert!(matches!(check(&root, &other), Err(EpochReject::Root(_))));
    let mut other = blocks.clone();
    other[2].entries[0].suite = 2;
    assert!(matches!(check(&root, &other), Err(EpochReject::Root(_))));
    let mut other = blocks.clone();
    other[2].entries.pop();
    assert!(matches!(check(&EpochRoot { count: 2, ..root.clone() }, &other), Err(EpochReject::Root(_))));
    // a statement the node cannot produce
    assert!(matches!(r.check(l.params(), &root, &blocks, &|_, _| None), Err(EpochReject::Root(_))));
}

#[test]
fn an_entry_of_a_suite_the_root_key_does_not_cover_has_no_root() {
    let (l, _) = epoch_zero();
    let mut r = rules(StubRoot::default());
    r.leaves.retain(|k| k.suite != 2);
    let blocks = l.epoch_blocks(0, LENGTH).unwrap();
    assert_eq!(r.statement_digest(l.params(), &blocks), Err(EpochReject::LeafNotCovered { height: 2, index: 1 }));
    r.leaves.push(EpochLeafKey { stake: true, suite: 2, key: KEY2 });
    assert_eq!(r.statement_digest(l.params(), &blocks), Err(EpochReject::LeafNotCovered { height: 2, index: 1 }), "a stake suite does not cover payments");
}

#[test]
fn aggregated_payments_are_left_to_their_block_root() {
    let (mut l, a) = setup();
    let plain = pay(&l, a, 1, 1);
    let mut agg = pay(&l, a, 2, 2);
    (agg.proof, agg.proof_suite) = (vec![], AGGREGATED | 2);
    let section = AggregateSection { version: SECTION_VERSION, root_suite: 9, count: 1, root_proof: vec![1] };
    let n = l.tip_height() + 1;
    l.accept_block(l.tip_id(), BlockBody { aggregate: Some(section), ..body(n, vec![plain.clone(), agg]) }).unwrap();
    let entries = &l.epoch_blocks(2, 3).unwrap()[0].entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].statement, <[u8; 64]>::from(Sha3_512::digest(&plain.statement)));
}

#[test]
fn a_reorganization_replaces_the_recorded_blocks() {
    let (mut l, a) = setup();
    let b1 = l.tip_id();
    let p = pay(&l, a, 1, 1);
    next(&mut l, vec![p]);
    let mut side2 = body(2, vec![]);
    side2.header_commitment[9] = 1;
    let (s2, _) = l.accept_block(b1, side2).unwrap();
    let mut side3 = body(3, vec![]);
    side3.header_commitment[9] = 1;
    let (s3, _) = l.accept_block(s2, side3).unwrap();
    l.reorganize_to(s3).unwrap();
    let blocks = l.epoch_blocks(2, 4).unwrap();
    assert_eq!((blocks[0].id, blocks[1].id), (s2, s3));
    assert!(blocks.iter().all(|b| b.entries.is_empty()));
    l.forget_epoch_blocks_below(3);
    assert_eq!(l.epoch_blocks(2, 4), None);
    assert!(l.epoch_blocks(3, 4).is_some());
}

#[test]
fn a_ledger_that_does_not_record_keeps_nothing() {
    let (mut l, a) = setup();
    l.record_epochs(false);
    assert_eq!(l.epoch_blocks(0, 2), None);
    let p = pay(&l, a, 1, 1);
    next(&mut l, vec![p]);
    assert_eq!(l.epoch_blocks(2, 3), None);
}
