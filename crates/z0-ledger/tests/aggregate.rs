//! Aggregated payments: the aggregate section's encoding, block id, activation, block rules and
//! the statement digest, with a stub root verifier that accepts exactly one proof per digest.

#[path = "suite_fixture/mod.rs"]
mod suite_fixture;

use sha3::{Digest, Sha3_512};
use suite_fixture::*;
use z0_ledger::aggregate::{self, AggregateReject, AggregateSection, AggregationRules, Entry, LeafKey, RootProofVerifier, AGGREGATED, SECTION_VERSION};
use z0_ledger::{block_id, decode_body, encode_body, BlockBody, Ledger, LedgerError, PaymentReject, PaymentSuite, PaymentTx};

const SUITE2_TAG: &[u8] = b"z0.ledger.test-proof.suite-2";
const SUITE3_TAG: &[u8] = b"z0.ledger.test-proof.suite-3";
const KEY2: [u8; 64] = [0x22; 64];
const ROOT_SUITE: u16 = 9;
const MAX_ROOT: usize = 1000;
const ACTIVATION: u64 = 3;

fn stub_root(digest: &[u8; 64], count: u32) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"stub-root");
    h.update(digest);
    h.update(count.to_be_bytes());
    h.finalize().to_vec()
}

struct StubRoot;
impl RootProofVerifier for StubRoot {
    fn verify(&self, digest: &[u8; 64], count: u32, proof: &[u8]) -> Result<(), String> {
        (proof == stub_root(digest, count).as_slice()).then_some(()).ok_or_else(|| "root does not attest these statements".into())
    }
}

fn rules(activation: u64) -> AggregationRules {
    AggregationRules {
        root_suite: ROOT_SUITE,
        activation_height: activation,
        sunset_height: None,
        max_root_proof_bytes: MAX_ROOT,
        leaves: vec![LeafKey { suite: 2, key: KEY2 }],
        verifier: Box::new(StubRoot),
    }
}

/// Suites 1, 2 (until `sunset`) and 3, aggregation of suite 2 from `activation` (`None`: no rules),
/// block 1 with rewards, finalized; then empty blocks up to `tip`.
fn setup(aggregation: Option<u64>, sunset: Option<u64>, tip: u64) -> (Ledger, [u8; 64]) {
    let mut l = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    l.set_finality_depth(Some(0)).unwrap();
    l.set_payment_suites(vec![
        PaymentSuite { suite: 1, protocol_version: PROTOCOL, activation_height: 0, sunset_height: None, verifier: Box::new(BoundVerifier(SUITE1_TAG)) },
        PaymentSuite { suite: 2, protocol_version: PROTOCOL, activation_height: 0, sunset_height: sunset, verifier: Box::new(BoundVerifier(SUITE2_TAG)) },
        PaymentSuite { suite: 3, protocol_version: PROTOCOL, activation_height: 0, sunset_height: None, verifier: Box::new(BoundVerifier(SUITE3_TAG)) },
    ])
    .unwrap();
    l.set_aggregation(aggregation.map(rules)).unwrap();
    let g = l.genesis_id();
    l.accept_block(g, BlockBody { header_commitment: header(1), reward_outputs: vec![[1; 64], [2; 64]], payments: vec![], reward_openings: vec![], aggregate: None }).unwrap();
    l.finalize(1).unwrap();
    let a = l.note_root_at(1).unwrap();
    while l.tip_height() < tip {
        let n = l.tip_height() + 1;
        l.accept_block(l.tip_id(), body(n, vec![], None)).unwrap();
    }
    (l, a)
}

fn body(n: u64, payments: Vec<PaymentTx>, aggregate: Option<AggregateSection>) -> BlockBody {
    BlockBody { header_commitment: header(n), reward_outputs: vec![], payments, reward_openings: vec![], aggregate }
}

fn plain(l: &Ledger, a: [u8; 64], n: u8, out: u8) -> PaymentTx {
    let st = statement(a, &[nul(n)], &[[out; 64]], 3);
    let proof = bound_proof(SUITE2_TAG, &st, &l.context_at(a, 1).unwrap());
    PaymentTx { statement: st, proof, reference_height: 1, proof_suite: 2 }
}

fn aggregated(a: [u8; 64], n: u8, out: u8) -> PaymentTx {
    PaymentTx { statement: statement(a, &[nul(n)], &[[out; 64]], 3), proof: vec![], reference_height: 1, proof_suite: AGGREGATED | 2 }
}

fn digest_of(st: &[u8]) -> [u8; 64] {
    Sha3_512::digest(st).into()
}

/// Aggregated payments in canonical order.
fn sorted(mut txs: Vec<PaymentTx>) -> Vec<PaymentTx> {
    txs.sort_by_key(|t| digest_of(&t.statement));
    txs
}

/// The section a producer makes for `txs` (in the given order).
fn section(l: &Ledger, a: [u8; 64], txs: &[PaymentTx]) -> AggregateSection {
    section_with(txs, |t| Entry { leaf_suite: 2, leaf_key: KEY2, statement: digest_of(&t.statement), context: l.context_at(a, 1).unwrap() })
}

fn section_with(txs: &[PaymentTx], entry: impl Fn(&PaymentTx) -> Entry) -> AggregateSection {
    let entries: Vec<Entry> = txs.iter().map(entry).collect();
    let d = aggregate::statement_digest(&params(), ROOT_SUITE, &entries);
    AggregateSection { version: SECTION_VERSION, root_suite: ROOT_SUITE, count: txs.len() as u32, root_proof: stub_root(&d, txs.len() as u32) }
}

fn agg_reason(r: Result<impl std::fmt::Debug, LedgerError>) -> AggregateReject {
    match r {
        Err(LedgerError::Aggregate(reason)) => reason,
        other => panic!("expected an aggregate rejection, got {other:?}"),
    }
}

fn pay_reason(r: Result<impl std::fmt::Debug, LedgerError>) -> PaymentReject {
    match r {
        Err(LedgerError::Payment { reason, .. }) => reason,
        other => panic!("expected a payment rejection, got {other:?}"),
    }
}

#[test]
fn section_round_trips_and_binds_the_block_id() {
    let (l, a) = setup(Some(ACTIVATION), None, 2);
    let txs = sorted(vec![aggregated(a, 1, 10), aggregated(a, 2, 11)]);
    let s = section(&l, a, &txs);
    let with = body(3, vec![plain(&l, a, 3, 12), txs[0].clone(), txs[1].clone()], Some(s.clone()));
    let bytes = encode_body(&with);
    assert_eq!(decode_body(&bytes).unwrap(), with);
    let mut other = with.clone();
    other.aggregate.as_mut().unwrap().root_proof[0] ^= 1;
    let parent = l.tip_id();
    assert_ne!(block_id(&parent, 3, &with), block_id(&parent, 3, &other), "root proof bound into the id");
    let mut no_section = with.clone();
    no_section.aggregate = None;
    assert_ne!(block_id(&parent, 3, &with), block_id(&parent, 3, &no_section));
    // a body without aggregated payments encodes exactly as before the section existed
    let old = body(3, vec![plain(&l, a, 3, 12)], None);
    assert!(encode_body(&old).windows(4).all(|w| w != (u32::MAX - 2).to_be_bytes()));
}

#[test]
fn malformed_sections_do_not_decode() {
    let (l, a) = setup(Some(ACTIVATION), None, 2);
    let txs = vec![aggregated(a, 1, 10)];
    let good = encode_body(&body(3, txs.clone(), Some(section(&l, a, &txs))));
    let tail = good.len() - (1 + 2 + 4 + 4 + 64);
    let edit = |at: usize, v: &[u8]| {
        let mut b = good.clone();
        b[at..at + v.len()].copy_from_slice(v);
        b
    };
    assert!(decode_body(&good).is_some());
    assert!(decode_body(&edit(tail, &[2])).is_none(), "unknown version");
    assert!(decode_body(&edit(tail + 3, &2u32.to_be_bytes())).is_none(), "count above the aggregated payments");
    assert!(decode_body(&edit(tail + 3, &0u32.to_be_bytes())).is_none(), "zero count");
    assert!(decode_body(&edit(tail + 7, &65u32.to_be_bytes())).is_none(), "length past the end");
    assert!(decode_body(&good[..good.len() - 1]).is_none(), "truncated proof");
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(decode_body(&trailing).is_none(), "trailing bytes");
    let mut huge = good[..tail + 7].to_vec();
    huge.extend_from_slice(&((aggregate::MAX_ROOT_PROOF_BYTES + 1) as u32).to_be_bytes());
    assert!(decode_body(&huge).is_none(), "length above the decoding cap");
    // a section with no aggregated payment in the body
    let mut lone = encode_body(&body(3, vec![], None));
    lone.extend_from_slice(&(u32::MAX - 2).to_be_bytes());
    section(&l, a, &txs).encode_into(&mut lone);
    assert!(decode_body(&lone).is_none());
}

#[test]
fn aggregation_activates_at_its_height_and_mixes_with_plain_payments() {
    let (mut l, a) = setup(Some(ACTIVATION), None, 1);
    let txs = vec![aggregated(a, 1, 10)];
    let s = section(&l, a, &txs);
    let tip = l.tip_id();
    assert_eq!(agg_reason(l.accept_block(tip, body(2, txs.clone(), Some(s.clone())))), AggregateReject::NotActive, "before activation");
    let (b2, _) = l.accept_block(tip, body(2, vec![], None)).unwrap();
    let txs = sorted(vec![aggregated(a, 1, 10), aggregated(a, 2, 11)]);
    let mixed = vec![txs[0].clone(), plain(&l, a, 3, 12), txs[1].clone()];
    let s = section(&l, a, &txs);
    l.accept_block(b2, body(3, mixed, Some(s))).unwrap();
    for n in 1..=3 {
        assert!(l.is_spent(&nul(n)), "aggregated and plain inputs spent");
    }
    // plain payments alone stay valid after activation: nothing depends on an aggregator
    let p = plain(&l, a, 4, 13);
    let tip = l.tip_id();
    l.accept_block(tip, body(4, vec![p], None)).unwrap();
}

#[test]
fn a_chain_without_aggregation_rules_refuses_aggregated_payments() {
    let (mut l, a) = setup(None, None, 5);
    let txs = vec![aggregated(a, 1, 10)];
    let s = section(&l, a, &txs);
    let tip = l.tip_id();
    assert_eq!(agg_reason(l.accept_block(tip, body(6, txs, Some(s)))), AggregateReject::NotActive);
    let mut l2 = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    let flagged = PaymentSuite { suite: AGGREGATED | 2, protocol_version: PROTOCOL, activation_height: 0, sunset_height: None, verifier: Box::new(BoundVerifier(SUITE2_TAG)) };
    assert!(l2.set_payment_suites(vec![flagged]).is_err(), "flagged ids are not suites");
}

#[test]
fn order_duplicates_and_digest_mismatch_are_refused() {
    let (l0, a) = setup(Some(ACTIVATION), None, 2);
    let txs = sorted(vec![aggregated(a, 1, 10), aggregated(a, 2, 11)]);
    let try_block = |payments: Vec<PaymentTx>, s: AggregateSection| {
        let (mut l, _) = setup(Some(ACTIVATION), None, 2);
        let tip = l.tip_id();
        l.accept_block(tip, body(3, payments, Some(s)))
    };
    // reordered: the root was made for the reversed order as well, still refused before it
    let rev = vec![txs[1].clone(), txs[0].clone()];
    assert_eq!(agg_reason(try_block(rev.clone(), section(&l0, a, &rev))), AggregateReject::NotCanonicalOrder);
    // the same payment twice
    let dup = vec![txs[0].clone(), txs[0].clone()];
    assert!(try_block(dup.clone(), section(&l0, a, &dup)).is_err());
    // a root made for another statement list
    let one = vec![txs[0].clone()];
    assert!(matches!(agg_reason(try_block(txs.clone(), section(&l0, a, &one))), AggregateReject::Root(_) | AggregateReject::CountMismatch));
    let mut s = section(&l0, a, &one);
    s.count = 2;
    assert!(matches!(agg_reason(try_block(txs.clone(), s)), AggregateReject::Root(_)), "count matches, digest does not");
    // a root made against another context (another reference height)
    let other = section_with(&txs, |t| Entry { leaf_suite: 2, leaf_key: KEY2, statement: digest_of(&t.statement), context: l0.context_at(a, 2).unwrap() });
    assert!(matches!(agg_reason(try_block(txs.clone(), other)), AggregateReject::Root(_)));
    // a root made for another leaf key of the same suite
    let other = section_with(&txs, |t| Entry { leaf_suite: 2, leaf_key: [0x33; 64], statement: digest_of(&t.statement), context: l0.context_at(a, 1).unwrap() });
    assert!(matches!(agg_reason(try_block(txs.clone(), other)), AggregateReject::Root(_)), "leaf key bound into the digest");
    // the right root is accepted
    try_block(txs.clone(), section(&l0, a, &txs)).unwrap();
}

#[test]
fn section_rules() {
    let (l0, a) = setup(Some(ACTIVATION), None, 2);
    let txs = vec![aggregated(a, 1, 10)];
    let run = |payments: Vec<PaymentTx>, s: Option<AggregateSection>| {
        let (mut l, _) = setup(Some(ACTIVATION), None, 2);
        let tip = l.tip_id();
        l.accept_block(tip, body(3, payments, s))
    };
    assert_eq!(agg_reason(run(txs.clone(), None)), AggregateReject::MissingSection);
    assert_eq!(agg_reason(run(vec![plain(&l0, a, 2, 11)], Some(section(&l0, a, &txs)))), AggregateReject::UnexpectedSection);
    let mut s = section(&l0, a, &txs);
    s.version = 2;
    assert_eq!(agg_reason(run(txs.clone(), Some(s))), AggregateReject::UnknownVersion);
    let mut s = section(&l0, a, &txs);
    s.root_suite = ROOT_SUITE + 1;
    assert_eq!(agg_reason(run(txs.clone(), Some(s))), AggregateReject::WrongRootSuite);
    let mut s = section(&l0, a, &txs);
    s.root_proof = vec![7; MAX_ROOT + 1];
    assert_eq!(agg_reason(run(txs.clone(), Some(s))), AggregateReject::RootProofSize, "consensus size limit");
    let mut s = section(&l0, a, &txs);
    s.count = 3;
    assert_eq!(agg_reason(run(txs.clone(), Some(s))), AggregateReject::CountMismatch);
    let mut with_proof = txs.clone();
    with_proof[0].proof = vec![1];
    assert_eq!(pay_reason(run(with_proof, Some(section(&l0, a, &txs)))), PaymentReject::Aggregated(AggregateReject::ProofPresent));
    let mut reserved = txs.clone();
    reserved[0].proof_suite = AGGREGATED | 1;
    assert_eq!(pay_reason(run(reserved, Some(section(&l0, a, &txs)))), PaymentReject::Aggregated(AggregateReject::ReservedLeafSuite));
    let mut unknown = txs.clone();
    unknown[0].proof_suite = AGGREGATED | 5;
    assert_eq!(pay_reason(run(unknown, Some(section(&l0, a, &txs)))), PaymentReject::UnknownProofSuite);
}

#[test]
fn a_statement_both_plain_and_aggregated_is_refused() {
    let (l0, a) = setup(Some(ACTIVATION), None, 2);
    let p = plain(&l0, a, 1, 10);
    let agg = PaymentTx { proof: vec![], proof_suite: AGGREGATED | 2, ..p.clone() };
    let (mut l, _) = setup(Some(ACTIVATION), None, 2);
    let tip = l.tip_id();
    let s = section(&l0, a, std::slice::from_ref(&agg));
    let r = l.accept_block(tip, body(3, vec![p, agg], Some(s)));
    assert!(matches!(r, Err(LedgerError::Payment { reason: PaymentReject::NullifierRepeated, .. }) | Err(LedgerError::Aggregate(AggregateReject::AlsoPlain))), "{r:?}");
}

#[test]
fn a_retired_leaf_suite_is_refused_when_aggregated() {
    let (l0, a) = setup(Some(ACTIVATION), Some(4), 3);
    let txs = vec![aggregated(a, 1, 10)];
    let (mut l, _) = setup(Some(ACTIVATION), Some(4), 3);
    let tip = l.tip_id();
    assert_eq!(pay_reason(l.accept_block(tip, body(4, txs.clone(), Some(section(&l0, a, &txs))))), PaymentReject::UnknownProofSuite);
}

#[test]
fn reconnecting_after_a_reorganization_needs_no_second_root_check() {
    let (mut l, a) = setup(Some(ACTIVATION), None, 2);
    let b2 = l.tip_id();
    let txs = vec![aggregated(a, 1, 10)];
    let (b3, _) = l.accept_block(b2, body(3, txs.clone(), Some(section(&l, a, &txs)))).unwrap();
    // a heavier side branch without it, then back
    let mut side = body(3, vec![], None);
    side.header_commitment[9] = 1;
    let (s3, _) = l.accept_block(b2, side).unwrap();
    let mut side4 = body(4, vec![], None);
    side4.header_commitment[9] = 1;
    let (s4, _) = l.accept_block(s3, side4).unwrap();
    l.reorganize_to(s4).unwrap();
    assert!(!l.is_spent(&nul(1)));
    let (b4, _) = l.accept_block(b3, body(4, vec![], None)).unwrap();
    let mut b5 = body(5, vec![], None);
    b5.header_commitment[10] = 2;
    let (b5, _) = l.accept_block(b4, b5).unwrap();
    l.reorganize_to(b5).unwrap();
    assert!(l.is_spent(&nul(1)), "the aggregated block reconnects");
}

#[test]
fn only_the_leaf_suites_of_the_root_key_aggregate() {
    let (l0, a) = setup(Some(ACTIVATION), None, 2);
    // suite 3 is active but the root key does not cover it
    let tx = PaymentTx { proof_suite: AGGREGATED | 3, ..aggregated(a, 1, 10) };
    let s = section_with(std::slice::from_ref(&tx), |t| Entry { leaf_suite: 3, leaf_key: KEY2, statement: digest_of(&t.statement), context: l0.context_at(a, 1).unwrap() });
    let (mut l, _) = setup(Some(ACTIVATION), None, 2);
    let tip = l.tip_id();
    assert_eq!(agg_reason(l.accept_block(tip, body(3, vec![tx], Some(s)))), AggregateReject::LeafNotCovered);
    // the rules may only list registered suites, each once
    let fresh = || {
        let mut l = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
        l.set_payment_suites(vec![PaymentSuite { suite: 2, protocol_version: PROTOCOL, activation_height: 0, sunset_height: None, verifier: Box::new(BoundVerifier(SUITE2_TAG)) }]).unwrap();
        l
    };
    let with = |leaves: Vec<LeafKey>| AggregationRules { leaves, ..rules(ACTIVATION) };
    assert!(fresh().set_aggregation(Some(with(vec![LeafKey { suite: 4, key: KEY2 }]))).is_err(), "unregistered leaf");
    assert!(fresh().set_aggregation(Some(with(vec![LeafKey { suite: 2, key: KEY2 }, LeafKey { suite: 2, key: [1; 64] }]))).is_err(), "listed twice");
    assert!(fresh().set_aggregation(Some(with(vec![]))).is_err(), "no leaves");
    fresh().set_aggregation(Some(rules(ACTIVATION))).unwrap();
}

#[test]
fn section_rules_run_before_any_plain_proof() {
    let (l0, a) = setup(Some(ACTIVATION), None, 2);
    let txs = vec![aggregated(a, 1, 10)];
    let mut bad = plain(&l0, a, 2, 11);
    bad.proof[0] ^= 1;
    let mut s = section(&l0, a, &txs);
    s.root_suite = ROOT_SUITE + 1;
    let (mut l, _) = setup(Some(ACTIVATION), None, 2);
    let tip = l.tip_id();
    // the plain proof comes first in the block and is invalid; the cheap section rule decides
    assert_eq!(agg_reason(l.accept_block(tip, body(3, vec![bad, txs[0].clone()], Some(s)))), AggregateReject::WrongRootSuite);
}
