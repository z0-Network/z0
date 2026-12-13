//! Payment proof suites (AG-1, DESIGN 15 of payment-air, phase 0).
//!
//! * Stored encoding: `tests/fixtures/pre_suites_chain.bin` holds a chain whose payments all use
//!   the default suite, written by `tests/fixtures/gen_presuites.rs.txt` (run as a test with
//!   `Z0_PRESUITES_OUT`). It was regenerated on 2026-11-30 when the hash domains got their final
//!   names, so it now pins the encoding from that day on (docs/history.md). Every body
//!   re-encodes to the same bytes, every block id is unchanged, the chain replays to the same
//!   state digest, and the stored journal file opens and recovers.
//! * Suites: a non-default suite changes the block id and the body bytes, round-trips through
//!   the journal encoding, is refused when unregistered or outside its window, and a proof fact
//!   of one suite is never reused for another.

#[path = "suite_fixture/mod.rs"]
mod suite_fixture;

use suite_fixture::*;
use z0_ledger::{
    block_id, decode_body, encode_body, BlockBody, DurableLedger, Ledger, LedgerError, PaymentReject, PaymentSuite, PaymentTx,
    DEFAULT_PROOF_SUITE,
};

fn fixture() -> Fixture {
    decode_fixture(&std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pre_suites_chain.bin")).unwrap())
}

fn ledger() -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(BoundVerifier(SUITE1_TAG)), Box::new(AcceptRewards));
    l.set_finality_depth(Some(0)).unwrap();
    l
}

#[test]
fn pre_suite_blocks_keep_bytes_ids_and_state() {
    let f = fixture();
    assert!(f.blocks.iter().any(|b| !decode_body(&b.body).unwrap().payments.is_empty()), "fixture has payments");
    let mut l = ledger();
    for (k, b) in f.blocks.iter().enumerate() {
        let body = decode_body(&b.body).expect("old body decodes");
        assert!(body.payments.iter().all(|t| t.proof_suite == DEFAULT_PROOF_SUITE));
        assert_eq!(encode_body(&body), b.body, "block {k}: body bytes unchanged");
        assert_eq!(block_id(&b.parent, b.height, &body), b.id, "block {k}: block id unchanged");
        let (id, _) = l.accept_block(b.parent, body).expect("old block replays");
        assert_eq!(id, b.id);
        if b.height == f.finalize {
            l.finalize(f.finalize).unwrap();
        }
    }
    assert_eq!(l.state_digest(), f.state_digest, "same state after replay");
}

#[test]
fn pre_suite_journal_recovers() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("z0-suites-journal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.journal");
    std::fs::write(&path, &f.journal).unwrap();
    let (dl, _) = DurableLedger::open_configured(&path, ledger()).expect("old journal opens");
    assert_eq!(dl.ledger().tip_id(), f.blocks.last().unwrap().id);
    assert_eq!(dl.ledger().state_digest(), f.state_digest);
    std::fs::remove_dir_all(&dir).ok();
}

const SUITE2_TAG: &[u8] = b"z0.ledger.test-proof.suite-2";

/// Funded ledger (block 1 with rewards, finalized) and its anchor.
fn funded(mut l: Ledger) -> (Ledger, [u8; 64]) {
    let g = l.genesis_id();
    l.accept_block(g, BlockBody { header_commitment: header(1), reward_outputs: vec![[1; 64], [2; 64]], payments: vec![], reward_openings: vec![], aggregate: None }).unwrap();
    l.finalize(1).unwrap();
    let a = l.note_root_at(1).unwrap();
    (l, a)
}

fn pay(l: &Ledger, anchor: [u8; 64], n: u8, out: u8, tag: &[u8], suite: u16) -> PaymentTx {
    let st = statement(anchor, &[nul(n)], &[[out; 64]], 3);
    let proof = bound_proof(tag, &st, &l.expected_context(anchor));
    PaymentTx { statement: st, proof, reference_height: l.tip_height(), proof_suite: suite }
}

fn body(n: u64, payments: Vec<PaymentTx>) -> BlockBody {
    BlockBody { header_commitment: header(n), reward_outputs: vec![], payments, reward_openings: vec![], aggregate: None }
}

fn with_suite2(activation: u64, sunset: Option<u64>) -> Ledger {
    let mut l = ledger();
    l.set_payment_suites(vec![
        PaymentSuite { suite: 1, protocol_version: PROTOCOL, activation_height: 0, sunset_height: None, verifier: Box::new(BoundVerifier(SUITE1_TAG)) },
        PaymentSuite { suite: 2, protocol_version: PROTOCOL, activation_height: activation, sunset_height: sunset, verifier: Box::new(BoundVerifier(SUITE2_TAG)) },
    ])
    .unwrap();
    l
}

#[test]
fn suite_changes_id_and_round_trips() {
    let (l, a) = funded(with_suite2(0, None));
    let p1 = pay(&l, a, 1, 10, SUITE1_TAG, 1);
    let mut p2 = p1.clone();
    p2.proof_suite = 2;
    let parent = l.tip_id();
    let b1 = body(2, vec![p1.clone(), p1.clone()]);
    let b2 = body(2, vec![p1.clone(), p2.clone()]);
    assert_ne!(block_id(&parent, 2, &b1), block_id(&parent, 2, &b2), "suite bound into the block id");
    assert_ne!(encode_body(&b1), encode_body(&b2));
    let back = decode_body(&encode_body(&b2)).unwrap();
    assert_eq!(back, b2, "suite section round-trips");
    // non-canonical suite sections are refused: an explicit default suite, or a bad index
    let mut bytes = encode_body(&b1);
    bytes.extend_from_slice(&u32::MAX.to_be_bytes());
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    assert!(decode_body(&bytes).is_none(), "default suite listed");
    let mut bytes = encode_body(&b1);
    bytes.extend_from_slice(&u32::MAX.to_be_bytes());
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.extend_from_slice(&5u32.to_be_bytes());
    bytes.extend_from_slice(&2u16.to_be_bytes());
    assert!(decode_body(&bytes).is_none(), "index out of range");
}

fn reason(r: Result<impl std::fmt::Debug, LedgerError>) -> PaymentReject {
    match r {
        Err(LedgerError::Payment { reason, .. }) => reason,
        other => panic!("expected a payment rejection, got {other:?}"),
    }
}

#[test]
fn suites_are_routed_and_windowed() {
    // unregistered suite
    let (mut l, a) = funded(ledger());
    let p = pay(&l, a, 1, 10, SUITE2_TAG, 2);
    let tip = l.tip_id();
    assert_eq!(reason(l.accept_block(tip, body(2, vec![p]))), PaymentReject::UnknownProofSuite);

    // suite 2 active from height 3: refused at 2, accepted at 3; its proof is checked by its own verifier
    let (mut l, a) = funded(with_suite2(3, Some(5)));
    let tip = l.tip_id();
    let p = pay(&l, a, 1, 10, SUITE2_TAG, 2);
    assert_eq!(reason(l.accept_block(tip, body(2, vec![p]))), PaymentReject::UnknownProofSuite, "before activation");
    let (b2, _) = l.accept_block(tip, body(2, vec![])).unwrap();
    let p = pay(&l, a, 1, 10, SUITE2_TAG, 2);
    let wrong = pay(&l, a, 1, 10, SUITE1_TAG, 2);
    assert!(matches!(reason(l.accept_block(b2, body(3, vec![wrong]))), PaymentReject::Proof(_)), "suite 2 verifier");
    let (b3, _) = l.accept_block(b2, body(3, vec![p])).unwrap();
    // a suite-1 proof stays valid next to it
    let q = pay(&l, a, 2, 11, SUITE1_TAG, 1);
    let (b4, _) = l.accept_block(b3, body(4, vec![q])).unwrap();
    // sunset at 5
    let p = pay(&l, a, 3, 12, SUITE2_TAG, 2);
    assert_eq!(reason(l.accept_block(b4, body(5, vec![p]))), PaymentReject::UnknownProofSuite, "after sunset");
}

const SUITE3_TAG: &[u8] = b"z0.ledger.test-proof.suite-3";

/// A version 3 note to a capability with a suite-proven owner binding (the d2 binding on main),
/// its capability bytes, commitment and nullifier.
fn v3_note(keys: &z0_relation::WalletKeys) -> (Vec<u8>, [u8; 64], [u8; 64]) {
    use z0_relation::{NoteOpening, NoteParameters, NotePolicy, NATIVE_ASSET_ID};
    let cap = keys.recipient_capability_v3(CHAIN, Some([0x5a; 64])).unwrap();
    let params = NoteParameters { chain_id: CHAIN, creation_version: 1, asset_id: NATIVE_ASSET_ID, amount: z0_core::Amount::from_atomic(500), serial: [8; 32], policy: NotePolicy::Payment };
    let note = NoteOpening::new_recipient(params, &cap, [3; 32]).unwrap();
    (cap.to_bytes(), note.commitment(), note.nullifier(keys.nullifier_secret()).unwrap())
}

/// A proof-system switch: suite 3 activates at height 3 while suite 2 runs until its sunset at 6.
/// A note made before the switch spends under the new suite, and under the old one until the
/// sunset; its address and commitment do not change.
#[test]
fn old_note_spends_under_a_new_suite() {
    let keys = z0_relation::WalletKeys::generate().unwrap();
    let (cap, commitment, nullifier) = v3_note(&keys);
    let setup = || {
        let mut l = ledger();
        let suite = |suite, activation_height, sunset_height, tag| PaymentSuite { suite, protocol_version: PROTOCOL, activation_height, sunset_height, verifier: Box::new(BoundVerifier(tag)) };
        l.set_payment_suites(vec![suite(1, 0, None, SUITE1_TAG), suite(2, 0, Some(6), SUITE2_TAG), suite(3, 3, None, SUITE3_TAG)]).unwrap();
        let g = l.genesis_id();
        l.accept_block(g, BlockBody { header_commitment: header(1), reward_outputs: vec![commitment, [2; 64]], payments: vec![], reward_openings: vec![], aggregate: None }).unwrap();
        l.finalize(1).unwrap();
        let a = l.note_root_at(1).unwrap();
        let b1 = l.tip_id();
        (l, a, b1)
    };
    let spend = |l: &Ledger, a: [u8; 64], out: u8, tag: &[u8], suite: u16| {
        let st = statement(a, &[nullifier], &[[out; 64]], 3);
        PaymentTx { proof: bound_proof(tag, &st, &l.expected_context(a)), statement: st, reference_height: l.tip_height(), proof_suite: suite }
    };
    let setup2 = || {
        let (mut l, a, b1) = setup();
        let (b2, _) = l.accept_block(b1, body(2, vec![])).unwrap();
        (l, a, b2)
    };

    // Before activation suite 3 is refused; at height 3 both suites take the old note.
    let (mut l, a, b1) = setup();
    assert_eq!(reason(l.accept_block(b1, body(2, vec![spend(&l, a, 10, SUITE3_TAG, 3)]))), PaymentReject::UnknownProofSuite, "suite 3 before activation");
    let (mut l, a, b2) = setup2();
    l.accept_block(b2, body(3, vec![spend(&l, a, 11, SUITE2_TAG, 2)])).unwrap();
    let (mut l, a, b2) = setup2();
    let (b3, _) = l.accept_block(b2, body(3, vec![spend(&l, a, 12, SUITE3_TAG, 3)])).unwrap();
    assert!(l.accept_block(b3, body(4, vec![spend(&l, a, 13, SUITE2_TAG, 2)])).is_err(), "spent once");

    // After the sunset only suite 3, for a note still unspent at the switch.
    let (mut l, a, mut tip) = setup2();
    for h in 3..6 {
        tip = l.accept_block(tip, body(h, vec![])).unwrap().0;
    }
    assert_eq!(reason(l.accept_block(tip, body(6, vec![spend(&l, a, 14, SUITE2_TAG, 2)]))), PaymentReject::UnknownProofSuite, "suite 2 after its sunset");
    l.accept_block(tip, body(6, vec![spend(&l, a, 15, SUITE3_TAG, 3)])).unwrap();

    let (cap2, commitment2, nullifier2) = v3_note(&keys);
    assert_eq!((cap2, commitment2, nullifier2), (cap, commitment, nullifier), "address, commitment and nullifier do not depend on the suite");
}

#[test]
fn proof_fact_is_per_suite() {
    // the same (statement, proof, context) accepted under suite 1 is not reused for suite 2,
    // whose verifier refuses it
    let (mut l, a) = funded(with_suite2(0, None));
    let p1 = pay(&l, a, 1, 10, SUITE1_TAG, 1);
    let tip = l.tip_id();
    // accept on one branch, then try the same bytes as suite 2 on a sibling branch
    l.accept_block(tip, body(2, vec![p1.clone()])).unwrap();
    let mut p2 = p1.clone();
    p2.proof_suite = 2;
    let mut other = body(2, vec![p2]);
    other.header_commitment[9] = 1;
    let (side, _) = l.accept_block(tip, other).unwrap();
    assert!(matches!(l.reorganize_to(side), Err(LedgerError::Payment { reason: PaymentReject::Proof(_), .. })));
}

#[test]
fn registry_rules() {
    let mut l = ledger();
    let dup = || PaymentSuite { suite: 2, protocol_version: PROTOCOL, activation_height: 0, sunset_height: None, verifier: Box::new(BoundVerifier(SUITE2_TAG)) };
    assert!(matches!(l.set_payment_suites(vec![dup(), dup()]), Err(LedgerError::InvalidPaymentSuites(_))));
    let empty = PaymentSuite { suite: 3, protocol_version: PROTOCOL, activation_height: 5, sunset_height: Some(5), verifier: Box::new(BoundVerifier(SUITE2_TAG)) };
    assert!(matches!(l.set_payment_suites(vec![empty]), Err(LedgerError::InvalidPaymentSuites(_))));
    let (mut l, _) = funded(ledger());
    assert_eq!(l.set_payment_suites(vec![dup()]), Err(LedgerError::PaymentSuitesLocked));
}

/// Suite 2 until its retirement at 6, suite 3 from its activation at 3 (overlap 3..6); block 1
/// funded and final, blocks up to `tip` empty.
fn fork_ledger(tip: u64) -> (Ledger, [u8; 64]) {
    let mut l = ledger();
    let suite = |suite, activation_height, sunset_height, tag| PaymentSuite { suite, protocol_version: PROTOCOL, activation_height, sunset_height, verifier: Box::new(BoundVerifier(tag)) };
    l.set_payment_suites(vec![suite(1, 0, None, SUITE1_TAG), suite(2, 0, Some(6), SUITE2_TAG), suite(3, 3, None, SUITE3_TAG)]).unwrap();
    let (mut l, a) = funded(l);
    while l.tip_height() < tip {
        let n = l.tip_height() + 1;
        l.accept_block(l.tip_id(), body(n, vec![])).unwrap();
    }
    (l, a)
}

/// A payment proven at reference height 1, valid on every branch above it.
fn pay_at1(l: &Ledger, a: [u8; 64], n: u8, out: u8, tag: &[u8], suite: u16) -> PaymentTx {
    let st = statement(a, &[nul(n)], &[[out; 64]], 3);
    PaymentTx { proof: bound_proof(tag, &st, &l.context_at(a, 1).unwrap()), statement: st, reference_height: 1, proof_suite: suite }
}

fn side_body(n: u64, payments: Vec<PaymentTx>) -> BlockBody {
    let mut b = body(n, payments);
    b.header_commitment[9] = 0x5D;
    b
}

#[test]
fn a_reorganization_across_the_activation_height_follows_the_height_rules() {
    // Main: block 3 spends with suite 3 (active from 3). Side from block 1: 2', 3', 4' empty.
    let (mut l, a) = fork_ledger(2);
    let b2 = l.tip_id();
    let p3 = pay_at1(&l, a, 1, 10, SUITE3_TAG, 3);
    let (b3, _) = l.accept_block(b2, body(3, vec![p3.clone()])).unwrap();
    let b1 = l.block_at(1).unwrap();
    let (s2, _) = l.accept_block(b1, side_body(2, vec![])).unwrap();
    let (s3, _) = l.accept_block(s2, side_body(3, vec![])).unwrap();
    let (s4, _) = l.accept_block(s3, side_body(4, vec![])).unwrap();
    l.reorganize_to(s4).unwrap();
    assert!(!l.is_spent(&nul(1)), "the suite 3 spend left with its block");
    // The same payment is valid again on the new branch, at height 5.
    let (s5, _) = l.accept_block(s4, side_body(5, vec![p3.clone()])).unwrap();
    assert!(l.is_spent(&nul(1)));
    // A side branch that puts a suite 3 payment below the activation height is refused when it
    // would become the best chain; the tip stays.
    let (bad2, _) = l.accept_block(b1, { let mut b = side_body(2, vec![pay_at1(&l, a, 2, 11, SUITE3_TAG, 3)]); b.header_commitment[10] = 1; b }).unwrap();
    let mut b3x = side_body(3, vec![]);
    b3x.header_commitment[10] = 1;
    let (bad3, _) = l.accept_block(bad2, b3x).unwrap();
    let mut b4x = side_body(4, vec![]);
    b4x.header_commitment[10] = 1;
    let (bad4, _) = l.accept_block(bad3, b4x).unwrap();
    let mut b5x = side_body(5, vec![]);
    b5x.header_commitment[10] = 1;
    let (bad5, _) = l.accept_block(bad4, b5x).unwrap();
    let mut b6x = side_body(6, vec![]);
    b6x.header_commitment[10] = 1;
    let (bad6, _) = l.accept_block(bad5, b6x).unwrap();
    assert_eq!(reason(l.reorganize_to(bad6)), PaymentReject::UnknownProofSuite);
    assert_eq!(l.tip_id(), s5);
    let _ = b3;
}

#[test]
fn a_reorganization_across_the_retirement_height_follows_the_height_rules() {
    // Main: block 5 spends with suite 2 (last height of the overlap).
    let (mut l, a) = fork_ledger(4);
    let b4 = l.tip_id();
    let p2 = pay_at1(&l, a, 1, 10, SUITE2_TAG, 2);
    l.accept_block(b4, body(5, vec![p2.clone()])).unwrap();
    // Side from 4: 5' empty, 6' with the same suite 2 payment: refused at 6.
    let (s5, _) = l.accept_block(b4, side_body(5, vec![])).unwrap();
    let (s6, _) = l.accept_block(s5, side_body(6, vec![p2.clone()])).unwrap();
    assert_eq!(reason(l.reorganize_to(s6)), PaymentReject::UnknownProofSuite);
    assert!(l.is_spent(&nul(1)), "the main branch stays");
    // Side from 4 with the payment under suite 3 at 6: taken, the note spends once.
    let mut t5 = side_body(5, vec![]);
    t5.header_commitment[10] = 2;
    let (t5, _) = l.accept_block(b4, t5).unwrap();
    let mut t6 = side_body(6, vec![pay_at1(&l, a, 1, 10, SUITE3_TAG, 3)]);
    t6.header_commitment[10] = 2;
    let (t6, _) = l.accept_block(t5, t6).unwrap();
    l.reorganize_to(t6).unwrap();
    assert_eq!(l.tip_id(), t6);
    assert!(l.is_spent(&nul(1)));
    // Above the retirement height suite 2 is refused on the tip as well.
    let tip = l.tip_id();
    assert_eq!(reason(l.accept_block(tip, body(7, vec![pay_at1(&l, a, 2, 11, SUITE2_TAG, 2)]))), PaymentReject::UnknownProofSuite);
}
