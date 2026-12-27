use super::*;
use crate::auxpow::{expected_chain_index, MERGED_MINING_MARKER};
use crate::header::sha256d;
use crate::miner::{coinbase_with_commitment, mine, MergedTree};
use crate::chain::Seal;
use crate::parents::ProofFamily;
use crate::work::{check_time, median_time, next_reference, FamilyParams, FamilyState, TimeCheck, HALF_LIFE, SPACING};
use z0_ledger::{BlockBody, ChainParams, LedgerError, PaymentProofVerifier, PaymentTx, RewardPolicy};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;

// ---------- arithmetic ----------

#[test]
fn big_roundtrip_and_shifts() {
    let x = U320::from_be_hex("00000000ffb1ffffffffffffffffffffffffffffffffffffffffffffffffffff").unwrap();
    assert_eq!(U320::from_le_bytes(&x.to_le_bytes().unwrap()), x);
    assert_eq!(x.checked_shl(4).unwrap().shr_floor(4), x);
    assert_eq!(U320::pow2(256).to_le_bytes(), None);
    assert_eq!(U320::pow2(319).checked_shl(1), None);
    assert_eq!(U320::from_u64(12).div_floor(U320::from_u64(5)), U320::from_u64(2));
}

#[test]
fn work_score_literals() {
    let max = U320::pow2(256).checked_sub(U320::ONE).unwrap();
    assert_eq!(work(max), U320::ONE);
    assert_eq!(work(U320::pow2(255).checked_sub(U320::ONE).unwrap()), U320::from_u64(2));
    assert_eq!(work(U320::ONE), U320::pow2(255));
    assert_eq!(work(U320::from_u64(2)), U320::pow2(256).div_floor(U320::from_u64(3)));
    // (2^64 - 1) blocks at the maximum score 2^255 stay below 2^319: the sum fits 320 bits.
    let total = U320::pow2(255).checked_mul_u64(u64::MAX).unwrap();
    assert_eq!(total.bits(), 319);
}

#[test]
fn asert_matches_all_66_saved_reference_cases() {
    let text = include_str!("../vectors/asert-cases.txt");
    let mut n = 0;
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (label, reference, spacing, dt, dh, limit, expected) = (f[0], f[1], f[2], f[3], f[4], f[5], f[6]);
        let got = asert(
            U320::from_be_hex(reference).unwrap(),
            dt.parse::<i128>().unwrap(),
            dh.parse::<u64>().unwrap(),
            spacing.parse().unwrap(),
            HALF_LIFE,
            U320::from_be_hex(limit).unwrap(),
        );
        assert_eq!(got, U320::from_be_hex(expected).unwrap(), "case {label}");
        n += 1;
    }
    assert_eq!(n, 66);
}

fn params() -> WorkParams {
    WorkParams {
        genesis_time: 1_800_000_000,
        families: vec![FamilyParams {
            family: ProofFamily::Sha256dAuxPow,
            initial_target: U320::pow2(250),
            easiest_target: U320::pow2(255),
        }],
        aux_chain_id: CHAIN_ID,
        block_spacing: crate::work::SPACING,
        half_life: crate::work::HALF_LIFE,
        future_limit: crate::work::FUTURE_LIMIT,
        family_min_spacing: 0,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: crate::treasury::TreasuryParams::dev(),
    }
}

#[test]
fn asert_is_stable_on_schedule_and_moves_correctly_off_schedule() {
    let p = params();
    let (init, easiest) = (p.families[0].initial_target, p.families[0].easiest_target);
    // A family that mined h blocks on a constant 60 s schedule from genesis.
    let on_time = |h: u64| p.genesis_time + SPACING * h;
    let st = |h: u64| [FamilyState { blocks: h, time: on_time(h), mark: on_time(h), lag: 0, anchor: 0, offset: 0 }];
    assert_eq!(expected_target(&p, 0, &st(0), p.genesis_time), init);
    for h in [1u64, 2, 100, 10_000] {
        assert_eq!(expected_target(&p, 0, &st(h), p.genesis_time + SPACING * h), init, "height {h}");
    }
    // One half-life behind schedule: target doubles. Ahead: halves.
    let h = 5_000;
    let lagging = |lag: i64| [FamilyState { lag, ..st(h)[0] }];
    assert_eq!(expected_target(&p, 0, &lagging(HALF_LIFE as i64), on_time(h)), U320::pow2(251));
    assert_eq!(expected_target(&p, 0, &lagging(-(HALF_LIFE as i64)), on_time(h)), U320::pow2(249));
    assert_eq!(expected_target(&p, 0, &st(h), on_time(h) - HALF_LIFE), U320::pow2(249));
    // Beyond the knee (one half-life from the anchor) the target moves ten times as fast.
    assert_eq!(expected_target(&p, 0, &lagging((HALF_LIFE + HALF_LIFE / 10) as i64), on_time(h)), U320::pow2(252));
    assert_eq!(expected_target(&p, 0, &lagging(-((HALF_LIFE + HALF_LIFE / 10) as i64)), on_time(h)), U320::pow2(248));
    assert_eq!(expected_target(&p, 0, &st(h), on_time(h) + HALF_LIFE + HALF_LIFE / 5), U320::pow2(253));
    // Silence eases the target; the schedule keeps at most two half-lives of it, and the
    // anchor and offset keep the target where it was.
    assert_eq!(expected_target(&p, 0, &st(h), on_time(h) + 100 * HALF_LIFE), easiest);
    let back = [st(h)[0].after_block(&p, on_time(h) + 100 * HALF_LIFE, 0, 0)];
    assert_eq!((back[0].lag, back[0].anchor), (p.kept_silence() as i64, p.kept_silence() as i64));
    assert_eq!(expected_target(&p, 0, &back, on_time(h) + 100 * HALF_LIFE), easiest);
    // The knee is counted from the anchor.
    let hl = HALF_LIFE as i64;
    let anchored = |lag: i64| [FamilyState { lag, anchor: -3 * hl, ..st(h)[0] }];
    assert_eq!(expected_target(&p, 0, &anchored(-2 * hl), on_time(h)), U320::pow2(248));
    assert_eq!(expected_target(&p, 0, &anchored(-2 * hl + hl / 10), on_time(h)), U320::pow2(249));
    // Far behind its schedule: clamped at the easiest target.
    assert_eq!(expected_target(&p, 0, &lagging(100 * HALF_LIFE as i64), on_time(h)), easiest);
}

#[test]
fn median_and_time_rules() {
    assert_eq!(median_time(&[5]), 5);
    assert_eq!(median_time(&[1, 9]), 9, "even count uses the upper middle");
    assert_eq!(median_time(&[3, 1, 2, 10, 4, 6, 5, 9, 8, 7, 11]), 6);
    let past = [100, 101, 102];
    assert_eq!(check_time(101, &past, 1000, crate::work::FUTURE_LIMIT), TimeCheck::NotAfterMedian);
    assert_eq!(check_time(102, &past, 1000, crate::work::FUTURE_LIMIT), TimeCheck::Ok);
    assert_eq!(check_time(1000 + 7200, &past, 1000, crate::work::FUTURE_LIMIT), TimeCheck::Ok);
    assert_eq!(check_time(1000 + 7201, &past, 1000, crate::work::FUTURE_LIMIT), TimeCheck::Deferred);
    assert_eq!(check_time(u64::MAX, &past, u64::MAX - 1, crate::work::FUTURE_LIMIT), TimeCheck::Ok);
}

// ---------- AuxPoW ----------

fn target() -> U320 {
    U320::pow2(250)
}

#[test]
fn auxpow_single_chain_verifies_and_roundtrips() {
    let aux = sha256d(b"child header");
    let pow = mine(aux, CHAIN_ID, &target(), None, 0);
    pow.check(&aux, CHAIN_ID, &target()).unwrap();
    let decoded = AuxPow::from_bytes(&pow.to_bytes()).unwrap();
    assert_eq!(decoded, pow);
    let mut trailing = pow.to_bytes();
    trailing.push(0);
    assert_eq!(AuxPow::from_bytes(&trailing), Err(AuxPowError::Encoding));
}

#[test]
fn auxpow_in_multichain_tree_with_parent_transactions_verifies() {
    let aux = sha256d(b"child header 2");
    let pow = mine(aux, CHAIN_ID, &target(), Some(MergedTree { depth: 3, nonce: 0xDEADBEEF }), 6);
    assert_eq!(pow.chain_branch.len(), 3);
    assert_eq!(pow.coinbase_branch.len(), 3);
    assert_eq!(pow.chain_index, expected_chain_index(0xDEADBEEF, CHAIN_ID, 3));
    pow.check(&aux, CHAIN_ID, &target()).unwrap();
}

#[test]
fn auxpow_rejects_every_tamper() {
    let aux = sha256d(b"child header 3");
    let good = mine(aux, CHAIN_ID, &target(), Some(MergedTree { depth: 2, nonce: 7 }), 3);
    let check = |p: &AuxPow| p.check(&aux, CHAIN_ID, &target());
    assert_eq!(check(&good), Ok(()));

    // Different child header.
    assert_eq!(good.check(&sha256d(b"other"), CHAIN_ID, &target()), Err(AuxPowError::MissingChainRoot));
    // Different chain id: slot derivation differs.
    assert!(good.check(&aux, CHAIN_ID + 1, &target()).is_err());
    // Wrong chain index.
    let mut p = good.clone();
    p.chain_index ^= 1;
    assert!(check(&p).is_err());
    // Tampered chain sibling.
    let mut p = good.clone();
    p.chain_branch[0][0] ^= 1;
    assert_eq!(check(&p), Err(AuxPowError::MissingChainRoot));
    // Tampered coinbase sibling.
    let mut p = good.clone();
    p.coinbase_branch[1][5] ^= 1;
    assert_eq!(check(&p), Err(AuxPowError::CoinbaseMerkleMismatch));
    // Tampered coinbase byte (changes txid).
    let mut p = good.clone();
    let last = p.coinbase_tx.len() - 1;
    p.coinbase_tx[last] ^= 1;
    assert_eq!(check(&p), Err(AuxPowError::CoinbaseMerkleMismatch));
    // Tampered parent header nonce: work no longer below target (overwhelmingly) or same merkle ok.
    let mut p = good.clone();
    p.parent_header[36] ^= 1;
    assert_eq!(check(&p), Err(AuxPowError::CoinbaseMerkleMismatch));
    // Harder target than the work achieved.
    assert_eq!(good.check(&aux, CHAIN_ID, &U320::ZERO), Err(AuxPowError::InsufficientWork));
    // Parent carrying our chain id.
    let mut p = good.clone();
    p.parent_header[0..4].copy_from_slice(&(CHAIN_ID << 16).to_le_bytes());
    let pow_ok = U320::from_le_bytes(&sha256d(&p.parent_header)) <= target();
    if pow_ok {
        assert_eq!(check(&p), Err(AuxPowError::ParentHasOurChainId));
    } else {
        assert!(check(&p).is_err());
    }
}

/// Build a full AuxPoW around a hand-made coinbase (for grammar tests).
fn seal_with_coinbase(coinbase_tx: Vec<u8>, chain_index: u32, chain_branch: Vec<[u8; 32]>) -> AuxPow {
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    header[36..68].copy_from_slice(&sha256d(&coinbase_tx));
    for n in 0u32.. {
        header[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&sha256d(&header)) <= target() {
            break;
        }
    }
    AuxPow { coinbase_tx, coinbase_branch: vec![], chain_branch, chain_index, parent_header: header }
}

#[test]
fn auxpow_coinbase_grammar() {
    let aux = sha256d(b"grammar");
    // Missing marker.
    let mut cb = coinbase_with_commitment(aux, 1, 0, b"");
    let pos = cb.windows(4).position(|w| w == MERGED_MINING_MARKER).unwrap();
    cb[pos] = 0x00;
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::MissingMarker));
    // Two markers.
    let cb = coinbase_with_commitment(aux, 1, 0, &MERGED_MINING_MARKER);
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::MultipleMarkers));
    // Wrong tree size.
    let cb = coinbase_with_commitment(aux, 2, 0, b"");
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::WrongTreeSize));
    // Root not byte-reversed (internal order) is not accepted.
    let mut reversed_aux = aux;
    reversed_aux.reverse();
    let cb = coinbase_with_commitment(reversed_aux, 1, 0, b"");
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::MissingChainRoot));
    // Witness-serialized coinbase (marker 0x00 0x01 after version).
    let mut cb = coinbase_with_commitment(aux, 1, 0, b"");
    cb.splice(4..4, [0x00, 0x01]);
    assert_eq!(
        seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()),
        Err(AuxPowError::WitnessSerializedCoinbase)
    );
    // Non-null prevout.
    let mut cb = coinbase_with_commitment(aux, 1, 0, b"");
    cb[5] = 1;
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Err(AuxPowError::NotCoinbase));
    // Positive control.
    let cb = coinbase_with_commitment(aux, 1, 0, b"");
    assert_eq!(seal_with_coinbase(cb, 0, vec![]).check(&aux, CHAIN_ID, &target()), Ok(()));
}

// ---------- chain / fork choice ----------

struct RejectProofs;
impl PaymentProofVerifier for RejectProofs {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments in mining tests".into())
    }
}
struct TestRewards;
impl RewardPolicy for TestRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

fn chain() -> Chain {
    let lp = ChainParams { chain_id: [0x31; 32], protocol_version: 1, validation_tag: [0x42; 32], anchor_window: 100, payment_window: 100 };
    Chain::new(lp, params(), Box::new(RejectProofs), Box::new(TestRewards)).unwrap()
}

fn body(tag: u8) -> BlockBody {
    BlockBody { header_commitment: [0; 64], reward_outputs: vec![[tag; 64]], payments: vec![], reward_openings: vec![], aggregate: None }
}

/// Template, seal and submit one block on `parent` at `time`.
fn mine_on(c: &mut Chain, parent: [u8; 64], tag: u8, time: u64) -> Result<([u8; 64], Submitted), ChainError> {
    let mut b = body(tag);
    let header = c.template(&parent, 0, &b, time)?;
    b.header_commitment = header.commitment();
    let pow = mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0);
    c.submit(&header, &Seal::AuxPow(pow), b, time)
}

#[test]
fn mines_a_chain_on_schedule() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let mut tip = g;
    for h in 1..=20u64 {
        let (id, how) = mine_on(&mut c, tip, h as u8, params().genesis_time + 60 * h).unwrap();
        assert_eq!(how, Submitted::Extended);
        tip = id;
    }
    assert_eq!(c.ledger().tip_height(), 20);
    assert_eq!(c.ledger().note_count(), 20);
    assert_eq!(c.tip_work(), work(params().families[0].initial_target).checked_mul_u64(20).unwrap());
}

#[test]
fn header_rules_are_enforced() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t0 = params().genesis_time;
    let mut b = body(1);
    let good = c.template(&g, 0, &b, t0 + 60).unwrap();
    b.header_commitment = good.commitment();
    let pow = Seal::AuxPow(mine(good.aux_hash(), CHAIN_ID, &good.target_value(), None, 0));

    // Claimed easier target: rejected even with valid work for it.
    let mut easy = good.clone();
    easy.target = params().families[0].easiest_target.to_le_bytes().unwrap();
    let mut eb = body(1);
    eb.header_commitment = easy.commitment();
    let easy_pow = Seal::AuxPow(mine(easy.aux_hash(), CHAIN_ID, &easy.target_value(), None, 0));
    assert_eq!(c.submit(&easy, &easy_pow, eb, t0 + 60), Err(ChainError::WrongTarget));

    // Seal for a different header.
    let mut other = good.clone();
    other.time += 1;
    let mut ob = body(1);
    ob.header_commitment = other.commitment();
    assert_eq!(c.submit(&other, &pow, ob, t0 + 60), Err(ChainError::AuxPow(AuxPowError::MissingChainRoot)));

    // Time not after median (genesis time).
    let mut early = good.clone();
    early.time = t0;
    assert!(matches!(c.submit(&early, &pow, b.clone(), t0), Err(ChainError::TimeNotAfterMedian)));

    // Too far in the future for the local clock: deferred, then accepted once the clock catches up.
    assert_eq!(c.submit(&good, &pow, b.clone(), t0 + 60 - 7201), Err(ChainError::Deferred));

    // Body that does not match the header.
    let mut wrong_body = body(2);
    wrong_body.header_commitment = good.commitment();
    assert_eq!(c.submit(&good, &pow, wrong_body, t0 + 60), Err(ChainError::BodyRootMismatch));

    // Wrong height.
    let mut tall = good.clone();
    tall.height = 2;
    assert_eq!(c.submit(&tall, &pow, b.clone(), t0 + 60), Err(ChainError::BadHeight));

    assert_eq!(c.submit(&good, &pow, b, t0 + 60).unwrap().1, Submitted::Extended);
}

/// `check_work` gives the verdict of `submit_block` on everything that needs only the header
/// and the seal, and says nothing about the body.
#[test]
fn check_work_is_the_header_and_seal_part_of_submit() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t0 = params().genesis_time;
    let mut b = body(1);
    let good = c.template(&g, 0, &b, t0 + 60).unwrap();
    b.header_commitment = good.commitment();
    let pow = BlockSeal::from(Seal::AuxPow(mine(good.aux_hash(), CHAIN_ID, &good.target_value(), None, 0)));
    assert_eq!(c.check_work(&good, &pow, t0 + 60), Ok(()));
    assert_eq!(c.check_work(&good, &pow, t0 + 60 - 7201), Err(ChainError::Deferred));

    let mut easy = good.clone();
    easy.target = params().families[0].easiest_target.to_le_bytes().unwrap();
    let easy_pow = BlockSeal::from(Seal::AuxPow(mine(easy.aux_hash(), CHAIN_ID, &easy.target_value(), None, 0)));
    assert_eq!(c.check_work(&easy, &easy_pow, t0 + 60), Err(ChainError::WrongTarget));
    // A seal for another header: no work for this one.
    let mut other = good.clone();
    other.time += 1;
    assert_eq!(c.check_work(&other, &pow, t0 + 60), Err(ChainError::AuxPow(AuxPowError::MissingChainRoot)));
    let mut tall = good.clone();
    tall.height = 2;
    assert_eq!(c.check_work(&tall, &pow, t0 + 60), Err(ChainError::BadHeight));
    let mut orphan = good.clone();
    orphan.parent = [9; 64];
    assert_eq!(c.check_work(&orphan, &pow, t0 + 60), Err(ChainError::UnknownParent));

    // The body is not looked at: a block with this header and another body passes here and
    // is refused by `submit`.
    let mut wrong_body = body(2);
    wrong_body.header_commitment = good.commitment();
    assert_eq!(c.submit(&good, &pow.seal, wrong_body, t0 + 60), Err(ChainError::BodyRootMismatch));
    assert_eq!(c.submit(&good, &pow.seal, b, t0 + 60).unwrap().1, Submitted::Extended);
}

#[test]
fn the_body_root_from_digests_is_the_body_root() {
    use crate::header::{body_root_anchored, body_root_from_digests, TxDigests};
    use z0_ledger::{StakeKind, StakeTx};
    let mut b = body(1);
    b.reward_openings = vec![vec![1, 2, 3]];
    b.payments = vec![PaymentTx::new(vec![1; 30], vec![2; 500], 4), PaymentTx { statement: vec![3; 9], proof: vec![4; 70], reference_height: 5, proof_suite: 2 }];
    let stake = vec![StakeTx::new(StakeKind::Attestation, vec![5; 20], vec![6; 90], 0), StakeTx { kind: StakeKind::BondExit, statement: vec![7], proof: vec![8], reference_height: 3, proof_suite: 2 }];
    let digests = |s: &[u8], p: &[u8]| TxDigests::of(s, p);
    let pd: Vec<_> = b.payments.iter().map(|t| digests(&t.statement, &t.proof)).collect();
    let sd: Vec<_> = stake.iter().map(|t| digests(&t.statement, &t.proof)).collect();
    for anchors in [None, Some([7u8; 64])] {
        assert_eq!(body_root_from_digests(&b, &stake, &pd, &sd, anchors.as_ref()), Some(body_root_anchored(&b, &stake, anchors.as_ref())));
    }
    assert_eq!(body_root_from_digests(&b, &[], &pd, &[], None), Some(crate::header::body_root(&b)));
    // One digest pair per transaction, or no root.
    assert_eq!(body_root_from_digests(&b, &stake, &pd[..1], &sd, None), None);
    assert_eq!(body_root_from_digests(&b, &stake, &pd, &[], None), None);
    // Another proof digest gives another root.
    let mut other = pd.clone();
    other[1] = digests(&b.payments[1].statement, &[4; 71]);
    assert_ne!(body_root_from_digests(&b, &stake, &other, &sd, None), body_root_from_digests(&b, &stake, &pd, &sd, None));
}

/// What a template saves with the digests kept from admission: run with --ignored --nocapture.
#[test]
#[ignore]
fn body_root_from_digests_time() {
    use crate::header::{body_root_anchored, body_root_from_digests, TxDigests};
    use std::time::Instant;
    for payments in [1usize, 4, 8] {
        let mut b = body(1);
        b.payments = (0..payments).map(|i| PaymentTx::new(vec![i as u8; 1500], vec![(i + 7) as u8; 1_400_000], 4)).collect();
        let pd: Vec<_> = b.payments.iter().map(|t| TxDigests::of(&t.statement, &t.proof)).collect();
        let hashed = Instant::now();
        let full = body_root_anchored(&b, &[], None);
        let hashed = hashed.elapsed();
        let kept = Instant::now();
        let from = body_root_from_digests(&b, &[], &pd, &[], None).unwrap();
        let kept = kept.elapsed();
        let encoded = Instant::now();
        let bytes = z0_ledger::encode_block_body(&b, &[]).len();
        let encoded = encoded.elapsed();
        assert_eq!(full, from);
        println!("{payments} payments, {} MB: root hashing proofs {:.1} ms, root from digests {:.2} ms, one body encoding {:.1} ms", bytes >> 20, hashed.as_secs_f64() * 1e3, kept.as_secs_f64() * 1e3, encoded.as_secs_f64() * 1e3);
    }
}

/// The body root commits to the reward openings and to every payment's reference
/// height, so a sealed header fits exactly one body. Re-encoding the openings (a full opening
/// against a by-handle one) or moving a payment's reference height under the same header and
/// seal is refused before the ledger sees it.
#[test]
fn reward_openings_and_reference_heights_are_bound_by_the_header() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t0 = params().genesis_time;
    let payment = PaymentTx { statement: vec![1], proof: vec![2], reference_height: 0, proof_suite: z0_ledger::DEFAULT_PROOF_SUITE };
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[1; 64]], payments: vec![payment], reward_openings: vec![vec![0xA1; 40]], aggregate: None };
    let header = c.template(&g, 0, &b, t0 + 60).unwrap();
    b.header_commitment = header.commitment();
    let pow = Seal::AuxPow(mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0));

    let mut swapped = b.clone();
    swapped.reward_openings = vec![vec![0xB2; 24]];
    assert_ne!(crate::header::body_root(&swapped), header.body_root);
    assert_eq!(c.submit(&header, &pow, swapped, t0 + 60), Err(ChainError::BodyRootMismatch));

    let mut dropped = b.clone();
    dropped.reward_openings.clear();
    assert_eq!(c.submit(&header, &pow, dropped, t0 + 60), Err(ChainError::BodyRootMismatch));

    let mut moved = b.clone();
    moved.payments[0].reference_height = 1;
    assert_ne!(crate::header::body_root(&moved), header.body_root);
    assert_eq!(c.submit(&header, &pow, moved, t0 + 60), Err(ChainError::BodyRootMismatch));

    // The body the header was made for passes the header checks and reaches the ledger
    // (which refuses its dummy payment statement).
    assert_eq!(crate::header::body_root(&b), header.body_root);
    assert!(matches!(c.submit(&header, &pow, b, t0 + 60), Err(ChainError::Ledger(_))));
}

#[test]
fn fork_choice_needs_more_weight_or_the_smaller_id_and_respects_finality() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t = |h: u64| params().genesis_time + 60 * h;
    let (a1, _) = mine_on(&mut c, g, 1, t(1)).unwrap();
    let (a2, _) = mine_on(&mut c, a1, 2, t(2)).unwrap();
    // Competing block at the same height, equal weight: the smaller id is the tip.
    let (b2, how) = mine_on(&mut c, a1, 102, t(2)).unwrap();
    assert_eq!(c.score(&a2), c.score(&b2));
    assert_eq!(c.cumulative_work(&a2), c.cumulative_work(&b2));
    assert_eq!(how, if b2 < a2 { Submitted::Reorganized } else { Submitted::SideBranch });
    let (low, high) = (a2.min(b2), a2.max(b2));
    assert_eq!(c.ledger().tip_id(), low);
    // Extending the side branch: strictly more weight, reorganize.
    let (h3, how) = mine_on(&mut c, high, 103, t(3)).unwrap();
    assert_eq!(how, Submitted::Reorganized);
    assert_eq!(c.ledger().tip_id(), h3);
    // Finalize height 3; a heavier branch forking at height 1 can no longer win.
    c.finalize(3).unwrap();
    // The other block lost at height 2 <= finalized: building on it is refused by the ledger,
    // whatever its work.
    let r = mine_on(&mut c, low, 3, t(3));
    assert!(matches!(r, Err(ChainError::Ledger(LedgerError::UnknownParent | LedgerError::AtOrBelowFinalized))), "{r:?}");
    assert_eq!(c.ledger().tip_id(), h3);
}

#[test]
fn reference_follows_a_fall_slowly_and_a_rise_more_slowly() {
    let r = U320::pow2(40);
    assert_eq!(next_reference(r, U320::pow2(41)), r.checked_add(U320::pow2(30)).unwrap());
    assert_eq!(next_reference(r, r.checked_add(U320::ONE).unwrap()), r.checked_add(U320::ONE).unwrap());
    assert_eq!(next_reference(r, r), r);
    // 1,024 blocks at high work: up by about e.
    let mut x = r;
    for _ in 0..1_024 {
        x = next_reference(x, U320::pow2(60));
    }
    assert!(x > r.checked_mul_u64(271).unwrap().div_floor(U320::from_u64(100)) && x < r.checked_mul_u64(272).unwrap().div_floor(U320::from_u64(100)), "{x:?}");
    assert_eq!(next_reference(r, U320::ONE), r.checked_sub(U320::pow2(32)).unwrap());
    // 256 blocks at low work: down by about e.
    let mut x = r;
    for _ in 0..256 {
        x = next_reference(x, U320::ONE);
    }
    let percent = |p: u64| r.checked_mul_u64(p).unwrap().div_floor(U320::from_u64(100));
    assert!(x > percent(36) && x < percent(37), "{x:?}");
    // It never falls below the block's work, nor to zero.
    assert_eq!(next_reference(U320::from_u64(7), U320::from_u64(5)), U320::from_u64(7));
    assert_eq!(next_reference(U320::ONE, U320::ONE), U320::ONE);
}

#[test]
fn block_weight_literals() {
    let v = |refs: &[u64]| refs.iter().map(|r| U320::from_u64(*r)).collect::<Vec<_>>();
    let w = |refs: &[u64], family: usize, work: u64, crowded: bool| block_weight(&v(refs), family, U320::from_u64(work), crowded).unwrap();
    let fixed = |x: u64| U320::from_u64(x << 16);
    // One family: the block's work, crowded or not.
    assert_eq!(w(&[1000], 0, 1000, false), fixed(1000));
    assert_eq!(w(&[1000], 0, 500, true), fixed(500));
    // Three families: a block at its reference weighs the geometric mean, whichever family.
    let refs = [2000, 4000, 8000];
    assert_eq!(w(&refs, 0, 2000, false), fixed(4000));
    assert_eq!(w(&refs, 1, 4000, false), fixed(4000));
    assert_eq!(w(&refs, 2, 8000, false), fixed(4000));
    // Work below the reference weighs in proportion.
    assert_eq!(w(&refs, 1, 1000, false), fixed(1000));
    // Rounded down twice: the ratio to 32 fractional bits, then the product.
    assert_eq!(w(&refs, 2, 1, false), U320::from_u64((((4000u128 << 16) * ((1u128 << 32) / 8000)) >> 32) as u64));
    // A quarter for a block of a family that holds more than its share of the latest blocks.
    assert_eq!(w(&refs, 0, 2000, true), fixed(1000));
    assert_eq!(w(&[1000, 1000], 1, 1000, true), fixed(250));
    // The mean is the floor of the exact root: r^3 <= 2 x 2 x 3 x 2^48 < (r + 1)^3.
    let r = w(&[2, 2, 3], 0, 2, false).limbs()[0] as u128;
    assert!(r.pow(3) <= 12u128 << 48 && 12u128 << 48 < (r + 1).pow(3), "{r}");
    // The largest work: no overflow.
    let top = work(U320::ONE);
    assert_eq!(block_weight(&[top; 3], 2, top, false), Some(U320::pow2(255 + 16)));
}

#[test]
fn heavier_branch_with_invalid_body_is_rejected_and_tip_kept() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let t = |h: u64| params().genesis_time + 60 * h;
    let (a1, _) = mine_on(&mut c, g, 1, t(1)).unwrap();
    let (a2, _) = mine_on(&mut c, a1, 2, t(2)).unwrap();
    let digest = c.ledger().state_digest();
    // Side block with a garbage payment: valid header and work, invalid body.
    let mut bad = BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![PaymentTx { statement: vec![1], proof: vec![], reference_height: 0, proof_suite: z0_ledger::DEFAULT_PROOF_SUITE }], reward_openings: vec![], aggregate: None };
    let header = c.template(&a1, 0, &bad, t(2)).unwrap();
    bad.header_commitment = header.commitment();
    let pow = mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0);
    let (b2, how) = c.submit(&header, &Seal::AuxPow(pow), bad, t(2)).unwrap();
    // Equal weight: with the smaller id the bad block is tried at once, else when its branch
    // is extended. Either way the reorg is rejected and the tip unchanged.
    let how = if b2 < a2 { how } else {
        assert_eq!(how, Submitted::SideBranch);
        mine_on(&mut c, b2, 103, t(3)).unwrap().1
    };
    assert!(matches!(how, Submitted::ReorgRejected(LedgerError::Payment { .. })), "{how:?}");
    assert_eq!(c.ledger().tip_id(), a2);
    assert_eq!(c.ledger().state_digest(), digest);
}

#[test]
fn difficulty_adjusts_when_blocks_are_slow() {
    let mut c = chain();
    let mut tip = c.ledger().genesis_id();
    let t0 = params().genesis_time;
    // Ten blocks each 600 s apart (10x slower than target): target must rise above initial.
    for h in 1..=10u64 {
        tip = mine_on(&mut c, tip, h as u8, t0 + 600 * h).unwrap().0;
    }
    let next = c.template(&tip, 0, &body(99), t0 + 6060).unwrap();
    assert!(next.target_value() > params().families[0].initial_target);
}

#[test]
fn the_future_limit_is_a_parameter() {
    use crate::work::MAINNET_FUTURE_LIMIT;
    let past = [100, 101, 102];
    assert_eq!(check_time(1000 + 300, &past, 1000, MAINNET_FUTURE_LIMIT), TimeCheck::Ok);
    assert_eq!(check_time(1000 + 301, &past, 1000, MAINNET_FUTURE_LIMIT), TimeCheck::Deferred);
}

#[test]
fn a_headers_only_follower_applies_the_chain_rules() {
    use crate::headers::{check_header, check_seal, HeaderState};
    let mut c = chain();
    let p = params();
    let mut state = HeaderState::genesis(&p, c.ledger().genesis_id());
    let mut times = vec![p.genesis_time];
    let mut last = None;
    for h in 1..=12u64 {
        let time = p.genesis_time + 60 * h;
        let mut b = body(h as u8);
        let header = c.template(&state.id, 0, &b, time).unwrap();
        b.header_commitment = header.commitment();
        let seal = Seal::AuxPow(mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0));
        let digest = z0_ledger::BodyDigest::of(&b, &[]);
        assert_eq!(crate::header::body_root_of_digest(&digest, None), header.body_root);
        let (id, _) = c.submit(&header, &seal, b, time).unwrap();
        assert_eq!(z0_ledger::block_id_of_digest(&header.parent, header.height, &digest), id);

        let recent: Vec<u64> = times.iter().rev().take(crate::work::MEDIAN_WINDOW).copied().collect();
        let (fam, target) = check_header(&p, &state.ancestry(), &recent, &header, seal.family(), time).unwrap();
        check_seal(&p, &header, &seal, &target).unwrap();
        state = state.child(&p, id, &header, &seal, fam, target).unwrap();
        assert_eq!(Some(state.score), c.score(&id));
        assert_eq!(HeaderState::from_bytes(&state.to_bytes()), Some(state.clone()));
        // A state saved before the tie rank (version 3) still loads, unranked.
        let mut v3 = state.to_bytes();
        v3[0] = 3;
        v3.truncate(v3.len() - 4);
        assert_eq!(HeaderState::from_bytes(&v3), Some(HeaderState { rank: 0, ..state.clone() }));
        times.push(time);
        last = Some((header, seal));
    }
    // The follower refuses what the chain refuses: a claimed easier target, a seal with too
    // little work, a header on another parent height.
    let (header, seal) = last.unwrap();
    let parent = HeaderState::genesis(&p, c.ledger().genesis_id());
    assert_eq!(check_header(&p, &parent.ancestry(), &[p.genesis_time], &header, seal.family(), header.time).unwrap_err(), ChainError::BadHeight);
    let mut easy = header.clone();
    easy.target = p.families[0].easiest_target.to_le_bytes().unwrap();
    let mut prev = state.clone();
    prev.height -= 1;
    assert_eq!(check_header(&p, &prev.ancestry(), &[header.time - 60], &easy, seal.family(), header.time).unwrap_err(), ChainError::WrongTarget);
    assert!(matches!(check_seal(&p, &header, &seal, &U320::ONE), Err(ChainError::AuxPow(_))));
    assert!(HeaderState::from_bytes(&state.to_bytes()[1..]).is_none());
}

/// Header states saved in the version 1 layout (before the share window) never decode, whatever
/// the block id and run length, so a client cannot misread them and checks its headers again.
#[test]
fn version_1_header_states_are_refused() {
    use crate::headers::{HeaderState, HEADER_STATE_VERSION};
    let v1 = |first: u8, n: usize, run: u32| {
        let mut out = vec![first; 64];
        out.extend_from_slice(&[7; 64]);
        out.extend_from_slice(&12u64.to_le_bytes());
        out.extend_from_slice(&1_900_000_000u64.to_le_bytes());
        out.push(0);
        out.extend_from_slice(&run.to_le_bytes());
        out.extend_from_slice(&[0; 40]);
        out.push(n as u8);
        for _ in 0..n {
            out.extend_from_slice(&[1; 48]);
            out.extend_from_slice(&[0; 80]);
        }
        out
    };
    for n in 1..=crate::work::MAX_FAMILIES {
        for first in [0, 1, HEADER_STATE_VERSION, 0xFF] {
            for run in [0, 1, 2, 11, 12, 0x0B0B_0B0B, u32::MAX] {
                assert!(HeaderState::from_bytes(&v1(first, n, run)).is_none(), "n {n} first {first} run {run}");
            }
        }
    }
    let state = HeaderState::genesis(&params(), [3; 64]);
    let bytes = state.to_bytes();
    assert_eq!(bytes[0], HEADER_STATE_VERSION);
    assert_eq!(HeaderState::from_bytes(&bytes), Some(state));
    let mut old = bytes.clone();
    old[0] = 1;
    assert!(HeaderState::from_bytes(&old).is_none());
}

// ---------- depth is not finality ----------

type Sealed = (crate::header::ChildHeader, Seal, BlockBody);

fn sealed(c: &Chain, parent: [u8; 64], tag: u8, time: u64) -> Sealed {
    let mut b = body(tag);
    let header = c.template(&parent, 0, &b, time).unwrap();
    b.header_commitment = header.commitment();
    let pow = mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0);
    (header, Seal::AuxPow(pow), b)
}

fn give(c: &mut Chain, b: &Sealed, time: u64) -> Result<([u8; 64], Submitted), ChainError> {
    c.submit(&b.0, &b.1, b.2.clone(), time)
}

#[test]
fn a_heavier_branch_wins_however_deep_it_forks() {
    let mut c = chain();
    c.set_side_depth(Some(2));
    let g = c.ledger().genesis_id();
    let t = |h: u64| params().genesis_time + 60 * h;
    let mut tip = g;
    let mut active = vec![];
    for h in 1..=8u64 {
        tip = mine_on(&mut c, tip, h as u8, t(h)).unwrap().0;
        active.push(tip);
        // What the node does after every block: bound memory, finalize nothing.
        c.prune(0, h.saturating_sub(2));
    }
    assert_eq!((c.ledger().finalized_height(), c.ledger().reorg_base()), (0, 0));

    // A branch from height 1, seven blocks below the tip: taken by header only.
    let mut branch = vec![];
    let mut parent = active[0];
    for h in 2..=9u64 {
        let b = sealed(&c, parent, 100 + h as u8, t(h));
        let (id, how) = give(&mut c, &b, t(h)).unwrap();
        assert_eq!(how, Submitted::SideBranch);
        assert!(c.is_detached(&id) && !c.ledger().has_block(&id));
        assert_eq!(c.ledger().tip_id(), tip, "the tip does not move on headers");
        // A header held already is not taken twice.
        assert!(matches!(give(&mut c, &b, t(h)), Err(ChainError::Ledger(LedgerError::DuplicateBlock))));
        branch.push((id, b));
        parent = id;
    }
    let (last, _) = branch.last().unwrap();
    assert!(!c.beats_tip(&branch[5].0), "seven blocks do not beat eight");
    assert!(c.beats_tip(last), "nine blocks beat eight");
    assert_eq!(c.fork_height(last), Some(1));
    let missing = c.missing_bodies(last);
    assert_eq!(missing, branch.iter().map(|(id, _)| *id).collect::<Vec<_>>());

    // The bodies are asked for and offered again: the chain reorganizes seven blocks deep.
    c.want(&missing);
    let mut moved = 0;
    for (h, (id, b)) in branch.iter().enumerate() {
        let (again, outcome) = give(&mut c, b, t(h as u64 + 2)).unwrap();
        assert_eq!(again, *id);
        moved += (outcome == Submitted::Reorganized) as u32;
    }
    assert_eq!(moved, 1);
    assert_eq!(c.ledger().tip_id(), *last);
    assert_eq!(c.last_reorg(), Some(Reorg { fork_height: 1, depth: 7 }));
    assert_eq!(c.detached_len(), 0);
}

#[test]
fn branches_below_the_final_height_or_the_horizon_are_refused() {
    let mut c = chain();
    c.set_side_depth(Some(2));
    let g = c.ledger().genesis_id();
    let t = |h: u64| params().genesis_time + 60 * h;
    let mut tip = g;
    let mut active = vec![];
    for h in 1..=8u64 {
        tip = mine_on(&mut c, tip, h as u8, t(h)).unwrap().0;
        active.push(tip);
    }
    // Undo data dropped up to height 4, nothing final: a fork at 3 is out of reach of this
    // node, a fork at 4 is taken.
    c.prune(4, 0);
    assert_eq!((c.ledger().finalized_height(), c.ledger().reorg_base()), (0, 4));
    let low = sealed(&c, active[2], 104, t(4));
    assert!(matches!(give(&mut c, &low, t(4)), Err(ChainError::Ledger(LedgerError::BelowReorgHorizon))));
    let at = sealed(&c, active[3], 105, t(5));
    let (id, how) = give(&mut c, &at, t(5)).unwrap();
    assert!(how == Submitted::SideBranch && c.is_detached(&id));
    assert_eq!(c.detached_len(), 1);

    // A final checkpoint at 6: forks below it are refused for good, and the header that
    // forked at 4 is dropped.
    c.finalize(6).unwrap();
    assert_eq!(c.detached_len(), 0);
    assert!(!c.has_header(&id));
    let below = sealed(&c, active[4], 106, t(6));
    assert!(matches!(give(&mut c, &below, t(6)), Err(ChainError::Ledger(LedgerError::AtOrBelowFinalized))));
    assert_eq!(c.ledger().tip_id(), tip);
}

// ---------- state commitments ----------

const FROM: u64 = 4;

fn committing_chain(from: u64) -> Chain {
    let lp = ChainParams { chain_id: [0x31; 32], protocol_version: 1, validation_tag: [0x42; 32], anchor_window: 100, payment_window: 100 };
    let mut c = Chain::new(lp, params(), Box::new(RejectProofs), Box::new(TestRewards)).unwrap();
    if from > 0 {
        c.set_state_commitments(from).unwrap();
    }
    c
}

/// `b` on `parent` with the body root replaced by `root`, sealed.
fn sealed_with_root(c: &Chain, parent: [u8; 64], tag: u8, time: u64, root: impl FnOnce(&BlockBody) -> [u8; 64]) -> Sealed {
    let mut b = body(tag);
    let mut header = c.template(&parent, 0, &b, time).unwrap();
    header.body_root = root(&b);
    b.header_commitment = header.commitment();
    let pow = mine(header.aux_hash(), CHAIN_ID, &header.target_value(), None, 0);
    (header, Seal::AuxPow(pow), b)
}

#[test]
fn blocks_below_the_commitment_height_keep_their_headers_and_ids() {
    let t = |h: u64| params().genesis_time + 60 * h;
    let (mut plain, mut committed) = (committing_chain(0), committing_chain(FROM));
    let (mut a, mut b) = (plain.ledger().genesis_id(), committed.ledger().genesis_id());
    for h in 1..=FROM + 2 {
        let (x, y) = (sealed(&plain, a, h as u8, t(h)), sealed(&committed, b, h as u8, t(h)));
        a = give(&mut plain, &x, t(h)).unwrap().0;
        b = give(&mut committed, &y, t(h)).unwrap().0;
        assert_eq!(x.0 == y.0, h < FROM, "header at {h}");
        assert_eq!(a == b, h < FROM, "block id at {h}");
        assert_eq!(committed.ledger().commit_at(h).is_some(), h >= FROM);
    }
    // From that height the body root binds the parent's state.
    let parent = committed.ledger().chain_state(FROM + 1).unwrap();
    let tip = committed.ledger().block_at(FROM + 2).unwrap();
    assert_eq!(committed.ledger().commit_at(FROM + 2), Some(parent.commitment(&[0x31; 32])));
    assert_eq!(committed.ledger().state_commitment_after(&tip), committed.ledger().chain_state(FROM + 2).map(|s| s.commitment(&[0x31; 32])));
}

#[test]
fn a_block_that_commits_to_another_state_is_refused() {
    let t = |h: u64| params().genesis_time + 60 * h;
    let mut c = committing_chain(FROM);
    let mut tip = c.ledger().genesis_id();
    for h in 1..FROM {
        tip = mine_on(&mut c, tip, h as u8, t(h)).unwrap().0;
    }
    let h = FROM;
    // The body root alone, as below that height.
    let plain = sealed_with_root(&c, tip, 50, t(h), crate::header::body_root);
    assert_eq!(give(&mut c, &plain, t(h)), Err(ChainError::BodyRootMismatch));
    // Bound with a state that is not the parent's.
    let mut wrong = c.ledger().chain_state(h - 1).unwrap();
    wrong.anchor_height += 1;
    let forged = sealed_with_root(&c, tip, 51, t(h), |b| crate::header::committed_body_root(&crate::header::body_root(b), &wrong.commitment(&[0x31; 32])));
    assert_eq!(give(&mut c, &forged, t(h)), Err(ChainError::BodyRootMismatch));
    assert_eq!(c.ledger().tip_id(), tip);
    // The template's header commits to the right one.
    let (id, how) = mine_on(&mut c, tip, 52, t(h)).unwrap();
    assert_eq!((how, c.ledger().tip_id()), (Submitted::Extended, id));
}

#[test]
fn a_side_block_is_held_to_the_state_of_its_own_branch() {
    let t = |h: u64| params().genesis_time + 60 * h;
    let (mut a, mut b) = (committing_chain(FROM), committing_chain(FROM));
    let mut shared = a.ledger().genesis_id();
    for h in 1..FROM {
        let blk = sealed(&a, shared, h as u8, t(h));
        shared = give(&mut a, &blk, t(h)).unwrap().0;
        assert_eq!(give(&mut b, &blk, t(h)).unwrap().0, shared);
    }
    // Three blocks on one node, four on the other, from the shared height on.
    let (mut ta, mut tb) = (shared, shared);
    for h in FROM..FROM + 3 {
        ta = mine_on(&mut a, ta, 60 + h as u8, t(h)).unwrap().0;
    }
    let mut theirs = vec![];
    for h in FROM..FROM + 4 {
        let blk = sealed(&b, tb, 80 + h as u8, t(h) + 1);
        tb = give(&mut b, &blk, t(h) + 1).unwrap().0;
        theirs.push(blk);
    }
    // The first forks from an active block; the second's parent never connected here, so
    // its state is learned on trial, and a forgery of it is refused.
    assert_eq!(give(&mut a, &theirs[0], t(FROM + 5)).unwrap().1, Submitted::SideBranch);
    let side = theirs[0].0.clone();
    let side_id = z0_ledger::block_id(&side.parent, side.height, &theirs[0].2);
    let forged = {
        let mut x = theirs[1].clone();
        x.0.body_root = crate::header::committed_body_root(&crate::header::body_root(&x.2), &[9; 64]);
        x.2.header_commitment = x.0.commitment();
        x.1 = Seal::AuxPow(mine(x.0.aux_hash(), CHAIN_ID, &x.0.target_value(), None, 0));
        x
    };
    assert_eq!(forged.0.parent, side_id);
    assert_eq!(give(&mut a, &forged, t(FROM + 5)), Err(ChainError::BodyRootMismatch));
    assert_eq!(a.ledger().tip_id(), ta);
    assert_eq!(give(&mut a, &theirs[1], t(FROM + 5)).unwrap().1, Submitted::SideBranch);
    for blk in &theirs[2..] {
        give(&mut a, blk, t(FROM + 5)).unwrap();
    }
    assert_eq!(a.ledger().tip_id(), tb);
    for h in 0..=FROM + 3 {
        assert_eq!(a.ledger().commit_at(h), b.ledger().commit_at(h), "height {h}");
    }
    assert_eq!(a.ledger().history_root(FROM + 4), b.ledger().history_root(FROM + 4));
}
