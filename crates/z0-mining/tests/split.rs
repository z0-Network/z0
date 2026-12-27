//! Parent reward split: the miner share schedule, the treasury amount and the Quantus slots,
//! unit level and through the chain (no anchoring: the network-wide SOAP rule).
use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::{
    check_quantus, check_sha256d, quantus_miner_slot, split_miner_ppm, treasury_due_amount, TreasuryError, TreasuryParams, PPM, SPLIT_FULL,
    SPLIT_INTRO, SPLIT_INTRO_PPM, SPLIT_MINER_PPM, SPLIT_STEP,
};
use z0_mining::{Chain, ChainError, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;
const END: u64 = 3_153_601;

fn tp() -> TreasuryParams {
    TreasuryParams::dev()
}

fn pool_script() -> Vec<u8> {
    [vec![0x76, 0xa9, 0x14], vec![0x55; 20], vec![0x88, 0xac]].concat()
}

#[test]
fn schedule_steps_every_quarter_from_the_split_height() {
    let want = [10, 15, 20, 25, 30, 35, 40, 45, 60, 75, 90];
    assert_eq!(SPLIT_MINER_PPM.map(|p| p / 10_000), want);
    // The opening two months pay 5%.
    assert_eq!(split_miner_ppm(1, 1), SPLIT_INTRO_PPM);
    assert_eq!(split_miner_ppm(1, SPLIT_INTRO), SPLIT_INTRO_PPM);
    for (k, pct) in want.iter().enumerate() {
        let first = 1 + SPLIT_INTRO + k as u64 * SPLIT_STEP;
        let last = SPLIT_INTRO + (k as u64 + 1) * SPLIT_STEP;
        assert_eq!(split_miner_ppm(1, first), pct * 10_000, "step {k} first");
        assert_eq!(split_miner_ppm(1, last), pct * 10_000, "step {k} last");
    }
    // The 90% step runs a month longer, so 100% lands exactly three years in.
    assert_eq!(SPLIT_INTRO + 11 * SPLIT_STEP + 87_600, SPLIT_FULL);
    assert_eq!(split_miner_ppm(1, SPLIT_FULL), 900_000);
    assert_eq!(split_miner_ppm(1, 1 + SPLIT_FULL), PPM);
    assert_eq!(split_miner_ppm(1, u64::MAX), PPM);
    // The vote's waypoints: 25% after a year, 45% after two.
    assert_eq!(split_miner_ppm(1, 1 + 1_051_200), 250_000);
    assert_eq!(split_miner_ppm(1, 1 + 2_102_400), 450_000);
    assert_eq!(END, 1 + SPLIT_FULL);
}

#[test]
fn schedule_before_and_after_the_split_height() {
    // No split: the treasury keeps everything at every height.
    for h in [0, 1, 20_000, END, u64::MAX] {
        assert_eq!(split_miner_ppm(0, h), 0);
    }
    // The schedule starts at the split height, wherever it lands.
    assert_eq!(split_miner_ppm(20_000, 19_999), 0);
    assert_eq!(split_miner_ppm(20_000, 20_000), SPLIT_INTRO_PPM);
    assert_eq!(split_miner_ppm(20_000, 20_000 + SPLIT_INTRO), 100_000);
    assert_eq!(split_miner_ppm(20_000, 20_000 + SPLIT_INTRO + SPLIT_STEP), 150_000);
    assert_eq!(split_miner_ppm(20_000, 20_000 + SPLIT_FULL), PPM);
    // The share never goes down.
    let mut last = 0;
    for h in (0..20_000 + SPLIT_FULL + 10).step_by(9_973) {
        let p = split_miner_ppm(20_000, h);
        assert!(p >= last, "height {h}");
        last = p;
    }
}

#[test]
fn treasury_amount_rounds_up() {
    assert_eq!(treasury_due_amount(100, PPM, 0), 100);
    assert_eq!(treasury_due_amount(100, PPM, 150_000), 85);
    assert_eq!(treasury_due_amount(1, PPM, 150_000), 1);
    assert_eq!(treasury_due_amount(7, PPM, 150_000), 6);
    // eCash: 58% of the block is the treasury's share, of which the miners keep 15%.
    assert_eq!(treasury_due_amount(1_000_000, 580_000, 150_000), 493_000);
    assert_eq!(treasury_due_amount(1_000_001, 580_000, 150_000), 493_001);
    assert_eq!(treasury_due_amount(100, 580_000, 150_000), 50);
    // From the end of the schedule nothing is due, and a share above 100% is capped.
    assert_eq!(treasury_due_amount(1_000_000, PPM, PPM), 0);
    assert_eq!(treasury_due_amount(1_000_000, PPM, 2 * PPM), 0);
    // No overflow on the largest amounts.
    assert_eq!(treasury_due_amount(u64::MAX, PPM, 0), u64::MAX);
    assert_eq!(treasury_due_amount(u64::MAX, PPM, 900_000), u64::MAX.div_ceil(10));
    // The miners never get more than their share: what the treasury must carry plus the miner
    // share rounded down is the whole reward.
    for base in [1u64, 3, 99, 4_999_999, 625_000_000_000] {
        for &m in SPLIT_MINER_PPM.iter() {
            let due = treasury_due_amount(base, PPM, m);
            let miner = (base as u128 * m as u128 / PPM as u128) as u64;
            assert_eq!(due + miner, base, "base {base} miner {m}");
        }
    }
}

#[test]
fn quantus_slots_three_of_twenty_at_fifteen_percent() {
    let slots: Vec<u64> = (1..=20).filter(|&n| quantus_miner_slot(n, 150_000)).collect();
    assert_eq!(slots, vec![7, 14, 20]);
    // The pattern repeats every 20 heights.
    for n in 1..=200 {
        assert_eq!(quantus_miner_slot(n, 150_000), quantus_miner_slot(n + 20, 150_000), "height {n}");
    }
    assert!(!quantus_miner_slot(0, 150_000));
    assert!((1..=1000).all(|n| !quantus_miner_slot(n, 0)));
    assert!((1..=1000).all(|n| quantus_miner_slot(n, PPM)));
}

#[test]
fn quantus_slots_match_every_step_share() {
    for &m in SPLIT_MINER_PPM.iter() {
        let count = (1..=1_000_000u64).filter(|&n| quantus_miner_slot(n, m)).count() as u64;
        assert_eq!(count, m, "share {m}");
        // Any run of heights is within one slot of its share.
        for start in [1u64, 13, 4_200_001] {
            let run = (start..start + 100).filter(|&n| quantus_miner_slot(n, m)).count() as i64;
            assert!((run - (m / 10_000) as i64).abs() <= 1, "share {m} from {start}");
        }
    }
    // Large Quantus heights do not overflow.
    assert!(quantus_miner_slot(u32::MAX as u64, PPM));
}

fn ecash_seal(outputs: Vec<(u64, Vec<u8>)>) -> z0_mining::AuxPow {
    mine_with([0x42; 32], CHAIN_ID, &U320::pow2(255), None, 0, move |root, size, nonce| {
        build_coinbase(&ECASH, 900_000, root, size, nonce, &outputs, b"").unwrap()
    })
}

#[test]
fn sha256d_treasury_output_carries_the_rest() {
    let p = tp();
    let t = p.sha256d_script.clone();
    let split = |treasury: u64| ecash_seal(vec![(treasury, t.clone()), (1_000_000 - treasury, pool_script())]);
    assert_eq!(check_sha256d(&p, &split(850_000), 150_000), Ok(()));
    assert_eq!(check_sha256d(&p, &split(849_999), 150_000), Err(TreasuryError::Underpaid { paid: 849_999, required: 850_000 }));
    // The same coinbase before the split owes everything.
    assert_eq!(check_sha256d(&p, &split(850_000), 0), Err(TreasuryError::Underpaid { paid: 850_000, required: 1_000_000 }));
    assert_eq!(check_sha256d(&p, &split(100_000), 900_000), Ok(()));
    // At 100% the treasury output may be left out.
    assert_eq!(check_sha256d(&p, &ecash_seal(vec![(1_000_000, pool_script())]), PPM), Ok(()));
}

#[test]
fn quantus_miner_slot_accepts_any_rewards_preimage() {
    let p = tp();
    let target = [0xff; 32];
    let seal = |n: u8, preimage: [u8; 32]| z0_qpow::mine(z0_qpow::test_header(n, preimage), [9; 32], &target, 10).unwrap();
    // Heights 7 and 14 are miner slots at 15%; 6 and 8 are not.
    for n in [7, 14] {
        assert_eq!(check_quantus(&p, &seal(n, [0x55; 32]), 150_000), Ok(()));
        assert_eq!(check_quantus(&p, &seal(n, [0x55; 32]), 0), Err(TreasuryError::QuantusRewardsNotTreasury));
    }
    for n in [6, 8] {
        assert_eq!(check_quantus(&p, &seal(n, [0x55; 32]), 150_000), Err(TreasuryError::QuantusRewardsNotTreasury));
        assert_eq!(check_quantus(&p, &seal(n, p.quantus_rewards_preimage), 150_000), Ok(()));
    }
    // A miner slot may still pay the treasury.
    assert_eq!(check_quantus(&p, &seal(7, p.quantus_rewards_preimage), 150_000), Ok(()));
}

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("none".into())
    }
}
struct Dev;
impl RewardPolicy for Dev {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

fn chain(parent_split_height: u64) -> Chain {
    let work = WorkParams {
        genesis_time: 1_800_000_000,
        families: [ProofFamily::Sha256dAuxPow, ProofFamily::QuantusQpow]
            .into_iter()
            .map(|family| FamilyParams { family, initial_target: U320::pow2(250), easiest_target: U320::pow2(255) })
            .collect(),
        aux_chain_id: CHAIN_ID,
        block_spacing: z0_mining::work::SPACING,
        half_life: z0_mining::work::HALF_LIFE,
        future_limit: z0_mining::work::FUTURE_LIMIT,
        family_min_spacing: 0,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height,
        tie_rank_height: parent_split_height,
        treasury: tp(),
    };
    let lp = ChainParams { chain_id: [1; 32], protocol_version: 1, validation_tag: [2; 32], anchor_window: 100, payment_window: 100 };
    Chain::new(lp, work, Box::new(NoPayments), Box::new(Dev)).unwrap()
}

fn body(k: u8) -> BlockBody {
    BlockBody { header_commitment: [0; 64], reward_outputs: vec![[k; 64]], payments: vec![], reward_openings: vec![], aggregate: None }
}

fn sha_seal(h: &z0_mining::ChildHeader, outputs: &[(u64, Vec<u8>)]) -> Seal {
    Seal::AuxPow(mine_with(h.aux_hash(), CHAIN_ID, &h.target_value(), None, 0, |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, outputs, b"").unwrap()
    }))
}

fn qpow_seal(h: &z0_mining::ChildHeader, number: u8, preimage: [u8; 32]) -> Seal {
    Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(number, preimage), h.aux_hash(), &h.target_value().to_be_bytes().unwrap(), 1 << 20).unwrap())
}

#[test]
fn chain_splits_parent_rewards_from_the_split_height() {
    let mut c = chain(2);
    let g = c.ledger().genesis_id();
    let t = 1_800_000_060;
    let split = [(95, tp().sha256d_script), (5, pool_script())];
    // Height 1 is below the split: 95% to the treasury is not enough.
    let mut b = body(1);
    let h = c.template(&g, 0, &b, t).unwrap();
    b.header_commitment = h.commitment();
    assert_eq!(c.submit(&h, &sha_seal(&h, &split), b.clone(), t), Err(ChainError::Treasury(TreasuryError::Underpaid { paid: 95, required: 100 })));
    let (tip, _) = c.submit(&h, &sha_seal(&h, &[(100, tp().sha256d_script)]), b, t).unwrap();
    // Height 2: the miner keeps the opening 5%, one unit more is refused.
    let t2 = t + 60;
    let mut b2 = body(2);
    let h2 = c.template(&tip, 0, &b2, t2).unwrap();
    b2.header_commitment = h2.commitment();
    let greedy = [(94, tp().sha256d_script), (6, pool_script())];
    assert_eq!(c.submit(&h2, &sha_seal(&h2, &greedy), b2.clone(), t2), Err(ChainError::Treasury(TreasuryError::Underpaid { paid: 94, required: 95 })));
    assert_eq!(c.submit(&h2, &sha_seal(&h2, &split), b2, t2).unwrap().1, Submitted::Extended);
}

#[test]
fn chain_takes_quantus_slots_by_quantus_height() {
    let mut c = chain(1);
    let g = c.ledger().genesis_id();
    let t = 1_800_000_060;
    let mut b = body(1);
    let h = c.template(&g, 1, &b, t).unwrap();
    b.header_commitment = h.commitment();
    // At 5%, Quantus height 19 is the treasury's, 20 the miners'.
    assert_eq!(c.submit(&h, &qpow_seal(&h, 19, [0x55; 32]), b.clone(), t), Err(ChainError::Treasury(TreasuryError::QuantusRewardsNotTreasury)));
    assert_eq!(c.submit(&h, &qpow_seal(&h, 20, [0x55; 32]), b, t).unwrap().1, Submitted::Extended);
    // Without a split the miner slot does not exist.
    let mut c = chain(0);
    let g = c.ledger().genesis_id();
    let mut b = body(1);
    let h = c.template(&g, 1, &b, t).unwrap();
    b.header_commitment = h.commitment();
    assert_eq!(c.submit(&h, &qpow_seal(&h, 20, [0x55; 32]), b, t), Err(ChainError::Treasury(TreasuryError::QuantusRewardsNotTreasury)));
}
