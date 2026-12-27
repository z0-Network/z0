//! The 50% external-revenue treasury rule, unit level and through the chain.
use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::miner::{mine_with, MergedTree};
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::{check_quantus, check_sha256d, TreasuryError, TreasuryParams, ECASH_MINER_FUND_SCRIPT};
use z0_mining::{Chain, ChainError, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;

fn tp() -> TreasuryParams {
    TreasuryParams::dev()
}

fn pool_script() -> Vec<u8> {
    [vec![0x76, 0xa9, 0x14], vec![0x55; 20], vec![0x88, 0xac]].concat()
}

fn staking_winner() -> Vec<u8> {
    [vec![0x76, 0xa9, 0x14], vec![0x66; 20], vec![0x88, 0xac]].concat()
}

fn seal_paying(outputs: Vec<(u64, Vec<u8>)>) -> z0_mining::AuxPow {
    mine_with(
        [0x42; 32],
        CHAIN_ID,
        &U320::pow2(255),
        Some(MergedTree { depth: 1, nonce: 3 }),
        2,
        move |root, size, nonce| build_coinbase(&ECASH, 900_000, root, size, nonce, &outputs, b"").unwrap(),
    )
}

#[test]
fn ecash_coinbase_pays_the_whole_miner_share_to_the_treasury() {
    let p = tp();
    let t = p.sha256d_script.clone();
    let mf = ECASH_MINER_FUND_SCRIPT.to_vec();
    // eCash block of 1_000_000 units: 32% miner fund, 10% staking, the remaining 58% to the treasury.
    let honest = seal_paying(vec![(320_000, mf.clone()), (100_000, staking_winner()), (580_000, t.clone())]);
    assert_eq!(check_sha256d(&p, &honest, 0), Ok(()));
    // One unit kept by the pool.
    let short = seal_paying(vec![(320_000, mf.clone()), (100_000, staking_winner()), (579_999, t.clone()), (1, pool_script())]);
    assert_eq!(check_sha256d(&p, &short, 0), Err(TreasuryError::Underpaid { paid: 579_999, required: 580_000 }));
    // Miner fund underpaid: the eCash reduction does not apply, so 100% is required.
    let no_fund = seal_paying(vec![(319_999, mf), (100_000, staking_winner()), (580_001, t.clone())]);
    assert_eq!(check_sha256d(&p, &no_fund, 0), Err(TreasuryError::Underpaid { paid: 580_001, required: 1_000_000 }));
}

#[test]
fn other_sha256d_parents_pay_everything() {
    let p = tp();
    let t = p.sha256d_script.clone();
    assert_eq!(check_sha256d(&p, &seal_paying(vec![(1_000_000, t.clone())]), 0), Ok(()));
    // Treasury split over several outputs still counts.
    assert_eq!(check_sha256d(&p, &seal_paying(vec![(400_000, t.clone()), (600_000, t.clone())]), 0), Ok(()));
    assert_eq!(
        check_sha256d(&p, &seal_paying(vec![(999_999, t), (1, pool_script())]), 0),
        Err(TreasuryError::Underpaid { paid: 999_999, required: 1_000_000 })
    );
    assert_eq!(check_sha256d(&p, &seal_paying(vec![(1_000_000, pool_script())]), 0), Err(TreasuryError::Underpaid { paid: 0, required: 1_000_000 }));
    assert_eq!(check_sha256d(&p, &seal_paying(vec![(0, pool_script())]), 0), Err(TreasuryError::EmptyCoinbase));
}

#[test]
fn quantus_block_must_pay_the_treasury_preimage() {
    let p = tp();
    let target = [0xff; 32];
    let ok = z0_qpow::mine(z0_qpow::test_header(1, p.quantus_rewards_preimage), [9; 32], &target, 10).unwrap();
    assert_eq!(check_quantus(&p, &ok, 0), Ok(()));
    let theirs = z0_qpow::mine(z0_qpow::test_header(1, [0x55; 32]), [9; 32], &target, 10).unwrap();
    assert_eq!(check_quantus(&p, &theirs, 0), Err(TreasuryError::QuantusRewardsNotTreasury));
    // The preimage is inside the pre-hash: swapping it after mining breaks the work binding.
    let mut swapped = theirs.clone();
    swapped.header.rewards_preimage = p.quantus_rewards_preimage;
    assert_ne!(swapped.pre_hash(), theirs.pre_hash());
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

fn work(treasury_end_height: u64) -> WorkParams {
    WorkParams {
        genesis_time: 1_800_000_000,
        families: vec![
            FamilyParams { family: ProofFamily::Sha256dAuxPow, initial_target: U320::pow2(250), easiest_target: U320::pow2(255) },
            FamilyParams { family: ProofFamily::QuantusQpow, initial_target: U320::pow2(250), easiest_target: U320::pow2(255) },
        ],
        aux_chain_id: CHAIN_ID,
        block_spacing: z0_mining::work::SPACING,
        half_life: z0_mining::work::HALF_LIFE,
        future_limit: z0_mining::work::FUTURE_LIMIT,
        family_min_spacing: 0,
        rules_v2_height: 0,
        treasury_end_height,
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: tp(),
    }
}

fn chain(treasury_end_height: u64) -> Chain {
    let lp = ChainParams { chain_id: [1; 32], protocol_version: 1, validation_tag: [2; 32], anchor_window: 100, payment_window: 100 };
    Chain::new(lp, work(treasury_end_height), Box::new(NoPayments), Box::new(Dev)).unwrap()
}

#[test]
fn chain_rejects_blocks_that_do_not_pay_the_treasury() {
    let mut c = chain(0);
    let g = c.ledger().genesis_id();
    let t = 1_800_000_060;
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[1; 64]], payments: vec![], reward_openings: vec![], aggregate: None };
    let h = c.template(&g, 0, &b, t).unwrap();
    b.header_commitment = h.commitment();
    let target = h.target_value();
    let greedy = mine_with(h.aux_hash(), CHAIN_ID, &target, None, 0, |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, pool_script())], b"").unwrap()
    });
    assert_eq!(
        c.submit(&h, &Seal::AuxPow(greedy), b.clone(), t),
        Err(ChainError::Treasury(TreasuryError::Underpaid { paid: 0, required: 100 }))
    );
    // Quantus seal paying someone else, valid work: refused.
    let q = c.template(&g, 1, &b, t).unwrap();
    let mut qb = b.clone();
    qb.header_commitment = q.commitment();
    let theirs = z0_qpow::mine(z0_qpow::test_header(3, [0x55; 32]), q.aux_hash(), &q.target_value().to_be_bytes().unwrap(), 1 << 20).unwrap();
    assert_eq!(c.submit(&q, &Seal::Qpow(theirs), qb.clone(), t), Err(ChainError::Treasury(TreasuryError::QuantusRewardsNotTreasury)));
    // Paying the treasury: accepted.
    let fair = z0_qpow::mine(z0_qpow::test_header(3, tp().quantus_rewards_preimage), q.aux_hash(), &q.target_value().to_be_bytes().unwrap(), 1 << 20).unwrap();
    assert_eq!(c.submit(&q, &Seal::Qpow(fair), qb, t).unwrap().1, Submitted::Extended);
}

#[test]
fn parent_miners_keep_the_reward_from_the_treasury_end_height() {
    let mut c = chain(2);
    let g = c.ledger().genesis_id();
    let t = 1_800_000_060;
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[1; 64]], payments: vec![], reward_openings: vec![], aggregate: None };
    let h = c.template(&g, 0, &b, t).unwrap();
    b.header_commitment = h.commitment();
    let greedy = |h: &z0_mining::ChildHeader| {
        mine_with(h.aux_hash(), CHAIN_ID, &h.target_value(), None, 0, |root, size, nonce| {
            build_coinbase(&ECASH, 1, root, size, nonce, &[(100, pool_script())], b"").unwrap()
        })
    };
    // Height 1 is below the end: the treasury is still due.
    assert_eq!(
        c.submit(&h, &Seal::AuxPow(greedy(&h)), b.clone(), t),
        Err(ChainError::Treasury(TreasuryError::Underpaid { paid: 0, required: 100 }))
    );
    let fair = mine_with(h.aux_hash(), CHAIN_ID, &h.target_value(), None, 0, |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, tp().sha256d_script)], b"").unwrap()
    });
    let (tip, _) = c.submit(&h, &Seal::AuxPow(fair), b.clone(), t).unwrap();
    // Height 2: the parent coinbase pays only the pool, and the block is accepted.
    let t2 = t + 60;
    let mut b2 = BlockBody { reward_outputs: vec![[2; 64]], ..b.clone() };
    let h2 = c.template(&tip, 0, &b2, t2).unwrap();
    b2.header_commitment = h2.commitment();
    assert_eq!(c.submit(&h2, &Seal::AuxPow(greedy(&h2)), b2, t2).unwrap().1, Submitted::Extended);
}
