//! Scrypt AuxPoW family (Litecoin parent): PoW function, verifier, treasury, three-family chain.
use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::auxpow::{scrypt_1024_1_1, AuxPowError, PowHash};
use z0_mining::header::sha256d;
use z0_mining::miner::mine_with_pow;
use z0_mining::parents::{build_coinbase, ProofFamily, LITECOIN};
use z0_mining::treasury::{check_sha256d, TreasuryError, TreasuryParams};
use z0_mining::{Chain, ChainError, FamilyParams, FamilyState, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;

fn hex32_rev(s: &str) -> [u8; 32] {
    let mut b: [u8; 32] = hex::decode(s).unwrap().try_into().unwrap();
    b.reverse();
    b
}

/// Litecoin mainnet genesis header (chainparams.cpp): version 1, null prev, merkle root
/// 97ddfbba..., time 1317972665, bits 0x1e0ffff0, nonce 2084524493.
fn litecoin_genesis() -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&1u32.to_le_bytes());
    h[36..68].copy_from_slice(&hex32_rev("97ddfbbae6be97fd6cdf3e7ca13232a3afff2353e29badfab7f73011edd4ced9"));
    h[68..72].copy_from_slice(&1317972665u32.to_le_bytes());
    h[72..76].copy_from_slice(&0x1e0ffff0u32.to_le_bytes());
    h[76..80].copy_from_slice(&2084524493u32.to_le_bytes());
    h
}

#[test]
fn litecoin_genesis_meets_its_target_under_scrypt_but_not_sha256d() {
    let h = litecoin_genesis();
    // Block id (SHA256d, display order) matches the published genesis hash.
    let mut id = sha256d(&h);
    id.reverse();
    assert_eq!(hex::encode(id), "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2");
    // bits 0x1e0ffff0 -> target 0x0ffff0 * 2^(8*(0x1e-3)) = 0x0ffff0 << 216.
    let target = U320::from_u64(0x0ffff0).checked_shl(216).unwrap();
    let pow = U320::from_le_bytes(&scrypt_1024_1_1(&h));
    assert!(pow <= target, "scrypt PoW of the real genesis must satisfy its bits (a wrong scrypt passes w.p. ~2^-20)");
    assert!(U320::from_le_bytes(&sha256d(&h)) > target, "the SHA256d id does not meet it (it is not the PoW hash)");
    assert_eq!(PowHash::Scrypt.hash(&h), scrypt_1024_1_1(&h));
}

fn ltc_seal(aux_hash: [u8; 32], target: &U320, treasury_value: u64) -> z0_mining::AuxPow {
    let t = TreasuryParams::dev().sha256d_script;
    mine_with_pow(aux_hash, CHAIN_ID, target, None, 2, PowHash::Scrypt, move |root, size, nonce| {
        build_coinbase(
            &LITECOIN,
            2_900_000,
            root,
            size,
            nonce,
            &[
                (1_000_000 - treasury_value, vec![0x51]),
                (treasury_value, t.clone()),
                // Witness commitment output (zero value), as Litecoin requires.
                (0, [vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed], vec![7u8; 32]].concat()),
            ],
            b"",
        )
        .unwrap()
    })
}

#[test]
fn scrypt_auxpow_verifies_only_as_scrypt_and_pays_everything_to_the_treasury() {
    let aux = sha256d(b"z0 child");
    let target = U320::pow2(250);
    let seal = ltc_seal(aux, &target, 1_000_000);
    assert_eq!(seal.check_with(&aux, CHAIN_ID, &target, PowHash::Scrypt), Ok(()));
    // The same parent header almost never meets the target under SHA256d.
    let sha_ok = seal.check_with(&aux, CHAIN_ID, &target, PowHash::Sha256d);
    assert!(sha_ok == Err(AuxPowError::InsufficientWork) || U320::from_le_bytes(&sha256d(&seal.parent_header)) <= target);
    let p = TreasuryParams::dev();
    assert_eq!(check_sha256d(&p, &seal, 0), Ok(()));
    // Litecoin has no protocol cut: the pool may not keep even one unit.
    let short = ltc_seal(aux, &target, 999_999);
    assert_eq!(check_sha256d(&p, &short, 0), Err(TreasuryError::Underpaid { paid: 999_999, required: 1_000_000 }));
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

#[test]
fn three_families_share_one_chain_at_180s_each() {
    let fam = |f, bits| FamilyParams { family: f, initial_target: U320::pow2(bits), easiest_target: U320::pow2(255) };
    let work = WorkParams {
        genesis_time: 1_800_000_000,
        families: vec![
            fam(ProofFamily::Sha256dAuxPow, 250),
            fam(ProofFamily::QuantusQpow, 250),
            fam(ProofFamily::ScryptAuxPow, 250),
        ],
        aux_chain_id: CHAIN_ID,
        block_spacing: z0_mining::work::SPACING,
        half_life: z0_mining::work::HALF_LIFE,
        future_limit: z0_mining::work::FUTURE_LIMIT,
        family_min_spacing: 0,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: TreasuryParams::dev(),
    };
    assert_eq!(work.family_spacing(), 180);
    // Main and test: 30 s blocks, 90 s per family; on schedule the target holds.
    let fast = WorkParams { block_spacing: 30, ..work.clone() };
    assert_eq!(fast.family_spacing(), 90);
    for n in [1u64, 2, 50] {
        // All three families mined n blocks each, every one 90 s apart (three active).
        let on_time = fast.genesis_time + 90 * n;
        let st = vec![FamilyState { blocks: n, time: on_time, mark: on_time, lag: 0, anchor: 0, offset: 0 }; 3];
        assert_eq!(z0_mining::family_spacing_at(&fast, &st, on_time, 2), 90);
        assert_eq!(z0_mining::expected_target(&fast, 2, &st, fast.genesis_time + 90 * n), fast.families[2].initial_target);
        assert!(z0_mining::expected_target(&fast, 2, &st, fast.genesis_time + 180 * n) > fast.families[2].initial_target, "slow blocks ease the target");
    }
    assert!(WorkParams { block_spacing: 0, ..work.clone() }.validate().is_err());
    assert!(WorkParams { half_life: 299, ..work.clone() }.validate().is_err());
    assert!(WorkParams { half_life: 600, future_limit: 900, ..work.clone() }.validate().is_err());
    assert!(WorkParams { half_life: z0_mining::work::MAINNET_HALF_LIFE, future_limit: z0_mining::work::MAINNET_FUTURE_LIMIT, ..work.clone() }.validate().is_ok());
    assert!(WorkParams { future_limit: 30, ..work.clone() }.validate().is_err());
    assert!(WorkParams { future_limit: 7_201, ..work.clone() }.validate().is_err());
    assert!(WorkParams { future_limit: z0_mining::work::MAINNET_FUTURE_LIMIT, ..work.clone() }.validate().is_ok());
    let lp = ChainParams { chain_id: [3; 32], protocol_version: 1, validation_tag: [4; 32], anchor_window: 100, payment_window: 100 };
    let mut c = Chain::new(lp, work, Box::new(NoPayments), Box::new(Dev)).unwrap();
    let mut tip = c.ledger().genesis_id();
    let treasury = TreasuryParams::dev();
    for i in 1..=6u64 {
        let family = ((i - 1) % 3) as usize;
        let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[i as u8; 64]], payments: vec![], reward_openings: vec![], aggregate: None };
        let h = c.template(&tip, family, &b, 1_800_000_000 + 60 * i).unwrap();
        b.header_commitment = h.commitment();
        let target = h.target_value();
        let seal = match family {
            0 => Seal::AuxPow(z0_mining::miner::mine(h.aux_hash(), CHAIN_ID, &target, None, 0)),
            1 => Seal::Qpow(
                z0_qpow::mine(z0_qpow::test_header(i as u8, treasury.quantus_rewards_preimage), h.aux_hash(), &target.to_be_bytes().unwrap(), 1 << 22)
                    .unwrap(),
            ),
            _ => Seal::ScryptAuxPow(ltc_seal(h.aux_hash(), &target, 1_000_000)),
        };
        assert_eq!(Seal::from_bytes(&seal.to_bytes()), Some(seal.clone()));
        let (id, how) = c.submit(&h, &seal, b, 1_800_000_000 + 60 * i).unwrap();
        assert_eq!(how, Submitted::Extended);
        tip = id;
    }
    assert_eq!(c.tip_family_blocks(), vec![2, 2, 2]);
    // A scrypt seal presented as a SHA256d block is refused.
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[9; 64]], payments: vec![], reward_openings: vec![], aggregate: None };
    let h = c.template(&tip, 0, &b, 1_800_000_500).unwrap();
    b.header_commitment = h.commitment();
    let wrong = Seal::ScryptAuxPow(ltc_seal(h.aux_hash(), &h.target_value(), 1_000_000));
    assert_eq!(c.submit(&h, &wrong, b, 1_800_000_500), Err(ChainError::SealFamilyMismatch));
}
