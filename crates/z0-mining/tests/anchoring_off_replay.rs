//! Parent anchoring OFF replays the pre-anchoring chain byte-identically.
//!
//! `tests/fixtures/pre_anchoring_chain.bin` holds 45 blocks over the three proof families
//! (SHA256d AuxPoW, QPoW, Scrypt AuxPoW) with a side branch and a reorganisation, written with
//! anchoring off by `generate_pre_anchoring_fixture` below (`--ignored`). Every stored seal
//! decodes as a `BlockSeal` with no anchor section and re-encodes to the same bytes, every
//! header is re-derived byte for byte from `template`, and every block gets the same id and
//! outcome.

use z0_ledger::{decode_block_body, encode_block_body, BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::auxpow::PowHash;
use z0_mining::miner::{mine, mine_with_pow};
use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Chain, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;
const G: u64 = 1_800_000_000;

struct AnyProof;
impl PaymentProofVerifier for AnyProof {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Ok(())
    }
}
struct ZeroRewards;
impl RewardPolicy for ZeroRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

fn params() -> WorkParams {
    WorkParams {
        genesis_time: G,
        families: [ProofFamily::Sha256dAuxPow, ProofFamily::QuantusQpow, ProofFamily::ScryptAuxPow]
            .into_iter()
            .map(|family| FamilyParams { family, initial_target: U320::pow2(251), easiest_target: U320::pow2(255) })
            .collect(),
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
    }
}

fn chain() -> Chain {
    let lp = ChainParams { chain_id: [0x33; 32], protocol_version: 1, validation_tag: [0x44; 32], anchor_window: 100, payment_window: 100 };
    Chain::new(lp, params(), Box::new(AnyProof), Box::new(ZeroRewards)).unwrap()
}

fn outcome_byte(s: &Submitted) -> u8 {
    match s {
        Submitted::Extended => 0,
        Submitted::SideBranch => 1,
        Submitted::Reorganized => 2,
        Submitted::ReorgRejected(_) => 3,
    }
}

struct Block {
    parent: [u8; 64],
    family: u8,
    time: u64,
    header: Vec<u8>,
    seal: Vec<u8>,
    body: Vec<u8>,
    id: [u8; 64],
    outcome: u8,
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn encode(blocks: &[Block]) -> Vec<u8> {
    let mut out = (blocks.len() as u32).to_le_bytes().to_vec();
    for b in blocks {
        out.extend_from_slice(&b.parent);
        out.push(b.family);
        out.extend_from_slice(&b.time.to_le_bytes());
        put(&mut out, &b.header);
        put(&mut out, &b.seal);
        put(&mut out, &b.body);
        out.extend_from_slice(&b.id);
        out.push(b.outcome);
    }
    out
}

fn decode(bytes: &[u8]) -> Vec<Block> {
    let mut at = 0;
    let mut take = |n: usize| {
        let s = &bytes[at..at + n];
        at += n;
        s.to_vec()
    };
    let n = u32::from_le_bytes(take(4).try_into().unwrap());
    let mut blocks = Vec::new();
    for _ in 0..n {
        let parent = take(64).try_into().unwrap();
        let family = take(1)[0];
        let time = u64::from_le_bytes(take(8).try_into().unwrap());
        let mut var = || {
            let len = u32::from_le_bytes(take(4).try_into().unwrap()) as usize;
            take(len)
        };
        let (header, seal, body) = (var(), var(), var());
        let id = take(64).try_into().unwrap();
        let outcome = take(1)[0];
        blocks.push(Block { parent, family, time, header, seal, body, id, outcome });
    }
    blocks
}

/// Build one block of `family` on `parent` (deterministic).
fn make(c: &mut Chain, parent: [u8; 64], family: u8, tag: u8, time: u64) -> Block {
    let mut reward = [tag; 64];
    reward[..8].copy_from_slice(&time.to_be_bytes());
    reward[8] = family;
    let mut body = BlockBody { header_commitment: [0; 64], reward_outputs: vec![reward], payments: vec![], reward_openings: vec![], aggregate: None };
    let header = c.template(&parent, family as usize, &body, time).unwrap();
    body.header_commitment = header.commitment();
    let target = header.target_value();
    let seal = match family {
        0 => Seal::AuxPow(mine(header.aux_hash(), CHAIN_ID, &target, None, 1)),
        1 => Seal::Qpow(
            z0_qpow::mine(z0_qpow::test_header(tag, TreasuryParams::dev().quantus_rewards_preimage), header.aux_hash(), &target.to_be_bytes().unwrap(), 1 << 20)
                .expect("qpow"),
        ),
        _ => Seal::ScryptAuxPow(mine_with_pow(header.aux_hash(), CHAIN_ID, &target, None, 0, PowHash::Scrypt, |root, size, nonce| {
            z0_mining::miner::coinbase_with_commitment(root, size, nonce, b"scrypt")
        })),
    };
    let (id, how) = c.submit(&header, &seal, body.clone(), time).unwrap();
    Block {
        parent,
        family,
        time,
        header: header.to_bytes().to_vec(),
        seal: seal.to_bytes(),
        body: encode_block_body(&body, &[]),
        id,
        outcome: outcome_byte(&how),
    }
}

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pre_anchoring_chain.bin");

/// Writes the fixture with anchoring off: `cargo test -p z0-mining --test anchoring_off_replay -- --ignored`.
/// Rerun only when a genesis rule changes the targets (last: the active-family spacing rule).
#[test]
#[ignore]
fn generate_pre_anchoring_fixture() {
    let mut c = chain();
    let mut blocks = Vec::new();
    let mut tip = c.ledger().genesis_id();
    for i in 1..=40u64 {
        let b = make(&mut c, tip, (i % 3) as u8, i as u8, G + 60 * i);
        tip = b.id;
        blocks.push(b);
    }
    // A side branch from height 38 that overtakes the tip: 3 + 2 blocks.
    let fork = blocks[37].id;
    let mut side = fork;
    for (k, fam) in [0u8, 1, 2, 0, 1].into_iter().enumerate() {
        let b = make(&mut c, side, fam, 200 + k as u8, G + 60 * 39 + 7 + 60 * k as u64);
        side = b.id;
        blocks.push(b);
    }
    std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")).unwrap();
    std::fs::write(FIXTURE, encode(&blocks)).unwrap();
    assert!(blocks.iter().any(|b| b.outcome == 2), "the fixture has a reorganisation");
}

/// A registry whose entries activate at `activation` (and anchors are required from there).
fn future_registry(activation: u64) -> z0_mining::registry::AnchorParams {
    use z0_mining::registry::*;
    let cp = RelayCheckpoint { hash: [7; 32], height: 10, time: G, bits: 0x207f_ffff, version: 0x0062_0004, cumulative_work: U320::ONE, next_difficulty: None, history: vec![] };
    AnchorParams {
        chains: vec![AnchorChain {
            id: 2,
            name: "Dogecoin".into(),
            ticker: "DOGE".into(),
            families: vec![ProofFamily::ScryptAuxPow],
            positions: Positions { parent: true, cochild: Some(DOGE_AUX_CHAIN_ID) },
            activation,
            deactivation: None,
            format: HeaderFormat::DogeAuxPow,
            difficulty: DifficultyRule::Fixed { bits: 0x207f_ffff },
            checkpoint: cp,
            freshness_n: 5,
            max_tip_age: 7200,
            floor_target: z0_mining::relay::compact_to_target(0x207f_ffff).unwrap(),
            max_headers_per_block: 32,
            treasury: AnchorTreasury { script: vec![0x51], share_ppm: 1_000_000, reduced: None, subsidy: None },
            bip34: true,
        }],
        required_from: activation,
        dev_qpow_unanchored: true,
    }
}

#[test]
fn pre_anchoring_chain_replays_byte_identically_with_anchoring_off() {
    replay_fixture(None);
}

/// Upgrade path for a running chain: the registry set with activation (and requirement) above
/// the replayed history changes nothing below it.
#[test]
fn pre_anchoring_chain_replays_byte_identically_with_a_future_registry() {
    replay_fixture(Some(future_registry(1000)));
    // The same registry active from height 1 refuses the unanchored Scrypt blocks.
    let blocks = decode(&std::fs::read(FIXTURE).expect("fixture"));
    let mut c = chain();
    c.set_anchoring(future_registry(1)).unwrap();
    let mut errors = Vec::new();
    for b in &blocks {
        if c.relay_view(&b.parent).is_none() {
            continue; // its parent was refused
        }
        let (body, stake) = decode_block_body(&b.body).unwrap();
        let header = z0_mining::ChildHeader::from_bytes(&b.header).unwrap();
        let bs = z0_mining::anchor::BlockSeal::from_bytes(&b.seal).unwrap();
        if let Err(e) = c.submit_block(&header, &bs, body, stake, b.time) {
            errors.push(e);
        }
    }
    assert!(errors.iter().any(|e| *e == z0_mining::ChainError::Anchor(z0_mining::AnchorError::Missing)), "{errors:?}");
}

fn replay_fixture(anchoring: Option<z0_mining::registry::AnchorParams>) {
    let blocks = decode(&std::fs::read(FIXTURE).expect("fixture"));
    assert_eq!(blocks.len(), 45);
    let mut c = chain();
    if let Some(a) = anchoring {
        c.set_anchoring(a).unwrap();
    }
    for (i, b) in blocks.iter().enumerate() {
        let (body, stake) = decode_block_body(&b.body).unwrap();
        assert_eq!(encode_block_body(&body, &stake), b.body, "block {i}: body bytes");
        // The header is re-derived from today's template code, byte for byte.
        let mut fresh = body.clone();
        fresh.header_commitment = [0; 64];
        let header = c.template(&b.parent, b.family as usize, &fresh, b.time).unwrap();
        assert_eq!(header.to_bytes().to_vec(), b.header, "block {i}: header bytes");
        // The stored seal is a block seal with no anchor section, and re-encodes identically.
        let bs = z0_mining::anchor::BlockSeal::from_bytes(&b.seal).expect("seal decodes");
        assert!(bs.anchors.is_none());
        assert_eq!(bs.to_bytes(), b.seal, "block {i}: seal bytes");
        assert_eq!(Seal::from_bytes(&b.seal).unwrap().to_bytes(), b.seal);
        let (id, how) = c.submit_block(&header, &bs, body, stake, b.time).unwrap();
        assert_eq!(id, b.id, "block {i}: id");
        assert_eq!(outcome_byte(&how), b.outcome, "block {i}: outcome");
    }
    assert_eq!(c.ledger().tip_id(), blocks.last().unwrap().id);
}
