//! Quantus anchors (Q13): relayed Quantus headers with read proofs of `QPoW::CurrentDifficulty`
//! and `QPoW::LastBlockTime` (the sp-trie-generated vectors of z0-qpow), and a QPoW seal
//! anchored on the relayed tip in the parent position, paying the treasury account.

use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::anchor::{AnchorProof, AnchorSection, BlockSeal};
use z0_mining::parents::ProofFamily;
use z0_mining::registry::*;
use z0_mining::relay::{RelayBatch, RelayError};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{AnchorError, Chain, ChainError, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_qpow::relay::{meets_difficulty, RelayHeader, U512};
use z0_relation::{Digest64, TransportContext};

const QTC: u8 = 3;
const CP_NUMBER: u64 = 1000;
/// LastBlockTime in the vector trie (ms) and the CurrentDifficulty it proves.
const TIME_S: u64 = 1_796_000_000;

struct NoProofs;
impl PaymentProofVerifier for NoProofs {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments".into())
    }
}
struct ZeroRewards;
impl RewardPolicy for ZeroRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

/// (state root, proof nodes) of a vector case.
fn case(name: &str) -> ([u8; 32], Vec<Vec<u8>>) {
    let text = include_str!("../../z0-qpow/vectors/quantus-read-proofs.txt");
    let mut on = false;
    let (mut root, mut nodes) = ([0u8; 32], vec![]);
    for l in text.lines() {
        let mut w = l.split_whitespace();
        match (w.next(), w.next()) {
            (Some("case"), Some(n)) => on = n == name,
            (Some("root"), Some(r)) if on => root = hex::decode(r).unwrap().try_into().unwrap(),
            (Some("node"), Some(n)) if on => nodes.push(hex::decode(n).unwrap()),
            _ => {}
        }
    }
    (root, nodes)
}

fn cp_hash() -> [u8; 32] {
    [0xC7; 32]
}

/// A relayed Quantus header on `parent` at `number`, worked at `difficulty` (or deliberately
/// not, with `worked = false`).
fn relayed(parent: [u8; 32], number: u32, difficulty: U512, proof_case: &str, worked: bool) -> RelayHeader {
    let (root, nodes) = case(proof_case);
    let mut header = z0_qpow::test_header(4, [0x7A; 32]);
    header.parent_hash = parent;
    header.number = number;
    header.state_root = root;
    let pre = header.pre_hash();
    let nonce = (1u64..)
        .map(|i| {
            let mut n = [0u8; 64];
            n[56..].copy_from_slice(&i.to_be_bytes());
            n
        })
        .find(|n| meets_difficulty(&pre, n, difficulty) == worked)
        .unwrap();
    RelayHeader { header, nonce, proof: nodes }
}

fn registry(treasury_account: [u8; 32]) -> AnchorParams {
    let mut nd = [0u8; 64];
    nd[63] = 64; // the checkpoint's child must meet difficulty 64
    AnchorParams {
        chains: vec![AnchorChain {
            id: QTC,
            name: "Quantus".into(),
            ticker: "QTC".into(),
            families: vec![ProofFamily::QuantusQpow],
            positions: Positions { parent: true, cochild: None },
            activation: 0,
            deactivation: None,
            format: HeaderFormat::QuantusSubstrate,
            difficulty: DifficultyRule::QuantusStorageProof { min_difficulty: 131_072 },
            checkpoint: RelayCheckpoint {
                hash: cp_hash(),
                height: CP_NUMBER,
                time: TIME_S - 12,
                bits: 0,
                version: 0,
                next_difficulty: Some(nd),
                cumulative_work: U320::from_u64(1),
                history: vec![],
            },
            freshness_n: 25,
            max_tip_age: 7200,
            floor_target: U320::ONE,
            max_headers_per_block: 64,
            treasury: AnchorTreasury { script: treasury_account.to_vec(), share_ppm: 1_000_000, reduced: None, subsidy: None },
            bip34: false,
        }],
        required_from: 0,
        dev_qpow_unanchored: false,
    }
}

fn chain(account: [u8; 32]) -> Chain {
    let wp = WorkParams {
        genesis_time: TIME_S,
        families: vec![FamilyParams { family: ProofFamily::QuantusQpow, initial_target: U320::pow2(251), easiest_target: U320::pow2(255) }],
        aux_chain_id: 0x7A30,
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
    let lp = ChainParams { chain_id: [0x37; 32], protocol_version: 1, validation_tag: [0x48; 32], anchor_window: 100, payment_window: 100 };
    let mut c = Chain::new(lp, wp, Box::new(NoProofs), Box::new(ZeroRewards)).unwrap();
    c.set_anchoring(registry(account)).unwrap();
    c
}

/// A QPoW z0 block whose Quantus header extends `anchor` with `number`, paying `preimage`.
fn mine(c: &mut Chain, relay: Vec<RelayBatch>, anchor: [u8; 32], number: u32, preimage: [u8; 32], declare: bool) -> Result<([u8; 64], Submitted), ChainError> {
    let time = TIME_S + 60;
    let mut body = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[0x5C; 64]], payments: vec![], reward_openings: vec![], aggregate: None };
    let parent = c.ledger().tip_id();
    let declared = if declare { vec![(0, QTC)] } else { vec![] };
    let header = c.template_anchored(&parent, 0, &body, &[], &relay, &declared, time)?;
    body.header_commitment = header.commitment();
    let mut qh = z0_qpow::test_header(9, preimage);
    qh.parent_hash = anchor;
    qh.number = number;
    let seal = z0_qpow::mine(qh, header.aux_hash(), &header.target_value().to_be_bytes().unwrap(), 1 << 20).unwrap();
    let anchors = if declare { vec![AnchorProof::Parent { chain: QTC }] } else { vec![] };
    let section = AnchorSection { relay, anchors };
    let bs = BlockSeal { seal: Seal::Qpow(seal), anchors: (!section.is_empty()).then_some(section) };
    c.submit_block(&header, &bs, body, vec![], time)
}

#[test]
fn qpow_seal_anchored_on_a_relayed_quantus_tip() {
    let preimage = TreasuryParams::dev().quantus_rewards_preimage;
    let account = z0_qpow::rewards_account(&preimage).unwrap();
    let mut c = chain(account);
    let h1 = relayed(cp_hash(), CP_NUMBER as u32 + 1, U512::from(64u64), "small", true);
    let tip = h1.hash();
    let batch = vec![RelayBatch { chain: QTC, headers: vec![h1.to_bytes()] }];
    let err = |r: Result<([u8; 64], Submitted), ChainError>| match r {
        Err(ChainError::Anchor(e)) => e,
        other => panic!("{other:?}"),
    };
    // Without an anchor (required from 0, no dev flag): refused.
    assert_eq!(err(mine(&mut c, vec![], tip, 1, preimage, false)), AnchorError::Missing);
    // The relayed header did not meet its parent's proven difficulty.
    let lazy = relayed(cp_hash(), CP_NUMBER as u32 + 1, U512::from(64u64), "small", false);
    assert_eq!(err(mine(&mut c, vec![RelayBatch { chain: QTC, headers: vec![lazy.to_bytes()] }], lazy.hash(), CP_NUMBER as u32 + 2, preimage, true)), AnchorError::Relay(RelayError::InsufficientWork));
    // A proof that does not open the header's state root (the absence trie's nodes).
    let mut bad = h1.clone();
    bad.proof = case("absent").1;
    assert_eq!(err(mine(&mut c, vec![RelayBatch { chain: QTC, headers: vec![bad.to_bytes()] }], bad.hash(), CP_NUMBER as u32 + 2, preimage, true)), AnchorError::Relay(RelayError::BadState));
    // Nor does it pass once the store has the header with its real proof.
    c.prevalidate_relay(QTC, &h1.to_bytes()).unwrap();
    assert_eq!(err(mine(&mut c, vec![RelayBatch { chain: QTC, headers: vec![bad.to_bytes()] }], bad.hash(), CP_NUMBER as u32 + 2, preimage, true)), AnchorError::Relay(RelayError::BadState));
    // Wrong number, or a rewards preimage paying someone else.
    assert_eq!(err(mine(&mut c, batch.clone(), tip, CP_NUMBER as u32 + 3, preimage, true)), AnchorError::ParentVersion);
    assert!(matches!(err(mine(&mut c, batch.clone(), tip, CP_NUMBER as u32 + 2, [0x11; 32], true)), AnchorError::Underpaid { .. }));
    // An unrelayed Quantus tip.
    assert_eq!(err(mine(&mut c, vec![], [0x99; 32], CP_NUMBER as u32 + 2, preimage, true)), AnchorError::UnknownAnchor);
    // Valid: relayed in the same block, next number, treasury account.
    let (id, how) = mine(&mut c, batch, tip, CP_NUMBER as u32 + 2, preimage, true).unwrap();
    assert_eq!(how, Submitted::Extended);
    let (t, node) = c.relay_tip(&id, QTC).unwrap();
    assert_eq!(t, tip);
    assert_eq!((node.height, node.time), (CP_NUMBER + 1, TIME_S));
    assert_eq!(U512::from_big_endian(&node.next_difficulty.unwrap()), U512::from(123_456_789_012_345_678_901_234u128));
}

#[test]
fn quantus_floor_and_registry_rules() {
    let account = z0_qpow::rewards_account(&TreasuryParams::dev().quantus_rewards_preimage).unwrap();
    // The checkpoint's proven difficulty (64) is below the floor: a seal on it is unhealthy.
    let mut c = chain(account);
    let r = mine(&mut c, vec![], cp_hash(), CP_NUMBER as u32 + 1, TreasuryParams::dev().quantus_rewards_preimage, true);
    assert_eq!(r, Err(ChainError::Anchor(AnchorError::BelowFloor)));
    // A Quantus entry needs its checkpoint difficulty, and storage-proof difficulty.
    let mut p = registry(account);
    p.chains[0].checkpoint.next_difficulty = None;
    assert!(p.validate(0x7A30).is_err());
    let mut p = registry(account);
    p.chains[0].difficulty = DifficultyRule::Fixed { bits: 0x207f_ffff };
    assert!(p.validate(0x7A30).is_err());
}
