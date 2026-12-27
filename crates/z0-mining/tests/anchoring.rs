//! Parent anchoring (docs/parent-anchoring.md): relay (R2) and the anchor rule (R1, R3-R5).
//!
//! The registry here is a dev one over synthetic regtest-style chains (`fPowNoRetargeting`
//! bits 0x207fffff): a SHA256d chain in the parent position (eCash-like, `XEC`), Dogecoin
//! (`DOGE`, parent or co-child, chain id 0x62), the stubbed DigiByte and Quantus entries, and
//! for the Scrypt parent rule a Litecoin-shaped parent (`LTC`).

use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::anchor::{AnchorProof, AnchorSection, BlockSeal};
use z0_mining::auxpow::{expected_chain_index, merkle_root, AuxPow, PowHash};
use z0_mining::header::sha256d;
use z0_mining::parents::{push_script_num, ProofFamily};
use z0_mining::registry::*;
use z0_mining::relay::{compact_to_target, encode_namecoin_auxpow, parse_namecoin_auxpow, RelayBatch, RelayError};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{AnchorError, Chain, ChainError, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const Z0_ID: u32 = 0x7A30;
const SHA: usize = 0;
const QPOW: usize = 1;
const SCRYPT: usize = 2;
const G: u64 = 1_800_000_000;
const REG: u32 = 0x207f_ffff;
const XEC: u8 = 1;
const DOGE: u8 = 2;
const DGB: u8 = 3;
const QTC: u8 = 4;
const XEC_CP: u64 = 1000;
const DOGE_CP: u64 = 5000;
const DGB_MAINNET_RULE: DifficultyRule =
    DifficultyRule::MultiShield { pow_limit: 0x1e0f_ffff, averaging_interval: 10, algo_spacing: 75, max_adjust_up: 8, max_adjust_down: 16, local_adjust: 4 };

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

fn xec_treasury() -> Vec<u8> {
    [vec![0xa9, 0x14], vec![0x11; 20], vec![0x87]].concat()
}
fn doge_treasury() -> Vec<u8> {
    [vec![0x76, 0xa9, 0x14], vec![0x22; 20], vec![0x88, 0xac]].concat()
}

fn target(bits: u32) -> U320 {
    compact_to_target(bits).unwrap()
}

/// An 80-byte header; with `pow`, the nonce is ground until the work hash meets `bits`.
fn header80(version: u32, prev: [u8; 32], merkle: [u8; 32], time: u64, bits: u32, pow: Option<PowHash>) -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&version.to_le_bytes());
    h[4..36].copy_from_slice(&prev);
    h[36..68].copy_from_slice(&merkle);
    h[68..72].copy_from_slice(&(time as u32).to_le_bytes());
    h[72..76].copy_from_slice(&bits.to_le_bytes());
    if let Some(pow) = pow {
        let t = target(bits);
        for n in 0u32.. {
            h[76..80].copy_from_slice(&n.to_le_bytes());
            if U320::from_le_bytes(&pow.hash(&h)) <= t {
                break;
            }
        }
    }
    h
}

/// A header whose work hash does NOT meet `bits` (a fake that skipped the work).
fn unworked80(version: u32, prev: [u8; 32], time: u64, bits: u32, pow: PowHash) -> [u8; 80] {
    let mut h = header80(version, prev, [9; 32], time, bits, None);
    let t = target(bits);
    for n in 0u32.. {
        h[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&pow.hash(&h)) > t {
            break;
        }
    }
    h
}

fn checkpoint_of(raw: &[u8; 80], height: u64) -> RelayCheckpoint {
    RelayCheckpoint {
        hash: sha256d(raw),
        height,
        time: u32::from_le_bytes(raw[68..72].try_into().unwrap()) as u64,
        bits: REG,
        version: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        cumulative_work: U320::from_u64(1_000_000),
        next_difficulty: None,
        history: vec![],
    }
}

fn quantus_checkpoint() -> RelayCheckpoint {
    let mut cp = checkpoint_of(&xec_genesis(), 1);
    let mut d = [0u8; 64];
    d[63] = 64;
    cp.next_difficulty = Some(d);
    cp
}

fn xec_genesis() -> [u8; 80] {
    header80(1, [0; 32], [1; 32], G - 3600, REG, None)
}
fn doge_genesis() -> [u8; 80] {
    header80(0x0062_0004, [0; 32], [2; 32], G - 3600, REG, None)
}

fn entry(id: u8, name: &str, families: Vec<ProofFamily>, positions: Positions, format: HeaderFormat, difficulty: DifficultyRule, cp: RelayCheckpoint, n: u64, treasury: Vec<u8>) -> AnchorChain {
    AnchorChain {
        id,
        name: name.into(),
        ticker: name.into(),
        families,
        positions,
        activation: 0,
        deactivation: None,
        format,
        difficulty,
        checkpoint: cp,
        freshness_n: n,
        max_tip_age: 7200,
        floor_target: target(REG),
        max_headers_per_block: 8,
        treasury: AnchorTreasury { script: treasury, share_ppm: 1_000_000, reduced: None, subsidy: Some(Subsidy { initial: 50_000, halving_interval: 150_000, tail: 0 }) },
        bip34: true,
    }
}

fn registry(required_from: u64) -> AnchorParams {
    let parent_only = Positions { parent: true, cochild: None };
    AnchorParams {
        chains: vec![
            entry(XEC, "XEC", vec![ProofFamily::Sha256dAuxPow], parent_only, HeaderFormat::Bitcoin80(PowHash::Sha256d), DifficultyRule::Fixed { bits: REG }, checkpoint_of(&xec_genesis(), XEC_CP), 2, xec_treasury()),
            entry(DOGE, "DOGE", vec![ProofFamily::ScryptAuxPow], Positions { parent: true, cochild: Some(DOGE_AUX_CHAIN_ID) }, HeaderFormat::DogeAuxPow, DifficultyRule::Fixed { bits: REG }, checkpoint_of(&doge_genesis(), DOGE_CP), 5, doge_treasury()),
            entry(DGB, "DGB", vec![ProofFamily::Sha256dAuxPow, ProofFamily::ScryptAuxPow], parent_only, HeaderFormat::DgbMultiAlgo { odo_interval: 864_000 }, DGB_MAINNET_RULE, checkpoint_of(&xec_genesis(), 1), 20, xec_treasury()),
            entry(QTC, "QTC", vec![ProofFamily::QuantusQpow], parent_only, HeaderFormat::QuantusSubstrate, DifficultyRule::QuantusStorageProof { min_difficulty: 1 }, quantus_checkpoint(), 25, xec_treasury()),
        ],
        required_from,
        dev_qpow_unanchored: true,
    }
}

fn work_params(parent_split_height: u64) -> WorkParams {
    WorkParams {
        genesis_time: G,
        families: [ProofFamily::Sha256dAuxPow, ProofFamily::QuantusQpow, ProofFamily::ScryptAuxPow]
            .into_iter()
            .map(|family| FamilyParams { family, initial_target: U320::pow2(251), easiest_target: U320::pow2(255) })
            .collect(),
        aux_chain_id: Z0_ID,
        block_spacing: z0_mining::work::SPACING,
        half_life: z0_mining::work::HALF_LIFE,
        future_limit: z0_mining::work::FUTURE_LIMIT,
        family_min_spacing: 0,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height,
        tie_rank_height: parent_split_height,
        treasury: TreasuryParams::dev(),
    }
}

fn chain_with(params: AnchorParams) -> Chain {
    chain_split(params, 0)
}

fn chain_split(params: AnchorParams, parent_split_height: u64) -> Chain {
    let lp = ChainParams { chain_id: [0x35; 32], protocol_version: 1, validation_tag: [0x46; 32], anchor_window: 100, payment_window: 100 };
    let mut c = Chain::new(lp, work_params(parent_split_height), Box::new(NoProofs), Box::new(ZeroRewards)).unwrap();
    c.set_anchoring(params).unwrap();
    c
}

/// A coinbase: BIP34 `height`, optional merged-mining commitment, then `outputs`.
fn coinbase(height: u64, mm: Option<([u8; 32], u32, u32)>, outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut script = Vec::new();
    push_script_num(&mut script, height as i64);
    if let Some((root, size, nonce)) = mm {
        script.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]);
        let mut r = root;
        r.reverse();
        script.extend_from_slice(&r);
        script.extend_from_slice(&size.to_le_bytes());
        script.extend_from_slice(&nonce.to_le_bytes());
    }
    script.extend_from_slice(b"z0-anchor-test");
    let mut tx = vec![1, 0, 0, 0, 1];
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(script.len() as u8);
    tx.extend_from_slice(&script);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(outputs.len() as u8);
    for (v, s) in outputs {
        tx.extend_from_slice(&v.to_le_bytes());
        tx.push(s.len() as u8);
        tx.extend_from_slice(s);
    }
    tx.extend_from_slice(&[0; 4]);
    tx
}

/// A merged-mining tree of depth `depth` with z0 at its slot and, optionally, Dogecoin's hash at
/// its slot. Returns (root, z0 branch, z0 index, doge branch and index).
struct Tree {
    root: [u8; 32],
    z0_branch: Vec<[u8; 32]>,
    z0_index: u32,
    doge: Option<(Vec<[u8; 32]>, u32)>,
    size: u32,
    nonce: u32,
}

fn tree(z0: [u8; 32], doge: Option<[u8; 32]>, depth: u32) -> Tree {
    let mut nonce = 0u32;
    loop {
        let zi = expected_chain_index(nonce, Z0_ID, depth);
        let di = expected_chain_index(nonce, DOGE_AUX_CHAIN_ID, depth);
        if doge.is_none() || zi != di {
            let n = 1usize << depth;
            let mut leaves: Vec<[u8; 32]> = (0..n).map(|i| sha256d(&[0xEE, i as u8])).collect();
            leaves[zi as usize] = z0;
            if let Some(d) = doge {
                leaves[di as usize] = d;
            }
            let branch = |index: usize| {
                let mut out = Vec::new();
                let mut layer = leaves.clone();
                let mut i = index;
                while layer.len() > 1 {
                    out.push(layer[i ^ 1]);
                    layer = layer
                        .chunks(2)
                        .map(|p| sha256d(&[p[0], p[1]].concat()))
                        .collect();
                    i >>= 1;
                }
                out
            };
            let z0_branch = branch(zi as usize);
            let root = merkle_root(z0, &z0_branch, zi);
            let doge = doge.map(|_| (branch(di as usize), di));
            return Tree { root, z0_branch, z0_index: zi, doge, size: 1 << depth, nonce };
        }
        nonce += 1;
    }
}

/// Grind an AuxPoW parent header (fields fixed) until its work hash meets the z0 target.
fn auxpow(coinbase_tx: Vec<u8>, t: &Tree, version: u32, prev: [u8; 32], time: u64, bits: u32, pow: PowHash, z0_target: &U320) -> AuxPow {
    let mut h = header80(version, prev, sha256d(&coinbase_tx), time, bits, None);
    for n in 0u32.. {
        h[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&pow.hash(&h)) <= *z0_target {
            break;
        }
    }
    AuxPow { coinbase_tx, coinbase_branch: vec![], chain_branch: t.z0_branch.clone(), chain_index: t.z0_index, parent_header: h }
}

struct Built {
    seal: Seal,
    anchors: Vec<AnchorProof>,
}

/// Template, seal and submit one z0 block of `family` on `parent`.
fn submit(c: &mut Chain, parent: [u8; 64], family: usize, time: u64, relay: Vec<RelayBatch>, declared: Vec<(u8, u8)>, make: impl FnOnce([u8; 32], &U320) -> Built) -> Result<([u8; 64], Submitted), ChainError> {
    submit_stake(c, parent, family, time, relay, declared, vec![], make)
}

/// As `submit`, with a stake section (registry updates).
#[allow(clippy::too_many_arguments)]
fn submit_stake(
    c: &mut Chain,
    parent: [u8; 64],
    family: usize,
    time: u64,
    relay: Vec<RelayBatch>,
    declared: Vec<(u8, u8)>,
    stake: Vec<z0_ledger::StakeTx>,
    make: impl FnOnce([u8; 32], &U320) -> Built,
) -> Result<([u8; 64], Submitted), ChainError> {
    let mut reward = [0x5A; 64];
    reward[..8].copy_from_slice(&time.to_be_bytes());
    reward[8] = family as u8;
    let mut body = BlockBody { header_commitment: [0; 64], reward_outputs: vec![reward], payments: vec![], reward_openings: vec![], aggregate: None };
    let header = c.template_anchored(&parent, family, &body, &stake, &relay, &declared, time)?;
    body.header_commitment = header.commitment();
    let b = make(header.aux_hash(), &header.target_value());
    let section = AnchorSection { relay, anchors: b.anchors };
    let bs = BlockSeal { seal: b.seal, anchors: (!section.is_empty()).then_some(section) };
    assert_eq!(BlockSeal::from_bytes(&bs.to_bytes()).as_ref(), Some(&bs), "block seal round-trips");
    c.submit_block(&header, &bs, body, stake, time)
}

fn test_script() -> Vec<u8> {
    TreasuryParams::dev().sha256d_script
}

/// A registry whose anchor treasury scripts equal the network-wide dev parent script, so one
/// output satisfies both the existing SOAP rule and R5.
fn same_script_registry(required_from: u64) -> AnchorParams {
    let mut p = registry(required_from);
    for c in &mut p.chains {
        c.treasury.script = test_script();
    }
    p
}

/// Relay headers of XEC on top of `prev`: `n` worked headers 60 s apart from `t0`.
fn xec_headers(prev: [u8; 32], n: usize, t0: u64) -> Vec<[u8; 80]> {
    let mut out = Vec::new();
    let mut p = prev;
    for k in 0..n {
        let h = header80(0x2000_0000, p, [k as u8 + 1; 32], t0 + 60 * k as u64, REG, Some(PowHash::Sha256d));
        p = sha256d(&h);
        out.push(h);
    }
    out
}

fn doge_headers(prev: [u8; 32], n: usize, t0: u64) -> Vec<[u8; 80]> {
    let mut out = Vec::new();
    let mut p = prev;
    for k in 0..n {
        let h = header80(0x0062_0004, p, [k as u8 + 0x40; 32], t0 + 60 * k as u64, REG, Some(PowHash::Scrypt));
        p = sha256d(&h);
        out.push(h);
    }
    out
}

fn batch(chain: u8, hs: &[[u8; 80]]) -> RelayBatch {
    RelayBatch { chain, headers: hs.iter().map(|h| h.to_vec()).collect() }
}

/// An XEC-parent SHA256d seal anchored on `anchor` (at chain height `anchor_height`).
fn xec_parent_seal(aux: [u8; 32], z0_target: &U320, anchor: [u8; 32], anchor_height: u64, time: u64, bits: u32, coin: Vec<(u64, Vec<u8>)>, bip34: u64) -> Built {
    let _ = anchor_height;
    let t = tree(aux, None, 0);
    let cb = coinbase(bip34, Some((t.root, t.size, t.nonce)), &coin);
    Built { seal: Seal::AuxPow(auxpow(cb, &t, 0x2000_0000, anchor, time, bits, PowHash::Sha256d, z0_target)), anchors: vec![AnchorProof::Parent { chain: XEC }] }
}

// ---------- compact targets and per-chain unit vectors ----------

#[test]
fn compact_bits_match_bitcoin() {
    assert_eq!(compact_to_target(0x1d00_ffff).unwrap(), U320::from_u64(0xffff).checked_shl(208).unwrap());
    assert_eq!(compact_to_target(0x207f_ffff).unwrap(), U320::from_u64(0x7fffff).checked_shl(232).unwrap());
    assert_eq!(compact_to_target(0x0480_0000), None, "negative");
    assert_eq!(compact_to_target(0x0100_0000), None, "zero");
    assert_eq!(compact_to_target(0x2301_0000), None, "overflow");
    for bits in [0x1d00_ffffu32, 0x1e0f_fff0, 0x207f_ffff, 0x1b04_04cb, 0x1a05_db8b] {
        assert_eq!(z0_mining::relay::target_to_compact(target(bits)), bits);
    }
    // GetCompact normalises the sign bit: 0x80 -> 0x02008000, 0x8000 -> 0x03008000.
    assert_eq!(z0_mining::relay::target_to_compact(U320::from_u64(0x80)), 0x0200_8000);
    assert_eq!(z0_mining::relay::target_to_compact(U320::from_u64(0x8000)), 0x0300_8000);
}

/// Dogecoin mainnet genesis (chainparams.cpp): hash 1a91e3da...5691, scrypt work under bits
/// 0x1e0ffff0.
#[test]
fn dogecoin_genesis_vector() {
    let mut merkle: [u8; 32] = hex::decode("5b2a3f53f605d62c53e62932dac6925e3d74afa5a4b459745c36d42d0ed26a69").unwrap().try_into().unwrap();
    merkle.reverse();
    let mut h = header80(1, [0; 32], merkle, 1_386_325_540, 0x1e0f_fff0, None);
    h[76..80].copy_from_slice(&99_943u32.to_le_bytes());
    let mut id = sha256d(&h);
    id.reverse();
    assert_eq!(hex::encode(id), "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691");
    assert!(U320::from_le_bytes(&PowHash::Scrypt.hash(&h)) <= target(0x1e0f_fff0));
    let parsed = z0_mining::relay::parse_header(HeaderFormat::DogeAuxPow, &h).unwrap();
    assert_eq!(parsed.auxpow, None);
    z0_mining::relay::check_header_pow(HeaderFormat::DogeAuxPow, &parsed, &target(0x1e0f_fff0)).expect("legacy v1 header, no chain id needed");
}

fn rule_chain(rule: DifficultyRule, history: Vec<AncestorInfo>, cp_time: u64, cp_bits: u32, cp_height: u64) -> AnchorChain {
    let mut c = registry(0).chains.remove(0);
    c.difficulty = rule;
    c.checkpoint.history = history;
    c.checkpoint.time = cp_time;
    c.checkpoint.bits = cp_bits;
    c.checkpoint.height = cp_height;
    c
}

fn required_on_checkpoint(c: &AnchorChain) -> u32 {
    let params = AnchorParams { chains: vec![c.clone()], required_from: 0, dev_qpow_unanchored: false };
    let store = z0_mining::relay::RelayStore::new(&params);
    store.required_bits(c, &c.checkpoint.hash, 0, None).unwrap()
}

#[test]
fn litecoin_retarget_rule() {
    // Mainnet shape: 2016-block period, 3.5 days, powLimit 0x1e0fffff. Checkpoint at the last
    // block of a period (height 2015 mod 2016), period start time from history.
    let rule = |litecoin| DifficultyRule::Retarget { interval: 2016, timespan: 302_400, pow_limit: 0x1e0f_ffff, litecoin };
    let bits = 0x1b04_04cb;
    let h = 2016 * 1000 - 1;
    for (elapsed, expect_ratio) in [(302_400i64, (1u64, 1u64)), (302_400 / 2, (1, 2)), (302_400 * 10, (4, 1)), (1, (1, 4))] {
        // Litecoin looks back a full 2016 blocks (one more than Bitcoin) except in period 1.
        let start = h - 2016;
        let c = rule_chain(rule(true), vec![AncestorInfo { height: start, time: 1_000_000, bits, version: 1 }], (1_000_000 + elapsed) as u64, bits, h);
        let t = target(bits).checked_mul_u64(expect_ratio.0).unwrap().div_floor(U320::from_u64(expect_ratio.1));
        assert_eq!(required_on_checkpoint(&c), z0_mining::relay::target_to_compact(t), "elapsed {elapsed}");
        // Bitcoin's look-back is one block shorter: the start is missing from history.
        let c = rule_chain(rule(false), vec![AncestorInfo { height: start, time: 1_000_000, bits, version: 1 }], (1_000_000 + elapsed) as u64, bits, h);
        let params = AnchorParams { chains: vec![c.clone()], required_from: 0, dev_qpow_unanchored: false };
        let store = z0_mining::relay::RelayStore::new(&params);
        assert_eq!(store.required_bits(&c, &c.checkpoint.hash, 0, None), Err(RelayError::MissingAncestor(start + 1)));
    }
    // Inside a period the bits carry over.
    let c = rule_chain(rule(true), vec![], 0, bits, 2016 * 1000 + 5);
    assert_eq!(required_on_checkpoint(&c), bits);
    // Clamped at the pow limit.
    let c = rule_chain(rule(true), vec![AncestorInfo { height: h - 2016, time: 0, bits: 0x1e0f_ffff, version: 1 }], 10_000_000, 0x1e0f_ffff, h);
    assert_eq!(required_on_checkpoint(&c), 0x1e0f_ffff);
}

#[test]
fn dogecoin_digishield_rule() {
    let rule = DifficultyRule::DigiShield { timespan: 60, pow_limit: 0x1e0f_ffff, min_difficulty: None };
    let bits = 0x1a05_db8b;
    let at = |prev_gap: u64| {
        let c = rule_chain(rule.clone(), vec![AncestorInfo { height: 99, time: 1_000_000, bits, version: 1 }], 1_000_000 + prev_gap, bits, 100);
        required_on_checkpoint(&c)
    };
    assert_eq!(at(60), bits, "on schedule");
    // 120 s: modulated 60 + 60/8 = 67 -> target * 67 / 60.
    let t = target(bits).checked_mul_u64(67).unwrap().div_floor(U320::from_u64(60));
    assert_eq!(at(120), z0_mining::relay::target_to_compact(t));
    // Very slow: clamped at 60 + 30 = 90. A 0 s gap: 60 + (0 - 60) / 8 = 53 (C++ truncation
    // toward zero, not floor: 52), inside the 45 clamp.
    let t = target(bits).checked_mul_u64(90).unwrap().div_floor(U320::from_u64(60));
    assert_eq!(at(100_000), z0_mining::relay::target_to_compact(t));
    let t = target(bits).checked_mul_u64(53).unwrap().div_floor(U320::from_u64(60));
    assert_eq!(at(0), z0_mining::relay::target_to_compact(t));
}

/// Dogecoin testnet (dogecoin src/dogecoin.cpp `AllowDigishieldMinDifficultyForBlock`, read
/// 2026-11-30): from height 157,500, a block more than 120 s after its parent may use the pow
/// limit; otherwise DigiShield applies.
#[test]
fn dogecoin_testnet_min_difficulty_rule() {
    let rule = |from| DifficultyRule::DigiShield {
        timespan: 60,
        pow_limit: 0x1e0f_ffff,
        min_difficulty: Some(MinDifficulty { from_height: from, after_seconds: 120 }),
    };
    let bits = 0x1a05_db8b;
    let req = |from: u64, gap: u64| {
        let c = rule_chain(rule(from), vec![AncestorInfo { height: 199_999, time: 1_000_000, bits, version: 1 }], 1_000_060, bits, 200_000);
        let params = AnchorParams { chains: vec![c.clone()], required_from: 0, dev_qpow_unanchored: false };
        let store = z0_mining::relay::RelayStore::new(&params);
        (store.required_bits(&c, &c.checkpoint.hash, 1, Some(1_000_060 + gap)).unwrap(), store.required_bits(&c, &c.checkpoint.hash, 1, None).unwrap())
    };
    assert_eq!(req(157_500, 121), (0x1e0f_ffff, bits), "late block: pow limit allowed; no time: DigiShield");
    assert_eq!(req(157_500, 120), (bits, bits), "exactly 2 x spacing is not enough");
    assert_eq!(req(300_000, 500), (bits, bits), "below the activation height");
}

#[test]
fn ecash_asert_rule_uses_the_reference_asert() {
    let rule = DifficultyRule::Asert { anchor_height: 661_647, anchor_bits: 0x1804_dafe, anchor_parent_time: 1_605_447_844, spacing: 600, half_life: 172_800, pow_limit: 0x1d00_ffff };
    // Exactly on schedule 1000 blocks later: unchanged target (up to compact rounding).
    let c = rule_chain(rule.clone(), vec![], 1_605_447_844 + 600 * 1001, 0x1804_dafe, 661_647 + 1000);
    assert_eq!(required_on_checkpoint(&c), 0x1804_dafe);
    // One half-life behind schedule: the target doubles.
    let c = rule_chain(rule, vec![], 1_605_447_844 + 600 * 1001 + 172_800, 0x1804_dafe, 661_647 + 1000);
    assert_eq!(target(required_on_checkpoint(&c)), target(0x1804_dafe).checked_shl(1).unwrap());
}

#[test]
fn digibyte_algo_field() {
    // Cross-checked with digibyte src/primitives/block.h (BLOCK_VERSION_*).
    use z0_mining::relay::DgbAlgo;
    for (v, a) in [(0x2000_0202u32, DgbAlgo::Sha256d), (0x2000_0002, DgbAlgo::Scrypt), (0x2000_0402, DgbAlgo::Groestl), (0x2000_0602, DgbAlgo::Skein), (0x2000_0802, DgbAlgo::Qubit), (0x2000_0e02, DgbAlgo::Odocrypt)] {
        assert_eq!(DgbAlgo::from_version(v), Some(a));
        assert_eq!(a.version_bits(), v & 0xf00);
    }
    assert_eq!(DgbAlgo::from_version(0x2000_0a02), None);
    // Groestl is inactive since Odo and refused.
    let g = header80(0x2000_0402, [3; 32], [4; 32], G, REG, None);
    let p = z0_mining::relay::parse_header(HeaderFormat::DgbMultiAlgo { odo_interval: 864_000 }, &g).unwrap();
    assert!(matches!(z0_mining::relay::check_header_pow(HeaderFormat::DgbMultiAlgo { odo_interval: 864_000 }, &p, &target(REG)), Err(RelayError::NotImplemented(_))));
}

#[test]
fn dogecoin_auxpow_header_relays_and_round_trips() {
    // A merge-mined DOGE header: version with the AuxPoW flag, judged by its parent's scrypt.
    let doge_cp = sha256d(&doge_genesis());
    let raw = header80(0x0062_0104, doge_cp, [7; 32], G - 600, REG, None);
    let doge_hash = sha256d(&raw);
    let t = tree(doge_hash, None, 0);
    // A tree with only DOGE: build its slot via a fake "z0" leaf equal to DOGE's hash at index 0.
    let cb = coinbase(1, Some((t.root, t.size, t.nonce)), &[(1, vec![0x51])]);
    let mut parent = header80(0x2000_0000, [5; 32], sha256d(&cb), G - 600, 0x1e0f_ffff, None);
    for n in 0u32.. {
        parent[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&PowHash::Scrypt.hash(&parent)) <= target(REG) {
            break;
        }
    }
    let aux = AuxPow { coinbase_tx: cb, coinbase_branch: vec![], chain_branch: vec![], chain_index: 0, parent_header: parent };
    let native = encode_namecoin_auxpow(&aux, [0; 32]);
    let (back, used) = parse_namecoin_auxpow(&native).unwrap();
    assert_eq!((back, used), (aux, native.len()));
    let relayed = [raw.to_vec(), native].concat();
    let mut c = chain_with(registry(u64::MAX));
    let g = c.ledger().genesis_id();
    let r = submit(&mut c, g, SCRYPT, G + 60, vec![RelayBatch { chain: DOGE, headers: vec![relayed.clone()] }], vec![], |aux, tgt| Built {
        seal: Seal::ScryptAuxPow(z0_mining::miner::mine_with_pow(aux, Z0_ID, tgt, None, 0, PowHash::Scrypt, |r, s, n| z0_mining::miner::coinbase_with_commitment(r, s, n, b"x"))),
        anchors: vec![],
    });
    let (id, _) = r.unwrap();
    assert_eq!(c.relay_tip(&id, DOGE).unwrap().0, doge_hash);
    // The AuxPoW flag without data, or data without the flag, is refused.
    let r = submit(&mut c, id, SCRYPT, G + 120, vec![RelayBatch { chain: DOGE, headers: vec![header80(0x0062_0104, doge_hash, [8; 32], G, REG, None).to_vec()] }], vec![], |aux, tgt| Built {
        seal: Seal::ScryptAuxPow(z0_mining::miner::mine_with_pow(aux, Z0_ID, tgt, None, 0, PowHash::Scrypt, |r, s, n| z0_mining::miner::coinbase_with_commitment(r, s, n, b"x"))),
        anchors: vec![],
    });
    assert_eq!(r, Err(ChainError::Anchor(AnchorError::Relay(RelayError::AuxPowFlag))));
}

// ---------- relay (R2) ----------

#[test]
fn relay_rules() {
    let mut c = chain_with(same_script_registry(u64::MAX));
    let g = c.ledger().genesis_id();
    let cp = sha256d(&xec_genesis());
    let hs = xec_headers(cp, 3, G - 1200);
    let mine_plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    let (b1, _) = submit(&mut c, g, SHA, G + 60, vec![batch(XEC, &hs)], vec![], mine_plain).unwrap();
    assert_eq!(c.relay_tip(&b1, XEC).unwrap(), (sha256d(&hs[2]), c.relay_node(XEC, &sha256d(&hs[2])).unwrap()));
    assert_eq!(c.relay_node(XEC, &sha256d(&hs[2])).unwrap().height, XEC_CP + 3);
    let err = |r: Result<_, ChainError>| match r {
        Err(ChainError::Anchor(AnchorError::Relay(e))) => e,
        other => panic!("{other:?}"),
    };
    // Duplicate, unknown parent, wrong bits, missing work, time rules, caps, inactive chains.
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(XEC, &hs[2..])], vec![], mine_plain)), RelayError::Duplicate);
    let orphan = xec_headers([0xAB; 32], 1, G);
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(XEC, &orphan)], vec![], mine_plain)), RelayError::UnknownPrev);
    let tip = sha256d(&hs[2]);
    let wrong_bits = header80(0x2000_0000, tip, [1; 32], G, 0x1f00_ffff, Some(PowHash::Sha256d));
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(XEC, &[wrong_bits])], vec![], mine_plain)), RelayError::WrongBits { got: 0x1f00_ffff, want: REG });
    let fake = unworked80(0x2000_0000, tip, G, REG, PowHash::Sha256d);
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(XEC, &[fake])], vec![], mine_plain)), RelayError::InsufficientWork);
    let old = header80(0x2000_0000, tip, [1; 32], G - 1200, REG, Some(PowHash::Sha256d));
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(XEC, &[old])], vec![], mine_plain)), RelayError::TimeNotAfterMedian);
    let future = header80(0x2000_0000, tip, [1; 32], G + 120 + 7201, REG, Some(PowHash::Sha256d));
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(XEC, &[future])], vec![], mine_plain)), RelayError::TimeTooNew);
    let many = xec_headers(tip, 9, G - 300);
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(XEC, &many)], vec![], mine_plain)), RelayError::TooManyHeaders(XEC));
    // An XEC header is not on the DigiByte relay.
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(DGB, &many[..1])], vec![], mine_plain)), RelayError::UnknownPrev);
    assert_eq!(err(submit(&mut c, b1, SHA, G + 120, vec![batch(99, &many[..1])], vec![], mine_plain)), RelayError::UnknownChain(99));
}

#[test]
fn a_template_leaves_out_parent_headers_too_new_for_its_time() {
    let mut c = chain_with(same_script_registry(u64::MAX));
    let g = c.ledger().genesis_id();
    let cp = sha256d(&xec_genesis());
    let t = G + 60;
    // A parent block stamped at the edge of what its own chain allows, seen by a z0 miner whose
    // clock is a second behind: it is 7201 s ahead of the z0 header time.
    let a = header80(0x2000_0000, cp, [1; 32], G - 600, REG, Some(PowHash::Sha256d));
    let b = header80(0x2000_0000, sha256d(&a), [2; 32], t + 7201, REG, Some(PowHash::Sha256d));
    let d = header80(0x2000_0000, sha256d(&b), [3; 32], t + 7202, REG, Some(PowHash::Sha256d));
    let pool: Vec<Vec<u8>> = [a, b, d].iter().map(|h| h.to_vec()).collect();
    for raw in &pool {
        c.prevalidate_relay(XEC, raw).unwrap();
    }
    let mine_plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    // The whole pool in one block is what the rule refuses, so a template must not plan it.
    let all = RelayBatch { chain: XEC, headers: pool.clone() };
    assert!(matches!(submit(&mut c, g, SHA, t, vec![all], vec![], mine_plain), Err(ChainError::Anchor(AnchorError::Relay(RelayError::TimeTooNew)))));
    assert_eq!(c.plan_relay(&g, XEC, &pool, t), pool[..1].to_vec());
    assert_eq!(c.plan_relay(&g, XEC, &pool, t + 1), pool[..2].to_vec());
    assert_eq!(c.plan_relay(&g, XEC, &pool, t + 2), pool);
    // What is planned is accepted, and the rest follows as soon as the z0 time allows.
    let first = RelayBatch { chain: XEC, headers: c.plan_relay(&g, XEC, &pool, t) };
    let (b1, _) = submit(&mut c, g, SHA, t, vec![first], vec![], mine_plain).unwrap();
    let rest = RelayBatch { chain: XEC, headers: c.plan_relay(&b1, XEC, &pool, t + 2) };
    assert_eq!(rest.headers, pool[1..].to_vec());
    let (b2, _) = submit(&mut c, b1, SHA, t + 2, vec![rest], vec![], mine_plain).unwrap();
    assert_eq!(c.relay_tip(&b2, XEC).unwrap().0, sha256d(&d));
}

#[test]
fn relay_views_below_the_final_block_are_released() {
    let mut c = chain_with(same_script_registry(u64::MAX));
    let mine_plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    let mut tip = c.ledger().genesis_id();
    let mut prev = sha256d(&xec_genesis());
    let mut retained = Vec::new();
    // 400 z0 blocks, each relaying two parent headers; the block 20 below the tip is final.
    for k in 0..400u64 {
        let hs = xec_headers(prev, 2, G - 3000 + 90 * k);
        prev = sha256d(&hs[1]);
        tip = submit(&mut c, tip, SHA, G + 100 * (k + 1), vec![batch(XEC, &hs)], vec![], mine_plain).unwrap().0;
        if k >= 20 {
            c.finalize(k - 19).unwrap();
        }
        if k % 100 == 99 {
            retained.push(c.relay_entries_retained());
        }
    }
    // Every header is in the view of the tip. The views of blocks below the final one are gone,
    // so what is held grows with the headers relayed, not with their square.
    let relayed = 800;
    assert!(c.relay_view(&tip).unwrap().contains(&same_script_registry(0).chains[0], &prev));
    assert!(retained[3] >= relayed && retained[3] <= 2 * relayed + 128, "{retained:?}");
    // A block on a parent below the final height is refused before its relay section is read.
    let old = c.ledger().block_at(100).unwrap();
    let hs = xec_headers(prev, 1, G + 40_000);
    assert!(matches!(
        submit(&mut c, old, SHA, G + 100 * 102, vec![batch(XEC, &hs)], vec![], mine_plain),
        Err(ChainError::Ledger(z0_ledger::LedgerError::AtOrBelowFinalized))
    ));
}

#[test]
fn finality_releases_the_views_of_every_branch_below_it() {
    let mut c = chain_with(same_script_registry(u64::MAX));
    let mine_plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    let genesis = c.ledger().genesis_id();
    let mut main = vec![genesis];
    let mut prev = sha256d(&xec_genesis());
    for k in 0..8u64 {
        let hs = xec_headers(prev, 2, G - 3000 + 90 * k);
        prev = sha256d(&hs[1]);
        main.push(submit(&mut c, main[k as usize], SHA, G + 100 * (k + 1), vec![batch(XEC, &hs)], vec![], mine_plain).unwrap().0);
    }
    // Side blocks at heights 3 and 6, one with a relay section of its own.
    let side3 = submit(&mut c, main[2], SHA, G + 300, vec![], vec![], mine_plain).unwrap().0;
    let other = xec_headers(sha256d(&xec_genesis()), 1, G - 2000);
    let side6 = submit(&mut c, main[5], SHA, G + 600, vec![batch(XEC, &other)], vec![], mine_plain).unwrap().0;
    assert!(side3 != main[3] && side6 != main[6]);
    c.finalize(4).unwrap();
    assert!(c.relay_view(&genesis).is_none());
    assert!(c.relay_view(&side3).is_none());
    assert!((1..4).all(|h| c.relay_view(&main[h]).is_none()));
    assert!((4..9).all(|h| c.relay_view(&main[h]).is_some()));
    assert!(c.relay_view(&side6).is_some());
    c.finalize(7).unwrap();
    assert!(c.relay_view(&side6).is_none());
    assert!(c.relay_view(&main[6]).is_none() && c.relay_view(&main[7]).is_some());
    // Asking again changes nothing.
    c.finalize(7).unwrap();
    assert!(c.relay_view(&main[7]).is_some() && c.relay_view(&main[8]).is_some());
}

#[test]
fn a_pooled_header_below_the_window_is_no_longer_pending() {
    use z0_mining::relay::RELAY_WINDOW;
    let mut p = same_script_registry(u64::MAX);
    p.chains[0].max_headers_per_block = 64;
    let mut c = chain_with(p);
    let mine_plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    let blocks = RELAY_WINDOW / 64 + 2;
    let main = xec_run(sha256d(&xec_genesis()), 64 * blocks, G - 3000);
    let mut tip = c.ledger().genesis_id();
    for k in 0..blocks {
        tip = submit(&mut c, tip, SHA, G + 100 * (k + 1), vec![batch(XEC, &main[(64 * k) as usize..(64 * k + 64) as usize])], vec![], mine_plain).unwrap().0;
    }
    let top = XEC_CP + 64 * blocks;
    let at = |height: u64| sha256d(&main[(height - XEC_CP - 1) as usize]);
    let on = |height: u64, salt: u8| header80(0x2000_0000, at(height), [salt; 32], G - 3000 + (height - XEC_CP), REG, Some(PowHash::Sha256d)).to_vec();
    let edge = top - RELAY_WINDOW;
    let (deep, inside, next) = (on(edge - 1, 7), on(edge, 7), on(top, 1));
    for h in [&deep, &inside, &next] {
        c.prevalidate_relay(XEC, h).unwrap();
    }
    assert!(!c.relay_pending(&tip, XEC, &deep));
    assert!(c.relay_pending(&tip, XEC, &inside));
    assert!(c.relay_pending(&tip, XEC, &next));
    assert!(!c.relay_pending(&tip, XEC, &main.last().unwrap()[..]));
    // Not admitted, or not a header of this chain.
    assert!(!c.relay_pending(&tip, XEC, &on(top, 2)));
    assert!(!c.relay_pending(&tip, XEC, &next[..79]));
    // Once `next` is relayed the window has moved past `inside`.
    tip = submit(&mut c, tip, SHA, G + 100 * (blocks + 1), vec![RelayBatch { chain: XEC, headers: vec![next.clone()] }], vec![], mine_plain).unwrap().0;
    assert!(!c.relay_pending(&tip, XEC, &next));
    assert!(!c.relay_pending(&tip, XEC, &inside));
}

/// `n` XEC headers on `prev`, one second apart from `t0`.
fn xec_run(prev: [u8; 32], n: u64, t0: u64) -> Vec<[u8; 80]> {
    let mut out = Vec::new();
    let mut p = prev;
    for k in 0..n {
        let h = header80(0x2000_0000, p, [1; 32], t0 + k, REG, Some(PowHash::Sha256d));
        p = sha256d(&h);
        out.push(h);
    }
    out
}

#[test]
fn finality_prunes_the_relay_store() {
    use z0_mining::relay::RELAY_STORE_DEPTH;
    let mut p = same_script_registry(u64::MAX);
    p.chains[0].max_headers_per_block = 64;
    let mut c = chain_with(p);
    let mine_plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    let mut tip = c.ledger().genesis_id();
    let mut prev = sha256d(&xec_genesis());
    let blocks = (RELAY_STORE_DEPTH + 3_000) / 64 + 1;
    let mut first = None;
    let mut most = 0;
    // 64 parent headers a block; the block 20 below the tip is final.
    for k in 0..blocks {
        let hs = xec_run(prev, 64, G - 3000 + 64 * k);
        first.get_or_insert(sha256d(&hs[0]));
        prev = sha256d(&hs[63]);
        tip = submit(&mut c, tip, SHA, G + 100 * (k + 1), vec![batch(XEC, &hs)], vec![], mine_plain).unwrap().0;
        if k >= 20 {
            c.finalize(k - 19).unwrap();
        }
        most = most.max(c.relay_headers_stored() as u64);
    }
    // The depth no rule reads below, one pruning step, what 21 blocks relay above the final
    // one, and the four checkpoints.
    assert!(most >= RELAY_STORE_DEPTH && most <= RELAY_STORE_DEPTH + 1_024 + 21 * 64 + 5, "{most}");
    assert!(c.relay_node(XEC, &first.unwrap()).is_none());
    assert_eq!(c.relay_tip(&tip, XEC).unwrap().1.height, XEC_CP + 64 * blocks);
    let hs = xec_run(prev, 64, G - 3000 + 64 * blocks);
    assert!(submit(&mut c, tip, SHA, G + 100 * (blocks + 1), vec![batch(XEC, &hs)], vec![], mine_plain).is_ok());
}

#[test]
fn a_template_keeps_inside_the_window() {
    use z0_mining::relay::RELAY_WINDOW;
    let mut p = same_script_registry(u64::MAX);
    p.chains[0].max_headers_per_block = 64;
    let mut c = chain_with(p);
    let mine_plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    let cp = sha256d(&xec_genesis());
    let blocks = RELAY_WINDOW / 64 + 2;
    let main = xec_run(cp, 64 * blocks, G - 3000);
    let mut tip = c.ledger().genesis_id();
    for k in 0..blocks {
        tip = submit(&mut c, tip, SHA, G + 100 * (k + 1), vec![batch(XEC, &main[(64 * k) as usize..(64 * k + 64) as usize])], vec![], mine_plain).unwrap().0;
    }
    let top = XEC_CP + 64 * blocks;
    let at = |height: u64| sha256d(&main[(height - XEC_CP - 1) as usize]);
    let on = |height: u64, salt: u8| header80(0x2000_0000, at(height), [salt; 32], G - 3000 + (height - XEC_CP), REG, Some(PowHash::Sha256d)).to_vec();
    let edge = top - RELAY_WINDOW;
    let (deep, inside, next) = (on(edge - 1, 7), on(edge, 7), on(top, 1));
    let on_checkpoint = header80(0x2000_0000, cp, [7; 32], G - 2999, REG, Some(PowHash::Sha256d)).to_vec();
    let t = G + 100 * (blocks + 1);
    // Only what the window admits goes into a template, in an order a block may carry: after
    // `next` the window has moved and `inside` is below it.
    let pool = vec![deep.clone(), on_checkpoint.clone(), inside.clone(), next.clone()];
    assert_eq!(c.plan_relay(&tip, XEC, &pool, t), vec![inside.clone(), next.clone()]);
    assert_eq!(c.plan_relay(&tip, XEC, &[next.clone(), inside.clone()], t), vec![next.clone()]);
    let err = |r: Result<_, ChainError>| match r {
        Err(ChainError::Anchor(AnchorError::Relay(e))) => e,
        other => panic!("{other:?}"),
    };
    let one = |h: &Vec<u8>| vec![RelayBatch { chain: XEC, headers: vec![h.clone()] }];
    assert!(matches!(err(submit(&mut c, tip, SHA, t, one(&deep), vec![], mine_plain)), RelayError::TooDeep | RelayError::UnknownPrev));
    assert_eq!(err(submit(&mut c, tip, SHA, t, one(&on_checkpoint), vec![], mine_plain)), RelayError::TooDeep);
    let wrong_order = vec![RelayBatch { chain: XEC, headers: vec![next.clone(), inside.clone()] }];
    assert_eq!(err(submit(&mut c, tip, SHA, t, wrong_order, vec![], mine_plain)), RelayError::TooDeep);
    let planned = vec![RelayBatch { chain: XEC, headers: c.plan_relay(&tip, XEC, &pool, t) }];
    assert!(submit(&mut c, tip, SHA, t, planned, vec![], mine_plain).is_ok());
}

#[test]
fn relay_views_are_per_z0_branch_and_forks_follow_most_work() {
    let mut c = chain_with(same_script_registry(u64::MAX));
    let g = c.ledger().genesis_id();
    let cp = sha256d(&xec_genesis());
    let plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    let a = xec_headers(cp, 2, G - 1200);
    let (z1, _) = submit(&mut c, g, SHA, G + 60, vec![batch(XEC, &a)], vec![], plain).unwrap();
    // A z0 side block on genesis relays a different XEC branch; the main branch never sees it.
    let b = xec_headers(cp, 3, G - 1100);
    let (s1, how) = submit(&mut c, g, SHA, G + 61, vec![batch(XEC, &b)], vec![], plain).unwrap();
    assert_eq!(how, Submitted::SideBranch);
    assert_eq!(c.relay_tip(&z1, XEC).unwrap().0, sha256d(&a[1]));
    assert_eq!(c.relay_tip(&s1, XEC).unwrap().0, sha256d(&b[2]));
    assert!(!c.relay_view(&z1).unwrap().contains(&same_script_registry(0).chains[0], &sha256d(&b[0])));
    // On the main branch, the longer XEC fork becomes best once relayed; an equal-work fork
    // does not replace the tip relayed first.
    let (z2, _) = submit(&mut c, z1, SHA, G + 120, vec![batch(XEC, &b[..2])], vec![], plain).unwrap();
    assert_eq!(c.relay_tip(&z2, XEC).unwrap().0, sha256d(&a[1]), "tie keeps the first-relayed tip");
    let (z3, _) = submit(&mut c, z2, SHA, G + 180, vec![batch(XEC, &b[2..])], vec![], plain).unwrap();
    assert_eq!(c.relay_tip(&z3, XEC).unwrap().0, sha256d(&b[2]));
}

// ---------- the seal rule (R1, R3-R5) ----------

fn anchored_chain() -> (Chain, [u8; 64], Vec<[u8; 80]>) {
    let mut c = chain_with(same_script_registry(0));
    let g = c.ledger().genesis_id();
    let hs = xec_headers(sha256d(&xec_genesis()), 4, G - 300);
    // Block 1 relays four XEC headers and anchors on the last one.
    let tip = sha256d(&hs[3]);
    let (b1, how) = submit(&mut c, g, SHA, G + 60, vec![batch(XEC, &hs)], vec![(0, XEC)], |aux, t| {
        xec_parent_seal(aux, t, tip, XEC_CP + 4, G + 30, REG, vec![(50_000, test_script())], XEC_CP + 5)
    })
    .unwrap();
    assert_eq!(how, Submitted::Extended);
    (c, b1, hs)
}

fn anchor_err(r: Result<([u8; 64], Submitted), ChainError>) -> AnchorError {
    match r {
        Err(ChainError::Anchor(e)) => e,
        other => panic!("expected an anchor error, got {other:?}"),
    }
}

#[test]
fn real_tip_anchor_is_valid_and_fake_parents_are_refused() {
    let (mut c, b1, hs) = anchored_chain();
    let tip = sha256d(&hs[3]);
    let ok = |aux, t: &U320| xec_parent_seal(aux, t, tip, 0, G + 90, REG, vec![(50_000, test_script())], XEC_CP + 5);
    // A share-grade seal (far below XEC's own target is irrelevant) on the real tip: valid.
    let (b2, _) = submit(&mut c, b1, SHA, G + 120, vec![], vec![(0, XEC)], ok).unwrap();
    // Fake parents: a zero prev_hash, a fabricated header nobody relayed, a header extending a
    // real tip but never relayed.
    let fab = sha256d(&unworked80(0x2000_0000, tip, G, REG, PowHash::Sha256d));
    for fake in [[0u8; 32], [0x77; 32], fab] {
        let r = submit(&mut c, b2, SHA, G + 180, vec![], vec![(0, XEC)], |aux, t| xec_parent_seal(aux, t, fake, 0, G + 90, REG, vec![(50_000, test_script())], XEC_CP + 5));
        assert_eq!(anchor_err(r), AnchorError::UnknownAnchor);
    }
    // Relaying the fabricated header in the same block does not help: it has no work.
    let fake_hdr = unworked80(0x2000_0000, tip, G, REG, PowHash::Sha256d);
    let r = submit(&mut c, b2, SHA, G + 180, vec![batch(XEC, &[fake_hdr])], vec![(0, XEC)], |aux, t| {
        xec_parent_seal(aux, t, sha256d(&fake_hdr), 0, G + 90, REG, vec![(50_000, test_script())], XEC_CP + 6)
    });
    assert_eq!(anchor_err(r), AnchorError::Relay(RelayError::InsufficientWork));
    // Wrong bits in the parent header (an easier difficulty than the chain requires).
    let r = submit(&mut c, b2, SHA, G + 180, vec![], vec![(0, XEC)], |aux, t| xec_parent_seal(aux, t, tip, 0, G + 90, 0x2100_ffff, vec![(50_000, test_script())], XEC_CP + 5));
    assert_eq!(anchor_err(r), AnchorError::WrongBits { got: 0x2100_ffff, want: REG });
    // No anchor at all (anchors required from height 0).
    let r = submit(&mut c, b2, SHA, G + 180, vec![], vec![], |aux, t| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] });
    assert_eq!(anchor_err(r), AnchorError::Missing);
    // An anchor in a chain that does not serve the family (DOGE is Scrypt-only).
    let r = submit(&mut c, b2, SHA, G + 180, vec![], vec![(0, DOGE)], |aux, t| {
        let mut b = xec_parent_seal(aux, t, tip, 0, G + 90, REG, vec![(50_000, test_script())], XEC_CP + 5);
        b.anchors = vec![AnchorProof::Parent { chain: DOGE }];
        b
    });
    assert_eq!(anchor_err(r), AnchorError::FamilyNotAnchored(DOGE));
    // The declarations are bound into the header: a seal whose anchor list differs from the
    // template's declarations fails the body root.
    let r = submit(&mut c, b2, SHA, G + 180, vec![], vec![], |aux, t| xec_parent_seal(aux, t, tip, 0, G + 90, REG, vec![(50_000, test_script())], XEC_CP + 5));
    assert_eq!(r, Err(ChainError::BodyRootMismatch));
}

#[test]
fn stale_and_unhealthy_anchors_are_refused() {
    let (mut c, b1, hs) = anchored_chain();
    let cp = sha256d(&xec_genesis());
    let ok = |anchor: [u8; 32], h: u64| move |aux, t: &U320| xec_parent_seal(aux, t, anchor, 0, G + 90, REG, vec![(50_000, test_script())], h);
    // N = 2: the anchor may be 2 below the best tip, not 3.
    assert!(submit(&mut c, b1, SHA, G + 120, vec![], vec![(0, XEC)], ok(sha256d(&hs[1]), XEC_CP + 3)).is_ok());
    assert_eq!(anchor_err(submit(&mut c, b1, SHA, G + 120, vec![], vec![(0, XEC)], ok(sha256d(&hs[0]), XEC_CP + 2))), AnchorError::Stale);
    assert_eq!(anchor_err(submit(&mut c, b1, SHA, G + 120, vec![], vec![(0, XEC)], ok(cp, XEC_CP + 1))), AnchorError::Stale);
    // Tip age: a z0 block more than max_tip_age (7200 s) after the anchor's time.
    let late = G - 300 + 180 + 7201;
    let r = submit(&mut c, b1, SHA, late, vec![], vec![(0, XEC)], ok(sha256d(&hs[3]), XEC_CP + 5));
    assert_eq!(anchor_err(r), AnchorError::TipTooOld);
    // Unhealthy chain: required difficulty below the floor.
    let mut p = same_script_registry(0);
    p.chains[0].floor_target = target(0x1f00_ffff);
    let mut c2 = chain_with(p);
    let g = c2.ledger().genesis_id();
    let r = submit(&mut c2, g, SHA, G + 60, vec![batch(XEC, &hs)], vec![(0, XEC)], ok(sha256d(&hs[3]), XEC_CP + 5));
    assert_eq!(anchor_err(r), AnchorError::BelowFloor);
}

#[test]
fn anchor_treasury_rule() {
    let (mut c, b1, hs) = anchored_chain();
    let tip = sha256d(&hs[3]);
    let with = |coin: Vec<(u64, Vec<u8>)>, h: u64| move |aux, t: &U320| xec_parent_seal(aux, t, tip, 0, G + 90, REG, coin, h);
    // Subsidy floor (Q9): paying 100% of a coinbase below the subsidy (50,000) is not enough.
    let r = submit(&mut c, b1, SHA, G + 120, vec![], vec![(0, XEC)], with(vec![(10_000, test_script())], XEC_CP + 5));
    assert_eq!(anchor_err(r), AnchorError::Underpaid { paid: 10_000, required: 50_000 });
    // BIP34 height must be anchor + 1.
    let r = submit(&mut c, b1, SHA, G + 120, vec![], vec![(0, XEC)], with(vec![(50_000, test_script())], XEC_CP + 4));
    assert_eq!(anchor_err(r), AnchorError::Bip34);
    // Another chain's treasury script (the per-chain registry entry decides, Q8).
    let mut p = registry(0);
    p.chains[0].treasury.script = xec_treasury();
    let mut c2 = chain_with(p);
    let g = c2.ledger().genesis_id();
    let r = submit(&mut c2, g, SHA, G + 60, vec![batch(XEC, &hs)], vec![(0, XEC)], move |aux, t| {
        xec_parent_seal(aux, t, tip, 0, G + 90, REG, vec![(50_000, test_script())], XEC_CP + 5)
    });
    assert_eq!(anchor_err(r), AnchorError::Underpaid { paid: 0, required: 50_000 });
    // With its own per-chain script, a parent anchor replaces the network-wide SOAP script:
    // a coinbase paying only the XEC treasury is valid (and the dev script is not required).
    submit(&mut c2, g, SHA, G + 60, vec![batch(XEC, &hs)], vec![(0, XEC)], move |aux, t| {
        xec_parent_seal(aux, t, tip, 0, G + 90, REG, vec![(50_000, xec_treasury())], XEC_CP + 5)
    })
    .unwrap();
    // A seal without a passing parent anchor still owes the network-wide script.
    let mut c3 = chain_with(registry(u64::MAX));
    let g3 = c3.ledger().genesis_id();
    let r = submit(&mut c3, g3, SHA, G + 60, vec![], vec![], move |aux, t| {
        let mut b = xec_parent_seal(aux, t, tip, 0, G + 90, REG, vec![(50_000, xec_treasury())], XEC_CP + 5);
        b.anchors = vec![];
        b
    });
    assert!(matches!(r, Err(ChainError::Treasury(_))), "{r:?}");
    // Check the rule directly: a reduced rate applies only with its marker paid.
    let t = AnchorTreasury {
        script: xec_treasury(),
        share_ppm: 1_000_000,
        reduced: Some(ReducedRate { marker_script: vec![0x51], marker_min_ppm: 320_000, treasury_ppm: 580_000 }),
        subsidy: None,
    };
    let cb = coinbase(7, None, &[(58, xec_treasury()), (32, vec![0x51]), (10, vec![0x52])]);
    assert_eq!(z0_mining::anchor::check_treasury(&t, true, &cb, 7, 0), Ok(()));
    let cb = coinbase(7, None, &[(58, xec_treasury()), (42, vec![0x52])]);
    assert_eq!(z0_mining::anchor::check_treasury(&t, true, &cb, 7, 0), Err(AnchorError::Underpaid { paid: 58, required: 100 }));
}

#[test]
fn activation_heights_gate_relay_and_anchors() {
    let mut p = same_script_registry(0);
    p.chains[0].activation = 2;
    p.required_from = 2;
    let mut c = chain_with(p);
    let g = c.ledger().genesis_id();
    let hs = xec_headers(sha256d(&xec_genesis()), 2, G - 300);
    let plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::AuxPow(z0_mining::miner::mine(aux, Z0_ID, t, None, 0)), anchors: vec![] };
    // Height 1: the chain is not active yet; unanchored blocks are still valid.
    assert_eq!(anchor_err(submit(&mut c, g, SHA, G + 60, vec![batch(XEC, &hs)], vec![], plain)), AnchorError::Relay(RelayError::Inactive(XEC)));
    let (b1, _) = submit(&mut c, g, SHA, G + 60, vec![], vec![], plain).unwrap();
    // Height 2: active and required.
    assert_eq!(anchor_err(submit(&mut c, b1, SHA, G + 120, vec![], vec![], plain)), AnchorError::Missing);
    let tip = sha256d(&hs[1]);
    submit(&mut c, b1, SHA, G + 120, vec![batch(XEC, &hs)], vec![(0, XEC)], move |aux, t| {
        xec_parent_seal(aux, t, tip, 0, G + 90, REG, vec![(50_000, test_script())], XEC_CP + 3)
    })
    .unwrap();
}

// ---------- Scrypt: Litecoin parent, Dogecoin co-child and parent ----------

const LTC: u8 = 5;
const LTC_CP: u64 = 9000;

fn ltc_treasury() -> Vec<u8> {
    [vec![0x00, 0x14], vec![0x33; 20]].concat()
}

fn ltc_genesis() -> [u8; 80] {
    header80(0x2000_0000, [0; 32], [3; 32], G - 3600, REG, None)
}

fn ltc_headers(prev: [u8; 32], n: usize, t0: u64) -> Vec<[u8; 80]> {
    let mut out = Vec::new();
    let mut p = prev;
    for k in 0..n {
        let h = header80(0x2000_0000, p, [k as u8 + 0x60; 32], t0 + 150 * k as u64, REG, Some(PowHash::Scrypt));
        p = sha256d(&h);
        out.push(h);
    }
    out
}

/// The test registry plus a Litecoin-shaped Scrypt parent (no co-child position).
fn ltc_registry(required_from: u64) -> AnchorParams {
    let mut p = registry(required_from);
    let parent_only = Positions { parent: true, cochild: None };
    p.chains.push(entry(LTC, "LTC", vec![ProofFamily::ScryptAuxPow], parent_only, HeaderFormat::Bitcoin80(PowHash::Scrypt), DifficultyRule::Fixed { bits: REG }, checkpoint_of(&ltc_genesis(), LTC_CP), 3, ltc_treasury()));
    p
}

/// The parent of a Scrypt seal: an LTC block on `prev` at `height` paying `pay`, or (None) a
/// synthetic header that belongs to no chain, paying the dev script.
struct LtcParent {
    prev: [u8; 32],
    height: u64,
    pay: Vec<(u64, Vec<u8>)>,
}

fn ltc_parent(prev: [u8; 32], height: u64) -> Option<LtcParent> {
    Some(LtcParent { prev, height, pay: vec![(50_000, ltc_treasury())] })
}

/// A Scrypt seal with DOGE as a co-child anchor next to z0, under `parent`.
fn doge_cochild_seal(aux: [u8; 32], z0_target: &U320, parent: &Option<LtcParent>, doge_prev: [u8; 32], doge_height: u64, doge_pay: Vec<(u64, Vec<u8>)>, tamper: impl Fn(&mut AnchorProof)) -> Built {
    let doge_cb = coinbase(doge_height, None, &doge_pay);
    let doge_hdr = header80(0x0062_0104, doge_prev, sha256d(&doge_cb), G + 30, REG, None);
    let t = tree(aux, Some(sha256d(&doge_hdr)), 2);
    let mm = Some((t.root, t.size, t.nonce));
    let (seal, mut anchors) = match parent {
        Some(p) => (auxpow(coinbase(p.height, mm, &p.pay), &t, 0x2000_0000, p.prev, G + 30, REG, PowHash::Scrypt, z0_target), vec![AnchorProof::Parent { chain: LTC }]),
        None => (auxpow(coinbase(123, mm, &[(1, test_script())]), &t, 0x2000_0000, [0xAA; 32], G + 30, 0x1e0f_ffff, PowHash::Scrypt, z0_target), vec![]),
    };
    let (branch, index) = t.doge.unwrap();
    let mut proof = AnchorProof::CoChild { chain: DOGE, child_header: doge_hdr, chain_index: index, chain_branch: branch, child_coinbase: doge_cb, coinbase_branch: vec![] };
    tamper(&mut proof);
    anchors.push(proof);
    Built { seal: Seal::ScryptAuxPow(seal), anchors }
}

/// An LTC-parent Scrypt seal without co-children.
fn ltc_seal(aux: [u8; 32], z0_target: &U320, p: &LtcParent) -> Built {
    let t = tree(aux, None, 0);
    let cb = coinbase(p.height, Some((t.root, t.size, t.nonce)), &p.pay);
    Built { seal: Seal::ScryptAuxPow(auxpow(cb, &t, 0x2000_0000, p.prev, G + 30, REG, PowHash::Scrypt, z0_target)), anchors: vec![AnchorProof::Parent { chain: LTC }] }
}

const LD: [(u8, u8); 2] = [(0, LTC), (1, DOGE)];

/// Block 1 (QPoW, exempt under the dev flag) relays three DOGE and three LTC headers.
fn doge_chain(required_from: u64) -> (Chain, [u8; 64], Vec<[u8; 80]>, [u8; 32]) {
    doge_chain_split(required_from, 0)
}

fn doge_chain_split(required_from: u64, parent_split_height: u64) -> (Chain, [u8; 64], Vec<[u8; 80]>, [u8; 32]) {
    let mut c = chain_split(ltc_registry(required_from), parent_split_height);
    let g = c.ledger().genesis_id();
    let hs = doge_headers(sha256d(&doge_genesis()), 3, G - 300);
    let ls = ltc_headers(sha256d(&ltc_genesis()), 3, G - 500);
    let qpow = |aux: [u8; 32], t: &U320| Built {
        seal: Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(2, TreasuryParams::dev().quantus_rewards_preimage), aux, &t.to_be_bytes().unwrap(), 1 << 20).unwrap()),
        anchors: vec![],
    };
    let (b1, _) = submit(&mut c, g, QPOW, G + 60, vec![batch(DOGE, &hs), batch(LTC, &ls)], vec![], qpow).unwrap();
    (c, b1, hs, sha256d(&ls[2]))
}

#[test]
fn a_cochild_alone_never_anchors_a_seal() {
    for required_from in [2, 100] {
        let (mut c, b1, hs, _) = doge_chain(required_from);
        let tip = sha256d(&hs[2]);
        let r = submit(&mut c, b1, SCRYPT, G + 120, vec![], vec![(1, DOGE)], |aux, t| doge_cochild_seal(aux, t, &None, tip, DOGE_CP + 4, vec![(50_000, doge_treasury())], |_| {}));
        assert_eq!(anchor_err(r), AnchorError::NoParent, "required from {required_from}");
    }
    // Before `required_from` a seal without anchors keeps the network-wide SOAP rule.
    let (mut c, b1, _, _) = doge_chain(100);
    let plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::ScryptAuxPow(z0_mining::miner::mine_with_pow(aux, Z0_ID, t, None, 0, PowHash::Scrypt, |r, n, k| z0_mining::miner::coinbase_with_commitment(r, n, k, b"soap"))), anchors: vec![] };
    submit(&mut c, b1, SCRYPT, G + 120, vec![], vec![], plain).unwrap();
}

#[test]
fn ltc_parent_with_doge_cochild() {
    let (mut c, b1, hs, ltc) = doge_chain(2);
    let tip = sha256d(&hs[2]);
    let pay = vec![(50_000, doge_treasury())];
    let h = DOGE_CP + 4;
    let lp = ltc_parent(ltc, LTC_CP + 4);
    // LTC alone, and LTC + DOGE: both coinbases pay their own treasury.
    submit(&mut c, b1, SCRYPT, G + 120, vec![], vec![(0, LTC)], |aux, t| ltc_seal(aux, t, lp.as_ref().unwrap())).unwrap();
    let (b2, _) = submit(&mut c, b1, SCRYPT, G + 120, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &lp, tip, h, pay.clone(), |_| {})).unwrap();
    let bad = |tamper: fn(&mut AnchorProof), prev: [u8; 32], height: u64, pay: Vec<(u64, Vec<u8>)>| {
        let lp = ltc_parent(ltc, LTC_CP + 4);
        move |aux, t: &U320| doge_cochild_seal(aux, t, &lp, prev, height, pay.clone(), tamper)
    };
    let mut try_ = |f| anchor_err(submit(&mut c, b2, SCRYPT, G + 180, vec![], LD.to_vec(), f));
    // A passing LTC parent does not excuse a declared DOGE co-child that underpays.
    assert_eq!(try_(bad(|_| {}, tip, h, vec![(50_000, vec![0x51])])), AnchorError::Underpaid { paid: 0, required: 50_000 });
    // Wrong slot index, or a branch that does not lead to z0's tree root.
    assert_eq!(try_(bad(|p| if let AnchorProof::CoChild { chain_index, .. } = p { *chain_index ^= 1 }, tip, h, pay.clone())), AnchorError::ChildSlot);
    assert_eq!(try_(bad(|p| if let AnchorProof::CoChild { chain_branch, .. } = p { chain_branch[0][0] ^= 1 }, tip, h, pay.clone())), AnchorError::ChildSlot);
    // DOGE header from another tree (different header than the one committed).
    assert_eq!(try_(bad(|p| if let AnchorProof::CoChild { child_header, .. } = p { child_header[68] ^= 1 }, tip, h, pay.clone())), AnchorError::ChildSlot);
    // A DOGE coinbase not in the DOGE header's merkle root.
    assert_eq!(try_(bad(|p| if let AnchorProof::CoChild { child_coinbase, .. } = p { child_coinbase.push(0) }, tip, h, pay.clone())), AnchorError::CoinbaseMerkle);
    // A fake DOGE tip.
    assert_eq!(try_(bad(|_| {}, [0x99; 32], h, pay.clone())), AnchorError::UnknownAnchor);
    // A DOGE child header without the AuxPoW flag.
    assert_eq!(try_(bad(|p| if let AnchorProof::CoChild { child_header, .. } = p { child_header[1] = 0 }, tip, h, pay.clone())), AnchorError::ChildVersion);
}

#[test]
fn the_ltc_parent_coinbase_always_pays_the_ltc_treasury() {
    let (mut c, b1, hs, ltc) = doge_chain(2);
    let tip = sha256d(&hs[2]);
    let doge_pay = vec![(50_000, doge_treasury())];
    let with = |pay: Vec<(u64, Vec<u8>)>, height: u64| Some(LtcParent { prev: ltc, height, pay });
    let mut try_ = |p: Option<LtcParent>| anchor_err(submit(&mut c, b1, SCRYPT, G + 120, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &p, tip, DOGE_CP + 4, doge_pay.clone(), |_| {})));
    // Paying the miners, the DOGE treasury or the network-wide script is not paying LTC's.
    for script in [vec![0x51], doge_treasury(), test_script()] {
        assert_eq!(try_(with(vec![(50_000, script)], LTC_CP + 4)), AnchorError::Underpaid { paid: 0, required: 50_000 });
    }
    // Part of it: 100% is the share.
    assert_eq!(try_(with(vec![(49_999, ltc_treasury()), (1, vec![0x51])], LTC_CP + 4)), AnchorError::Underpaid { paid: 49_999, required: 50_000 });
    // Below the LTC subsidy, and a BIP34 height that is not the anchor's next.
    assert_eq!(try_(with(vec![(10_000, ltc_treasury())], LTC_CP + 4)), AnchorError::Underpaid { paid: 10_000, required: 50_000 });
    assert_eq!(try_(with(vec![(50_000, ltc_treasury())], LTC_CP + 3)), AnchorError::Bip34);
    // A parent header on a tip nobody relayed (a synthetic or unknown-chain block declared as LTC).
    assert_eq!(try_(Some(LtcParent { prev: [0xAA; 32], height: LTC_CP + 4, pay: vec![(50_000, ltc_treasury())] })), AnchorError::UnknownAnchor);
}

#[test]
fn ltc_parent_and_doge_cochild_split_from_the_split_height() {
    let split = |treasury: Vec<u8>, kept: u64| vec![(50_000 - kept, treasury), (kept, vec![0x51])];
    let h = DOGE_CP + 4;
    // Block 2 is at the split height: both coinbases keep the opening 5% (2_500 of 50_000)
    // for the miner.
    let (mut c, b1, hs, ltc) = doge_chain_split(2, 2);
    let tip = sha256d(&hs[2]);
    let lp = Some(LtcParent { prev: ltc, height: LTC_CP + 4, pay: split(ltc_treasury(), 2_500) });
    submit(&mut c, b1, SCRYPT, G + 120, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &lp, tip, h, split(doge_treasury(), 2_500), |_| {})).unwrap();
    // One unit more for the miner, on the co-child or on the parent, is refused.
    let r = submit(&mut c, b1, SCRYPT, G + 120, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &lp, tip, h, split(doge_treasury(), 2_501), |_| {}));
    assert_eq!(anchor_err(r), AnchorError::Underpaid { paid: 47_499, required: 47_500 });
    let greedy = Some(LtcParent { prev: ltc, height: LTC_CP + 4, pay: split(ltc_treasury(), 2_501) });
    let r = submit(&mut c, b1, SCRYPT, G + 120, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &greedy, tip, h, split(doge_treasury(), 2_500), |_| {}));
    assert_eq!(anchor_err(r), AnchorError::Underpaid { paid: 47_499, required: 47_500 });
    // One block before the split height the same seal owes everything.
    let (mut c, b1, hs, ltc) = doge_chain_split(2, 3);
    let tip = sha256d(&hs[2]);
    let lp = Some(LtcParent { prev: ltc, height: LTC_CP + 4, pay: split(ltc_treasury(), 2_500) });
    let r = submit(&mut c, b1, SCRYPT, G + 120, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &lp, tip, h, split(doge_treasury(), 2_500), |_| {}));
    assert_eq!(anchor_err(r), AnchorError::Underpaid { paid: 47_500, required: 50_000 });
}

#[test]
fn parent_declarations_unknown_duplicate_and_two_parents() {
    let (mut c, b1, hs, ltc) = doge_chain(0);
    let tip = sha256d(&hs[2]);
    let pay = vec![(50_000, doge_treasury())];
    let lp = ltc_parent(ltc, LTC_CP + 4);
    let mut with = |declared: Vec<(u8, u8)>, edit: fn(&mut Vec<AnchorProof>)| {
        anchor_err(submit(&mut c, b1, SCRYPT, G + 120, vec![], declared, |aux, t| {
            let mut b = doge_cochild_seal(aux, t, &lp, tip, DOGE_CP + 4, pay.clone(), |_| {});
            edit(&mut b.anchors);
            b
        }))
    };
    // A parent from a chain the registry does not list.
    assert_eq!(with(vec![(0, 99), (1, DOGE)], |a| a[0] = AnchorProof::Parent { chain: 99 }), AnchorError::UnknownChain(99));
    // DOGE declared twice, and two parents (one header cannot be both).
    assert_eq!(with(vec![(0, LTC), (1, DOGE), (1, DOGE)], |a| a.push(a[1].clone())), AnchorError::Duplicate(DOGE));
    assert_eq!(with(vec![(0, LTC), (0, DOGE), (1, DOGE)], |a| a.insert(1, AnchorProof::Parent { chain: DOGE })), AnchorError::Duplicate(DOGE));
    assert_eq!(with(vec![(0, LTC), (0, XEC)], |a| a[1] = AnchorProof::Parent { chain: XEC }), AnchorError::FamilyNotAnchored(XEC));
    let mut p = ltc_registry(0);
    p.chains.push(entry(6, "LTC2", vec![ProofFamily::ScryptAuxPow], Positions { parent: true, cochild: None }, HeaderFormat::Bitcoin80(PowHash::Scrypt), DifficultyRule::Fixed { bits: REG }, checkpoint_of(&ltc_genesis(), LTC_CP), 3, ltc_treasury()));
    let mut c2 = chain_with(p);
    let g = c2.ledger().genesis_id();
    let ls = ltc_headers(sha256d(&ltc_genesis()), 3, G - 500);
    let r = submit(&mut c2, g, SCRYPT, G + 60, vec![batch(LTC, &ls)], vec![(0, LTC), (0, 6)], |aux, t| {
        let mut b = ltc_seal(aux, t, &LtcParent { prev: sha256d(&ls[2]), height: LTC_CP + 4, pay: vec![(50_000, ltc_treasury())] });
        b.anchors.push(AnchorProof::Parent { chain: 6 });
        b
    });
    assert_eq!(anchor_err(r), AnchorError::NoParent);
}

#[test]
fn doge_stale_tip_and_freshness_window() {
    let (mut c, b1, hs, ltc) = doge_chain(0);
    let pay = vec![(50_000, doge_treasury())];
    let lp = ltc_parent(ltc, LTC_CP + 4);
    // Relay 5 more DOGE headers: the old tip hs[2] is then 5 below (N = 5, valid), hs[1] is 6.
    let more = doge_headers(sha256d(&hs[2]), 5, G - 200);
    let (b2, _) = submit(&mut c, b1, SCRYPT, G + 120, vec![batch(DOGE, &more)], LD.to_vec(), |aux, t| {
        doge_cochild_seal(aux, t, &lp, sha256d(&more[4]), DOGE_CP + 9, pay.clone(), |_| {})
    })
    .unwrap();
    assert!(submit(&mut c, b2, SCRYPT, G + 180, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &lp, sha256d(&hs[2]), DOGE_CP + 4, pay.clone(), |_| {})).is_ok());
    let r = submit(&mut c, b2, SCRYPT, G + 180, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &lp, sha256d(&hs[1]), DOGE_CP + 3, pay.clone(), |_| {}));
    assert_eq!(anchor_err(r), AnchorError::Stale);
    // A fresh DOGE co-child does not carry a stale LTC parent: LTC N = 3.
    let more = ltc_headers(ltc, 4, G - 50);
    let (b3, _) = submit(&mut c, b2, SCRYPT, G + 180, vec![batch(LTC, &more)], LD.to_vec(), |aux, t| {
        doge_cochild_seal(aux, t, &ltc_parent(sha256d(&more[3]), LTC_CP + 8), sha256d(&hs[2]), DOGE_CP + 4, pay.clone(), |_| {})
    })
    .unwrap();
    let r = submit(&mut c, b3, SCRYPT, G + 240, vec![], LD.to_vec(), |aux, t| doge_cochild_seal(aux, t, &lp, sha256d(&hs[2]), DOGE_CP + 4, pay.clone(), |_| {}));
    assert_eq!(anchor_err(r), AnchorError::Stale);
}

#[test]
fn doge_as_parent_anchor() {
    let (mut c, b1, hs, _) = doge_chain(0);
    let tip = sha256d(&hs[2]);
    let make = |version: u32, pay: Vec<u8>| {
        move |aux: [u8; 32], tgt: &U320| {
            let t = tree(aux, None, 0);
            let cb = coinbase(DOGE_CP + 4, Some((t.root, t.size, t.nonce)), &[(50_000, pay)]);
            Built { seal: Seal::ScryptAuxPow(auxpow(cb, &t, version, tip, G + 30, REG, PowHash::Scrypt, tgt)), anchors: vec![AnchorProof::Parent { chain: DOGE }] }
        }
    };
    // A DOGE block mined directly as z0's parent pays the DOGE treasury; the dev script is not it.
    assert_eq!(anchor_err(submit(&mut c, b1, SCRYPT, G + 120, vec![], vec![(0, DOGE)], make(0x0062_0004, test_script()))), AnchorError::Underpaid { paid: 0, required: 50_000 });
    let (d1, _) = submit(&mut c, b1, SCRYPT, G + 120, vec![], vec![(0, DOGE)], make(0x0062_0004, doge_treasury())).unwrap();
    // A DOGE parent with the AuxPoW flag, or without DOGE's chain id, is not a DOGE block.
    assert_eq!(anchor_err(submit(&mut c, d1, SCRYPT, G + 180, vec![], vec![(0, DOGE)], make(0x0062_0104, doge_treasury()))), AnchorError::ParentVersion);
    assert_eq!(anchor_err(submit(&mut c, d1, SCRYPT, G + 180, vec![], vec![(0, DOGE)], make(0x2000_0000, doge_treasury()))), AnchorError::ParentVersion);
}

#[test]
fn both_digibyte_lanes_pay_the_digibyte_treasury() {
    let dgb_treasury = [vec![0x00, 0x14], vec![0x44; 20]].concat();
    let both = vec![ProofFamily::Sha256dAuxPow, ProofFamily::ScryptAuxPow];
    let cp = header80(0x2000_0202, [0; 32], [4; 32], G - 3600, REG, None);
    let mut p = registry(0);
    p.chains.retain(|c| c.id != DGB);
    p.chains.push(entry(DGB, "DGB", both, Positions { parent: true, cochild: None }, HeaderFormat::DgbMultiAlgo { odo_interval: 864_000 }, DifficultyRule::Fixed { bits: REG }, checkpoint_of(&cp, 1000), 20, dgb_treasury.clone()));
    let mut c = chain_with(p);
    let g = c.ledger().genesis_id();
    let mut hs = Vec::new();
    let mut prev = sha256d(&cp);
    for k in 0..3u8 {
        let h = header80(0x2000_0202, prev, [k + 0x70; 32], G - 300 + 75 * k as u64, REG, Some(PowHash::Sha256d));
        prev = sha256d(&h);
        hs.push(h);
    }
    let tip = sha256d(&hs[2]);
    let seal = |scrypt: bool, version: u32, pay: Vec<u8>| {
        move |aux: [u8; 32], tgt: &U320| {
            let t = tree(aux, None, 0);
            let cb = coinbase(1004, Some((t.root, t.size, t.nonce)), &[(50_000, pay)]);
            let pow = if scrypt { PowHash::Scrypt } else { PowHash::Sha256d };
            let a = auxpow(cb, &t, version, tip, G + 30, REG, pow, tgt);
            Built { seal: if scrypt { Seal::ScryptAuxPow(a) } else { Seal::AuxPow(a) }, anchors: vec![AnchorProof::Parent { chain: DGB }] }
        }
    };
    let relay = || vec![batch(DGB, &hs)];
    // SHA256d lane: the DGB coinbase pays the DGB treasury, not the network-wide script.
    let r = submit(&mut c, g, SHA, G + 60, relay(), vec![(0, DGB)], seal(false, 0x2000_0202, test_script()));
    assert_eq!(anchor_err(r), AnchorError::Underpaid { paid: 0, required: 50_000 });
    let (b1, _) = submit(&mut c, g, SHA, G + 60, relay(), vec![(0, DGB)], seal(false, 0x2000_0202, dgb_treasury.clone())).unwrap();
    // Scrypt lane: the parent carries the scrypt algo and pays the same DGB treasury.
    let mut try_ = |version: u32, pay: Vec<u8>| submit(&mut c, b1, SCRYPT, G + 120, vec![], vec![(0, DGB)], seal(true, version, pay));
    assert_eq!(anchor_err(try_(0x2000_0202, dgb_treasury.clone())), AnchorError::ParentVersion);
    assert_eq!(anchor_err(try_(0x2000_0002, test_script())), AnchorError::Underpaid { paid: 0, required: 50_000 });
    try_(0x2000_0002, dgb_treasury.clone()).unwrap();
    let plain = |aux: [u8; 32], t: &U320| Built { seal: Seal::ScryptAuxPow(z0_mining::miner::mine_with_pow(aux, Z0_ID, t, None, 0, PowHash::Scrypt, |r, n, k| z0_mining::miner::coinbase_with_commitment(r, n, k, b"soap"))), anchors: vec![] };
    assert_eq!(anchor_err(submit(&mut c, b1, SCRYPT, G + 120, vec![], vec![], plain)), AnchorError::Missing);
}

// ---------- stubs: DigiByte and Quantus ----------

#[test]
fn quantus_anchor_on_an_unrelayed_tip_and_the_qpow_dev_flag() {
    let (mut c, b1, hs) = anchored_chain();
    let tip = sha256d(&hs[3]);
    // A DGB anchor on an XEC parent header: not a DigiByte block (wrong algo bits).
    let r = submit(&mut c, b1, SHA, G + 120, vec![], vec![(0, DGB)], |aux, t| {
        let mut b = xec_parent_seal(aux, t, tip, 0, G + 90, REG, vec![(50_000, test_script())], XEC_CP + 5);
        b.anchors = vec![AnchorProof::Parent { chain: DGB }];
        b
    });
    assert_eq!(anchor_err(r), AnchorError::ParentVersion);
    // QPoW under the dev flag: today's rule, no anchor needed.
    let qpow = |aux: [u8; 32], t: &U320| Built {
        seal: Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(1, TreasuryParams::dev().quantus_rewards_preimage), aux, &t.to_be_bytes().unwrap(), 1 << 20).unwrap()),
        anchors: vec![],
    };
    let (q1, _) = submit(&mut c, b1, QPOW, G + 120, vec![], vec![], qpow).unwrap();
    // A declared Quantus anchor is refused (no storage-proof verifier yet).
    let r = submit(&mut c, q1, QPOW, G + 180, vec![], vec![(0, QTC)], |aux, t| {
        let mut b = qpow(aux, t);
        b.anchors = vec![AnchorProof::Parent { chain: QTC }];
        b
    });
    assert_eq!(anchor_err(r), AnchorError::UnknownAnchor);
    // Without the dev flag, QPoW blocks need an anchor, which cannot exist yet.
    let mut p = same_script_registry(0);
    p.dev_qpow_unanchored = false;
    let mut c2 = chain_with(p);
    let g = c2.ledger().genesis_id();
    assert_eq!(anchor_err(submit(&mut c2, g, QPOW, G + 60, vec![], vec![], qpow)), AnchorError::Missing);
}

#[test]
fn anchoring_off_refuses_anchor_sections_and_registry_validation() {
    let lp = ChainParams { chain_id: [0x35; 32], protocol_version: 1, validation_tag: [0x46; 32], anchor_window: 100, payment_window: 100 };
    let mut c = Chain::new(lp, work_params(0), Box::new(NoProofs), Box::new(ZeroRewards)).unwrap();
    let g = c.ledger().genesis_id();
    let body = BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
    assert_eq!(c.template_anchored(&g, SHA, &body, &[], &[], &[(0, XEC)], G + 60), Err(ChainError::Anchor(AnchorError::NotEnabled)));
    // Registry validation.
    let mut p = registry(0);
    p.chains[1].id = XEC;
    assert!(c.set_anchoring(p).is_err());
    let mut p = registry(0);
    p.chains[1].positions.cochild = Some(Z0_ID);
    assert!(c.set_anchoring(p).is_err());
    let mut p = registry(0);
    p.chains[0].families = vec![ProofFamily::ScryptAuxPow];
    assert!(c.set_anchoring(p).is_err(), "a SHA256d header format cannot anchor Scrypt");
    c.set_anchoring(registry(0)).unwrap();
    assert!(c.set_anchoring(registry(0)).is_err(), "set once");
}

#[test]
fn quantus_treasury_account_rule() {
    let preimage = TreasuryParams::dev().quantus_rewards_preimage;
    let account = z0_qpow::rewards_account(&preimage).unwrap();
    let t = AnchorTreasury { script: account.to_vec(), share_ppm: 1_000_000, reduced: None, subsidy: None };
    let seal = z0_qpow::QuantusSeal { header: z0_qpow::test_header(3, preimage), nonce: [1; 64] };
    assert_eq!(z0_mining::anchor::check_quantus_treasury(&t, &seal, 0), Ok(()));
    let other = z0_qpow::QuantusSeal { header: z0_qpow::test_header(3, [0x11; 32]), nonce: [1; 64] };
    assert!(z0_mining::anchor::check_quantus_treasury(&t, &other, 0).is_err());
    // A non-canonical preimage (a limb >= the Goldilocks prime) pays nobody.
    assert_eq!(z0_qpow::rewards_account(&[0xff; 32]), None);
}

// ---------- owner-signed registry updates ----------

mod governance {
    use super::*;
    use std::sync::Arc;
    use z0_crypto::AuthorizationKey;
    use z0_ledger::governance::{ActionKind, GovernanceParams, GovernanceReject, RegistryUpdate};
    use z0_mining::governance::{encode_entry, encode_set_treasury, ChainSpecCodec, TreasuryTarget};

    const DELAY: u64 = 3;
    const XEC2: u8 = 5;
    const XEC2_CP: u64 = 2000;

    fn keys() -> Vec<AuthorizationKey> {
        (1..=3u8).map(|i| AuthorizationKey::from_backup_seed(zeroize::Zeroizing::new([i; 32])).unwrap()).collect()
    }

    fn xec2_genesis() -> [u8; 80] {
        header80(1, [0; 32], [9; 32], G - 3600, REG, None)
    }

    fn xec2_entry() -> AnchorChain {
        let parent_only = Positions { parent: true, cochild: None };
        entry(XEC2, "XEC2", vec![ProofFamily::Sha256dAuxPow], parent_only, HeaderFormat::Bitcoin80(PowHash::Sha256d), DifficultyRule::Fixed { bits: REG }, checkpoint_of(&xec2_genesis(), XEC2_CP), 2, test_script())
    }

    /// Test spec format: the payload is the entry's ticker.
    struct ByTicker;
    impl ChainSpecCodec for ByTicker {
        fn decode(&self, payload: &[u8]) -> Result<AnchorChain, String> {
            match payload {
                b"XEC2" => Ok(xec2_entry()),
                b"XEC" => Ok(entry(XEC, "XEC", vec![ProofFamily::Sha256dAuxPow], Positions { parent: true, cochild: None }, HeaderFormat::Bitcoin80(PowHash::Sha256d), DifficultyRule::Fixed { bits: REG }, checkpoint_of(&xec_genesis(), XEC_CP), 2, test_script())),
                _ => Err("unknown spec".into()),
            }
        }
    }

    /// Anchors optional (required from 1000): plain seals follow the network SOAP script.
    fn gov_chain() -> Chain {
        let mut c = chain_with(same_script_registry(1000));
        let k = keys();
        let params = GovernanceParams { keys: k.iter().map(|k| k.public_key()).collect(), threshold: 2, delay: DELAY };
        c.set_governance(params, Some(Arc::new(ByTicker))).unwrap();
        c
    }

    fn update(c: &Chain, seq: u64, activation: u64, kind: ActionKind, payload: Vec<u8>) -> z0_ledger::StakeTx {
        let k = keys();
        let ctx = c.ledger().governance_context();
        let mut u = RegistryUpdate::new(seq, activation, kind, payload);
        for i in 0..2u8 {
            u.add_signature(i, k[i as usize].sign(&ctx, &u.signing_bytes()).unwrap());
        }
        u.to_stake_tx()
    }

    /// A SHA256d seal without anchors whose parent coinbase pays `script` in full.
    fn plain(script: Vec<u8>) -> impl FnOnce([u8; 32], &U320) -> Built {
        move |aux, t| {
            let tr = tree(aux, None, 0);
            let cb = coinbase(7, Some((tr.root, tr.size, tr.nonce)), &[(50_000, script)]);
            Built { seal: Seal::AuxPow(auxpow(cb, &tr, 0x2000_0000, [0x33; 32], G, REG, PowHash::Sha256d, t)), anchors: vec![] }
        }
    }

    fn new_script() -> Vec<u8> {
        [vec![0xa9, 0x14], vec![0x5C; 20], vec![0x87]].concat()
    }

    #[test]
    fn treasury_change_is_refused() {
        let mut c = gov_chain();
        let g = c.ledger().genesis_id();
        let set = update(&c, 0, 1 + DELAY, ActionKind::SetTreasury, encode_set_treasury(TreasuryTarget::Sha256d, &new_script()));
        let r = submit_stake(&mut c, g, SHA, G + 60, vec![], vec![], vec![set], plain(test_script()));
        assert!(matches!(r, Err(ChainError::Governance(GovernanceReject::Policy(ref why))) if why.contains("hard fork")), "{r:?}");
        let (b1, _) = submit(&mut c, g, SHA, G + 60, vec![], vec![], plain(test_script())).unwrap();
        assert!(matches!(submit(&mut c, b1, SHA, G + 90, vec![], vec![], plain(new_script())), Err(ChainError::Treasury(_))));
        assert_eq!(c.tip_registry().treasury.sha256d_script, test_script());
    }

    #[test]
    fn policy_refuses_bad_payloads() {
        let mut c = gov_chain();
        let g = c.ledger().genesis_id();
        let refused = |r: Result<([u8; 64], Submitted), ChainError>| match r {
            Err(ChainError::Governance(GovernanceReject::Policy(why))) => why,
            other => panic!("expected a policy refusal, got {other:?}"),
        };
        // An id that is taken, an unknown spec, an unknown entry, a treasury equal to a marker.
        for (kind, payload) in [
            (ActionKind::AddChain, b"XEC".to_vec()),
            (ActionKind::AddChain, b"BTC".to_vec()),
            (ActionKind::DisableEntry, encode_entry(9)),
            (ActionKind::SetTreasury, encode_set_treasury(TreasuryTarget::Sha256d, &z0_mining::treasury::ECASH_MINER_FUND_SCRIPT)),
            (ActionKind::SetTreasury, vec![7, 0, 0, 1, 1]),
        ] {
            let tx = update(&c, 0, 1 + DELAY, kind, payload);
            refused(submit_stake(&mut c, g, SHA, G + 60, vec![], vec![], vec![tx], plain(test_script())));
        }
        // One signature of two.
        let tx = update(&c, 0, 1 + DELAY, ActionKind::AddChain, b"XEC2".to_vec());
        let mut u = RegistryUpdate::from_bytes(&tx.statement).unwrap();
        u.signatures.truncate(1);
        let r = submit_stake(&mut c, g, SHA, G + 60, vec![], vec![], vec![u.to_stake_tx()], plain(test_script()));
        assert_eq!(r, Err(ChainError::Governance(GovernanceReject::BelowThreshold)));
    }

    #[test]
    fn added_sha256d_chain_relays_and_anchors_after_activation() {
        let mut c = gov_chain();
        let g = c.ledger().genesis_id();
        let add = update(&c, 0, 1 + DELAY, ActionKind::AddChain, b"XEC2".to_vec());
        let (b1, _) = submit_stake(&mut c, g, SHA, G + 60, vec![], vec![], vec![add], plain(test_script())).unwrap();
        let hs = xec_headers(sha256d(&xec2_genesis()), 4, G - 300);
        let tip = sha256d(&hs[3]);
        let anchored = |aux, t: &U320| {
            let mut b = xec_parent_seal(aux, t, tip, 0, G + 30, REG, vec![(50_000, test_script())], XEC2_CP + 5);
            b.anchors = vec![AnchorProof::Parent { chain: XEC2 }];
            b
        };
        // Before activation the entry does not exist.
        let (b2, _) = submit(&mut c, b1, SHA, G + 90, vec![], vec![], plain(test_script())).unwrap();
        let r = submit(&mut c, b2, SHA, G + 120, vec![batch(XEC2, &hs)], vec![(0, XEC2)], anchored);
        assert_eq!(anchor_err(r), AnchorError::Relay(RelayError::UnknownChain(XEC2)));
        let (b3, _) = submit(&mut c, b2, SHA, G + 120, vec![], vec![], plain(test_script())).unwrap();
        assert!(c.tip_registry().anchoring.unwrap().chain(XEC2).is_some());
        // At activation: relay its headers and anchor a block to its tip.
        let (b4, how) = submit(&mut c, b3, SHA, G + 150, vec![batch(XEC2, &hs)], vec![(0, XEC2)], anchored).unwrap();
        assert_eq!(how, Submitted::Extended);
        assert_eq!(c.relay_tip(&b4, XEC2).map(|(h, _)| h), Some(tip));
        // Disable it again: from that activation it is refused.
        let off = update(&c, 1, 5 + DELAY, ActionKind::DisableEntry, encode_entry(XEC2));
        let (b5, _) = submit_stake(&mut c, b4, SHA, G + 180, vec![], vec![], vec![off], plain(test_script())).unwrap();
        let mut parent = b5;
        for k in 0..2u64 {
            parent = submit(&mut c, parent, SHA, G + 210 + 30 * k, vec![], vec![], plain(test_script())).unwrap().0;
        }
        let r = submit(&mut c, parent, SHA, G + 300, vec![], vec![(0, XEC2)], anchored);
        assert_eq!(anchor_err(r), AnchorError::Inactive(XEC2));
    }
}
