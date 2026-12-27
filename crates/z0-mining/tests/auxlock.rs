//! The merged-mining lock (`anchor::AuxLock`): from its height a Dogecoin block in z0's tree
//! is declared or its slot shown vacant, and a seal may anchor on a Dogecoin co-child alone
//! under a free parent that is no block of an anchor chain. Before the height every rule is
//! the old one.
//!
//! Synthetic regtest-style chains (`fPowNoRetargeting` bits 0x207fffff): Dogecoin (parent or
//! co-child, chain id 0x62) and a Litecoin-shaped Scrypt parent.

use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::anchor::{AnchorProof, AnchorSection, AuxLock, BlockSeal, SlotLeaf};
use z0_mining::auxpow::{expected_chain_index, merkle_root, AuxPow, AuxPowError, PowHash};
use z0_mining::header::sha256d;
use z0_mining::parents::{push_script_num, ProofFamily};
use z0_mining::registry::*;
use z0_mining::relay::{compact_to_target, RelayBatch};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{AnchorError, Chain, ChainError, ChildHeader, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const Z0_ID: u32 = 0x7A30;
const QPOW: usize = 1;
const SCRYPT: usize = 2;
const G: u64 = 1_800_000_000;
const REG: u32 = 0x207f_ffff;
const HARD: u32 = 0x1d00_ffff;
const DOGE: u8 = 2;
const LTC: u8 = 5;
const DOGE_CP: u64 = 5000;
const LTC_CP: u64 = 9000;
/// Merge-mined chains outside the registry: next to z0 in a depth-2 tree the first sits in
/// either pair, the second on Dogecoin's slot.
const FREE_ODD: u32 = 0x2027;
const FREE_ON_DOGE: u32 = 0x2026;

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

fn doge_treasury() -> Vec<u8> {
    [vec![0x76, 0xa9, 0x14], vec![0x22; 20], vec![0x88, 0xac]].concat()
}
fn ltc_treasury() -> Vec<u8> {
    [vec![0x00, 0x14], vec![0x33; 20]].concat()
}
fn miner() -> Vec<u8> {
    vec![0x51]
}

fn target(bits: u32) -> U320 {
    compact_to_target(bits).unwrap()
}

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

fn checkpoint_of(raw: &[u8; 80], height: u64, bits: u32) -> RelayCheckpoint {
    RelayCheckpoint {
        hash: sha256d(raw),
        height,
        time: u32::from_le_bytes(raw[68..72].try_into().unwrap()) as u64,
        bits,
        version: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        cumulative_work: U320::from_u64(1_000_000),
        next_difficulty: None,
        history: vec![],
    }
}

fn doge_genesis() -> [u8; 80] {
    header80(0x0062_0004, [0; 32], [2; 32], G - 3600, REG, None)
}
fn ltc_genesis(bits: u32, time: u64) -> [u8; 80] {
    header80(0x2000_0000, [0; 32], [3; 32], time, bits, None)
}

#[allow(clippy::too_many_arguments)]
fn entry(id: u8, families: Vec<ProofFamily>, positions: Positions, format: HeaderFormat, bits: u32, cp: RelayCheckpoint, n: u64, treasury: Vec<u8>) -> AnchorChain {
    AnchorChain {
        id,
        name: format!("C{id}"),
        ticker: format!("C{id}"),
        families,
        positions,
        activation: 0,
        deactivation: None,
        format,
        difficulty: DifficultyRule::Fixed { bits },
        checkpoint: cp,
        freshness_n: n,
        max_tip_age: 7200,
        floor_target: target(REG),
        max_headers_per_block: 8,
        treasury: AnchorTreasury { script: treasury, share_ppm: 1_000_000, reduced: None, subsidy: Some(Subsidy { initial: 50_000, halving_interval: 150_000, tail: 0 }) },
        bip34: true,
    }
}

/// Dogecoin and a Litecoin-shaped parent whose blocks need `ltc_bits`, checkpoint at `ltc_time`.
fn registry(ltc_bits: u32, ltc_time: u64, ltc_floor: u32) -> AnchorParams {
    let mut ltc = entry(LTC, vec![ProofFamily::ScryptAuxPow], Positions { parent: true, cochild: None }, HeaderFormat::Bitcoin80(PowHash::Scrypt), ltc_bits, checkpoint_of(&ltc_genesis(ltc_bits, ltc_time), LTC_CP, ltc_bits), 3, ltc_treasury());
    ltc.floor_target = target(ltc_floor);
    AnchorParams {
        chains: vec![
            entry(DOGE, vec![ProofFamily::ScryptAuxPow], Positions { parent: true, cochild: Some(DOGE_AUX_CHAIN_ID) }, HeaderFormat::DogeAuxPow, REG, checkpoint_of(&doge_genesis(), DOGE_CP, REG), 5, doge_treasury()),
            ltc,
        ],
        required_from: 0,
        dev_qpow_unanchored: true,
    }
}

fn work_params() -> WorkParams {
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
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: TreasuryParams::dev(),
    }
}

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
    script.extend_from_slice(b"z0-lock-test");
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

/// A merged-mining tree: `chains` (chain id, leaf) at their slots for the first nonce that
/// separates them and passes `want`. Empty slots are zero, as pools fill them.
struct Tree {
    depth: u32,
    nonce: u32,
    leaves: Vec<[u8; 32]>,
}

impl Tree {
    fn find(depth: u32, chains: &[(u32, [u8; 32])], want: impl Fn(&Tree) -> bool) -> Tree {
        for nonce in 0u32..1 << 16 {
            let slots: Vec<u32> = chains.iter().map(|(id, _)| expected_chain_index(nonce, *id, depth)).collect();
            if (1..slots.len()).any(|i| slots[..i].contains(&slots[i])) {
                continue;
            }
            let mut leaves = vec![[0u8; 32]; 1 << depth];
            for ((_, leaf), s) in chains.iter().zip(&slots) {
                leaves[*s as usize] = *leaf;
            }
            let t = Tree { depth, nonce, leaves };
            if want(&t) {
                return t;
            }
        }
        panic!("no such tree");
    }

    fn slot(&self, id: u32) -> u32 {
        expected_chain_index(self.nonce, id, self.depth)
    }

    fn branch(&self, index: u32) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        let mut layer = self.leaves.clone();
        let mut i = index as usize;
        while layer.len() > 1 {
            out.push(layer[i ^ 1]);
            layer = layer.chunks(2).map(|p| sha256d(&[p[0], p[1]].concat())).collect();
            i >>= 1;
        }
        out
    }

    fn root(&self) -> [u8; 32] {
        let s = self.slot(Z0_ID);
        merkle_root(self.leaves[s as usize], &self.branch(s), s)
    }

    fn mm(&self) -> Option<([u8; 32], u32, u32)> {
        Some((self.root(), 1 << self.depth, self.nonce))
    }
}

/// z0 alone.
fn solo(aux: [u8; 32]) -> Tree {
    Tree::find(0, &[(Z0_ID, aux)], |_| true)
}

/// z0 and a Dogecoin block hash.
fn with_doge(aux: [u8; 32], doge: [u8; 32]) -> Tree {
    Tree::find(2, &[(Z0_ID, aux), (DOGE_AUX_CHAIN_ID, doge)], |_| true)
}

fn auxpow(coinbase_tx: Vec<u8>, t: &Tree, version: u32, prev: [u8; 32], z0_target: &U320) -> AuxPow {
    let mut h = header80(version, prev, sha256d(&coinbase_tx), G + 30, REG, None);
    for n in 0u32.. {
        h[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&PowHash::Scrypt.hash(&h)) <= *z0_target {
            break;
        }
    }
    let index = t.slot(Z0_ID);
    AuxPow { coinbase_tx, coinbase_branch: vec![], chain_branch: t.branch(index), chain_index: index, parent_header: h }
}

struct Built {
    seal: Seal,
    anchors: Vec<AnchorProof>,
}

/// Template with `declared`, seal with what `make` builds, submit.
fn submit(c: &mut Chain, parent: [u8; 64], family: usize, time: u64, relay: Vec<RelayBatch>, declared: &[(u8, u8)], make: impl FnOnce([u8; 32], &U320) -> Built) -> Result<([u8; 64], Submitted), ChainError> {
    let (header, bs, body) = build(c, parent, family, time, relay, declared, make)?;
    c.submit_block(&header, &bs, body, vec![], time)
}

fn build(c: &mut Chain, parent: [u8; 64], family: usize, time: u64, relay: Vec<RelayBatch>, declared: &[(u8, u8)], make: impl FnOnce([u8; 32], &U320) -> Built) -> Result<(ChildHeader, BlockSeal, BlockBody), ChainError> {
    let mut reward = [0x5A; 64];
    reward[..8].copy_from_slice(&time.to_be_bytes());
    reward[8] = family as u8;
    let mut body = BlockBody { header_commitment: [0; 64], reward_outputs: vec![reward], payments: vec![], reward_openings: vec![], aggregate: None };
    let header = c.template_anchored(&parent, family, &body, &[], &relay, declared, time)?;
    body.header_commitment = header.commitment();
    let b = make(header.aux_hash(), &header.target_value());
    let section = AnchorSection { relay, anchors: b.anchors };
    assert_eq!(section.declarations(), declared);
    let bs = BlockSeal { seal: b.seal, anchors: (!section.is_empty()).then_some(section) };
    assert_eq!(BlockSeal::from_bytes(&bs.to_bytes()).as_ref(), Some(&bs), "block seal round-trips");
    Ok((header, bs, body))
}

fn err(r: Result<([u8; 64], Submitted), ChainError>) -> AnchorError {
    match r {
        Err(ChainError::Anchor(e)) => e,
        other => panic!("expected an anchor error, got {other:?}"),
    }
}

fn headers(version: u32, prev: [u8; 32], n: usize, t0: u64, tag: u8) -> Vec<[u8; 80]> {
    let mut out = Vec::new();
    let mut p = prev;
    for k in 0..n {
        let h = header80(version, p, [k as u8 + tag; 32], t0 + 60 * k as u64, REG, Some(PowHash::Scrypt));
        p = sha256d(&h);
        out.push(h);
    }
    out
}

fn batch(chain: u8, hs: &[[u8; 80]]) -> RelayBatch {
    RelayBatch { chain, headers: hs.iter().map(|h| h.to_vec()).collect() }
}

/// A chain whose block 1 (QPoW, exempt under the dev flag) relays three DOGE and, with `ltc`,
/// three LTC headers.
struct Net {
    c: Chain,
    b1: [u8; 64],
    doge: [u8; 32],
    ltc: [u8; 32],
}

fn net(params: AnchorParams, lock: Option<AuxLock>, ltc: bool) -> Net {
    let lp = ChainParams { chain_id: [0x35; 32], protocol_version: 1, validation_tag: [0x46; 32], anchor_window: 100, payment_window: 100 };
    let mut c = Chain::new(lp, work_params(), Box::new(NoProofs), Box::new(ZeroRewards)).unwrap();
    let ltc_cp = params.chain(LTC).unwrap().checkpoint.hash;
    c.set_anchoring(params).unwrap();
    if let Some(l) = lock {
        c.set_aux_lock(l).unwrap();
    }
    let g = c.ledger().genesis_id();
    let ds = headers(0x0062_0004, sha256d(&doge_genesis()), 3, G - 300, 0x40);
    let ls = headers(0x2000_0000, ltc_cp, 3, G - 500, 0x60);
    let mut relay = vec![batch(DOGE, &ds)];
    if ltc {
        relay.push(batch(LTC, &ls));
    }
    let qpow = |aux: [u8; 32], t: &U320| Built {
        seal: Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(2, TreasuryParams::dev().quantus_rewards_preimage), aux, &t.to_be_bytes().unwrap(), 1 << 20).unwrap()),
        anchors: vec![],
    };
    let (b1, _) = submit(&mut c, g, QPOW, G + 60, relay, &[], qpow).unwrap();
    Net { c, b1, doge: sha256d(&ds[2]), ltc: if ltc { sha256d(&ls[2]) } else { ltc_cp } }
}

fn lock(height: u64, free_parents: bool) -> Option<AuxLock> {
    Some(AuxLock { height, free_parents })
}

/// A merge-mined Dogecoin block on `prev` paying `pay`: its header and coinbase.
fn doge_block(prev: [u8; 32], pay: Vec<(u64, Vec<u8>)>) -> ([u8; 80], Vec<u8>) {
    let cb = coinbase(DOGE_CP + 4, None, &pay);
    (header80(0x0062_0104, prev, sha256d(&cb), G + 30, REG, None), cb)
}

fn cochild(t: &Tree, block: &([u8; 80], Vec<u8>)) -> AnchorProof {
    let index = t.slot(DOGE_AUX_CHAIN_ID);
    AnchorProof::CoChild { chain: DOGE, child_header: block.0, chain_index: index, chain_branch: t.branch(index), child_coinbase: block.1.clone(), coinbase_branch: vec![] }
}

fn vacant(t: &Tree, leaf: SlotLeaf) -> AnchorProof {
    AnchorProof::Vacant { chain: DOGE, leaf, chain_branch: t.branch(t.slot(DOGE_AUX_CHAIN_ID)) }
}

/// A Scrypt seal over `tree`: under an LTC parent on `prev` paying `pay`, or (None) under a
/// free parent paying its miner.
fn seal(tgt: &U320, parent: Option<([u8; 32], Vec<(u64, Vec<u8>)>)>, tree: &Tree, version: u32) -> Seal {
    Seal::ScryptAuxPow(match parent {
        Some((prev, pay)) => auxpow(coinbase(LTC_CP + 4, tree.mm(), &pay), tree, version, prev, tgt),
        None => auxpow(coinbase(77, tree.mm(), &[(1_000, miner())]), tree, version, [0xAA; 32], tgt),
    })
}

fn ltc_pay() -> Vec<(u64, Vec<u8>)> {
    vec![(50_000, ltc_treasury())]
}

fn doge_pay() -> Vec<(u64, Vec<u8>)> {
    vec![(50_000, doge_treasury())]
}

#[test]
fn dogecoin_takes_a_fixed_slot_next_to_z0() {
    // Both slots come from one nonce, so their distance depends only on the chain ids:
    // with z0's id 0x7A30 Dogecoin shares z0's slot at depth 1 and sits 2 further at depth 2.
    for nonce in 0..64 {
        assert_eq!(expected_chain_index(nonce, Z0_ID, 1), expected_chain_index(nonce, DOGE_AUX_CHAIN_ID, 1));
        assert_eq!((expected_chain_index(nonce, Z0_ID, 2) + 2) % 4, expected_chain_index(nonce, DOGE_AUX_CHAIN_ID, 2));
    }
}

#[test]
fn before_the_lock_every_rule_is_the_old_one() {
    let mut n = net(registry(REG, G - 3600, REG), lock(100, true), true);
    let (doge, ltc) = (n.doge, n.ltc);
    // An LTC parent with an undeclared Dogecoin block paying the miner: valid before the lock.
    let hidden = doge_block(doge, vec![(50_000, miner())]);
    submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, LTC)], |aux, t| Built {
        seal: seal(t, Some((ltc, ltc_pay())), &with_doge(aux, sha256d(&hidden.0)), 0x2000_0000),
        anchors: vec![AnchorProof::Parent { chain: LTC }],
    })
    .unwrap();
    // A co-child alone, and a vacancy proof, are refused.
    let good = doge_block(doge, doge_pay());
    let r = submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(1, DOGE)], |aux, t| {
        let tree = with_doge(aux, sha256d(&good.0));
        Built { seal: seal(t, None, &tree, 0x2000_0000), anchors: vec![cochild(&tree, &good)] }
    });
    assert_eq!(err(r), AnchorError::NoParent);
    let r = submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, LTC)], |aux, t| {
        let tree = Tree::find(2, &[(Z0_ID, aux), (FREE_ODD, [5; 32])], |t| t.slot(FREE_ODD) / 2 == t.slot(DOGE_AUX_CHAIN_ID) / 2);
        Built { seal: seal(t, Some((ltc, ltc_pay())), &tree, 0x2000_0000), anchors: vec![AnchorProof::Parent { chain: LTC }, vacant(&tree, SlotLeaf::Empty)] }
    });
    assert_eq!(err(r), AnchorError::VacantBeforeLock);
}

#[test]
fn hidden_dogecoin_under_an_anchor_parent_is_refused() {
    let mut n = net(registry(REG, G - 3600, REG), lock(2, true), true);
    let (doge, ltc) = (n.doge, n.ltc);
    let parent = || Some((ltc, ltc_pay()));
    let p = AnchorProof::Parent { chain: LTC };
    let pd = [(0, LTC), (1, DOGE)];
    // z0 alone, and z0 + a declared Dogecoin co-child paying its treasury.
    submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, LTC)], |aux, t| Built { seal: seal(t, parent(), &solo(aux), 0x2000_0000), anchors: vec![p.clone()] }).unwrap();
    let good = doge_block(doge, doge_pay());
    submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &pd, |aux, t| {
        let tree = with_doge(aux, sha256d(&good.0));
        Built { seal: seal(t, parent(), &tree, 0x2000_0000), anchors: vec![p.clone(), cochild(&tree, &good)] }
    })
    .unwrap();
    // The same Dogecoin block undeclared, paying the miner.
    let hidden = doge_block(doge, vec![(50_000, miner())]);
    let r = submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, LTC)], |aux, t| Built {
        seal: seal(t, parent(), &with_doge(aux, sha256d(&hidden.0)), 0x2000_0000),
        anchors: vec![p.clone()],
    });
    assert_eq!(err(r), AnchorError::HiddenChild(DOGE));
    // Declared but underpaying its treasury.
    let r = submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &pd, |aux, t| {
        let tree = with_doge(aux, sha256d(&hidden.0));
        Built { seal: seal(t, parent(), &tree, 0x2000_0000), anchors: vec![p.clone(), cochild(&tree, &hidden)] }
    });
    assert_eq!(err(r), AnchorError::Underpaid { paid: 0, required: 50_000 });
    // Shown vacant with the Dogecoin header itself in the slot.
    let r = submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, LTC)], |aux, t| {
        let tree = with_doge(aux, sha256d(&hidden.0));
        Built { seal: seal(t, parent(), &tree, 0x2000_0000), anchors: vec![p.clone(), vacant(&tree, SlotLeaf::Header(hidden.0))] }
    });
    assert_eq!(err(r), AnchorError::SlotHoldsChain(DOGE));
    // A Dogecoin parent does not excuse a second Dogecoin block in its own tree.
    let r = submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, DOGE)], |aux, t| {
        let tree = with_doge(aux, sha256d(&hidden.0));
        Built { seal: Seal::ScryptAuxPow(auxpow(coinbase(DOGE_CP + 4, tree.mm(), &doge_pay()), &tree, 0x0062_0004, doge, t)), anchors: vec![AnchorProof::Parent { chain: DOGE }] }
    });
    assert_eq!(err(r), AnchorError::HiddenChild(DOGE));
    // The Dogecoin parent alone stays valid.
    submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, DOGE)], |aux, t| {
        let tree = solo(aux);
        Built { seal: Seal::ScryptAuxPow(auxpow(coinbase(DOGE_CP + 4, tree.mm(), &doge_pay()), &tree, 0x0062_0004, doge, t)), anchors: vec![AnchorProof::Parent { chain: DOGE }] }
    })
    .unwrap();
}

#[test]
fn free_children_need_nothing_unless_they_sit_next_to_dogecoin() {
    let mut n = net(registry(REG, G - 3600, REG), lock(2, true), true);
    let ltc = n.ltc;
    let free_header = header80(FREE_ON_DOGE << 16 | 0x104, [7; 32], [8; 32], G, REG, None);
    let mut time = G + 120;
    let mut with = |depth: u32, id: u32, leaf: [u8; 32], want: fn(&Tree) -> bool, proof: Option<SlotLeaf>| {
        time += 1;
        submit(&mut n.c, n.b1, SCRYPT, time, vec![], &[(0, LTC)], move |aux, t| {
            let tree = Tree::find(depth, &[(Z0_ID, aux), (id, leaf)], want);
            let mut anchors = vec![AnchorProof::Parent { chain: LTC }];
            anchors.extend(proof.map(|l| vacant(&tree, l)));
            Built { seal: seal(t, Some((ltc, ltc_pay())), &tree, 0x2000_0000), anchors }
        })
    };
    let any: fn(&Tree) -> bool = |_| true;
    let z0_pair: fn(&Tree) -> bool = |t| t.slot(FREE_ODD) / 2 == t.slot(Z0_ID) / 2;
    let doge_pair: fn(&Tree) -> bool = |t| t.slot(FREE_ODD) / 2 == t.slot(DOGE_AUX_CHAIN_ID) / 2;
    // Depth 1: Dogecoin's slot is z0's. Depth 2 with the child in z0's pair: z0's branch shows
    // Dogecoin's pair empty. No proof either way, and a proof there is refused.
    with(1, FREE_ODD, [5; 32], any, None).unwrap();
    with(2, FREE_ODD, [5; 32], z0_pair, None).unwrap();
    assert_eq!(err(with(1, FREE_ODD, [5; 32], any, Some(SlotLeaf::Empty))), AnchorError::VacantSlot);
    assert_eq!(err(with(2, FREE_ODD, [5; 32], z0_pair, Some(SlotLeaf::Empty))), AnchorError::VacantSlot);
    // The child next to Dogecoin's empty slot: the seal shows the slot empty.
    assert_eq!(err(with(2, FREE_ODD, [5; 32], doge_pair, None)), AnchorError::HiddenChild(DOGE));
    with(2, FREE_ODD, [5; 32], doge_pair, Some(SlotLeaf::Empty)).unwrap();
    // The child on Dogecoin's slot: the seal shows its header, which has its own chain id.
    let leaf = sha256d(&free_header);
    assert_eq!(err(with(2, FREE_ON_DOGE, leaf, any, None)), AnchorError::HiddenChild(DOGE));
    assert_eq!(err(with(2, FREE_ON_DOGE, leaf, any, Some(SlotLeaf::Empty))), AnchorError::VacantSlot);
    assert_eq!(err(with(2, FREE_ON_DOGE, [5; 32], any, Some(SlotLeaf::Header(free_header)))), AnchorError::VacantSlot);
    with(2, FREE_ON_DOGE, leaf, any, Some(SlotLeaf::Header(free_header))).unwrap();
}

#[test]
fn one_commitment_only() {
    // A second marker is refused at every height (the seal's own rule).
    let aux = [0x11; 32];
    let t = solo(aux);
    let mut cb = coinbase(1, t.mm(), &[(1, miner())]);
    let at = cb.windows(4).position(|w| w == [0xfa, 0xbe, 0x6d, 0x6d]).unwrap();
    let mut second = cb[at..at + 44].to_vec();
    second[4] ^= 1;
    // Swap the tag for the second marker: the scriptSig stays within 100 bytes.
    let tag = cb.windows(12).position(|w| w == b"z0-lock-test").unwrap();
    cb.drain(tag..tag + 12);
    cb[4 + 1 + 36] += 32;
    for (k, b) in second.into_iter().enumerate() {
        cb.insert(at + 44 + k, b);
    }
    let a = auxpow(cb, &t, 0x2000_0000, [0xAA; 32], &U320::pow2(255));
    assert_eq!(a.check_with(&aux, Z0_ID, &U320::pow2(255), PowHash::Scrypt), Err(AuxPowError::MultipleMarkers));
    // A Dogecoin block cannot hide behind a markerless (legacy) root at the start of the
    // scriptSig: once a marker is there, Dogecoin reads the root right after it.
    let doge = doge_block([0x44; 32], vec![(1, miner())]);
    let mut script = vec![0x01, 0x05];
    let mut root = sha256d(&doge.0);
    root.reverse();
    script.extend_from_slice(&root);
    script.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    let mut zr = solo(aux).root();
    zr.reverse();
    script.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]);
    script.extend_from_slice(&zr);
    script.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    let mut tx = vec![1, 0, 0, 0, 1];
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(script.len() as u8);
    tx.extend_from_slice(&script);
    tx.extend_from_slice(&[0xff; 4]);
    tx.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0x51, 0, 0, 0, 0]);
    let h = header80(0x2000_0000, [0xAA; 32], sha256d(&tx), G, REG, None);
    let legacy = AuxPow { coinbase_tx: tx, coinbase_branch: vec![], chain_branch: vec![], chain_index: 0, parent_header: h };
    assert!(legacy.check_native(&sha256d(&doge.0), DOGE_AUX_CHAIN_ID, &U320::pow2(256), PowHash::Scrypt).is_err());
    assert!(legacy.check_native(&aux, Z0_ID, &U320::pow2(256), PowHash::Scrypt).is_ok());
}

#[test]
fn dogecoin_alone_under_a_free_parent() {
    // LTC needs far more work than z0 here, and its relayed tip is recent.
    let mut n = net(registry(HARD, G - 3600, REG), lock(2, true), false);
    let doge = n.doge;
    let good = doge_block(doge, doge_pay());
    let alone = |version: u32, block: &([u8; 80], Vec<u8>)| {
        let block = block.clone();
        move |aux: [u8; 32], t: &U320| {
            let tree = with_doge(aux, sha256d(&block.0));
            Built { seal: seal(t, None, &tree, version), anchors: vec![cochild(&tree, &block)] }
        }
    };
    // The parent pays its miner, Dogecoin its treasury.
    let (b2, _) = submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(1, DOGE)], alone(0x2000_0000, &good)).unwrap();
    // Dogecoin underpaying, and a parent that is a Dogecoin block (its chain id).
    let bad = doge_block(doge, vec![(50_000, miner())]);
    assert_eq!(err(submit(&mut n.c, b2, SCRYPT, G + 180, vec![], &[(1, DOGE)], alone(0x2000_0000, &bad))), AnchorError::Underpaid { paid: 0, required: 50_000 });
    assert_eq!(err(submit(&mut n.c, b2, SCRYPT, G + 180, vec![], &[(1, DOGE)], alone(0x0062_0004, &good))), AnchorError::HiddenParent(DOGE));
    // No anchor at all.
    let r = submit(&mut n.c, b2, SCRYPT, G + 180, vec![], &[], |aux, t| Built { seal: seal(t, None, &solo(aux), 0x2000_0000), anchors: vec![] });
    assert_eq!(err(r), AnchorError::Missing);

    // LTC blocks as easy as z0's: any free parent could be one.
    let mut n = net(registry(REG, G - 3600, REG), lock(2, true), true);
    let good = doge_block(n.doge, doge_pay());
    assert_eq!(err(submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(1, DOGE)], alone(0x2000_0000, &good))), AnchorError::HiddenParent(LTC));
    // An LTC tip older than max_tip_age: the floor bounds it (here hard, so the parent is free).
    let mut n = net(registry(REG, G - 20_000, HARD), lock(2, true), false);
    let good = doge_block(n.doge, doge_pay());
    submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(1, DOGE)], alone(0x2000_0000, &good)).unwrap();
    // Without free parents a co-child alone still needs a parent anchor.
    let mut n = net(registry(HARD, G - 3600, REG), lock(2, false), false);
    let good = doge_block(n.doge, doge_pay());
    assert_eq!(err(submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(1, DOGE)], alone(0x2000_0000, &good))), AnchorError::NoParent);
}

#[test]
fn the_lock_is_set_once_before_the_first_block() {
    let lp = ChainParams { chain_id: [0x35; 32], protocol_version: 1, validation_tag: [0x46; 32], anchor_window: 100, payment_window: 100 };
    let mut c = Chain::new(lp, work_params(), Box::new(NoProofs), Box::new(ZeroRewards)).unwrap();
    assert!(c.set_aux_lock(AuxLock { height: 5, free_parents: true }).is_err(), "needs anchoring");
    c.set_anchoring(registry(REG, G - 3600, REG)).unwrap();
    assert!(c.set_aux_lock(AuxLock { height: 0, free_parents: true }).is_err());
    c.set_aux_lock(AuxLock { height: 5, free_parents: true }).unwrap();
    assert!(c.set_aux_lock(AuxLock { height: 6, free_parents: true }).is_err());
    assert_eq!(c.aux_lock(), Some(AuxLock { height: 5, free_parents: true }));
}

#[test]
fn vacant_proofs_round_trip_and_stay_out_of_the_header() {
    let s = AnchorSection {
        relay: vec![],
        anchors: vec![
            AnchorProof::Parent { chain: 1 },
            AnchorProof::Vacant { chain: DOGE, leaf: SlotLeaf::Empty, chain_branch: vec![[1; 32], [2; 32]] },
            AnchorProof::Vacant { chain: DOGE, leaf: SlotLeaf::Header([9; 80]), chain_branch: vec![] },
        ],
    };
    assert_eq!(AnchorSection::from_bytes(&s.to_bytes()), Some(s.clone()));
    assert_eq!(s.declarations(), vec![(0, 1)]);
    let mut parent_only = s.clone();
    parent_only.anchors.truncate(1);
    assert_eq!(parent_only.digest(), s.digest(), "templates do not change");
    let mut bytes = s.to_bytes();
    let at = bytes.len() - 82;
    assert_eq!(bytes[at], 1);
    bytes[at] = 2;
    assert_eq!(AnchorSection::from_bytes(&bytes), None, "unknown leaf form");
}

#[test]
fn by_default_a_cochild_alone_is_refused() {
    let l = AuxLock { height: 2, ..AuxLock::default() };
    assert!(!l.free_parents);
    let mut n = net(registry(REG, G - 3600, REG), Some(l), true);
    let (doge, ltc) = (n.doge, n.ltc);
    let good = doge_block(doge, doge_pay());
    let r = submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(1, DOGE)], |aux, t| {
        let tree = with_doge(aux, sha256d(&good.0));
        Built { seal: seal(t, None, &tree, 0x2000_0000), anchors: vec![cochild(&tree, &good)] }
    });
    assert_eq!(err(r), AnchorError::NoParent);
    // z0 + Dogecoin as the parent, and an LTC parent with the Dogecoin co-child.
    submit(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, DOGE)], |aux, t| {
        let tree = solo(aux);
        Built { seal: Seal::ScryptAuxPow(auxpow(coinbase(DOGE_CP + 4, tree.mm(), &doge_pay()), &tree, 0x0062_0004, doge, t)), anchors: vec![AnchorProof::Parent { chain: DOGE }] }
    })
    .unwrap();
    submit(&mut n.c, n.b1, SCRYPT, G + 121, vec![], &[(0, LTC), (1, DOGE)], |aux, t| {
        let tree = with_doge(aux, sha256d(&good.0));
        Built { seal: seal(t, Some((ltc, ltc_pay())), &tree, 0x2000_0000), anchors: vec![AnchorProof::Parent { chain: LTC }, cochild(&tree, &good)] }
    })
    .unwrap();
}

#[test]
fn relayed_copies_must_carry_the_seal_the_miner_made() {
    let mut n = net(registry(REG, G - 3600, REG), lock(2, true), true);
    let ltc = n.ltc;
    let doge_pair: fn(&Tree) -> bool = |t| t.slot(FREE_ODD) / 2 == t.slot(DOGE_AUX_CHAIN_ID) / 2;
    let (header, honest, body) = build(&mut n.c, n.b1, SCRYPT, G + 120, vec![], &[(0, LTC)], |aux, t| {
        let tree = Tree::find(2, &[(Z0_ID, aux), (FREE_ODD, [5; 32])], doge_pair);
        Built { seal: seal(t, Some((ltc, ltc_pay())), &tree, 0x2000_0000), anchors: vec![AnchorProof::Parent { chain: LTC }, vacant(&tree, SlotLeaf::Empty)] }
    })
    .unwrap();
    let section = honest.anchors.clone().unwrap();
    let copy = |anchors: Vec<AnchorProof>| BlockSeal { seal: honest.seal.clone(), anchors: Some(AnchorSection { relay: vec![], anchors }) };
    let junk = AnchorProof::Vacant { chain: DOGE, leaf: SlotLeaf::Empty, chain_branch: vec![] };
    // Vacant proofs are outside the block key: one swapped for junk, or the list reordered, keeps it.
    let extra = copy(vec![section.anchors[0].clone(), junk]);
    let swapped = copy(vec![section.anchors[1].clone(), section.anchors[0].clone()]);
    for bad in [&extra, &swapped] {
        assert_eq!(bad.anchors.as_ref().unwrap().digest(), section.digest());
    }
    assert!(!swapped.anchors.as_ref().unwrap().is_canonical());
    assert!(matches!(n.c.check_seal(&header, &extra, G + 120), Err(ChainError::Anchor(AnchorError::VacantSlot))));
    assert!(matches!(n.c.check_seal(&header, &swapped, G + 120), Err(ChainError::Anchor(AnchorError::NotCanonical))));
    // Sync and submitblock connect through submit_block: the same order rule there.
    assert!(matches!(n.c.submit_block(&header, &swapped, body.clone(), vec![], G + 120), Err(ChainError::Anchor(AnchorError::NotCanonical))));
    // The miner's copy still passes after them, and connects.
    n.c.check_seal(&header, &honest, G + 120).unwrap();
    n.c.submit_block(&header, &honest, body, vec![], G + 120).unwrap();
    // A junk vacant proof before the lock fails the seal check too.
    let mut m = net(registry(REG, G - 3600, REG), lock(100, true), true);
    let ltc = m.ltc;
    let (header, honest, _) = build(&mut m.c, m.b1, SCRYPT, G + 120, vec![], &[(0, LTC)], |aux, t| Built { seal: seal(t, Some((ltc, ltc_pay())), &solo(aux), 0x2000_0000), anchors: vec![AnchorProof::Parent { chain: LTC }] }).unwrap();
    let extra = BlockSeal { seal: honest.seal.clone(), anchors: Some(AnchorSection { relay: vec![], anchors: vec![AnchorProof::Parent { chain: LTC }, AnchorProof::Vacant { chain: DOGE, leaf: SlotLeaf::Empty, chain_branch: vec![] }] }) };
    assert!(matches!(m.c.check_seal(&header, &extra, G + 120), Err(ChainError::Anchor(AnchorError::VacantBeforeLock))));
    m.c.check_seal(&header, &honest, G + 120).unwrap();
}
