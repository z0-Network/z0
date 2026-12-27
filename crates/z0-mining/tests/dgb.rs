//! DigiByte against real mainnet data (`vectors/dgb-mainnet-headers.txt`: 300 consecutive
//! headers, heights 24,653,701..24,654,000, from digiexplorer.info on 2026-11-30, each header's
//! SHA256d equal to the explorer's block id):
//! - all five algorithms: every header's work hash meets its own `bits` (a wrong hash function
//!   passes with probability about 2^-60 per header);
//! - MultiShield V4: with the first 100 headers as checkpoint history, each of the next 200
//!   gets exactly its real `bits` from the relay rule, and passes the median-time rule;
//! - a z0 SHA256d seal anchored on the real DigiByte tip (parent position), and refusals.

use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::anchor::{AnchorProof, AnchorSection, BlockSeal};
use z0_mining::auxpow::{expected_chain_index, AuxPow, PowHash};
use z0_mining::header::sha256d;
use z0_mining::parents::{push_script_num, ProofFamily};
use z0_mining::registry::*;
use z0_mining::relay::{compact_to_target, DgbAlgo, RelayBatch, RelayError, RelayStore, RELAY_LOOKBACK};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{AnchorError, Chain, ChainError, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const ODO: u32 = 864_000;
const RULE: DifficultyRule = DifficultyRule::MultiShield { pow_limit: 0x1e0f_ffff, averaging_interval: 10, algo_spacing: 75, max_adjust_up: 8, max_adjust_down: 16, local_adjust: 4 };
const DGB: u8 = 1;
const CP: usize = 99;

fn headers() -> Vec<(u64, [u8; 80])> {
    include_str!("../vectors/dgb-mainnet-headers.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (h, raw) = l.split_once(' ').unwrap();
            (h.parse().unwrap(), hex::decode(raw).unwrap().try_into().unwrap())
        })
        .collect()
}

fn field(raw: &[u8; 80], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())
}

#[test]
fn all_five_algorithms_meet_real_mainnet_targets() {
    let hs = headers();
    assert_eq!(hs.len(), 300);
    let mut seen = std::collections::HashMap::new();
    for (i, (height, raw)) in hs.iter().enumerate() {
        if i > 0 {
            assert_eq!(raw[4..36], sha256d(&hs[i - 1].1), "consecutive");
            assert_eq!(*height, hs[i - 1].0 + 1);
        }
        let algo = DgbAlgo::from_version(field(raw, 0)).unwrap();
        let pow = algo.pow_hash(raw, ODO).unwrap();
        let target = compact_to_target(field(raw, 72)).unwrap();
        assert!(U320::from_le_bytes(&pow) <= target, "height {height}: {algo:?} work hash above its target");
        // A wrong function (or key) misses by a mile: the same header under another algo fails.
        let other = if algo == DgbAlgo::Qubit { DgbAlgo::Skein } else { DgbAlgo::Qubit };
        assert!(U320::from_le_bytes(&other.pow_hash(raw, ODO).unwrap()) > target);
        *seen.entry(format!("{algo:?}")).or_insert(0) += 1;
    }
    assert_eq!(seen.len(), 5, "every active algo is in the window: {seen:?}");
    for algo in ["Sha256d", "Scrypt", "Skein", "Qubit", "Odocrypt"] {
        assert!(seen[algo] >= 50, "{seen:?}");
    }
    // Odo keys change every 10 days: a wrong shapechange interval breaks Odo headers.
    let (_, odo) = hs.iter().find(|(_, r)| DgbAlgo::from_version(field(r, 0)) == Some(DgbAlgo::Odocrypt)).unwrap();
    let t = compact_to_target(field(odo, 72)).unwrap();
    assert!(U320::from_le_bytes(&DgbAlgo::Odocrypt.pow_hash(odo, ODO / 2 + 7).unwrap()) > t);
}

fn chain_entry(hs: &[(u64, [u8; 80])], cp: usize) -> AnchorChain {
    let (height, raw) = hs[cp];
    AnchorChain {
        id: DGB,
        name: "DigiByte".into(),
        ticker: "DGB".into(),
        families: vec![ProofFamily::Sha256dAuxPow, ProofFamily::ScryptAuxPow],
        positions: Positions { parent: true, cochild: None },
        activation: 0,
        deactivation: None,
        format: HeaderFormat::DgbMultiAlgo { odo_interval: ODO },
        difficulty: RULE,
        checkpoint: RelayCheckpoint {
            hash: sha256d(&raw),
            height,
            time: field(&raw, 68) as u64,
            bits: field(&raw, 72),
            version: field(&raw, 0),
            cumulative_work: U320::from_u64(1),
            next_difficulty: None,
            history: hs[..cp].iter().map(|(h, r)| AncestorInfo { height: *h, time: field(r, 68) as u64, bits: field(r, 72), version: field(r, 0) }).collect(),
        },
        freshness_n: 20,
        max_tip_age: 7200,
        floor_target: compact_to_target(0x1e0f_ffff).unwrap(),
        max_headers_per_block: 256,
        treasury: AnchorTreasury { script: TreasuryParams::dev().sha256d_script, share_ppm: 1_000_000, reduced: None, subsidy: None },
        bip34: true,
    }
}

#[test]
fn multishield_v4_reproduces_200_real_bits() {
    let hs = headers();
    let entry = chain_entry(&hs, CP);
    let params = AnchorParams { chains: vec![entry.clone()], required_from: 0, dev_qpow_unanchored: false };
    params.validate(0x7A30).unwrap();
    let mut store = RelayStore::new(&params);
    let mut work = store.get(DGB, &entry.checkpoint.hash).unwrap().work;
    for (height, raw) in &hs[CP + 1..] {
        let prev: [u8; 32] = raw[4..36].try_into().unwrap();
        assert_eq!(store.required_bits(&entry, &prev, field(raw, 0), Some(field(raw, 68) as u64)), Ok(field(raw, 72)), "height {height}");
        store.prevalidate(&entry, raw).unwrap_or_else(|e| panic!("height {height}: {e:?}"));
        let w = store.get(DGB, &sha256d(raw)).unwrap().work;
        assert!(w > work, "chain work grows");
        work = w;
    }
    // Tampering: wrong bits, missing work.
    let (_, last) = hs[CP + 1];
    let mut bad = last;
    bad[72..76].copy_from_slice(&(field(&last, 72) + 1).to_le_bytes());
    let mut fresh = RelayStore::new(&params);
    assert!(matches!(fresh.prevalidate(&entry, &bad), Err(RelayError::WrongBits { .. })));
    let mut bad = last;
    bad[79] ^= 0x55;
    assert_eq!(fresh.prevalidate(&entry, &bad), Err(RelayError::InsufficientWork));
    // Without the history MultiShield cannot be computed (no silent default).
    let mut thin = entry.clone();
    thin.checkpoint.history.clear();
    let thin_params = AnchorParams { chains: vec![thin.clone()], required_from: 0, dev_qpow_unanchored: false };
    assert!(matches!(RelayStore::new(&thin_params).prevalidate(&thin, &last), Err(RelayError::MissingAncestor(_))));
}

#[test]
fn the_search_for_an_algorithm_ends_at_the_lookback() {
    let hs = headers();
    let mut entry = chain_entry(&hs, CP);
    let cp = entry.checkpoint.clone();
    let algo = DgbAlgo::ACTIVE.into_iter().find(|a| DgbAlgo::from_version(cp.version) != Some(*a)).unwrap();
    let version = 0x2000_0000 | algo.version_bits();
    // The real ancestors, all moved to another algorithm; one block of `algo` far below.
    for a in &mut entry.checkpoint.history {
        if DgbAlgo::from_version(a.version) == Some(algo) {
            a.version = cp.version;
        }
    }
    let bits_with = |height: u64| {
        let mut e = entry.clone();
        e.checkpoint.history.push(AncestorInfo { height, time: cp.time - 15 * (cp.height - height), bits: cp.bits, version });
        let params = AnchorParams { chains: vec![e.clone()], required_from: 0, dev_qpow_unanchored: false };
        RelayStore::new(&params).required_bits(&e, &cp.hash, version, None)
    };
    assert!(bits_with(cp.height - RELAY_LOOKBACK + 1).is_ok());
    assert_eq!(bits_with(cp.height - RELAY_LOOKBACK), Err(RelayError::MissingAncestor(0)));
}

// ---------- a z0 seal anchored on the real DigiByte tip ----------

struct AnyProof;
impl PaymentProofVerifier for AnyProof {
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

fn coinbase(height: u64, root: [u8; 32]) -> Vec<u8> {
    let mut script = Vec::new();
    push_script_num(&mut script, height as i64);
    script.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]);
    let mut r = root;
    r.reverse();
    script.extend_from_slice(&r);
    script.extend_from_slice(&1u32.to_le_bytes());
    script.extend_from_slice(&0u32.to_le_bytes());
    let spk = TreasuryParams::dev().sha256d_script;
    let mut tx = vec![1, 0, 0, 0, 1];
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(script.len() as u8);
    tx.extend_from_slice(&script);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(1);
    tx.extend_from_slice(&72_000_000_000u64.to_le_bytes());
    tx.push(spk.len() as u8);
    tx.extend_from_slice(&spk);
    tx.extend_from_slice(&[0; 4]);
    tx
}

#[test]
fn z0_seal_anchored_on_the_real_digibyte_tip() {
    let hs = headers();
    let entry = chain_entry(&hs, CP);
    let (tip_height, tip_raw) = hs[299];
    let tip_time = field(&tip_raw, 68) as u64;
    let g = tip_time - 120;
    let wp = WorkParams {
        genesis_time: g,
        families: vec![FamilyParams { family: ProofFamily::Sha256dAuxPow, initial_target: U320::pow2(251), easiest_target: U320::pow2(255) }],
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
    let lp = ChainParams { chain_id: [0x36; 32], protocol_version: 1, validation_tag: [0x47; 32], anchor_window: 100, payment_window: 100 };
    let mut c = Chain::new(lp, wp, Box::new(AnyProof), Box::new(ZeroRewards)).unwrap();
    c.set_anchoring(AnchorParams { chains: vec![entry], required_from: 0, dev_qpow_unanchored: false }).unwrap();
    let gid = c.ledger().genesis_id();
    let relay = vec![RelayBatch { chain: DGB, headers: hs[CP + 1..].iter().map(|(_, r)| r.to_vec()).collect() }];
    let tip = sha256d(&tip_raw);
    let required = c.relay_required_bits(DGB, &[0; 32], 0x200);
    assert_eq!(required, None, "unknown parent");

    let mine = |c: &mut Chain, relay: Vec<RelayBatch>, version: u32, bits: Option<u32>| -> Result<([u8; 64], Submitted), ChainError> {
        let time = tip_time + 30;
        let mut body = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[0x5B; 64]], payments: vec![], reward_openings: vec![], aggregate: None };
        let parent = c.ledger().tip_id();
        let header = c.template_anchored(&parent, 0, &body, &[], &relay, &[(0, DGB)], time)?;
        body.header_commitment = header.commitment();
        let aux = header.aux_hash();
        assert_eq!(expected_chain_index(0, 0x7A30, 0), 0);
        let cb = coinbase(tip_height + 1, aux);
        // A share-grade DigiByte SHA256d header on the real tip with MultiShield's exact bits.
        let mut ph = [0u8; 80];
        ph[0..4].copy_from_slice(&version.to_le_bytes());
        ph[4..36].copy_from_slice(&tip);
        ph[36..68].copy_from_slice(&sha256d(&cb));
        ph[68..72].copy_from_slice(&(time as u32).to_le_bytes());
        // The tip is only relayed by this very block, so compute the bits from a scratch store.
        let bits = bits.unwrap_or_else(|| {
            let e = chain_entry(&hs, CP);
            let p = AnchorParams { chains: vec![e.clone()], required_from: 0, dev_qpow_unanchored: false };
            let mut s = RelayStore::new(&p);
            hs[CP + 1..].iter().for_each(|(_, r)| {
                s.prevalidate(&e, r).unwrap();
            });
            s.required_bits(&e, &tip, version, Some(time)).unwrap()
        });
        ph[72..76].copy_from_slice(&bits.to_le_bytes());
        let target = header.target_value();
        for n in 0u32.. {
            ph[76..80].copy_from_slice(&n.to_le_bytes());
            if U320::from_le_bytes(&PowHash::Sha256d.hash(&ph)) <= target {
                break;
            }
        }
        let seal = Seal::AuxPow(AuxPow { coinbase_tx: cb, coinbase_branch: vec![], chain_branch: vec![], chain_index: 0, parent_header: ph });
        let section = AnchorSection { relay, anchors: vec![AnchorProof::Parent { chain: DGB }] };
        c.submit_block(&header, &BlockSeal { seal, anchors: Some(section) }, body, vec![], time)
    };
    // A scrypt-algo DGB parent for a SHA256d seal is refused; so are wrong bits.
    assert_eq!(mine(&mut c, relay.clone(), 0x2000_0002, None), Err(ChainError::Anchor(AnchorError::ParentVersion)));
    assert!(matches!(mine(&mut c, relay.clone(), 0x2000_0202, Some(0x1d00_ffff)), Err(ChainError::Anchor(AnchorError::WrongBits { .. }))));
    // The real tip, SHA256d algo, exact bits: valid (a share; DGB's own target is not met).
    let (id, how) = mine(&mut c, relay, 0x2000_0202, None).unwrap();
    assert_eq!(how, Submitted::Extended);
    assert_eq!(c.relay_tip(&id, DGB).unwrap().0, tip);
    assert_eq!(c.relay_tip(&gid, DGB).unwrap().0, sha256d(&hs[CP].1));
}
