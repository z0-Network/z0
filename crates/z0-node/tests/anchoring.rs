//! z0d with parent anchoring (network.json `anchoring`): the header feed, anchored templates,
//! an LTC-parent Scrypt block with a DOGE co-child through the RPC, refusal of a co-child
//! alone and of a fake anchor, replay, and recovery of an anchored lane after a full stall.
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::json;
use z0_mining::anchor::{AnchorProof, AnchorSection, BlockSeal};
use z0_mining::auxpow::{expected_chain_index, merkle_root, AuxPow, PowHash};
use z0_mining::header::sha256d;
use z0_mining::parents::{push_script_num, ProofFamily};
use z0_mining::registry::DOGE_AUX_CHAIN_ID;
use z0_mining::relay::{compact_to_target, decode_batches};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::anchoring::*;
use z0_node::{rpc, Node};

/// Genesis a little before the wall clock: the RPC templates and `submitblock` use real time.
fn t0() -> u64 {
    static T: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *T.get_or_init(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 3000)
}
const REG: u32 = 0x207f_ffff;
const DOGE: u8 = ID_DOGE;
const LTC: u8 = ID_LTC;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-anchor-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn header80(version: u32, prev: [u8; 32], merkle: [u8; 32], time: u64, pow: bool) -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&version.to_le_bytes());
    h[4..36].copy_from_slice(&prev);
    h[36..68].copy_from_slice(&merkle);
    h[68..72].copy_from_slice(&(time as u32).to_le_bytes());
    h[72..76].copy_from_slice(&REG.to_le_bytes());
    if pow {
        let t = compact_to_target(REG).unwrap();
        for n in 0u32.. {
            h[76..80].copy_from_slice(&n.to_le_bytes());
            if U320::from_le_bytes(&PowHash::Scrypt.hash(&h)) <= t {
                break;
            }
        }
    }
    h
}

fn doge_checkpoint() -> [u8; 80] {
    doge_checkpoint_at(t0())
}

fn doge_checkpoint_at(t0: u64) -> [u8; 80] {
    header80(0x0062_0004, [0; 32], [2; 32], t0 - 3600, false)
}

fn display(h: [u8; 32]) -> String {
    let mut d = h;
    d.reverse();
    hex::encode(d)
}

/// Dev network with DOGE and LTC regtest-style anchors (treasury = the dev parent script, so
/// the network-wide SOAP rule and R5 agree) and the approved-set entries for DGB and Quantus.
fn params() -> z0_node::NetworkParams {
    params_at(t0())
}

fn params_at(t0: u64) -> z0_node::NetworkParams {
    let mut p = z0_node::NetworkParams::dev(t0);
    p.scrypt_target_bits = Some(250);
    let mut chains = approved_registry(0);
    for c in &mut chains {
        c.checkpoint.hash = display(sha256d(&doge_checkpoint_at(t0)));
        c.checkpoint.time = t0 - 3600;
        c.checkpoint.bits = format!("{REG:08x}");
        c.checkpoint.chainwork = "100".into();
        c.floor_bits = format!("{REG:08x}");
        c.checkpoint.next_difficulty = Some("020000".into());
    }
    for (i, height) in [(1, 5000), (3, 9000)] {
        let c = &mut chains[i];
        c.checkpoint.height = height;
        c.difficulty = DifficultyPins::Fixed { bits: format!("{REG:08x}") };
        c.treasury = TreasuryPins {
            address: None,
            address_kind: None,
            script_hex: Some(hex::encode(TreasuryParams::dev().sha256d_script)),
            share_ppm: 1_000_000,
            reduced: None,
            subsidy: Some(SubsidyPins { initial: 0, halving_interval: 0, tail: 100 }),
        };
    }
    p.anchoring = Some(AnchoringPins { required_from: 2, dev_qpow_unanchored: true, chains });
    p
}

fn coinbase(height: u64, mm: Option<([u8; 32], u32, u32)>, value: u64) -> Vec<u8> {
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
    let spk = TreasuryParams::dev().sha256d_script;
    let mut tx = vec![1, 0, 0, 0, 1];
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(script.len() as u8);
    tx.extend_from_slice(&script);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(1);
    tx.extend_from_slice(&value.to_le_bytes());
    tx.push(spk.len() as u8);
    tx.extend_from_slice(&spk);
    tx.extend_from_slice(&[0; 4]);
    tx
}

/// A Scrypt seal for commitment `aux` with a DOGE co-child on DOGE tip `doge_prev` at DOGE
/// height `h`, under an LTC parent on `ltc` (tip, next height), or a synthetic parent.
fn cochild_seal(aux: [u8; 32], target: &U320, ltc: Option<([u8; 32], u64)>, doge_prev: [u8; 32], h: u64, time: u64) -> (Seal, Vec<AnchorProof>) {
    let doge_cb = coinbase(h, None, 100);
    let doge_hdr = header80(0x0062_0104, doge_prev, sha256d(&doge_cb), time, false);
    let doge_hash = sha256d(&doge_hdr);
    // Depth 2: at depth 1 the two chain ids always share a slot (their difference is even).
    let depth = 2;
    let nonce = (0u32..).find(|&n| expected_chain_index(n, 0x7A30, depth) != expected_chain_index(n, DOGE_AUX_CHAIN_ID, depth)).unwrap();
    let (zi, di) = (expected_chain_index(nonce, 0x7A30, depth), expected_chain_index(nonce, DOGE_AUX_CHAIN_ID, depth));
    let mut leaves = [[0u8; 32]; 4];
    leaves[zi as usize] = aux;
    leaves[di as usize] = doge_hash;
    let pair = |a: [u8; 32], b: [u8; 32]| sha256d(&[a, b].concat());
    let upper = [pair(leaves[0], leaves[1]), pair(leaves[2], leaves[3])];
    let branch = |i: u32| vec![leaves[(i ^ 1) as usize], upper[((i >> 1) ^ 1) as usize]];
    let root = merkle_root(aux, &branch(zi), zi);
    let (ltc_prev, ltc_height) = ltc.unwrap_or(([0xAA; 32], 77));
    let parent_cb = coinbase(ltc_height, Some((root, 4, nonce)), 100);
    let mut parent = header80(0x2000_0000, ltc_prev, sha256d(&parent_cb), time, false);
    for n in 0u32.. {
        parent[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&PowHash::Scrypt.hash(&parent)) <= *target {
            break;
        }
    }
    let seal = Seal::ScryptAuxPow(AuxPow { coinbase_tx: parent_cb, coinbase_branch: vec![], chain_branch: branch(zi), chain_index: zi, parent_header: parent });
    let proof = AnchorProof::CoChild { chain: DOGE, child_header: doge_hdr, chain_index: di, chain_branch: branch(di), child_coinbase: doge_cb, coinbase_branch: vec![] };
    let parent = ltc.map(|_| AnchorProof::Parent { chain: LTC });
    (seal, parent.into_iter().chain([proof]).collect())
}

#[test]
fn doge_anchored_blocks_through_rpc_and_replay() {
    let d = dir("doge");
    let (node, _) = Node::open_with(&d, params()).unwrap();
    let node = Mutex::new(node);
    let call = |m: &str, p: serde_json::Value| rpc::handle(&node, &json!({"method": m, "params": p}));
    let state = call("getanchorstate", json!({}));
    assert_eq!(state["result"]["enabled"], true);
    assert_eq!(state["result"]["chains"][1]["lag_blocks"], json!(null), "no feed yet");
    // Nothing relayed: no Dogecoin co-child can be declared; SHA256d has no co-child chain.
    let r = call("getblocktemplate", json!({"family": "scrypt", "payout": "test"}))["result"].clone();
    assert_eq!(r["cochild_ready"], false);
    assert!(r["cochild_reason"].as_str().unwrap().contains("no DOGE header relayed"), "{r}");
    let r = call("getblocktemplate", json!({"family": "sha256d", "payout": "test"}))["result"].clone();
    assert_eq!((r["cochild_ready"].clone(), r["cochild_reason"].clone()), (json!(null), json!(null)));
    assert_eq!(state["result"]["chains"][1]["implemented"], true);
    assert_eq!(state["result"]["chains"][0]["implemented"], true, "DGB: all five algos");
    assert_eq!(state["result"]["chains"][2]["implemented"], true, "Quantus: storage-proof relay");
    assert_eq!(state["result"]["chains"][3]["ticker"], "LTC");

    // The DOGE header feed: three real (worked) headers, one fake.
    let mut prev = sha256d(&doge_checkpoint());
    let mut feed = Vec::new();
    for k in 0..3u64 {
        let h = header80(0x0062_0004, prev, [k as u8 + 9; 32], t0() - 300 + 60 * k, true);
        prev = sha256d(&h);
        feed.push(hex::encode(h));
    }
    let tip = prev;
    let mut fake = header80(0x0062_0004, tip, [1; 32], t0(), false);
    let t = compact_to_target(REG).unwrap();
    while U320::from_le_bytes(&PowHash::Scrypt.hash(&fake)) <= t {
        fake[79] = fake[79].wrapping_add(1);
    }
    feed.push(hex::encode(fake));
    let r = call("submitparentheaders", json!({"chain": DOGE, "headers_hex": feed}));
    assert_eq!(r["result"]["accepted"], 3);
    assert_eq!(r["result"]["refused"].as_array().unwrap().len(), 1);
    let mut ltc = sha256d(&doge_checkpoint());
    let mut feed = Vec::new();
    for k in 0..3u64 {
        let h = header80(0x2000_0000, ltc, [k as u8 + 0x30; 32], t0() - 400 + 150 * k, true);
        ltc = sha256d(&h);
        feed.push(hex::encode(h));
    }
    assert_eq!(call("submitparentheaders", json!({"chain": LTC, "headers_hex": feed}))["result"]["accepted"], 3);
    // Fed, not relayed yet: the relayed tip is the checkpoint, three blocks behind the feed.
    let doge = call("getanchorstate", json!({}))["result"]["chains"][1].clone();
    assert_eq!(doge["lag_blocks"], 3);
    assert!(doge["lag_seconds"].as_u64().unwrap() >= 3600 + 3000, "{doge}");

    // Block 1 (below required_from): an unanchored QPoW block carries the relay.
    let mine_qpow = |time: u64| {
        let t = node.lock().unwrap().template(ProofFamily::QuantusQpow, "test", time).unwrap();
        assert!(!t.relay.is_empty() || time > t0() + 60);
        let q = z0_qpow::mine(z0_qpow::test_header(1, TreasuryParams::dev().quantus_rewards_preimage), t.commitment, &t.target_be, 1 << 24).unwrap();
        let section = AnchorSection { relay: t.relay.clone(), anchors: vec![] };
        let bs = BlockSeal { seal: Seal::Qpow(q), anchors: (!section.is_empty()).then_some(section) };
        node.lock().unwrap().submit(&t.header.to_bytes(), &bs.to_bytes(), &t.body_bytes(), time).unwrap()
    };
    assert_eq!(mine_qpow(t0() + 60), Submitted::Extended);
    let state = call("getanchorstate", json!({}));
    assert_eq!(state["result"]["chains"][1]["tip_hash"], display(tip));
    assert_eq!(state["result"]["chains"][1]["tip_height"], 5003);
    assert_eq!(state["result"]["chains"][1]["pooled_headers"], 0, "relayed headers leave the pool");
    assert_eq!(state["result"]["chains"][1]["lag_blocks"], 0);
    let lag = state["result"]["chains"][1]["lag_seconds"].as_u64().unwrap();
    assert!((3180..3300).contains(&lag), "{lag}");

    assert_eq!(state["result"]["chains"][3]["tip_height"], 9003);

    // A DOGE co-child alone no longer anchors a seal: the parent must be a registry chain.
    let r = call("getblocktemplate", json!({"family": "scrypt", "payout": "test", "anchors": [{"kind": "cochild", "chain": DOGE}]}))["result"].clone();
    let header = hex::decode(r["header_hex"].as_str().unwrap()).unwrap();
    let commitment: [u8; 32] = hex::decode(r["commitment_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let target = U320::from_le_bytes(&z0_mining::ChildHeader::from_bytes(&header).unwrap().target);
    let (seal, anchors) = cochild_seal(commitment, &target, None, tip, 5004, t0() + 100);
    let bs = BlockSeal { seal, anchors: Some(AnchorSection { relay: vec![], anchors }) };
    let alone = call("submitblock", json!({"header_hex": r["header_hex"], "seal_hex": hex::encode(bs.to_bytes()), "body_hex": r["body_hex"]}));
    assert!(alone["error"].as_str().unwrap().contains("NoParent"), "{alone}");

    // Block 2: an LTC-parent Scrypt block with the DOGE co-child through getblocktemplate/submitblock.
    let r = call("getblocktemplate", json!({"family": "scrypt", "payout": "test", "anchors": [{"kind": "parent", "chain": LTC}, {"kind": "cochild", "chain": DOGE}]}))["result"].clone();
    let relay = decode_batches(&hex::decode(r["relay_hex"].as_str().unwrap()).unwrap(), &mut 0).unwrap();
    assert!(relay.is_empty());
    assert_eq!((r["cochild_ready"].clone(), r["cochild_reason"].clone()), (json!(true), json!(null)));
    let header = hex::decode(r["header_hex"].as_str().unwrap()).unwrap();
    let commitment: [u8; 32] = hex::decode(r["commitment_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let target = U320::from_le_bytes(&z0_mining::ChildHeader::from_bytes(&header).unwrap().target);
    let submit = |anchor_prev: [u8; 32]| {
        let (seal, anchors) = cochild_seal(commitment, &target, Some((ltc, 9004)), anchor_prev, 5004, t0() + 100);
        let bs = BlockSeal { seal, anchors: Some(AnchorSection { relay: vec![], anchors }) };
        call("submitblock", json!({"header_hex": r["header_hex"], "seal_hex": hex::encode(bs.to_bytes()), "body_hex": r["body_hex"]}))
    };
    // A fabricated DOGE tip is refused; the real one is accepted.
    let bad = submit([0x55; 32]);
    assert!(bad["error"].as_str().unwrap().contains("UnknownAnchor"), "{bad}");
    assert_eq!(submit(tip)["result"], "extended");
    let anchors = call("getblockinfo", json!({"height": 2}))["result"]["anchors"].clone();
    let st = call("getanchorstate", json!({}))["result"].clone();
    assert_eq!(
        anchors,
        json!([
            {"chain": LTC, "chain_name": st["chains"][3]["name"], "kind": "parent", "parent_hash": display(ltc), "parent_height": 9003},
            {"chain": DOGE, "chain_name": st["chains"][1]["name"], "kind": "cochild", "parent_hash": display(tip), "parent_height": 5003}
        ])
    );
    assert_eq!(call("getblockinfo", json!({"height": 1}))["result"]["anchors"], json!([]), "a relay-only section has no anchors");

    // Block 3: an unanchored Scrypt block is invalid from required_from.
    let t = node.lock().unwrap().template(ProofFamily::ScryptAuxPow, "test", t0() + 180).unwrap();
    let plain = Seal::ScryptAuxPow(z0_mining::miner::mine_with_pow(t.commitment, 0x7A30, &U320::from_le_bytes(&t.header.target), None, 0, PowHash::Scrypt, |root, size, nonce| {
        z0_mining::miner::coinbase_with_commitment(root, size, nonce, b"x")
    }));
    let e = node.lock().unwrap().submit(&t.header.to_bytes(), &plain.to_bytes(), &t.body_bytes(), t0() + 180).unwrap_err();
    assert!(format!("{e:?}").contains("Missing"), "{e:?}");

    // Restart: the anchored blocks replay (anchor sections included) to the same tip.
    let tip_id = node.lock().unwrap().chain().ledger().tip_id();
    drop(node);
    let (node, report) = Node::open_with(&d, params()).unwrap();
    assert_eq!(report.replayed, 2);
    assert_eq!(node.chain().ledger().tip_id(), tip_id);
    assert_eq!(node.chain().relay_tip(&tip_id, DOGE).unwrap().0, tip);
    let _ = std::fs::remove_dir_all(&d);
}

/// The Dogecoin relay as pools see it: blocks behind the feed, and whether a co-child can be
/// declared in a block of a given time (the template's own relay counts).
#[test]
fn templates_report_whether_a_dogecoin_cochild_is_fresh_enough() {
    let t0 = rpc::now() - 6 * 3600;
    let (mut node, _) = Node::open_with(&dir("stale-doge"), params_at(t0)).unwrap();
    let h = header80(0x0062_0004, sha256d(&doge_checkpoint_at(t0)), [7; 32], t0 - 3000, true);
    assert_eq!(node.submit_parent_headers(DOGE, vec![h.to_vec()]).0, 1);
    assert_eq!(node.relay_lag(DOGE, t0 + 60), (Some(3660), Some(1)));
    let fresh = node.template(ProofFamily::ScryptAuxPow, "test", t0 + 60).unwrap();
    assert_eq!(fresh.relay.len(), 1);
    assert_eq!(node.cochild_readiness(&fresh), Some((true, None)));
    let late = node.template(ProofFamily::ScryptAuxPow, "test", t0 + 7200).unwrap();
    let (ready, why) = node.cochild_readiness(&late).unwrap();
    assert!(!ready && why.as_deref().unwrap().contains("max_tip_age 7200"), "{why:?}");
}

/// No z0 block for 45 minutes, then for 3 hours, while Litecoin and Dogecoin go on: more
/// headers than one block may relay (32 per chain). The first template after the silence relays
/// them all (the budget grows with the gap), anchors on the real LTC parent and DOGE co-child
/// tips and is accepted, with an easier target than before. Nothing is done by hand: the pool
/// only feeds headers and asks for templates.
#[test]
fn an_anchored_lane_recovers_from_a_full_stall_by_itself() {
    let t0 = rpc::now() - 6 * 3600;
    let d = dir("stall");
    // Main future limit: the target follows the block time after 300 s + 10 spacings.
    let mut p = params_at(t0);
    p.future_limit = Some(z0_mining::work::MAINNET_FUTURE_LIMIT);
    assert!(p.work().stall_grace() < 45 * 60);
    let (node, _) = Node::open_with(&d, p).unwrap();
    let mut node = node;
    let start = sha256d(&doge_checkpoint_at(t0));
    let (mut ltc, mut doge) = ((start, 9000u64), (start, 5000u64));
    // `n` worked headers on `tip`, `step` seconds apart from `from`.
    let feed = |node: &mut Node, chain: u8, tip: &mut ([u8; 32], u64), n: u64, from: u64, step: u64| {
        let version = if chain == LTC { 0x2000_0000 } else { 0x0062_0004 };
        let headers: Vec<Vec<u8>> = (0..n)
            .map(|k| {
                let h = header80(version, tip.0, [(tip.1 % 251) as u8; 32], from + step * k, true);
                *tip = (sha256d(&h), tip.1 + 1);
                h.to_vec()
            })
            .collect();
        let (accepted, refused) = node.submit_parent_headers(chain, headers);
        assert_eq!((accepted as u64, refused.len()), (n, 0), "{refused:?}");
    };
    // A Scrypt block on the LTC and DOGE tips at `time`, relaying what the template relays.
    let scrypt = |node: &mut Node, ltc: ([u8; 32], u64), doge: ([u8; 32], u64), time: u64| {
        let t = node.template_anchored(ProofFamily::ScryptAuxPow, "test", &[(0, LTC), (1, DOGE)], time).unwrap();
        let target = U320::from_le_bytes(&t.header.target);
        let (seal, anchors) = cochild_seal(t.commitment, &target, Some((ltc.0, ltc.1 + 1)), doge.0, doge.1 + 1, time);
        let bs = BlockSeal { seal, anchors: Some(AnchorSection { relay: t.relay.clone(), anchors }) };
        let count = |c: u8| t.relay.iter().filter(|b| b.chain == c).map(|b| b.headers.len() as u64).sum::<u64>();
        (node.submit(&t.header.to_bytes(), &bs.to_bytes(), &t.body_bytes(), time), (count(LTC), count(DOGE)), target)
    };

    feed(&mut node, LTC, &mut ltc, 3, t0 - 400, 150);
    feed(&mut node, DOGE, &mut doge, 3, t0 - 300, 60);
    let (r, relayed, _) = scrypt(&mut node, ltc, doge, t0 + 60);
    assert_eq!((r.unwrap(), relayed), (Submitted::Extended, (3, 3)));
    feed(&mut node, DOGE, &mut doge, 1, t0 + 90, 60);
    let (r, relayed, before) = scrypt(&mut node, ltc, doge, t0 + 150);
    assert_eq!((r.unwrap(), relayed), (Submitted::Extended, (0, 1)));

    let mut last = t0 + 150;
    for silence in [45 * 60, 3 * 3600] {
        let (nl, nd) = (silence / 150, silence / 60);
        feed(&mut node, LTC, &mut ltc, nl, last + 60, 150);
        feed(&mut node, DOGE, &mut doge, nd, last + 60, 60);
        let time = last + silence + 30;
        let tip = node.chain().ledger().tip_id();
        assert_eq!(node.chain().relay_budget(&tip, time), Some(z0_mining::work::RELAY_CATCH_UP as u32));
        let (r, relayed, target) = scrypt(&mut node, ltc, doge, time);
        assert_eq!((r.unwrap(), relayed), (Submitted::Extended, (nl, nd)), "{silence} s");
        assert!(target > before, "the target eased after {silence} s");
        let tip = node.chain().ledger().tip_id();
        assert_eq!(node.chain().relay_tip(&tip, LTC).unwrap().0, ltc.0);
        assert_eq!(node.chain().relay_tip(&tip, DOGE).unwrap().0, doge.0);
        // The next block is ordinary again.
        feed(&mut node, DOGE, &mut doge, 1, time + 30, 60);
        let (r, relayed, _) = scrypt(&mut node, ltc, doge, time + 120);
        assert_eq!((r.unwrap(), relayed), (Submitted::Extended, (0, 1)));
        last = time + 120;
    }
    let _ = std::fs::remove_dir_all(&d);
}
