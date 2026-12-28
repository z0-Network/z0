//! z0d: persistence, replay, damage handling and the RPC surface.
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::json;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::store::BlockStore;
use z0_node::{rpc, Node, NodeError};

const T0: u64 = 1_900_000_000;

/// Dev params with an easier scrypt target: scrypt is memory-hard and slow to mine on CPU.
fn test_params(genesis: u64) -> z0_node::NetworkParams {
    let mut p = z0_node::NetworkParams::dev(genesis);
    p.scrypt_target_bits = Some(246);
    p
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let treasury = TreasuryParams::dev();
    match t.family {
        ProofFamily::QuantusQpow => Seal::Qpow(
            z0_qpow::mine(z0_qpow::test_header(t.height as u8, treasury.quantus_rewards_preimage), t.commitment, &t.target_be, 1 << 24)
                .expect("qpow seal"),
        ),
        ProofFamily::Sha256dAuxPow => {
            let target = U320::from_le_bytes(&t.header.target);
            let script = treasury.sha256d_script.clone();
            Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
                build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
            }))
        }
        ProofFamily::ScryptAuxPow => {
            let target = U320::from_le_bytes(&t.header.target);
            let script = treasury.sha256d_script.clone();
            Seal::ScryptAuxPow(z0_mining::miner::mine_with_pow(t.commitment, 0x7A30, &target, None, 1, z0_mining::auxpow::PowHash::Scrypt, move |root, size, nonce| {
                build_coinbase(&z0_mining::parents::LITECOIN, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
            }))
        }
    }
}

fn mine(node: &mut Node, family: ProofFamily, time: u64) -> Submitted {
    let t = node.template(family, "test", time).unwrap();
    let seal = seal_for(&t);
    node.submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).unwrap()
}

#[test]
fn blocks_survive_restart_through_full_replay() {
    let d = dir("restart");
    let (mut node, report) = Node::open_with(&d, test_params(T0)).unwrap();
    assert_eq!(report.replayed, 0);
    for i in 1..=8u64 {
        let fam = match i % 4 {
            0 => ProofFamily::Sha256dAuxPow,
            3 => ProofFamily::ScryptAuxPow,
            _ => ProofFamily::QuantusQpow,
        };
        assert_eq!(mine(&mut node, fam, T0 + 60 * i), Submitted::Extended);
    }
    let (tip, digest, fams) = (node.chain().ledger().tip_id(), node.chain().ledger().state_digest(), node.chain().tip_family_blocks());
    drop(node);
    // Network parameters are reused, not recreated with a new genesis time.
    let (node, report) = Node::open_with(&d, test_params(T0 + 99_999)).unwrap();
    assert_eq!(report.replayed, 8);
    assert!(!report.truncated_tail);
    assert_eq!(node.params().genesis_time, T0);
    assert_eq!(node.height(), 8);
    assert_eq!(node.chain().ledger().tip_id(), tip);
    assert_eq!(node.chain().ledger().state_digest(), digest);
    assert_eq!(node.chain().tip_family_blocks(), fams);
    assert_eq!(fams, vec![2, 4, 2]);
    // Only genesis and the newest bodies stay in memory; the rest is read from the store.
    let held = node.memory()["ledger"]["bodies_held"].as_u64().unwrap();
    assert_eq!(held, 1 + z0_node::node::BODIES_HELD);
}

#[test]
fn reorg_is_reproduced_after_restart() {
    let d = dir("reorg");
    let (mut node, _) = Node::open_with(&d, test_params(T0)).unwrap();
    mine(&mut node, ProofFamily::QuantusQpow, T0 + 60);
    let base = node.chain().ledger().tip_id();
    mine(&mut node, ProofFamily::QuantusQpow, T0 + 120);
    // Competing branch from `base`: build by hand on the side.
    let t = {
        let mut t = node.template(ProofFamily::Sha256dAuxPow, "side", T0 + 121).unwrap();
        // Re-target the template at `base` (same height 2) via the chain's own template.
        let mut body = t.body.clone();
        // Valid 60/30/10 rewards for height 2 on `base`, paid to a different miner.
        let p = node.params();
        let issuance = z0_ledger::issuance::SplitIssuance {
            chain_id: p.chain().chain_id,
            protocol_version: p.chain().protocol_version,
            development_capability: p.development_capability_bytes().unwrap(),
        };
        let issued_at_base = node.chain().ledger().issued_at(1).unwrap();
        let (outs, opens) = issuance.rewards_for(2, issued_at_base, &node.payout_capability("side").unwrap(), &base).unwrap();
        body.reward_outputs = outs;
        body.reward_openings = opens;
        let index = node.chain().family_index(ProofFamily::Sha256dAuxPow).unwrap();
        let header = node.chain().template(&base, index, &body, T0 + 121).unwrap();
        body.header_commitment = header.commitment();
        t.commitment = header.aux_hash();
        t.target_be = header.target_value().to_be_bytes().unwrap();
        t.header = header;
        t.body = body;
        t
    };
    let s = seal_for(&t);
    let out = node.submit(&t.header.to_bytes(), &s.to_bytes(), &Node::encode_body(&t.body), T0 + 121).unwrap();
    assert!(matches!(out, Submitted::SideBranch | Submitted::Reorganized), "{out:?}");
    let tip = node.chain().ledger().tip_id();
    let digest = node.chain().ledger().state_digest();
    drop(node);
    let (node, report) = Node::open_with(&d, test_params(T0)).unwrap();
    assert_eq!(report.replayed, 3);
    assert_eq!(node.chain().ledger().tip_id(), tip);
    assert_eq!(node.chain().ledger().state_digest(), digest);
}

#[test]
fn torn_final_record_is_truncated_but_middle_damage_refuses() {
    let d = dir("damage");
    let (mut node, _) = Node::open_with(&d, test_params(T0)).unwrap();
    for i in 1..=3u64 {
        mine(&mut node, ProofFamily::QuantusQpow, T0 + 60 * i);
    }
    drop(node);
    let path = d.join("blocks.z0");
    let good = std::fs::read(&path).unwrap();
    // Interrupted append: half a record at the end.
    let mut torn = good.clone();
    torn.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 0, 1, 2, 3]);
    std::fs::write(&path, &torn).unwrap();
    let (node, report) = Node::open_with(&d, test_params(T0)).unwrap();
    assert!(report.truncated_tail);
    assert_eq!(node.height(), 3);
    drop(node);
    assert_eq!(std::fs::read(&path).unwrap(), good, "tail truncated back to the last good record");
    // A flipped byte inside the first record, with valid records after it: refuse to open.
    let mut bad = good.clone();
    bad[16 + 8 + 30] ^= 1;
    std::fs::write(&path, &bad).unwrap();
    // The checkpoint the last open wrote covers that record: it opens, but the record is
    // refused when read. Without the checkpoint the full replay refuses to open.
    let (node, report) = Node::open_with(&d, test_params(T0)).unwrap();
    assert_eq!((report.checkpoint, report.replayed, node.height()), (Some(3), 0, 3));
    assert!(node.best_block_at(1).is_none() && node.best_block_at(2).is_some());
    drop(node);
    std::fs::remove_file(d.join(z0_node::checkpoint::CHECKPOINT_FILE)).unwrap();
    assert!(Node::open_with(&d, test_params(T0)).is_err());
}

#[test]
fn rejected_blocks_are_never_stored() {
    let d = dir("reject");
    let (mut node, _) = Node::open_with(&d, test_params(T0)).unwrap();
    let t = node.template(ProofFamily::QuantusQpow, "x", T0 + 60).unwrap();
    // Seal paying a non-treasury Quantus author: consensus refuses it.
    let greedy = Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(1, [0x55; 32]), t.commitment, &t.target_be, 1 << 24).unwrap());
    assert!(node.submit(&t.header.to_bytes(), &greedy.to_bytes(), &Node::encode_body(&t.body), T0 + 60).is_err());
    assert!(node.submit(b"junk", b"junk", b"junk", T0 + 60).is_err());
    let size = std::fs::metadata(d.join("blocks.z0")).unwrap().len();
    assert_eq!(size, 16, "only the file header");
    drop(node);
    assert_eq!(Node::open_with(&d, test_params(T0)).unwrap().0.height(), 0);
}

#[test]
fn rpc_template_and_submit_round_trip() {
    let d = dir("rpc");
    let node = Mutex::new(Node::open(&d, rpc::now()).unwrap().0);
    let info = rpc::handle(&node, &json!({"method": "getinfo"}));
    assert_eq!(info["result"]["height"], 0);
    let t = rpc::handle(&node, &json!({"method": "getblocktemplate", "params": {"family": "qpow", "payout": "pool-a"}}));
    let r = &t["result"];
    let commitment: [u8; 32] = hex::decode(r["commitment_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let target: [u8; 32] = hex::decode(r["target_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let seal = Seal::Qpow(
        z0_qpow::mine(z0_qpow::test_header(9, TreasuryParams::dev().quantus_rewards_preimage), commitment, &target, 1 << 24).unwrap(),
    );
    let sub = rpc::handle(
        &node,
        &json!({"method": "submitblock", "params": {
            "header_hex": r["header_hex"], "body_hex": r["body_hex"], "seal_hex": hex::encode(seal.to_bytes())}}),
    );
    assert_eq!(sub["result"], "extended", "{sub}");
    assert_eq!(rpc::handle(&node, &json!({"method": "getinfo"}))["result"]["height"], 1);
    // Errors are reported, not panicked on.
    assert!(rpc::handle(&node, &json!({"method": "submitblock", "params": {"header_hex": "zz"}}))["error"].is_string());
    assert!(rpc::handle(&node, &json!({"method": "getblocktemplate", "params": {"family": "x11"}}))["error"].is_string());
    assert!(rpc::handle(&node, &json!({"method": "nope"}))["error"].is_string());
}

/// Stores the blocks again with the seal of block `bad` (0-based) taken from the block before
/// it: same id, but the work no longer matches the header.
fn store_with_bad_seal(d: &std::path::Path, bad: usize) {
    let path = d.join("blocks.z0");
    let (_, mut blocks, _) = BlockStore::open(&path).unwrap();
    blocks[bad].seal = blocks[bad - 1].seal.clone();
    std::fs::write(&path, b"").unwrap();
    let _ = std::fs::remove_file(d.join(z0_node::checkpoint::CHECKPOINT_FILE));
    let (mut store, _, _) = BlockStore::open(&path).unwrap();
    for b in &blocks {
        store.append(b).unwrap();
    }
}

#[test]
fn a_stored_block_refused_from_the_fork_on_is_dropped_with_the_blocks_above_it() {
    let mut p = test_params(T0);
    p.aux_lock = Some(z0_node::params::AuxLockPins { height: 4, free_parents: false });
    let mined = |tag: &str| {
        let d = dir(tag);
        let (mut node, _) = Node::open_with(&d, p.clone()).unwrap();
        for h in 1..=6 {
            assert_eq!(mine(&mut node, ProofFamily::Sha256dAuxPow, T0 + 60 * h), Submitted::Extended);
        }
        let below = node.chain().ledger().block_at(3).unwrap();
        (d, below)
    };

    // Block 4 is at the fork height: it and the two above go, the node starts on block 3.
    let (d, below) = mined("late-upgrade");
    store_with_bad_seal(&d, 3);
    let (mut node, report) = Node::open_with(&d, p.clone()).unwrap();
    assert_eq!((node.height(), node.chain().ledger().tip_id(), report.replayed), (3, below, 3));
    // Blocks go on from there, and the next start replays to the same tip.
    assert_eq!(mine(&mut node, ProofFamily::Sha256dAuxPow, T0 + 60 * 4), Submitted::Extended);
    let tip = node.chain().ledger().tip_id();
    drop(node);
    let (_, blocks, truncated) = BlockStore::open(&d.join("blocks.z0")).unwrap();
    assert_eq!((blocks.len(), truncated), (4, false));
    let _ = std::fs::remove_file(d.join(z0_node::checkpoint::CHECKPOINT_FILE));
    let (node, report) = Node::open_with(&d, p.clone()).unwrap();
    assert_eq!((node.height(), node.chain().ledger().tip_id(), report.replayed), (4, tip, 4));

    // Below the fork height the store is left as it is and the node does not start.
    let (d, _) = mined("early-damage");
    store_with_bad_seal(&d, 1);
    match Node::open_with(&d, p.clone()) {
        Err(NodeError::Replay { index: 1, .. }) => {}
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("must refuse to start"),
    }
    assert_eq!(BlockStore::open(&d.join("blocks.z0")).unwrap().1.len(), 6);
}

/// A stored block after the checkpoint that the rules refuse (here: its parent is not stored)
/// is not cut on top of the checkpoint state: the checkpoint is dropped, the full replay
/// decides, and it cuts the block.
#[test]
fn a_refused_block_after_a_checkpoint_falls_back_to_a_full_replay() {
    let params = || {
        let mut p = test_params(T0);
        p.aux_lock = Some(z0_node::params::AuxLockPins { height: 1, free_parents: false });
        p
    };
    let (a, b) = (dir("cp-cut-a"), dir("cp-cut-b"));
    {
        let (mut node, _) = Node::open_with(&a, params()).unwrap();
        node.set_checkpoint_every(2);
        for i in 1..=4 {
            assert_eq!(mine(&mut node, ProofFamily::QuantusQpow, T0 + 60 * i), Submitted::Extended);
        }
    }
    {
        let (mut node, _) = Node::open_with(&b, params()).unwrap();
        for i in 1..=2 {
            assert_eq!(mine(&mut node, ProofFamily::QuantusQpow, T0 + 61 * i), Submitted::Extended);
        }
    }
    let (_, other, _) = BlockStore::open(&b.join("blocks.z0")).unwrap();
    let (mut store, mine_blocks, _) = BlockStore::open(&a.join("blocks.z0")).unwrap();
    assert_eq!(mine_blocks.len(), 4);
    store.append(&other[1]).unwrap();
    drop(store);
    assert!(a.join(z0_node::checkpoint::CHECKPOINT_FILE).exists());

    let (node, report) = Node::open_with(&a, params()).unwrap();
    assert_eq!(report.checkpoint, None, "the full replay ran");
    assert_eq!(node.height(), 4);
    drop(node);
    let (_, kept, _) = BlockStore::open(&a.join("blocks.z0")).unwrap();
    assert_eq!(kept.len(), 4, "the refused block was cut");
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

/// A stop writes a checkpoint when blocks came in since the last one, so the next start
/// replays nothing.
#[test]
fn a_stop_checkpoint_lets_the_next_start_replay_nothing() {
    let d = dir("stop-checkpoint");
    {
        let (mut node, _) = Node::open_with(&d, test_params(T0)).unwrap();
        for i in 1..=3 {
            assert_eq!(mine(&mut node, ProofFamily::Sha256dAuxPow, T0 + 60 * i), Submitted::Extended);
        }
        assert_eq!(node.checkpoint_at_stop(), Ok(true));
        assert_eq!(node.checkpoint_at_stop(), Ok(false), "nothing new since");
    }
    let (node, report) = Node::open_with(&d, test_params(T0)).unwrap();
    assert_eq!((node.height(), report.checkpoint, report.replayed), (3, Some(3), 0));
    let _ = std::fs::remove_dir_all(&d);
}
