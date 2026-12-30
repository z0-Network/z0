//! Light mode against hostile public nodes: an embedded z0 node mines a real chain and the
//! "public node" in front of it changes its answers. The wallet follows the header chain
//! itself (`z0_wallet::headers`), so it must refuse a forged header, a header with too little
//! work and a block that does not match its header, and report nodes that disagree.
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};
use z0_mining::chain::Seal;
use z0_mining::header::ChildHeader;
use z0_mining::headers::HeaderState;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::U320;
use z0_node::{public_rpc, rpc, Node};
use z0_wallet::headers::{light_sync, light_sync_until, HeaderChain, LightRules, Server, STALE_TIP_SECS};
use z0_wallet::node::unwrap_response;
use z0_wallet::receive::{receive, receive_until};
use z0_wallet::{KdfParams, NodeRpc, SyncReport, Wallet, WalletError};

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0wallet-light-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open(tag: &str, genesis_time: u64) -> Mutex<Node> {
    Mutex::new(Node::open_with(&dir(tag).join("node"), z0_node::NetworkParams::dev(genesis_time)).unwrap().0)
}

/// An empty node for a long chain, with an easy SHA256d target.
fn open_easy(tag: &str, genesis_time: u64) -> Mutex<Node> {
    let mut p = z0_node::NetworkParams::dev(genesis_time);
    p.sha256d_target_bits = 255;
    Mutex::new(Node::open_with(&dir(tag).join("node"), p).unwrap().0)
}

fn seal_for(height: u64, commitment: [u8; 32], target_be: &[u8; 32]) -> Seal {
    Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(height as u8, TreasuryParams::dev().quantus_rewards_preimage), commitment, target_be, 1 << 24).unwrap())
}

/// Mine one QPoW block paying `payout`.
fn mine(node: &Mutex<Node>, payout: &str) {
    let t = rpc::handle(node, &json!({"method": "getblocktemplate", "params": {"family": "qpow", "payout": payout}}));
    let r = &t["result"];
    assert!(r.is_object(), "{t}");
    let commitment: [u8; 32] = hex::decode(r["commitment_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let target: [u8; 32] = hex::decode(r["target_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let seal = seal_for(r["height"].as_u64().unwrap(), commitment, &target);
    let sub = rpc::handle(node, &json!({"method": "submitblock", "params": {"header_hex": r["header_hex"], "body_hex": r["body_hex"], "seal_hex": hex::encode(seal.to_bytes())}}));
    assert_eq!(sub["result"], "extended", "{sub}");
}

/// Blocks `1..=blocks` on an empty node, `step` seconds apart, with SHA256d work: next to
/// nothing to mine, for the long chains. The blocks at heights `ours` pay `w`.
fn mine_long(node: &Mutex<Node>, w: &Wallet, blocks: u64, step: u64, ours: &[u64]) {
    let mut n = node.lock().unwrap();
    let start = n.params().genesis_time;
    for h in 1..=blocks {
        let (payout, time) = (if ours.contains(&h) { w.capability_hex() } else { "someone-else" }, start + step * h);
        let t = n.template(ProofFamily::Sha256dAuxPow, payout, time).unwrap();
        let script = TreasuryParams::dev().sha256d_script;
        let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &U320::from_le_bytes(&t.header.target), None, 1, move |root, size, nonce| {
            build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
        }));
        n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap();
    }
}

/// Give `to` the best-chain blocks `1..=upto` of `from`.
fn copy_chain(from: &Mutex<Node>, to: &Mutex<Node>, upto: u64) {
    for h in 1..=upto {
        let (_, b) = from.lock().unwrap().best_block_at(h).unwrap();
        to.lock().unwrap().submit(&b.header, &b.seal, &b.body, rpc::now()).unwrap();
    }
}

type Edit<'a> = Box<dyn FnMut(&str, &mut Value) + 'a>;

/// A public node: the node's public RPC, with its answers passed through `edit`.
struct Public<'a> {
    node: &'a Mutex<Node>,
    edit: Edit<'a>,
}

impl NodeRpc for Public<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        let mut v = unwrap_response(public_rpc::handle_public(self.node, &json!({"method": method, "params": params}), None))?;
        (self.edit)(method, &mut v);
        Ok(v)
    }

    fn third_party(&self) -> bool {
        true
    }
}

fn honest(node: &Mutex<Node>) -> Public<'_> {
    Public { node, edit: Box::new(|_, _| {}) }
}

fn hostile<'a>(node: &'a Mutex<Node>, edit: impl FnMut(&str, &mut Value) + 'a) -> Public<'a> {
    Public { node, edit: Box::new(edit) }
}

/// A node that shows nothing above `cap`.
fn withholding(node: &Mutex<Node>, cap: u64) -> Public<'_> {
    hostile(node, move |method, v| {
        match method {
            "getinfo" => v["height"] = json!(v["height"].as_u64().unwrap().min(cap)),
            "getheaders" | "getblocks" => {
                let key = if method == "getheaders" { "headers" } else { "blocks" };
                v[key].as_array_mut().unwrap().retain(|b| b["height"].as_u64().unwrap() <= cap);
                v["tip_height"] = json!(v["tip_height"].as_u64().unwrap().min(cap));
            }
            _ => {}
        }
    })
}

fn sync_with(w: &mut Wallet, rules: &LightRules, nodes: &mut [(&str, &mut dyn NodeRpc)]) -> Result<SyncReport, WalletError> {
    sync_at(w, rules, nodes, rpc::now())
}

fn sync_at(w: &mut Wallet, rules: &LightRules, nodes: &mut [(&str, &mut dyn NodeRpc)], now: u64) -> Result<SyncReport, WalletError> {
    let mut servers: Vec<Server<'_>> = nodes.iter_mut().map(|(name, rpc)| Server { name: name.to_string(), rpc: &mut **rpc }).collect();
    light_sync(w, &mut servers, rules, now)
}

fn wallet() -> Wallet {
    Wallet::create("z0-dev", b"light passphrase", KdfParams::insecure_for_tests()).unwrap()
}

fn rules_of(node: &Mutex<Node>) -> LightRules {
    LightRules::from_params(node.lock().unwrap().params()).unwrap()
}

/// A chain of `blocks` blocks; the blocks at heights `ours` pay `w`.
fn chain(tag: &str, w: &Wallet, blocks: u64, ours: &[u64]) -> Mutex<Node> {
    let node = open(tag, rpc::now() - 3600);
    for h in 1..=blocks {
        mine(&node, if ours.contains(&h) { w.capability_hex() } else { "someone-else" });
    }
    node
}

#[test]
fn a_light_wallet_follows_the_header_chain_itself() {
    let mut w = wallet();
    let node = chain("follow", &w, 6, &[1, 2, 4]);
    let rules = rules_of(&node);
    let r = sync_with(&mut w, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    assert!(r.verified);
    assert_eq!((r.tip_height, r.scanned_blocks, r.new_notes, r.rewound_blocks), (6, 7, 3, 0));
    assert_eq!(r.warnings, Vec::<String>::new());
    assert_eq!(w.scan().notes.iter().map(|n| n.height).collect::<Vec<_>>(), vec![1, 2, 4]);
    // The checked header states are kept: genesis and one per block, the last is the scan tip.
    assert_eq!(w.scan().headers.len(), 7);
    let tip_id = node.lock().unwrap().best_block_id_at(6).unwrap();
    assert_eq!(w.scan().cursor().unwrap().id, hex::encode(tip_id));
    // Written and read back, nothing is checked or scanned twice.
    let mut again = Wallet::from_bytes(&w.to_bytes().unwrap(), b"light passphrase").unwrap();
    let r = sync_with(&mut again, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    assert_eq!((r.tip_height, r.scanned_blocks, r.new_notes), (6, 0, 0));
    // New blocks are taken from where the wallet stands.
    mine(&node, w.capability_hex());
    let r = sync_with(&mut again, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    assert_eq!((r.tip_height, r.scanned_blocks, r.new_notes), (7, 1, 1));

    // The rules of another network refuse the chain at its first block.
    let other = open("follow-other", rpc::now() - 7200);
    let mut fresh = wallet();
    let e = sync_with(&mut fresh, &rules_of(&other), &mut [("a", &mut honest(&node))]).unwrap_err();
    assert!(e.to_string().contains("genesis"), "{e}");
    assert!(fresh.scan().notes.is_empty());
}

#[test]
fn a_light_wallet_takes_the_anchor_height_from_the_nodes() {
    let mut w = wallet();
    let node = chain("anchor", &w, 8, &[2]);
    let rules = rules_of(&node);
    let at = |h: u64| move |method: &str, v: &mut Value| {
        if method == "getinfo" {
            v["anchor_height"] = json!(h);
        }
    };
    sync_with(&mut w, &rules, &mut [("a", &mut hostile(&node, at(6)))]).unwrap();
    assert_eq!(w.scan().anchor, 6);
    assert_eq!(w.scan().spendable_height(), 6);
    // With two nodes the lower anchor counts, and never above the scanned tip.
    sync_with(&mut w, &rules, &mut [("a", &mut hostile(&node, at(5))), ("b", &mut hostile(&node, at(3)))]).unwrap();
    assert_eq!(w.scan().anchor, 3);
    sync_with(&mut w, &rules, &mut [("a", &mut hostile(&node, at(50)))]).unwrap();
    assert_eq!(w.scan().anchor, 8);
}

/// A chain whose blocks commit to the chain state from height 3.
fn committing_chain(tag: &str, w: &Wallet, blocks: u64) -> Mutex<Node> {
    let mut params = z0_node::NetworkParams::dev(rpc::now() - 3600);
    params.state_commitments = Some(3);
    let node = Mutex::new(Node::open_with(&dir(tag).join("node"), params).unwrap().0);
    for h in 1..=blocks {
        mine(&node, if h == 2 { w.capability_hex() } else { "someone-else" });
    }
    node
}

fn committed_anchor(node: &Mutex<Node>, height: u64) -> u64 {
    node.lock().unwrap().chain().ledger().chain_state(height).unwrap().anchor_height
}

#[test]
fn a_light_wallet_takes_the_anchor_height_from_the_committed_state() {
    let mut w = wallet();
    let node = committing_chain("committed", &w, 8);
    let rules = rules_of(&node);
    // What a node says in getinfo does not count: the state block 5 commits to does, three
    // blocks below the tip, so no block at the tip moves it.
    let mut proofs = vec![];
    let boasting = |method: &str, v: &mut Value| {
        if method == "getinfo" {
            v["anchor_height"] = json!(8);
            v["finalized_height"] = json!(8);
        }
        if method == "getstateproof" {
            proofs.push(v["height"].as_u64().unwrap());
        }
    };
    let r = sync_with(&mut w, &rules, &mut [("a", &mut hostile(&node, boasting))]).unwrap();
    assert_eq!(r.warnings, Vec::<String>::new());
    assert_eq!(proofs, vec![4]);
    assert_eq!(w.scan().anchor, committed_anchor(&node, 4));
    assert_eq!(w.scan().finalized, 0);
    assert!(w.scan().anchor < 8);
    mine(&node, "someone-else");
    sync_with(&mut w, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    assert_eq!(w.scan().anchor, committed_anchor(&node, 5));
}

#[test]
fn a_node_whose_tip_moves_between_header_and_state_is_not_called_false() {
    let mut w = wallet();
    let node = committing_chain("state-moved", &w, 8);
    let rules = rules_of(&node);
    // The first state it gives is of another block at that height, as after a reorganization.
    let mut asked = 0;
    let moved_once = |method: &str, v: &mut Value| {
        if method == "getstateproof" {
            asked += 1;
            if asked == 1 {
                v["id"] = json!(hex::encode([0x5A; 64]));
            }
        }
    };
    let r = sync_with(&mut w, &rules, &mut [("a", &mut hostile(&node, moved_once))]).unwrap();
    assert_eq!(r.warnings, Vec::<String>::new());
    assert_eq!(w.scan().anchor, committed_anchor(&node, 4));
    // One that keeps answering for another block is not used, and not called false either.
    let mut fresh = wallet();
    let moved = |method: &str, v: &mut Value| {
        if method == "getstateproof" {
            v["id"] = json!(hex::encode([0x5A; 64]));
        }
    };
    let r = sync_with(&mut fresh, &rules, &mut [("b", &mut hostile(&node, moved))]).unwrap();
    assert!(!r.warnings.iter().any(|m| m.contains("false chain state")), "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|m| m.starts_with("b did not prove the chain state")), "{:?}", r.warnings);
    assert_eq!(fresh.scan().anchor, 0);
}

#[test]
fn a_node_that_lies_about_the_chain_state_is_named() {
    let mut w = wallet();
    let node = committing_chain("state-liar", &w, 8);
    let rules = rules_of(&node);
    let inflate = |method: &str, v: &mut Value| {
        if method == "getstateproof" {
            v["anchor_height"] = json!(v["anchor_height"].as_u64().unwrap() + 5);
        }
    };
    // Alone, it moves nothing and is named.
    let r = sync_with(&mut w, &rules, &mut [("liar", &mut hostile(&node, inflate))]).unwrap();
    assert!(r.warnings.iter().any(|m| m.starts_with("liar gives a false chain state")), "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|m| m.contains("no node proved the chain state")), "{:?}", r.warnings);
    assert_eq!(w.scan().anchor, 0);
    // Beside an honest node the honest state counts.
    let r = sync_with(&mut w, &rules, &mut [("liar", &mut hostile(&node, inflate)), ("b", &mut honest(&node))]).unwrap();
    assert_eq!(r.warnings.iter().filter(|m| m.contains("false chain state")).count(), 1, "{:?}", r.warnings);
    assert_eq!(w.scan().anchor, committed_anchor(&node, 4));
    // A commitment that does not match the header refuses the header itself.
    let swapped = |method: &str, v: &mut Value| {
        if method == "getheaders" {
            for h in v["headers"].as_array_mut().unwrap() {
                if let Some(s) = h.get("state").and_then(Value::as_str) {
                    let flipped = format!("{}{}", if s.starts_with('0') { '1' } else { '0' }, &s[1..]);
                    h["state"] = json!(flipped);
                }
            }
        }
    };
    let mut fresh = wallet();
    let e = sync_with(&mut fresh, &rules, &mut [("a", &mut hostile(&node, swapped))]).unwrap_err();
    assert!(e.to_string().contains("height 3") && e.to_string().contains("do not match the header"), "{e}");
}

/// Header states saved by an older build (version 1 layout) are not read: the wallet checks the
/// header chain again from the genesis and ends where it was.
#[test]
fn a_long_catch_up_goes_in_steps() {
    let mut w = wallet();
    let node = chain("steps", &w, 6, &[1, 4]);
    let rules = rules_of(&node);
    // A node that answers two headers at a time, and a time limit already reached.
    let mut short = hostile(&node, |method, v| {
        if method == "getheaders" {
            v["headers"].as_array_mut().unwrap().truncate(2);
        }
    });
    let past = Some(std::time::Instant::now());
    let mut steps = 0;
    loop {
        let mut servers = vec![Server { name: "a".into(), rpc: &mut short }];
        let r = light_sync_until(&mut w, &mut servers, &rules, rpc::now(), past).unwrap();
        steps += 1;
        assert_eq!(r.warnings, Vec::<String>::new());
        if !r.partial {
            break;
        }
        assert!(steps < 10);
    }
    assert!(steps >= 3, "{steps}");
    assert_eq!(w.scan().notes.iter().map(|n| n.height).collect::<Vec<_>>(), vec![1, 4]);
    assert_eq!(w.scan().cursor().unwrap().height, 6);
}

#[test]
fn header_states_of_an_older_layout_are_checked_again() {
    let mut w = wallet();
    let node = chain("v1", &w, 5, &[2, 3]);
    let rules = rules_of(&node);
    sync_with(&mut w, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    let saved = w.scan().headers.clone();
    let v1: Vec<String> = saved
        .iter()
        .map(|s| {
            let st = HeaderState::from_bytes(&hex::decode(s).unwrap()).unwrap();
            let mut out = Vec::new();
            out.extend_from_slice(&st.id);
            out.extend_from_slice(&st.parent);
            out.extend_from_slice(&st.height.to_le_bytes());
            out.extend_from_slice(&st.time.to_le_bytes());
            out.push(st.family as u8);
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&[0; 40]);
            out.push(st.families.len() as u8);
            for f in &st.families {
                for v in [f.blocks, st.height, f.time, f.time, f.mark, st.time] {
                    out.extend_from_slice(&v.to_le_bytes());
                }
                out.extend_from_slice(&[0; 80]);
            }
            hex::encode(out)
        })
        .collect();
    w.scan_mut().headers = v1;
    let r = sync_with(&mut w, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    assert!(r.verified);
    assert_eq!((r.tip_height, r.rewound_blocks, r.scanned_blocks, r.new_notes), (5, 5, 5, 2));
    assert_eq!(w.scan().notes.iter().map(|n| n.height).collect::<Vec<_>>(), vec![2, 3]);
    assert_eq!(w.scan().headers, saved);
}

#[test]
fn a_forged_header_is_refused() {
    let mut w = wallet();
    let node = chain("forged", &w, 4, &[]);
    let rules = rules_of(&node);

    // A header changed after it was sealed (its time): the seal no longer commits to it.
    let mut retimed = hostile(&node, |method, v| {
        if method == "getheaders" {
            for e in v["headers"].as_array_mut().unwrap().iter_mut().filter(|e| e["height"] == 3) {
                let mut h = ChildHeader::from_bytes(&hex::decode(e["header"].as_str().unwrap()).unwrap()).unwrap();
                h.time += 1;
                e["header"] = json!(hex::encode(h.to_bytes()));
            }
        }
    });
    let e = sync_with(&mut w, &rules, &mut [("evil", &mut retimed)]).unwrap_err();
    assert!(e.to_string().contains("invalid header at height 3") && e.to_string().contains("proof of work"), "{e}");
    assert_eq!(w.scan().cursor().map(|c| c.height), Some(0), "nothing of the refused batch was taken");

    // A block given another content than its header binds: a note for this wallet that the
    // miner never made, put into the header digests and the block alike.
    let fake = [0x5a; 64];
    let mut w = wallet();
    let mut padded = hostile(&node, move |method, v| {
        let key = if method == "getheaders" { "headers" } else { "blocks" };
        if method == "getheaders" || method == "getblocks" {
            for e in v[key].as_array_mut().unwrap().iter_mut().filter(|e| e["height"] == 2) {
                e["reward_outputs"].as_array_mut().unwrap().push(json!(hex::encode(fake)));
                e["reward_openings"].as_array_mut().unwrap().push(json!(hex::encode(fake)));
            }
        }
    });
    let e = sync_with(&mut w, &rules, &mut [("evil", &mut padded)]).unwrap_err();
    assert!(e.to_string().contains("invalid header at height 2") && e.to_string().contains("contents"), "{e}");

    // A header that names another parent than the block before it.
    let mut w = wallet();
    let mut unlinked = hostile(&node, |method, v| {
        if method == "getheaders" {
            let list = v["headers"].as_array_mut().unwrap();
            if list.len() >= 3 {
                list.remove(1);
                for (i, e) in list.iter_mut().enumerate().skip(1) {
                    let mut h = ChildHeader::from_bytes(&hex::decode(e["header"].as_str().unwrap()).unwrap()).unwrap();
                    h.height = 1 + i as u64;
                    e["header"] = json!(hex::encode(h.to_bytes()));
                }
            }
        }
    });
    let e = sync_with(&mut w, &rules, &mut [("evil", &mut unlinked)]).unwrap_err();
    assert!(e.to_string().contains("height 2"), "{e}");
    assert!(w.scan().notes.is_empty());
}

#[test]
fn a_header_with_too_little_work_is_refused() {
    let mut w = wallet();
    let node = chain("work", &w, 3, &[]);
    let rules = rules_of(&node);
    let qpow = rules.work.families.iter().position(|f| f.family == ProofFamily::QuantusQpow).unwrap();
    let easiest = rules.work.families[qpow].easiest_target;

    // A seal whose hash is above the target.
    let mut weak = hostile(&node, |method, v| {
        if method == "getheaders" {
            for e in v["headers"].as_array_mut().unwrap().iter_mut().filter(|e| e["height"] == 2) {
                let h = ChildHeader::from_bytes(&hex::decode(e["header"].as_str().unwrap()).unwrap()).unwrap();
                let Some(Seal::Qpow(mut q)) = Seal::from_bytes(&hex::decode(e["seal"].as_str().unwrap()).unwrap()) else { panic!("a QPoW seal") };
                let target = h.target_value().to_be_bytes().unwrap();
                while q.check(&h.aux_hash(), &target).is_ok() {
                    q.nonce[63] = q.nonce[63].wrapping_add(1);
                }
                e["seal"] = json!(hex::encode(Seal::Qpow(q).to_bytes()));
            }
        }
    });
    let e = sync_with(&mut w, &rules, &mut [("evil", &mut weak)]).unwrap_err();
    assert!(e.to_string().contains("height 2") && e.to_string().contains("proof of work"), "{e}");

    // A header that claims an easier target and carries real work for that target only:
    // the cheap way to make a false chain.
    let mut w = wallet();
    let mut cheap = hostile(&node, move |method, v| {
        if method == "getheaders" {
            for e in v["headers"].as_array_mut().unwrap().iter_mut().filter(|e| e["height"] == 2) {
                let mut h = ChildHeader::from_bytes(&hex::decode(e["header"].as_str().unwrap()).unwrap()).unwrap();
                assert_ne!(h.target_value(), easiest, "the chain's target is harder than the easiest");
                h.target = easiest.to_le_bytes().unwrap();
                let seal = seal_for(2, h.aux_hash(), &easiest.to_be_bytes().unwrap());
                e["header"] = json!(hex::encode(h.to_bytes()));
                e["seal"] = json!(hex::encode(seal.to_bytes()));
            }
        }
    });
    let e = sync_with(&mut w, &rules, &mut [("evil", &mut cheap)]).unwrap_err();
    assert!(e.to_string().contains("height 2") && e.to_string().contains("claims a difficulty"), "{e}");
    assert_eq!(w.scan().cursor().map(|c| c.height), Some(0));
}

#[test]
fn a_block_that_does_not_match_its_header_is_refused() {
    let mut w = wallet();
    let unsynced = w.to_bytes().unwrap();
    let again = || Wallet::from_bytes(&unsynced, b"light passphrase").unwrap();
    let node = chain("block", &w, 3, &[2]);
    let rules = rules_of(&node);

    // The headers are the real ones; the block shown to the scanner hides the wallet's note.
    let mut hiding = hostile(&node, |method, v| {
        if method == "getblocks" {
            for b in v["blocks"].as_array_mut().unwrap().iter_mut().filter(|b| b["height"] == 2) {
                b["reward_outputs"].as_array_mut().unwrap().remove(0);
                b["reward_openings"].as_array_mut().unwrap().remove(0);
            }
        }
    });
    let e = sync_with(&mut w, &rules, &mut [("evil", &mut hiding)]).unwrap_err();
    assert!(e.to_string().contains("block 2 does not match its checked header"), "{e}");
    // Or drops only the opening, which would hide the note from the scanner.
    let mut w = again();
    let mut silent = hostile(&node, |method, v| {
        if method == "getblocks" {
            for b in v["blocks"].as_array_mut().unwrap().iter_mut().filter(|b| b["height"] == 2) {
                b["reward_openings"] = json!([]);
            }
        }
    });
    let e = sync_with(&mut w, &rules, &mut [("evil", &mut silent)]).unwrap_err();
    assert!(e.to_string().contains("reward openings"), "{e}");
    // Or shows a note that is not in the block.
    let mut w = again();
    let extra = [0x77u8; 64];
    let mut adding = hostile(&node, move |method, v| {
        if method == "getblocks" {
            for b in v["blocks"].as_array_mut().unwrap().iter_mut().filter(|b| b["height"] == 3) {
                b["reward_outputs"].as_array_mut().unwrap().push(json!(hex::encode(extra)));
                b["reward_openings"].as_array_mut().unwrap().push(json!(hex::encode(extra)));
            }
        }
    });
    let e = sync_with(&mut w, &rules, &mut [("evil", &mut adding)]).unwrap_err();
    assert!(e.to_string().contains("block 3 does not match its checked header: reward outputs"), "{e}");
    assert_eq!(w.scan().notes.len(), 1, "the checked blocks before it stay");

    // With an honest second node the wallet still reaches the tip and names the first.
    let mut w = again();
    let r = sync_with(&mut w, &rules, &mut [("evil", &mut hiding), ("good", &mut honest(&node))]).unwrap();
    assert_eq!((r.tip_height, r.new_notes), (3, 1));
    assert!(r.warnings.iter().any(|m| m.starts_with("evil was not used:")), "{:?}", r.warnings);
}

#[test]
fn withheld_blocks_show_only_against_a_second_node_or_the_clock() {
    let mut w = wallet();
    let node = chain("withheld", &w, 8, &[2]);
    let rules = rules_of(&node);

    // One node that stops at height 2: nothing it shows is false, so nothing is refused.
    // This is the stated limit of a single node.
    let r = sync_with(&mut w, &rules, &mut [("slow", &mut withholding(&node, 2))]).unwrap();
    assert_eq!((r.tip_height, r.new_notes), (2, 1));
    assert_eq!(r.warnings, Vec::<String>::new());
    // The clock tells once the newest block it shows is old.
    let later = rpc::now() + STALE_TIP_SECS + 120;
    let r = sync_at(&mut w, &rules, &mut [("slow", &mut withholding(&node, 2))], later).unwrap();
    assert!(r.warnings.iter().any(|m| m.contains("minutes old")), "{:?}", r.warnings);

    // A second node shows the rest; the first is named as behind.
    let r = sync_with(&mut w, &rules, &mut [("slow", &mut withholding(&node, 2)), ("good", &mut honest(&node))]).unwrap();
    assert_eq!(r.tip_height, 8);
    assert_eq!(r.warnings, vec!["slow is 6 blocks behind the other nodes".to_string()]);
}

#[test]
fn nodes_that_disagree_are_reported_and_the_chain_with_more_work_is_followed() {
    let mut w = wallet();
    let genesis_time = rpc::now() - 3600;
    let a = open("split-a", genesis_time);
    let b = open("split-b", genesis_time);
    for _ in 0..3 {
        mine(&a, "someone-else");
    }
    copy_chain(&a, &b, 3);
    // From height 4 the nodes differ: b has one block that pays the wallet, a has three.
    mine(&b, w.capability_hex());
    for _ in 0..3 {
        mine(&a, "someone-else");
    }
    let rules = rules_of(&a);

    // Alone, b's chain is a valid chain and its payment shows.
    let r = sync_with(&mut w, &rules, &mut [("b", &mut honest(&b))]).unwrap();
    assert_eq!((r.tip_height, r.new_notes), (4, 1));
    // With a as well: a's branch has more work, the payment on b's block is gone, b is named.
    let r = sync_with(&mut w, &rules, &mut [("b", &mut honest(&b)), ("a", &mut honest(&a))]).unwrap();
    assert_eq!((r.tip_height, r.rewound_blocks), (6, 1));
    assert!(w.scan().notes.is_empty());
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    assert!(r.warnings[0].starts_with("b shows another chain from height 4"), "{:?}", r.warnings);
    // In the other order the wallet stays on a's chain and says the same of b.
    let mut w = wallet();
    let r = sync_with(&mut w, &rules, &mut [("a", &mut honest(&a)), ("b", &mut honest(&b))]).unwrap();
    assert_eq!((r.tip_height, r.rewound_blocks, r.new_notes), (6, 0, 0));
    assert!(r.warnings.len() == 1 && r.warnings[0].starts_with("b shows another chain from height 4") && r.warnings[0].contains("less work"), "{:?}", r.warnings);
}

/// The lowest heights the wallet asked `getheaders` and `getblocks` for (a forwarding node).
struct Asked<'a> {
    node: &'a Mutex<Node>,
    headers: u64,
    blocks: u64,
}

impl<'a> Asked<'a> {
    fn new(node: &'a Mutex<Node>) -> Self {
        Self { node, headers: u64::MAX, blocks: u64::MAX }
    }
}

impl NodeRpc for Asked<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        let from = params["from"].as_u64().unwrap_or(u64::MAX);
        match method {
            "getheaders" => self.headers = self.headers.min(from),
            "getblocks" => self.blocks = self.blocks.min(from),
            _ => {}
        }
        honest(self.node).call(method, params)
    }

    fn third_party(&self) -> bool {
        true
    }
}

/// A new wallet reads neither the blocks made before it nor the headers below the shipped
/// states, and still finds what is paid to it near the tip.
#[test]
fn a_new_wallet_starts_near_the_tip() {
    const TIP: u64 = 300;
    let mut w = wallet();
    let node = open_easy("new-wallet", rpc::now() - 120 * (TIP + 1));
    mine_long(&node, &w, TIP, 120, &[20, 100, TIP - 1]);
    let rules = rules_of(&node);

    // Most blocks are older than the wallet: the newest 240 are read all the same.
    let mut fresh = Wallet::from_bytes(&w.to_bytes().unwrap(), b"light passphrase").unwrap();
    fresh.scan_mut().created_unix = rpc::now();
    let mut asked = Asked::new(&node);
    let r = sync_with(&mut fresh, &rules, &mut [("a", &mut asked)]).unwrap();
    assert_eq!((asked.headers, asked.blocks), (1, TIP - 239));
    assert_eq!((r.tip_height, r.scanned_blocks, r.new_notes), (TIP, 240, 2));
    let scan = fresh.scan();
    assert_eq!((scan.birthday, scan.passed, scan.created_unix), (0, TIP - 239, 0), "decided once; the birthday stays");
    // A rescan goes back to the birthday and finds what is in the blocks passed over.
    fresh.scan_mut().rescan();
    let r = sync_with(&mut fresh, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    assert_eq!((r.scanned_blocks, fresh.scan().notes.len()), (TIP + 1, 3));

    // A wallet without a creation time reads the whole chain.
    let r = sync_with(&mut w, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    assert_eq!((r.scanned_blocks, r.new_notes), (TIP + 1, 3));

    // The states of that wallet, shipped: a new wallet follows the headers from there.
    let text = HeaderChain::restore(rules.clone(), &w.scan().headers).unwrap().start_text(50).unwrap();
    assert_eq!(text.lines().count(), 50);
    let shipped = rules.clone().with_start(&text);
    assert_eq!(shipped.start.last().unwrap().height, 50);
    let mut fresh = wallet();
    fresh.scan_mut().created_unix = rpc::now();
    let mut asked = Asked::new(&node);
    let r = sync_with(&mut fresh, &shipped, &mut [("a", &mut asked)]).unwrap();
    assert_eq!((asked.headers, asked.blocks), (51, TIP - 239));
    assert_eq!((r.tip_height, r.scanned_blocks), (TIP, 240));
    let tip = fresh.scan().headers.last().cloned();
    assert_eq!(tip, w.scan().headers.last().cloned(), "the same chain state as from the genesis");

    // A wallet from before the shipped states, or a restored one, still starts at the genesis.
    let mut old = wallet();
    let mut asked = Asked::new(&node);
    sync_with(&mut old, &shipped, &mut [("a", &mut asked)]).unwrap();
    assert_eq!((asked.headers, asked.blocks), (1, 0));

    // States that are not a chain are not used.
    let mut lines: Vec<&str> = text.lines().collect();
    lines.remove(30);
    assert!(rules.clone().with_start(&lines.join("\n")).start.is_empty());
    assert!(rules.with_start("00").start.is_empty());
}

/// This computer's clock alone passes over no block: a chain that ends before the wallet's
/// creation time, or well before the present, says the clock is ahead, and what a node claims
/// as its tip counts for nothing.
#[test]
fn a_new_wallet_with_a_wrong_clock_reads_every_block() {
    const TIP: u64 = 300;
    let w = wallet();
    let node = open_easy("new-wallet-clock", rpc::now() - 120 * (TIP + 1));
    mine_long(&node, &w, TIP, 120, &[20, 100, TIP - 1]);
    let rules = rules_of(&node);
    let sync_new = |created: u64, now: u64, node: &mut dyn NodeRpc| {
        let mut fresh = Wallet::from_bytes(&w.to_bytes().unwrap(), b"light passphrase").unwrap();
        fresh.scan_mut().created_unix = created;
        let r = sync_at(&mut fresh, &rules, &mut [("a", node)], now).unwrap();
        (r.tip_height, fresh.scan().first_height(), fresh.scan().notes.len())
    };
    let now = rpc::now();
    assert_eq!(sync_new(now, now, &mut honest(&node)), (TIP, TIP - 239, 2));
    // Three hours ahead, and still so at the first sync.
    let ahead = now + 3 * 3600;
    assert_eq!(sync_new(ahead, ahead, &mut honest(&node)), (TIP, 1, 3));
    // Set right before the first sync.
    assert_eq!(sync_new(ahead, now, &mut honest(&node)), (TIP, 1, 3));
    // Ahead by less than the chain has grown since the wallet was made.
    assert_eq!(sync_new(now - 3 * 3600, ahead, &mut honest(&node)), (TIP, 1, 3));
    // A tip that is only claimed does not make the newest blocks deep ones.
    let mut boast = hostile(&node, |method, v| {
        if method == "getinfo" {
            v["height"] = json!(100_000);
        }
    });
    assert_eq!(sync_new(now, now, &mut boast), (TIP, TIP - 239, 2));
}

/// A light node that offers free registration bound to `anchor`.
struct Registrar<'a> {
    rules: &'a LightRules,
    anchor: (u64, String),
    submitted: usize,
}

impl NodeRpc for Registrar<'_> {
    fn call(&mut self, method: &str, _: Value) -> Result<Value, WalletError> {
        Ok(match method {
            "getregistrybucket" => json!({"entries": []}),
            "getfreeregistration" => json!({
                "active_next": true, "activation_height": 1, "memory_kib": 8, "target": (u64::MAX / 4).to_string(),
                "anchor_height": self.anchor.0, "anchor_id": self.anchor.1,
            }),
            "submitfreeregistration" => {
                self.submitted += 1;
                json!({"id": "ab"})
            }
            m => return Err(WalletError::Node(m.into())),
        })
    }

    fn third_party(&self) -> bool {
        true
    }

    fn verified(&mut self) -> Option<z0_wallet::headers::Verified<'_>> {
        Some(z0_wallet::headers::Verified { rules: self.rules, servers: vec![] })
    }
}

/// A public node behind the header checks of light mode.
struct Checking<'a> {
    rules: &'a LightRules,
    node: Public<'a>,
}

impl NodeRpc for Checking<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        self.node.call(method, params)
    }

    fn third_party(&self) -> bool {
        true
    }

    fn verified(&mut self) -> Option<z0_wallet::headers::Verified<'_>> {
        Some(z0_wallet::headers::Verified { rules: self.rules, servers: vec![Server { name: "node".into(), rpc: &mut self.node }] })
    }
}

/// Blocks an older wallet marked without their payment digest get it from the header, or are
/// scanned again when their id is no longer kept.
#[test]
fn marks_of_an_older_wallet_are_checked_against_the_header() {
    let mut w = wallet();
    let keys = w.unlock(b"light passphrase").unwrap();
    let node = chain("old-marks", &w, 6, &[2]);
    let rules = rules_of(&node);
    sync_with(&mut w, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    w.scan_mut().undecrypted = vec![3, 5];
    assert!(w.scan().marked_payments.is_empty());

    let mut old = w.clone();
    let r = receive(&mut old, &keys, &mut Checking { rules: &rules, node: honest(&node) }).unwrap();
    assert_eq!((r.blocks, r.left), (2, 0));
    assert!(old.scan().undecrypted.is_empty() && old.scan().marked_payments.is_empty());

    // A payment the header does not bind.
    let add = |method: &str, v: &mut Value| {
        if method == "getblocks" {
            for b in v["blocks"].as_array_mut().unwrap().iter_mut().filter(|b| b["height"] == 5) {
                b["payment_statements"] = json!(["00ff"]);
            }
        }
    };
    let mut old = w.clone();
    let e = receive(&mut old, &keys, &mut Checking { rules: &rules, node: hostile(&node, add) }).unwrap_err();
    assert!(e.to_string().contains("block 5 does not have the payments"), "{e}");

    // A header that names other payments does not hash to the scanned id: the block stays marked.
    let mut old = w.clone();
    let swap = |method: &str, v: &mut Value| {
        if method == "getheaders" {
            for h in v["headers"].as_array_mut().unwrap().iter_mut().filter(|h| h["height"] == 5 || h["id"].is_string()) {
                h["reward_outputs"].as_array_mut().unwrap().pop();
            }
        }
    };
    receive(&mut old, &keys, &mut Checking { rules: &rules, node: hostile(&node, swap) }).unwrap();
    assert_eq!(old.scan().undecrypted, [3, 5]);

    // Too old to check: a step gives way to the sync, which scans the blocks again.
    let mut old = w.clone();
    old.scan_mut().recent.drain(..4);
    let mut again = old.clone();
    let mut rpc = Checking { rules: &rules, node: honest(&node) };
    let r = receive_until(&mut old, &keys, &mut rpc, Some(std::time::Instant::now())).unwrap();
    assert_eq!((r.left, old.scan().cursor().is_none()), (2, true));
    let r = receive(&mut again, &keys, &mut rpc).unwrap();
    assert_eq!((r.left, again.scan().cursor().unwrap().height, again.scan().notes.len()), (0, 6, 1));
}

/// The work of a free registration is bound to a block this wallet checked, where it holds one
/// at that height.
#[test]
fn free_registration_work_is_bound_to_a_checked_block() {
    let mut w = wallet();
    let node = chain("anchored-work", &w, 6, &[]);
    let rules = rules_of(&node);
    sync_with(&mut w, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    let id = hex::encode(node.lock().unwrap().best_block_id_at(4).unwrap());
    for (anchor, ok) in [((4, id.clone()), true), ((5, id), false), ((90, "77".repeat(64)), true)] {
        let mut r = Registrar { rules: &rules, anchor: anchor.clone(), submitted: 0 };
        let out = z0_wallet::free_register_checked(&w.chain_id(), w.capability(), &w.scan().headers, &mut r, &std::sync::atomic::AtomicBool::new(false), &mut |_, _| {});
        assert_eq!((out.is_ok(), r.submitted), (ok, usize::from(ok)), "{anchor:?}: {out:?}");
    }
}

/// The search for a new wallet's first block goes on where a time limit stopped it.
#[test]
fn a_new_wallet_finds_its_start_in_steps() {
    const TIP: u64 = 300;
    let mut w = wallet();
    let node = open_easy("new-wallet-steps", rpc::now() - 120 * (TIP + 1));
    mine_long(&node, &w, TIP, 120, &[20, TIP - 1]);
    let rules = rules_of(&node);
    w.scan_mut().created_unix = rpc::now();
    let mut lowest = vec![];
    for step in 0.. {
        assert!(step < 10);
        let mut asked = Asked::new(&node);
        let mut servers = vec![Server { name: "a".into(), rpc: &mut asked }];
        let r = light_sync_until(&mut w, &mut servers, &rules, rpc::now(), Some(std::time::Instant::now())).unwrap();
        w = Wallet::from_bytes(&w.to_bytes().unwrap(), b"light passphrase").unwrap();
        lowest.push(asked.headers);
        if !r.partial {
            break;
        }
    }
    assert!(lowest.len() > 1 && lowest[1] > 1, "{lowest:?}");
    assert_eq!((w.scan().first_height(), w.scan().notes.len(), w.scan().created_unix), (TIP - 239, 1, 0));
}

/// A node on another chain than the shipped states is refused, not followed.
#[test]
fn a_node_that_does_not_continue_the_shipped_states_is_not_followed() {
    let mut w = wallet();
    let node = open_easy("shipped", rpc::now() - 5000);
    mine_long(&node, &w, 40, 120, &[]);
    let rules = rules_of(&node);
    sync_with(&mut w, &rules, &mut [("a", &mut honest(&node))]).unwrap();
    let text = HeaderChain::restore(rules.clone(), &w.scan().headers).unwrap().start_text(30).unwrap();
    let shipped = rules.with_start(&text);
    let other = Mutex::new(Node::open_with(&dir("shipped-other").join("node"), node.lock().unwrap().params().clone()).unwrap().0);
    mine_long(&other, &w, 45, 100, &[1]);
    let mut fresh = wallet();
    fresh.scan_mut().created_unix = rpc::now() + 3 * 3600;
    let r = sync_with(&mut fresh, &shipped, &mut [("b", &mut honest(&other)), ("a", &mut honest(&node))]).unwrap();
    assert_eq!(r.tip_height, 40);
    assert!(r.warnings.iter().any(|m| m.starts_with("b ")), "{:?}", r.warnings);
}
