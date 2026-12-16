//! Read-only wallet RPC: `getblocks` and `getblockcount`.
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};
use z0_ledger::issuance::{RewardOpening, RewardRole};
use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::Seal;
use z0_node::{rpc, Node};

const T0: u64 = 1_900_000_000;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-rpcblocks-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn mine_qpow(node: &Mutex<Node>, payout: &str, time: u64) {
    let mut n = node.lock().unwrap();
    let t = n.template(ProofFamily::QuantusQpow, payout, time).unwrap();
    let seal = Seal::Qpow(
        z0_qpow::mine(z0_qpow::test_header(t.height as u8, TreasuryParams::dev().quantus_rewards_preimage), t.commitment, &t.target_be, 1 << 24)
            .expect("qpow seal"),
    );
    n.submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).unwrap();
}

fn call(node: &Mutex<Node>, method: &str, params: Value) -> Value {
    rpc::handle(node, &json!({"method": method, "params": params}))
}

#[test]
fn getblocks_returns_main_chain_rewards() {
    let d = dir("main");
    let node = Mutex::new(Node::open_with(&d, z0_node::NetworkParams::dev(T0)).unwrap().0);
    for i in 1..=4u64 {
        mine_qpow(&node, "wallet-test", T0 + 60 * i);
    }
    assert_eq!(call(&node, "getblockcount", json!({}))["result"], 4);
    let info = call(&node, "getinfo", json!({}));
    let chain = node.lock().unwrap().params().chain();
    assert_eq!(info["result"]["chain_id"], hex::encode(chain.chain_id));
    assert_eq!(info["result"]["protocol_version"], chain.protocol_version);

    let r = call(&node, "getblocks", json!({"from": 0, "count": 500}));
    let r = &r["result"];
    assert_eq!(r["tip_height"], 4);
    let blocks = r["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 5);
    assert_eq!(blocks[0]["height"], 0);
    assert!(blocks[0]["family"].is_null());
    assert_eq!(blocks[4]["id"], r["tip"]);
    let miner_cap = node.lock().unwrap().payout_capability("wallet-test").unwrap();
    for (h, b) in blocks.iter().enumerate().skip(1) {
        assert_eq!(b["height"], h as u64);
        assert_eq!(b["family"], "qpow");
        assert_eq!(b["parent"], blocks[h - 1]["id"], "parent links");
        assert_eq!(b["payments"], 0);
        let outs = b["reward_outputs"].as_array().unwrap();
        let opens = b["reward_openings"].as_array().unwrap();
        assert_eq!(outs.len(), 2);
        assert_eq!(opens.len(), 2);
        // Each opening recomputes to its published commitment.
        for (o, c) in opens.iter().zip(outs) {
            let o = RewardOpening::from_bytes(&hex::decode(o.as_str().unwrap()).unwrap()).unwrap();
            assert_eq!(hex::encode(o.commitment(chain.chain_id, chain.protocol_version).unwrap()), c.as_str().unwrap());
        }
        let miner = RewardOpening::from_bytes(&hex::decode(opens[0].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(miner.role, RewardRole::Miner);
        assert_eq!(miner.capability, miner_cap);
    }

    // Windows, clipping and argument checks.
    let r = call(&node, "getblocks", json!({"from": 2, "count": 2}));
    let heights: Vec<u64> = r["result"]["blocks"].as_array().unwrap().iter().map(|b| b["height"].as_u64().unwrap()).collect();
    assert_eq!(heights, vec![2, 3]);
    let r = call(&node, "getblocks", json!({"from": 3, "count": 100}));
    assert_eq!(r["result"]["blocks"].as_array().unwrap().len(), 2);
    let r = call(&node, "getblocks", json!({"from": 99}));
    assert_eq!(r["result"]["blocks"].as_array().unwrap().len(), 0);
    assert!(call(&node, "getblocks", json!({"from": 1, "count": 501}))["error"].is_string());
    assert!(call(&node, "getblocks", json!({"from": 1, "count": 0}))["error"].is_string());
    assert!(call(&node, "getblocks", json!({"from": "x"}))["error"].is_string());
    let r = call(&node, "getblocks", json!({"from": u64::MAX, "count": 500}));
    assert_eq!(r["result"]["blocks"].as_array().unwrap().len(), 0);
}

#[test]
fn getblocktemplate_accepts_a_z0_address_payout() {
    let d = dir("address");
    let node = Mutex::new(Node::open_with(&d, z0_node::NetworkParams::dev(T0)).unwrap().0);
    let chain_id = node.lock().unwrap().params().chain().chain_id;
    let cap = z0_relation::WalletKeys::generate().unwrap().recipient_capability(chain_id).unwrap().to_bytes();
    let address = z0_address::encode(&cap, chain_id).unwrap();
    assert!(address.starts_with("z0dev1"));
    // The address, its upper-case QR form and the hex capability all pay the same capability.
    for payout in [address.clone(), address.to_ascii_uppercase(), hex::encode(&cap)] {
        assert_eq!(node.lock().unwrap().payout_capability(&payout).unwrap(), cap);
    }
    let t = call(&node, "getblocktemplate", json!({"family": "qpow", "payout": address}));
    assert!(t["result"]["header_hex"].is_string(), "{t}");
    mine_qpow(&node, &address, T0 + 60);
    let r = call(&node, "getblocks", json!({"from": 1, "count": 1}));
    let opening = r["result"]["blocks"][0]["reward_openings"][0].as_str().unwrap().to_string();
    let miner = RewardOpening::from_bytes(&hex::decode(opening).unwrap()).unwrap();
    assert_eq!((miner.role, miner.capability), (RewardRole::Miner, cap.clone()));
    // A mistyped address is refused, never taken as a dev label.
    let mut bad = address.clone();
    bad.replace_range(20..21, if &address[20..21] == "q" { "p" } else { "q" });
    let e = call(&node, "getblocktemplate", json!({"family": "qpow", "payout": bad}));
    assert!(e["error"].as_str().unwrap().contains("payout address"), "{e}");
    // An address of another network is refused too.
    let other = z0_address::encode_unchecked(&cap, "z0t");
    let e = call(&node, "getblocktemplate", json!({"family": "qpow", "payout": other}));
    assert!(e["error"].is_string(), "{e}");
    // Labels still work on dev networks.
    assert!(call(&node, "getblocktemplate", json!({"family": "qpow", "payout": "pool-1"}))["result"].is_object());
}

/// The explorer fields: `target_hex`, `anchors`, `version`, `profile`, `family_names`,
/// `peers`, profile epochs, `getepochinfo`, `gettxstatus {id}` and `getburns`.
#[test]
fn explorer_fields_on_dev_blocks() {
    let d = dir("explorer");
    let node = Mutex::new(Node::open_with(&d, z0_node::NetworkParams::dev(T0 + 7)).unwrap().0);
    for i in 1..=3u64 {
        mine_qpow(&node, "explorer-test", T0 + 7 + 60 * i);
    }
    let info = call(&node, "getinfo", json!({}))["result"].clone();
    let version = info["version"].as_str().unwrap();
    assert!(version.starts_with(env!("CARGO_PKG_VERSION")), "{version}");
    assert_eq!(version != env!("CARGO_PKG_VERSION"), rpc::GIT_DESCRIBE.is_some());
    assert_eq!(info["profile"], "dev");
    let names = info["family_names"].as_array().unwrap();
    assert_eq!(names.len(), info["family_blocks"].as_array().unwrap().len());
    let qpow = names.iter().position(|f| f == "qpow").expect("qpow family named");
    assert_eq!(info["family_blocks"][qpow], 3);
    assert!(info["peers"].is_null(), "no P2P network attached");

    // target_hex: the header's target, big-endian, in getblockinfo and getblocksummary.
    let header = {
        let n = node.lock().unwrap();
        z0_mining::ChildHeader::from_bytes(&n.best_block_at(2).unwrap().1.header).unwrap()
    };
    let mut be = header.target;
    be.reverse();
    let b2 = call(&node, "getblockinfo", json!({"height": 2}))["result"].clone();
    assert_eq!(b2["target_hex"], hex::encode(be));
    assert_eq!(b2["anchors"], json!([]), "a dev block without an anchor section");
    for field in ["height", "id", "parent", "family", "time", "target_hex", "anchors", "size", "payment_fees", "rewards", "payments", "stake", "confirmations", "tip_height", "finalized_height", "final"] {
        assert!(b2.get(field).is_some(), "getblockinfo keeps `{field}`");
    }
    for reward in b2["rewards"].as_array().unwrap() {
        for field in ["role", "amount", "name", "address", "commitment"] {
            assert!(reward.get(field).is_some(), "a reward entry keeps `{field}`");
        }
    }
    let miner = b2["rewards"].as_array().unwrap().iter().find(|r| r["role"] == "miner").expect("a miner reward");
    assert_eq!((miner["name"].as_str(), miner["profile"].is_null()), (Some("Miner"), true));
    let summary = call(&node, "getblocksummary", json!({"from": 3, "count": 4}))["result"].clone();
    let rows = summary["blocks"].as_array().unwrap();
    assert_eq!(rows[1]["height"], 2);
    assert_eq!(rows[1]["target_hex"], b2["target_hex"]);
    assert!(rows[3]["target_hex"].is_null(), "genesis has no family target");
    assert!(call(&node, "getblockinfo", json!({"height": 0}))["result"]["target_hex"].is_null());

    // Staking epochs from the profile (dev: 1440).
    let s = call(&node, "getstakinginfo", json!({}))["result"].clone();
    assert_eq!(s["epoch_blocks"], 1440);
    assert_eq!(s["epoch"], 0);
    let e = call(&node, "getepochinfo", json!({}))["result"].clone();
    assert_eq!((e["epoch"].as_u64(), e["epoch_blocks"].as_u64(), e["last_height"].as_u64()), (Some(0), Some(1440), Some(1439)));
    assert_eq!((e["eligible_weight"].as_u64(), e["current"].as_bool()), (Some(0), Some(true)));
    assert!(e["participation_ppm"].is_null());
    assert_eq!(call(&node, "getepochinfo", json!({"epoch": 1}))["result"]["epoch"], 1);
    assert!(call(&node, "getepochinfo", json!({"epoch": 2}))["error"].as_str().unwrap().contains("after the next epoch"));

    // An unknown payment id; a malformed one.
    let r = call(&node, "gettxstatus", json!({"id": hex::encode([7u8; 64])}))["result"].clone();
    assert_eq!(r, json!({"found": false, "kind": "payment", "in_mempool": false, "reference_height": null}));
    assert!(call(&node, "gettxstatus", json!({"id": "00"}))["error"].as_str().unwrap().contains("id"));

    let burns = call(&node, "getburns", json!({}))["result"].clone();
    assert_eq!((burns["supported"].as_bool(), burns["burns"].as_array().map(Vec::len)), (Some(false), Some(0)));
    assert_eq!(burns["supply_burned"], call(&node, "getsupply", json!({}))["result"]["burned"]);
    let _ = std::fs::remove_dir_all(&d);
}

/// A `getblocks` answer is bounded by blocks, stored bytes read and answer size
/// before it is built (fewer blocks and `more: true`, never an error), and the public listener
/// clips a wallet's 500-block request.
#[test]
fn getblocks_work_and_size_are_capped_up_front() {
    use z0_node::public_rpc::{handle_public, PUBLIC_GETBLOCKS};
    use z0_node::rpc::{get_blocks_limited, GetBlocksLimits, LOCAL_GETBLOCKS};
    let d = dir("caps");
    let node = Mutex::new(Node::open_with(&d, z0_node::NetworkParams::dev(T0)).unwrap().0);
    for i in 1..=6u64 {
        mine_qpow(&node, "wallet-test", T0 + 60 * i);
    }
    let heights = |v: &Value| v["blocks"].as_array().unwrap().iter().map(|b| b["height"].as_u64().unwrap()).collect::<Vec<_>>();
    let ask = json!({"from": 1, "count": 500});
    let (all, stored) = get_blocks_limited(&node, &ask, LOCAL_GETBLOCKS).unwrap();
    assert_eq!((heights(&all), all["more"].clone()), (vec![1, 2, 3, 4, 5, 6], json!(false)));
    assert!(stored > 0);
    // By count: clipped, not refused.
    let (v, _) = get_blocks_limited(&node, &ask, GetBlocksLimits { max_count: 2, ..LOCAL_GETBLOCKS }).unwrap();
    assert_eq!((heights(&v), v["more"].clone()), (vec![1, 2], json!(true)));
    // By stored bytes read: at least one block.
    let (v, read) = get_blocks_limited(&node, &ask, GetBlocksLimits { max_stored_bytes: 1, ..LOCAL_GETBLOCKS }).unwrap();
    assert_eq!((heights(&v), v["more"].clone()), (vec![1], json!(true)));
    assert!(read < stored);
    // By answer size: at least one block.
    let (v, _) = get_blocks_limited(&node, &json!({"from": 3, "count": 4, "statements": true}), GetBlocksLimits { max_answer_bytes: 1, ..LOCAL_GETBLOCKS }).unwrap();
    assert_eq!((heights(&v), v["more"].clone()), (vec![3], json!(true)));
    // The blocks themselves are the same as in the full answer.
    assert_eq!(v["blocks"][0]["id"], all["blocks"][2]["id"]);
    assert_eq!(v["blocks"][0]["reward_openings"], all["blocks"][2]["reward_openings"]);
    // The public listener: a wallet's 500-block request is answered within its bounds.
    assert!(PUBLIC_GETBLOCKS.max_count < 500 && PUBLIC_GETBLOCKS.max_stored_bytes < LOCAL_GETBLOCKS.max_stored_bytes);
    let r = handle_public(&node, &json!({"method": "getblocks", "params": {"from": 0, "count": 500}}), None);
    assert_eq!(heights(&r["result"]), vec![0, 1, 2, 3, 4, 5, 6]);
    // The count rule itself is unchanged.
    assert!(call(&node, "getblocks", json!({"from": 0, "count": 501}))["error"].is_string());
}
