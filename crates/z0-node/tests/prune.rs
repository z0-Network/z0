//! Proof pruning on a node: old blocks rewritten in digest form keep their ids, statements and
//! replay, and the space of their proofs is given back. The proof test double accepts a proof
//! that starts with SHA3-512(statement || context) and runs on to a realistic size.
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_ledger::PaymentProofVerifier;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::{prune, rpc, store, NetworkParams, Node};
use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const T0: u64 = 1_900_000_000;
const PROOF: usize = 200_000;

struct Padded;
fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    let mut p = h.finalize().to_vec();
    p.resize(PROOF, 0x5A);
    p
}
impl PaymentProofVerifier for Padded {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-prune-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 250;
    p
}

fn mine(node: &Mutex<Node>, t: &TemplateInfo, time: u64) -> Submitted {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    node.lock().unwrap().submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).unwrap()
}

fn template(node: &Mutex<Node>, payout: &str, time: u64) -> TemplateInfo {
    node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, payout, time).unwrap()
}

fn pay(node: &Mutex<Node>, n: u8) {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    let key = KEY.get_or_init(|| WalletKeys::generate().unwrap().recipient_key().public_key().to_vec());
    let (c, anchor) = {
        let n = node.lock().unwrap();
        (n.chain().ledger().params().clone(), n.chain().ledger().note_root_at(0).unwrap())
    };
    let commitment = [0xC0 ^ n; 64];
    let ctx = output_encryption_context(c.chain_id, c.protocol_version, c.validation_tag, 0, &commitment).unwrap();
    let statement = PaymentStatement {
        chain_id: c.chain_id,
        protocol_version: c.protocol_version,
        validation_tag: c.validation_tag,
        anchor,
        input_nullifiers: vec![[n; 64]],
        outputs: vec![PaymentOutput { commitment, envelope: z0_crypto::seal(key, &ctx, &[7u8; 410]).unwrap() }],
        native_fee: z0_core::Amount::from_atomic(1),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap();
    let proof = proof_for(&statement, &node.lock().unwrap().chain().ledger().expected_context(anchor));
    let r = rpc::handle(node, &json!({"method": "submitpayment", "params": {"statement_hex": hex::encode(&statement), "proof_hex": hex::encode(&proof)}}));
    assert!(r.get("error").is_none(), "{r}");
}

fn statements(node: &Mutex<Node>) -> Value {
    rpc::handle(node, &json!({"method": "getblocks", "params": {"from": 0, "count": 100, "statements": true}}))["result"]["blocks"].clone()
}

/// (blocks kept in digest form, bytes the store takes on disk)
fn store_state(d: &std::path::Path) -> (usize, u64) {
    let path = d.join("blocks.z0");
    let mut stripped = 0;
    store::scan(&path, |_, _, o| {
        stripped += usize::from(o.stripped);
        Ok(())
    })
    .unwrap();
    (stripped, std::fs::metadata(&path).unwrap().blocks() * 512)
}

#[test]
fn old_blocks_lose_their_proofs_and_keep_everything_else() {
    let d = dir("node");
    let open = || Mutex::new(Node::open_with_verifier(&d, params(), Arc::new(Padded)).unwrap().0);
    let node = open();
    for h in 1..=30u64 {
        pay(&node, h as u8);
        if h == 3 {
            // A rival of block 3, mined later: a side branch with its own copy of the payment.
            let rival = template(&node, "rival", T0 + 60 * h + 1);
            assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * h), T0 + 60 * h), Submitted::Extended);
            pay(&node, 200);
            assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * h + 30), T0 + 60 * h + 30), Submitted::Extended);
            assert_eq!(mine(&node, &rival, T0 + 60 * h + 40), Submitted::SideBranch);
            continue;
        }
        assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * h), T0 + 60 * h), Submitted::Extended);
    }
    let tip = node.lock().unwrap().chain().ledger().tip_id();
    let before = statements(&node);
    let (none, full_size) = store_state(&d);
    assert_eq!(none, 0);

    // An archive node prunes nothing.
    node.lock().unwrap().set_prune_depth(None);
    assert_eq!(prune::with_floor(31, || prune::run(&node)).unwrap(), prune::Pruned::default());
    // Without a settled height nothing is old enough.
    node.lock().unwrap().set_prune_depth(Some(10));
    assert_eq!(prune::run(&node).unwrap().records, 0);
    // Settled to 25, ten blocks deep: best-chain blocks 1 to 21 (block 4 and the rival
    // included) lose their proofs.
    let done = prune::with_floor(25, || prune::run(&node)).unwrap();
    assert_eq!(done.records, 22);
    assert!(done.freed >= 22 * (PROOF as u64 - 1000));
    let (stripped, pruned_size) = store_state(&d);
    assert_eq!(stripped, 22);
    assert!(pruned_size < full_size / 2, "{pruned_size} of {full_size} bytes");
    // A second pass has nothing left below the same limits; later blocks wait for theirs.
    assert_eq!(prune::with_floor(25, || prune::run(&node)).unwrap().records, 0);

    assert_eq!(statements(&node), before, "statements and rewards are served as before");
    {
        let n = node.lock().unwrap();
        let (_, b) = n.best_block_at(5).unwrap();
        let (body, _) = z0_ledger::decode_block_body(&b.body).unwrap();
        assert!(body.payments[0].proof.is_empty() && !body.payments[0].statement.is_empty());
        let (_, r) = n.best_ref_at(5).unwrap();
        assert_eq!(n.block_reader().read(r).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        let (_, r) = n.best_ref_at(28).unwrap();
        assert!(n.block_reader().read(r).is_ok(), "recent blocks stay whole");
    }
    let state = node.lock().unwrap().chain().ledger().state_digest();
    drop(node);
    // From the checkpoint, and by a full replay of the pruned store: the same chain.
    let node = open();
    let reopened = |n: &Node| (n.chain().ledger().tip_id(), n.chain().ledger().state_digest());
    assert_eq!(reopened(&node.lock().unwrap()), (tip, state));
    drop(node);
    std::fs::remove_file(d.join(z0_node::checkpoint::CHECKPOINT_FILE)).unwrap();
    let (n, report) = Node::open_with_verifier(&d, params(), Arc::new(Padded)).unwrap();
    assert_eq!(report.replayed, 32);
    assert_eq!((n.chain().ledger().tip_id(), n.chain().ledger().state_digest()), (tip, state));
    let node = Mutex::new(n);
    assert_eq!(statements(&node), before);
    // The chain goes on.
    pay(&node, 99);
    assert_eq!(mine(&node, &template(&node, "miner", T0 + 60 * 40), T0 + 60 * 40), Submitted::Extended);
    let _ = std::fs::remove_dir_all(&d);
}
