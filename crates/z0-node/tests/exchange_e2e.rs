//! What an exchange needs, end to end, over the two HTTP RPCs it would really use: a z0d node
//! (`rpc::serve`) and `z0-wallet-rpc` servers (`wallet_rpc::serve`) talking to that node over
//! HTTP with bearer tokens.
//!
//! * `exchange_deposits_withdrawals_proofs_and_watch_only`: many deposit addresses, deposits
//!   credited per subaddress with exact amounts, confirmations and finality, watch-only servers
//!   from exported view keys, withdrawals to final, payment proofs, address validation and the
//!   node methods an exchange polls.
//! * `documented_rpc_is_what_the_servers_serve`: docs/exchanges.md section 9 (wallet and node
//!   tables) and the node tables of docs/explorer.md against the running servers, in both
//!   directions: a documented method, parameter or result field the server lacks fails, and so
//!   does a served one the document does not list.
//!
//! Customer deposits are built by hand as in `wallet_recovery.rs`. Proofs use the TEST DOUBLE
//! verifier (SHA3-512 over the statement and the ledger context), so no prover runs and proving
//! time is not measured; withdrawals are still real wallet sends checked natively.
mod wallet_flow;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use wallet_flow::{dir, mine, params, InProcess};
use z0_core::Amount;
use z0_crypto::seal_for_relation;
use z0_ledger::PaymentProofVerifier;
use z0_node::{rpc, Node};
use z0_relation::{output_encryption_context, NoteOpening, NoteParameters, NotePolicy, PaymentOutput, PaymentStatement, RecipientCapability, TransportContext, NATIVE_ASSET_ID};
use z0_wallet::node::HttpNode;
use z0_wallet::viewkey::{ViewKey, ViewLevel};
use z0_wallet::wallet_rpc::{NodeFactory, ProveFn, WalletService};
use z0_wallet::{receive, sync, CapabilityForm, KdfParams, NodeRpc, Wallet};

const PASS: &[u8] = b"exchange test passphrase";
const FEE: u64 = 1_000;
const NODE_TOKEN: &str = "node-token-for-the-exchange-test";
const WALLET_TOKEN: &str = "wallet-token-for-the-exchange-test";
/// Customers of the exchange: more than the restore lookahead of 50.
const CUSTOMERS: u32 = 60;

struct ContextBound;
fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}
impl PaymentProofVerifier for ContextBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// One JSON-RPC call over HTTP: `Ok(result)` or `Err(error text)`.
fn http(url: &str, token: &str, method: &str, params: Value) -> Result<Value, String> {
    HttpNode::new(url, token).call(method, params).map_err(|e| e.to_string().trim_start_matches("node: ").to_string())
}

fn wait_up(url: &str, token: &str, method: &str) {
    let t = Instant::now();
    while http(url, token, method, json!({})).is_err() {
        assert!(t.elapsed() < Duration::from_secs(30), "{url} did not come up");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A customer payment into the exchange, as the chain holds it.
struct Deposit {
    /// Payment id (`submitpayment`).
    id: String,
    height: u64,
    /// Output commitments (hex), in the order of the outputs paid.
    commitments: Vec<String>,
}

/// The exchange's machines: one node, one hot wallet server, and whatever watch-only servers
/// the test starts.
struct Exchange {
    dir: PathBuf,
    node: Arc<Mutex<Node>>,
    node_url: String,
    hot_url: String,
    hot_path: PathBuf,
    chain_id: [u8; 32],
    /// Address text by subaddress index (0 is the primary address).
    addresses: BTreeMap<u32, String>,
    /// The network's note version (2, or 3 on the network of [`params_v3`]).
    note_version: u16,
}

/// The network name of [`params_v3`].
const V3_NETWORK: &str = "z0-dev-v3";
/// Atoms burned per registered address on that network.
const REGISTRY_BURN: u64 = 100_000;

/// The fee floor of that network: atoms per payment, per input and per output.
const FLOOR: (u64, u64) = (1_000, 1_000);
/// The floor of a payment with one input and two outputs.
const FLOOR_1X2: u64 = FLOOR.0 + 3 * FLOOR.1;

/// A dev network with note version 3, an address registry and a fee floor.
fn params_v3() -> z0_node::params::NetworkParams {
    let mut p = params();
    p.network = V3_NETWORK.into();
    p.note_version = Some(3);
    p.registry = Some(z0_node::params::RegistryPins { activation_height: 0, burn: REGISTRY_BURN, max_per_block: 4 });
    p.fee_floor = Some(z0_node::params::FeeFloorPins { base: FLOOR.0, per_item: FLOOR.1 });
    // Owner keys (the dev set), so `getregistry` has a key set and a scheduled update.
    p.governance = Some(z0_node::params::GovernancePins::dev());
    p.with_dev_development()
}

impl Exchange {
    fn start(tag: &str) -> Self {
        Self::start_on(tag, params(), CapabilityForm::V2)
    }

    /// An exchange on the note version 3 network: its hot wallet has a version 3 address.
    fn start_v3(tag: &str) -> Self {
        Self::start_on(tag, params_v3(), CapabilityForm::V3(None))
    }

    fn start_on(tag: &str, params: z0_node::params::NetworkParams, form: CapabilityForm<'_>) -> Self {
        let d = dir(tag);
        let (network, note_version) = (params.network.clone(), params.note_version());
        let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), params, Arc::new(ContextBound)).unwrap().0));
        let node_url = format!("http://127.0.0.1:{}", free_port());
        {
            let (node, addr) = (node.clone(), node_url.trim_start_matches("http://").to_string());
            std::thread::spawn(move || rpc::serve(node, &addr, NODE_TOKEN.into()));
        }
        wait_up(&node_url, NODE_TOKEN, "getinfo");
        let chain_id: [u8; 32] = hex::decode(http(&node_url, NODE_TOKEN, "getinfo", json!({})).unwrap()["chain_id"].as_str().unwrap()).unwrap().try_into().unwrap();
        // The hot wallet, from a recovery phrase.
        let hot_path = d.join("hot.json");
        let (hot, phrase) = Wallet::create_with_phrase_as(&network, PASS, KdfParams::insecure_for_tests(), form).unwrap();
        assert_eq!(phrase.split(' ').count(), 24);
        hot.save_new(&hot_path).unwrap();
        let mut ex = Self { dir: d, node, node_url, hot_url: String::new(), hot_path: hot_path.clone(), chain_id, addresses: BTreeMap::new(), note_version };
        let (wallet, keys) = Wallet::open_with_keys(&hot_path, PASS).unwrap();
        ex.hot_url = ex.serve_wallet(wallet, hot_path, Some(keys), true);
        ex
    }

    /// Start a wallet server on its own port; it reaches the node over HTTP.
    fn serve_wallet(&self, wallet: Wallet, path: PathBuf, keys: Option<z0_relation::WalletKeys>, prover: bool) -> String {
        let node_url = self.node_url.clone();
        let factory: NodeFactory = Arc::new(move || Box::new(HttpNode::new(&node_url, NODE_TOKEN)) as Box<dyn NodeRpc>);
        let prove: Option<ProveFn> = prover.then(|| Arc::new(|p: &z0_wallet::PreparedSend, _: &AtomicBool| Ok(proof_for(&p.statement, &p.context))) as ProveFn);
        let service = Arc::new(WalletService::new(wallet, path, keys, factory, prove));
        let addr = format!("127.0.0.1:{}", free_port());
        {
            let addr = addr.clone();
            std::thread::spawn(move || z0_wallet::wallet_rpc::serve(service, &addr, WALLET_TOKEN));
        }
        let url = format!("http://{addr}");
        wait_up(&url, WALLET_TOKEN, "get_address");
        url
    }

    fn node_rpc(&self, method: &str, params: Value) -> Value {
        http(&self.node_url, NODE_TOKEN, method, params).unwrap_or_else(|e| panic!("z0d {method}: {e}"))
    }

    fn hot(&self, method: &str, params: Value) -> Value {
        http(&self.hot_url, WALLET_TOKEN, method, params).unwrap_or_else(|e| panic!("wallet {method}: {e}"))
    }

    fn tip(&self) -> u64 {
        self.node_rpc("getinfo", json!({}))["height"].as_u64().unwrap()
    }

    fn mine(&self, n: u64) {
        for _ in 0..n {
            mine(&self.node, "someone-else");
        }
    }

    fn finality_depth(&self) -> u64 {
        self.node.lock().unwrap().params().finality_depth.unwrap()
    }

    /// One deposit address per customer, through the wallet server.
    fn hand_out_addresses(&mut self, customers: u32) {
        self.addresses.insert(0, self.hot("get_address", json!({}))["address"].as_str().unwrap().to_string());
        for c in 1..=customers {
            let a = self.hot("new_address", json!({"label": format!("customer-{c}")}));
            assert_eq!((a["index"].as_u64(), a["label"].as_str()), (Some(u64::from(c)), Some(format!("customer-{c}").as_str())), "addresses are handed out in order");
            self.addresses.insert(c, a["address"].as_str().unwrap().to_string());
        }
    }

    /// A customer pays `outputs` (subaddress index, atoms) in one payment, which is mined at
    /// once. The customer knows only the address text.
    fn deposit(&self, outputs: &[(u32, u64)]) -> Deposit {
        let to: Vec<(String, u64)> = outputs.iter().map(|(i, a)| (self.addresses[i].clone(), *a)).collect();
        let d = self.pay_unmined(&to);
        assert_eq!(mine(&self.node, "someone-else"), 1, "the deposit is mined");
        Deposit { height: self.tip(), ..d }
    }

    /// What a sender does with a short address: ask the node's registry, check the answer
    /// against the address's handle, and take the tag.
    fn resolve(&self, address: &str) -> (Vec<u8>, Option<[u8; 4]>) {
        if !z0_address::short::is_short_address(address) {
            return (z0_address::decode(address, self.chain_id).unwrap(), None);
        }
        let short = z0_address::short::ShortAddress::decode(address, &self.chain_id).unwrap();
        let r = self.node_rpc("resolveaddress", json!({"address": address}));
        assert_eq!((r["found"].as_bool(), r["settled"].as_bool()), (Some(true), Some(true)), "{address}: {r}");
        let capability = hex::decode(r["capability"].as_str().unwrap()).unwrap();
        assert!(short.matches(&self.chain_id, &capability), "the node's answer hashes to the address's handle");
        (capability, short.tag)
    }

    /// The node's fee floor of a payment of this shape (0 without one).
    fn fee_floor(&self, inputs: usize, outputs: usize) -> u64 {
        let f = &self.node_rpc("getinfo", json!({}))["fee_floor"];
        f["base"].as_u64().unwrap_or(0) + f["per_item"].as_u64().unwrap_or(0) * (inputs + outputs) as u64
    }

    /// Submit a hand-built payment to `outputs` (address text, atoms); it waits in the mempool.
    fn pay_unmined(&self, outputs: &[(String, u64)]) -> Deposit {
        let tip = self.tip();
        let anchor = self.node_rpc("getanchors", json!({"count": 1}))["anchors"][0]["root"].as_str().unwrap().to_string();
        let ctx = z0_wallet::send::parse_context(&self.node_rpc("getpaymentcontext", json!({"anchor": anchor, "reference_height": tip}))["context"]).unwrap();
        let mut outs = Vec::new();
        let mut commitments = Vec::new();
        for (j, (address, amount)) in outputs.iter().enumerate() {
            let (capability, tag) = self.resolve(address);
            let cap = RecipientCapability::from_bytes(&capability, ctx.chain_id).unwrap();
            let parameters =
                NoteParameters { chain_id: ctx.chain_id, creation_version: ctx.protocol_version, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(*amount), serial: random(), policy: NotePolicy::Payment };
            let o = match tag {
                Some(tag) => NoteOpening::new_recipient_tagged(parameters, &cap, random(), tag),
                None => NoteOpening::new_recipient(parameters, &cap, random()),
            }
            .unwrap();
            let c = o.commitment();
            let ectx = output_encryption_context(ctx.chain_id, ctx.protocol_version, ctx.validation_tag, j as u32, &c).unwrap();
            let (envelope, _) = seal_for_relation(cap.recipient_public_key(), &ectx, &o.private_opening_bytes()).unwrap();
            outs.push(PaymentOutput { commitment: c, envelope });
            commitments.push(hex::encode(c));
        }
        let s = PaymentStatement {
            chain_id: ctx.chain_id,
            protocol_version: ctx.protocol_version,
            validation_tag: ctx.validation_tag,
            anchor: ctx.anchor,
            input_nullifiers: vec![random()],
            native_fee: Amount::from_atomic(FEE + self.fee_floor(1, outs.len())),
            outputs: outs,
            // A note version 3 network takes only statements with the attachment field.
            attachment: (self.note_version == 3).then(Vec::new),
        };
        let bytes = s.canonical_bytes().unwrap();
        let r = self.node_rpc("submitpayment", json!({"statement_hex": hex::encode(&bytes), "proof_hex": hex::encode(proof_for(&bytes, &ctx)), "reference_height": tip}));
        Deposit { id: r["id"].as_str().unwrap().to_string(), height: 0, commitments }
    }

    /// A watch-only server from a view key exported from the hot wallet file.
    fn watch_server(&self, level: ViewLevel, name: &str) -> String {
        let (hot, keys) = Wallet::open_with_keys(&self.hot_path, PASS).unwrap();
        let exported = ViewKey::from_wallet(&hot, &keys, level).unwrap().to_json();
        // The file crosses to the online machine; there it becomes a wallet without spending keys.
        let view = ViewKey::from_json(&exported).unwrap();
        let path = self.dir.join(format!("{name}.json"));
        let w = Wallet::create_watch_only(&view, PASS, KdfParams::insecure_for_tests(), 0).unwrap();
        w.save_new(&path).unwrap();
        self.serve_wallet(Wallet::open(&path, PASS).unwrap(), path, None, false)
    }

    /// `transfer`, then poll `get_transfer_status` until it leaves the working states.
    fn withdraw(&self, address: &str, amount: u64) -> Value {
        let job = self.hot("transfer", json!({"address": address, "amount": amount, "fee": FEE}));
        assert_eq!(job["status"], "preparing");
        self.wait_job(job["job"].as_u64().unwrap())
    }

    fn wait_job(&self, job: u64) -> Value {
        let t = Instant::now();
        loop {
            let s = self.hot("get_transfer_status", json!({"job": job}));
            match s["status"].as_str().unwrap() {
                "preparing" | "consolidating" | "proving" => {
                    assert!(t.elapsed() < Duration::from_secs(120), "{s}");
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => return s,
            }
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Incoming transfers of a wallet server by note commitment: (subaddress, amount, height,
/// confirmations, final).
fn incoming(url: &str) -> BTreeMap<String, (u64, u64, u64, u64, bool)> {
    let r = http(url, WALLET_TOKEN, "get_transfers", json!({"out": false})).unwrap();
    r["transfers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            assert_eq!((t["type"].as_str(), t["kind"].as_str()), (Some("in"), Some("payment")), "{t}");
            (
                t["commitment"].as_str().unwrap().to_string(),
                (t["subaddress"].as_u64().unwrap(), t["amount"].as_u64().unwrap(), t["height"].as_u64().unwrap(), t["confirmations"].as_u64().unwrap(), t["final"].as_bool().unwrap()),
            )
        })
        .collect()
}

fn per_subaddress(balance: &Value) -> BTreeMap<u64, (u64, u64)> {
    balance["per_subaddress"].as_array().unwrap().iter().map(|p| (p["index"].as_u64().unwrap(), (p["balance"].as_u64().unwrap(), p["unlocked"].as_u64().unwrap()))).collect()
}

#[test]
fn exchange_deposits_withdrawals_proofs_and_watch_only() {
    let mut ex = Exchange::start("exchange");
    let depth = ex.finality_depth();
    // Enough blocks for a final anchor.
    ex.mine(70);

    // ---- access: both servers refuse a request without the right token ----
    assert!(http(&ex.node_url, "wrong", "getinfo", json!({})).unwrap_err().contains("unauthorized"));
    assert!(http(&ex.hot_url, "wrong", "get_balance", json!({})).unwrap_err().contains("unauthorized"));
    assert_eq!(http(&ex.hot_url, WALLET_TOKEN, "no_such_method", json!({})).unwrap_err(), "unknown method");

    // ---- 1. deposit addresses: one per customer, all different, all recognised ----
    ex.hand_out_addresses(CUSTOMERS);
    assert_eq!(ex.addresses.values().collect::<BTreeSet<_>>().len(), CUSTOMERS as usize + 1, "every customer has an address of their own");
    let listed = ex.hot("list_addresses", json!({}));
    let listed = listed["addresses"].as_array().unwrap();
    assert_eq!(listed.len(), CUSTOMERS as usize + 1);
    for a in listed {
        let i = a["index"].as_u64().unwrap() as u32;
        assert_eq!((a["address"].as_str(), a["balance"].as_u64()), (Some(ex.addresses[&i].as_str()), Some(0)));
        assert_eq!(a["label"].as_str().unwrap(), if i == 0 { "primary".to_string() } else { format!("customer-{i}") });
    }

    // ---- 2. deposits: exact amounts per subaddress, unconfirmed -> confirmed -> final ----
    let empty = ex.hot("get_balance", json!({}));
    assert_eq!((empty["balance"].as_u64(), empty["unlocked"].as_u64(), empty["watch_only"].as_bool()), (Some(0), Some(0), Some(false)));
    // Seen by the node before it is mined: the exchange can show "incoming" from the payment id.
    let waiting = ex.pay_unmined(&[(ex.addresses[&1].clone(), 700_000), (ex.addresses[&2].clone(), 300_000)]);
    let st = ex.node_rpc("gettxstatus", json!({"id": waiting.id}));
    assert_eq!((st["found"].as_bool(), st["in_mempool"].as_bool(), st["kind"].as_str()), (Some(false), Some(true), Some("payment")));
    assert!(incoming(&ex.hot_url).is_empty(), "the wallet reports a deposit once it is in a block");
    assert_eq!(mine(&ex.node, "someone-else"), 1);
    let d1 = Deposit { height: ex.tip(), ..waiting };
    let d2 = ex.deposit(&[(17, 1_234_567), (60, 9_999_999)]);
    ex.mine(1);
    // A second deposit of customer 1, and a first of customer 40.
    let d3 = ex.deposit(&[(40, 50_000), (1, 25_000)]);
    let expected: Vec<(&Deposit, usize, u64, u64)> = vec![(&d1, 0, 1, 700_000), (&d1, 1, 2, 300_000), (&d2, 0, 17, 1_234_567), (&d2, 1, 60, 9_999_999), (&d3, 0, 40, 50_000), (&d3, 1, 1, 25_000)];
    let total: u64 = expected.iter().map(|e| e.3).sum();
    let by_customer: BTreeMap<u64, u64> = expected.iter().fold(BTreeMap::new(), |mut m, e| {
        *m.entry(e.2).or_default() += e.3;
        m
    });

    let tip = ex.tip();
    let seen = incoming(&ex.hot_url);
    assert_eq!(seen.len(), expected.len());
    for (d, out, customer, amount) in &expected {
        // The note commitment is the deposit's unique id; the node knows it too.
        let c = &d.commitments[*out];
        assert_eq!(seen[c], (*customer, *amount, d.height, tip - d.height + 1, false), "customer {customer}");
        let st = ex.node_rpc("gettxstatus", json!({"commitment": c}));
        assert_eq!((st["found"].as_bool(), st["kind"].as_str(), st["height"].as_u64(), st["confirmations"].as_u64(), st["final"].as_bool()), (Some(true), Some("output"), Some(d.height), Some(tip - d.height + 1), Some(false)));
    }
    // One customer's history, with its address and label.
    let one = ex.hot("get_transfers", json!({"subaddress": 1}));
    let one = one["transfers"].as_array().unwrap();
    assert_eq!(one.iter().map(|t| t["amount"].as_u64().unwrap()).collect::<BTreeSet<_>>(), BTreeSet::from([700_000, 25_000]));
    assert!(one.iter().all(|t| t["address"].as_str() == Some(ex.addresses[&1].as_str()) && t["label"] == "customer-1"), "{one:?}");
    // Only what is new since a height (an exchange polls with the last height it processed).
    let newer = ex.hot("get_transfers", json!({"out": false, "min_height": d3.height}));
    assert_eq!(newer["transfers"].as_array().unwrap().len(), 2);
    assert_eq!((newer["height"].as_u64(), newer["finalized_height"].as_u64()), (Some(tip), Some(0)));
    // Balances: all of it counted, none of it spendable before finality.
    let bal = ex.hot("get_balance", json!({}));
    assert_eq!((bal["balance"].as_u64(), bal["unlocked"].as_u64(), bal["height"].as_u64(), bal["finalized_height"].as_u64()), (Some(total), Some(0), Some(tip), Some(0)));
    let per = per_subaddress(&bal);
    assert_eq!(per.len(), CUSTOMERS as usize + 1, "every address has a line");
    for (i, (balance, unlocked)) in &per {
        assert_eq!((*balance, *unlocked), (by_customer.get(i).copied().unwrap_or(0), 0), "customer {i}");
    }
    let h = ex.hot("get_height", json!({}));
    assert_eq!((h["height"].as_u64(), h["finalized_height"].as_u64(), h["sync_error"].is_null()), (Some(tip), Some(0), true), "{h}");
    // The payment as the node publishes it: id, fee and commitments; no amounts, no parties.
    let block = ex.node_rpc("getblockinfo", json!({"height": d2.height}));
    let p = &block["payments"][0];
    assert_eq!((p["id"].as_str(), p["fee"].as_u64()), (Some(d2.id.as_str()), Some(FEE)));
    assert_eq!(p["commitments"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect::<Vec<_>>(), d2.commitments);
    assert_eq!(ex.node_rpc("getblockinfo", json!({"id": block["id"]}))["height"], d2.height);
    let st = ex.node_rpc("gettxstatus", json!({"id": d2.id}));
    assert_eq!((st["found"].as_bool(), st["height"].as_u64(), st["block_id"].as_str(), st["final"].as_bool(), st["in_mempool"].as_bool()), (Some(true), Some(d2.height), block["id"].as_str(), Some(false), Some(false)));

    // The block of the last deposit goes `depth` blocks below the tip: spendable, and not final
    // (this network has no stake checkpoints, and depth alone makes nothing final).
    ex.mine(depth - 1);
    let almost = incoming(&ex.hot_url);
    assert!(!almost[&d1.commitments[0]].4 && !almost[&d3.commitments[0]].4, "deep is not final");
    ex.mine(1);
    let tip = ex.tip();
    let info = ex.node_rpc("getinfo", json!({}));
    assert_eq!((info["height"].as_u64(), info["finalized_height"].as_u64()), (Some(tip), Some(0)));
    let seen = incoming(&ex.hot_url);
    for (d, out, customer, amount) in &expected {
        assert_eq!(seen[&d.commitments[*out]], (*customer, *amount, d.height, tip - d.height + 1, false), "customer {customer} deep, not final");
        let st = ex.node_rpc("gettxstatus", json!({"commitment": d.commitments[*out]}));
        assert_eq!((st["final"].as_bool(), st["finalized_height"].as_u64(), st["tip_height"].as_u64()), (Some(false), Some(0), Some(tip)));
    }
    let bal = ex.hot("get_balance", json!({}));
    assert_eq!((bal["balance"].as_u64(), bal["unlocked"].as_u64(), bal["pending_out"].as_u64()), (Some(total), Some(total), Some(0)));
    assert!(per_subaddress(&bal).iter().all(|(i, (b, u))| b == u && *b == by_customer.get(i).copied().unwrap_or(0)));

    // ---- 3. watch-only servers from exported view keys see the same deposits ----
    let watch_in = ex.watch_server(ViewLevel::Incoming, "watch-incoming");
    let watch_full = ex.watch_server(ViewLevel::Full, "watch-full");
    for (name, url) in [("incoming", &watch_in), ("full", &watch_full)] {
        assert_eq!(incoming(url), seen, "{name} view key: the same deposits, subaddresses, amounts, heights and finality");
        let wb = http(url, WALLET_TOKEN, "get_balance", json!({})).unwrap();
        assert_eq!((wb["balance"].as_u64(), wb["watch_only"].as_bool()), (Some(total), Some(true)), "{name}");
        let wper = per_subaddress(&wb);
        for (i, amount) in &by_customer {
            assert_eq!(wper[i].0, *amount, "{name}: customer {i}");
        }
        // It can never spend, whatever it is asked.
        let e = http(url, WALLET_TOKEN, "transfer", json!({"address": ex.addresses[&3], "amount": 1_000, "fee": FEE})).unwrap_err();
        assert!(e.contains("no prover") || e.contains("watch-only"), "{name}: {e}");
        // It recognises the exchange's addresses it has seen used.
        let v = http(url, WALLET_TOKEN, "validate_address", json!({"address": ex.addresses[&17]})).unwrap();
        assert_eq!((v["valid"].as_bool(), v["subaddress"].as_u64()), (Some(true), Some(17)), "{name}");
    }
    // An incoming-only key cannot derive addresses; a full one derives the hot wallet's.
    assert!(http(&watch_in, WALLET_TOKEN, "new_address", json!({"label": "x"})).is_err());
    let derived = http(&watch_full, WALLET_TOKEN, "new_address", json!({"label": "from the deposit server"})).unwrap();
    let next = ex.hot("new_address", json!({"label": format!("customer-{}", CUSTOMERS + 1)}));
    assert_eq!(next["index"].as_u64(), Some(u64::from(CUSTOMERS) + 1));
    assert_eq!(derived["address"], next["address"], "the deposit server and the hot wallet derive the same next address");
    assert_eq!(derived["index"], next["index"]);

    // ---- 4. withdrawals: transfer, status, mempool, block, final ----
    let customer_path = ex.dir.join("customer.json");
    let mut customer = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    customer.save_new(&customer_path).unwrap();
    // Refused at once: a bad address, a missing amount.
    assert!(http(&ex.hot_url, WALLET_TOKEN, "transfer", json!({"address": "z0dev1nope", "amount": 5})).unwrap_err().contains("address"));
    assert!(http(&ex.hot_url, WALLET_TOKEN, "transfer", json!({"address": customer.address()})).unwrap_err().contains("amount"));
    // More than any one note holds: accepted as a job, which fails with a reason; nothing is locked.
    let too_much = ex.withdraw(&customer.address(), 50_000_000);
    assert_eq!(too_much["status"], "failed", "{too_much}");
    assert!(too_much["error"].as_str().unwrap().contains("insufficient"), "{too_much}");
    assert_eq!(ex.hot("get_balance", json!({}))["unlocked"].as_u64(), Some(total));
    // Two withdrawals at the same time: each locks a note of its own.
    let j1 = ex.hot("transfer", json!({"address": customer.address(), "amount": 1_000_000, "fee": FEE}))["job"].as_u64().unwrap();
    let j2 = ex.hot("transfer", json!({"address": customer.address(), "amount": 200_000, "fee": FEE}))["job"].as_u64().unwrap();
    let (w1, w2) = (ex.wait_job(j1), ex.wait_job(j2));
    for (w, amount) in [(&w1, 1_000_000u64), (&w2, 200_000)] {
        assert_eq!((w["status"].as_str(), w["amount"].as_u64(), w["fee"].as_u64(), w["error"].is_null()), (Some("submitted"), Some(amount), Some(FEE), true), "{w}");
        let st = ex.node_rpc("gettxstatus", json!({"id": w["payment_id"]}));
        assert_eq!((st["found"].as_bool(), st["in_mempool"].as_bool()), (Some(false), Some(true)), "submitted means: in the node's mempool");
    }
    assert_ne!(w1["payment_id"], w2["payment_id"]);
    let pending = ex.hot("get_balance", json!({}));
    assert!(pending["pending_out"].as_u64().unwrap() >= 1_200_000 + 2 * FEE, "the inputs are locked while pending: {pending}");
    assert_eq!(pending["unlocked"].as_u64().unwrap() + pending["pending_out"].as_u64().unwrap(), total);
    assert_eq!(mine(&ex.node, "someone-else"), 2, "both withdrawals are mined");
    let mined_at = ex.tip();
    let outs = ex.hot("get_transfers", json!({"in": false}));
    let outs = outs["transfers"].as_array().unwrap();
    assert_eq!(outs.len(), 2);
    for (w, amount) in [(&w1, 1_000_000u64), (&w2, 200_000)] {
        let o = outs.iter().find(|o| o["id"] == w["payment_id"]).unwrap_or_else(|| panic!("no outgoing transfer for {w}"));
        assert_eq!((o["type"].as_str(), o["amount"].as_u64(), o["fee"].as_u64(), o["height"].as_u64(), o["confirmations"].as_u64(), o["final"].as_bool()), (Some("out"), Some(amount), Some(FEE), Some(mined_at), Some(1), Some(false)));
        let st = ex.node_rpc("gettxstatus", json!({"id": w["payment_id"]}));
        assert_eq!((st["found"].as_bool(), st["height"].as_u64(), st["confirmations"].as_u64(), st["final"].as_bool(), st["in_mempool"].as_bool()), (Some(true), Some(mined_at), Some(1), Some(false), Some(false)));
        // The recipient output the status named is on chain in that block.
        let st = ex.node_rpc("gettxstatus", json!({"commitment": w["commitment"]}));
        assert_eq!((st["found"].as_bool(), st["height"].as_u64()), (Some(true), Some(mined_at)));
    }
    ex.mine(depth);
    let outs = ex.hot("get_transfers", json!({"in": false}));
    assert!(outs["transfers"].as_array().unwrap().iter().all(|o| o["final"] == false && o["confirmations"].as_u64() == Some(depth + 1)));
    for w in [&w1, &w2] {
        assert_eq!(ex.node_rpc("gettxstatus", json!({"id": w["payment_id"]}))["final"], false);
    }
    // The books: everything that came in, minus what went out with its fees. The change is back
    // (on the primary address) and spendable; nothing is pending.
    let after = ex.hot("get_balance", json!({}));
    let left = total - 1_000_000 - 200_000 - 2 * FEE;
    assert_eq!((after["balance"].as_u64(), after["unlocked"].as_u64(), after["pending_out"].as_u64()), (Some(left), Some(left), Some(0)));
    // Deposit history does not change when the notes behind it are spent: credit by transfers.
    let history = incoming(&ex.hot_url);
    for (d, out, customer, amount) in &expected {
        let h = history[&d.commitments[*out]];
        assert_eq!((h.0, h.1, h.2, h.4), (*customer, *amount, d.height, false));
    }
    // The customer's own wallet finds exactly what was sent.
    let mut rpc = InProcess(&ex.node);
    sync(&mut customer, &mut rpc).unwrap();
    let keys = customer.unlock(PASS).unwrap();
    let got = receive(&mut customer, &keys, &mut rpc).unwrap();
    assert_eq!((got.new_notes, got.received), (2, 1_200_000));
    // The full view key sees the spends too (exact balance); the incoming one still counts the
    // spent notes, and neither shows the withdrawals as its own.
    let full_after = http(&watch_full, WALLET_TOKEN, "get_balance", json!({})).unwrap();
    assert_eq!(full_after["balance"].as_u64(), Some(left));
    assert!(http(&watch_in, WALLET_TOKEN, "get_balance", json!({})).unwrap()["balance"].as_u64().unwrap() >= left);

    // ---- 5. payment proofs: withdrawal dispute and deposit dispute ----
    let tip = ex.tip();
    let proof = ex.hot("prove_payment", json!({"id": w1["payment_id"]}))["proof"].as_str().unwrap().to_string();
    assert!(proof.starts_with("z0pay1"));
    // Anyone with a node verifies it: here the watch-only server, which holds no key of the payer.
    let v = http(&watch_in, WALLET_TOKEN, "verify_payment", json!({"proof": proof, "address": customer.address()})).unwrap();
    assert_eq!(
        (v["valid"].as_bool(), v["amount"].as_u64(), v["address"].as_str(), v["height"].as_u64(), v["confirmations"].as_u64(), v["final"].as_bool(), v["creator"].as_str(), v["commitment"].as_str()),
        (Some(true), Some(1_000_000), Some(customer.address().as_str()), Some(mined_at), Some(tip - mined_at + 1), Some(false), Some("sender"), w1["commitment"].as_str())
    );
    assert_eq!(v["block_id"], ex.node_rpc("getblockinfo", json!({"height": mined_at}))["id"]);
    assert!(v["memo"].is_null());
    // The same proof by the recipient output; a claim about another address is refused.
    assert_eq!(ex.hot("prove_payment", json!({"commitment": w1["commitment"]}))["proof"].as_str(), Some(proof.as_str()));
    assert!(http(&ex.hot_url, WALLET_TOKEN, "verify_payment", json!({"proof": proof, "address": ex.addresses[&5]})).unwrap_err().contains("different address"));
    // A damaged proof is refused.
    let mut bad = proof.clone().into_bytes();
    bad[200] = if bad[200] == b'q' { b'p' } else { b'q' };
    assert!(http(&ex.hot_url, WALLET_TOKEN, "verify_payment", json!({"proof": String::from_utf8(bad).unwrap()})).is_err());
    // A deposit: the exchange proves which of its addresses a note paid, and how much.
    let dp = ex.hot("prove_payment", json!({"commitment": d2.commitments[0]}))["proof"].as_str().unwrap().to_string();
    let v = ex.hot("verify_payment", json!({"proof": dp, "address": ex.addresses[&17]}));
    assert_eq!((v["valid"].as_bool(), v["amount"].as_u64(), v["height"].as_u64(), v["final"].as_bool(), v["creator"].as_str(), v["kind"].as_str()), (Some(true), Some(1_234_567), Some(d2.height), Some(false), Some("recipient"), Some("output")));
    assert!(http(&ex.hot_url, WALLET_TOKEN, "verify_payment", json!({"proof": dp, "address": ex.addresses[&18]})).is_err());
    // The deposit server (view key only) can produce that proof as well.
    assert_eq!(http(&watch_full, WALLET_TOKEN, "prove_payment", json!({"commitment": d2.commitments[0]})).unwrap()["proof"].as_str(), Some(dp.as_str()));
    assert!(http(&ex.hot_url, WALLET_TOKEN, "prove_payment", json!({"commitment": "ab".repeat(64)})).is_err());

    // ---- 6. validate_address before a withdrawal ----
    let own = ex.hot("validate_address", json!({"address": ex.addresses[&40]}));
    assert_eq!((own["valid"].as_bool(), own["subaddress"].as_u64(), own["network"].as_str()), (Some(true), Some(40), Some("z0-dev")));
    assert_eq!(ex.hot("validate_address", json!({"address": ex.addresses[&0]}))["subaddress"], 0);
    let foreign = ex.hot("validate_address", json!({"address": customer.address()}));
    assert_eq!((foreign["valid"].as_bool(), foreign["subaddress"].is_null(), foreign["fingerprint"].is_string()), (Some(true), true, true));
    // Pasted in upper case or wrapped over lines: still the same address.
    let wrapped = format!("{}\n{}", &customer.address()[..80], &customer.address()[80..]);
    assert_eq!(ex.hot("validate_address", json!({"address": wrapped}))["fingerprint"], foreign["fingerprint"]);
    assert_eq!(ex.hot("validate_address", json!({"address": customer.address().to_uppercase()}))["valid"], true);
    let cap = z0_address::decode(&customer.address(), ex.chain_id).unwrap();
    let mut typo = customer.address().into_bytes();
    typo[100] = if typo[100] == b'q' { b'p' } else { b'q' };
    let bad_inputs = [
        ("a typo", String::from_utf8(typo).unwrap()),
        ("another network's address", z0_address::encode_unchecked(&cap, "z0")),
        ("a truncated address", customer.address()[..500].to_string()),
        ("not an address", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string()),
        ("an empty string", String::new()),
    ];
    for (what, text) in bad_inputs {
        let v = ex.hot("validate_address", json!({"address": text}));
        assert_eq!((v["valid"].as_bool(), v["error"].is_string()), (Some(false), true), "{what}: {v}");
    }
    assert!(http(&ex.hot_url, WALLET_TOKEN, "validate_address", json!({})).unwrap_err().contains("address"));
    // A short address (docs/short-addresses.md) names a capability in a registry this network
    // does not have: it is recognised and refused with that reason, never paid.
    let short = z0_address::short::ShortAddress::of_capability(&ex.chain_id, &cap);
    for text in [short.encode(&ex.chain_id), short.with_tag([0, 0, 0, 7]).encode(&ex.chain_id)] {
        let v = ex.hot("validate_address", json!({"address": text}));
        assert!(v["valid"] == false && v["error"].as_str().unwrap().contains("short address"), "{v}");
        assert!(http(&ex.hot_url, WALLET_TOKEN, "transfer", json!({"address": text, "amount": 1_000})).unwrap_err().contains("short address"));
    }

    // ---- 7. what the exchange polls on the node: blocks, finality, supply ----
    let info = ex.node_rpc("getinfo", json!({}));
    assert_eq!((info["network"].as_str(), info["height"].as_u64(), info["finalized_height"].as_u64(), info["payments"].as_bool(), info["mempool"].as_u64()), (Some("z0-dev"), Some(tip), Some(0), Some(true), Some(0)));
    let summary = ex.node_rpc("getblocksummary", json!({"from": mined_at, "count": 2}));
    let rows = summary["blocks"].as_array().unwrap();
    assert_eq!((rows[0]["height"].as_u64(), rows[0]["payments"].as_u64(), rows[1]["height"].as_u64()), (Some(mined_at), Some(2), Some(mined_at - 1)));
    assert_eq!(rows[0]["id"], ex.node_rpc("getblockinfo", json!({"height": mined_at}))["id"]);
    let supply = ex.node_rpc("getsupply", json!({}));
    let issued = supply["issued"].as_u64().unwrap();
    assert_eq!((supply["height"].as_u64(), supply["consistent"].as_bool(), supply["max_supply"].as_u64()), (Some(tip), Some(true), Some(63_000_000 * 100_000_000)));
    assert_eq!(supply["remaining"].as_u64(), Some(63_000_000 * 100_000_000 - issued));
    // Three customer payments and two withdrawals paid a fee; fees are not issuance.
    let fees = &supply["fees"];
    assert_eq!(fees["total"].as_u64(), Some(5 * FEE));
    assert_eq!(fees["paid_to_miners"].as_u64().unwrap() + fees["burned"].as_u64().unwrap(), 5 * FEE);
    assert_eq!(supply["outstanding"].as_u64(), Some(issued - fees["burned"].as_u64().unwrap()));
    let history = ex.node_rpc("getissuance", json!({"points": 4}));
    assert_eq!(history["points"].as_array().unwrap().last().unwrap()["issued"].as_u64(), Some(issued));
}

// ---------------------------------------------------------------------------------------------
// Note version 3: registration, short tagged deposit addresses, burns.

/// Automatic registration (docs/short-addresses.md 2.3): a version 3 wallet's first payment
/// carries its registration, the burn on top of the fee; not when the funds do not cover the
/// burn or the payment is a burn, not while that payment waits, and never again once the
/// address is registered.
#[test]
fn a_version_3_wallet_registers_with_its_first_payment() {
    let mut ex = Exchange::start_v3("auto-register");
    let depth = ex.finality_depth();
    ex.mine(3);
    // A user wallet (the library calls of `z0-wallet send`), funded at its long address.
    let path = ex.dir.join("user.json");
    let (user, _) = Wallet::create_with_phrase_as(V3_NETWORK, PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
    user.save_new(&path).unwrap();
    let (mut w, keys) = Wallet::open_with_keys(&path, PASS).unwrap();
    ex.addresses.insert(100, w.address_of(0).unwrap());
    ex.addresses.insert(0, ex.hot("get_address", json!({}))["address"].as_str().unwrap().to_string());
    ex.deposit(&[(100, 5_000_000)]);
    ex.mine(depth);
    let mut rpc = HttpNode::new(&ex.node_url, NODE_TOKEN);
    sync(&mut w, &mut rpc).unwrap();
    receive(&mut w, &keys, &mut rpc).unwrap();
    let chain = ex.chain_id;
    let req = z0_wallet::SendRequest { recipient: z0_address::decode(&ex.addresses[&0], chain).unwrap(), label: "exchange".into(), amount: 1_000_000, fee: FEE };
    assert!(!z0_wallet::is_registered(&w, &mut rpc).unwrap());
    // Not when the funds cover amount + fee but not the burn too, nor for a burn.
    let all = z0_wallet::SendRequest { amount: 5_000_000 - FEE, ..req.clone() };
    assert_eq!(z0_wallet::auto_register(&w, &mut rpc, &all).unwrap(), None);
    let burn = z0_wallet::SendRequest { recipient: z0_relation::burn_capability(chain).to_bytes(), ..req.clone() };
    assert_eq!(z0_wallet::auto_register(&w, &mut rpc, &burn).unwrap(), None);
    // The first payment registers.
    assert_eq!(z0_wallet::auto_register(&w, &mut rpc, &req).unwrap(), Some(REGISTRY_BURN));
    let p = z0_wallet::prepare_send_with(&w, &keys, &mut rpc, &req, 1, &z0_wallet::SendOptions { tag: [0; 4], register: true, others: vec![] }).unwrap();
    let submitted = z0_wallet::submit(&mut rpc, &p, &proof_for(&p.statement, &p.context)).unwrap();
    z0_wallet::record_pending(&mut w, &p, &submitted, 0);
    // While it waits, the next payment does not register again.
    assert_eq!(z0_wallet::auto_register(&w, &mut rpc, &z0_wallet::SendRequest { amount: 1_000, ..req.clone() }).unwrap(), None);
    assert_eq!(mine(&ex.node, "someone-else"), 1, "the payment is mined");
    sync(&mut w, &mut rpc).unwrap();
    receive(&mut w, &keys, &mut rpc).unwrap();
    assert!(z0_wallet::is_registered(&w, &mut rpc).unwrap());
    assert_eq!(z0_wallet::auto_register(&w, &mut rpc, &z0_wallet::SendRequest { amount: 1_000, ..req.clone() }).unwrap(), None);
    let short = w.short_address(0).unwrap();
    let r = ex.node_rpc("resolveaddress", json!({"address": short}));
    assert_eq!((r["found"].as_bool(), r["capability"].as_str()), (Some(true), Some(hex::encode(w.capability()).as_str())), "{r}");
    assert_burns(&ex, REGISTRY_BURN, 0);
    // The payment burned the fee floor of its shape (1 input, 2 outputs) on top of fee and burn.
    assert_eq!(w.balance().total, 5_000_000 - 1_000_000 - FEE - REGISTRY_BURN - FLOOR_1X2);
}

/// The node's burns: `registrations` and `outputs` as given, and fee floors for the rest, one
/// record per block with payments; `getsupply` agrees.
fn assert_burns(ex: &Exchange, registrations: u64, outputs: u64) {
    let burns = ex.node_rpc("getburns", json!({}));
    let fees = burns["fees"].as_u64().unwrap();
    assert!(fees > 0, "{burns}");
    assert_eq!((burns["registrations"].as_u64(), burns["outputs"].as_u64(), burns["burned"].as_u64()), (Some(registrations), Some(outputs), Some(registrations + outputs + fees)), "{burns}");
    let records: u64 = burns["burns"].as_array().unwrap().iter().filter(|b| b["kind"] == "fee").map(|b| b["amount"].as_u64().unwrap()).sum();
    assert_eq!(records, fees);
    assert_eq!(ex.node_rpc("getsupply", json!({}))["burned"].as_u64(), Some(registrations + outputs + fees));
}

/// An exchange on a note version 3 network. Its hot wallet registers its address once; every
/// customer then gets a short address with their own tag, deposits are credited by tag (also
/// by a watch-only server), and a transfer to the burn address takes coins out of circulation
/// where the node's `getsupply` and `getburns` show it.
/// A wallet with no coins registers its short address with proof of work
/// (`z0_wallet::free_register` over the node's RPC): the next block takes it, and work the
/// node cannot verify is refused.
#[test]
fn a_wallet_without_coins_registers_its_short_address_for_free() {
    let mut p = params_v3();
    p.free_registration = Some(z0_node::params::FreeRegPins { activation_height: 2, memory_kib: 8, target: u64::MAX / 4 });
    let mut ex = Exchange::start_on("freereg", p, CapabilityForm::V3(None));
    let early = ex.node_rpc("getfreeregistration", json!({}));
    assert_eq!(early["active_next"], false, "not before height 2");
    // Work done before the activation height is refused by the node until then.
    let w = Wallet::open(&ex.hot_path, PASS).unwrap();
    let rule = z0_ledger::freereg::FreeRegParams { activation_height: 2, memory_kib: 8, target: u64::MAX / 4 };
    let reg_for = |cap: &[u8], anchor: u64, anchor_hex: &str| {
        let id: [u8; 64] = hex::decode(anchor_hex).unwrap().try_into().unwrap();
        let nonce = z0_ledger::freereg::search(&rule, &ex.chain_id, &id, cap, 0, &AtomicBool::new(false), &mut |_| {}).unwrap().unwrap();
        hex::encode(z0_ledger::freereg::FreeRegistration { anchor_height: anchor, nonce, capability: cap.to_vec() }.to_bytes())
    };
    let too_early = reg_for(w.capability(), 0, early["anchor_id"].as_str().unwrap());
    let refused = http(&ex.node_url, NODE_TOKEN, "submitfreeregistration", json!({"registration_hex": too_early})).unwrap_err();
    assert!(refused.contains("NotActive"), "{refused}");
    ex.mine(2);
    let info = ex.node_rpc("getfreeregistration", json!({}));
    assert_eq!((info["active_next"].as_bool(), info["max_per_block"].as_u64()), (Some(true), Some(8)), "{info}");
    // Blocks without free registrations stay valid after the activation (old templates).
    ex.mine(2);

    let short = ex.hot("get_address", json!({}))["short_address"].as_str().unwrap().to_string();
    assert_eq!(ex.node_rpc("resolveaddress", json!({"address": short}))["found"], false);
    assert_eq!(ex.hot("get_balance", json!({}))["balance"].as_u64(), Some(0), "no coins");
    let mut rpc = HttpNode::new(&ex.node_url, NODE_TOKEN);
    let cancel = AtomicBool::new(false);
    let id = z0_wallet::free_register(&w.chain_id(), w.capability(), &mut rpc, &cancel, &mut |_, _| {}).unwrap();
    assert!(id.is_some());
    ex.mine(1);
    assert_eq!(ex.node_rpc("resolveaddress", json!({"address": short}))["found"], true, "registered by the next block");
    assert_eq!(z0_wallet::free_register(&w.chain_id(), w.capability(), &mut rpc, &cancel, &mut |_, _| {}).unwrap(), None, "nothing left to do");

    // Work the node cannot verify is refused and not relayed.
    let (other, _) = Wallet::create_with_phrase_as(V3_NETWORK, PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
    ex.mine(8);
    let info = ex.node_rpc("getfreeregistration", json!({}));
    let anchor = info["anchor_height"].as_u64().unwrap();
    assert_eq!(anchor + 6, ex.tip(), "a settled block, not the tip");
    let anchor_id: [u8; 64] = hex::decode(info["anchor_id"].as_str().unwrap()).unwrap().try_into().unwrap();
    let nonce = (0..).find(|n| z0_ledger::freereg::work_value(8, &ex.chain_id, &anchor_id, other.capability(), *n).unwrap() >= u64::MAX / 4).unwrap();
    let bad = z0_ledger::freereg::FreeRegistration { anchor_height: anchor, nonce, capability: other.capability().to_vec() };
    let refused = http(&ex.node_url, NODE_TOKEN, "submitfreeregistration", json!({"registration_hex": hex::encode(bad.to_bytes())})).unwrap_err();
    assert!(refused.contains("Work"), "{refused}");

    // A flood of free registrations: a block takes eight of them, and the payment waiting with
    // them is mined in the same block; the rest follow in the next one.
    let others: Vec<Wallet> = (0..12).map(|_| Wallet::create_with_phrase_as(V3_NETWORK, PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap().0).collect();
    let now = ex.node_rpc("getfreeregistration", json!({}));
    for o in &others {
        let hexed = reg_for(o.capability(), now["anchor_height"].as_u64().unwrap(), now["anchor_id"].as_str().unwrap());
        ex.node_rpc("submitfreeregistration", json!({"registration_hex": hexed}));
    }
    let long = ex.hot("get_address", json!({}))["address"].as_str().unwrap().to_string();
    ex.addresses.insert(0, long.clone());
    ex.pay_unmined(&[(long, 1_000_000)]);
    assert_eq!(ex.node_rpc("getmempool", json!({}))["count"].as_u64(), Some(1));
    ex.mine(1);
    let registered = |ws: &[Wallet]| ws.iter().filter(|o| ex.node_rpc("resolveaddress", json!({"handle": hex::encode(z0_relation::registry_handle(&ex.chain_id, o.capability()))}))["found"] == true).count();
    assert_eq!(registered(&others), 8, "eight free registrations a block");
    assert_eq!(ex.node_rpc("getmempool", json!({}))["count"].as_u64(), Some(0), "the payment was not pushed out");
    ex.mine(1);
    assert_eq!(registered(&others), 12);
}

#[test]
fn version_3_exchange_registers_takes_short_tagged_deposits_and_burns() {
    let mut ex = Exchange::start_v3("v3");
    let depth = ex.finality_depth();
    ex.mine(3);
    let info = ex.node_rpc("getinfo", json!({}));
    assert_eq!((info["note_version"].as_u64(), info["registry"]["burn"].as_u64()), (Some(3), Some(REGISTRY_BURN)));

    // The wallet's addresses: the long one, and the short one nobody can resolve yet.
    let primary = ex.hot("get_address", json!({}));
    let long = primary["address"].as_str().unwrap().to_string();
    let short = primary["short_address"].as_str().unwrap().to_string();
    assert!(z0_address::short::is_short_address(&short) && !z0_address::short::is_short_address(&long));
    assert!(short.len() < 70 && long.len() > 2_000, "{} and {} characters", short.len(), long.len());
    let reg = ex.hot("get_registration", json!({}));
    assert_eq!((reg["supported"].as_bool(), reg["registered"].as_bool(), reg["final"].as_bool(), reg["burn"].as_u64()), (Some(true), Some(false), Some(false), Some(REGISTRY_BURN)), "{reg}");
    assert_eq!(reg["short_address"], short);
    assert_eq!(ex.node_rpc("resolveaddress", json!({"address": short}))["found"], false);
    // Paying the unregistered short address is refused before anything is built.
    let refused = http(&ex.hot_url, WALLET_TOKEN, "transfer", json!({"address": short, "amount": 1_000})).unwrap_err();
    assert!(refused.contains("not registered"), "{refused}");

    // Fund the hot wallet at its long address, then register (one payment to itself).
    ex.addresses.insert(0, long.clone());
    ex.deposit(&[(0, 5_000_000)]);
    ex.mine(depth);
    let job = ex.hot("register_address", json!({"fee": FEE}));
    assert_eq!(job["status"], "preparing", "{job}");
    let done = ex.wait_job(job["job"].as_u64().unwrap());
    assert_eq!(done["status"], "submitted", "{done}");
    assert_eq!(mine(&ex.node, "someone-else"), 1, "the registration is mined");
    let registered_at = ex.tip();
    let reg = ex.hot("get_registration", json!({}));
    assert_eq!((reg["registered"].as_bool(), reg["final"].as_bool(), reg["height"].as_u64()), (Some(true), Some(false), Some(registered_at)), "{reg}");
    let validation = ex.hot("validate_address", json!({"address": short}));
    assert_eq!((&validation["registered"], &validation["payable"]), (&json!(true), &json!(false)), "{validation}");
    ex.mine(depth);
    assert_eq!(ex.hot("get_registration", json!({}))["final"], true, "final at the finality depth");
    assert_eq!(ex.hot("validate_address", json!({"address": short}))["payable"], true);
    assert_eq!(ex.hot("register_address", json!({})), json!({"job": null, "status": "already registered"}));
    // The registry burn and the fee floors left circulation; the wallet paid its burn and the
    // floor of its payment on top of its fee.
    assert_eq!(ex.node_rpc("getinfo", json!({}))["fee_floor"], json!({"base": FLOOR.0, "per_item": FLOOR.1}));
    assert_burns(&ex, REGISTRY_BURN, 0);
    assert_eq!(ex.hot("get_balance", json!({}))["balance"].as_u64(), Some(5_000_000 - FEE - REGISTRY_BURN - FLOOR_1X2));

    // One short deposit address per customer: the same handle, another tag.
    ex.hand_out_addresses(3);
    let customer_addresses: BTreeSet<&String> = (1..=3).map(|c| &ex.addresses[&c]).collect();
    assert_eq!(customer_addresses.len(), 3);
    for c in 1..=3u32 {
        let a = &ex.addresses[&c];
        assert!(z0_address::short::is_short_address(a) && a.len() < 80, "{a}");
        let short_of = z0_address::short::ShortAddress::decode(a, &ex.chain_id).unwrap();
        assert_eq!(short_of.handle, z0_address::short::ShortAddress::decode(&short, &ex.chain_id).unwrap().handle);
        assert!(short_of.tag.is_some_and(|t| t != [0; 4]));
        assert_eq!(ex.hot("validate_address", json!({"address": a}))["subaddress"].as_u64(), Some(u64::from(c)));
    }
    assert_eq!(ex.hot("validate_address", json!({"address": short}))["subaddress"].as_u64(), Some(0));

    // Deposits: two customers in one payment, the untagged short address, the long address.
    let d = ex.deposit(&[(1, 700_000), (2, 300_000)]);
    ex.addresses.insert(100, short.clone());
    let plain = ex.deposit(&[(100, 40_000), (0, 60_000)]);
    ex.mine(depth);
    let balance = ex.hot("get_balance", json!({}));
    let per = per_subaddress(&balance);
    assert_eq!((per[&1], per[&2], per[&3]), ((700_000, 700_000), (300_000, 300_000), (0, 0)), "{balance}");
    assert_eq!(per[&0].0, 5_000_000 - FEE - REGISTRY_BURN - FLOOR_1X2 + 100_000);
    let seen = incoming(&ex.hot_url);
    assert_eq!((seen[&d.commitments[0]].0, seen[&d.commitments[0]].1, seen[&d.commitments[1]].0, seen[&d.commitments[1]].1), (1, 700_000, 2, 300_000));
    assert_eq!((seen[&plain.commitments[0]].0, seen[&plain.commitments[1]].0), (0, 0));
    assert!(!seen[&d.commitments[0]].4, "deep, not final");

    // A watch-only server (incoming view key) credits the same customers by tag.
    let watch = ex.watch_server(ViewLevel::Incoming, "watch-v3");
    let watched = incoming(&watch);
    assert_eq!((watched[&d.commitments[0]].0, watched[&d.commitments[1]].0, watched[&plain.commitments[0]].0), (1, 2, 0));

    // Withdrawals: to a customer's version 3 address; an address of note version 2 is refused.
    let customer = Wallet::create_with_phrase_as(V3_NETWORK, PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap().0;
    let sent = ex.withdraw(&customer.address(), 100_000);
    assert_eq!(sent["status"], "submitted", "{sent}");
    assert_eq!(mine(&ex.node, "someone-else"), 1);
    let old = Wallet::create(V3_NETWORK, PASS, KdfParams::insecure_for_tests()).unwrap();
    // An address of the other note version is refused in the answer, before a job or a proof.
    let refused = http(&ex.hot_url, WALLET_TOKEN, "transfer", json!({"address": old.address(), "amount": 1_000, "fee": FEE})).unwrap_err();
    assert!(refused.contains("note version 2") && refused.contains("cannot be converted"), "{refused}");
    let checked = ex.hot("validate_address", json!({"address": old.address()}));
    assert_eq!((checked["valid"].as_bool(), checked["payable"].as_bool(), checked["note_version"].as_u64()), (Some(true), Some(false), Some(2)), "{checked}");
    ex.mine(depth);

    // A burn: a transfer to the network's burn address. The node counts it out of circulation
    // and lists it with the payment's id.
    let before = ex.node_rpc("getsupply", json!({}));
    let burn_address = ex.node_rpc("getburns", json!({}))["burn_address"].as_str().unwrap().to_string();
    assert_eq!(before["burn_address"], burn_address);
    let wallet_before = ex.hot("get_balance", json!({}))["balance"].as_u64().unwrap();
    let burned = ex.withdraw(&burn_address, 250_000);
    assert_eq!(burned["status"], "submitted", "{burned}");
    assert_eq!(mine(&ex.node, "someone-else"), 1);
    let after = ex.node_rpc("getsupply", json!({}));
    let issued = after["issued"].as_u64().unwrap() - before["issued"].as_u64().unwrap();
    // The burn and the floor of its payment.
    assert_eq!(after["burned"].as_u64(), Some(before["burned"].as_u64().unwrap() + 250_000 + FLOOR_1X2));
    assert_eq!(after["circulating"].as_u64(), Some(before["circulating"].as_u64().unwrap() + issued - 250_000 - FLOOR_1X2), "circulating fell by the burn");
    assert_burns(&ex, REGISTRY_BURN, 250_000);
    let burns = ex.node_rpc("getburns", json!({}));
    let output = burns["burns"].as_array().unwrap().iter().find(|b| b["kind"] == "output").unwrap();
    assert_eq!((output["amount"].as_u64(), &output["payment_id"], &burns["burns"][0]["height"]), (Some(250_000), &burned["payment_id"], &output["height"]), "{burns}");
    assert_eq!(ex.hot("get_balance", json!({}))["balance"].as_u64(), Some(wallet_before - 250_000 - FEE - FLOOR_1X2));

    // Registering other wallets: one payment for two customers, each for the burn. An address
    // registered already is left out.
    ex.mine(depth);
    let other = Wallet::create_with_phrase_as(V3_NETWORK, PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap().0;
    assert_eq!(ex.node_rpc("resolveaddress", json!({"address": customer.address()}))["found"], false);
    let wallet_before = ex.hot("get_balance", json!({}))["balance"].as_u64().unwrap();
    let job = ex.hot("register_addresses", json!({"addresses": [customer.address(), other.address(), long], "fee": FEE}));
    assert_eq!(job["registering"], json!([customer.address(), other.address()]), "{job}");
    assert_eq!(ex.wait_job(job["job"].as_u64().unwrap())["status"], "submitted");
    assert_eq!(mine(&ex.node, "someone-else"), 1);
    for a in [customer.address(), other.address()] {
        assert_eq!(ex.node_rpc("resolveaddress", json!({"address": a}))["found"], true);
    }
    assert_eq!(ex.hot("get_balance", json!({}))["balance"].as_u64(), Some(wallet_before - 2 * REGISTRY_BURN - FEE - FLOOR_1X2));
    let again = ex.hot("register_addresses", json!({"addresses": [customer.address()]}));
    assert_eq!((&again["job"], &again["status"]), (&Value::Null, &json!("already registered")));
}

// ---------------------------------------------------------------------------------------------
// Documentation against the servers.

/// The shape a document gives for a JSON object: field -> nested shape when the document
/// spells one out (`a: {b, c}` or `a: [{b, c}]`).
#[derive(Clone, Debug, Default, PartialEq)]
struct Shape(BTreeMap<String, Option<Shape>>);

/// Parse `{a, b?, c: [{d, e}], f: {g}, h: false}` starting at `s[*i] == '{'`.
fn parse_shape(s: &[u8], i: &mut usize) -> Shape {
    assert_eq!(s[*i], b'{');
    *i += 1;
    let mut out = BTreeMap::new();
    loop {
        while s[*i] == b' ' || s[*i] == b',' {
            *i += 1;
        }
        if s[*i] == b'}' {
            *i += 1;
            return Shape(out);
        }
        let start = *i;
        while s[*i].is_ascii_alphanumeric() || s[*i] == b'_' {
            *i += 1;
        }
        let name = String::from_utf8(s[start..*i].to_vec()).unwrap();
        assert!(!name.is_empty(), "field name expected at {} in {}", start, String::from_utf8_lossy(s));
        if s[*i] == b'?' {
            *i += 1;
        }
        let mut nested = None;
        if s[*i] == b':' {
            *i += 1;
            while s[*i] == b' ' {
                *i += 1;
            }
            if s[*i] == b'{' {
                nested = Some(parse_shape(s, i));
            } else if s[*i] == b'[' && s[*i + 1] == b'{' {
                *i += 1;
                nested = Some(parse_shape(s, i));
                assert_eq!(s[*i], b']');
                *i += 1;
            } else {
                // A literal (`false`, `null`, `0`, `[..]`): skip to the next field.
                let mut depth = 0;
                while depth > 0 || (s[*i] != b',' && s[*i] != b'}') {
                    match s[*i] {
                        b'[' | b'{' => depth += 1,
                        b']' | b'}' => depth -= 1,
                        _ => {}
                    }
                    *i += 1;
                }
            }
        }
        out.insert(name, nested);
    }
}

/// Every `` `{...}` `` in a table cell: the alternative result shapes.
fn shapes_in(cell: &str) -> Vec<Shape> {
    cell.split('`').skip(1).step_by(2).filter(|t| t.starts_with('{')).map(|t| parse_shape(t.as_bytes(), &mut 0)).collect()
}

/// Where `actual` differs from the documented shape (empty: it matches).
fn differences(doc: &Shape, actual: &Value, path: &str, out: &mut Vec<String>) {
    let Some(obj) = actual.as_object() else {
        out.push(format!("{path}: documented as an object, served {actual}"));
        return;
    };
    for k in doc.0.keys().filter(|k| !obj.contains_key(*k)) {
        out.push(format!("{path}.{k}: documented, not served"));
    }
    for k in obj.keys().filter(|k| !doc.0.contains_key(*k)) {
        out.push(format!("{path}.{k}: served, not documented"));
    }
    for (k, nested) in &doc.0 {
        let (Some(nested), Some(v)) = (nested, obj.get(k)) else { continue };
        match v {
            Value::Null => {}
            Value::Array(items) => {
                if items.is_empty() {
                    out.push(format!("{path}.{k}: empty in this test, its documented fields cannot be checked"));
                }
                for item in items.iter().take(3) {
                    differences(nested, item, &format!("{path}.{k}[]"), out);
                }
            }
            v => differences(nested, v, &format!("{path}.{k}"), out),
        }
    }
}

/// The served object in the document's notation (to paste into the table when it is wrong).
fn notation(v: &Value) -> String {
    let Some(obj) = v.as_object() else { return v.to_string() };
    let fields: Vec<String> = obj
        .iter()
        .map(|(k, v)| match v {
            Value::Object(_) => format!("{k}: {}", notation(v)),
            Value::Array(a) if a.first().is_some_and(Value::is_object) => format!("{k}: [{}]", notation(&a[0])),
            _ => k.clone(),
        })
        .collect();
    format!("{{{}}}", fields.join(", "))
}

struct DocRow {
    method: String,
    params: BTreeSet<String>,
    shapes: Vec<Shape>,
}

/// Rows of the Markdown table under the line that starts with `heading`: first cell a
/// backticked method, second its parameters, third its result.
fn doc_table(doc: &str, heading: &str) -> Vec<DocRow> {
    let mut lines = doc.lines().skip_while(|l| !l.starts_with(heading)).skip(1).skip_while(|l| !l.starts_with('|'));
    let header = lines.next().unwrap_or_else(|| panic!("no table under {heading:?}"));
    assert!(header.starts_with("| Method"), "{header}");
    lines
        .skip(1)
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            let cells: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
            assert_eq!(cells.len(), 3, "three cells expected: {l}");
            let ticked = |c: &str| c.split('`').skip(1).step_by(2).map(|t| t.trim_end_matches('?').to_string()).collect::<Vec<_>>();
            DocRow { method: ticked(cells[0]).remove(0), params: ticked(cells[1]).into_iter().collect(), shapes: shapes_in(cells[2]) }
        })
        .collect()
}

/// Method names of the `"name" => ...` match arms in a source file.
fn match_arms(source: &str) -> BTreeSet<String> {
    source
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .filter_map(|l| l.strip_prefix('"')?.split_once("\" =>").map(|(name, _)| name.to_string()))
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        .collect()
}

/// Parameter names a source file reads from the request (`p.get("x")`, `u64_param(p, "x")`,
/// `str_param(&p, "x")`, `flag("x")`).
fn params_read(source: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for marker in ["p.get(\"", "_param(p, \"", "_param(&p, \"", "flag(\""] {
        for (at, _) in source.match_indices(marker) {
            let rest = &source[at + marker.len()..];
            out.insert(rest[..rest.find('"').unwrap()].to_string());
        }
    }
    out
}

/// Check `samples` (params, served result) of one method against the document's alternatives:
/// each answer has exactly the fields of one alternative, and every alternative is answered.
fn check_method(what: &str, method: &str, shapes: &[Shape], samples: &[(Value, Value)], problems: &mut Vec<String>) {
    let mut hit = vec![false; shapes.len()];
    for (params, result) in samples {
        let diffs: Vec<Vec<String>> = shapes
            .iter()
            .map(|s| {
                let mut d = Vec::new();
                differences(s, result, method, &mut d);
                d
            })
            .collect();
        if diffs.iter().any(Vec::is_empty) {
            diffs.iter().enumerate().filter(|(_, d)| d.is_empty()).for_each(|(k, _)| hit[k] = true);
        } else {
            let nearest = diffs.iter().min_by_key(|d| d.len()).cloned().unwrap_or_default();
            problems.push(format!("{what} `{method}` {params}: no documented result matches. Served: `{}`. Against the nearest: {}", notation(result), nearest.join("; ")));
        }
    }
    for (k, s) in shapes.iter().enumerate().filter(|(k, _)| !hit[*k]) {
        problems.push(format!("{what} `{method}`: documented result #{} ({:?}) was never served in this test", k + 1, s.0.keys().collect::<Vec<_>>()));
    }
}

/// Every key anywhere in `v`.
fn keys_of(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                out.insert(k.clone());
                keys_of(v, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| keys_of(v, out)),
        _ => {}
    }
}

fn read(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn documented_rpc_is_what_the_servers_serve() {
    let exchanges = read("../../docs/exchanges.md");
    let explorer = read("../../docs/explorer.md");
    // The server's own code: the unit tests' node doubles answer node methods.
    let wallet_source = read("../z0-wallet/src/wallet_rpc.rs").split("#[cfg(test)]\nmod tests").next().unwrap().to_string();
    let explorer_source = read("src/explorer.rs");
    let rpc_source = read("src/rpc.rs");
    let mut problems: Vec<String> = Vec::new();

    // ---- a small exchange with one of everything the documented answers describe ----
    let mut ex = Exchange::start("rpcdoc");
    let depth = ex.finality_depth();
    ex.mine(70);
    ex.hand_out_addresses(3);
    let deposit = ex.deposit(&[(1, 700_000), (2, 300_000)]);
    ex.deposit(&[(3, 400_000), (1, 100_000)]);
    ex.mine(depth);
    let customer = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    let sent = ex.withdraw(&customer.address(), 100_000);
    assert_eq!(sent["status"], "submitted", "{sent}");
    let failed = ex.withdraw(&customer.address(), 50_000_000);
    let in_mempool = ex.node_rpc("gettxstatus", json!({"id": sent["payment_id"]}));
    assert_eq!(mine(&ex.node, "someone-else"), 1);
    let block_height = ex.tip();
    let block = ex.node_rpc("getblockinfo", json!({"height": block_height}));
    let nullifier = block["payments"][0]["nullifiers"][0].clone();
    let proof = ex.hot("prove_payment", json!({"id": sent["payment_id"]}))["proof"].clone();

    // ---- docs/exchanges.md section 9: the wallet table ----
    let table = doc_table(&exchanges, "### Wallet server");
    let documented: BTreeSet<String> = table.iter().map(|r| r.method.clone()).collect();
    let served = match_arms(&wallet_source);
    for m in documented.difference(&served) {
        problems.push(format!("wallet `{m}`: documented in docs/exchanges.md, not served by z0-wallet-rpc"));
    }
    for m in served.difference(&documented) {
        problems.push(format!("wallet `{m}`: served by z0-wallet-rpc, missing from docs/exchanges.md section 9"));
    }
    let doc_params: BTreeSet<String> = table.iter().flat_map(|r| r.params.iter().cloned()).collect();
    let read_params = params_read(&wallet_source);
    for p in doc_params.difference(&read_params) {
        problems.push(format!("wallet parameter `{p}`: documented, never read by z0-wallet-rpc"));
    }
    for p in read_params.difference(&doc_params) {
        problems.push(format!("wallet parameter `{p}`: read by z0-wallet-rpc, not documented"));
    }
    // An address of the note version this network does not make.
    let other_version = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap().0.address();
    let wallet_calls: Vec<(&str, Vec<Value>)> = vec![
        ("get_height", vec![json!({})]),
        ("refresh", vec![json!({})]),
        ("get_balance", vec![json!({})]),
        ("get_address", vec![json!({})]),
        ("register_address", vec![json!({"fee": 0})]),
        ("register_addresses", vec![json!({"addresses": [customer.address()], "fee": 0})]),
        ("get_registration", vec![json!({})]),
        ("get_reward_account", vec![json!({})]),
        ("claim_rewards", vec![json!({})]),
        ("new_address", vec![json!({"label": "documented"})]),
        ("getnewaddress", vec![json!({"label": "documented"})]),
        ("list_addresses", vec![json!({})]),
        ("get_transfers", vec![json!({}), json!({"in": true, "out": false, "min_height": 1, "subaddress": 1})]),
        ("transfer", vec![]),
        ("transfer_many", vec![]),
        ("consolidate", vec![json!({"merge_inputs": 8, "many": 32, "max_merges": 4})]),
        ("get_transfer_status", vec![]),
        ("list_jobs", vec![json!({"kind": "transfer", "since": 0, "limit": 10}), json!({"state": "failed"})]),
        ("prove_payment", vec![json!({"id": sent["payment_id"]}), json!({"commitment": deposit.commitments[0]})]),
        ("verify_payment", vec![json!({"proof": proof, "address": customer.address()})]),
        ("validate_address", vec![json!({"address": customer.address()}), json!({"address": other_version}), json!({"address": "z0dev1nope"})]),
    ];
    for (method, calls) in &wallet_calls {
        let Some(row) = table.iter().find(|r| r.method == *method) else { continue };
        let mut samples: Vec<(Value, Value)> = Vec::new();
        for params in calls {
            if let Some(unknown) = params.as_object().unwrap().keys().find(|k| !row.params.contains(*k)) {
                problems.push(format!("wallet `{method}`: parameter `{unknown}` is used by this test and not in the method's documented parameters"));
            }
            match http(&ex.hot_url, WALLET_TOKEN, method, params.clone()) {
                Ok(r) => samples.push((params.clone(), r)),
                Err(e) => problems.push(format!("wallet `{method}` {params}: {e}")),
            }
        }
        // Answers this test already holds: the transfer and its statuses, submitted and failed.
        if *method == "transfer" {
            let again = http(&ex.hot_url, WALLET_TOKEN, "transfer", json!({"address": customer.address(), "amount": 100_000, "fee": FEE, "max_inputs": 1, "consolidate": false})).unwrap();
            ex.wait_job(again["job"].as_u64().unwrap());
            samples.push((json!({"address": "...", "amount": 100_000}), again));
        }
        if *method == "transfer_many" {
            let to = [customer.address(), customer.address()];
            let params = json!({"destinations": [{"address": to[0], "amount": 70_000}, {"address": to[1], "amount": 30_000}], "fee": FEE, "max_inputs": 1, "consolidate": false, "idempotency_key": "batch-1"});
            let started = http(&ex.hot_url, WALLET_TOKEN, "transfer_many", params).unwrap();
            let done = ex.wait_job(started["job"].as_u64().unwrap());
            assert_eq!((done["kind"].as_str(), done["amount"].as_u64()), (Some("transfer-many"), Some(100_000)), "{done}");
            assert_eq!(done["commitments"].as_array().map(Vec::len), Some(2), "{done}");
            samples.push((json!({"destinations": "..."}), started));
        }
        if *method == "get_transfer_status" {
            samples.push((json!({"job": sent["job"]}), sent.clone()));
            samples.push((json!({"job": failed["job"]}), failed.clone()));
        }
        check_method("wallet", method, &row.shapes, &samples, &mut problems);
    }
    for row in &table {
        if !wallet_calls.iter().any(|(m, _)| *m == row.method) {
            problems.push(format!("wallet `{}`: documented, but this test does not call it", row.method));
        }
    }

    // ---- docs/exchanges.md section 9: the node table ----
    let table = doc_table(&exchanges, "### Node (z0d)");
    let documented: BTreeSet<String> = table.iter().map(|r| r.method.clone()).collect();
    // What z0d serves for explorers and exchanges (`explorer::method`), plus `getinfo`.
    let mut served: BTreeSet<String> = match_arms(&explorer_source).into_iter().filter(|m| m.starts_with("get") || m == "resolveaddress").collect();
    served.insert("getinfo".into());
    for m in documented.difference(&served) {
        problems.push(format!("node `{m}`: documented in docs/exchanges.md, not in z0d's explorer methods"));
    }
    for m in served.difference(&documented) {
        problems.push(format!("node `{m}`: served by z0d for exchanges, missing from docs/exchanges.md section 9"));
    }
    // A second, small exchange on a note version 3 network: there the registry and the burn
    // list have entries, so their documented fields can be checked.
    let mut v3 = Exchange::start_v3("rpcdoc3");
    v3.mine(3);
    let v3_address = v3.hot("get_address", json!({}));
    v3.addresses.insert(0, v3_address["address"].as_str().unwrap().to_string());
    v3.deposit(&[(0, 2_000_000)]);
    v3.mine(depth);
    let registration = v3.wait_job(v3.hot("register_address", json!({"fee": FEE}))["job"].as_u64().unwrap());
    assert_eq!(registration["status"], "submitted", "{registration}");
    assert_eq!(mine(&v3.node, "someone-else"), 1);
    v3.mine(depth);
    let v3_burn_address = v3.node_rpc("getburns", json!({}))["burn_address"].as_str().unwrap().to_string();
    let v3_burn = v3.withdraw(&v3_burn_address, 10_000);
    assert_eq!(v3_burn["status"], "submitted", "{v3_burn}");
    assert_eq!(mine(&v3.node, "someone-else"), 1);
    let v3_short = v3_address["short_address"].as_str().unwrap().to_string();
    let v3_handle = z0_address::short::ShortAddress::decode(&v3_short, &v3.chain_id).unwrap().handle;
    let v3_bucket = u16::from(v3_handle[0]) << 4 | u16::from(v3_handle[1] >> 4);
    // A registry update signed by two of the dev keys, scheduled DEV_DELAY blocks out.
    {
        use z0_ledger::governance::{dev_key, ActionKind, RegistryUpdate, DEV_DELAY};
        let (tip, ctx) = {
            let n = v3.node.lock().unwrap();
            (n.height(), n.chain().ledger().governance_context())
        };
        let keys: Vec<_> = (0u8..3).map(|i| dev_key(i).public_key()).collect();
        let mut u = RegistryUpdate::new(0, tip + 1 + DEV_DELAY, ActionKind::RotateKeys, z0_ledger::governance::encode_key_set(&keys, 2));
        for i in [0u8, 1] {
            u.add_signature(i, dev_key(i).sign(&ctx, &u.signing_bytes()).unwrap());
        }
        v3.node_rpc("submitregistryupdate", json!({"update_hex": hex::encode(u.to_bytes())}));
        mine(&v3.node, "someone-else");
        assert_eq!(v3.node_rpc("getregistry", json!({}))["pending"][0]["action"], "rotate_keys");
    }
    // Answered by the note version 3 node.
    let on_v3 = ["getburns", "getregistrybucket", "resolveaddress", "getregistry"];
    let node_calls: Vec<(&str, Vec<Value>)> = vec![
        ("getinfo", vec![json!({})]),
        ("getsupply", vec![json!({})]),
        (
            "gettxstatus",
            vec![
                json!({"commitment": deposit.commitments[0]}),
                json!({"commitment": "ab".repeat(64)}),
                json!({"id": sent["payment_id"]}),
                json!({"id": "cd".repeat(64)}),
                json!({"nullifier": nullifier}),
                json!({"nullifier": "ef".repeat(64)}),
            ],
        ),
        ("getblockinfo", vec![json!({"height": block_height}), json!({"id": block["id"]})]),
        ("getblocksummary", vec![json!({}), json!({"from": block_height, "count": 2})]),
        ("getissuance", vec![json!({"points": 3})]),
        ("getdevfund", vec![json!({"from": 0, "count": 2})]),
        ("getburns", vec![json!({}), json!({"from": 0, "count": 5})]),
        ("getregistrybucket", vec![json!({"bucket": v3_bucket})]),
        ("resolveaddress", vec![json!({"handle": "ab".repeat(32)}), json!({"address": v3_short}), json!({"handle": hex::encode(v3_handle)})]),
        ("getregistry", vec![json!({})]),
    ];
    for (method, calls) in &node_calls {
        let rows: Vec<&DocRow> = table.iter().filter(|r| r.method == *method).collect();
        if rows.is_empty() {
            continue;
        }
        let params: BTreeSet<&String> = rows.iter().flat_map(|r| r.params.iter()).collect();
        let shapes: Vec<Shape> = rows.iter().flat_map(|r| r.shapes.iter().cloned()).collect();
        let mut samples: Vec<(Value, Value)> = Vec::new();
        for p in calls {
            if let Some(unknown) = p.as_object().unwrap().keys().find(|k| !params.contains(k)) {
                problems.push(format!("node `{method}`: parameter `{unknown}` is used by this test and not documented"));
            }
            let url = if on_v3.contains(method) { &v3.node_url } else { &ex.node_url };
            match http(url, NODE_TOKEN, method, p.clone()) {
                Ok(r) => samples.push((p.clone(), r)),
                Err(e) => problems.push(format!("node `{method}` {p}: {e}")),
            }
        }
        if *method == "gettxstatus" {
            samples.push((json!({"id": "(while in the mempool)"}), in_mempool.clone()));
        }
        check_method("node", method, &shapes, &samples, &mut problems);
        // A documented parameter the node does not look at would be a silent no-op.
        for p in &params {
            if !explorer_source.contains(&format!("\"{p}\"")) && !rpc_source.contains(&format!("\"{p}\"")) {
                problems.push(format!("node `{method}`: parameter `{p}` is documented and appears nowhere in z0d's RPC code"));
            }
        }
    }
    for row in &table {
        if !node_calls.iter().any(|(m, _)| *m == row.method) {
            problems.push(format!("node `{}`: documented, but this test does not call it", row.method));
        }
    }

    // ---- docs/explorer.md: "Data sources" and "Node fields the explorer uses" ----
    let node_methods = match_arms(&explorer_source).into_iter().chain(rpc_source.split("Some(\"").skip(1).filter_map(|s| s.split_once('"').map(|(m, _)| m.to_string()))).collect::<BTreeSet<_>>();
    let answers = |method: &str| -> Option<Value> {
        let params = match method {
            "getblockinfo" => json!({"height": block_height}),
            "gettxstatus" => json!({"id": sent["payment_id"]}),
            "getepochinfo" => json!({"epoch": 0}),
            "getcheckpoint" => json!({"height": 0}),
            _ => json!({}),
        };
        match http(&ex.node_url, NODE_TOKEN, method, params) {
            Ok(v) => Some(v),
            // Served, but with nothing to report on this network (no staking checkpoints here).
            Err(e) if e != "unknown method" => Some(Value::Null),
            Err(_) => None,
        }
    };
    let ticked = |text: &str| text.split('`').skip(1).step_by(2).map(str::to_string).collect::<Vec<_>>();
    let section = |doc: &str, heading: &str| -> Vec<String> {
        doc.lines().skip_while(|l| !l.starts_with(heading)).skip(1).take_while(|l| !l.starts_with("## ")).filter(|l| l.starts_with('|')).skip(2).map(str::to_string).collect()
    };
    // Data sources: every z0d method the explorer is said to call is served.
    let mut sources = 0;
    for line in section(&explorer, "## Data sources") {
        let first = line.trim_matches('|').split('|').next().unwrap().to_string();
        for t in ticked(&first).into_iter().filter(|t| t.starts_with("get")).map(|t| t.chars().take_while(|c| c.is_ascii_alphanumeric()).collect::<String>()) {
            sources += 1;
            if answers(&t).is_none() {
                problems.push(format!("docs/explorer.md data sources: `{t}` is not served by z0d"));
            }
        }
    }
    assert!(sources >= 12, "the data sources table was not found or is nearly empty ({sources} methods)");
    // Node fields: each row names fields and the methods that carry them.
    let mut rows = 0;
    let mut only_in_source = Vec::new();
    for line in section(&explorer, "## Node fields the explorer uses") {
        rows += 1;
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let mut methods = BTreeSet::new();
        let mut fields = BTreeSet::new();
        for (c, cell) in cells.iter().take(2).enumerate() {
            for token in ticked(cell) {
                let name: String = token.chars().take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_').collect();
                if token.contains(' ') && !token.contains(':') && !token.contains('{') {
                    continue;
                }
                if node_methods.contains(&name) {
                    methods.insert(name);
                    continue;
                }
                // The second cell names methods only.
                if c == 1 {
                    problems.push(format!("docs/explorer.md node fields: `{name}` (column \"Where\") is not a z0d method"));
                    continue;
                }
                if !name.is_empty() {
                    fields.insert(name);
                }
                // Fields of a spelled-out object: `anchors: [{chain, ...}]`, `peers: {count, ...}`.
                if let Some(open) = token.find('{') {
                    fn names(s: &Shape, out: &mut BTreeSet<String>) {
                        for (k, v) in &s.0 {
                            out.insert(k.clone());
                            if let Some(v) = v {
                                names(v, out);
                            }
                        }
                    }
                    names(&parse_shape(token.as_bytes(), &mut { open }), &mut fields);
                }
            }
        }
        if methods.is_empty() {
            problems.push(format!("docs/explorer.md node fields: no z0d method named in row {line}"));
        }
        let mut live = BTreeSet::new();
        for m in &methods {
            match answers(m) {
                Some(v) => keys_of(&v, &mut live),
                None => problems.push(format!("docs/explorer.md node fields: `{m}` is not served by z0d")),
            }
        }
        for f in fields {
            if live.contains(&f) {
                continue;
            }
            // Not in the answers of this small chain (no anchors, peers or tallies here): the
            // field must at least be one z0d writes.
            if explorer_source.contains(&format!("\"{f}\"")) || rpc_source.contains(&format!("\"{f}\"")) {
                only_in_source.push(f);
            } else {
                problems.push(format!("docs/explorer.md node fields: `{f}` is documented for {methods:?} and z0d never writes it"));
            }
        }
    }
    assert!(rows >= 8, "the node fields table was not found ({rows} rows)");
    eprintln!("node fields checked against z0d's code only (absent from this chain's answers): {only_in_source:?}");

    assert!(problems.is_empty(), "documentation and servers disagree:\n  {}", problems.join("\n  "));
}

// ---------------------------------------------------------------------------------------------
// The payment-air prover behind `z0-wallet-rpc` (`--prover-kind pa2`).

/// The node as a wallet server with a payment-air prover sees it, for a test without the real
/// prover and keys: `getpaymentsuites` answers `suites`, and a payment submitted for a suite
/// other than 1 is recorded, then handed to the real node with the stand-in proof (the node
/// under test verifies suite 1 with the test double only). Everything else goes straight through.
#[cfg(unix)]
struct SuiteNode {
    inner: HttpNode,
    suites: Arc<Mutex<Value>>,
    /// (proof_suite, proof bytes) of every submission.
    submitted: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
    /// Called when a payment arrives here, before the node sees it.
    on_submit: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(unix)]
impl NodeRpc for SuiteNode {
    fn call(&mut self, method: &str, mut params: Value) -> Result<Value, z0_wallet::WalletError> {
        match method {
            "getpaymentsuites" => Ok(self.suites.lock().unwrap().clone()),
            "submitpayment" => {
                let suite = params["proof_suite"].as_u64().unwrap_or(1);
                self.submitted.lock().unwrap().push((suite, hex::decode(params["proof_hex"].as_str().unwrap()).unwrap()));
                if let Some(f) = &self.on_submit {
                    f();
                }
                let statement = hex::decode(params["statement_hex"].as_str().unwrap()).unwrap();
                let anchor = PaymentStatement::from_bytes(&statement).unwrap().anchor;
                let ctx = self.inner.call("getpaymentcontext", json!({"anchor": hex::encode(anchor), "reference_height": params["reference_height"]}))?;
                let ctx = z0_wallet::send::parse_context(&ctx["context"])?;
                params["proof_hex"] = json!(hex::encode(proof_for(&statement, &ctx)));
                params.as_object_mut().unwrap().remove("proof_suite");
                self.inner.call(method, params)
            }
            _ => self.inner.call(method, params),
        }
    }
}

/// A stand-in `pa2-prover` speaking the real `info` / `serve` protocol (as the wallet's own
/// prover tests use): it records its arguments and answers each request with its input.
#[cfg(unix)]
const FAKE_PA2_PROVER: &str = r#"#!/bin/sh
INFO='"backend":"cpu","zeroize_on_free":false,"params_id":"pq128-zk"'
if [ "$1" = info ]; then echo "{$INFO}"; exit 0; fi
test "$1" = serve || exit 2
echo "$*" > "$0.args"
echo "{\"ready\":true,$INFO}"
while read -r cmd hex; do
  echo '{"phase":"prove","elapsed_s":0.1}'
  echo "{\"proof\":\"$hex\"}"
done
"#;

/// `z0-wallet-rpc --prover-kind pa2 --pa2-prover <exe> --pa2-keys <dir>` as the binary wires it
/// (`Pa2Options::resolve`, `prover_from_config`, `WalletService::with_suite`): the suite, its
/// kind and its key manifest come from the node, here a zero-knowledge suite kind the wallet has
/// no code for; the proof is submitted as that suite; a prover build for another parameter set,
/// or a suite the node no longer accepts, fails the withdrawal before anything is locked.
#[cfg(unix)]
#[test]
fn wallet_server_withdraws_with_the_payment_air_prover() {
    use std::os::unix::fs::PermissionsExt;
    use z0_wallet::wallet_rpc::prover_from_config;
    use z0_wallet::{Pa2Options, ProverConfig};

    let mut ex = Exchange::start("pa2rpc");
    let depth = ex.finality_depth();
    ex.mine(70);
    ex.hand_out_addresses(2);
    ex.deposit(&[(1, 700_000), (2, 300_000)]);
    ex.mine(depth);

    // The operator's side: a prover executable and the suite's key directory.
    let keys_dir = ex.dir.join("pa2-keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    std::fs::write(keys_dir.join("manifest.txt"), "shape 1x2\n").unwrap();
    let exe = ex.dir.join("pa2-prover");
    std::fs::write(&exe, FAKE_PA2_PROVER).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();

    // The node's suites: the OpenVM suite switched off, an older payment-air suite, and the
    // zero-knowledge one.
    let (m2, m3) = ("ab".repeat(64), "cd".repeat(64));
    let suite = |n: u64, kind: &str, manifest: &str, params: &str, active: bool| json!({"suite": n, "kind": kind, "manifest_sha3_512": manifest, "params_id": params, "active_next": active});
    let listing = |zk_params: &str, zk_active: bool| {
        json!({"next_height": 1, "suites": [{"suite": 1, "kind": "openvm", "active_next": false}, suite(2, "pa2-v1", &m2, "upstream-100bit-ls20", true), suite(3, "pa2-d2-pqzk", &m3, zk_params, zk_active)]})
    };
    let suites = Arc::new(Mutex::new(listing("pq128-zk", true)));
    let submitted = Arc::new(Mutex::new(Vec::new()));
    let factory: NodeFactory = {
        let (url, suites, submitted) = (ex.node_url.clone(), suites.clone(), submitted.clone());
        Arc::new(move || Box::new(SuiteNode { inner: HttpNode::new(&url, NODE_TOKEN), suites: suites.clone(), submitted: submitted.clone(), on_submit: None }) as Box<dyn NodeRpc>)
    };

    // Only the executable and the key directory are given: the rest is the node's.
    let options = Pa2Options { exe: exe.clone(), keys: keys_dir.clone(), ..Pa2Options::default() };
    let pa2 = options.resolve(factory().as_mut()).unwrap();
    assert_eq!((pa2.suite, pa2.kind.as_str(), pa2.manifest_sha3_512.as_str()), (3, "pa2-d2-pqzk", m3.as_str()));
    let cfg = ProverConfig { nice: None, ..ProverConfig::pa2(pa2) };
    cfg.check().unwrap();
    let (prove, proof_suite, check) = prover_from_config(cfg);
    assert_eq!(proof_suite, 3);
    check.as_ref().expect("a payment-air prover is checked against the node")(factory().as_mut()).unwrap();
    let (wallet, keys) = Wallet::open_with_keys(&ex.hot_path, PASS).unwrap();
    let service = WalletService::new(wallet, ex.dir.join("hot-pa2.json"), Some(keys), factory, Some(prove)).with_suite(proof_suite, check);
    let call = |method: &str, params: Value| -> Value {
        let r = service.handle(&json!({"method": method, "params": params}));
        assert!(r.get("error").is_none(), "{method}: {r}");
        r["result"].clone()
    };
    let withdraw = |amount: u64| -> Value {
        let customer = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
        let job = call("transfer", json!({"address": customer.address(), "amount": amount, "fee": FEE}))["job"].as_u64().unwrap();
        let t = Instant::now();
        loop {
            let s = call("get_transfer_status", json!({"job": job}));
            if s["status"] == "submitted" || s["status"] == "failed" {
                return s;
            }
            assert!(t.elapsed() < Duration::from_secs(120), "{s}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    assert_eq!(call("get_balance", json!({}))["unlocked"].as_u64(), Some(1_000_000));

    // A withdrawal: proved by `pa2-prover serve`, submitted as suite 3, mined.
    let sent = withdraw(100_000);
    assert_eq!(sent["status"], "submitted", "{sent}");
    {
        let s = submitted.lock().unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, 3, "submitted for the suite the prover proves");
        assert!(!s[0].1.is_empty(), "with the prover's proof");
    }
    let args = std::fs::read_to_string(ex.dir.join("pa2-prover.args")).unwrap();
    assert!(args.contains("serve --kind pa2-d2-pqzk") && args.contains(&format!("--manifest {m3}")) && args.contains(&format!("--keys {}", keys_dir.display())), "{args}");
    assert_eq!(mine(&ex.node, "someone-else"), 1, "the withdrawal is mined");
    let out = call("get_transfers", json!({"in": false}));
    assert_eq!((out["transfers"][0]["id"].as_str(), out["transfers"][0]["amount"].as_u64()), (sent["payment_id"].as_str(), Some(100_000)));
    let before = call("get_balance", json!({}));

    // The node's suite now uses another parameter set than this prover build: refused before a
    // note is locked or a witness is built, and nothing is submitted.
    *suites.lock().unwrap() = listing("pq128-zk-v2", true);
    let refused = withdraw(100_000);
    assert_eq!(refused["status"], "failed", "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("pq128-zk-v2"), "{refused}");
    // The suite is past its sunset: the same.
    *suites.lock().unwrap() = listing("pq128-zk", false);
    let refused = withdraw(100_000);
    assert!(refused["status"] == "failed" && refused["error"].as_str().unwrap().contains("not active"), "{refused}");
    assert_eq!(submitted.lock().unwrap().len(), 1);
    let after = call("get_balance", json!({}));
    assert_eq!((after["balance"].clone(), after["pending_out"].as_u64()), (before["balance"].clone(), Some(0)));
    // Back in order: withdrawals work again without a restart.
    *suites.lock().unwrap() = listing("pq128-zk", true);
    ex.mine(depth);
    assert_eq!(withdraw(50_000)["status"], "submitted");
    assert_eq!(submitted.lock().unwrap().iter().map(|s| s.0).collect::<Vec<_>>(), [3, 3]);
    z0_wallet::prover::stop_pa2_server();
}

/// `z0-wallet-rpc --pa2-keys <suite 4 keys> --pa2-next-keys <suite 5 keys>` across a payment
/// suite fork: each key directory finds its suite by the manifest the node pins, the proofs are
/// suite 4 before the fork and suite 5 from it, and nothing is restarted.
#[cfg(unix)]
#[test]
fn wallet_server_crosses_a_suite_fork_without_a_restart() {
    use std::os::unix::fs::PermissionsExt;
    use z0_wallet::wallet_rpc::{prover_from_config, Seat};
    use z0_wallet::{key_manifest_digest, Pa2Options, ProverConfig};

    let mut ex = Exchange::start("pa2fork");
    let depth = ex.finality_depth();
    ex.mine(70);
    ex.hand_out_addresses(4);
    ex.deposit(&[(1, 400_000), (2, 300_000), (3, 200_000), (4, 100_000)]);
    ex.mine(depth);

    let exe = ex.dir.join("pa2-prover");
    std::fs::write(&exe, FAKE_PA2_PROVER).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let key_dir = |name: &str| {
        let d = ex.dir.join("payment-suites").join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("manifest.txt"), format!("shape 1x2 {name}\n")).unwrap();
        d
    };
    let (old, new) = (key_dir("pa2-main-d2g8"), key_dir("pa2-main-d2w"));
    let (m4, m5) = (key_manifest_digest(&old).unwrap(), key_manifest_digest(&new).unwrap());
    let suite = |n: u64, kind: &str, manifest: &str, active: bool| json!({"suite": n, "kind": kind, "manifest_sha3_512": manifest, "params_id": "pq128-zk", "active_next": active});
    let listing = |a4: bool, a5: bool| json!({"next_height": 1, "suites": [{"suite": 1, "kind": "openvm", "active_next": false}, suite(4, "pa2-d2g-pqzk", &m4, a4), suite(5, "pa2-d2w-pqzk", &m5, a5)]});
    let suites = Arc::new(Mutex::new(listing(true, false)));
    let submitted = Arc::new(Mutex::new(Vec::new()));
    let factory: NodeFactory = {
        let (url, suites, submitted) = (ex.node_url.clone(), suites.clone(), submitted.clone());
        Arc::new(move || Box::new(SuiteNode { inner: HttpNode::new(&url, NODE_TOKEN), suites: suites.clone(), submitted: submitted.clone(), on_submit: None }) as Box<dyn NodeRpc>)
    };

    let lane = |keys: &PathBuf| {
        let pa2 = Pa2Options { exe: exe.clone(), keys: keys.clone(), ..Pa2Options::default() }.resolve(factory().as_mut()).unwrap();
        prover_from_config(ProverConfig { nice: None, ..ProverConfig::pa2(pa2) })
    };
    let (prove, s4, check) = lane(&old);
    let (prove5, s5, check5) = lane(&new);
    assert_eq!((s4, s5), (4, 5), "each key directory finds its suite, active or not");
    let (wallet, keys) = Wallet::open_with_keys(&ex.hot_path, PASS).unwrap();
    let service = WalletService::new(wallet, ex.dir.join("hot-fork.json"), Some(keys), factory.clone(), Some(prove.clone()))
        .with_suite(s4, check)
        .with_later_suite(vec![Seat { prove: prove5, local: true }], s5, check5);
    let call = |method: &str, params: Value| -> Value {
        let r = service.handle(&json!({"method": method, "params": params}));
        assert!(r.get("error").is_none(), "{method}: {r}");
        r["result"].clone()
    };
    let withdraw = |amount: u64| -> Value {
        let customer = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
        let job = call("transfer", json!({"address": customer.address(), "amount": amount, "fee": FEE}))["job"].as_u64().unwrap();
        let t = Instant::now();
        loop {
            let s = call("get_transfer_status", json!({"job": job}));
            if s["status"] == "submitted" || s["status"] == "failed" {
                return s;
            }
            assert!(t.elapsed() < Duration::from_secs(120), "{s}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let args = ex.dir.join("pa2-prover.args");
    let kind = || std::fs::read_to_string(&args).unwrap();

    // Before the fork: suite 4.
    assert_eq!(withdraw(100_000)["status"], "submitted");
    assert!(kind().contains("serve --kind pa2-d2g-pqzk"), "{}", kind());
    // The overlap: suite 5, and a restart with the old keys still finds suite 4.
    *suites.lock().unwrap() = listing(true, true);
    assert_eq!(withdraw(100_000)["status"], "submitted");
    assert!(kind().contains("serve --kind pa2-d2w-pqzk") && kind().contains(&format!("--keys {}", new.display())), "{}", kind());
    assert_eq!(lane(&old).1, 4);
    // Suite 4 retired: suite 5 still.
    *suites.lock().unwrap() = listing(false, true);
    assert_eq!(withdraw(100_000)["status"], "submitted");
    // Neither accepted: refused with the main suite's reason, nothing submitted.
    *suites.lock().unwrap() = listing(false, false);
    let refused = withdraw(50_000);
    assert!(refused["status"] == "failed" && refused["error"].as_str().unwrap().contains("payment suite 4 is not active"), "{refused}");
    assert_eq!(submitted.lock().unwrap().iter().map(|s| s.0).collect::<Vec<_>>(), [4, 5, 5]);
    z0_wallet::prover::stop_pa2_server();
}

/// As [`FAKE_PA2_PROVER`], and it can be stopped in a proof: while `<exe>.hang` exists a request
/// is not answered, the prover writes its pid to `<exe>.pid` and stays there until killed.
/// Finished proofs are counted in `<exe>.proofs`.
#[cfg(unix)]
const HANGING_PA2_PROVER: &str = r#"#!/bin/sh
INFO='"backend":"cpu","zeroize_on_free":false,"params_id":"pq128-zk"'
if [ "$1" = info ]; then echo "{$INFO}"; exit 0; fi
test "$1" = serve || exit 2
echo "{\"ready\":true,$INFO}"
while read -r cmd hex; do
  echo '{"phase":"prove","elapsed_s":0.1}'
  if [ -e "$0.hang" ]; then echo $$ > "$0.pid"; exec sleep 600; fi
  echo x >> "$0.proofs"
  echo "{\"proof\":\"$hex\"}"
done
"#;

/// The pieces of a wallet server that proves with a stand-in `pa2-prover`: the executable, the
/// node as the server sees it and what was submitted through it.
#[cfg(unix)]
struct FakeProving {
    exe: PathBuf,
    factory: NodeFactory,
    submitted: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
    on_submit: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
    cfg: z0_wallet::ProverConfig,
}

#[cfg(unix)]
impl FakeProving {
    fn new(ex: &Exchange, script: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let keys_dir = ex.dir.join("pa2-keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        std::fs::write(keys_dir.join("manifest.txt"), "shape 1x2\n").unwrap();
        let exe = ex.dir.join("pa2-prover");
        std::fs::write(&exe, script).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let suites = Arc::new(Mutex::new(json!({"next_height": 1, "suites": [
            {"suite": 1, "kind": "openvm", "active_next": false},
            {"suite": 3, "kind": "pa2-d2-pqzk", "manifest_sha3_512": "cd".repeat(64), "params_id": "pq128-zk", "active_next": true}
        ]})));
        let submitted = Arc::new(Mutex::new(Vec::new()));
        let on_submit: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>> = Arc::new(Mutex::new(None));
        let factory: NodeFactory = {
            let (url, suites, submitted, on_submit) = (ex.node_url.clone(), suites.clone(), submitted.clone(), on_submit.clone());
            Arc::new(move || Box::new(SuiteNode { inner: HttpNode::new(&url, NODE_TOKEN), suites: suites.clone(), submitted: submitted.clone(), on_submit: on_submit.lock().unwrap().clone() }) as Box<dyn NodeRpc>)
        };
        let pa2 = z0_wallet::Pa2Options { exe: exe.clone(), keys: keys_dir, ..z0_wallet::Pa2Options::default() }.resolve(factory().as_mut()).unwrap();
        let cfg = z0_wallet::ProverConfig { nice: None, ..z0_wallet::ProverConfig::pa2(pa2) };
        Self { exe, factory, submitted, on_submit, cfg }
    }

    /// A wallet server on the wallet file `path`, as `z0-wallet-rpc` starts one.
    fn server(&self, path: &std::path::Path) -> WalletService {
        let (prove, suite, check) = z0_wallet::wallet_rpc::prover_from_config(self.cfg.clone());
        let (wallet, keys) = Wallet::open_with_keys(path, PASS).unwrap();
        WalletService::new(wallet, path.to_path_buf(), Some(keys), self.factory.clone(), Some(prove)).with_suite(suite, check)
    }

    /// As [`Self::server`] with `n` provers, each its own `pa2-prover serve`.
    fn server_with(&self, path: &std::path::Path, n: usize) -> WalletService {
        let slot = z0_wallet::prover_slot::ProverSlot::none();
        let (seats, suite, check) = z0_wallet::wallet_rpc::provers_from_config(self.cfg.clone(), n, &[], Duration::from_secs(60), &slot).unwrap();
        assert_eq!(seats.len(), n);
        let (wallet, keys) = Wallet::open_with_keys(path, PASS).unwrap();
        WalletService::new(wallet, path.to_path_buf(), Some(keys), self.factory.clone(), None).with_provers(seats).with_suite(suite, check).with_poll(Duration::from_millis(50))
    }

    fn lines(&self, ext: &str) -> Vec<String> {
        std::fs::read_to_string(self.side(ext)).map_or(vec![], |s| s.lines().map(str::to_string).collect())
    }

    fn side(&self, ext: &str) -> PathBuf {
        PathBuf::from(format!("{}.{ext}", self.exe.display()))
    }

    fn proofs(&self) -> usize {
        std::fs::read_to_string(self.side("proofs")).map_or(0, |s| s.lines().count())
    }

    /// Wait until the prover is inside a proof, then kill it.
    fn kill_in_proof(&self) {
        let t = Instant::now();
        let pid = loop {
            if let Some(pid) = std::fs::read_to_string(self.side("pid")).ok().filter(|p| p.ends_with('\n')) {
                break pid.trim().to_string();
            }
            assert!(t.elapsed() < Duration::from_secs(60), "the prover never started the proof");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(std::process::Command::new("kill").args(["-9", &pid]).status().unwrap().success());
        std::fs::remove_file(self.side("pid")).unwrap();
    }
}

#[cfg(unix)]
fn rpc_of(s: &WalletService, method: &str, params: Value) -> Value {
    let r = s.handle(&json!({"method": method, "params": params}));
    assert!(r.get("error").is_none(), "{method}: {r}");
    r["result"].clone()
}

#[cfg(unix)]
fn wait_status(s: &WalletService, job: u64, done: &[&str]) -> Value {
    let t = Instant::now();
    loop {
        let v = rpc_of(s, "get_transfer_status", json!({"job": job}));
        if done.contains(&v["status"].as_str().unwrap()) {
            return v;
        }
        assert!(t.elapsed() < Duration::from_secs(120), "{v}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A pool pays a miner under a request id and the wallet server dies, once in the middle of the
/// proof (the prover is killed) and once at the moment the payment is handed to the node. The
/// wallet file as it is on disk at each of the two moments is started again. The restarted
/// server knows the job, pays once in the first case and does not pay again in the second, and
/// a repeat of the request never starts a payment.
#[cfg(unix)]
#[test]
fn a_wallet_server_stopped_in_a_payment_pays_once_after_the_restart() {
    let mut ex = Exchange::start("jobs");
    let depth = ex.finality_depth();
    ex.mine(70);
    ex.hand_out_addresses(2);
    ex.deposit(&[(1, 700_000), (2, 300_000)]);
    ex.mine(depth);
    let fake = FakeProving::new(&ex, HANGING_PA2_PROVER);
    let miner = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap().address();
    let payout = json!({"address": miner, "amount": 100_000, "fee": FEE, "request_id": "payout-1"});
    let file = |n: u32| ex.dir.join(format!("hot-jobs-{n}.json"));
    std::fs::copy(&ex.hot_path, file(1)).unwrap();

    // The first server is stopped in the proof.
    let first = fake.server(&file(1));
    assert!(first.resume_jobs(7200).unwrap().is_empty());
    std::fs::write(fake.side("hang"), "").unwrap();
    let started = rpc_of(&first, "transfer", payout.clone());
    assert_eq!((started["job"].as_u64(), started["status"].as_str()), (Some(1), Some("preparing")));
    wait_status(&first, 1, &["proving"]);
    let t = Instant::now();
    while !fake.side("pid").exists() {
        assert!(t.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(20));
    }
    // What a killed server leaves: the file of this moment.
    std::fs::copy(file(1), file(2)).unwrap();
    std::fs::remove_file(fake.side("hang")).unwrap();
    fake.kill_in_proof();
    assert_eq!(wait_status(&first, 1, &["failed"])["status"], "failed", "the old process, for the record");
    drop(first);
    {
        let on_disk = Wallet::open(&file(2), PASS).unwrap();
        assert_eq!(on_disk.scan().jobs[&1].status, "proving");
        assert!(on_disk.scan().pending.iter().any(|p| p.id == "job-1"), "the stopped proof holds its inputs");
    }
    assert_eq!((fake.proofs(), fake.submitted.lock().unwrap().len()), (0, 0));

    // The restarted server: it knows job 1, takes it up, and a repeat starts nothing. It is
    // stopped at the moment its payment reaches the node, so the hook is in place before it
    // takes the job up.
    let (from, to) = (file(2), file(3));
    let snapshot: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        std::fs::copy(&from, &to).unwrap();
    });
    *fake.on_submit.lock().unwrap() = Some(snapshot);
    let second = fake.server(&file(2));
    assert_eq!(rpc_of(&second, "get_transfer_status", json!({"job": 1}))["status"], "proving", "known before it is taken up");
    assert_eq!(second.resume_jobs(7200).unwrap(), [1]);
    let again = rpc_of(&second, "transfer", payout.clone());
    assert_eq!((again["job"].as_u64(), again["repeated"].as_bool()), (Some(1), Some(true)), "{again}");
    let paid = wait_status(&second, 1, &["submitted", "failed", "unconfirmed"]);
    assert_eq!(paid["status"], "submitted", "{paid}");
    *fake.on_submit.lock().unwrap() = None;
    assert_eq!((fake.proofs(), fake.submitted.lock().unwrap().len()), (1, 1));
    let again = rpc_of(&second, "transfer", payout.clone());
    assert_eq!((again["status"].as_str(), again["payment_id"].as_str(), again["repeated"].as_bool()), (Some("submitted"), paid["payment_id"].as_str(), Some(true)), "{again}");
    drop(second);
    {
        let on_disk = Wallet::open(&file(3), PASS).unwrap();
        let job = &on_disk.scan().jobs[&1];
        assert_eq!(job.status, "sending");
        assert!(on_disk.scan().pending.iter().any(|p| Some(&p.id) == job.payment_id.as_ref()), "the payment was on disk before the node saw it");
    }

    // The third server starts on that file: the payment may be out, so nothing is proven or
    // sent again, and its inputs stay locked.
    let third = fake.server(&file(3));
    assert!(third.resume_jobs(7200).unwrap().is_empty());
    let open = rpc_of(&third, "get_transfer_status", json!({"job": 1}));
    assert_eq!(open["status"], "unconfirmed", "{open}");
    assert!(open["payment_id"].is_string() && open["error"].as_str().unwrap().contains("stopped while it sent"), "{open}");
    let again = rpc_of(&third, "transfer", payout.clone());
    assert_eq!((again["job"].as_u64(), again["status"].as_str(), again["repeated"].as_bool()), (Some(1), Some("unconfirmed"), Some(true)), "{again}");
    assert_eq!(rpc_of(&third, "get_balance", json!({}))["pending_out"].as_u64(), Some(300_000), "the note of the payment is locked");
    // The chain decides: the payment is mined once and the job is submitted.
    assert_eq!(mine(&ex.node, "someone-else"), 1, "one payment is mined");
    let settled = wait_status(&third, 1, &["submitted", "failed"]);
    assert_eq!(settled["status"], "submitted", "{settled}");
    assert!(settled["error"].is_null());
    ex.mine(depth);
    let out = rpc_of(&third, "get_transfers", json!({"in": false}));
    let sent: Vec<u64> = out["transfers"].as_array().unwrap().iter().map(|t| t["amount"].as_u64().unwrap()).collect();
    assert_eq!(sent, [100_000], "paid once: {out}");
    assert_eq!(rpc_of(&third, "get_balance", json!({}))["balance"].as_u64(), Some(1_000_000 - 100_000 - FEE));
    assert_eq!((fake.proofs(), fake.submitted.lock().unwrap().len()), (1, 1), "one proof, one submission in all");
    // A job that has waited too long is not taken up: it fails with nothing sent.
    std::fs::copy(file(1), file(4)).unwrap();
    {
        let mut w = Wallet::open(&file(4), PASS).unwrap();
        w.scan_mut().jobs.get_mut(&1).unwrap().status = "proving".into();
        w.save(&file(4)).unwrap();
    }
    let fourth = fake.server(&file(4));
    assert!(fourth.resume_jobs(0).unwrap().is_empty());
    let late = rpc_of(&fourth, "get_transfer_status", json!({"job": 1}));
    assert!(late["status"] == "failed" && late["error"].as_str().unwrap().contains("no payment was sent"), "{late}");
    z0_wallet::prover::stop_pa2_server();
}

/// A stand-in `pa2-prover` that notes its process for every request and answers once
/// `<exe>.wait` is gone.
#[cfg(unix)]
const WAITING_PA2_PROVER: &str = r#"#!/bin/sh
INFO='"backend":"cpu","zeroize_on_free":false,"params_id":"pq128-zk"'
if [ "$1" = info ]; then echo "{$INFO}"; exit 0; fi
test "$1" = serve || exit 2
echo "{\"ready\":true,$INFO}"
while read -r cmd hex; do
  echo $$ >> "$0.asked"
  while [ -e "$0.wait" ]; do sleep 0.05; done
  echo "{\"proof\":\"$hex\"}"
done
"#;

/// A wallet server with three provers: three payments are in their proofs at the same time,
/// each on a note of its own, and all three are mined. A payment that needs four notes with two
/// inputs has its two merges proven side by side, waits for them once and pays.
#[cfg(unix)]
#[test]
fn a_wallet_server_with_several_provers_proves_at_the_same_time() {
    let mut ex = Exchange::start("provers");
    let depth = ex.finality_depth();
    ex.mine(70);
    ex.hand_out_addresses(4);
    for customer in 1..=4 {
        ex.deposit(&[(customer, 500_000)]);
    }
    ex.mine(depth);
    let fake = FakeProving::new(&ex, WAITING_PA2_PROVER);
    let file = ex.dir.join("hot-provers.json");
    std::fs::copy(&ex.hot_path, &file).unwrap();
    let server = fake.server_with(&file, 3);
    let miner = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap().address();
    let wait_asked = |n: usize| {
        let t = Instant::now();
        while fake.lines("asked").len() < n {
            assert!(t.elapsed() < Duration::from_secs(60), "{} of {n} proofs asked for", fake.lines("asked").len());
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    std::fs::write(fake.side("wait"), "").unwrap();
    let jobs: Vec<u64> = (1..=3).map(|i| rpc_of(&server, "transfer", json!({"address": miner, "amount": 100_000, "fee": FEE, "request_id": format!("payout-{i}")}))["job"].as_u64().unwrap()).collect();
    wait_asked(3);
    let provers: BTreeSet<String> = fake.lines("asked").into_iter().collect();
    assert_eq!(provers.len(), 3, "three prover processes hold a proof each");
    {
        let on_disk = Wallet::open(&file, PASS).unwrap();
        let locked: Vec<&String> = jobs.iter().flat_map(|j| on_disk.scan().pending.iter().find(|p| p.id == format!("job-{j}")).expect("the proof holds its inputs").inputs.iter()).collect();
        assert_eq!((locked.len(), locked.iter().collect::<BTreeSet<_>>().len()), (3, 3), "a note each");
    }
    assert!(jobs.iter().all(|j| rpc_of(&server, "get_transfer_status", json!({"job": j}))["status"] == "proving"));
    std::fs::remove_file(fake.side("wait")).unwrap();
    for j in &jobs {
        let paid = wait_status(&server, *j, &["submitted", "failed", "unconfirmed"]);
        assert_eq!(paid["status"], "submitted", "{paid}");
    }
    assert_eq!(fake.submitted.lock().unwrap().len(), 3);
    assert_eq!(mine(&ex.node, "someone-else"), 3, "the three payments are mined together");
    ex.mine(depth);

    // 399,000 three times and 500,000: a payment of 1,500,000 with two inputs needs all four.
    std::fs::write(fake.side("wait"), "").unwrap();
    let big = rpc_of(&server, "transfer", json!({"address": miner, "amount": 1_500_000, "fee": FEE, "max_inputs": 2, "request_id": "payout-4"}))["job"].as_u64().unwrap();
    wait_asked(5);
    assert_eq!(fake.lines("asked")[3..].iter().collect::<BTreeSet<_>>().len(), 2, "two merges in two provers");
    let merging = rpc_of(&server, "get_transfer_status", json!({"job": big}));
    assert_eq!(merging["status"], "consolidating", "{merging}");
    {
        let on_disk = Wallet::open(&file, PASS).unwrap();
        let locked: BTreeSet<&String> = on_disk.scan().pending.iter().filter(|p| p.id.starts_with(&format!("job-{big}-merge-"))).flat_map(|p| p.inputs.iter()).collect();
        assert_eq!(locked.len(), 4, "the merges share no note");
    }
    // Another payment finds no free note: it fails at once and takes nothing from the job.
    let other = rpc_of(&server, "transfer", json!({"address": miner, "amount": 100_000, "fee": FEE}))["job"].as_u64().unwrap();
    let refused = wait_status(&server, other, &["submitted", "failed", "unconfirmed"]);
    assert_eq!(refused["status"], "failed", "{refused}");
    std::fs::remove_file(fake.side("wait")).unwrap();
    let t = Instant::now();
    let paid = loop {
        let v = rpc_of(&server, "get_transfer_status", json!({"job": big}));
        if ["submitted", "failed", "unconfirmed"].contains(&v["status"].as_str().unwrap()) {
            break v;
        }
        assert!(t.elapsed() < Duration::from_secs(120), "{v}");
        ex.mine(1);
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!((paid["status"].as_str(), paid["merges"].as_u64()), (Some("submitted"), Some(2)), "{paid}");
    assert_eq!(fake.lines("asked").len(), 6, "two merges and the payment");
    assert_eq!(mine(&ex.node, "someone-else"), 1);
    ex.mine(depth);
    let left = rpc_of(&server, "get_balance", json!({}));
    assert_eq!(left["balance"].as_u64(), Some(2_000_000 - 3 * (100_000 + FEE) - 1_500_000 - FEE), "{left}");
    // Mined sends stay pending until a stake checkpoint makes them final; none holds a note back.
    let on_disk = Wallet::open(&file, PASS).unwrap();
    let scan = on_disk.scan();
    assert!(scan.pending.iter().all(|p| p.mined_height.is_some_and(|h| h <= scan.spendable_height())), "no lock and no reservation is left");
    server.cancel_jobs();
}
