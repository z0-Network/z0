//! Page rendering against a fake z0d (`fake/mod.rs`): a dev network and main (mainnet
//! rules). Every page renders, the figures are the ones the fake chain implies,
//! nothing private is implied, and the pages need no script and no external resource.
mod fake;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use fake::{Chain, FakeNode, DGB_REWARD, POOL_A, POOL_A_SHORT, POOL_B, Z0};
use serde_json::Value;
use z0_explorer::history::History;
use z0_explorer::{abridge, Explorer, NodeFactory, Reply, API_DOCS};
use z0_wallet::NodeRpc;

const PAGES: [&str; 9] = ["/", "/blocks", "/mining", "/staking", "/supply", "/treasury", "/pools", "/network", "/api"];

fn explorer(chain: &Arc<Chain>, history: History) -> (Explorer, Arc<AtomicU64>) {
    let calls = Arc::new(AtomicU64::new(0));
    let (c, k) = (chain.clone(), calls.clone());
    let factory: NodeFactory = Arc::new(move || Box::new(FakeNode(c.clone(), k.clone())) as Box<dyn NodeRpc>);
    let clock = chain.clone();
    (Explorer::with_history(factory, history).with_clock(Arc::new(move || clock.now())), calls)
}

fn synced(chain: &Arc<Chain>) -> Explorer {
    let (ex, _) = explorer(chain, History::memory());
    while ex.sync().unwrap() > 0 {}
    ex
}

fn html(ex: &Explorer, path: &str, query: &str) -> String {
    match ex.get(path, query) {
        Reply::Html(200, body) => body,
        Reply::Html(s, body) => panic!("{path}?{query}: status {s}: {body}"),
        _ => panic!("{path}?{query}: not a page"),
    }
}

fn json(ex: &Explorer, path: &str, query: &str) -> Value {
    let (status, v) = ex.api(path, query);
    assert_eq!(status, 200, "{path}?{query}: {v}");
    v
}

/// What every page must be: complete, navigable, self-contained and script-free.
fn check_document(path: &str, page: &str, badge: &str) {
    check_document_linking(path, page, badge, &[]);
}

/// As `check_document`, with links to these hosts allowed too (coin explorers of payouts).
fn check_document_linking(path: &str, page: &str, badge: &str, hosts: &[&str]) {
    assert!(page.starts_with("<!doctype html>") && page.ends_with("</html>"), "{path}");
    assert!(page.contains("<nav class=\"pill\""), "{path}: pill navigation");
    for label in ["Home", "Blocks", "Mining", "Staking", "Supply", "Treasury", "Pools", "API"] {
        assert!(page.contains(&format!(">{label}</a>")), "{path}: nav {label}");
    }
    if badge.is_empty() {
        // Main stays clean: no badge, no network label in the header (pool tags are fine).
        let header = page.split("class=\"badge ").skip(1).any(|r| !r.starts_with("pool"));
        assert!(!header, "{path}: main shows no badge");
    } else {
        assert!(page.contains(&format!(">{badge}</span>")), "{path}: profile badge {badge}");
    }
    assert!(!page.contains("/classic"), "{path}: no link to the classic hash-routed page");
    for forbidden in ["<script", "http://", " src=", "@import", "url("] {
        assert!(!page.contains(forbidden), "{path}: `{forbidden}` (no scripts, no external resources)");
    }
    // The only absolute URLs are plain links to the other z0 sites.
    for rest in page.split("https://").skip(1) {
        let host = rest.split(['/', '"']).next().unwrap();
        assert!(host == "z0.network" || host.ends_with(".z0.network") || hosts.contains(&host), "{path}: link to {host}");
    }
    for (i, _) in page.match_indices("https://") {
        assert!(page[..i].ends_with("href=\"") || page[..i].ends_with("content=\""), "{path}: https URL outside a link or a link preview tag");
    }
    assert!(!page.contains("NaN") && !page.contains("undefined"), "{path}");
    assert!(page.contains("action=\"/search\""), "{path}: search");
    assert!(page.contains("class=\"flinks\"") && page.contains(">z0.network</a>"), "{path}: footer links to the z0 sites");
}

#[test]
fn dev_profile_pages() {
    let chain = Arc::new(Chain::dev(3000));
    let ex = synced(&chain);
    for path in PAGES {
        check_document(path, &html(&ex, path, ""), "DEV");
    }

    // Home: the network pulse.
    let m = json(&ex, "/api/page/home", "");
    assert_eq!((m["chrome"]["profile"].as_str(), m["tip"]["height"].as_u64()), (Some("dev"), Some(3000)));
    assert_eq!((m["finality"]["finalized_height"].as_u64(), m["finality"]["blocks_behind_tip"].as_u64(), m["finality"]["mode"].as_str()), (Some(2970), Some(30), Some("depth")));
    assert_eq!((m["block_time"]["target_seconds"].as_u64(), m["block_time"]["recent_seconds"].as_f64()), (Some(60), Some(60.0)));
    // Two families, a day of 60 s blocks: 720 each. Scrypt is not mined here and is not listed.
    let algos = m["algorithms"].as_array().unwrap();
    assert_eq!(algos.iter().map(|a| (a["family"].as_str().unwrap(), a["blocks_24h"].as_u64().unwrap())).collect::<Vec<_>>(), [("sha256d", 720), ("qpow", 720)]);
    assert!(algos.iter().all(|a| a["share_24h_percent"].as_f64() == Some(50.0) && a["blocks_1h"].as_u64() == Some(30)));
    // z0d does not report block targets: hashrate and difficulty are null, never invented.
    assert!(algos.iter().all(|a| a["hashrate"].is_null() && a["difficulty"].is_null()));
    assert_eq!(m["history"]["covers_24h"], true);
    // Dev schedule: 21,900-block periods.
    assert_eq!((m["reduction"]["next_height"].as_u64(), m["reduction"]["blocks_left"].as_u64()), (Some(21_901), Some(18_901)));
    assert_eq!((m["mempool"]["count"].as_u64(), m["mempool"]["bytes"].as_u64()), (Some(3), Some(300_000)));
    assert_eq!(m["staking"]["eligible_weight"].as_u64(), Some(2_000 * Z0));
    assert_eq!(m["supply"]["circulating"], m["supply"]["issued"]);
    assert_eq!(m["latest_blocks"].as_array().unwrap().len(), 12);
    assert_eq!(m["latest_payments"][0]["height"].as_u64(), Some(2996));
    let home = html(&ex, "/", "");
    for text in ["blocks behind the tip", "never re-issued", "if a bond attests", "class=\"s\""] {
        assert!(!home.contains(text), "stat boxes carry no sub-line: {text}");
    }
    for text in ["Network pulse", "Block height", "Finalized height", "Total staked", "Staking APR", "Circulating supply", "Burned", "Next reward reduction", "18,901 blocks", "Latest blocks", "Latest private payments", "not reported", "<svg class=\"chart\""] {
        assert!(home.contains(text), "home: {text}");
    }
    assert!(home.contains("http-equiv=\"refresh\""));

    // A block with payments: public facts only.
    let b = json(&ex, "/api/page/block/7", "");
    assert_eq!((b["finality_state"].as_str(), b["previous"].as_u64(), b["next"].as_u64()), (Some("final"), Some(6), Some(8)));
    let allowed = ["id", "fee", "statement_bytes", "proof_bytes", "reference_height", "nullifiers", "commitments", "proof_suite"];
    for p in b["block"]["payments"].as_array().unwrap() {
        assert!(p.as_object().unwrap().keys().all(|k| allowed.contains(&k.as_str())), "payment fields: {p}");
    }
    let (miner, staking, dev) = z0_explorer::model::split(z0_core::EmissionParams::dev(), 7, z0_core::EmissionParams::dev().base_subsidy(7).atomic());
    assert_eq!((b["scheduled"]["miner"].as_u64(), b["scheduled"]["staking_budget"].as_u64(), b["scheduled"]["development"].as_u64()), (Some(miner), Some(staking), Some(dev)));
    let page = html(&ex, "/block/7", "");
    check_document("/block/7", &page, "DEV");
    for text in ["Block 7", "Reward outputs", ">Miner<", ">Treasury<", "Staking budget", "Reserved for its epoch", "Private payments", &chain.payment_id(7, 1)[..12], "not reported by this node version", "Final"] {
        assert!(page.contains(text), "block: {text}");
    }
    assert!(!page.contains(">Founder<"), "the dev has no founders' reward");
    assert!(!page.contains("(suite "), "no suite lines");
    // By id, and genesis.
    assert_eq!(json(&ex, &format!("/api/page/block/{}", chain.id(7)), "")["block"]["height"], 7);
    assert!(html(&ex, "/block/0", "").contains("No reward outputs"));
    assert!(html(&ex, "/block/3000", "").contains("Pending"));

    // Staking: the registry by denomination; no checkpoints on the dev.
    let s = json(&ex, "/api/page/staking", "");
    let d = s["bonds"]["by_denomination"].as_array().unwrap();
    assert_eq!(d.iter().map(|x| (x["denomination"].as_u64().unwrap() / Z0, x["count"].as_u64().unwrap(), x["active"].as_u64().unwrap(), x["pending"].as_u64().unwrap())).collect::<Vec<_>>(), [(1_000, 2, 2, 0), (10_000, 1, 0, 1)]);
    assert_eq!((s["weight"]["bonded"].as_u64(), s["weight"]["eligible"].as_u64(), s["epoch"]["number"].as_u64(), s["epoch"]["blocks"].as_u64()), (Some(12_000 * Z0), Some(2_000 * Z0), Some(2), Some(1440)));
    assert_eq!(s["tallies"][0]["participation_percent"].as_f64(), Some(50.0), "the open window's tally over the eligible weight");
    assert!(s["tallies"][1]["participation_percent"].is_null(), "past epochs: eligible weight unknown, no percentage");
    let page = html(&ex, "/staking", "");
    assert!(page.contains("Bonds by denomination") && !page.contains("Who owns a bond") && !page.contains("APR estimate") && !page.contains("Reserved for open epochs"));

    // Treasury without a registry; supply without premine or founders.
    let page = html(&ex, "/treasury", "");
    assert!(page.contains("no anchoring registry") && page.contains("76a914") && !page.contains("Balance</th>") && page.contains("Burned supply by block height") && !page.contains("Registration burns"));
    let sup = json(&ex, "/api/page/supply", "");
    assert_eq!((sup["roles"][3]["role"].as_str(), sup["roles"][3]["amount"].as_u64(), sup["roles"].as_array().unwrap().len()), (Some("premine"), Some(0), 4));
    assert_eq!(sup["schedule"]["points"].as_array().unwrap().len(), 121);
    assert!(!html(&ex, "/supply", "").contains("issued by the genesis block"));
    let net = html(&ex, "/network", "");
    assert!(net.contains("z0-dev") && net.contains("dev network") && net.contains("not reported by this node version") && net.contains("Payment proof suites"));
    let mining = html(&ex, "/mining", "");
    assert!(mining.contains("class=\"split\"") && !mining.contains("Anchor chains"));
}

#[test]
fn mainnet_rules_profile_pages() {
    let chain = Arc::new(Chain::main(9000));
    let ex = synced(&chain);
    for path in PAGES {
        check_document(path, &html(&ex, path, ""), "");
    }

    let m = json(&ex, "/api/page/home", "");
    assert_eq!(m["block_time"]["target_seconds"].as_u64(), Some(30));
    // Three families at 90 s each: 960 blocks a day each.
    let algos = m["algorithms"].as_array().unwrap();
    assert_eq!(algos.iter().map(|a| (a["family"].as_str().unwrap(), a["blocks_24h"].as_u64().unwrap(), a["target_spacing_seconds"].as_u64().unwrap(), a["average_spacing_seconds"].as_f64().unwrap())).collect::<Vec<_>>(), [("sha256d", 960, 90, 90.0), ("scrypt", 960, 90, 90.0), ("qpow", 960, 90, 90.0)]);
    // Emission v2: the next change is the reset at 72,000.
    let r = &m["reduction"];
    assert_eq!((r["interval_blocks"].as_u64(), r["next_height"].as_u64(), r["blocks_left"].as_u64(), r["seconds_left"].as_u64()), (Some(87_600), Some(72_000), Some(63_000), Some(63_000 * 30)));
    assert_eq!((r["current_subsidy"].as_u64(), r["next_subsidy"].as_u64()), (Some(1_337_671_661), Some(892_000_000)));
    // APR: 4.01301498 Z0 per block * 1,051,200 blocks a year over 113,000 Z0 eligible.
    let apr = m["staking"]["apr"]["percent"].as_f64().unwrap();
    assert!((apr - 401_301_498.0 * 1_051_200.0 / (113_000.0 * Z0 as f64) * 100.0).abs() < 1e-9, "{apr}");
    assert_eq!((m["finality"]["mode"].as_str(), m["finality"]["finalized_height"].as_u64(), m["finality"]["blocks_behind_tip"].as_u64(), m["finality"]["justified_height"].as_u64()), (Some("checkpoint"), Some(8930), Some(70), Some(8940)));
    let home = html(&ex, "/", "");
    assert!(!home.contains("70 blocks behind the tip") && !home.contains("target 30 s"));
    for text in ["63,000 blocks"] {
        assert!(home.contains(text), "home: {text}");
    }

    // Blocks: final, justified, settled, pending; founders' outputs.
    for (h, state) in [(8900, "final"), (8935, "justified"), (9000, "pending")] {
        assert_eq!(json(&ex, &format!("/api/page/block/{h}"), "")["finality_state"], state, "block {h}");
    }
    let page = html(&ex, "/block/8935", "");
    assert!(page.contains("Justified") && page.contains(">Core 1<") && page.contains(">Core 2<") && !page.contains(">Founder<") && page.contains("0.39954338"));
    assert!(!page.contains("proof suites accepted"), "the block page lists no suites");
    let list = html(&ex, "/blocks", "from=8950&count=30");
    assert!(list.contains(">justified<") && list.contains(">final<") && list.contains(">settled<") && list.contains("/blocks?from=8920") && list.contains("/blocks?from=8980"));
    assert_eq!(json(&ex, "/api/page/blocks", "from=8950&count=30")["blocks"].as_array().unwrap().len(), 30);

    // Mining: anchor chains and their health.
    let mining = json(&ex, "/api/page/mining", "");
    let health: Vec<(&str, &str)> = mining["anchoring"]["chains"].as_array().unwrap().iter().map(|c| (c["name"].as_str().unwrap(), c["health"].as_str().unwrap())).collect();
    assert_eq!(health, [("DigiByte", "fresh"), ("Dogecoin", "stale"), ("Quantus", "no relayed tip")]);
    assert_eq!(mining["charts"]["block_intervals"].as_array().unwrap().len(), 120);
    assert_eq!(mining["miner_share_per_block"].as_u64(), Some(802_602_997));
    let page = html(&ex, "/mining", "");
    assert!(page.contains("Not reported by this node") && !page.contains("Anchor chains"));

    // Staking: checkpoints, registrations, epoch by the profile (2,880 blocks), not the node's dev constant.
    let s = json(&ex, "/api/page/staking", "");
    assert_eq!((s["epoch"]["blocks"].as_u64(), s["epoch"]["number"].as_u64(), s["epoch"]["node_epoch_blocks"].as_u64()), (Some(2880), Some(3), Some(1440)));
    assert_eq!(s["finality"]["checkpoints"].as_array().unwrap().len(), 8);
    assert_eq!((s["finality"]["checkpoints"][0]["slot"].as_u64(), s["finality"]["checkpoints"][0]["final"].as_bool(), s["finality"]["checkpoints"][1]["final"].as_bool()), (Some(298), Some(false), Some(true)));
    assert_eq!(s["weight"]["bonded"].as_u64(), Some(223_000 * Z0));
    let page = html(&ex, "/staking", "");
    for text in ["Checkpoints", "quorum", "(75.0%)", "Voting-key registrations", "Registered voting keys this period", "100,000.00", "Exitable"] {
        assert!(page.contains(text), "staking: {text}");
    }

    // Supply: premine and founders, the schedule and the cap.
    let sup = json(&ex, "/api/page/supply", "");
    // Founders' rewards are block rewards (shown on the block pages), not a row here.
    assert_eq!(sup["roles"].as_array().unwrap().iter().map(|r| r["role"].as_str().unwrap()).collect::<Vec<_>>(), ["miners", "stakers", "development", "premine"]);
    assert_eq!((sup["roles"][3]["amount"].as_u64(), sup["cap"].as_u64()), (Some(1_890_000 * Z0), Some(63_000_000 * Z0)));
    assert_eq!(sup["roles"].as_array().unwrap().iter().map(|r| r["amount"].as_u64().unwrap()).sum::<u64>() + 2 * 9000 * 39_954_338, sup["issued"].as_u64().unwrap());
    // docs/issuance.md: 11,857,780.59707706 Z0 scheduled after one year (the fourth quarter-year point).
    assert_eq!(sup["schedule"]["points"][4]["total"].as_u64(), Some(1_185_778_059_707_706));
    assert_eq!(sup["schedule"]["emission_end_height"].as_u64(), Some(26_787_033));
    let page = html(&ex, "/supply", "");
    for text in ["1,890,000.00", "63,000,000.00", "Premine (launch reserve)", "Emission schedule", "8.80106666", "159,600"] {
        assert!(page.contains(text), "supply: {text}");
    }
    assert!(!page.contains(">Founders<") && !page.contains("Share of issued") && !page.contains("issued minus burned"));

    // Treasury: the registry's scripts as the published addresses.
    let t = json(&ex, "/api/page/treasury", "");
    assert_eq!((t["chains"][0]["address"].as_str(), t["chains"][0]["script_kind"].as_str()), (Some(fake::DGB_ADDRESS), Some("P2WPKH")));
    assert_eq!((t["chains"][1]["address"].as_str(), t["chains"][1]["script_kind"].as_str()), (Some(fake::DOGE_ADDRESS), Some("P2PKH")));
    assert_eq!((t["chains"][2]["address"].as_str(), t["chains"][2]["script_kind"].as_str()), (Some(fake::QTC_ADDRESS), Some("account")));
    assert!(t["balances"].is_null(), "no balances file configured");
    let page = html(&ex, "/treasury", "");
    assert!(page.contains(fake::DGB_ADDRESS) && page.contains(fake::DOGE_ADDRESS) && page.contains(fake::QTC_ADDRESS) && page.contains(fake::QTC_ACCOUNT) && !page.contains("see script"));
    assert!(!page.contains("Treasury share") && !page.contains("Fees burned") && !page.contains("fees now go to"));

    // Treasury balances from the feed file: shown while fresh, a dash for a chain it lacks.
    let file = std::env::temp_dir().join(format!("z0-explorer-balances-{}.json", std::process::id()));
    let now = chain.now();
    std::fs::write(&file, serde_json::json!({"updated": now - 600, "chains": {"DGB": {"balance": 490.32672856}, "DOGE": {"balance": 0.0}}}).to_string()).unwrap();
    let (ex2, _) = explorer(&chain, History::memory());
    let ex2 = ex2.with_treasury_balances(file.clone());
    let t = json(&ex2, "/api/page/treasury", "");
    assert_eq!((t["balances"]["age_seconds"].as_u64(), t["balances"]["chains"]["DGB"]["balance"].as_f64()), (Some(600), Some(490.32672856)));
    let page = html(&ex2, "/treasury", "");
    assert!(page.contains("Balance</th>") && page.contains("490.32672856 DGB") && page.contains("0.00 DOGE") && page.contains("updated 10 min ago"), "{page}");
    std::fs::write(&file, serde_json::json!({"updated": now - 3 * 3600, "chains": {"DGB": {"balance": 1.0}}}).to_string()).unwrap();
    assert!(json(&ex2, "/api/page/treasury", "")["balances"].is_null(), "older than two hours");
    std::fs::remove_file(&file).unwrap();

    // Network: suites and their activation heights.
    let page = html(&ex, "/network", "");
    assert!(!page.contains("coins have no value"), "main: no test-coin note");
    for text in ["z0-main", "PA2-V1", "SA2-V1", "Activation height", "Block time target", "30 s", "90 s with all 3 mining", "2,880 blocks", "20,160 blocks", "DigiByte, Dogecoin, Quantus"] {
        assert!(page.contains(text), "network: {text}");
    }
}

#[test]
fn main_and_test_badges() {
    for (name, emission, badge) in [("z0-main", z0_core::EmissionParams::main(), ""), ("z0-test", z0_core::EmissionParams::test(), "TESTNET")] {
        let mut c = Chain::main(500);
        c.network = name;
        c.emission = emission;
        let ex = synced(&Arc::new(c));
        check_document("/", &html(&ex, "/", ""), badge);
    }
    let mut c = Chain::dev(50);
    c.network = "my-devnet";
    check_document("/network", &html(&synced(&Arc::new(c)), "/network", ""), "DEV");
}

#[test]
fn history_follows_the_chain() {
    let path = std::env::temp_dir().join(format!("z0explorer-pages-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let chain = Arc::new(Chain::main(400));
    {
        let (ex, _) = explorer(&chain, History::open(&path).unwrap());
        assert_eq!(ex.sync().unwrap(), 401, "genesis and 400 blocks");
        assert_eq!(ex.sync().unwrap(), 0);
        // The window starts at the chain start, so a young chain's day is fully known.
        let m = json(&ex, "/api/page/home", "");
        assert_eq!(m["history"]["covers_24h"], true);
        assert_eq!(m["algorithms"].as_array().unwrap().iter().map(|a| a["blocks_24h"].as_u64().unwrap()).sum::<u64>(), 400);
        // New blocks.
        chain.height.store(410, Ordering::SeqCst);
        assert_eq!(ex.sync().unwrap(), 10);
        // A reorg of the last 4 blocks, two blocks longer.
        chain.fork_from.store(407, Ordering::SeqCst);
        chain.fork.store(1, Ordering::SeqCst);
        chain.height.store(412, Ordering::SeqCst);
        assert_eq!(ex.sync().unwrap(), 6);
        let h = json(&ex, "/api/history", "blocks=8");
        let ids: Vec<&str> = h["blocks"].as_array().unwrap().iter().map(|b| b["id"].as_str().unwrap()).collect();
        assert_eq!(ids, (405..=412).map(|x| chain.id(x)).collect::<Vec<_>>());
        assert_eq!(h["kept_blocks"].as_u64(), Some(413));
        assert_eq!(h["snapshots"].as_array().unwrap().len(), 2, "one snapshot per five minutes: at the start and 10 blocks (300 s) later");
    }
    // A restart replays the file: nothing to fetch but the tip check.
    let (ex, calls) = explorer(&chain, History::open(&path).unwrap());
    assert_eq!(ex.sync().unwrap(), 0);
    assert!(calls.load(Ordering::SeqCst) <= 3, "getinfo and one tip check");
    assert_eq!(json(&ex, "/api/history", "blocks=1")["blocks"][0]["h"].as_u64(), Some(412));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn search_and_transactions() {
    let chain = Arc::new(Chain::dev(300));
    let ex = synced(&chain);
    let redirect = |q: &str| match ex.get("/search", &format!("q={q}")) {
        Reply::Redirect(to) => to,
        _ => panic!("{q}: no redirect"),
    };
    assert_eq!(redirect("42"), "/block/42");
    assert_eq!(redirect(&format!("+{}+", chain.id(42).to_uppercase())), format!("/block/{}", chain.id(42)));
    // A payment id is found through the history store.
    let pid = chain.payment_id(294, 1);
    assert_eq!(redirect(&pid), format!("/tx/{pid}"));
    let m = json(&ex, &format!("/api/page/tx/{pid}"), "");
    assert_eq!((m["type"].as_str(), m["block"]["height"].as_u64(), m["payment"]["fee"].as_u64()), (Some("payment"), Some(294), Some(1000)));
    assert_eq!(json(&ex, "/api/search", &format!("q={pid}"))["type"], "payment");
    let page = html(&ex, &format!("/tx/{pid}"), "");
    check_document("/tx", &page, "DEV");
    for text in ["Private payment", "Fee (public)", "0.00001", "Amount, sender, recipient", ">private<", "Nullifiers", "Output commitments", "z0pay1"] {
        assert!(page.contains(text), "tx: {text}");
    }
    // A pending payment, a reward commitment, and something unknown.
    let pending = format!("{:0128x}", 0xee_0000u64 + 1);
    assert!(html(&ex, &format!("/tx/{pending}"), "").contains("in the mempool"));
    let reward = format!("{:0128x}", 0xc0_0000_0000u64 + 5 * 4);
    assert!(html(&ex, &format!("/tx/{reward}"), "").contains("block reward output"));
    assert!(html(&ex, &format!("/tx/{}", "9".repeat(128)), "").contains("Not found"));
    // What cannot be searched says why.
    for q in ["z0dev1someaddress", "", "hello%20world"] {
        match ex.get("/search", &format!("q={q}")) {
            Reply::Html(404, body) => assert!(body.contains("payments are private"), "{q}"),
            _ => panic!("{q}"),
        }
    }
    for path in ["/block/301", "/block/zz", "/tx/abc", "/nope", "/block/1/2"] {
        assert!(matches!(ex.get(path, ""), Reply::Html(404, _)), "{path}");
    }
    // Markup in a query never reaches the page unescaped.
    match ex.get("/tx/%3Cscript%3E", "") {
        Reply::Html(404, body) => assert!(!body.contains("<script")),
        _ => panic!(),
    }
}

/// Every key path of a JSON value, with arrays collapsed to their first element: its shape.
fn shape(v: &Value, at: &str, out: &mut std::collections::BTreeSet<String>) {
    match v {
        Value::Object(o) => o.iter().for_each(|(k, x)| shape(x, &format!("{at}.{k}"), out)),
        Value::Array(a) => {
            out.insert(format!("{at}[]"));
            if let Some(x) = a.first() {
                shape(x, &format!("{at}[]"), out);
            }
        }
        _ => {
            out.insert(at.to_string());
        }
    }
}

/// The API page documents every endpoint the router serves, and each documented example is the
/// real handler's answer: same request, same shape.
#[test]
fn api_documentation_matches_the_handlers() {
    for chain in [Chain::dev(3000), Chain::main(700)] {
        let dev_net = chain.network == "z0-dev";
        let chain = Arc::new(chain);
        let ex = synced(&chain);
        let docs = json(&ex, "/api/docs", "");
        let endpoints = docs["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), API_DOCS.len());
        let mut with_example = 0;
        for e in endpoints {
            let path = e["path"].as_str().unwrap();
            let Some(request) = e["example_request"].as_str() else {
                assert!(["/api/docs", "/api/tx/<commitment|nullifier>", "/api/page/pool/<address>"].contains(&path) || (dev_net && path == "/api/checkpoint"), "{path}: no example request");
                continue;
            };
            let (p, q) = request.split_once('?').unwrap_or((request, ""));
            // The example request is an instance of the documented path and uses only documented parameters.
            assert!(p.starts_with(path.split('<').next().unwrap()), "{request} is not {path}");
            let params: Vec<&str> = e["params"].as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap()).collect();
            for kv in q.split('&').filter(|x| !x.is_empty()) {
                assert!(params.contains(&kv.split('=').next().unwrap()), "{request}: undocumented parameter");
            }
            let (status, actual) = ex.api(p, q);
            if e["example_response"].is_null() {
                // Only where the node really has no answer: the fake has no getdevfund and, as an
                // older z0d, no getburns or getregistry; the dev network has no checkpoints.
                assert!(["/api/devfund", "/api/burns", "/api/registry"].contains(&path), "{path}: example missing");
                assert_ne!(status, 200);
                continue;
            }
            assert_eq!(status, 200, "{request}");
            assert_eq!(e["example_response"], abridge(&actual), "{request}: the documented example is the handler's answer");
            let (mut documented, mut real) = (Default::default(), Default::default());
            shape(&e["example_response"], "", &mut documented);
            shape(&actual, "", &mut real);
            assert_eq!(documented, real, "{request}: shape");
            with_example += 1;
        }
        assert_eq!(with_example, API_DOCS.len() - if dev_net { 7 } else { 6 });
        // Paging as documented: the cursor of one answer is the next request.
        let first = json(&ex, "/api/page/blocks", "count=2");
        let next = json(&ex, "/api/page/blocks", &format!("from={}&count=2", first["older_from"]));
        assert_eq!(next["blocks"][0]["height"].as_u64().unwrap() + 1, first["blocks"][1]["height"].as_u64().unwrap());
        assert_eq!(json(&ex, "/api/page/blocks", "count=5000")["blocks"].as_array().unwrap().len(), 100, "count is capped at 100");
        // The page: every endpoint, its parameters, a curl line and the example.
        let page = html(&ex, "/api", "");
        for d in API_DOCS {
            assert!(page.contains(&z0_explorer::html::esc(d.path)), "{}", d.path);
            for (name, _) in d.params {
                assert!(page.contains(&format!("<td class=\"mono\">{name}</td>")), "{}: {name}", d.path);
            }
        }
        for text in ["curl -s \"$EXPLORER", "/api/page/blocks?count=2", "Example response", "&quot;older_from&quot;", "\u{2026} 1 more"] {
            assert!(page.contains(text), "api page: {text}");
        }
        // No endpoint's example carries a private field name.
        let text = docs["endpoints"].to_string();
        for private in ["\"sender\"", "\"recipient\"", "\"balance\""] {
            assert!(!text.contains(private), "{private}");
        }
    }
    // Every router path is documented: an undocumented path is an unknown path.
    let ex = synced(&Arc::new(Chain::dev(20)));
    assert_eq!(ex.api("/api/undocumented", "").0, 400);
}

#[test]
fn pages_are_rendered_from_their_api_models() {
    let chain = Arc::new(Chain::main(700));
    let ex = synced(&chain);
    assert!(html(&ex, "/classic", "").contains("z0 explorer"), "the earlier single-page explorer stays available");
    // The page is rendered from exactly the model the API serves.
    for (page, render) in [("supply", z0_explorer::html::render_supply as fn(&Value) -> String), ("treasury", z0_explorer::html::render_treasury), ("network", z0_explorer::html::render_network), ("staking", z0_explorer::html::render_staking), ("mining", z0_explorer::html::render_mining), ("home", z0_explorer::html::render_home)] {
        let model = json(&ex, &format!("/api/page/{page}"), "");
        assert_eq!(render(&model), html(&ex, if page == "home" { "/".into() } else { format!("/{page}") }.as_str(), ""), "{page}");
    }
}

#[test]
fn block_targets_give_hashrate_when_the_node_reports_them() {
    let mut c = Chain::main(9000);
    c.targets = true;
    let ex = synced(&Arc::new(c));
    let m = json(&ex, "/api/page/mining", "");
    for a in m["algorithms"].as_array().unwrap() {
        // 960 blocks of 2^32 expected hashes in 86,400 s.
        let want = 960.0 * 4_294_967_296.0 / 86_400.0;
        assert!((a["hashrate"].as_f64().unwrap() - want).abs() / want < 1e-9, "{a}");
        assert!((a["difficulty"].as_f64().unwrap() - 4_294_967_296.0).abs() < 1.0);
    }
    let page = html(&ex, "/mining", "");
    assert!(page.contains("MH/s") && page.contains("Estimated hashrate by algorithm") && !page.contains("Not reported by this node"));
    assert!(html(&ex, "/", "").contains("4.29 GH"));
}

#[test]
fn a_node_that_is_down_is_an_error_page_not_a_panic() {
    let factory: NodeFactory = Arc::new(|| {
        struct Down;
        impl NodeRpc for Down {
            fn call(&mut self, _: &str, _: Value) -> Result<Value, z0_wallet::WalletError> {
                Err(z0_wallet::WalletError::Node("connection refused".into()))
            }
        }
        Box::new(Down) as Box<dyn NodeRpc>
    });
    let ex = Explorer::new(factory);
    assert!(ex.sync().is_err());
    // The API documentation needs no node: it renders, with the one example that needs none
    // (the explorer's own history store).
    let api = html(&ex, "/api", "");
    assert!(api.contains("/api/page/home"));
    assert_eq!(api.matches("Example response").count(), 1);
    for path in PAGES.iter().filter(|p| **p != "/api") {
        match ex.get(path, "") {
            Reply::Html(502, body) => assert!(body.contains("The node is not answering") && body.contains("<nav class=\"pill\"")),
            _ => panic!("{path}"),
        }
    }
    assert_eq!(ex.api("/api/page/home", "").0, 502);
}

/// With Z0_EXPLORER_SHOTS set to a directory, write every page of both profiles there as sample HTML
/// (for review without a node).
#[test]
fn write_sample_pages() {
    let Ok(dir) = std::env::var("Z0_EXPLORER_SHOTS") else { return };
    for (name, mut chain) in [("dev", Chain::dev(3000)), ("main", Chain::main(9000)), ("main-with-targets", Chain::main(9000))] {
        chain.targets = name.ends_with("targets");
        let chain = Arc::new(chain);
        let ex = synced(&chain);
        let out = std::path::Path::new(&dir).join(name);
        std::fs::create_dir_all(&out).unwrap();
        let tip = chain.tip();
        let pid = chain.payment_id(tip - tip % 7, 0);
        for (file, path) in [("home", "/".to_string()), ("blocks", "/blocks".into()), ("block", format!("/block/{}", tip - tip % 7)), ("tx", format!("/tx/{pid}")), ("mining", "/mining".into()), ("staking", "/staking".into()), ("supply", "/supply".into()), ("treasury", "/treasury".into()), ("network", "/network".into()), ("api", "/api".into())] {
            std::fs::write(out.join(format!("{file}.html")), html(&ex, &path, "")).unwrap();
        }
        for page in ["home", "mining", "staking", "supply", "treasury", "network"] {
            std::fs::write(out.join(format!("{page}.json")), serde_json::to_string_pretty(&json(&ex, &format!("/api/page/{page}"), "")).unwrap()).unwrap();
        }
    }
}

/// Burns of a node that reports them: the list, both kinds as separate subtotals and the burn
/// address on Supply and Treasury, burned and circulating on Home, and `/api/burns`.
#[test]
fn burns_are_listed_with_subtotals_and_the_burn_address() {
    let mut c = Chain::main(900);
    c.fields = true;
    c.burns = vec![(120, "registration", 1_000_000), (340, "output", 250 * 100_000_000), (341, "output", 50 * 100_000_000)];
    let chain = Arc::new(c);
    let ex = synced(&chain);
    let burned = 300 * 100_000_000 + 1_000_000u64;

    let api = json(&ex, "/api/burns", "count=2");
    assert_eq!((api["burned"].as_u64(), api["outputs"].as_u64(), api["registrations"].as_u64(), api["count"].as_u64()), (Some(burned), Some(300 * 100_000_000), Some(1_000_000), Some(3)));
    assert_eq!(api["burns"].as_array().unwrap().len(), 2);
    assert_eq!((api["burns"][0]["height"].as_u64(), api["burns"][0]["kind"].as_str()), (Some(341), Some("output")));

    for path in ["supply", "treasury"] {
        let m = json(&ex, &format!("/api/page/{path}"), "");
        let b = &m["burns"];
        assert_eq!((b["burned"].as_u64(), b["outputs"].as_u64(), b["registrations"].as_u64()), (Some(burned), Some(300 * 100_000_000), Some(1_000_000)), "{path}");
        assert_eq!((b["burn_address"].as_str(), b["burn_list"].as_array().unwrap().len()), (Some(fake::BURN_ADDRESS), 3), "{path}");
        let page = html(&ex, &format!("/{path}"), "");
        check_document(&format!("/{path}"), &page, "");
        if path == "supply" {
            assert!(page.contains("href=\"/treasury\">treasury page</a>") && !page.contains("Burned supply by block height"));
            continue;
        }
        for text in ["Burn outputs", "Registration burns", "300.00", "0.01", fake::BURN_ADDRESS, "Burned supply by block height", "address registration", "burn output", "/block/341", &format!("/tx/{}", chain.payment_id(340, 1))] {
            assert!(page.contains(text), "{path}: {text}");
        }
    }
    // The burn chart climbs from the blocks and ends at the burned supply.
    let series = json(&ex, "/api/page/treasury", "")["burns"]["series"].clone();
    let series = series.as_array().unwrap();
    assert!(series.len() > 3, "{series:?}");
    assert_eq!(series.last().unwrap()[1].as_u64(), Some(burned));
    assert!(series.windows(2).all(|w| w[0][1].as_u64() <= w[1][1].as_u64()));
    assert!(html(&ex, "/treasury", "").contains("aria-label=\"Burned supply\""));
    let supply = json(&ex, "/api/page/supply", "");
    assert_eq!(supply["circulating"].as_u64(), Some(supply["issued"].as_u64().unwrap() - burned));
    let home = html(&ex, "/", "");
    assert!(home.contains("Circulating supply") && home.contains("Burned"));
}

#[test]
fn a_newer_node_fills_what_was_not_reported() {
    let mut c = Chain::main(9000);
    c.fields = true;
    c.targets = true;
    let chain = Arc::new(c);
    let ex = synced(&chain);
    // Network: the node's version, its profile badge and its peers.
    let net = html(&ex, "/network", "");
    check_document("/network", &net, "");
    assert!(net.contains("0.1.0 (v0.1.0-7-gabc1234)") && net.contains("3 (1 inbound, 2 outbound)"), "network page");
    assert!(!net.contains("not reported by this node version"));
    // Spacing rule: 30 s overall, each algorithm 30 s x the active families.
    assert!(net.contains("90 s, 3 of 3 active"), "per-algorithm spacing from getinfo");
    // Mining: blocks since genesis per named family.
    let m = json(&ex, "/api/page/mining", "");
    let algos = m["algorithms"].as_array().unwrap();
    let scrypt = algos.iter().find(|a| a["family"] == "scrypt").unwrap();
    assert_eq!(scrypt["blocks_total"].as_u64(), Some(9000 / 3), "family_names maps family_blocks");
    // Block page: anchors and proof suites.
    let b = html(&ex, "/block/7", "");
    assert!(b.contains("Dogecoin (co-child) &middot; block height 6,000,007") && b.contains(&"d0".repeat(32)), "anchors");
    assert!(!b.contains("not reported"), "block page");
    let staked = (0..=9000u64).find(|h| h % 11 == 0 && *h > 0).unwrap();
    assert!(html(&ex, &format!("/block/{staked}"), "").contains("<td>attestation</td><td>2</td>"));
    // Staking: participation of past epochs from their eligible weight; the profile's epoch.
    let s = json(&ex, "/api/page/staking", "");
    assert_eq!(s["tallies"][1]["participation_percent"].as_f64(), Some(50.0), "a past epoch's participation");
    assert_eq!(s["epoch"]["node_epoch_blocks"], s["epoch"]["blocks"]);
    // A payment beyond the history window is found by id through the node.
    let fresh = explorer(&chain, History::memory()).0;
    let pid = chain.payment_id(7, 1);
    let t = json(&fresh, &format!("/api/page/tx/{pid}"), "");
    assert_eq!((t["type"].as_str(), t["block"]["height"].as_u64()), (Some("payment"), Some(7)));
    // Treasury: burns say they are not supported yet.
    let tr = json(&ex, "/api/page/treasury", "");
    assert_eq!(tr["burns"]["burn_list"], serde_json::json!([]));
    // Registry updates: the scheduled change with its countdown, the key set on Network.
    assert_eq!(tr["registry"]["pending"][0]["eta_seconds"].as_u64().unwrap() % 99, 0, "blocks left times the block time");
    let page = html(&ex, "/treasury", "");
    assert!(page.contains("Scheduled changes") && page.contains("SHA256d treasury to") && page.contains(" hours"), "{page}");
    let page = html(&ex, "/network", "");
    assert!(page.contains("Registry keys") && page.contains("2 of 3") && page.contains("20,160 blocks"), "{page}");
}

fn with_pools(chain: &Arc<Chain>, config: &str) -> Explorer {
    let (ex, _) = explorer(chain, History::memory());
    let ex = ex.with_pool_share(z0_explorer::pools::Config::parse(config).unwrap());
    while ex.sync().unwrap() > 0 {}
    ex
}

/// The visible text of the page body: no layout, tags or entities.
fn main_text(page: &str) -> String {
    let body = page.split("<main>").nth(1).unwrap().split("</main>").next().unwrap();
    let mut text = String::new();
    let mut in_tag = false;
    for c in body.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => text.push(c),
            _ => {}
        }
    }
    ["&amp;", "&quot;", "&#39;", "&lt;", "&gt;"].iter().fold(text, |t, e| t.replace(e, ""))
}

const QTC_AMOUNT: u64 = 3_000_000_000_000;

/// The status file entry of a parent block as scripts/pool-share.sh writes it: by height,
/// matured, orphaned (a Quantus block matured without its amount) or still waiting.
fn parent_status(row: &serde_json::Value) -> Option<serde_json::Value> {
    use serde_json::json;
    let (h, coin) = (row["height"].as_u64().unwrap(), row["parent_chain"].as_str()?);
    let maturity = if coin == "DOGE" { 240 } else { 100 };
    match (coin, h % 4) {
        ("QTC", 0 | 2) => Some(json!({"chain": coin, "status": "matured", "finalized": true, "amount": QTC_AMOUNT})),
        ("QTC", 1) => Some(json!({"chain": coin, "status": "matured", "finalized": true, "amount": null})),
        (_, 0 | 2) => Some(json!({"chain": coin, "status": "matured", "confirmations": 300, "maturity": maturity, "amount": row["treasury_amount"]})),
        (_, 1) => Some(json!({"chain": coin, "status": "orphaned", "amount": row["treasury_amount"]})),
        ("DOGE", _) => Some(json!({"chain": coin, "status": "waiting", "confirmations": 12, "maturity": maturity, "amount": row["treasury_amount"]})),
        _ => None,
    }
}

fn write_status(chain: &Chain, path: &std::path::Path, entry: impl Fn(&serde_json::Value) -> Option<serde_json::Value>) {
    let mut parents = serde_json::Map::new();
    for h in 1..=chain.tip() {
        for r in chain.pool_rows(h) {
            if let Some(e) = entry(&r) {
                parents.insert(r["parent_hash"].as_str().unwrap().to_string(), e);
            }
        }
    }
    std::fs::write(path, serde_json::json!({"updated": chain.now() - 600, "share_bps": 500, "parents": parents}).to_string()).unwrap();
}

/// Expected sums of one pool's rows: matured treasury per coin, matured rows without an
/// amount per coin, rows waiting.
fn pool_sums(chain: &Chain, pool: &str, keep: impl Fn(u64) -> bool, entry: impl Fn(&serde_json::Value) -> Option<serde_json::Value>) -> (BTreeMap<String, u64>, BTreeMap<String, u64>, u64) {
    let (mut treasury, mut pending, mut waiting) = (BTreeMap::new(), BTreeMap::new(), 0);
    for h in (1..=chain.tip()).filter(|h| chain.pool_of(*h) == pool && keep(*h)) {
        for r in chain.pool_rows(h).iter().filter(|r| r["parent_chain"].is_string()) {
            let coin = r["parent_chain"].as_str().unwrap().to_string();
            let e = entry(r).unwrap_or_default();
            match (e["status"].as_str(), r["treasury_amount"].as_u64().or(e["amount"].as_u64())) {
                (Some("matured"), Some(a)) => *treasury.entry(coin).or_default() += a,
                (Some("matured"), None) => *pending.entry(coin).or_default() += 1,
                (Some("orphaned"), _) => {}
                _ => waiting += 1,
            }
        }
    }
    (treasury, pending, waiting)
}

#[test]
fn blocks_show_transactions_and_the_pool() {
    let chain = Arc::new(Chain::main(9000));
    let (ex, _) = explorer(&chain, History::memory());
    let names = z0_explorer::parse_pool_names(&format!(r#"{{"pools": [{{"name": "z0 pool", "address": "{}"}}, {{"name": "Second Pool", "address": "{}"}}]}}"#, fake::POOL_A_SHORT, fake::POOL_B)).unwrap();
    let ex = ex.with_pool_names(names);
    let page = json(&ex, "/api/page/blocks", "count=9");
    for b in page["blocks"].as_array().unwrap() {
        let h = b["height"].as_u64().unwrap();
        let want = match chain.pool_of(h) {
            a if a == fake::POOL_A => "z0 pool",
            a if a == fake::POOL_B => "Second Pool",
            _ => "Solo",
        };
        assert_eq!(b["pool"].as_str(), Some(want), "height {h}");
        assert_eq!(b["transactions"].as_u64(), Some(b["payments"].as_u64().unwrap() + b["stake"].as_u64().unwrap()));
    }
    let page = html(&ex, "/blocks", "");
    assert!(page.contains("<th>Pool</th>") && page.contains("z0 pool") && page.contains("Second Pool") && page.contains(">Solo<"));
    assert!(page.contains("<th class=\"n\">Transactions</th>") && !page.contains("Stake txs") && page.contains(" staking\""));
    let home = html(&ex, "/", "");
    assert!(home.contains("<th>Pool</th>"));
    assert!(z0_explorer::parse_pool_names(r#"{"pools": [{"name": "x"}]}"#).is_err());

    // Without pool names the column stays, named from coinbase tags, never from the config.
    let (plain, _) = explorer(&chain, History::memory());
    let page = html(&plain, "/blocks", "");
    assert!(page.contains("<th>Pool</th>") && page.contains("Transactions") && !page.contains("Second Pool"));
}

#[test]
fn pool_share_pages() {
    use z0_explorer::pools::{week_label, Config};
    let chain = Arc::new(Chain::main(9000));
    let tip = chain.tip();
    let week = week_label(chain.now());
    let dir = std::env::temp_dir().join(format!("z0explorer-pools-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let status_file = dir.join("pool-status.json");
    let _ = std::fs::remove_file(&status_file);
    let config = format!(
        r#"{{"share_bps": 500, "weeks": 4, "status_file": "{}", "pools": [
            {{"name": "Alpha Pool", "address": "{POOL_A_SHORT}", "paid": [{{"week": "{week}", "coin": "DGB", "amount": 150000000, "txid": "{}"}}]}},
            {{"address": "{POOL_B}", "paid": [{{"week": "{week}", "coin": "LTC", "amount": 125000000, "txid": "abcd"}}]}}
        ]}}"#,
        status_file.display(),
        "ab".repeat(32)
    );

    // No status file yet: every parent block waits and nothing is due.
    let ex = with_pools(&chain, &config);
    let m = json(&ex, "/api/page/pools", "");
    assert!(m["checked"].is_null());
    let a = &m["pools"][0];
    assert_eq!((a["treasury"]["DGB"].as_u64(), a["due"]["DGB"].as_u64(), a["waiting"].as_u64()), (Some(0), Some(0), a["blocks"].as_u64()));
    let p = json(&ex, &format!("/api/page/pool/{POOL_A}"), "");
    assert!(p["blocks"].as_array().unwrap().iter().all(|b| b["status"] == "waiting" && b["share"].is_null()));

    // The status file is read on the next request.
    write_status(&chain, &status_file, parent_status);
    let this_week = |h: u64| week_label(chain.time(h)) == week;
    let (treasury, pending, waiting) = pool_sums(&chain, POOL_A, this_week, parent_status);

    // The list: the configured pools only, this week's blocks and matured revenue per coin.
    let m = json(&ex, "/api/page/pools", "");
    assert_eq!((m["configured"].as_bool(), m["week"].as_str(), m["share_bps"].as_u64()), (Some(true), Some(week.as_str()), Some(500)));
    assert_eq!(m["checked"].as_u64(), Some(chain.now() - 600));
    let pools = m["pools"].as_array().unwrap();
    assert_eq!(pools.len(), 2, "a pool nobody lists is not shown");
    let mine = |pool: &str, fam: &str| (1..=tip).filter(|h| chain.pool_of(*h) == pool && chain.family(*h) == fam && this_week(*h)).count() as u64;
    let ltc = pool_sums(&chain, POOL_B, this_week, parent_status).0["LTC"];
    assert!(ltc > 0);
    assert_eq!(pools[1]["treasury"]["LTC"].as_u64(), Some(ltc));
    assert_eq!(pools[1]["due"]["LTC"].as_u64(), Some(ltc / 20));
    assert_eq!(pools[1]["paid"]["LTC"].as_u64(), Some(125_000_000));
    let b = json(&ex, &format!("/api/page/pool/{POOL_B}"), "");
    assert_eq!(b["weeks"][0]["treasury"]["LTC"].as_u64(), Some(ltc));
    assert_eq!(b["weeks"][0]["paid"][0]["decimals"].as_u64(), Some(8));
    assert!(html(&ex, "/pools", "").contains("1.25 LTC"));
    let a = &pools[0];
    assert_eq!(a["name"], "Alpha Pool");
    assert_eq!(a["blocks"].as_u64().unwrap(), mine(POOL_A, "sha256d") + mine(POOL_A, "scrypt") + mine(POOL_A, "qpow"));
    for c in ["DGB", "DOGE", "QTC"] {
        let t = treasury.get(c).copied().unwrap_or(0);
        assert_eq!((a["treasury"][c].as_u64(), a["due"][c].as_u64()), (Some(t), Some(t * 500 / 10_000)), "{c}");
        assert_eq!(a["pending"][c].as_u64(), Some(pending.get(c).copied().unwrap_or(0)), "{c}");
    }
    assert_eq!(a["waiting"].as_u64(), Some(waiting));
    assert!(treasury["DGB"] > 0 && treasury["DGB"] < DGB_REWARD * mine(POOL_A, "sha256d"), "orphaned and waiting rows are left out");
    assert!(treasury["QTC"] > 0 && waiting > 0);
    assert_eq!((a["paid"]["DGB"].as_u64(), a["paid"]["DOGE"].as_u64()), (Some(150_000_000), Some(0)));
    let page = html(&ex, "/pools", "");
    check_document("/pools", &page, "");
    assert!(page.contains(&format!("href=\"/pool/{POOL_A_SHORT}\">Alpha Pool</a>")) && page.contains(&format!("href=\"/pool/{POOL_B}\">")));
    assert_eq!(page, z0_explorer::html::render_pools(&m));

    // One pool by either form of its address: weeks first, then every block.
    let all_a = |tip: u64| (1..=tip).filter(|h| chain.pool_of(*h) == POOL_A).count() as u64;
    for key in [POOL_A_SHORT, POOL_A] {
        let p = json(&ex, &format!("/api/page/pool/{key}"), "");
        assert_eq!((p["address"].as_str(), p["long_address"].as_str()), (Some(POOL_A_SHORT), Some(POOL_A)));
        let weeks = p["weeks"].as_array().unwrap();
        assert_eq!(weeks[0]["week"], week.as_str());
        assert_eq!(weeks[0]["paid"][0]["url"], format!("https://digiexplorer.info/tx/{}", "ab".repeat(32)));
        assert_eq!(weeks.iter().map(|w| w["blocks"].as_u64().unwrap()).sum::<u64>(), all_a(tip));
        assert_eq!(weeks[0]["waiting"].as_u64(), Some(waiting));
        assert_eq!(weeks[0]["due"]["DGB"].as_u64(), Some(treasury["DGB"] / 20));
        let (all_t, _, all_w) = pool_sums(&chain, POOL_A, |_| true, parent_status);
        assert_eq!(weeks.iter().map(|w| w["waiting"].as_u64().unwrap()).sum::<u64>(), all_w);
        assert_eq!(weeks.iter().map(|w| w["treasury"]["DOGE"].as_u64().unwrap()).sum::<u64>(), all_t["DOGE"]);
        let blocks = p["blocks"].as_array().unwrap();
        assert_eq!(blocks.len() as u64, all_a(tip), "one row per block: the unregistered Scrypt parent is left out");
        assert!(blocks.iter().all(|b| b["coin"].is_string()));
        assert!(blocks.windows(2).all(|w| w[0]["height"].as_u64() > w[1]["height"].as_u64()), "newest first");
        let find = |coin: &str, status: &str| blocks.iter().find(|b| b["coin"] == coin && b["status"] == status).unwrap();
        let dgb = find("DGB", "matured");
        assert_eq!((dgb["treasury"].as_u64(), dgb["share"].as_u64()), (Some(DGB_REWARD), Some(DGB_REWARD / 20)));
        assert!(find("DGB", "orphaned")["share"].is_null());
        assert!(find("QTC", "waiting")["treasury"].is_null());
        let qtc = blocks.iter().find(|b| b["coin"] == "QTC" && b["treasury"].as_u64().is_some()).unwrap();
        assert_eq!((qtc["status"].as_str(), qtc["share"].as_u64()), (Some("matured"), Some(QTC_AMOUNT / 20)));
        let doge = find("DOGE", "waiting");
        assert_eq!((doge["confirmations"].as_u64(), doge["maturity"].as_u64(), doge["share"].as_u64()), (Some(12), Some(240), None));
        let page = html(&ex, &format!("/pool/{key}"), "");
        check_document_linking("/pool", &page, "", &["digiexplorer.info"]);
        assert_eq!(page, z0_explorer::html::render_pool(&p));
        for text in [
            "<h1>Alpha Pool</h1>",
            "<h2>Weeks</h2>",
            "<h2>Blocks</h2>",
            "<th class=\"n\">Waiting</th>",
            "waiting <span class=\"mute\">12/240</span>",
            "<td>matured</td>",
            "<span class=\"mute\">orphaned</span>",
            "from node",
            "1.5 DGB",
            "<td class=\"n\">13.85</td>",
            "<td class=\"n\">500</td>",
            "parent chains checked",
            &format!("href=\"/api/page/pool/{POOL_A_SHORT}\">JSON</a>"),
        ] {
            assert!(page.contains(text), "pool page: {text}");
        }
    }
    for path in ["/pools".to_string(), format!("/pool/{POOL_A}"), format!("/pool/{POOL_B}")] {
        let text = main_text(&html(&ex, &path, ""));
        for bad in [";", "&middot", "\u{b7}", "\u{2192}", "\u{2014}", "\u{2013}", " - "] {
            assert!(!text.contains(bad), "{path}: `{bad}`");
        }
    }
    assert!(matches!(ex.get(&format!("/pool/{}", fake::POOL_C), ""), Reply::Html(404, _)), "only listed pools have a page");

    // New blocks are picked up, and a reorganization replaces the rows it changed.
    chain.fork_from.store(tip - 5, Ordering::SeqCst);
    chain.fork.store(1, Ordering::SeqCst);
    chain.height.store(tip + 3, Ordering::SeqCst);
    let p = json(&ex, &format!("/api/page/pool/{POOL_A}"), "");
    assert_eq!(p["blocks"][0]["height"].as_u64(), (1..=tip + 3).rev().find(|h| chain.pool_of(*h) == POOL_A));
    assert_eq!(p["blocks"].as_array().unwrap().len() as u64, all_a(tip + 3));
    for b in p["blocks"].as_array().unwrap() {
        assert_eq!(b["z0_hash"].as_str().unwrap(), chain.id(b["height"].as_u64().unwrap()), "rows of the replaced blocks are read again");
    }

    // Without a config the section is an empty list.
    let plain = synced(&chain);
    assert!(html(&plain, "/pools", "").contains("No pools listed."));
    assert_eq!(json(&plain, "/api/page/pools", "")["configured"], false);
    assert!(matches!(plain.get(&format!("/pool/{POOL_A}"), ""), Reply::Html(404, _)));

    // Bad configs are refused with the reason.
    for (bad, why) in [
        ("{}", "pools"),
        (r#"{"pools": [{"address": "x", "paid": [{"week": "2026-12-08", "coin": "DGB", "amount": 1, "txid": "ab"}]}]}"#, "Monday"),
        (r#"{"pools": [{"address": "x", "paid": [{"week": "2026-12-07", "coin": "DGB", "amount": 1, "txid": "<a>"}]}]}"#, "txid"),
        (r#"{"explorers": {"QTC": "http://x/{txid}"}, "pools": []}"#, "https"),
    ] {
        let e = Config::parse(bad).err().unwrap();
        assert!(e.contains(why), "{bad}: {e}");
    }

    if let Ok(dir) = std::env::var("Z0_EXPLORER_SHOTS") {
        let out = std::path::Path::new(&dir).join("pools");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("pools.html"), html(&ex, "/pools", "")).unwrap();
        std::fs::write(out.join("pool.html"), html(&ex, &format!("/pool/{POOL_A_SHORT}"), "")).unwrap();
    }

    // A rewritten status file replaces the old one.
    let all_matured = |r: &Value| r["parent_chain"].as_str().map(|c| serde_json::json!({"chain": c, "status": "matured", "amount": r["treasury_amount"]}));
    write_status(&chain, &status_file, all_matured);
    let m = json(&ex, "/api/page/pools", "");
    assert_eq!(m["pools"][0]["waiting"], 0);
    assert_eq!(m["pools"][0]["treasury"]["DGB"].as_u64(), Some(pool_sums(&chain, POOL_A, this_week, all_matured).0["DGB"]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn aggregated_blocks_show_their_section_and_suites() {
    let fresh = || {
        let mut c = Chain::main(9000);
        c.fields = true;
        Arc::new(c)
    };
    let plain = synced(&fresh());
    let mut c = Chain::main(9000);
    c.fields = true;
    c.aggregated = true;
    let chain = Arc::new(c);
    let ex = synced(&chain);

    let page = html(&ex, "/block/14", "");
    check_document("/block/14", &page, "");
    for text in ["Aggregate section", "Aggregated payments", "ROOT-V1 (9)", "120,000 bytes", "PA2-V1 (2) <span class=\"badge\">aggregated</span>", "in the root"] {
        assert!(page.contains(text), "aggregated block: {text}");
    }
    assert!(!page.contains("32770"), "the leaf suite, not the flagged id");
    let b = json(&ex, "/api/page/block/14", "");
    assert_eq!(b["block"]["aggregate"]["count"].as_u64(), Some(2));

    // Blocks without a section render exactly as before, names reported or not.
    for h in [7, 21, 22] {
        assert_eq!(html(&ex, &format!("/block/{h}"), ""), html(&plain, &format!("/block/{h}"), ""), "block {h}");
    }
    let mut model = json(&ex, "/api/page/block/7", "");
    let named = z0_explorer::html::render_block(&model);
    for p in model["block"]["payments"].as_array_mut().unwrap() {
        p.as_object_mut().unwrap().remove("suite_name");
    }
    assert_eq!(named, z0_explorer::html::render_block(&model));

    // An aggregated payment's own page.
    let pid = chain.payment_id(14, 0);
    let tx = html(&ex, &format!("/tx/{pid}"), "");
    assert!(tx.contains("covered by the block&#39;s root proof") || tx.contains("covered by the block's root proof"), "{tx}");
    assert!(tx.contains("PA2-V1 (2) <span class=\"badge\">aggregated</span>"));
    let plain_tx = format!("/tx/{}", chain.payment_id(7, 0));
    assert_eq!(html(&ex, &plain_tx, ""), html(&plain, &plain_tx, ""));
}
