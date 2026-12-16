//! z0 block explorer.
//!
//! A small web server that renders pages and serves a JSON API from a fixed list of read-only
//! public z0d methods. The node's RPC token stays in this process; bind to localhost (the
//! default) or put it behind a reverse proxy.
//!
//! Only public chain data is shown: blocks and their coinbase notes, supply, development fund
//! receipts, staking totals, and for a payment only its block, fee, sizes, nullifiers and output
//! commitments. Amounts and parties are encrypted to the recipient.
//!
//! Search takes a height, a block id, a note commitment or nullifier, or a `z0pay1...` payment
//! proof. Every page is rendered from the JSON model that `/api/page/<name>` serves
//! (docs/explorer.md), with charts from the local history store. The API is listed in
//! [`API_DOCS`]; the old single-page explorer is at `/classic`.

pub mod addr;
pub mod config;
pub mod history;
pub mod html;
pub mod model;
pub mod pools;

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use z0_wallet::{NodeRpc, WalletError};

use history::History;

/// The earlier single-page explorer, served at `/classic`.
pub const INDEX_HTML: &str = include_str!("../web/index.html");

/// Makes a node client per request.
pub type NodeFactory = Arc<dyn Fn() -> Box<dyn NodeRpc> + Send + Sync>;

/// Seconds since the epoch (replaceable in tests).
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub struct Explorer {
    node: NodeFactory,
    pub(crate) history: Mutex<History>,
    clock: Clock,
    pub(crate) pool_share: Option<pools::Config>,
    pub(crate) pool_cache: Mutex<pools::Cache>,
    pub(crate) treasury_balances: Option<std::path::PathBuf>,
    /// (name, payout address as configured) and the long form of short ones once resolved.
    pub(crate) pool_names: Vec<(String, String)>,
    pub(crate) pool_long: Mutex<std::collections::HashMap<String, String>>,
}

/// The `--pool-names` file: {"pools": [{"name": "...", "address": "z01..."}]}.
pub fn parse_pool_names(text: &str) -> Result<Vec<(String, String)>, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for p in v["pools"].as_array().ok_or("`pools` must be a list")? {
        let name = p["name"].as_str().filter(|s| !s.is_empty()).ok_or("every pool needs a `name`")?;
        let address = p["address"].as_str().filter(|s| s.starts_with("z0")).ok_or("every pool needs a z0 `address`")?;
        out.push((name.to_string(), address.to_string()));
    }
    Ok(out)
}

/// One documented API endpoint (the API page and `/api/docs` are generated from this list).
pub struct ApiDoc {
    pub group: &'static str,
    /// Path with `<placeholders>`; no query string.
    pub path: &'static str,
    pub summary: &'static str,
    /// Query parameters: (name, meaning, default and limits).
    pub params: &'static [(&'static str, &'static str)],
    /// How the example request is built.
    pub example: Example,
}

pub enum Example {
    /// A fixed path and query.
    Fixed(&'static str),
    /// The path with `<...>` replaced by the tip height.
    TipHeight,
    /// The path with `<...>` replaced by the newest payment id in the history window.
    LatestPayment,
    /// `?q=<tip height>`.
    SearchTip,
    /// `?slot=<latest final slot>` (needs staking checkpoints).
    FinalSlot,
    /// No example (the endpoint describes the API itself).
    None,
}

const PAGING_BLOCKS: &[(&str, &str)] = &[("from", "height of the newest block wanted; default: the tip"), ("count", "blocks to return, newest first; default 50 (20 on /api/blocks), at most 100")];

/// Every API endpoint.
pub const API_DOCS: &[ApiDoc] = &[
    ApiDoc { group: "Network pulse", path: "/api/page/home", summary: "Heights, finality, block time, per-algorithm mining, staking weight and APR estimate, supply, next reward reduction, mempool, latest blocks and payments, chart series.", params: &[], example: Example::Fixed("/api/page/home") },
    ApiDoc { group: "Network pulse", path: "/api/summary", summary: "z0d getinfo, getsupply and staking totals in one answer (the earlier single-page explorer's summary).", params: &[], example: Example::Fixed("/api/summary") },
    ApiDoc { group: "Blocks", path: "/api/page/blocks", summary: "Block list, newest first, with finality markers and paging cursors (`newer_from`, `older_from`).", params: PAGING_BLOCKS, example: Example::Fixed("/api/page/blocks?count=2") },
    ApiDoc { group: "Blocks", path: "/api/page/block/<height|id>", summary: "One block: header fields, reward outputs with roles, public payment facts, stake transactions, finality state, scheduled reward split, suites accepted at that height.", params: &[], example: Example::TipHeight },
    ApiDoc { group: "Blocks", path: "/api/blocks", summary: "z0d getblocksummary: one line per block, newest first.", params: PAGING_BLOCKS, example: Example::Fixed("/api/blocks?count=2") },
    ApiDoc { group: "Blocks", path: "/api/block/<height|id>", summary: "z0d getblockinfo: the raw block answer.", params: &[], example: Example::TipHeight },
    ApiDoc { group: "Blocks", path: "/api/page/tx/<hex>", summary: "A payment id (inside the history window or the mempool), an output commitment or a nullifier. Public facts only: `type` is payment, mempool_payment, commitment, nullifier or unknown.", params: &[], example: Example::LatestPayment },
    ApiDoc { group: "Blocks", path: "/api/tx/<commitment|nullifier>", summary: "z0d gettxstatus for a note commitment or a nullifier.", params: &[], example: Example::None },
    ApiDoc { group: "Mining", path: "/api/page/mining", summary: "Per-algorithm statistics (SHA256d, Scrypt, QPoW), block intervals, hourly block counts, anchor chains with health.", params: &[], example: Example::Fixed("/api/page/mining") },
    ApiDoc { group: "Mining", path: "/api/anchors", summary: "z0d getanchorstate: the anchoring registry and each parent chain's relayed tip.", params: &[], example: Example::Fixed("/api/anchors") },
    ApiDoc { group: "Mining", path: "/api/mempool", summary: "z0d getmempool: pending payment count, bytes and ids.", params: &[], example: Example::Fixed("/api/mempool") },
    ApiDoc { group: "Staking and finality", path: "/api/page/staking", summary: "Bonds by denomination and status, weight, epoch, attestation tallies, staking budgets, APR estimate, finality with recent checkpoints and key registrations.", params: &[], example: Example::Fixed("/api/page/staking") },
    ApiDoc { group: "Staking and finality", path: "/api/staking", summary: "z0d getstakinginfo.", params: &[], example: Example::Fixed("/api/staking") },
    ApiDoc { group: "Staking and finality", path: "/api/bonds", summary: "z0d getbonds: the public bond registry in creation order.", params: &[("from", "index of the first bond; default 0"), ("count", "bonds to return; default 1000, at most 1000")], example: Example::Fixed("/api/bonds?count=2") },
    ApiDoc { group: "Staking and finality", path: "/api/finality", summary: "z0d getfinality: mode, justified and final slots and heights, voting keys, registration windows.", params: &[], example: Example::Fixed("/api/finality") },
    ApiDoc { group: "Staking and finality", path: "/api/checkpoint", summary: "z0d getcheckpoint: one checkpoint and its vote links. Answers an error on a network without staking checkpoints.", params: &[("slot", "checkpoint slot; default: the latest final slot")], example: Example::FinalSlot },
    ApiDoc { group: "Supply", path: "/api/page/supply", summary: "Circulating, issued, cap, burned, issued by role (miners, stakers, development, premine), the emission schedule, the next subsidy periods, issuance history.", params: &[], example: Example::Fixed("/api/page/supply") },
    ApiDoc { group: "Supply", path: "/api/supply", summary: "z0d getsupply, in atoms.", params: &[], example: Example::Fixed("/api/supply") },
    ApiDoc { group: "Supply", path: "/api/issuance", summary: "z0d getissuance: cumulative issuance sampled evenly over the chain.", params: &[("points", "samples; default 200, 2 to 1000")], example: Example::Fixed("/api/issuance?points=3") },
    ApiDoc { group: "Supply", path: "/api/devfund", summary: "z0d getdevfund: the development fund's coinbase notes, newest first.", params: &[("from", "receipts to skip; default 0"), ("count", "receipts to return; default 100, at most 1000")], example: Example::Fixed("/api/devfund?count=2") },
    ApiDoc { group: "Supply", path: "/api/burns", summary: "z0d getburns: every burn, newest first (`kind` is `output` for a payment to the burn address, `registration` for the burn of an address registration), with the totals of both kinds and the burn address.", params: &[("from", "burns to skip; default 0"), ("count", "burns to return; default 100, at most 1000")], example: Example::Fixed("/api/burns?count=2") },
    ApiDoc { group: "Treasury", path: "/api/page/treasury", summary: "Parent-chain treasury scripts and addresses from the registry, burned supply and fees, the burn list 20 at a time from `burns` (newest first), the treasury balances when configured.", params: &[("burns", "offset into the burn list, default 0")], example: Example::Fixed("/api/page/treasury") },
    ApiDoc { group: "Treasury", path: "/api/registry", summary: "z0d getregistry: the registry key set, treasuries and anchor chains in force, scheduled changes with blocks left, change history.", params: &[], example: Example::Fixed("/api/registry") },
    ApiDoc { group: "Pool share", path: "/api/page/pools", summary: "The pools of the explorer's pool-share.json: blocks this week, treasury revenue per parent coin, the share due and the payouts so far.", params: &[], example: Example::Fixed("/api/page/pools") },
    ApiDoc { group: "Pool share", path: "/api/page/pool/<address>", summary: "One listed pool by its payout address: weekly totals with payouts and their transactions, then its blocks with parent coin, parent hash, status (matured, waiting or orphaned, from the status file of scripts/pool-share.sh), treasury amount and share. The pool page links it as its download.", params: &[], example: Example::None },
    ApiDoc { group: "Network", path: "/api/page/network", summary: "Network, profile, chain id, rules of the profile, payment and stake proof suites with activation heights.", params: &[], example: Example::Fixed("/api/page/network") },
    ApiDoc { group: "Network", path: "/api/suites", summary: "z0d getpaymentsuites and getstakesuites.", params: &[], example: Example::Fixed("/api/suites") },
    ApiDoc { group: "Network", path: "/api/history", summary: "The explorer's history store: recent block lines (`h` height, `t` time, `f` algorithm, `p` payments, `s` stake transactions, `z` size, `fee`, `tg` target, `pids` payment ids) and snapshots.", params: &[("blocks", "newest block lines and snapshots to return; default 200, at most 5000")], example: Example::Fixed("/api/history?blocks=2") },
    ApiDoc { group: "Search", path: "/api/search", summary: "A height, a block id, a payment id, a note commitment, a nullifier or a z0pay1 payment proof. `type` says what was found.", params: &[("q", "the search text, URL-encoded")], example: Example::SearchTip },
    ApiDoc { group: "About the API", path: "/api/docs", summary: "This documentation as JSON, with the same live examples.", params: &[], example: Example::None },
];

/// A response shortened for documentation: arrays keep their first element (plus a note of how
/// many more there were), long strings are cut. Object keys are all kept, so the shape is the
/// real one.
pub fn abridge(v: &Value) -> Value {
    match v {
        Value::Array(a) if a.len() > 1 => json!([abridge(&a[0]), format!("\u{2026} {} more", a.len() - 1)]),
        Value::Array(a) => Value::Array(a.iter().map(abridge).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), abridge(x))).collect()),
        Value::String(s) if s.chars().count() > 140 => Value::String(format!("{}\u{2026}", s.chars().take(140).collect::<String>())),
        other => other.clone(),
    }
}

/// What one GET answers.
pub enum Reply {
    Html(u16, String),
    Json(u16, Value),
    Redirect(String),
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn decode_component(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn num(query: &str, key: &str) -> Option<u64> {
    query_param(query, key).and_then(|v| v.parse().ok())
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Explorer {
    /// An explorer with an in-memory history store.
    pub fn new(node: NodeFactory) -> Self {
        Self::with_history(node, History::memory())
    }

    pub fn with_history(node: NodeFactory, history: History) -> Self {
        let clock: Clock = Arc::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()));
        Self { node, history: Mutex::new(history), clock, pool_share: None, pool_cache: Mutex::new(pools::Cache::default()), treasury_balances: None, pool_names: Vec::new(), pool_long: Mutex::new(Default::default()) }
    }

    /// Replace the clock (tests render pages at a fixed time).
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// List the pools of a `pool-share.json` on the pool share pages.
    pub fn with_pool_share(mut self, config: pools::Config) -> Self {
        self.pool_share = Some(config);
        self
    }

    /// Tag the blocks in the block lists with these pools (name, payout address).
    pub fn with_pool_names(mut self, names: Vec<(String, String)>) -> Self {
        self.pool_names = names;
        self
    }

    /// Show the parent-chain treasury balances of this file on the treasury page.
    pub fn with_treasury_balances(mut self, path: std::path::PathBuf) -> Self {
        self.treasury_balances = Some(path);
        self
    }

    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    pub(crate) fn call(&self, method: &str, params: Value) -> Result<Value, WalletError> {
        (self.node)().call(method, params)
    }

    /// A call whose failure leaves a gap on the page (null) rather than failing the page: a
    /// node without finality, anchoring or a stake verifier still has an explorer.
    pub(crate) fn opt(&self, method: &str, params: Value) -> Value {
        self.call(method, params).unwrap_or(Value::Null)
    }

    /// Answer one page or API request.
    pub fn get(&self, path: &str, query: &str) -> Reply {
        if path.starts_with("/api/") {
            let (s, v) = self.api(path, query);
            return Reply::Json(s, v);
        }
        let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
        let page = |r: Result<Value, WalletError>, render: fn(&Value) -> String| match r {
            Ok(m) => Reply::Html(200, render(&m)),
            Err(WalletError::Node(e)) if e.contains("unknown block") || e.contains("above the tip") || e.contains("not found") => Reply::Html(404, html::render_error(404, &e)),
            Err(e @ WalletError::Node(_)) => Reply::Html(502, html::render_error(502, &e.to_string())),
            Err(e) => Reply::Html(404, html::render_error(404, &e.to_string())),
        };
        match seg.as_slice() {
            [""] | ["index.html"] => page(self.page_home(), html::render_home),
            ["blocks"] => page(self.page_blocks(num(query, "from"), num(query, "count").unwrap_or(50)), html::render_blocks),
            ["block", key] => page(self.page_block(key), html::render_block),
            ["tx", key] => page(self.page_tx(key), html::render_tx),
            ["mining"] => page(self.page_mining(), html::render_mining),
            ["staking"] => page(self.page_staking(), html::render_staking),
            ["supply"] => page(self.page_supply(), html::render_supply),
            ["treasury"] => page(self.page_treasury(num(query, "burns").unwrap_or(0)), html::render_treasury),
            ["pools"] => page(self.page_pools(), html::render_pools),
            ["pool", key] => page(self.page_pool(&decode_component(key)), html::render_pool),
            ["network"] => page(self.page_network(), html::render_network),
            ["api"] => Reply::Html(200, html::render_api(&self.page_api())),
            ["classic"] => Reply::Html(200, INDEX_HTML.to_string()),
            ["search"] => self.search_page(&decode_component(query_param(query, "q").unwrap_or(""))),
            _ => Reply::Html(404, html::render_error(404, "No such page.")),
        }
    }

    /// The example request of a documented endpoint against this chain, as (path, query).
    fn example_request(&self, doc: &ApiDoc, tip: Option<u64>) -> Option<(String, String)> {
        let fill = |with: &str| {
            let cut = doc.path.find('<').unwrap_or(doc.path.len());
            format!("{}{with}", &doc.path[..cut])
        };
        match doc.example {
            Example::Fixed(p) => Some(p.split_once('?').map_or((p.to_string(), String::new()), |(a, b)| (a.to_string(), b.to_string()))),
            Example::TipHeight => Some((fill(&tip?.to_string()), String::new())),
            Example::LatestPayment => self.history.lock().unwrap().latest_payments(1).first().map(|p| (fill(&p.0), String::new())),
            Example::SearchTip => Some((doc.path.to_string(), format!("q={}", tip?))),
            Example::FinalSlot => self.opt("getfinality", json!({}))["final_slot"].as_u64().map(|s| (doc.path.to_string(), format!("slot={s}"))),
            Example::None => None,
        }
    }

    /// The API documentation with live examples: each example is this server's own answer to
    /// the example request, abridged (`abridge`).
    pub fn page_api(&self) -> Value {
        let info = self.opt("getinfo", json!({}));
        let supply = self.opt("getsupply", json!({}));
        let tip = info["height"].as_u64();
        let endpoints: Vec<Value> = API_DOCS
            .iter()
            .map(|d| {
                let request = self.example_request(d, tip);
                let response = request.as_ref().map(|(p, q)| self.api(p, q)).filter(|(status, _)| *status == 200).map(|(_, v)| abridge(&v));
                json!({
                    "group": d.group,
                    "path": d.path,
                    "summary": d.summary,
                    "params": d.params.iter().map(|(n, m)| json!({"name": n, "meaning": m})).collect::<Vec<_>>(),
                    "example_request": request.map(|(p, q)| if q.is_empty() { p } else { format!("{p}?{q}") }),
                    "example_response": response,
                })
            })
            .collect();
        json!({
            "chrome": if info.is_null() { json!({"profile": "dev", "badge": "", "network": "", "profile_note": ""}) } else { self.chrome_public(&info, &supply) },
            "method": "GET only; any other method answers 405",
            "format": "JSON; errors are {\"error\": \"...\"} with status 400 (bad request or unknown path) or 502 (the node did not answer)",
            "units": "amounts are integers in atoms: 1 Z0 = 100,000,000 atoms; times are seconds since 1970 UTC; ids, commitments and nullifiers are 64-byte hex",
            "pagination": "Lists take from and count. Blocks are newest first: pass the `older_from` of one answer as `from` of the next (or `from` = last height - 1). Bonds and development receipts are index based: from = number of rows already read.",
            "rate_limits": "The explorer applies no rate limit of its own and answers one request at a time. A public instance should sit behind a reverse proxy that limits and caches. The data changes once per block and the history store follows the node every 10 seconds, so polling an endpoint more often than that returns the same answer.",
            "privacy": "Payment amounts, senders and recipients are encrypted on chain. No endpoint returns them, takes an address as a filter or reports a balance: the data does not exist in public form. A payment is its id, fee, sizes, reference height, nullifiers and output commitments. Reward outputs (miner, development, founders, premine) are public by design and are returned with amount and recipient address.",
            "endpoints": endpoints,
        })
    }

    /// The search box: a height or block id goes to its block, any other 64-byte hex value to
    /// the transaction page, a payment proof is verified and shown.
    fn search_page(&self, q: &str) -> Reply {
        let q = q.trim();
        if q.parse::<u64>().is_ok() {
            return Reply::Redirect(format!("/block/{q}"));
        }
        if is_hex64(q) {
            let k = q.to_ascii_lowercase();
            return Reply::Redirect(if self.call("getblockinfo", json!({"id": k})).is_ok() { format!("/block/{k}") } else { format!("/tx/{k}") });
        }
        if q.to_ascii_lowercase().starts_with(z0_wallet::payproof::HRP) {
            return match (self.search(q), self.page_network()) {
                (Ok(v), Ok(n)) => Reply::Html(200, html::render_proof(&n["chrome"], &v["proof"])),
                (Err(e), _) | (_, Err(e)) => Reply::Html(502, html::render_error(502, &e.to_string())),
            };
        }
        Reply::Html(404, html::render_error(404, "Search for a block height, a block id, a payment id, a note commitment, a nullifier or a z0pay1 payment proof. Addresses and amounts cannot be searched: payments are private."))
    }

    /// Answer one API request (`path` without the query string). Returns (HTTP status, body).
    pub fn api(&self, path: &str, query: &str) -> (u16, Value) {
        let r = self.route(path, query);
        match r {
            Ok(v) => (200, v),
            Err(e) => (if matches!(e, WalletError::Node(_)) { 502 } else { 400 }, json!({"error": e.to_string()})),
        }
    }

    fn route(&self, path: &str, query: &str) -> Result<Value, WalletError> {
        let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
        match seg.as_slice() {
            ["api", "summary"] => {
                let info = self.call("getinfo", json!({}))?;
                let staking = self.call("getstakinginfo", json!({})).ok();
                Ok(json!({
                    "network": info["network"],
                    "height": info["height"],
                    "tip": info["tip"],
                    "finalized_height": info["finalized_height"],
                    "family_blocks": info["family_blocks"],
                    "genesis_time": info["genesis_time"],
                    "mempool": info["mempool"],
                    "payments_enabled": info["payments"],
                    "supply": self.call("getsupply", json!({}))?,
                    "staking": staking.map(|s| json!({
                        "enabled": s["enabled"], "epoch": s["epoch"], "bonds": s["bonds"], "slashed": s["slashed"],
                        "eligible_weight": s["eligible_weight"], "reserved_staking": s["reserved_staking"], "tallies": s["tallies"],
                    })),
                }))
            }
            ["api", "supply"] => self.call("getsupply", json!({})),
            ["api", "issuance"] => self.call("getissuance", json!({"points": num(query, "points").unwrap_or(200)})),
            ["api", "blocks"] => self.call("getblocksummary", json!({"from": num(query, "from"), "count": num(query, "count").unwrap_or(20)})),
            ["api", "block", key] => self.block(key),
            ["api", "devfund"] => self.call("getdevfund", json!({"from": num(query, "from"), "count": num(query, "count").unwrap_or(100)})),
            ["api", "burns"] => self.call("getburns", json!({"from": num(query, "from"), "count": num(query, "count").unwrap_or(100)})),
            ["api", "staking"] => self.call("getstakinginfo", json!({})),
            ["api", "tx", key] => self.tx(key),
            ["api", "page", "home"] => self.page_home(),
            ["api", "page", "blocks"] => self.page_blocks(num(query, "from"), num(query, "count").unwrap_or(50)),
            ["api", "page", "block", key] => self.page_block(key),
            ["api", "page", "tx", key] => self.page_tx(key),
            ["api", "page", "mining"] => self.page_mining(),
            ["api", "page", "staking"] => self.page_staking(),
            ["api", "page", "supply"] => self.page_supply(),
            ["api", "page", "treasury"] => self.page_treasury(num(query, "burns").unwrap_or(0)),
            ["api", "page", "network"] => self.page_network(),
            ["api", "page", "pools"] => self.page_pools(),
            ["api", "page", "pool", key] => self.page_pool(&decode_component(key)),
            ["api", "bonds"] => self.call("getbonds", json!({"from": num(query, "from"), "count": num(query, "count").unwrap_or(1000)})),
            ["api", "finality"] => self.call("getfinality", json!({})),
            ["api", "checkpoint"] => self.call("getcheckpoint", json!({"slot": num(query, "slot")})),
            ["api", "anchors"] => self.call("getanchorstate", json!({})),
            ["api", "registry"] => self.call("getregistry", json!({})),
            ["api", "mempool"] => self.call("getmempool", json!({})),
            ["api", "suites"] => Ok(json!({"payment": self.call("getpaymentsuites", json!({}))?, "stake": self.opt("getstakesuites", json!({}))})),
            ["api", "history"] => {
                let h = self.history.lock().unwrap();
                let k = num(query, "blocks").unwrap_or(200).min(5000) as usize;
                Ok(json!({
                    "blocks": h.last_n(k).iter().map(|b| b.to_json()).collect::<Vec<_>>(),
                    "snapshots": h.snapshots().rev().take(k).map(|s| s.to_json()).collect::<Vec<_>>(),
                    "kept_blocks": h.len(),
                }))
            }
            ["api", "docs"] => Ok(self.page_api()),
            ["api", "search"] => self.search(&decode_component(query_param(query, "q").unwrap_or(""))),
            _ => Err(WalletError::Format("unknown API path".into())),
        }
    }

    pub(crate) fn block(&self, key: &str) -> Result<Value, WalletError> {
        if let Ok(h) = key.parse::<u64>() {
            return self.call("getblockinfo", json!({"height": h}));
        }
        if is_hex64(key) {
            return self.call("getblockinfo", json!({"id": key.to_ascii_lowercase()}));
        }
        Err(WalletError::Format("a block is a height or a 64-byte hex id".into()))
    }

    pub(crate) fn tx(&self, key: &str) -> Result<Value, WalletError> {
        if !is_hex64(key) {
            return Err(WalletError::Format("expected a 64-byte hex commitment or nullifier".into()));
        }
        let k = key.to_ascii_lowercase();
        let c = self.call("gettxstatus", json!({"commitment": k}))?;
        if c["found"] == true {
            return Ok(json!({"type": "commitment", "key": k, "status": c}));
        }
        let n = self.call("gettxstatus", json!({"nullifier": k}))?;
        if n["found"] == true || n["in_mempool"] == true || n["spent"] == true {
            return Ok(json!({"type": "nullifier", "key": k, "status": n}));
        }
        Ok(json!({"type": "unknown", "key": k}))
    }

    /// Height, block id, commitment, nullifier or payment proof.
    pub fn search(&self, q: &str) -> Result<Value, WalletError> {
        let q = q.trim();
        if q.is_empty() {
            return Err(WalletError::Format("empty search".into()));
        }
        if let Ok(h) = q.parse::<u64>() {
            return Ok(json!({"type": "block", "block": self.call("getblockinfo", json!({"height": h}))?}));
        }
        if q.to_ascii_lowercase().starts_with(z0_wallet::payproof::HRP) {
            let mut rpc = (self.node)();
            return match z0_wallet::payproof::verify(rpc.as_mut(), q, None) {
                Ok(v) => Ok(json!({"type": "payment_proof", "proof": v.to_json()})),
                Err(e) => Ok(json!({"type": "payment_proof", "proof": {"valid": false, "error": e.to_string()}})),
            };
        }
        if is_hex64(q) {
            if let Ok(b) = self.call("getblockinfo", json!({"id": q.to_ascii_lowercase()})) {
                return Ok(json!({"type": "block", "block": b}));
            }
            // A payment id (in the history window or the mempool), else a commitment or
            // nullifier.
            let mut v = self.page_tx(q)?;
            if let Some(o) = v.as_object_mut() {
                o.remove("chrome");
            }
            return Ok(v);
        }
        Err(WalletError::Format("search for a height, a block id, a commitment, a nullifier or a z0pay1 proof".into()))
    }
}

/// Serve the pages and the API on `addr` until the process exits. A background thread keeps
/// the history store in step with the node.
pub fn serve(explorer: Arc<Explorer>, addr: &str) -> std::io::Result<()> {
    let server = tiny_http::Server::http(addr).map_err(std::io::Error::other)?;
    let follower = explorer.clone();
    std::thread::spawn(move || loop {
        // Catch up in batches, then poll. A node that is down is retried quietly.
        let _ = follower.pool_sync();
        match follower.sync() {
            Ok(n) if n as u64 >= model::SYNC_BATCH_BLOCKS => continue,
            _ => std::thread::sleep(std::time::Duration::from_secs(config::current().sync_seconds)),
        }
    });
    for req in server.incoming_requests() {
        let url = req.url().to_string();
        let (path, query) = url.split_once('?').unwrap_or((url.as_str(), ""));
        let reply = if *req.method() != tiny_http::Method::Get { Reply::Json(405, json!({"error": "GET only"})) } else { explorer.get(path, query) };
        let (status, body, ctype, location) = match reply {
            Reply::Html(s, b) => (s, b, "text/html; charset=utf-8", None),
            Reply::Json(s, v) => (s, v.to_string(), "application/json", None),
            Reply::Redirect(to) => (303, String::new(), "text/plain", Some(to)),
        };
        // The classic page is the only one with a script; every other page is static HTML.
        let csp = if path == "/classic" {
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
        } else {
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        };
        let mut resp = tiny_http::Response::from_string(body).with_status_code(status);
        for (k, v) in [("Content-Type", ctype), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("Content-Security-Policy", csp), ("Referrer-Policy", "no-referrer")] {
            resp.add_header(tiny_http::Header::from_bytes(k, v).expect("static header"));
        }
        if let Some(to) = location {
            if let Ok(h) = tiny_http::Header::from_bytes("Location", to.as_bytes()) {
                resp.add_header(h);
            }
        }
        let _ = req.respond(resp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_parsing() {
        assert_eq!(query_param("a=1&q=z0pay1x", "q"), Some("z0pay1x"));
        assert_eq!(decode_component("a%20b+c"), "a b c");
        assert_eq!(decode_component("100%"), "100%");
        assert!(is_hex64(&"ab".repeat(64)));
        assert!(!is_hex64("ab"));
    }
}
