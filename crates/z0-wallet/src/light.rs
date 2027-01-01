//! Light wallet mode: send and receive through a public node, with no node of one's own.
//!
//! The wallet talks to a public node's light-wallet RPC (`z0d --public-rpc`, normally behind
//! https) instead of its own z0d: the same calls, without a token. [`NodeChoice`] is the
//! setting (own node: URL and token file; public: a list of URLs) and [`connect`] gives the
//! client for it. With several public nodes, [`PublicNodes`] fails over to the next one when a
//! node cannot be reached, is busy or rate-limits, and refuses a node that serves another chain
//! than the first one it talked to (or the wallet's, when given).
//!
//! What stays local: keys, view keys and scanning. The wallet downloads blocks (`getblocks`,
//! the same blocks every wallet downloads) and finds its notes by trial decryption on the
//! device; the node never receives a key.
//!
//! What the node can learn, and what the wallet does about it:
//! * Spending: a payment needs the witness paths of its input notes. Asking for them names the
//!   notes. Against a third-party node ([`NodeRpc::third_party`]) the wallet asks for its real
//!   notes mixed with decoys in one `getspendwitness` call of [`WITNESS_SET`] commitments
//!   ([`spend_witness`]): the decoys are real notes of the chain, of the same kind (reward or
//!   payment output) as the real ones where the chain has them, at heights drawn half uniformly
//!   over the chain and half from the recent [`RECENT_BLOCKS`]. To pick them the wallet
//!   downloads short block windows at random; it downloads a window around each real note the
//!   same way, in random order, so the downloads do not single the real notes out. The set
//!   asked for a given set of inputs is kept in the wallet file ([`WitnessSets`]) and asked
//!   again unchanged on every later attempt, so a node that makes requests fail cannot compare
//!   two sets and find the real notes in their overlap. The node still learns that one of the
//!   set is spent around now (1 in 8 for a 1-input payment, 2 in 8 for two inputs ...), and
//!   can weigh the candidates by age.
//! * Submitting: `submitpayment` shows the node the payment and the client's IP address (it
//!   then relays it on the Dandelion stem). The nullifiers checked with `isspent` just before
//!   are those of the same payment. Use Tor or a VPN to hide the address.
//! * Receiving: nothing beyond the download pattern; a restored wallet's first download height
//!   hints at its birthday.
//! * Address lookups (`resolveaddress`) and payment-status lookups (`gettxstatus`) name what
//!   they look up.
//! * Trust: a public node is trusted for the chain it serves, like the own node. A lying node
//!   can hide incoming payments or show notes that do not exist on the real chain (a spend of
//!   one is refused by honest nodes); it cannot spend, and it never sees keys.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::node::{CallFailure, HttpNode, NodeRpc};
use crate::WalletError;

/// Most public nodes in one list.
pub const MAX_PUBLIC_NODES: usize = 16;
/// Public nodes a new wallet uses by default (the GUI shows the list for editing).
pub const DEFAULT_PUBLIC_NODES: &[&str] = &["https://node1.z0.network", "https://node2.z0.network:9443"];

/// Where the wallet's node is: the user's own z0d (URL and RPC token file) or public nodes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NodeChoice {
    Own { url: String, token_file: PathBuf },
    /// Public light-wallet nodes, tried in order.
    Public { urls: Vec<String> },
}

/// The client for a [`NodeChoice`].
pub enum NodeClient {
    Own(HttpNode),
    Public(PublicNodes),
}

impl NodeRpc for NodeClient {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        match self {
            Self::Own(n) => n.call(method, params),
            Self::Public(n) => n.call(method, params),
        }
    }

    fn third_party(&self) -> bool {
        matches!(self, Self::Public(_))
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
        match self {
            Self::Own(n) => n.request(method, params),
            Self::Public(n) => NodeRpc::request(n, method, params),
        }
    }

    fn verified(&mut self) -> Option<crate::headers::Verified<'_>> {
        match self {
            Self::Own(_) => None,
            Self::Public(n) => n.verified(),
        }
    }
}

/// A client for `choice`. `chain`: the wallet's chain id; a public node serving another chain
/// is skipped (the own node is checked by `sync` and `prepare_send`).
pub fn connect(choice: &NodeChoice, chain: Option<[u8; 32]>) -> Result<NodeClient, WalletError> {
    connect_checked(choice, chain, None)
}

/// As [`connect`]; with `rules` (the network's own, [`crate::headers::LightRules`]) public
/// nodes are not trusted for the chain: the wallet follows the header chain itself.
pub fn connect_checked(choice: &NodeChoice, chain: Option<[u8; 32]>, rules: Option<crate::headers::LightRules>) -> Result<NodeClient, WalletError> {
    Ok(match choice {
        NodeChoice::Own { url, token_file } => NodeClient::Own(HttpNode::from_token_file(url, token_file)?),
        NodeChoice::Public { urls } => NodeClient::Public(PublicNodes::new(urls)?.with_chain(chain).with_rules(rules)),
    })
}

/// The host of an authority `host[:port]` or `[v6][:port]`.
fn host_of(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    authority.rsplit_once(':').map_or(authority, |(h, _)| h)
}

fn is_loopback_host(authority: &str) -> bool {
    let h = host_of(authority);
    h.eq_ignore_ascii_case("localhost") || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn split_url(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    Some((scheme, rest.split('/').next().unwrap_or(rest)))
}

/// A node URL as the wallet uses it: `http://` or `https://`, with a host. A bare
/// `host[:port]` gets `https://`, or `http://` for a loopback host (an SSH tunnel or a local
/// proxy).
pub fn normalize_node_url(s: &str) -> Result<String, WalletError> {
    let s = s.trim();
    // Trailing slashes after the host only (`https://` alone keeps its slashes and has no host).
    let s = match s.split_once("://") {
        Some((_, rest)) if !rest.trim_end_matches('/').is_empty() => s.trim_end_matches('/'),
        Some(_) => s,
        None => s.trim_end_matches('/'),
    };
    let bad = |why: &str| WalletError::Format(format!("node URL {s:?}: {why}"));
    if s.is_empty() {
        return Err(bad("empty"));
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("contains spaces"));
    }
    let url = match s.split_once("://") {
        Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
            s @ ("http" | "https") => format!("{s}://{rest}"),
            _ => return Err(bad("use http:// or https://")),
        },
        None if is_loopback_host(s.split('/').next().unwrap_or(s)) => format!("http://{s}"),
        None => format!("https://{s}"),
    };
    match split_url(&url) {
        Some((_, host)) if !host.is_empty() && !host.starts_with(':') && !host.ends_with(':') && !host.contains('@') => Ok(url),
        _ => Err(bad("no host")),
    }
}

/// Whether `url` is plain http to a host other than this machine: its traffic can be read and
/// changed on the way (the GUI should warn; public nodes belong behind https).
pub fn is_cleartext_remote(url: &str) -> bool {
    match split_url(url) {
        Some((scheme, host)) => scheme.eq_ignore_ascii_case("http") && !is_loopback_host(host),
        None => true,
    }
}

/// Parse a list of public node URLs: one per line, or separated by commas or spaces; empty
/// lines and `#` comments are skipped, duplicates dropped. 1..=[`MAX_PUBLIC_NODES`] URLs.
pub fn parse_node_list(text: &str) -> Result<Vec<String>, WalletError> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        for item in line.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
            let url = normalize_node_url(item)?;
            if !out.contains(&url) {
                out.push(url);
            }
        }
    }
    if out.is_empty() {
        return Err(WalletError::Format("give at least one public node URL".into()));
    }
    if out.len() > MAX_PUBLIC_NODES {
        return Err(WalletError::Format(format!("at most {MAX_PUBLIC_NODES} public nodes")));
    }
    Ok(out)
}

/// Public nodes tried in order: a call that a node cannot serve (unreachable, timed out, busy,
/// rate-limited, not a z0d answer) goes to the next node, which then stays current. A node's
/// own error answer (e.g. a refused payment) is returned as is. Every node after the first must
/// serve the chain of the first answer (or of [`PublicNodes::with_chain`]).
pub struct PublicNodes {
    urls: Vec<String>,
    current: usize,
    client: HttpNode,
    chain: Option<[u8; 32]>,
    /// Whether the current node's chain was checked against `chain`.
    checked: bool,
    /// The network's rules: with them every node's headers are checked by the wallet.
    rules: Option<crate::headers::LightRules>,
    /// One client per node for following headers (made on first use).
    followers: Vec<ReadAhead>,
}

impl PublicNodes {
    pub fn new(urls: &[String]) -> Result<Self, WalletError> {
        let urls = urls.iter().map(|u| normalize_node_url(u)).collect::<Result<Vec<_>, _>>()?;
        if urls.is_empty() {
            return Err(WalletError::Format("give at least one public node URL".into()));
        }
        if urls.len() > MAX_PUBLIC_NODES {
            return Err(WalletError::Format(format!("at most {MAX_PUBLIC_NODES} public nodes")));
        }
        let client = HttpNode::public(&urls[0]);
        Ok(Self { urls, current: 0, client, chain: None, checked: false, rules: None, followers: Vec::new() })
    }

    /// Accept only nodes serving `chain` (the wallet's chain id).
    pub fn with_chain(mut self, chain: Option<[u8; 32]>) -> Self {
        self.chain = chain;
        self.checked = chain.is_none();
        self
    }

    /// Check every node's header chain against `rules` instead of trusting the nodes.
    pub fn with_rules(mut self, rules: Option<crate::headers::LightRules>) -> Self {
        self.rules = rules;
        self
    }

    /// The node calls go to now.
    pub fn current_url(&self) -> &str {
        &self.urls[self.current]
    }

    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    fn advance(&mut self) {
        self.current = (self.current + 1) % self.urls.len();
        self.client = HttpNode::public(&self.urls[self.current]);
        self.checked = self.chain.is_none();
    }

    fn chain_of(info: &Value) -> Option<[u8; 32]> {
        info.get("chain_id").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok())
    }

    /// Check the current node's chain once (when a chain is pinned).
    fn check_chain(&mut self) -> Result<(), CallFailure> {
        if self.checked || self.chain.is_none() {
            return Ok(());
        }
        // Nothing of the caller's request has left yet, however this probe fails.
        let info = self.client.request("getinfo", json!({})).map_err(|f| match f {
            CallFailure::Lost(m) => CallFailure::Unreachable(m),
            f => f,
        })?;
        if Self::chain_of(&info) != self.chain {
            return Err(CallFailure::Unreachable("serves another chain".into()));
        }
        self.checked = true;
        Ok(())
    }
}

impl NodeRpc for PublicNodes {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        NodeRpc::request(self, method, params).map_err(CallFailure::into_error)
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
        let mut failures = Vec::new();
        // A submission one node may have taken: a later node's refusal (it can be "already
        // pending") does not settle what became of it.
        let mut lost = false;
        for _ in 0..self.urls.len() {
            match self.check_chain().and_then(|_| self.client.request(method, params.clone())) {
                Ok(v) => {
                    if method == "getinfo" && self.chain.is_none() {
                        // The first node answered: later nodes must serve the same chain.
                        self.chain = Self::chain_of(&v);
                        self.checked = true;
                    }
                    return Ok(v);
                }
                Err(CallFailure::Answer(e)) if lost && method.starts_with("submit") => {
                    failures.push(format!("{}: {e}", self.current_url()));
                    break;
                }
                Err(CallFailure::Answer(e)) => return Err(CallFailure::Answer(e)),
                Err(CallFailure::Unreachable(why)) => {
                    failures.push(format!("{}: {why}", self.current_url()));
                    self.advance();
                }
                Err(CallFailure::Lost(why)) => {
                    lost = true;
                    failures.push(format!("{}: {why}", self.current_url()));
                    self.advance();
                }
            }
        }
        let m = format!("no public node could answer ({})", failures.join("; "));
        Err(if lost { CallFailure::Lost(m) } else { CallFailure::Unreachable(m) })
    }

    fn third_party(&self) -> bool {
        true
    }

    fn verified(&mut self) -> Option<crate::headers::Verified<'_>> {
        let rules = self.rules.as_ref()?;
        if self.followers.is_empty() {
            self.followers = self.urls.iter().map(|u| ReadAhead::new(HttpNode::public(u))).collect();
        }
        let servers = self.urls.iter().zip(self.followers.iter_mut()).map(|(u, c)| crate::headers::Server { name: u.clone(), rpc: c }).collect();
        Some(crate::headers::Verified { rules, servers })
    }
}

/// Requests for blocks, and for headers, that wait ahead of the one being read.
const BLOCKS_AHEAD: u64 = 4;
const HEADERS_AHEAD: u64 = 1;
/// A branch this close to the tip may still change: nothing is asked for ahead of time there.
const UNSETTLED_BLOCKS: u64 = 64;
/// An answer older than this is asked for again.
const AHEAD_LIFE: Duration = Duration::from_secs(60);
/// The wait after a node refused a request made ahead: it is asked too much at once.
const AHEAD_PAUSE: Duration = Duration::from_secs(1);

type Answer = std::sync::mpsc::Receiver<Result<Value, CallFailure>>;

/// A node that is read from front to back: while the wallet checks one batch of blocks the next
/// ones are on their way.
struct ReadAhead {
    node: HttpNode,
    headers: Ahead,
    blocks: Ahead,
}

#[derive(Default)]
struct Ahead {
    /// Where the last request ended, and its batch size.
    next: (u64, u64),
    waiting: BTreeMap<u64, (Instant, Answer)>,
}

impl ReadAhead {
    fn new(node: HttpNode) -> Self {
        Self { node, headers: Ahead::default(), blocks: Ahead::default() }
    }
}

impl Ahead {
    /// The answer for `from`, when it was asked for in the same batch size and did not fail.
    fn take(&mut self, from: u64, count: u64) -> Option<Value> {
        if self.next != (from, count) {
            self.waiting.clear();
        }
        let (asked, answer) = self.waiting.remove(&from)?;
        if asked.elapsed() > AHEAD_LIFE {
            self.waiting.clear();
            return None;
        }
        let answer = answer.recv().ok()?.ok();
        if answer.is_none() {
            self.waiting.clear();
            std::thread::sleep(AHEAD_PAUSE);
        }
        answer
    }

    /// The answer for `from` was read: ask for the `depth` batches after it. A single request does
    /// not start that, only one that goes on where the last ended.
    fn read(&mut self, node: &HttpNode, method: &str, params: &Value, (from, count): (u64, u64), tip: u64, depth: u64) {
        let goes_on = self.next == (from, count);
        self.next = (from + count, count);
        if !goes_on {
            return;
        }
        for from in (1..=depth).map(|i| from + i * count).filter(|from| from + count + UNSETTLED_BLOCKS <= tip) {
            self.waiting.entry(from).or_insert_with(|| {
                let (send, answer) = std::sync::mpsc::channel();
                let (mut node, method, mut params) = (node.clone(), method.to_string(), params.clone());
                params["from"] = from.into();
                std::thread::spawn(move || send.send(node.request(&method, params)));
                (Instant::now(), answer)
            });
        }
    }
}

impl NodeRpc for ReadAhead {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        NodeRpc::request(self, method, params).map_err(CallFailure::into_error)
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
        let number = |name: &str| params[name].as_u64().unwrap_or(0);
        let batch = (number("from"), number("count"));
        let (ahead, depth) = match method {
            "getheaders" if batch.1 > 1 => (&mut self.headers, HEADERS_AHEAD),
            "getblocks" if batch.1 > 1 => (&mut self.blocks, BLOCKS_AHEAD),
            _ => return self.node.request(method, params),
        };
        let answer = match ahead.take(batch.0, batch.1) {
            Some(v) => v,
            None => self.node.request(method, params.clone())?,
        };
        ahead.read(&self.node, method, &params, batch, answer["tip_height"].as_u64().unwrap_or(0), depth);
        Ok(answer)
    }

    fn third_party(&self) -> bool {
        true
    }
}

// Spend witnesses with decoys

/// Commitments in one witness request to a third-party node: the real inputs plus decoys
/// (the node's limit per `getspendwitness`).
pub const WITNESS_SET: usize = 8;
/// Half of the decoys come from this many most recent final blocks.
pub const RECENT_BLOCKS: u64 = 5760;
/// Blocks per window downloaded to pick a decoy (or around a real note).
pub const DECOY_WINDOW: u64 = 8;
/// Most windows downloaded for one witness request (beyond: decoys of any kind).
const MAX_WINDOWS: usize = 32;

/// The commitment sets this wallet asked third-party nodes for, by input set (hex, the inputs
/// sorted). The same inputs are always asked for inside the same set, across attempts, restarts
/// and nodes. Part of the wallet file ([`crate::ScanState::witness_sets`]); the lock lets
/// [`spend_witness_kept`] record a set through the shared wallet a payment is prepared from,
/// before the request leaves. A set is dropped once one of its inputs is spent for good.
#[derive(Debug, Default)]
pub struct WitnessSets(Mutex<BTreeMap<String, Vec<String>>>);

impl WitnessSets {
    fn map(&self) -> MutexGuard<'_, BTreeMap<String, Vec<String>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn key(inputs: &[String]) -> String {
        let mut sorted = inputs.to_vec();
        sorted.sort();
        sorted.join(",")
    }

    pub fn is_empty(&self) -> bool {
        self.map().is_empty()
    }

    pub fn len(&self) -> usize {
        self.map().len()
    }

    /// The set recorded for these input commitments (hex, in any order).
    pub fn get(&self, inputs: &[String]) -> Option<Vec<String>> {
        self.map().get(&Self::key(inputs)).cloned()
    }

    fn insert(&self, inputs: &[String], set: Vec<String>) {
        self.map().insert(Self::key(inputs), set);
    }

    /// Drop the sets that have an input for which `spent` holds.
    pub fn forget_spent(&self, spent: impl Fn(&str) -> bool) {
        self.map().retain(|inputs, _| !inputs.split(',').any(&spent));
    }
}

impl Clone for WitnessSets {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.map().clone()))
    }
}

impl PartialEq for WitnessSets {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other) || *self.map() == *other.map()
    }
}

impl Eq for WitnessSets {}

impl Serialize for WitnessSets {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.map().serialize(s)
    }
}

impl<'de> Deserialize<'de> for WitnessSets {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        BTreeMap::deserialize(d).map(|m| Self(Mutex::new(m)))
    }
}

/// A note about to be spent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealInput {
    pub commitment: [u8; 64],
    /// Height of the block that created it.
    pub height: u64,
    /// Reward output (true) or payment output (false).
    pub reward: bool,
}

fn random_below(n: u64) -> Result<u64, WalletError> {
    if n <= 1 {
        return Ok(0);
    }
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
    Ok(u64::from_le_bytes(b) % n)
}

fn shuffle<T>(v: &mut [T]) -> Result<(), WalletError> {
    for i in (1..v.len()).rev() {
        v.swap(i, random_below(i as u64 + 1)? as usize);
    }
    Ok(())
}

/// The public notes of blocks `from..from+count` (at most `top`): (commitment, reward?).
fn window_notes(rpc: &mut dyn NodeRpc, from: u64, top: u64) -> Result<Vec<([u8; 64], bool)>, WalletError> {
    let count = DECOY_WINDOW.min(top.saturating_sub(from) + 1).max(1);
    let (_, blocks) = crate::node::get_blocks(rpc, from, count)?;
    let mut out = Vec::new();
    for b in blocks.iter().filter(|b| b.height >= 1 && b.height <= top) {
        // A claim note (`RewardRole::Claim`) has an ordinary origin.
        let claim = |i: usize| b.reward_openings.get(i).and_then(|o| z0_ledger::issuance::RewardOpening::from_bytes(o).ok()).is_some_and(|o| o.role == z0_ledger::issuance::RewardRole::Claim);
        out.extend(b.reward_outputs.iter().enumerate().map(|(i, c)| (*c, !claim(i))));
        for raw in &b.payment_statements {
            if let Ok(s) = z0_relation::PaymentStatement::from_bytes(raw) {
                out.extend(s.outputs.iter().map(|o| (o.commitment, false)));
            }
        }
    }
    Ok(out)
}

/// A window start for a decoy: half uniform over `1..=top`, half over the recent blocks.
fn decoy_window_start(top: u64) -> Result<u64, WalletError> {
    let low = if random_below(2)? == 0 { 1 } else { top.saturating_sub(RECENT_BLOCKS).max(1) };
    let h = low + random_below(top - low + 1)?;
    Ok(h.saturating_sub(random_below(DECOY_WINDOW)?).max(1))
}

/// Pick `need` decoys under the anchor at `top`, of the kinds of `real`, downloading the
/// windows (decoy windows and one around each real note) in random order.
fn pick_decoys(rpc: &mut dyn NodeRpc, real: &[RealInput], top: u64, need: usize) -> Result<Vec<[u8; 64]>, WalletError> {
    let mut real_windows: Vec<u64> = Vec::with_capacity(real.len());
    for r in real {
        real_windows.push(r.height.saturating_sub(random_below(DECOY_WINDOW)?).max(1));
    }
    let taken = |c: &[u8; 64], picked: &[[u8; 64]]| real.iter().any(|r| r.commitment == *c) || picked.contains(c);
    let mut picked: Vec<[u8; 64]> = Vec::with_capacity(need);
    let mut spare: Vec<[u8; 64]> = Vec::new();
    let mut fetches = 0;
    while picked.len() < need && fetches < MAX_WINDOWS {
        // Real windows at uniformly random points among the downloads.
        let slots_left = (need - picked.len()) + real_windows.len();
        if !real_windows.is_empty() && random_below(slots_left as u64)? < real_windows.len() as u64 {
            let i = random_below(real_windows.len() as u64)? as usize;
            let from = real_windows.swap_remove(i);
            window_notes(rpc, from, top)?;
            fetches += 1;
            continue;
        }
        // The kind of a random real input, so the decoys look like the real set.
        let reward = real[random_below(real.len() as u64)? as usize].reward;
        let notes = window_notes(rpc, decoy_window_start(top)?, top)?;
        fetches += 1;
        let fits: Vec<[u8; 64]> = notes.iter().filter(|(c, k)| *k == reward && !taken(c, &picked)).map(|(c, _)| *c).collect();
        if fits.is_empty() {
            spare.extend(notes.iter().map(|(c, _)| *c).filter(|c| !taken(c, &picked)));
            continue;
        }
        picked.push(fits[random_below(fits.len() as u64)? as usize]);
    }
    for from in real_windows {
        window_notes(rpc, from, top)?;
    }
    // Out of downloads: decoys of any kind from what was seen.
    shuffle(&mut spare)?;
    for c in spare {
        if picked.len() >= need {
            break;
        }
        if !taken(&c, &picked) {
            picked.push(c);
        }
    }
    Ok(picked)
}

pub(crate) fn anchor_height(rpc: &mut dyn NodeRpc) -> Result<u64, WalletError> {
    let a = rpc.call("getanchors", json!({"count": 1}))?;
    a.get("anchors").and_then(Value::as_array).and_then(|l| l.first()).and_then(|x| x.get("height")).and_then(Value::as_u64).ok_or_else(|| WalletError::Node("the node has no eligible anchor yet".into()))
}

/// [`spend_witness_kept`] with a set drawn for this one call. A wallet uses
/// [`spend_witness_kept`] with its own [`WitnessSets`], so that a second attempt asks for the
/// same set.
pub fn spend_witness(rpc: &mut dyn NodeRpc, real: &[RealInput]) -> Result<Value, WalletError> {
    spend_witness_kept(rpc, real, &WitnessSets::default())
}

/// `getspendwitness` for `real` (1..=8 notes): the node's answer, with `inputs` exactly for
/// `real`, in order. Against the own node this is the plain call. Against a third-party node
/// ([`NodeRpc::third_party`]) the request carries [`WITNESS_SET`] commitments: the real ones
/// and decoys, shuffled, under the newest eligible anchor (see the module docs). The set is
/// the one `sets` holds for these inputs; a new one is drawn only when there is none, and is
/// recorded in `sets` before it is asked for. The caller saves the wallet whether or not the
/// call succeeds.
pub fn spend_witness_kept(rpc: &mut dyn NodeRpc, real: &[RealInput], sets: &WitnessSets) -> Result<Value, WalletError> {
    let hexes: Vec<String> = real.iter().map(|r| hex::encode(r.commitment)).collect();
    if !rpc.third_party() || real.is_empty() || real.len() >= WITNESS_SET {
        return rpc.call("getspendwitness", json!({ "commitments": hexes }));
    }
    let mut top = anchor_height(rpc)?;
    if real.iter().any(|r| r.height > top) {
        // Asking would name the note in a failing request; wait for it to be final instead.
        return Err(WalletError::Node("an input note is not under a final anchor yet; try again in a few blocks".into()));
    }
    let set_hex = match sets.get(&hexes) {
        // Its decoys were under an earlier anchor, so they are under this one.
        Some(set) => set,
        None => {
            let decoys = pick_decoys(rpc, real, top, WITNESS_SET - real.len())?;
            let mut set: Vec<[u8; 64]> = real.iter().map(|r| r.commitment).chain(decoys).collect();
            shuffle(&mut set)?;
            let set: Vec<String> = set.iter().map(hex::encode).collect();
            sets.insert(&hexes, set.clone());
            set
        }
    };
    let mut tries = 0;
    let w = loop {
        // The same set on every try: a second set would show the real notes as the overlap.
        match rpc.call("getspendwitness", json!({"commitments": set_hex, "anchor_height": top})) {
            Ok(w) => break w,
            Err(WalletError::Node(m)) if tries < 2 && (m.contains("anchor") || m.contains("window")) => {
                // The tip moved on: the newest anchor is higher, every note of the set is under it.
                tries += 1;
                top = anchor_height(rpc)?.max(top);
            }
            Err(e) => return Err(e),
        }
    };
    let items = w.get("inputs").and_then(Value::as_array).ok_or_else(|| WalletError::Format("node witness: inputs".into()))?;
    let mut inputs = Vec::with_capacity(real.len());
    for h in &hexes {
        let item = items.iter().find(|i| i.get("commitment").and_then(Value::as_str) == Some(h.as_str())).ok_or_else(|| WalletError::Format("node witness: an input is missing".into()))?;
        inputs.push(item.clone());
    }
    let mut w = w;
    w["inputs"] = Value::Array(inputs);
    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A node with 1,000 blocks that answers `getblocks` with the first height asked for. The
    /// request for `broken` fails once. Returns its URL and the requests it got.
    fn numbers(broken: u64) -> (String, std::sync::Arc<Mutex<Vec<(u64, u64)>>>) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let asked = std::sync::Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (stream, log) = (stream.unwrap(), log.clone());
                std::thread::spawn(move || {
                    let mut lines = BufReader::new(&stream);
                    let mut length = 0;
                    loop {
                        let mut line = String::new();
                        lines.read_line(&mut line).unwrap();
                        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            length = n.trim().parse().unwrap();
                        }
                        if line.trim().is_empty() {
                            break;
                        }
                    }
                    let mut body = vec![0; length];
                    lines.read_exact(&mut body).unwrap();
                    let params = serde_json::from_slice::<Value>(&body).unwrap()["params"].clone();
                    let batch = (params["from"].as_u64().unwrap(), params["count"].as_u64().unwrap());
                    let first = !log.lock().unwrap().contains(&batch);
                    log.lock().unwrap().push(batch);
                    let (code, answer) = if batch.0 == broken && first { ("503 Busy", json!({"error": "busy"})) } else { ("200 OK", json!({"result": {"first": batch.0, "tip_height": 1000}})) };
                    let answer = answer.to_string();
                    write!(&stream, "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).unwrap();
                });
            }
        });
        (url, asked)
    }

    #[test]
    fn blocks_are_asked_for_ahead_and_read_in_order() {
        let (url, asked) = numbers(401);
        let mut node = ReadAhead::new(HttpNode::public(&url));
        let mut read = |from: u64, count: u64| node.call("getblocks", json!({"from": from, "count": count})).unwrap()["first"].as_u64().unwrap();
        for from in (1..1000).step_by(50) {
            assert_eq!(read(from, 50), from);
            // The wallet looks at its newest block between two steps.
            assert_eq!(read(from + 49, 1), from + 49);
        }
        let mut got = asked.lock().unwrap().clone();
        got.retain(|b| b.1 > 1);
        got.sort_unstable();
        let want: Vec<_> = (1..1000).step_by(50).map(|from| (from, 50)).collect();
        got.dedup();
        assert_eq!(got, want);
        assert!(asked.lock().unwrap().iter().filter(|b| b.1 > 1).count() <= want.len() + 1 + BLOCKS_AHEAD as usize, "only what waited behind the failed one is asked for again");

        // Somewhere else: what was asked for ahead is not used.
        asked.lock().unwrap().clear();
        assert_eq!((read(101, 50), read(151, 50), read(701, 50), read(201, 50)), (101, 151, 701, 201));
        assert!(asked.lock().unwrap().iter().filter(|b| **b == (201, 50)).count() >= 1);
    }

    #[test]
    fn urls_and_lists() {
        assert_eq!(normalize_node_url("node.example.org").unwrap(), "https://node.example.org");
        assert_eq!(normalize_node_url("127.0.0.1:9940").unwrap(), "http://127.0.0.1:9940");
        assert_eq!(normalize_node_url("localhost:9940/").unwrap(), "http://localhost:9940");
        assert_eq!(normalize_node_url("HTTPS://a.example:443/rpc").unwrap(), "https://a.example:443/rpc");
        assert!(normalize_node_url("ftp://a.example").is_err());
        assert!(normalize_node_url("https://").is_err());
        assert!(normalize_node_url("https://user@a.example").is_err());
        assert!(normalize_node_url("").is_err());
        assert!(is_cleartext_remote("http://a.example:9940"));
        assert!(!is_cleartext_remote("http://127.0.0.1:9940"));
        assert!(!is_cleartext_remote("http://[::1]:9940"));
        assert!(!is_cleartext_remote("https://a.example"));
        let list = parse_node_list("https://a.example\n# backup\nb.example, https://a.example  127.0.0.1:1\n").unwrap();
        assert_eq!(list, vec!["https://a.example", "https://b.example", "http://127.0.0.1:1"]);
        assert!(parse_node_list(" # none\n").is_err());
        let many: Vec<String> = (0..17).map(|i| format!("n{i}.example")).collect();
        assert!(parse_node_list(&many.join("\n")).is_err());
        let choice = NodeChoice::Public { urls: list };
        let text = serde_json::to_string(&choice).unwrap();
        assert!(text.contains("\"mode\":\"public\""));
        assert_eq!(serde_json::from_str::<NodeChoice>(&text).unwrap(), choice);
    }

    #[test]
    fn a_submission_one_node_may_hold_is_not_settled_by_the_next() {
        use crate::node::tests::{peer, read_request};
        use std::io::Write;
        let refuse = |mut s: std::net::TcpStream| {
            read_request(&mut s);
            let body = r#"{"error":"refused: nullifier already pending"}"#;
            write!(s, "HTTP/1.1 200 OK
Content-Length: {}
Connection: close

{body}", body.len()).unwrap();
        };
        // The first node takes the request and never answers; the second refuses it.
        let (a, ta) = peer(|mut s| read_request(&mut s));
        let (b, tb) = peer(refuse);
        let mut nodes = PublicNodes::new(&[a, b]).unwrap();
        assert!(matches!(NodeRpc::request(&mut nodes, "submitpayment", json!({})), Err(CallFailure::Lost(m)) if m.contains("already pending")));
        ta.join().unwrap();
        tb.join().unwrap();
        // With nothing lost before it, a refusal is the answer.
        let (b, tb) = peer(refuse);
        let mut nodes = PublicNodes::new(&[b]).unwrap();
        assert!(matches!(NodeRpc::request(&mut nodes, "submitpayment", json!({})), Err(CallFailure::Answer(_))));
        tb.join().unwrap();
    }

    /// A fake node: blocks of 2 reward notes, final up to 290. `refuse`: it answers no
    /// witness request.
    struct Chain {
        calls: Vec<(String, Value)>,
        third: bool,
        refuse: bool,
    }

    fn note(h: u64, i: u8) -> [u8; 64] {
        let mut c = [i; 64];
        c[..8].copy_from_slice(&h.to_be_bytes());
        c
    }

    impl NodeRpc for Chain {
        fn call(&mut self, method: &str, p: Value) -> Result<Value, WalletError> {
            self.calls.push((method.to_string(), p.clone()));
            match method {
                "getanchors" => Ok(json!({"anchors": [{"height": 290}]})),
                "getblocks" => {
                    let (from, count) = (p["from"].as_u64().unwrap(), p["count"].as_u64().unwrap());
                    assert!(from + count - 1 <= 290, "only final blocks");
                    let blocks: Vec<Value> = (from..from + count)
                        .map(|h| {
                            json!({"height": h, "id": hex::encode([h as u8; 64]), "parent": hex::encode([0u8; 64]),
                                "reward_outputs": [hex::encode(note(h, 1)), hex::encode(note(h, 2))], "reward_openings": []})
                        })
                        .collect();
                    Ok(json!({"tip_height": 300, "blocks": blocks}))
                }
                "getspendwitness" if self.refuse => Err(WalletError::Node("try again".into())),
                "getspendwitness" => {
                    let list = p["commitments"].as_array().unwrap();
                    let inputs: Vec<Value> = list.iter().map(|c| json!({"commitment": c, "note_path": {}, "origin": {}})).collect();
                    Ok(json!({"anchor_height": p["anchor_height"], "inputs": inputs}))
                }
                _ => Err(WalletError::Node("unknown method".into())),
            }
        }

        fn third_party(&self) -> bool {
            self.third
        }
    }

    fn requested(node: &Chain) -> Vec<Vec<String>> {
        let sets = node.calls.iter().filter(|(m, _)| m == "getspendwitness");
        sets.map(|(_, p)| p["commitments"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect()).collect()
    }

    #[test]
    fn the_same_inputs_are_always_asked_for_in_the_same_set() {
        let a = [RealInput { commitment: note(100, 1), height: 100, reward: true }];
        let b = [RealInput { commitment: note(200, 2), height: 200, reward: true }];
        let sets = WitnessSets::default();
        // A node that lets the request fail, hoping for a second, different set.
        let mut hostile = Chain { calls: vec![], third: true, refuse: true };
        assert!(spend_witness_kept(&mut hostile, &a, &sets).is_err());
        let first = requested(&hostile);
        assert_eq!((first.len(), first[0].len(), sets.len()), (1, WITNESS_SET, 1));
        assert!(spend_witness_kept(&mut hostile, &a, &sets).is_err());
        assert_eq!(requested(&hostile), vec![first[0].clone(), first[0].clone()]);
        // The retry downloads no windows either: nothing new to compare.
        let downloads = hostile.calls.iter().filter(|(m, _)| m == "getblocks").count();
        assert_eq!(downloads, WITNESS_SET);

        // After a restart (the wallet file read back) and against another node: the same set.
        let sets: WitnessSets = serde_json::from_str(&serde_json::to_string(&sets).unwrap()).unwrap();
        let mut other = Chain { calls: vec![], third: true, refuse: false };
        spend_witness_kept(&mut other, &a, &sets).unwrap();
        assert_eq!(requested(&other), vec![first[0].clone()]);
        assert!(other.calls.iter().all(|(m, _)| m != "getblocks"));

        // Other inputs have a set of their own; one that is spent for good is forgotten.
        spend_witness_kept(&mut other, &b, &sets).unwrap();
        assert_eq!(sets.len(), 2);
        assert_ne!(requested(&other)[1], first[0]);
        let spent = hex::encode(note(100, 1));
        sets.forget_spent(|c| c == spent);
        assert_eq!((sets.len(), sets.get(&[spent]).is_none(), sets.get(&[hex::encode(note(200, 2))]).is_some()), (1, true, true));

        // Without a kept set every call draws again (what the wallet no longer does).
        let mut plain = Chain { calls: vec![], third: true, refuse: false };
        spend_witness(&mut plain, &a).unwrap();
        spend_witness(&mut plain, &a).unwrap();
        assert_ne!(requested(&plain)[0], requested(&plain)[1]);
        // The own node is asked plainly and nothing is kept.
        let sets = WitnessSets::default();
        let mut own = Chain { calls: vec![], third: false, refuse: false };
        spend_witness_kept(&mut own, &a, &sets).unwrap();
        assert!(sets.is_empty());
    }

    #[test]
    fn decoys_hide_the_real_notes() {
        let real = vec![RealInput { commitment: note(100, 1), height: 100, reward: true }, RealInput { commitment: note(250, 2), height: 250, reward: true }];
        let mut node = Chain { calls: vec![], third: true, refuse: false };
        let w = spend_witness(&mut node, &real).unwrap();
        // The answer is for the real notes only, in order.
        let got: Vec<&str> = w["inputs"].as_array().unwrap().iter().map(|i| i["commitment"].as_str().unwrap()).collect();
        assert_eq!(got, vec![hex::encode(note(100, 1)), hex::encode(note(250, 2))]);
        // The node saw 8 distinct commitments, the real ones among them, under the anchor.
        let (_, req) = node.calls.iter().find(|(m, _)| m == "getspendwitness").unwrap();
        let set: Vec<&str> = req["commitments"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()).collect();
        assert_eq!(set.len(), WITNESS_SET);
        let mut unique = set.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), WITNESS_SET);
        assert!(set.contains(&hex::encode(note(100, 1)).as_str()) && set.contains(&hex::encode(note(250, 2)).as_str()));
        assert_eq!(req["anchor_height"], 290);
        // A window around each real note was downloaded like the decoy windows.
        let windows: Vec<(u64, u64)> = node.calls.iter().filter(|(m, _)| m == "getblocks").map(|(_, p)| (p["from"].as_u64().unwrap(), p["count"].as_u64().unwrap())).collect();
        for r in &real {
            assert!(windows.iter().any(|(f, c)| *f <= r.height && r.height < f + c), "window around {}", r.height);
        }
        assert!(windows.iter().all(|(_, c)| *c <= DECOY_WINDOW));
        assert_eq!(windows.len(), WITNESS_SET, "one window per commitment (every window here has reward notes)");

        // The real notes' positions in the request vary.
        let mut positions = BTreeMap::new();
        for _ in 0..40 {
            let mut node = Chain { calls: vec![], third: true, refuse: false };
            spend_witness(&mut node, &real[..1]).unwrap();
            let (_, req) = node.calls.iter().find(|(m, _)| m == "getspendwitness").unwrap();
            let pos = req["commitments"].as_array().unwrap().iter().position(|c| c.as_str() == Some(&hex::encode(note(100, 1)))).unwrap();
            *positions.entry(pos).or_insert(0) += 1;
        }
        assert!(positions.len() >= 3, "shuffled: {positions:?}");

        // A note above the anchor is not named at all.
        let mut node = Chain { calls: vec![], third: true, refuse: false };
        let late = [RealInput { commitment: note(295, 1), height: 295, reward: true }];
        assert!(spend_witness(&mut node, &late).unwrap_err().to_string().contains("final anchor"));
        assert!(node.calls.iter().all(|(m, _)| m != "getspendwitness"));

        // The own node gets the plain request.
        let mut own = Chain { calls: vec![], third: false, refuse: false };
        spend_witness(&mut own, &real).unwrap();
        assert_eq!(own.calls.len(), 1);
        assert_eq!(own.calls[0].1, json!({"commitments": [hex::encode(note(100, 1)), hex::encode(note(250, 2))]}));
    }
}
