//! Talking to z0d: the RPC transport, response parsing and `sync`.
//!
//! The wallet is node-backed: it trusts its own node (local, authenticated by the RPC bearer
//! token) for block validity and the best chain, and checks only what it can on its own (chain
//! id, block linkage, each of its notes recomputing to the published commitment). In light
//! mode ([`crate::light`]) the node is a public one (`z0d --public-rpc`, over https): the same
//! calls without a token, with failover across a list of nodes.

use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::scan::{hex64, Apply, ScanBlock};
use crate::{Wallet, WalletError};

/// Blocks requested per `getblocks` call (the node's maximum).
pub const BATCH: u64 = 500;
/// Chain changes tolerated during one sync before giving up.
const MAX_RESTARTS: u32 = 16;

/// A JSON-RPC transport to z0d: returns the `result` member or the node's `error`.
pub trait NodeRpc {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError>;

    /// Whether the node is a third party (a public node, [`crate::light`]): the wallet then
    /// hides the notes it is about to spend among decoys when it asks for their witness paths.
    /// False for the user's own node. Wrappers must forward it.
    fn third_party(&self) -> bool {
        false
    }

    /// As [`Self::call`], telling how it failed. What matters to a submission is
    /// [`CallFailure::Lost`]: the request went out and the node may have acted on it. A
    /// transport that cannot tell reports every error as the node's answer. Wrappers must
    /// forward it.
    fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
        self.call(method, params).map_err(CallFailure::Answer)
    }

    /// Public nodes with the network's rules: [`sync`] then follows the header chain itself
    /// on every one of them ([`crate::headers::light_sync`]). `None`: the node is trusted
    /// for the chain. Wrappers must forward it.
    fn verified(&mut self) -> Option<crate::headers::Verified<'_>> {
        None
    }
}

/// How one request to a node failed.
#[derive(Debug)]
pub enum CallFailure {
    /// The node was not reached, timed out, refused the request for load (HTTP 429, 502, 503,
    /// 503) or for its token (401): it did not act on the request, another node may do.
    Unreachable(String),
    /// The request went out and no usable answer came back (timeout, connection lost, a
    /// gateway error, an answer that is not z0d's): the node may have acted on it.
    Lost(String),
    /// The node answered with an error of its own (`{"error": ...}`).
    Answer(WalletError),
}

/// Overall timeout of `submitpayment` (it uploads a hex proof the node verifies before it
/// answers) and, on the user's own node, of every call.
pub const SUBMIT_TIMEOUT: Duration = Duration::from_secs(900);
/// Overall timeout of every other call to a public node (so a stuck one is left quickly).
pub const PUBLIC_CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest answer read from a public node (a `getblocks` answer is at most 16 MiB of
/// statements, hex-encoded, plus the blocks).
pub const PUBLIC_MAX_RESPONSE: u64 = 96 * 1024 * 1024;

/// Blocking HTTP(S) client for z0d's RPC (`Authorization: Bearer <token>` when there is a token).
#[derive(Clone)]
pub struct HttpNode {
    url: String,
    token: Zeroizing<String>,
    agent: ureq::Agent,
    call_timeout: Duration,
    max_response: u64,
}

impl HttpNode {
    pub fn new(url: &str, token: &str) -> Self {
        // Long overall timeout: `submitpayment` uploads a ~130 MB hex proof and the node
        // verifies it before answering.
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout(SUBMIT_TIMEOUT).build();
        let url = if url.contains("://") { url.to_string() } else { format!("http://{url}") };
        Self { url, token: Zeroizing::new(token.trim().to_string()), agent, call_timeout: SUBMIT_TIMEOUT, max_response: u64::MAX }
    }

    /// A client for a public node's light-wallet RPC (`z0d --public-rpc`, usually behind
    /// https): no token, [`PUBLIC_CALL_TIMEOUT`] per call (except submissions), answers
    /// bounded by [`PUBLIC_MAX_RESPONSE`].
    pub fn public(url: &str) -> Self {
        let mut n = Self::new(url, "");
        n.call_timeout = PUBLIC_CALL_TIMEOUT;
        n.max_response = PUBLIC_MAX_RESPONSE;
        n
    }

    /// The same client with `timeout` for every call except submissions.
    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.call_timeout = timeout;
        self
    }

    /// Read the token from z0d's `rpc-token` file.
    pub fn from_token_file(url: &str, token_file: &Path) -> Result<Self, WalletError> {
        let token = Zeroizing::new(std::fs::read_to_string(token_file)?);
        Ok(Self::new(url, &token))
    }

    /// The node's URL (with its scheme).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// One request, telling a node that could not serve it ([`CallFailure::Unreachable`]) from
    /// the node's own error ([`CallFailure::Answer`]).
    pub fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
        let timeout = if method.starts_with("submit") { SUBMIT_TIMEOUT } else { self.call_timeout };
        let mut req = self.agent.post(&self.url).timeout(timeout);
        if !self.token.is_empty() {
            let auth = Zeroizing::new(format!("Bearer {}", &*self.token));
            req = req.set("Authorization", &auth);
        }
        let read = |r: ureq::Response, max: u64| -> Result<Value, String> {
            let mut body = Vec::new();
            std::io::Read::read_to_end(&mut std::io::Read::take(r.into_reader(), max.saturating_add(1)), &mut body).map_err(|e| e.to_string())?;
            if body.len() as u64 > max {
                return Err("answer too large".into());
            }
            serde_json::from_slice(&body).map_err(|e| e.to_string())
        };
        let v: Value = match req.send_json(json!({"method": method, "params": params})) {
            Ok(r) => read(r, self.max_response).map_err(|e| CallFailure::Lost(format!("bad response: {e}")))?,
            Err(ureq::Error::Status(401, _)) => return Err(CallFailure::Unreachable("unauthorized (check the RPC token file)".into())),
            Err(ureq::Error::Status(code @ (429 | 502 | 503 | 504), r)) => {
                let why = read(r, 64 * 1024).ok().and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string)).unwrap_or_default();
                let m = format!("{} is busy (HTTP {code}{}{why})", self.url, if why.is_empty() { "" } else { ": " });
                // 429 and 503 refuse before the node works; a gateway's 502 or 504 can hide its answer.
                return Err(if matches!(code, 429 | 503) { CallFailure::Unreachable(m) } else { CallFailure::Lost(m) });
            }
            Err(ureq::Error::Status(code, r)) => read(r, self.max_response.min(64 * 1024 * 1024)).map_err(|_| CallFailure::Lost(format!("HTTP {code}")))?,
            Err(ureq::Error::Transport(t)) => {
                use ureq::ErrorKind::{ConnectionFailed, Dns, InsecureRequestHttpsOnly, InvalidProxyUrl, InvalidUrl, ProxyConnect, ProxyUnauthorized, UnknownScheme};
                let m = format!("cannot reach {}: {}", self.url, t.kind());
                // These fail before a byte of the request leaves.
                let unsent = matches!(t.kind(), ConnectionFailed | Dns | InsecureRequestHttpsOnly | InvalidProxyUrl | InvalidUrl | ProxyConnect | ProxyUnauthorized | UnknownScheme);
                return Err(if unsent { CallFailure::Unreachable(m) } else { CallFailure::Lost(m) });
            }
        };
        if v.get("error").is_none() && v.get("result").is_none() {
            return Err(CallFailure::Lost(format!("{} did not answer like z0d", self.url)));
        }
        unwrap_response(v).map_err(CallFailure::Answer)
    }
}

/// Unwrap a z0d response envelope `{"result": ...}` / `{"error": ...}`.
pub fn unwrap_response(v: Value) -> Result<Value, WalletError> {
    if let Some(e) = v.get("error") {
        return Err(WalletError::Node(e.as_str().map_or_else(|| e.to_string(), str::to_string)));
    }
    v.get("result").cloned().ok_or_else(|| WalletError::Node("response without result".into()))
}

impl NodeRpc for HttpNode {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        HttpNode::request(self, method, params).map_err(CallFailure::into_error)
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
        HttpNode::request(self, method, params)
    }
}

impl CallFailure {
    /// The error [`NodeRpc::call`] reports for this failure.
    pub fn into_error(self) -> WalletError {
        match self {
            Self::Unreachable(m) | Self::Lost(m) => WalletError::Node(m),
            Self::Answer(e) => e,
        }
    }
}

impl<T: NodeRpc + ?Sized> NodeRpc for Box<T> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        (**self).call(method, params)
    }

    fn third_party(&self) -> bool {
        (**self).third_party()
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
        (**self).request(method, params)
    }

    fn verified(&mut self) -> Option<crate::headers::Verified<'_>> {
        (**self).verified()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    pub network: String,
    pub chain_id: [u8; 32],
    pub protocol_version: u32,
    pub height: u64,
    /// Whether the node verifies (accepts) private payments. False on older nodes.
    pub payments: bool,
    /// The latest final stake checkpoint; 0 while none is final.
    pub finalized_height: u64,
    /// The newest height a payment may anchor at (a note at or below it can be spent).
    pub anchor_height: u64,
    pub payment_window: u64,
    pub anchor_window: u64,
    /// The chain's validation tag, if the node reports it.
    pub validation_tag: Option<[u8; 32]>,
    /// The chain's note version (3: subaddress tags, burns and the address registry). A node
    /// that does not report it is taken to run version 3 on main and test, version 2 elsewhere.
    pub note_version: u16,
    /// Atoms burned per registered address; `None`: this chain has no address registry.
    pub registry_burn: Option<u64>,
    /// First height that may carry registrations (with `registry_burn`).
    pub registry_activation: u64,
    /// The chain's fee floor as (atoms per payment, atoms per input and per output); `None`:
    /// no floor.
    pub fee_floor: Option<(u64, u64)>,
    /// The chain's genesis time; 0 when the node does not report it.
    pub genesis_time: u64,
}

impl NodeInfo {
    /// The fee floor of a payment with this shape (0 on a chain without one). The floor is
    /// burned. A floor above [`MAX_FEE_FLOOR`] is refused: the node is not trusted with more.
    pub fn fee_floor_of(&self, inputs: usize, outputs: usize) -> Result<u64, WalletError> {
        let Some((base, per_item)) = self.fee_floor else { return Ok(0) };
        per_item
            .checked_mul((inputs + outputs) as u64)
            .and_then(|n| n.checked_add(base))
            .filter(|floor| *floor <= MAX_FEE_FLOOR)
            .ok_or_else(|| WalletError::Node(format!("the node reports a fee floor above {} atoms for one payment; not paying it", MAX_FEE_FLOOR)))
    }
}

/// The largest fee floor of one payment this wallet pays on a node's word: 0.1 Z0.
pub const MAX_FEE_FLOOR: u64 = crate::ATOMS_PER_COIN / 10;

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value, WalletError> {
    v.get(k).ok_or_else(|| WalletError::Format(format!("node response: missing {k}")))
}

fn u64_field(v: &Value, k: &str) -> Result<u64, WalletError> {
    field(v, k)?.as_u64().ok_or_else(|| WalletError::Format(format!("node response: {k} is not a number")))
}

fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str, WalletError> {
    field(v, k)?.as_str().ok_or_else(|| WalletError::Format(format!("node response: {k} is not a string")))
}

pub fn node_info(rpc: &mut dyn NodeRpc) -> Result<NodeInfo, WalletError> {
    let v = rpc.call("getinfo", json!({}))?;
    let chain_id = hex::decode(str_field(&v, "chain_id")?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| WalletError::Format("node response: chain_id".into()))?;
    let opt_u64 = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let network = str_field(&v, "network")?.to_string();
    let default_version = if mainnet_rules(&network) { MAIN_NOTE_VERSION } else { 2 };
    Ok(NodeInfo {
        note_version: v.get("note_version").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(default_version),
        network,
        chain_id,
        protocol_version: u32::try_from(u64_field(&v, "protocol_version")?).map_err(|_| WalletError::Format("protocol_version".into()))?,
        height: u64_field(&v, "height")?,
        payments: v.get("payments").and_then(Value::as_bool).unwrap_or(false),
        finalized_height: opt_u64("finalized_height"),
        anchor_height: v.get("anchor_height").and_then(Value::as_u64).unwrap_or(opt_u64("finalized_height")),
        payment_window: opt_u64("payment_window"),
        anchor_window: opt_u64("anchor_window"),
        validation_tag: v.get("validation_tag").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok()),
        registry_burn: v.get("registry").and_then(|r| r.get("burn")).and_then(Value::as_u64),
        registry_activation: v.get("registry").and_then(|r| r.get("activation_height")).and_then(Value::as_u64).unwrap_or(0),
        fee_floor: v.get("fee_floor").and_then(|f| Some((f.get("base")?.as_u64()?, f.get("per_item")?.as_u64()?))),
        genesis_time: opt_u64("genesis_time"),
    })
}

/// What a new wallet for the node's chain needs to know: the note version (`getinfo`) and, on a
/// note version 3 chain, the kind of the owner key binding its address carries. On main and test
/// that is the form the rules fix ([`MAIN_PAYMENT_KIND`]), never what the node lists: the node is
/// only asked whether an active suite still proves that binding, and one that lists active
/// suites none of which does is an error. On a dev chain it is the newest active `pa2-d2...`
/// suite (the binding then comes from `pa2-prover binding --kind <kind>`,
/// [`crate::prover::owner_binding`]), else `SHA3-512(pk)`.
pub fn capability_form(rpc: &mut dyn NodeRpc) -> Result<(u16, Option<String>), WalletError> {
    let info = node_info(rpc)?;
    form_of(&info, rpc)
}

/// Suite kinds that prove the main owner binding (the d2 binding of the v3 note relation).
pub fn proves_main_binding(kind: &str) -> bool {
    kind.starts_with("pa2-d2")
}

fn form_of(info: &NodeInfo, rpc: &mut dyn NodeRpc) -> Result<(u16, Option<String>), WalletError> {
    if info.note_version != 3 {
        return Ok((info.note_version, None));
    }
    let suites = rpc.call("getpaymentsuites", json!({})).unwrap_or(Value::Null);
    let active: Vec<&Value> = suites
        .get("suites")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|s| s.get("active_next").and_then(Value::as_bool) == Some(true))
        .collect();
    if mainnet_rules(&info.network) {
        let kinds: Vec<&str> = active.iter().filter_map(|s| s.get("kind").and_then(Value::as_str)).collect();
        if !active.is_empty() && !kinds.iter().any(|k| proves_main_binding(k)) {
            return Err(WalletError::Format(format!(
                "the node lists no active payment suite that proves the {MAIN_PAYMENT_KIND} owner binding (active: {}). \
                 Refused: this release cannot make the address these words have on {}; use a release that knows the new suite",
                if kinds.is_empty() { "unnamed".to_string() } else { kinds.join(", ") },
                info.network
            )));
        }
        return Ok((MAIN_NOTE_VERSION, Some(MAIN_PAYMENT_KIND.to_string())));
    }
    let kind = active
        .into_iter()
        .max_by_key(|s| s.get("suite").and_then(Value::as_u64).unwrap_or(0))
        .and_then(|s| s.get("kind").and_then(Value::as_str))
        .filter(|k| proves_main_binding(k))
        .map(str::to_string);
    Ok((3, kind))
}

/// Networks under mainnet rules (z0-node `profile::rules`): main and every `z0-test...`.
pub fn mainnet_rules(network: &str) -> bool {
    matches!(network, "z0" | "z0-main" | "z0-mainnet") || network.starts_with("z0-test")
}

/// The address form mainnet rules fix: note version 3 with the owner binding of payment suite
/// 2, `pa2-d2-pqzk`. Every later payment suite of main proves the same note relation and
/// binding (docs/payments.md); a new binding is a new note version, never a new value here.
pub const MAIN_NOTE_VERSION: u16 = 3;
pub const MAIN_PAYMENT_KIND: &str = "pa2-d2-pqzk";

/// The address form of a new wallet for `network`, as [`capability_form`]: from the node when
/// one answers, else the form mainnet rules fix on main and test, else note version 2 (dev).
/// A node of another network, or one that reports another note version than the rules of
/// `network`, is an error.
pub fn new_wallet_form(network: &str, rpc: Option<&mut dyn NodeRpc>) -> Result<(u16, Option<String>), WalletError> {
    let rules = mainnet_rules(network);
    let builtin = if rules { (MAIN_NOTE_VERSION, Some(MAIN_PAYMENT_KIND.to_string())) } else { (2, None) };
    let Some(rpc) = rpc else { return Ok(builtin) };
    let Ok(info) = node_info(rpc) else { return Ok(builtin) };
    if info.network != network {
        return Err(WalletError::Format(format!("the node is on network {}, not {network}", info.network)));
    }
    let form = form_of(&info, rpc)?;
    if rules && form.0 != MAIN_NOTE_VERSION {
        return Err(WalletError::Format(format!("the node reports note version {} for {network}, which runs note version {MAIN_NOTE_VERSION}", form.0)));
    }
    Ok(form)
}

/// On a note version 3 chain whose payment suite is a `pa2-d2...` kind, give `wallet` the d2
/// owner binder of the payment-air prover `pa2_prover` (`None`: the `Z0_PA2_PROVER`
/// environment variable). A wallet with a d2-bound capability needs it for its staking claims
/// ([`crate::stake::ClaimForm::D2`]). Returns whether the wallet has a binder.
pub fn attach_owner_binder(wallet: &mut crate::Wallet, rpc: &mut dyn NodeRpc, pa2_prover: Option<&std::path::Path>) -> Result<bool, WalletError> {
    if wallet.owner_binder().is_some() {
        return Ok(true);
    }
    let Some(exe) = pa2_prover.map(std::path::Path::to_path_buf).or_else(crate::prover::find_pa2_prover) else {
        return Ok(false);
    };
    let kind = match wallet.address_form() {
        Some(f) => f.binding.clone(),
        None => capability_form(rpc)?.1,
    };
    let Some(kind) = kind else { return Ok(false) };
    wallet.set_owner_binder(crate::OwnerBinder::prover(exe, kind));
    Ok(true)
}

/// Parse one `getblocks` result: (node tip height, blocks).
pub fn parse_blocks(v: &Value) -> Result<(u64, Vec<ScanBlock>), WalletError> {
    let tip_height = u64_field(v, "tip_height")?;
    let list = field(v, "blocks")?.as_array().ok_or_else(|| WalletError::Format("blocks is not an array".into()))?;
    let hex_list = |b: &Value, k: &str| -> Result<Vec<Vec<u8>>, WalletError> {
        field(b, k)?
            .as_array()
            .ok_or_else(|| WalletError::Format(format!("{k} is not an array")))?
            .iter()
            .map(|x| x.as_str().and_then(|s| hex::decode(s).ok()).ok_or_else(|| WalletError::Format(format!("{k}: bad hex"))))
            .collect()
    };
    let mut out = Vec::with_capacity(list.len());
    for b in list {
        let reward_outputs = hex_list(b, "reward_outputs")?
            .into_iter()
            .map(|o| o.try_into().map_err(|_| WalletError::Format("reward output: expected 64 bytes".into())))
            .collect::<Result<Vec<[u8; 64]>, _>>()?;
        out.push(ScanBlock {
            height: u64_field(b, "height")?,
            id: hex64(str_field(b, "id")?, "id")?,
            parent: hex64(str_field(b, "parent")?, "parent")?,
            reward_outputs,
            reward_openings: hex_list(b, "reward_openings")?,
            // Absent on nodes without the `statements` option.
            payment_statements: if b.get("payment_statements").is_some_and(Value::is_array) { hex_list(b, "payment_statements")? } else { Vec::new() },
            stake_statements: match b.get("stake_statements").and_then(Value::as_array) {
                None => Vec::new(),
                Some(list) => list
                    .iter()
                    .map(|t| {
                        let kind = t.get("kind").and_then(Value::as_str).and_then(z0_ledger::StakeKind::from_name).map_or(0, |k| k as u8);
                        let raw = t.get("statement").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).ok_or_else(|| WalletError::Format("stake statement: bad hex".into()))?;
                        Ok((kind, raw))
                    })
                    .collect::<Result<Vec<_>, WalletError>>()?,
            },
        });
    }
    Ok((tip_height, out))
}

/// Best-chain blocks `from..` (at most `count`), with their payment statements.
pub fn get_blocks(rpc: &mut dyn NodeRpc, from: u64, count: u64) -> Result<(u64, Vec<ScanBlock>), WalletError> {
    get_blocks_with(rpc, from, count, true)
}

fn get_blocks_with(rpc: &mut dyn NodeRpc, from: u64, count: u64, statements: bool) -> Result<(u64, Vec<ScanBlock>), WalletError> {
    let (tip, blocks) = parse_blocks(&rpc.call("getblocks", json!({"from": from, "count": count, "statements": statements}))?)?;
    // The node must answer exactly the window asked for, in order.
    for (i, b) in blocks.iter().enumerate() {
        if b.height != from + i as u64 {
            return Err(WalletError::Format("getblocks returned blocks out of order".into()));
        }
    }
    Ok((tip, blocks))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Node tip height at the end of the sync.
    pub tip_height: u64,
    pub scanned_blocks: u64,
    pub new_notes: usize,
    /// Openings with our capability that did not match their commitment (ignored).
    pub forged_ignored: usize,
    /// Blocks unwound because the node's best chain changed.
    pub rewound_blocks: u64,
    /// Our notes seen spent in the scanned blocks.
    pub spent_notes: usize,
    /// Pending sends that expired unmined (their notes are spendable again).
    pub expired_pending: usize,
    /// Pending sends now mined at or below the finalized height (done).
    pub completed_pending: usize,
    /// Whether the wallet checked the header chain itself (light mode with the network's
    /// rules). False: the node was trusted for the chain.
    pub verified: bool,
    /// The wallet held data of an earlier chain of the network and dropped it.
    pub new_chain: bool,
    /// What the user should know: nodes that disagree, lag or served bad data, a public
    /// node used without header checks.
    pub warnings: Vec<String>,
    /// The sync stopped at its time limit below the node's tip; the next one goes on from there.
    pub partial: bool,
}

/// The capabilities reward notes of this wallet may pay: the primary address and the
/// subaddresses (a note version 3 wallet has one capability, its subaddresses are tags).
pub(crate) fn owned_capabilities(wallet: &Wallet) -> Vec<(u32, Vec<u8>)> {
    std::iter::once(0)
        .chain(wallet.addresses().iter().map(|a| a.index))
        .filter(|i| *i == 0 || !wallet.is_tagged())
        .filter_map(|i| wallet.address_capability(i).map(|c| (i, c)))
        .collect()
}

/// Unix seconds of this computer's clock.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The warning of a sync through a public node whose chain was not checked.
pub const UNVERIFIED_NODE: &str = "the public node was not checked: without the network's rules file this wallet takes the node's word for balances and confirmations";

/// The node's tip and the ids of its best-chain blocks `lo..=hi` (fewer above its tip). An
/// answer cut short for size is continued; a block below the tip that the node does not serve
/// is an error.
fn chain_ids(rpc: &mut dyn NodeRpc, lo: u64, hi: u64) -> Result<(u64, Vec<(u64, [u8; 64])>), WalletError> {
    let (mut tip, mut ids, mut from) = (0, Vec::new(), lo);
    while from <= hi {
        let (t, blocks) = get_blocks_with(rpc, from, hi - from + 1, false)?;
        tip = t;
        if blocks.is_empty() {
            if from > t {
                break;
            }
            return Err(WalletError::Node(format!("the node did not serve block {from} below its tip {t} (missing or damaged block data); the wallet was not changed")));
        }
        ids.extend(blocks.iter().take((hi - from + 1) as usize).map(|b| (b.height, b.id)));
        from += blocks.len() as u64;
    }
    Ok((tip, ids))
}

fn node_behind(tip: u64, scanned: u64) -> WalletError {
    WalletError::Node(format!("the node is syncing: it is at height {tip}, this wallet has scanned to {scanned}; the wallet was not changed"))
}

fn below_finality(common: u64, finalized: u64) -> WalletError {
    WalletError::Node(format!(
        "the node's chain leaves this wallet's below the finalized height {finalized} (last common block {common}): the node is on another chain or has damaged data; the wallet was not changed"
    ))
}

/// Fastest the chain can grow: three families, each at least 30 s between its blocks.
const MIN_SECONDS_PER_BLOCK: u64 = 10;

/// Whether the scan state belongs to an earlier chain of the same network, one that was
/// started again from a new genesis. A state that knows its genesis time compares it; an older
/// state without one is on another chain when the node's chain is too young to have reached
/// the scanned height.
pub(crate) fn on_another_chain(scan: &crate::scan::ScanState, genesis_time: u64, now: u64) -> bool {
    let Some(cursor) = scan.cursor() else { return false };
    if genesis_time == 0 {
        return false;
    }
    if scan.genesis_time != 0 {
        return scan.genesis_time != genesis_time;
    }
    let reachable = now.saturating_sub(genesis_time).saturating_add(600) / MIN_SECONDS_PER_BLOCK;
    cursor.height > reachable
}

/// Rewind the scan state to the highest block it shares with the node's best chain. Only a
/// block id that differs from the scanned one moves the wallet back, and never below the
/// finalized height: a node that is behind or has gaps changes nothing.
fn rewind_to_common(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, finalized: u64, report: &mut SyncReport) -> Result<(), WalletError> {
    let Some(cursor) = wallet.scan().cursor().cloned() else { return Ok(()) };
    let oldest = wallet.scan().oldest().unwrap_or(0);
    let floor = wallet.scan().finalized.max(finalized).min(cursor.height);
    let mut hi = cursor.height;
    let (mut node_tip, mut diverged) = (None, false);
    loop {
        let lo = hi.saturating_sub(BATCH - 1).max(oldest);
        let (tip, ids) = chain_ids(rpc, lo, hi)?;
        let tip = *node_tip.get_or_insert(tip);
        let scan = wallet.scan();
        let common = ids.iter().rev().find(|(h, id)| scan.id_at(*h) == Some(hex::encode(id).as_str())).map(|(h, _)| *h);
        diverged |= ids.iter().any(|(h, id)| common.is_none_or(|c| *h > c) && scan.id_at(*h).is_some_and(|ours| ours != hex::encode(id)));
        match common {
            Some(h) if h == cursor.height => return Ok(()),
            Some(_) if !diverged => return Err(node_behind(tip, cursor.height)),
            Some(h) if h < floor => return Err(below_finality(h, floor)),
            Some(h) => {
                report.rewound_blocks += wallet.scan_mut().rewind_to(h);
                return Ok(());
            }
            None if lo > oldest => hi = lo - 1,
            None if !diverged => return Err(node_behind(tip, cursor.height)),
            None if floor > 0 => return Err(below_finality(oldest.saturating_sub(1), floor)),
            None => {
                // No finality and nothing retained is on the node's chain: rescan from genesis.
                report.rewound_blocks += wallet.scan().next_height();
                wallet.scan_mut().reset();
                return Ok(());
            }
        }
    }
}

/// Bring the wallet's scan state up to the node's best tip. The caller saves the wallet.
pub fn sync(wallet: &mut Wallet, rpc: &mut dyn NodeRpc) -> Result<SyncReport, WalletError> {
    sync_until(wallet, rpc, None)
}

/// [`sync`], stopping once `until` has passed (the report is then `partial`). A long catch-up
/// so leaves room for other work in between; what was scanned is kept.
pub fn sync_until(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, until: Option<std::time::Instant>) -> Result<SyncReport, WalletError> {
    if let Some(mut v) = rpc.verified() {
        // Rules of another network check nothing of this wallet's chain.
        if v.rules.chain_id == wallet.chain_id() {
            return crate::headers::light_sync_until(wallet, &mut v.servers, v.rules, now_unix(), until);
        }
    }
    let info = node_info(rpc)?;
    if info.chain_id != wallet.chain_id() || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain {
            wallet: format!("{} (protocol {})", wallet.network(), wallet.protocol_version()),
            node: format!("{} (protocol {})", info.network, info.protocol_version),
        });
    }
    // Reward maturity follows the chain's emission profile: fixed by the name on main and test,
    // reported by the node on a dev network.
    let chain_timing = crate::ChainTiming::for_network(wallet.network()).unwrap_or_else(|| crate::ChainTiming::from_node(rpc));
    let mut report = SyncReport { tip_height: info.height, ..SyncReport::default() };
    if on_another_chain(wallet.scan(), info.genesis_time, now_unix()) {
        // The network started again from a new genesis: nothing scanned so far is on it.
        report.rewound_blocks += wallet.scan().next_height();
        wallet.scan_mut().start_new_chain(info.genesis_time);
        report.new_chain = true;
    }
    report.new_chain |= wallet.scan_mut().drop_before_genesis(info.genesis_time) > 0;
    if rpc.third_party() {
        report.warnings.push(UNVERIFIED_NODE.to_string());
    }
    if wallet.scan().cursor().is_none() && wallet.scan().created_unix > 0 {
        // A light sync was still looking for this wallet's first block.
        wallet.scan_mut().passed = 0;
    }
    let (chain_id, pv) = (wallet.chain_id(), wallet.protocol_version());
    // Rewards may pay the primary address or any subaddress (coinbase openings are public).
    let owned = owned_capabilities(wallet);
    let addresses: Vec<(u32, &[u8])> = owned.iter().map(|(i, c)| (*i, c.as_slice())).collect();
    let mut restarts = 0;
    'outer: loop {
        rewind_to_common(wallet, rpc, info.finalized_height, &mut report)?;
        loop {
            let from = wallet.scan().next_height();
            let (tip, blocks) = get_blocks(rpc, from, BATCH)?;
            report.tip_height = tip;
            if blocks.is_empty() {
                if from > tip {
                    break 'outer;
                }
                return Err(WalletError::Node(format!("node returned no block at height {from} below its tip {tip}")));
            }
            for b in &blocks {
                match wallet.scan_mut().apply_addresses(b, &addresses, chain_id, pv) {
                    Apply::Applied(s) => {
                        report.scanned_blocks += 1;
                        report.new_notes += s.new_notes;
                        report.forged_ignored += s.forged;
                        report.spent_notes += s.spent;
                    }
                    Apply::Mismatch => {
                        restarts += 1;
                        if restarts > MAX_RESTARTS {
                            return Err(WalletError::Node("best chain keeps changing during sync; try again".into()));
                        }
                        continue 'outer;
                    }
                }
            }
            if until.is_some_and(|t| std::time::Instant::now() >= t) && wallet.scan().next_height() <= tip {
                report.partial = true;
                break 'outer;
            }
        }
    }
    let scanned_tip = wallet.scan().cursor().map_or(0, |c| c.height);
    let scan = wallet.scan_mut();
    scan.finalized = info.finalized_height.min(scanned_tip);
    scan.anchor = info.anchor_height.min(scanned_tip);
    scan.reward_maturity = chain_timing.reward_maturity;
    if info.genesis_time != 0 {
        scan.genesis_time = info.genesis_time;
    }
    let (expired, completed) = scan.settle_pending(scanned_tip);
    report.expired_pending = expired;
    report.completed_pending = completed;
    Ok(report)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_restarted_chain_is_recognised() {
        let now = 2_000_000_000;
        let mut s = crate::scan::ScanState::default();
        assert!(!on_another_chain(&s, now - 3_600, now), "nothing scanned yet");
        s.recent.push(crate::scan::BlockRef { height: 16_780, id: "00".into() });
        // An older state without a genesis time: the node's chain is an hour old.
        assert!(on_another_chain(&s, now - 3_600, now));
        // The node's chain is old enough to be the same one, only behind.
        assert!(!on_another_chain(&s, now - 30 * 86_400, now));
        // A node that does not report its genesis time changes nothing.
        assert!(!on_another_chain(&s, 0, now));
        s.genesis_time = now - 30 * 86_400;
        assert!(!on_another_chain(&s, now - 30 * 86_400, now));
        assert!(on_another_chain(&s, now - 3_600, now));
    }

    #[test]
    fn every_stake_transaction_keeps_its_kind() {
        let kinds: Vec<z0_ledger::StakeKind> = (0..=u8::MAX).filter_map(z0_ledger::StakeKind::from_byte).collect();
        let list: Vec<Value> = kinds.iter().map(|k| json!({"kind": k.name(), "statement": "00"})).collect();
        let id = "00".repeat(64);
        let block = json!({"height": 1, "id": id, "parent": id, "reward_outputs": [], "reward_openings": [], "stake_statements": list});
        let (_, blocks) = parse_blocks(&json!({"tip_height": 1, "blocks": [block]})).unwrap();
        let read: Vec<u8> = blocks[0].stake_statements.iter().map(|(k, _)| *k).collect();
        assert_eq!(read, kinds.iter().map(|k| *k as u8).collect::<Vec<u8>>());
    }

    struct NoCalls;

    impl NodeRpc for NoCalls {
        fn call(&mut self, method: &str, _: Value) -> Result<Value, WalletError> {
            Err(WalletError::Node(format!("unexpected call {method}")))
        }
    }

    #[test]
    fn a_d2_bound_wallet_takes_its_owner_binder_from_the_given_prover() {
        use crate::{CapabilityForm, KdfParams, Wallet};
        let pass = b"correct horse battery";
        let binding = |_: &[u8]| -> Result<[u8; 64], WalletError> { Ok([9; 64]) };
        let (mut d2, _) = Wallet::create_with_phrase_as("z0-dev", pass, KdfParams::insecure_for_tests(), CapabilityForm::V3(Some(("pa2-d2", &binding)))).unwrap();
        assert!(d2.owner_binder().is_none());
        let exe = std::path::Path::new("pa2-prover");
        assert!(attach_owner_binder(&mut d2, &mut NoCalls, Some(exe)).unwrap());
        assert!(d2.owner_binder().is_some());
        // A wallet whose owner binding is SHA3-512 of its key needs none.
        let (mut plain, _) = Wallet::create_with_phrase_as("z0-dev", pass, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
        assert!(!attach_owner_binder(&mut plain, &mut NoCalls, Some(exe)).unwrap());
        assert!(plain.owner_binder().is_none());
    }

    /// A local port and what the peer behind it does with one request.
    pub(crate) fn peer(act: impl FnOnce(std::net::TcpStream) + Send + 'static) -> (String, std::thread::JoinHandle<()>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        (url, std::thread::spawn(move || act(l.accept().unwrap().0)))
    }

    pub(crate) fn read_request(s: &mut std::net::TcpStream) {
        use std::io::Read;
        let mut buf = [0u8; 4096];
        let mut seen = Vec::new();
        // Head and body: closing with bytes unread would reset the connection.
        loop {
            if let Some(head) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                let text = String::from_utf8_lossy(&seen[..head]).to_ascii_lowercase();
                let body = text.lines().find_map(|l| l.strip_prefix("content-length:")).map_or(0, |v| v.trim().parse::<usize>().unwrap());
                if seen.len() >= head + 4 + body {
                    return;
                }
            }
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0);
            seen.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn a_request_without_an_answer_is_told_from_one_never_sent() {
        use std::io::Write;
        // The node took the request and the connection dropped before any answer.
        let (url, t) = peer(|mut s| read_request(&mut s));
        assert!(matches!(HttpNode::new(&url, "t").request("submitpayment", json!({})), Err(CallFailure::Lost(_))));
        t.join().unwrap();
        // A gateway that lost the node behind it.
        let (url, t) = peer(|mut s| {
            read_request(&mut s);
            s.write_all(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        assert!(matches!(HttpNode::new(&url, "t").request("submitpayment", json!({})), Err(CallFailure::Lost(_))));
        t.join().unwrap();
        // Refused for load before any work, and the node's own refusal: both are answers.
        let (url, t) = peer(|mut s| {
            read_request(&mut s);
            s.write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        assert!(matches!(HttpNode::new(&url, "t").request("submitpayment", json!({})), Err(CallFailure::Unreachable(_))));
        t.join().unwrap();
        let (url, t) = peer(|mut s| {
            read_request(&mut s);
            let body = r#"{"error":"refused: bad proof"}"#;
            write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        assert!(matches!(HttpNode::new(&url, "t").request("submitpayment", json!({})), Err(CallFailure::Answer(WalletError::Node(m))) if m == "refused: bad proof"));
        t.join().unwrap();
        // Nobody listens: nothing was sent.
        // Port 1: an unprivileged test cannot listen there, so no parallel test takes it.
        let mut gone = HttpNode::new("http://127.0.0.1:1", "t");
        assert!(matches!(gone.request("submitpayment", json!({})), Err(CallFailure::Unreachable(m)) if m.contains("cannot reach")));
        // `call` reports all of them as node errors, as before.
        assert!(matches!(gone.call("getinfo", json!({})), Err(WalletError::Node(m)) if m.contains("cannot reach")));
    }

    use crate::KdfParams;
    use z0_ledger::issuance::SplitIssuance;

    /// An in-memory "node" whose best chain the test can replace. Like z0d it cuts an answer
    /// when the stored bytes of its blocks pass `budget` (a block counts 1, plus 1000 per
    /// payment), and stops at a block it cannot read (`missing`).
    #[derive(Default)]
    struct FakeNode {
        chain_id: [u8; 32],
        blocks: Vec<ScanBlock>,
        finalized: u64,
        budget: Option<u64>,
        missing: Option<u64>,
    }

    impl FakeNode {
        fn new(chain_id: [u8; 32], blocks: Vec<ScanBlock>) -> Self {
            Self { chain_id, blocks, ..Self::default() }
        }
    }

    impl NodeRpc for FakeNode {
        fn call(&mut self, method: &str, p: Value) -> Result<Value, WalletError> {
            let tip = self.blocks.len() - 1;
            match method {
                "getinfo" => Ok(json!({"network": "z0-dev", "chain_id": hex::encode(self.chain_id), "protocol_version": 1, "height": tip, "finalized_height": self.finalized})),
                "getblocks" => {
                    let (from, count) = (p["from"].as_u64().unwrap() as usize, p["count"].as_u64().unwrap() as usize);
                    let statements = p["statements"].as_bool() == Some(true);
                    let mut stored = 0;
                    let mut list: Vec<Value> = Vec::new();
                    for b in self.blocks.iter().skip(from).take(count) {
                        if self.missing == Some(b.height) {
                            break;
                        }
                        stored += 1 + 1000 * b.payment_statements.len() as u64;
                        if !list.is_empty() && self.budget.is_some_and(|max| stored > max) {
                            break;
                        }
                        let mut v = json!({"height": b.height, "id": hex::encode(b.id), "parent": hex::encode(b.parent),
                            "reward_outputs": b.reward_outputs.iter().map(hex::encode).collect::<Vec<_>>(),
                            "reward_openings": b.reward_openings.iter().map(hex::encode).collect::<Vec<_>>()});
                        if statements {
                            v["payment_statements"] = json!(b.payment_statements.iter().map(hex::encode).collect::<Vec<_>>());
                        }
                        list.push(v);
                    }
                    Ok(json!({"tip_height": tip, "blocks": list}))
                }
                _ => Err(WalletError::Node("unknown method".into())),
            }
        }
    }

    /// A payment with one output, `commitment`.
    fn payment(chain_id: [u8; 32], commitment: [u8; 64]) -> Vec<u8> {
        let to = z0_relation::WalletKeys::generate().unwrap().recipient_capability(chain_id).unwrap();
        let ctx = z0_relation::output_encryption_context(chain_id, 1, [0; 32], 0, &commitment).unwrap();
        let (envelope, _) = z0_crypto::seal_for_relation(to.recipient_public_key(), &ctx, b"note").unwrap();
        z0_relation::PaymentStatement {
            chain_id,
            protocol_version: 1,
            validation_tag: [0; 32],
            anchor: [0; 64],
            input_nullifiers: vec![[commitment[0]; 64]],
            outputs: vec![z0_relation::PaymentOutput { commitment, envelope }],
            native_fee: z0_core::Amount::from_atomic(0),
            attachment: None,
        }
        .canonical_bytes()
        .unwrap()
    }

    /// What `receive` records for a payment output it opened.
    fn payment_note(height: u64, block: &ScanBlock, commitment: [u8; 64], amount: u64) -> crate::scan::Note {
        crate::scan::Note {
            height,
            block_id: hex::encode(block.id),
            index: 0,
            role: crate::scan::NoteRole::Payment,
            amount,
            commitment: hex::encode(commitment),
            serial: String::new(),
            blinding: String::new(),
            opening: Some("00".into()),
            spent_height: None,
            key: None,
        }
    }

    fn wallet_and_chain(to: u64, pays: &[(u64, [u8; 64])]) -> (Wallet, Vec<ScanBlock>, Vec<u8>) {
        let w = Wallet::create("z0-dev", b"passphrase!", KdfParams::insecure_for_tests()).unwrap();
        let other = Wallet::create("z0-dev", b"passphrase!", KdfParams::insecure_for_tests()).unwrap();
        let (me, them) = (w.capability().to_vec(), other.capability().to_vec());
        let mut chain = build(w.chain_id(), 1, &[], to, &me, &them);
        for (h, c) in pays {
            chain[*h as usize].payment_statements.push(payment(w.chain_id(), *c));
        }
        (w, chain, them)
    }

    fn with_payment_notes(w: &mut Wallet, chain: &[ScanBlock], pays: &[(u64, [u8; 64])]) {
        for (h, c) in pays {
            let n = payment_note(*h, &chain[*h as usize], *c, 64);
            w.scan_mut().notes.push(n);
        }
    }

    #[test]
    fn an_answer_cut_by_size_is_not_a_reorg() {
        // The live failure: a window of 500 blocks with large payment blocks comes back cut
        // short, and the blocks it left out were taken as gone.
        let pays = [(1000, [3; 64]), (1100, [4; 64])];
        let (mut w, chain, _) = wallet_and_chain(1200, &pays);
        let mut node = FakeNode::new(w.chain_id(), chain.clone());
        sync(&mut w, &mut node).unwrap();
        with_payment_notes(&mut w, &chain, &pays);
        let before = w.scan().clone();
        node.budget = Some(1500);
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!(r.rewound_blocks, 0);
        assert_eq!(w.scan().notes, before.notes);
        assert_eq!(w.balance().total, before.notes.iter().map(|n| n.amount).sum::<u64>());
    }

    #[test]
    fn a_long_catch_up_goes_in_steps() {
        let (mut w, chain, _) = wallet_and_chain(1200, &[]);
        let mut node = FakeNode::new(w.chain_id(), chain.clone());
        let past = Some(std::time::Instant::now());
        let r = sync_until(&mut w, &mut node, past).unwrap();
        assert!(r.partial);
        assert!(w.scan().next_height() <= BATCH + 1);
        let mut steps = 1;
        while sync_until(&mut w, &mut node, past).unwrap().partial {
            steps += 1;
        }
        assert_eq!(steps, 2);
        assert_eq!(w.scan().next_height(), 1201);
        let mut whole = wallet_and_chain(1200, &[]).0;
        let r = sync_until(&mut whole, &mut node, None).unwrap();
        assert!(!r.partial);
        assert_eq!(whole.scan().next_height(), w.scan().next_height());
    }

    #[test]
    fn a_node_behind_the_wallet_changes_nothing() {
        let (mut w, chain, _) = wallet_and_chain(1200, &[]);
        let mut node = FakeNode::new(w.chain_id(), chain.clone());
        sync(&mut w, &mut node).unwrap();
        let before = w.scan().clone();
        // A node started from empty that has not caught up yet.
        for tip in [900, 100, 0] {
            node.blocks.truncate(tip + 1);
            let e = sync(&mut w, &mut node).unwrap_err().to_string();
            assert!(e.contains("syncing"), "{e}");
            assert_eq!(w.scan(), &before);
        }
    }

    #[test]
    fn missing_blocks_are_an_error_not_a_rewind() {
        let (mut w, chain, _) = wallet_and_chain(1200, &[]);
        let mut node = FakeNode::new(w.chain_id(), chain);
        sync(&mut w, &mut node).unwrap();
        let before = w.scan().clone();
        node.missing = Some(1000);
        let e = sync(&mut w, &mut node).unwrap_err().to_string();
        assert!(e.contains("1000"), "{e}");
        assert_eq!(w.scan(), &before);
    }

    #[test]
    fn a_fork_below_the_finalized_height_is_refused() {
        let (mut w, chain, them) = wallet_and_chain(1200, &[]);
        let me = w.capability().to_vec();
        let mut node = FakeNode::new(w.chain_id(), chain.clone());
        node.finalized = 1150;
        sync(&mut w, &mut node).unwrap();
        let before = w.scan().clone();
        node.blocks = build(w.chain_id(), 2, &chain[..=1100], 1210, &them, &them);
        let e = sync(&mut w, &mut node).unwrap_err().to_string();
        assert!(e.contains("final"), "{e}");
        assert_eq!(w.scan(), &before);
        // Above it: an ordinary reorg.
        node.blocks = build(w.chain_id(), 3, &chain[..=1180], 1210, &me, &them);
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!(r.rewound_blocks, 20);
        assert_eq!(w.scan().cursor().unwrap().height, 1210);
    }

    #[test]
    fn payment_notes_are_found_again_after_a_reorg() {
        let pays = [(1150, [5; 64])];
        let (mut w, chain, them) = wallet_and_chain(1200, &pays);
        let me = w.capability().to_vec();
        let mut node = FakeNode::new(w.chain_id(), chain.clone());
        sync(&mut w, &mut node).unwrap();
        with_payment_notes(&mut w, &chain, &pays);
        // The fork drops block 1150; the same payment is mined again at 1160.
        let mut fork = build(w.chain_id(), 2, &chain[..=1120], 1210, &me, &them);
        fork[1160].payment_statements.push(payment(w.chain_id(), [5; 64]));
        node.blocks = fork;
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!(r.rewound_blocks, 80);
        let n = w.scan().notes.iter().find(|n| n.commitment == hex::encode([5u8; 64])).expect("payment note found again");
        assert_eq!((n.height, n.amount, n.opening.as_deref()), (1160, 64, Some("00")));
        // A reorg that drops it for good: kept aside, not in the balance.
        let fork = build(w.chain_id(), 3, &node.blocks[..=1130], 1215, &me, &them);
        node.blocks = fork;
        sync(&mut w, &mut node).unwrap();
        assert!(w.scan().notes.iter().all(|n| n.commitment != hex::encode([5u8; 64])));
    }

    fn build(chain_id: [u8; 32], branch: u8, base: &[ScanBlock], to: u64, miner: &[u8], dev: &[u8]) -> Vec<ScanBlock> {
        let rule = SplitIssuance { chain_id, protocol_version: 1, development_capability: dev.to_vec() };
        let mut out = base.to_vec();
        for h in out.len() as u64..=to {
            let mut id = [branch; 64];
            id[..8].copy_from_slice(&h.to_be_bytes());
            let parent = out.last().map_or([0; 64], |b| b.id);
            let (o, op) = rule.rewards_for(h, 0, miner, &id).unwrap();
            out.push(ScanBlock { height: h, id, parent, reward_outputs: o, reward_openings: op, payment_statements: vec![], stake_statements: vec![] });
        }
        out
    }

    #[test]
    fn sync_follows_reorgs() {
        let mut w = Wallet::create("z0-dev", b"passphrase!", KdfParams::insecure_for_tests()).unwrap();
        let other = Wallet::create("z0-dev", b"passphrase!", KdfParams::insecure_for_tests()).unwrap();
        let chain_id = w.chain_id();
        let (me, them) = (w.capability().to_vec(), other.capability().to_vec());
        // Branch A: 1200 blocks paying us (spans several batches).
        let a = build(chain_id, 1, &[], 1200, &me, &them);
        let mut node = FakeNode::new(chain_id, a.clone());
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!((r.tip_height, r.scanned_blocks, r.new_notes, r.rewound_blocks), (1200, 1201, 1200, 0));
        // Nothing new: no-op.
        assert_eq!(sync(&mut w, &mut node).unwrap().scanned_blocks, 0);
        // Branch B forks after 1100 and pays someone else: notes above 1100 disappear.
        node.blocks = build(chain_id, 2, &a[..=1100], 1210, &them, &them);
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!(r.rewound_blocks, 100);
        assert_eq!(r.new_notes, 0);
        assert_eq!(w.scan().notes.len(), 1100);
        assert_eq!(w.balance().tip, 1210);
        // A shorter chain shows nothing to compare: the node is taken as still syncing.
        node.blocks = build(chain_id, 3, &[], 5, &me, &them);
        assert!(sync(&mut w, &mut node).is_err());
        assert_eq!(w.scan().notes.len(), 1100);
        // A different chain from genesis, without finality: full rescan.
        node.blocks = build(chain_id, 3, &[], 1300, &me, &them);
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!(r.new_notes, 1300);
        assert_eq!(w.scan().notes.len(), 1300);
        assert_eq!(w.balance().tip, 1300);
        // Wrong chain refused.
        let mut wrong = FakeNode::new([9; 32], node.blocks.clone());
        assert!(matches!(sync(&mut w, &mut wrong), Err(WalletError::WrongChain { .. })));
    }
}
