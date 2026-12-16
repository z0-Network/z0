//! Peer networking: an encrypted, authenticated transport carrying binary messages
//! (`crate::wire`: a tag byte and big-endian fields, decoded strictly).
//!
//! Transport (`crate::transport`): every connection starts with a hybrid X25519 + ML-KEM-1024
//! handshake; both nodes then prove their long-term ML-DSA-87 identity (`<datadir>/p2p-identity`)
//! over the handshake transcript, and all messages travel in AES-256-GCM records with
//! per-direction keys, counter nonces and periodic rekeying. Any identity may connect (z0 is
//! permissionless); identities are logged on first use (TOFU) and an operator MAY pin the identity
//! of an outbound peer (`host:port#<fingerprint>`, or `peers[].pubkey` in z0d.json), which is then
//! refused on a mismatch. A peer speaking another transport version is refused cleanly at the
//! first bytes: version 2 is the binary messages, version 1 carried JSON; pre-transport nodes
//! cannot talk to this one either (the whole network upgrades together).
//!
//! Outbound connections can go through a SOCKS5 proxy (`--proxy`, e.g. Tor at 127.0.0.1:9050);
//! host names, including `.onion` addresses, are then resolved by the proxy (`crate::socks`).
//!
//! Sync is Bitcoin-style: on connect both sides say `Hello` (network, genesis, height). A node
//! that is behind sends `GetBlocks` with a locator; the peer answers with up to 500 best-chain
//! blocks after the first shared locator entry, and the receiver validates each through full
//! consensus. `Blocks` batches are also bounded by bytes (`more` tells the receiver to ask
//! again).
//!
//! Block relay (`crate::compact`): a new block is announced as `CompactBlock`: header, seal,
//! the rewards part of the body and an 8-byte short id per transaction; vote batches and
//! aggregated payments travel whole, the aggregate section with them. The receiver checks
//! the header and the proof of work (`Chain::check_work`), fills the transactions from its
//! mempool, its stake pool and the last announced blocks, asks the announcing peer for what
//! is missing (`GetBlockTxs`, answered by `BlockTxs`) and compares the body root of the result
//! with the header. On a mismatch (a short id collision, a wrong transaction) it asks for the
//! whole block (`GetBlock`, answered by `NewBlock`). A block that matches its header is
//! announced to the other peers at once, before its proofs are verified and before it is
//! connected; payment proofs the mempool has not verified are then verified outside the node
//! lock, and `Node::submit` finds every verified proof remembered (`node::Remembering`).
//! If `submit` refuses a block whose work and body root were checked, the miner is at fault:
//! the relaying peer is not scored and the block is not looked at again.
//!
//! Payments are relayed Dandelion++-style (`crate::dandelion`): a payment this node admitted from
//! its RPC, or received as `NewStemPayment`, goes to ONE stem relay peer (per epoch, outbound) or,
//! when the stem ends here, is fluffed as `NewPayment` to every peer. A stem payment
//! not seen fluffed before its embargo timer fires is fluffed by this node. A receiving node runs
//! full admission (including proof verification) and relays only what it admitted. A refused
//! payment does not disconnect the peer: payments go stale with every new tip.
//!
//! Stake transactions (bond creations and exits, attestations, equivocation evidence; P5) use the
//! same machinery with their own messages, `NewStemStake` and `NewStake` (kind byte, hex statement
//! and proof, reference height). Every hop runs full stake admission (`Node::submit_stake`: the
//! ledger check against the next block, proof included) and relays only what it admitted.
//! Attestations and bond operations from this node's RPC start on the stem, so a staker's IP is
//! not trivially linked to its bonds; evidence is fluffed at once.
//!
//! A peer whose blocks fork below our finalized height (DEV depth finality) is NOT
//! disconnected: those blocks are refused, logged once per connection, and not requested again
//! on that connection, so a peer on a deeper fork cannot cause a reconnect/ban loop.
//!
//! A peer that sends a consensus-invalid block, a malformed message or a record that fails
//! authentication is disconnected; nothing invalid is stored. Records are at most 1 MiB, each
//! authenticated before the next is read.
//!
//! Denial-of-service limits (see also docs/deployment.md):
//! * message cap ([`message_cap`]): the consensus block byte limit plus [`MESSAGE_MARGIN`],
//!   48 MiB on main and test (32 MiB blocks); a `Blocks` answer carries at most the block limit
//!   in stored bytes. Dev networks without a block limit keep 64 MiB, or 1.5 GiB with payments
//!   enabled (dev proofs of hundreds of MB);
//! * inbound connections ([`PeerLimits`]): at most 64, 4 per address (IPv4, or IPv6 /64) and
//!   8 per subnet (IPv4 /24, IPv6 /48), counted from the TCP accept, before the handshake.
//!   Loopback is exempt from the address and subnet caps (a Tor hidden service forwards from
//!   127.0.0.1), not from the total. When all are taken a new connection evicts one inbound
//!   peer ([`eviction_victim`]): from the most crowded subnet, the one that gave this node
//!   nothing or gave longest ago; never one that gave a new block or transaction within
//!   [`PeerLimits::eviction_protect`]. A newcomer whose subnet then holds fewer peers than
//!   the victim's did always gets the slot; any other at most one per
//!   [`PeerLimits::eviction_interval`] ([`eviction_for`]);
//! * time: the handshake within [`PeerLimits::handshake_timeout`] as a whole; a peer silent
//!   for [`PeerLimits::ping_interval`] is sent a `GetBlocks` (answered by every node with a
//!   `Blocks`, empty when it has nothing newer) and one silent for
//!   [`PeerLimits::idle_timeout`] is disconnected ([`SERVED_PATIENCE`] times that after it
//!   was sent blocks, which it validates before it reads on); a message that has begun must
//!   arrive within
//!   [`PeerLimits::message_grace`] plus its size at [`PeerLimits::min_message_rate`];
//! * block relay: an announcement costs nothing beyond decoding until its proof of work is
//!   checked; one block per peer is rebuilt at a time; `GetBlockTxs` and `GetBlock` are
//!   answered only for the last [`RECENT_BLOCKS`] announced blocks and count against
//!   [`PeerLimits::serve_rate`]; a malformed announcement, request or answer scores 50 and
//!   disconnects, as do transactions nobody asked for;
//! * send queues: bounded per peer by messages and by bytes (twice the message cap); a peer
//!   that does not read its answers fills its queue and is disconnected;
//! * rates per peer: `GetBlocks` answers at [`PeerLimits::serve_rate`] bytes per second (the
//!   peer waits), proof bytes to verify at [`PeerLimits::proof_rate`] (beyond: the
//!   transaction is dropped unverified);
//! * misbehaviour score per address (loopback: per identity), decaying 10 points a minute:
//!   an invalid proof scores 100 (25 if its reference height is within [`REORG_SLACK`] blocks
//!   of the tip, where an honest peer on another branch can fail our context), an invalid block
//!   or a malformed or oversized message 50. At 100 the peer is disconnected and its address
//!   banned for [`PeerLimits::ban_duration`] (inbound connections refused; configured
//!   outbound peers are still dialed).
//!
//! Open (stated plainly): no peer discovery, no header-first sync, and message sizes and timing
//! are visible to a network observer.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use z0_ledger::stake::MAX_BLOCK_STAKE_TXS;
use z0_ledger::{BlockId, LedgerError, PaymentTx, StakeKind, StakeReject, StakeTx, MAX_BLOCK_PAYMENTS};
use z0_mining::header::ChildHeader;
use z0_mining::{ChainError, Submitted};

use z0_relation::Digest64;

use crate::compact::{BlockKey, Compact, Partial, RelayBlock, WireTx};
use crate::dandelion::{Dandelion, DandelionParams, Route};
use crate::mempool::{payment_id, PaymentId, PaymentRefusal};
use crate::node::{submit_payment, submit_stake, Incoming, Node, NodeError};
use crate::public_rpc::ClientKey;
use crate::staking::{stake_id, StakeRefusal};
use crate::store::StoredBlock;
use crate::transport::{self, CipherState, Fingerprint, Identity, RekeyLimits, SecureConn};

/// Message cap of a dev network without a block byte limit.
pub const MAX_MESSAGE: u32 = 64 * 1024 * 1024;
/// Message cap of a dev network without a block byte limit, with payments enabled.
pub const MAX_MESSAGE_PAYMENTS: u32 = 1536 * 1024 * 1024;
/// Room in the message cap beyond the block byte limit: header, seal (AuxPoW coinbase,
/// anchors) and framing.
pub const MESSAGE_MARGIN: u32 = 16 * 1024 * 1024;
pub const BATCH: usize = 500;
/// Stored bytes per `Blocks` answer at most (at least one block is always sent); further
/// bounded so the answer fits the message cap ([`batch_bytes`]).
pub const BATCH_BYTES: usize = 256 * 1024 * 1024;
/// Reference heights this close to the tip may differ on an honest peer's branch: an invalid
/// proof there scores less ([`SCORE_INVALID_PROOF_NEAR_TIP`]).
pub const REORG_SLACK: u64 = 6;
/// Announced blocks kept in memory to answer `GetBlockTxs` and `GetBlock` (further bounded
/// by bytes: twice the block byte limit, always at least one block).
pub const RECENT_BLOCKS: usize = 4;
/// Block keys remembered as handled: announced, being connected, or refused.
const MAX_SEEN_BLOCKS: usize = 1024;
/// `GetBlockTxs` requests per peer whose answer is still accepted after a newer announcement
/// of that peer replaced the block they were for.
const ASKED_MEMORY: usize = 4;

/// The message cap of a network: with a consensus block byte limit `b` (main, test), `b` plus
/// [`MESSAGE_MARGIN`]; without one, the dev caps.
pub fn message_cap(max_block_bytes: Option<usize>, payments: bool) -> u32 {
    match max_block_bytes {
        Some(b) => (b as u64 + u64::from(MESSAGE_MARGIN)).min(u64::from(MAX_MESSAGE_PAYMENTS)) as u32,
        None if payments => MAX_MESSAGE_PAYMENTS,
        None => MAX_MESSAGE,
    }
}

/// Stored bytes per `Blocks` answer under the message cap `max_message`.
pub fn batch_bytes(max_message: u32) -> usize {
    (max_message.saturating_sub(MESSAGE_MARGIN) as usize).clamp(1, BATCH_BYTES)
}

/// Connection and rate limits of the peer network (module docs). `Default` is z0d's.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PeerLimits {
    /// Inbound connections at once (handshaking ones included).
    pub max_inbound: usize,
    /// Inbound connections per address (IPv4 address, IPv6 /64), loopback exempt.
    pub max_inbound_per_ip: usize,
    /// Inbound connections per subnet (IPv4 /24, IPv6 /48), loopback exempt.
    pub max_inbound_per_subnet: usize,
    /// Messages queued for one peer before it is disconnected as too slow.
    pub send_queue_messages: usize,
    /// Bytes queued for one peer before it is disconnected (`None`: twice the message cap).
    pub send_queue_bytes: Option<usize>,
    /// Stored bytes per second of `GetBlocks` answers per peer (the peer waits beyond).
    pub serve_rate: f64,
    /// Proof bytes per second each peer may have this node verify, and the burst (`None`:
    /// twice the largest message). Beyond, its transactions are dropped unverified.
    pub proof_rate: f64,
    pub proof_burst: Option<f64>,
    /// Misbehaviour score that disconnects and bans.
    pub ban_score: u32,
    pub ban_duration: Duration,
    /// Time for the whole transport handshake, both directions.
    pub handshake_timeout: Duration,
    /// Silence after which a peer is asked for blocks (every deployed node answers `GetBlocks`
    /// with a `Blocks`, empty when it has nothing newer), and silence after which it is
    /// disconnected.
    pub ping_interval: Duration,
    pub idle_timeout: Duration,
    /// A message that has begun must arrive within `message_grace` plus the time its bytes
    /// take at `min_message_rate` bytes per second.
    pub message_grace: Duration,
    pub min_message_rate: u64,
    /// With all inbound slots taken a new connection evicts an inbound peer: not one that gave
    /// this node a new block or transaction within `eviction_protect`, and at most one per
    /// `eviction_interval`.
    pub eviction_protect: Duration,
    pub eviction_interval: Duration,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            max_inbound: 64,
            max_inbound_per_ip: 4,
            max_inbound_per_subnet: 8,
            send_queue_messages: 1024,
            send_queue_bytes: None,
            serve_rate: 32.0 * 1024.0 * 1024.0,
            proof_rate: 4.0 * 1024.0 * 1024.0,
            proof_burst: None,
            ban_score: 100,
            ban_duration: Duration::from_secs(24 * 3600),
            handshake_timeout: HANDSHAKE_TIMEOUT,
            ping_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(180),
            message_grace: Duration::from_secs(30),
            min_message_rate: 64 * 1024,
            eviction_protect: Duration::from_secs(30 * 60),
            eviction_interval: Duration::from_secs(10),
        }
    }
}

/// Misbehaviour points (module docs).
pub const SCORE_INVALID_PROOF: u32 = 100;
pub const SCORE_INVALID_PROOF_NEAR_TIP: u32 = 25;
pub const SCORE_INVALID_BLOCK: u32 = 50;
pub const SCORE_MALFORMED: u32 = 50;
/// Points forgotten per second (10 a minute).
const SCORE_DECAY_PER_SEC: f64 = 1.0 / 6.0;
const MAX_TRACKED: usize = 65_536;
/// Identities remembered for trust-on-first-use logging.
const MAX_KNOWN_IDENTITIES: usize = 4096;

/// Who a misbehaviour score and a ban apply to: the address (IPv4, IPv6 /64), or the identity
/// for loopback connections (Tor and local proxies share 127.0.0.1).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum BanKey {
    Addr(ClientKey),
    Identity(Fingerprint),
}

impl std::fmt::Display for BanKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BanKey::Addr(k) => write!(f, "{}", k.ip()),
            BanKey::Identity(id) => write!(f, "identity {}", hex::encode(id)),
        }
    }
}

fn ban_key(addr: Option<SocketAddr>, identity: &Fingerprint) -> BanKey {
    match addr {
        Some(a) if !a.ip().is_loopback() => BanKey::Addr(ClientKey::of(a.ip())),
        _ => BanKey::Identity(*identity),
    }
}

/// Misbehaviour scores and bans.
#[derive(Default)]
struct Conduct {
    scores: HashMap<BanKey, (f64, Instant)>,
    banned: HashMap<BanKey, Instant>,
    /// Banned keys whose refused connection was logged (once per ban).
    noted: HashSet<BanKey>,
}

impl Conduct {
    fn is_banned(&mut self, key: &BanKey, now: Instant) -> bool {
        match self.banned.get(key) {
            Some(until) if *until > now => true,
            Some(_) => {
                self.banned.remove(key);
                self.noted.remove(key);
                false
            }
            None => false,
        }
    }

    /// How long `key` stays banned, the first time a connection of it is refused during
    /// this ban; `None` when not banned or already logged.
    fn refusal(&mut self, key: &BanKey, now: Instant) -> Option<Duration> {
        if !self.is_banned(key, now) || self.noted.contains(key) {
            return None;
        }
        if self.noted.len() >= MAX_TRACKED {
            self.noted.clear();
        }
        self.noted.insert(*key);
        Some(self.banned[key].saturating_duration_since(now))
    }

    /// Add `points` to `key`'s decaying score; true when it reaches `limits.ban_score` (the key
    /// is then banned and its score cleared).
    fn add(&mut self, key: BanKey, points: u32, limits: &PeerLimits, now: Instant) -> bool {
        if self.scores.len() >= MAX_TRACKED && !self.scores.contains_key(&key) {
            self.scores.retain(|_, (s, at)| *s - now.duration_since(*at).as_secs_f64() * SCORE_DECAY_PER_SEC > 0.0);
            if self.scores.len() >= MAX_TRACKED {
                self.scores.clear();
            }
        }
        let (score, at) = self.scores.entry(key).or_insert((0.0, now));
        *score = (*score - now.duration_since(*at).as_secs_f64() * SCORE_DECAY_PER_SEC).max(0.0) + f64::from(points);
        *at = now;
        if *score < f64::from(limits.ban_score) {
            return false;
        }
        self.scores.remove(&key);
        if self.banned.len() >= MAX_TRACKED {
            self.banned.retain(|_, until| *until > now);
        }
        if self.banned.len() < MAX_TRACKED {
            self.banned.insert(key, now + limits.ban_duration);
            self.noted.remove(&key);
        }
        true
    }
}

/// The subnet of an address for the inbound caps: IPv4 /24, IPv6 /48.
fn subnet(ip: IpAddr) -> [u8; 16] {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => {
                let mut o = v6.octets();
                o[6..].fill(0);
                return o;
            }
        },
    };
    let mut o = v4.to_ipv6_mapped().octets();
    o[15] = 0;
    o
}

/// The address and subnet keys an inbound connection counts against (none for loopback).
type InboundKeys = Option<(ClientKey, [u8; 16])>;

/// Open inbound connections, in total and per address and subnet.
#[derive(Default)]
struct InboundCount {
    total: usize,
    per_ip: HashMap<ClientKey, usize>,
    per_subnet: HashMap<[u8; 16], usize>,
}

impl InboundCount {
    /// Take a slot for a connection from `ip` (`None`: unknown address), if the limits allow.
    fn take(&mut self, ip: Option<IpAddr>, limits: &PeerLimits) -> Option<InboundKeys> {
        if self.total >= limits.max_inbound {
            return None;
        }
        let keys = self.keys_for(ip, limits)?;
        self.add(keys);
        Some(keys)
    }

    /// The keys of a connection from `ip`, unless its address or subnet is at its cap.
    fn keys_for(&self, ip: Option<IpAddr>, limits: &PeerLimits) -> Option<InboundKeys> {
        let keys = ip.filter(|ip| !ip.is_loopback()).map(|ip| (ClientKey::of(ip), subnet(ip)));
        if let Some((k, n)) = &keys {
            if self.per_ip.get(k).copied().unwrap_or(0) >= limits.max_inbound_per_ip
                || self.per_subnet.get(n).copied().unwrap_or(0) >= limits.max_inbound_per_subnet
            {
                return None;
            }
        }
        Some(keys)
    }

    /// Count a connection in, whatever the total (the caller made room for it).
    fn add(&mut self, keys: InboundKeys) {
        if let Some((k, n)) = keys {
            *self.per_ip.entry(k).or_default() += 1;
            *self.per_subnet.entry(n).or_default() += 1;
        }
        self.total += 1;
    }

    fn give_back(&mut self, keys: InboundKeys) {
        self.total = self.total.saturating_sub(1);
        if let Some((k, n)) = keys {
            if let Some(c) = self.per_ip.get_mut(&k) {
                *c -= 1;
                if *c == 0 {
                    self.per_ip.remove(&k);
                }
            }
            if let Some(c) = self.per_subnet.get_mut(&n) {
                *c -= 1;
                if *c == 0 {
                    self.per_subnet.remove(&n);
                }
            }
        }
    }
}

/// One inbound connection's slot; given back when the connection ends.
struct InboundSlot {
    count: Arc<Mutex<InboundCount>>,
    keys: InboundKeys,
}

impl Drop for InboundSlot {
    fn drop(&mut self) {
        self.count.lock().unwrap_or_else(|e| e.into_inner()).give_back(self.keys);
    }
}

/// An inbound peer as the eviction sees it.
struct Candidate {
    id: PeerId,
    subnet: Option<[u8; 16]>,
    /// When it last gave this node a new block or transaction.
    useful: Option<Instant>,
}

/// The inbound peer to disconnect for a new connection: among those that gave nothing new
/// within `protect`, one of the most crowded subnet; there the one that never gave anything,
/// else the one that gave longest ago; then the most recently connected.
fn eviction_victim(peers: &[Candidate], now: Instant, protect: Duration) -> Option<PeerId> {
    let crowd = |c: &Candidate| peers.iter().filter(|p| p.subnet == c.subnet).count();
    peers
        .iter()
        .filter(|c| !c.useful.is_some_and(|at| now.duration_since(at) < protect))
        .max_by_key(|c| (crowd(c), Reverse(c.useful), c.id))
        .map(|c| c.id)
}

/// The inbound peer a new connection from subnet `joining` may evict now, and whether the
/// exchange spreads the slots: the newcomer's subnet then holds fewer peers than the victim's
/// did. Such an exchange is always allowed. Each one lowers the crowding of the slots, so
/// there are only so many of them, and a few addresses that fill the slots cannot keep
/// other subnets out by taking the turns themselves. Any other exchange is allowed once
/// per `eviction_interval` (`since_last`: time since the last of those).
fn eviction_for(peers: &[Candidate], joining: Option<[u8; 16]>, now: Instant, limits: &PeerLimits, since_last: Option<Duration>) -> Option<(PeerId, bool)> {
    let id = eviction_victim(peers, now, limits.eviction_protect)?;
    let crowd = |subnet: Option<[u8; 16]>| peers.iter().filter(|p| p.subnet == subnet).count();
    let victim = peers.iter().find(|p| p.id == id)?;
    let spreads = crowd(joining) + 1 < crowd(victim.subnet);
    if !spreads && since_last.is_some_and(|d| d < limits.eviction_interval) {
        return None;
    }
    Some((id, spreads))
}

/// A peer's stream under a time limit: every read and write must be done within `grace` of
/// `start`, plus the time the bytes read so far take at `min_rate` bytes per second (0: none).
struct Timed<'a> {
    stream: &'a TcpStream,
    start: Instant,
    grace: Duration,
    min_rate: u64,
    read: u64,
}

impl<'a> Timed<'a> {
    fn new(stream: &'a TcpStream, grace: Duration, min_rate: u64) -> Self {
        Self { stream, start: Instant::now(), grace, min_rate, read: 0 }
    }

    fn left(&self) -> std::io::Result<Duration> {
        let earned = if self.min_rate == 0 { Duration::ZERO } else { Duration::from_secs_f64(self.read as f64 / self.min_rate as f64) };
        (self.grace + earned)
            .checked_sub(self.start.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "peer too slow"))
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        let n = self.stream.read(buf)?;
        self.read += n as u64;
        Ok(n)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A token bucket (bytes per second).
struct Rate {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl Rate {
    fn new(rate: f64, burst: f64) -> Self {
        Self { tokens: burst, last: Instant::now(), rate, burst }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
    }

    /// Take `n` if available (anything above the burst counts as a full burst).
    fn try_take(&mut self, n: f64) -> bool {
        self.refill();
        let n = n.min(self.burst);
        if self.tokens < n {
            return false;
        }
        self.tokens -= n;
        true
    }

    /// Take `n` (possibly into debt) and return how long to wait for the debt to be repaid.
    fn take_debt(&mut self, n: f64) -> Duration {
        self.refill();
        self.tokens -= n;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64((-self.tokens / self.rate).min(60.0))
        }
    }
}

/// A peer's bounded send queue: messages and bytes. A peer whose queue is full does
/// not read what it asked for (or cannot keep up); it is disconnected instead of buffered.
#[derive(Clone)]
struct PeerTx {
    tx: SyncSender<(Msg, usize, Option<Served>)>,
    queued: Arc<AtomicUsize>,
    max_bytes: usize,
    conn: Arc<TcpStream>,
    /// When the peer last gave this node a new block or transaction.
    useful: Arc<Mutex<Option<Instant>>>,
}

impl PeerTx {
    fn mark_useful(&self) {
        *self.useful.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    fn last_useful(&self) -> Option<Instant> {
        *self.useful.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue `m`; false (and the peer is disconnected) if its queue is full or it is gone.
    fn send(&self, m: Msg) -> bool {
        self.send_with(m, None)
    }

    fn send_with(&self, m: Msg, served: Option<Served>) -> bool {
        let size = m.wire_size();
        let before = self.queued.fetch_add(size, Ordering::SeqCst);
        // One message always fits an empty queue (the message cap bounds it).
        if before > 0 && before + size > self.max_bytes {
            self.queued.fetch_sub(size, Ordering::SeqCst);
            self.disconnect();
            return false;
        }
        if self.tx.try_send((m, size, served)).is_err() {
            self.queued.fetch_sub(size, Ordering::SeqCst);
            self.disconnect();
            return false;
        }
        true
    }

    fn disconnect(&self) {
        let _ = self.conn.shutdown(std::net::Shutdown::Both);
    }
}
/// Stored bytes of `Blocks` answers queued for all peers together: a `GetBlocks` waits while
/// the answers already queued and its own would pass this (one answer is always allowed).
pub const SERVE_QUEUE_BYTES: usize = 128 * 1024 * 1024;

/// A `Blocks` answer counted in [`Network`]'s serving total until it is written or dropped.
struct Served(Arc<AtomicUsize>, usize);

impl Drop for Served {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::SeqCst);
    }
}

/// A peer that was just sent blocks may stay silent this many idle timeouts: it validates the
/// batch before it reads its next message.
pub const SERVED_PATIENCE: u32 = 10;
/// Time allowed for the transport handshake ([`PeerLimits::handshake_timeout`]).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// TCP connect timeout, direct and through the proxy (Tor circuits take a while).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireBlock {
    pub header: Vec<u8>,
    pub seal: Vec<u8>,
    pub body: Vec<u8>,
}

impl WireBlock {
    pub fn from_stored(b: &StoredBlock) -> Self {
        Self { header: b.header.clone(), seal: b.seal.clone(), body: b.body.clone() }
    }
}

impl From<StoredBlock> for WireBlock {
    fn from(b: StoredBlock) -> Self {
        Self { header: b.header, seal: b.seal, body: b.body }
    }
}

impl From<WireBlock> for StoredBlock {
    fn from(b: WireBlock) -> Self {
        Self { header: b.header, seal: b.seal, body: b.body }
    }
}

/// A peer message. The encoding is in `crate::wire`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    Hello { network: String, genesis: BlockId, height: u64 },
    GetBlocks { locator: Vec<BlockId> },
    Blocks {
        blocks: Vec<WireBlock>,
        /// The batch was cut by the byte bound; ask again.
        more: bool,
    },
    NewBlock { block: WireBlock },
    /// A block the sender holds whole, announced by header, seal, rewards and short
    /// transaction ids (`crate::compact`).
    CompactBlock(Compact),
    /// The transactions at these positions of the announced block `block`, strictly
    /// increasing.
    GetBlockTxs { block: BlockKey, indexes: Vec<u32> },
    /// The answer: exactly the transactions asked for, in order. Empty: the block is no
    /// longer held.
    BlockTxs { block: BlockKey, txs: Vec<WireTx> },
    /// The announced block `block` in full; answered with `NewBlock`.
    GetBlock { block: BlockKey },
    /// A payment the sender admitted, FLUFF phase (broadcast): statement, proof, reference
    /// height and proof suite.
    NewPayment { statement: Vec<u8>, proof: Vec<u8>, reference_height: u64, proof_suite: u16 },
    /// A payment the sender admitted, Dandelion STEM phase (sent to one peer only). Same fields
    /// as `NewPayment`.
    NewStemPayment { statement: Vec<u8>, proof: Vec<u8>, reference_height: u64, proof_suite: u16 },
    /// A stake transaction the sender admitted, FLUFF phase (broadcast): kind byte
    /// (1 bond create, 2 bond exit, 3 attestation, 4 evidence), statement, proof, the reference
    /// height (0 for attestations and evidence) and the stake proof suite.
    NewStake { kind: u8, statement: Vec<u8>, proof: Vec<u8>, reference_height: u64, proof_suite: u16 },
    /// A stake transaction the sender admitted, Dandelion STEM phase. Same fields as `NewStake`.
    NewStemStake { kind: u8, statement: Vec<u8>, proof: Vec<u8>, reference_height: u64, proof_suite: u16 },
}

impl Msg {
    /// Encoded size, for send-queue accounting.
    fn wire_size(&self) -> usize {
        crate::wire::encoded_len(self)
    }

    fn stake(tx: &StakeTx, stem: bool) -> Self {
        let (kind, statement, proof, reference_height) = (tx.kind as u8, tx.statement.clone(), tx.proof.clone(), tx.reference_height);
        let proof_suite = tx.proof_suite;
        if stem {
            Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite }
        } else {
            Msg::NewStake { kind, statement, proof, reference_height, proof_suite }
        }
    }
}

fn decode_stake(kind: u8, statement: Vec<u8>, proof: Vec<u8>, reference_height: u64, proof_suite: u16) -> Option<StakeTx> {
    Some(StakeTx { kind: StakeKind::from_byte(kind)?, statement, proof, reference_height, proof_suite })
}

fn encode_msg(m: &Msg, max: u32) -> std::io::Result<Vec<u8>> {
    if crate::wire::encoded_len(m) as u64 > max as u64 {
        return Err(std::io::Error::other("message too large"));
    }
    Ok(crate::wire::encode(m))
}

fn decode_msg(bytes: &[u8]) -> std::io::Result<Msg> {
    crate::wire::decode(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// A configured outbound peer: `host:port`, optionally pinned to an identity fingerprint
/// (written `host:port#<64 hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTarget {
    pub addr: String,
    pub pin: Option<Fingerprint>,
}

impl PeerTarget {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, pin) = match s.split_once('#') {
            Some((a, f)) => (a, Some(transport::parse_fingerprint(f)?)),
            None => (s, None),
        };
        crate::socks::split_host_port(addr).map_err(|e| e.to_string())?;
        Ok(Self { addr: addr.to_string(), pin })
    }
}

impl std::fmt::Display for PeerTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.pin {
            Some(p) => write!(f, "{}#{}", self.addr, hex::encode(p)),
            None => f.write_str(&self.addr),
        }
    }
}

type PeerId = u64;

/// A connected peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: PeerId,
    pub addr: Option<SocketAddr>,
    /// The configured address this node dialed (outbound), as written.
    pub target: Option<String>,
    pub outbound: bool,
    /// The peer's authenticated identity.
    pub identity: Fingerprint,
}

struct Peer {
    info: PeerInfo,
    tx: PeerTx,
}

type PeerList = Arc<Mutex<Vec<Peer>>>;

struct DandelionState {
    d: Dandelion<PeerId>,
    timer_running: bool,
}

/// Outcome of offering one block to the node.
enum Offer {
    New,
    /// Taken by header only (a deep side branch): not stored, not relayed.
    Header,
    Known,
    Orphan,
    Later,
    /// Forks at or below our finalized height (or its parent was pruned by finality).
    BelowFinality(String),
    /// Consensus-invalid or malformed: the sender is to blame.
    Invalid(String),
    /// Valid proof of work over exactly this block, refused by the rules that need the whole
    /// block: the miner is to blame, a peer only if it sent the block unasked.
    Refused(String),
    /// This node failed (store write, poisoned): disconnect, nobody to blame.
    Failed(String),
}

/// Whether a refusal by `submit` concerns the whole block and not its header or seal
/// (`Chain::check_work` and the body root passed, or would have).
fn miner_fault(e: &ChainError) -> bool {
    matches!(e, ChainError::Treasury(_) | ChainError::Anchor(_) | ChainError::Governance(_) | ChainError::Ledger(_) | ChainError::WorkOverflow)
}

fn outcome(r: Result<Submitted, NodeError>) -> Offer {
    match r {
        Ok(Submitted::ReorgRejected(LedgerError::AtOrBelowFinalized)) => Offer::BelowFinality("reorganization below the finalized height".into()),
        Ok(Submitted::ReorgRejected(LedgerError::BelowReorgHorizon)) => Offer::BelowFinality("reorganization below the reorg horizon".into()),
        // The block is fine; bodies further down its branch are asked for again.
        Ok(Submitted::ReorgRejected(LedgerError::UnknownBlock)) => Offer::New,
        Ok(Submitted::ReorgRejected(e)) => Offer::Refused(format!("{e:?}")),
        // The ledger pruned the parent (a competing block at or below the finalized height),
        // the block itself is at or below it, or its branch forks below the reorg horizon.
        Err(NodeError::Rejected(ChainError::Ledger(e @ (LedgerError::AtOrBelowFinalized | LedgerError::UnknownParent | LedgerError::BelowReorgHorizon)))) => {
            Offer::BelowFinality(format!("{e:?}"))
        }
        // A header we already hold without its body.
        Err(NodeError::Rejected(ChainError::Ledger(LedgerError::DuplicateBlock))) => Offer::Known,
        Ok(_) => Offer::New,
        Err(NodeError::Rejected(ChainError::UnknownParent)) => Offer::Orphan,
        Err(NodeError::Rejected(ChainError::Deferred)) => Offer::Later,
        // The alarm holds every block back; no peer is at fault.
        Err(NodeError::FinalityConflict) => Offer::Later,
        Err(NodeError::Rejected(e)) if miner_fault(&e) => Offer::Refused(format!("{e:?}")),
        Err(e @ (NodeError::Rejected(_) | NodeError::BadEncoding(_))) => Offer::Invalid(format!("{e:?}")),
        Err(e) => Offer::Failed(format!("{e:?}")),
    }
}

/// What the header and seal of an announced block say before it is rebuilt.
enum Work {
    Ok,
    Known,
    Orphan,
    Later,
    BelowFinality,
    Invalid(String),
}

/// Block keys in arrival order, oldest forgotten first.
#[derive(Default)]
struct Seen {
    set: HashSet<BlockKey>,
    order: VecDeque<BlockKey>,
}

impl Seen {
    /// False if `key` was there already.
    fn insert(&mut self, key: BlockKey) -> bool {
        if !self.set.insert(key) {
            return false;
        }
        self.order.push_back(key);
        if self.order.len() > MAX_SEEN_BLOCKS {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

/// Block relay messages this node sent since it started, and their encoded bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub compact_blocks: u64,
    pub full_blocks: u64,
    pub tx_requests: u64,
    pub tx_answers: u64,
    pub block_requests: u64,
    pub bytes: u64,
}

impl RelayStats {
    fn count(&mut self, m: &Msg, bytes: usize) {
        let n = match m {
            Msg::CompactBlock(_) => &mut self.compact_blocks,
            Msg::NewBlock { .. } => &mut self.full_blocks,
            Msg::GetBlockTxs { .. } => &mut self.tx_requests,
            Msg::BlockTxs { .. } => &mut self.tx_answers,
            Msg::GetBlock { .. } => &mut self.block_requests,
            _ => return,
        };
        *n += 1;
        self.bytes += bytes as u64;
    }
}

/// A block decoded for its announcement ([`Network::prepare`]).
pub struct Prepared(Arc<RelayBlock>);

/// Block relay state of one connection.
#[derive(Default)]
struct RelayState {
    /// The announced block waiting for its `BlockTxs`.
    pending: Option<Partial>,
    /// Blocks transactions were asked for, newest last.
    asked: VecDeque<BlockKey>,
    /// The block asked for in full with `GetBlock`.
    asked_full: Option<BlockKey>,
}

/// An offered block: what became of it, its id when the node knows it now, and the block
/// after which this peer is to be asked for more (a heavier branch needs its bodies).
struct Offered {
    offer: Offer,
    stored: Option<StoredBlock>,
    id: Option<z0_ledger::BlockId>,
    refetch: Option<z0_ledger::BlockId>,
}

impl Offered {
    fn only(offer: Offer) -> Self {
        Self { offer, stored: None, id: None, refetch: None }
    }
}

#[derive(Clone)]
pub struct Network {
    node: Arc<Mutex<Node>>,
    peers: PeerList,
    next_id: Arc<Mutex<PeerId>>,
    now: fn() -> u64,
    max_message: u32,
    /// Stored bytes per `Blocks` answer.
    batch_bytes: usize,
    limits: Arc<Mutex<PeerLimits>>,
    inbound: Arc<Mutex<InboundCount>>,
    last_eviction: Arc<Mutex<Option<Instant>>>,
    conduct: Arc<Mutex<Conduct>>,
    identity: Arc<Identity>,
    proxy: Arc<Mutex<Option<String>>>,
    rekey: RekeyLimits,
    dandelion: Arc<Mutex<DandelionState>>,
    /// Identities seen per address (trust on first use: logged, changes warned about).
    known: Arc<Mutex<HashMap<String, Fingerprint>>>,
    /// The last announced blocks, oldest first.
    recent: Arc<Mutex<VecDeque<Arc<RelayBlock>>>>,
    /// Statement and proof bytes `recent` may hold.
    recent_bytes: usize,
    seen: Arc<Mutex<Seen>>,
    stats: Arc<Mutex<RelayStats>>,
    /// Bytes of `Blocks` answers queued for all peers ([`SERVE_QUEUE_BYTES`]).
    serving: Arc<AtomicUsize>,
}

impl Network {
    /// A network with a fresh in-memory identity (tests, embedding). z0d uses
    /// [`Network::with_identity`] with `<datadir>/p2p-identity`.
    pub fn new(node: Arc<Mutex<Node>>, now: fn() -> u64) -> Self {
        Self::with_identity(node, now, Identity::generate().expect("operating system entropy"))
    }

    pub fn with_identity(node: Arc<Mutex<Node>>, now: fn() -> u64, identity: Identity) -> Self {
        let max_message = {
            let n = node.lock().unwrap();
            message_cap(n.chain().ledger().block_limits().max_block_bytes, n.payments_enabled())
        };
        Self {
            node,
            peers: Arc::new(Mutex::new(Vec::new())),
            next_id: Arc::new(Mutex::new(1)),
            now,
            max_message,
            batch_bytes: batch_bytes(max_message),
            limits: Arc::new(Mutex::new(PeerLimits::default())),
            inbound: Arc::new(Mutex::new(InboundCount::default())),
            last_eviction: Arc::new(Mutex::new(None)),
            conduct: Arc::new(Mutex::new(Conduct::default())),
            identity: Arc::new(identity),
            proxy: Arc::new(Mutex::new(None)),
            rekey: RekeyLimits::default(),
            dandelion: Arc::new(Mutex::new(DandelionState { d: Dandelion::new(DandelionParams::default()), timer_running: false })),
            known: Arc::new(Mutex::new(HashMap::new())),
            recent: Arc::default(),
            recent_bytes: max_message.saturating_sub(MESSAGE_MARGIN) as usize,
            seen: Arc::default(),
            stats: Arc::default(),
            serving: Arc::default(),
        }
    }

    /// Count `bytes` of a `Blocks` answer in the serving total, first waiting while the
    /// answers queued for all peers leave no room for it.
    fn reserve_serving(&self, bytes: usize) -> Served {
        let budget = SERVE_QUEUE_BYTES.max(self.batch_bytes);
        loop {
            let now = self.serving.load(Ordering::SeqCst);
            if (now == 0 || now + bytes <= budget) && self.serving.compare_exchange(now, now + bytes, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return Served(self.serving.clone(), bytes);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Block relay messages sent since start.
    pub fn relay_stats(&self) -> RelayStats {
        *self.stats.lock().unwrap()
    }

    pub fn node(&self) -> &Arc<Mutex<Node>> {
        &self.node
    }

    /// The largest message this node reads or sends.
    pub fn max_message(&self) -> u32 {
        self.max_message
    }

    /// Replace the connection and rate limits (applies to new connections).
    pub fn set_limits(&self, limits: PeerLimits) {
        *self.limits.lock().unwrap() = limits;
    }

    pub fn limits(&self) -> PeerLimits {
        *self.limits.lock().unwrap()
    }

    /// Banned addresses and identities (expired bans not counted).
    pub fn banned_count(&self) -> usize {
        let now = Instant::now();
        self.conduct.lock().unwrap().banned.values().filter(|until| **until > now).count()
    }

    /// Whether inbound connections from `ip` are refused (a ban on its address).
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        !ip.is_loopback() && self.conduct.lock().unwrap().is_banned(&BanKey::Addr(ClientKey::of(ip)), Instant::now())
    }

    /// Score misbehaviour of the peer behind `key`; true when it is to be disconnected (and its
    /// address or identity is now banned).
    fn misbehaved(&self, id: PeerId, key: BanKey, points: u32, why: &str) -> bool {
        let limits = self.limits();
        let banned = self.conduct.lock().unwrap().add(key, points, &limits, Instant::now());
        if banned {
            eprintln!("z0d: peer {id} ({key}) banned for {} h: {why}", limits.ban_duration.as_secs() / 3600);
        }
        banned
    }

    /// Log an inbound connection refused for a ban, once per key and ban.
    fn note_refused(&self, key: BanKey) {
        let left = self.conduct.lock().unwrap().refusal(&key, Instant::now());
        if let Some(left) = left {
            let mins = left.as_secs().div_ceil(60);
            eprintln!("z0d: inbound {key} refused: banned until unix time {} ({mins} min left)", (self.now)() + left.as_secs());
        }
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Route outbound connections to configured peers through this SOCKS5 proxy (`None`: direct).
    pub fn set_proxy(&self, proxy: Option<String>) {
        *self.proxy.lock().unwrap() = proxy;
    }

    pub fn proxy(&self) -> Option<String> {
        self.proxy.lock().unwrap().clone()
    }

    pub fn set_dandelion(&self, params: DandelionParams) {
        self.dandelion.lock().unwrap().d.set_params(params);
    }

    pub fn dandelion_params(&self) -> DandelionParams {
        *self.dandelion.lock().unwrap().d.params()
    }

    /// Whether this node holds `id` on the stem (embargo timer running).
    pub fn is_embargoed(&self, id: &PaymentId) -> bool {
        self.dandelion.lock().unwrap().d.is_embargoed(id)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.peers.lock().unwrap().iter().map(|p| p.info.clone()).collect()
    }

    /// Accept peers on `addr` in a background thread; returns the bound address. Every inbound
    /// connection runs the responder handshake (any identity is accepted, and logged).
    pub fn listen(&self, addr: &str) -> std::io::Result<SocketAddr> {
        let listener = TcpListener::bind(addr)?;
        let local = listener.local_addr()?;
        let net = self.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    // Out of file descriptors and the like: back off instead of spinning.
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                let peer = stream.peer_addr().ok();
                // Bans and inbound caps apply before the (costly) handshake.
                if let Some(p) = peer.filter(|p| net.is_banned(p.ip())) {
                    net.note_refused(BanKey::Addr(ClientKey::of(p.ip())));
                    continue;
                }
                let limits = net.limits();
                let ip = peer.map(|p| p.ip());
                let taken = net.inbound.lock().unwrap().take(ip, &limits);
                let keys = match taken {
                    Some(keys) => keys,
                    // Full, or this address is at its own cap. Only when full is a peer evicted.
                    None => {
                        let Some(keys) = net.inbound.lock().unwrap().keys_for(ip, &limits) else { continue };
                        if !net.evict(&limits, ip.map(subnet)) {
                            continue;
                        }
                        net.inbound.lock().unwrap().add(keys);
                        keys
                    }
                };
                let slot = InboundSlot { count: net.inbound.clone(), keys };
                let net = net.clone();
                thread::spawn(move || {
                    if let Err(e) = net.accept(stream, slot) {
                        if let Some(p) = peer {
                            eprintln!("z0d: inbound {p} refused: {e}");
                        }
                    }
                });
            }
        });
        Ok(local)
    }

    /// Disconnect one inbound peer to make room for a new connection from `joining`
    /// ([`eviction_for`]); false when none may go.
    fn evict(&self, limits: &PeerLimits, joining: Option<[u8; 16]>) -> bool {
        let now = Instant::now();
        let mut last = self.last_eviction.lock().unwrap();
        let mut peers = self.peers.lock().unwrap();
        let inbound: Vec<Candidate> = peers
            .iter()
            .filter(|p| !p.info.outbound)
            .map(|p| Candidate { id: p.info.id, subnet: p.info.addr.map(|a| subnet(a.ip())), useful: p.tx.last_useful() })
            .collect();
        let since_last = last.map(|at| now.duration_since(at));
        let Some((id, spreads)) = eviction_for(&inbound, joining, now, limits, since_last) else { return false };
        let Some(i) = peers.iter().position(|p| p.info.id == id) else { return false };
        // Off the list now, so it is not chosen twice; its slot returns when its reader ends.
        let victim = peers.remove(i);
        victim.tx.disconnect();
        if !spreads {
            *last = Some(now);
        }
        eprintln!("z0d: inbound slots full: peer {} disconnected for a new connection", victim.info.id);
        true
    }

    fn accept(&self, stream: TcpStream, slot: InboundSlot) -> std::io::Result<()> {
        let session = transport::handshake_responder(&mut Timed::new(&stream, self.limits().handshake_timeout, 0), &self.identity, self.rekey)?;
        let addr = stream.peer_addr().ok();
        let key = ban_key(addr, &session.peer);
        if self.conduct.lock().unwrap().is_banned(&key, Instant::now()) {
            self.note_refused(key);
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Err(std::io::Error::other("banned"));
        }
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if let Some(a) = addr {
            self.note_identity(&a.ip().to_string(), &session.peer, false);
        }
        self.start_peer(stream, session.send, session.recv, addr, None, false, session.peer, Some(slot));
        Ok(())
    }

    /// Trust on first use: log a new identity for `key`, warn when it changes.
    fn note_identity(&self, key: &str, id: &Fingerprint, outbound: bool) {
        let mut known = self.known.lock().unwrap();
        let dir = if outbound { "outbound" } else { "inbound" };
        // Bounded: beyond the limit new identities are logged, not remembered.
        if known.len() >= MAX_KNOWN_IDENTITIES && !known.contains_key(key) {
            eprintln!("z0d: {dir} peer {key} identity {} (not remembered: identity table full)", hex::encode(id));
            return;
        }
        match known.insert(key.to_string(), *id) {
            None => eprintln!("z0d: {dir} peer {key} identity {} (first use, not pinned)", hex::encode(id)),
            Some(old) if old != *id => eprintln!(
                "z0d: WARNING {dir} peer {key} identity changed from {} to {} (not pinned; accepted)",
                hex::encode(old),
                hex::encode(id)
            ),
            _ => {}
        }
    }

    /// Whether a peer at `addr` is currently connected.
    pub fn is_connected(&self, addr: &SocketAddr) -> bool {
        self.peers.lock().unwrap().iter().any(|p| p.info.addr.as_ref() == Some(addr))
    }

    /// Whether the configured outbound peer `target` (as written) is connected.
    pub fn is_connected_target(&self, target: &str) -> bool {
        self.peers.lock().unwrap().iter().any(|p| p.info.target.as_deref() == Some(target))
    }

    /// Keep `targets` (`host:port` or `host:port#<fingerprint>`) connected: every `every`, redial
    /// any that is not connected (e.g. after it restarted). Runs in a background thread.
    pub fn maintain(&self, targets: Vec<String>, every: Duration) {
        let parsed = targets
            .iter()
            .filter_map(|t| match PeerTarget::parse(t) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!("z0d: ignoring peer {t:?}: {e}");
                    None
                }
            })
            .collect();
        self.maintain_peers(parsed, every);
    }

    pub fn maintain_peers(&self, targets: Vec<PeerTarget>, every: Duration) {
        let net = self.clone();
        thread::spawn(move || {
            let mut last_error: HashMap<String, String> = HashMap::new();
            loop {
                for t in &targets {
                    if net.is_connected_target(&t.addr) {
                        continue;
                    }
                    match net.connect_target(t) {
                        Ok(_) => {
                            last_error.remove(&t.addr);
                        }
                        Err(e) => {
                            let e = e.to_string();
                            if last_error.get(&t.addr) != Some(&e) {
                                eprintln!("z0d: peer {}: {e}", t.addr);
                                last_error.insert(t.addr.clone(), e);
                            }
                        }
                    }
                }
                thread::sleep(every);
            }
        });
    }

    /// Dial `addr` directly (never through the proxy), unpinned. Returns the peer's identity.
    pub fn connect(&self, addr: impl ToSocketAddrs) -> std::io::Result<Fingerprint> {
        let addr = addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other("no address"))?;
        let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        self.dial(stream, addr.to_string(), None)
    }

    /// Dial a configured peer: through the proxy if one is set (the proxy resolves names,
    /// `.onion` included), directly otherwise. A pinned peer must present that identity.
    pub fn connect_target(&self, t: &PeerTarget) -> std::io::Result<Fingerprint> {
        let stream = match self.proxy() {
            Some(proxy) => crate::socks::connect(&proxy, &t.addr, PROXY_CONNECT_TIMEOUT)?,
            None => {
                if crate::socks::is_onion(&t.addr) {
                    return Err(std::io::Error::other("a .onion peer needs --proxy (Tor's SOCKS port)"));
                }
                let addr = t.addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other("no address"))?;
                TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?
            }
        };
        self.dial(stream, t.addr.clone(), t.pin)
    }

    fn dial(&self, stream: TcpStream, target: String, pin: Option<Fingerprint>) -> std::io::Result<Fingerprint> {
        let mut timed = Timed::new(&stream, self.limits().handshake_timeout, 0);
        let session = match transport::handshake_initiator(&mut timed, &self.identity, pin.as_ref(), self.rekey) {
            Ok(s) => s,
            Err(e) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return Err(e.into());
            }
        };
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if pin.is_none() {
            self.note_identity(&target, &session.peer, true);
        }
        let peer = session.peer;
        let addr = stream.peer_addr().ok();
        self.start_peer(stream, session.send, session.recv, addr, Some(target), true, peer, None);
        Ok(peer)
    }

    /// Relay a block this node accepted (from RPC or a peer) to every peer except `except`,
    /// as a compact announcement. Hashes every proof of the block once; a caller that has the
    /// block before `Node::submit` uses [`Network::prepare`] instead.
    pub fn relay(&self, block: &StoredBlock, except: Option<PeerId>) {
        if let Some(b) = RelayBlock::from_stored(block, |_, _| (vec![], vec![])) {
            self.announce(Arc::new(b), except);
        }
    }

    /// Decode a block that is about to be submitted, taking the digests of its transactions
    /// from the pools while they are still there (`submit` prunes them). `None` if it does not
    /// decode.
    pub fn prepare(&self, block: &StoredBlock) -> Option<Prepared> {
        RelayBlock::from_stored(block, |payments, stake| self.node.lock().unwrap().pooled_digests(payments, stake)).map(|b| Prepared(Arc::new(b)))
    }

    /// Relay a prepared block this node accepted.
    pub fn relay_prepared(&self, block: Prepared, except: Option<PeerId>) {
        self.announce(block.0, except);
    }

    /// Keep `block` to answer requests for it and announce it to every peer except `except`.
    fn announce(&self, block: Arc<RelayBlock>, except: Option<PeerId>) {
        self.seen.lock().unwrap().insert(block.key);
        let msg = Msg::CompactBlock(block.compact());
        {
            let mut recent = self.recent.lock().unwrap();
            if !recent.iter().any(|b| b.key == block.key) {
                recent.push_back(block);
            }
            while recent.len() > 1 && (recent.len() > RECENT_BLOCKS || recent.iter().map(|b| b.bytes()).sum::<usize>() > self.recent_bytes) {
                recent.pop_front();
            }
        }
        for p in self.peers.lock().unwrap().iter() {
            if Some(p.info.id) != except {
                p.tx.send(msg.clone());
            }
        }
    }

    fn recent_block(&self, key: &BlockKey) -> Option<Arc<RelayBlock>> {
        self.recent.lock().unwrap().iter().find(|b| b.key == *key).cloned()
    }

    /// Check the header and seal of an announced block and fill it from the pools.
    fn examine(&self, p: &mut Partial) -> Work {
        {
            let n = self.node.lock().unwrap();
            if n.has_header(&p.key) {
                return Work::Known;
            }
            if p.header.height <= n.finalized_height() {
                return Work::BelowFinality;
            }
            match n.chain().check_work(&p.header, &p.seal, (self.now)()) {
                Ok(()) => {}
                Err(ChainError::UnknownParent) => return Work::Orphan,
                Err(ChainError::Ledger(LedgerError::BelowReorgHorizon)) => return Work::BelowFinality,
                Err(ChainError::Deferred) => return Work::Later,
                Err(e) => return Work::Invalid(format!("{e:?}")),
            }
            for (tx, d) in n.mempool().iter() {
                p.offer_payment(tx, d);
            }
            for (tx, d) in n.stake_pool().iter() {
                p.offer_stake(tx, d);
            }
        }
        // A competing block at the same height carries what the first one took from the pools.
        for b in self.recent.lock().unwrap().iter() {
            for (tx, d) in b.body.payments.iter().zip(&b.payment_digests) {
                p.offer_payment(tx, d);
            }
            for (tx, d) in b.stake.iter().zip(&b.stake_digests) {
                p.offer_stake(tx, d);
            }
        }
        Work::Ok
    }

    /// Connect a block rebuilt from an announcement of peer `from`: header, proof of work and
    /// body root are checked. It is announced to the other peers first, then its unknown
    /// proofs are verified without the node lock, then it is submitted.
    fn connect_rebuilt(&self, block: RelayBlock, from: PeerId) -> Offer {
        if !self.seen.lock().unwrap().insert(block.key) {
            return Offer::Known;
        }
        let block = Arc::new(block);
        self.announce(block.clone(), Some(from));
        let incoming = match Incoming::rebuilt(&block) {
            Ok(b) => b,
            Err(e) => return outcome(Err(e)),
        };
        let work = self.node.lock().unwrap().block_proofs(&incoming);
        work.run(&incoming);
        let submitted = {
            let mut n = self.node.lock().unwrap();
            if n.has_header(&block.key) {
                return Offer::Known;
            }
            work.submit(&mut n, incoming, (self.now)())
        };
        outcome(crate::node::synced(&self.node, submitted))
    }

    /// A block rebuilt from peer `id`'s announcement: complete it and connect it, or ask the
    /// peer for the whole block if the result is not what the header commits to. Returns the
    /// reason to disconnect, if any.
    fn finish(&self, partial: Partial, id: PeerId, tx: &PeerTx, relay: &mut RelayState, below_finality: &mut bool) -> Option<String> {
        let key = partial.key;
        let Some(block) = partial.complete() else {
            relay.asked_full = Some(key);
            tx.send(Msg::GetBlock { block: key });
            return None;
        };
        match self.connect_rebuilt(block, id) {
            Offer::New => tx.mark_useful(),
            Offer::Orphan => {
                if !*below_finality {
                    tx.send(self.get_blocks());
                }
            }
            Offer::BelowFinality(why) => self.note_fork(id, below_finality, &why),
            // Real work on a block the rules refuse: the miner's fault, not this peer's.
            Offer::Refused(why) | Offer::Invalid(why) => eprintln!("z0d: block {} with valid work refused: {why}", &hex::encode(key)[..16]),
            Offer::Failed(why) => return Some(format!("block not stored: {why}")),
            Offer::Known | Offer::Header | Offer::Later => {}
        }
        // A heavier branch whose bodies this node lacks: ask this peer for them.
        let refetch = self.node.lock().unwrap().take_refetch();
        if refetch.is_some() && !*below_finality {
            tx.send(self.get_blocks_from(refetch));
        }
        None
    }

    /// FLUFF: broadcast a payment this node admitted to every peer except `except`.
    pub fn relay_payment(&self, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16, except: Option<PeerId>) {
        let msg = Msg::NewPayment { statement: statement.to_vec(), proof: proof.to_vec(), reference_height, proof_suite };
        for p in self.peers.lock().unwrap().iter() {
            if Some(p.info.id) != except {
                p.tx.send(msg.clone());
            }
        }
    }

    /// Relay a payment this node admitted from its own RPC: along the Dandelion stem, or fluffed
    /// at once when there is no outbound peer or Dandelion is off.
    pub fn announce_payment(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16) {
        self.route_payment(id, statement, proof, reference_height, proof_suite, None);
    }

    fn outbound_ids(&self) -> Vec<PeerId> {
        self.peers.lock().unwrap().iter().filter(|p| p.info.outbound).map(|p| p.info.id).collect()
    }

    fn route_payment(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16, from: Option<PeerId>) {
        let outbound = self.outbound_ids();
        let route = self.dandelion.lock().unwrap().d.route(Instant::now(), &outbound, from);
        match route {
            Route::Fluff => self.fluff(id, statement, proof, reference_height, proof_suite, from),
            Route::Stem(relay) => {
                // Embargo first, so a template made meanwhile does not include it.
                self.node.lock().unwrap().set_payment_embargo(&id, true);
                let msg = Msg::NewStemPayment { statement: statement.to_vec(), proof: proof.to_vec(), reference_height, proof_suite };
                let sent = self.peers.lock().unwrap().iter().find(|p| p.info.id == relay).is_some_and(|p| p.tx.send(msg));
                if !sent {
                    return self.fluff(id, statement, proof, reference_height, proof_suite, from);
                }
                let start_timer = {
                    let mut st = self.dandelion.lock().unwrap();
                    st.d.embargo(id, Instant::now());
                    !std::mem::replace(&mut st.timer_running, true)
                };
                if start_timer {
                    self.spawn_embargo_timer();
                }
            }
        }
    }

    /// End the stem here: release the payment for templates and broadcast it.
    fn fluff(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16, except: Option<PeerId>) {
        self.dandelion.lock().unwrap().d.clear(&id);
        self.node.lock().unwrap().set_payment_embargo(&id, false);
        self.relay_payment(statement, proof, reference_height, proof_suite, except);
    }

    /// FLUFF: broadcast a stake transaction this node admitted to every peer except `except`.
    pub fn relay_stake(&self, tx: &StakeTx, except: Option<PeerId>) {
        let msg = Msg::stake(tx, false);
        for p in self.peers.lock().unwrap().iter() {
            if Some(p.info.id) != except {
                p.tx.send(msg.clone());
            }
        }
    }

    /// Relay a stake transaction this node admitted from its own RPC: attestations and bond
    /// operations along the Dandelion stem (or fluffed at once without an outbound peer or with
    /// Dandelion off); equivocation evidence is always fluffed at once.
    pub fn announce_stake(&self, id: Digest64, tx: &StakeTx) {
        if matches!(tx.kind, StakeKind::Evidence | StakeKind::VoteEvidence) {
            return self.fluff_stake(id, tx, None);
        }
        self.route_stake(id, tx, None);
    }

    fn route_stake(&self, id: Digest64, tx: &StakeTx, from: Option<PeerId>) {
        let outbound = self.outbound_ids();
        let route = self.dandelion.lock().unwrap().d.route(Instant::now(), &outbound, from);
        match route {
            Route::Fluff => self.fluff_stake(id, tx, from),
            Route::Stem(relay) => {
                self.node.lock().unwrap().set_stake_embargo(&id, true);
                let msg = Msg::stake(tx, true);
                let sent = self.peers.lock().unwrap().iter().find(|p| p.info.id == relay).is_some_and(|p| p.tx.send(msg));
                if !sent {
                    return self.fluff_stake(id, tx, from);
                }
                let start_timer = {
                    let mut st = self.dandelion.lock().unwrap();
                    if tx.kind == StakeKind::VoteBatch {
                        use crate::votes::{FAST_EMBARGO_BASE, FAST_EMBARGO_MAX, FAST_EMBARGO_MEAN_EXTRA};
                        st.d.embargo_short(id, Instant::now(), FAST_EMBARGO_BASE, FAST_EMBARGO_MEAN_EXTRA, FAST_EMBARGO_MAX);
                    } else {
                        st.d.embargo(id, Instant::now());
                    }
                    !std::mem::replace(&mut st.timer_running, true)
                };
                if start_timer {
                    self.spawn_embargo_timer();
                }
            }
        }
    }

    /// End the stem here: release the stake transaction for templates and broadcast it.
    fn fluff_stake(&self, id: Digest64, tx: &StakeTx, except: Option<PeerId>) {
        self.dandelion.lock().unwrap().d.clear(&id);
        self.node.lock().unwrap().set_stake_embargo(&id, false);
        self.relay_stake(tx, except);
    }

    /// Whether this node holds the stake transaction `id` on the stem.
    pub fn is_stake_embargoed(&self, id: &Digest64) -> bool {
        self.dandelion.lock().unwrap().d.is_embargoed(id)
    }

    /// Fluff every stem payment whose embargo expired; exits when none is left.
    fn spawn_embargo_timer(&self) {
        let net = self.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_millis(200));
            let expired = {
                let mut st = net.dandelion.lock().unwrap();
                let e = st.d.expired(Instant::now());
                if e.is_empty() && st.d.embargoed_count() == 0 {
                    st.timer_running = false;
                    return;
                }
                e
            };
            for id in expired {
                let (payment, stake) = {
                    let n = net.node.lock().unwrap();
                    (n.mempool().get(&id).cloned(), n.pooled_stake(&id))
                };
                if let Some(tx) = payment {
                    eprintln!("z0d: payment {} not seen fluffed before its embargo ended: fluffing it", &hex::encode(id)[..16]);
                    net.fluff(id, &tx.statement, &tx.proof, tx.reference_height, tx.proof_suite, None);
                } else if let Some(tx) = stake {
                    eprintln!("z0d: stake transaction {} not seen fluffed before its embargo ended: fluffing it", &hex::encode(id)[..16]);
                    net.fluff_stake(id, &tx, None);
                }
            }
        });
    }

    fn hello(&self) -> Msg {
        let n = self.node.lock().unwrap();
        Msg::Hello { network: n.params().network.clone(), genesis: n.chain().ledger().genesis_id(), height: n.height() }
    }

    fn get_blocks(&self) -> Msg {
        self.get_blocks_from(None)
    }

    /// `hint`: the last block this peer gave us. Our own chain cannot name a place on a deep
    /// side branch, so without it the peer would send the same batch again.
    fn get_blocks_from(&self, hint: Option<z0_ledger::BlockId>) -> Msg {
        let locator = self.node.lock().unwrap().locator();
        Msg::GetBlocks { locator: hint.into_iter().chain(locator).collect() }
    }

    fn offer(&self, b: WireBlock) -> Offered {
        // Decode and hash outside the node lock: a known block sent again costs no lock time,
        // and a new one holds the lock for validation only.
        let Ok(incoming) = Incoming::decode(&b.header, &b.seal, &b.body) else { return Offered::only(Offer::Invalid("block does not decode".into())) };
        let id = incoming.id();
        let known = Offered { offer: Offer::Known, stored: None, id: Some(id), refetch: None };
        // Unknown proofs of a block with valid work are verified without the lock, as on the
        // compact path; anything else is left to `submit_incoming` to refuse.
        let work = {
            let n = self.node.lock().unwrap();
            if n.has_block(&id) {
                return known;
            }
            if incoming.has_transactions() && n.check_work(&incoming, (self.now)()).is_ok() {
                n.block_proofs(&incoming)
            } else {
                Default::default()
            }
        };
        work.run(&incoming);
        let submitted = {
            let mut n = self.node.lock().unwrap();
            if n.has_block(&id) {
                return known;
            }
            work.submit(&mut n, incoming, (self.now)())
        };
        let submitted = crate::node::synced(&self.node, submitted);
        let mut n = self.node.lock().unwrap();
        let offer = match submitted {
            Ok(_) if n.chain().is_detached(&id) => Offer::Header,
            r => outcome(r),
        };
        let refetch = n.take_refetch();
        drop(n);
        let known = matches!(offer, Offer::New | Offer::Header | Offer::Known);
        let stored = matches!(offer, Offer::New).then(|| b.into());
        Offered { offer, stored, id: known.then_some(id), refetch }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_peer(
        &self,
        stream: TcpStream,
        mut send: CipherState,
        mut recv: CipherState,
        addr: Option<SocketAddr>,
        target: Option<String>,
        outbound: bool,
        identity: Fingerprint,
        slot: Option<InboundSlot>,
    ) {
        let id = {
            let mut n = self.next_id.lock().unwrap();
            *n += 1;
            *n
        };
        let limits = self.limits();
        let (Ok(mut writer), Ok(conn)) = (stream.try_clone(), stream.try_clone()) else { return };
        let (sender, rx) = sync_channel::<(Msg, usize, Option<Served>)>(limits.send_queue_messages.max(1));
        let queued = Arc::new(AtomicUsize::new(0));
        let max_bytes = limits.send_queue_bytes.unwrap_or(2 * self.max_message as usize);
        let tx = PeerTx { tx: sender, queued: queued.clone(), max_bytes, conn: Arc::new(conn), useful: Arc::default() };
        let max = self.max_message;
        let stats = self.stats.clone();
        thread::spawn(move || {
            for (m, size, served) in rx {
                let ok = encode_msg(&m, max).and_then(|bytes| {
                    stats.lock().unwrap_or_else(|e| e.into_inner()).count(&m, bytes.len());
                    transport::write_message(&mut writer, &mut send, &bytes)
                });
                drop((m, served));
                queued.fetch_sub(size, Ordering::SeqCst);
                if ok.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown(std::net::Shutdown::Both);
        });
        tx.send(self.hello());
        let key = ban_key(addr, &identity);
        let info = PeerInfo { id, addr, target, outbound, identity };
        self.peers.lock().unwrap().push(Peer { info, tx: tx.clone() });
        let net = self.clone();
        thread::spawn(move || {
            let _slot = slot;
            let mut reader = stream;
            let reason = net.serve_peer(id, key, outbound, &mut reader, &mut recv, &tx);
            net.peers.lock().unwrap().retain(|p| p.info.id != id);
            let _ = reader.shutdown(std::net::Shutdown::Both);
            let _ = reason;
        });
    }

    /// Score an invalid proof with reference height `r` (0: none, the context is deep state).
    fn invalid_proof(&self, id: PeerId, key: BanKey, r: u64, what: &str) -> bool {
        let tip = self.node.lock().unwrap().height();
        let points = if r != 0 && r + REORG_SLACK > tip { SCORE_INVALID_PROOF_NEAR_TIP } else { SCORE_INVALID_PROOF };
        self.misbehaved(id, key, points, what)
    }

    /// Log (once per connection) that a peer is on a fork this node cannot move to: below our
    /// finalized height, or below the reorg horizon.
    fn note_fork(&self, id: PeerId, below_finality: &mut bool, why: &str) {
        if !*below_finality {
            let finalized = self.node.lock().unwrap().finalized_height();
            eprintln!("z0d: peer {id} is on a fork this node cannot follow, finalized height {finalized} ({why}); refusing its blocks");
        }
        *below_finality = true;
    }

    /// Wait for the next message of a peer to begin. Every `ping` of silence it is sent a
    /// `GetBlocks` if `ask` (its answer, even an empty `Blocks`, ends the silence); after `idle`
    /// of silence the wait fails.
    fn await_message(&self, s: &TcpStream, tx: &PeerTx, ping: Duration, idle: Option<Duration>, ask: bool) -> std::io::Result<()> {
        use std::io::ErrorKind::{Interrupted, TimedOut, UnexpectedEof, WouldBlock};
        let start = Instant::now();
        let ping = ping.max(Duration::from_millis(10));
        let mut next_ping = ping;
        loop {
            let waited = start.elapsed();
            if idle.is_some_and(|idle| waited >= idle) {
                return Err(std::io::Error::new(TimedOut, "peer idle"));
            }
            let until = idle.map_or(next_ping, |idle| idle.min(next_ping));
            s.set_read_timeout(Some(until.saturating_sub(waited).max(Duration::from_millis(1))))?;
            match s.peek(&mut [0u8; 1]) {
                Ok(0) => return Err(UnexpectedEof.into()),
                Ok(_) => return Ok(()),
                Err(e) if matches!(e.kind(), WouldBlock | TimedOut | Interrupted) => {}
                Err(e) => return Err(e),
            }
            if start.elapsed() >= next_ping {
                if ask {
                    tx.send(self.get_blocks());
                }
                next_ping += ping;
            }
        }
    }

    /// Message loop for one peer. Returns the disconnect reason.
    fn serve_peer(&self, id: PeerId, key: BanKey, outbound: bool, s: &mut TcpStream, recv: &mut CipherState, tx: &PeerTx) -> String {
        // Set once the peer is known to be on a fork below our finality.
        let mut below_finality = false;
        // The last block this peer gave us (`get_blocks_from`).
        let mut hint = None;
        // Set while the peer works on blocks this node sent it.
        let mut served = false;
        let mut relay = RelayState::default();
        let limits = self.limits();
        let mut serve = Rate::new(limits.serve_rate, 4.0 * self.batch_bytes as f64);
        let mut proofs = Rate::new(limits.proof_rate, limits.proof_burst.unwrap_or(2.0 * self.max_message as f64));
        // Proof bytes this peer may have verified now: false drops the transaction.
        let mut may_verify = |proof: &[u8]| proofs.try_take(proof.len() as f64);
        loop {
            // A peer on a fork below our finality is not asked for blocks again; if we dialed
            // it, it is kept however silent (dropping it would only have us dial it again).
            let idle = (!(outbound && below_finality)).then_some(limits.idle_timeout * if served { SERVED_PATIENCE } else { 1 });
            if let Err(e) = self.await_message(s, tx, limits.ping_interval, idle, !below_finality) {
                return format!("read: {e}");
            }
            served = false;
            let mut timed = Timed::new(s, limits.message_grace, limits.min_message_rate);
            let msg = match transport::read_message(&mut timed, recv, self.max_message) {
                Ok(bytes) => match crate::wire::decode(&bytes) {
                    Ok(m) => m,
                    // A message this release does not know: the peer may run a later protocol,
                    // so it is left without blame and an upgrade never gets honest nodes banned.
                    Err(e) if e == crate::wire::UNKNOWN_TAG => return format!("decode: {e} (a later protocol?)"),
                    Err(e) => {
                        self.misbehaved(id, key, SCORE_MALFORMED, &format!("malformed message ({e})"));
                        return format!("decode: {e}");
                    }
                },
                Err(e) => {
                    // A clean close is not misbehaviour; an oversized or forged message is.
                    if matches!(e.kind(), std::io::ErrorKind::InvalidData | std::io::ErrorKind::Other) {
                        self.misbehaved(id, key, SCORE_MALFORMED, &format!("bad message: {e}"));
                    }
                    return format!("read: {e}");
                }
            };
            match msg {
                Msg::Hello { network, genesis, height } => {
                    let (ours, our_height) = {
                        let n = self.node.lock().unwrap();
                        ((n.params().network.clone(), n.chain().ledger().genesis_id()), n.height())
                    };
                    if (network, genesis) != ours {
                        return "different network or genesis".into();
                    }
                    if height > our_height {
                        tx.send(self.get_blocks());
                    }
                }
                Msg::GetBlocks { locator } => {
                    // Only the positions under the lock; the blocks are read after it.
                    let ((refs, more), reader) = {
                        let n = self.node.lock().unwrap();
                        (n.refs_after(&locator[..locator.len().min(64)], BATCH, self.batch_bytes), n.block_reader())
                    };
                    // Rate per peer: a peer asking faster than `serve_rate` waits.
                    let want: u64 = refs.iter().map(|r| r.len).sum();
                    let wait = serve.take_debt(want as f64);
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                    let served_bytes = self.reserve_serving(want as usize);
                    let mut blocks = Vec::with_capacity(refs.len());
                    for r in refs {
                        match reader.read(r) {
                            Ok(b) => blocks.push(WireBlock::from(b)),
                            Err(e) => {
                                eprintln!("z0d: block store read failed: {e}");
                                break;
                            }
                        }
                    }
                    served = !blocks.is_empty();
                    if !tx.send_with(Msg::Blocks { blocks, more }, Some(served_bytes)) {
                        return "send queue full".into();
                    }
                }
                Msg::Blocks { blocks, more } => {
                    if blocks.len() > BATCH {
                        self.misbehaved(id, key, SCORE_MALFORMED, "oversized batch");
                        return "oversized batch".into();
                    }
                    let (mut refused, mut again) = (false, false);
                    let (count, more) = (blocks.len(), more && !blocks.is_empty());
                    for b in blocks {
                        let o = self.offer(b);
                        if o.id.is_some() {
                            hint = o.id;
                        }
                        if o.refetch.is_some() {
                            (hint, again) = (o.refetch, true);
                        }
                        match (o.offer, o.stored) {
                            (Offer::New, Some(stored)) => {
                                tx.mark_useful();
                                self.relay(&stored, Some(id));
                            }
                            (Offer::BelowFinality(why), _) => {
                                self.note_fork(id, &mut below_finality, &why);
                                refused = true;
                                break;
                            }
                            (Offer::Invalid(why) | Offer::Refused(why), _) => {
                                self.misbehaved(id, key, SCORE_INVALID_BLOCK, &format!("invalid block: {why}"));
                                return format!("invalid block: {why}");
                            }
                            (Offer::Failed(why), _) => return format!("block not stored: {why}"),
                            _ => {}
                        }
                        if again {
                            // The rest of the batch are headers we hold; their bodies come next.
                            break;
                        }
                    }
                    if !refused && (again || count == BATCH || more) {
                        tx.send(self.get_blocks_from(hint));
                    }
                }
                Msg::NewBlock { block } => {
                    // The answer to this node's `GetBlock`, if it is that block.
                    let asked = relay.asked_full.take().filter(|k| ChildHeader::from_bytes(&block.header).is_some_and(|h| h.commitment() == *k));
                    let o = self.offer(block);
                    if o.refetch.is_some() && !below_finality {
                        hint = o.refetch;
                        tx.send(self.get_blocks_from(hint));
                    }
                    match (o.offer, o.stored) {
                        (Offer::New, Some(stored)) => {
                            tx.mark_useful();
                            self.relay(&stored, Some(id));
                        }
                        (Offer::Orphan, _) => {
                            if !below_finality {
                                tx.send(self.get_blocks_from(hint));
                            }
                        }
                        (Offer::BelowFinality(why), _) => self.note_fork(id, &mut below_finality, &why),
                        // Asked for after its work was checked: the miner's fault.
                        (Offer::Refused(why), _) if asked.is_some() => {
                            eprintln!("z0d: block {} with valid work refused: {why}", &hex::encode(asked.unwrap_or([0; 64]))[..16]);
                        }
                        (Offer::Invalid(why) | Offer::Refused(why), _) => {
                            self.misbehaved(id, key, SCORE_INVALID_BLOCK, &format!("invalid block: {why}"));
                            return format!("invalid block: {why}");
                        }
                        (Offer::Failed(why), _) => return format!("block not stored: {why}"),
                        _ => {}
                    }
                }
                Msg::CompactBlock(compact) => {
                    let mut partial = match Partial::decode(compact) {
                        Ok(p) => p,
                        Err(why) => {
                            self.misbehaved(id, key, SCORE_MALFORMED, &format!("malformed compact block: {why}"));
                            return format!("malformed compact block: {why}");
                        }
                    };
                    // One block per peer is rebuilt at a time; its newer announcement wins.
                    relay.pending = None;
                    if self.seen.lock().unwrap().set.contains(&partial.key) {
                        continue;
                    }
                    match self.examine(&mut partial) {
                        Work::Ok => {}
                        Work::Known | Work::Later => continue,
                        Work::Orphan => {
                            if !below_finality {
                                tx.send(self.get_blocks());
                            }
                            continue;
                        }
                        Work::BelowFinality => {
                            self.note_fork(id, &mut below_finality, "announced block at or below the finalized height");
                            continue;
                        }
                        Work::Invalid(why) => {
                            self.misbehaved(id, key, SCORE_INVALID_BLOCK, &format!("invalid block: {why}"));
                            return format!("invalid block: {why}");
                        }
                    }
                    let missing = partial.missing();
                    if missing.is_empty() {
                        if let Some(reason) = self.finish(partial, id, tx, &mut relay, &mut below_finality) {
                            return reason;
                        }
                    } else {
                        tx.send(Msg::GetBlockTxs { block: partial.key, indexes: missing.clone() });
                        relay.asked.push_back(partial.key);
                        if relay.asked.len() > ASKED_MEMORY {
                            relay.asked.pop_front();
                        }
                        partial.asked = missing;
                        relay.pending = Some(partial);
                    }
                }
                Msg::GetBlockTxs { block, indexes } => {
                    let ordered = indexes.len() <= MAX_BLOCK_PAYMENTS + MAX_BLOCK_STAKE_TXS && indexes.windows(2).all(|w| w[0] < w[1]);
                    if !ordered || indexes.is_empty() {
                        self.misbehaved(id, key, SCORE_MALFORMED, "malformed transaction request");
                        return "malformed transaction request".into();
                    }
                    // No longer held: the empty answer sends the peer to `GetBlocks`.
                    let txs = match self.recent_block(&block) {
                        Some(b) => match indexes.iter().map(|i| b.wire_tx(*i)).collect::<Option<Vec<_>>>() {
                            Some(txs) => txs,
                            None => {
                                self.misbehaved(id, key, SCORE_MALFORMED, "transaction request out of range");
                                return "transaction request out of range".into();
                            }
                        },
                        None => vec![],
                    };
                    let wait = serve.take_debt(txs.iter().map(|t| t.wire_size() as f64).sum());
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                    served = !txs.is_empty();
                    if !tx.send(Msg::BlockTxs { block, txs }) {
                        return "send queue full".into();
                    }
                }
                Msg::BlockTxs { block, txs } => {
                    let Some(mut partial) = relay.pending.take_if(|p| p.key == block) else {
                        // The answer for a block a newer announcement replaced is dropped.
                        if relay.asked.contains(&block) {
                            continue;
                        }
                        self.misbehaved(id, key, SCORE_MALFORMED, "transactions nobody asked for");
                        return "transactions nobody asked for".into();
                    };
                    if txs.is_empty() {
                        if !below_finality {
                            tx.send(self.get_blocks());
                        }
                        continue;
                    }
                    if let Err(why) = partial.answer(txs) {
                        self.misbehaved(id, key, SCORE_MALFORMED, &format!("malformed transaction answer: {why}"));
                        return format!("malformed transaction answer: {why}");
                    }
                    if let Some(reason) = self.finish(partial, id, tx, &mut relay, &mut below_finality) {
                        return reason;
                    }
                }
                Msg::GetBlock { block } => {
                    if let Some(b) = self.recent_block(&block) {
                        let body = b.body_bytes();
                        let wait = serve.take_debt(body.len() as f64);
                        if !wait.is_zero() {
                            thread::sleep(wait);
                        }
                        served = true;
                        let full = WireBlock { header: b.header.clone(), seal: b.seal.clone(), body };
                        if !tx.send(Msg::NewBlock { block: full }) {
                            return "send queue full".into();
                        }
                    }
                }
                Msg::NewPayment { statement, proof, reference_height, proof_suite } => {
                    if !may_verify(&proof) {
                        continue;
                    }
                    match submit_payment(&self.node, statement.clone(), proof.clone(), Some(reference_height), proof_suite) {
                        Ok((pid, _)) => {
                            tx.mark_useful();
                            self.fluff(pid, &statement, &proof, reference_height, proof_suite, Some(id));
                        }
                        // Seen fluffed while we hold it on the stem: the stem is over, fluff too.
                        Err(PaymentRefusal::Duplicate) => {
                            let pid = payment_id(&PaymentTx { statement, proof, reference_height, proof_suite });
                            if self.is_embargoed(&pid) {
                                let tx = self.node.lock().unwrap().mempool().get(&pid).cloned();
                                if let Some(tx) = tx {
                                    self.fluff(pid, &tx.statement, &tx.proof, tx.reference_height, tx.proof_suite, Some(id));
                                }
                            }
                        }
                        Err(PaymentRefusal::Proof(e)) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid payment proof: {e}")) {
                                return "invalid payment proofs".into();
                            }
                        }
                        // Stale, conflicting, full: payments go stale with every tip; no blame.
                        Err(_) => {}
                    }
                }
                Msg::NewStemPayment { statement, proof, reference_height, proof_suite } => {
                    if !may_verify(&proof) {
                        continue;
                    }
                    match submit_payment(&self.node, statement.clone(), proof.clone(), Some(reference_height), proof_suite) {
                        Ok((pid, _)) => {
                            tx.mark_useful();
                            self.route_payment(pid, &statement, &proof, reference_height, proof_suite, Some(id));
                        }
                        Err(PaymentRefusal::Proof(e)) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid payment proof: {e}")) {
                                return "invalid payment proofs".into();
                            }
                        }
                        Err(_) => {}
                    }
                }
                Msg::NewStake { kind, statement, proof, reference_height, proof_suite } => {
                    if !may_verify(&proof) {
                        continue;
                    }
                    let Some(stake) = decode_stake(kind, statement, proof, reference_height, proof_suite) else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "bad stake transaction encoding");
                        return "bad stake transaction encoding".into();
                    };
                    // The proof is verified outside the node lock.
                    let admitted = submit_stake(&self.node, stake.clone());
                    match admitted {
                        Ok((sid, _)) => {
                            tx.mark_useful();
                            self.fluff_stake(sid, &stake, Some(id));
                        }
                        // Seen fluffed while we hold it on the stem: the stem is over, fluff too.
                        Err(StakeRefusal::Duplicate) => {
                            let sid = stake_id(&stake);
                            if self.is_stake_embargoed(&sid) {
                                self.fluff_stake(sid, &stake, Some(id));
                            }
                        }
                        Err(StakeRefusal::Invalid(StakeReject::Proof(e))) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid stake proof: {e}")) {
                                return "invalid stake proofs".into();
                            }
                        }
                        // Refused (stale, conflicting): not relayed. Stake transactions go stale
                        // with every tip, so such a refusal does not disconnect the peer.
                        Err(_) => {}
                    }
                }
                Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite } => {
                    if !may_verify(&proof) {
                        continue;
                    }
                    let Some(stake) = decode_stake(kind, statement, proof, reference_height, proof_suite) else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "bad stake transaction encoding");
                        return "bad stake transaction encoding".into();
                    };
                    match submit_stake(&self.node, stake.clone()) {
                        Ok((sid, _)) => {
                            tx.mark_useful();
                            if matches!(stake.kind, StakeKind::Evidence | StakeKind::VoteEvidence) {
                                self.fluff_stake(sid, &stake, Some(id));
                            } else {
                                self.route_stake(sid, &stake, Some(id));
                            }
                        }
                        Err(StakeRefusal::Invalid(StakeReject::Proof(e))) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid stake proof: {e}")) {
                                return "invalid stake proofs".into();
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    }
}

/// A bare transport connection speaking `Msg` (tests and tools): no node behind it.
pub struct PeerConn {
    conn: SecureConn<TcpStream>,
}

impl PeerConn {
    /// Dial `addr` and run the initiator handshake with `identity`.
    pub fn dial(addr: SocketAddr, identity: &Identity, pin: Option<&Fingerprint>) -> std::io::Result<Self> {
        let mut s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let session = transport::handshake_initiator(&mut s, identity, pin, RekeyLimits::default())?;
        s.set_read_timeout(None)?;
        Ok(Self { conn: session.into_conn(s) })
    }

    /// Accept one connection on `listener` and run the responder handshake.
    pub fn accept(listener: &TcpListener, identity: &Identity) -> std::io::Result<Self> {
        let (mut s, _) = listener.accept()?;
        s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let session = transport::handshake_responder(&mut s, identity, RekeyLimits::default())?;
        s.set_read_timeout(None)?;
        Ok(Self { conn: session.into_conn(s) })
    }

    pub fn peer(&self) -> Fingerprint {
        self.conn.peer
    }

    pub fn send(&mut self, m: &Msg) -> std::io::Result<()> {
        let bytes = encode_msg(m, MAX_MESSAGE_PAYMENTS)?;
        self.conn.send(&bytes)
    }

    /// Send raw bytes as one message (malformed-message tests).
    pub fn send_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.conn.send(bytes)
    }

    pub fn recv(&mut self) -> std::io::Result<Msg> {
        decode_msg(&self.conn.recv(MAX_MESSAGE_PAYMENTS)?)
    }

    pub fn stream(&mut self) -> &mut TcpStream {
        self.conn.stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_targets_parse() {
        let fp = [0xab; 32];
        let t = PeerTarget::parse(&format!("10.0.0.1:9931#{}", hex::encode(fp))).unwrap();
        assert_eq!((t.addr.as_str(), t.pin), ("10.0.0.1:9931", Some(fp)));
        assert_eq!(PeerTarget::parse(&t.to_string()).unwrap(), t);
        assert_eq!(PeerTarget::parse("x.onion:9931").unwrap().pin, None);
        assert!(PeerTarget::parse("10.0.0.1:9931#abcd").is_err());
        assert!(PeerTarget::parse("10.0.0.1").is_err());
    }

    #[test]
    fn stake_messages_round_trip() {
        let tx = StakeTx { kind: StakeKind::Attestation, statement: vec![1, 2], proof: vec![3], reference_height: 0, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE };
        for stem in [true, false] {
            for tx in [tx.clone(), StakeTx { proof_suite: 2, ..tx.clone() }] {
                let m = Msg::stake(&tx, stem);
                assert_eq!(matches!(m, Msg::NewStemStake { .. }), stem);
                let (Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite } | Msg::NewStake { kind, statement, proof, reference_height, proof_suite }) =
                    decode_msg(&crate::wire::encode(&m)).unwrap()
                else {
                    panic!()
                };
                assert_eq!(decode_stake(kind, statement, proof, reference_height, proof_suite), Some(tx));
            }
        }
        assert_eq!(decode_stake(9, vec![1], vec![2], 0, 1), None, "unknown kind");
    }

    #[test]
    fn message_cap_follows_the_block_limit() {
        // Main and test: 32 MiB blocks plus the margin: 48 MiB, not 1.5 GiB.
        let main = message_cap(Some(crate::profile::rules::MAX_BLOCK_BYTES), true);
        assert_eq!(main, 48 << 20);
        assert_eq!(message_cap(Some(crate::profile::rules::MAX_BLOCK_BYTES), false), main);
        // A full block's answer fits the cap with room for header and seal.
        assert_eq!(batch_bytes(main), crate::profile::rules::MAX_BLOCK_BYTES);
        assert!(crate::profile::rules::MAX_BLOCK_BYTES + (4 << 20) < main as usize);
        // A full payment proof travels too.
        assert!(crate::profile::rules::PAYMENT_PROOF_BYTES + z0_relation::MAX_STATEMENT_BYTES < main as usize);
        // Dev rules (no block limit) keep the dev caps; their answers fit them.
        assert_eq!((message_cap(None, false), message_cap(None, true)), (MAX_MESSAGE, MAX_MESSAGE_PAYMENTS));
        assert_eq!(batch_bytes(MAX_MESSAGE), 48 << 20);
        assert_eq!(batch_bytes(MAX_MESSAGE_PAYMENTS), BATCH_BYTES);
    }

    #[test]
    fn inbound_slots_per_address_subnet_and_total() {
        let limits = PeerLimits { max_inbound: 5, max_inbound_per_ip: 2, max_inbound_per_subnet: 3, ..PeerLimits::default() };
        let mut c = InboundCount::default();
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let a = c.take(ip("192.0.2.1"), &limits).unwrap();
        c.take(ip("192.0.2.1"), &limits).unwrap();
        assert!(c.take(ip("192.0.2.1"), &limits).is_none(), "per address");
        c.take(ip("192.0.2.2"), &limits).unwrap();
        assert!(c.take(ip("192.0.2.3"), &limits).is_none(), "per /24");
        // IPv6: one /64 is one address.
        c.take(ip("2001:db8:0:1::1"), &limits).unwrap();
        c.take(ip("2001:db8:0:1::2"), &limits).unwrap();
        assert!(c.take(ip("2001:db8:0:1::3"), &limits).is_none());
        // Total; loopback is exempt from the address caps only.
        assert!(c.take(ip("127.0.0.1"), &limits).is_none(), "total");
        c.give_back(a);
        assert_eq!(c.take(ip("127.0.0.1"), &limits), Some(None));
        assert!(c.take(ip("198.51.100.1"), &limits).is_none());
    }

    #[test]
    fn misbehaviour_bans_at_the_threshold_and_decays() {
        let limits = PeerLimits::default();
        let mut c = Conduct::default();
        let key = BanKey::Identity([7; 32]);
        let t = Instant::now();
        assert!(!c.add(key, SCORE_INVALID_PROOF_NEAR_TIP, &limits, t));
        assert!(!c.add(key, SCORE_INVALID_BLOCK, &limits, t));
        // Ten minutes later 100 points have decayed: the 75 are gone.
        assert!(!c.add(key, SCORE_INVALID_BLOCK, &limits, t + Duration::from_secs(600)));
        assert!(!c.is_banned(&key, t + Duration::from_secs(600)));
        assert!(c.add(key, SCORE_INVALID_PROOF, &limits, t + Duration::from_secs(601)));
        assert!(c.is_banned(&key, t + Duration::from_secs(602)));
        assert!(!c.is_banned(&key, t + Duration::from_secs(601) + limits.ban_duration), "bans expire");
    }

    #[test]
    fn a_refused_banned_peer_is_logged_once_per_ban() {
        let limits = PeerLimits::default();
        let mut c = Conduct::default();
        let key = BanKey::Addr(ClientKey::of("203.0.113.9".parse().unwrap()));
        assert_eq!(key.to_string(), "203.0.113.9");
        let t = Instant::now();
        assert_eq!(c.refusal(&key, t), None, "not banned");
        assert!(c.add(key, 100, &limits, t));
        assert_eq!(c.refusal(&key, t + Duration::from_secs(60)), Some(limits.ban_duration - Duration::from_secs(60)));
        assert_eq!(c.refusal(&key, t + Duration::from_secs(120)), None, "once per ban");
        let later = t + limits.ban_duration + Duration::from_secs(1);
        assert!(c.add(key, 100, &limits, later));
        assert!(c.refusal(&key, later).is_some(), "a new ban is logged again");
    }

    #[test]
    fn a_peer_that_does_not_read_is_dropped_when_its_queue_is_full() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let (sender, _rx) = sync_channel(4);
        let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: 1000, conn: Arc::new(client.try_clone().unwrap()), useful: Arc::default() };
        let msg = |n: usize| Msg::NewPayment { statement: vec![0], proof: vec![0xab; n], reference_height: 0, proof_suite: 1 };
        // One message always fits an empty queue, even above the byte bound.
        assert!(tx.send(msg(2000)));
        // Nobody drains the queue (the peer does not read): the next one is refused and the
        // connection is shut down.
        assert!(!tx.send(msg(10)));
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(std::io::Read::read(&mut server, &mut buf).unwrap(), 0, "connection closed");
        // By message count as well.
        let (sender, _rx) = sync_channel(1);
        let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: usize::MAX, conn: Arc::new(client), useful: Arc::default() };
        assert!(tx.send(msg(1)));
        assert!(!tx.send(msg(1)));
    }

    fn quiet_node(tag: &str, limits: PeerLimits) -> (Network, SocketAddr, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("z0p2p-unit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::open_with(&dir, crate::NetworkParams::dev(1_700_000_000)).unwrap().0;
        let net = Network::new(Arc::new(Mutex::new(node)), || 1_700_000_100);
        net.set_limits(limits);
        let addr = net.listen("127.0.0.1:0").unwrap();
        (net, addr, dir)
    }

    fn raw(addr: SocketAddr) -> PeerConn {
        PeerConn::dial(addr, &Identity::generate().unwrap(), None).unwrap()
    }

    /// How long until the node closes `c` (at most 10 s), reading past what it sends.
    fn closed_after(c: &mut PeerConn) -> Option<Duration> {
        let start = Instant::now();
        c.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        loop {
            match c.recv() {
                Ok(_) => continue,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return None,
                Err(_) => return Some(start.elapsed()),
            }
        }
    }

    fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !cond() {
            assert!(Instant::now() < deadline, "timeout waiting for {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_silent_peer_is_asked_for_blocks_then_dropped() {
        let limits = PeerLimits { ping_interval: Duration::from_millis(300), idle_timeout: Duration::from_millis(1500), ..PeerLimits::default() };
        let (net, addr, dir) = quiet_node("idle", limits);
        // One peer answers as every deployed node does; the other never says a word.
        let mut answering = raw(addr);
        let mut silent = raw(addr);
        wait_for("both peers", || net.peer_count() == 2);
        let start = Instant::now();
        let mut asked = 0;
        answering.stream().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        while start.elapsed() < Duration::from_secs(4) {
            if let Msg::GetBlocks { .. } = answering.recv().expect("an answering peer is kept") {
                asked += 1;
                answering.send(&Msg::Blocks { blocks: vec![], more: false }).unwrap();
            }
        }
        assert!(asked >= 4, "asked {asked} times in 4 s at one per 300 ms of silence");
        assert!(closed_after(&mut silent).is_some(), "silent beyond the idle timeout");
        assert_eq!(net.peer_count(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nodes_with_and_without_the_idle_timeout_stay_connected() {
        // `old` never asks within this test, as a node from before the idle timeout; it answers
        // `GetBlocks` as such a node does, and that keeps it connected to `new`.
        let (old, old_addr, dir_old) = quiet_node("compat-old", PeerLimits::default());
        let limits = PeerLimits { ping_interval: Duration::from_millis(200), idle_timeout: Duration::from_millis(800), ..PeerLimits::default() };
        let (new, new_addr, dir_new) = quiet_node("compat-new", limits);
        new.connect(old_addr).unwrap();
        // And inbound: an old node that dialed the new one.
        let (old_2, _, dir_old_2) = quiet_node("compat-old-2", PeerLimits::default());
        old_2.connect(new_addr).unwrap();
        wait_for("connections", || new.peer_count() == 2 && old.peer_count() == 1 && old_2.peer_count() == 1);
        thread::sleep(Duration::from_secs(3));
        assert_eq!((new.peer_count(), old.peer_count(), old_2.peer_count()), (2, 1, 1));
        for d in [dir_old, dir_new, dir_old_2] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn a_begun_message_must_arrive_in_time() {
        use std::io::Write;
        let limits = PeerLimits { message_grace: Duration::from_millis(500), min_message_rate: 1 << 20, ..PeerLimits::default() };
        let (net, addr, dir) = quiet_node("partial", limits);
        // The length of a 1 MiB record, then nothing.
        let mut stalled = raw(addr);
        stalled.stream().write_all(&(1u32 << 20).to_be_bytes()).unwrap();
        let after = closed_after(&mut stalled).expect("a stalled message is dropped");
        assert!(after < Duration::from_secs(5), "{after:?}");
        // The same, fed a byte every 50 ms: below the rate.
        let mut slow = raw(addr);
        slow.stream().write_all(&(1u32 << 20).to_be_bytes()).unwrap();
        let start = Instant::now();
        while slow.stream().write_all(&[0]).is_ok() && start.elapsed() < Duration::from_secs(8) {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(start.elapsed() < Duration::from_secs(8), "a trickled message is dropped");
        // A whole message is not affected, however long the peer was quiet before it.
        let mut fine = raw(addr);
        thread::sleep(Duration::from_millis(900));
        fine.send(&Msg::GetBlocks { locator: vec![] }).unwrap();
        fine.stream().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        while !matches!(fine.recv().unwrap(), Msg::Blocks { .. }) {}
        wait_for("the two slow peers gone", || net.peer_count() == 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_handshake_has_one_deadline() {
        use std::io::{Read, Write};
        let limits = PeerLimits { handshake_timeout: Duration::from_secs(2), ..PeerLimits::default() };
        let (_net, addr, dir) = quiet_node("handshake", limits);
        // A byte now and one 1.5 s later: each read is in time, the handshake is not.
        let mut s = TcpStream::connect(addr).unwrap();
        let start = Instant::now();
        s.write_all(b"z").unwrap();
        thread::sleep(Duration::from_millis(1500));
        s.write_all(b"0").unwrap();
        s.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
        let mut buf = [0u8; 16];
        let closed = matches!(s.read(&mut buf), Ok(0)) || s.read(&mut buf).is_ok_and(|n| n == 0);
        assert!(closed && start.elapsed() < Duration::from_millis(3200), "closed: {closed}, after {:?}", start.elapsed());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_full_node_evicts_an_inbound_peer_for_a_new_one() {
        let limits = PeerLimits { max_inbound: 2, eviction_interval: Duration::from_secs(3600), ..PeerLimits::default() };
        let (net, addr, dir) = quiet_node("evict", limits);
        let mut first = raw(addr);
        wait_for("first", || net.peer_count() == 1);
        let mut second = raw(addr);
        wait_for("second", || net.peer_count() == 2);
        // Both slots are taken by peers that gave nothing: the newer one makes room.
        let mut third = PeerConn::dial(addr, &Identity::generate().unwrap(), None).expect("a full node still takes a new peer");
        assert!(closed_after(&mut second).is_some(), "the newest idle peer is evicted");
        wait_for("two peers again", || net.peer_count() == 2);
        third.stream().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(matches!(third.recv().unwrap(), Msg::Hello { .. }));
        first.send(&Msg::GetBlocks { locator: vec![] }).unwrap();
        first.stream().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        while !matches!(first.recv().unwrap(), Msg::Blocks { .. }) {}
        // One eviction per interval: the next newcomer is refused as before.
        let refused = PeerConn::dial(addr, &Identity::generate().unwrap(), None);
        assert!(refused.is_err(), "no second eviction within the interval");
        assert_eq!(net.peer_count(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn eviction_takes_the_least_useful_peer_of_the_most_crowded_subnet() {
        let now = Instant::now();
        let ago = |secs: u64| now.checked_sub(Duration::from_secs(secs));
        let net = |n: u8| Some(subnet(IpAddr::from([192, 0, n, 1])));
        let protect = Duration::from_secs(1800);
        let c = |id, subnet, useful| Candidate { id, subnet, useful };
        // Three peers of one /24 against single ones: the crowd loses a peer that gave nothing,
        // the newest of them.
        let peers = [c(1, net(1), None), c(2, net(2), None), c(3, net(2), None), c(4, net(2), ago(7200)), c(5, net(2), None), c(6, net(3), ago(10))];
        assert_eq!(eviction_victim(&peers, now, protect), Some(5));
        // Among peers that all gave something, the one that gave longest ago.
        let peers = [c(1, net(1), ago(4000)), c(2, net(2), ago(9000)), c(3, net(3), ago(5000))];
        assert_eq!(eviction_victim(&peers, now, protect), Some(2));
        // A peer that gave a block or transaction within `protect` stays, crowded or not.
        let peers = [c(1, net(1), None), c(2, net(2), ago(60)), c(3, net(2), ago(60))];
        assert_eq!(eviction_victim(&peers, now, protect), Some(1));
        let peers = [c(1, net(1), ago(5)), c(2, net(2), ago(60))];
        assert_eq!(eviction_victim(&peers, now, protect), None, "all protected: the newcomer is refused");
        assert_eq!(eviction_victim(&[], now, protect), None);
    }

    #[test]
    fn a_few_crowded_subnets_cannot_keep_other_subnets_out() {
        let now = Instant::now();
        let limits = PeerLimits::default();
        let net = |n: u8| Some(subnet(IpAddr::from([192, 0, n, 1])));
        // 16 addresses in 8 subnets hold all 64 slots and gave nothing.
        let mut peers: Vec<Candidate> = (0..64u64).map(|i| Candidate { id: i, subnet: net((i / 8) as u8), useful: None }).collect();
        let just_now = Some(Duration::from_millis(1));
        // The holder reconnects from a ninth subnet the moment a slot was exchanged, to use up
        // the eviction turn: it only replaces one of its own crowded peers.
        let (out, spreads) = eviction_for(&peers, net(100), now, &limits, just_now).unwrap();
        assert!(spreads && peers[out as usize].subnet != net(100));
        peers[out as usize].subnet = net(100);
        // A node from another subnet gets in right after, and so does every further one while
        // a subnet holds more peers than its own would.
        for n in 101..140u8 {
            let (out, spreads) = eviction_for(&peers, net(n), now, &limits, just_now).expect("a newcomer of a new subnet gets a slot");
            assert!(spreads);
            peers[out as usize].subnet = net(n);
        }
        // From a subnet as crowded as the fullest one the turn is taken once per interval.
        let fullest = (0..8u8).map(|n| peers.iter().filter(|p| p.subnet == net(n)).count()).max().unwrap();
        let crowded = (0..8u8).find(|n| peers.iter().filter(|p| p.subnet == net(*n)).count() == fullest).unwrap();
        assert_eq!(eviction_for(&peers, net(crowded), now, &limits, just_now), None);
        assert!(eviction_for(&peers, net(crowded), now, &limits, Some(limits.eviction_interval)).is_some_and(|(_, spreads)| !spreads));
        assert!(eviction_for(&peers, net(crowded), now, &limits, None).is_some());
    }

    #[test]
    fn stem_messages_are_a_separate_variant() {
        let fluff = Msg::NewPayment { statement: vec![0], proof: vec![0x11], reference_height: 3, proof_suite: 1 };
        let stem = Msg::NewStemPayment { statement: vec![0], proof: vec![0x11], reference_height: 3, proof_suite: 1 };
        let (f, s) = (crate::wire::encode(&fluff), crate::wire::encode(&stem));
        assert_eq!(f[1..], s[1..]);
        assert_ne!(f[0], s[0]);
        assert_eq!((decode_msg(&f).unwrap(), decode_msg(&s).unwrap()), (fluff, stem));
    }
}
