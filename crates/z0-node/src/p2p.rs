//! Peer networking: an encrypted, authenticated transport carrying binary messages
//! (`crate::wire`: a tag byte and big-endian fields, decoded strictly).
//!
//! Transport (`crate::transport`): every connection starts with a hybrid X25519 + ML-KEM-1024
//! handshake; both nodes then prove an ML-DSA-87 identity over the handshake transcript, and
//! all messages travel in AES-256-GCM records with per-direction keys, counter nonces and
//! periodic rekeying. A node answers with its long-term identity (`<datadir>/p2p-identity`); it
//! dials with a fresh one per connection, so its outbound connections cannot be linked to each
//! other or to its listener, except to a pinned peer. Any identity may connect (z0 is
//! permissionless); an operator MAY pin the identity of an outbound peer
//! (`host:port#<fingerprint>`, or `peers[].pubkey` in z0d.json), which is then refused on a
//! mismatch. A peer speaking another transport version is refused cleanly at the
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
//! whole block (`GetBlock`, answered by `NewBlock`). The seal rules that need no body (anchors,
//! treasury output, the canonical anchor order; `Chain::check_seal`) are checked with the work,
//! before anything is fetched: the vacant proofs of a seal are not bound by the block key, so a
//! copy that fails them is dropped without being remembered and the miner's own copy can still
//! come. A block that matches its header is announced to the other peers at once, before its
//! proofs are verified and before it is connected; payment proofs the mempool has not verified
//! are then verified outside the node lock, and `Node::submit` finds every verified proof
//! remembered (`node::Remembering`).
//! If `submit` refuses a block whose work and body root were checked, the miner is at fault:
//! the relaying peer is not scored and the block is not looked at again.
//!
//! Payments are relayed Dandelion++-style (`crate::dandelion`): a payment this node admitted from
//! its RPC, or received as `NewStemPayment`, goes to ONE stem relay peer (per epoch: an outbound
//! peer from the address book, else a configured one, never a seed) or, when the stem ends here,
//! is fluffed to every peer apart from the peers it came from or already went to (kept per
//! transaction for ten minutes): as `NewPayment` in full to a peer of an earlier release, by id
//! (`HaveTx`) to a peer that sent [`TX_SIGNAL`], which asks the first announcer for the body
//! (`GetTx`) and the next one if that answer does not come. A stem send that fails tries the
//! other relays. A stem payment not seen fluffed before its embargo timer fires is fluffed by this node; this
//! node's own goes along a second stem through another relay first. A receiving node runs
//! full admission (including proof verification) and relays only what it admitted. A refused
//! payment does not disconnect the peer: payments go stale with every new tip.
//!
//! Stake transactions (bond creations and exits, attestations, equivocation evidence; P5) use the
//! same machinery with their own messages, `NewStemStake` and `NewStake` (kind byte, hex statement
//! and proof, reference height). Every hop runs full stake admission (`Node::submit_stake`: the
//! ledger check against the next block, proof included) and relays only what it admitted.
//! Attestations and bond operations from this node's RPC start on the stem, so a staker's IP is
//! not trivially linked to its bonds; evidence is fluffed at once. Vote batches have a short
//! embargo, and a relay ends their stem at even odds.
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
//!   127.0.0.1), not from the total. From [`spare_inbound`] slots below the limit a new
//!   connection evicts one inbound peer ([`eviction_victim`]): from the most crowded subnet,
//!   the one that gave this node nothing or gave longest ago, then one far behind, then the
//!   newest; never one that gave a new block within [`PeerLimits::eviction_protect`], nor
//!   the [`PROTECT_TX_PEERS`] that gave a transaction latest. A newcomer whose subnet then
//!   holds fewer peers than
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
//! * misbehaviour score per address (loopback, or an address with [`SHARED_ADDR_PEERS`] peers
//!   at once: per identity, and the address itself after [`SHARED_BANS`] identity bans),
//!   decaying 10 points a minute:
//!   an invalid proof scores 100 (25 if its reference height is within [`REORG_SLACK`] blocks
//!   of the tip, where an honest peer on another branch can fail our context), an invalid block
//!   or a malformed or oversized message 50, a message stalled after its first MiB 25. At 100 the peer is disconnected and its address
//!   banned for [`PeerLimits::ban_duration`] (inbound connections refused; configured
//!   outbound peers are still dialed).
//!
//! Peer discovery ([`Discovery`], `crate::addrbook`): nodes exchange addresses (`GetAddr`,
//! `Addr`) and keep them in `<datadir>/peers.txt`, in keyed new and tried tables. A node keeps
//! about [`Discovery::target_outbound`] outbound peers from its address book, at most one per
//! network group (IPv4 /16, IPv6 /32) and [`MAX_OUTBOUND_PER_SOURCE`] learned unconfirmed from
//! one source group, never a banned one. Configured
//! peers (`peer` arguments, `z0d.json` `peers`) are kept connected as before; seeds
//! (`--seed`) come on top: a node stays connected to one of them, starting with a random one
//! and going on to the next when it is let go. The seeds' own addresses are resolved and never
//! dialed as book peers; a book peer that turns out to be a seed counts as one. Outbound peers
//! that gave nothing new for [`Discovery::stall`] while others did are rotated out. A node
//! whose tip has not moved for [`Discovery::stale_tip`] while a peer claims a higher one (or
//! the tip is that old), or that is far behind and gains less than [`CATCH_UP`] times the pace
//! of the chain over [`Discovery::slow_sync`], drops the outbound peers that gave it no block
//! ([`unstick_victims`]) and holds a second seed until it has caught up.
//!
//! The address messages are only sent to a peer that announced them: right after `Hello`
//! every node sends `GetBlock` for the reserved key [`ADDR_SIGNAL`], which earlier releases
//! leave unanswered. Right after it comes [`DIGEST_SIGNAL`], with the lowest height from
//! which the node holds every proof: a peer that sent it is asked with `GetDigestBlocks`
//! while this node is below the checkpoint and answers it, with blocks it pruned
//! (`crate::prune`) and blocks below the asked height in digest form (`crate::stripped`).
//! A digest-form block is taken only on the checkpointed chain, never on an archive node, and
//! never relayed. An earlier node is only ever sent `Blocks`, which stop at a pruned block.
//! Address rules:
//! * `GetAddr` is answered once per connection and only on inbound connections, with at most
//!   [`ADDR_ANSWER`] addresses from a sample kept for half an hour;
//! * `Addr` carries at most `wire::MAX_ADDRS`; each source address may add addresses at
//!   [`ADDR_RATE`] per second after a burst of [`ADDR_BURST`] (beyond, they are dropped), and
//!   the book caps entries per group, per address and per source group; a short `Addr` in which
//!   a peer advertises its own address is passed on to two other peers;
//! * a node advertises its own address only when it is reachable: an outbound peer dialed it
//!   back on request (`CheckReach`, answered by `Reach` with the address it dialed, one per
//!   connection and [`REACH_RATE`] per second per node) and this node saw that peer's
//!   handshake; in auto mode the router's external address or two helpers of different groups
//!   must agree. Never while it uses a proxy;
//! * a node at its inbound limit that may not evict anyone answers a newcomer that said
//!   `Hello` and announced the address messages with `Full`: up to [`REDIRECT_ADDRS`]
//!   addresses it recently connected to, then closes ([`REDIRECT_RATE`]
//!   per second, [`REDIRECT_PARALLEL`] handshakes at once). The newcomer dials those.
//!
//! With the signal each node also sends `Rules`, the consensus changes it schedules
//! ([`crate::rules`]); a peer without the signal has the genesis rules. Once the chain reaches
//! the first height where a peer's rules differ (a node not upgraded for a fork), the peer
//! is dropped, not scored as misbehaving: its address stays out of the address book for a day
//! and inbound connections from it are refused for half an hour.
//!
//! Open (stated plainly): no header-first sync, and message sizes and timing are visible to a
//! network observer.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use z0_ledger::stake::MAX_BLOCK_STAKE_TXS;
use z0_ledger::{BlockId, LedgerError, PaymentTx, StakeKind, StakeReject, StakeTx, MAX_BLOCK_PAYMENTS};
use z0_mining::header::ChildHeader;
use z0_mining::anchor::AnchorError;
use z0_mining::{ChainError, Submitted};

use z0_relation::Digest64;

use crate::addrbook::{AddrBook, Group};
use crate::compact::{BlockKey, Compact, Partial, RelayBlock, WireTx};
use crate::dandelion::{Dandelion, DandelionParams, Route};
use crate::download::{Download, MAX_CHAIN, MIN_BEHIND};
use crate::fds::{self, Backoff, Every, Vital};
use crate::mempool::{payment_id, PaymentId, PaymentRefusal};
use crate::node::{lock_node, submit_payment, submit_stake, Incoming, Node, NodeError};
use crate::public_rpc::ClientKey;
use crate::seeding::{Held, Rotation};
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

/// Silence of the peer leading a catch-up after which another peer is asked.
const SYNC_LEAD_TIMEOUT: Duration = Duration::from_secs(8);
/// Time between two `GetChain` of a node that found no download to start.
const CHAIN_WAIT: Duration = Duration::from_secs(10);
/// Peers asked for the root of an epoch before its blocks are downloaded whole.
const ROOT_PEERS: usize = 2;
/// How often a download looks for silent peers while it waits for a block.
const DOWNLOAD_TICK: Duration = Duration::from_millis(20);
/// Threads that verify the proofs of blocks ahead during a download, at most.
const DOWNLOAD_CHECKERS: usize = 4;
/// How long a peer's new request for blocks waits for this node's last answer to go out.
const ANSWER_WAIT: Duration = Duration::from_secs(10);
/// An announced block this many blocks or more below the tip is old news: a node catching up
/// passed it on. It is not checked or passed on further.
const OLD_ANNOUNCEMENT_DEPTH: u64 = 32;
/// Stored bytes per `Blocks` answer at most (at least one block is always sent); further
/// bounded so the answer fits the message cap ([`batch_bytes`]).
pub const BATCH_BYTES: usize = 2 * 1024 * 1024;
/// Reference heights this close to the tip may differ on an honest peer's branch: an invalid
/// proof there scores less ([`SCORE_INVALID_PROOF_NEAR_TIP`]).
pub const REORG_SLACK: u64 = 6;
/// Announced blocks kept in memory to answer `GetBlockTxs` and `GetBlock` (further bounded
/// by bytes: twice the block byte limit, always at least one block).
pub const RECENT_BLOCKS: usize = 4;
/// Largest message a peer may send before its `Hello`.
const PRE_HELLO_MESSAGE: u32 = 2 * 1024 * 1024;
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
    /// Inbound peers at once. Connections still in the handshake count too, except that a
    /// newcomer for which a peer may be evicted is let in to finish its handshake first.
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
    /// `false`: a full node never evicts; newcomers are redirected (`Full`).
    pub evict: bool,
    /// Inbound handshakes in progress at once: beyond, a new connection is closed at once.
    pub max_handshaking: usize,
    /// Announcements of blocks this node does not need (held, or old news from a node that
    /// catches up) per second and burst, per peer. Past the burst the peer's announcements are
    /// ignored for `announce_mute`; a second burst meanwhile disconnects it. Answers to this
    /// node's requests do not count.
    pub announce_rate: f64,
    pub announce_burst: f64,
    pub announce_mute: Duration,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            max_inbound: 64,
            max_inbound_per_ip: 4,
            max_inbound_per_subnet: 8,
            send_queue_messages: 4096,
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
            evict: true,
            max_handshaking: 64,
            announce_rate: 0.2,
            announce_burst: 32.0,
            announce_mute: Duration::from_secs(600),
        }
    }
}

/// The reserved block key a node asks for right after `Hello` to say it speaks the address
/// messages. Earlier nodes do not hold such a block and leave the request unanswered.
pub const ADDR_SIGNAL: BlockKey = {
    let tag = b"z0 peer address exchange, version 1";
    let mut k = [0u8; 64];
    let mut i = 0;
    while i < tag.len() {
        k[i] = tag[i];
        i += 1;
    }
    k
};
/// The reserved block key a node asks for after [`ADDR_SIGNAL`] to say it speaks
/// `GetDigestBlocks`; its last eight bytes are the lowest height from which the node holds
/// every proof (0 on an archive node), see [`digest_signal`].
pub const DIGEST_SIGNAL: BlockKey = {
    let tag = b"z0 digest-form blocks, version 1";
    let mut k = [0u8; 64];
    let mut i = 0;
    while i < tag.len() {
        k[i] = tag[i];
        i += 1;
    }
    k
};

/// Sent right before [`DIGEST_SIGNAL`]: the sender speaks the epoch root messages
/// (`GetEpochRoot`, `EpochRoot`, `GetRootBlocks`, `crate::epochs`). Earlier nodes leave it
/// unanswered, and are never sent them.
pub const EPOCH_SIGNAL: BlockKey = {
    let tag = b"z0 epoch roots, version 1";
    let mut k = [0u8; 64];
    let mut i = 0;
    while i < tag.len() {
        k[i] = tag[i];
        i += 1;
    }
    k
};

/// The block id a node asks for right after its `Hello` to say it takes transaction
/// announcements (`HaveTx`) and answers `GetTx`.
pub const TX_SIGNAL: BlockKey = {
    let tag = b"z0 transaction announcements, version 1";
    let mut k = [0u8; 64];
    let mut i = 0;
    while i < tag.len() {
        k[i] = tag[i];
        i += 1;
    }
    k
};

/// Sent after [`TX_SIGNAL`]: the sender answers `GetChain`.
pub const CHAIN_SIGNAL: BlockKey = {
    let tag = b"z0 chain ids, version 1";
    let mut k = [0u8; 64];
    let mut i = 0;
    while i < tag.len() {
        k[i] = tag[i];
        i += 1;
    }
    k
};

/// [`DIGEST_SIGNAL`] carrying `full_from`.
pub fn digest_signal(full_from: u64) -> BlockKey {
    let mut k = DIGEST_SIGNAL;
    k[56..].copy_from_slice(&full_from.to_be_bytes());
    k
}

fn read_digest_signal(k: &BlockKey) -> Option<u64> {
    (k[..56] == DIGEST_SIGNAL[..56]).then(|| u64::from_be_bytes(k[56..].try_into().expect("eight bytes")))
}

/// Addresses in a `GetAddr` answer.
pub const ADDR_ANSWER: usize = 256;
/// Addresses each peer may add to the book: per second, and the burst.
pub const ADDR_RATE: f64 = 0.1;
pub const ADDR_BURST: f64 = 1000.0;
/// An `Addr` this short, of addresses seen this recently, is a node advertising itself and is
/// passed on to [`ADDR_RELAY_PEERS`] other peers.
const ADDR_RELAY_MAX: usize = 10;
const ADDR_RELAY_FRESH: u64 = 600;
const ADDR_RELAY_PEERS: usize = 2;
/// Addresses sent to a node turned away, redirects per second (burst 4x), and handshakes for
/// redirects at once.
pub const REDIRECT_ADDRS: usize = 16;
pub const REDIRECT_RATE: f64 = 2.0;
pub const REDIRECT_PARALLEL: usize = 4;
/// Dial-backs for `CheckReach` per second (burst 4x).
pub const REACH_RATE: f64 = 1.0;
/// Chance that a relay ends the stem of a vote batch it received on the stem.
const VOTE_STEM_FLUFF: f64 = 0.5;
/// Outbound dials in progress at once, besides the configured peers.
const MAX_DIALING: usize = 3;
/// Seeds a node stays connected to, and while it is stuck or its seed led it to no other peer.
const SEEDS_HELD: usize = 1;
const SEEDS_STUCK: usize = 2;
/// A node far behind should gain blocks at this many times the pace of the chain.
const CATCH_UP: u64 = 10;
/// A seed that led to no other peer by then is not the only one asked.
const SEED_ALONE: Duration = Duration::from_secs(10);
/// A seed connected this long is dialed again without delay once it is lost; seed names are
/// resolved again this often.
const SEED_SETTLE: Duration = Duration::from_secs(30);
const SEED_RESOLVE: Duration = Duration::from_secs(3600);
/// A stuck node keeps outbound peers connected for less than this, and drops at most
/// [`UNSTICK_CALM`] at a time while no peer claims a higher tip.
const UNSTICK_GRACE: Duration = Duration::from_secs(120);
const UNSTICK_CALM: usize = 2;
/// Inbound peers that gave only transactions and are kept from eviction, the latest first.
pub const PROTECT_TX_PEERS: usize = 8;
/// An inbound peer this many blocks below the tip counts as behind for the eviction.
const BEHIND_BLOCKS: u64 = 30;
/// A newcomer must begin its handshake within this: long, for links that filter or delay it.
const HELLO_WAIT: Duration = Duration::from_secs(30);
/// Longest wait between two dials of a configured peer or seed.
const MAX_REDIAL: Duration = Duration::from_secs(300);
/// The address book is saved this often (and when the node stops).
const BOOK_SAVE: Duration = Duration::from_secs(300);

/// Whether and how this node advertises its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advertise {
    Off,
    /// The address a peer dialed back.
    Auto,
    /// This address, once a peer dialed back the port.
    Fixed(SocketAddr),
}

/// Peer discovery settings (module docs). `Default` is z0d's for a node that does not listen
/// publicly.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Discovery {
    /// Learn addresses and dial peers from the book.
    pub enabled: bool,
    pub target_outbound: usize,
    /// Outbound peers of a node in step with the chain; the others are let go.
    pub settled_outbound: usize,
    pub advertise: Advertise,
    /// Accept addresses that are not publicly routable (local test networks).
    pub local: bool,
    /// The port peers reach this node on, if it differs from the listening port (a router
    /// mapping), and the address the router reported.
    pub external_port: Option<u16>,
    pub external_ip: Option<IpAddr>,
    pub tick: Duration,
    pub rotate_every: Duration,
    pub stall: Duration,
    /// A tip that has not moved for this long, while a peer claims a higher one or the tip is
    /// that old, makes the node look for other peers.
    pub stale_tip: Duration,
    /// How long a node far behind may gain too little before it looks for other peers.
    pub slow_sync: Duration,
    pub reach_every: Duration,
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            enabled: true,
            target_outbound: 8,
            settled_outbound: 8,
            advertise: Advertise::Off,
            local: false,
            external_port: None,
            external_ip: None,
            tick: Duration::from_secs(1),
            rotate_every: Duration::from_secs(600),
            stall: Duration::from_secs(1200),
            stale_tip: Duration::from_secs(600),
            slow_sync: Duration::from_secs(180),
            reach_every: Duration::from_secs(1800),
        }
    }
}

/// An advertised peer address and when it was last seen (unix seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAddr {
    pub addr: SocketAddr,
    pub seen: u64,
}

/// Why this node holds a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    Inbound,
    /// A configured peer, kept connected.
    Manual,
    /// A seed.
    Seed,
    /// An address from the book.
    Discovered,
}

impl PeerKind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Manual => "peer",
            Self::Seed => "seed",
            Self::Discovered => "discovered",
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// This node's reachability as peers saw it.
#[derive(Default)]
struct Reach {
    /// The address a peer dialed back, and when.
    public: Option<(SocketAddr, Instant)>,
    last_ask: Option<Instant>,
    failures: u32,
    /// Addresses helpers reported, with the helper's group.
    reports: Vec<(IpAddr, Group, Instant)>,
    /// The address the last helper saw this node at, reachable or not.
    seen: Option<(IpAddr, Instant)>,
}

/// Retry times of configured peers and seeds: doubling from `every` to [`MAX_REDIAL`].
#[derive(Default)]
struct Redial(HashMap<String, (Instant, u32)>);

impl Redial {
    fn due(&self, t: &str, now: Instant) -> bool {
        self.0.get(t).is_none_or(|(at, _)| now >= *at)
    }

    fn failed(&mut self, t: &str, every: Duration, now: Instant) {
        let e = self.0.entry(t.to_string()).or_insert((now, 0));
        e.1 = e.1.saturating_add(1);
        e.0 = now + (every * 2u32.saturating_pow(e.1 - 1)).min(MAX_REDIAL.max(every));
    }

    fn wait(&mut self, t: &str, until: Instant) {
        self.0.insert(t.to_string(), (until, 0));
    }
}

/// State of the discovery loop.
#[derive(Default)]
struct Outbound {
    dialing: Arc<Mutex<HashSet<SocketAddr>>>,
    seed_dialing: Arc<AtomicBool>,
    next_seed: usize,
    redial: Redial,
    last_rotate: Option<Instant>,
    last_save: Option<Instant>,
    saved_once: bool,
    anchors_done: bool,
    /// Source group of each book peer dialed while unconfirmed.
    sources: HashMap<SocketAddr, Group>,
    /// The tip height and since when it is unchanged, and the last time stuck peers went.
    tip: Option<(u64, Instant)>,
    /// The tip height when the pace was last measured, and whether it was too slow.
    pace: Option<(u64, Instant)>,
    slow: bool,
    last_unstick: Option<Instant>,
    last_resolve: Option<Instant>,
}

/// Misbehaviour points (module docs).
pub const SCORE_INVALID_PROOF: u32 = 100;
pub const SCORE_INVALID_PROOF_NEAR_TIP: u32 = 25;
pub const SCORE_INVALID_BLOCK: u32 = 50;
/// A message that stalls after this many bytes scores [`SCORE_SLOW_MESSAGE`].
const SLOW_MESSAGE_BYTES: u64 = 1024 * 1024;
const SCORE_SLOW_MESSAGE: u32 = 25;
/// Free registration work that fails against an anchor two branches may still disagree on.
const SCORE_UNSETTLED_WORK: u32 = 2;
/// Proof budget one free registration takes for its Argon2 evaluation.
const REGISTRATION_WORK_BYTES: usize = 1 << 20;
pub const SCORE_MALFORMED: u32 = 50;
/// Points forgotten per second (10 a minute).
const SCORE_DECAY_PER_SEC: f64 = 1.0 / 6.0;
const MAX_TRACKED: usize = 65_536;
/// Transactions whose peers are remembered ([`TxSources`]), and for how long.
const MAX_TX_SOURCES: usize = 4096;
const TX_SOURCES_TTL: Duration = Duration::from_secs(600);
/// How long the address of a peer on other consensus rules is turned away, and how many
/// such addresses are kept.
const OTHER_RULES_REFUSAL: Duration = Duration::from_secs(30 * 60);
const MAX_RULES_REFUSALS: usize = 4096;
/// Announced transactions this node asked for and has not received: how long one peer is given
/// to answer before the next announcer is asked, how long an entry lives, and how many.
const TX_REQUEST_WAIT: Duration = Duration::from_secs(10);
const TX_REQUEST_TTL: Duration = Duration::from_secs(120);
const MAX_TX_REQUESTS: usize = 4096;
/// Announced transactions asked of one peer at a time, at most.
const MAX_TX_REQUESTS_PER_PEER: usize = 32;
/// Announced transactions one peer may hold a place for while nobody else has announced them.
const MAX_TX_ANNOUNCED_PER_PEER: usize = 4 * MAX_TX_REQUESTS_PER_PEER;
/// Transaction kinds in `HaveTx` and `GetTx`.
const TX_PAYMENT: u8 = 0;
const TX_STAKE: u8 = 1;
/// Identities remembered for trust-on-first-use logging.
const MAX_KNOWN_IDENTITIES: usize = 4096;
/// Peers at one address at once from which it counts as shared: scores and bans then apply
/// to each identity there, and the address itself is banned after [`SHARED_BANS`] of them.
const SHARED_ADDR_PEERS: usize = 3;
const SHARED_BANS: usize = 3;
/// Source addresses whose address budget is remembered.
const MAX_ADDR_BUDGETS: usize = 4096;
/// Unconfirmed book entries of one source group among the outbound peers at most.
const MAX_OUTBOUND_PER_SOURCE: usize = 2;
/// How long after `CheckReach` the dial-back may arrive, and how long a helper's report
/// counts towards agreeing on this node's address.
const REACH_WAIT: Duration = Duration::from_secs(20);
const REACH_AGREE: Duration = Duration::from_secs(4 * 3600);

/// Who a misbehaviour score and a ban apply to: the address (IPv4, IPv6 /64), or the identity
/// for loopback connections (Tor and local proxies share 127.0.0.1).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum BanKey {
    Addr(ClientKey),
    Identity(Fingerprint),
    /// One node behind an address several nodes use at once (a carrier NAT).
    Shared(ClientKey, Fingerprint),
}

impl std::fmt::Display for BanKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BanKey::Addr(k) => write!(f, "{}", k.ip()),
            BanKey::Identity(id) => write!(f, "identity {}", hex::encode(id)),
            BanKey::Shared(k, id) => write!(f, "{} identity {}", k.ip(), hex::encode(id)),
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
        // Enough nodes of one shared address banned: the address goes too.
        if let BanKey::Shared(k, _) = key {
            let n = self.banned.iter().filter(|(b, until)| matches!(b, BanKey::Shared(c, _) if *c == k) && **until > now).count();
            if n >= SHARED_BANS {
                self.banned.insert(BanKey::Addr(k), now + limits.ban_duration);
            }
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
    /// Those past their handshake.
    settled: usize,
    per_ip: HashMap<ClientKey, usize>,
    per_subnet: HashMap<[u8; 16], usize>,
}

impl InboundCount {
    /// Take a slot for a connection from `ip` (`None`: unknown address), if the limits allow.
    #[cfg(test)]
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
    settled: bool,
}

impl InboundSlot {
    /// The connection finished its handshake. Returns how many others had.
    fn settle(&mut self) -> usize {
        self.settled = true;
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        count.settled += 1;
        count.settled - 1
    }
}

impl Drop for InboundSlot {
    fn drop(&mut self) {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        count.settled -= usize::from(self.settled);
        count.give_back(self.keys);
    }
}

/// Takes a peer off the list and closes its connection when its reader ends, also when the
/// reader fails: the writer and its descriptors go with it.
struct Gone {
    net: Network,
    id: PeerId,
    tx: PeerTx,
}

impl Drop for Gone {
    fn drop(&mut self) {
        self.net.tx_asker_gone(self.id);
        self.net.peers.lock().unwrap_or_else(|e| e.into_inner()).retain(|p| p.info.id != self.id);
        self.net.drop_sync_lead(self.id);
        if let Some(d) = self.net.download().as_mut() {
            d.gone(self.id);
        }
        self.tx.disconnect();
    }
}

/// Inbound slots kept free for newcomers: from this many below the limit an inbound peer
/// makes way for a new connection when one may.
pub fn spare_inbound(max_inbound: usize) -> usize {
    (max_inbound / 16).min(8)
}

/// An inbound peer as the eviction sees it.
struct Candidate {
    id: PeerId,
    subnet: Option<[u8; 16]>,
    /// When it last gave this node a new block or transaction, and a new block.
    useful: Option<Instant>,
    block: Option<Instant>,
    /// Its known height is [`BEHIND_BLOCKS`] or more below ours.
    behind: bool,
}

/// The inbound peer to disconnect for a new connection. Kept: those that gave a new block
/// within `protect`, and the [`PROTECT_TX_PEERS`] that gave a transaction within it latest.
/// Of the others one of the most crowded subnet; there the one that never gave anything, else
/// the one that gave longest ago; then one that is behind; then the most recently connected.
fn eviction_victim(peers: &[Candidate], now: Instant, protect: Duration) -> Option<PeerId> {
    let recent = |t: Option<Instant>| t.is_some_and(|at| now.duration_since(at) < protect);
    let mut givers: Vec<&Candidate> = peers.iter().filter(|c| recent(c.useful) && !recent(c.block)).collect();
    givers.sort_by_key(|c| Reverse(c.useful));
    let kept: HashSet<PeerId> = givers.iter().take(PROTECT_TX_PEERS).map(|c| c.id).collect();
    let crowd = |c: &Candidate| peers.iter().filter(|p| p.subnet == c.subnet).count();
    peers
        .iter()
        .filter(|c| !recent(c.block) && !kept.contains(&c.id))
        .max_by_key(|c| (crowd(c), Reverse(c.useful), c.behind, c.id))
        .map(|c| c.id)
}

/// An outbound peer as the stuck check sees it.
struct Quiet {
    id: PeerId,
    kind: PeerKind,
    since: Instant,
    /// When it last gave this node a new block.
    block: Option<Instant>,
}

/// The outbound peers a node whose tip is stuck lets go: book peers connected for
/// [`UNSTICK_GRACE`] that gave no block within `stale`, the longest connected first; with no
/// peer claiming a higher tip (`ahead`) at most [`UNSTICK_CALM`] of them, else seeds too.
fn unstick_victims(peers: &[Quiet], now: Instant, stale: Duration, ahead: bool) -> Vec<PeerId> {
    let mut quiet: Vec<&Quiet> = peers
        .iter()
        .filter(|p| (p.kind == PeerKind::Discovered || (ahead && p.kind == PeerKind::Seed)) && now.duration_since(p.since) >= UNSTICK_GRACE && !p.block.is_some_and(|b| now.duration_since(b) < stale))
        .collect();
    quiet.sort_by_key(|p| (p.since, p.id));
    if !ahead {
        quiet.truncate(UNSTICK_CALM);
    }
    quiet.into_iter().map(|p| p.id).collect()
}

/// Outbound connections to seeds: dialed as one, or a book peer at an address a seed has.
fn seed_connections(peers: &[(PeerInfo, Instant, Option<Instant>)], seed_addrs: &HashSet<SocketAddr>) -> Vec<PeerId> {
    peers
        .iter()
        .filter(|(i, _, _)| i.kind == PeerKind::Seed || (i.kind == PeerKind::Discovered && i.addr.is_some_and(|a| seed_addrs.contains(&a))))
        .map(|(i, _, _)| i.id)
        .collect()
}

/// Whether a node `behind` that went from height `was` to `height` in `took` gains too little.
fn gains_too_little(behind: bool, was: u64, height: u64, took: Duration, spacing: u64) -> bool {
    behind && height.saturating_sub(was) < (CATCH_UP * took.as_secs() / spacing.max(1)).max(1)
}

/// Wait up to `wait` for the first bytes of a newcomer's handshake.
fn first_bytes(stream: &TcpStream, wait: Duration) -> std::io::Result<()> {
    stream.set_read_timeout(Some(wait))?;
    match stream.peek(&mut [0u8; 1]) {
        Ok(0) => Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed before the handshake")),
        Ok(_) => Ok(()),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no handshake within {} s", wait.as_secs())))
        }
        Err(e) => Err(e),
    }
}

fn handshake_error_of(e: transport::HandshakeError) -> std::io::Error {
    handshake_error(e.into())
}

/// A read or write deadline that passed shows as `WouldBlock` on Unix.
fn handshake_error(e: std::io::Error) -> std::io::Error {
    if e.kind() == std::io::ErrorKind::WouldBlock {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake timed out")
    } else {
        e
    }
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

/// What to do with a block announcement of a peer ([`Announced::heed`]).
#[derive(Debug, PartialEq, Eq)]
enum Heed {
    Look,
    Ignore,
    Mute,
    Drop,
}

/// A peer's budget for announcements of blocks this node does not need.
struct Announced {
    budget: Rate,
    mute: Duration,
    muted: Option<Instant>,
}

impl Announced {
    fn new(limits: &PeerLimits) -> Self {
        Self { budget: Rate::new(limits.announce_rate, limits.announce_burst.max(1.0)), mute: limits.announce_mute, muted: None }
    }

    /// `wanted` is asked only while the peer is not muted.
    fn heed(&mut self, wanted: impl FnOnce() -> bool) -> Heed {
        if self.muted.is_some_and(|at| at.elapsed() < self.mute) {
            return if self.budget.try_take(1.0) { Heed::Ignore } else { Heed::Drop };
        }
        if wanted() {
            return Heed::Look;
        }
        if self.budget.try_take(1.0) {
            return Heed::Ignore;
        }
        self.muted = Some(Instant::now());
        self.budget.tokens = self.budget.burst;
        Heed::Mute
    }
}

/// A peer's bounded send queue: messages and bytes. A peer whose queue is full does
/// not read what it asked for (or cannot keep up); it is disconnected instead of buffered.
#[derive(Clone)]
struct PeerTx {
    tx: SyncSender<(Out, usize, Option<Served>)>,
    queued: Arc<AtomicUsize>,
    max_bytes: usize,
    conn: Arc<TcpStream>,
    /// When the peer last gave this node a new block or transaction, and a new block.
    useful: Arc<Mutex<Option<Instant>>>,
    block: Arc<Mutex<Option<Instant>>>,
    /// The highest block the peer is known to have: its `Hello`, its requests, its blocks.
    height: Arc<AtomicU64>,
    /// This node asked the peer to dial it back (once per connection).
    asked_reach: Arc<AtomicBool>,
    /// The peer sent the consensus changes this node schedules (`Rules`): it takes stake
    /// statements beyond `MAX_STATEMENT_BYTES`, which earlier releases refuse as malformed.
    same_rules: Arc<AtomicBool>,
    /// One more than the height from which the peer holds every proof ([`DIGEST_SIGNAL`]);
    /// 0 when it did not say.
    digest: Arc<AtomicU64>,
    /// The peer sent [`EPOCH_SIGNAL`], and the epochs whose root this node asked it for,
    /// true once it answered: one ask and one answer per epoch.
    epochs: Arc<AtomicBool>,
    asked_roots: Arc<Mutex<std::collections::BTreeMap<u64, bool>>>,
    /// The peer sent [`TX_SIGNAL`]: transactions are announced to it by id.
    announces: Arc<AtomicBool>,
    /// The peer sent [`CHAIN_SIGNAL`].
    names_chain: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
    /// Messages in the channel not written yet, and the channel's size.
    pending: Arc<AtomicUsize>,
    capacity: usize,
}

impl PeerTx {
    fn mark_useful(&self) {
        *self.useful.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    fn last_useful(&self) -> Option<Instant> {
        *self.useful.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn mark_block(&self, height: Option<u64>) {
        self.mark_useful();
        *self.block.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        if let Some(h) = height {
            self.note_height(h);
        }
    }

    fn last_block(&self) -> Option<Instant> {
        *self.block.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn note_height(&self, height: u64) {
        self.height.fetch_max(height, Ordering::SeqCst);
    }

    fn height(&self) -> u64 {
        self.height.load(Ordering::SeqCst)
    }

    /// Queue `m`; false (and the peer is disconnected) if its queue is full or it is gone.
    fn send(&self, m: Msg) -> bool {
        self.send_with(m, None)
    }

    fn send_with(&self, m: Msg, served: Option<Served>) -> bool {
        self.withholds(&m) || self.queue(Out::Msg(m), served)
    }

    /// Whether `m` waits for the peer to say it follows the same rules.
    fn withholds(&self, m: &Msg) -> bool {
        match m {
            Msg::NewStake { statement, .. } | Msg::NewStemStake { statement, .. } => {
                statement.len() > z0_relation::MAX_STATEMENT_BYTES && !self.same_rules.load(Ordering::SeqCst)
            }
            _ => false,
        }
    }

    /// Queue the announcement `m` if the peer keeps up.
    fn announce(&self, m: Msg) -> Queued {
        if self.withholds(&m) {
            return Queued::Skipped;
        }
        self.put(Out::Msg(m), None, Some((self.max_bytes / 4, self.capacity / 2)))
    }

    /// Queue the transaction `m` the peer asked for. It has more room than an announcement and
    /// still leaves some for blocks. One that does not fit is left out, and the peer asks another.
    fn answer(&self, m: Msg) -> Queued {
        if self.withholds(&m) {
            return Queued::Skipped;
        }
        self.put(Out::Msg(m), None, Some((self.max_bytes / 2, self.capacity - self.capacity / 4)))
    }

    fn queue(&self, m: Out, served: Option<Served>) -> bool {
        // Announcements are skipped for a peer that is not keeping up (one still syncing, or
        // on a slow link): it asks for what it misses, and is not dropped for them.
        let gossip = matches!(&m, Out::Msg(Msg::CompactBlock(_) | Msg::NewPayment { .. } | Msg::NewStemPayment { .. } | Msg::NewStake { .. } | Msg::NewStemStake { .. } | Msg::HaveTx { .. } | Msg::Addr { .. }));
        self.put(m, served, gossip.then_some((self.max_bytes / 4, self.capacity / 2))) != Queued::Gone
    }

    /// Queue `m`. With `room` (bytes, messages) it is skipped when the queue would hold more;
    /// without, a full queue disconnects the peer.
    fn put(&self, m: Out, served: Option<Served>, room: Option<(usize, usize)>) -> Queued {
        let size = m.wire_size();
        if room.is_some_and(|(bytes, messages)| self.queued.load(Ordering::SeqCst).saturating_add(size) > bytes || self.pending.load(Ordering::SeqCst) >= messages) {
            return Queued::Skipped;
        }
        let before = self.queued.fetch_add(size, Ordering::SeqCst);
        // One message always fits an empty queue (the message cap bounds it).
        if before > 0 && before + size > self.max_bytes {
            self.queued.fetch_sub(size, Ordering::SeqCst);
            if room.is_some() {
                return Queued::Skipped;
            }
            self.drop_slow(&format!("{before} bytes queued"));
            return Queued::Gone;
        }
        self.pending.fetch_add(1, Ordering::SeqCst);
        match self.tx.try_send((m, size, served)) {
            Ok(()) => Queued::Sent,
            Err(e) => {
                self.pending.fetch_sub(1, Ordering::SeqCst);
                self.queued.fetch_sub(size, Ordering::SeqCst);
                match e {
                    TrySendError::Disconnected(_) => self.disconnect(),
                    TrySendError::Full(_) if room.is_some() => return Queued::Skipped,
                    TrySendError::Full(_) => self.drop_slow(&format!("message queue full, {before} bytes")),
                }
                Queued::Gone
            }
        }
    }

    fn disconnect(&self) {
        let _ = self.conn.shutdown(std::net::Shutdown::Both);
    }

    fn drop_slow(&self, why: &str) {
        if !self.dropped.swap(true, Ordering::SeqCst) {
            let addr = self.conn.peer_addr().map_or_else(|_| "?".into(), |a| a.to_string());
            eprintln!("z0d: peer {addr} too slow: {why}");
        }
        self.disconnect();
    }
}

/// What became of a message for a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Queued {
    Sent,
    /// Left out: the peer is behind, or cannot take the message yet.
    Skipped,
    /// The peer is disconnected.
    Gone,
}

/// What a peer's writer sends. Answers from a held block keep a handle on it and are encoded
/// when written, so the same block queued for many peers is not copied for each.
enum Out {
    Msg(Msg),
    /// `NewBlock` of the block.
    Block(Arc<RelayBlock>),
    /// `BlockTxs` with the block's transactions at these positions (checked when queued).
    Txs(Arc<RelayBlock>, Vec<u32>),
}

impl Out {
    fn txs<'a>(b: &'a RelayBlock, indexes: &[u32]) -> Vec<crate::compact::TxRef<'a>> {
        indexes.iter().map(|i| b.tx_ref(*i).expect("positions checked when queued")).collect()
    }

    fn wire_size(&self) -> usize {
        match self {
            Out::Msg(m) => m.wire_size(),
            Out::Block(b) => crate::wire::new_block_len(&b.header, &b.seal, b.encoded_body()),
            Out::Txs(b, indexes) => crate::wire::block_txs_len(&Self::txs(b, indexes)),
        }
    }

    fn encode(&self, max: u32) -> std::io::Result<Vec<u8>> {
        match self {
            Out::Msg(m) => encode_msg(m, max),
            _ if self.wire_size() as u64 > max as u64 => Err(std::io::Error::other("message too large")),
            Out::Block(b) => Ok(crate::wire::encode_new_block(&b.header, &b.seal, b.encoded_body())),
            Out::Txs(b, indexes) => Ok(crate::wire::encode_block_txs(&b.key, &Self::txs(b, indexes))),
        }
    }
}

/// Stored bytes of `Blocks` answers queued for all peers together: a `GetBlocks` waits while
/// the answers already queued and its own would pass this (one answer is always allowed).
pub const SERVE_QUEUE_BYTES: usize = 256 * 1024 * 1024;

/// A `Blocks` answer counted in [`Network`]'s serving total until it is written or dropped.
struct Served(Arc<AtomicUsize>, usize, Option<Arc<AtomicUsize>>);

/// An inbound handshake in progress, counted until dropped.
struct Handshaking(Arc<AtomicUsize>);

impl Handshaking {
    fn start(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count.clone())
    }
}

impl Drop for Handshaking {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::SeqCst);
        if let Some(answers) = &self.2 {
            answers.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// A peer that was just sent blocks may stay silent this many idle timeouts: it validates the
/// batch before it reads its next message.
pub const SERVED_PATIENCE: u32 = 10;
/// Time allowed for the transport handshake ([`PeerLimits::handshake_timeout`]).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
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
    /// Ask for peer addresses (answered once per inbound connection).
    GetAddr,
    /// Peer addresses: an answer to `GetAddr`, or a node advertising itself.
    Addr { addrs: Vec<PeerAddr> },
    /// The sender is at its inbound limit: try these instead. The connection then closes.
    Full { addrs: Vec<PeerAddr> },
    /// Dial this node back on `port` at the address the connection comes from.
    CheckReach { port: u16 },
    /// The answer: whether the dial-back reached this node, and the address it dialed.
    Reach { ok: bool, addr: SocketAddr },
    /// The consensus changes the sender schedules after genesis ([`crate::rules`]).
    Rules { changes: Vec<(u64, [u8; 32])> },
    /// As `GetBlocks`, from a node that takes the blocks up to `below` in digest form. Only
    /// sent to a peer that sent [`DIGEST_SIGNAL`].
    GetDigestBlocks { locator: Vec<BlockId>, below: u64 },
    /// The answer to `GetDigestBlocks`: as `Blocks`, each block marked when its body is in
    /// digest form (`crate::stripped`).
    DigestBlocks { blocks: Vec<(WireBlock, bool)>, more: bool },
    /// The root package of the epoch starting at `start` (`crate::epochs`). Only sent to a
    /// peer that sent [`EPOCH_SIGNAL`], as are the two below.
    GetEpochRoot { start: u64 },
    /// The answer: the package, empty if the sender holds none.
    EpochRoot { start: u64, package: Vec<u8> },
    /// As `GetBlocks`, from a node that holds the root of the epoch up to `below`: blocks up to
    /// that height come without their payment proofs (`stripped::encode_payments`), answered
    /// with `DigestBlocks`.
    GetRootBlocks { locator: Vec<BlockId>, below: u64 },
    /// Transactions the sender admitted, by kind (0 payment, 1 stake) and id. Only sent to a
    /// peer that sent [`TX_SIGNAL`]; the peer asks for the ones it lacks with `GetTx`.
    HaveTx { ids: Vec<(u8, Digest64)> },
    /// Ask for announced transactions; each one still pooled is answered with `NewPayment` or
    /// `NewStake`.
    GetTx { ids: Vec<(u8, Digest64)> },
    /// Ask for the ids of the blocks after the first `locator` entry on the peer's chain. Only
    /// sent to a peer that sent [`CHAIN_SIGNAL`].
    GetChain { locator: Vec<BlockId> },
    /// The answer: the ids after `from`, in order.
    Chain { from: BlockId, ids: Vec<BlockId> },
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

/// Bytes a stake transaction takes of its peer's proof budget. The work of a free registration
/// counts like a proof, though it carries none.
fn verify_cost(kind: u8, proof: &[u8]) -> usize {
    let work = if kind == StakeKind::FreeRegistration as u8 { REGISTRATION_WORK_BYTES } else { 0 };
    proof.len().max(work)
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
    pub kind: PeerKind,
    /// The peer's authenticated identity.
    pub identity: Fingerprint,
}

struct Peer {
    info: PeerInfo,
    tx: PeerTx,
    since: Instant,
    /// The peer announced the address messages ([`ADDR_SIGNAL`]).
    addr_ok: Arc<AtomicBool>,
}

/// What the message loop of one connection knows about it.
struct Conn {
    id: PeerId,
    key: BanKey,
    kind: PeerKind,
    addr: Option<SocketAddr>,
    target: Option<String>,
    identity: Fingerprint,
    addr_ok: Arc<AtomicBool>,
}

impl Conn {
    fn outbound(&self) -> bool {
        self.kind != PeerKind::Inbound
    }
}

type PeerList = Arc<Mutex<Vec<Peer>>>;

struct DandelionState {
    d: Dandelion<PeerId>,
    timer_running: bool,
    /// This node's own stem transactions: the relay they went to, and whether they were sent
    /// along a second stem already.
    own: HashMap<Digest64, (PeerId, bool)>,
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
        Err(NodeError::OffCheckpoint) => Offer::BelowFinality("a branch off the checkpointed chain".into()),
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
    /// Valid work under a seal the rules refuse: possibly a peer's altered copy of a valid
    /// block, so nobody is scored and the key is not remembered.
    BadSeal(String),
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

    fn remove(&mut self, key: &BlockKey) {
        if self.set.remove(key) {
            self.order.retain(|k| k != key);
        }
    }
}

/// Block relay messages this node sent since it started, with their encoded bytes, and the
/// payments and stake transactions it sent, with theirs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub compact_blocks: u64,
    pub full_blocks: u64,
    pub tx_requests: u64,
    pub tx_answers: u64,
    pub block_requests: u64,
    pub bytes: u64,
    pub payments: u64,
    pub stakes: u64,
    pub tx_bytes: u64,
    /// `HaveTx` and `GetTx` messages sent.
    pub announced: u64,
    pub asked: u64,
}

impl RelayStats {
    fn count(&mut self, m: &Out, bytes: usize) {
        let n = match m {
            Out::Msg(Msg::NewPayment { .. } | Msg::NewStemPayment { .. }) => {
                self.payments += 1;
                self.tx_bytes += bytes as u64;
                return;
            }
            Out::Msg(Msg::NewStake { .. } | Msg::NewStemStake { .. }) => {
                self.stakes += 1;
                self.tx_bytes += bytes as u64;
                return;
            }
            Out::Msg(Msg::HaveTx { .. }) => {
                self.announced += 1;
                return;
            }
            Out::Msg(Msg::GetTx { .. }) => {
                self.asked += 1;
                return;
            }
            Out::Msg(Msg::CompactBlock(_)) => &mut self.compact_blocks,
            Out::Msg(Msg::NewBlock { .. }) | Out::Block(_) => &mut self.full_blocks,
            Out::Msg(Msg::GetBlockTxs { .. }) => &mut self.tx_requests,
            Out::Msg(Msg::BlockTxs { .. }) | Out::Txs(..) => &mut self.tx_answers,
            Out::Msg(Msg::GetBlock { block }) if *block != ADDR_SIGNAL && *block != EPOCH_SIGNAL && *block != TX_SIGNAL && *block != CHAIN_SIGNAL && read_digest_signal(block).is_none() => &mut self.block_requests,
            _ => return,
        };
        *n += 1;
        self.bytes += bytes as u64;
    }
}

/// The peers that sent, or were sent, each recent transaction: a broadcast skips them. Oldest
/// first; an entry is forgotten after [`TX_SOURCES_TTL`] or when the table is full.
#[derive(Default)]
struct TxSources {
    peers: HashMap<Digest64, (Vec<PeerId>, Instant)>,
    order: VecDeque<Digest64>,
}

impl TxSources {
    fn note(&mut self, id: Digest64, peer: PeerId, now: Instant) {
        self.expire(now);
        if let Some((peers, _)) = self.peers.get_mut(&id) {
            if !peers.contains(&peer) {
                peers.push(peer);
            }
            return;
        }
        if self.order.len() >= MAX_TX_SOURCES {
            if let Some(old) = self.order.pop_front() {
                self.peers.remove(&old);
            }
        }
        self.peers.insert(id, (vec![peer], now));
        self.order.push_back(id);
    }

    fn peers(&mut self, id: &Digest64, now: Instant) -> Vec<PeerId> {
        self.expire(now);
        self.peers.get(id).map(|(p, _)| p.clone()).unwrap_or_default()
    }

    fn expire(&mut self, now: Instant) {
        while let Some(id) = self.order.front() {
            if self.peers.get(id).is_some_and(|(_, at)| now.duration_since(*at) < TX_SOURCES_TTL) {
                break;
            }
            let id = *id;
            self.order.pop_front();
            self.peers.remove(&id);
        }
    }
}

/// Announced transactions this node lacks: who announced each, and whom it asked when.
#[derive(Default)]
struct TxRequests {
    wanted: HashMap<Digest64, TxRequest>,
    /// The thread that asks again is running.
    timer: bool,
}

struct TxRequest {
    kind: u8,
    /// The peer that announced it first.
    first: PeerId,
    announcers: Vec<Announcer>,
    asked: Option<(PeerId, Instant)>,
    /// Requests sent so far.
    asks: u8,
    since: Instant,
}

struct Announcer {
    peer: PeerId,
    outbound: bool,
    asked: bool,
}

/// Requests for one announced transaction, after which a peer already asked is not asked again:
/// a slow answer is not asked for over and over. Every announcer gets one.
const MAX_TX_ASKS: u8 = 3;

impl TxRequest {
    /// Nobody is being asked for it right now.
    fn waiting(&self, now: Instant) -> bool {
        !self.asked.is_some_and(|(_, at)| now.duration_since(at) < TX_REQUEST_WAIT)
    }

    fn may_ask(&self, a: &Announcer) -> bool {
        !a.asked || self.asks < MAX_TX_ASKS
    }

    /// The announcer to ask next among the `free` ones: one not asked yet, outbound first,
    /// else the one after the last asked, in turn.
    fn next(&self, free: impl Fn(PeerId) -> bool) -> Option<PeerId> {
        let n = self.announcers.len();
        let from = self.asked.and_then(|(p, _)| self.announcers.iter().position(|a| a.peer == p)).map_or(0, |i| i + 1);
        (0..n).map(|k| &self.announcers[(from + k) % n]).filter(|a| free(a.peer) && self.may_ask(a)).min_by_key(|a| (a.asked, !a.asked && !a.outbound)).map(|a| a.peer)
    }

    fn ask(&mut self, peer: PeerId, now: Instant) {
        self.asked = Some((peer, now));
        self.asks = self.asks.saturating_add(1);
        if let Some(a) = self.announcers.iter_mut().find(|a| a.peer == peer) {
            a.asked = true;
        }
    }
}

impl TxRequests {
    /// Transactions `peer` was asked for and has not sent yet.
    fn in_flight(&self, peer: PeerId, now: Instant) -> usize {
        self.wanted.values().filter(|r| !r.waiting(now) && r.asked.is_some_and(|(p, _)| p == peer)).count()
    }

    /// `peer` announced `id`: whether to ask it now. Not while another peer has been asked
    /// lately, nor while `peer` has its share of requests open; the entry waits for the next
    /// announcement or for `peer` to send something.
    fn announced(&mut self, kind: u8, id: Digest64, peer: PeerId, outbound: bool, now: Instant) -> bool {
        if !self.wanted.contains_key(&id) {
            if self.wanted.values().filter(|r| r.first == peer).count() >= MAX_TX_ANNOUNCED_PER_PEER {
                return false;
            }
            if self.wanted.len() >= MAX_TX_REQUESTS {
                self.wanted.retain(|_, r| now.duration_since(r.since) < TX_REQUEST_TTL);
            }
            if self.wanted.len() >= MAX_TX_REQUESTS {
                // full of transactions nobody sends: the oldest one not asked for right now
                // makes room
                let Some(oldest) = self.wanted.iter().filter(|(_, r)| r.waiting(now)).min_by_key(|(_, r)| r.since).map(|(id, _)| *id) else {
                    return false;
                };
                self.wanted.remove(&oldest);
            }
        }
        let open = self.in_flight(peer, now);
        let r = self.wanted.entry(id).or_insert_with(|| TxRequest { kind, first: peer, announcers: vec![], asked: None, asks: 0, since: now });
        if !r.announcers.iter().any(|a| a.peer == peer) {
            r.announcers.push(Announcer { peer, outbound, asked: false });
        }
        let ask = r.waiting(now) && open < MAX_TX_REQUESTS_PER_PEER && r.announcers.iter().any(|a| a.peer == peer && r.may_ask(a));
        if ask {
            r.ask(peer, now);
        }
        ask
    }

    /// Requests to send now: a transaction whose request has waited `TX_REQUEST_WAIT` is asked
    /// of another announcer ([`TxRequest::next`]). Announcements past
    /// `TX_REQUEST_TTL` are dropped.
    fn due(&mut self, now: Instant) -> Vec<(PeerId, u8, Digest64)> {
        self.wanted.retain(|_, r| now.duration_since(r.since) < TX_REQUEST_TTL);
        let mut open: HashMap<PeerId, usize> = HashMap::new();
        for (peer, _) in self.wanted.values().filter(|r| !r.waiting(now)).filter_map(|r| r.asked) {
            *open.entry(peer).or_default() += 1;
        }
        let mut again = vec![];
        for (id, r) in self.wanted.iter_mut().filter(|(_, r)| r.waiting(now)) {
            if let Some(next) = r.next(|p| open.get(&p).copied().unwrap_or(0) < MAX_TX_REQUESTS_PER_PEER) {
                r.ask(next, now);
                *open.entry(next).or_default() += 1;
                again.push((next, r.kind, *id));
            }
        }
        again
    }

    /// The transaction arrived (or is pooled): nothing more to ask.
    fn received(&mut self, id: &Digest64) {
        self.wanted.remove(id);
    }

    /// A transaction `peer` announced that nobody is asked for right now, to ask it once a
    /// request of its is done.
    fn next_for(&mut self, peer: PeerId, now: Instant) -> Option<(u8, Digest64)> {
        if self.in_flight(peer, now) >= MAX_TX_REQUESTS_PER_PEER {
            return None;
        }
        let (id, r) = self.wanted.iter_mut().find(|(_, r)| r.waiting(now) && r.announcers.iter().any(|a| a.peer == peer && r.may_ask(a)))?;
        r.ask(peer, now);
        Some((r.kind, *id))
    }

    /// `peer` went away: an announced transaction it was asked for is asked of the next
    /// announcer, if there is one.
    fn peer_gone(&mut self, peer: PeerId, now: Instant) -> Vec<(PeerId, u8, Digest64)> {
        let mut again = vec![];
        for (id, r) in self.wanted.iter_mut() {
            r.announcers.retain(|a| a.peer != peer);
            if r.asked.is_some_and(|(p, _)| p == peer) {
                r.asked = None;
                if let Some(next) = r.next(|_| true) {
                    r.ask(next, now);
                    again.push((next, r.kind, *id));
                }
            }
        }
        self.wanted.retain(|_, r| !r.announcers.is_empty());
        again
    }
}

/// The transactions of one `HaveTx`, each once.
fn distinct(ids: Vec<(u8, Digest64)>) -> Vec<(u8, Digest64)> {
    let mut seen = HashSet::new();
    ids.into_iter().filter(|x| seen.insert(*x)).collect()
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
    /// The peer this node is catching up from, when it was last asked, and whether that
    /// request is still unanswered.
    sync_lead: Arc<Mutex<Option<(PeerId, Instant, bool)>>>,
    /// The blocks coming from several peers at once, and the peer last asked for their ids.
    download: Arc<Mutex<Option<Download<PeerId, (BanKey, Incoming)>>>>,
    chain_asked: Arc<Mutex<Option<(PeerId, Instant)>>>,
    /// The epoch whose root this node looks for, and since when.
    root_wait: Arc<Mutex<Option<(u64, Instant)>>>,
    stats: Arc<Mutex<RelayStats>>,
    /// Bytes of `Blocks` answers queued for all peers ([`SERVE_QUEUE_BYTES`]).
    serving: Arc<AtomicUsize>,
    book: Arc<Mutex<AddrBook>>,
    book_path: Arc<Mutex<Option<PathBuf>>>,
    discovery: Arc<Mutex<Discovery>>,
    reach: Arc<Mutex<Reach>>,
    listening: Arc<Mutex<Option<SocketAddr>>>,
    stopped: Arc<AtomicBool>,
    redirects: Arc<Mutex<Rate>>,
    redirecting: Arc<AtomicUsize>,
    dialbacks: Arc<Mutex<Rate>>,
    /// Addresses of seeds this node connected to: never dialed as book peers.
    seed_addrs: Arc<Mutex<HashSet<SocketAddr>>>,
    /// Configured peers and seeds that turned this node away (`Full`).
    turned_away: Arc<Mutex<HashSet<String>>>,
    /// The consensus changes this node schedules, compared with each peer's.
    rules: Arc<crate::rules::Rules>,
    /// Addresses each source may still add to the book, per source address: a reconnect
    /// does not refill it.
    addr_budgets: Arc<Mutex<HashMap<BanKey, Rate>>>,
    /// Identities of the last inbound handshakes, for dial-back checks.
    inbound_ids: Arc<Mutex<VecDeque<(Fingerprint, Instant)>>>,
    handshaking: Arc<AtomicUsize>,
    tx_sources: Arc<Mutex<TxSources>>,
    tx_requests: Arc<Mutex<TxRequests>>,
    /// Addresses of peers on other consensus rules, and until when they are turned away.
    rules_refusals: Arc<Mutex<HashMap<ClientKey, Instant>>>,
}

impl Network {
    /// A network with a fresh in-memory identity (tests, embedding). z0d uses
    /// [`Network::with_identity`] with `<datadir>/p2p-identity`.
    pub fn new(node: Arc<Mutex<Node>>, now: fn() -> u64) -> Self {
        Self::with_identity(node, now, Identity::generate().expect("operating system entropy"))
    }

    pub fn with_identity(node: Arc<Mutex<Node>>, now: fn() -> u64, identity: Identity) -> Self {
        let (max_message, rules) = {
            let n = lock_node(&node);
            (message_cap(n.chain().ledger().block_limits().max_block_bytes, n.payments_enabled()), crate::rules::Rules::of(n.params()))
        };
        transport::raise_reassembly_limit(2 * max_message as usize);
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
            dandelion: Arc::new(Mutex::new(DandelionState { d: Dandelion::new(DandelionParams::default()), timer_running: false, own: HashMap::new() })),
            known: Arc::new(Mutex::new(HashMap::new())),
            recent: Arc::default(),
            recent_bytes: max_message.saturating_sub(MESSAGE_MARGIN) as usize,
            seen: Arc::default(),
            sync_lead: Arc::default(),
            download: Arc::default(),
            chain_asked: Arc::default(),
            root_wait: Arc::default(),
            stats: Arc::default(),
            serving: Arc::default(),
            book: Arc::new(Mutex::new(AddrBook::new(false))),
            book_path: Arc::default(),
            discovery: Arc::new(Mutex::new(Discovery::default())),
            reach: Arc::default(),
            listening: Arc::default(),
            stopped: Arc::default(),
            redirects: Arc::new(Mutex::new(Rate::new(REDIRECT_RATE, 4.0 * REDIRECT_RATE))),
            redirecting: Arc::default(),
            dialbacks: Arc::new(Mutex::new(Rate::new(REACH_RATE, 4.0 * REACH_RATE))),
            seed_addrs: Arc::default(),
            turned_away: Arc::default(),
            rules: Arc::new(rules),
            addr_budgets: Arc::default(),
            inbound_ids: Arc::default(),
            handshaking: Arc::default(),
            tx_sources: Arc::default(),
            tx_requests: Arc::default(),
            rules_refusals: Arc::default(),
        }
    }

    /// Replace the discovery settings. A change of `local` rebuilds the address book.
    pub fn set_discovery(&self, d: Discovery) {
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        if book.allows_local() != d.local {
            let anchors = book.anchors.clone();
            *book = AddrBook::from_text(&book.to_text(), d.local, unix_now());
            book.anchors = anchors;
        }
        drop(book);
        *self.discovery.lock().unwrap_or_else(|e| e.into_inner()) = d;
    }

    pub fn discovery(&self) -> Discovery {
        *self.discovery.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep the address book in `path`: read it now, write it every few minutes and when the
    /// node stops.
    pub fn set_book_path(&self, path: PathBuf) {
        let local = self.discovery().local;
        *self.book.lock().unwrap_or_else(|e| e.into_inner()) = AddrBook::load(&path, local, unix_now());
        *self.book_path.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    }

    /// Addresses in the book.
    pub fn address_count(&self) -> usize {
        self.book.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Learn an address as if a peer had advertised it (tests, tools).
    pub fn add_address(&self, addr: SocketAddr) -> bool {
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let source = book.group(&addr);
        book.add(addr, unix_now(), source, unix_now())
    }

    /// The address the last peer that dialed this node back saw it at, within the last hour.
    pub fn seen_ip(&self) -> Option<IpAddr> {
        let r = self.reach.lock().unwrap_or_else(|e| e.into_inner());
        r.seen.filter(|(_, t)| t.elapsed() < Duration::from_secs(3600)).map(|(ip, _)| ip)
    }

    /// The address this node advertises: a peer dialed it back, no proxy is set and
    /// advertising is on.
    pub fn advertised(&self) -> Option<SocketAddr> {
        let d = self.discovery();
        if d.advertise == Advertise::Off || self.proxy().is_some() {
            return None;
        }
        self.reach.lock().unwrap_or_else(|e| e.into_inner()).public.map(|(a, _)| a)
    }

    fn save_book(&self) {
        let Some(path) = self.book_path.lock().unwrap_or_else(|e| e.into_inner()).clone() else { return };
        let anchors: Vec<SocketAddr> =
            self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|p| p.info.kind == PeerKind::Discovered).filter_map(|p| p.info.addr).take(2).collect();
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        if !anchors.is_empty() {
            book.anchors = anchors;
        }
        if let Err(e) = book.save(&path) {
            eprintln!("z0d: cannot write {}: {e}", path.display());
        }
    }

    /// Stop: no new connections, every peer disconnected, the address book saved. The
    /// listening port is closed.
    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        crate::portmap::release();
        self.save_book();
        for p in self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            p.tx.disconnect();
        }
        if let Some(a) = *self.listening.lock().unwrap_or_else(|e| e.into_inner()) {
            let ip: IpAddr = match a.ip() {
                IpAddr::V4(v4) if v4.is_unspecified() => [127, 0, 0, 1].into(),
                IpAddr::V6(v6) if v6.is_unspecified() => std::net::Ipv6Addr::LOCALHOST.into(),
                ip => ip,
            };
            let _ = TcpStream::connect_timeout(&SocketAddr::new(ip, a.port()), Duration::from_secs(1));
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Count `bytes` of a `Blocks` answer in the serving total, first waiting while the
    /// answers queued for all peers leave no room for it.
    fn reserve_serving(&self, bytes: usize) -> Served {
        let budget = SERVE_QUEUE_BYTES.max(self.batch_bytes);
        loop {
            let now = self.serving.load(Ordering::SeqCst);
            if (now == 0 || now + bytes <= budget) && self.serving.compare_exchange(now, now + bytes, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return Served(self.serving.clone(), bytes, None);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Block relay messages sent since start.
    pub fn relay_stats(&self) -> RelayStats {
        *self.stats.lock().unwrap_or_else(|e| e.into_inner())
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
        *self.limits.lock().unwrap_or_else(|e| e.into_inner()) = limits;
    }

    pub fn limits(&self) -> PeerLimits {
        *self.limits.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Banned addresses and identities (expired bans not counted).
    pub fn banned_count(&self) -> usize {
        let now = Instant::now();
        self.conduct.lock().unwrap_or_else(|e| e.into_inner()).banned.values().filter(|until| **until > now).count()
    }

    /// Who a score of the peer at `addr` with `identity` applies to: its address, or the
    /// address and identity while other nodes use that address too.
    fn conduct_key(&self, addr: Option<SocketAddr>, identity: &Fingerprint) -> BanKey {
        let key = ban_key(addr, identity);
        let BanKey::Addr(k) = key else { return key };
        let others: HashSet<Fingerprint> = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|p| p.info.identity != *identity && p.info.addr.is_some_and(|a| !a.ip().is_loopback() && ClientKey::of(a.ip()) == k))
            .map(|p| p.info.identity)
            .collect();
        if others.len() + 1 >= SHARED_ADDR_PEERS {
            BanKey::Shared(k, *identity)
        } else {
            key
        }
    }

    fn note_inbound(&self, id: Fingerprint) {
        let mut ids = self.inbound_ids.lock().unwrap_or_else(|e| e.into_inner());
        if ids.len() >= 64 {
            ids.pop_front();
        }
        ids.push_back((id, Instant::now()));
    }

    /// Whether inbound connections from `ip` are refused (a ban on its address).
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        !ip.is_loopback() && self.conduct.lock().unwrap_or_else(|e| e.into_inner()).is_banned(&BanKey::Addr(ClientKey::of(ip)), Instant::now())
    }

    /// Turn inbound connections from `ip` away for [`OTHER_RULES_REFUSAL`]: a peer there
    /// follows other consensus rules, and would only be dropped again once it said so.
    fn refuse_for_rules(&self, ip: IpAddr, now: Instant) {
        if ip.is_loopback() {
            return;
        }
        let mut m = self.rules_refusals.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= MAX_RULES_REFUSALS {
            m.retain(|_, until| *until > now);
        }
        if m.len() < MAX_RULES_REFUSALS {
            m.insert(ClientKey::of(ip), now + OTHER_RULES_REFUSAL);
        }
    }

    /// Whether inbound connections from `ip` are turned away for its rules.
    pub fn refused_for_rules(&self, ip: IpAddr, now: Instant) -> bool {
        self.rules_refusals.lock().unwrap_or_else(|e| e.into_inner()).get(&ClientKey::of(ip)).is_some_and(|until| *until > now)
    }

    /// Remember that `peer` has the transaction `id`: it sent it, or it was sent it.
    fn note_tx_source(&self, id: Digest64, peer: PeerId) {
        self.tx_sources.lock().unwrap_or_else(|e| e.into_inner()).note(id, peer, Instant::now());
    }

    /// Score misbehaviour of the peer behind `key`; true when it is to be disconnected (and its
    /// address or identity is now banned).
    fn misbehaved(&self, id: PeerId, key: BanKey, points: u32, why: &str) -> bool {
        let limits = self.limits();
        let banned = self.conduct.lock().unwrap_or_else(|e| e.into_inner()).add(key, points, &limits, Instant::now());
        if banned {
            eprintln!("z0d: peer {id} ({key}) banned for {} h: {why}", limits.ban_duration.as_secs() / 3600);
        }
        banned
    }

    /// Log an inbound connection refused for a ban, once per key and ban.
    fn note_refused(&self, key: BanKey) {
        let left = self.conduct.lock().unwrap_or_else(|e| e.into_inner()).refusal(&key, Instant::now());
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
        *self.proxy.lock().unwrap_or_else(|e| e.into_inner()) = proxy;
    }

    pub fn proxy(&self) -> Option<String> {
        self.proxy.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_dandelion(&self, params: DandelionParams) {
        self.dandelion.lock().unwrap_or_else(|e| e.into_inner()).d.set_params(params);
    }

    pub fn dandelion_params(&self) -> DandelionParams {
        *self.dandelion.lock().unwrap_or_else(|e| e.into_inner()).d.params()
    }

    /// Whether this node holds `id` on the stem (embargo timer running).
    pub fn is_embargoed(&self, id: &PaymentId) -> bool {
        self.dandelion.lock().unwrap_or_else(|e| e.into_inner()).d.is_embargoed(id)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|p| p.info.clone()).collect()
    }

    /// As a seed (`crate::seeding`): let go of one inbound peer held longer than `linger`
    /// every [`crate::seeding::ROTATE_TICK`] (a quarter of `linger` if that is shorter), in a
    /// background thread.
    pub fn rotate_as_seed(&self, linger: Duration) {
        let net = self.clone();
        let tick = crate::seeding::ROTATE_TICK.min(linger / 4);
        thread::spawn(move || {
            let mut rotation = Rotation::default();
            while !net.is_stopped() {
                thread::sleep(tick);
                let tip = lock_node(&net.node).height();
                let mut peers = net.peers.lock().unwrap_or_else(|e| e.into_inner());
                let held: Vec<Held> = peers
                    .iter()
                    .filter(|p| !p.info.outbound)
                    .map(|p| Held { id: p.info.id, key: p.info.addr.map(|a| ClientKey::of(a.ip())), since: p.since, in_step: p.tx.height().saturating_add(BEHIND_BLOCKS) > tip })
                    .collect();
                let Some(id) = rotation.pick(&held, Instant::now(), linger) else { continue };
                if let Some(i) = peers.iter().position(|p| p.info.id == id) {
                    // Off the list now; its slot returns when its reader ends.
                    peers.remove(i).tx.disconnect();
                    if let Some(more) = SEED_ROTATED.due() {
                        eprintln!(
                            "z0d: seed: inbound peer {id} let go after {} min, so it uses other peers ({more} more since the last report, {} addresses kept for having no others)",
                            linger.as_secs() / 60,
                            rotation.lonely()
                        );
                    }
                }
            }
        });
    }

    /// Accept peers on `addr` in a background thread; returns the bound address. Every inbound
    /// connection runs the responder handshake (any identity is accepted, and logged).
    pub fn listen(&self, addr: &str) -> std::io::Result<SocketAddr> {
        let listener = TcpListener::bind(addr)?;
        let local = listener.local_addr()?;
        *self.listening.lock().unwrap_or_else(|e| e.into_inner()) = Some(local);
        let net = self.clone();
        thread::spawn(move || {
            let vital = Vital::new("P2P listener");
            let mut spare = spare_fd();
            let mut wait = Backoff::default();
            for stream in listener.incoming() {
                if net.is_stopped() {
                    break;
                }
                let stream = match stream {
                    Ok(s) => {
                        wait.ok();
                        s
                    }
                    Err(e) => {
                        if fds::exhausted(&e) {
                            if let Some(held) = OUT_OF_FDS.due() {
                                eprintln!("z0d: out of file descriptors ({}); new peers are closed{}", limit_text(), held_text(held));
                            }
                            // The spare descriptor takes the waiting connection, to close it.
                            if spare.take().is_some() {
                                drop(listener.accept());
                                spare = spare_fd();
                            }
                        }
                        thread::sleep(wait.failed());
                        continue;
                    }
                };
                // Behind a proxy the node takes no inbound connections.
                if net.proxy().is_some() {
                    continue;
                }
                let peer = stream.peer_addr().ok();
                // Bans and inbound caps apply before the (costly) handshake.
                if let Some(p) = peer.filter(|p| net.is_banned(p.ip())) {
                    net.note_refused(BanKey::Addr(ClientKey::of(p.ip())));
                    continue;
                }
                if let Some(p) = peer.filter(|p| net.refused_for_rules(p.ip(), Instant::now())) {
                    if let Some(held) = OTHER_RULES_REFUSED.due() {
                        eprintln!("z0d: inbound {} turned away: other consensus rules{}", p.ip(), held_text(held));
                    }
                    continue;
                }
                let limits = net.limits();
                if net.handshaking.load(Ordering::SeqCst) >= limits.max_handshaking {
                    continue;
                }
                // Descriptors kept for the RPC and outbound peers are not given to inbound ones.
                if !fds::room_for_inbound() {
                    if let Some(held) = INBOUND_SHORT.due() {
                        eprintln!("z0d: open files near the limit ({}); new inbound peers are closed{}", limit_text(), held_text(held));
                    }
                    continue;
                }
                let ip = peer.map(|p| p.ip());
                // An address at its own cap is closed. At the limit a newcomer is let in when a
                // peer may make way for it once it finished its handshake, else redirected.
                let (total, keys) = {
                    let count = net.inbound.lock().unwrap_or_else(|e| e.into_inner());
                    (count.total, count.keys_for(ip, &limits))
                };
                let Some(keys) = keys else { continue };
                if total >= limits.max_inbound && !net.may_evict(&limits, ip.map(subnet)) {
                    net.redirect(stream);
                    continue;
                }
                net.inbound.lock().unwrap_or_else(|e| e.into_inner()).add(keys);
                let slot = InboundSlot { count: net.inbound.clone(), keys, settled: false };
                let hs = Handshaking::start(&net.handshaking);
                let net = net.clone();
                try_spawn(move || {
                    if let Err(e) = net.accept(stream, slot, hs) {
                        if let Some(p) = peer {
                            eprintln!("z0d: inbound {p} refused: {e}");
                        }
                    }
                });
            }
            vital.release();
        });
        Ok(local)
    }

    /// The inbound peers among `peers` as the eviction sees them, on a node at `height`.
    fn candidates(peers: &[Peer], height: u64) -> Vec<Candidate> {
        peers
            .iter()
            .filter(|p| !p.info.outbound)
            .map(|p| Candidate {
                id: p.info.id,
                subnet: p.info.addr.map(|a| subnet(a.ip())),
                useful: p.tx.last_useful(),
                block: p.tx.last_block(),
                behind: p.tx.height().saturating_add(BEHIND_BLOCKS) <= height,
            })
            .collect()
    }

    /// Whether [`Network::evict`] would find a peer now.
    fn may_evict(&self, limits: &PeerLimits, joining: Option<[u8; 16]>) -> bool {
        if !limits.evict {
            return false;
        }
        let height = lock_node(&self.node).height();
        let now = Instant::now();
        let last = *self.last_eviction.lock().unwrap_or_else(|e| e.into_inner());
        let inbound = Self::candidates(&self.peers.lock().unwrap_or_else(|e| e.into_inner()), height);
        eviction_for(&inbound, joining, now, limits, last.map(|at| now.duration_since(at))).is_some()
    }

    /// Disconnect one inbound peer to make room for a new connection from `joining`
    /// ([`eviction_for`]); false when none may go.
    fn evict(&self, limits: &PeerLimits, joining: Option<[u8; 16]>) -> bool {
        let height = lock_node(&self.node).height();
        let now = Instant::now();
        let mut last = self.last_eviction.lock().unwrap_or_else(|e| e.into_inner());
        let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let inbound = Self::candidates(&peers, height);
        let since_last = last.map(|at| now.duration_since(at));
        let Some((id, spreads)) = eviction_for(&inbound, joining, now, limits, since_last) else { return false };
        let Some(i) = peers.iter().position(|p| p.info.id == id) else { return false };
        // Off the list now, so it is not chosen twice; its slot returns when its reader ends.
        let victim = peers.remove(i);
        victim.tx.disconnect();
        if !spreads {
            *last = Some(now);
        }
        eprintln!("z0d: inbound slots nearly full: peer {} disconnected for a new connection", victim.info.id);
        true
    }

    /// Turn a newcomer away with addresses that recently worked (`Full`), within the redirect
    /// rate and the handshakes allowed at once; beyond, it is just closed.
    fn redirect(&self, stream: TcpStream) {
        if self.is_stopped() || !self.redirects.lock().unwrap_or_else(|e| e.into_inner()).try_take(1.0) {
            return;
        }
        if self.redirecting.fetch_add(1, Ordering::SeqCst) >= REDIRECT_PARALLEL {
            self.redirecting.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let net = self.clone();
        let hs = Handshaking::start(&self.handshaking);
        let redirecting = self.redirecting.clone();
        if !try_spawn(move || {
            let _hs = hs;
            let _ = net.send_full(&stream);
            let _ = stream.shutdown(std::net::Shutdown::Both);
            net.redirecting.fetch_sub(1, Ordering::SeqCst);
        }) {
            redirecting.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// `Full` goes only to a node that said `Hello` and announced the address messages right
    /// after it: earlier releases take an unknown message for a malformed one.
    fn send_full(&self, stream: &TcpStream) -> std::io::Result<()> {
        first_bytes(stream, HELLO_WAIT)?;
        let mut timed = Timed::new(stream, self.limits().handshake_timeout, 0);
        let mut session = transport::handshake_responder(&mut timed, &self.identity, self.rekey)?;
        self.note_inbound(session.peer);
        let addr = stream.peer_addr().ok();
        if self.conduct.lock().unwrap_or_else(|e| e.into_inner()).is_banned(&self.conduct_key(addr, &session.peer), Instant::now()) {
            return Ok(());
        }
        let mut hello = false;
        loop {
            let bytes = transport::read_message(&mut timed, &mut session.recv, PRE_HELLO_MESSAGE)?;
            match crate::wire::decode(&bytes) {
                Ok(Msg::Hello { .. }) if !hello => hello = true,
                Ok(Msg::GetBlock { block }) if hello && block == ADDR_SIGNAL => break,
                _ => return Ok(()),
            }
        }
        let addrs = {
            let book = self.book.lock().unwrap_or_else(|e| e.into_inner());
            let except = addr.map(|a| book.group(&a));
            book.good(REDIRECT_ADDRS, unix_now(), except)
        };
        let me = self.advertised();
        let addrs: Vec<PeerAddr> = addrs.into_iter().filter(|(a, _)| Some(*a) != me && Some(*a) != addr).map(|(addr, seen)| PeerAddr { addr, seen }).collect();
        let bytes = encode_msg(&Msg::Full { addrs }, self.max_message)?;
        transport::write_message(&mut timed, &mut session.send, &bytes)
    }

    fn accept(&self, stream: TcpStream, mut slot: InboundSlot, hs: Handshaking) -> std::io::Result<()> {
        let session = first_bytes(&stream, HELLO_WAIT)
            .and_then(|()| transport::handshake_responder(&mut Timed::new(&stream, self.limits().handshake_timeout, 0), &self.identity, self.rekey).map_err(handshake_error_of));
        drop(hs);
        let session = session?;
        self.note_inbound(session.peer);
        let addr = stream.peer_addr().ok();
        let key = self.conduct_key(addr, &session.peer);
        if self.conduct.lock().unwrap_or_else(|e| e.into_inner()).is_banned(&key, Instant::now()) {
            self.note_refused(key);
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Err(std::io::Error::other("banned"));
        }
        if session.peer == self.identity.fingerprint() || self.is_stopped() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Ok(());
        }
        // Near the limit a peer makes way when one may, so that newcomers find a slot.
        let (limits, others) = (self.limits(), slot.settle());
        let near = others >= limits.max_inbound.saturating_sub(spare_inbound(limits.max_inbound));
        let evicted = near && limits.evict && self.evict(&limits, addr.map(|a| subnet(a.ip())));
        if !evicted && others >= limits.max_inbound {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Err(std::io::Error::other("no free slot"));
        }
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        // Nodes dial out under a new identity each time: an inbound identity says nothing.
        self.start_peer(stream, session.send, session.recv, addr, None, PeerKind::Inbound, session.peer, Some(slot));
        Ok(())
    }

    /// Trust on first use: log a new identity for `key`, warn when it changes.
    fn note_identity(&self, key: &str, id: &Fingerprint, outbound: bool) {
        let mut known = self.known.lock().unwrap_or_else(|e| e.into_inner());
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
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|p| p.info.addr.as_ref() == Some(addr))
    }

    /// Whether the configured outbound peer `target` (as written) is connected.
    pub fn is_connected_target(&self, target: &str) -> bool {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|p| p.info.target.as_deref() == Some(target))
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

    /// Keep the configured peers connected: a peer that is not is dialed again after `every`,
    /// doubling with each failure up to [`MAX_REDIAL`].
    pub fn maintain_peers(&self, targets: Vec<PeerTarget>, every: Duration) {
        let net = self.clone();
        thread::spawn(move || {
            let mut last_error: HashMap<String, String> = HashMap::new();
            let mut redial = Redial::default();
            let tick = every.min(Duration::from_secs(1)).max(Duration::from_millis(50));
            while !net.is_stopped() {
                let now = Instant::now();
                for t in &targets {
                    if net.turned_away.lock().unwrap_or_else(|e| e.into_inner()).remove(&t.addr) {
                        redial.failed(&t.addr, every, now);
                    }
                    if net.is_connected_target(&t.addr) || !redial.due(&t.addr, now) {
                        continue;
                    }
                    match net.connect_kind(t, PeerKind::Manual) {
                        Ok(_) => {
                            last_error.remove(&t.addr);
                            // Not dialed again before `every`, however soon it drops.
                            redial.wait(&t.addr, now + every);
                        }
                        Err(e) => {
                            redial.failed(&t.addr, every, now);
                            let e = e.to_string();
                            if last_error.get(&t.addr) != Some(&e) {
                                eprintln!("z0d: peer {}: {e}", t.addr);
                                last_error.insert(t.addr.clone(), e);
                            }
                        }
                    }
                }
                thread::sleep(tick);
            }
        });
    }

    /// Dial `addr` directly (never through the proxy), unpinned. Returns the peer's identity.
    pub fn connect(&self, addr: impl ToSocketAddrs) -> std::io::Result<Fingerprint> {
        let addr = addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other("no address"))?;
        let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        self.dial(stream, addr.to_string(), None, PeerKind::Manual)
    }

    /// Dial a configured peer: through the proxy if one is set (the proxy resolves names,
    /// `.onion` included), directly otherwise. A pinned peer must present that identity.
    pub fn connect_target(&self, t: &PeerTarget) -> std::io::Result<Fingerprint> {
        self.connect_kind(t, PeerKind::Manual)
    }

    fn connect_kind(&self, t: &PeerTarget, kind: PeerKind) -> std::io::Result<Fingerprint> {
        if !fds::room_for_outbound() {
            return Err(std::io::Error::other("open files near the limit: descriptors kept for the RPC"));
        }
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
        self.dial(stream, t.addr.clone(), t.pin, kind)
    }

    /// Dial an address from the book, through the proxy if one is set.
    fn connect_addr(&self, a: SocketAddr) -> std::io::Result<Fingerprint> {
        let stream = match self.proxy() {
            Some(proxy) => crate::socks::connect(&proxy, &a.to_string(), PROXY_CONNECT_TIMEOUT)?,
            None => TcpStream::connect_timeout(&a, CONNECT_TIMEOUT)?,
        };
        self.dial(stream, a.to_string(), None, PeerKind::Discovered)
    }

    /// An outbound connection shows this node's own identity only to a pinned peer; any other
    /// sees a new one, so its connections cannot be linked to each other or to this node.
    fn dial(&self, stream: TcpStream, target: String, pin: Option<Fingerprint>, kind: PeerKind) -> std::io::Result<Fingerprint> {
        let mut timed = Timed::new(&stream, self.limits().handshake_timeout, 0);
        let fresh;
        let me = match pin {
            Some(_) => &*self.identity,
            None => {
                fresh = Identity::generate()?;
                &fresh
            }
        };
        let session = match transport::handshake_initiator(&mut timed, me, pin.as_ref(), self.rekey) {
            Ok(s) => s,
            Err(e) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return Err(e.into());
            }
        };
        let peer = session.peer;
        let addr = stream.peer_addr().ok();
        // Not to itself, and a book peer not twice (a node reachable at two addresses), nor
        // one that is banned.
        let refuse = if peer == self.identity.fingerprint() {
            Some("this node itself")
        } else if kind == PeerKind::Discovered && self.conduct.lock().unwrap_or_else(|e| e.into_inner()).is_banned(&self.conduct_key(addr, &peer), Instant::now()) {
            Some("banned")
        } else if kind != PeerKind::Manual && self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|p| p.info.identity == peer) {
            Some("already connected")
        } else if self.is_stopped() {
            Some("stopped")
        } else {
            None
        };
        if let Some(why) = refuse {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Err(std::io::Error::other(why));
        }
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if pin.is_none() && kind != PeerKind::Discovered {
            self.note_identity(&target, &peer, true);
        }
        self.start_peer(stream, session.send, session.recv, addr, Some(target), kind, peer, None);
        Ok(peer)
    }

    /// Discover peers in a background thread (module docs): fill the outbound slots from the
    /// address book, stay connected to one of the `seeds`, rotate stalled peers, keep the book
    /// on disk.
    pub fn discover(&self, seeds: Vec<PeerTarget>) {
        let net = self.clone();
        thread::spawn(move || {
            let mut st = Outbound { next_seed: (crate::dandelion::unit_random() * seeds.len() as f64) as usize, ..Outbound::default() };
            net.resolve_seeds(&seeds, true);
            st.last_resolve = Some(Instant::now());
            while !net.is_stopped() {
                let d = net.discovery();
                thread::sleep(d.tick);
                if d.enabled && !net.is_stopped() {
                    net.outbound_step(&d, &seeds, &mut st);
                }
            }
        });
    }

    /// Add the addresses the seed names resolve to, so they are never dialed as book peers;
    /// in the background unless `wait`.
    fn resolve_seeds(&self, seeds: &[PeerTarget], wait: bool) {
        if self.proxy().is_some() || seeds.is_empty() {
            return;
        }
        let (net, names): (Self, Vec<String>) = (self.clone(), seeds.iter().map(|t| t.addr.clone()).filter(|a| !crate::socks::is_onion(a)).collect());
        let resolve = move || {
            let found: Vec<SocketAddr> = names.iter().filter_map(|n| n.to_socket_addrs().ok()).flatten().collect();
            let mut known = net.seed_addrs.lock().unwrap_or_else(|e| e.into_inner());
            if known.len() + found.len() > 64 {
                known.clear();
            }
            known.extend(found.into_iter().take(64));
        };
        if wait {
            resolve();
        } else {
            thread::spawn(resolve);
        }
    }

    /// Whether the tip has not moved for [`Discovery::stale_tip`] while a peer claims a higher
    /// one or the tip is that old, or the node is far behind and gains too little. Then, once
    /// per that time, the outbound peers that gave no block go ([`unstick_victims`]); the caller
    /// dials seeds.
    fn check_stuck(&self, d: &Discovery, st: &mut Outbound, now: Instant) -> bool {
        let (height, tip_time, spacing) = {
            let n = lock_node(&self.node);
            (n.height(), n.chain().tip_time(), n.chain().work_params().block_spacing)
        };
        let (quiet, claimed): (Vec<Quiet>, u64) = {
            let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            let quiet = peers.iter().filter(|p| p.info.outbound).map(|p| Quiet { id: p.info.id, kind: p.info.kind, since: p.since, block: p.tx.last_block() }).collect();
            (quiet, peers.iter().map(|p| p.tx.height()).max().unwrap_or(0))
        };
        let (ahead, tip_age) = (claimed > height, unix_now().saturating_sub(tip_time));
        // A claim alone does not count: the tip is old too when the node is behind.
        let behind = claimed > height + BEHIND_BLOCKS && tip_age > BEHIND_BLOCKS * spacing;
        if st.tip.is_none_or(|(h, _)| h != height) {
            st.tip = Some((height, now));
        }
        let (was, at) = *st.pace.get_or_insert((height, now));
        let took = now.duration_since(at);
        if took >= d.slow_sync {
            // With the next blocks at hand it is this computer that needs the time.
            let fed = self.download().as_ref().is_some_and(|d| d.is_fed());
            st.slow = !fed && gains_too_little(behind, was, height, took, spacing);
            st.pace = Some((height, now));
        }
        st.slow &= behind;
        let still = st.tip.is_some_and(|(_, at)| now.duration_since(at) >= d.stale_tip) && (ahead || tip_age >= d.stale_tip.as_secs());
        if !still && !st.slow {
            return false;
        }
        let stale = if st.slow { d.slow_sync } else { d.stale_tip };
        if st.last_unstick.is_some_and(|t| now.duration_since(t) < stale) {
            return true;
        }
        st.last_unstick = Some(now);
        let victims = unstick_victims(&quiet, now, stale, ahead);
        let mut gone = 0;
        for p in self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|p| victims.contains(&p.info.id)) {
            if let Some(a) = p.info.addr {
                self.book.lock().unwrap_or_else(|e| e.into_inner()).failed(&a, unix_now());
            }
            p.tx.disconnect();
            gone += 1;
        }
        let claim = if ahead { format!(", peers claim {claimed}") } else { String::new() };
        let what = if st.slow { "gains too little" } else { "stuck" };
        eprintln!("z0d: tip {what} at {height} for {} min{claim}: {gone} outbound peers that gave no block dropped, asking the seeds", stale.as_secs() / 60);
        true
    }

    fn outbound_step(&self, d: &Discovery, seeds: &[PeerTarget], st: &mut Outbound) {
        let now = Instant::now();
        let unow = unix_now();
        let peers: Vec<(PeerInfo, Instant, Option<Instant>)> = self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|p| (p.info.clone(), p.since, p.tx.last_useful())).collect();
        if st.last_resolve.is_none_or(|t| now.duration_since(t) >= SEED_RESOLVE) {
            st.last_resolve = Some(now);
            self.resolve_seeds(seeds, false);
        }
        let seed_addrs = self.seed_addrs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let seeds_up = seed_connections(&peers, &seed_addrs);
        let book_peers = || peers.iter().filter(|(i, _, _)| i.kind == PeerKind::Discovered && !seeds_up.contains(&i.id));
        let discovered = book_peers().count();
        let stuck = self.check_stuck(d, st, now);
        let dialing: Vec<SocketAddr> = st.dialing.lock().unwrap_or_else(|e| e.into_inner()).iter().copied().collect();
        let connected: HashSet<SocketAddr> = peers.iter().filter_map(|(i, _, _)| i.addr).collect();
        let me = (self.advertised(), *self.listening.lock().unwrap_or_else(|e| e.into_inner()));
        let skip = |a: &SocketAddr| connected.contains(a) || seed_addrs.contains(a) || dialing.contains(a) || Some(*a) == me.0 || Some(*a) == me.1 || self.is_banned(a.ip());
        st.sources.retain(|a, _| connected.contains(a) || dialing.contains(a));
        let mut per_source: HashMap<Group, usize> = HashMap::new();
        for g in st.sources.values() {
            *per_source.entry(*g).or_default() += 1;
        }
        let crowded: HashSet<Group> = per_source.into_iter().filter(|(_, n)| *n >= MAX_OUTBOUND_PER_SOURCE).map(|(g, _)| g).collect();
        let used = {
            let book = self.book.lock().unwrap_or_else(|e| e.into_inner());
            let used: HashSet<Group> = peers.iter().filter(|(i, _, _)| i.outbound).filter_map(|(i, _, _)| i.addr).chain(dialing.iter().copied()).map(|a| book.group(&a)).collect();
            used
        };

        let best = self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|p| p.tx.height()).max().unwrap_or(0);
        let syncing = best > lock_node(&self.node).height() + BEHIND_BLOCKS;
        let target = if syncing || stuck { d.target_outbound } else { d.settled_outbound.min(d.target_outbound) };
        if discovered + dialing.len() < target && dialing.len() < MAX_DIALING && fds::room_for_outbound() {
            let pick = {
                let book = self.book.lock().unwrap_or_else(|e| e.into_inner());
                let anchor = (!st.anchors_done).then(|| book.anchors.iter().copied().find(|a| !skip(a) && !used.contains(&book.group(a)))).flatten();
                if anchor.is_none() {
                    st.anchors_done = true;
                }
                let pick = anchor.or_else(|| book.select_with(unow, &used, &skip, &crowded));
                if let Some(g) = pick.and_then(|a| book.unconfirmed_source(&a)) {
                    st.sources.insert(pick.unwrap(), g);
                }
                pick
            };
            if let Some(a) = pick {
                self.book.lock().unwrap_or_else(|e| e.into_inner()).attempt(&a, unow);
                st.dialing.lock().unwrap_or_else(|e| e.into_inner()).insert(a);
                let (net, dialing) = (self.clone(), st.dialing.clone());
                let undo = dialing.clone();
                let spawned = try_spawn(move || {
                    let r = net.connect_addr(a);
                    let mut book = net.book.lock().unwrap_or_else(|e| e.into_inner());
                    match r {
                        Ok(_) => book.connected(&a, unix_now()),
                        Err(e) if e.to_string() == "this node itself" => {
                            book.remove(&a);
                        }
                        Err(_) => book.failed(&a, unix_now()),
                    }
                    drop(book);
                    dialing.lock().unwrap_or_else(|e| e.into_inner()).remove(&a);
                });
                if !spawned {
                    undo.lock().unwrap_or_else(|e| e.into_inner()).remove(&a);
                }
            }
        }

        let me_id = self.identity.fingerprint();
        let is_seed = |i: &PeerInfo, t: &PeerTarget| i.outbound && (i.target.as_ref() == Some(&t.addr) || t.pin == Some(i.identity));
        for t in seeds {
            if self.turned_away.lock().unwrap_or_else(|e| e.into_inner()).remove(&t.addr) {
                st.redial.failed(&t.addr, Duration::from_secs(5), now);
            }
        }
        for (i, _, _) in peers.iter().filter(|(_, since, _)| now.duration_since(*since) >= SEED_SETTLE) {
            if let Some(t) = seeds.iter().find(|t| is_seed(i, t)) {
                st.redial.0.remove(&t.addr);
            }
        }
        // Configured peers that are seeds count, and are never let go.
        let fixed = peers.iter().filter(|(i, _, _)| i.kind == PeerKind::Manual && (seeds.iter().any(|t| is_seed(i, t)) || i.addr.is_some_and(|a| seed_addrs.contains(&a)))).count();
        let alone = discovered == 0 && peers.iter().any(|(i, since, _)| seeds_up.contains(&i.id) && now.duration_since(*since) >= SEED_ALONE);
        let want = if stuck || alone { SEEDS_STUCK } else { SEEDS_HELD };
        if fixed + seeds_up.len() < want && !st.seed_dialing.load(Ordering::SeqCst) && !seeds.is_empty() {
            let n = seeds.len();
            let free = |t: &&PeerTarget| t.pin != Some(me_id) && st.redial.due(&t.addr, now) && !peers.iter().any(|(i, _, _)| is_seed(i, t));
            if let Some(t) = (0..n).map(|i| &seeds[(st.next_seed + i) % n]).find(free).cloned() {
                st.next_seed = (seeds.iter().position(|s| s.addr == t.addr).unwrap_or(0) + 1) % n;
                st.redial.failed(&t.addr, Duration::from_secs(5), now);
                st.seed_dialing.store(true, Ordering::SeqCst);
                let (net, flag) = (self.clone(), st.seed_dialing.clone());
                let undo = flag.clone();
                let spawned = try_spawn(move || {
                    match net.connect_kind(&t, PeerKind::Seed) {
                        Ok(id) => {
                            if let Some(a) = net.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|p| p.info.identity == id).and_then(|p| p.info.addr) {
                                let mut known = net.seed_addrs.lock().unwrap_or_else(|e| e.into_inner());
                                // Seeds behind changing DNS answers: bounded all the same.
                                if known.len() >= 64 {
                                    known.clear();
                                }
                                known.insert(a);
                            }
                        }
                        Err(e) => eprintln!("z0d: seed {}: {e}", t.addr),
                    }
                    flag.store(false, Ordering::SeqCst);
                });
                if !spawned {
                    undo.store(false, Ordering::SeqCst);
                }
            }
        }
        if fixed + seeds_up.len() > SEEDS_HELD && !stuck && !syncing && discovered > 0 {
            let extra = &seeds_up[SEEDS_HELD.saturating_sub(fixed).min(seeds_up.len())..];
            for p in self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|p| extra.contains(&p.info.id)) {
                let name = p.info.target.clone().or_else(|| p.info.addr.map(|a| a.to_string())).unwrap_or_else(|| "?".into());
                eprintln!("z0d: caught up: seed {name} released");
                p.tx.disconnect();
            }
        }

        // In step with the chain: leave the slots of the peers least useful so far to others.
        if discovered > target {
            let mut spare: Vec<_> = book_peers().collect();
            spare.sort_by_key(|(_, since, useful)| (*useful, std::cmp::Reverse(*since)));
            let spare: Vec<PeerId> = spare.iter().take(discovered - target).map(|(i, _, _)| i.id).collect();
            for p in self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|p| spare.contains(&p.info.id)) {
                p.tx.disconnect();
            }
        }

        // Rotate a peer that gave nothing new for `stall` while another one did.
        if st.last_rotate.is_none_or(|t| now.duration_since(t) >= d.rotate_every) {
            st.last_rotate = Some(now);
            let fresh = |u: &Option<Instant>| u.is_some_and(|u| now.duration_since(u) < d.stall);
            if discovered >= target && peers.iter().any(|(_, _, u)| fresh(u)) {
                let victim = peers
                    .iter()
                    .filter(|(i, since, u)| i.kind == PeerKind::Discovered && now.duration_since(*since) >= d.stall && !fresh(u))
                    .min_by_key(|(_, since, u)| (*u, *since))
                    .map(|(i, _, _)| i.id);
                if let Some(id) = victim {
                    if let Some(p) = self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|p| p.info.id == id) {
                        eprintln!("z0d: peer {id} gave nothing new for {} min: replaced", d.stall.as_secs() / 60);
                        p.tx.disconnect();
                    }
                }
            }
        }

        // Ask a peer to dial this node back.
        if self.wants_reach_check(d) {
            let asked = self
                .peers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|p| p.info.outbound && p.addr_ok.load(Ordering::SeqCst) && !p.tx.asked_reach.load(Ordering::SeqCst))
                .map(|p| p.tx.clone());
            if let Some(tx) = asked {
                self.ask_reach(&tx);
            }
        }

        // Saved soon after the first addresses arrive, then every few minutes.
        let every = if st.saved_once { BOOK_SAVE } else { Duration::from_secs(30) };
        if st.last_save.is_none_or(|t| now.duration_since(t) >= every) {
            st.last_save = Some(now);
            if self.book.lock().unwrap_or_else(|e| e.into_inner()).changed() {
                st.saved_once = true;
                self.save_book();
            }
        }
    }

    /// The port peers reach this node on.
    fn public_port(&self, d: &Discovery) -> Option<u16> {
        match d.advertise {
            Advertise::Fixed(a) => Some(a.port()),
            _ => d.external_port.or_else(|| self.listening.lock().unwrap_or_else(|e| e.into_inner()).map(|a| a.port())),
        }
    }

    /// Whether to ask a peer to dial this node back now.
    fn wants_reach_check(&self, d: &Discovery) -> bool {
        if d.advertise == Advertise::Off || self.proxy().is_some() || self.is_stopped() {
            return false;
        }
        let Some(listen) = *self.listening.lock().unwrap_or_else(|e| e.into_inner()) else { return false };
        if listen.ip().is_loopback() && !d.local {
            return false;
        }
        let r = self.reach.lock().unwrap_or_else(|e| e.into_inner());
        let every = if r.public.is_some() { d.reach_every } else { (d.reach_every / 30).max(Duration::from_secs(5)) };
        r.last_ask.is_none_or(|t| t.elapsed() >= every)
    }

    fn ask_reach(&self, tx: &PeerTx) {
        let d = self.discovery();
        let Some(port) = self.public_port(&d) else { return };
        if tx.asked_reach.swap(true, Ordering::SeqCst) {
            return;
        }
        self.reach.lock().unwrap_or_else(|e| e.into_inner()).last_ask = Some(Instant::now());
        tx.send(Msg::CheckReach { port });
    }

    /// A peer answered `CheckReach`. Its word counts only if the listener saw its handshake
    /// since the ask; with `Advertise::Auto` the address it saw is taken once it is the one
    /// the router reported, or a helper of another group reported it too.
    fn reach_result(&self, conn: &Conn, ok: bool, dialed: SocketAddr) {
        let net = self.clone();
        let (helper, from) = (conn.identity, conn.addr);
        thread::spawn(move || {
            let asked = net.reach.lock().unwrap_or_else(|e| e.into_inner()).last_ask;
            let seen = |net: &Network| asked.is_some_and(|at| net.inbound_ids.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|(id, t)| *id == helper && *t >= at));
            let until = Instant::now() + Duration::from_secs(3);
            let mut came = seen(&net);
            while ok && !came && Instant::now() < until {
                thread::sleep(Duration::from_millis(50));
                came = seen(&net);
            }
            let within = asked.is_some_and(|at| at.elapsed() <= REACH_WAIT);
            net.reach_checked(ok && came && within, dialed, from);
        });
    }

    fn reach_checked(&self, ok: bool, dialed: SocketAddr, helper: Option<SocketAddr>) {
        let d = self.discovery();
        let (book_ok, group) = {
            let book = self.book.lock().unwrap_or_else(|e| e.into_inner());
            (book.acceptable(&dialed), helper.map(|h| book.group(&h)))
        };
        let agreed = |r: &mut Reach| {
            let now = Instant::now();
            r.reports.retain(|(_, _, t)| now.duration_since(*t) < REACH_AGREE);
            if let Some(g) = group {
                r.reports.retain(|(_, h, _)| *h != g);
                r.reports.push((dialed.ip(), g, now));
            }
            let groups: HashSet<Group> = r.reports.iter().filter(|(ip, _, _)| *ip == dialed.ip()).map(|(_, g, _)| *g).collect();
            d.local || d.external_ip == Some(dialed.ip()) || groups.len() >= 2
        };
        let became = {
            let mut r = self.reach.lock().unwrap_or_else(|e| e.into_inner());
            if helper.is_some() {
                r.seen = Some((dialed.ip(), Instant::now()));
            }
            let ok = ok && book_ok && Some(dialed.port()) == self.public_port(&d);
            if ok && (matches!(d.advertise, Advertise::Fixed(_)) || agreed(&mut r)) {
                let addr = match d.advertise {
                    Advertise::Fixed(a) => a,
                    _ => dialed,
                };
                r.failures = 0;
                let new = r.public.is_none_or(|(a, _)| a != addr);
                r.public = Some((addr, Instant::now()));
                new.then_some(addr)
            } else if ok {
                None
            } else {
                r.failures += 1;
                if r.failures >= 3 && r.public.is_some() {
                    eprintln!("z0d: peers cannot reach this node any more: no longer advertised");
                    r.public = None;
                }
                None
            }
        };
        if let Some(a) = became {
            if self.advertised().is_some() {
                eprintln!("z0d: reachable from other nodes; advertising {a}");
                let msg = Msg::Addr { addrs: vec![PeerAddr { addr: a, seen: unix_now() }] };
                for p in self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|p| p.addr_ok.load(Ordering::SeqCst)) {
                    p.tx.send(msg.clone());
                }
            }
        }
    }

    /// Dial the peer behind `conn` back on `port`.
    fn dial_back(&self, conn: &Conn, port: u16, tx: &PeerTx) {
        let Some(from) = conn.addr else { return };
        let target = SocketAddr::new(from.ip(), port);
        let allowed = self.proxy().is_none() && port != 0 && self.book.lock().unwrap_or_else(|e| e.into_inner()).acceptable(&target) && self.dialbacks.lock().unwrap_or_else(|e| e.into_inner()).try_take(1.0);
        if !allowed {
            return;
        }
        let (net, tx) = (self.clone(), tx.clone());
        // Under this node's own identity, which the requester knows: the requester dialed it.
        thread::spawn(move || {
            let ok = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT).is_ok_and(|s| {
                let mut timed = Timed::new(&s, net.limits().handshake_timeout, 0);
                let ok = transport::handshake_initiator(&mut timed, &net.identity, None, net.rekey).is_ok();
                let _ = s.shutdown(std::net::Shutdown::Both);
                ok
            });
            tx.send(Msg::Reach { ok, addr: target });
        });
    }

    /// Addresses a peer sent: into the book within its rate, and a node advertising itself
    /// passed on to two other peers.
    fn learn(&self, conn: &Conn, addrs: Vec<PeerAddr>, most: usize, pass_on: bool) {
        let unow = unix_now();
        let short = pass_on && addrs.len() <= ADDR_RELAY_MAX;
        let me = (self.advertised(), *self.listening.lock().unwrap_or_else(|e| e.into_inner()));
        let mut relay = Vec::new();
        let budget_key = ban_key(conn.addr, &conn.identity);
        let mut budgets = self.addr_budgets.lock().unwrap_or_else(|e| e.into_inner());
        if budgets.len() >= MAX_ADDR_BUDGETS && !budgets.contains_key(&budget_key) {
            budgets.retain(|_, r| {
                r.refill();
                r.tokens < r.burst
            });
            if budgets.len() >= MAX_ADDR_BUDGETS {
                budgets.clear();
            }
        }
        let rate = budgets.entry(budget_key).or_insert_with(|| Rate::new(ADDR_RATE, ADDR_BURST));
        // Only a node advertising its own address is passed on, so what others file under
        // this node's group is what its peers said of themselves.
        let own = |a: &SocketAddr| conn.addr.is_some_and(|c| crate::addrbook::normalize(c).ip() == crate::addrbook::normalize(*a).ip());
        {
            let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
            let source = conn.addr.map_or_else(|| book.group(&SocketAddr::from(([127, 0, 0, 1], 0))), |a| book.group(&a));
            for a in addrs.into_iter().take(most) {
                if !rate.try_take(1.0) {
                    break;
                }
                if Some(a.addr) == me.0 || Some(a.addr) == me.1 {
                    continue;
                }
                let new = book.add(a.addr, a.seen, source, unow);
                if new && short && own(&a.addr) && a.seen.saturating_add(ADDR_RELAY_FRESH) >= unow {
                    relay.push(PeerAddr { addr: crate::addrbook::normalize(a.addr), seen: a.seen.min(unow) });
                }
            }
        }
        drop(budgets);
        if relay.is_empty() {
            return;
        }
        let others: Vec<PeerTx> =
            self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|p| p.info.id != conn.id && p.addr_ok.load(Ordering::SeqCst)).map(|p| p.tx.clone()).collect();
        let mut picked: Vec<usize> = Vec::new();
        while picked.len() < ADDR_RELAY_PEERS.min(others.len()) {
            let i = ((crate::dandelion::unit_random() * others.len() as f64) as usize).min(others.len() - 1);
            if !picked.contains(&i) {
                picked.push(i);
            }
        }
        for i in picked {
            others[i].send(Msg::Addr { addrs: relay.clone() });
        }
    }

    /// A peer we dialed is full and named other peers.
    fn turned_away_by(&self, conn: &Conn, addrs: Vec<PeerAddr>) -> String {
        if !conn.outbound() {
            return "full sent by an inbound peer".into();
        }
        self.learn(conn, addrs, REDIRECT_ADDRS, false);
        if let Some(t) = &conn.target {
            match conn.kind {
                PeerKind::Discovered => {
                    if let Ok(a) = t.parse::<SocketAddr>() {
                        self.book.lock().unwrap_or_else(|e| e.into_inner()).failed(&a, unix_now());
                    }
                }
                PeerKind::Manual | PeerKind::Seed => {
                    self.turned_away.lock().unwrap_or_else(|e| e.into_inner()).insert(t.clone());
                }
                PeerKind::Inbound => {}
            }
            let quiet = conn.kind == PeerKind::Discovered;
            if let Some(more) = if quiet { PEERS_FULL.due() } else { Some(0) } {
                let more = if more > 0 { format!(" ({more} more since the last report)") } else { String::new() };
                eprintln!("z0d: peer {t} has no free slot; trying the peers it passed on{more}");
            }
        }
        "peer full".into()
    }

    /// The peer announced the address messages.
    fn addr_announced(&self, conn: &Conn, tx: &PeerTx) {
        tx.send(Msg::Rules { changes: self.rules.0.clone() });
        let d = self.discovery();
        if conn.outbound() && d.enabled {
            tx.send(Msg::GetAddr);
        }
        if let Some(me) = self.advertised() {
            tx.send(Msg::Addr { addrs: vec![PeerAddr { addr: me, seen: unix_now() }] });
        }
        if conn.outbound() && self.wants_reach_check(&d) {
            self.ask_reach(tx);
        }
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
        RelayBlock::from_stored(block, |payments, stake| lock_node(&self.node).pooled_digests(payments, stake)).map(|b| Prepared(Arc::new(b)))
    }

    /// Relay a prepared block this node accepted.
    pub fn relay_prepared(&self, block: Prepared, except: Option<PeerId>) {
        self.announce(block.0, except);
    }

    /// Keep `block` to answer requests for it and announce it to every peer except `except`.
    fn announce(&self, block: Arc<RelayBlock>, except: Option<PeerId>) {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).insert(block.key);
        let msg = Msg::CompactBlock(block.compact());
        {
            let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
            if !recent.iter().any(|b| b.key == block.key) {
                recent.push_back(block);
            }
            while recent.len() > 1 && (recent.len() > RECENT_BLOCKS || recent.iter().map(|b| b.bytes()).sum::<usize>() > self.recent_bytes) {
                recent.pop_front();
            }
        }
        for p in self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if Some(p.info.id) != except {
                p.tx.send(msg.clone());
            }
        }
    }

    fn recent_block(&self, key: &BlockKey) -> Option<Arc<RelayBlock>> {
        self.recent.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|b| b.key == *key).cloned()
    }

    /// Whether an announced block is worth decoding: not handled or held already, and not old
    /// news (below the finalized height, the reorg horizon or [`OLD_ANNOUNCEMENT_DEPTH`]).
    fn wanted(&self, h: &ChildHeader) -> bool {
        let key = h.commitment();
        if self.seen.lock().unwrap_or_else(|e| e.into_inner()).set.contains(&key) {
            return false;
        }
        let n = lock_node(&self.node);
        let floor = n.finalized_height().max(n.chain().ledger().reorg_base());
        !n.has_header(&key) && h.height > floor && h.height.saturating_add(OLD_ANNOUNCEMENT_DEPTH) > n.height()
    }

    /// Apply peer `conn`'s announcement budget to a block with header `h`: `Ok(true)` to look
    /// at it, `Ok(false)` to skip it, `Err` with the reason to disconnect.
    fn heed(&self, conn: &Conn, announced: &mut Announced, h: &ChildHeader) -> Result<bool, String> {
        match announced.heed(|| self.wanted(h)) {
            Heed::Look => Ok(true),
            Heed::Ignore => Ok(false),
            Heed::Mute => {
                eprintln!("z0d: peer {} keeps announcing blocks this node has or does not need; its announcements are ignored for {} s", conn.id, announced.mute.as_secs());
                Ok(false)
            }
            Heed::Drop => Err("kept announcing blocks this node does not need".into()),
        }
    }

    /// Check the header and seal of an announced block and fill it from the pools.
    fn examine(&self, p: &mut Partial) -> Work {
        {
            let mut n = lock_node(&self.node);
            if n.has_header(&p.key) {
                return Work::Known;
            }
            if p.header.height <= n.finalized_height() {
                return Work::BelowFinality;
            }
            // A block on a branch that forks below the reorg horizon can never be connected,
            // so it is not checked or passed on.
            if p.header.height <= n.chain().ledger().reorg_base() || p.header.height.saturating_add(OLD_ANNOUNCEMENT_DEPTH) <= n.height() {
                return Work::Known;
            }
            match n.check_seal(&p.header, &p.seal, (self.now)()) {
                Ok(()) => {}
                Err(ChainError::UnknownParent) => return Work::Orphan,
                Err(ChainError::Ledger(LedgerError::BelowReorgHorizon)) => return Work::BelowFinality,
                Err(ChainError::Deferred) => return Work::Later,
                Err(e @ ChainError::Anchor(AnchorError::NotEnabled)) => return Work::Invalid(format!("{e:?}")),
                Err(e @ (ChainError::Anchor(_) | ChainError::Treasury(_))) => return Work::BadSeal(format!("{e:?}")),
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
        for b in self.recent.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            for (tx, d) in b.body.payments.iter().zip(&b.payment_digests) {
                p.offer_payment(tx, d);
            }
            for (tx, d) in b.stake.iter().zip(&b.stake_digests) {
                p.offer_stake(tx, d);
            }
        }
        Work::Ok
    }

    /// Connect a block rebuilt from an announcement of peer `from`: header, seal and body root
    /// are checked. It is announced to the other peers first, then its unknown proofs are
    /// verified without the node lock, then it is submitted.
    fn connect_rebuilt(&self, block: RelayBlock, from: PeerId) -> Offer {
        if !self.seen.lock().unwrap_or_else(|e| e.into_inner()).insert(block.key) {
            return Offer::Known;
        }
        let block = Arc::new(block);
        self.announce(block.clone(), Some(from));
        let incoming = match Incoming::rebuilt(&block) {
            Ok(b) => b,
            Err(e) => return outcome(Err(e)),
        };
        let work = lock_node(&self.node).block_proofs(&incoming);
        work.run(&incoming);
        let submitted = {
            let mut n = lock_node(&self.node);
            if n.has_header(&block.key) {
                return Offer::Known;
            }
            work.submit(&mut n, incoming, (self.now)())
        };
        let submitted = crate::node::synced(&self.node, submitted);
        if matches!(submitted, Err(NodeError::Rejected(ChainError::Anchor(_) | ChainError::Treasury(_)))) {
            self.forget(&block.key);
        }
        outcome(submitted)
    }

    /// Drop a block key from the relay memory, so another copy of the block is looked at.
    fn forget(&self, key: &BlockKey) {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
        self.recent.lock().unwrap_or_else(|e| e.into_inner()).retain(|b| b.key != *key);
    }

    /// A block rebuilt from peer `id`'s announcement: complete it and connect it, or ask the
    /// peer for the whole block if the result is not what the header commits to. Returns the
    /// reason to disconnect, if any.
    fn finish(&self, partial: Partial, id: PeerId, tx: &PeerTx, relay: &mut RelayState, below_finality: &mut bool) -> Option<String> {
        let key = partial.key;
        let Some(block) = partial.complete_with(|h, base| lock_node(&self.node).chain().expected_body_root(h, base)) else {
            relay.asked_full = Some(key);
            tx.send(Msg::GetBlock { block: key });
            return None;
        };
        let height = ChildHeader::from_bytes(&block.header).map(|h| h.height);
        match self.connect_rebuilt(block, id) {
            Offer::New => tx.mark_block(height),
            Offer::Orphan => {
                if !*below_finality && self.take_sync_lead(id) {
                    tx.send(self.get_blocks(tx));
                }
            }
            // A relayed block is not necessarily the chain of the peer that relayed it.
            Offer::BelowFinality(_) => {}
            // Real work on a block the rules refuse: the miner's fault, not this peer's.
            Offer::Refused(why) | Offer::Invalid(why) => eprintln!("z0d: block {} with valid work refused: {why}", &hex::encode(key)[..16]),
            Offer::Failed(why) => return Some(format!("block not stored: {why}")),
            Offer::Known | Offer::Header | Offer::Later => {}
        }
        // A heavier branch whose bodies this node lacks: ask this peer for them.
        let refetch = lock_node(&self.node).take_refetch();
        if refetch.is_some() && !*below_finality {
            tx.send(self.get_blocks_from(tx, refetch));
        }
        None
    }

    /// FLUFF: broadcast a payment this node admitted to every peer except `except`.
    pub fn relay_payment(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16, except: Option<PeerId>) {
        let msg = Msg::NewPayment { statement: statement.to_vec(), proof: proof.to_vec(), reference_height, proof_suite };
        self.broadcast_tx(TX_PAYMENT, id, msg, except);
    }

    /// Give the transaction `id` to every peer apart from `except` and the peers it came from
    /// or already went to: `msg` in full to a peer of an earlier release, its id to one that
    /// takes announcements. The peers it goes to now are remembered with them.
    fn broadcast_tx(&self, kind: u8, id: Digest64, msg: Msg, except: Option<PeerId>) {
        let now = Instant::now();
        let skip = self.tx_sources.lock().unwrap_or_else(|e| e.into_inner()).peers(&id, now);
        let mut sent = Vec::new();
        for p in self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if Some(p.info.id) == except || skip.contains(&p.info.id) {
                continue;
            }
            let m = if p.tx.announces.load(Ordering::SeqCst) { Msg::HaveTx { ids: vec![(kind, id)] } } else { msg.clone() };
            if p.tx.announce(m) == Queued::Sent {
                sent.push(p.info.id);
            }
        }
        let mut sources = self.tx_sources.lock().unwrap_or_else(|e| e.into_inner());
        for peer in sent {
            sources.note(id, peer, now);
        }
    }

    /// Relay a payment this node admitted from its own RPC: along the Dandelion stem, or fluffed
    /// at once when there is no outbound peer or Dandelion is off.
    pub fn announce_payment(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16) {
        self.route_payment(id, statement, proof, reference_height, proof_suite, None);
    }

    /// Peers a stem may go to: the outbound peers from the book, else the configured ones;
    /// never a seed.
    fn stem_relays(&self) -> Vec<PeerId> {
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let of = |k: PeerKind| peers.iter().filter(|p| p.info.kind == k).map(|p| p.info.id).collect::<Vec<_>>();
        let found = of(PeerKind::Discovered);
        if found.is_empty() {
            of(PeerKind::Manual)
        } else {
            found
        }
    }

    /// Send a stem message to `first`, or to another stem relay (not `from`) if that fails.
    /// The peer that took it.
    fn send_stem(&self, msg: Msg, first: PeerId, from: Option<PeerId>) -> Option<PeerId> {
        let mut order = vec![first];
        order.extend(self.stem_relays().into_iter().filter(|p| *p != first && Some(*p) != from));
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        order.into_iter().find(|id| peers.iter().find(|p| p.info.id == *id).is_some_and(|p| p.tx.send(msg.clone())))
    }

    fn route_payment(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16, from: Option<PeerId>) {
        let relays = self.stem_relays();
        let route = self.dandelion.lock().unwrap_or_else(|e| e.into_inner()).d.route(Instant::now(), &relays, from);
        match route {
            Route::Fluff => self.fluff(id, statement, proof, reference_height, proof_suite, from),
            Route::Stem(relay) => {
                // Embargo first, so a template made meanwhile does not include it.
                lock_node(&self.node).set_payment_embargo(&id, true);
                let msg = Msg::NewStemPayment { statement: statement.to_vec(), proof: proof.to_vec(), reference_height, proof_suite };
                let Some(relay) = self.send_stem(msg, relay, from) else {
                    return self.fluff(id, statement, proof, reference_height, proof_suite, from);
                };
                let start_timer = {
                    let mut st = self.dandelion.lock().unwrap_or_else(|e| e.into_inner());
                    st.d.embargo(id, Instant::now());
                    if from.is_none() {
                        st.own.insert(id, (relay, false));
                    }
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
        {
            let mut st = self.dandelion.lock().unwrap_or_else(|e| e.into_inner());
            st.d.clear(&id);
            st.own.remove(&id);
        }
        lock_node(&self.node).set_payment_embargo(&id, false);
        self.relay_payment(id, statement, proof, reference_height, proof_suite, except);
    }

    /// FLUFF: broadcast a stake transaction this node admitted to every peer except `except`.
    pub fn relay_stake(&self, id: Digest64, tx: &StakeTx, except: Option<PeerId>) {
        self.broadcast_tx(TX_STAKE, id, Msg::stake(tx, false), except);
    }

    /// The pooled transaction `id` as a message, if this node still holds it. One on the stem
    /// is not sent on request: only the next stem peer learns of it.
    fn pooled_tx(&self, kind: u8, id: &Digest64) -> Option<Msg> {
        let n = lock_node(&self.node);
        match kind {
            TX_PAYMENT => n.mempool().get_fluffed(id).map(|t| Msg::NewPayment { statement: t.statement.clone(), proof: t.proof.clone(), reference_height: t.reference_height, proof_suite: t.proof_suite }),
            TX_STAKE => n.fluffed_stake(id).map(|t| Msg::stake(&t, false)),
            _ => None,
        }
    }

    /// Whether this node holds the transaction `id` already, pooled.
    fn has_tx(&self, kind: u8, id: &Digest64) -> bool {
        let n = lock_node(&self.node);
        match kind {
            TX_PAYMENT => n.mempool().contains(id),
            TX_STAKE => n.has_stake(id),
            _ => true,
        }
    }

    /// `peer` announced transactions: ask it for the ones this node lacks and has not asked
    /// another peer for lately.
    fn tx_announced(&self, peer: PeerId, outbound: bool, tx: &PeerTx, ids: Vec<(u8, Digest64)>) {
        let now = Instant::now();
        let mut ask = vec![];
        for (kind, id) in distinct(ids) {
            if kind != TX_PAYMENT && kind != TX_STAKE {
                continue;
            }
            self.note_tx_source(id, peer);
            if self.has_tx(kind, &id) {
                continue;
            }
            if self.tx_requests.lock().unwrap_or_else(|e| e.into_inner()).announced(kind, id, peer, outbound, now) {
                ask.push((kind, id));
            }
        }
        if !ask.is_empty() {
            tx.send(Msg::GetTx { ids: ask });
        }
        self.spawn_request_timer();
    }

    /// Ask again for announced transactions that did not come; exits when none is wanted.
    fn spawn_request_timer(&self) {
        {
            let mut r = self.tx_requests.lock().unwrap_or_else(|e| e.into_inner());
            if r.timer || r.wanted.is_empty() {
                return;
            }
            r.timer = true;
        }
        let net = self.clone();
        let spawned = try_spawn(move || loop {
            thread::sleep(Duration::from_secs(1));
            let again = {
                let mut r = net.tx_requests.lock().unwrap_or_else(|e| e.into_inner());
                let again = r.due(Instant::now());
                if r.wanted.is_empty() {
                    r.timer = false;
                    return;
                }
                again
            };
            net.ask_again(again);
        });
        if !spawned {
            self.tx_requests.lock().unwrap_or_else(|e| e.into_inner()).timer = false;
        }
    }

    fn ask_again(&self, mut again: Vec<(PeerId, u8, Digest64)>) {
        // one that came another way meanwhile is not asked for
        again.retain(|(_, kind, id)| {
            let held = self.has_tx(*kind, id);
            if held {
                self.tx_requests.lock().unwrap_or_else(|e| e.into_inner()).received(id);
            }
            !held
        });
        if again.is_empty() {
            return;
        }
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        for (next, kind, id) in again {
            if let Some(p) = peers.iter().find(|p| p.info.id == next) {
                p.tx.send(Msg::GetTx { ids: vec![(kind, id)] });
            }
        }
    }

    /// The transaction `id` arrived from `peer`: it is not asked for any more, and one the
    /// peer announced that waited for a free slot is asked now.
    fn tx_received(&self, id: &Digest64, peer: PeerId, tx: &PeerTx) {
        let next = {
            let mut r = self.tx_requests.lock().unwrap_or_else(|e| e.into_inner());
            r.received(id);
            r.next_for(peer, Instant::now())
        };
        if let Some((kind, id)) = next {
            tx.send(Msg::GetTx { ids: vec![(kind, id)] });
        }
    }

    /// `peer` is gone: transactions it was asked for are asked of their next announcer.
    fn tx_asker_gone(&self, peer: PeerId) {
        let again = self.tx_requests.lock().unwrap_or_else(|e| e.into_inner()).peer_gone(peer, Instant::now());
        self.ask_again(again);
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
        let relays = self.stem_relays();
        let vote = tx.kind == StakeKind::VoteBatch;
        let route = {
            let mut st = self.dandelion.lock().unwrap_or_else(|e| e.into_inner());
            // A vote's stem is short (each hop verifies it): a relay ends it at even odds, so
            // it is out well within the origin's embargo.
            if vote && from.is_some() && st.d.coin(VOTE_STEM_FLUFF) {
                Route::Fluff
            } else {
                st.d.route(Instant::now(), &relays, from)
            }
        };
        match route {
            Route::Fluff => self.fluff_stake(id, tx, from),
            Route::Stem(relay) => {
                lock_node(&self.node).set_stake_embargo(&id, true);
                let Some(relay) = self.send_stem(Msg::stake(tx, true), relay, from) else {
                    return self.fluff_stake(id, tx, from);
                };
                let start_timer = {
                    let mut st = self.dandelion.lock().unwrap_or_else(|e| e.into_inner());
                    Self::embargo_stake(&mut st.d, id, vote);
                    if from.is_none() {
                        st.own.insert(id, (relay, false));
                    }
                    !std::mem::replace(&mut st.timer_running, true)
                };
                if start_timer {
                    self.spawn_embargo_timer();
                }
            }
        }
    }

    fn embargo_stake(d: &mut Dandelion<PeerId>, id: Digest64, vote: bool) {
        if vote {
            use crate::votes::{FAST_EMBARGO_BASE, FAST_EMBARGO_MAX, FAST_EMBARGO_MEAN_EXTRA};
            d.embargo_short(id, Instant::now(), FAST_EMBARGO_BASE, FAST_EMBARGO_MEAN_EXTRA, FAST_EMBARGO_MAX);
        } else {
            d.embargo(id, Instant::now());
        }
    }

    /// End the stem here: release the stake transaction for templates and broadcast it.
    fn fluff_stake(&self, id: Digest64, tx: &StakeTx, except: Option<PeerId>) {
        {
            let mut st = self.dandelion.lock().unwrap_or_else(|e| e.into_inner());
            st.d.clear(&id);
            st.own.remove(&id);
        }
        lock_node(&self.node).set_stake_embargo(&id, false);
        self.relay_stake(id, tx, except);
    }

    /// Whether this node holds the stake transaction `id` on the stem.
    pub fn is_stake_embargoed(&self, id: &Digest64) -> bool {
        self.dandelion.lock().unwrap_or_else(|e| e.into_inner()).d.is_embargoed(id)
    }

    /// Fluff every stem payment whose embargo expired; exits when none is left.
    fn spawn_embargo_timer(&self) {
        let net = self.clone();
        let spawned = try_spawn(move || loop {
            thread::sleep(Duration::from_millis(200));
            let expired = {
                let mut st = net.dandelion.lock().unwrap_or_else(|e| e.into_inner());
                let e = st.d.expired(Instant::now());
                if e.is_empty() && st.d.embargoed_count() == 0 {
                    st.timer_running = false;
                    st.own.clear();
                    return;
                }
                e
            };
            for id in expired {
                let (payment, stake) = {
                    let n = lock_node(&net.node);
                    (n.mempool().get(&id).cloned(), n.pooled_stake(&id))
                };
                // This node's own: along a second stem once, through another relay, before
                // this node shows it to everyone.
                let first = net.dandelion.lock().unwrap_or_else(|e| e.into_inner()).own.get(&id).filter(|(_, again)| !again).map(|(r, _)| *r);
                if let Some(first) = first {
                    let msg = payment
                        .as_ref()
                        .map(|tx| Msg::NewStemPayment { statement: tx.statement.clone(), proof: tx.proof.clone(), reference_height: tx.reference_height, proof_suite: tx.proof_suite })
                        .or_else(|| stake.as_ref().map(|tx| Msg::stake(tx, true)));
                    let other = net.stem_relays().into_iter().find(|p| *p != first);
                    if let (Some(msg), Some(other)) = (msg, other) {
                        if let Some(r) = net.send_stem(msg, other, Some(first)) {
                            let mut st = net.dandelion.lock().unwrap_or_else(|e| e.into_inner());
                            match &stake {
                                Some(tx) => Self::embargo_stake(&mut st.d, id, tx.kind == StakeKind::VoteBatch),
                                None => st.d.embargo(id, Instant::now()),
                            }
                            st.own.insert(id, (r, true));
                            continue;
                        }
                    }
                }
                if let Some(tx) = payment {
                    eprintln!("z0d: payment {} not seen fluffed before its embargo ended: fluffing it", &hex::encode(id)[..16]);
                    net.fluff(id, &tx.statement, &tx.proof, tx.reference_height, tx.proof_suite, None);
                } else if let Some(tx) = stake {
                    eprintln!("z0d: stake transaction {} not seen fluffed before its embargo ended: fluffing it", &hex::encode(id)[..16]);
                    net.fluff_stake(id, &tx, None);
                }
            }
        });
        if !spawned {
            self.dandelion.lock().unwrap_or_else(|e| e.into_inner()).timer_running = false;
        }
    }

    fn hello(&self) -> Msg {
        let n = lock_node(&self.node);
        Msg::Hello { network: n.params().network.clone(), genesis: n.chain().ledger().genesis_id(), height: n.height() }
    }

    fn get_blocks(&self, tx: &PeerTx) -> Msg {
        self.get_blocks_from(tx, None)
    }

    fn download(&self) -> MutexGuard<'_, Option<Download<PeerId, (BanKey, Incoming)>>> {
        self.download.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ask a peer for the ids of the blocks ahead when this node is behind and takes whole
    /// blocks next.
    fn ask_chain(&self) {
        let last = *self.chain_asked.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|(_, at)| at.elapsed() < CHAIN_WAIT) || self.download().is_some() || self.wants_digest_form() {
            return;
        }
        let (height, locator, pruned, epochs) = {
            let n = lock_node(&self.node);
            (n.height(), n.locator(), n.prune_depth().is_some(), n.epochs())
        };
        if let Some((start, end)) = epochs.epoch_of(height + 1).filter(|_| pruned) {
            if epochs.holds(start) || (epochs.wanted(height + 1).is_some() && self.awaits_root(start, end)) {
                return;
            }
        }
        let mut peers: Vec<(PeerId, PeerTx)> = {
            let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers.iter().filter(|p| p.tx.names_chain.load(Ordering::SeqCst) && p.tx.height() >= height + MIN_BEHIND).map(|p| (p.info.id, p.tx.clone())).collect()
        };
        // Another peer than last time, if there is one.
        peers.sort_by_key(|(id, tx)| (last.is_some_and(|(p, _)| p == *id), std::cmp::Reverse(tx.height())));
        let Some((id, tx)) = peers.into_iter().next() else { return };
        *self.chain_asked.lock().unwrap_or_else(|e| e.into_inner()) = Some((id, Instant::now()));
        tx.send(Msg::GetChain { locator });
    }

    /// Whether a peer may still send the root of the epoch `start..end`, which saves most of
    /// its download: [`ROOT_PEERS`] of them are asked, for [`CHAIN_WAIT`] at most.
    fn awaits_root(&self, start: u64, end: u64) -> bool {
        {
            let mut since = self.root_wait.lock().unwrap_or_else(|e| e.into_inner());
            if since.is_none_or(|(s, _)| s != start) {
                *since = Some((start, Instant::now()));
            }
            if since.is_some_and(|(_, at)| at.elapsed() > CHAIN_WAIT) {
                return false;
            }
        }
        let peers: Vec<PeerTx> = {
            let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers.iter().filter(|p| p.tx.epochs.load(Ordering::SeqCst) && p.tx.height() >= end - 1).map(|p| p.tx.clone()).collect()
        };
        let (mut asked, mut answered) = (0, 0);
        for tx in &peers {
            let mut roots = tx.asked_roots.lock().unwrap();
            if asked < ROOT_PEERS && !roots.contains_key(&start) {
                roots.insert(start, false);
                tx.send(Msg::GetEpochRoot { start });
            }
            asked += usize::from(roots.contains_key(&start));
            answered += usize::from(roots.get(&start) == Some(&true));
        }
        answered < asked.min(ROOT_PEERS)
    }

    fn start_download(&self, from: BlockId, mut ids: Vec<BlockId>) {
        let (height, tip, epoch) = {
            let n = lock_node(&self.node);
            let epoch = n.epochs().epoch_of(n.height() + 1).filter(|_| n.prune_depth().is_some());
            (n.height(), n.chain().ledger().tip_id(), epoch)
        };
        if from != tip {
            let Some(at) = ids.iter().position(|id| *id == tip) else { return };
            ids.drain(..=at);
        }
        // The next epoch may have a root.
        if let Some((_, end)) = epoch {
            ids.truncate((end - 1).saturating_sub(height) as usize);
        }
        if (ids.len() as u64) < MIN_BEHIND {
            return;
        }
        {
            let mut download = self.download();
            if download.is_some() {
                return;
            }
            *download = Download::new(height + 1, tip, ids, self.batch_bytes, Instant::now());
        }
        let net = self.clone();
        if !try_spawn(move || net.connect_downloaded()) {
            *self.download() = None;
            return;
        }
        let cores = thread::available_parallelism().map_or(1, |n| n.get());
        for _ in 0..(cores / 2).clamp(1, DOWNLOAD_CHECKERS) {
            let net = self.clone();
            try_spawn(move || net.check_downloaded());
        }
    }

    /// Ask every idle peer for a part of the download.
    fn ask_parts(&self) {
        let peers: Vec<(PeerId, PeerTx)> = self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|p| (p.info.id, p.tx.clone())).collect();
        let mut asks = Vec::new();
        if let Some(d) = self.download().as_mut() {
            let now = Instant::now();
            for (id, tx) in peers {
                let full_from = tx.digest.load(Ordering::SeqCst).saturating_sub(1);
                if let Some(after) = d.ask(id, full_from, tx.height(), now) {
                    asks.push((tx, after));
                }
            }
        }
        for (tx, after) in asks {
            tx.send(Msg::GetBlocks { locator: vec![after] });
        }
    }

    /// Keep a peer's answer for the download. Gives the blocks back when they are not part
    /// of it.
    fn downloaded(&self, id: PeerId, key: BanKey, tx: &PeerTx, blocks: Vec<WireBlock>) -> Option<Vec<WireBlock>> {
        if !self.download().as_ref().is_some_and(|d| d.is_asked(id)) {
            return Some(blocks);
        }
        let mut height = None;
        let decoded = blocks.iter().filter_map(|b| {
            let block = Incoming::decode(&b.header, &b.seal, &b.body).ok()?;
            height = height.max(Some(block.height()));
            Some((block.id(), b.header.len() + b.seal.len() + b.body.len(), (key, block)))
        });
        let decoded = decoded.collect();
        if self.download().as_mut().is_some_and(|d| d.answer(id, decoded)) && height.is_some() {
            tx.mark_block(height);
        }
        self.ask_parts();
        None
    }

    /// Verify the payment proofs of blocks that wait for their turn; the results are
    /// remembered, so connecting them is quick. A proof that fails is judged there.
    fn check_downloaded(&self) {
        loop {
            let next = match self.download().as_mut() {
                Some(d) => d.to_check(),
                None => return,
            };
            let Some((height, (key, block))) = next else {
                thread::sleep(DOWNLOAD_TICK);
                continue;
            };
            let done = if crate::node::assumed_valid(height, &block.id()) {
                true
            } else {
                let work = lock_node(&self.node).proofs_ahead(&block);
                work.map(|w| w.run(&block)).is_some()
            };
            if let Some(d) = self.download().as_mut() {
                d.checked(height, (key, block), done);
            }
        }
    }

    /// Connect the downloaded blocks in order until the download ends, then go on as usual.
    fn connect_downloaded(&self) {
        while !self.stopped.load(Ordering::SeqCst) {
            self.ask_parts();
            let peers: Vec<PeerId> = self.peers.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|p| p.info.id).collect();
            let next = {
                let mut download = self.download();
                let Some(d) = download.as_mut() else { break };
                if d.is_done() || d.is_stalled(Instant::now()) || d.is_out_of_peers(peers.into_iter()) {
                    break;
                }
                d.take()
            };
            let Some((peer, (key, block))) = next else {
                thread::sleep(DOWNLOAD_TICK);
                continue;
            };
            match self.offer_incoming(block).offer {
                Offer::New | Offer::Known => {
                    if let Some(d) = self.download().as_mut() {
                        d.connected(Instant::now());
                    }
                }
                Offer::Invalid(why) | Offer::Refused(why) => {
                    if let Some(d) = self.download().as_mut() {
                        d.refused(peer);
                    }
                    self.misbehaved(peer, key, SCORE_INVALID_BLOCK, &format!("invalid block: {why}"));
                }
                _ => break,
            }
        }
        if self.download().take().is_some_and(|d| d.is_done()) {
            *self.chain_asked.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        self.ask_chain();
        let ours = lock_node(&self.node).height();
        let best = {
            let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers.iter().filter(|p| p.tx.height() > ours).max_by_key(|p| p.tx.height()).map(|p| (p.info.id, p.tx.clone()))
        };
        if let Some((id, tx)) = best {
            if self.take_sync_lead(id) {
                tx.send(self.get_blocks(&tx));
            }
        }
    }

    /// Whether `peer` may be asked for blocks now. One request is open at a time, so the same
    /// batch is not sent twice; once it is answered, or after [`SYNC_LEAD_TIMEOUT`] without an
    /// answer, any peer may be asked next.
    fn take_sync_lead(&self, peer: PeerId) -> bool {
        if self.download().is_some() {
            return false;
        }
        let mut lead = self.sync_lead.lock().unwrap_or_else(|e| e.into_inner());
        if lead.is_some_and(|(_, at, open)| open && at.elapsed() < SYNC_LEAD_TIMEOUT) {
            return false;
        }
        *lead = Some((peer, Instant::now(), true));
        true
    }

    /// Make `peer` the lead with a request open, whoever held it: it just sent new blocks.
    fn keep_sync_lead(&self, peer: PeerId) -> bool {
        if self.download().is_some() {
            return false;
        }
        *self.sync_lead.lock().unwrap_or_else(|e| e.into_inner()) = Some((peer, Instant::now(), true));
        true
    }

    /// `peer` answered a request for blocks.
    fn answered_sync_lead(&self, peer: PeerId) {
        let mut lead = self.sync_lead.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((p, at, open)) = lead.as_mut() {
            if *p == peer {
                *open = false;
                *at = Instant::now();
            }
        }
    }

    /// Give up the lead held by `peer` (it disconnected).
    fn drop_sync_lead(&self, peer: PeerId) {
        let mut lead = self.sync_lead.lock().unwrap_or_else(|e| e.into_inner());
        if lead.is_some_and(|(p, _, _)| p == peer) {
            *lead = None;
        }
    }

    /// `hint`: the last block this peer gave us. Our own chain cannot name a place on a deep
    /// side branch, so without it the peer would send the same batch again.
    /// Below the checkpoint, a pruning node asks a peer that speaks them for digest-form blocks.
    /// Above it, a pruning node asks a peer that speaks them for the root of the next epoch
    /// first, and while it holds that root for blocks without their payment proofs.
    fn get_blocks_from(&self, tx: &PeerTx, hint: Option<z0_ledger::BlockId>) -> Msg {
        let locator: Vec<BlockId> = hint.into_iter().chain(lock_node(&self.node).locator()).collect();
        if tx.digest.load(Ordering::SeqCst) > 0 && self.wants_digest_form() {
            Msg::GetDigestBlocks { locator, below: crate::node::checkpoint_height() }
        } else if let Some(m) = self.root_request(tx, &locator) {
            m
        } else {
            Msg::GetBlocks { locator }
        }
    }

    /// `GetRootBlocks` while a root of the next block's epoch is held, `GetEpochRoot` once per
    /// peer for an epoch the peer has whole and this node has no root for.
    fn root_request(&self, tx: &PeerTx, locator: &[BlockId]) -> Option<Msg> {
        if !tx.epochs.load(Ordering::SeqCst) || !self.wants_roots() {
            return None;
        }
        let (height, tip, epochs) = {
            let n = lock_node(&self.node);
            (n.height(), n.chain().ledger().tip_id(), n.epochs())
        };
        let next = height + 1;
        let (start, end) = epochs.epoch_of(next)?;
        // With its tip inside the epoch but off the chain the root attests, the node asks for
        // whole blocks, which it can connect from any branch.
        if epochs.holds(start) && (height < start || epochs.attests(height, &tip)) {
            return Some(Msg::GetRootBlocks { locator: locator.to_vec(), below: end - 1 });
        }
        let mut asked = tx.asked_roots.lock().unwrap();
        let ask = epochs.wanted(next).is_some() && tx.height() >= end - 1 && !asked.contains_key(&start);
        if ask {
            asked.insert(start, false);
        }
        ask.then_some(Msg::GetEpochRoot { start })
    }

    /// Whether this node takes blocks under epoch roots: it prunes, its network has roots and
    /// it is past the checkpoint.
    fn wants_roots(&self) -> bool {
        let n = lock_node(&self.node);
        n.prune_depth().is_some() && n.epochs().enabled() && n.height() >= crate::node::checkpoint_height()
    }

    /// With its tip off the checkpointed chain a node asks for whole blocks, which it can
    /// connect from any branch.
    fn wants_digest_form(&self) -> bool {
        let n = lock_node(&self.node);
        let height = n.height();
        n.prune_depth().is_some()
            && height < crate::node::checkpoint_height()
            && (height == 0 || crate::node::assumed_valid(height, &n.chain().ledger().tip_id()))
    }

    fn offer(&self, b: WireBlock) -> Offered {
        // Decode and hash outside the node lock: a known block sent again costs no lock time,
        // and a new one holds the lock for validation only.
        let Ok(incoming) = Incoming::decode(&b.header, &b.seal, &b.body) else { return Offered::only(Offer::Invalid("block does not decode".into())) };
        let mut offered = self.offer_incoming(incoming);
        if matches!(offered.offer, Offer::New) {
            offered.stored = Some(b.into());
        }
        offered
    }

    fn offer_incoming(&self, incoming: Incoming) -> Offered {
        let id = incoming.id();
        let known = Offered { offer: Offer::Known, stored: None, id: Some(id), refetch: None };
        // Unknown proofs of a block with valid work are verified without the lock, as on the
        // compact path; anything else is left to `submit_incoming` to refuse.
        let work = {
            let n = lock_node(&self.node);
            if n.has_block(&id) {
                return known;
            }
            if incoming.has_transactions() && n.check_work(&incoming, (self.now)()).is_ok() {
                n.block_proofs(&incoming)
            } else {
                Default::default()
            }
        };
        if crate::node::assumed_valid(incoming.height(), &id) {
            work.assume(&incoming);
        } else {
            work.run(&incoming);
        }
        let submitted = {
            let mut n = lock_node(&self.node);
            if n.has_block(&id) {
                return known;
            }
            work.submit(&mut n, incoming, (self.now)())
        };
        let submitted = crate::node::synced(&self.node, submitted);
        let mut n = lock_node(&self.node);
        let offer = match submitted {
            Ok(_) if n.chain().is_detached(&id) => Offer::Header,
            r => outcome(r),
        };
        let refetch = n.take_refetch();
        drop(n);
        let known = matches!(offer, Offer::New | Offer::Header | Offer::Known);
        Offered { offer, stored: None, id: known.then_some(id), refetch }
    }

    /// A block in digest form: taken only on the tip, not by an archive node, and either on the
    /// checkpointed chain, where its proofs are assumed, or under the held root of its epoch,
    /// which must attest every payment proof it drops; its other proofs are verified.
    /// It is stored as it came and never relayed. A block the root does not attest ends the
    /// digest form for its epoch: it is asked for again whole, and nobody is blamed.
    fn offer_digest(&self, b: WireBlock) -> Offered {
        let Ok(incoming) = Incoming::digest_form(&b.header, &b.seal, &b.body) else { return Offered::only(Offer::Invalid("block does not decode".into())) };
        let id = incoming.id();
        let assumed = crate::node::assumed_valid(incoming.height(), &id);
        let known = Offered { offer: Offer::Known, stored: None, id: Some(id), refetch: None };
        let work = {
            let n = lock_node(&self.node);
            if n.has_block(&id) {
                return known;
            }
            if !assumed && n.epochs().claims(incoming.height(), &id).is_none() {
                // A root dropped while the answer was on its way: the blocks come again whole.
                if n.epochs().failed(incoming.height()) {
                    return Offered { offer: Offer::Later, stored: None, id: None, refetch: Some(n.chain().ledger().tip_id()) };
                }
                return Offered::only(Offer::Invalid("a block in digest form off the checkpointed chain".into()));
            }
            if n.prune_depth().is_none() {
                return Offered::only(Offer::Invalid("a block in digest form for an archive node".into()));
            }
            if *incoming.parent() != n.chain().ledger().tip_id() {
                return Offered::only(Offer::Orphan);
            }
            if !assumed && incoming.drops_stake() {
                return Offered::only(Offer::Invalid("a block in digest form without its stake proofs".into()));
            }
            if !assumed && n.root_covers(&incoming) != Some(true) {
                let epochs = n.epochs();
                if let Some((start, _)) = epochs.epoch_of(incoming.height()) {
                    eprintln!("z0d: block {} is not what the root of epoch {start} attests; taking that epoch whole", incoming.height());
                    epochs.fail(start);
                }
                return Offered { offer: Offer::Later, stored: None, id: None, refetch: Some(n.chain().ledger().tip_id()) };
            }
            n.block_proofs(&incoming)
        };
        let work = if assumed {
            work.assume(&incoming);
            work
        } else {
            let rest = work.assume_payments(&incoming);
            rest.run(&incoming);
            rest
        };
        let submitted = {
            let mut n = lock_node(&self.node);
            if n.has_block(&id) {
                return known;
            }
            work.submit(&mut n, incoming, (self.now)())
        };
        let offer = outcome(crate::node::synced(&self.node, submitted));
        let refetch = lock_node(&self.node).take_refetch();
        let known = matches!(offer, Offer::New | Offer::Header | Offer::Known);
        Offered { offer, stored: None, id: known.then_some(id), refetch }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_peer(
        &self,
        stream: TcpStream,
        mut send: CipherState,
        mut recv: CipherState,
        addr: Option<SocketAddr>,
        target: Option<String>,
        kind: PeerKind,
        identity: Fingerprint,
        slot: Option<InboundSlot>,
    ) {
        let outbound = kind != PeerKind::Inbound;
        let id = {
            let mut n = self.next_id.lock().unwrap_or_else(|e| e.into_inner());
            *n += 1;
            *n
        };
        let limits = self.limits();
        let (Ok(mut writer), Ok(conn)) = (stream.try_clone(), stream.try_clone()) else {
            if let Some(held) = OUT_OF_FDS.due() {
                eprintln!("z0d: out of file descriptors ({}); peer not started{}", limit_text(), held_text(held));
            }
            return;
        };
        let (sender, rx) = sync_channel::<(Out, usize, Option<Served>)>(limits.send_queue_messages.max(1));
        let queued = Arc::new(AtomicUsize::new(0));
        let max_bytes = limits.send_queue_bytes.unwrap_or(2 * self.max_message as usize);
        let pending = Arc::new(AtomicUsize::new(0));
        let tx = PeerTx {
            tx: sender,
            queued: queued.clone(),
            max_bytes,
            conn: Arc::new(conn),
            useful: Arc::default(),
            block: Arc::default(),
            height: Arc::default(),
            asked_reach: Arc::default(),
            same_rules: Arc::default(),
            digest: Arc::default(),
            epochs: Arc::default(),
            asked_roots: Arc::default(),
            announces: Arc::default(),
            names_chain: Arc::default(),
            dropped: Arc::default(),
            pending: pending.clone(),
            capacity: limits.send_queue_messages.max(1),
        };
        let max = self.max_message;
        let stats = self.stats.clone();
        let wrote = try_spawn(move || {
            for (m, size, served) in rx {
                let ok = m.encode(max).and_then(|bytes| {
                    stats.lock().unwrap_or_else(|e| e.into_inner()).count(&m, bytes.len());
                    transport::write_message(&mut writer, &mut send, &bytes)
                });
                drop((m, served));
                queued.fetch_sub(size, Ordering::SeqCst);
                pending.fetch_sub(1, Ordering::SeqCst);
                if ok.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown(std::net::Shutdown::Both);
        });
        if !wrote {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return;
        }
        tx.send(self.hello());
        tx.send(Msg::GetBlock { block: ADDR_SIGNAL });
        let full_from = {
            let n = lock_node(&self.node);
            crate::prune::limits(&n).map_or(n.whole_from(), |(main, _)| main + 1)
        };
        tx.send(Msg::GetBlock { block: EPOCH_SIGNAL });
        tx.send(Msg::GetBlock { block: digest_signal(full_from) });
        tx.send(Msg::GetBlock { block: TX_SIGNAL });
        tx.send(Msg::GetBlock { block: CHAIN_SIGNAL });
        let key = self.conduct_key(addr, &identity);
        let info = PeerInfo { id, addr, target: target.clone(), outbound, kind, identity };
        let addr_ok = Arc::new(AtomicBool::new(false));
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).push(Peer { info, tx: tx.clone(), since: Instant::now(), addr_ok: addr_ok.clone() });
        let conn = Conn { id, key, kind, addr, target, identity, addr_ok };
        let net = self.clone();
        let read = try_spawn(move || {
            let _slot = slot;
            let _gone = Gone { net: net.clone(), id, tx: tx.clone() };
            let mut reader = stream;
            let _ = net.serve_peer(&conn, &mut reader, &mut recv, &tx);
        });
        if !read {
            let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = peers.iter().position(|p| p.info.id == id) {
                peers.remove(i).tx.disconnect();
            }
        }
    }

    /// Score an invalid proof with reference height `r` (0: none, the context is deep state).
    fn invalid_proof(&self, id: PeerId, key: BanKey, r: u64, what: &str) -> bool {
        let tip = lock_node(&self.node).height();
        let points = if r != 0 && r.saturating_add(REORG_SLACK) > tip { SCORE_INVALID_PROOF_NEAR_TIP } else { SCORE_INVALID_PROOF };
        self.misbehaved(id, key, points, what)
    }

    /// Free registration work that does not verify. Above this node's finalized height the
    /// anchor block, which salts the work, differs between two branches, and the peer may
    /// have checked the work on its own: that costs it little.
    fn invalid_free_registration(&self, id: PeerId, key: BanKey, anchor: u64) -> bool {
        let settled = anchor != 0 && anchor <= lock_node(&self.node).finalized_height();
        let points = if settled { SCORE_INVALID_PROOF } else { SCORE_UNSETTLED_WORK };
        self.misbehaved(id, key, points, "invalid free registration work")
    }

    /// A peer that follows other consensus rules from `at`, a height the chain has reached:
    /// most likely a node that was not upgraded for a fork. Dropped and kept out of the
    /// address book for a while, not scored.
    fn other_rules(&self, conn: &Conn, at: u64) -> String {
        if let Some(a) = conn.addr.filter(|_| conn.kind != PeerKind::Manual && conn.kind != PeerKind::Seed) {
            self.book.lock().unwrap_or_else(|e| e.into_inner()).shun(a, unix_now());
            self.refuse_for_rules(a.ip(), Instant::now());
        }
        eprintln!("z0d: peer {} follows other consensus rules from height {at} (not upgraded?); disconnecting", conn.id);
        format!("other consensus rules from height {at}")
    }

    /// Log (once per connection) that a peer is on a fork this node cannot move to: below our
    /// finalized height, or below the reorg horizon.
    fn note_fork(&self, id: PeerId, below_finality: &mut bool, why: &str) {
        if !*below_finality {
            let finalized = lock_node(&self.node).finalized_height();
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
                    tx.send(self.get_blocks(tx));
                }
                next_ping += ping;
            }
        }
    }

    /// Message loop for one peer. Returns the disconnect reason.
    fn serve_peer(&self, conn: &Conn, s: &mut TcpStream, recv: &mut CipherState, tx: &PeerTx) -> String {
        let (id, key, outbound) = (conn.id, conn.key, conn.outbound());
        // Address exchange: what this connection already did, and the peer's address budget.
        let (mut answered_getaddr, mut dialed_back, mut reach_answered) = (false, false, false);
        // Set once the peer is known to be on a fork below our finality.
        let mut below_finality = false;
        // The peer's scheduled rules once known (a peer without the signal has none), the
        // first height they differ from ours at, and the height the peer said it has.
        let (mut first, mut theirs, mut split, mut peer_height) = (true, None::<crate::rules::Rules>, None::<u64>, 0u64);
        let mut hello_seen = false;
        // The last block this peer gave us (`get_blocks_from`).
        let mut hint = None;
        // Set while the peer works on blocks this node sent it.
        let mut served = false;
        let mut relay = RelayState::default();
        // `Blocks` answers to this peer not written yet. A syncing peer asks again for every
        // block announced while it works through a batch; one answer is queued at a time, or
        // the queue overflows and the peer is dropped before it syncs. It asks again on the next
        // announcement or batch.
        let answers = Arc::new(AtomicUsize::new(0));
        // The locator of the last request answered, to tell a repeat from the next request.
        let mut last_asked: Option<Vec<z0_ledger::BlockId>> = None;
        let limits = self.limits();
        let mut serve = Rate::new(limits.serve_rate, 4.0 * self.batch_bytes as f64);
        let mut proofs = Rate::new(limits.proof_rate, limits.proof_burst.unwrap_or(2.0 * self.max_message as f64));
        let mut announced = Announced::new(&limits);
        // Proof bytes this peer may have verified now: false drops the transaction.
        let mut may_verify = |bytes: usize| proofs.try_take(bytes as f64);
        loop {
            // Checked again here: the chain may have reached the height while serving it.
            if let Some(at) = split.filter(|at| *at <= (lock_node(&self.node).height() + 1).max(peer_height)) {
                return self.other_rules(conn, at);
            }
            // A peer on a fork below our finality is not asked for blocks again; if we dialed
            // it, it is kept however silent (dropping it would only have us dial it again).
            let idle = (!(outbound && below_finality)).then_some(limits.idle_timeout * if served { SERVED_PATIENCE } else { 1 });
            if let Err(e) = self.await_message(s, tx, limits.ping_interval, idle, !below_finality) {
                return format!("read: {e}");
            }
            served = false;
            let mut timed = Timed::new(s, limits.message_grace, limits.min_message_rate);
            let cap = if hello_seen { self.max_message } else { PRE_HELLO_MESSAGE };
            let msg = match transport::read_message_budgeted(&mut timed, recv, cap, !outbound) {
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
                    // A clean close is not misbehaviour; an oversized or forged message is, and
                    // so is one that holds a large buffer here and then stalls.
                    if matches!(e.kind(), std::io::ErrorKind::InvalidData | std::io::ErrorKind::Other) {
                        self.misbehaved(id, key, SCORE_MALFORMED, &format!("bad message: {e}"));
                    } else if e.kind() == std::io::ErrorKind::TimedOut && timed.read >= SLOW_MESSAGE_BYTES {
                        self.misbehaved(id, key, SCORE_SLOW_MESSAGE, &format!("{} bytes of a message, then: {e}", timed.read));
                    }
                    return format!("read: {e}");
                }
            };
            // A peer that is full turns us away before anything else: that says nothing of its
            // rules.
            if let Msg::Full { addrs } = msg {
                return self.turned_away_by(conn, addrs);
            }
            // The first message after its `Hello` tells whether the peer speaks the address
            // messages (and sends its rules next); without them it has the genesis rules.
            let signal = matches!(&msg, Msg::GetBlock { block } if *block == ADDR_SIGNAL);
            if hello_seen && !matches!(msg, Msg::Hello { .. }) && std::mem::take(&mut first) && !signal {
                theirs = Some(crate::rules::Rules::default());
                split = self.rules.diverge(&crate::rules::Rules::default());
            }
            if let Msg::Rules { changes } = &msg {
                if theirs.is_none() {
                    let r = crate::rules::Rules(changes.clone());
                    split = self.rules.diverge(&r);
                    tx.same_rules.store(split.is_none(), Ordering::SeqCst);
                    theirs = Some(r);
                }
            }
            if let Msg::Hello { height, .. } = &msg {
                peer_height = peer_height.max(*height);
                hello_seen = true;
            }
            if let Some(at) = split {
                let next = lock_node(&self.node).height() + 1;
                if at <= next.max(peer_height) {
                    return self.other_rules(conn, at);
                }
            }
            if below_finality && conn.kind == PeerKind::Discovered {
                if let Some(a) = conn.addr {
                    self.book.lock().unwrap_or_else(|e| e.into_inner()).shun(a, unix_now());
                }
                return "on a branch below the finalized height".into();
            }
            if let Msg::GetBlock { block } = &msg {
                if let Some(full_from) = read_digest_signal(block) {
                    tx.digest.store(full_from.saturating_add(1), Ordering::SeqCst);
                }
                if *block == EPOCH_SIGNAL {
                    tx.epochs.store(true, Ordering::SeqCst);
                }
                if *block == TX_SIGNAL {
                    tx.announces.store(true, Ordering::SeqCst);
                }
                if *block == CHAIN_SIGNAL {
                    tx.names_chain.store(true, Ordering::SeqCst);
                }
            }
            if matches!(msg, Msg::GetEpochRoot { .. } | Msg::EpochRoot { .. } | Msg::GetRootBlocks { .. }) && !tx.epochs.load(Ordering::SeqCst) {
                continue;
            }
            // Digest-form blocks go only to a peer that said it takes them, and never above
            // this node's own checkpoint.
            if matches!(msg, Msg::GetDigestBlocks { .. }) && tx.digest.load(Ordering::SeqCst) == 0 {
                continue;
            }
            let root_form = matches!(msg, Msg::GetRootBlocks { .. });
            let (msg, below, digest_form) = match msg {
                Msg::GetDigestBlocks { locator, below } => (Msg::GetBlocks { locator }, Some(below.min(crate::node::checkpoint_height())), vec![]),
                Msg::GetRootBlocks { locator, below } => (Msg::GetBlocks { locator }, Some(below), vec![]),
                Msg::DigestBlocks { blocks, more } => {
                    let (blocks, digest_form) = blocks.into_iter().unzip();
                    (Msg::Blocks { blocks, more }, None, digest_form)
                }
                m => (m, None, vec![]),
            };
            // A peer drops a request that arrives while its last answer is still going out, and
            // a busy peer is never silent long enough for the ping ask: while behind, ask again
            // whenever no request is open or the open one went unanswered.
            // A node that takes digest-form blocks first waits for the signal that follows them.
            let early = matches!(msg, Msg::Hello { .. }) || signal || matches!(&msg, Msg::GetBlock { block } if *block == EPOCH_SIGNAL || *block == TX_SIGNAL);
            let waits = early && (self.wants_digest_form() || self.wants_roots());
            if hello_seen && !below_finality {
                self.ask_chain();
            }
            if hello_seen && !below_finality && peer_height > lock_node(&self.node).height() && !waits && self.take_sync_lead(id) {
                tx.send(self.get_blocks(tx));
            }
            match msg {
                Msg::Rules { .. } => {}
                Msg::Hello { network, genesis, height } => {
                    let (ours, our_height) = {
                        let n = lock_node(&self.node);
                        ((n.params().network.clone(), n.chain().ledger().genesis_id()), n.height())
                    };
                    if (network, genesis) != ours {
                        return "different network or genesis".into();
                    }
                    tx.note_height(height);
                    if height > our_height && !self.wants_digest_form() && !self.wants_roots() && self.take_sync_lead(id) {
                        tx.send(self.get_blocks(tx));
                    }
                }
                Msg::GetBlocks { locator } => {
                    // One answer goes out at a time. A repeat of the request being answered is
                    // dropped; the next request waits for that answer, since a peer whose
                    // request is dropped waits for it.
                    if answers.load(Ordering::SeqCst) > 0 {
                        if last_asked.as_ref() == Some(&locator) {
                            continue;
                        }
                        let until = Instant::now() + ANSWER_WAIT;
                        while answers.load(Ordering::SeqCst) > 0 && Instant::now() < until {
                            thread::sleep(Duration::from_millis(20));
                        }
                        if answers.load(Ordering::SeqCst) > 0 {
                            continue;
                        }
                    }
                    last_asked = Some(locator.clone());
                    // Only the positions under the lock; the blocks are read after it.
                    let ((refs, mut more), reader, index, epochs) = {
                        let n = lock_node(&self.node);
                        if let Some(h) = locator.first().and_then(|b| n.height_of(b)) {
                            tx.note_height(h);
                        }
                        // A pruned record keeps its place in the store, and a digest-form answer
                        // is mostly read from the statements index: the bound is on what is read.
                        let stored = if below.is_some() { usize::MAX } else { self.batch_bytes };
                        (n.refs_after(&locator[..locator.len().min(64)], BATCH, stored), n.block_reader(), n.statements_index(), n.epochs())
                    };
                    // Under a root only blocks of the asked epoch that the held root lists, as only
                    // checkpointed blocks go out in digest form.
                    let root_epoch = below.filter(|_| root_form).and_then(|b| epochs.epoch_of(b)).map(|(start, _)| start);
                    let (mut blocks, mut want, mut read) = (Vec::with_capacity(refs.len()), 0usize, 0usize);
                    for (id, r) in refs {
                        if below.is_some() && read >= self.batch_bytes.saturating_mul(16) {
                            more = true;
                            break;
                        }
                        // Below the asked height a whole block of the checkpointed chain goes out in
                        // the digest form its statements index entry holds, without reading and
                        // hashing its proofs. Any other block goes out whole.
                        let indexed = below.filter(|_| !root_form).and_then(|b| {
                            let (header, seal, stripped) = reader.read_head(r).ok()?;
                            let height = ChildHeader::from_bytes(&header)?.height;
                            if stripped || height > b || !crate::node::assumed_valid(height, &id) {
                                return None;
                            }
                            let (_, body) = index.digest_form(r.offset, &id)?;
                            crate::stripped::split(&body)?.1.then_some(WireBlock { header, seal, body })
                        });
                        let (block, digest_form) = if let Some(block) = indexed {
                            read += block.header.len() + block.seal.len() + block.body.len();
                            (block, true)
                        } else {
                            let loaded = match reader.read_loaded(r) {
                                Ok(l) => l,
                                Err(e) => {
                                    eprintln!("z0d: block store read failed: {e}");
                                    break;
                                }
                            };
                            // A pruned block goes only to a peer that takes it, and below the
                            // height it asked for: the answer ends before any other.
                            let height = ChildHeader::from_bytes(&loaded.block.header).map_or(u64::MAX, |h| h.height);
                            let on_chain = match root_epoch {
                                Some(start) => height >= start && epochs.attests(height, &id),
                                None => !root_form && crate::node::assumed_valid(height, &id),
                            };
                            let wanted = below.is_some_and(|b| height <= b) && on_chain;
                            if loaded.stripped && !wanted {
                                more = false;
                                break;
                            }
                            // A peer that speaks epoch roots asks for the next part by itself.
                            if below.is_some() && !wanted && !blocks.is_empty() && tx.epochs.load(Ordering::SeqCst) {
                                more = true;
                                break;
                            }
                            read += loaded.block.header.len() + loaded.block.seal.len() + loaded.block.body.len();
                            let block = WireBlock::from(loaded.block);
                            if loaded.stripped || !wanted {
                                (block, loaded.stripped)
                            } else if root_form {
                                crate::stripped::wire_payments(block)
                            } else {
                                crate::stripped::wire(block)
                            }
                        };
                        want += block.header.len() + block.seal.len() + block.body.len();
                        if !blocks.is_empty() && want > self.batch_bytes {
                            more = true;
                            break;
                        }
                        blocks.push((block, digest_form));
                    }
                    // Rate per peer: a peer asking faster than `serve_rate` waits. A digest-form
                    // answer costs the bytes read and hashed, not the few that go out.
                    let billed = want.max(read);
                    let wait = serve.take_debt(billed as f64);
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                    let mut served_bytes = self.reserve_serving(billed);
                    answers.fetch_add(1, Ordering::SeqCst);
                    served_bytes.2 = Some(answers.clone());
                    served = !blocks.is_empty();
                    let answer = if below.is_some() { Msg::DigestBlocks { blocks, more } } else { Msg::Blocks { blocks: blocks.into_iter().map(|(b, _)| b).collect(), more } };
                    if !tx.send_with(answer, Some(served_bytes)) {
                        return "send queue full".into();
                    }
                }
                Msg::Blocks { blocks, more } => {
                    if blocks.len() > BATCH {
                        self.misbehaved(id, key, SCORE_MALFORMED, "oversized batch");
                        return "oversized batch".into();
                    }
                    self.answered_sync_lead(id);
                    let blocks = if digest_form.is_empty() {
                        match self.downloaded(id, key, tx, blocks) {
                            Some(blocks) => blocks,
                            None => continue,
                        }
                    } else {
                        blocks
                    };
                    let (mut refused, mut again, mut fresh) = (false, false, false);
                    let (count, more) = (blocks.len(), more && !blocks.is_empty());
                    for (i, b) in blocks.into_iter().enumerate() {
                        let o = if digest_form.get(i) == Some(&true) { self.offer_digest(b) } else { self.offer(b) };
                        if o.id.is_some() {
                            hint = o.id;
                        }
                        if o.refetch.is_some() {
                            (hint, again) = (o.refetch, true);
                        }
                        match (o.offer, o.stored) {
                            (Offer::New, None) => fresh = true,
                            (Offer::New, Some(stored)) => {
                                tx.mark_block(ChildHeader::from_bytes(&stored.header).map(|h| h.height));
                                fresh = true;
                                // Blocks of a catch-up are old news to the other peers; only
                                // the last batch, which reaches the tip, is passed on.
                                if !more {
                                    self.relay(&stored, Some(id));
                                }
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
                    // A peer that just sent new blocks is asked for the next ones at once,
                    // even when another peer took the lead meanwhile.
                    let lead = |net: &Self| if fresh { net.keep_sync_lead(id) } else { net.take_sync_lead(id) };
                    if !refused && (again || count == BATCH || more) && lead(self) {
                        tx.send(self.get_blocks_from(tx, hint));
                    }
                }
                Msg::GetChain { locator } => {
                    let wait = serve.take_debt((64 * MAX_CHAIN) as f64);
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                    let (from, ids) = lock_node(&self.node).ids_after(&locator[..locator.len().min(64)], MAX_CHAIN);
                    if !tx.send(Msg::Chain { from, ids }) {
                        return "send queue full".into();
                    }
                }
                Msg::Chain { from, ids } => {
                    if self.chain_asked.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|(p, _)| p == id) {
                        self.start_download(from, ids);
                    }
                }
                Msg::NewBlock { block } => {
                    let header = ChildHeader::from_bytes(&block.header);
                    // The answer to this node's `GetBlock`, if it is that block.
                    let asked = relay.asked_full.take().filter(|k| header.as_ref().is_some_and(|h| h.commitment() == *k));
                    if let (None, Some(h)) = (asked, &header) {
                        match self.heed(conn, &mut announced, h) {
                            Ok(true) => {}
                            Ok(false) => continue,
                            Err(why) => return why,
                        }
                    }
                    let o = self.offer(block);
                    if o.refetch.is_some() && !below_finality {
                        hint = o.refetch;
                        tx.send(self.get_blocks_from(tx, hint));
                    }
                    match (o.offer, o.stored) {
                        (Offer::New, Some(stored)) => {
                            tx.mark_block(ChildHeader::from_bytes(&stored.header).map(|h| h.height));
                            self.relay(&stored, Some(id));
                        }
                        (Offer::Orphan, _) => {
                            if !below_finality && self.download().is_none() {
                                tx.send(self.get_blocks_from(tx, hint));
                            }
                        }
                        (Offer::BelowFinality(_), _) => {}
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
                    // The header alone decides whether the rest is decoded.
                    if let Some(h) = ChildHeader::from_bytes(&compact.header) {
                        match self.heed(conn, &mut announced, &h) {
                            Ok(true) => {}
                            Ok(false) => continue,
                            Err(why) => return why,
                        }
                    }
                    let mut partial = match Partial::decode(compact) {
                        Ok(p) => p,
                        Err(why) => {
                            self.misbehaved(id, key, SCORE_MALFORMED, &format!("malformed compact block: {why}"));
                            return format!("malformed compact block: {why}");
                        }
                    };
                    // One block per peer is rebuilt at a time; its newer announcement wins.
                    relay.pending = None;
                    if self.seen.lock().unwrap_or_else(|e| e.into_inner()).set.contains(&partial.key) {
                        continue;
                    }
                    match self.examine(&mut partial) {
                        Work::Ok => {}
                        Work::Known | Work::Later => continue,
                        Work::Orphan => {
                            if !below_finality && self.take_sync_lead(id) {
                                tx.send(self.get_blocks(tx));
                            }
                            continue;
                        }
                        Work::BelowFinality => continue,
                        Work::Invalid(why) => {
                            self.misbehaved(id, key, SCORE_INVALID_BLOCK, &format!("invalid block: {why}"));
                            return format!("invalid block: {why}");
                        }
                        Work::BadSeal(why) => {
                            eprintln!("z0d: block {} with valid work and a refused seal: {why}", &hex::encode(partial.key)[..16]);
                            continue;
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
                    let Some(b) = self.recent_block(&block) else {
                        tx.send(Msg::BlockTxs { block, txs: vec![] });
                        continue;
                    };
                    let Some(bytes) = indexes.iter().map(|i| b.tx_ref(*i).map(|t| t.wire_size())).sum::<Option<usize>>() else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "transaction request out of range");
                        return "transaction request out of range".into();
                    };
                    let wait = serve.take_debt(bytes as f64);
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                    served = true;
                    let held = self.reserve_serving(bytes);
                    if !tx.queue(Out::Txs(b, indexes), Some(held)) {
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
                        if !below_finality && self.take_sync_lead(id) {
                            tx.send(self.get_blocks(tx));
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
                Msg::GetBlock { block } if block == ADDR_SIGNAL => {
                    if !conn.addr_ok.swap(true, Ordering::SeqCst) {
                        self.addr_announced(conn, tx);
                    }
                }
                Msg::GetAddr => {
                    // Inbound only and once: an outbound peer cannot map this node's book by
                    // asking, and the sample changes only every half hour.
                    if outbound || std::mem::replace(&mut answered_getaddr, true) {
                        continue;
                    }
                    // Seeds are known to every node already: the answer names the others.
                    let seeds = self.seed_addrs.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let mut addrs: Vec<PeerAddr> = self
                        .book
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .answer(ADDR_ANSWER, unix_now(), 1800)
                        .into_iter()
                        .filter(|(a, _)| Some(*a) != conn.addr && !seeds.contains(a))
                        .map(|(addr, seen)| PeerAddr { addr, seen })
                        .collect();
                    if let Some(me) = self.advertised() {
                        addrs.truncate(ADDR_ANSWER - 1);
                        addrs.insert(0, PeerAddr { addr: me, seen: unix_now() });
                    }
                    tx.send(Msg::Addr { addrs });
                }
                Msg::Addr { addrs } => self.learn(conn, addrs, usize::MAX, true),
                Msg::Full { .. } => unreachable!("handled before the rules"),
                Msg::GetDigestBlocks { .. } | Msg::DigestBlocks { .. } | Msg::GetRootBlocks { .. } => unreachable!("read as GetBlocks and Blocks"),
                Msg::GetEpochRoot { start } => {
                    let package = lock_node(&self.node).epochs().package(start);
                    let package = package.map(|p| p.to_vec()).unwrap_or_default();
                    let wait = serve.take_debt(package.len() as f64);
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                    if !tx.send(Msg::EpochRoot { start, package }) {
                        return "send queue full".into();
                    }
                }
                Msg::EpochRoot { start, package } => {
                    let answered = tx.asked_roots.lock().unwrap().get_mut(&start).map(|a| std::mem::replace(a, true));
                    if answered != Some(false) {
                        continue;
                    }
                    self.answered_sync_lead(id);
                    if !package.is_empty() {
                        let epochs = lock_node(&self.node).epochs();
                        match epochs.accept(&package) {
                            Ok(s) if s == start => eprintln!("z0d: epoch root {start} verified: its payment proofs are not fetched"),
                            Ok(s) => eprintln!("z0d: epoch root {s}, sent for epoch {start}, verified and kept"),
                            Err(e) => eprintln!("z0d: epoch root {start} from a peer refused: {e}"),
                        }
                    }
                    if !below_finality && peer_height > lock_node(&self.node).height() && self.take_sync_lead(id) {
                        tx.send(self.get_blocks(tx));
                    }
                }
                Msg::CheckReach { port } => {
                    if !std::mem::replace(&mut dialed_back, true) {
                        self.dial_back(conn, port, tx);
                    }
                }
                Msg::Reach { ok, addr } => {
                    if tx.asked_reach.load(Ordering::SeqCst) && !std::mem::replace(&mut reach_answered, true) {
                        self.reach_result(conn, ok, addr);
                    }
                }
                Msg::GetBlock { block } => {
                    if let Some(b) = self.recent_block(&block) {
                        let len = b.encoded_body().len();
                        let wait = serve.take_debt(len as f64);
                        if !wait.is_zero() {
                            thread::sleep(wait);
                        }
                        served = true;
                        let held = self.reserve_serving(len);
                        if !tx.queue(Out::Block(b), Some(held)) {
                            return "send queue full".into();
                        }
                    }
                }
                Msg::HaveTx { ids } => {
                    if hello_seen {
                        self.tx_announced(id, outbound, tx, ids);
                    }
                }
                Msg::GetTx { ids } => {
                    for (kind, txid) in ids.into_iter().filter(|_| hello_seen) {
                        if let Some(m) = self.pooled_tx(kind, &txid) {
                            let wait = serve.take_debt(m.wire_size() as f64);
                            if !wait.is_zero() {
                                thread::sleep(wait);
                            }
                            match tx.answer(m) {
                                Queued::Sent => self.note_tx_source(txid, id),
                                Queued::Skipped => {}
                                Queued::Gone => return "peer gone".into(),
                            }
                        }
                    }
                }
                Msg::NewPayment { statement, proof, reference_height, proof_suite } => {
                    if !may_verify(proof.len()) {
                        continue;
                    }
                    let ptx = PaymentTx { statement, proof, reference_height, proof_suite };
                    let pid = payment_id(&ptx);
                    self.note_tx_source(pid, id);
                    self.tx_received(&pid, id, tx);
                    match submit_payment(&self.node, ptx.statement.clone(), ptx.proof.clone(), Some(reference_height), proof_suite) {
                        Ok(_) => {
                            tx.mark_useful();
                            self.fluff(pid, &ptx.statement, &ptx.proof, reference_height, proof_suite, Some(id));
                        }
                        // Seen fluffed while we hold it on the stem: the stem is over, fluff too.
                        Err(PaymentRefusal::Duplicate) => {
                            if self.is_embargoed(&pid) {
                                let tx = lock_node(&self.node).mempool().get(&pid).cloned();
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
                    if !may_verify(proof.len()) {
                        continue;
                    }
                    let ptx = PaymentTx { statement, proof, reference_height, proof_suite };
                    let pid = payment_id(&ptx);
                    self.note_tx_source(pid, id);
                    match submit_payment(&self.node, ptx.statement.clone(), ptx.proof.clone(), Some(reference_height), proof_suite) {
                        Ok(_) => {
                            tx.mark_useful();
                            self.route_payment(pid, &ptx.statement, &ptx.proof, reference_height, proof_suite, Some(id));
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
                    if !may_verify(verify_cost(kind, &proof)) {
                        continue;
                    }
                    let Some(stake) = decode_stake(kind, statement, proof, reference_height, proof_suite) else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "bad stake transaction encoding");
                        return "bad stake transaction encoding".into();
                    };
                    let sid = stake_id(&stake);
                    self.note_tx_source(sid, id);
                    self.tx_received(&sid, id, tx);
                    // The proof is verified outside the node lock.
                    let admitted = submit_stake(&self.node, stake.clone());
                    match admitted {
                        Ok(_) => {
                            tx.mark_useful();
                            self.fluff_stake(sid, &stake, Some(id));
                        }
                        // Seen fluffed while we hold it on the stem: the stem is over, fluff too.
                        Err(StakeRefusal::Duplicate) => {
                            if self.is_stake_embargoed(&sid) {
                                self.fluff_stake(sid, &stake, Some(id));
                            }
                        }
                        Err(StakeRefusal::Invalid(StakeReject::Proof(e))) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid stake proof: {e}")) {
                                return "invalid stake proofs".into();
                            }
                        }
                        Err(StakeRefusal::Invalid(StakeReject::FreeRegistration(z0_ledger::freereg::FreeRegReject::Work))) => {
                            let anchor = z0_ledger::freereg::FreeRegistration::from_bytes(&stake.statement).map_or(0, |r| r.anchor_height);
                            if self.invalid_free_registration(id, key, anchor) {
                                return "invalid free registrations".into();
                            }
                        }
                        // Refused (stale, conflicting): not relayed. Stake transactions go stale
                        // with every tip, so such a refusal does not disconnect the peer.
                        Err(_) => {}
                    }
                }
                Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite } => {
                    if !may_verify(verify_cost(kind, &proof)) {
                        continue;
                    }
                    let Some(stake) = decode_stake(kind, statement, proof, reference_height, proof_suite) else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "bad stake transaction encoding");
                        return "bad stake transaction encoding".into();
                    };
                    let sid = stake_id(&stake);
                    self.note_tx_source(sid, id);
                    match submit_stake(&self.node, stake.clone()) {
                        Ok(_) => {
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
                        Err(StakeRefusal::Invalid(StakeReject::FreeRegistration(z0_ledger::freereg::FreeRegReject::Work))) => {
                            let anchor = z0_ledger::freereg::FreeRegistration::from_bytes(&stake.statement).map_or(0, |r| r.anchor_height);
                            if self.invalid_free_registration(id, key, anchor) {
                                return "invalid free registrations".into();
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

static OUT_OF_FDS: Every = Every::new(Duration::from_secs(60));
static SEED_ROTATED: Every = Every::new(Duration::from_secs(3600));
static INBOUND_SHORT: Every = Every::new(Duration::from_secs(60));
static OTHER_RULES_REFUSED: Every = Every::new(Duration::from_secs(600));
static PEERS_FULL: Every = Every::new(Duration::from_secs(600));
static NO_THREAD: Every = Every::new(Duration::from_secs(60));

fn limit_text() -> String {
    fds::limit().map_or("no limit read".into(), |l| format!("limit {l}"))
}

fn held_text(held: u64) -> String {
    if held == 0 { String::new() } else { format!(" ({held} more since the last report)") }
}

/// Start a thread for one connection or dial; false, logged once a minute, when the system
/// gives no more threads.
fn try_spawn(f: impl FnOnce() + Send + 'static) -> bool {
    match thread::Builder::new().spawn(f) {
        Ok(_) => true,
        Err(e) => {
            if let Some(held) = NO_THREAD.due() {
                eprintln!("z0d: cannot start a thread: {e}; connection dropped{}", held_text(held));
            }
            false
        }
    }
}

/// A descriptor held back for the listener: when the process is out of them, it is closed to
/// take the waiting connection and close that too, so peers are not left in the backlog.
fn spare_fd() -> Option<std::fs::File> {
    #[cfg(unix)]
    {
        std::fs::File::open("/dev/null").ok()
    }
    #[cfg(not(unix))]
    {
        None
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
        assert_eq!(decode_stake(10, vec![1], vec![2], 0, 1), None, "unknown kind");
    }

    #[test]
    fn message_cap_follows_the_block_limit() {
        // Main and test: 32 MiB blocks plus the margin: 48 MiB, not 1.5 GiB.
        let main = message_cap(Some(crate::profile::rules::MAX_BLOCK_BYTES), true);
        assert_eq!(main, 48 << 20);
        assert_eq!(message_cap(Some(crate::profile::rules::MAX_BLOCK_BYTES), false), main);
        // Answers stay small; a full block still travels alone (one block is always sent) and
        // fits the cap with room for header and seal.
        assert_eq!(batch_bytes(main), BATCH_BYTES);
        assert!(crate::profile::rules::MAX_BLOCK_BYTES + (4 << 20) < main as usize);
        // A full payment proof travels too.
        assert!(crate::profile::rules::PAYMENT_PROOF_BYTES + z0_relation::MAX_STATEMENT_BYTES < main as usize);
        // Dev rules (no block limit) keep the dev caps; their answers fit them.
        assert_eq!((message_cap(None, false), message_cap(None, true)), (MAX_MESSAGE, MAX_MESSAGE_PAYMENTS));
        assert_eq!(batch_bytes(MAX_MESSAGE), BATCH_BYTES);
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
        let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: 1000, conn: Arc::new(client.try_clone().unwrap()), useful: Arc::default(), block: Arc::default(), height: Arc::default(), asked_reach: Arc::default(), same_rules: Arc::default(), digest: Arc::default(), epochs: Arc::default(), asked_roots: Arc::default(), announces: Arc::default(), names_chain: Arc::default(), dropped: Arc::default(), pending: Arc::default(), capacity: 4 };
        let msg = |n: usize| Msg::Rules { changes: vec![(0, [0; 32]); n / 40 + 1] };
        let payment = Msg::NewPayment { statement: vec![0], proof: vec![0xab; 10], reference_height: 0, proof_suite: 1 };
        // One message always fits an empty queue, even above the byte bound.
        assert!(tx.send(msg(2000)));
        // An announcement to a peer that is behind is skipped; the peer stays connected.
        assert!(tx.send(payment));
        assert!(!tx.dropped.load(Ordering::SeqCst));
        // Nobody drains the queue (the peer does not read): the next one is refused and the
        // connection is shut down.
        assert!(!tx.send(msg(10)));
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(std::io::Read::read(&mut server, &mut buf).unwrap(), 0, "connection closed");
        // By message count as well.
        let (sender, _rx) = sync_channel(1);
        let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: usize::MAX, conn: Arc::new(client), useful: Arc::default(), block: Arc::default(), height: Arc::default(), asked_reach: Arc::default(), same_rules: Arc::default(), digest: Arc::default(), epochs: Arc::default(), asked_roots: Arc::default(), announces: Arc::default(), names_chain: Arc::default(), dropped: Arc::default(), pending: Arc::default(), capacity: 1 };
        assert!(tx.send(msg(1)));
        assert!(!tx.send(msg(1)));
    }

    #[test]
    fn announcements_leave_room_for_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        let (sender, _rx) = sync_channel(4);
        let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: usize::MAX, conn: Arc::new(client), useful: Arc::default(), block: Arc::default(), height: Arc::default(), asked_reach: Arc::default(), same_rules: Arc::default(), digest: Arc::default(), epochs: Arc::default(), asked_roots: Arc::default(), announces: Arc::default(), names_chain: Arc::default(), dropped: Arc::default(), pending: Arc::default(), capacity: 4 };
        let payment = || Msg::NewPayment { statement: vec![0], proof: vec![0xab; 10], reference_height: 0, proof_suite: 1 };
        for _ in 0..10 {
            assert!(tx.send(payment()));
        }
        assert_eq!(tx.pending.load(Ordering::SeqCst), 2);
        assert!(tx.send(Msg::GetBlocks { locator: vec![] }));
        assert!(tx.send(Msg::GetAddr));
        assert!(!tx.dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn an_answer_has_more_room_than_an_announcement_and_never_drops_the_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        let (sender, _rx) = sync_channel(8);
        let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: 1000, conn: Arc::new(client), useful: Arc::default(), block: Arc::default(), height: Arc::default(), asked_reach: Arc::default(), same_rules: Arc::default(), digest: Arc::default(), epochs: Arc::default(), asked_roots: Arc::default(), announces: Arc::default(), names_chain: Arc::default(), dropped: Arc::default(), pending: Arc::default(), capacity: 8 };
        let payment = |n: usize| Msg::NewPayment { statement: vec![0], proof: vec![0xab; n], reference_height: 0, proof_suite: 1 };
        assert_eq!(tx.answer(payment(300)), Queued::Sent);
        // More than a quarter of the queue is taken: no more announcements, but answers still.
        assert_eq!(tx.announce(payment(10)), Queued::Skipped);
        assert_eq!(tx.answer(payment(100)), Queued::Sent);
        assert_eq!(tx.answer(payment(600)), Queued::Skipped);
        // A statement above the genesis size waits until the peer's rules are known.
        let stake = Msg::NewStake { kind: 1, statement: vec![0; z0_relation::MAX_STATEMENT_BYTES + 1], proof: vec![], reference_height: 0, proof_suite: 1 };
        assert_eq!(tx.announce(stake), Queued::Skipped);
        assert!(!tx.dropped.load(Ordering::SeqCst), "the peer stays connected");
        assert_eq!(tx.pending.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_transaction_goes_once_to_each_peer_and_never_back_to_its_source() {
        let (net, _addr, dir) = quiet_node("sources", PeerLimits::default());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        let mk = |id: PeerId| {
            let (sender, rx) = sync_channel(8);
            let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: usize::MAX, conn: Arc::new(client.try_clone().unwrap()), useful: Arc::default(), block: Arc::default(), height: Arc::default(), asked_reach: Arc::default(), same_rules: Arc::default(), digest: Arc::default(), epochs: Arc::default(), asked_roots: Arc::default(), announces: Arc::default(), names_chain: Arc::default(), dropped: Arc::default(), pending: Arc::default(), capacity: 8 };
            let info = PeerInfo { id, addr: None, target: None, outbound: false, kind: PeerKind::Inbound, identity: Identity::generate().unwrap().fingerprint() };
            net.peers.lock().unwrap().push(Peer { info, tx, since: Instant::now(), addr_ok: Arc::default() });
            rx
        };
        let (one, two, three) = (mk(1), mk(2), mk(3));
        let count = |rx: &std::sync::mpsc::Receiver<_>| rx.try_iter().count();
        let payment = Msg::NewPayment { statement: vec![1], proof: vec![0xab; 10], reference_height: 0, proof_suite: 1 };
        let id = [7u8; 64];
        net.note_tx_source(id, 2);
        net.broadcast_tx(TX_PAYMENT, id, payment.clone(), None);
        assert_eq!((count(&one), count(&two), count(&three)), (1, 0, 1), "not back to its source");
        // The peers it went to are remembered: sent again, it goes to nobody.
        net.broadcast_tx(TX_PAYMENT, id, payment.clone(), None);
        assert_eq!((count(&one), count(&two), count(&three)), (0, 0, 0));
        // A peer that joins later gets it; one that takes announcements gets the id only.
        let (four, five) = (mk(4), mk(5));
        net.peers.lock().unwrap()[4].tx.announces.store(true, Ordering::SeqCst);
        net.broadcast_tx(TX_PAYMENT, id, payment, None);
        assert_eq!(count(&one), 0);
        assert!(matches!(four.try_recv(), Ok((Out::Msg(Msg::NewPayment { .. }), _, _))));
        assert!(matches!(five.try_recv(), Ok((Out::Msg(Msg::HaveTx { ids }), _, _)) if ids == vec![(TX_PAYMENT, id)]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_announced_transaction_is_asked_of_one_peer_at_a_time() {
        let mut r = TxRequests::default();
        let now = Instant::now();
        let id = [9u8; 64];
        assert!(r.announced(TX_STAKE, id, 1, false, now));
        // A second announcer within the wait is remembered, not asked.
        assert!(!r.announced(TX_STAKE, id, 2, false, now + Duration::from_secs(1)));
        // Once the wait is over the next announcer is asked.
        assert!(r.announced(TX_STAKE, id, 3, false, now + TX_REQUEST_WAIT));
        // The peer asked goes away: the announcer not asked yet is asked at once.
        assert_eq!(r.peer_gone(3, now + TX_REQUEST_WAIT + Duration::from_secs(1)), vec![(2, TX_STAKE, id)]);
        assert!(r.peer_gone(7, now).is_empty());
        r.received(&id);
        assert!(r.wanted.is_empty());
        // One peer is asked for a bounded number at a time; the rest wait their turn.
        let ids: Vec<Digest64> = (0..MAX_TX_REQUESTS_PER_PEER as u8 + 2).map(|i| [i; 64]).collect();
        let asked = ids.iter().filter(|id| r.announced(TX_PAYMENT, **id, 5, false, now)).count();
        assert_eq!(asked, MAX_TX_REQUESTS_PER_PEER);
        assert_eq!(r.next_for(5, now), None);
        r.received(&ids[0]);
        let next = r.next_for(5, now).expect("a waiting one");
        assert!(ids[MAX_TX_REQUESTS_PER_PEER..].contains(&next.1));
        assert_eq!(r.in_flight(5, now), MAX_TX_REQUESTS_PER_PEER);
    }

    #[test]
    fn a_request_without_an_answer_goes_to_the_next_announcer() {
        let mut r = TxRequests::default();
        let now = Instant::now();
        let id = [7u8; 64];
        assert!(r.announced(TX_PAYMENT, id, 1, false, now));
        assert!(!r.announced(TX_PAYMENT, id, 2, false, now));
        assert!(r.due(now + Duration::from_secs(1)).is_empty(), "the first request is still open");
        assert_eq!(r.due(now + TX_REQUEST_WAIT), vec![(2, TX_PAYMENT, id)]);
        assert_eq!(r.due(now + 2 * TX_REQUEST_WAIT), vec![(1, TX_PAYMENT, id)]);
        assert!(r.due(now + 3 * TX_REQUEST_WAIT).is_empty(), "three requests in all");
        assert!(!r.announced(TX_PAYMENT, id, 2, false, now + 3 * TX_REQUEST_WAIT), "nor when it is announced again");
        assert!(r.due(now + TX_REQUEST_TTL).is_empty());
        assert!(r.wanted.is_empty(), "dropped once nobody sent it in time");
    }

    #[test]
    fn silent_announcers_do_not_keep_a_transaction_from_a_later_one() {
        let now = Instant::now();
        let id = [7u8; 64];
        let at = |n: u32| now + n * TX_REQUEST_WAIT;
        // Three that never answer, then one that announces it later.
        let mut r = TxRequests::default();
        assert!(r.announced(TX_PAYMENT, id, 1, false, now));
        assert!(!r.announced(TX_PAYMENT, id, 2, false, now) && !r.announced(TX_PAYMENT, id, 3, false, now));
        assert_eq!((r.due(at(1)), r.due(at(2))), (vec![(2, TX_PAYMENT, id)], vec![(3, TX_PAYMENT, id)]));
        assert!(r.due(at(3)).is_empty());
        assert!(r.announced(TX_PAYMENT, id, 4, false, at(3)));

        // An outbound announcer goes before the inbound ones that were earlier.
        let mut r = TxRequests::default();
        for peer in 1..=5 {
            r.announced(TX_PAYMENT, id, peer, false, now);
        }
        r.announced(TX_PAYMENT, id, 50, true, now);
        assert_eq!(r.due(at(1)), vec![(50, TX_PAYMENT, id)]);
        // The others follow, once each.
        let mut asked: Vec<PeerId> = (2..12).flat_map(|n| r.due(at(n))).map(|a| a.0).collect();
        asked.sort();
        assert_eq!(asked, [2, 3, 4, 5]);
    }

    #[test]
    fn an_id_repeated_in_one_announcement_counts_once() {
        let ids = vec![(TX_STAKE, [1; 64]), (TX_PAYMENT, [1; 64]), (TX_STAKE, [1; 64]), (TX_STAKE, [2; 64]), (TX_STAKE, [1; 64])];
        assert_eq!(distinct(ids), vec![(TX_STAKE, [1; 64]), (TX_PAYMENT, [1; 64]), (TX_STAKE, [2; 64])]);
    }

    #[test]
    fn a_free_registration_takes_from_the_proof_budget_of_its_peer() {
        let limits = PeerLimits::default();
        let mut proofs = Rate::new(limits.proof_rate, 8.0 * REGISTRATION_WORK_BYTES as f64);
        let admitted = (0..100).filter(|_| proofs.try_take(verify_cost(StakeKind::FreeRegistration as u8, &[]) as f64)).count();
        assert!((8..12).contains(&admitted), "{admitted}");
        assert_eq!(verify_cost(StakeKind::BondCreate as u8, &[0; 100]), 100);
        assert_eq!(verify_cost(StakeKind::VoteBatch as u8, &[]), 0);
    }

    #[test]
    fn announcements_nobody_answers_leave_room_for_the_next_transaction() {
        let mut r = TxRequests::default();
        let now = Instant::now();
        let id = |peer: u64, i: u64| {
            let mut id = [0u8; 64];
            id[..8].copy_from_slice(&peer.to_le_bytes());
            id[8..16].copy_from_slice(&i.to_le_bytes());
            id
        };
        // One peer holds a bounded number of places however much it announces.
        for i in 0..10_000 {
            r.announced(TX_PAYMENT, id(1, i), 1, false, now);
        }
        assert_eq!(r.wanted.len(), MAX_TX_ANNOUNCED_PER_PEER);
        // A transaction a second peer announces too still counts for the peer that was first.
        assert!(!r.announced(TX_PAYMENT, id(1, 0), 2, false, now));
        assert!(!r.announced(TX_PAYMENT, id(1, 10_000), 1, false, now));
        assert_eq!(r.wanted.len(), MAX_TX_ANNOUNCED_PER_PEER);
        // Many such peers fill the table; a transaction announced then is still asked for.
        for peer in 2..2 + (MAX_TX_REQUESTS / MAX_TX_ANNOUNCED_PER_PEER) as u64 {
            for i in 0..MAX_TX_ANNOUNCED_PER_PEER as u64 {
                r.announced(TX_PAYMENT, id(peer, i), peer, false, now + Duration::from_secs(peer));
            }
        }
        assert_eq!(r.wanted.len(), MAX_TX_REQUESTS);
        let later = now + Duration::from_secs(60);
        assert!(r.announced(TX_STAKE, [0xEE; 64], 900, false, later));
        assert_eq!(r.wanted.len(), MAX_TX_REQUESTS);
        assert!(r.wanted.contains_key(&[0xEE; 64]));
        assert!(!r.wanted.contains_key(&id(1, 0)) || !r.wanted.contains_key(&id(1, 1)), "an old one made room");
    }

    #[test]
    fn transaction_sources_are_forgotten_after_the_window_and_the_table_stays_bounded() {
        let mut t = TxSources::default();
        let now = Instant::now();
        t.note([1; 64], 5, now);
        t.note([1; 64], 5, now);
        t.note([1; 64], 6, now);
        assert_eq!(t.peers(&[1; 64], now), vec![5, 6]);
        assert_eq!(t.peers(&[1; 64], now + TX_SOURCES_TTL - Duration::from_secs(1)), vec![5, 6]);
        assert!(t.peers(&[1; 64], now + TX_SOURCES_TTL).is_empty());
        for i in 0..MAX_TX_SOURCES as u64 + 10 {
            let mut id = [0; 64];
            id[..8].copy_from_slice(&i.to_be_bytes());
            t.note(id, 1, now);
        }
        assert_eq!((t.peers.len(), t.order.len()), (MAX_TX_SOURCES, MAX_TX_SOURCES));
        let mut first = [0; 64];
        first[..8].copy_from_slice(&0u64.to_be_bytes());
        assert!(t.peers(&first, now).is_empty(), "the oldest went first");
    }

    #[test]
    fn an_address_on_other_rules_is_turned_away_for_half_an_hour() {
        let (net, _addr, dir) = quiet_node("rules-refusal", PeerLimits::default());
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(!net.refused_for_rules(ip, now));
        net.refuse_for_rules(ip, now);
        assert!(net.refused_for_rules(ip, now + Duration::from_secs(1)));
        assert!(!net.refused_for_rules(ip, now + OTHER_RULES_REFUSAL));
        assert!(!net.refused_for_rules("203.0.113.6".parse().unwrap(), now));
        // Local peers are never turned away (test networks).
        net.refuse_for_rules("127.0.0.1".parse().unwrap(), now);
        assert!(!net.refused_for_rules("127.0.0.1".parse().unwrap(), now));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn transactions_sent_are_counted_apart_from_block_relay() {
        let mut st = RelayStats::default();
        st.count(&Out::Msg(Msg::NewPayment { statement: vec![1], proof: vec![2], reference_height: 0, proof_suite: 1 }), 300);
        st.count(&Out::Msg(Msg::NewStemStake { kind: 0, statement: vec![1], proof: vec![2], reference_height: 0, proof_suite: 1 }), 200);
        st.count(&Out::Msg(Msg::GetBlockTxs { block: [0; 64], indexes: vec![] }), 100);
        assert_eq!((st.payments, st.stakes, st.tx_bytes), (1, 1, 500));
        assert_eq!((st.tx_requests, st.bytes), (1, 100));
    }

    #[test]
    fn a_thread_that_panics_holding_peer_state_does_not_take_the_network_down() {
        let (net, addr, dir) = quiet_node("poison", PeerLimits::default());
        let n = net.clone();
        let _ = thread::spawn(move || {
            let _held = (n.peers.lock(), n.limits.lock(), n.book.lock(), n.inbound.lock(), n.conduct.lock());
            panic!("a peer thread fails");
        })
        .join();
        assert!(net.peers.is_poisoned() && net.limits.is_poisoned() && net.book.is_poisoned() && net.inbound.is_poisoned());
        assert_eq!(net.limits().max_inbound, PeerLimits::default().max_inbound);
        let mut c = raw(addr);
        let deadline = Instant::now() + Duration::from_secs(10);
        while net.peer_count() == 0 {
            assert!(Instant::now() < deadline, "a new peer is still taken");
            thread::sleep(Duration::from_millis(20));
        }
        assert!(matches!(c.recv().unwrap(), Msg::Hello { .. }));
        assert_eq!(net.peers().len(), 1);
        net.shutdown();
        std::fs::remove_dir_all(&dir).ok();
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
        // macOS refuses the option on a socket the peer has closed.
        if c.stream().set_read_timeout(Some(Duration::from_secs(10))).is_err() {
            return Some(start.elapsed());
        }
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
    fn unwanted_announcements_are_ignored_then_muted_then_dropped() {
        let limits = PeerLimits { announce_rate: 0.0, announce_burst: 3.0, announce_mute: Duration::from_millis(300), ..PeerLimits::default() };
        let mut a = Announced::new(&limits);
        for _ in 0..10 {
            assert_eq!(a.heed(|| true), Heed::Look, "a block this node needs costs nothing");
        }
        for _ in 0..3 {
            assert_eq!(a.heed(|| false), Heed::Ignore);
        }
        assert_eq!(a.heed(|| false), Heed::Mute);
        // Muted: nothing is looked at, and another burst drops the peer.
        for _ in 0..3 {
            assert_eq!(a.heed(|| panic!("looked at while muted")), Heed::Ignore);
        }
        assert_eq!(a.heed(|| true), Heed::Drop);
        // The mute ends.
        let mut a = Announced::new(&PeerLimits { announce_burst: 1.0, ..limits });
        assert_eq!(a.heed(|| false), Heed::Ignore);
        assert_eq!(a.heed(|| false), Heed::Mute);
        thread::sleep(Duration::from_millis(350));
        assert_eq!(a.heed(|| true), Heed::Look);
    }

    #[test]
    fn a_peer_that_floods_old_announcements_is_dropped_but_answers_never_count() {
        let limits = PeerLimits { announce_rate: 0.0, announce_burst: 4.0, ..PeerLimits::default() };
        let (net, addr, dir) = quiet_node("flood", limits);
        let mut c = raw(addr);
        // A header at the genesis height: below anything this node could connect. The rest of
        // the message is not even decoded.
        let old = ChildHeader { version: 1, family: 0, parent: [0; 64], height: 0, body_root: [0; 64], time: 0, target: [0xff; 32] }.to_bytes().to_vec();
        let full = || Msg::NewBlock { block: WireBlock { header: old.clone(), seal: vec![], body: vec![] } };
        let compact = || Msg::CompactBlock(Compact { header: old.clone(), seal: vec![], rewards: vec![], payments: vec![], stake: vec![], prefilled: vec![], aggregate: None });
        // Still connected: a request is answered.
        let answered = |c: &mut PeerConn, n: u8| {
            c.send(&Msg::GetBlocks { locator: vec![[n; 64]] }).unwrap();
            c.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            loop {
                match c.recv() {
                    Ok(Msg::Blocks { .. }) => return true,
                    Ok(_) => continue,
                    Err(_) => return false,
                }
            }
        };
        for _ in 0..20 {
            c.send(&Msg::Blocks { blocks: vec![], more: false }).unwrap();
        }
        assert!(answered(&mut c, 1), "answers do not count");
        for m in [full(), compact(), full(), compact()] {
            c.send(&m).unwrap();
        }
        assert!(answered(&mut c, 2), "within the budget");
        // Past it: muted, then a second burst drops the peer.
        for _ in 0..5 {
            c.send(&compact()).unwrap();
        }
        assert!(answered(&mut c, 3), "muted, not dropped");
        for _ in 0..4 {
            c.send(&full()).unwrap();
        }
        assert!(closed_after(&mut c).is_some(), "dropped");
        wait_for("the peer gone", || net.peer_count() == 0);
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
        // One eviction per interval: the next newcomer is turned away with addresses to try.
        let mut refused = PeerConn::dial(addr, &Identity::generate().unwrap(), None).expect("handshake, then the redirect");
        refused.stream().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        refused.send(&net.hello()).unwrap();
        refused.send(&Msg::GetBlock { block: ADDR_SIGNAL }).unwrap();
        assert!(matches!(refused.recv().unwrap(), Msg::Full { .. }), "no second eviction within the interval");
        assert!(refused.recv().is_err(), "then closed");
        assert_eq!(net.peer_count(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_silent_connection_evicts_nobody() {
        let limits = PeerLimits { max_inbound: 2, ..PeerLimits::default() };
        let (net, addr, dir) = quiet_node("silent", limits);
        let _first = raw(addr);
        wait_for("first", || net.peer_count() == 1);
        let mut second = raw(addr);
        wait_for("second", || net.peer_count() == 2);
        let silent = TcpStream::connect(addr).unwrap();
        wait_for("the silent connection", || net.inbound.lock().unwrap().total == 3);
        assert_eq!((net.peer_count(), net.inbound.lock().unwrap().settled), (2, 2));
        drop(silent);
        wait_for("its slot back", || net.inbound.lock().unwrap().total == 2);
        // One that shakes hands takes the place of the newer idle peer.
        let _third = raw(addr);
        assert!(closed_after(&mut second).is_some());
        wait_for("two peers again", || net.peer_count() == 2 && net.inbound.lock().unwrap().settled == 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn eviction_takes_the_least_useful_peer_of_the_most_crowded_subnet() {
        let now = Instant::now();
        let ago = |secs: u64| now.checked_sub(Duration::from_secs(secs));
        let net = |n: u8| Some(subnet(IpAddr::from([192, 0, n, 1])));
        let protect = Duration::from_secs(1800);
        let c = |id, subnet, useful| Candidate { id, subnet, useful, block: None, behind: false };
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
    fn eviction_keeps_block_givers_and_a_few_transaction_givers() {
        let now = Instant::now();
        let ago = |secs: u64| now.checked_sub(Duration::from_secs(secs));
        let protect = Duration::from_secs(1800);
        let net = |n: u64| Some(subnet(IpAddr::from([192, 0, n as u8, 1])));
        // Every peer relayed a transaction lately: only the latest few are kept.
        let mut peers: Vec<Candidate> = (0..20u64).map(|i| Candidate { id: i, subnet: net(i), useful: ago(100 + i), block: None, behind: false }).collect();
        assert_eq!(eviction_victim(&peers, now, protect), Some(19));
        // A peer that gave a block stays however long ago it gave anything else.
        peers[19].block = ago(1000);
        assert_eq!(eviction_victim(&peers, now, protect), Some(18));
        // Among peers that gave nothing, one far behind goes before the newest.
        let peers = [
            Candidate { id: 1, subnet: net(1), useful: None, block: None, behind: true },
            Candidate { id: 2, subnet: net(2), useful: None, block: None, behind: false },
            Candidate { id: 3, subnet: net(3), useful: ago(10), block: ago(10), behind: false },
        ];
        assert_eq!(eviction_victim(&peers, now, protect), Some(1));
        assert_eq!(spare_inbound(32), 2);
        assert_eq!(spare_inbound(512), 8);
        assert_eq!(spare_inbound(8), 0);
    }

    #[test]
    fn a_stuck_node_drops_outbound_peers_that_gave_no_block() {
        let now = Instant::now();
        let ago = |secs: u64| now.checked_sub(Duration::from_secs(secs)).unwrap();
        let stale = Duration::from_secs(600);
        let q = |id, kind, since, block| Quiet { id, kind, since, block };
        let peers = [
            q(1, PeerKind::Discovered, ago(3000), None),
            q(2, PeerKind::Discovered, ago(3000), Some(ago(60))),
            q(3, PeerKind::Discovered, ago(30), None),
            q(4, PeerKind::Manual, ago(3000), None),
            q(5, PeerKind::Seed, ago(3000), None),
            q(6, PeerKind::Discovered, ago(2000), Some(ago(900))),
            q(7, PeerKind::Discovered, ago(1000), None),
        ];
        // A peer claims a higher tip: every book peer and seed that gave no block lately goes.
        assert_eq!(unstick_victims(&peers, now, stale, true), vec![1, 5, 6, 7]);
        // No one claims more (the network may just be slow): a couple at a time.
        assert_eq!(unstick_victims(&peers, now, stale, false), vec![1, 6]);
        assert!(unstick_victims(&peers[1..4], now, stale, true).is_empty());
    }

    #[test]
    fn a_book_peer_at_the_address_of_a_seed_counts_as_one() {
        let now = Instant::now();
        let at = |port: u16| SocketAddr::from(([198, 51, 100, 1], port));
        let info = |id, kind, port| PeerInfo { id, addr: Some(at(port)), target: None, outbound: kind != PeerKind::Inbound, kind, identity: [0; 32] };
        let peers = vec![
            (info(1, PeerKind::Seed, 1), now, None),
            (info(2, PeerKind::Discovered, 2), now, None),
            (info(3, PeerKind::Discovered, 3), now, None),
            (info(4, PeerKind::Inbound, 3), now, None),
            (info(5, PeerKind::Manual, 3), now, None),
        ];
        let seeds: HashSet<SocketAddr> = [at(3)].into();
        // A book peer at a seed's address is a seed; an inbound or configured one is not.
        assert_eq!(seed_connections(&peers, &seeds), vec![1, 3]);
    }

    #[test]
    fn a_node_far_behind_should_gain_on_the_chain() {
        let three = Duration::from_secs(180);
        // 26 blocks in three minutes, of a chain that makes six: hours to catch up.
        assert!(gains_too_little(true, 55_000, 55_026, three, 30));
        assert!(!gains_too_little(true, 55_000, 55_060, three, 30));
        assert!(!gains_too_little(false, 55_000, 55_006, three, 30));
        assert!(gains_too_little(true, 7, 7, Duration::from_secs(3), 30));
    }

    #[test]
    fn a_silent_newcomer_is_timed_out_before_its_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _silent = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let e = first_bytes(&server, Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        let mut talking = TcpStream::connect(addr).unwrap();
        talking.write_all(b"z0").unwrap();
        let (server, _) = listener.accept().unwrap();
        assert!(first_bytes(&server, Duration::from_secs(5)).is_ok());
        drop(talking);
        let e = handshake_error(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_few_crowded_subnets_cannot_keep_other_subnets_out() {
        let now = Instant::now();
        let limits = PeerLimits::default();
        let net = |n: u8| Some(subnet(IpAddr::from([192, 0, n, 1])));
        // 16 addresses in 8 subnets hold all 64 slots and gave nothing.
        let mut peers: Vec<Candidate> = (0..64u64).map(|i| Candidate { id: i, subnet: net((i / 8) as u8), useful: None, block: None, behind: false }).collect();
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

    /// What a raw peer receives within `for_`, answering `GetBlocks` as a node does.
    fn received(c: &mut PeerConn, for_: Duration) -> Vec<Msg> {
        let start = Instant::now();
        let mut out = Vec::new();
        c.stream().set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        while start.elapsed() < for_ {
            match c.recv() {
                Ok(Msg::GetBlocks { .. }) => c.send(&Msg::Blocks { blocks: vec![], more: false }).unwrap(),
                Ok(m) => out.push(m),
                Err(_) => {}
            }
        }
        out
    }

    fn is_addr_msg(m: &Msg) -> bool {
        matches!(m, Msg::GetAddr | Msg::Addr { .. } | Msg::Full { .. } | Msg::CheckReach { .. } | Msg::Reach { .. } | Msg::Rules { .. })
    }

    #[test]
    fn address_messages_go_only_to_peers_that_announced_them() {
        let (net, addr, dir) = quiet_node("signal", PeerLimits::default());
        // An earlier node: it never asks for the signal block, and gets no address message.
        let mut old = raw(addr);
        let got = received(&mut old, Duration::from_millis(800));
        assert!(matches!(got.first(), Some(Msg::Hello { .. })));
        assert!(got.contains(&Msg::GetBlock { block: ADDR_SIGNAL }), "the signal is a request earlier nodes leave unanswered");
        assert!(!got.iter().any(is_addr_msg), "{got:?}");
        // A peer this node dialed that announces them is asked for addresses, once.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let accepting = thread::spawn(move || PeerConn::accept(&listener, &Identity::generate().unwrap()).unwrap());
        net.connect(peer_addr).unwrap();
        let mut new = accepting.join().unwrap();
        new.send(&Msg::GetBlock { block: ADDR_SIGNAL }).unwrap();
        new.send(&Msg::GetBlock { block: ADDR_SIGNAL }).unwrap();
        let got = received(&mut new, Duration::from_millis(800));
        assert_eq!(got.iter().filter(|m| **m == Msg::GetAddr).count(), 1, "{got:?}");
        // It answers with addresses: public ones enter the book, local ones do not.
        let a = |s: &str| PeerAddr { addr: s.parse().unwrap(), seen: unix_now() };
        new.send(&Msg::Addr { addrs: vec![a("8.8.8.8:9931"), a("10.0.0.1:9931"), a("[2a01:4f8::1]:9931")] }).unwrap();
        wait_for("two addresses", || net.address_count() == 2);
        // An outbound peer asking for addresses is not answered (it could map the book).
        new.send(&Msg::GetAddr).unwrap();
        assert!(!received(&mut new, Duration::from_millis(500)).iter().any(|m| matches!(m, Msg::Addr { .. })));
        // An inbound one is, once.
        let mut inbound = raw(addr);
        inbound.send(&Msg::GetBlock { block: ADDR_SIGNAL }).unwrap();
        inbound.send(&Msg::GetAddr).unwrap();
        inbound.send(&Msg::GetAddr).unwrap();
        let got = received(&mut inbound, Duration::from_millis(800));
        let answers: Vec<&Msg> = got.iter().filter(|m| matches!(m, Msg::Addr { .. })).collect();
        assert_eq!(answers.len(), 1, "{got:?}");
        assert!(matches!(answers[0], Msg::Addr { addrs } if addrs.len() == 2));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn heights_and_times_at_the_numeric_limit_leave_the_node_running() {
        let (net, addr, dir) = quiet_node("numeric-limit", PeerLimits::default());
        net.set_discovery(Discovery { local: true, ..net.discovery() });
        let hello = {
            let n = lock_node(net.node());
            Msg::Hello { network: n.params().network.clone(), genesis: n.chain().ledger().genesis_id(), height: u64::MAX }
        };
        let claims_it = |net: &Network| net.peers.lock().unwrap().iter().any(|p| p.tx.height() == u64::MAX);
        // Its own address, seen at the end of time.
        let mut c = raw(addr);
        c.send(&hello).unwrap();
        let own = SocketAddr::new(c.stream().local_addr().unwrap().ip(), 9931);
        c.send(&Msg::Addr { addrs: vec![PeerAddr { addr: own, seen: u64::MAX }] }).unwrap();
        wait_for("the address", || net.address_count() == 1);
        wait_for("the claimed height", || claims_it(&net));
        net.evict(&net.limits(), None);
        // A block announced at the last height is looked at and refused like any other.
        let mut announcing = raw(addr);
        let header = ChildHeader { version: 2, family: 1, parent: [7; 64], height: u64::MAX, body_root: [0; 64], time: 0, target: [0xFF; 32] };
        announcing.send(&Msg::NewBlock { block: WireBlock { header: header.to_bytes().to_vec(), seal: vec![], body: vec![] } }).unwrap();
        assert!(closed_after(&mut announcing).is_some());
        assert_eq!(lock_node(net.node()).height(), 0);
        let mut later = raw(addr);
        later.send(&Msg::GetBlocks { locator: vec![] }).unwrap();
        later.stream().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        wait_for("an answer", || matches!(later.recv(), Ok(Msg::Blocks { .. })));
        // A seed lets such a peer go in its turn.
        let mut held = raw(addr);
        held.send(&hello).unwrap();
        wait_for("the claimed height", || claims_it(&net));
        net.rotate_as_seed(Duration::from_millis(40));
        wait_for("the rotation", || net.peer_count() == 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_reader_that_fails_takes_its_peer_off_the_list() {
        let (net, addr, dir) = quiet_node("reader-fails", PeerLimits::default());
        let _c = raw(addr);
        wait_for("the peer", || net.peer_count() == 1);
        let (id, tx) = {
            let peers = net.peers.lock().unwrap();
            (peers[0].info.id, peers[0].tx.clone())
        };
        let gone = Gone { net: net.clone(), id, tx };
        assert!(thread::spawn(move || {
            let _gone = gone;
            panic!("reader failed");
        })
        .join()
        .is_err());
        assert_eq!(net.peer_count(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_peer_adds_addresses_only_within_its_budget() {
        let (net, addr, dir) = quiet_node("budget", PeerLimits::default());
        let mut c = raw(addr);
        // Six full messages of distinct public addresses: the source cap keeps a share of them.
        for m in 0..6u32 {
            let addrs = (0..crate::wire::MAX_ADDRS as u32)
                .map(|i| {
                    let n = m * 256 + i;
                    PeerAddr { addr: SocketAddr::from(([(n % 200) as u8 + 1, (n / 200) as u8 + 1, 7, 7], 9931)), seen: unix_now() }
                })
                .collect();
            c.send(&Msg::Addr { addrs }).unwrap();
        }
        thread::sleep(Duration::from_millis(500));
        assert!(net.address_count() <= crate::addrbook::MAX_PER_SOURCE, "{}", net.address_count());
        assert!(net.address_count() > 64, "{}", net.address_count());
        // A message above the cap is malformed: scored and disconnected.
        let mut bytes = vec![15u8];
        bytes.extend_from_slice(&(crate::wire::MAX_ADDRS as u32 + 1).to_be_bytes());
        bytes.extend(std::iter::repeat_n(0u8, 26 * (crate::wire::MAX_ADDRS + 1)));
        c.send_raw(&bytes).unwrap();
        assert!(closed_after(&mut c).is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stem_relays_are_outbound_peers_only() {
        let (net, addr, dir) = quiet_node("stem", PeerLimits::default());
        let _inbound = raw(addr);
        let _inbound2 = raw(addr);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let accepting = thread::spawn(move || PeerConn::accept(&listener, &Identity::generate().unwrap()).unwrap());
        net.connect(peer_addr).unwrap();
        let _outbound = accepting.join().unwrap();
        wait_for("three peers", || net.peer_count() == 3);
        let out = net.stem_relays();
        let outbound: Vec<PeerId> = net.peers().iter().filter(|p| p.kind != PeerKind::Inbound).map(|p| p.id).collect();
        assert_eq!(out, outbound);
        assert_eq!(out.len(), 1);
        // Every own payment of the epoch takes that one relay, whichever inbound peers exist.
        let mut d: Dandelion<PeerId> = Dandelion::new(DandelionParams::default());
        let t = Instant::now();
        for i in 0..20 {
            assert_eq!(d.route(t + Duration::from_secs(i), &out, None), Route::Stem(out[0]));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn redial_waits_double_up_to_the_limit() {
        let mut r = Redial::default();
        let t = Instant::now();
        let every = Duration::from_secs(15);
        assert!(r.due("a", t));
        r.failed("a", every, t);
        assert!(!r.due("a", t + Duration::from_secs(14)) && r.due("a", t + every));
        r.failed("a", every, t);
        assert!(!r.due("a", t + Duration::from_secs(29)) && r.due("a", t + Duration::from_secs(30)));
        for _ in 0..20 {
            r.failed("a", every, t);
        }
        assert!(r.due("a", t + MAX_REDIAL));
        r.wait("a", t + every);
        assert!(!r.due("a", t) && r.due("a", t + every));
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
