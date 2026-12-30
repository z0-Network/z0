//! z0 node.
//!
//! * [`params`]: network parameters, written once on first start so genesis, targets and the
//!   treasury rule never change across restarts.
//! * [`store`]: append-only, checksummed block store. On open every stored block is replayed
//!   through consensus validation (`z0_mining::Chain::submit`); proofs are not verified again,
//!   they were verified before the block was written. An interrupted final record is
//!   truncated, any other damage refuses to open. [`prune`] rewrites old blocks without their
//!   proofs ([`stripped`]), keeping ids and statements; [`statements`] indexes the blocks
//!   without their proofs for `getblocks` and `getstatements`.
//! * [`node`]: block templates for both proof families and block submission.
//! * [`mempool`]: private-payment admission against the tip, bounded in-memory pool, template
//!   selection and re-checks after every new tip or reorg.
//! * [`rpc`]: local JSON RPC (`getinfo`, `getblocktemplate`, `submitblock`, `getblocks`,
//!   `getblockcount`, `submitpayment`, `getmempool`, and the wallet witness methods
//!   `getanchors`, `getnotepath`, `getoriginpath`, `getpaymentcontext`, `getspendwitness`,
//!   `isspent`) for pools and wallets.
//! * [`public_rpc`]: the optional public light-wallet listener (`z0d --public-rpc`): no token,
//!   an allowlist of read-only wallet methods plus `submitpayment`, per-client rate limits.
//! * [`witness`]: the best-chain note/origin leaf index and the witness paths a wallet needs to
//!   build a payment (read-only; reveals the commitments asked for: the light wallet mixes in
//!   decoys when it asks a public node).
//! * [`stall`]: the operator's report on a tip that does not move (`getstallreport`,
//!   `z0d status`).
//! * [`staking`]: epoch clock, stake transaction pool and admission. Stake transactions need a
//!   verifier from [`stake_verifier`].
//! * [`p2p`]: peer sync, block and payment relay, peer discovery ([`addrbook`], [`portmap`])
//!   over [`transport`]: a hybrid X25519 + ML-KEM-1024 handshake, ML-DSA-87 node identities
//!   and AES-256-GCM records,
//!   carrying binary messages ([`wire`]). Blocks relay compactly ([`compact`]); payments relay
//!   Dandelion++-style ([`dandelion`]); outbound peers can go through a SOCKS5 proxy such as
//!   Tor ([`socks`]). [`config`]: optional `z0d.json` (peers, pins, proxy).

pub mod addrbook;
pub mod aggregation;
pub mod anchoring;
pub mod checkpoint;
pub mod compact;
pub mod conflict;
pub mod config;
pub mod dandelion;
pub mod download;
#[cfg(feature = "pqzk")]
pub mod epoch_mixed;
#[cfg(feature = "pqzk")]
pub mod epoch_verifier;
pub mod epochs;
pub mod explorer;
pub mod fds;
pub mod logfile;
pub mod mempool;
pub mod node;
pub mod p2p;
pub mod params;
pub mod pool_share;
pub mod portmap;
pub mod rules;
pub mod profile;
pub mod prune;
pub mod public_rpc;
pub mod rpc;
pub mod seeding;
pub mod selfcheck;
pub mod signals;
pub mod snapshot;
pub mod stall;
pub mod stake_suites;
pub mod stake_verifier;
pub mod staking;
pub mod state_rpc;
pub mod socks;
pub mod stake_gate;
pub mod store;
pub mod statements;
pub mod stripped;
pub mod transport;
pub mod votes;
pub mod wire;
pub mod witness;

pub use node::{submit_payment, submit_stake, Node, NodeError, TemplateInfo, TemplateTxs};
pub use params::NetworkParams;
