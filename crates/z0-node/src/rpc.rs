//! Local JSON RPC for pools (HTTP POST, `Authorization: Bearer <token>`).
//!
//! Request:  {"method": "...", "params": {...}}
//! Response: {"result": ...} or {"error": "..."}
//!
//! Methods:
//! * `getinfo` -> network, `version` (crate version plus `git describe` of the build when
//!   known), `profile` (main | test | dev), chain_id, protocol_version, height,
//!   tip, per-family block counts (`family_blocks`, named in the same order by `family_names`),
//!   `peers` ({count, inbound, outbound}, null without a P2P network), genesis time
//! * `getpeerinfo` -> `{p2p, count, inbound, outbound, addresses, advertised, peers: [{direction,
//!   kind?, address?}], relay}`: only an outbound peer's address (as configured or dialed) and kind
//!   (`peer`, `seed`, `discovered`) are shown, never an inbound peer's; `addresses` counts the
//!   address book, `advertised` says whether this node advertises itself; `relay` counts the
//!   block relay messages and the transactions sent since start, with their bytes
//! * `getblockcount` -> best-chain height (number)
//! * `getstatements` {from: height >= 1, to: height} -> `{tip_height, tip, blocks: [{height,
//!   id, payment_statements: [hex], stake_statements: [{kind, statement}]}], more, next}` for
//!   best-chain blocks `from..=to` (clipped at the tip and at 2,000 blocks; at most 16 MiB of
//!   statements, 4 MiB on the public RPC, at least one block). With `more`, ask again from
//!   `next`. Read from the statements index (`crate::statements`), as is `getblocks`.
//! * `getblocks` {from: height, count: 1..=500 (default 100)} -> read-only, for wallets:
//!   `{tip_height, tip, blocks: [{height, id, parent, family, time, reward_outputs: [hex],
//!   reward_openings: [hex], payments}]}` for best-chain blocks `from..` (clipped at the tip;
//!   empty when `from` is above it). Height 0 is genesis (no rewards, `family` null). `id` and
//!   `parent` are 64-byte block ids in hex; `payments` is the number of payment transactions.
//!   With `statements: true` each block also has `payment_statements: [hex]` (canonical
//!   statements, block order; at most 16 MiB of statements per answer, at least one block;
//!   `more: true` when cut short). Every answer is also bounded by the stored bytes it reads
//!   (256 MiB here, 32 MiB on the public RPC) and its own size, again with `more: true`; the
//!   blocks are read and decoded after the node lock is released.
//! * Wallet witness methods (read-only; see `witness` and docs/payments.md "Send"). They tell
//!   the node which note the wallet is about to spend: use them only against your OWN node.
//!   - `getanchors` {count?: 1..=1024 (16), reference_height?: (tip)} -> `{tip_height,
//!     finalized_height, reference_height, anchor_window, payment_window, anchors: [{height,
//!     root, note_count}]}`: final note roots usable by a payment proven at that reference and
//!     mined on top of the tip, newest first.
//!   - `getnotepath` {commitment, anchor_height} -> `{leaf_index, anchor_height, anchor,
//!     note_count, siblings: [32 hex]}`.
//!   - `getoriginpath` {commitment, reference_height?} -> `{index, height, kind:
//!     "reward"|"ordinary", note_version, creation_protocol, validation_tag, reference_height,
//!     origin_count, origin_root, siblings: [32 hex]}` (the origin record's public fields and
//!     its path in the origin snapshot at r).
//!   - `getpaymentcontext` {anchor | anchor_height, reference_height?} -> `{context: {chain_id,
//!     protocol_version, validation_tag, anchor, origin_count, origin_root, parent_height},
//!     tip_height, valid_until_height}`: exactly `Ledger::context_at(anchor, r)`, refused unless
//!     r is in the payment window and the anchor is eligible for it at the tip.
//!   - `getspendwitness` {commitments: [hex] (1..=8), anchor_height?, reference_height?} -> all
//!     of the above in one consistent answer: `{tip_height, reference_height,
//!     valid_until_height, anchor_height, context, inputs: [{commitment, note_path, origin}]}`.
//!     Defaults: r = tip, anchor = the newest eligible one.
//!   - `isspent` {nullifiers: [hex] (1..=64)} -> `{tip_height, spent: [bool], pending: [bool]}`.
//! * `getstateproof`, `gethistoryproof`: the chain state a header commits to and block history
//!   paths (`state_rpc`).
//! * `getblocktemplate` {family: "sha256d"|"scrypt"|"qpow", payout} -> height, header_hex,
//!   body_hex, stake, commitment_hex (the seal commitment), target_hex (big-endian), skipped,
//!   cochild_ready and cochild_reason (null, or whether a Dogecoin co-child can pass the
//!   freshness rule in this block, and why not).
//!   `payout` is a z0 address, a hex `RecipientCapability` (e.g. `z0-wallet address --hex`) or,
//!   on dev networks, a label. Optional `payouts` [{to, atoms, credit?}] (at most
//!   `MAX_MINER_OUTPUTS` = 257 notes, the note to `payout` included, and
//!   `MAX_BLOCK_CREDITS` = 256 credits): each listed registered
//!   address gets a miner note of exactly `atoms` in this block and `payout` gets the rest of
//!   the miner share and fees (0, or at least 0.01 Z0). With `payouts`, `payout` must be a
//!   registered address too. A pool pays its miners this way with no proof. An entry whose
//!   address is not registered is left out, its atoms go to `payout`, and the answer lists it
//!   in `skipped` [{to, atoms, credit, reason}]. With an unregistered long `payout` the block
//!   pays it everything (registering it for free) and skips every entry. An entry with
//!   `credit: true` (networks with reward accounts, at most 256) is paid to the reward account
//!   of the address instead of a note.
//!   With `split: true` the answer has `txs_id`, `txs_bytes`, `payments`, `head_hex` and
//!   `openings_hex` instead of `body_hex`: the transactions are left out and are the same for
//!   every template with this `txs_id`.
//! * `gettemplatetxs` {txs_id} -> {txs_id, payments_hex, tail_hex}: the transactions of a split
//!   template. The body is `head_hex`, `payments_hex`, `openings_hex`, `tail_hex`, joined in
//!   this order.
//! * `getrewardaccount` {address} -> handle, maturity_blocks, total, claimable, credits
//!   [{height, atoms}]: the unclaimed reward credits of a registered address.
//! * `claimrewards` {address} -> requested, claimable. This node's templates then claim the
//!   account: one note of all mature credits to that address. Needs no key.
//!   Parent anchoring (docs/parent-anchoring.md): optional `anchors` [{kind: "parent" |
//!   "cochild", chain: registry id}] declares the anchors the seal will carry; the answer adds
//!   `relay_hex` (the relay batches bound into the header, which the seal's anchor section must
//!   carry verbatim) and `anchors` (the declarations). `seal_hex` of `submitblock` is then the
//!   anchored block seal (`z0_mining::BlockSeal`).
//! * `submitparentheaders` {chain, headers_hex: [hex]} -> {accepted, refused: [reason]}: the
//!   node's anchor-chain header feed (raw relay encoding: 80 bytes, plus the Dogecoin AuxPoW).
//! * `getstallreport` -> why the tip is not moving (`stall`; `z0d status` prints it): {now,
//!   height, tip, tip_time, tip_age, finalized_height, block_target_seconds, stalled,
//!   finality_conflict (null or the alarm, see `conflict`), peers ({inbound, outbound}, null
//!   without P2P), lanes: [{family, blocks, last_height, last_time, age, spacing, late,
//!   earliest_next_time, wait, next_target, work_bits, needs_anchor, last_refused}], anchors:
//!   [{id, ticker, families, active, implemented, tip_height, tip_time, tip_age, lag_blocks,
//!   max_tip_age, fresh, pooled_headers, max_headers_per_block, feed_last_accepted,
//!   feed_last_refused}], reasons: [text]}. `last_refused` and `feed_last_refused` are
//!   {time, age, reason} or null.
//! * `getmininginfo` -> {height, tip_time, families: [{family, blocks, target_hex,
//!   expected_hashes, difficulty, spacing_seconds, hashrate}]}: the next block of each family.
//!   `expected_hashes` is the work of its target (2^256 / (target + 1)), `difficulty` that over
//!   2^32, `hashrate` the hashes per second that find it every `spacing_seconds`.
//! * `getanchorstate` -> {enabled, required_from, dev_qpow_unanchored, next_height, chains:
//!   [{id, name, ticker, families, parent, cochild_aux_chain_id, active, implemented, tip_hash
//!   (display order), tip_height, tip_time, lag_seconds, lag_blocks, next_bits, freshness_n,
//!   max_tip_age, treasury_script_hex, treasury_share_ppm, miner_share_ppm, miner_slot, bip34,
//!   pooled_headers}], aux_lock: null or {height, free_parents, active}, parent_split: null or
//!   {height, active}}, or {enabled: false, next_height, parent_split} without anchoring. `miner_share_ppm` is the part of
//!   a parent reward the miner keeps at `next_height` (the treasury output carries the rest);
//!   `miner_slot` is set on Quantus chains only: whether the next Quantus block (tip_height + 1)
//!   may pay any account.
//! * `getpoolshare` {from_height?, to_height?, from_time?, to_time?, pool?} -> {from_height,
//!   to_height, tip_height, next_height, rows: [{height, z0_hash, time, family, pool_address,
//!   parent_chain, parent_chain_id, position, parent_hash, parent_height, treasury_amount,
//!   amount_source}]}: one row per parent block a best-chain seal names (the AuxPoW parent or
//!   Quantus block, and each co-child), at most 500 blocks per call (`next_height` continues).
//!   `pool` keeps the blocks whose pool note pays that address (`pool_share`). Parent hashes
//!   are in the parent chain's display order. `treasury_amount` is what the parent coinbase pays
//!   the treasury, null for Quantus ("from parent node").
//! * `getmemoryinfo` -> {rss_bytes, peak_rss_bytes, ledger: {...}, leaf_index_bytes,
//!   block_index, mempool_bytes, stake_pool_bytes}: approximate bytes of the larger parts.
//! * `submitblock` {header_hex, seal_hex, body_hex} -> "extended" | "side_branch" |
//!   "reorganized" | "reorg_rejected: ...". For a split template: `txs_id`, `head_hex` and
//!   `openings_hex` instead of `body_hex`. The node keeps the transactions of the split
//!   templates of its tip and the block below; "unknown txs_id" asks for `body_hex`.
//! * `submitpayment` {statement_hex, proof_hex, reference_height?} -> `{id, reference_height,
//!   valid_until_height}`, or `{"error": "refused: <reason>"}`. `reference_height` (default: the
//!   tip) is the height whose context the proof was made against. Admission against the tip
//!   (docs/payments.md): size bounds, canonical statement, chain/protocol/tag, nullifiers not
//!   spent or pending, reference in the payment window, anchor eligible, proof verified against
//!   the context the ledger derives at the reference height. The payment can be mined in blocks
//!   up to `valid_until_height`; it stays in the mempool across new tips until then.
//!   "payments are not enabled on this node" without a configured verifier.
//! * `getmempool` -> `{count, bytes, ids: [hex], entries: [{id, reference_height}], ready: [hex]}` (template
//!   order: fee descending, then arrival; `ready`: the ids off the Dandelion stem, which a template may take)
//!
//! * Staking (P4, S1; refused unless the node runs a stake verifier, see `staking`):
//!   - `getstakinginfo` -> `{enabled, height, epoch, epoch_blocks, next_height, attestation_window:
//!     {epoch, first_height, last_height}, checkpoint_id, snapshot_anchor, eligible_weight,
//!     next_epoch_eligible_weight, attestation_context (null outside the window: the exact
//!     context an attestation in the next block is verified against), late_attestations:
//!     [{epoch, context}] (earlier epochs the next block still takes attestations for, while
//!     the claim window of each is open), open_epochs: [{epoch, budget, claimed, unclaimed}],
//!     reserved_staking, total_issued, bonds, slashed, tallies:
//!     [{epoch, count, weight, eligible_weight}], pool, reward_maturity, activation_epochs,
//!     unlock_lag_epochs, duty_weighted_from, duty_weighted, vote_periods}`. Tallies are
//!     information only (S1: no finality). From `duty_weighted_from` (null: never) a claim
//!     names the bond's finality voting key and is paid for the key periods, of `vote_periods`
//!     per epoch, in which that key voted during the epoch before. Epochs and delays
//!     follow the emission profile (`epoch_blocks`: 1440 dev, 2880 main and test;
//!     `reward_maturity`: 10,080 dev, 20,160 main, 2,880 test).
//!   - `getepochinfo` {epoch? (default: the next block's)} -> `{epoch, epoch_blocks, first_height,
//!     last_height, attestation_window, current, checkpoint_id, snapshot_anchor,
//!     eligible_weight, tally: {count, weight}, participation_ppm}` for any epoch up to the
//!     next block's + 1. The bond registry only grows, so past eligible weights are exact.
//!   - `getbond` {commitment} -> the public registry entry `{commitment, denomination,
//!     term_epochs, creation_epoch, activation_epoch, unlock_epoch, exit_epoch, height, status}`
//!     (status: pending | active | locked | exitable, by the next block's epoch).
//!   - `getbonds` {from?, count? (<= 1000)} -> `{total, from, bonds: [getbond entries], slashed:
//!     [exit tags]}`: the whole public registry (wallets re-find their bonds after a restore).
//!   - `getvote` {vote_nullifier} -> the accepted attestation `{epoch, denomination, checkpoint_id,
//!     claim_amount, claim_commitment, height}` on the best chain, or null.
//!   - `submitbond` {statement_hex, proof_hex, reference_height}, `submitexit` (same),
//!     `submitattestation` {statement_hex, proof_hex}, `submitevidence` {statement_hex,
//!     proof_hex} (framed pair) or {first_statement_hex, first_proof_hex, second_statement_hex,
//!     second_proof_hex} -> `{id, kind, epoch, claim_amount, fee}` or `{"error": "refused: ..."}`.
//!     Admission runs the full ledger check against the next block, proof included. Admitted
//!     transactions are relayed to peers (P5): attestations and bond operations along the
//!     Dandelion stem, evidence fluffed at once (`p2p`).
//!
//! * `reconsiderblock` {block: hex} or {all: true} -> `{cleared}`: operator tool. Forgets the
//!   invalid mark of one block (or of all), so it is validated again when a peer offers it
//!   (docs/payments.md "Depth finality: risk and recovery"). It does not move finality.
//! * Finality (S2a; docs/finality.md section 13). Refused (`finality is not configured`) on a
//!   network.json without `finality`, except `getfinality`:
//!   - `getfinality` -> `{enabled, active, params, tip_height, mode:
//!     "checkpoint"|"stalled"|"none"|"conflict", conflict, justified_slot, justified_height, final_slot,
//!     checkpoint_final_height, finalized_height, finality_lag, stall_blocks, finality_depth,
//!     depth_hint_height, reorg: {count, deep_count, deepest, last: {fork_height, depth},
//!     beyond_horizon, horizon_blocks, detached_headers}, period, period_keys, denominator,
//!     stake_floor_met, offences: [{key_id, height}], vote_target, registration: [{period, duty_id, first_height, last_height,
//!     deadline_height, registered}], vote_pool}`. Only a final stake checkpoint makes a block
//!     final: `finalized_height` is the height of the latest one on the best chain. `mode` is
//!     `none` while no checkpoint is final, `stalled` when the latest is more than
//!     `stall_blocks` behind the tip (the chain then runs on most work alone and new blocks
//!     are not final however deep), `conflict` once the conflicting finality alarm is raised
//!     (`conflict` then holds `{kind, slot, ours, theirs, source_slot, target_slot, weight,
//!     denominator, tip_height, final_slot}`, else null; see `conflict`), else `checkpoint`.
//!     `depth_hint_height` is `tip -
//!     finality_depth`, a hint for display; a reorganization deeper than it is counted in
//!     `reorg.deep_count`.
//!     `vote_target` is the link an honest voter signs now (`{sig_suite, period, source_slot,
//!     source_id, target_slot, target_id, link_hex, message_hex}`) or null; `registration` lists
//!     the key periods that register in the next block's staking epoch (attestations with that
//!     `duty_id`, proven with that epoch's context), each with the first and last height of the
//!     blocks that may carry its registrations (`deadline_height` = `last_height`). `weekly`
//!     (null without weekly keys): `{from_height, week_blocks, period_keys, denominator,
//!     stake_floor_met, registration: {week, duty_id, epoch, first_height, last_height,
//!     first_period, registered, context}, current_registration}` for the next week and, in
//!     every epoch of a week with weekly keys but its last, for this week (same fields; the
//!     key votes from `first_period`, the first of the next epoch, so the window ends with the
//!     epoch; null otherwise). A weekly key votes in every period of its week from its
//!     activation in a tally of its own; either tally alone justifies.
//!   - `getcheckpoint` {slot? (default: the latest final)} -> `{slot, height, block_id,
//!     checkpoint_id, justified, justified_by_height, final, links: [{source_slot, target_slot,
//!     period, weight, count, denominator, quorum}]}`: the certificate is the chain's vote
//!     batches; these are their tallies.
//!   - `getvotekeys` {period? (default: the next block's), public_keys?: bool} -> `{period,
//!     week, denominator, weekly_denominator, keys: [{index, key_id, denomination, height, ejected,
//!     weekly, public_key?}]}`. The period's own keys come first, then its week's weekly keys.
//!   - `getparticipation` {epoch, key_id} -> `{epoch, key_id, voted, periods, known, claimed}`:
//!     the key periods of staking epoch `epoch` (of `periods`) in which the voting key cast a
//!     counted vote, once claims are duty-weighted; `claimed`: it backs a claim for `epoch + 1`.
//!   - `getvotetarget` -> the `vote_target` of `getfinality` (or null).
//!   - `submitvote` {link_hex, key_index, signature_hex} or {statement_hex} (a kind 5 batch) ->
//!     `{key_index, id, weight}` (or `{votes: [...]}` for several). Admission:
//!     `Ledger::check_vote` against the next block. Relayed as single-vote kind 5 stake
//!     transactions on the Dandelion stem with a short embargo (`votes`).
//!   - `submitvoteevidence` {statement_hex, proof_hex?} -> as `submitevidence`; fluffed at once.
//!   - Every stake submit takes an optional `proof_suite` (absent = 1). `getstakesuites` ->
//!     `{next_height, suites: [{suite, name, kind, manifest_sha3_512, params_id,
//!     protocol_version, activation_height, sunset_height, active_next}]}` (suites >= 2).
//!
//! Requests are capped at 64 MiB, or 1.5 GiB on a node with payments enabled (hex proofs).
//!
//! Public light-wallet RPC (`z0d --public-rpc <addr:port>`, off by default; `public_rpc`): a
//! second listener without a token for wallets that have no node of their own. It answers
//! exactly as this RPC, but only for the methods of `public_rpc::PUBLIC_METHODS`: `getinfo`
//! (with `peers` null), `getblockcount`, `getpaymentsuites`, `getstakesuites`,
//! `getstakinginfo`, `getblocks`, the wallet witness methods (`getanchors`, `getnotepath`,
//! `getoriginpath`, `getpaymentcontext`, `getspendwitness`, `isspent`), `resolveaddress`,
//! `getregistrybucket`, `gettxstatus`, `getbond`, `getbonds`, the reads and submissions of a
//! staking wallet, free registration and `submitpayment` (relayed on the Dandelion stem as from
//! this RPC). Every other method (templates, block and header submission, peers, mempool
//! listing, evidence, anchoring) answers
//! `{"error": "method not available on the public RPC"}`. Limits per client (IPv4 address or
//! IPv6 /64): requests in flight, a token bucket with per-method costs, plus a global bucket,
//! bounded headers, bodies, answers and read/write times; `429`/`503` with `Retry-After` when
//! refused. Plain HTTP: run it on loopback behind a TLS proxy (nginx, caddy) with
//! `--public-rpc-trust-proxy` (docs/deployment.md, "Public light-wallet RPC"). Fee: there is no
//! fee method; wallets use the standard fee tiers (`z0_wallet::FEE_TIERS`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use z0_ledger::stake::{frame_pair, ATTESTATION_START_OFFSET};
use z0_ledger::finality::{VoteBatch, VoteLink};
use z0_ledger::{decode_block_body, StakeKind, StakeTx};
use z0_mining::header::ChildHeader;
use z0_mining::parents::ProofFamily;
use z0_mining::Submitted;

use crate::node::{lock_node, submit_payment, Node, NodeError};
use crate::statements::StatementsIndex;
use crate::store::{BlockReader, BlockRef};
use crate::staking::StakeRefusal;
use crate::p2p::Network;
use crate::store::StoredBlock;
use crate::witness::{eligible_anchors, payment_context, NotePath, OriginPath};

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// `git describe` of the checkout this z0d was built from (build.rs), if there was one.
pub const GIT_DESCRIBE: Option<&str> = option_env!("Z0D_GIT_DESCRIBE");

/// The z0d build: the crate version, plus `git describe` in parentheses when known.
pub fn version() -> String {
    let v = match GIT_DESCRIBE {
        Some(d) => format!("{} ({d})", env!("CARGO_PKG_VERSION")),
        None => env!("CARGO_PKG_VERSION").to_string(),
    };
    if z0_ledger::z0_core::ONE_DAY {
        format!("{v} one-day")
    } else {
        v
    }
}

fn family(s: &str) -> Option<ProofFamily> {
    match s {
        "sha256d" => Some(ProofFamily::Sha256dAuxPow),
        "qpow" => Some(ProofFamily::QuantusQpow),
        "scrypt" => Some(ProofFamily::ScryptAuxPow),
        _ => None,
    }
}

fn hex_param(p: &Value, k: &str) -> Result<Vec<u8>, String> {
    hex::decode(p.get(k).and_then(Value::as_str).ok_or(format!("missing {k}"))?).map_err(|_| format!("{k}: bad hex"))
}

/// The transactions `txs_id` names, taken under a short lock.
fn template_txs(node: &Mutex<Node>, p: &Value) -> Result<crate::node::TemplateTxs, String> {
    let id: [u8; 64] = hex_param(p, "txs_id")?.try_into().map_err(|_| "txs_id must be 64 bytes")?;
    lock_node(&node).template_txs(&id).ok_or_else(|| "unknown txs_id: its block is no longer next; submit body_hex".to_string())
}

/// Most blocks one `getblocks` call returns.
pub const MAX_GETBLOCKS: u64 = 500;

/// A 256-bit value as a float (work and hashrates for display).
fn to_f64(x: z0_mining::U320) -> f64 {
    x.to_be_bytes().map_or(f64::INFINITY, |b| b.iter().fold(0.0, |a, &d| a * 256.0 + f64::from(d)))
}

fn family_name(f: ProofFamily) -> &'static str {
    match f {
        ProofFamily::Sha256dAuxPow => "sha256d",
        ProofFamily::QuantusQpow => "qpow",
        ProofFamily::ScryptAuxPow => "scrypt",
    }
}

/// Most statement bytes one `getblocks {statements: true}` answer carries (always at least one
/// block; `more: true` when the budget cut it short).
pub const MAX_GETBLOCKS_STATEMENT_BYTES: usize = 16 * 1024 * 1024;
/// Most commitments / nullifiers one witness or spent-check call takes.
pub const MAX_WITNESS_ITEMS: usize = z0_relation::MAX_PAYMENT_ITEMS;
pub const MAX_ISSPENT: usize = 64;
/// Most anchors `getanchors` lists.
pub const MAX_ANCHORS: u64 = 1024;

/// Bounds of one `getblocks` answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetBlocksLimits {
    /// Most blocks per answer; a larger `count` is clipped (`more: true`), not refused.
    pub max_count: u64,
    /// Most stored block bytes read and decoded per answer (always at least one block).
    pub max_stored_bytes: usize,
    /// Most answer bytes (estimated before encoding; always at least one block).
    pub max_answer_bytes: usize,
}

/// The local RPC's `getblocks` bounds.
pub const LOCAL_GETBLOCKS: GetBlocksLimits = GetBlocksLimits { max_count: MAX_GETBLOCKS, max_stored_bytes: 256 << 20, max_answer_bytes: 64 << 20 };

/// Answer bytes of one block apart from statements (ids, header fields and framing, reward
/// outputs and openings in hex, each opening counted at its largest expanded size).
fn block_answer_bytes(outputs: usize, openings: usize) -> usize {
    1024 + outputs * (2 * 64 + 4) + openings * (2 * z0_ledger::issuance::MAX_REWARD_OPENING_BYTES + 4)
}

/// One decoded block, before its reward openings are expanded.
struct Decoded {
    height: u64,
    id: z0_ledger::BlockId,
    parent: [u8; 64],
    family: u8,
    time: u64,
    reward_outputs: Vec<[u8; 64]>,
    reward_openings: Vec<Vec<u8>>,
    payments: usize,
    stake: usize,
    statements: Option<(Vec<String>, Vec<Value>)>,
}

/// `getblocks` {from, count, statements} within `limits`: best-chain blocks `from..from+count`
/// (clipped at the tip) in the `getblocks` shape. With `statements`, each block also carries
/// `payment_statements` (canonical statement hex, block order), bounded by
/// `MAX_GETBLOCKS_STATEMENT_BYTES` per answer.
///
/// The node lock is held only to find where the blocks are stored and, briefly, to expand the
/// reward openings; the blocks are read and decoded without it, and the answer stops as soon
/// as a budget is spent (`more: true`). Returns the answer and the stored bytes read.
pub fn get_blocks_limited(node: &Mutex<Node>, params: &Value, limits: GetBlocksLimits) -> Result<(Value, usize), String> {
    let from = match params.get("from") {
        None => 0,
        Some(v) => v.as_u64().ok_or("from must be a height")?,
    };
    let count = match params.get("count") {
        None => 100,
        Some(v) => v.as_u64().filter(|c| (1..=MAX_GETBLOCKS).contains(c)).ok_or(format!("count must be 1..={MAX_GETBLOCKS}"))?,
    };
    let statements = params.get("statements").and_then(Value::as_bool).unwrap_or(false);
    let clipped = count > limits.max_count;
    let count = count.min(limits.max_count.max(1));
    // 1. Under the lock: the tip, genesis (small) and where each block is stored.
    let (tip_height, tip, genesis, families, entries, cut, reader, index) = {
        let n = lock_node(&node);
        let ledger = n.chain().ledger();
        let tip_height = n.height();
        let end = from.saturating_add(count - 1).min(tip_height);
        let genesis = (from == 0).then(|| {
            json!({
                "height": 0,
                "id": hex::encode(ledger.genesis_id()),
                "parent": hex::encode([0u8; 64]),
                "family": Value::Null,
                "time": n.params().genesis_time,
                // Emission v2: the premine note (empty on dev).
                "reward_outputs": ledger.genesis_body().reward_outputs.iter().map(hex::encode).collect::<Vec<_>>(),
                "reward_openings": full_reward_openings(ledger, &ledger.genesis_body().reward_openings),
                "payments": 0,
                "payment_statements": [],
            })
        });
        let families: Vec<&'static str> = n.chain().work_params().families.iter().map(|f| family_name(f.family)).collect();
        let index = n.statements_index();
        let mut entries: Vec<(u64, z0_ledger::BlockId, BlockRef)> = Vec::new();
        let (mut stored, mut cut) = (0usize, false);
        for h in from.max(1)..=end {
            let Some((id, r)) = n.best_ref_at(h) else { break };
            let size = index.len_of(r.offset).unwrap_or(r.len as usize);
            if !entries.is_empty() && stored + size > limits.max_stored_bytes {
                cut = true;
                break;
            }
            stored += size;
            entries.push((h, id, r));
        }
        (tip_height, ledger.tip_id(), genesis, families, entries, cut, n.block_reader(), index)
    };
    // 2. Without the lock: read and decode, stopping when the answer budget is spent.
    let mut more = cut || (clipped && from.saturating_add(count) <= tip_height);
    let genesis_bytes = genesis.as_ref().map_or(0, |g| g.to_string().len());
    let (mut answer_bytes, mut statement_bytes, mut stored_read) = (genesis_bytes, 0usize, 0usize);
    let mut decoded: Vec<Decoded> = Vec::new();
    for (height, id, r) in entries {
        let Some((header, body)) = statements_of(&index, &reader, &id, r) else { break };
        stored_read += header.len() + body.len();
        let (Some(header), Some((body, stake))) = (ChildHeader::from_bytes(&header), decode_block_body(&body)) else { break };
        let mut size = block_answer_bytes(body.reward_outputs.len(), body.reward_openings.len());
        let statements = if statements {
            let s: usize = body.payments.iter().map(|p| p.statement.len()).sum();
            let k: usize = stake.iter().map(|t| t.statement.len() + 32).sum();
            if !decoded.is_empty() && statement_bytes + s > MAX_GETBLOCKS_STATEMENT_BYTES {
                more = true;
                break;
            }
            statement_bytes += s;
            size += 2 * (s + k) + 8 * body.payments.len();
            Some((
                body.payments.iter().map(|p| hex::encode(&p.statement)).collect(),
                stake.iter().map(|t| json!({"kind": t.kind.name(), "statement": hex::encode(&t.statement)})).collect(),
            ))
        } else {
            None
        };
        if (!decoded.is_empty() || genesis.is_some()) && answer_bytes + size > limits.max_answer_bytes {
            more = true;
            break;
        }
        answer_bytes += size;
        decoded.push(Decoded {
            height,
            id,
            parent: header.parent,
            family: header.family,
            time: header.time,
            reward_outputs: body.reward_outputs,
            reward_openings: body.reward_openings,
            payments: body.payments.len(),
            stake: stake.len(),
            statements,
        });
    }
    // 3. Under the lock, briefly: compact reward openings expanded (registered handles).
    let openings: Vec<Vec<String>> = {
        let n = lock_node(&node);
        decoded.iter().map(|d| full_reward_openings(n.chain().ledger(), &d.reward_openings)).collect()
    };
    let claims: Vec<usize> = {
        let n = lock_node(&node);
        decoded.iter().map(|d| n.chain().ledger().reward_claim_count(&d.reward_openings)).collect()
    };
    let mut blocks: Vec<Value> = genesis.into_iter().collect();
    for ((d, reward_openings), reward_claims) in decoded.into_iter().zip(openings).zip(claims) {
        let mut b = json!({
            "height": d.height,
            "id": hex::encode(d.id),
            "parent": hex::encode(d.parent),
            "family": families.get(d.family as usize),
            "time": d.time,
            "reward_outputs": d.reward_outputs.iter().map(hex::encode).collect::<Vec<_>>(),
            "reward_openings": reward_openings,
            // The last `reward_claims` reward outputs are claim notes: ordinary notes, not
            // under the reward maturity.
            "reward_claims": reward_claims,
            "payments": d.payments,
            "stake": d.stake,
        });
        if let Some((payment_statements, stake_statements)) = d.statements {
            b["payment_statements"] = json!(payment_statements);
            b["stake_statements"] = json!(stake_statements);
        }
        blocks.push(b);
    }
    Ok((json!({ "tip_height": tip_height, "tip": hex::encode(tip), "blocks": blocks, "more": more }), stored_read))
}

/// The header and statements body of block `id`, stored at `r`: from the statements index, or
/// read from the store and added to it.
pub(crate) fn statements_of(index: &StatementsIndex, reader: &BlockReader, id: &z0_ledger::BlockId, r: BlockRef) -> Option<(Vec<u8>, Vec<u8>)> {
    let (header, body) = digest_form_of(index, reader, id, r)?;
    Some((header, crate::stripped::split(&body)?.0.to_vec()))
}

/// As [`statements_of`], the body in digest form.
pub(crate) fn digest_form_of(index: &StatementsIndex, reader: &BlockReader, id: &z0_ledger::BlockId, r: BlockRef) -> Option<(Vec<u8>, Vec<u8>)> {
    if let Some(entry) = index.digest_form(r.offset, id) {
        return Some(entry);
    }
    let (header, body) = crate::statements::entry(reader, r).ok()?;
    if let Err(e) = index.put(r.offset, id, &header, &body) {
        eprintln!("z0d: statements index write failed: {e}");
    }
    Some((header, body))
}

/// Most blocks one `getstatements` answer covers.
pub const MAX_GETSTATEMENTS: u64 = 2000;
/// Most statement bytes of one `getstatements` answer on the local RPC.
pub const MAX_GETSTATEMENTS_BYTES: usize = 16 << 20;

/// `getstatements` {from, to}: the statements of the best-chain blocks `from..=to`, at most
/// `max_bytes` of them (always at least one block). Returns the answer and the bytes read.
pub fn get_statements_limited(node: &Mutex<Node>, params: &Value, max_bytes: usize) -> Result<(Value, usize), String> {
    let from = params.get("from").and_then(Value::as_u64).filter(|h| *h >= 1).ok_or("from must be a height from 1")?;
    let to = params.get("to").and_then(Value::as_u64).filter(|h| *h >= from).ok_or("to must be a height from `from` on")?;
    let (tip_height, tip, entries, index, reader) = {
        let n = lock_node(&node);
        let end = to.min(n.height()).min(from.saturating_add(MAX_GETSTATEMENTS - 1));
        let entries: Vec<_> = (from..=end).map_while(|h| n.best_ref_at(h).map(|(id, r)| (h, id, r))).collect();
        (n.height(), n.chain().ledger().tip_id(), entries, n.statements_index(), n.block_reader())
    };
    let (mut blocks, mut bytes, mut read, mut next) = (Vec::new(), 0usize, 0usize, from);
    for (height, id, r) in entries {
        let Some((header, body)) = statements_of(&index, &reader, &id, r) else { break };
        read += header.len() + body.len();
        let Some((body, stake)) = decode_block_body(&body) else { break };
        let size = body.payments.iter().map(|p| p.statement.len()).sum::<usize>() + stake.iter().map(|t| t.statement.len()).sum::<usize>();
        if !blocks.is_empty() && bytes + size > max_bytes {
            break;
        }
        bytes += size;
        blocks.push(json!({
            "height": height,
            "id": hex::encode(id),
            "payment_statements": body.payments.iter().map(|p| hex::encode(&p.statement)).collect::<Vec<_>>(),
            "stake_statements": stake.iter().map(|t| json!({"kind": t.kind.name(), "statement": hex::encode(&t.statement)})).collect::<Vec<_>>(),
        }));
        next = height + 1;
    }
    let more = next <= to.min(tip_height);
    Ok((json!({ "tip_height": tip_height, "tip": hex::encode(tip), "blocks": blocks, "more": more, "next": next }), read))
}

/// `getheaders` {from, count} within `limits`: for the best-chain blocks `from..from+count`
/// (from height 1, clipped at the tip) what a client needs to follow the header chain by
/// itself and to hold block contents to it: the header, the family seal, the digest of the
/// anchor section and the body in digest form (`z0_ledger::BodyDigest`: reward outputs,
/// SHA3-512 of each opening, statement and proof, reference heights and suites). From the
/// state commitment height `state` is the commitment the body root binds. The client
/// recomputes the body root and the block id from these and checks the seal.
///
/// Locking and budgets as `get_blocks_limited`. The header and the digests come from the
/// statements index and only the seal from the block store, so no proof is read.
pub fn get_headers_limited(node: &Mutex<Node>, params: &Value, limits: GetBlocksLimits) -> Result<(Value, usize), String> {
    let from = match params.get("from") {
        None => 1,
        Some(v) => v.as_u64().ok_or("from must be a height")?.max(1),
    };
    let count = match params.get("count") {
        None => 100,
        Some(v) => v.as_u64().filter(|c| (1..=MAX_GETBLOCKS).contains(c)).ok_or(format!("count must be 1..={MAX_GETBLOCKS}"))?,
    };
    let clipped = count > limits.max_count;
    let count = count.min(limits.max_count.max(1));
    let (tip_height, tip, entries, cut, reader, index) = {
        let n = lock_node(&node);
        let index = n.statements_index();
        let tip_height = n.height();
        let end = from.saturating_add(count - 1).min(tip_height);
        let mut entries: Vec<(u64, z0_ledger::BlockId, BlockRef, Option<[u8; 64]>)> = Vec::new();
        let (mut stored, mut cut) = (0usize, false);
        for h in from..=end {
            let Some((id, r)) = n.best_ref_at(h) else { break };
            let size = index.len_of(r.offset).unwrap_or(r.len as usize);
            if !entries.is_empty() && stored + size > limits.max_stored_bytes {
                cut = true;
                break;
            }
            stored += size;
            entries.push((h, id, r, n.chain().ledger().commit_at(h)));
        }
        (tip_height, n.chain().ledger().tip_id(), entries, cut, n.block_reader(), index)
    };
    let mut more = cut || (clipped && from.saturating_add(count) <= tip_height);
    let (mut answer_bytes, mut stored_read) = (0usize, 0usize);
    let mut headers: Vec<Value> = Vec::new();
    let tx = |t: &z0_ledger::TxDigest| json!({"kind": t.kind, "statement": hex::encode(t.statement), "proof": hex::encode(t.proof), "reference_height": t.reference_height, "suite": t.suite});
    for (height, id, r, state) in entries {
        let Some((header, body)) = digest_form_of(&index, &reader, &id, r) else { break };
        let Ok((_, seal, _)) = reader.read_head(r) else { break };
        stored_read += header.len() + body.len() + seal.len();
        let (Some((_, _, digest)), Some(seal)) = (crate::stripped::decode(&body), z0_mining::BlockSeal::from_bytes(&seal)) else { break };
        let plain = seal.seal.to_bytes();
        let size = 1024 + 2 * (header.len() + plain.len()) + 132 * (digest.reward_outputs.len() + digest.reward_openings.len()) + 340 * (digest.payments.len() + digest.stake.len());
        if !headers.is_empty() && answer_bytes + size > limits.max_answer_bytes {
            more = true;
            break;
        }
        answer_bytes += size;
        headers.push(json!({
            "height": height,
            "id": hex::encode(id),
            "header": hex::encode(header),
            "seal": hex::encode(plain),
            "anchors": seal.anchors.as_ref().and_then(|s| s.digest()).map(hex::encode),
            "reward_outputs": digest.reward_outputs.iter().map(hex::encode).collect::<Vec<_>>(),
            "reward_openings": digest.reward_openings.iter().map(hex::encode).collect::<Vec<_>>(),
            "payments": digest.payments.iter().map(tx).collect::<Vec<_>>(),
            "stake": digest.stake.iter().map(tx).collect::<Vec<_>>(),
        }));
        if let (Some(s), Some(h)) = (state, headers.last_mut()) {
            h["state"] = json!(hex::encode(s));
        }
        if let (Some(a), Some(h)) = (&digest.aggregate, headers.last_mut()) {
            h["aggregate"] = json!({"version": a.version, "root_suite": a.root_suite, "count": a.count, "proof": hex::encode(a.proof)});
        }
    }
    Ok((json!({ "tip_height": tip_height, "tip": hex::encode(tip), "headers": headers, "more": more }), stored_read))
}

fn hex64_value(v: &Value, what: &str) -> Result<[u8; 64], String> {
    v.as_str()
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{what}: expected 64-byte hex"))
}

fn height_param(p: &Value, k: &str) -> Result<Option<u64>, String> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{k} must be a height")),
    }
}

/// Blocks below the tip of the anchor `getfreeregistration` hands out.
const FREE_REG_ANCHOR_BACK: u64 = 6;

fn hex64_list(p: &Value, k: &str, max: usize) -> Result<Vec<[u8; 64]>, String> {
    let list = p.get(k).and_then(Value::as_array).ok_or_else(|| format!("missing {k} (array)"))?;
    if list.is_empty() || list.len() > max {
        return Err(format!("{k}: 1..={max} entries"));
    }
    list.iter().map(|v| hex64_value(v, k)).collect()
}

/// Whether the node runs a `z0-dev...` network (payout names exist only there).
fn n_is_dev(node: &Mutex<Node>) -> bool {
    lock_node(&node).params().is_dev()
}

fn context_json(c: &z0_relation::TransportContext) -> Value {
    json!({
        "chain_id": hex::encode(c.chain_id),
        "protocol_version": c.protocol_version,
        "validation_tag": hex::encode(c.validation_tag),
        "anchor": hex::encode(c.anchor),
        "origin_count": c.origin_count,
        "origin_root": hex::encode(c.origin_root),
        "parent_height": c.parent_height,
    })
}

fn note_path_json(p: &NotePath) -> Value {
    json!({
        "leaf_index": p.leaf_index,
        "anchor_height": p.anchor_height,
        "anchor": hex::encode(p.anchor),
        "note_count": p.note_count,
        "siblings": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
    })
}

fn origin_path_json(p: &OriginPath) -> Value {
    json!({
        "index": p.index,
        "height": p.leaf.height,
        "kind": if p.leaf.reward { "reward" } else { "ordinary" },
        "note_version": p.note_version,
        "creation_protocol": p.leaf.creation_protocol,
        "validation_tag": hex::encode(p.validation_tag),
        "reference_height": p.reference_height,
        "origin_count": p.origin_count,
        "origin_root": hex::encode(p.origin_root),
        "siblings": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
    })
}

/// The read-only wallet witness methods (`getanchors`, `getnotepath`, `getoriginpath`,
/// `getpaymentcontext`, `getspendwitness`, `isspent`). `None` for other methods.
fn witness_method(n: &Node, method: &str, p: &Value) -> Option<Result<Value, String>> {
    let ledger = n.chain().ledger();
    let tip = ledger.tip_height();
    let window = ledger.params().payment_window;
    let r = (|| -> Result<Value, String> {
        match method {
            "getanchors" => {
                let count = match p.get("count") {
                    None => 16,
                    Some(v) => v.as_u64().filter(|c| (1..=MAX_ANCHORS).contains(c)).ok_or(format!("count must be 1..={MAX_ANCHORS}"))?,
                };
                let reference = height_param(p, "reference_height")?.unwrap_or(tip);
                let list = eligible_anchors(ledger, n.leaves()?, reference, count as usize);
                Ok(json!({
                    "tip_height": tip,
                    "finalized_height": ledger.finalized_height(),
                    "reference_height": reference,
                    "anchor_window": ledger.params().anchor_window,
                    "payment_window": window,
                    "anchors": list.iter().map(|a| json!({"height": a.height, "root": hex::encode(a.root), "note_count": a.note_count})).collect::<Vec<_>>(),
                }))
            }
            "getnotepath" => {
                let c = hex64_value(p.get("commitment").unwrap_or(&Value::Null), "commitment")?;
                let h = height_param(p, "anchor_height")?.ok_or("missing anchor_height")?;
                Ok(note_path_json(&n.leaves()?.note_path(ledger, &c, h)?))
            }
            "getoriginpath" => {
                let c = hex64_value(p.get("commitment").unwrap_or(&Value::Null), "commitment")?;
                let r = height_param(p, "reference_height")?.unwrap_or(tip);
                Ok(origin_path_json(&n.leaves()?.origin_path(ledger, &c, r)?))
            }
            "getpaymentcontext" => {
                let reference = height_param(p, "reference_height")?.unwrap_or(tip);
                let anchor = match (p.get("anchor"), height_param(p, "anchor_height")?) {
                    (Some(a), None) => hex64_value(a, "anchor")?,
                    (None, Some(h)) => ledger.note_root_at(h).ok_or("anchor height above the tip")?,
                    _ => return Err("give exactly one of anchor (hex) or anchor_height".into()),
                };
                let c = payment_context(ledger, anchor, reference)?;
                Ok(json!({"context": context_json(&c), "tip_height": tip, "valid_until_height": reference + window + 1}))
            }
            "getspendwitness" => {
                let commitments = hex64_list(p, "commitments", MAX_WITNESS_ITEMS)?;
                let reference = height_param(p, "reference_height")?.unwrap_or(tip);
                let leaves = n.leaves()?;
                let anchor_height = match height_param(p, "anchor_height")? {
                    Some(h) => h,
                    None => eligible_anchors(ledger, leaves, reference, 1).first().map(|a| a.height).ok_or("no eligible anchor at the tip")?,
                };
                let anchor = ledger.note_root_at(anchor_height).ok_or("anchor height above the tip")?;
                let context = payment_context(ledger, anchor, reference)?;
                let inputs = commitments
                    .iter()
                    .map(|c| {
                        let note = leaves.note_path(ledger, c, anchor_height)?;
                        let origin = leaves.origin_path(ledger, c, reference)?;
                        Ok(json!({"commitment": hex::encode(c), "note_path": note_path_json(&note), "origin": origin_path_json(&origin)}))
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                Ok(json!({
                    "tip_height": tip,
                    "reference_height": reference,
                    "valid_until_height": reference + window + 1,
                    "anchor_height": anchor_height,
                    "context": context_json(&context),
                    "inputs": inputs,
                }))
            }
            "isspent" => {
                let nullifiers = hex64_list(p, "nullifiers", MAX_ISSPENT)?;
                Ok(json!({
                    "tip_height": tip,
                    "spent": nullifiers.iter().map(|x| ledger.is_spent(x)).collect::<Vec<_>>(),
                    "pending": nullifiers.iter().map(|x| n.mempool().spends(x)).collect::<Vec<_>>(),
                }))
            }
            _ => Err(String::new()),
        }
    })();
    match r {
        Err(e) if e.is_empty() => None,
        other => Some(other),
    }
}

fn amount_json(a: z0_ledger::z0_core::Amount) -> Value {
    json!(a.atomic())
}

fn attestation_context_json(l: &z0_ledger::Ledger, c: &z0_stake::TransportAttestationContext) -> Value {
    json!({
        "chain_id": hex::encode(c.chain_id),
        "protocol_version": c.protocol_version,
        "validation_tag": hex::encode(c.validation_tag),
        "snapshot_anchor": hex::encode(c.snapshot_anchor),
        "epoch": c.epoch,
        "checkpoint_id": hex::encode(c.checkpoint_id),
        "reward_budget": amount_json(c.reward_budget),
        "eligible_weight": amount_json(c.eligible_weight),
        // stake statement v3: the ended-set root the attestation names (null: v2)
        "ended_root": l.stake_params().open_bonds().then(|| hex::encode(l.ended_root(c.epoch))),
    })
}

/// `getstakinginfo`. Epochs follow the chain's emission profile (`Ledger::stake_epoch_blocks`).
fn staking_info(n: &Node) -> Value {
    let l = n.chain().ledger();
    let height = n.height();
    let next = height + 1;
    let blocks = l.stake_epoch_blocks();
    let epoch = l.stake_epoch_of(next);
    let (first, last) = (epoch * blocks + ATTESTATION_START_OFFSET, (epoch + 1) * blocks - 1);
    let supply = l.epoch_supply();
    let context = l.attestation_context().map(|c| attestation_context_json(l, &c));
    let open = l.stake_params().open_bonds();
    json!({
        "enabled": n.stake_enabled(),
        "verifier": n.stake_verifier_name(),
        "height": height,
        "epoch": l.stake_epoch_of(height),
        "epoch_blocks": blocks,
        "next_height": next,
        "attestation_window": {"epoch": epoch, "first_height": first, "last_height": last},
        "checkpoint_id": l.checkpoint_id(epoch).map(hex::encode),
        "snapshot_anchor": l.snapshot_anchor(epoch).map(hex::encode),
        "eligible_weight": l.eligible_weight(epoch),
        "next_epoch_eligible_weight": l.eligible_weight(epoch + 1),
        "attestation_context": context,
        // Earlier epochs whose attestations the next block still takes (the long claim window),
        // each with the context it is verified against.
        "late_attestations": l.late_attestation_epochs().into_iter().filter_map(|e| l.attestation_context_for(e).map(|c| json!({"epoch": e, "context": attestation_context_json(l, &c)}))).collect::<Vec<_>>(),
        "open_epochs": supply.open_epochs().map(|e| json!({
            "epoch": e.epoch(),
            "budget": amount_json(e.budget()),
            "claimed": amount_json(e.claimed()),
            "unclaimed": amount_json(e.unclaimed()),
        })).collect::<Vec<_>>(),
        "reserved_staking": amount_json(supply.reserved_staking()),
        "total_issued": l.total_issued(),
        "bonds": l.bonds().len(),
        "slashed": l.slashes().len(),
        // Stake statement v3 (open-ended bonds): unbond requests, the ended set of the next
        // block's epoch, and the request totals per epoch.
        "open_bonds": open,
        "unlock_lag_epochs": l.stake_params().unlock_lag_epochs(),
        "activation_epochs": l.stake_params().activation_delay_epochs(),
        "reward_maturity": l.emission().reward_maturity_blocks,
        // From `duty_weighted_from` a claim names the bond's finality voting key and is paid for
        // the key periods (`vote_periods` per epoch) that key voted in the epoch before.
        "duty_weighted_from": l.emission().duty_weighted_claims_from,
        "duty_weighted": l.duty_weighted(epoch),
        "vote_periods": l.vote_periods(),
        "unbond_requests": l.unbonds().len(),
        "ended_count": l.ended_tags(epoch).len(),
        "ended_root": open.then(|| hex::encode(l.ended_root(epoch))),
        "unbond_totals": unbond_totals_json(l),
        // `eligible_weight`: W_elig of that epoch (the registry only grows, so it is exact for
        // past epochs too).
        "tallies": l.tallies().iter().map(|(e, t)| json!({"epoch": e, "count": t.count, "weight": t.weight, "eligible_weight": l.eligible_weight(*e)})).collect::<Vec<_>>(),
        "pool": n.stake_pool().len(),
    })
}

/// `getepochinfo` {epoch? (default: the next block's)}: one staking epoch's heights, checkpoint,
/// eligible weight and attestation tally. Epochs after the next block's epoch + 1 are refused
/// (their eligible weight is not fixed yet).
fn epoch_info(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let blocks = l.stake_epoch_blocks();
    let current = l.stake_epoch_of(n.height() + 1);
    let epoch = height_param(p, "epoch")?.unwrap_or(current);
    if epoch > current + 1 {
        return Err(format!("epoch {epoch} is after the next epoch ({})", current + 1));
    }
    let tally = l.tally(epoch);
    let weight = l.eligible_weight(epoch);
    Ok(json!({
        "epoch": epoch,
        "epoch_blocks": blocks,
        "first_height": epoch * blocks,
        "last_height": (epoch + 1) * blocks - 1,
        "attestation_window": {"first_height": epoch * blocks + ATTESTATION_START_OFFSET, "last_height": (epoch + 1) * blocks - 1},
        "current": epoch == current,
        "checkpoint_id": l.checkpoint_id(epoch).map(hex::encode),
        "snapshot_anchor": l.snapshot_anchor(epoch).map(hex::encode),
        "eligible_weight": weight,
        "tally": {"count": tally.count, "weight": tally.weight},
        "participation_ppm": (weight > 0).then(|| u128::from(tally.weight) * 1_000_000 / u128::from(weight)).map(|x| x as u64),
    }))
}

fn bond_json(n: &Node, p: &Value) -> Result<Value, String> {
    let c = hex64_value(p.get("commitment").unwrap_or(&Value::Null), "commitment")?;
    let b = n.chain().ledger().bond(&c).ok_or("unknown bond commitment on the best chain")?;
    let l = n.chain().ledger();
    Ok(bond_record_json(b, l.stake_epoch_of(n.height() + 1), &l.stake_params()))
}

/// A registry entry. An open-ended bond (stake statement v3) has no unlock or exit epoch in the
/// registry (`unlock_epoch` and `exit_epoch` are null, `open` true): its end is its owner's
/// unbond request, which names only the end tag, so the registry entry stays `active`.
fn bond_record_json(b: &z0_ledger::stake::BondRecord, epoch: u64, params: &z0_stake::StakeParams) -> Value {
    let open = b.unlock_epoch == z0_stake::OPEN_UNLOCK_EPOCH;
    let status = if epoch < b.activation_epoch {
        "pending"
    } else if epoch < b.unlock_epoch {
        "active"
    } else if epoch < b.exit_epoch(params) {
        "locked"
    } else {
        "exitable"
    };
    json!({
        "commitment": hex::encode(b.commitment),
        "denomination": b.denomination,
        "term_epochs": b.term_epochs,
        "open": open,
        "creation_epoch": b.creation_epoch,
        "activation_epoch": b.activation_epoch,
        "unlock_epoch": (!open).then_some(b.unlock_epoch),
        "exit_epoch": (!open).then(|| b.exit_epoch(params)),
        "height": b.height,
        "status": status,
    })
}

fn unbond_totals_json(l: &z0_ledger::Ledger) -> Value {
    let lag = l.stake_params().unlock_lag_epochs();
    json!(l
        .unbond_totals()
        .iter()
        .map(|(e, n, w)| json!({"epoch": e, "count": n, "weight": w, "leaves_epoch": e + 1, "exit_epoch": e + 1 + lag}))
        .collect::<Vec<_>>())
}

fn unbond_record_json(l: &z0_ledger::Ledger, u: &z0_ledger::UnbondRecord) -> Value {
    json!({
        "end_tag": hex::encode(u.end_tag),
        "denomination": u.denomination,
        "request_epoch": u.request_epoch,
        "leave_epoch": u.leave_epoch,
        "exit_epoch": u.exit_epoch(&l.stake_params()),
        "height": u.height,
        "exited": l.is_exited(&u.end_tag),
    })
}

/// `getunbond` {end_tag}: the unbond request of an end tag (a bond's exit tag) on the best
/// chain, or null; with `slashed`.
fn unbond_json(n: &Node, p: &Value) -> Result<Value, String> {
    let tag = hex64_value(p.get("end_tag").unwrap_or(&Value::Null), "end_tag")?;
    let l = n.chain().ledger();
    Ok(match l.unbond_request(&tag) {
        None => json!({"end_tag": hex::encode(tag), "requested": false, "slashed": l.is_slashed(&tag), "forfeited": l.is_forfeited(&tag)}),
        Some(u) => {
            let mut v = unbond_record_json(l, u);
            v["requested"] = json!(true);
            v["slashed"] = json!(l.is_slashed(&tag));
            v["forfeited"] = json!(l.is_forfeited(&tag));
            v
        }
    })
}

/// `getendedset` {epoch?}: the ended set of `epoch` (default: the next block's), sorted, and its
/// root: what an attestation or registration of that epoch proves non-membership in. Epochs
/// after the next block's epoch + 1 are refused (requests of the epochs before may still come).
fn ended_set_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    if !l.stake_params().open_bonds() {
        return Err("this chain has no open-ended bonds (stake statement v3)".into());
    }
    let current = l.stake_epoch_of(n.height() + 1);
    let epoch = height_param(p, "epoch")?.unwrap_or(current);
    if epoch > current + 1 {
        return Err(format!("epoch {epoch} is after the next epoch ({})", current + 1));
    }
    let tags = l.ended_tags(epoch);
    Ok(json!({
        "epoch": epoch,
        "final": epoch <= current,
        "root": hex::encode(l.ended_root(epoch)),
        "count": tags.len(),
        "tags": tags.iter().map(hex::encode).collect::<Vec<_>>(),
    }))
}

/// `getunbonds` {from?, count?}: the unbond requests in block order, `count` <= 1000.
fn unbonds_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let from = height_param(p, "from")?.unwrap_or(0) as usize;
    let count = height_param(p, "count")?.unwrap_or(1000).clamp(1, 1000) as usize;
    let all = l.unbonds();
    let list: Vec<Value> = all.iter().skip(from).take(count).map(|u| unbond_record_json(l, u)).collect();
    Ok(json!({"total": all.len(), "from": from, "unbonds": list, "totals": unbond_totals_json(l)}))
}

/// `getbonds` {from?, count?}: the public registry in creation order, `count` <= 1000.
fn bonds_json(n: &Node, p: &Value) -> Result<Value, String> {
    let from = height_param(p, "from")?.unwrap_or(0) as usize;
    let count = height_param(p, "count")?.unwrap_or(1000).clamp(1, 1000) as usize;
    let l = n.chain().ledger();
    let (all, epoch, params) = (l.bonds(), l.stake_epoch_of(n.height() + 1), l.stake_params());
    let list: Vec<Value> = all.iter().skip(from).take(count).map(|b| bond_record_json(b, epoch, &params)).collect();
    Ok(json!({
        "total": all.len(),
        "from": from,
        "bonds": list,
        "slashed": n.chain().ledger().slashes().iter().map(|s| hex::encode(s.exit_tag)).collect::<Vec<_>>(),
        // Slashed bonds whose exit is refused; the others only left staking.
        "forfeited": n.chain().ledger().slashes().iter().filter(|s| n.chain().ledger().is_forfeited(&s.exit_tag)).map(|s| hex::encode(s.exit_tag)).collect::<Vec<_>>(),
        "unbond_requests": n.chain().ledger().unbonds().len(),
        "unbond_totals": unbond_totals_json(n.chain().ledger()),
    }))
}

/// `getvote` {vote_nullifier}: the accepted attestation on the best chain, or null.
fn vote_json(n: &Node, p: &Value) -> Result<Value, String> {
    let v = hex64_value(p.get("vote_nullifier").unwrap_or(&Value::Null), "vote_nullifier")?;
    let l = n.chain().ledger();
    Ok(match l.vote(&v) {
        // A weekly key registration by its nullifier: the bond holds a key for that week.
        None => match l.weekly_registration(&v) {
            Some((week, r)) => json!({"registration": "weekly", "week": week, "denomination": r.denomination, "height": r.height}),
            None => Value::Null,
        },
        Some(r) => json!({
            "epoch": r.epoch,
            "denomination": r.denomination,
            "checkpoint_id": hex::encode(r.checkpoint_id),
            "claim_amount": r.claim_amount,
            "claim_commitment": hex::encode(r.claim_commitment),
            "height": r.height,
        }),
    })
}

/// `getparticipation`: the key periods of staking epoch `epoch` the voting key `key_id` cast
/// a counted vote in (with `denomination`, only its votes for a bond of that size), and
/// whether it already backs a claim for the epoch after.
fn participation_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let epoch = p.get("epoch").and_then(Value::as_u64).filter(|e| *e < u64::MAX).ok_or("epoch")?;
    let key = hex64_value(p.get("key_id").unwrap_or(&Value::Null), "key_id")?;
    Ok(json!({
        "epoch": epoch,
        "key_id": hex::encode(key),
        "voted": match p.get("denomination") {
            None | Some(Value::Null) => l.voted_periods(epoch, &key),
            Some(d) => l.voted_periods_for(epoch, &key, d.as_u64().ok_or("denomination")?),
        },
        "periods": l.vote_periods(),
        "known": l.voter_key(&key).is_some(),
        "claimed": l.key_claimed(epoch + 1, &key),
    }))
}

/// `submitbond` / `submitexit` / `submitattestation` / `submitevidence`. With a network, the
/// admitted transaction is relayed (`Network::announce_stake`: stem, or fluff for evidence).
fn submit_stake(node: &Mutex<Node>, kind: StakeKind, p: &Value, net: Option<&Network>) -> Result<Value, String> {
    let (statement, proof) = match (kind, p.get("statement_hex")) {
        (StakeKind::Evidence, None) => (
            frame_pair(&hex_param(p, "first_statement_hex")?, &hex_param(p, "second_statement_hex")?),
            frame_pair(&hex_param(p, "first_proof_hex")?, &hex_param(p, "second_proof_hex")?),
        ),
        (StakeKind::RegistryUpdate, _) => (hex_param(p, "update_hex")?, vec![]),
        (StakeKind::FreeRegistration, _) => (hex_param(p, "registration_hex")?, vec![]),
        _ => (hex_param(p, "statement_hex")?, hex_param(p, "proof_hex")?),
    };
    let reference_height = match kind {
        StakeKind::BondCreate | StakeKind::BondExit | StakeKind::Unbond => height_param(p, "reference_height")?.ok_or("missing reference_height")?,
        _ => 0,
    };
    // Stake proof suite (AG-1): absent = suite 1 (`staking_proofs` / dev-native).
    let proof_suite = match p.get("proof_suite") {
        None | Some(Value::Null) => z0_ledger::DEFAULT_STAKE_PROOF_SUITE,
        Some(v) => v.as_u64().and_then(|s| u16::try_from(s).ok()).ok_or("proof_suite must be a suite id")?,
    };
    let tx = StakeTx { kind, statement, proof, reference_height, proof_suite };
    // The proof is verified without the node lock.
    let (id, s) = crate::node::submit_stake(node, tx.clone()).map_err(|e| format!("refused: {e}"))?;
    if let Some(net) = net {
        net.announce_stake(id, &tx);
    }
    Ok(json!({"id": hex::encode(id), "kind": kind.name(), "epoch": s.epoch, "claim_amount": s.claim_amount, "fee": s.fee}))
}

/// `getinfo` `peers`: connection counts.
fn peer_counts(net: &Network) -> Value {
    let peers = net.peers();
    let outbound = peers.iter().filter(|p| p.outbound).count();
    json!({"count": peers.len(), "inbound": peers.len() - outbound, "outbound": outbound})
}

/// `getpeerinfo`: the connections, without the addresses of inbound peers (only an outbound
/// peer's configured address, as written in z0d.json, is shown).
fn peer_info(net: Option<&Network>) -> Value {
    let Some(net) = net else { return json!({"p2p": false, "count": 0, "inbound": 0, "outbound": 0, "peers": []}) };
    let list: Vec<Value> = net
        .peers()
        .iter()
        .map(|p| match p.outbound {
            true => json!({"direction": "outbound", "kind": p.kind.name(), "address": p.target}),
            false => json!({"direction": "inbound"}),
        })
        .collect();
    let mut v = peer_counts(net);
    v["p2p"] = json!(true);
    v["peers"] = json!(list);
    v["addresses"] = json!(net.address_count());
    v["advertised"] = json!(net.advertised().is_some());
    let s = net.relay_stats();
    v["relay"] = json!({
        "compact_blocks": s.compact_blocks, "full_blocks": s.full_blocks, "tx_requests": s.tx_requests,
        "tx_answers": s.tx_answers, "block_requests": s.block_requests, "bytes": s.bytes,
        "payments": s.payments, "stakes": s.stakes, "tx_bytes": s.tx_bytes,
        "announced": s.announced, "asked": s.asked,
    });
    v
}

/// Handle one request against the node (transport-independent, used by tests directly).
pub fn handle(node: &Mutex<Node>, request: &Value) -> Value {
    handle_with(node, request, None)
}

/// As `handle`, relaying blocks accepted via `submitblock` to `net` peers.
pub fn handle_with(node: &Mutex<Node>, request: &Value, net: Option<&Network>) -> Value {
    let params = request.get("params").cloned().unwrap_or(json!({}));
    let result: Result<Value, String> = match request.get("method").and_then(Value::as_str) {
        Some("getinfo") => {
            // Peer counts first: never hold the node lock while taking the peer list.
            let peers = net.map(peer_counts);
            let n = lock_node(&node);
            Ok(json!({
                "network": n.params().network,
                "version": version(),
                "profile": crate::profile::Profile::of(n.params()).ok().map(|p| p.name()),
                "chain_id": hex::encode(n.params().chain().chain_id),
                "protocol_version": n.params().chain().protocol_version,
                "height": n.height(),
                "tip": hex::encode(n.chain().ledger().tip_id()),
                "family_blocks": n.chain().tip_family_blocks(),
                // Names of `family_blocks` entries, in the same order.
                "family_names": n.chain().work_params().families.iter().map(|f| family_name(f.family)).collect::<Vec<_>>(),
                // Spacing rule: the chain aims at `block_target_seconds` overall; each family at
                // that times the families with a block in the last 20 block times (`family_spacing_seconds`).
                "block_target_seconds": n.chain().work_params().block_spacing,
                "active_families": n.chain().tip_active_families(),
                "family_spacing_seconds": n.chain().tip_family_spacing(),
                // P2P connections (null when this RPC is not attached to a network).
                "peers": peers,
                "genesis_time": n.params().genesis_time,
                // In force for the next block (genesis plus applied registry updates).
                "quantus_treasury_preimage": hex::encode(n.chain().tip_registry().treasury.quantus_rewards_preimage),
                "sha256d_treasury_script": hex::encode(&n.chain().tip_registry().treasury.sha256d_script),
                "aux_chain_id": n.chain().work_params().aux_chain_id,
                "payments": n.payments_enabled(),
                "mempool": n.mempool().len(),
                "finalized_height": n.finalized_height(),
                "anchor_height": n.anchor_height(),
                "payment_window": n.chain().ledger().params().payment_window,
                "anchor_window": n.chain().ledger().params().anchor_window,
                "validation_tag": hex::encode(n.chain().ledger().params().validation_tag),
                // Protocol versions and their activation heights.
                "protocol_activations": n.params().protocol_activations(),
                // Note version of this chain (2, or 3: subaddress tags, burns, address registry),
                // and the registry rules (null: no registry).
                "note_version": n.chain().ledger().note_version(),
                "registry": n.chain().ledger().registry_params().map(|r| json!({"activation_height": r.activation_height, "burn": r.burn, "max_per_block": r.max_per_block})),
                "fee_floor": n.chain().ledger().fee_floor().map(|f| json!({"base": f.base, "per_item": f.per_item})),
                "reward_accounts": n.chain().ledger().reward_account_params().map(|p| json!({"maturity_blocks": p.maturity_blocks})),
                // S1 information only: attesting weight per checkpoint does not finalize anything.
                "staking": {
                    "enabled": n.stake_enabled(),
                    "epoch": n.chain().ledger().stake_epoch_of(n.height()),
                    "eligible_weight": n.chain().ledger().eligible_weight(n.chain().ledger().stake_epoch_of(n.height() + 1)),
                    "tallies": n.chain().ledger().tallies().iter().rev().take(8).map(|(e, t)| json!({"epoch": e, "count": t.count, "weight": t.weight})).collect::<Vec<_>>(),
                    "pool": n.stake_pool().len(),
                },
                "finality": finality_json(&n),
            }))
        }
        Some("getblockcount") => Ok(json!(lock_node(&node).height())),
        Some("reconsiderblock") => (|| {
            let cleared = if params.get("all").and_then(Value::as_bool) == Some(true) {
                lock_node(&node).reconsider(None)
            } else {
                let id = hex64_value(params.get("block").unwrap_or(&Value::Null), "block")?;
                lock_node(&node).reconsider(Some(&id))
            };
            Ok(json!({ "cleared": cleared }))
        })(),
        // Payment proof suites (AG-1): which suites the next block accepts, with their pinned
        // key digests (a wallet compares its key manifest before proving; DESIGN 17.2).
        // Stake proof suites >= 2 (AG-1): which the next block accepts, with their pinned key
        // manifests (a wallet's sa2 prover compares its manifest before proving).
        Some("getstakesuites") => {
            let n = lock_node(&node);
            Ok(crate::stake_suites::suites_json(n.stake_suites(), n.height() + 1))
        }
        Some("getpaymentsuites") => {
            let n = lock_node(&node);
            let next = n.height() + 1;
            let pv = n.chain().ledger().params().protocol_version;
            let mut suites = vec![json!({
                "suite": z0_ledger::DEFAULT_PROOF_SUITE,
                "name": "OpenVM",
                "kind": "openvm",
                "protocol_version": pv,
                "activation_height": 0,
                "sunset_height": Value::Null,
                "digest": n.params().payments.as_ref().map(|p| p.vk_sha3_512.trim().to_ascii_lowercase()),
                "active_next": n.suite1_enabled(),
            })];
            for s in n.payment_suites() {
                suites.push(json!({
                    "suite": s.suite,
                    "name": s.name,
                    "kind": s.kind,
                    "protocol_version": s.protocol_version,
                    "activation_height": s.activation_height,
                    "sunset_height": s.sunset_height,
                    "manifest_sha3_512": s.manifest_sha3_512,
                    "params_id": s.params_id,
                    "active_next": s.active_at(next),
                }));
            }
            // The ledger's rules decide; the pins only name the root key package.
            let aggregation = n.chain().ledger().aggregation_rules().zip(n.params().aggregation_pins().ok().flatten()).map(|(r, pins)| {
                json!({
                    "root_suite": r.root_suite,
                    "name": pins.name,
                    "kind": pins.kind,
                    "activation_height": r.activation_height,
                    "sunset_height": r.sunset_height,
                    "max_root_proof_bytes": r.max_root_proof_bytes,
                    "manifest_sha3_512": pins.manifest_sha3_512.trim().to_ascii_lowercase(),
                    "leaves": r.leaves.iter().map(|l| l.suite).collect::<Vec<_>>(),
                    "active_next": r.active_at(next),
                })
            });
            Ok(json!({ "next_height": next, "suites": suites, "aggregation": aggregation }))
        }
        Some("getblocks") => get_blocks_limited(node, &params, LOCAL_GETBLOCKS).map(|(v, _)| v),
        Some("getheaders") => get_headers_limited(node, &params, LOCAL_GETBLOCKS).map(|(v, _)| v),
        Some("getstatements") => get_statements_limited(node, &params, MAX_GETSTATEMENTS_BYTES).map(|(v, _)| v),
        Some("getstateproof") => crate::state_rpc::get_state_proof(node, &params),
        Some("gethistoryproof") => crate::state_rpc::get_history_proof(node, &params),
        Some(m @ ("getanchors" | "getnotepath" | "getoriginpath" | "getpaymentcontext" | "getspendwitness" | "isspent")) => {
            let n = lock_node(&node);
            witness_method(&n, m, &params).unwrap_or_else(|| Err("unknown method".into()))
        }
        // Reward accounts (z0_ledger::accounts): the unclaimed credits of a registered address.
        Some("getrewardaccount") => (|| {
            let n = lock_node(&node);
            let ledger = n.chain().ledger();
            let params_ = ledger.reward_account_params().ok_or("this network has no reward accounts")?;
            let handle = n.registered_handle(address_param(&params)?).map_err(|e| format!("{e:?}"))?;
            let credits = ledger.reward_credits(&handle);
            Ok(json!({
                "handle": hex::encode(handle),
                "maturity_blocks": params_.maturity_blocks,
                "total": credits.iter().map(|(_, atoms)| *atoms).sum::<u64>(),
                "claimable": ledger.claimable_reward(&handle),
                "credits": credits.iter().map(|(height, atoms)| json!({"height": height, "atoms": atoms})).collect::<Vec<_>>(),
            }))
        })(),
        // Ask this node's templates to claim a reward account: one note of all mature credits
        // to the account's own address, in the next block this node's template wins.
        Some("claimrewards") => (|| {
            let claimable = lock_node(&node).request_claim(address_param(&params)?).map_err(|e| format!("{e:?}"))?;
            Ok(json!({"requested": true, "claimable": claimable}))
        })(),
        Some("getblocktemplate") => (|| {
            let fam = family(params.get("family").and_then(Value::as_str).unwrap_or("")).ok_or("family must be sha256d, qpow or scrypt")?;
            // Dev networks pay a payout name by default; main and test need a payout.
            let default_payout = if n_is_dev(node) { Some("z0-dev") } else { None };
            let payout = params.get("payout").and_then(Value::as_str).or(default_payout).ok_or("payout is required: a z0 address or a hex recipient capability")?;
            // A z0 address, a hex `RecipientCapability` (a wallet's receive identity) or, on
            // dev networks, a label.
            if payout.len() > z0_address::MAX_ADDRESS_CHARS + 64 {
                return Err("payout too long".to_string());
            }
            if !crate::node::is_address_text(payout)
                && payout.len() > 128
                && (payout.len() > 2 * z0_relation::MAX_CAPABILITY_BYTES || hex::decode(payout).is_err())
            {
                return Err("payout must be a z0 address, a hex recipient capability or a label of at most 128 bytes".to_string());
            }
            let declared = anchors_param(&params)?;
            let (payouts, credits) = payouts_param(&params)?;
            let split = match params.get("split") {
                None | Some(Value::Null) => false,
                Some(v) => v.as_bool().ok_or("split must be true or false")?,
            };
            let (t, txs, cochild) = {
                let mut n = lock_node(&node);
                let (t, txs) = if split {
                    n.template_split(fam, payout, &payouts, &credits, &declared, now()).map(|(t, txs)| (t, Some(txs)))
                } else {
                    n.template_payouts(fam, payout, &payouts, &credits, &declared, now()).map(|t| (t, None))
                }
                .map_err(|e| format!("{e:?}"))?;
                n.note_relay_ages(now());
                let cochild = n.cochild_readiness(&t);
                (t, txs, cochild)
            };
            let mut relay = Vec::new();
            z0_mining::relay::encode_batches(&t.relay, &mut relay);
            let mut answer = json!({
                "relay_hex": hex::encode(relay),
                "anchors": t.declared.iter().map(|(k, c)| json!({"kind": if *k == 0 { "parent" } else { "cochild" }, "chain": c})).collect::<Vec<_>>(),
                "height": t.height,
                "header_hex": hex::encode(t.header.to_bytes()),
                "stake": txs.as_ref().map_or(t.stake.len(), |x| x.stake()),
                "commitment_hex": hex::encode(t.commitment),
                "target_hex": hex::encode(t.target_be),
                "skipped": t.skipped.iter().map(|s| json!({"to": s.to, "atoms": s.atoms, "credit": s.credit, "reason": s.reason})).collect::<Vec<_>>(),
                "cochild_ready": cochild.as_ref().map(|c| c.0),
                "cochild_reason": cochild.and_then(|c| c.1),
            });
            match txs {
                None => answer["body_hex"] = json!(hex::encode(t.body_bytes())),
                Some(txs) => {
                    let (head, openings) = z0_ledger::encode_reward_parts(&t.body);
                    answer["txs_id"] = json!(hex::encode(txs.id()));
                    answer["txs_bytes"] = json!(txs.bytes());
                    answer["payments"] = json!(txs.payments());
                    answer["head_hex"] = json!(hex::encode(head));
                    answer["openings_hex"] = json!(hex::encode(openings));
                }
            }
            Ok(answer)
        })(),
        Some("gettemplatetxs") => (|| {
            let txs = template_txs(node, &params)?;
            let (payments, tail) = txs.parts();
            Ok(json!({"txs_id": hex::encode(txs.id()), "payments_hex": hex::encode(payments), "tail_hex": hex::encode(tail)}))
        })(),
        Some("submitparentheaders") => (|| {
            let chain = params.get("chain").and_then(Value::as_u64).and_then(|c| u8::try_from(c).ok()).ok_or("chain must be a registry id")?;
            let list = params.get("headers_hex").and_then(Value::as_array).ok_or("headers_hex must be an array")?;
            if list.len() > 2048 {
                return Err("at most 2048 headers per call".to_string());
            }
            let headers = list
                .iter()
                .map(|h| h.as_str().and_then(|s| hex::decode(s).ok()).ok_or("headers_hex entries must be hex"))
                .collect::<Result<Vec<_>, _>>()?;
            let (accepted, refused) = lock_node(&node).submit_parent_headers(chain, headers);
            Ok(json!({"accepted": accepted, "refused": refused}))
        })(),
        Some("getanchorstate") => Ok(anchor_state(&lock_node(&node))),
        Some("getmemoryinfo") => Ok(lock_node(&node).memory()),
        Some("getpoolshare") => crate::pool_share::method(&lock_node(&node), &params),
        Some("getstallreport") => {
            // Peer counts first: never hold the node lock while taking the peer list.
            let peers = net.map(|n| {
                let peers = n.peers();
                let outbound = peers.iter().filter(|p| p.outbound).count();
                (peers.len() - outbound, outbound)
            });
            Ok(crate::stall::report(&lock_node(&node), peers, now()))
        }
        Some("getmininginfo") => {
            let n = lock_node(&node);
            let c = n.chain();
            let spacing = c.tip_family_spacing();
            let families: Vec<Value> = c
                .work_params()
                .families
                .iter()
                .zip(c.tip_lanes())
                .zip(spacing)
                .map(|((f, l), secs)| {
                    let hashes = to_f64(z0_mining::work::work(l.next_target));
                    json!({
                        "family": family_name(f.family),
                        "blocks": l.blocks,
                        "target_hex": l.next_target.to_be_bytes().map(hex::encode),
                        "expected_hashes": hashes,
                        "difficulty": hashes / 4_294_967_296.0,
                        "spacing_seconds": secs,
                        "hashrate": hashes / secs.max(1) as f64,
                    })
                })
                .collect();
            Ok(json!({"height": n.height(), "tip_time": c.tip_time(), "families": families}))
        }
        Some("submitblock") => (|| {
            let header = hex_param(&params, "header_hex")?;
            let seal = hex_param(&params, "seal_hex")?;
            let body = if params.get("txs_id").is_some() {
                let (head, openings) = (hex_param(&params, "head_hex")?, hex_param(&params, "openings_hex")?);
                template_txs(node, &params)?.body(&head, &openings)
            } else {
                hex_param(&params, "body_hex")?
            };
            // Before `submit` prunes the pools: their digests spare the announcement a pass
            // over every proof.
            let prepared = net.and_then(|net| net.prepare(&StoredBlock { header: header.clone(), seal: seal.clone(), body: body.clone() }));
            let outcome = crate::node::Incoming::decode(&header, &seal, &body).and_then(|b| crate::node::submit_block(node, b, now()));
            if let (Ok(_), Some(net), Some(block)) = (&outcome, net, prepared) {
                net.relay_prepared(block, None);
            }
            match outcome {
                Ok(Submitted::Extended) => Ok(json!("extended")),
                Ok(Submitted::SideBranch) => Ok(json!("side_branch")),
                Ok(Submitted::Reorganized) => Ok(json!("reorganized")),
                Ok(Submitted::ReorgRejected(e)) => Ok(json!(format!("reorg_rejected: {e:?}"))),
                Err(NodeError::Rejected(e)) => Err(format!("rejected: {e:?}")),
                Err(e) => Err(format!("{e:?}")),
            }
        })(),
        Some("submitpayment") => (|| {
            let statement = hex_param(&params, "statement_hex")?;
            let proof = hex_param(&params, "proof_hex")?;
            let reference = match params.get("reference_height") {
                None | Some(Value::Null) => None,
                Some(v) => Some(v.as_u64().ok_or("reference_height must be a height")?),
            };
            let suite = match params.get("proof_suite") {
                None | Some(Value::Null) => z0_ledger::DEFAULT_PROOF_SUITE,
                Some(v) => v.as_u64().and_then(|s| u16::try_from(s).ok()).ok_or("proof_suite must be a suite id")?,
            };
            let (id, context) = submit_payment(node, statement.clone(), proof.clone(), reference, suite).map_err(|e| format!("refused: {e}"))?;
            let r = context.parent_height;
            if let Some(net) = net {
                // Dandelion: our own payment starts on the stem (docs/privacy.md).
                net.announce_payment(id, &statement, &proof, r, suite);
            }
            let window = lock_node(&node).chain().ledger().params().payment_window;
            Ok(json!({
                "id": hex::encode(id),
                "reference_height": r,
                "valid_until_height": r + window + 1,
            }))
        })(),
        Some("getstakinginfo") => Ok(staking_info(&lock_node(&node))),
        Some("getepochinfo") => epoch_info(&lock_node(&node), &params),
        Some("getpeerinfo") => Ok(peer_info(net)),
        // The server exits after this answer (serve_with), under the node lock.
        Some("stop") => Ok(json!({"stopping": true})),
        Some("getbond") => bond_json(&lock_node(&node), &params),
        Some("getbonds") => bonds_json(&lock_node(&node), &params),
        Some("getvote") => vote_json(&lock_node(&node), &params),
        Some("submitbond") => submit_stake(node, StakeKind::BondCreate, &params, net),
        Some("submitexit") => submit_stake(node, StakeKind::BondExit, &params, net),
        Some("submitunbond") => submit_stake(node, StakeKind::Unbond, &params, net),
        Some("getunbond") => unbond_json(&lock_node(&node), &params),
        Some("getunbonds") => unbonds_json(&lock_node(&node), &params),
        Some("getendedset") => ended_set_json(&lock_node(&node), &params),
        Some("submitattestation") => submit_stake(node, StakeKind::Attestation, &params, net),
        Some("submitevidence") => submit_stake(node, StakeKind::Evidence, &params, net),
        Some("getfinality") => Ok(finality_json(&lock_node(&node))),
        Some("getcheckpoint") => checkpoint_json(&lock_node(&node), &params),
        Some("getepochroot") => epoch_root_json(&lock_node(&node), &params),
        Some("getvotekeys") => vote_keys_json(&lock_node(&node), &params),
        Some("getparticipation") => participation_json(&lock_node(&node), &params),
        Some("getvotetarget") => {
            let n = lock_node(&node);
            let chain = n.params().chain().chain_id;
            Ok(n.chain().ledger().vote_target().map(|t| link_json(&t, &chain)).unwrap_or(Value::Null))
        }
        Some("submitvote") => submit_vote(node, &params, net),
        Some("submitvoteevidence") => submit_stake(node, StakeKind::VoteEvidence, &params, net),
        Some("submitregistryupdate") => submit_stake(node, StakeKind::RegistryUpdate, &params, net),
        Some("submitfreeregistration") => submit_stake(node, StakeKind::FreeRegistration, &params, net),
        Some("getfreeregistration") => {
            let n = lock_node(&node);
            let l = n.chain().ledger();
            let next = l.tip_height() + 1;
            // a few blocks below the tip, where two tips of one height have been settled
            let anchor = l.tip_height().checked_sub(FREE_REG_ANCHOR_BACK).filter(|h| *h > 0).and_then(|h| Some((h, l.block_at(h)?))).unwrap_or((l.tip_height(), l.tip_id()));
            Ok(match l.free_registration() {
                None => json!({"active_next": false}),
                Some(f) => json!({
                    "active_next": f.active_at(next) && l.registry_params().is_some_and(|r| next >= r.activation_height),
                    "activation_height": f.activation_height,
                    "memory_kib": f.memory_kib,
                    "target": f.target.to_string(),
                    "anchor_window": z0_ledger::freereg::ANCHOR_WINDOW,
                    "anchor_height": anchor.0,
                    "anchor_id": hex::encode(anchor.1),
                    "max_per_block": z0_ledger::freereg::MAX_BLOCK_FREE_REGISTRATIONS,
                }),
            })
        }
        Some("getmempool") => {
            let n = lock_node(&node);
            let pool = n.mempool();
            Ok(json!({
                "count": pool.len(),
                "bytes": pool.bytes(),
                "ids": pool.ids().iter().map(hex::encode).collect::<Vec<_>>(),
                "entries": pool.entries().iter().map(|(id, r)| json!({"id": hex::encode(id), "reference_height": r})).collect::<Vec<_>>(),
                // Off the stem, so a template may take them.
                "ready": pool.ids().iter().filter(|id| !pool.is_embargoed(id)).map(hex::encode).collect::<Vec<_>>(),
            }))
        }
        Some("getstakepool") => {
            let n = lock_node(&node);
            let pool = n.stake_pool();
            let entries = pool.entries();
            Ok(json!({
                "count": entries.len(),
                "bytes": entries.iter().map(|e| e.2).sum::<usize>(),
                "votes": n.vote_pool().len(),
                "entries": entries.iter().map(|(id, kind, bytes, reference_height, embargoed)| json!({
                    "id": hex::encode(id), "kind": format!("{kind:?}").to_lowercase(), "bytes": bytes,
                    "reference_height": reference_height, "embargoed": embargoed,
                })).collect::<Vec<_>>(),
            }))
        }
        Some(m @ ("getsupply" | "gettxstatus" | "getblockinfo" | "getblocksummary" | "getissuance" | "getdevfund" | "getburns" | "getregistrybucket" | "getregistry" | "resolveaddress")) => {
            crate::explorer::method(&lock_node(&node), m, &params).unwrap_or_else(|| Err("unknown method".into()))
        }
        _ => Err("unknown method".into()),
    };
    match result {
        Ok(v) => json!({ "result": v }),
        Err(e) => json!({ "error": e }),
    }
}

/// Largest RPC request on a node without payments.
pub const MAX_REQUEST: u64 = 64 * 1024 * 1024;
/// Largest RPC request on a node with payments (a hex 512 MiB proof plus its statement).
pub const MAX_REQUEST_PAYMENTS: u64 = 1536 * 1024 * 1024;

/// Compare a presented `Authorization` value with the expected one in time independent of
/// where they differ (the length is not secret).
pub fn token_matches(presented: &str, expected: &str) -> bool {
    let (a, b) = (presented.as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Shortest RPC token accepted (z0d writes 48 hex characters).
pub const MIN_TOKEN_CHARS: usize = 16;

/// Refuse a token that is empty or too short to be a secret: with an empty one the bare
/// header `Authorization: Bearer ` would be accepted.
pub fn check_token(token: &str) -> Result<(), String> {
    if token.len() < MIN_TOKEN_CHARS {
        return Err(format!("the RPC token has {} characters, at least {MIN_TOKEN_CHARS} are required", token.len()));
    }
    Ok(())
}

/// The RPC token in `path`; a new one (24 random bytes, hex) is written if the file does not
/// exist. On Unix the file is created with mode 0600, so it is at no time readable by others;
/// on Windows it gets the directory's access rules.
pub fn load_or_create_token(path: &std::path::Path) -> std::io::Result<String> {
    if !path.exists() {
        let mut t = [0u8; 24];
        getrandom::fill(&mut t).map_err(|_| std::io::Error::other("operating system entropy unavailable for rpc-token"))?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        std::io::Write::write_all(&mut options.open(path)?, hex::encode(t).as_bytes())?;
    }
    let token = std::fs::read_to_string(path)?.trim().to_string();
    check_token(&token).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))?;
    Ok(token)
}

/// Serve HTTP on `addr` until the process exits. Oversized requests are refused.
pub fn serve(node: Arc<Mutex<Node>>, addr: &str, token: String) -> std::io::Result<()> {
    serve_with(node, addr, token, None)
}

/// As `serve`, relaying RPC-submitted blocks to `net` peers. When the listener fails (out of
/// file descriptors, say), the address is bound again and served by new workers.
pub fn serve_with(node: Arc<Mutex<Node>>, addr: &str, token: String, net: Option<Network>) -> std::io::Result<()> {
    check_token(&token).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut server = Arc::new(tiny_http::Server::http(addr).map_err(std::io::Error::other)?);
    let expected = Arc::new(format!("Bearer {token}"));
    let max_request = if lock_node(&node).payments_enabled() { MAX_REQUEST_PAYMENTS } else { MAX_REQUEST };
    let mut wait = crate::fds::Backoff::default();
    loop {
        let ended = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::with_capacity(RPC_WORKERS);
        for _ in 0..RPC_WORKERS {
            let (server, node, expected, net, ended) = (server.clone(), node.clone(), expected.clone(), net.clone(), ended.clone());
            workers.push(std::thread::Builder::new().name("rpc".into()).spawn(move || serve_requests(&server, &node, &expected, max_request, net.as_ref(), &ended))?);
        }
        // tiny_http ends its accept thread on an accept error, and panics in it when it cannot
        // clone a socket: then the port is closed, which a connect from here shows.
        let probe = server.server_addr().to_ip().map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) if v4.is_unspecified() => std::net::SocketAddr::new([127, 0, 0, 1].into(), a.port()),
            std::net::IpAddr::V6(v6) if v6.is_unspecified() => std::net::SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), a.port()),
            _ => a,
        });
        while !ended.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let refused = probe.is_some_and(|a| {
                std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(1)).is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
            });
            if refused {
                ended.store(true, Ordering::SeqCst);
                if RPC_DOWN.due().is_some() {
                    eprintln!("z0d: RPC listener on {addr} gone; listening again");
                }
            }
        }
        for w in workers {
            let _ = w.join();
        }
        drop(server);
        server = loop {
            match tiny_http::Server::http(addr) {
                Ok(s) => {
                    eprintln!("z0d: RPC on http://{addr} again");
                    wait.ok();
                    break Arc::new(s);
                }
                Err(e) => {
                    if let Some(held) = RPC_DOWN.due() {
                        eprintln!("z0d: RPC listen {addr} failed: {e}; trying again{}", if held > 0 { format!(" ({held} more failures)") } else { String::new() });
                    }
                    std::thread::sleep(wait.failed());
                }
            }
        };
    }
}

static RPC_DOWN: crate::fds::Every = crate::fds::Every::new(std::time::Duration::from_secs(60));

/// Requests answered side by side: a slow one (a block, a payment proof, a long `getblocks`)
/// does not hold up `getblockcount` or a template.
const RPC_WORKERS: usize = 8;
/// An answer slower than this is logged with its method.
const SLOW_RPC: std::time::Duration = std::time::Duration::from_secs(2);

/// Answer requests until the listener fails, which sets `ended` for the other workers.
fn serve_requests(server: &tiny_http::Server, node: &Mutex<Node>, expected: &str, max_request: u64, net: Option<&Network>, ended: &AtomicBool) {
    while !ended.load(Ordering::SeqCst) {
        let mut req = match server.recv_timeout(std::time::Duration::from_millis(500)) {
            Ok(Some(req)) => req,
            Ok(None) => continue,
            Err(e) => {
                ended.store(true, Ordering::SeqCst);
                if RPC_DOWN.due().is_some() {
                    eprintln!("z0d: RPC listener failed: {e}; listening again");
                }
                return;
            }
        };
        let mut stop = false;
        let authed = req.headers().iter().any(|h| h.field.equiv("Authorization") && token_matches(h.value.as_str(), expected));
        let response = if !authed {
            json!({"error": "unauthorized"})
        } else if req.body_length().unwrap_or(0) as u64 > max_request {
            json!({"error": "request too large"})
        } else {
            // A body without a declared length (chunked) is bounded here.
            let mut body = Vec::new();
            let read = std::io::Read::read_to_end(&mut std::io::Read::take(req.as_reader(), max_request + 1), &mut body);
            match read.ok().filter(|_| body.len() as u64 <= max_request).and_then(|_| serde_json::from_slice::<Value>(&body).ok()) {
                Some(request) => {
                    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
                    stop = method == "stop";
                    let started = std::time::Instant::now();
                    // A failing method answers an error; the worker goes on.
                    let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle_with(node, &request, net))).unwrap_or_else(|_| json!({"error": "internal error"}));
                    if started.elapsed() > SLOW_RPC {
                        eprintln!("z0d: RPC {} took {:.1} s", method.chars().take(32).collect::<String>(), started.elapsed().as_secs_f64());
                    }
                    answer
                }
                None => json!({"error": "bad request"}),
            }
        };
        let status = if response.get("error") == Some(&json!("unauthorized")) { 401 } else { 200 };
        let _ = req.respond(tiny_http::Response::from_string(response.to_string()).with_status_code(status));
        if stop {
            if let Some(net) = net {
                net.shutdown();
            }
            // Every block write happens under this lock and is synced, so nothing is half written.
            // After a panic under the lock the state may be half updated: no checkpoint of it.
            let sound = !node.is_poisoned();
            let mut held = node.lock().unwrap_or_else(|e| e.into_inner());
            match sound.then(|| held.checkpoint_at_stop()) {
                Some(Ok(true)) => eprintln!("z0d: checkpoint written at height {}", held.height()),
                Some(Ok(false)) => {}
                Some(Err(e)) => eprintln!("z0d: checkpoint not written: {e}"),
                None => eprintln!("z0d: checkpoint not written: the node stopped on an error"),
            }
            eprintln!("z0d: stopped by RPC");
            std::process::exit(0);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Staking-checkpoint finality (S2a): getfinality, getcheckpoint, getvotekeys, getvotetarget,
// submitvote, submitvoteevidence. A voter (the wallet's stake daemon or a light z0-voter) needs
// only these plus getstakinginfo (attestation context) and the bond path for registrations.
// ---------------------------------------------------------------------------------------------

fn link_json(l: &VoteLink, chain: &[u8; 32]) -> Value {
    json!({
        "sig_suite": l.sig_suite,
        "period": l.period,
        "source_slot": l.source_slot,
        "source_id": hex::encode(l.source_id),
        "target_slot": l.target_slot,
        "target_id": hex::encode(l.target_id),
        "link_hex": hex::encode(l.to_bytes()),
        "message_hex": hex::encode(l.message(chain)),
    })
}

/// Checkpoint intervals the final checkpoint may trail the tip before `getfinality` reports
/// `stalled`. Voting in time leaves it at most two intervals plus the vote delay behind.
const STALL_INTERVALS: u64 = 4;

fn reorg_json(n: &Node) -> Value {
    let r = n.reorg_stats();
    json!({
        "count": r.count,
        "deep_count": r.deep_count,
        "deepest": r.deepest,
        "last": r.last.map(|l| json!({"fork_height": l.fork_height, "depth": l.depth})),
        "beyond_horizon": r.beyond_horizon,
        "horizon_blocks": crate::votes::REORG_HORIZON,
        "detached_headers": n.chain().detached_len(),
    })
}

/// The finality summary of `getinfo` and `getfinality`.
pub fn finality_json(n: &Node) -> Value {
    let l = n.chain().ledger();
    let Some(p) = l.finality_params() else {
        return json!({
            "enabled": false,
            "mode": "none",
            "conflict": n.finality_conflict_json(),
            "tip_height": l.tip_height(),
            "finalized_height": n.finalized_height(),
            "finality_depth": n.params().finality_depth,
            "depth_hint_height": n.depth_hint_height(),
            "reorg": reorg_json(n),
        });
    };
    let tip = l.tip_height();
    let next = tip + 1;
    let f_ckpt = l.checkpoint_final_height();
    // Nothing is final by depth. `none`: no checkpoint is final yet. `stalled`: the last final
    // checkpoint is further behind than voting in time would leave it.
    let stall = STALL_INTERVALS * p.checkpoint_interval;
    let mode = match f_ckpt {
        _ if n.finality_conflict().is_some() => "conflict",
        None => "none",
        Some(c) if tip.saturating_sub(c) > stall => "stalled",
        Some(_) => "checkpoint",
    };
    let period = p.period_of(next);
    let lead = p.registration_lead();
    // Only the periods whose one registration epoch is the next block's: a registration is
    // proven with that epoch's context and the ledger takes it in no other.
    let (epoch, epoch_blocks) = (l.stake_epoch_of(next), l.stake_epoch_blocks());
    let registration: Vec<Value> = (period + 1..=period + lead)
        .filter(|q| p.registration_epoch_for(*q, epoch_blocks) == Some(epoch))
        .filter_map(|q| {
            let (first, last) = p.registration_heights_for(q, epoch_blocks)?;
            Some(json!({
                "period": q,
                "duty_id": hex::encode(z0_ledger::finality::session_key_duty_id(q)),
                "first_height": first,
                "last_height": last,
                "deadline_height": last,
                "registered": l.vote_keys(q).len(),
            }))
        })
        .collect();
    json!({
        "enabled": true,
        "active": p.active_at(next),
        "params": crate::params::FinalityPins::from(*p),
        "tip_height": tip,
        "mode": mode,
        "conflict": n.finality_conflict_json(),
        "justified_slot": l.justified_slot(),
        "justified_height": l.justified_slot().and_then(|s| p.slot_height(s)),
        "final_slot": l.final_slot(),
        "checkpoint_final_height": f_ckpt,
        "finalized_height": n.finalized_height(),
        "finality_lag": tip - n.finalized_height().min(tip),
        "stall_blocks": stall,
        "finality_depth": n.params().finality_depth,
        "depth_hint_height": n.depth_hint_height(),
        "reorg": reorg_json(n),
        "period": period,
        "period_keys": l.vote_keys(period).len(),
        "denominator": l.vote_denominator(period),
        "stake_floor_met": l.stake_floor_met(period),
        "vote_target": l.vote_target().map(|t| link_json(&t, &n.params().chain().chain_id)),
        // Session keys with a proven double or surround vote, and the height of the evidence.
        "offences": l.ejected_keys().iter().map(|(k, h)| json!({"key_id": hex::encode(k), "height": h})).collect::<Vec<_>>(),
        "registration": registration,
        "weekly": weekly_json(l, p, period, next),
        "vote_pool": n.vote_pool().len(),
    })
}

/// Weekly keys in `getfinality`: the next week's registration window and the context its
/// proofs are made against. Null when the network has no weekly keys.
fn weekly_json(l: &z0_ledger::Ledger, p: &z0_ledger::finality::FinalityParams, period: u64, next: u64) -> Value {
    let Some(from) = p.weekly_from else { return Value::Null };
    let blocks = l.stake_epoch_blocks();
    let week = p.week_of(next, blocks) + 1;
    let window = p.week_registration_epoch(week).filter(|_| p.weekly_week(week, blocks)).map(|epoch| {
        json!({
            "week": week,
            "first_period": p.period_of(week * z0_ledger::finality::WEEK_EPOCHS * blocks),
            "duty_id": hex::encode(z0_stake::week_key_duty_id(week)),
            "epoch": epoch,
            "first_height": epoch * blocks + ATTESTATION_START_OFFSET,
            "last_height": week * z0_ledger::finality::WEEK_EPOCHS * blocks - 1,
            "registered": l.weekly_key_count(week),
            "context": l.week_registration_context(week).map(|c| attestation_context_json(l, &c)),
        })
    });
    json!({
        "from_height": from,
        "week_blocks": z0_ledger::finality::WEEK_EPOCHS * blocks,
        "period_keys": l.vote_keys(period).iter().filter(|k| k.weekly).count(),
        "denominator": l.weekly_denominator(period),
        "stake_floor_met": l.weekly_stake_floor_met(period),
        "registration": window,
        "current_registration": current_week_json(l, p, next),
    })
}

/// The registration window for a weekly key of the week `next` is in, voting from the next
/// epoch: open in every epoch of the week but the last, and only for the rest of this epoch.
fn current_week_json(l: &z0_ledger::Ledger, p: &z0_ledger::finality::FinalityParams, next: u64) -> Value {
    let blocks = l.stake_epoch_blocks();
    let week = p.week_of(next, blocks);
    let epoch = next / blocks;
    if !p.weekly_week(week, blocks) || epoch + 1 >= (week + 1) * z0_ledger::finality::WEEK_EPOCHS {
        return Value::Null;
    }
    let Some(proven) = p.week_registration_epoch(week) else { return Value::Null };
    json!({
        "week": week,
        "first_period": p.period_of((epoch + 1) * blocks),
        "duty_id": hex::encode(z0_stake::week_key_duty_id(week)),
        "epoch": proven,
        "first_height": next,
        "last_height": (epoch + 1) * blocks - 1,
        "registered": l.weekly_key_count(week),
        "context": l.week_registration_context(week).map(|c| attestation_context_json(l, &c)),
    })
}

/// The epoch roots this node holds; with `height`, the package of that height's epoch in hex.
fn epoch_root_json(n: &Node, p: &Value) -> Result<Value, String> {
    let epochs = n.epochs();
    let Some(height) = height_param(p, "height")? else {
        return Ok(json!({ "enabled": epochs.enabled(), "length": epochs.length(), "held": epochs.held() }));
    };
    let (start, end) = epochs.epoch_of(height).ok_or("this network has no epoch roots")?;
    let package = epochs.package(start).ok_or("no root held for that epoch")?;
    Ok(json!({ "start": start, "end": end, "bytes": package.len(), "package": hex::encode(package.as_slice()) }))
}

fn checkpoint_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let f = l.finality_params().ok_or("finality is not configured on this network")?;
    let slot = match height_param(p, "slot")? {
        Some(s) => s,
        None => l.final_slot().unwrap_or(f.root_slot()),
    };
    let height = f.slot_height(slot).ok_or("slot out of range")?;
    let id = l.slot_checkpoint_id(slot);
    let justified = slot == f.root_slot() || l.justified_slots().iter().any(|(s, _)| *s == slot);
    let links: Vec<Value> = l
        .link_tallies()
        .into_iter()
        .filter(|((s, t), _)| *s == slot || *t == slot)
        .map(|((s, t), tally)| {
            let period = f.period_of(t * f.checkpoint_interval);
            let total = l.vote_denominator(period);
            json!({"source_slot": s, "target_slot": t, "period": period, "weight": tally.weight, "count": tally.count, "denominator": total, "quorum": f.is_quorum(tally.weight, total)})
        })
        .collect();
    Ok(json!({
        "slot": slot,
        "height": height,
        "block_id": l.block_at(height).map(hex::encode),
        "checkpoint_id": id.map(hex::encode),
        "justified": justified,
        "justified_by_height": l.justified_slots().iter().find(|(s, _)| *s == slot).map(|(_, h)| *h),
        "final": l.final_slot().is_some_and(|f| slot <= f) && justified,
        "links": links,
    }))
}

fn vote_keys_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let f = l.finality_params().ok_or("finality is not configured on this network")?;
    let period = height_param(p, "period")?.unwrap_or(f.period_of(l.tip_height() + 1));
    let with_keys = p.get("public_keys").and_then(Value::as_bool).unwrap_or(false);
    let keys: Vec<Value> = l
        .vote_keys(period)
        .into_iter()
        .map(|k| {
            let mut v = json!({"index": k.index, "key_id": hex::encode(k.key_id), "denomination": k.denomination, "height": k.height, "ejected": k.ejected, "weekly": k.weekly});
            // The links this key has counted on the best chain, as [source_slot, target_slot].
            v["links"] = json!(l.key_links(period, k.index).iter().map(|(s, t)| [*s, *t]).collect::<Vec<_>>());
            if with_keys {
                v["public_key"] = json!(hex::encode(&k.public_key));
            }
            v
        })
        .collect();
    let blocks = l.stake_epoch_blocks();
    let week = Some(f.week_of_period(period, blocks)).filter(|w| f.weekly_week(*w, blocks));
    Ok(json!({"period": period, "week": week, "denominator": l.vote_denominator(period), "weekly_denominator": l.weekly_denominator(period), "keys": keys}))
}

/// `submitvote` {link_hex, key_index, signature_hex} (one vote) or {statement_hex} (a kind 5
/// batch, split into single votes). Each vote is admitted on its own and relayed on the stem.
fn submit_vote(node: &Mutex<Node>, p: &Value, net: Option<&Network>) -> Result<Value, String> {
    let batch = match p.get("statement_hex") {
        Some(_) => VoteBatch::from_bytes(&hex_param(p, "statement_hex")?).ok_or("statement_hex: not a canonical vote batch")?,
        None => {
            let link = VoteLink::from_bytes(&hex_param(p, "link_hex")?).ok_or("link_hex: bad vote link")?;
            let index = p.get("key_index").and_then(Value::as_u64).and_then(|i| u32::try_from(i).ok()).ok_or("missing key_index")?;
            VoteBatch::single(link, index, hex_param(p, "signature_hex")?)
        }
    };
    let mut results = vec![];
    for (index, signature) in batch.entries {
        let tx = VoteBatch::single(batch.link, index, signature).to_tx();
        let admitted = {
            let mut n = lock_node(&node);
            // Idempotent for the voter: a key that already has a valid pooled vote for this
            // link (the same vote again, or a re-signed copy) gets that vote back, not a
            // refusal. It is not relayed again (it was when it was admitted).
            match n.submit_stake(tx.clone()) {
                Err(StakeRefusal::Duplicate) => match n.pooled_vote(&batch.link, index) {
                    Some((id, weight)) => Err(Ok((id, weight))),
                    None => Err(Err(StakeRefusal::Duplicate)),
                },
                Err(e) => Err(Err(e)),
                Ok(v) => Ok(v),
            }
        };
        match admitted {
            Ok((id, s)) => {
                if let Some(net) = net {
                    net.announce_stake(id, &tx);
                }
                results.push(json!({"key_index": index, "id": hex::encode(id), "weight": s.denomination}));
            }
            Err(Ok((id, weight))) => results.push(json!({"key_index": index, "id": hex::encode(id), "weight": weight, "already_pending": true})),
            Err(Err(e)) => results.push(json!({"key_index": index, "error": format!("refused: {e}")})),
        }
    }
    if results.len() == 1 {
        if let Some(e) = results[0].get("error").and_then(Value::as_str) {
            return Err(e.to_string());
        }
        return Ok(results.remove(0));
    }
    Ok(json!({"votes": results}))
}

/// `getblocktemplate` `anchors`: [{kind: "parent" | "cochild", chain}] -> (kind, chain).
fn anchors_param(params: &Value) -> Result<Vec<(u8, u8)>, String> {
    let Some(list) = params.get("anchors").filter(|v| !v.is_null()) else { return Ok(vec![]) };
    let list = list.as_array().ok_or("anchors must be an array")?;
    if list.len() > z0_mining::anchor::MAX_ANCHORS {
        return Err("too many anchors".into());
    }
    list.iter()
        .map(|a| {
            let kind = match a.get("kind").and_then(Value::as_str) {
                Some("parent") => 0,
                Some("cochild") => 1,
                _ => return Err("anchor kind must be parent or cochild".to_string()),
            };
            let chain = a.get("chain").and_then(Value::as_u64).and_then(|c| u8::try_from(c).ok()).ok_or("anchor chain must be a registry id")?;
            Ok((kind, chain))
        })
        .collect()
}

/// `getblocktemplate` `payouts`: [{to: address, atoms, credit}] -> the notes and the credits
/// as (address, atoms). At most `MAX_MINER_OUTPUTS` notes and `MAX_BLOCK_CREDITS` credits; the
/// node checks the amounts and the addresses.
#[allow(clippy::type_complexity)]
fn payouts_param(params: &Value) -> Result<(Vec<(String, u64)>, Vec<(String, u64)>), String> {
    let (mut notes, mut credits) = (Vec::new(), Vec::new());
    let Some(list) = params.get("payouts").filter(|v| !v.is_null()) else { return Ok((notes, credits)) };
    let list = list.as_array().ok_or("payouts must be an array")?;
    if list.len() > z0_ledger::issuance::MAX_MINER_OUTPUTS + z0_ledger::accounts::MAX_BLOCK_CREDITS {
        return Err("too many payouts".to_string());
    }
    for p in list {
        let to = p.get("to").and_then(Value::as_str).ok_or("a payout needs `to`: a registered z0 address")?;
        if to.len() > z0_address::MAX_ADDRESS_CHARS + 64 {
            return Err("payout address too long".to_string());
        }
        let atoms = p.get("atoms").and_then(Value::as_u64).ok_or("a payout needs `atoms`: a whole number of atoms")?;
        let credit = match p.get("credit") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("`credit` is true or false".to_string()),
        };
        if credit { &mut credits } else { &mut notes }.push((to.to_string(), atoms));
    }
    if notes.len() > z0_ledger::issuance::MAX_MINER_OUTPUTS {
        return Err(format!("at most {} payouts as notes", z0_ledger::issuance::MAX_MINER_OUTPUTS));
    }
    if credits.len() > z0_ledger::accounts::MAX_BLOCK_CREDITS {
        return Err(format!("at most {} payouts as credits", z0_ledger::accounts::MAX_BLOCK_CREDITS));
    }
    Ok((notes, credits))
}

fn address_param(params: &Value) -> Result<&str, String> {
    let to = params.get("address").and_then(Value::as_str).ok_or("address is required: a registered z0 address")?;
    if to.len() > z0_address::MAX_ADDRESS_CHARS + 64 {
        return Err("address too long".to_string());
    }
    Ok(to)
}

/// `getanchorstate`: the registry and each chain's relayed best tip on the current z0 tip.
pub fn anchor_state(n: &Node) -> Value {
    let registry = n.chain().tip_registry();
    let next = n.height() + 1;
    let work = n.chain().work_params();
    let split = Some(work.parent_split_height).filter(|h| *h > 0).map(|h| json!({"height": h, "active": next >= h}));
    let Some(p) = registry.anchoring.as_deref() else { return json!({"enabled": false, "next_height": next, "parent_split": split}) };
    let tip = n.chain().ledger().tip_id();
    let at = now();
    let miner_ppm = if work.treasury_due(next) { work.parent_miner_ppm(next) } else { z0_mining::treasury::PPM };
    let chains: Vec<Value> = p
        .chains
        .iter()
        .map(|c| {
            let (hash, node) = n.chain().relay_tip(&tip, c.id).map(|(h, nd)| (h, Some(nd.clone()))).unwrap_or((c.checkpoint.hash, None));
            let quantus = matches!(c.format, z0_mining::registry::HeaderFormat::QuantusSubstrate);
            let mut display = hash;
            // Quantus hashes are shown in their own (raw) order, Bitcoin-family ones reversed.
            if !matches!(c.format, z0_mining::registry::HeaderFormat::QuantusSubstrate) {
                display.reverse();
            }
            let lag = n.relay_lag(c.id, at);
            json!({
                "id": c.id,
                "name": c.name,
                "ticker": c.ticker,
                "families": c.families.iter().map(|f| family_name(*f)).collect::<Vec<_>>(),
                "parent": c.positions.parent,
                "cochild_aux_chain_id": c.positions.cochild,
                "active": c.active_at(next),
                "implemented": c.unimplemented().is_none(),
                "tip_hash": hex::encode(display),
                "tip_height": node.as_ref().map(|x| x.height),
                "tip_time": node.as_ref().map(|x| x.time),
                "lag_seconds": lag.0,
                "lag_blocks": lag.1,
                // DigiByte: the bits of the chain's first family's algo (SHA256d or scrypt).
                "next_bits": n.chain().relay_required_bits(c.id, &hash, if c.families.first() == Some(&ProofFamily::Sha256dAuxPow) { 0x200 } else { 0 }).map(|b| format!("{b:08x}")),
                "freshness_n": c.freshness_n,
                "max_tip_age": c.max_tip_age,
                "treasury_script_hex": hex::encode(&c.treasury.script),
                "treasury_share_ppm": c.treasury.share_ppm,
                "miner_share_ppm": miner_ppm,
                "miner_slot": quantus.then(|| node.as_ref().is_some_and(|x| z0_mining::treasury::quantus_miner_slot(x.height + 1, miner_ppm))),
                "bip34": c.bip34,
                "pooled_headers": n.pooled_relay_headers(c.id),
            })
        })
        .collect();
    let lock = n.chain().aux_lock().map(|l| json!({"height": l.height, "free_parents": l.free_parents, "active": l.active_at(next)}));
    json!({"enabled": true, "required_from": p.required_from, "dev_qpow_unanchored": p.dev_qpow_unanchored, "next_height": next, "chains": chains, "aux_lock": lock, "parent_split": split})
}

/// The reward openings of a stored block as RPC serves them: always the full openings (with the
/// recipient capability), also on a note version 3 chain whose blocks carry the compact forms.
/// A wallet scans them the same way on every network.
fn full_reward_openings(ledger: &z0_ledger::Ledger, openings: &[Vec<u8>]) -> Vec<String> {
    let full = ledger.expand_reward_openings(openings).unwrap_or_else(|_| openings.to_vec());
    full.iter().map(hex::encode).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_payouts_are_parsed_strictly() {
        assert_eq!(payouts_param(&json!({})), Ok((vec![], vec![])));
        assert_eq!(payouts_param(&json!({"payouts": null})), Ok((vec![], vec![])));
        let two = json!({"payouts": [{"to": "z01a", "atoms": 5}, {"to": "z01b", "atoms": 7, "credit": true}, {"to": "z01c", "atoms": 9, "credit": false}]});
        assert_eq!(payouts_param(&two), Ok((vec![("z01a".to_string(), 5), ("z01c".to_string(), 9)], vec![("z01b".to_string(), 7)])));
        assert!(payouts_param(&json!({"payouts": [{"to": "z01a", "atoms": 5, "credit": 1}]})).is_err());
        let credits = |n: usize| json!({"payouts": (0..n).map(|i| json!({"to": format!("z01{i}"), "atoms": 1, "credit": true})).collect::<Vec<_>>()});
        assert_eq!(payouts_param(&credits(256)).unwrap().1.len(), 256);
        assert!(payouts_param(&credits(257)).is_err());
        for bad in [
            json!({"payouts": "z01a"}),
            json!({"payouts": [{"to": "z01a"}]}),
            json!({"payouts": [{"atoms": 5}]}),
            json!({"payouts": [{"to": "z01a", "atoms": -5}]}),
            json!({"payouts": [{"to": "z01a", "atoms": 1.5}]}),
            json!({"payouts": [{"to": "z01a", "atoms": "5"}]}),
            json!({"payouts": [{"to": "a".repeat(z0_address::MAX_ADDRESS_CHARS + 65), "atoms": 5}]}),
        ] {
            assert!(payouts_param(&bad).is_err(), "{bad}");
        }
        let many = |n: usize| json!({"payouts": (0..n).map(|i| json!({"to": format!("z01{i}"), "atoms": 1})).collect::<Vec<_>>()});
        let most = z0_ledger::issuance::MAX_MINER_OUTPUTS;
        assert_eq!(payouts_param(&many(most)).unwrap().0.len(), most);
        assert!(payouts_param(&many(most + 1)).is_err());
    }

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("z0rpc-unit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_split_height_is_shown_without_anchoring() {
        let d = dir("split");
        let mut p = crate::NetworkParams::dev(1_700_000_000);
        p.parent_split = Some(8);
        let node = Node::open_with(&d, p).unwrap().0;
        let st = anchor_state(&node);
        assert_eq!(st["enabled"], json!(false));
        assert_eq!(st["next_height"], json!(1));
        assert_eq!(st["parent_split"], json!({"height": 8, "active": false}));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn the_token_file_is_private_from_its_creation() {
        let d = dir("token");
        let path = d.join("rpc-token");
        let token = load_or_create_token(&path).unwrap();
        assert_eq!(token.len(), 48);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // An existing token is kept.
        assert_eq!(load_or_create_token(&path).unwrap(), token);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn an_empty_or_short_token_is_refused_at_start() {
        let d = dir("empty-token");
        let path = d.join("rpc-token");
        for bad in ["", "\n", "  \n", "short", "fifteen-chars-0"] {
            std::fs::write(&path, bad).unwrap();
            assert!(load_or_create_token(&path).is_err(), "{bad:?}");
            assert!(check_token(bad.trim()).is_err(), "{bad:?}");
        }
        std::fs::write(&path, "sixteen-chars-01\n").unwrap();
        assert_eq!(load_or_create_token(&path).unwrap(), "sixteen-chars-01");
        // The server itself does not start with one either.
        let node = Arc::new(Mutex::new(Node::open_with(&d.join("node"), crate::NetworkParams::dev(1_700_000_000)).unwrap().0));
        let e = serve(node, "127.0.0.1:0", String::new()).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn tokens_compare_whole() {
        assert!(token_matches("Bearer abc", "Bearer abc"));
        assert!(!token_matches("Bearer abd", "Bearer abc"));
        assert!(!token_matches("Cearer abc", "Bearer abc"));
        assert!(!token_matches("Bearer ab", "Bearer abc"));
        assert!(!token_matches("Bearer abcd", "Bearer abc"));
        assert!(!token_matches("", "Bearer abc"));
    }
}
