# Private payments in z0d

On main and test, payments are proven with payment suite 2, kind `pa2-d2-pqzk` (the
dedicated payment circuit with zero-knowledge proofs, `docs/privacy.md`), which a z0d built with
the `pqzk` feature verifies. A z0d without that feature refuses to start on those networks.

Main uses `payment_window` 480 and `anchor_window` 1,440 blocks at a 30 s block target. Dev
networks use smaller values (below) and may also register the upstream PA2 kinds (`pa2-d2`,
`pa2-v1`, z0d feature `payment-air`).

Suite 1 is reserved. z0d has no verifier for it: a `network.json` with `payments` pins for it is
refused at start. The node's test doubles use the slot.

## Building

```
cargo build --release -p z0-node                     # payments refused
cargo build --release -p z0-node --features pqzk     # main and test suites
```

## network.json

```json
{
  "network": "z0-dev",
  "...": "the existing consensus fields",
  "anchor_window": 720,
  "payment_window": 240,
  "finality_depth": 20,
  "payment_suites": ["see below"]
}
```

- `anchor_window`, `payment_window` (consensus, part of `ChainParams` and the ledger state
  digest) and `finality_depth` are described below. `NetworkParams::dev()` (and
  `cargo run --example default_network_json`) writes 720 / 240 / 60. Files without these fields
  get `payment_window` 0 (proof bound to the exact parent) and no finality.
- `payment_suites` is optional. Absent: payments are refused.

### Payment proof suites (`payment_suites`)

Every `PaymentTx` carries `proof_suite` (u16). Suite 1 is encoded nowhere: blocks, journals,
block ids, mining commitments, payment ids and p2p messages of suite-1 payments carry no suite
field. A payment of another suite adds a trailing suite section (`payment-suites.v1` in the
block id, marker `0xFFFFFFFF` in the body encoding). The ledger looks the verifier up by
`(protocol_version, proof_suite)` and the block height; an unknown, not yet active or sunset
suite is refused (`PaymentReject::UnknownProofSuite`), and a verified-proof fact of one suite is
never reused for another.

```json
"payment_suites": [
  {
    "suite": 2,
    "name": "PA2-D2",
    "kind": "pa2-d2",
    "activation_height": 120000,
    "keys": "payment-suites/pa2-d2",
    "manifest_sha3_512": "<128 hex>",
    "params_id": "upstream-100bit-ls20"
  }
]
```

* `kind`: `pa2-d2` or `pa2-v1` (payment-air relation v2 AIRs); z0d must be built with the
  `payment-air` feature (off by default; CPU verification only), or it refuses to start.
* `keys`: directory with `manifest.txt` (`<n_in> <n_out> <sha3-512> <file>` per shape) and one
  verifying key per shape, made by payment-air `examples/export_keys` from the operator's own
  build; `manifest_sha3_512` pins the manifest and every key file must match its line.
* Optional: `protocol_version` (default the chain's), `sunset_height` (first height refused).
* RPC `submitpayment` takes an optional `proof_suite` (default 1); p2p payment messages carry it
  only when it is not 1.
* Suite ids below 2 are reserved; `params_id` names the proof parameter set.

### Trust in the pins

The pins decide which program and which proof parameters count as a valid payment. They are
consensus-critical, so they come ONLY from the reviewed key packages (the manifest digests in
`network.json`, or compiled into z0d for main and test). z0d never
takes a key, digest or commit from the network, a peer, an RPC caller or a prover. Every node on
a network must use the same pins; a different pin is a different chain.

### Rule for future suites (address stability)

Main runs note version 3. Every address and every note on it carries the d2 owner binding of
`pa2-d2-pqzk` (SHA3-512 framed over the D2 domain, `tr` and the Poseidon2 commitments of `A` and
`t1`, payment-air `src/mldsa.rs`). So:

* Every future payment suite of main and test must prove the version 3 note relation with the d2
  binding. A suite may change the proof system, the parameters and the verifying keys; it may not
  change the note commitment, the nullifier or the owner binding. Notes made under the old suite
  are then spendable under the new one, and under the old one until its sunset, with the same
  address and commitment (`crates/z0-ledger/tests/suites.rs`,
  `old_note_spends_under_a_new_suite`).
* Changing the owner binding (new hash, new Poseidon2 constants, new tags or domain) is a new note
  version, not a new suite. It needs a turnstile: old notes are spent into the new pool by a
  transaction that proves the old relation, and old addresses keep receiving or are refused
  explicitly. No such turnstile exists, so the binding is frozen.
* The wallet takes the address form from its own constants and refuses a node whose active
  suites do not prove the d2 binding (docs/wallet.md, "Address stability"). A suite of a new
  kind name that proves the d2 binding needs a wallet release that knows the name
  (`node::proves_main_binding`).
* Release check: `crates/z0-wallet/tests/address_golden.rs` and payment-air
  `tests/mldsa_d2.rs` (`d2_binding_is_pinned`) must pass unchanged.

## Reference height and payment window

Every `PaymentTx` carries a `reference_height` r, bound into the block id, the header's body
root and the body/journal encodings. The ledger validates a payment included on top of parent p
with:

- `r <= p` and `p - r <= payment_window` (else `ReferenceOutOfWindow`);
- the context `TransportContext { parent_height: r, origin snapshot recorded at r on the active
  branch, anchor: statement.anchor, chain/protocol/tag }`, which the proof must verify against;
- the anchor eligible relative to the actual parent (a note root at or below the branch's final
  height at p, within `anchor_window` of p) AND relative to r (at or below r). The branch's final
  height is `max(p - finality_depth, checkpoint-final height of the branch)`
  (`Ledger::branch_final_height`). It is computed from the block's own ancestry, never from the
  node's local finalized height, so every node reaches the same verdict on the same block;
- nullifiers unspent at p and unique in the block (double spends are checked at connect time,
  not at r).

Why this is sound without changing the pinned program: in `z0-relation`'s
`check_transport_payment`, `context.parent_height` is used only for reward maturity
(`unverified_reward_blocks_remaining(r, origin height)` must be 0), for "ordinary origin height
<= r", and in the public output binding. Both checks are monotone in the height (a note mature at
r+1 is mature later; a record created at or before r stays at or before any later height), and
the origin tree is append-only, so a record included in the snapshot at r is in the history at
every later height on that branch. A proof made at r is therefore as valid at p >= r, provided
the ledger hands the verifier exactly the snapshot it recorded at r. A reorg below r changes that
snapshot, so the proof no longer verifies on the new branch.

`payment_window` is part of the ledger state digest (domain `z0.ledger.state.v3`).

## Depth rule

z0d finalizes the latest final stake checkpoint (`docs/finality.md`). The depth
`finality_depth` remains as the consensus anchor rule above and as a reorg alarm.

A dev network without stake checkpoints finalizes by depth: after every tip change (and
identically during replay) it finalizes height `tip - finality_depth`. The ledger then refuses
any block at or below the finalized height and any reorg whose fork point is below it. A peer
whose chain forks below our finality is not disconnected: its blocks are refused and logged once
per connection, and they are not requested again on that connection, so a deep fork cannot cause
a reconnect or ban loop.

The node's finalized height only bounds reorganization on that node. It is not a validity rule:
anchor eligibility uses the same depth on the block's own branch (`Ledger::set_finality_depth`,
consensus), and a block refused for a reason that depends on the node (below its finalized
height, unknown parent) is not remembered as invalid. Only faults of the block itself
(`LedgerError::is_block_fault`) are.

Depth finality alone is local: a node that was offline or partitioned for more than
`finality_depth` blocks, or a new node syncing from a malicious peer, can lock onto a wrong chain.
Stake checkpoints remove this: a checkpoint is final when its vote certificate is in the chain,
the same for every node.

Recovery tools for an operator:

1. `reconsiderblock {block: hex}` or `{all: true}` (local RPC) clears invalid marks, so blocks the
   node refused are validated again when a peer offers them. Validity is deterministic, so this
   is needed only after a bug or a rule upgrade.
2. A node locked onto the losing side of a deep reorganization cannot move below its finalized
   height. The operator stops z0d, moves the data directory aside and starts it again: the node
   syncs from its peers and finalizes along the chain it now sees.

`anchor_window` must cover `finality_depth + payment_window + proving time`: a wallet proves at
reference r against an anchor that is final at r, and the payment may be mined up to
r + `payment_window`, so the anchor can be that much older than the parent, plus proving time.

## RPC

- `submitpayment {statement_hex, proof_hex, reference_height?}` ->
  `{id, reference_height, valid_until_height}`. `reference_height` defaults to the tip.
  Refusals are `{"error": "refused: <reason>"}`. Admission (`crates/z0-node/src/mempool.rs`),
  against the current tip:
  1. size bounds: statement <= `MAX_STATEMENT_BYTES`, proof <= 512 MiB (node policy; consensus
     allows 1 GiB),
  2. canonical statement encoding,
  3. chain id, protocol version and validation tag,
  4. input nullifiers not repeated, not spent on the active branch, not used by a pending payment,
  5. reference height within the payment window of the tip,
  6. anchor eligible for that reference height at the tip,
  7. context taken only from the ledger: `Ledger::context_at(anchor, r)`, the same context
     block connection uses,
  8. proof verified against that context (outside the node lock),
  9. inserted after re-checking 1-7 (refused with "chain changed" only if a reorg changed the
     history at or below r, or the window passed, meanwhile).
- `getmempool` -> `{count, bytes, ids, entries: [{id, reference_height}]}` (template order).
- `getinfo` also reports `payments`, `mempool`, `finalized_height`, `payment_window`,
  `anchor_window`.
- RPC requests may be 1.5 GiB on a node with payments (64 MiB otherwise); proofs are hex.

## Mempool and templates

In memory, bounded: 64 entries, 1 GiB total, 512 MiB of payments per template. When full, the
lowest-fee entries are evicted (newest first among equal fees), and only for a strictly higher
fee. Entries stay valid across new tips while they are inside the payment window. Templates
include admitted payments, fee descending, after re-checking each against the template's parent
(window, exact context at r, anchor eligibility, nullifiers unspent and disjoint). After every
accepted block, reorg or finality change, entries that were mined, expired, double-spent or
whose snapshot at r was reorganized away are dropped. Payments disconnected by a reorg are not
re-added to the mempool. The mempool is not kept across restarts.

The ledger verifies the proof again when the block connects (the mempool's verdict is not a
consensus input).

## P2P

Peers talk over the encrypted, authenticated transport (hybrid X25519 + ML-KEM-1024
handshake, ML-DSA-87 node identities, AES-256-GCM records; `docs/privacy.md`). Admitted
payments are relayed Dandelion++-style: first along a stem as `NewStemPayment` (one outbound peer
per hop, kept out of the stem nodes' templates while embargoed), then broadcast as `NewPayment
{statement, proof, reference_height}` (hex). Every receiver runs full admission and relays only
what it admitted; a refused payment does not disconnect the peer. On nodes with payments,
messages may be 1.5 GiB (64 MiB otherwise), carried in records of at most 1 MiB, and `Blocks`
answers are cut at 256 MiB of block bytes with `more: true`.

## Fees

The statement carries `native_fee`. The proof shows inputs = outputs + fee. The fee above the burns goes to the miner:
the miner's reward note must be exactly the miner share plus the fees of every payment and of
every bond creation and exit in the block, less the burned parts (`RewardPolicy::check_fees`,
`docs/issuance.md`). The part of a fee that pays for an address registration is burned, and so
is the fee floor of a payment (next section). The ledger keeps the cumulative
fees in `Ledger::total_fees`, part of `state_digest`. Fees are not issuance. The wallet's default
fee is 0 and a node's default minimum relay fee is 0; on main and test a payment still burns the
fee floor.

### Fee floor

A chain may set a fee floor before its first block (`Ledger::set_fee_floor`, needs note version
3). A payment with `n_in` inputs and `n_out` outputs must then pay at least
`base + per_item * (n_in + n_out)` atoms on top of the registration burns of its attachment, or
the block and the mempool refuse it (`PaymentReject::FeeBelowFloor`). The floor is burned, not
paid to the miner, so a block producer pays it for its own payments too. Each block that burned
floors adds one burn record of kind `Fee` with the block's total and a zero payment id. The rule
names no bytes, blocks or seconds. `getinfo` shows it as `fee_floor`.

Main and test set it from genesis: `rules::FEE_FLOOR`, 0.001 Z0 per payment and 0.001 Z0 per
input and per output. The wallet's usual payment of one input and two
outputs burns 0.004 Z0, a merge of 8 notes 0.011 Z0. A dev network sets it, or not, with the
network.json field `fee_floor: {"base": atoms, "per_item": atoms}`; `z0d genesis` writes the
profile's value.

The wallet adds the floor to the fee of every payment and merge it builds, on top of the fee
the user chose and of a registration burn (`z0_wallet::fee_floor`). On main and test it holds
the node to the profile's numbers and refuses a node that reports others, as it does for the
registry burn. On a dev network it takes the node's floor and refuses one above 0.1 Z0 for one
payment. The automatic registration of a first payment counts the floor when it decides whether
the funds cover the burn too.

Not covered by the floor: bond creation and exit, attestations and votes, coinbase outputs and
reward account claims.

## Cost

Measured sizes and proving times of the main suite are in `docs/why-z0.md`, section 6.

## Send: the wallet side

The wallet (`crates/z0-wallet`, `z0-wallet send`, the GUI's Send screen) builds the witness
from its own notes and its own node, runs the prover and submits. Details of the
wallet flow are in `docs/wallet.md` ("Send"); this section is the node side.

**Choice of r and the anchor.** r = the node's tip when the wallet prepares the payment; the
anchor = the newest eligible note root (`min(branch final height at the tip, r)`), so it stays
inside `anchor_window` of the parent for the whole payment window.

**Witness data.** The ledger keeps only tree frontiers, but every leaf is in the stored block
bodies, so nothing the witness needs is missing: z0d keeps a best-chain leaf index
(`crates/z0-node/src/witness.rs`: commitment, creating height, reward/ordinary, creation
protocol; rebuilt from `blocks.z0` on open, updated after every block and reorg, cross-checked
against `Ledger::note_count`). Leaf i of the note tree and of the origin tree is the same note
(rewards first, then payment outputs in block order). Paths are rebuilt with
`z0_ledger::paths::{note_path, origin_path}` (the relation's exact conventions, tested against
`CommitmentFrontier` / `OriginFrontier`) and every root is compared with the one the ledger
recorded before it is returned. Cost: O(number of notes) hashes per path.

**RPC** (read-only, bearer token like the rest; full shapes in `crates/z0-node/src/rpc.rs`):

- `getanchors {count?: 1..=1024 (16), reference_height?}` -> `{tip_height, finalized_height,
  reference_height, anchor_window, payment_window, anchors: [{height, root, note_count}]}`,
  newest first: final roots usable by a payment proven at r and mined on the current tip.
- `getnotepath {commitment, anchor_height}` -> `{leaf_index, anchor_height, anchor, note_count,
  siblings[32]}`; refused for a note created after the anchor or not on the best chain.
- `getoriginpath {commitment, reference_height?}` -> `{index, height, kind, note_version,
  creation_protocol, validation_tag, reference_height, origin_count, origin_root,
  siblings[32]}`: the origin record's public fields and its path in the snapshot at r.
- `getpaymentcontext {anchor | anchor_height, reference_height?}` -> `{context: {chain_id,
  protocol_version, validation_tag, anchor, origin_count, origin_root, parent_height},
  tip_height, valid_until_height}`: exactly `Ledger::context_at(anchor, r)`, refused unless r is
  in the payment window and the anchor is eligible for it at the tip.
- `getspendwitness {commitments: [hex] (1..=8), anchor_height?, reference_height?}` -> all of the
  above in one answer taken under one lock (what the wallet uses).
- `isspent {nullifiers: [hex] (1..=64)}` -> `{tip_height, spent: [bool], pending: [bool]}`.
- `getblocks` gains `statements: true` -> `payment_statements: [hex]` per block (at most 16 MiB of
  statements per answer, `more: true` when cut), so wallets see spends and outputs.
- `getinfo` also reports `validation_tag`.

**Privacy.** Asking for a commitment's path (or a nullifier's status) tells the node which note
the wallet is spending. That is acceptable for the wallet's OWN node on the same machine (the
intended setup: node-backed wallet, local authenticated RPC); a wallet must never ask a
third-party node.

**Trust.** The node is trusted for the anchor, the paths and the context (it is the wallet's
own full node). The wallet still runs the pinned relation natively on the complete witness
against that context before proving (`evaluate_transport_payment`, milliseconds), so a wrong path or
context costs nothing; a lying node cannot make the wallet spend anything else.

**Shape.** The relation accepts 1..=8 inputs and outputs and the verifying key does not depend
on the shape. A simple payment spends one note: one recipient output plus change (1 -> 2), or
one output when the note matches exactly (1 -> 1). More inputs cost more proving time.

## Tests

- `cargo test --release -p z0-ledger`: reference window (accepted at r+0..r+window, refused
  after), wrong origin snapshot / reference above parent refused, anchor must be at or below r,
  double spend between r and inclusion refused.
- `cargo test --release -p z0-node`: mempool unit tests (refusals, entries surviving new tips
  until the window ends, old references selected and connected, eviction, template budget,
  chain change during verification) and node tests with a context-bound test double (RPC,
  template, mining, window expiry, inclusion several blocks after r, depth finality advancing and
  refusing a fork below it, restart replay, a peer on a deeper fork refused without disconnect,
  P2P relay).
- Wallet send: `cargo test --release -p z0-ledger paths` (paths equal the
  frontier roots), `-p z0-node --test witness_rpc` (every witness RPC against independent tree
  rebuilds and the ledger's contexts, payment outputs, refusals, a reorg and a restart) and
  `-p z0-node --test wallet_send` (10081 real blocks, then the full wallet flow with the
  context-bound test double: A pays B with change, spent detection, trial decryption by both,
  finality, an expired pending send released, and B spending its received ordinary note back).
- Wallet send with a real PA2 proof: `-p z0-node --features payment-air --test wallet_send_pa2`
  (module docs; `--features pqzk --test wallet_send_pa2_pqzk` for the zero-knowledge kind).
