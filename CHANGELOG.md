# Changelog

All notable changes are recorded here. Versions follow semantic versioning; consensus changes
are listed with the height or genesis at which they take effect.

## [Unreleased]

## [1.1.3] - 2026-12-19

Node, explorer and desktop wallet update. No consensus change; 1.1.0 nodes keep following main.

### Changed

- Node: the ids of main chain blocks 1 to 21,800 ship as checkpoints. A block that matches its
  checkpoint skips the proof checks on catch-up; every other rule still applies.
- Node: `z0d snapshot export` writes the checkpointed main chain as one store file, and
  `z0d snapshot verify` accepts a file only when every block matches its checkpoint.
- P2P: catch-up from one peer with one request open, another peer after 15 s of silence; a
  request for the next blocks waits for the answer in flight; an unanswered request is asked
  again after 8 s while behind.
- P2P: smaller block batches; a slow peer is skipped instead of dropped.
- P2P: old blocks are no longer announced. A catch-up passes on only its last batch, and an
  announced block 32 or more below the tip is dropped unchecked.
- P2P: a peer that keeps announcing blocks the node already has is ignored for a while, and
  dropped if it goes on.
- P2P: an old side block relayed by a peer no longer stops syncing from that peer.
- RPC: requests are answered by several threads. Answers slower than 2 s are logged with their
  method.
- Explorer: node call timeout; pool names are resolved without holding the cache lock.
- Desktop wallet: a new built-in node starts from the chain snapshot, checked against the
  checkpoints, and syncs only the blocks after it.
- Desktop wallet: bonds of a restored or copied wallet are found again; bonds whose creation can
  no longer be mined are dropped, and stale bond keys leave the keystore.
- Desktop wallet: a vote the node already holds counts as voted.
- Desktop wallet: own-node check by port owner, partial sync steps, short-address contacts,
  seed3.z0.network as a third main seed.

## [1.1.0] - 2026-12-17

Network upgrade at block 18,750. Nodes, wallets and pools older than 1.1.0 stop following
main at that height.

### Changed

- Payments: suite 3 (`pa2-d2g-pqzk`, Keccak GKR circuit) from block 18,750, proofs of 1.4 to
  1.6 MB. Suite 2 payments are refused from block 19,230.
- Mining: aux lock from block 18,750. Every anchor chain a seal mines, Dogecoin as a co-child
  included, pays its treasury.
- P2P: peer discovery (`GetAddr`, `Addr`) with an address book in `peers.txt`, keyed tried and
  new tables, about eight outbound peers in distinct network groups. A full node answers a
  newcomer with other peers. Peers on other rules are dropped, not banned.
- Seeds: the compiled seeds are pinned to their identities.
- Node: a stored block from the fork height that this release refuses is dropped at start,
  with the blocks after it.
- Mining: `getblocktemplate` returns no template while the family's earliest block time is
  more than the future limit ahead of the clock, and says when it can mine again.
- Desktop wallet: "Help the network" setting, on by default: the built-in node accepts
  inbound peers and asks the router for its port.
- Desktop wallet: idle auto-lock setting, node diagnostics in `wallet.log`, larger QR code.
- Desktop wallet: a payment proves on the CPU when the CUDA prover fails.
- Desktop wallet: queued payments keep the confirmed address; queues confirmed more than two
  days before sign-in wait for the passphrase.
- Docs: known limitations for 1.1.0.

## [1.0.0] - 2026-12-12

Mainnet release.

### Changed

- Relay: a payment leaves the stem after 15 s plus an exponential delay with a mean of 3 s
  (capped at 12 s), instead of 30 s plus a mean of 15 s.
- RPC: `getmempool` lists in `ready` the payments that are off the stem and may enter a block
  template.
- Wallet RPC: `get_balance` reports `confirming` and `confirming_at` for received payments and
  change that are not final yet.
- Desktop wallet: faster send, receive and sync; the Send page shows the steps beside the
  description.
- Payment prover: proofs on an NVIDIA GPU in 4 to 5 s, an AVX2 build for CPUs, lower memory.
- Explorer: new layout.
- Docs: emission curve, measured prover time and memory, finality from the stake floor.

## [0.1.0-premainnet.3] - 2026-12-08

### Changed

- Difficulty: an algorithm mining alone keeps a gap of half its spacing, so its target
  rises with its hashrate.
- Difficulty: a silence eases an algorithm to the easiest target and no further.
- Both rules apply from `WorkParams::rules_v2_height`: block 1,200 on the one-day
  pre-mainnet chain, the genesis on the public mainnet.

## [0.1.0-premainnet.2] - 2026-12-08

### Fixed

- Wallet: a wallet file scanned on an earlier chain is scanned again from the genesis of the
  running network. The wallet records the genesis time it was scanned under and compares it
  with the node at every sync.

## [0.1.0] - initial release

First public release of the z0 node, wallet and explorer. Node `z0d`, consensus and ledger crates, wallet CLI and RPC server, desktop wallet and block explorer
for the main, test and dev network profiles.
