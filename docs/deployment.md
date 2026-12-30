# Running z0 nodes

This page covers the network profiles, running a node on the main and test networks, the public light-wallet RPC, the node's limits, what to do when the tip stops, and dev networks. The main network (`z0-main`) has been live since 12 December 2026.

## 1. Networks

| Network | `z0d --network` | Parameters | Address prefix | Ports (RPC, P2P) |
|---|---|---|---|---|
| `z0-main` | `main` (the default) | `<data_dir>/genesis.json` from the network bundle of the release | `z01...` | 9930, 9931 |
| `z0-test` | `test` | `<data_dir>/genesis.json` from the test network bundle | `z0t1...` | 19930, 19931 |
| dev (`z0-dev...` or any other name) | `dev` | `<data_dir>/network.json`, created with dev defaults on first start, or written by the devnet kit or `z0d genesis --network dev` | `z0dev1...` | 29930, 29931 |

Rules that hold for main and test (`z0_node::profile`):

1. z0d never creates or changes `genesis.json`. Without it, `z0d` refuses to start and says so.
2. Every node of the network holds the identical `genesis.json`. z0d prints the `genesis_id` at start; compare it with the published one.
3. z0d checks the file against the profile at every start. It refuses any other value for: the network name, emission v2, 30 s blocks (90 s per family, three families), the merged-mining id, the windows (`anchor_window` 1440, `payment_window` 480, `finality_depth` 20), checkpoint finality (K = 360, N = 5, 2/3, stake floor 1/10 of the supply and 16 bonds, rules on from height 2,880), anchoring from genesis with the approved chains and the treasury scripts of `crates/z0-node/src/anchoring.rs`, and the proof suites (payment suite `pa2-d2-pqzk` with the PA2-MAIN package, stake suite `sa2-pqzk` with the SA2-MAIN package).
4. Nothing a dev network may do is accepted: no dev option, no deterministic dev capability, no payout names, no native staking, no OpenVM verifier, no unset anchor checkpoint.

z0d states the proof parameters at start (`PROOF_NOTICE`): proofs are zero-knowledge with the `fork-pq128-zk-m5pre-k2-list4` parameter set (128 bits under the list-decoding bound of BCHKS25, not yet refereed; about 117 bits under refereed bounds), 1.4 to 1.6 MB each under suite 4 and 1.0 to 1.4 MB under suite 5 (from block 60,480), one proof per transaction.

### 1.1 Main profile parameters

| Parameter | Value | Source |
|---|---|---|
| Block target | 30 s (2,880 blocks a day) | `z0-core/src/params.rs` `block_target_seconds` |
| Proof families | 3: SHA256d, Scrypt, QPoW | `pow_families` |
| Per-family spacing | block target times the active families: 90 s with three, 60 s with two, 30 s with one. A family is active while its latest block is less than 10 minutes older than the parent | `profile.rs` `FAMILY_SPACING_SECONDS`, `z0-mining/src/work.rs` `ACTIVE_SPACINGS` |
| Merged-mining chain id | 0x7A30 (test 0x7A31, dev 0x7A32) | `profile.rs` |
| Supply cap | 63,000,000 Z0 | `issuance.md` |
| Genesis premine | 1,890,000 Z0, unlocked | `genesis_premine_atoms` |
| Founders' reward | 2 x 1,260,000 Z0 over heights 1 to 3,153,600 | `founder_reward_atoms`, `founder_reward_blocks` |
| Base subsidy | 13.37671661 Z0 until block 72,000 (the 6 January 2027 upgrade), then 8.92 Z0, minus 1/75 every 87,600 blocks; 58,590,000 Z0 in total, split 60/30/10 | `BaseSchedule::Geometric`, `BaseReset` |
| Reward maturity | 20,160 blocks (7 days) | `reward_maturity_blocks` |
| Staking epoch | 2,880 blocks | `staking_epoch_blocks` |
| Bond denominations | 100, 1,000, 10,000, 100,000 Z0, no term | `z0-stake/src/params.rs` `DENOMINATION_COINS_V3` |
| Bond activation and exit | active 1 epoch after creation; exit from the unbond request's epoch + 1 + 7 | `StakeParams::activation_delay_epochs`, `UNLOCK_LAG_EPOCHS` |
| Checkpoint interval N | 5 blocks; a block is final 6 to 10 blocks after it | `profile.rs` `CHECKPOINT_INTERVAL` |
| Key period K | 360 blocks | `profile.rs` `KEY_PERIOD_BLOCKS` |
| Vote window V | 120 blocks after the target checkpoint | `vote_window` |
| Quorum | weight of distinct voting keys at least 2/3 of the full eligible weight | `quorum_numerator`, `quorum_denominator` |
| Stake floor | checkpoints are justified only while eligible stake is at least 1/10 of the issued supply, in at least 16 bonds | `profile.rs` `MIN_STAKE_SHARE` |
| Payment reference window | 480 blocks | `PAYMENT_WINDOW` |
| Anchor window | 1,440 blocks | `ANCHOR_WINDOW` |
| Anchor depth | 20 blocks: the anchor rule and the reorganization alarm, not finality | `finality_depth` |
| Block byte limit | 32 MiB of encoded block body | `MAX_BLOCK_BYTES` |
| Proof byte limit | 28 MiB per payment proof and per stake proof | `PAYMENT_PROOF_BYTES`, `STAKE_PROOF_BYTES` |
| Per-block counts | 256 payments, 128 attestations, 32 bond transactions, 1 MiB of votes, 32 paid and 8 free address registrations, 4 registry updates | `z0-ledger` `MAX_BLOCK_*` |
| Address registration burn | 0.01 Z0 | `REGISTRY_BURN` |
| Governance delay | 20,160 blocks | `z0-ledger/src/governance.rs` `MAINNET_DELAY` |
| Proof parameter set | `fork-pq128-zk-m5pre-k2-list4` (list decoding, m = 4, rate 1/4) | `PQZK_PARAMS_ID` |
| Payment shapes (inputs x outputs) | 1x1, 1x2, 2x1, 2x2, 3x2, 4x2, 6x2, 8x2; suites 4 and 5 also 1x4, 1x8, 2x8 | `PA2_MAIN`, `PA2_MAIN_D2G8`, `PA2_MAIN_D2W` |
| Stake programs | attest, exit, create1, create2, unbond | `SA2_MAIN`, `z0-node/src/stake_suites.rs` |

## 2. Running a node

1. Use a z0d from a release, or build it with the zero-knowledge verifiers: `cargo build --release -p z0-node --features pqzk --bin z0d`. A z0d without `pqzk` refuses to start on main and test. Build z0d on its own: built together with other packages it loses the feature.
2. `z0d capabilities` prints the build's features and its two key pins as JSON. A node for main has `"features":["pqzk"]` and `"main_proof_checking":true`. `z0d verify-proof payment|stake --bundle <dir> --input <prover input> --proof <file>` checks one proof offline under those pins.
3. Put the network bundle in the data directory and start the node:

   ```
   mkdir -p /var/lib/z0d
   cp -a network/genesis.json network/payment-suites network/stake-suites network/epoch-roots /var/lib/z0d/
   z0d --network main --seed <seed host:9931#fingerprint> /var/lib/z0d 127.0.0.1:9930 0.0.0.0:9931
   ```

   z0d refuses a key package whose manifest differs from the pins in `profile.rs`.
4. At start z0d prints `network z0-main (main)` and the genesis id. It writes `<data_dir>/rpc-token` (the RPC bearer token) and `p2p-identity`. Keep `p2p-identity`: peers pin its fingerprint.
5. Keep the host on NTP. A header time may run at most 5 minutes ahead of a node's clock, and a node whose clock is behind defers new blocks until it catches up.
6. A public node listens on a public address (`0.0.0.0:9931`) and advertises it once a peer has dialed it back (`--advertise auto`, the default for a public listen address; `--advertise host:port` names the address). Seeds are given as `--seed`; the node leaves them once it has other peers.
7. Restarting z0d is safe at any time: it replays its stored blocks.
8. Disk: by default z0d keeps the proofs of the last day (2,880 blocks) and drops older ones. Ids, statements and rewards stay. `--prune-depth N` keeps N blocks of proofs, `--prune-depth 20160` seven days. A node follows a reorganization only as deep as the proofs it keeps: one day by default, for exchanges and pools too. Seeds, snapshot hosts and explorers run with `--archive`, which keeps every block whole; only archive nodes, and pruning nodes for their recent blocks, serve the blocks a syncing node needs whole, so a network needs a few archive nodes. `--archive` does not bring back proofs that were dropped before: start an archive node on a new data directory. On a pruned one z0d says at start up to which height proofs are missing.
9. A new node need not fetch the first blocks from peers. `z0-main-blocks-53000.z0`, published with the release, holds blocks 1 to 53,000 without their proofs. Check it with `z0d snapshot verify FILE`, place it as `blocks.z0` in the new data directory beside `genesis.json`, and start z0d: it replays the file against the checkpoints it ships with and takes the later blocks from peers. The desktop wallet's built-in node does this on its own.

Release archives, the systemd unit and the Windows notes are in `packaging/release/QUICKSTART.md`.

## 3. Public light-wallet RPC

Light wallets (`z0-wallet --public-node URL`, the GUI's "Public node" setting) have no node of their own. A node operator serves them with a second RPC listener, off by default:

```
z0d --public-rpc 127.0.0.1:9940 --public-rpc-trust-proxy <data_dir> ...
```

1. It needs no token and answers only the light-wallet methods: `getinfo` (without peers), `getblockcount`, `getpaymentsuites`, `getstakesuites`, `getstakinginfo`, `getblocks`, `getstatements`, `getheaders`, `getstateproof`, `gethistoryproof`, `getanchors`, `getnotepath`, `getoriginpath`, `getpaymentcontext`, `getspendwitness`, `isspent`, `resolveaddress`, `getregistrybucket`, `gettxstatus`, `getbond`, `getbonds`, `getunbonds`, `getendedset`, `getvote`, `getfinality`, `getvotekeys`, `getvotetarget`, `getparticipation`, `getfreeregistration`, `submitpayment`, `submitbond`, `submitunbond`, `submitexit`, `submitattestation`, `submitvote`, `submitfreeregistration`. Everything else (mining, block and header submission, peers, mempool listing, evidence, anchoring) answers `method not available on the public RPC`. The token RPC is unchanged and stays on loopback.
2. Limits per client (IPv4 address, IPv6 /64): 8 requests in flight and a token bucket of 20 per second (burst 80). `getblocks` with statements costs 3, a witness path 4, `getspendwitness` 4 plus 4 per commitment, `getvotekeys` 5, `submitvote` 5 per vote (at most 8 votes a call), every other submission 30. The whole listener has a bucket of 1000 per second and at most 256 connections. Headers must arrive within 10 s and 16 KiB, bodies at 64 KiB/s at least. Only payments and stake transactions may send a body above 1 MiB, eight at a time, one per client and one per IPv6 /48, up to one payment of the chain's largest payment proof (main and test: 28 MiB of proof, about 57 MiB of hex). Answers are at most 24 MiB and must be read within 30 s plus 1 s per 32 KiB. Refusals: `429` (rate, in flight) or `503` (busy) with `Retry-After`, `413` (too large), `411`, `405`, `400`.
3. Flags: `--public-rpc addr:port`; `--public-rpc-trust-proxy` (the client address comes from `X-Forwarded-For` / `X-Real-IP`, only on loopback connections); `--public-rpc-max-request-mib N`; `--public-rpc-rate R` (tokens per second per client; burst 4 R, at least 40).
4. The listener speaks plain HTTP. For public use, bind it to loopback and put a TLS proxy in front. Add `--public-rpc-trust-proxy` with the proxy: without it, every client shares the proxy's address and its limits. The proxy headers are believed only on connections from loopback, so a remote client cannot pick its own address, and the last `X-Forwarded-For` entry is used (the one the proxy adds; whatever the client sent comes before it).

Caddy (automatic Let's Encrypt certificate; it sets `X-Forwarded-For` itself):

```
node.example.org {
    request_body {
        max_size 64MB
    }
    reverse_proxy 127.0.0.1:9940 {
        transport http {
            read_timeout 900s
        }
    }
}
```

nginx:

```
server {
    listen 443 ssl;
    server_name node.example.org;
    ssl_certificate     /etc/letsencrypt/live/node.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/node.example.org/privkey.pem;
    client_max_body_size 64m;
    location / {
        proxy_pass http://127.0.0.1:9940;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 900s;                          # submitpayment verifies the proof before it answers
    }
}
```

Open only 443 and the P2P port in the firewall; keep 9940 and the token RPC on loopback. Wallets list several public nodes and move to the next one when a node is down, busy or rate-limits. What a public node learns about its wallets: docs/wallet.md, "Light mode".

## 4. Denial-of-service limits

1. P2P messages: binary (peer protocol version 2), at most the block limit plus a margin of 16 MiB (main and test: 48 MiB), and 2 MiB before the peer's `Hello`. A larger message closes the connection, and so does one that does not decode exactly. Messages being read take at most 768 MiB of memory together (at least twice the message cap); a peer whose message would pass that is disconnected, and one that stalls after the first MiB of a message scores 25.
2. Inbound peers: 64 at once (`--max-inbound N`), 4 per address (IPv6 /64), 8 per /24 (IPv6 /48), counted before the handshake, and 16 handshakes in progress at once. Loopback is exempt from the per-address caps. When all slots are taken, a new connection replaces the least useful peer of the most crowded subnet: at any time if its own subnet then holds fewer peers than that one did, otherwise once per eviction interval. z0d takes no more inbound peers than its open file limit leaves room for beside the RPC, the store and outbound peers (the systemd unit sets `LimitNOFILE=65536`); a larger `--max-inbound` is lowered with a warning.
3. Per peer: a send queue of 1024 messages and twice the message cap in bytes; a peer that does not read is disconnected. Blocks served at 32 MiB/s, proofs verified at 4 MiB/s (above that, the transaction is dropped, not scored).
4. Misbehaviour score, decaying by 10 points a minute: an invalid proof 100 (25 when it references one of the last 6 blocks), an invalid block 50, a malformed message 50. At 100 the peer is disconnected and its address (on loopback, its identity) banned for 24 h. An address with three or more peers connected at once (a carrier NAT) is scored per identity, and banned as a whole once three of its identities are.
5. Mempool: 4 blocks of bytes (main: 128 MiB) and 1024 payments, the stake pool 4 blocks of bytes as well, ordered and evicted by fee per byte; a newcomer evicts only at a strictly higher rate. `--min-relay-fee N` refuses payments under N atoms per MiB before their proof is checked (default 0, the wallets' `zero` tier).
6. Proofs (payments and stakes) are verified without the node lock. Block bodies stay on disk; the node keeps only their offsets.
7. `getblocks`: token RPC 500 blocks, 256 MiB read, 64 MiB answered; public RPC 200 blocks, 32 MiB read, 24 MiB answered, one large answer per client at a time and charged by size. A clipped answer says `more: true`; wallets continue from the next height.
8. Block relay: a new block is announced by header, seal and 8-byte transaction ids. Nothing is forwarded or requested before the proof of work and the seal's anchors are checked; a copy whose seal fails is dropped unscored and the block can still arrive from another peer. A node rebuilds one announced block per peer at a time and answers requests for transactions or the full block only for the last 4 blocks it announced, at the block serving rate. A malformed announcement, request or answer counts as a malformed message.
9. Peer discovery: `GetAddr` answered once per inbound connection with at most 256 addresses; each source address may add 0.1 addresses per second after a burst of 1000, however often it reconnects. The address book keeps addresses never connected to in 128 buckets of 16 and those this node connected to in 64 buckets of 16, placed by a secret of the node; the addresses from one source group reach 8 buckets, a new one takes only the place of an entry that keeps failing, and the book holds at most 32 entries per /16 (IPv6 /32) and 2 per address. Outbound peers: one per group, at most 2 learned unconfirmed from one source group, never a banned one; dials show a new identity each time unless the peer is pinned. A node at its inbound limit that may not evict answers a node that said `Hello` and announced the address messages with up to 16 peers it connected to within a day, and closes (2 per second, 4 at once). Reachability checks: only outbound peers are asked, a dial-back counts only if this node saw that peer's handshake, and with `--advertise auto` the address is taken once the router reported it or helpers of two groups saw it. Dial-backs: one per connection, 1 per second.
10. Seeds can be pinned: `--seed host:port#<fingerprint>` (or `seeds` in `z0d.json`), where the fingerprint is the 64-hex-digit "P2P identity" line the seed's z0d prints at start (`<datadir>/p2p-identity`). A pinned seed that shows another identity is refused. The wallet's built-in node takes its seeds, pinned or not, from `Z0_SEED_NODES` (comma separated) when it is set.

## 5. When the tip does not move

`z0d status [--network main|test|dev] [data_dir] [rpc_addr]` asks the running node and prints
one screen. It reads `<data_dir>/rpc-token` and calls the RPC method `getstallreport` (same
facts as JSON). It changes nothing.

```
tip      height 41822  age 1260 s  final 41802  STALLED
peers    inbound 3  outbound 2
lane     sha256d  last block 1260 s ago at height 41822  every 90 s  work 71 bits  wait 0 s  LATE
lane     qpow     last block 1410 s ago at height 41819  every 90 s  work 38 bits  wait 0 s  LATE
lane     scrypt   last block 9800 s ago at height 41507  every 90 s  work 52 bits  wait 0 s  LATE
         last refused block 35 s ago: Anchor(Stale)
anchor   DGB      tip 24683612 age 1300 s (limit 7200 s)  waiting headers 0
anchor   DOGE     tip 6485094 age 9900 s (limit 7200 s)  waiting headers 0  STALE
         last refused header 12 s ago: Relay(AuxPow(Encoding))
why      scrypt: last block 9800 s ago, expected about every 90 s
why      DOGE: the feed's last header was refused (Relay(AuxPow(Encoding))); ...
```

What the lines mean:

| Line | Reading |
|---|---|
| `tip ... STALLED` | No lane produced a block within 10 of its spacings. `moving` otherwise. |
| `lane ... LATE` | This lane's last block is older than 10 spacings. One late lane with the others moving is a lane problem (its miners, its pool, its anchor chain), not a chain problem. |
| `every N s` | The lane's share of the block time: 30 s times the lanes mining. A lane without a block for 10 minutes does not count. |
| `wait N s` | The next block of the lane is not valid before N seconds from now. It must be later than the median of the last 11 blocks and 45 s after the lane's last block (30 s with one or two lanes mining). Nothing to do but wait. |
| `work N bits` | Difficulty of the lane's next block stamped within 600 s of the tip: 2^N hashes on average. A block stamped later is judged at its own time less 600 s, so every lane needs half the work for the next 10 minutes of silence, then half for each further minute. The chain restarts by itself and keeps the eased work. |
| `last refused block` | The reason this node gave for the last block of that lane it refused, from the pool or from a peer. |
| `anchor ... STALE` | The relayed tip of that parent chain is older than the limit. Blocks anchored to it are refused until newer headers are relayed. |
| `waiting headers N` | Headers the feed delivered that the next z0 blocks will relay. A block relays the chain's limit (64 DigiByte, 32 Dogecoin, 64 Quantus, 32 Litecoin) for every 30 s since its parent, at most 32 times the limit. |
| `last refused header` | The reason this node gave for the last header its feed delivered and it refused. |

Safe steps, in this order. None of them can change the chain.

1. Clock. `timedatectl` must show the clock synchronised. A node whose clock is behind refuses
   honest blocks as `Deferred`. One that is more than 300 s ahead mines blocks its peers defer.
2. Peers. With `outbound 0`, check the peers in `z0d.json` and the firewall. Compare `height`
   and `tip` of `getinfo` with a second node: equal tips mean the network is waiting for a
   block, different tips mean this node is cut off or on its own branch.
3. Parent nodes. For every `STALE` anchor check that the parent chain's own node is synced
   (`getblockchaininfo`) and that the pool can reach it. The pool feeds headers when it polls
   the parent node; restarting the pool (`systemctl restart z0-pool-*`) is safe and makes it
   feed again from the relayed tip.
4. Refused headers. `UnknownPrev`: the feed skipped a header. Restart the pool so it feeds from
   `tip_height + 1`. Anything that names `AuxPow`, `Encoding` or `ChainId` is a parent block
   this release cannot read: keep the header (`getblockheader <hash> false` on the parent node),
   report it, and expect that lane to stay down until a release reads it. The other lanes keep
   the chain moving.
5. Refused blocks. `Anchor(Stale)`, `Anchor(TipTooOld)` and `Anchor(UnknownAnchor)` follow
   from a stale or incomplete anchor view (steps 3 and 4).
   `TimeNotAfterMedian` or `FamilySpacing` mean the pool built on an old template: restart the
   pool. `WrongTarget` after a gap of more than 600 s means a miner changed the header time of
   the template. The target follows the header time then, so miners must not roll the time.
   `Treasury(...)` and `Anchor(Underpaid ...)` mean the parent coinbase the pool built does
   not pay the registry's script in full: check the pool's treasury configuration against
   `getanchorstate`.
6. Restarting z0d is safe at any time (it replays its stored blocks). It loses the waiting
   headers, which the pools feed again.

Do not delete the data directory, do not edit `genesis.json`, and do not run a node with a
different build to "get past" a block: a node that accepts what the others refuse is on its own
chain.

A full stall (no lane finds a block) needs no manual step as long as the parent nodes and the
pools keep running:

1. The pools keep feeding parent headers (`submitparentheaders`); the node pools them.
2. Each family's target eases with the time since its last block (10 min half life), so the
   first lane that finds a block after the silence does so at a lower difficulty.
3. That block relays, for every parent chain, up to `max_headers_per_block` per 30 s since its
   parent, at most 32 times that: 2,048 DigiByte (8.5 h), 1,024 Dogecoin (17 h), 1,024
   Litecoin (43 h) and 2,048 Quantus headers (6.8 h). The template does this by itself and anchors on the parent tip.
4. Blocks after it relay the rest, 64 / 32 / 32 / 64 headers per block.

Watch `z0d status` until `waiting headers` is zero and every lane is `moving`. A stall of all
lanes longer than about 19 hours (17 h of Dogecoin headers plus the 2 h tip age) leaves every parent tip out of reach of one block and more than
2 h older than any block a pool can stamp; that case is not handled by the shipped tools.
The recovery is tested in
`crates/z0-node/tests/anchoring.rs` (`an_anchored_lane_recovers_from_a_full_stall_by_itself`:
45 minutes and 3 hours, a Litecoin parent with a Dogecoin co-child).

## 6. Finality conflict

z0d raises the conflicting finality alarm when it sees two checkpoints that conflict and are
each justified or final: a quorum of valid votes in any block it is offered (also one it
refuses) for a checkpoint other than its own at or below its final slot, or at a slot that is
justified on its branch; or one slot justified with two ids on its own branch after a
reorganization. That needs keys holding at least a third of the stake to have signed both
sides (`docs/finality.md`). The chain must never split, so the node then stops:

- stderr: `z0d: FINALITY CONFLICT: slot ... is final here as ... and justified elsewhere as ...`;
- `z0d status`: `STALLED` and `why node: FINALITY CONFLICT at slot ...`;
- `getfinality`: `mode` is `conflict`, `conflict` holds slot, both ids, the other side's link,
  its weight and the denominator; `getstallreport`: `finality_conflict`, the same object;
- every block, from peers and pools, is held back (`FinalityConflict`), no template is given
  out, and nothing more becomes final. It keeps its first final checkpoint and its tip;
- the alarm is written to `<data_dir>/finality-conflict.json` and is still raised after a
  restart.

What the operator does:

1. Do not delete the data directory and do not restart with another build. Copy
   `finality-conflict.json`, `getfinality`, `getstallreport` and the node log.
2. Ask the other operators (the seed nodes first) for the same three. Compare `final_slot` and
   the checkpoint id at the conflict slot (`getcheckpoint {"slot": N}`). Nodes that agree with
   this one are on the same side.
3. Collect the evidence. The keys that signed both sides are in the two vote batches: submit
   `submitvoteevidence` for each pair on the side that is kept, so the double voters are
   ejected there.
4. The side to keep is the one with the earlier final checkpoint that every node agreed on
   before the conflict; the release notes of the fix name it. No node switches by itself.
5. When the release is out and the side is decided, stop z0d, remove
   `<data_dir>/finality-conflict.json` and start it again. A node on the wrong side is started
   from a fresh data directory synced from a node on the kept side.

The alarm is tested in `crates/z0-node/tests/finality.rs` (`checkpoint_finality_on_z0d`): a
second node with the same keys finalizes another root, and its vote block raises the alarm.

## 7. Dev networks

1. `z0d --network dev <dir>` creates `<dir>/network.json` with dev defaults on first start: network `z0-dev`, 60 s blocks, the dev emission schedule, no anchoring, deterministic development capability. Its keys are public. Dev coins have no value.
2. The devnet kit and `crates/z0-node/examples/dev_network_json.rs` write other dev parameters.
3. `z0d genesis --network dev --premine <capability> [--name z0-dev...] [--dev-option ...]` writes a dev `network.json` with mainnet rules. Dev options, each recorded in the file and printed at every start:
   1. `regtest-parents`: any valid anchoring registry instead of the approved set.
   2. `no-quantus-anchor`: QPoW seals need no Quantus anchor.
   3. `no-proof-suites`: no payment or stake suites.
   4. `native-stake`: native staking on revealed witnesses (NOT private; needs a z0d built with `dev-stake-native`).
4. Payout names (deterministic capabilities) exist only on networks named `z0-dev...`.
5. `dev-stake-native` and `test-hooks` are dev features. A main or test node refuses their configuration.

Regtest parents:

1. On Litecoin regtest, MWEB activation needs one pegin transaction to an MWEB address. Without it, mining stops with `bad-txns-vin-empty`. `getblocktemplate`'s `mweb` field is the body only: the submitted block needs a `0x01` presence byte before it.
2. Regtest parents burn through their halvings. When a parent coinbase reaches 0, z0 refuses the seals (`Treasury(EmptyCoinbase)`). Reset the regtest parent.
3. Run the Stratum pools with `--no-vardiff` on regtest parents: their difficulty is tiny, so vardiff's parent cap would pin miners to the minimum.
