# z0 deployment

This page is the procedure for initialising a `z0-main` network and for running dev networks. It does not record a run. The values that a public launch needs are listed in 3.6.

## 1. Networks

| Network | `z0d --network` | Parameters | Address prefix | Ports (RPC, P2P) |
|---|---|---|---|---|
| `z0-main` | `main` (the default) | `<data_dir>/genesis.json`, written once by `z0d genesis --network main` | `z01...` | 9930, 9931 |
| `z0-test` | `test` | `<data_dir>/genesis.json`, written by `z0d genesis --network test` | `z0t1...` | 19930, 19931 |
| dev (`z0-dev...` or any other name) | `dev` | `<data_dir>/network.json`, created with dev defaults on first start, or written by the devnet kit or `z0d genesis --network dev` | `z0dev1...` | 29930, 29931 |

Rules that hold for main and test (`z0_node::profile`):

1. z0d never creates or changes `genesis.json`. Without it, `z0d` refuses to start and names the command that creates it.
2. Every node of the network holds the identical `genesis.json`. Compare its SHA-256 and the `genesis_id` that `z0d genesis` prints.
3. z0d checks the file against the profile at every start. It refuses any other value for: the network name, emission v2, 30 s blocks (90 s per family, three families), the merged-mining id, the windows (`anchor_window` 1440, `payment_window` 480, `finality_depth` 20), checkpoint finality (K = 360, N = 5, 2/3, stake floor 1/10 of the supply and 16 bonds, rules on from height 2,880), anchoring from genesis with the approved chains and the treasury scripts of `crates/z0-node/src/anchoring.rs`, and the proof suites (payment suite `pa2-d2-pqzk` with the PA2-MAIN package, stake suite `sa2-pqzk` with the SA2-MAIN package).
4. Nothing a dev network may do is accepted: no dev option, no deterministic dev capability, no payout names, no native staking, no OpenVM verifier, no unset anchor checkpoint.

What is not final in this build, stated by z0d at start (`PROOF_NOTICE`): proofs are zero-knowledge with the `fork-pq128-zk-m5pre-k2-list4` parameter set (128 bits under the list-decoding bound of BCHKS25, not yet refereed; about 117 bits under refereed bounds), 1.5 to 2.8 MB each, one proof per transaction (no aggregation).

## 2. Hosts

The procedure assumes two hosts.

| Host | Role | z0 services |
|---|---|---|
| A | node, pools, parent-chain nodes | `z0d` (data `/var/lib/z0d`, RPC on 127.0.0.1:9930, P2P on 0.0.0.0:9931), the SHA256d and Scrypt Stratum pools, the QPoW pool (QUIC) |
| B | second node | `z0d`, same binary and the same `genesis.json` as A. It connects out to A, pinned to A's P2P identity |

Parent-chain nodes on A: DigiByte Core, Dogecoin Core and a Quantus node built with `patches/quantus/0001-z0-job-header.patch`. Their RPC credentials are in `/etc/z0/*-rpc.env` (root, mode 0600). The z0d RPC token is `/var/lib/z0d/rpc-token`. Source: `/opt/z0/src`. Binaries: `/opt/z0/bin`.

## 3. Mainnet (private) initialisation

This creates `z0-main` from block 0 on the two servers. The same steps, with the launch values of step 6, initialise the public network.

### 3.0 Build

1. Build from `git archive HEAD` of project, pool, payment-air and stake-air, so uncommitted work never reaches the build:
   `cargo build --release -p z0-node --features pqzk --bin z0d`, as `packaging/release/build.sh` does. A z0d built without `pqzk` refuses to start on main and test, because it cannot verify their suites. Build z0d on its own: built together with other packages it loses the feature.
2. Do not enable `dev-stake-native` or `test-hooks`. They are dev tooling. A main node refuses their configuration in any case.
3. Install the key packages `payment-suites/pa2-main` and `stake-suites/sa2-main` whose `manifest.txt` hashes equal `PA2_MAIN` and `SA2_MAIN` in `crates/z0-node/src/profile.rs`. They are exported from the `pqzk/` builds of payment-air (`export_keys d2 <dir> --maturity 20160 --note 3 <shapes>`) and stake-air (`export_keys --params 2880,20160 --note 3 --d2`). z0d refuses a package with another manifest. The test network takes `payment-suites/pa2-test` and `stake-suites/sa2-test` (`PA2_TEST`, `SA2_TEST`; `--maturity 2880`, `--params 2880,2880`).
4. Check on a scratch directory: `z0d genesis --network main --print ...` prints the parameters and the `genesis_id`, and `z0d <dir>` opens the directory.
5. Ask the binary what it is: `z0d capabilities` prints its features and the two key pins as JSON. A node for main has `"features":["pqzk"]` and `"main_proof_checking":true`. `z0d verify-proof payment|stake --bundle <dir> --input <prover input> --proof <file>` checks one proof offline under those pins. The release proof gate (release-tools, `scripts/proof-gate.sh`) runs both on the packaged node and refuses to release it otherwise.

### 3.1 Stop and archive the earlier chain (A and B)

1. `systemctl stop z0-sha-pool z0-scrypt-pool z0-qpow-pool z0-cpu-miner z0-cpu-miner-scrypt z0-cpu-miner-qpow z0d`
2. `mv /var/lib/z0d /var/lib/z0d-retired-$(date +%Y%m%d)`, and the same for each pool's data directory.
3. Copy `p2p-identity` into the new data directory, so B's pin of A stays valid.

### 3.2 Genesis wallets and `genesis.json` on A

1. Create the wallets first, because their capabilities go into the genesis:

```
DIR=$HOME/z0-main-wallets packaging/tools/init-wallets.sh z0-main
```

   The script creates seven wallets for chain `z0-main`: `launch-reserve` (the premine), `founder-1`, `founder-2`, `development` (the 10% fund), and one pool payout wallet per family (`pool-sha256d`, `pool-scrypt`, `pool-qpow`). Each gets a random passphrase file and its creation output, including the 24-word recovery phrase. Everything stays in the directory (mode 0700, files 0600), outside the repository. Never commit it.
2. The script prints the matching `z0d genesis` line. Run it from `/var/lib/z0d`, so the key paths resolve, and add `--genesis-time <now>` (and `--initial-hashrate` only to override a launch value, 3.4):

```
z0d genesis --network main --data-dir /var/lib/z0d \
  --premine <launch-reserve capability> --founder1 <...> --founder2 <...> --development <...> \
  --genesis-time <now> \
  --pa2-keys payment-suites/pa2-main --sa2-keys stake-suites/sa2-main \
  --anchoring /etc/z0/anchoring.json
```

3. Every value is required on main. A capability is bound to its chain id, so the wallets must be made with `--network z0-main`. The genesis tool refuses a capability of another chain and the deterministic dev capabilities.
4. `payment-suites/pa2-main` is the PA2 key package whose manifest starts with `maturity 20160`; `stake-suites/sa2-main` is the SA2 key package whose manifest starts with `params 2880 20160`. z0d refuses to start if either differs from the profile. The genesis tool checks the parameters and writes the manifest digests of both suites into `genesis.json`. The key directories are local paths; their digests are consensus.
5. The command writes `/var/lib/z0d/genesis.json` and prints `genesis_id ...`. Record the id in this file. Copy the identical `genesis.json` and the key directories (`payment-suites/`, `stake-suites/`) to B.

### 3.3 Anchoring file (`/etc/z0/anchoring.json`)

1. The file is `AnchoringPins` JSON with `required_from: 0` and exactly the approved chains (`parent-chains.md`), each with its treasury address:
   1. DigiByte, id 1: SHA256d and Scrypt lanes.
   2. Dogecoin, id 2: Scrypt, parent or co-child.
   3. Quantus, id 3: QPoW.
   4. Litecoin, id 4: Scrypt, parent only.
2. The profile check fixes the chain ids, the families, activation 0, the treasury scripts and each chain's own rules as in `approved_registry`: header format, difficulty rule, positions, BIP34 and subsidy. It refuses an unset checkpoint and `dev_qpow_unanchored`. Dev networks are not pinned.
3. The checkpoints and floors are genesis values taken from the headers of the parent nodes at initialisation time (parent-anchoring.md recipe). For the private run they are those of the parent nodes the servers run, which are regtest and dev chains. z0d cannot tell such a parent from the public chain: that is decided by the checkpoint in `genesis.json`. For the public launch these values must come from the public DigiByte, Dogecoin, Quantus and Litecoin chains (step 6).
4. The launch kit's `reset-a.sh` writes the file in its anchoring step (2), from read-only RPCs at the tip minus `PARENT_CONFIRMATIONS`. Only the checkpoints and floors are filled there; rules, caps and treasuries are those of `approved_registry`. Per chain:
   1. DigiByte: `getblockheader` of the checkpoint, the 60 headers below it and the last block of every algo.
   2. Dogecoin: the checkpoint and the 11 headers below it; floor 16 x the checkpoint target, at most `1e0fffff`.
   3. Quantus: the finalized head, its `CurrentDifficulty` and `LastBlockTime`.
   4. Litecoin: a synced Litecoin Core mainnet node at `LTC_RPC` with credentials in `LTC_RPC_FILE` (inputs.env; on A the pruned node at 127.0.0.1:9332 with `/etc/z0-anchor-tunnel/ltc.rpc`, only headers are read). The checkpoint and the 11 headers below it, plus the start of the retarget period the next retarget reads (next multiple of 2016 minus 2017; Litecoin looks back the full 2016 blocks). Floor 16 x the checkpoint target, at most `1e0fffff`. Rule `retarget` 2016 / 302400 / `1e0fffff` with `litecoin: true`; main and test refuse any other rule.
5. On regtest parents the pools pay the treasury scripts (P2WPKH for DigiByte, P2PKH for Dogecoin). The regtest address prefixes differ, but consensus checks the script.
6. Quantus pays only wormhole accounts. The treasury `qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD` is the wormhole account of the inner hash `0xf44839bda2b3ff14433c7f656ecfb28b59d28b31a1fb5b0d603b72a143cb6f7b`, and every QPoW miner runs its Quantus node with `--rewards-inner-hash 0xf44839bda2b3ff14433c7f656ecfb28b59d28b31a1fb5b0d603b72a143cb6f7b`. `genesis.json` carries that inner hash as `quantus_rewards_preimage`, and `getregistry` shows it to the pools.

### 3.4 Pools for 30 s blocks

1. The chain targets 30 s overall and each family 30 s times the families mining (90 s with all three). Each family's difficulty follows its own time schedule with a 10 min half life (`asert_half_life: 600` in `genesis.json`) near the level it last settled at, and a 60 s half life once it is more than 10 minutes of schedule away from it; the level follows over about an hour. A family without a block for 10 minutes no longer counts and the other families share the 30 s between them, so the chain keeps its pace when one or two families stop. Two blocks of one family are at least 45 s apart in header time while all three mine (`family_min_spacing: 45`, 30 s with fewer families). A header time may run at most 5 min ahead of a node's clock (`future_limit: 300`), so keep every node and pool host on NTP: a node whose clock is more than 5 min behind defers new blocks until it catches up. The profile check fixes these values.
2. Start near the real hashrate. Main and test start from `rules::LAUNCH_HASHRATE` in `crates/z0-node/src/profile.rs`: four times the test network's measured rate, sha256d 104 TH/s, qpow 700 MH/s, scrypt 1.124 GH/s. To override a family, measure it on the pools just before the launch and pass it to `z0d genesis`:

   ```
   --initial-hashrate sha256d=<H/s> --initial-hashrate qpow=<H/s> --initial-hashrate scrypt=<H/s>
   ```

   The genesis tool writes `initial_targets` (32-byte big-endian hex per family), the target at which that hashrate finds one block per 90 s. On a dev network a family without the option keeps 2^`--target-bits` (default 2^236). Main and test default to `rules::LAUNCH_HASHRATE` for any family without the option. The targets are part of the genesis id. Measure well, though a wrong start is no longer costly: in the simulation a start 1000x too hard is back to 30 s blocks in about 40 minutes and a start 2000x too easy in about 20 minutes, each with 99 to 101 % of the first day's blocks. A start too easy is held by the 45 s family spacing: at most about 20 blocks of one family in the first 10 minutes (`crates/z0-mining/tests/difficulty_sim.rs`).
3. Set each pool's share difficulty to its family target.
4. Every pool's z0 payout is a z0 address (`z01...`) or capability hex made for `z0-main`. Payout names do not exist on main.
5. Pools build anchored templates: they relay parent headers into z0d (`submitparentheaders`) and carry the anchors in their seals.
6. Start order: z0d on A, z0d on B, then the pools. `z0d` without `--network` runs main.

### 3.5 What to verify after the start

1. Both nodes print the same `genesis` id and `network z0-main (main)`.
2. `getsupply` shows the premine of 1,890,000 Z0 at height 0.
3. Blocks of all three families extend the chain, each with a valid anchor.
4. A wallet created with `--network z0-main` finds the premine after scanning from height 0 (`getblocks` from 0 carries the premine opening). The premine is an ordinary origin and has no maturity.
5. Mined rewards mature after 20,160 blocks (one week). Checkpoint finality has no start height. Until bonds register session keys, at least 16 bonds are eligible and a tenth of the supply is eligible stake, nothing is final: the chain runs on most work and `getfinality` reports mode `none`.

### 3.6 Values that change for the public launch

The public network is a new `z0d genesis --network main` run with the same binaries. These genesis values change:

1. The launch-reserve, founder and development capabilities: from wallets created offline for `z0-main`.
2. The anchor checkpoints and floors: from the public parent chains.
3. The genesis time and the initial targets: from measured hashrate shortly before launch.
4. The seed nodes and their P2P identities. Seeds and other public nodes listen on a public address (`0.0.0.0:9931`); z0d then advertises its address on its own once a peer has dialed it back (`--advertise auto`, the default for a public listen address; `--advertise host:port` names the address). Wallets get the seeds as `--seed` and leave them once they have other peers.

Open before a public launch (`known-limitations.md`): multi-signature treasury keys per parent chain (the addresses in the source are single-key), signed and independently reproduced releases, seed nodes with pinned identities.

## 4. Dev networks

1. `z0d --network dev <dir>` creates `<dir>/network.json` with dev defaults on first start: network `z0-dev`, 60 s blocks, the dev emission schedule, no anchoring, deterministic development capability. Its keys are public. Dev coins have no value.
2. The devnet kit and `crates/z0-node/examples/dev_network_json.rs` write other dev parameters.
3. `z0d genesis --network dev --premine <capability> [--name z0-dev...] [--dev-option ...]` writes a dev `network.json` with mainnet rules. Dev options, each recorded in the file and printed at every start:
   1. `regtest-parents`: any valid anchoring registry instead of the approved set.
   2. `no-quantus-anchor`: QPoW seals need no Quantus anchor.
   3. `no-proof-suites`: no payment or stake suites.
   4. `native-stake`: native staking on revealed witnesses (NOT private; needs a z0d built with `dev-stake-native`).
4. Payout names (deterministic capabilities) exist only on networks named `z0-dev...`.

## 5. Operations notes

1. On regtest, Litecoin MWEB activation needs one pegin transaction to an MWEB address. Without it, mining stops with `bad-txns-vin-empty`. `getblocktemplate`'s `mweb` field is the body only: the submitted block needs a `0x01` presence byte before it.
2. Regtest parents burn through their halvings. When a parent coinbase reaches 0, z0 refuses the seals (`Treasury(EmptyCoinbase)`). Reset the regtest parent.
3. The pools have a systemd drop-in `retry.conf` (`Restart=always`, `RestartSec=10`, no start limit), so they survive a z0d restart.
4. When staging a new build directory by copying an old one, touch the source files after extracting. Otherwise cargo keeps the old compiled crates.
5. The Stratum pools run `--no-vardiff` on regtest parents: their difficulty is tiny, so vardiff's parent cap would pin miners to the minimum.

## 5a. Public light-wallet RPC

Light wallets (`z0-wallet --public-node URL`, the GUI's "Public node" setting) have no node of their own. A node operator serves them with a second RPC listener, off by default:

```
z0d --public-rpc 127.0.0.1:9940 --public-rpc-trust-proxy <data_dir> ...
```

1. It needs no token and answers only the light-wallet methods: `getinfo` (without peers), `getblockcount`, `getpaymentsuites`, `getstakesuites`, `getstakinginfo`, `getblocks`, `getheaders`, `getanchors`, `getnotepath`, `getoriginpath`, `getpaymentcontext`, `getspendwitness`, `isspent`, `resolveaddress`, `getregistrybucket`, `gettxstatus`, `getbond`, `getbonds`, `submitpayment`. Everything else (mining, block and header submission, peers, mempool listing, staking and vote submission, finality, anchoring) answers `method not available on the public RPC`. The token RPC is unchanged and stays on loopback.
2. Limits per client (IPv4 address, IPv6 /64): 8 requests in flight and a token bucket of 20 per second (burst 80). `getblocks` with statements costs 3, a witness path 4, `getspendwitness` 4 plus 4 per commitment, `submitpayment` 30. The whole listener has a bucket of 1000 per second and at most 256 connections. Headers must arrive within 10 s and 16 KiB, bodies at 64 KiB/s at least. Only `submitpayment` may send a body above 1 MiB, two at a time, up to one payment of the chain's largest payment proof (main and test: 28 MiB of proof, about 57 MiB of hex). Answers are at most 24 MiB. Refusals: `429` (rate, in flight) or `503` (busy) with `Retry-After`, `413` (too large), `411`, `405`, `400`.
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

## 5b. Denial-of-service limits

1. P2P messages: binary (peer protocol version 2), at most the block limit plus a margin of 16 MiB (main and test: 48 MiB), and 2 MiB before the peer's `Hello`. A larger message closes the connection, and so does one that does not decode exactly. Messages being read take at most 768 MiB of memory together (at least twice the message cap); a peer whose message would pass that is disconnected, and one that stalls after the first MiB of a message scores 25.
2. Inbound peers: 64 at once (`--max-inbound N`), 4 per address (IPv6 /64), 8 per /24 (IPv6 /48), counted before the handshake, and 16 handshakes in progress at once. Loopback is exempt from the per-address caps. When all slots are taken, a new connection replaces the least useful peer of the most crowded subnet: at any time if its own subnet then holds fewer peers than that one did, otherwise once per eviction interval.
3. Per peer: a send queue of 1024 messages and twice the message cap in bytes; a peer that does not read is disconnected. Blocks served at 32 MiB/s, proofs verified at 4 MiB/s (above that, the transaction is dropped, not scored).
4. Misbehaviour score, decaying by 10 points a minute: an invalid proof 100 (25 when it references one of the last 6 blocks), an invalid block 50, a malformed message 50. At 100 the peer is disconnected and its address (on loopback, its identity) banned for 24 h. An address with three or more peers connected at once (a carrier NAT) is scored per identity, and banned as a whole once three of its identities are.
5. Mempool: 4 blocks of bytes (main: 128 MiB) and 1024 payments, the stake pool 4 blocks of bytes as well, ordered and evicted by fee per byte; a newcomer evicts only at a strictly higher rate. `--min-relay-fee N` refuses payments under N atoms per MiB before their proof is checked (default 0, the wallets' `zero` tier).
6. Proofs (payments and stakes) are verified without the node lock. Block bodies stay on disk; the node keeps only their offsets.
7. `getblocks`: token RPC 500 blocks, 256 MiB read, 64 MiB answered; public RPC 200 blocks, 32 MiB read, 24 MiB answered, one large answer per client at a time and charged by size. A clipped answer says `more: true`; wallets continue from the next height.
8. Block relay: a new block is announced by header, seal and 8-byte transaction ids. Nothing is forwarded or requested before the proof of work and the seal's anchors are checked; a copy whose seal fails is dropped unscored and the block can still arrive from another peer. A node rebuilds one announced block per peer at a time and answers requests for transactions or the full block only for the last 4 blocks it announced, at the block serving rate. A malformed announcement, request or answer counts as a malformed message.
9. Peer discovery: `GetAddr` answered once per inbound connection with at most 256 addresses; each source address may add 0.1 addresses per second after a burst of 1000, however often it reconnects. The address book keeps addresses never connected to in 128 buckets of 16 and those this node connected to in 64 buckets of 16, placed by a secret of the node; the addresses from one source group reach 8 buckets, a new one takes only the place of an entry that keeps failing, and the book holds at most 32 entries per /16 (IPv6 /32) and 2 per address. Outbound peers: one per group, at most 2 learned unconfirmed from one source group, never a banned one; dials show a new identity each time unless the peer is pinned. A node at its inbound limit that may not evict answers a node that said `Hello` and announced the address messages with up to 16 peers it connected to within a day, and closes (2 per second, 4 at once). Reachability checks: only outbound peers are asked, a dial-back counts only if this node saw that peer's handshake, and with `--advertise auto` the address is taken once the router reported it or helpers of two groups saw it. Dial-backs: one per connection, 1 per second.
10. Seeds can be pinned: `--seed host:port#<fingerprint>` (or `seeds` in `z0d.json`), where the fingerprint is the 64-hex-digit "P2P identity" line the seed's z0d prints at start (`<datadir>/p2p-identity`). A pinned seed that shows another identity is refused. The wallet's built-in node takes its seeds, pinned or not, from `Z0_SEED_NODES` (comma separated) when it is set.

## 5c. When the tip does not move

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
2 h older than any block a pool can stamp; that case is not handled by the shipped tools
(`docs/known-limitations.md` row 2.9). The recovery is rehearsed in
`crates/z0-node/tests/anchoring.rs` (`an_anchored_lane_recovers_from_a_full_stall_by_itself`:
45 minutes and 3 hours, a Litecoin parent with a Dogecoin co-child).

## 5d. Finality conflict

z0d raises the conflicting finality alarm when it sees two checkpoints that conflict and are
each justified or final: a quorum of valid votes in any block it is offered (also one it
refuses) for a checkpoint other than its own at or below its final slot, or at a slot that is
justified on its branch; or one slot justified with two ids on its own branch after a
reorganization. That needs keys holding at least a third of the stake to have signed both
sides (`docs/finality-design.md` 2.4). The chain must never split, so the node then stops:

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

## 6. Not yet

1. Public Stratum for real ASICs: needs TLS or at least a firewall decision, plus vardiff.
2. Public parent chains on the servers: they need disk and a long sync.
3. Seed nodes over three or more providers and a `.onion` seed.
