# z0 explorer

`crates/z0-explorer` is a small web server over one z0d node. It shows what the chain publishes and nothing else: blocks, rewards, supply, mining, staking and finality. Payments are private, and the explorer never suggests otherwise.

Run it next to an archival node:

```
z0-explorer --node http://127.0.0.1:9930 --token-file z0-data/rpc-token \
            --listen 127.0.0.1:9950 --history-file z0-data/explorer-history.jsonl
```

The node's RPC token stays in the explorer process. Bind to localhost (the default) or put it behind a reverse proxy.

## Design

- **Server-rendered.** Every page is complete HTML with inline CSS and inline SVG charts. There are no scripts, no external fonts, no CDNs and no trackers. The response headers set `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; ...`, so a browser would refuse them anyway.
- **Pill navigation** at the top, as in the wallet: Home * Blocks * Mining * Staking * Supply * Treasury * Network * API. The search box is on every page.
- **One model per page.** Each page is rendered from a JSON model (`src/model.rs`) by a pure function (`src/html.rs`). `/api/page/<name>` serves the same model, so everything shown is in the API and the page cannot show something the API does not have.
- **Profile badge** on every page: MAINNET, TESTNET or DEV, with a line saying that coins have no value on test and dev networks.
- **Missing data is shown as missing.** A figure the node does not report is "not reported", a chart hour before the history starts is drawn as "no data". Nothing is estimated silently.
- The visual design is plain. The earlier single-page explorer stays at `/classic`.

## Public and private

| Shown (public by design) | Never shown (does not exist in public data) |
|---|---|
| Block header fields, algorithm, size, time | Payment amounts |
| Reward outputs: role, amount, recipient address, note commitment | Payment senders |
| Supply: issued by role, burned, cap, staking budget | Payment recipients |
| Per payment: id, fee, statement and proof size, reference height, nullifiers, output commitments | Balances of any address |
| Bond registry: denomination, term, status; attestation tallies; checkpoints | Who owns a bond or who attested |
| Parent-chain treasury scripts and addresses | |

Rules the pages follow:

1. A payment row has the columns the chain publishes. Where a reader would expect "amount" or "to", the page says **private**, and the footer of every page says why.
2. There is no address page and no address search. A search for an address answers that payments are private and cannot be searched.
3. Reward notes are public (docs/privacy.md, "Public by design"), so miner, development, founder and premine recipients are shown with amounts. The staking budget of a block is shown as a figure, marked "not an output": it is paid later by private claims.
4. A `z0pay1...` payment proof pasted into the search box is verified against the node and shows the one note its holder chose to reveal.
5. The history file holds only public block data (heights, ids, times, counts, payment ids).

## Pages

| Page | Path | Shows |
|---|---|---|
| Home | `/` | Network pulse: height; finalized height and how far behind the tip; block time (actual over the last 100 blocks and 24 h, against the target); total staked (eligible bonded weight) and the APR estimate; circulating, issued and cap supply; burned; countdown to the next reward reduction; mempool size. Mining by algorithm (blocks in 24 h and 1 h, share, spacing against target, hashrate, difficulty). Charts: blocks per hour by algorithm (48 h), transactions per day (14 d, counts only). Latest blocks; latest private payments (id, block, time). Refreshes every 30 s. |
| Blocks | `/blocks?from=H&count=N` | Newest first: height, id, time, algorithm, miner reward, payment and stake transaction counts, fees, size, finality state (final / justified / pending). |
| Block | `/block/<height or id>` | Height, id, parent, time, algorithm, anchor chain and parent block (when the node reports it), finality state and confirmations, size, proof suites accepted at that height. Reward outputs with roles: miner, treasury (the development share), claim, founder, premine; a role this explorer does not know shows the name the node gives it; the staking budget as a figure. Payments with public facts only: id, fee, proof suite (when reported), statement and proof size, input and output counts, reference height. Stake transactions: kind, proof suite and sizes. |
| Transaction | `/tx/<hex>` | A payment id (block, status, fee, sizes, nullifiers, commitments), a pending payment, an output commitment or a nullifier. |
| Mining | `/mining` | Per-algorithm statistics; charts: blocks per hour by algorithm, hashrate by algorithm (when targets are reported), seconds between the last 120 blocks. Anchor chains (DigiByte, Dogecoin, Quantus): tip height, hash and time, health (fresh / stale / no relayed tip / inactive), next bits, pooled headers. |
| Staking | `/staking` | Eligible and bonded weight; bonds by denomination and status; epoch and position in it; APR estimate; attestations per epoch with participation (from each epoch's eligible weight; the open window only on an older z0d); open staking budgets and claims; finality: mode, justified and final slots and heights, voting keys and weight of the key period, recent checkpoints with their vote links (weight of total, quorum), key registration windows. |
| Supply | `/supply` | Circulating, issued, cap, burned, reserved staking budget, the supply consistency check. Burns: burn outputs and registration burns as separate subtotals, the burn address, the burn list (amount, kind, block, payment id). Issued by role: miners, stakers (claims), development, premine, founders. The emission schedule chart (scheduled against issued, 30 years) and the next twelve subsidy periods with the 60 / 30 / 10 split. |
| Treasury | `/treasury` | The parent-chain treasury of each anchor chain from the registry: output script, the address it encodes, the treasury share. Burns: burned supply, burn outputs and registration burns as separate subtotals, burned fees, the burn address and the burn list (amount, kind, block, payment id). The revenue feed is a placeholder until the pool's public revenue log exists. |
| Pools | `/pools` | The pools of `pool-share.json` (section Pool share): name or address, blocks this week, parent blocks still waiting, matured treasury revenue per parent coin (DGB, DOGE, LTC, QTC), the share due this week and the payouts so far. |
| Pool | `/pool/<payout address>` | One listed pool: weekly totals (blocks, revenue per coin, share due, payouts with their transaction linked to the coin's explorer), then its blocks (height, algorithm, parent coin and hash, status matured, waiting or orphaned, treasury amount, share). `/api/page/pool/<payout address>` is the JSON download. |
| Network | `/network` | Network name and profile badge, chain id, node version and peers (when reported), protocol version, genesis time, the rules of the profile (block time, epoch, maturity, finality, anchoring), payment and stake proof suites with activation and sunset heights. |
| API | `/api` | The documentation of every `/api/...` endpoint, by group (network pulse, blocks, mining, staking and finality, supply, treasury, network, search): parameters with defaults and limits, a curl line, and an example response; pagination, rate limits, units, errors, and what is private and never exposed. `/api/docs` serves the same as JSON. |

Search accepts a height, a block id, a payment id, a note commitment, a nullifier or a `z0pay1...` proof.

## API documentation

The API page is generated from one list, `API_DOCS` in `src/lib.rs` (path, summary, parameters, example request). The example response of each endpoint is not written by hand: when the page is rendered, the explorer answers the example request with its own handler and shows the answer shortened (`abridge`: a list keeps its first entry, every object key stays). So the examples always have the shape the handlers return on that network, and an endpoint the node cannot answer (for example `getcheckpoint` on a network without staking checkpoints) says so instead of showing an invented example. `tests/pages.rs` checks that every documented example equals the abridged real answer, key path by key path, on both profiles, and that example requests use documented parameters only.

- **Pagination:** blocks are newest first with `from` and `count` (at most 100); `older_from` of one answer is `from` of the next. Bonds and development receipts are index based (`from`, `count` at most 1000).
- **Rate limits:** the explorer has none of its own and answers one request at a time. A public instance needs a reverse proxy that limits and caches; data changes once per block and the history store follows the node every 10 s.
- **Errors:** `{"error": "..."}` with status 400 (bad request, unknown path), 502 (the node did not answer) or 405 (not GET).

## Data sources

| Source | Used for |
|---|---|
| z0d `getinfo` | height, tip, finalized height, network, chain id, mempool count, windows, version, profile, peers, family names |
| `getblocksummary`, `getblockinfo` | block list and detail; the history store |
| `getsupply`, `getissuance` | supply by role, burned, cap, the emission profile name, issuance history |
| `getstakinginfo`, `getbonds` | epoch, eligible weight, budgets, tallies with each epoch's eligible weight; bonds by denomination |
| `getfinality`, `getcheckpoint` | finality mode, justified and final heights, checkpoints, registrations |
| `getpaymentsuites`, `getstakesuites` | proof suites and activation heights |
| `getanchorstate` | anchor chains: tips, health, treasury scripts |
| `getmempool`, `gettxstatus` | mempool size and ids; commitments, nullifiers and payment ids |
| `getburns` | burn list: burn outputs and registration burns, with their totals |
| `getpoolshare`, `resolveaddress` | pool share pages: each block's pool and parent blocks with their treasury amounts, the long address of a short payout address |
| `getregistry` | treasuries and anchor chains in force, the governance key set, pending registry updates with their countdown, update history |
| `z0-core` `EmissionParams` (compiled in, selected by `getsupply.emission`) | block time target, reduction countdown, schedule chart, staking budget per block, epoch length |
| History store | 24 h figures, charts, payment id search |

All calls are read-only. The explorer never calls a submit method, a wallet witness method or `getblocktemplate`.

### History store

A background thread follows the node every 10 s (`Explorer::sync`):

- one line per best-chain block (height, id, time, algorithm, counts, size, fees, payment ids, target when reported), starting 6,000 blocks below the tip at first start;
- one snapshot every 5 minutes (height, finalized height, mempool, eligible weight, bond count, issued, burned);
- a reorg is detected by comparing the stored tip id with the node's, and the store rewinds.

With `--history-file` it is a JSON lines file, replayed and compacted at start (at most 120,000 blocks and 20,000 snapshots). Without it the history is in memory only. SQLite is not used: it is not among the workspace's dependencies.

### Derived figures

- **Block time:** differences of block times in the history.
- **Blocks per algorithm, spacing:** counted from the history over the last 24 h (or the part of it the history covers, which the page then says).
- **Hashrate and difficulty:** difficulty is the expected number of hashes per block, `2^256 / (target + 1)`; hashrate is the sum of that over an algorithm's blocks divided by the time span. Both need the block target (see below).
- **APR estimate:** `staking budget per block x blocks per year / eligible weight`. It is what a bond earns if it attests in every epoch at today's subsidy and weight. The page states this.
- **Reward reduction:** from the emission profile; on mainnet rules the reset to 8.92 Z0 at height 72,000, then -1/75 every 87,600 blocks, first at height 159,600.
- **Treasury address:** the registry script encoded as the parent chain's address (P2PKH, P2SH, P2WPKH, P2WSH for DigiByte and Dogecoin). The script is authoritative; an unknown form is shown as the script only.

## Pool share

The explorer can list pools with the parent chain revenue their z0 blocks brought to the treasury (docs/POOL-OPERATORS.md section 15). With `--pool-share pool-share.json` the explorer lists the pools of that file. Without it the Pools page is empty.

```
{
  "share_bps": 100,
  "weeks": 4,
  "explorers": {"QTC": "https://<quantus explorer>/tx/{txid}"},
  "decimals": {"QTC": 12},
  "status_file": "pool-status.json",
  "pools": [
    {"name": "Example Pool", "address": "z01...", "paid": [
      {"week": "2026-12-07", "coin": "DGB", "amount": 150000000, "txid": "..."}
    ]}
  ]
}
```

1. `pools`: the pools shown, in this order. `address` is the pool's payout address, short or long. `name` is optional. The pool page is `/pool/<address>` in either form.
2. `paid`: one entry per payout. `week` is the Monday (UTC) that starts the week paid, `coin` is `DGB`, `DOGE`, `LTC` or `QTC`, `amount` is in the coin's base units, `txid` is the payout transaction (letters and digits).
3. `share_bps`: a share in basis points, default 0. The share is `floor(treasury * share_bps / 10000)` per pool, week and coin.
4. `weeks`: how many weeks the pool pages cover, default 4, at most 52.
5. `explorers`: the transaction link of each coin, with `{txid}`. Defaults: DigiByte `https://digiexplorer.info/tx/{txid}`, Dogecoin `https://dogechain.info/tx/{txid}`. Litecoin and Quantus payouts show the txid without a link unless an explorer URL is configured.
6. `decimals`: base unit decimals per coin. Defaults: DGB 8, DOGE 8, LTC 8, QTC 12.
7. `status_file`: the parent block status written by `scripts/pool-share.sh --status-out`, relative to `pool-share.json`. `--pool-status FILE` on the command line takes its place.

Weeks start Monday 00:00 UTC and a block belongs to the week of its header time. The explorer reads `getpoolshare` for the covered weeks in the background and reads the last 100 blocks again on every pass, so a reorganization replaces the rows it changed.

The explorer has no parent chain nodes. The status of each parent block comes from the status file, read again whenever it changes:

1. `matured`: on its main chain with enough confirmations (DGB 100, DOGE 240, LTC 100) or finalized (QTC). Only these count in the treasury columns and the share due.
2. `waiting`: not yet mature, shown with its confirmations, or not in the status file yet.
3. `orphaned`: no longer on its main chain. It counts nowhere.

Without a status file every parent block is `waiting` and nothing is due. A Quantus block's reward is not in z0 data. It comes from the status file when the script was given `QTC_AMOUNT_CMD`, else it shows as "from node". The page footer shows when the parent chains were last checked.

### Status timer

The script runs next to the explorer with its own parent nodes (or the pool's) and rewrites the file in place. Parent blocks matured in an earlier file are not asked again.

```
# /etc/systemd/system/z0-pool-status.service
[Service]
Type=oneshot
User=z0
ExecStart=/bin/bash /opt/z0/scripts/pool-share.sh --token-file /var/lib/z0/rpc-token --days 35 \
  --dgb http://127.0.0.1:14022 --dgb-cookie FILE --doge http://127.0.0.1:22555 --doge-cookie FILE \
  --ltc http://127.0.0.1:9332 --ltc-cookie FILE \
  --qtc http://127.0.0.1:9944 --status-out /var/lib/z0-explorer/pool-status.json

# /etc/systemd/system/z0-pool-status.timer
[Timer]
OnBootSec=2min
OnUnitActiveSec=10min
[Install]
WantedBy=timers.target
```

Enable it with `systemctl enable --now z0-pool-status.timer`. `--days` should cover the weeks shown (`weeks` times 7, plus a few days). Status file format:

```
{"updated": 1796515200, "share_bps": 100, "parents": {
  "<parent hash>": {"chain": "DGB", "status": "waiting", "confirmations": 37, "maturity": 100, "amount": 2770000000},
  "<parent hash>": {"chain": "QTC", "status": "matured", "finalized": true, "amount": 3000000000000}
}}
```

## Treasury balances

With `--treasury-balances FILE` the Treasury page shows the balance of each parent chain treasury address and the age of the figures. The file comes from `scripts/treasury-balances.py`, run every 10 minutes by a timer:

```
scripts/treasury-balances.py --qtc-rpc http://127.0.0.1:9945 > balances.json.tmp && mv balances.json.tmp balances.json
```

DigiByte, Litecoin and Dogecoin balances come from public block explorers, Quantus from a local Quantus node. The file is read on every request; figures older than two hours are not shown. Without the option the column is left out.

## Node fields the explorer uses

z0d reports these since the explorer fields were added. The explorer reads each one optionally, so it still works against an older z0d and then shows "not reported" for it:

| Field | Where | Used for |
|---|---|---|
| `target_hex` (big-endian, as `getblocktemplate`) per block | `getblocksummary`, `getblockinfo` | hashrate and difficulty per algorithm, the hashrate chart |
| `anchors`: `[{chain, chain_name, kind, parent_hash, parent_height}]` per block, from the seal's anchor list (`kind` "parent", "cochild" or "vacant"; `parent_hash` in the byte order of `getanchorstate` `tip_hash`; `parent_height` null when that header is not relayed; a vacant anchor has no parent block, both null) | `getblockinfo` | "anchor chain and parent block" on the block page; a vacant anchor shows as "vacant" |
| `proof_suite` per payment and per stake transaction | `getblockinfo` | proof suites used by a block |
| `version` (crate version plus `git describe` of the build when known) and `profile` (main / test / dev) | `getinfo` | node version; the profile badge (derived from the network and emission names on an older z0d) |
| `peers`: `{count, inbound, outbound}` (null when the RPC has no P2P network); `getpeerinfo` lists directions, with the configured address of outbound peers only | `getinfo`, `getpeerinfo` | Network page |
| `family_names` next to `family_blocks` | `getinfo` | blocks per algorithm since genesis (Mining) |
| `block_target_seconds`, `active_families` and `family_spacing_seconds` (per family, in `family_names` order) | `getinfo` | "Block time target" and the spacing per algorithm (Network, Mining) |
| Lookup of a payment by id: `gettxstatus {id}` (best chain through the node's payment index, or the mempool) | `gettxstatus` | payment search beyond the history window |
| `epoch_blocks`, `epoch` and the attestation window from the emission profile (1440 dev, 2880 main) | `getstakinginfo` | epoch figures (an older z0d reports the dev epoch on every profile; the explorer uses the profile's value) |
| `eligible_weight` per tally; `getepochinfo {epoch}` for one epoch (heights, checkpoint, eligible weight, tally, participation) | `getstakinginfo`, `getepochinfo` | participation of past epochs. The bond registry only grows, so a past epoch's eligible weight is exact; no extra history is kept |
| `burned`, `outputs`, `registrations`, `fees`, `count`, `burn_address` and the list `burns` (`height`, `payment_id`, `kind`, `amount`, `final`); `supported` is false on a network with note version 2 | `getburns` | Burns on the Supply and Treasury pages: the list, and outputs, registrations and fee floors as separate subtotals |
| `governance`, `treasury`, `anchor_chains`, `pending` and `history` | `getregistry` | Treasury and Network pages: treasuries in force, scheduled changes, past changes |
| `circulating` and `burn_address` | `getsupply` | circulating supply (issued minus burned) on Home and Supply; the burn address on Supply |

## Still missing

| Wanted | Where | Needed for |
|---|---|---|
| The pool's public revenue log | `z0-revenue-indexer` | the Treasury revenue feed |
| Quantus treasury as an SS58 address | registry | the Treasury page shows its script only |

## Tests

- `tests/pages.rs`: the pool share pages from a `pool-share.json` and a status file (listed pools only, matured, waiting and orphaned rows, a rewritten status file, weekly totals and payouts, block rows, either address form, a reorganization, refused configs); every page against a fake z0d (`tests/fake/mod.rs`) on a dev profile and a mainnet-rules profile; badges for main, test and dev; the history store following new blocks, a reorg and a restart; search; the API documentation against the handlers; hashrate when targets are reported; a newer z0d with every node field above (nothing left "not reported"), and an older one without them; a node that is down.
- `tests/smoke.rs`: the JSON API and the pages against an embedded real node.
- Unit tests: formatting, charts, address encodings, schedule figures, the history file.
