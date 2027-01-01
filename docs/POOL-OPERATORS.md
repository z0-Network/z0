# z0 pool operator integration guide

Reference for mining pools that integrate z0. It covers the node RPC a pool uses, the parent header feed, the seal formats, the treasury rule, payouts in the block reward, block timing and the checks before going live. Values are those of `z0-main`; `z0-test` differs only where stated.

Related documents:

- `parent-anchoring.md`: design of the anchor rules (R1 to R5) and the relay.
- `parent-chains.md`: parent chain facts and the AuxPoW format.
- `deployment.md`: running z0d, network parameters, `z0d status` (section 5), finality conflict (section 6).
- `finality.md`, `exchanges.md`: finality and the rest of the node API.
- `short-addresses.md`: the address registry.
- The reference pool's `docs/unified-pool.md`: Stratum lanes, accounting and payouts of the reference implementation.

## 1. Overview

### 1.1 Proof families

One `z0d` serves three proof families. Each family has its own target (section 11).

| Family | RPC name | Work function | Seal | Parent chains |
|---|---|---|---|---|
| SHA256d | `sha256d` | SHA256d of an 80-byte parent header | AuxPoW | DigiByte (SHA256d algo) |
| Scrypt | `scrypt` | scrypt(N=1024, r=1, p=1) of an 80-byte parent header | AuxPoW | DigiByte (Scrypt algo), Litecoin, Dogecoin; Dogecoin also as co-child |
| QPoW | `qpow` | QPoW (Poseidon2 over pre-hash and 64-byte nonce) | Quantus header and nonce | Quantus |

### 1.2 Anchor registry

Every seal names at least one anchor: a recent block of a registered parent chain. The registry is part of the genesis and `getanchorstate` returns it.

| Id | Chain | Families | Positions | `freshness_n` | `max_tip_age` | `max_headers_per_block` | BIP34 | Treasury floor (subsidy) |
|---|---|---|---|---|---|---|---|---|
| 1 | DigiByte (DGB) | sha256d, scrypt | parent | 20 | 7200 s | 64 | yes | none (all outputs) |
| 2 | Dogecoin (DOGE) | scrypt | parent, co-child (AuxPoW chain id 0x62) | 5 | 7200 s | 32 | yes | 10,000 DOGE |
| 3 | Quantus (QTC) | qpow | parent | 25 | 7200 s | 64 | no | n/a (rewards account) |
| 4 | Litecoin (LTC) | scrypt | parent | 3 | 7200 s | 32 | yes | 50 LTC, halving every 840,000 blocks |

z0's own AuxPoW chain id is `0x7A30` on main and `0x7A31` on test.

### 1.3 Integration loop

For each family a pool runs z0d and the node of each parent chain it mines on. The loop:

1. Parent node reports a new block: send its header to z0d (`submitparentheaders`, section 4).
2. Ask z0d for a template (`getblocktemplate`) with the anchors the seal will carry.
3. Build the parent-side work with the z0 commitment (`commitment_hex`) and send it to miners. Drop all older jobs.
4. On a share that meets `target_hex`, build the seal and call `submitblock`.
5. On a share that also meets the parent chain's own target, submit the parent block to the parent node as well.
6. When the z0 tip moves (another block was accepted), go to step 2.

## 2. RPC transport

z0d serves JSON over HTTP POST on `127.0.0.1:9930` (main) or `127.0.0.1:19930` (test). Every request carries the token from `<data_dir>/rpc-token`:

```
POST / HTTP/1.1
Authorization: Bearer <token>
Content-Type: application/json

{"method": "<name>", "params": {...}}
```

| Answer | HTTP status | Body |
|---|---|---|
| success | 200 | `{"result": <value>}` |
| failure | 200 | `{"error": "<text>"}` |
| bad or missing token | 401 | `{"error": "unauthorized"}` |
| body not JSON | 200 | `{"error": "bad request"}` |

Requests are limited to 64 MiB (1.5 GiB on a node with payments enabled). The token file holds 48 hex characters; z0d writes it on first start if it is missing. The methods of this guide are not served on the public light-wallet RPC (`deployment.md` section 3).

## 3. RPC reference

### 3.1 getblocktemplate

Builds a block on the current tip for one family.

| Parameter | Type | Required | Meaning |
|---|---|---|---|
| `family` | string | yes | `sha256d`, `scrypt` or `qpow` |
| `payout` | string | yes | z0 address (long or short) or hex recipient capability; receives the miner amount that `payouts` does not assign |
| `anchors` | array | for a valid block on main and test | `[{"kind": "parent" or "cochild", "chain": <registry id>}]`, at most 8, in the order the seal will carry them |
| `payouts` | array | no | `[{"to": <address>, "atoms": <integer>, "credit": <bool, optional>}]`, section 10 |
| `split` | bool | no | `true`: leave the transactions out of the answer (section 3.1.1) |

Request:

```json
{"method": "getblocktemplate", "params": {
  "family": "scrypt",
  "payout": "z01qpool...",
  "anchors": [{"kind": "parent", "chain": 4}, {"kind": "cochild", "chain": 2}],
  "payouts": [{"to": "z01qminer1...", "atoms": 250000000}, {"to": "z01qminer2...", "atoms": 120000000}]
}}
```

Answer:

```json
{"result": {
  "relay_hex": "0104200000...",
  "anchors": [{"kind": "parent", "chain": 4}, {"kind": "cochild", "chain": 2}],
  "height": 123456,
  "header_hex": "02000000...",
  "body_hex": "...",
  "stake": 0,
  "commitment_hex": "5f0c...e1a2",
  "target_hex": "00000000000a3f1c...",
  "skipped": [],
  "cochild_ready": true,
  "cochild_reason": null
}}
```

| Field | Meaning |
|---|---|
| `relay_hex` | Parent headers this block relays, in the relay batch encoding (section 8.5). The seal carries these bytes unchanged. `00` when there is nothing to relay. |
| `anchors` | The declarations, as bound into the header. The seal's anchor list must match them in kind, chain and order. |
| `height` | Height of the block. |
| `header_hex` | The 181-byte z0 header (section 8.1). Submit unchanged. |
| `body_hex` | The block body. Submit unchanged. |
| `stake` | Number of stake transactions in the body. |
| `commitment_hex` | SHA256d of the header bytes, 32 bytes, internal byte order. The value the seal binds (section 8). |
| `target_hex` | The family's full 256-bit z0 target for this block, big-endian (section 8.2). |
| `skipped` | `[{"to", "atoms", "credit", "reason"}]`: `payouts` entries left out, with their atoms added to `payout` (section 10). |
| `cochild_ready` | Whether a Dogecoin co-child in this block passes the freshness rule (6.1, items 2 and 3), counting the headers this template relays. Null when the family has no co-child chain (SHA256d, QPoW). |
| `cochild_reason` | Why not, when `cochild_ready` is false: no Dogecoin header relayed yet, the relayed tip older than `max_tip_age`, or Dogecoin not active. Null otherwise. |

Notes:

1. The declarations and the relay batches are bound into the header's body root. A seal with other anchors, or with other relay bytes, does not match the header.
2. The template is not refused for missing anchors or for a co-child without a parent. The block is refused at `submitblock` (`Missing`, `NoParent`).
3. The header time is set by z0d: the later of the local clock and the earliest time the family may use (section 11). It cannot be changed: it is inside the commitment.
4. While the finality conflict alarm is raised (`deployment.md` section 6), no template is given out.
5. While `cochild_ready` is false, take the template again without the Dogecoin `cochild` declaration and drop Dogecoin from the merged-mining tree (section 6.4).

#### 3.1.1 Templates without their transactions

Templates on one tip carry the same payments and stake transactions whatever their payout. With `"split": true` the answer has these fields in place of `body_hex`:

| Field | Meaning |
|---|---|
| `txs_id` | Id of the block's transactions, 64 bytes hex. Equal for every template with the same transactions. |
| `txs_bytes` | Size of those transactions in the body. |
| `payments` | Number of payments among them. |
| `head_hex` | The body up to its payments: the reward outputs of this template. |
| `openings_hex` | The reward openings, which follow the payments. |

`gettemplatetxs {"txs_id": ...}` returns `{"txs_id", "payments_hex", "tail_hex"}`. Call it once per new `txs_id`. The whole body is `head_hex + payments_hex + openings_hex + tail_hex`.

The node keeps the transactions of templates on its tip and on the block before it, the latest 64 sets. Keep `payments_hex` and `tail_hex` as long as jobs of that `txs_id` are open: a node that restarted or moved on answers `unknown txs_id`, and the block is then submitted with `body_hex`.

### 3.2 submitblock

| Parameter | Type | Meaning |
|---|---|---|
| `header_hex` | hex | From the template, unchanged |
| `seal_hex` | hex | The block seal (section 8.5) |
| `body_hex` | hex | From the template, unchanged |

For a split template, `txs_id`, `head_hex` and `openings_hex` replace `body_hex`. On the error `unknown txs_id`, submit the same header and seal with the whole `body_hex`.

```json
{"method": "submitblock", "params": {"header_hex": "02000000...", "seal_hex": "03...", "body_hex": "..."}}
```

| Result | Meaning |
|---|---|
| `"extended"` | The block extends the best chain. |
| `"side_branch"` | Valid, stored on a side branch (the tip moved since the template). |
| `"reorganized"` | Valid, and its branch became the best chain. |
| `"reorg_rejected: <reason>"` | Valid, but the switch to its branch was refused. |
| error `"rejected: <reason>"` | Invalid. The reason names the failed rule, for example `Anchor(Stale)`, `Anchor(Underpaid { paid: ..., required: ... })`, `Anchor(NoParent)`. |

An accepted block is relayed to the node's peers.

### 3.3 submitparentheaders

Hands parent headers to z0d. Each is checked against its own chain's rules (known parent, exact difficulty bits, proof of work, median time). Admitted headers wait in the node until templates relay them.

| Parameter | Type | Meaning |
|---|---|---|
| `chain` | integer | Registry id |
| `headers_hex` | array of hex | Headers in the chain's relay encoding (section 4.3), oldest first, at most 2,048 per call |

```json
{"method": "submitparentheaders", "params": {"chain": 1, "headers_hex": ["00020020...", "00040020..."]}}
```

```json
{"result": {"accepted": 2, "refused": []}}
```

`accepted` counts admitted headers, including headers z0d already had. `refused` lists one reason per refused header, for example `Relay(UnknownPrev)`, `Relay(WrongBits { got: ..., want: ... })`, `Relay(InsufficientWork)`, `Relay(TimeNotAfterMedian)`, `Relay(AuxPow(...))`. A refused header does not stop the call: later headers are still checked, and those that build on the refused one are refused as `UnknownPrev`. More than 2,048 entries: error `at most 2048 headers per call`.

### 3.4 getanchorstate

No parameters. The registry in force for the next block and the relayed tip of each chain on the current z0 tip.

```json
{"result": {
  "enabled": true,
  "required_from": 0,
  "dev_qpow_unanchored": false,
  "next_height": 123457,
  "chains": [
    {
      "id": 2, "name": "Dogecoin", "ticker": "DOGE",
      "families": ["scrypt"],
      "parent": true, "cochild_aux_chain_id": 98,
      "active": true, "implemented": true,
      "tip_hash": "a1b2...", "tip_height": 6485095, "tip_time": 1796551234,
      "lag_seconds": 66, "lag_blocks": 0,
      "next_bits": "1a0127f3",
      "freshness_n": 5, "max_tip_age": 7200,
      "treasury_script_hex": "76a9146f0eb21fc9ac9463d96da8dc42e08862c5798af488ac",
      "treasury_share_ppm": 1000000,
      "bip34": true,
      "pooled_headers": 0
    }
  ]
}}
```

| Field | Meaning |
|---|---|
| `enabled` | Anchoring is configured. When false, the answer has only `enabled`, `next_height` and `parent_split`. |
| `required_from` | First z0 height at which every seal needs an anchor (0 on main and test). |
| `next_height` | Height the state applies to. |
| `chains[].families`, `parent`, `cochild_aux_chain_id` | Families and positions the chain may take. |
| `chains[].active`, `implemented` | Usable at `next_height`. |
| `chains[].tip_hash` | Best relayed header of the chain on this z0 branch, in the parent chain's display order (byte-reversed for DGB, DOGE, LTC; raw for Quantus). The registry checkpoint until a header is relayed. |
| `chains[].tip_height`, `tip_time` | Height and time of that header; null when the node holds no record of it. |
| `chains[].lag_seconds` | Seconds since `tip_time` on the node's clock. |
| `chains[].lag_blocks` | Blocks the relayed tip is below the highest header the feed delivered (`submitparentheaders`); null before the feed delivers. |
| `chains[].next_bits` | The compact difficulty (8 hex digits) a header on top of the relayed tip must carry. DigiByte: for the SHA256d algo only. Quantus: null. |
| `chains[].freshness_n`, `max_tip_age` | Anchor freshness limits (section 6). |
| `chains[].treasury_script_hex` | The script (Quantus: the 32-byte account id) the parent coinbase must pay. |
| `chains[].treasury_share_ppm` | Share of the coinbase that goes to the treasury: 1,000,000 (100%). |
| `chains[].miner_share_ppm` | Share of a parent reward the miner keeps at `next_height` (7.5); 0 before the split height. |
| `chains[].miner_slot` | Quantus only: whether the next Quantus block is a miner slot (7.5). Null elsewhere. |
| `parent_split` | null, or `{height, active}`: the first height of the parent split and whether `next_height` is at or above it. |
| `chains[].bip34` | The coinbase must start with the BIP34 height push. |
| `chains[].pooled_headers` | Admitted headers that are not yet relayed on the tip. |

### 3.5 getstallreport

No parameters. Why a family or an anchor chain is not moving. `z0d status` prints the same report (section 14).

```json
{"result": {
  "now": 1796552000,
  "height": 41822,
  "tip": "<64-byte block id hex>",
  "tip_time": 1796550740,
  "tip_age": 1260,
  "finalized_height": 41802,
  "block_target_seconds": 30,
  "stalled": false,
  "finality_conflict": null,
  "peers": {"inbound": 3, "outbound": 2},
  "lanes": [
    {"family": "scrypt", "blocks": 13804, "last_height": 41507, "last_time": 1796542200, "age": 9800,
     "spacing": 90, "late": true, "earliest_next_time": 1796542245, "wait": 0,
     "next_target": "00000000000a3f1c...", "work_bits": 52, "needs_anchor": true,
     "last_refused": {"time": 1796551965, "age": 35, "reason": "Anchor(Stale)"}}
  ],
  "anchors": [
    {"id": 2, "ticker": "DOGE", "families": ["scrypt"], "active": true, "implemented": true,
     "tip_height": 6485094, "tip_time": 1796542100, "tip_age": 9900, "lag_blocks": 165, "max_tip_age": 7200,
     "fresh": false, "pooled_headers": 0, "max_headers_per_block": 32,
     "feed_last_accepted": 1796542150,
     "feed_last_refused": {"time": 1796551988, "age": 12, "reason": "Relay(UnknownPrev)"}}
  ],
  "reasons": [
    "scrypt: last block 9800 s ago, expected about every 90 s",
    "DOGE: the relayed tip is 9900 s old (limit 7200 s) and no header is waiting; blocks anchored to it are refused until the feed delivers"
  ]
}}
```

| Field | Meaning |
|---|---|
| `stalled` | No family produced a block within 10 of its spacings, or the finality conflict alarm is raised. |
| `finality_conflict` | Null, or the alarm object `{kind, slot, ours, theirs, source_slot, target_slot, weight, denominator, tip_height, final_slot}`. While it is set the node follows no block and gives out no template (`deployment.md` section 6). |
| `peers` | Null without P2P. |
| `lanes[].spacing` | Seconds the family aims at: 30 s times the active families. |
| `lanes[].late` | Last block older than 10 spacings, or no block yet. |
| `lanes[].earliest_next_time`, `wait` | Earliest valid header time of the family's next block and the seconds until then. |
| `lanes[].next_target`, `work_bits` | Target of the next block (big-endian hex) and `256 - bits(target)`. |
| `lanes[].needs_anchor` | Seals of this family need an anchor. |
| `lanes[].last_refused` | Last block of this family the node refused: `{time, age, reason}` or null. |
| `anchors[].lag_blocks` | As in `getanchorstate`. |
| `anchors[].fresh` | The relayed tip is at most `max_tip_age` old. |
| `anchors[].feed_last_accepted` | Unix time of the last admitted header, or null. |
| `anchors[].feed_last_refused` | Last refused header `{time, age, reason}` or null. |
| `reasons` | Plain-text causes, or `["nothing wrong found"]`. |

### 3.6 getregistry

No parameters. The governance key set, the treasuries in force for the next block, and registry updates.

```json
{"result": {
  "height": 123456,
  "next_height": 123457,
  "governance": {"threshold": 2, "keys": ["<fingerprint hex>", "..."], "delay": 20160, "next_sequence": 0},
  "treasury": {
    "sha256d_script": "...",
    "quantus_rewards_preimage": "f44839bda2b3ff14433c7f656ecfb28b59d28b31a1fb5b0d603b72a143cb6f7b"
  },
  "anchor_chains": [
    {"id": 1, "name": "DigiByte", "ticker": "DGB", "active": true, "activation": 0, "deactivation": null,
     "treasury_script": "0014793a6950cd8b390923dbde45e8d1d01357a764f2", "treasury_share_ppm": 1000000},
    {"id": 2, "name": "Dogecoin", "ticker": "DOGE", "active": true, "activation": 0, "deactivation": null,
     "treasury_script": "76a9146f0eb21fc9ac9463d96da8dc42e08862c5798af488ac", "treasury_share_ppm": 1000000},
    {"id": 3, "name": "Quantus", "ticker": "QTC", "active": true, "activation": 0, "deactivation": null,
     "treasury_script": "3471d7e76f686b1a8fa5e36d8f6f7a13597e5b7b08adb8d03cc3098f4e4014cb", "treasury_share_ppm": 1000000},
    {"id": 4, "name": "Litecoin", "ticker": "LTC", "active": true, "activation": 0, "deactivation": null,
     "treasury_script": "00145053eae73428f2b7a0fe8d1a2aee3e35ca5c9882", "treasury_share_ppm": 1000000}
  ],
  "pending": [],
  "history": []
}}
```

| Field | Meaning |
|---|---|
| `treasury.quantus_rewards_preimage` | The rewards inner hash a Quantus node must be started with (section 9). |
| `anchor_chains[].treasury_script` | The output script the parent coinbase pays (Quantus: the account id). Treasury addresses are given as scripts. |
| `pending` | Registry updates waiting for activation: `{sequence, action, detail, inclusion_height, activation_height, blocks_left, cancelled_at, status, id}`. A treasury change is listed here before it applies. |
| `history` | Every included update, newest first, same shape. |

The `governance` block is null on a network without governance. The scripts in the example are the main and test treasuries; read them from the node rather than from this page.

### 3.7 getpoolshare

Read-only. One row per parent block that a best-chain z0 block's seal names: the AuxPoW parent or the Quantus block, and each co-child. It is the data behind the pool share report (section 15).

| Parameter | Default | Meaning |
|---|---|---|
| `from_height` | 1 | First z0 height |
| `to_height` | the tip | Last z0 height |
| `from_time`, `to_time` | none | Keep only blocks whose header time is in this range |
| `pool` | none | Keep only blocks whose pool note pays this address (long or short) |

```json
{"method": "getpoolshare", "params": {"from_height": 1000, "to_height": 2000, "pool": "z01qpool..."}}
```

```json
{"result": {
  "from_height": 1000,
  "to_height": 1499,
  "tip_height": 123456,
  "next_height": 1500,
  "rows": [
    {"height": 1003, "z0_hash": "<64-byte block id hex>", "time": 1796100000, "family": "scrypt",
     "pool_address": "z01qpool...", "parent_chain": "LTC", "parent_chain_id": 4, "position": "parent",
     "parent_hash": "<display-order hash>", "parent_height": 3223585,
     "treasury_amount": 625000000, "amount_source": "coinbase"},
    {"height": 1003, "z0_hash": "<same>", "time": 1796100000, "family": "scrypt",
     "pool_address": "z01qpool...", "parent_chain": "DOGE", "parent_chain_id": 2, "position": "cochild",
     "parent_hash": "<display-order hash>", "parent_height": 6485096,
     "treasury_amount": 1000000000000, "amount_source": "coinbase"}
  ]
}}
```

| Field | Meaning |
|---|---|
| `from_height`, `to_height` | The range read; `to_height` is the last height read. |
| `tip_height` | The node's tip. |
| `next_height` | Null when the range is complete; otherwise call again from it. At most 500 blocks are read per call. |
| `rows` | One entry per parent block, fields below. |
| `height`, `z0_hash`, `time` | The z0 block on the best chain. |
| `family` | `sha256d`, `scrypt` or `qpow`. |
| `pool_address` | Address of the block's pool note (section 15.1); null without one. |
| `parent_chain`, `parent_chain_id` | Ticker and registry id; null when the seal names no registered chain. |
| `position` | `parent` or `cochild`. |
| `parent_hash` | The parent block hash as the parent chain's explorers show it. |
| `parent_height` | DGB, DOGE, LTC: height of the parent block when z0d relayed its predecessor, else null. Quantus: the block number from the seal. |
| `treasury_amount` | What the parent coinbase pays the treasury, in the parent chain's base units; null for Quantus. |
| `amount_source` | `coinbase`, or `from parent node` when the amount is not in z0 data (Quantus). |

### 3.8 getmininginfo

Read-only, no parameters. The next block of each family on the current tip: its target and the difficulty and hashrate that target stands for. For pool pages and monitoring.

```json
{"method": "getmininginfo", "params": {}}
```

```json
{"result": {
  "height": 123456,
  "tip_time": 1796100000,
  "families": [
    {"family": "sha256d", "blocks": 41200, "target_hex": "<64 hex>", "expected_hashes": 9.0e16,
     "difficulty": 2.1e7, "spacing_seconds": 90, "hashrate": 1.0e15},
    {"family": "qpow", "blocks": 41100, "target_hex": "<64 hex>", "expected_hashes": 9.0e10,
     "difficulty": 20.95, "spacing_seconds": 90, "hashrate": 1.0e9},
    {"family": "scrypt", "blocks": 41156, "target_hex": "<64 hex>", "expected_hashes": 4.5e12,
     "difficulty": 1047.6, "spacing_seconds": 90, "hashrate": 5.0e10}
  ]
}}
```

| Field | Meaning |
|---|---|
| `height`, `tip_time` | The tip the values are for. |
| `family` | `sha256d`, `qpow` or `scrypt`, in the order of `getinfo`'s `family_names`. |
| `blocks` | Blocks of this family on the best chain. |
| `target_hex` | Target of the family's next block, big-endian (as `getblocktemplate` gives it). |
| `expected_hashes` | Hashes expected per block at that target: 2^256 / (target + 1). The same unit as the pool's share `weight`. |
| `difficulty` | `expected_hashes` / 2^32, the usual pool difficulty. |
| `spacing_seconds` | The family's block spacing in force. |
| `hashrate` | Hashes per second that find a block every `spacing_seconds` at this target: the network hashrate the difficulty is set for. |

## 4. Parent header feed

### 4.1 Rules

1. Send every new parent header to z0d as soon as the parent node has it. A template can only anchor on a header z0d has admitted.
2. Send headers oldest first with no gaps. A header is admitted only when its parent is the registry checkpoint or a header z0d already holds; otherwise `Relay(UnknownPrev)`.
3. At most 2,048 headers per call. Split longer runs into several calls, in order.
4. DigiByte: send the blocks of all five algorithms. A DigiByte block's previous block can be of any algorithm.
5. Re-sending a header z0d already holds is harmless; it counts as accepted.
6. z0d keeps at most 4,096 waiting headers per chain and drops the oldest beyond that. Waiting headers are lost when z0d restarts; feed again from the relayed tip.
7. After feeding a new parent tip, take a new template. Its `relay_hex` carries the new headers, so the seal may anchor on the new tip in the same block.

### 4.2 Catching up

`getanchorstate` gives each chain's relayed tip (`tip_hash`, `tip_height`). To catch up after a gap:

1. Read `tip_height` of the chain.
2. Read the parent node's headers from `tip_height + 1` to its best block.
3. Send them in calls of at most 2,048, oldest first.

A header is relayed into the chain only while it is less than 2,880 blocks below the highest relayed header of its chain and less than 2,880 above the best relayed tip. Each z0 block relays at most `max_headers_per_block` per chain for each 30 s since its parent block, up to 32 times that number, so a long backlog takes several z0 blocks.

### 4.3 Relay encoding per chain

| Chain | Bytes per header |
|---|---|
| DigiByte, Litecoin | The 80-byte block header. |
| Dogecoin | The 80-byte header; when the AuxPoW flag (`version & 0x100`) is set, followed by its AuxPoW (section 5). |
| Quantus | Header (164) \| nonce (64) \| u16 LE node count \| per node: u32 LE length, node bytes. The nodes are a `state_getReadProof` of the `QPoW::CurrentDifficulty` and `QPoW::LastBlockTime` storage values at that block (at most 64 nodes of at most 64 KiB). |

The Quantus header layout is in section 8.4.

## 5. Dogecoin relay form

A merge-mined Dogecoin header is relayed in this exact form. Nothing may follow it.

| Offset | Size | Field |
|---|---|---|
| 0 | 80 | Block header (version with AuxPoW flag 0x100 and chain id 0x62 in the high 16 bits) |
| 80 | n | Parent coinbase transaction, legacy serialization (no segwit marker, flag or witness) |
| 80+n | 32 | `hashBlock`: 32 zero bytes |
| 112+n | CompactSize + 32 x k | Coinbase merkle branch (k hashes) |
| . | 4 | Branch side mask: u32 LE 0 |
| . | CompactSize + 32 x m | Chain merkle branch (m hashes) |
| . | 4 | Chain index, u32 LE |
| . | 80 | Parent block header |

Every CompactSize is in its shortest form. A header without the AuxPoW flag is exactly 80 bytes.

What `submitparentheaders` accepts and what it does:

1. z0d converts the header to this form itself: a parent coinbase in segwit serialization is re-serialized in legacy form, and any `hashBlock` value is replaced by zeros. Both changes keep the transaction id, the merkle root and the header hash. A header with its AuxPoW as the Dogecoin node serializes it is therefore accepted as it is.
2. z0d does not cut trailing bytes. Data from `getblock <hash> false` is the whole block: send only the header and the AuxPoW, and drop the transactions after them. Anything after the parent block header is refused (`Relay(Encoding)`).
3. Blocks carry the relay form. The template's `relay_hex` is already in it.

Re-encoding steps, for a pool that prepares the bytes itself:

1. Take bytes 0..80 as the header. If `version & 0x100` is 0, stop: the header is complete.
2. Read the coinbase transaction at offset 80. If its bytes 4..6 are `00 01` (segwit marker and flag), write it without marker, flag and witness: version, inputs, outputs, lock time.
3. Skip the next 32 bytes (`hashBlock`) and write 32 zero bytes.
4. Copy the coinbase branch, the side mask, the chain branch, the chain index and the 80-byte parent header unchanged.
5. Stop after the parent header.

The same legacy form is required wherever z0 hashes a coinbase: the AuxPoW coinbase of a seal (section 8.3) and the co-child coinbase (section 8.3.2).

## 6. Anchors and parent tip moves

### 6.1 What a valid anchor is

The anchor of a parent-position AuxPoW seal is the parent header's `prev_hash`: the block the parent header builds on. For QPoW it is the Quantus header's `parent_hash`, and the header's number must be the anchor's number plus 1. A co-child's anchor is its own `prev_hash`.

An anchor is valid when, on the relay view after this block's relay section:

1. it is on the relayed best branch of its chain (most work; the first relayed wins a tie);
2. it is at most `freshness_n` blocks below that branch's tip: DigiByte 20, Dogecoin 5, Quantus 25, Litecoin 3;
3. its time is no more than `max_tip_age` (7,200 s, 2 hours) before the z0 header time;
4. the chain's difficulty at the anchor is above the registry floor (Quantus: the proven difficulty is at least 131,072);
5. the anchored header carries exactly the difficulty bits the parent chain requires on top of the anchor (`next_bits` for the relayed tip). A DigiByte parent's version must carry the algo of the seal's family. Quantus has no bits field.

### 6.2 Parent reorganizations

1. A short parent reorganization does not hurt z0. A z0 block whose seal anchored on a parent block that later loses on its own chain stays a valid z0 block.
2. z0 never reorganizes because of parent chain events. Anchor validity is checked once, when the z0 block is accepted, against the relay view of its own branch.
3. A seal never has to meet the parent's target, and no z0 reward depends on the parent block being found or confirmed.

### 6.3 Jobs on a parent tip move

1. On each new parent tip: feed the header, take a new template, send new work and treat all older jobs as stale.
2. z0 itself still accepts a seal on the previous parent tip while that tip is within `freshness_n` of the relayed tip. The parent block such a share could produce is already stale on the parent chain, so the treasury revenue of that work is lost. Clean jobs avoid it.
3. On each new z0 tip, take a new template as well: a seal on an old template is at best a side branch.

### 6.4 Stale Dogecoin relay

When the Dogecoin relay falls behind (feed down, Dogecoin node stuck), a co-child fails rule 3 of 6.1 and the whole block is refused (`Anchor(TipTooOld)`, `Anchor(Stale)`). Until it catches up:

1. Drop Dogecoin from the merged-mining tree and the `cochild` declaration: mine z0 under the LTC or DGB parent alone. Dogecoin as the parent fails the same rule.
2. Watch `cochild_ready` in each Scrypt template; add Dogecoin back once it is true.
3. Alert on the DOGE entry of `getanchorstate`: `lag_seconds` above half of `max_tip_age` (3,600 s), or `lag_blocks` above `freshness_n` (5). z0d logs one line when the relay passes `max_tip_age` and one when it is fresh again.

## 7. Treasury rule

### 7.1 SHA256d and Scrypt

1. Every SHA256d and Scrypt seal declares exactly one `parent` anchor. A seal with none or with two is refused (`Missing`, `NoParent`).
2. The parent is a block of DigiByte (both algos), Litecoin (Scrypt) or Dogecoin (Scrypt).
3. The parent coinbase pays the parent chain's treasury script 100%: at least `max(sum of all coinbase outputs, chain subsidy at anchor height + 1)`. Every other output must carry 0 (for example the segwit witness commitment). Otherwise `Anchor(Underpaid { paid, required })`.
4. With BIP34 (DGB, DOGE, LTC) the coinbase scriptSig starts with the height push of anchor height + 1 (`Anchor(Bip34)`).
5. A Dogecoin block may additionally be declared as `cochild` next to a DigiByte or Litecoin parent. Its coinbase must pay the Dogecoin treasury in the same way. A co-child alone is refused.
6. Every declared anchor must pass. Declaring a co-child that fails makes the block invalid.

### 7.2 QPoW

The seal's Quantus header carries a rewards preimage (the node's `--rewards-inner-hash`). The account it derives must be the Quantus treasury account (`treasury_script` of chain 3). The Quantus runtime then pays the whole block reward to the treasury. Otherwise `Anchor(Underpaid { paid: 0, required: 1 })`.

### 7.3 Where the values come from

Take the treasury scripts and the Quantus inner hash from `getregistry` (or `treasury_script_hex` of `getanchorstate`) at every start, never from a config file. A registry change is listed under `pending` of `getregistry` before it activates.

### 7.4 Aux lock (from height `H_lock`)

Every anchor chain a seal's work also mines pays its treasury, solo or pool: 100%, and from `H_split` 100% less the miner share (7.5). Other merge-mined chains (Fractal Bitcoin, other Scrypt children) stay free and pay whoever the pool chooses. On main `H_lock` is block 18,750, the height of the 1.1.0 network upgrade (`profile::rules::AUX_LOCK_HEIGHT`); `getanchorstate` shows it as `aux_lock {height, free_parents, active}` (`free_parents` is false on main and test). Below `H_lock` every rule is the one above.

1. Dogecoin is the only anchor chain that can be merge-mined as a child (DigiByte, Litecoin and Quantus have no AuxPoW). On Scrypt, take the tree's nonce `n` and depth `d` from the parent coinbase commitment; Dogecoin's slot is `expected_chain_index(n, 0x62, d)`. Unless Dogecoin is declared `cochild`, that slot must provably hold no Dogecoin block, or the block is refused (`Anchor(HiddenChild(2))`):
   - it is z0's own slot (every tree of depth 0 or 1: with z0's chain id Dogecoin's slot is z0's at depth 1 and two further at depth 2), or
   - the sibling subtree of z0's branch that holds it is all zero leaves (z0's branch already shows this; empty slots must be the zero hash), or
   - the seal carries a `vacant` proof (8.3.3) for it.
2. A Dogecoin parent does not excuse a second Dogecoin block in its tree: the slot rule applies to it too.
3. A co-child alone stays refused (`NoParent`): z0 with Dogecoin alone mines Dogecoin as the parent, and a DigiByte or Litecoin parent with a Dogecoin co-child pays both treasuries.
4. At least one anchor stays mandatory (`Missing`), and the parent coinbase commits to z0's tree once: one `fabe6d6d` marker in the scriptSig. A chain that finds a marker reads its root right after it, so a second, markerless root cannot hide a Dogecoin block.

What pools change:

| Setup | Change at `H_lock` |
|---|---|
| Parent anchor (DGB, LTC or DOGE) with z0 alone, or with a declared Dogecoin co-child | none |
| QPoW, Quantus parent | none |
| SHA256d with free children (Fractal Bitcoin and others) | none (Dogecoin is Scrypt only) |
| Scrypt with free children, tree depth 0 or 1 | none |
| Scrypt with free children at depth 2 or more, none in Dogecoin's half of z0's branch | none, if empty slots are the zero hash |
| Scrypt that mines Dogecoin undeclared | declare it as `cochild`, its coinbase paying the Dogecoin treasury |
| Scrypt with a free child next to or on Dogecoin's slot | add a `vacant` anchor to the seal (no template change); or a tree nonce that keeps the child out of the half of z0's branch holding Dogecoin's slot (next to it), or another depth (on it: slot distances depend only on chain ids and depth) |

### 7.5 Parent split (from height `H_split`)

From `H_split` the miner keeps a share of each parent reward. On main and test `H_split` is
block 72,000, the 6 January 2027 network upgrade (`profile::rules::SPLIT_HEIGHT`). The share opens at 5% for
two months of z0 blocks, then steps up every 262,800 blocks (a quarter), counted from `H_split`.
From block 3,153,601, three years after launch, no treasury output is required and the miner keeps
100%:

| Z0 height (main) | 72,000 to 247,199 | then per 262,800 blocks (a quarter) | | | | | | | | | | 2,875,200 to 3,153,600 | from 3,153,601 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Miner share | 5% | 10% | 15% | 20% | 25% | 30% | 35% | 40% | 45% | 60% | 75% | 90% | 100% |

`getanchorstate` shows `parent_split {height, active}` and, per chain, `miner_share_ppm` for
`next_height`.

1. SHA256d and Scrypt. The treasury output (the parent's, and a co-child's) must carry at least
   `ceil(R * (1,000,000 - miner_share_ppm) / 1,000,000)`, where `R` is the amount of 7.1 item 3.
   The rest may go to any output, usually the pool's. The height that counts is the z0 block's,
   not the parent's.
2. QPoW. Quantus pays a block to one account, so the split is by Quantus block: block `n` is a
   miner slot when `floor(n * s) > floor((n - 1) * s)` with `s = miner_share_ppm / 1,000,000`.
   At the opening 5% the slot is block 20 of every 20. A seal on a miner slot may name any
   rewards preimage; every other Quantus block must name the treasury's. `miner_slot` of the
   Quantus chain says whether the next Quantus block is one.
3. The slots move when the share steps up. Check the slot against the share at the height of
   the z0 block being sealed, not the one before.
4. Pools need a quantus-node that takes a rewards preimage per block (the pool kit's) to mine
   the slots for themselves. A stock node with the treasury preimage keeps working: every block
   then pays the treasury, as before.

Below `H_split` every rule is the one above.

## 8. Seals

### 8.1 z0 header

`header_hex` is 181 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | version, u32 LE (2) |
| 4 | 1 | family index |
| 5 | 64 | parent block id |
| 69 | 8 | height, u64 LE |
| 77 | 64 | body root (binds the body, the relay batches and the anchor declarations) |
| 141 | 8 | time, u64 LE |
| 149 | 32 | target, little-endian |

`commitment_hex` = SHA256d(header bytes), internal order. Nothing in the header may be changed by a miner.

### 8.2 Target format

1. `target_hex` is not nBits. It is the family's full 256-bit z0 target, big-endian; the header holds the same value little-endian.
2. Each family has its own target (section 11). A seal must meet its family's z0 target. It does not have to meet the parent chain's target.
3. SHA256d and Scrypt: the work hash of the 80-byte parent header (SHA256d, or scrypt N=1024 r=1 p=1), read as a little-endian 256-bit integer, must be at most the target.
4. QPoW: the Quantus hash is 512 bits, big-endian. z0 takes its high 256 bits (bytes 0..32) and compares them, big-endian, with the target: valid when `floor(hash / 2^256) <= target`.
5. The parent header itself carries the parent chain's own nBits, exactly as the parent requires on top of the anchor (`next_bits` in `getanchorstate`; for DigiByte Scrypt take the bits from the DigiByte node's template, since `next_bits` is for the SHA256d algo).

### 8.3 AuxPoW (SHA256d and Scrypt)

The parent coinbase commits to z0 in the standard merged-mining layout:

1. The coinbase is a legacy-serialized transaction whose first input has the null prevout and a scriptSig of 2 to 100 bytes.
2. The scriptSig contains the marker `fa be 6d 6d` exactly once, immediately followed by the merged-mining tree root (32 bytes, byte-reversed), the tree size `2^depth` (u32 LE) and a nonce (u32 LE). With BIP34 the height push comes first.
3. z0's leaf in the tree is `commitment_hex`. Its slot is `expected_chain_index(nonce, 0x7A30, depth)` (`r = nonce * 1103515245 + 12345; r += chain_id; r = r * 1103515245 + 12345; r mod 2^depth`, all u32 wrapping). With a tree of one leaf (depth 0) the root is the commitment itself.
4. SHA256d(coinbase) with the coinbase branch at index 0 gives the parent header's merkle root.
5. The parent header's version must not carry z0's chain id in its high 16 bits.
6. Dogecoin as parent: the parent header has no AuxPoW flag and carries Dogecoin's chain id 0x62 in the high 16 bits of its version. It is a plain Dogecoin block whose coinbase carries the z0 commitment.
7. Litecoin as parent: the template comes from `getblocktemplate {"rules": ["mweb", "segwit"]}`. The seal carries the coinbase in legacy form; the block sent to Litecoin carries it with its witness.

There is no `createauxblock` on z0. The pool builds the parent coinbase and the tree from the parent node's `getblocktemplate`.

#### 8.3.1 Inner seal bytes

| Size | Field |
|---|---|
| 1 | tag: 0 SHA256d AuxPoW, 2 Scrypt AuxPoW |
| 4 | coinbase length, u32 LE |
| n | parent coinbase, legacy serialization |
| 1 | coinbase branch length k (at most 32) |
| 32 x k | coinbase branch |
| 1 | chain branch length m (at most 30) |
| 32 x m | chain branch |
| 4 | chain index, u32 LE |
| 80 | parent header |

#### 8.3.2 Dogecoin co-child

The Dogecoin block sits in the same merged-mining tree as z0:

1. Its header has the AuxPoW flag and chain id 0x62, and the bits Dogecoin requires on top of its anchor.
2. Its hash sits at slot `expected_chain_index(nonce, 0x62, depth)` under the same root, size and nonce as z0's slot. The two slots must differ; choose the nonce and depth so they do.
3. Its coinbase (legacy form) with its branch gives the Dogecoin header's merkle root, starts with the BIP34 height push of its anchor height + 1, and pays the Dogecoin treasury 100%, at least 10,000 DOGE.

Anchor entry bytes: `01 | chain (1) | child header (80) | chain index (u32 LE) | m (u8) | m x 32 | coinbase length (u32 LE) | coinbase | k (u8) | k x 32`.

#### 8.3.3 Vacant Dogecoin slot (from `H_lock`)

Shows what sits in Dogecoin's slot when Dogecoin is not declared (7.4). The leaf is either the zero hash or the SHA256d of an 80-byte header whose version does not carry chain id 0x62 (for example the free child's own block header). The branch leads from the leaf at Dogecoin's slot to z0's tree root, with z0's depth.

Anchor entry bytes: `02 | chain (1, Dogecoin's id 2) | form (u8: 0 zero leaf, 1 header) | header (80, form 1 only) | m (u8) | m x 32`.

It is bound by the work (the branch reaches the committed root), so the template does not declare it: put it after the declared anchors in the seal only. It is refused where nothing needs showing (`Anchor(VacantSlot)`) and below `H_lock` (`Anchor(VacantBeforeLock)`).

### 8.4 QPoW

The seal is the unsealed Quantus header and a 64-byte nonce:

| Offset | Size | Field |
|---|---|---|
| 0 | 32 | parent_hash |
| 32 | 4 | number, u32 LE |
| 36 | 32 | state_root |
| 68 | 32 | extrinsics_root |
| 100 | 32 | zk_tree_root |
| 132 | 32 | rewards_preimage |
| 164 | 64 | nonce |

1. Nonce bytes 0..32 are `commitment_hex` exactly. The miner searches bytes 32..64. The nonce must not be all zero.
2. z0 recomputes the Quantus mining pre-hash from the header (digest `[PreRuntime(b"pow_", rewards_preimage)]`), so the header must be the one the Quantus node's job was built from.
3. Hash: `nonce_hash(pre_hash, nonce)`, as Quantus computes it. Quantus accepts it when `hash < U512::MAX / difficulty`; z0 when its high 256 bits are at most `target_hex`.

Inner seal bytes: `01 | header (164) | nonce (64)`.

### 8.5 Block seal

On main and test every seal carries an anchor section:

| Size | Field |
|---|---|
| 1 | tag 3 |
| 4 | inner seal length, u32 LE |
| n | inner seal (8.3.1 or 8.4) |
| r | `relay_hex` of the template, unchanged |
| 1 | anchor count (at most 8) |
| . | anchors in template order: `00 | chain` for a parent, 8.3.2 for a co-child, then any 8.3.3 vacant entry |

The relay batch encoding (inside `relay_hex`): `u8 batch count`, then per batch `chain (u8) | header count (u16 LE) | per header: length (u32 LE), bytes`.

## 9. Quantus node

1. Build the Quantus node from `Quantus-Network/chain` at tag `v1.0.10` with `patches/quantus/0001-z0-job-header.patch`.

   The released quantus-node binaries do not have the patch. With one of them the pool runs, accepts QPoW shares and finds Quantus blocks, but it can never make a z0 block: the jobs have no `header`, and the seal needs it.

   Packages on Debian and Ubuntu, next to Rust from rustup:

   ```
   apt install build-essential cmake git pkg-config libssl-dev clang libclang-dev protobuf-compiler
   ```

   Build:

   ```
   git clone https://github.com/Quantus-Network/chain && cd chain
   git checkout v1.0.10
   git apply /path/to/z0/patches/quantus/0001-z0-job-header.patch
   cargo build --release -p quantus-node
   ```

   rustup installs the toolchain the repository pins. The build takes about 35 minutes with 4 jobs. The binary is `target/release/quantus-node`. To replace a released binary, stop the node, put the new file in its place and start it with the same options and data directory.
2. The patch adds an optional `header` field to the external miner job (`MiningRequest` of the miner API): the job's unsealed header in the 164-byte layout of section 8.4, hex. The field is omitted when absent and stock miners ignore it. The node finds and imports blocks as usual. The node attaches it only when the template's digest is exactly `[PreRuntime(b"pow_", rewards_preimage)]`.

   ```json
   {"job_id": "17", "mining_hash": "<32-byte hex>", "difficulty": "<U512 decimal>", "header": "<164-byte hex>"}
   ```

3. Start the node with the rewards inner hash that `getregistry` shows as `treasury.quantus_rewards_preimage`:

   ```
   --rewards-inner-hash 0x<treasury.quantus_rewards_preimage>
   ```

   The whole Quantus block reward then goes to the treasury account.
4. For each job, check before use that the header's pre-hash equals `mining_hash`, that its `rewards_preimage` equals the registry value and that its `parent_hash` is a relayed Quantus block (feed it first, section 4).
5. A share whose hash also meets the Quantus difficulty is a Quantus block: return its nonce to the Quantus node through the miner API as any external miner does.

## 10. Payouts in the block reward

A pool pays its miners in the block it finds, with no proof and no wallet transaction, through `payouts` of `getblocktemplate`.

```json
"payouts": [
  {"to": "z01qminer1...", "atoms": 250000000},
  {"to": "z01sminer2...", "atoms": 120000000},
  {"to": "z01qminer3...", "atoms": 9000000, "credit": true}
]
```

Rules:

1. `to` is a long or short z0 address. A short address must not carry a subaddress tag.
2. Only registered addresses are paid. An unregistered entry is left out, its atoms go to `payout`, and it is listed in `skipped` with the reason. The template is never refused for this.
3. With `payouts`, `payout` must be registered too. If `payout` is a long address that is not registered, the block pays it the whole miner amount, which registers it at no cost, and every entry is skipped. An unregistered short `payout` is refused.
4. `atoms` is a whole number; 1 Z0 = 100,000,000 atoms. Each entry gets exactly its amount; `payout` gets the rest of the miner share plus fees. A payout of 0 atoms is refused.
5. When a block pays more than one miner note or credit, each is at least 0.01 Z0 (1,000,000 atoms) and no recipient appears twice. A block with a single miner note has no minimum.
6. Limits per block: 257 miner notes (the note to `payout` included) and 256 credits. 256 note entries plus the rest to `payout` always fit; 257 fit only when the rest is 0. Over 257 note entries: error `at most 257 payouts as notes`.
7. The amounts plus the rest add up to the miner share plus fees. Payouts that exceed it are refused.

Registration: an address is registered by a payment that carries its registration (it burns 0.01 Z0, at most 32 per block; `short-addresses.md`) or by the first block that pays it alone.

Credits (`"credit": true`) go to the address's reward account instead of a note. A credit can be claimed once it is 20,160 blocks old; a claim turns all mature credits of an address into one note:

```json
{"method": "getrewardaccount", "params": {"address": "z01q..."}}
{"result": {"handle": "<hex>", "maturity_blocks": 20160, "total": 9000000, "claimable": 0, "credits": [{"height": 123456, "atoms": 9000000}]}}

{"method": "claimrewards", "params": {"address": "z01q..."}}
{"result": {"requested": true, "claimable": 0}}
```

A claim request is held by the node that was asked, is lost when it restarts, and is mined in a block built from that node's templates.

Maturity: reward notes and credits mature after 20,160 blocks (7 days at 30 s). Addresses and amounts of reward notes and credits are public; spending a reward note later shows only a nullifier.

## 11. Block timing and difficulty per family

| Value | Main and test |
|---|---|
| Block spacing (whole chain) | 30 s |
| Family spacing | 30 s x active families (90 s with all three) |
| Family inactive after | 600 s of chain time without a block of it |
| Minimum gap between two blocks of one family | 45 s with three active families, 30 s with one or two |
| Header time | strictly after the median of the last 11 blocks |
| Future limit | 300 s ahead of a node's clock; later blocks are deferred, not invalid |
| ASERT half-life | 600 s within 600 s of schedule lag of the family's anchor, 60 s beyond |
| Anchor follows the schedule over | 3,600 s |
| Stall grace | a block stamped more than 600 s after its parent is judged at its own time less 600 s |

1. Every family runs its own ASERT schedule from the genesis time, counting only its own blocks. Its target eases while it is behind schedule and hardens while it is ahead.
2. Initial targets come from the genesis: one block per 90 s at the launch hashrate (SHA256d 104 TH/s, QPoW 700 MH/s, Scrypt 1.124 GH/s unless overridden at genesis).
3. A family that returns after an absence keeps at most 1,200 s (two half-lives) of that silence in its schedule.
4. When a family stops, the others take over its share of the block time after 600 s, so the chain keeps 30 s blocks.
5. The template sets the header time to the later of the local clock and the earliest valid time (`earliest_next_time` in `getstallreport`). The header time is fixed by the commitment, so a miner cannot roll it.
6. When that earliest time is more than the future limit ahead of the node's clock, `getblocktemplate` returns no template and says when the family can mine again (`FamilyResting { until }`, unix seconds). Keep the current job until then. A block `submitblock` defers is not kept: submit it again once its time is within the limit.
7. Keep every z0d and pool host on NTP.

## 12. Stratum and miner notes

z0 defines no miner protocol. The pool runs the protocol of the parent side and the z0 commitment rides in the parent work.

1. SHA256d and Scrypt: standard Stratum v1. The commitment is part of the coinbase (coinb1 or coinb2); miners need nothing new.
2. Check each share against the z0 target and, separately, against the parent target. Set the share difficulty at or below the z0 family difficulty.
3. Send `clean_jobs` on every new parent tip and every new z0 template built on a new z0 tip.
4. Version rolling (BIP310): the reference pool offers mask `0x1fffe000`. It leaves the DigiByte algo field (bits 8 to 11) untouched. Offer no version rolling on a Dogecoin parent, whose version carries the chain id. A rolled version must never put z0's chain id (`0x7A30`) in the high 16 bits.
5. ntime rolling changes only the parent header time; the z0 header time is fixed in the template. The parent header time must stay within the parent chain's rules.
6. QPoW: a stock Quantus miner receives only `mining_hash` and `difficulty`, with no nonce prefix. A pooled z0 job needs the commitment as nonce bytes 0..32 and a share target, so a QPoW pool needs its own job protocol (the reference pool ships its own miner client built on the Quantus miner engines).

## 13. Finality

A found block is final when a stake checkpoint at or above it is final.

```json
{"method": "getfinality", "params": {}}
```

| Field | Meaning |
|---|---|
| `mode` | `checkpoint`; `stalled` when the last final checkpoint is more than `stall_blocks` (20) behind the tip; `none` before the first final checkpoint; `conflict` while the finality conflict alarm is raised |
| `finalized_height` | Every block at or below it is final |
| `finality_lag` | `tip_height - finalized_height` |
| `reorg` | Counters, with `deep_count` for reorganizations deeper than 20 blocks |

Checkpoints come every 5 blocks; a block is final 6 to 10 blocks after it while stakers vote. `getblockinfo` and `gettxstatus` return `confirmations` and `final` per block. Book a found block when it is final, undo the booking if it is orphaned before that. Details: `finality.md`, `exchanges.md`.

## 14. Health checks

### 14.1 Command line

```
z0d status [--network main|test|dev] [data_dir] [rpc_addr] [--json]
```

It reads `<data_dir>/rpc-token`, calls `getstallreport` and prints the tip, the peers, one line per family (`LATE` when late), one line per active anchor chain (`STALE` when not fresh) and the `why` lines. Exit status 2 while stalled, 0 otherwise. `--json` prints the report as JSON. Line by line meaning and the recovery steps: `deployment.md` section 5.

### 14.2 What to watch

Poll these every 30 to 60 s and alert on:

| Check | Source | Alert |
|---|---|---|
| Node stalled | `getstallreport.stalled` | true |
| Finality conflict | `getstallreport.finality_conflict` | not null: stop and follow `deployment.md` section 6 |
| Family late | `lanes[].late` for your family | true |
| Blocks refused | `lanes[].last_refused` | a new reason |
| Anchor stale | `anchors[].fresh` of your chains | false |
| Feed refused | `anchors[].feed_last_refused` | newer than `feed_last_accepted` |
| Relay lag | `getanchorstate` `chains[].lag_blocks`, `lag_seconds` | above `freshness_n`, or above half of `max_tip_age` |
| Dogecoin co-child | `getblocktemplate` `cochild_ready` (Scrypt) | false: mine without Dogecoin (6.4) |
| Peers | `peers.outbound` | 0 |
| Parent nodes | parent node `getblockchaininfo` | not synced, or not on its main chain |
| Finality | `getfinality.mode` | `stalled` or `conflict` |

### 14.3 Recovery order

1. Clock: NTP synchronised on every host.
2. Peers: at least one outbound peer.
3. Parent nodes: synced and reachable.
4. Header feed: on `UnknownPrev`, feed again from `tip_height + 1` (section 4.2). On `AuxPow`, `Encoding` or `ChainId`, check the bytes against section 5; keep the header and report it if it is a valid parent block.
5. Refused blocks: `Anchor(Stale)`, `Anchor(TipTooOld)`, `Anchor(UnknownAnchor)` follow from the feed. `Anchor(Underpaid ...)` and `Anchor(Bip34)` mean the parent coinbase is wrong: compare it with `getanchorstate`. `TimeNotAfterMedian` and `FamilySpacing` mean an old template: take a new one.
6. Restarting z0d is safe; feed the parent headers again afterwards.

## 15. Pool share

The parent chain revenue a pool's z0 blocks bring to the treasury is public chain data: a pool computes it with its own z0d and parent nodes, per week and parent coin.

### 15.1 Which blocks count

1. The pool of a z0 block is the recipient of its pool note: the miner note paid to `payout` of `getblocktemplate`, not to a `payouts` entry. A block with a single miner note names that note's recipient. A block whose `payouts` take the whole miner amount has no pool note and counts for no pool. A pool that wants its blocks counted keeps a remainder for `payout` in every template: more than 0, at least 0.01 Z0 when there are `payouts`.
2. Each parent block a seal names is one row of `getpoolshare`: the AuxPoW parent or the Quantus block, and each Dogecoin co-child. For AuxPoW blocks the amount is what the parent coinbase in the seal pays the treasury. A Quantus row has no amount; the reward is read from the Quantus node.
3. A row counts once its parent block is on the parent chain's main chain and mature: 100 confirmations on DigiByte and Litecoin, 240 on Dogecoin, finalized on Quantus. A parent block unknown to the parent node or off its main chain counts nothing. A seal whose parent header did not meet the parent target never became a parent block and counts nothing.
4. A share of it per pool, week and parent coin is `floor(sum of matured treasury amounts * bps / 10000)` in the coin's base units, for a share of `bps` basis points. Weeks start Monday 00:00 UTC; a block belongs to the week of its z0 header time.
5. The pool is identified by its z0 payout address. The explorer's pool pages show the totals and any payments listed for it (`explorer.md`, Pool share).

### 15.2 scripts/pool-share.sh

```
scripts/pool-share.sh --token-file <data_dir>/rpc-token --from 1000 --to 2000 --pool z01q... \
  --dgb http://127.0.0.1:14022 --dgb-cookie FILE --doge http://127.0.0.1:22555 --doge-cookie FILE \
  --ltc http://127.0.0.1:9332 --ltc-cookie FILE --qtc http://127.0.0.1:9944
```

It reads the `getpoolshare` rows, asks the DigiByte, Litecoin and Dogecoin nodes `getblockheader` and the Quantus node `chain_getBlockHash` and its finalized head, and prints each row with its status (`matured`, `waiting`, `orphaned` or `unknown chain`) and the totals per pool and parent chain.

For DigiByte, Litecoin and Dogecoin, a block stays `waiting` when the node reports warmup or returns an inconclusive header reply. The next run checks it again. A block-not-found reply or a confirmation count of -1 marks the block `orphaned`.

| Option | Meaning |
|---|---|
| `--json` | Output as JSON |
| `--bps N` | Share in basis points (default 0: revenue only) |
| `--dgb-maturity`, `--ltc-maturity`, `--doge-maturity` | Confirmations (defaults 100, 100, 240) |
| `--dgb-cookie`, `--ltc-cookie`, `--doge-cookie` | Read a node cookie file |
| `--days N` | Only the z0 blocks of the last N days |
| `--rows FILE` | Saved `getpoolshare` rows instead of z0d |
| `--replies DIR` | Parent answers from files, for a dry run |
| `--status-out FILE` | Also write each parent block's status, for the explorer pool pages |

With `QTC_AMOUNT_CMD` set, the script runs it with the Quantus block hash and number and takes the printed number as the block reward in planck. Without it, matured Quantus blocks are listed under `pending_amount`. The script needs python3.

## 16. Go-live checklist

Nodes:

- [ ] z0d of the release, on main, synced; `getinfo` shows the expected network, and peers with at least one outbound.
- [ ] Every host on NTP.
- [ ] Parent nodes synced on their main chains: DigiByte for SHA256d; for Scrypt the chosen parent (DigiByte, Litecoin or Dogecoin) and a Dogecoin node if it is declared as co-child.
- [ ] Quantus node built from source with `patches/quantus/0001-z0-job-header.patch` (section 9), not a released binary, started with `--rewards-inner-hash` equal to `getregistry` `treasury.quantus_rewards_preimage`; its jobs carry `header`.

Feed and templates:

- [ ] Header feed running for every chain used; `getanchorstate` `tip_height` within `freshness_n` of each parent node and `pooled_headers` draining.
- [ ] DigiByte feed includes all five algorithms.
- [ ] Dogecoin headers sent as header plus AuxPoW only, no transactions after it.
- [ ] Templates declare `anchors`: exactly one `parent` for SHA256d and Scrypt; a Dogecoin `cochild` only next to a parent.
- [ ] From the aux lock (7.4): a Scrypt pool that mines Dogecoin declares it; empty tree slots are the zero hash; a free child next to or on Dogecoin's slot gets a `vacant` entry in the seal.
- [ ] New template and clean jobs on every parent tip and every z0 tip.

Seals and treasury:

- [ ] Treasury scripts taken from `getregistry` or `getanchorstate` at start, not from config.
- [ ] Parent coinbase pays the treasury everything, all other outputs 0, BIP34 height of anchor + 1; checked against the parent node (for example a BIP23 proposal) before mining.
- [ ] Seal coinbases in legacy serialization; parent header bits equal to the parent's required bits.
- [ ] One block of each family accepted (`extended`) on test before main.

Payouts and accounting:

- [ ] `payout` is a registered address of the pool; every template leaves it a nonzero remainder (at least 0.01 Z0 with `payouts`).
- [ ] `skipped` entries are paid another way.
- [ ] Found blocks booked at finality; reward notes spent only after 20,160 blocks.
- [ ] `getpoolshare` and `scripts/pool-share.sh` run against your own nodes.

Monitoring:

- [ ] `z0d status` exit code and the checks of section 14.2 alerting.
