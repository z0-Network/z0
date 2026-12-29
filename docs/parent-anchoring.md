# Parent anchoring

This page specifies how z0 ties its proof of work to real parent chains: the header relay, the
anchor registry, the seal rules R1 to R5 and the treasury rule per anchor. It describes the main
profile. Anchoring is required from genesis. A short summary for miners and pools is in
`parent-chains.md`; pool integration details are in `POOL-OPERATORS.md`.

## 1. What is enforced

Every z0 seal must prove that its work was done on a real, healthy chain of its family, at that
chain's recent tip, with that chain's real difficulty, in a template whose coinbase pays the
treasury. Without this a miner could invent a parent header that no parent node ever sees and
mine z0 with it at the same cost as honest merged mining.

z0 does not require the parent block to win its own chain. Shares that miss the parent's target
are valid z0 seals, and z0 rewards never depend on parent blocks being found, published or
confirmed.

The rule is public and deterministic. Every node checks it from data inside the z0 chain. No
signer, oracle or allowlist is involved, and plain z0 nodes need no parent node.

Terms:

- **Anchor:** the block a seal's work builds on in a registered chain: the AuxPoW parent header's
  `prev_hash`, a co-child header's `prev_hash`, or the Quantus header's `parent_hash`.
- **Parent position:** the anchor chain's block is the seal's own AuxPoW parent header or
  Quantus header.
- **Co-child position:** the anchor chain's block sits in the same merged-mining tree as z0
  (Dogecoin under a DigiByte or Litecoin parent).
- **Parent-grade seal:** a seal whose hash also meets the anchor chain's own target.

## 2. Header relay

z0 blocks carry the headers of the registered chains. Each node validates them and keeps, per
chain and per z0 branch, a tree of relayed headers starting at the registry checkpoint. The best
relayed branch of a chain is the one with the most verified work; ties go to the branch relayed
first. The z0 chain therefore holds a light-client view of each registered chain, and every node
sees the same view. A node's own parent-node connection only feeds headers into its templates.

**R2. Relayed headers.** Every relayed header:

- links to the chain's checkpoint or to a header already relayed in the same z0 branch;
- has exactly the bits the chain's difficulty rule requires, and its proof of work meets them
  (Dogecoin: through its AuxPoW when merge-mined, under Dogecoin's own `CAuxPow::check`);
- has a time after the median of the previous 11 and no more than 7,200 s after the z0 header
  time;
- stays within the chain's `max_headers_per_block`;
- lies inside the relay window: with `top` the highest height relayed for the chain in the
  branch, a header at height `h` needs `h + 2,880 > top` and `h < height(best tip) + 2,880`. A
  relayed header counts as relayed, and can serve as an anchor, while `height + 2,880 >= top`.
  `freshness_n` is always below 2,880.

Anyone may relay. A pool relays what its own seals need, and a seal may relay its own missing
headers in the same block. Chains nobody uses get no headers.

Faking the relay means producing headers at the chain's real difficulty and out-weighing the
real chain, which is a majority attack on that chain.

### 2.1 Per-chain verification

| Chain | Header format | Proof of work | Difficulty rule |
|---|---|---|---|
| DigiByte | 80 bytes, algorithm in `version & 0x0f00` | SHA256d, scrypt, Skein, Qubit and Odo, each against its own target; Groestl is refused | MultiShield V4 |
| Litecoin | 80 bytes | scrypt | retarget every 2,016 blocks (3.5 days at 150 s), pow limit `1e0fffff`, Litecoin's full-period look-back and 1-bit shift |
| Dogecoin | 80 bytes plus AuxPoW | scrypt, directly or through the AuxPoW parent | DigiShield, 60 s, pow limit `1e0fffff` |
| Quantus | unsealed Substrate header, nonce and a state read proof | QPoW (Poseidon header hash) | difficulty proven from runtime storage |

**DigiByte.** All five active algorithms are verified, because DigiByte's `prev_hash` names the
previous block of any algorithm; verifying only SHA256d and scrypt would let free unverified
headers sit on top of the real tip. Work hashes: SHA256d; scrypt; Skein = SHA256(Skein-512);
Qubit = Luffa-512, CubeHash-512, SHAvite-3-512, SIMD-512, ECHO-512, truncated to 256 bits;
Odo = Odocrypt keyed by `nTime - nTime % 864,000`, then Keccak-p[800, 12]. Algorithm codes in
`version & (15 << 8)`: scrypt 0, SHA256d 2, Skein 6, Qubit 8, Odo 14 (shifted by 8).

MultiShield V4 takes the median time past of the last block and of the block 50 back, and the
last block of the same algorithm. The averaging timespan is 750 s (10 x 5 algorithms x 15 s),
damped by 1/4 and clamped at -8%/+16%, with a 4% adjustment per block of algorithm imbalance and
pow limit `0x1e0fffff`. Chain work follows DigiByte's `GetBlockProof`: the geometric mean of the
next targets of the five active algorithms, scaled by 2^7. The search for the previous block of
an algorithm stops 20,000 blocks below the parent. A DigiByte checkpoint carries at least the 60
blocks below it, with versions, plus the last block of every algorithm, and lies after the Odo
activation.

**Dogecoin.** The relay encoding of a Dogecoin header is its native serialization with the AuxPoW
parent coinbase in legacy form, `hashBlock` zero, shortest CompactSize and no trailing bytes. The
node's header feed re-encodes what a Dogecoin node returns.

**Quantus.** Quantus headers carry neither the required difficulty nor a time, so each relayed
header comes with a read proof, at the header's own state root, of two values:

- `QPoW::CurrentDifficulty` (U512): the difficulty its child must meet;
- `QPoW::LastBlockTime` (ms): its time.

Storage keys are `twox128("QPoW") ++ twox128(item)`. The proof is checked with the Substrate
LayoutV1 node codec and BlakeTwo256 (`z0_qpow::trie`). A relayed Quantus header is valid when
its nonce is not zero and `nonce_hash < U512::MAX / parent's proven difficulty`, its number is
the parent's plus one, its time does not go back, and its block hash is the Poseidon header hash
over `[PreRuntime(pow_, preimage), Seal(pow_, nonce)]`. Chain work adds the difficulty. The
Quantus checkpoint carries `next_difficulty`, the `QPoW::CurrentDifficulty` at the checkpoint.

### 2.2 Storage and pruning

Results that depend only on the parent chain are cached in a shared store; the per-branch view is
a layered set of hashes with heights, one window per chain. At finality the views below the final
block are released and the store is cut 25,760 blocks below the highest height relayed in the
final block's view. Relayed headers inside finalized z0 history are final as well (`finality.md`).

Typical relay volume with all four chains in use:

| Chain | Interval | Relayed per header | Headers per day | Per day |
|---|---|---|---|---|
| DigiByte (all algorithms) | 15 s | 80 B | 5,760 | 461 KB |
| Litecoin | 150 s | 80 B | 576 | 46 KB |
| Dogecoin (with AuxPoW) | 60 s | about 0.8 KB | 1,440 | about 1.15 MB |
| Quantus (with read proofs) | 12 s | about 230 B plus proofs | 7,200 | about 2.5 MB |

Verification costs a few seconds of CPU per day.

## 3. Anchor registry

The registry is consensus data in the network parameters. Each entry:

```text
AnchorChain {
  id:               u8          // index used in seals
  name, ticker
  families:         [Sha256dAuxPow | ScryptAuxPow | QuantusQpow]
  positions:        { parent: bool, cochild: Option<aux_chain_id> }
  activation:       z0 height from which seals may use it
  deactivation:     Option<z0 height>
  header_format:    Bitcoin80 | DgbMultiAlgo | DogeAuxPow | QuantusSubstrate
  difficulty_rule:  Retarget | DgbMultiShield | DogeDigiShield | Asert | QuantusStorageProof | Fixed
  checkpoint:       { hash, height, time, version, bits, chainwork, history }
  freshness_n:      blocks below the relayed best tip
  max_tip_age:      seconds (anchor time vs z0 header time)
  floor:            easiest required target still counted healthy
  max_headers_per_block
  treasury: {
    script:         scriptPubKey | Quantus rewards account
    share_ppm:      1_000_000
    subsidy:        schedule(height) -> minimum treasury amount
  }
  bip34:            coinbase height required
}
```

The main profile registers exactly these four chains, all active from genesis
(`approved_registry` in `crates/z0-node/src/anchoring.rs`). A node refuses a main or test
network file whose registry differs in chains, treasury scripts, families, positions, header
format, difficulty rule, BIP34 or subsidy.

| Id | Chain | Families | Positions | `freshness_n` | Max tip age | Headers per z0 block | BIP34 | Subsidy floor |
|---|---|---|---|---|---|---|---|---|
| 1 | DigiByte | SHA256d, Scrypt | parent | 20 | 7,200 s | 64 | yes | none |
| 2 | Dogecoin | Scrypt | parent, co-child (aux chain id 0x62) | 5 | 7,200 s | 32 | yes | 10,000 DOGE |
| 3 | Quantus | QPoW | parent | 25 | 7,200 s | 64 | no | none (the runtime mints the whole reward) |
| 4 | Litecoin | Scrypt | parent | 3 | 7,200 s | 32 | yes | 50 LTC, halving every 840,000 blocks |

Treasury addresses (100% of each anchor coinbase, from block 72,000 less the miner share, `parent-chains.md`):

| Chain | Address | Script or account |
|---|---|---|
| DigiByte | `dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9` (P2WPKH) | `0014793a6950cd8b390923dbde45e8d1d01357a764f2` |
| Dogecoin | `DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj` (P2PKH) | `76a9146f0eb21fc9ac9463d96da8dc42e08862c5798af488ac` |
| Quantus | `qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD` (SS58 prefix 189) | account `3471d7e76f686b1a8fa5e36d8f6f7a13597e5b7b08adb8d03cc3098f4e4014cb`, the wormhole account of inner hash `0xf44839bda2b3ff14433c7f656ecfb28b59d28b31a1fb5b0d603b72a143cb6f7b` (QPoW miners pass it as `--rewards-inner-hash`) |
| Litecoin | `ltc1q2pf74ee59ret0g8735dz4m37xh99exyzyu3vgv` (P2WPKH) | `00145053eae73428f2b7a0fe8d1a2aee3e35ca5c9882` |

Registry changes:

- Adding a chain or changing an entry's rules is a network upgrade with an activation height.
- Deactivating an entry narrows what is valid (a soft fork).
- A release may refresh a relay checkpoint as a data update that descends from the old one; it
  only shortens catch-up.
- Following a registered chain's own hard fork (header or proof-of-work change) needs a z0
  release with an activation height.

The registry code is generic: the `Bitcoin80` format, the Bitcoin retarget and aserti3-2d rules
are implemented for possible later entries. Dev networks may use regtest parents with the
`Fixed` rule.

## 4. Seal format

The relay section and the anchor list travel in the seal bytes, so the ledger body format is
unchanged:

- `BlockSeal`, tag 3: the inner seal, then `AnchorSection { relay batches, anchors }`.
- The relay batches and the anchor declarations (kind and chain of each anchor) are bound into
  the header's body root (`body_root_anchored`).
- A co-child proof is bound by the work itself: the co-child header hash is in the tree root the
  parent coinbase commits to, and its coinbase is merkle-bound to that header.

```text
AnchorProof::Parent  { chain_id_in_registry }
     // the anchor is the seal's own AuxPoW parent header or Quantus header
AnchorProof::CoChild { chain_id_in_registry,
     child_header:    [u8; 80],            // the Dogecoin block header
     chain_index:     u32,                 // its slot in the same merged-mining tree
     chain_branch:    Vec<[u8; 32]>,       // child block hash -> tree root
     child_coinbase:  bytes,               // the child block's coinbase
     coinbase_branch: Vec<[u8; 32]> }      // coinbase -> child_header merkle root
```

z0's aux chain id is `0x7A30`. Dogecoin's `0x62` shares z0's slot in every depth-1 tree (the
difference of the ids is even), so a tree holding z0 and a Dogecoin co-child has depth 2 or more.

## 5. Seal rules

These rules apply in `Chain::submit_full` after the seal and work checks. They are mandatory from
height 0 on the main profile.

- **R1 Registry.** Each anchor names an active registry entry that lists the seal's family and
  the position used, and no chain is named twice. A SHA256d or Scrypt seal names exactly one
  `Parent`; a co-child alone is refused (`NoParent`). A QPoW seal anchors Quantus in the parent
  position. Every declared anchor must pass R3 to R5.
- **R2 Relay.** As in section 2.
- **R3 Fresh and healthy.** The anchor is on the best relayed branch of its chain, at most
  `freshness_n` blocks below its tip. The anchor's time is within `max_tip_age` of the z0 header
  time. The required difficulty at the anchor is at least the registry floor (Quantus: its proven
  difficulty is at least the registry minimum).
- **R4 Real template fields.**
  - Parent position: the parent header's `bits` equal the bits the chain's rule requires at the
    anchor. DigiByte: the version's algorithm matches the family (SHA256d or scrypt). Dogecoin: a
    plain Dogecoin block with chain id 0x62. Quantus: `parent_hash` is the anchor and
    `number = anchor + 1`.
  - Co-child position: the child header's `bits` are the required bits, and its version carries
    the AuxPoW flag and chain id 0x62. Its hash sits at the slot
    `expected_chain_index(nonce, 0x62, depth)` gives, under the same tree root, nonce and size as
    z0's own slot, and in a different slot.
- **R5 Treasury per anchor.**
  - Parent position: the parent coinbase pays the entry's treasury script at least
    `ceil(max(coinbase total, subsidy at anchor height + 1) * share_ppm / 1e6)`. With BIP34 the
    coinbase height must equal `anchor height + 1`.
  - Co-child position: the child coinbase, merkle-bound to `child_header`, pays the child entry's
    treasury script in the same way, with the child's BIP34 height.
  - Quantus: the seal's rewards preimage hashes to the registry account (the same Poseidon
    rehash as `qp_wormhole::derive_wormhole_address`). The Quantus runtime mints the whole reward
    and fees to that account.
  - A passing parent anchor's R5 replaces the network-wide parent-coinbase rule. That rule still
    applies to seals without anchors, which exist only on dev networks with anchoring off.

Exact bits matter: with them, the work is valid work for that chain at that tip, and a
parent-grade hash is a valid block of that chain whether or not the pool publishes it.

From the aux lock height a Dogecoin block anywhere in z0's tree must be declared as a co-child,
so its coinbase pays the Dogecoin treasury (`POOL-OPERATORS.md` 7.4).

## 6. Choosing anchors

| Pool runs | Seal anchors |
|---|---|
| DGB (SHA256d algorithm) + z0 | Parent: DigiByte |
| LTC + z0 | Parent: Litecoin |
| LTC + DOGE + z0 | Parent: Litecoin, co-child: Dogecoin (or Dogecoin as a plain child before the aux lock) |
| DOGE + z0 | Parent: Dogecoin |
| DGB (scrypt algorithm) + z0 | Parent: DigiByte |
| DGB (scrypt algorithm) + DOGE + z0 | Parent: DigiByte, co-child: Dogecoin |
| Quantus + z0 | Parent: Quantus |

Dogecoin's `CAuxPow::check` places one restriction on a parent: its chain id must not be 0x62.
A DigiByte or Litecoin header with enough work is accepted, so Dogecoin works under either
Scrypt parent.

Switching between registered chains of a family is pool configuration only. Other merge-mined
chains in the tree are plain children: the pool adds and removes them in its config, z0 never
sees their coinbases, and their revenue is not enforced by consensus.

| Consensus (network upgrade) | Pool configuration |
|---|---|
| Proof families and their work functions | Which registered chain a pool anchors to |
| Registry entries: chains, header format, difficulty rule, `freshness_n`, health limits | Plain children: which, how many, enabled or not |
| Treasury scripts, shares, subsidy floors, the Quantus account | Declaring Dogecoin as a co-child (required from the aux lock) |
| z0 aux chain id `0x7A30`, commitment format, co-child proof format | Tree size, slot nonce, child order and priority |
| Following a registered chain's own hard fork | Payout scheme, vardiff, Stratum, accounting |

## 7. Chain events

| Event | Effect |
|---|---|
| A registered chain stalls | Seals anchor on its last tip until `max_tip_age` passes, then R3 fails. Pools switch to another registered chain of the family. If a whole family has no healthy chain, that family pauses, the others keep z0 live, and the difficulty rule lets the family restart later. |
| A chain's difficulty collapses | Below the floor it stops counting as healthy and seals cannot use it. |
| Short reorg (under `freshness_n`) | Normal. Seals anchored on the losing tip stay valid z0 blocks. |
| Deep reorg or majority attack on the chain | The attacker's branch becomes best in the relay only with real majority work. z0 is never reorganized by parent events. |
| A chain changes its header or proof of work | Its relay fails R2 until a z0 release updates the entry at an activation height. |

## 8. What the rules do not guarantee

- **Publication.** A pool can withhold a parent-grade block and lose nothing in z0; it also
  gains nothing, because that block would have paid the treasury. Withholding is not penalized.
  Since R4 enforces exact bits, whether a seal was parent-grade is public, so withheld blocks
  can be counted from chain data.
- **Hashrate outside z0.** Mining a parent chain without z0 pays no treasury.
- **Fees.** z0 does not see the full parent block. The subsidy floor bounds what a pool can leave
  unclaimed.
- **Orphans.** An orphaned anchor block pays nothing.
- **Plain children.** Their coinbases are outside consensus.

The treasury's expected receipts per anchor chain are `f x that chain's block reward rate`, where
`f` is the z0-committing share of its hashrate.

## 9. Node and pool interface

Node RPCs:

- `submitparentheaders`: admits relayed headers; each is checked against its own chain's rules.
- `getanchorstate`: the registry, relay tips and aux lock state.
- `getblocktemplate` takes `anchors` and returns `relay_hex`. Templates relay the admitted
  headers that extend the tip's relay view; the pending header pool is pruned on new tips.

Pools:

- Treasury scripts are read from the node's registry, never from pool configuration. A lane whose
  anchors are not active registry chains of its family refuses to start.
- DigiByte templates take the algorithm as a parameter:
  `getblocktemplate [{"rules":["segwit"]}, "sha256d" | "scrypt"]`; the pool checks the template's
  algorithm bits (`version & 0x0f00`).
- A Dogecoin co-child is built by the pool from Dogecoin's `getblocktemplate`, with version
  `(template & 0xffff) | 0x100 | (0x62 << 16)` and a coinbase paying the registry script, and a
  found block is submitted with `submitblock` as `header || CAuxPow || varint(n) || coinbase || txs`.
- Before mining on a new parent or co-child tip, the pool validates the candidate with a BIP23
  proposal: the treasury-paying candidate must be accepted and the same candidate claiming one
  unit more must be refused with `bad-cb-amount`. If either check fails, the lane gets no template.
- Quantus headers and read proofs come from `chain_getHeader`, `chain_getBlockHash` and
  `state_getReadProof`.

Lane configuration and Stratum details are in `POOL-OPERATORS.md`.

## 10. Tests

| Where | What |
|---|---|
| `z0-mining/tests/anchoring.rs` | compact targets; Litecoin retarget, DigiShield and ASERT; the DigiByte algorithm field; Dogecoin AuxPoW relay round trip; relay rules; per-branch views and most-work forks; fake parents refused (zero prev, fabricated, unrelayed, unworked relay); wrong bits; freshness (N valid, N+1 refused); tip age; floor; subsidy floor; BIP34; another chain's script; activation gating; a co-child alone refused; Litecoin parent with Dogecoin co-child and tamper cases; Quantus treasury account; registry validation |
| `z0-mining/tests/dgb.rs` | 300 consecutive DigiByte mainnet headers: every header of all five algorithms meets its target; MultiShield reproduces 200 real `bits`; a seal anchored on the real tip |
| `z0-mining/tests/ltc_relay.rs` | Litecoin mainnet headers relayed across a retarget with the exact bits |
| `z0-mining/src/addr.rs` | Base58Check, Bech32, CashAddr, BLAKE2b and SS58 vectors; the treasury addresses |
| `z0-qpow` | Substrate trie read proofs checked against proofs generated by sp-trie |
| `z0-node/tests/anchoring.rs` | network file pins; unset checkpoints refused off dev; header feed with a fake refused; anchored blocks through `getblocktemplate`/`submitblock`; replay after restart |
