# z0 parent chains, merged mining and the treasury rule

This page describes the main profile. The header relay and the anchor rules R1 to R5 are specified in `parent-anchoring.md`.

## Parent chains of the main profile

Source: `approved_registry` in `crates/z0-node/src/anchoring.rs`.

| Registry id | Chain | z0 families it anchors | Position | Freshness (blocks below the relayed tip) | Relayed headers per z0 block | Treasury address |
|---|---|---|---|---:|---:|---|
| 1 | DigiByte | SHA256d, Scrypt | parent | 20 | 64 | `dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9` (P2WPKH) |
| 2 | Dogecoin | Scrypt | parent or co-child | 5 | 32 | `DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj` (P2PKH) |
| 3 | Quantus | QPoW | parent | 25 | 64 | `qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD` (wormhole account of the rewards inner hash `f44839bd...43cb6f7b`) |
| 4 | Litecoin | Scrypt | parent | 3 | 32 | `ltc1q2pf74ee59ret0g8735dz4m37xh99exyzyu3vgv` (P2WPKH) |

1. One chain, three proof families, a 30-second block target. Each family aims at 90 seconds while all three are active, 60 seconds with two and 30 seconds with one.
2. An anchor's header time must be within 7,200 seconds of the z0 header time.
3. All four treasury addresses are single-key addresses held by the project. A governance update cannot change them. They change only with a new release (`governance.md`).
4. z0 nodes follow the parent header chains themselves from a checkpoint in the genesis parameters. Parent-chain reorganisations and difficulty are inputs to z0 block validity.

## How the library is split

| Layer | What it is | Adding one needs |
|---|---|---|
| Proof family (`ProofFamily`) | What z0 nodes verify: the work function and the witness format | A consensus upgrade |
| Anchor chain (registry entry) | One parent chain inside a family: header format, difficulty rule, checkpoint, treasury | A governance update for a header format that is already implemented, a consensus upgrade otherwise |

The registry code is generic. The `Bitcoin80` header format and the Bitcoin and Litecoin retarget rules are implemented, so source comments and tests mention eCash as a possible later entry.

## Seal and anchor rules in short

1. A z0 block carries a seal of one family. For SHA256d and Scrypt the seal is an AuxPoW proof: a parent-format header whose coinbase commits to the z0 header through a merged-mining tree. For QPoW it is the unsealed Quantus header (164 bytes) plus a nonce whose high 256 bits are the z0 commitment.
2. The seal hash must meet the z0 target of its family. It does not have to meet the parent chain's target, so a seal is not necessarily a valid parent block, and no z0 reward depends on a parent block being found or confirmed.
3. From the anchoring start height, every seal must carry anchors, and every anchor it declares must pass the rules: the anchor is a header on the relayed best branch of a registered chain, fresh within the limits in the table, with exactly the chain's required difficulty bits, and its coinbase pays that chain's treasury.
4. A SHA256d or Scrypt seal declares exactly one parent anchor: the AuxPoW parent header is a block of a registered chain. Its coinbase always pays that chain's treasury. A Scrypt pool picks DigiByte, Litecoin or Dogecoin as its parent.
5. Dogecoin can be the AuxPoW parent of a Scrypt seal, or a co-child that sits in the same merged-mining tree as z0 under a DigiByte or Litecoin parent. A declared co-child pays the Dogecoin treasury too. A co-child alone does not anchor a seal.
6. From the aux lock height (`POOL-OPERATORS.md` 7.4) a Dogecoin block in z0's tree must be declared, so its coinbase pays the Dogecoin treasury; Dogecoin's slot is otherwise z0's, empty, or shown to hold another chain's block. A co-child alone still does not anchor a seal. Other merge-mined chains stay free.

## Treasury rule

Implemented in `crates/z0-mining/src/treasury.rs` and `anchor.rs` (rule R5). Tests: `tests/treasury.rs` and the pool's `e2e_treasury.rs`.

1. AuxPoW anchors. The parent coinbase always pays its own chain's treasury, on SHA256d and on Scrypt, and so does every declared co-child coinbase. Below the split height (item 3) each must pay the chain's treasury script at least 100% (`share_ppm` 1,000,000) of the larger of the coinbase total and the subsidy at that height. Integer rule: `paid >= ceil(total * share_ppm / 1e6)`.
2. Quantus. The seal's Quantus header must name the treasury's rewards preimage, so the whole Quantus block reward goes to the treasury account. From the split height a miner slot is excepted (item 3).
3. Parent split. From the split height (block 72,000 on main, the 6 January 2027 network upgrade) the miner keeps a share of the parent reward: 5% for the first two months of z0 blocks, then a quarterly ladder counted from the split height. From block 3,153,601, where the founders' reward ends, the treasury rule ends too and the miners keep 100%:

| Z0 height (main) | 72,000 to 247,199 | then per 262,800 blocks (a quarter) | | | | | | | | | | 2,875,200 to 3,153,600 | from 3,153,601 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Miner share | 5% | 10% | 15% | 20% | 25% | 30% | 35% | 40% | 45% | 60% | 75% | 90% | 100% |

   On SHA256d and Scrypt the treasury output carries the rest, rounded up. On Quantus the split is by block: Quantus block `n` is a miner slot when `floor(n * s) > floor((n - 1) * s)`, and only a slot may pay another account. Details and pool steps: `POOL-OPERATORS.md` 7.5.
4. Below the split height miners and pools are paid in Z0 only for the blocks they seal for z0. A miner keeps a parent-chain reward only by mining that parent block without sealing z0.
5. Limit. z0 sees only parent blocks that are used in z0 seals. It cannot make anyone merge-mine.
6. The protocol does not constrain what the holder of the treasury keys does with the funds.

## Quantus details (crate `z0-qpow`)

Facts read from Quantus-Network/chain at commit 75fe2ccc (2026-11-16):

1. Work: `hash = BE-U512(qp_poseidon_core::hash_squeeze_twice(pre_hash || nonce64))`, valid iff `hash < U512::MAX / difficulty`. Any non-zero nonce is allowed.
2. Pre-hash: the Poseidon header hash of the unsealed header. z0 reimplements it in `z0_qpow::header` and matches an upstream vector.
3. Rewards: the mining-rewards pallet mints the whole block reward plus fees to one wormhole address, derived from the rewards preimage. A Quantus block cannot pay two parties.
4. z0 target rule: `floor(hash / 2^256) <= T`.
5. A stock quantus-node sends only the mining pre-hash to miners, but a z0 QPoW seal must carry the unsealed header. Pools therefore run quantus-node with the patch in `patches/quantus/0001-z0-job-header.patch`, which adds an optional `header` field to the mining request that stock miners ignore. Quantus itself is not changed.

## Permissionless merged mining

Any pool can merge-mine z0 without asking anyone.

1. Templates: a pool builds its own z0 templates from its own z0d (`getblocktemplate`).
2. Validity: a z0 block is valid by public rules that every node checks: the seal, the per-family difficulty, the anchor and treasury rules, and the ledger rules. Block validation contains no signature of the project, the treasury or a template signer.
3. Parent nodes: the only parent-node patch in this repository is the Quantus one above.
4. Peering: z0d P2P has no allowlist.
5. Defaults. The released miner connects to the project-run pool unless configured otherwise, and that pool holds miner balances until payout (`threat-model.md`).

## Multi-family consensus (implemented in `z0-mining`, tests in `tests/dual_family.rs`, `tests/active_families.rs`, `tests/family_spacing.rs`, `tests/fork_choice.rs`)

1. **Header v2** (181 bytes) has a `family` byte. The seal commitment covers it, and a seal must match its header's family.
2. **Block budget.** Each family runs its own ASERT schedule in seconds at the block target times the number of active families (90 s with three on main), giving a combined 30 s. A family is active while its latest block is less than 10 minutes (20 block times) older than the parent. A family that stops is out of the count after those 10 minutes and the others share the 30 s between them, so the chain keeps 30 s blocks with one, two or three families. Every rule here is in seconds, none in blocks, so a change of block time is one parameter.
3. **Spacing.** A block is stamped at least 45 s after the latest block of its family while all three mine (30 s with two, 15 s with one), half the spacing the family aims at, from the first block of the network on. A wrong starting difficulty therefore cannot flood the chain, and a family with more hashrate than its difficulty asks for runs ahead of its schedule only until its difficulty has risen to meet it.
4. **Liveness.** A family's target is judged at the parent's time, so a silent family eases while the others mine. Within 10 minutes of schedule either way from the level the family last settled at (its anchor) the difficulty halves or doubles every 10 minutes (half life 10 min); beyond that it moves ten times as fast, a factor 2 per minute. The anchor follows the family's schedule over about an hour, so after a real change of hashrate the target is quiet again at the new level. When the whole chain is silent for more than 600 s, a block is judged at its own time less 600 s, so every target eases with the clock, and the block that ends the stall keeps the stalled time in every family's schedule. The chain restarts by itself and stays at the eased level.
   - **Return.** A family that comes back keeps at most 20 minutes (2 half lives) of its absence in its schedule. Its first block can be easy, then it runs at most at twice its rate (the spacing rule) for some minutes and settles. In the simulation a family back after 6 h or a day made 131 to 134 blocks in its first 3 h against 120 on schedule.
   - **Fair share.** Over time each family gets one third of the blocks. The cover for a missing family lasts only while it is missing, and no family gets ahead of its own schedule, so hashrate swings, hopping and forward stamps leave the long run share at one third (`tests/difficulty_sim.rs`).
   - **Pools.** Nothing here needs pool support. The node puts the time and the target in every template and checks both in every block.
   - **Relay.** The first block after a silence may relay one parent header limit for every 30 s since its parent, at most 32 limits.
5. **Fork choice:**
   - Each family keeps a reference work that follows its blocks slowly (at most 1/1024 up and 1/256 down per block). A block weighs the geometric mean of the references times its own work over its family's reference, capped at 1.
   - A block whose family holds more than 6 of the latest 12 blocks of its branch weighs a quarter.
   - The tip is the branch with the highest sum of weights. From block 60,480 on main and test a tie between two QPoW tips goes to the one whose seal builds on the higher Quantus block; other ties go to the smaller block id. A justified or final checkpoint comes before weight (`finality.md`).
   - In the simulation one family alone, at 10x or more of its honest hashrate, replaced 6 blocks in about half of the trials and 20 blocks in at most 2 %. A family with almost no honest hashrate together with most of a second family can replace more, until a checkpoint is final.

## Tests and measurements

1. Implemented and tested in the pool's end-to-end tests: DigiByte SHA256d and Scrypt lanes, Dogecoin as parent and as co-child, Quantus.
2. Quantus end-to-end run against a real quantus-node on a development chain (`pool/scripts/e2e-real-quantus.sh`): the node imported 1,511 blocks mined through the pool in 4 minutes, and z0 accepted 262 QPoW blocks sealed from those jobs with 0 rejected shares.
3. QPoW GPU hashrate, one card, Windows, 2026-11-30: RTX 4050 Laptop, CUDA 102 MH/s, wgpu/Vulkan 30 MH/s. Not measured: CUDA under Linux and any AMD card.
4. Relayed Dogecoin headers are judged by Dogecoin's own AuxPoW rule (`AuxPow::check_native`). Tested on real mainnet headers: merge-mined with a legacy parent coinbase (6485093, 6485096), merge-mined with a segwit-serialized parent coinbase (6485095, re-encoded by the node's header feed), and mined without AuxPoW (6473909). Not tested against a running Dogecoin node.
5. After a long stall of all families the shipped pool hands over the headers of every parent chain oldest first.
