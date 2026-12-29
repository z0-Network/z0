# Why z0

An overview for users and exchanges. Every number on this page is the value of the `main` profile in the source tree (`crates/z0-core/src/params.rs`, `crates/z0-node/src/profile.rs`). Where a property is not implemented or not measured, the text says so. The open items are collected in `known-limitations.md` and the trust assumptions in `threat-model.md`.

## Status

1. The main network (`z0-main`) has been live since 12 December 2026, 00:00 UTC.
2. Payment proofs are zero-knowledge proofs of 1.4 MB (one input, two outputs) to 1.6 MB (eight inputs) each, and 1.0 to 1.4 MB from block 60,480.
3. Releases carry SHA-256 checksum files. Signed releases and builds reproduced by a second builder do not exist yet.

## The pitch

z0 is digital cash built for privacy and for the time after quantum computers.

1. Payments are private by default. The chain does not show who paid whom or how much. Block rewards and staking actions are public records (`privacy.md`).
2. Post-quantum cryptography. Authorization uses ML-DSA-87 (FIPS 204), note delivery uses ML-KEM-1024 (FIPS 203), commitments and nullifiers use SHA3 and SHAKE, and the proof system is a hash-based STARK whose Merkle trees and transcript use Poseidon2 over the BabyBear field.
3. Merged mining. Blocks are sealed by three proof-of-work families that are merge-mined with DigiByte (SHA256d and Scrypt), Dogecoin (Scrypt) and Quantus (QPoW).

- **Final in about 4 minutes, with staking.** Once at least 10% of the issued supply is staked in at least 16 bonds, a block is final 6 to 10 blocks after it. Stakers earn 30% of every block's base subsidy, 40% after the first three years.

4. Exchange tooling. Exchanges get a wallet server with subaddresses, payment proofs and view keys (`exchanges.md`).
5. A payment proof takes 4 to 5 s on an NVIDIA GPU and 25 to 42 s on a CPU. Proof size is the largest open item.

## What makes z0 different

### 1. Private by default

1. Every payment hides the sender, the recipient and the amount. There is no transparent payment type.
2. Amounts and recipients are inside the note, encrypted to the recipient's ML-KEM-1024 key.
3. A spent note is identified only by a nullifier, not by its commitment or address.
4. The proof covers membership in the whole note tree, not a small decoy group.
5. Node-to-node traffic is encrypted, payments are relayed with a Dandelion++ stem phase, and nodes can run over Tor (`privacy.md`).

Public on purpose:

1. Fees, input and output counts, proof sizes and timing.
2. Block rewards: the miner, development, founder and launch-reserve outputs publish amount and recipient.
3. Staking: bond denomination, session keys, votes and the full opening of every staking reward claim (`privacy.md`, "Staking").

The zero-knowledge property of the proofs rests on a masking construction that is the project's own addition to the proof system.

### 2. Post-quantum primitives

1. ML-DSA-87 signatures (FIPS 204) authorize spends and sign finality votes.
2. ML-KEM-1024 (FIPS 203) with a SHA3-512 key derivation and AES-256-GCM delivers notes.
3. SHA3-512 and SHAKE256 are used for note commitments, nullifiers, block ids and the checks inside the payment relation.
4. The STARK that proves a payment commits to its traces with Poseidon2 over BabyBear (width 24, 16-element digests) and derives its challenges from a Poseidon2 transcript. The d2 owner binding inside a note is also a Poseidon2 commitment. Poseidon2 is an algebraic hash with less cryptanalysis behind it than SHA3.
5. Classical parts: the P2P handshake is a hybrid of X25519 and ML-KEM-1024, light-wallet connections to a public node use ordinary TLS, the parent-chain treasury addresses are ECDSA keys, and the proof-of-work functions are classical.

### 3. Merged mining with three families

1. Three proof families share one chain with a 30-second block target (`parent-chains.md`). Each family runs its own difficulty adjustment and aims at 90 seconds while all three are active.
2. SHA256d is anchored on DigiByte. Scrypt is anchored on DigiByte or Dogecoin. QPoW is anchored on Quantus.

  An attacker strong in one family needs about 3x that family's honest hashrate.

3. Any pool can merge-mine z0 with the open pool software. Block validation contains no signer and no allowlist.
4. Treasury rule. Consensus requires that 100% of the value of the parent-chain coinbase goes to the z0 treasury address of that chain. From block 72,000 the miner keeps a share of it: 5% at first, rising every quarter, and 100% from block 3,153,601 (`parent-chains.md`). The three treasury addresses are fixed in the source and at genesis and are single-key addresses held by the project. Until block 72,000 a parent-chain miner who seals z0 blocks is paid in Z0 only.
5. A z0 seal references a recent parent-chain header. The seal hash must meet the z0 target and does not have to be a valid parent block.

### 4. Final in about 4 minutes, once enough is staked

- **What it means.** A final block can never be undone on any honest node. Wallets and the exchange API show a plain `final: true` flag (`exchanges.md` section 5).
- **When it starts.** Finality is switched on by stake, not by a date. It needs both:
  1. eligible stake of at least **10% of all Z0 issued** so far, and
  2. at least **16 bonds**.

  The node checks both once per key period (360 blocks, 3 hours). Until they hold, the chain runs on proof of work alone, like any proof-of-work chain, and exchanges count confirmations.
- **How fast.** A checkpoint every **5 blocks**. Stakers vote on it, and a link between two checkpoints counts with votes of at least 2/3 of the eligible stake. A block is final **6 to 10 blocks** after it, **about 4 minutes** on average at 30 s blocks.
- **Why the floor.** Finality never rests on a small stake or a few bonds while most coins are not staked. If the stake later falls below the floor, the last final block stays final and new blocks run on proof of work until the floor holds again.

### 5. Staking

1. 30% of every block's base subsidy is set aside as the staking budget of its epoch. An epoch is 2,880 blocks, 24 hours at the block target.
2. A staker locks coins in bonds of 100, 1,000, 10,000 or 100,000 Z0. The minimum stake is 100 Z0. A bond has no fixed term. It becomes active 1 epoch after creation and can exit 8 epochs after the epoch of its unbond request.
3. An active bond attests once per epoch and claims its share of the previous epoch's budget. Budget that nobody claims is never issued.
4. Checkpoint votes count once a tenth of the issued supply is bonded in at least 16 bonds. Until then no stake finality exists. A checkpoint is every 5th block, and a link between checkpoints needs votes of at least 2/3 of the full eligible weight (section 4).
5. Penalties. Two attestations for one epoch duty with different checkpoints reveal the bond's stake secret: that removes the bond from staking and returns its coins through a normal exit. Two conflicting checkpoint votes by one session key remove that key from voting for the rest of its 360-block key period, and the bond is not forfeited. Being offline has no penalty.
6. Staking is not anonymous in the way payments are. See `privacy.md`, "Staking".

### 6. Proof size, proving time and memory

Measured on 2026-12-09 with the release provers on a laptop with an Intel Core i9-13900H (20 threads, AVX2) and an NVIDIA RTX 4050 Laptop GPU (6 GB), parameter set `fork-pq128-zk-m5pre-k2-list4`, main keys `pa2-main` and `sa2-main`. The payment rows are the launch suite; suite 4 proves the same shapes in 1.4 to 1.6 MB and suite 5, from block 60,480, in 1.0 to 1.4 MB, with less time and memory (`exchanges.md`, "Proving"). Every time includes the prover's own check of the proof against the pinned keys. Single runs vary by about 30% with machine load.

| Proof | Proof bytes | CPU | NVIDIA GPU | Peak RAM | Verify (s) |
|---|---:|---:|---:|---:|---:|
| payment 1x2 | 1,924,984 | 25 to 42 s | 4 to 5 s | 1.5 to 1.7 GB on CPU, 0.5 to 0.6 GB with GPU | 1.29 |
| payment 2x2 | 2,120,751 | 58 to 72 s | about 10 s | 2.5 GB on CPU | 1.60 |
| payment 8x2 | 2,764,999 | 61 to 65 s | CPU (note 3) | 5.4 GB | 3.70 |
| stake attestation | 1,798,994 | 31 to 36 s | CPU only | 1.4 GB | 0.81 |
| bond creation, 1 input | 1,452,281 | about 30 s | CPU only | 1.2 to 1.6 GB | 0.84 |
| bond exit | 1,887,982 | 35 to 39 s | CPU only | 1.4 GB | 1.37 |

1. The wallet ships three payment provers and uses the fastest one the computer supports: a CUDA build when an NVIDIA GPU of the RTX 20 series or newer is present, an AVX2 build on most CPUs, and a baseline build for older CPUs. The lower CPU times are Windows, the higher ones Linux.
2. A 1x2 payment on the GPU uses 2.4 GB of video memory. The wallet starts the prover and loads the proving keys while you sign in, so the first payment is not slower than the next.
3. An 8x2 payment does not fit in 6 GB of video memory, so the CUDA build proves it on the CPU.
4. Verification is measured on the CPU of a node. Proof sizes are the same on every prover.
5. Security: 128 bits under the list-decoding bound of BCHKS25, which is not yet refereed, and about 117 bits under refereed bounds.

### 7. Exchange integration

What an exchange gets (`exchanges.md`):

1. Its own node and its own wallet server, with no third-party server.
2. A JSON-RPC wallet server for deposits, withdrawals and balances.
3. One subaddress per customer, so no memo is needed.
4. Payment proofs (`z0pay1...`) for withdrawal disputes.
5. Watch-only servers with view keys, so spending keys can stay offline.
6. `getsupply`, which lets anyone recompute the supply from their own node.
7. Each withdrawal needs one proof with the cost shown in section 6.

## What is built

### Implemented

1. Three merged-mining families with a 30-second block target and the parent-chain treasury rule.
2. Issuance with a 63,000,000 Z0 cap, the genesis premine, the founders' reward, the 60/30/10 split of the base subsidy, fees above a burned floor to the miner and a reward maturity of 20,160 blocks (`issuance.md`).
3. Private payments with zero-knowledge proofs. Main and test accept only the `pa2-d2-pqzk` payment suite and the `sa2-pqzk` stake suite.
4. Encrypted P2P transport, Dandelion++ relay and SOCKS5 support for Tor.
5. Staking with open-ended bonds, per-epoch reward claims and checkpoint votes.
6. Desktop wallet: 24-word phrase, encrypted wallet file, send and receive, subaddresses, short addresses, view keys, payment proofs, staking, a built-in node and a light mode.
7. Exchange wallet RPC, supply RPC and a block explorer.

### Not in place

1. Proof compression.
2. Signed releases and independently reproduced builds.
3. Forfeiture of a bond for conflicting checkpoint votes (built, switched off).
4. The remaining entries of `known-limitations.md`.

## FAQ

**Can I use z0 today?**
Yes. The main network has been live since 12 December 2026. Use the desktop wallet, or run `z0d` and the wallet tools from a release (`packaging/release/QUICKSTART.md`).

**Is z0 private?**
Payments hide sender, recipient and amount behind a zero-knowledge proof. Rewards, staking actions, fees and transaction shapes are public. The open questions of the zero-knowledge construction are listed in `privacy.md` and `known-limitations.md`.

**Why post-quantum now?**
Data recorded today can be attacked later. z0 uses the NIST post-quantum standards for signatures and key encapsulation from genesis, so keys and addresses need no later migration.

**Do miners have to leave DigiByte, Dogecoin or Quantus?**
No. They keep mining those chains and add z0 through merged mining. A pool runs a z0 node next to its parent-chain node. For Quantus, a pool needs the patched quantus-node from this repository and the z0 miner (`parent-chains.md`).

**Who gets the parent-chain rewards?**
For every z0 block, consensus requires the parent-chain coinbase used in the seal to pay 100% of its value to the z0 treasury address of that chain, and miners are paid in Z0. From block 72,000 the miner keeps 5% of the parent reward, a share that rises every quarter and reaches 100% at block 3,153,601. The treasury addresses are single-key addresses held by the project, and the protocol does not constrain how those funds are used.

**How long until a deposit is safe?**
When the wallet shows `final`: 6 to 10 blocks, about 4 minutes, once at least 10% of the issued supply is staked in at least 16 bonds. Before that, and whenever stakers are offline, the chain runs on proof of work alone and an exchange counts confirmations (`exchanges.md` section 5).

**What can an exchange or auditor see?**

1. The total supply, all block rewards, the development share, the founders' reward and the premine output.
2. A specific payment, if someone shares a payment proof.
3. A wallet's history, with that wallet's view key (`privacy.md`, `exchanges.md`).

**Is there a premine?**
Yes. The genesis block issues 1,890,000 Z0 to one output that the code names the launch reserve. It is unlocked from genesis: it has no reward maturity and can be spent or bonded at once. The full allocation of the 63,000,000 Z0 cap, from `crates/z0-core/src/params.rs`:

| Allocation | Amount (Z0) | Share of cap | Schedule |
|---|---:|---:|---|
| Genesis premine (launch reserve) | 1,890,000 | 3.00% | one output in the genesis block, unlocked |
| Founders' reward | 2,520,000 | 4.00% | 1,260,000 Z0 to each of two founders, paid per block over heights 1 to 3,153,600 (three years at 30 s): 0.39954338 Z0 per founder per block for the first 2,836,800 blocks, then 0.39954337 Z0. Each output has the reward maturity of 20,160 blocks |
| Development share | about 2,301,950 | 3.65% | 10% of the base subsidy of every block for the first three years (heights 1 to 3,153,600), then 0 |
| Staking budget | about 21,134,050 | 33.55% | 30% of the base subsidy of every block, 40% after the first three years, paid only against staking claims. Unclaimed budget is never issued |
| Miners | 35,154,000 | 55.80% | 60% of the base subsidy of every block, plus rounding atoms and fees |
| Total | 63,000,000 | 100.00% | |

The three shares of the base subsidy are computed per block with floor rounding and the miner receives the rounding atoms, so the development and staking totals are approximate and the miner total is slightly above the figure shown. The base subsidy is 58,590,000 Z0 in total: 63,000,000 minus the premine and the founders' reward. The premine, the founders' reward and the development share together are about 6,711,950 Z0, 10.65% of the cap. `issuance.md` has the schedule by height.

**How does the block reward change over time?**
It is 13.38 Z0 per block until block 72,000 (6 January 2027), where the community vote resets it to 8.92 Z0. From there it falls by 1/75 every 87,600 blocks, about once a month at 30 s blocks: 7.70 Z0 after one year and 4.04 Z0 after five. There is no halving. About 19% of the cap exists after one year, 60% after five and 98% after twenty. The last block reward is paid about 25.5 years after launch.

![z0 block reward and total supply over 30 years](img/emission.svg)
