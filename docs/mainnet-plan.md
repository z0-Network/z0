# Mainnet parameters and launch status

This page lists the parameters of the three network profiles as the code defines them, and the state of each item that was planned for an exchange-ready and user-ready release. Earlier revisions of this file were a working plan with decisions and intermediate values. That text is in the repository history.

## 1. Scope

Section 2 gives the profiles and the main profile values, section 3 the launch conditions, section 4 the node and packaging items, section 5 the measured chain size and section 6 the work planned after launch.

## 2. Network profiles

A profile is a rule set chosen with `z0d --network`. Main and test take their genesis values from `genesis.json`, written once by `z0d genesis`, and accept no other value for anything the profile fixes (`crates/z0-node/src/profile.rs`). Dev reads `network.json`.

| | main | test | dev |
|---|---|---|---|
| Network name and chain id | `z0-main` | `z0-test` | `z0-dev` or any other name |
| Address prefix | `z01...` | `z0t1...` | `z0dev1...` |
| P2P port | 9931 | 19931 | 29931 |
| Node RPC (localhost) | 9930 | 19930 | 29930 |
| Merged-mining chain id | 0x7A30 | 0x7A31 | 0x7A32 |
| Parent chains | DigiByte, Dogecoin, Quantus (`parent-chains.md`) | same registry | regtest or dev chains with the dev option `regtest-parents` |
| Genesis | `genesis.json`: time, initial targets, recipients, anchor checkpoints, suite key pins, governance keys. One output: the 1,890,000 Z0 premine, unlocked | same | created on first start, or written by `z0d genesis --network dev` |
| `validation_tag` | SHA3-256 over `z0.validation-tag.v1` and the canonical genesis parameters | same | `[0x30; 32]` without a profile block |
| Protocol activations | compiled table `PROTOCOL_ACTIVATIONS`: version 1 from genesis | same | `protocol` in network.json |
| Notes | version 3 only | same | version 2 or 3 |
| Proof suites | `pa2-d2-pqzk` (PA2-MAIN) and `sa2-pqzk` (SA2-MAIN) only, manifest hashes pinned in `profile.rs` | same | any, including the OpenVM verifier and the 100-bit suites without zero knowledge |
| Native stake on revealed witnesses | refused | refused | allowed with the dev feature |
| Payout names | refused | refused | allowed |

A dev network whose `network.json` has a `profile` block runs mainnet rules, except for the dev options it lists (`regtest-parents`, `no-quantus-anchor`, `no-proof-suites`, `native-stake`, `upstream-suites`). The options are printed at every start.

### 2.1 Main profile parameters

| Parameter | Value | Source |
|---|---|---|
| Block target | 30 s (2,880 blocks a day) | `z0-core/src/params.rs` `block_target_seconds` |
| Proof families | 3: SHA256d, Scrypt, QPoW | `pow_families` |
| Per-family spacing | block target times the active families: 90 s with three, 60 s with two, 30 s with one. A family is active while its latest block is less than 20 block spacings (10 minutes) older than the parent | `profile.rs` `FAMILY_SPACING_SECONDS`, `z0-mining/src/work.rs` `ACTIVE_SPACINGS` |
| Supply cap | 63,000,000 Z0 | `issuance.md` |
| Genesis premine | 1,890,000 Z0, unlocked | `genesis_premine_atoms` |
| Founders' reward | 2 x 1,260,000 Z0 over heights 1 to 3,153,600 | `founder_reward_atoms`, `founder_reward_blocks` |
| Base subsidy | 13.37671661 Z0 at height 1, minus 2% every 87,600 blocks, 58,590,000 Z0 in total, split 60/30/10 | `BaseSchedule::Geometric` |
| Reward maturity | 20,160 blocks (7 days at the block target) | `reward_maturity_blocks` |
| Staking epoch | 2,880 blocks | `staking_epoch_blocks` |
| Bond denominations | 100, 1,000, 10,000, 100,000 Z0, no term | `z0-stake/src/params.rs` `DENOMINATION_COINS_V3` |
| Bond activation and exit | active 1 epoch after creation. Exit from the unbond request's epoch + 1 + 7 | `StakeParams::activation_delay_epochs`, `UNLOCK_LAG_EPOCHS` |
| Checkpoint interval N | 5 blocks; a block is final 6 to 10 blocks after it | `profile.rs` `CHECKPOINT_INTERVAL` |
| Key period K | 360 blocks | `profile.rs` `KEY_PERIOD_BLOCKS` |
| Vote window V | 120 blocks after the target checkpoint | `vote_window` |
| Quorum | weight of distinct voting keys at least 2/3 of the full eligible weight (`3 * sum >= 2 * W`) | `quorum_numerator`, `quorum_denominator` |
| Checkpoint activation | by stake: rules on from height 2,880, a key period justifies once a tenth of the supply is eligible in at least 16 bonds | `profile.rs` `finality` |
| Stake floor | checkpoints are justified only while eligible stake is at least 1/10 of the issued supply | `profile.rs` `MIN_STAKE_SHARE` |
| Payment reference window | 480 blocks | `PAYMENT_WINDOW` |
| Anchor window | 1,440 blocks | `ANCHOR_WINDOW` |
| Block byte limit | 32 MiB of encoded block body | `MAX_BLOCK_BYTES` |
| Proof byte limit | 28 MiB per payment proof and per stake proof | `PAYMENT_PROOF_BYTES`, `STAKE_PROOF_BYTES` |
| Per-block counts | 256 payments, 128 attestations, 32 bond transactions, 1 MiB of votes, 32 address registrations, 4 registry updates | `z0-ledger` `MAX_BLOCK_*` |
| Address registration burn | 0.01 Z0 | `REGISTRY_BURN` |
| Governance delay | 20,160 blocks | `z0-ledger/src/governance.rs` `MAINNET_DELAY` |
| Proof parameter set | `fork-pq128-zk-m5pre-k2-list4` (list decoding, m = 4, rate 1/4) | `PQZK_PARAMS_ID` |
| Payment shapes (inputs x outputs) | 1x1, 1x2, 2x1, 2x2, 3x2, 4x2, 6x2, 8x2 | `PA2_MAIN` |
| Stake programs | attest, exit, create1, create2, unbond | `SA2_MAIN`, `z0-node/src/stake_suites.rs` |

Finality as the main profile is built (`z0_node::profile`):

- `finality_depth` 20 (10 minutes): the anchor rule and the reorg alarm, not finality (only a final checkpoint is), `payment_window` 480 (4 h) and `anchor_window` 1440 (12 h).
- Finality S2a with K = 360, N = 5, 2/3 and a stake floor of 1/10 (main and test). The rules are on from the first epoch boundary, 2,880, on every profile and with any reward maturity. On main and test checkpoints start when a tenth of the supply is eligible stake in at least 16 bonds; a dev network with mainnet rules has no floor.

The depth rule, the ASERT half-life, the fork-choice score and their interaction are described in `finality-design.md` and `parent-chains.md`.

### 2.2 Genesis inputs and treasury addresses

`z0d genesis --network main` needs every value: `--premine`, `--founder1`, `--founder2`, `--development` (capabilities made for the chain id `z0-main`), `--pa2-keys`, `--sa2-keys`, `--anchoring`, `--governance-key`, and `--genesis-time`. `--initial-hashrate` is optional: without it each family starts from `rules::LAUNCH_HASHRATE`. Main refuses dev capabilities, payout names, unset anchor checkpoints and dev options. The procedure is in `deployment.md`.

Treasury addresses (compiled in `crates/z0-node/src/anchoring.rs`, part of the genesis parameters):

| Chain | Treasury address |
|---|---|
| DigiByte | `dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9` (P2WPKH) |
| Dogecoin | `DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj` (P2PKH) |
| Quantus | `qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD`, the wormhole account of the rewards inner hash `f44839bda2b3ff14433c7f656ecfb28b59d28b31a1fb5b0d603b72a143cb6f7b` |
| Litecoin | `ltc1q2pf74ee59ret0g8735dz4m37xh99exyzyu3vgv` (P2WPKH) |

All four are single-key. The DigiByte, Dogecoin and Litecoin keys are ECDSA keys. An earlier design note recommended a 2-of-3 multisig per chain. That is not in place.

## 3. Launch conditions and their state

| Condition | State |
|---|---|
| Zero-knowledge proof suites on main and test | Implemented. Main and test refuse every other suite |
| Proof compression (recursive proofs, one root per block) | Not implemented. Proofs are single-layer: 1.9 to 2.8 MB per payment, 1.5 to 1.9 MB per stake transaction, with WHIR queries in the list-decoding regime |
| Private staking proofs | Implemented (`sa2-pqzk`). No proof made and verified under the pinned stake key package is on record. Stake proofs of the launch parameter set were made with keys generated in the tests (attestation 1,798,994 bytes, bond creation 1,452,281, bond exit 1,887,982), not with the pinned package |
| Checkpoint finality | Implemented, started by the stake floor. A proven double or surround vote removes the voting key, a double attestation removes the bond from staking and returns its coins through a normal exit; no coins are taken at launch |
| Treasury addresses and production parameters | Set. Treasury keys are single-key |
| Release signing | Tooling exists in the release-tools repository: one manifest with SHA-256 and SHA3-512 of every artifact, a detached ML-DSA-87 signature under an SLH-DSA root, a verification script. No root key and no release key exist yet and no release has been signed. Release candidates carry SHA-256 checksum files |
| Release gate | `z0d capabilities` and `z0d verify-proof` let the packaged node prove that it checks proofs. The proof gate of release-tools runs them against proofs made by the packaged provers with the packaged keys. It has passed on an archive of a node and provers built from this tree, without its last step, the chain test of the keys. It has not run on an archive made by the release build |
| Reproducible builds | The toolchain is pinned (`rust-toolchain.toml`) and release builds are `--locked --offline` with remapped paths. Two builds of the release verifier gave identical binaries. Not shown for z0d, the wallets or the provers, and no second builder has reproduced a release. `packaging/repro/build.sh` builds z0d without the `pqzk` feature and does not cover the binary that runs main |
| Seed nodes | Two project-run hosts, compiled into the desktop wallet without pinned identities. The protocol has no peer discovery message |

## 4. Node and packaging items

| Item | State |
|---|---|
| `--network main|test|dev`, per-network ports | Implemented |
| OS randomness through `getrandom` | Implemented |
| Block byte limit and proof byte limits in consensus | Implemented (section 2.1) |
| Genesis-bound validation tag and protocol activation table | Implemented |
| Block bodies on disk, offsets in memory | Implemented |
| Denial-of-service limits for P2P, mempool and the public RPC | Implemented (`deployment.md`, 5b) |
| Desktop wallet with a built-in node | Implemented. It starts in light mode against two project-run public nodes until its own node has synced |
| systemd units for z0d, the wallet RPC and the explorer | In `packaging/systemd` |
| `getsyncstatus`, a `z0d.toml` config file, structured logging | Not implemented |
| Indexed block store and ledger state snapshots | Not implemented. A node replays its stored blocks through validation when it opens the data directory |
| Proof pruning below finality | Not implemented |
| Binary P2P encoding | Not implemented. Messages are JSON and proofs travel as hex, twice their size |
| Header-first parallel sync, fast sync from a finalized checkpoint | Not implemented |
| Reserve proofs for exchanges | Not implemented |
| `z0-voter` (vote with a key that cannot spend) | Not implemented |
| Windows service registration | Not implemented (`packaging/windows/README.md` is a plan) |

## 5. Measured chain size

Measured with `packaging/tools/block-bytes.py` on 2026-12-02 on a copy of a block store of a network running mainnet rules (3,972,709 bytes, 313 records, best height 297, no payments, all three families mining, four reward outputs per block):

| Part | Bytes per record | Share |
|---|---:|---:|
| Reward openings (4 full capabilities) | 7,476 | 58.9% |
| Seals (merged-mining proof and anchors) | 4,626 | 36.4% |
| Reward outputs (commitments) | 256 | 2.0% |
| Headers | 181 | 1.4% |
| Store framing, header commitment, counts | 153 | 1.2% |
| Total | 12,692 | |

1. At the 30 s block target (1,051,200 blocks a year) an empty chain grows about 13.3 GB a year.
2. Payments add their statement and proof. One 1x2 payment of 1,924,984 bytes in every block would add about 2.0 TB a year. A block of 32 MiB holds at most 17 proofs of the smallest shape and 12 of the largest.
3. Not measured: block propagation time and verification time under load on the network.

## 6. Planned after launch

1. Time-locked funds (Safe).
2. Proof compression.
3. Instant confirmations backed by stake.
4. Mobile wallet.
5. Private smart contracts.

No code exists for items 1, 3, 4 and 5. Experimental recursion code exists outside the release candidate.
