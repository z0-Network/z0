# Known limitations

Known limitations of z0 1.1.0. "Open": not addressed in the code yet. "By design": intended, listed so nobody assumes otherwise. Trust assumptions are in `threat-model.md` and `trust.md`.

## 1. Cryptography and proofs

| # | Limitation | Status |
|---|---|---|
| 1.1 | The 128-bit post-quantum figure comes from our own estimator (261.47 round-by-round bits against 260 required, no grinding). It holds only under the list-decoding bound of BCHKS25, which is not refereed. Under refereed bounds the proofs have 117.4 to 118.8 bits. An estimate, not a proof. | Open |
| 1.2 | z0d does not run the estimator when it loads a key package. `suite-params` records it for each pinned package. | Open |
| 1.3 | Merkle trees, transcript and the d2 owner binding use Poseidon2 over BabyBear (width 24). Its cryptanalytic record is shorter than SHA3's, and it has no stated quantum margin beyond the generic bound. | Open |
| 1.4 | The zero-knowledge masking is our own construction. Parts of its argument rest on numeric rank checks or conjecture (CR-6, CR-9, CR-12, CR-13 in `crypto-review.md` of v1.0.0). A flaw would expose witness data of every proof already on chain. | Open |
| 1.5 | The circuits re-implement ML-DSA-87 verification, ML-KEM-1024 encapsulation, AES-256-GCM and Keccak. Suite 3 (1.1.0) adds a new Keccak GKR circuit. Equivalence with the native code rests on differential and adversarial tests. | Open |
| 1.6 | Stake proofs under the pinned SA2-MAIN package are measured for attestation, bond creation and bond exit (`why-z0.md` section 6). The unbond request is covered only by an end-to-end test that is ignored by default, with no published result. | Open, partly closed |
| 1.7 | The link between the published circuit source and the pinned verifying keys is the manifest hash alone. No second party has regenerated the key packages, the suite 3 package PA2-MAIN-D2G included. | Open |
| 1.8 | Proving times come from one laptop, CPU and NVIDIA GPU, and are for suite 2 (`why-z0.md` section 6). For suite 3 only proof sizes are on record. Not measured: suite 3 proving times, verification under load, block propagation. | Open |
| 1.9 | No recursive proof compression. Suite 3 payment proofs are 1.4 to 1.6 MB (suite 2 up to 2.8 MB). A 32 MiB block holds about 20 to 23 payments, and one payment in every block adds about 1.5 to 1.7 TB a year to an archival node. Aggregation with one root proof per block is built but not scheduled on main. | Open, partly closed |
| 1.10 | `ml-dsa` 0.1.1, `ml-kem` 0.3.3, `aes-gcm` 0.11.1 and `sha3` 0.12.0 are pure-Rust crates with no published security review. Their side-channel behaviour has not been examined. | Open |
| 1.11 | Not everything is post-quantum: the light-wallet channel is ordinary TLS, the node RPC is plain HTTP for loopback use, the P2P handshake is a hybrid of X25519 and ML-KEM-1024, the proof-of-work functions are classical, and the DigiByte, Dogecoin and Litecoin treasury keys are ECDSA. | By design |
| 1.12 | A bond exit proof is valid for any parent height of its epoch. The capability check of bond creation is done by the prover, not by the circuit. | Open, low |
| 1.13 | Every main address carries the d2 owner binding (Poseidon2). A flaw in it cannot be fixed by a new payment suite: it needs a new note version and a turnstile transaction, which is not built. Until then the binding is frozen and pinned by vectors on both sides. | Open |
| 1.14 | The same 24 words give a `z0t1...` address on the test network and a different `z01...` address on main. Addresses of one network are refused on the other. | By design |

## 2. Consensus, mining and finality

| # | Limitation | Status |
|---|---|---|
| 2.1 | No stake finality until a tenth of the supply is eligible stake in at least 16 bonds. Early on, bonded launch reserve coins can be all of that stake. | By design |
| 2.2 | A proven double or surround vote removes the voting key. A double attestation removes the bond from staking and returns its coins through a normal exit. No coins are taken. Bond forfeiture is built behind `bond_forfeit` (off); turning it on makes a bond's registrations linkable (3.9). | By design |
| 2.3 | A surround vote across two key periods is signed by two session keys of one bond. It needs the same 1/3 of the stake as any conflicting finality, and the wallet's vote journal refuses it, but with unlinkable registrations it cannot be proven on chain. With `bond_forfeit` on, evidence pairs the two registrations and ejects all of the bond's keys from that period on. | By design |
| 2.4 | The quorum is 2/3 of the full eligible weight, so nothing finalizes while 1/3 or more does not vote. If 1/3 or more signs two conflicting checkpoints, z0d raises the finality conflict alarm and stops following blocks until an operator acts (`deployment.md` section 6). It counts the other side's votes with its own voter set only, so a conflict whose registrations were all made after the fork is not seen. | By design |
| 2.5 | The genesis premine is the only bondable coin until rewards mature. It can be most of the eligible weight when checkpoint votes start, or the eligible weight is small if it is not bonded. | Open, decision pending |
| 2.6 | Consensus sends 100% of the parent-chain coinbase to the treasury, so parent-chain miners earn nothing on the parent side while sealing z0. From height 18,750 (aux lock) this also holds for Dogecoin mined as a co-child. The SHA256d and Scrypt lanes are expected to stay small next to rentable hashrate. | By design |
| 2.7 | A seal must reference a fresh parent header that meets the z0 target. It does not have to be a valid parent block. | By design |
| 2.8 | Relayed Dogecoin headers are judged by Dogecoin's own AuxPoW rule, checked against its source and real mainnet blocks, not against a running Dogecoin node on adversarial inputs. A Dogecoin block that z0 still refuses stops the relayed Dogecoin view until a release reads it or a registry update sets a new checkpoint. z0 accepts two header shapes Dogecoin refuses at its current height (legacy version 1 and 2, base version below 4); they need Dogecoin-grade scrypt work. | Open |
| 2.9 | A z0 block relays 64 DigiByte, 32 Dogecoin, 32 Litecoin and 64 Quantus headers per 30 s since its parent, at most 32 times that. After a stall the first block carries up to 8.5 h of DigiByte, 17 h of Dogecoin, 43 h of Litecoin and 6.8 h of Quantus blocks, and the next blocks the rest. The shipped pool hands the headers over oldest first for every parent chain. A stall of all lanes longer than about 19 h is not recovered by the shipped tools. | Open, partly closed |
| 2.10 | A parent header stamped more than 7,200 s after the z0 header time cannot be relayed until z0 time catches up. That delays that chain's anchors. | Open, low |
| 2.11 | The header map and parts of the finality state are not pruned and grow with the chain (about 600 bytes per block). Vote tallies, per-key links and session-key registrations are pruned below the final height; justified slots (16 bytes per checkpoint) and ejected keys are kept. The parent relay is bounded: a view keeps one window of 2,880 header hashes per chain, the store 25,760 headers per chain below the final block. | Open |
| 2.12 | Unclaimed staking budget is never issued, and the development share is zero once the subsidy is below 10 atoms, so the issued total ends below 63,000,000 Z0. | By design |
| 2.13 | Development constants (epoch 1,440, maturity 10,080, spacing 60 s) sit next to the profile values in the public API of several crates, where a future call site could pick the wrong one. | Open |
| 2.14 | Consensus arithmetic is checked for overflow and a panic stops the node. The panic sites reachable from a block are not enumerated. Only 64-bit builds are supported. | Open |
| 2.15 | Above the burned fee floor (0.001 Z0 plus 0.001 Z0 per input and per output) fees default to zero in the wallet and in the node's relay policy, and bond transactions pay no floor. Filling blocks costs the floor and proving time. | Open, decision pending |
| 2.16 | A relayed parent header must lie less than 2,880 blocks below the highest header relayed for its chain and less than 2,880 above the best relayed tip. A parent reorganisation deeper than 2,879 blocks (DigiByte 12 hours, Dogecoin 2 days) stops the lanes anchored to that chain until a hard fork sets a new checkpoint. The same holds if one DigiByte algorithm finds no block for 20,000 DigiByte blocks. | By design |
| 2.17 | The DigiByte entry has no subsidy floor: its coinbase must pay all it claims to the treasury, but a coinbase that claims less than DigiByte allows is accepted. A wrong subsidy table would refuse valid parent blocks and stall a lane; a smaller claim only leaves coins unclaimed. | By design |
| 2.18 | 1.1.0 is a hard fork at height 18,750. Nodes older than 1.1.0 stop following the chain at the first block from that height they cannot validate. Suite 3 payments are accepted from 18,750 and suite 2 payments refused from 19,230, so older wallets cannot pay after that. The aux lock starts at the same height, and pools that do not follow it get their blocks refused. Peers on other rules are dropped. | By design |

## 3. Privacy

| # | Limitation | Status |
|---|---|---|
| 3.1 | Reward outputs (miner, development, founders, launch reserve) publish amount and recipient capability. | By design |
| 3.2 | Staking publishes the bond denomination, a vote nullifier, an equivocation tag, the full reward claim opening and one session key per key period. Unlinkable staking rewards depend on the wallet using a fresh capability per claim; consensus does not enforce it. | By design |
| 3.3 | Input count, output count, fee, proof size and timing of every payment are public. Payments with many inputs stand out. | By design |
| 3.4 | A public node serving a light wallet sees the client address and each spent note among 8, and can narrow that set when the wallet retries with fresh decoys. | Open |
| 3.5 | A light wallet checks headers and proof of work, but not block contents (proofs, double spends, issuance), anchors or finality; the final height is the nodes' word. A public node can hide payments, and with one block's work can show notes that do not exist. | Open, partly closed |
| 3.6 | The desktop wallet starts in light mode against two project-run nodes until its own node has synced. | By design |
| 3.7 | P2P records are encrypted but not padded, and there is no cover traffic. | Open |
| 3.8 | Tor is supported through a SOCKS5 proxy and is not the default. | By design |
| 3.9 | If bond forfeiture is turned on, a session-key registration names its bond's exit tag, so one bond's registrations of all key periods, its unbond request and its exit become linkable. Off at launch. | Not active |
| 3.10 | The desktop wallet's built-in node accepts inbound peers by default ("Help the network"): it listens on all interfaces, asks the router to open its port and advertises its address once reachable, so the IP address of the computer becomes known to other nodes. Turn the setting off or use a proxy to avoid that. | By design |

## 4. Network and node

| # | Limitation | Status |
|---|---|---|
| 4.1 | A new node downloads and validates every block from genesis. There is no fast sync from a state snapshot and no proof pruning. A restart replays only the blocks after the node's last local checkpoint (every 1,000 blocks). | Open, partly closed |
| 4.2 | The node has no `getsyncstatus` method and no structured logging. | Open |
| 4.3 | The explorer answers one request at a time, has no rate limiting and reads the node's token RPC. A public instance needs a reverse proxy in front. | Open |
| 4.4 | Peer identities are remembered for one run only. An unpinned peer that changes its identity is logged and still accepted. | Open |
| 4.5 | An adversary with addresses in many network groups can still fill a node's address book over time (eclipse). Group limits, keyed address tables and the seeds as fallback raise the cost but do not remove it. | Open |

## 5. Project-run defaults and keys

| # | Limitation | Status |
|---|---|---|
| 5.1 | The parent-chain treasury addresses (DigiByte, Dogecoin, Litecoin, Quantus) are single-key. | Open, decision pending |
| 5.2 | The governance key set can stop a mining family or admit a weak anchor chain after a one-week public delay. Its size and holders are not published. | Open, decision pending |
| 5.3 | Seed hosts, default light-wallet nodes, the default pool and the explorer are run by the project. | By design |
| 5.4 | The default pool holds miner balances in its own wallet until payout. | By design |
| 5.5 | The launch reserve is one capability with no lock, vesting or multi-party control in the protocol. The plan, on the public roadmap, is to move it to the Safe wallet once Safe ships. | Open |

## 6. Release and repository

| # | Limitation | Status |
|---|---|---|
| 6.1 | Releases are not signed. The checksum files are served from the same place as the binaries. | Open |
| 6.2 | No release has been reproduced by a second builder. `packaging/repro/build.sh` builds z0d without the `pqzk` feature, so it does not cover the binary that runs main. | Open |
| 6.3 | The repository has no dependency policy file. | Open |
| 6.4 | There are no property tests and no coverage-guided fuzz targets. Network decoders have fixed malformed-input tests, and the parent-chain parsers a seeded random-input test. Some tests are ignored by default because they need real proofs or long runs. | Open |
| 6.5 | The dependency vulnerability check in `THIRD_PARTY_NOTICES.md` is dated 2026-10-27 and has not been repeated for the 1.1.0 lock file. | Open |
| 6.6 | Licence texts and notices of bundled components are incomplete in the wallet archives. The desktop wallet shows the Slint attribution its licence asks for. | Open |
| 6.7 | The public source tree is produced from the development repository by a manual export, and an export can lag behind. | Open |
| 6.8 | Two items that earlier public text named as launch conditions are not done: recursive proof compression and signed, reproduced builds. | Open, decision pending |
