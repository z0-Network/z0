# Known limitations

This page lists the known limitations of the release candidate that are not removed in this revision. Each entry is one sentence and a status. "Open" means nothing in the code addresses it. "By design" means the behaviour is intended and stated here so that nobody assumes otherwise. The trust assumptions behind several entries are in `threat-model.md`.

## 1. Cryptography and proofs

| # | Limitation | Status |
|---|---|---|
| 1.1 | The 128-bit post-quantum figure is the output of the fork's own estimator (261.47 round-by-round bits against a requirement of 260, no grinding) and holds only under the list-decoding bound of BCHKS25, which is not refereed; under refereed bounds the proofs have 117.4 to 118.8 bits. It is an engineering estimate, not a proof. | Open |
| 1.2 | z0d does not run the estimator when it loads a key package; `suite-params` records it for every key of the pinned packages. | Open |
| 1.3 | The proof system's Merkle trees and transcript and the d2 owner binding use Poseidon2 over BabyBear (width 24), an algebraic hash with a shorter cryptanalytic record than SHA3 and no stated margin against quantum attacks beyond the generic bound. | Open |
| 1.4 | The zero-knowledge masking is the project's own construction, and parts of its argument rest on numeric rank checks or conjecture (`crypto-review.md` CR-6, CR-9, CR-12, CR-13), so a flaw would expose witness data of every proof already on chain. | Open |
| 1.5 | The dedicated circuits re-implement ML-DSA-87 verification, ML-KEM-1024 encapsulation, AES-256-GCM and Keccak, and their equivalence to the native relation rests on differential tests. | Open |
| 1.6 | No proof made and verified under the pinned stake key package is on record, and for the exit, bond-creation and unbond programs none is on record under any export of the mainnet parameters. | Open |
| 1.7 | The link between the published circuit source and the pinned verifying keys is the manifest hash alone, and no second party has regenerated the key packages from a clean checkout. | Open |
| 1.8 | Proof sizes and CPU proving times are measured on one machine, and GPU proving, verification time under load and block propagation are not measured for the pinned format. | Open |
| 1.9 | Proofs are not recursively compressed: a payment proof is 1.9 to 2.8 MB, a 32 MiB block holds 12 to 17 payments, and one payment in every block would add about 2 TB a year to an archival node. | Open, smaller proofs planned after launch (`roadmap.md`) |
| 1.10 | `ml-dsa` 0.1.1, `ml-kem` 0.3.3, `aes-gcm` 0.11.1 and `sha3` 0.12.0 are pure-Rust crates without a published audit, and their side-channel behaviour has not been examined here. | Open |
| 1.11 | Not everything is post-quantum: the light-wallet channel is ordinary TLS, the node RPC is plain HTTP for loopback use, the P2P handshake is a hybrid of X25519 and ML-KEM-1024, the proof-of-work functions are classical and the DigiByte and Dogecoin treasury keys are ECDSA. | By design |
| 1.12 | A bond exit proof is valid for any parent height of its epoch, and the capability check of bond creation is done by the prover and not by the circuit. | Open, low |
| 1.13 | Every main address carries the d2 owner binding (Poseidon2), so a flaw found in that binding cannot be fixed by a new payment suite: it needs a new note version and a turnstile transaction into it, which is not built. Until then the binding is frozen and pinned by vectors on both sides. | Open |
| 1.14 | The same 24 words give a `z0t1...` address on the test network and a different `z01...` address on main; addresses and short addresses of one network are refused on the other. | By design |

## 2. Consensus, mining and finality

| # | Limitation | Status |
|---|---|---|
| 2.1 | No stake finality exists until a tenth of the supply is eligible stake in at least 16 bonds, and early on bonded launch reserve coins can be all of that stake. | By design |
| 2.2 | A proven double or surround vote removes the voting key, and a double attestation removes the bond from staking and returns its coins through a normal exit; no coins are taken at launch. Bond forfeiture is built behind `bond_forfeit` (off): turning it on makes one bond's registrations linkable (3.9). | By design |
| 2.3 | A surround vote that spans two key periods is signed by two session keys of one bond. It needs the same 1/3 of the stake as any conflicting finality, and the wallet's vote journal refuses it across its own key changes, but with unlinkable registrations (launch) it cannot be proven on chain. With `bond_forfeit` (3.9) evidence pairs the two named registrations and ejects all of the bond's keys from that period on. | By design at launch; an unlinkable proof needs the S2b slash handle |
| 2.4 | The quorum is 2/3 of the full eligible weight, so no checkpoint finalizes while 1/3 or more of that weight does not vote. If 1/3 or more signs two conflicting checkpoints, z0d raises the finality conflict alarm and stops following blocks until an operator acts (`docs/deployment.md` 5d); it counts the other side's votes only with its own voter set, so a conflict whose registrations were all made after the fork is not seen. | By design |
| 2.5 | The genesis premine is the only bondable coin until rewards mature and can be most of the eligible weight when checkpoint votes start, or the eligible weight is small if it is not bonded. | Open, decision pending |
| 2.6 | Consensus sends 100% of the parent-chain coinbase to the treasury, so parent-chain miners earn nothing on the parent side while sealing z0, and the SHA256d and Scrypt lanes are expected to stay small next to rentable hashrate. | By design |
| 2.7 | A seal must reference a fresh parent header and meet the z0 target and does not have to be a valid parent block. | By design |
| 2.8 | A relayed Dogecoin header is judged by Dogecoin's own AuxPoW rule, checked against Dogecoin's source and real mainnet blocks but not against a running Dogecoin node on adversarial inputs. A Dogecoin block that z0 still refuses would stop the relayed Dogecoin view until a release reads it or a registry update supplies a new checkpoint. z0 accepts two header shapes Dogecoin refuses at its current height (legacy version 1 and 2, base version below 4); they need Dogecoin-grade scrypt work. | Open |
| 2.9 | A z0 block relays 64 DigiByte, 32 Dogecoin, 32 Litecoin and 64 Quantus headers for every 30 s since its parent, at most 32 times that, so the first block after a stall carries up to 8.5 h of DigiByte, 17 h of Dogecoin, 43 h of Litecoin and 6.8 h of Quantus blocks and the next blocks the rest. A stall of all lanes longer than about 19 h is not recovered by the shipped tools. The pool must hand the headers over oldest first. The shipped pool does so for Quantus. Its DigiByte and Dogecoin relays do not yet. | Partly closed |
| 2.10 | A parent header stamped more than 7,200 s after the z0 header time cannot be relayed until z0 time catches up, which delays that chain's anchors. | Open, low |
| 2.11 | The header map and parts of the finality state are not pruned and grow in step with the chain (about 600 bytes per z0 block). Vote tallies, per-key links and session-key registrations are pruned below the final height; the justified slots (16 bytes per checkpoint) and the ejected keys are kept. The parent relay is bounded: a view keeps the header hashes of one window of 2,880 blocks per chain and the store 25,760 headers per chain below the final block, under 30 MB for the three chains. | Open |
| 2.12 | Unclaimed staking budget is never issued and the development share is zero once the subsidy is below 10 atoms, so the issued total ends below 63,000,000 Z0. | By design |
| 2.13 | Development constants (epoch 1,440, maturity 10,080, spacing 60 s) sit next to the profile values in the public API of several crates, where a future call site could pick the wrong one. | Open |
| 2.14 | Consensus arithmetic is checked for overflow and a panic stops the node, the panic sites reachable from a block are not enumerated, and only 64-bit builds are supported. | Open |
| 2.15 | Above the burned fee floor (0.001 Z0 plus 0.001 Z0 per input and per output) fees default to zero in the wallet and in the node's relay policy, and bond transactions pay no floor, so filling blocks costs the floor and proving time. | Open, decision pending |
| 2.16 | A relayed parent header must lie less than 2,880 blocks below the highest header relayed for its chain and less than 2,880 above the best relayed tip. A parent chain is followed through a reorganisation of at most 2,879 blocks (DigiByte 12 hours, Dogecoin 2 days); after a deeper one the lanes anchored to that chain stop until a hard fork sets a new checkpoint. The same holds if one DigiByte algorithm finds no block for 20,000 DigiByte blocks. | By design |
| 2.17 | The DigiByte entry has no subsidy floor: its coinbase must pay everything it claims to the treasury, but a coinbase that claims less than DigiByte allows is accepted. A wrong subsidy table would refuse valid parent blocks and stall a lane, while a coinbase that claims less only leaves coins unclaimed. | By design |

## 3. Privacy

| # | Limitation | Status |
|---|---|---|
| 3.1 | Reward outputs (miner, development, founders, launch reserve) publish amount and recipient capability. | By design |
| 3.2 | Staking publishes the bond denomination, a vote nullifier, an equivocation tag, the full reward claim opening and one session key per key period, and unlinkable staking rewards depend on the wallet using a fresh capability per claim, which consensus does not enforce. | By design |
| 3.3 | Input count, output count, fee, proof size and timing of every payment are public, and payments with many inputs stand out. | By design |
| 3.4 | A public node serving a light wallet sees the client address and each spent note among 8, and can narrow that set when the wallet retries a request with fresh decoys. | Open |
| 3.5 | A light wallet does not verify headers, work or finality, so a public node can hide payments or show notes that do not exist. | Open |
| 3.6 | The desktop wallet starts in light mode against two project-run nodes until its own node has synced. | By design |
| 3.7 | P2P records are encrypted and not padded, and there is no cover traffic. | Open |
| 3.8 | Tor is supported through a SOCKS5 proxy and is not the default. | By design |
| 3.9 | If bond forfeiture is turned on later, a session-key registration names its bond's exit tag, so one bond's registrations of all key periods, its unbond request and its exit become linkable to each other. Off at launch. | Not active |

## 4. Network and node

| # | Limitation | Status |
|---|---|---|
| 4.1 | Peer discovery has no tried/new table split with keyed bucket placement (an adversary with addresses in many /16 groups can still fill an address book over time), and the compiled seeds carry no pinned identities. | Open |
| 4.2 | P2P messages are JSON with hex-encoded proofs, so a proof travels at twice its size. Blocks are announced by transaction ids; a transaction the receiver lacks and the full-block fallback still travel as hex. | Open |
| 4.3 | A node replays its stored blocks through validation at every start (stored proofs are not verified again), and there are no state snapshots, no proof pruning and no fast sync. | Open |
| 4.4 | The node has no `getsyncstatus` method and no structured logging. Its optional `z0d.json` in the data directory sets peers, pins, proxy and Dandelion only. | Open |
| 4.5 | The explorer is single-threaded without rate limiting and calls the node's private RPC for every page. | Open |
| 4.6 | Known identities of peers are remembered for one run only. | Open |

## 5. Project-run defaults and keys

| # | Limitation | Status |
|---|---|---|
| 5.1 | The three parent-chain treasury addresses are single-key. | Open, decision pending |
| 5.2 | The governance key set can stop a proof family or admit a weak anchor chain after a one-week delay, and its size and holders are not published. | Open, decision pending |
| 5.3 | Seed hosts, default light-wallet nodes, the default pool and the explorer are run by the project. | By design |
| 5.4 | The default pool holds miner balances in its own wallet until payout. | By design |
| 5.5 | The launch reserve is one capability with no lock, vesting or multi-party control in the protocol. | Open, decision pending |

## 6. Release and repository

| # | Limitation | Status |
|---|---|---|
| 6.1 | Releases are not signed, and the checksum files are served from the same place as the binaries. | Open |
| 6.2 | No release has been reproduced by a second builder, and `packaging/repro/build.sh` builds z0d without the `pqzk` feature, so it does not cover the binary that runs main. | Open |
| 6.3 | The repository has no contribution guide, changelog or dependency policy file. The toolchain is pinned in `rust-toolchain.toml` and the checks run from `.github/workflows/ci.yml`. | Open |
| 6.4 | The workspace does not build from this repository alone: it needs the circuit repositories and the proof backend fork as sibling directories. | Open |
| 6.5 | There are no property tests or fuzz targets for the decoders reachable from the network, and some tests are ignored by default because they need real proofs or long runs. | Open |
| 6.6 | The dependency vulnerability check recorded in `THIRD_PARTY_NOTICES.md` predates the current dependency pins. | Open |
| 6.7 | Licence texts and notices of bundled components are incomplete in the wallet archives. The desktop wallet shows the Slint attribution its licence asks for. | Open |
| 6.8 | The public source tree is produced from this repository by a manual export, and an export can lag behind the candidate. | Open |
| 6.9 | Two launch conditions named in public text are not met: recursive proof compression and reproducible signed builds. | Open, decision pending |
