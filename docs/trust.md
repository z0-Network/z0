# What a node trusts

This page lists what a z0 node or desktop wallet trusts when it starts, where the code sets it, and what a user can do to trust less. It describes the main profile. The parties and their powers are in `threat-model.md`. Open weaknesses are in `known-limitations.md`.

A full node checks every block, proof and parent header it receives. The items below are the inputs it cannot check against anything else: where it connects first, which genesis it accepts, which parent chain checkpoints it starts from, and which values are compiled in.

## 1. Seed peers

1. A node keeps the peers its operator lists connected (`z0d [data_dir] [rpc] [p2p] [peer ...]`, `crates/z0-node/src/bin/z0d.rs`) and one of its seeds (`--seed`). It has no built-in peer list.
2. The desktop wallet starts its built-in node with three compiled seed hosts as `--seed`, `seed1.z0.network:9931`, `seed2.z0.network:9931` and `seed3.z0.network:9931`, each pinned to its identity (`SEED_NODES` in `crates/z0-node/src/profile.rs`, used in `crates/z0-wallet-gui/src/main.rs`). The project runs all three.
3. Nodes exchange peer addresses and keep them in `<data_dir>/peers.txt`. A node holds about 8 outbound peers from that book, one per IPv4 /16 or IPv6 /32, preferring peers that worked before, and one seed at a time, going on to the next when a seed lets it go. It holds two while it has no other peer. While its tip stops moving, or it is far behind and gains too little, it drops the peers that gave it no blocks and holds a second seed. The node of the desktop wallet keeps 4 of the peers once it is in step with the chain (`--outbound-settled 4`), and the seed. A seed that is full answers with addresses of other peers.
4. A peer can be pinned to an identity: `host:port#<64 hex fingerprint>` (`PeerTarget` in `crates/z0-node/src/p2p.rs`). A pinned peer must present that ML-DSA-87 identity or the handshake fails. An unpinned peer is accepted on first use. A changed identity is logged and still accepted (`note_identity`, same file). Known identities are not kept between runs.
5. The compiled seed entries are pinned: `seed1.z0.network:9931#046abab4f4ff9fd8...` and `seed2.z0.network:9931#45afacfa78de89d4...` (full values in `SEED_NODES`). A seed that presents another identity fails the handshake and is skipped; the node keeps using the other seed and the peers it learns.
6. A seed can refuse service. With control of the victim's network path it can show a new node a false view of the network. It cannot forge blocks, proofs or work.

What a user can do:

1. List your own peers and pin them with `#<fingerprint>`. Get the fingerprint from the operator over another channel. `z0d` prints its own identity at start.
2. Run with `--proxy` through Tor to hide the node address from peers.
3. Connect to several unrelated peers. One honest peer is enough to leave a false branch, as long as the node has not finalized that branch (section 6).
4. Compare the best block hash with a second node you run or an explorer.

## 2. Genesis

1. Main and test run only from a `genesis.json` in the data directory. `z0d` does not invent genesis values (start-up checks in `z0d.rs`). `z0d genesis` prints the genesis id.
2. The file is checked against the profile at every start (`check` in `crates/z0-node/src/profile.rs`). The profile fixes the treasury scripts, the anchor chain set, block and finality parameters and the suite key pins. It does not fix the launch reserve, founder and development capabilities, genesis time, initial targets, governance keys and parent chain checkpoints. Those come from the file.
3. A node with a different `genesis.json` is on a different chain, and nothing in the node says which genesis is the real one. The desktop wallet release ships the network bundle with `genesis.json` (`crates/z0-wallet-gui/src/bundle.rs`), so for the wallet the release itself is the source of trust.

What a user can do: compare the genesis id printed at start with the id the project publishes and with the id an independent builder gets. Reproduce the file with `z0d genesis` and the published inputs.

## 3. Parent chains and anchors

1. Every z0 seal must carry a fresh anchor on a parent chain: DigiByte, Dogecoin, Litecoin or Quantus (`approved_registry` in `crates/z0-node/src/anchoring.rs`). Main accepts only this set, with these treasuries, active from block 0 (`check` in `profile.rs`).
2. The node makes no call to a parent chain. It has no parent RPC client. Parent headers arrive inside z0 blocks, relayed by miners and pools, and the node checks them itself: header format, proof of work, difficulty rule and the link to the previous relayed header.
3. What the node trusts is the start of each header chain. `genesis.json` holds a checkpoint per parent chain: hash, height, time, bits, chainwork and, for Quantus, the proven next difficulty (`CheckpointPins` in `anchoring.rs`). The code refuses unset checkpoints on main and test. Release tooling chooses them once. A node cannot tell a wrong checkpoint from a right one without asking the parent chain.
4. The RPC sources are therefore outside the node. The pool and the miner read DigiByte, Dogecoin, Litecoin and Quantus nodes to build the relayed headers, and the released software uses nodes the project configures. A wrong source can make a pool build blocks that other nodes reject, or fail to build any. It cannot make a node accept a parent chain with less work than the real one, because the node checks the work from the checkpoint on.
5. The treasury addresses (`DGB_TREASURY`, `DOGE_TREASURY`, `QTC_TREASURY`, `LTC_TREASURY` in `anchoring.rs`) are compiled in and checked at start. Consensus requires the whole parent coinbase to go there, and from block 72,000 the whole less the miner share (`parent-chains.md`). Only a new release changes them, and governance cannot (`governance.md`).
6. A seal does not have to be a valid parent block. It has to be a fresh header of a real parent chain that meets the z0 target.

What a user can do:

1. Check the four checkpoints in `genesis.json` against DigiByte, Dogecoin, Litecoin and Quantus nodes you run or trust. Hash and height must be in the real chain and the chainwork must match.
2. If you run a pool or a miner, run your own parent chain nodes and point the software at them.
3. Compare the compiled treasury addresses with the published ones.

## 4. Pinned keys and compiled values

1. The payment and stake proof key packages are pinned by the SHA3-512 of their `manifest.txt` (`PA2_MAIN` and `SA2_MAIN` in `profile.rs`). `genesis.json` must carry the same digests or the node stops (`check_packages`).
2. A user trusts that the key packages were made from the published circuit source. No second party has regenerated them.
3. The consensus constants of the profile are in `rules` in `profile.rs` and are checked against `genesis.json`. They include the block size, the proof size limits, the anchor depth of 20, the key period of 360 and the family spacing of 90 s.
4. The cryptographic crates are pinned by exact version in `Cargo.toml` and `Cargo.lock`.

What a user can do: build `z0d` from source at the release commit, regenerate the key packages from the circuit repositories and compare the manifest digests, and compare the built binary with the released one.

## 5. Governance keys

1. `genesis.json` holds a key set of 1 to 5 ML-DSA-87 keys and a threshold (`governance.md`). The key holders can add, disable and enable an anchor chain and rotate the key set, in public and after a delay of 20,160 blocks. They can cancel their own pending updates.
2. Disabling the only chain of a family stops that family. Adding a chain with a low difficulty floor makes that family cheaper to anchor.
3. They cannot change emission, fees, proof suites, finality rules, treasury scripts or any note.
4. This repository does not state how many keys the mainnet set has or who holds them.

What a user can do: read the key set and the pending updates with the `getregistry` RPC. An update stays public for a week before it applies. Refusing an update means running different software and leaving the chain.

## 6. Finality

1. A node treats a block as final when a final checkpoint covers it: votes of 2/3 of the eligible stake. Checkpoints start when a tenth of the supply is eligible stake in at least 16 bonds (`finality` in `profile.rs`). The depth of 20 blocks is the anchor rule and the reorganization alarm, not finality.
2. A node does not move to a branch that forks below its final checkpoint without manual action. Before the first final checkpoint, and while checkpoints stall, the node follows the most work.

What a user can do: for a large payment, wait for a checkpoint and do not rely on depth alone. Connect to peers you trust at the first start.

## 7. Wallet defaults

1. The desktop wallet starts in light mode against two project nodes, `https://node1.z0.network` and `https://node2.z0.network:9443` (`DEFAULT_PUBLIC_NODES` in `crates/z0-wallet/src/light.rs`), until its built-in node has synced.
2. Over HTTPS the wallet trusts the web PKI for the server identity. In light mode it checks headers and proof of work (`crates/z0-wallet/src/headers.rs`), not block contents, anchors or finality. It refuses a node that serves another chain id than its own (`check_chain`, same file).
3. A public node sees the client IP address and the notes in each spend request. It can hide payments or show a false state. It cannot spend.

What a user can do: let the built-in node sync before relying on a balance, run your own `z0d` and choose it in Settings (`NodeChoice::Own`), and reach public nodes through Tor.

## 8. Releases

1. Released binaries come with SHA-256 checksum files served from the same host. They are not signed, and no second builder has reproduced them. A user who does not build from source trusts the builder completely.

What a user can do: build from source at the release tag and compare hashes with another builder.
