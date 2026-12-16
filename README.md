# z0

z0 is a payment chain with private payments and post-quantum cryptography. Every payment is a
zero-knowledge STARK proof over encrypted notes: the chain records nullifiers, note commitments
and fees, not senders, recipients or amounts. Authorization keys are ML-DSA-87 (FIPS 204), note
delivery uses ML-KEM-1024 (FIPS 203), and commitments, nullifiers and Merkle trees use SHA3 and
Poseidon2. Blocks are sealed by three proof-of-work families that are merge-mined with parent
chains (SHA256d and Scrypt via DigiByte and Dogecoin, QPoW via Quantus). Stakers attest
checkpoints that make blocks final.

This repository holds the node `z0d`, the consensus and ledger crates, the wallet core with its
command line, RPC server and desktop GUI, and the block explorer. The payment and stake circuits
(`payment-air`, `stake-air`) and the proof engine fork (`zk-backend-m5`, a fork of
openvm-stark-backend) are in `circuits/` and `stark-backend/`.

The main network (`z0-main`) has been live since 12 December 2026, 00:00 UTC. The open questions
of the proof system are listed in `docs/privacy.md`, known limitations in
`docs/known-limitations.md`.

## At a glance

| | |
|---|---|
| Block time | 30 s, three proof-of-work families |
| Supply | 63,000,000 Z0 cap. The block reward starts at 13.38 Z0 and falls 2% every month |
| Finality | 6 to 10 blocks, about 4 minutes, once 10% of the issued supply is staked in at least 16 bonds |
| Payment proof | 1.9 MB. 4 to 5 s on an NVIDIA GPU, 25 to 42 s on a CPU, 1.5 to 1.7 GB of RAM |

![z0 block reward and total supply over 30 years](docs/img/emission.svg)

Details: `docs/why-z0.md`, `docs/issuance.md`, `docs/finality.md`.

## Repository layout

| Path | Contents |
|---|---|
| `crates/z0-core` | integer monetary accounting, emission schedules, network parameters |
| `crates/z0-crypto` | ML-DSA-87 keys, ML-KEM-1024 note envelopes, encrypted seed backups |
| `crates/z0-relation` | note, capability and payment formats; the native payment relation |
| `crates/z0-stake` | staking relations: bond creation, exit, unbond, attestation and claim |
| `crates/z0-ledger` | ledger state: note and origin trees, nullifiers, anchors, finality, reorg |
| `crates/z0-mining` | merged-mining proofs, difficulty, time rules, fork choice, anchoring |
| `crates/z0-qpow` | Quantus-compatible QPoW seals with the z0 commitment in the nonce |
| `crates/z0-address` | address codec (Bech32m over F4Jumble) and short addresses |
| `crates/z0-node` | the node `z0d`: block store, mempool, P2P, RPC, staking duties |
| `crates/z0-wallet` | wallet core, `z0-wallet` CLI and `z0-wallet-rpc` server |
| `crates/z0-wallet-gui` | desktop wallet (Slint) over the wallet core |
| `crates/z0-explorer` | block explorer: server-rendered pages and a read-only JSON API |
| `docs/` | specification, security, API, operator and build documents |
| `packaging/` | release archives, reproducible build check, systemd units, desktop packages |
| `research/` | reference vectors and independent reference implementations used by tests |
| `patches/` | patches against third-party software (Quantus node) |
| `scripts/` | operator and key-package scripts |

Each crate has a `README.md` with its purpose, main types and place in the system.

## Requirements

1. Rust as pinned in `rust-toolchain.toml` (rustup installs it on first use).
2. A C compiler and git.
3. Linux (glibc 2.35 or newer) or Windows. The desktop wallet also builds on macOS.
4. For the zero-knowledge proof suites, the sibling checkouts used by `Cargo.toml`:

```
<work>/z0              this repository
<work>/zk-backend-m5   proof engine fork (Plonky3 field crates are patched from it)
<work>/payment-air     payment circuits and prover
<work>/stake-air       stake circuits and prover
```

## Build

```
cargo build --release --locked -p z0-node -p z0-wallet -p z0-explorer
cargo build --release --locked -p z0-node --features pqzk
```

The second line builds `z0d` with the verifiers of the zero-knowledge payment and stake suites
that the main and test networks require. Binaries are written to `target/release`: `z0d`,
`z0-wallet`, `z0-wallet-rpc`, `z0-explorer`.

Release archives: `packaging/release/build.sh`. Desktop wallet packages:
`packaging/desktop/build.sh`. Reproducibility check: `packaging/repro/build.sh`.

## Run

A local development chain needs no network bundle:

```
z0d --network dev z0-dev-data
```

The main and test networks start from the network bundle (`genesis.json`, `payment-suites/`,
`stake-suites/`) shipped with every node release:

```
z0d --network main /var/lib/z0d 127.0.0.1:9930 0.0.0.0:9931 <seed host:9931#fingerprint>
```

z0d writes its RPC token to `<data dir>/rpc-token`. Operator procedures are in
`docs/deployment.md`, `docs/POOL-OPERATORS.md` and `docs/exchanges.md`;
`packaging/release/QUICKSTART.md` covers the release archives.

## Test

```
cargo test --release --locked --workspace
cargo test --release --locked -p z0-node --features pqzk
```

The second line needs the sibling repositories and the pinned suite key packages; see
`crates/z0-node/README.md`.

## Documentation

`docs/README.md` is the index. It groups the documents into specification, overview, security,
API, operators, build and release.

## Licence

MIT, see `LICENSE`. Third-party code keeps its own licence, see `THIRD_PARTY_NOTICES.md`.
Security reports: `SECURITY.md`. Contributions: `CONTRIBUTING.md`.
