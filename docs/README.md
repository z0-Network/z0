# Documentation index

The documents below describe the main profile of the release candidate unless they say
otherwise. A specification page states rules the code enforces. A design record explains why a
rule was chosen and keeps the alternatives that were rejected; where a design record and a
specification page differ, the specification page and the code are authoritative. Measured
results name the hardware and the commit they were taken on. Open questions are marked as such.

Suggested reading order for a first review: `why-z0.md`, `privacy.md`, `threat-model.md`,
`issuance.md`, `parent-chains.md`, `payments.md`, `finality-design.md`.

## Specification

| Document | Subject |
|---|---|
| [issuance.md](issuance.md) | block subsidy, 60/30/10 split, premine and founder schedule, fees, burns, supply cap |
| [parent-chains.md](parent-chains.md) | proof families, merged mining and the treasury rule |
| [parent-anchoring.md](parent-anchoring.md) | header relay, anchor registry and the seal rules R1 to R5 |
| [payments.md](payments.md) | payment transactions, proof suites, mempool and node checks |
| [short-addresses.md](short-addresses.md) | the capability registry, short addresses and note version 3 |
| [governance.md](governance.md) | registry updates signed by the governance key set |
| [wallet.md](wallet.md) | wallet file format, keys, recovery phrase, subaddresses, light mode |

## Design records

| Document | Subject |
|---|---|
| [why-z0.md](why-z0.md) | overview of the design and its status |
| [finality-design.md](finality-design.md) | staking-checkpoint finality, with the as-built section |
| [staking-proposal.md](staking-proposal.md) | the staking relations and their rationale |
| [staking-ux.md](staking-ux.md) | any-amount staking, open-ended bonds, reward maturity |
| [crypto-research-proof-size.md](crypto-research-proof-size.md) | proof size: list decoding, digest length, QROM model |
| [roadmap.md](roadmap.md) | work before and after the first release |
| [history.md](history.md) | earlier names, renames and dates |

## Security

| Document | Subject |
|---|---|
| [threat-model.md](threat-model.md) | assets, attackers, trusted and privileged parties |
| [trust.md](trust.md) | what a node or wallet trusts at start |
| [privacy.md](privacy.md) | what a payment hides, what is public, network privacy |
| [crypto-review.md](crypto-review.md) | the questions put to an external cryptographer |
| [../SECURITY.md](../SECURITY.md) | reporting a vulnerability |

## API

| Document | Subject |
|---|---|
| [payments.md](payments.md) | node RPC for payments and witnesses |
| [exchanges.md](exchanges.md) | wallet RPC server (`z0-wallet-rpc`) and deposit handling |
| [explorer.md](explorer.md) | explorer pages and JSON API |
| [POOL-OPERATORS.md](POOL-OPERATORS.md) | node calls for pools: templates, submission, pool share |

## Operators

| Document | Subject |
|---|---|
| [deployment.md](deployment.md) | initialising a network, running nodes and dev networks |
| [POOL-OPERATORS.md](POOL-OPERATORS.md) | running a pool or solo mining |
| [exchanges.md](exchanges.md) | exchange integration |
| [mainnet-plan.md](mainnet-plan.md) | network profiles, launch parameters and launch status |

## Build

| Document | Subject |
|---|---|
| [../README.md](../README.md) | requirements, build and test commands |
| [../packaging/README.md](../packaging/README.md) | systemd units, archives, reproducible build, desktop packages |
| [../packaging/windows/README.md](../packaging/windows/README.md) | Windows service notes |
| [../rust-toolchain.toml](../rust-toolchain.toml) | the pinned toolchain |

## Release

| Document | Subject |
|---|---|
| [../packaging/release/QUICKSTART.md](../packaging/release/QUICKSTART.md) | contents and use of the release archives |
| [mainnet-plan.md](mainnet-plan.md) | release gate, signing and build state |
| [../CHANGELOG.md](../CHANGELOG.md) | changes per release |

The release process, signing keys and the verifier `z0-verify-release` are in the
release-tools repository (`RELEASE.md`, `DESIGN.md`).
