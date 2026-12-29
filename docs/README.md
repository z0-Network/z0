# Documentation index

The documents below describe the main network (`z0-main`), live since 12 December 2026, unless
they say otherwise. A specification page states rules the code enforces; where a page and the
code differ, the code is authoritative. Measured results name the hardware they were taken on.

Suggested reading order for a first review: `why-z0.md`, `privacy.md`, `threat-model.md`,
`issuance.md`, `parent-chains.md`, `payments.md`, `finality.md`, `known-limitations.md`.

## Specification

| Document | Subject |
|---|---|
| [issuance.md](issuance.md) | block subsidy, 60/30/10 split, premine and founder schedule, fees, burns, supply cap, staking rewards |
| [parent-chains.md](parent-chains.md) | proof families, merged mining and the treasury rule |
| [parent-anchoring.md](parent-anchoring.md) | header relay, anchor registry and the seal rules R1 to R5 |
| [finality.md](finality.md) | staking-checkpoint finality: registration, votes, quorum, fork choice |
| [payments.md](payments.md) | payment transactions, proof suites, mempool and node checks |
| [short-addresses.md](short-addresses.md) | the capability registry, short addresses and note version 3 |
| [governance.md](governance.md) | registry updates signed by the governance key set |
| [wallet.md](wallet.md) | wallet file format, keys, recovery phrase, subaddresses, light mode, staking |

## Overview

| Document | Subject |
|---|---|
| [why-z0.md](why-z0.md) | what z0 is, its numbers and an FAQ |

## Security

| Document | Subject |
|---|---|
| [threat-model.md](threat-model.md) | assets, attackers, trusted and privileged parties |
| [trust.md](trust.md) | what a node or wallet trusts at start |
| [privacy.md](privacy.md) | what a payment hides, what is public, network privacy |
| [known-limitations.md](known-limitations.md) | known limitations of the current release |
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
| [deployment.md](deployment.md) | network profiles, running a node, public light-wallet RPC, dev networks |
| [POOL-OPERATORS.md](POOL-OPERATORS.md) | running a pool or solo mining |
| [exchanges.md](exchanges.md) | exchange integration |

## Build

| Document | Subject |
|---|---|
| [../README.md](../README.md) | requirements, build and test commands |
| [../packaging/README.md](../packaging/README.md) | systemd units, archives, reproducible build, desktop packages |
| [../packaging/windows/README.md](../packaging/windows/README.md) | data directory, stopping and firewall on Windows |
| [../rust-toolchain.toml](../rust-toolchain.toml) | the pinned toolchain |

## Release

| Document | Subject |
|---|---|
| [../packaging/release/QUICKSTART.md](../packaging/release/QUICKSTART.md) | contents and use of the release archives |
| [../CHANGELOG.md](../CHANGELOG.md) | changes per release |
