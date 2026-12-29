# Upstream

This repository is a fork of the OpenVM STARK backend.

| Item | Value |
|---|---|
| Upstream | https://github.com/openvm-org/stark-backend |
| Base | tag v2.1.0, commit a6b4761ad9a098f3a166740d22ad60b96400cd65 |
| Imported | every tracked file of the base except `.github/` |
| Licence | MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`), unchanged |

The first commit of this history is the unmodified base. Every later commit is a change made
for z0. Upstream files keep their copyright and licence notices; the z0 changes are released
under the same dual licence.

## Changes against the base

All changes that alter proofs, keys or parameters sit behind Cargo features that are off by
default, so a build without them behaves like the base.

| Feature or path | Change |
|---|---|
| `hiding-merkle` | salted Merkle leaves for the main trace and WHIR codeword commitments |
| `pq128` | post-quantum configurations: BabyBear^10 extension field, Poseidon2-BabyBear-24 inner hash, SHA3-512 and SHAKE256 at the root, an estimator mode without grinding credit |
| `zk` | the masked (zero-knowledge) protocol: masked sumchecks, zero-knowledge LogUp-GKR, trace blinding, hidden PCS openings |
| `compact-proof` | de-duplicating wire encoding of Merkle paths |
| `shared-preprocessed` | one preprocessed commitment shared by all AIRs |
| `crates/cuda-backend` | GPU prover for the PQ and zero-knowledge configurations |
| `crates/z0-recursion` | AIRs for verifying a proof inside a proof: the epoch root circuits, their trees and the epoch key package (z0d verifies roots under the pinned main package) |
| `vendor/p3-baby-bear`, `vendor/p3-monty-31` | Plonky3 0.4.3 with the BabyBear^6 and BabyBear^10 extensions behind the feature `z0-pq-ext` (MIT or Apache-2.0, as upstream) |
| `vendor/p3-field` | Plonky3 0.4.3 with packed BabyBear^10 products in `src/extension/binomial_extension.rs`, without its tests (MIT or Apache-2.0, as upstream) |
| `bench/` | benchmark harnesses and recorded results |

The parameters and their security estimate are described in the z0 repository
(`docs/privacy.md`).

## Updating from upstream

Upstream changes are not merged automatically. A new upstream release is imported as a separate
commit on a branch, the z0 changes are rebased onto it, and the full test matrix (features none,
`hiding-merkle`, `pq128`, `hiding-merkle,pq128`, `zk`) is run before the result replaces `main`.
