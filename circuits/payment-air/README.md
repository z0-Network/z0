# payment-air

The z0 payment circuits: the payment relation of `z0-relation` written as dedicated AIRs on
openvm-stark-backend, with the prover `pa2-prover` that wallets use and the suite verifier that
z0d uses.

## What a payment proof proves

For a payment with up to eight inputs and eight outputs: every input note is in the note tree
under the public anchor and its nullifier is derived correctly; the inputs are authorized by an
ML-DSA-87 signature verified inside the proof; every output commitment opens to a note whose
ML-KEM-1024 and AES-256-GCM envelope is formed correctly; and amounts are conserved with the fee.
Hashing is SHA3 and SHAKE. The differential tests against the native checker are in `tests/`.

## Layout

| Path | Contents |
|---|---|
| `src/` | the AIRs, the payment program per shape, the prover, the suite verifier |
| `src/bin/pa2-prover.rs` | the wallet prover (one-shot and `serve` mode) |
| `zk/`, `pqzk/` | the same circuits in the zero-knowledge PQ128 configuration of the `zk-backend-m5` fork |
| `range/` | the range checker and bitwise lookup used by the AIRs |
| `gpu/` | CUDA builds of the prover and benchmarks |
| `tests/` | differential tests against the native relation, mutation tests of the verifier path |
| `bench/` | benchmark harness, fixtures and recorded results |

## Build

The crate expects the z0 repository and the `zk-backend-m5` fork as siblings of this checkout.

```
cargo build --release --locked --bin pa2-prover
cargo build --release --locked --manifest-path pqzk/Cargo.toml -p payment-air --bin pa2-prover
```

The second line builds the zero-knowledge prover that the main and test networks require.

## Test

```
cargo test --release --locked
```

## Licence

MIT, see `LICENSE`.
