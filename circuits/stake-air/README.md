# stake-air

The z0 staking circuits: the staking relations of `z0-stake` written as dedicated AIRs on
openvm-stark-backend, built from the components of `payment-air`, with the prover `sa2-prover`
and the stake suite verifiers that z0d uses.

## Relations

1. Attestation and claim: an eligible active bond attests a checkpoint and mints one claim note.
2. Bond exit: a bond returns to one ordinary payment note after its unlock.
3. Bond creation: one or more payment notes are spent into one bond note.
4. Unbond request (stake statement v3): the owner of an open-ended bond ends it.

Each verifier rebuilds every public value from the canonical statement and the context the
ledger derives.

## Layout

| Path | Contents |
|---|---|
| `src/` | stake-specific AIRs, one program per relation, prover and verifiers |
| `src/bin/sa2-prover.rs` | the wallet prover |
| `zk/`, `pqzk/` | the zero-knowledge PQ128 configuration on the fork in `stark-backend/` |
| `gpu/` | CUDA benchmark build |
| `tests/` | differential tests against the native checkers in `z0-stake` |
| `bench/` | benchmark harness, fixtures and recorded results |

## Build and test

The crate builds inside the z0 repository, against `crates/`, `circuits/payment-air` and
`stark-backend/`.

```
cargo build --release --locked --bin sa2-prover
cargo test --release --locked
```

## Licence

MIT, see `LICENSE`.
