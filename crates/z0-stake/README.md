# z0-stake

Native checks of the staking relations: bond creation, bond exit, unbond request (stake
statement v3) and attestation with claim. The `stake-air` circuits prove these relations; this
crate is the specification they are tested against.

## Main types

1. `check_bond_creation`, `check_bond_exit`, `check_unbond`, `check_attestation`: one checker per
   relation, each over a public statement and a private witness.
2. `StakeParams`: epoch length, reward maturity, note version and the denomination menu of a
   network profile.
3. `EndedSet`, `EndedWitness`: the set of ended open-ended bonds an attestation proves its bond
   is not in.

## Place in the system

`z0-ledger` applies stake transactions, `z0-node` admits them and runs the staking duties,
`z0-wallet` builds them. The crate is not a proof system, a ledger or a network component:
anchors, spent sets, used vote nullifiers and slashed exit tags are caller inputs.

## Tests

`cargo test -p z0-stake`. Staking for users: `docs/wallet.md`; rewards: `docs/issuance.md`;
finality: `docs/finality.md`.
