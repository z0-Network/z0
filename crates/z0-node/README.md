# z0-node

The z0 node, `z0d`: persistent block store, consensus validation, mempool, P2P network, RPC and
the staking duties.

## Modules

1. `params`, `profile`: network parameters and the main, test and dev profiles; main and test
   start from `genesis.json` and the pinned suite key packages.
2. `store`: append-only, checksummed block store, replayed through consensus on open.
3. `node`, `mempool`: block templates for every proof family, block and payment admission.
4. `rpc`, `public_rpc`: the local RPC for pools and wallets, and the optional public
   light-wallet listener.
5. `p2p`, `transport`, `wire`, `compact`, `dandelion`, `socks`: peers over a hybrid X25519 and
   ML-KEM-1024 handshake with ML-DSA-87 identities, compact block relay, Dandelion++ payment
   relay and optional SOCKS5.
6. `staking`, `votes`, `checkpoint`: epoch clock, stake transactions and checkpoint finality.

## Features

1. `pqzk`: verifiers of the zero-knowledge payment and stake suites that main and test require.
   Builds from `circuits/` and `stark-backend/` in this repository.
2. `payment-air`, `stake-air`: the non-zero-knowledge suites used on dev networks.

## Tests

`cargo test -p z0-node`. The end-to-end tests that prove real payments and stakes
(`main_suites`, `mainnet_keys_e2e`, `wallet_send_pa2_pqzk`, `staking_sa2_pqzk_e2e`) read the key
packages and provers from environment variables documented at the top of each test file.

Operator documentation: `docs/deployment.md`.
