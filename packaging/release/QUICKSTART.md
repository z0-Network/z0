# z0 @VERSION@ (@TARGET@)

Binaries for node operators, exchanges, pools and miners. Check the archive first:
`sha256sum -c SHA256SUMS` (Windows: `Get-FileHash -Algorithm SHA256 <file>` against the list).
Compare the archive itself with the `SHA256SUMS` published next to it.

| Binary | Role |
|---|---|
| `z0d` | full node: validates every block, local JSON RPC, P2P |
| `z0-wallet` | wallet command line (create, addresses, send, view keys, payment proofs) |
| `z0-wallet-rpc` | wallet server for exchanges and payment processors (JSON RPC) |
| `pa2-prover` | payment prover that `z0-wallet-rpc` starts for withdrawals |
| `z0-voter` | votes with the weekly keys of a paired wallet; `z0d --voter` runs it beside the node |
| `z0-explorer` | optional read-only block explorer over your own node |
| `z0-poold`, `z0-pool`, `z0-sha-pool` | pool daemon and its lanes (Linux) |
| `z0-miner` | QPoW miner (CPU; GPU builds are separate) |
| `z0-stratum-cpu` | small CPU Stratum miner for testing a pool |

Ports on main: node RPC 9930 (localhost), P2P 9931 (open this one), wallet RPC 9940
(localhost), explorer 9950 (localhost).

## 1. Run a node

A node needs 2 GB of RAM and 2 cores at the least; it holds about 0.3 GB when warm.

The node needs the network bundle in its data directory: `genesis.json`, `payment-suites/` and
`stake-suites/` (see `network/README.txt`). With `epoch-roots/` it also syncs final epochs under
their roots, without their payment proofs; without it, it syncs as before.

```
mkdir -p /var/lib/z0d
cp -a network/genesis.json network/payment-suites network/stake-suites network/epoch-roots /var/lib/z0d/
bin/z0d --network main --seed <seed host:9931#fingerprint> /var/lib/z0d 127.0.0.1:9930 0.0.0.0:9931
```

At start z0d prints `network z0-main (main)` and the genesis id. It must equal the published id.
It writes `/var/lib/z0d/rpc-token` (the RPC bearer token) and `p2p-identity` (keep it: peers
pin its fingerprint). Status:

```
curl -s -H "Authorization: Bearer $(cat /var/lib/z0d/rpc-token)" \
  -d '{"method":"getinfo","params":{}}' http://127.0.0.1:9930
```

Linux service: install `bin/*` to `/usr/local/bin`, `systemd/z0d@.service` to
`/etc/systemd/system`, `systemd/sysusers.d/z0.conf` to `/usr/lib/sysusers.d` and
`examples/main.env` as `/etc/z0/main.env`, then `systemctl enable --now z0d@main`. The unit's
data directory is `/var/lib/z0d/main`: put the network bundle there first.

Windows: run from PowerShell with a data directory such as `$env:LOCALAPPDATA\z0\main`. z0d
writes the RPC token on first start.

## 2. Exchange wallet server

```
bin/z0-wallet --wallet hot.json create --network z0-main       # prints 24 words once: store offline
bin/z0-wallet-rpc --wallet hot.json --passphrase-file hot.pass \
  --node http://127.0.0.1:9930 --node-token-file /var/lib/z0d/rpc-token \
  --prover-kind pa2 --pa2-prover bin/pa2-prover \
  --pa2-keys /var/lib/z0d/payment-suites/pa2-main-d2g8 \
  --pa2-next-keys /var/lib/z0d/payment-suites/pa2-main-d2w
```

The server listens on 127.0.0.1:9940 and writes its own bearer token (`--token-file`). Calls:

```
T=$(cat rpc-token)
curl -s -H "Authorization: Bearer $T" -d '{"method":"new_address","params":{"label":"customer-1"}}' http://127.0.0.1:9940
curl -s -H "Authorization: Bearer $T" -d '{"method":"get_transfers","params":{"out":false}}' http://127.0.0.1:9940
curl -s -H "Authorization: Bearer $T" -d '{"method":"transfer","params":{"address":"z01...","amount":100000000,"fee":10000}}' http://127.0.0.1:9940
```

1. One subaddress per customer (`new_address`). Credit each incoming transfer once, keyed by its
   `commitment`, when `safe` is true.
2. Withdrawals: `transfer` returns a job; poll `get_transfer_status`. A CPU proof takes about
   13 s (one input) to 40 s (eight inputs) on 8 threads and 0.8 to 2.4 GB of memory.
3. Cold storage: keep the spending wallet offline and run a watch-only file
   (`z0-wallet export-view-key`, `create-watch`).
4. Supply: `getsupply` on the node.

Full reference: docs/exchanges.md.

## 3. Mining

Three proof families share the chain: SHA256d and Scrypt (merged mined with DigiByte and
Dogecoin through a pool) and QPoW (merged with Quantus, GPU or CPU).

1. Miners: point SHA256d or Scrypt hardware at a z0 pool's Stratum port. For QPoW:
   `bin/z0-miner --pool <pool host:port> --pool-cert-sha256-file <pool cert hash> --token-file <miner token> --account <z0 address>.<worker> --engine cpu --cpu-workers <n>`
2. Pools: run z0d, the parent chain nodes, and `z0-poold` with one config
   (`examples/poold.example.json`, `systemd/z0-poold.service`). Payouts go through
   `z0-wallet-rpc`. Every payout is a `z01...` address.
3. Test a pool lane: `bin/z0-stratum-cpu 127.0.0.1:3333 <worker> 1 sha256d`.

Mined rewards mature after 20,160 blocks (one week).

Proofs are zero-knowledge and use the launch parameter set `fork-pq128-zk-m5pre-k2-list4`:
128-bit target under the list-decoding bound of BCHKS25 (Johnson regime, rate 1/4), which is not
yet refereed. z0d and the wallets state this at start.
