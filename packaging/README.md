# Packaging

| Path | What |
|---|---|
| `release/build.sh` | node, wallet, exchange, pool and miner archives for Linux and Windows with a quickstart README and SHA256SUMS (`--targets`, `--network`) |
| `desktop/build.sh` | desktop wallet: Linux tarball, Windows zip, macOS app (`linux`, `windows`, `macos`) |
| `desktop/pa2-cache.sh`, `desktop/sa2-cache.sh` | proving keys the desktop wallet ships, so its first payment or stake does not generate them |
| `systemd/z0d@.service` | node, one instance per network (`z0d@main`, `z0d@test`) |
| `systemd/z0-wallet-rpc@.service` | exchange wallet API, own user, passphrase and node token as systemd credentials |
| `systemd/z0-explorer@.service` | optional explorer, `DynamicUser`, localhost only |
| `systemd/env/{main,test,dev}.env` | network, ports and peers, installed as `/etc/z0/<network>.env` |
| `systemd/sysusers.d/z0.conf` | the `z0` and `z0-wallet` system users |
| `windows/README.md` | data directory, stopping and firewall on Windows |
| `repro/build.sh` | reproducible-build check: two clean builds, SHA-256 compared |
| `tools/suite-params` | parameters and security estimate of every verifying key in a key package |
| `tools/block-bytes.py` | size breakdown of a node's `blocks.z0` (headers, seals, openings, statements, proofs) |

## Release archive layout

One archive per target, `z0-<version>-x86_64-linux-gnu.tar.gz` and
`z0-<version>-x86_64-windows-gnu.zip`, with `SHA256SUMS` over the archives next to them:

```
z0-<version>-<target>/
  bin/            z0d, z0-wallet, z0-wallet-rpc, z0-voter, z0-explorer, pa2-prover, sa2-prover,
                  and, when their sources sit next to this repository, z0-verify-release and
                  the pool and miner binaries
  network/        the pinned key packages (payment-suites/, stake-suites/) and genesis.json
  systemd/        the units above and z0-poold.service (Linux)
  examples/       main.env, test.env, poold.example.json
  README.md  LICENSE  THIRD_PARTY_NOTICES.md  BUILDINFO
  SHA256SUMS      every file above
```

`BUILDINFO` records the commit, `SOURCE_DATE_EPOCH` and the toolchain. z0d checks the key
packages against the hashes compiled into it and refuses to start on a mismatch.

## Install from the archive (Linux)

```
tar -xzf z0-<version>-x86_64-linux-gnu.tar.gz && cd z0-<version>-x86_64-linux-gnu
sha256sum -c SHA256SUMS
install -m 0755 bin/* /usr/local/bin/
install -m 0644 systemd/*.service /etc/systemd/system/
install -m 0644 systemd/sysusers.d/z0.conf /usr/lib/sysusers.d/ && systemd-sysusers
install -d -m 0755 /etc/z0 && install -m 0644 examples/main.env /etc/z0/main.env
install -d -m 0750 -o z0 -g z0 /var/lib/z0d/main
cp -a network/genesis.json network/payment-suites network/stake-suites /var/lib/z0d/main/
chown -R z0:z0 /var/lib/z0d/main
systemctl daemon-reload && systemctl enable --now z0d@main
```

The archive's own README covers the wallet server, the explorer, pools and mining. z0d verifies
the whole chain on start, so the unit sets `TimeoutStartSec=infinity`.

## Hardening

All three services: a dedicated user (z0d and the wallet RPC as fixed system users, so their
files survive upgrades; the explorer as a dynamic user), `NoNewPrivileges`, `ProtectSystem=strict`
with only the unit's `StateDirectory` writable, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
no capabilities, `@system-service` syscall filter, `MemoryDenyWriteExecute`, `UMask=0077`,
`Restart=on-failure`.

The wallet RPC and the explorer get z0d's `rpc-token` through `LoadCredential`, so they never
need read access to `/var/lib/z0d`. The wallet passphrase comes from a root-only file the same
way. The wallet RPC and the explorer only talk to localhost (`IPAddressAllow=localhost`).

## Reproducible builds

```
packaging/repro/build.sh                       # z0d z0-wallet z0-wallet-rpc
packaging/repro/build.sh --bins z0-wallet      # one binary
```

It exports the committed tree (`git archive`) twice to different absolute paths, builds each
with its own target directory (`--release --locked --offline`, `CARGO_INCREMENTAL=0`,
`SOURCE_DATE_EPOCH` = commit time, `--remap-path-prefix`, `TZ=UTC`, `LC_ALL=C`), and compares
the SHA-256 of the results. The toolchain is the one in `rust-toolchain.toml`.
