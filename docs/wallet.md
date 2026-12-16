# z0 wallet

Status: the wallet core, CLI, wallet RPC and desktop GUI are implemented. On main and test the
wallet sends payments of 1, 2, 3, 4, 6 or 8 input notes and 2 outputs, proved locally with the
`pa2-prover` of the pinned zero-knowledge suite (sizes and times: `why-z0.md`, section 6), and
stakes with the `sa2-pqzk` suite. Parts of this page were written for dev networks with the
OpenVM prover and the dev-native stake verifier. Those parts say so.

## System requirements

The desktop wallet runs its own z0d (Settings, Node, Built-in node) and proves every payment on
the computer, so it needs more than a light client.

| | Minimum | Comfortable |
|---|---|---|
| System | 64-bit Windows 10 or newer, Linux with glibc 2.35 or newer, macOS | same |
| Memory | 8 GB | 16 GB |
| Processor | 4 cores | 8 cores or more |
| Disk | 20 GB free, SSD | 50 GB free, SSD |
| Graphics card | not needed | NVIDIA with 6 GB or more makes a payment of up to four inputs take seconds |

* Memory: the node and the wallet idle well below the proving peak. A payment is
  proved in a separate process whose peak is the rest: about 1.1 to 1.2 GB for one input and two
  outputs, 3.5 to 3.9 GB for eight inputs on the fork suite (1.7 and 5.4 GB on the launch suite).
  With 8 GB the wallet proves every shape; with less, keep payments to few inputs.
* Disk: the node keeps every block, and a payment adds 1.4 to 2.8 MB of proof to the chain, so
  the size follows the use of the chain. The proving keys the wallet caches take about 200 MB.
* Processor: a one-input payment takes about 20 s on eight cores with the fork suite; fewer cores take longer. The
  wallet works while it proves; a closed window keeps proving in the tray.
* Network: the node needs inbound and outbound TCP on its P2P port; the wallet alone needs only
  outbound access. Public nodes (Settings, Public nodes only) need no disk and little memory,
  but then staking is off and the node sees your queries.

## Architecture

```
            +--------------------------+
  GUI  -->  |  z0-wallet (core crate)  |  <--  z0-wallet CLI
 (Slint)    |  store / scan / node     |
            +------------+-------------+
                         | JSON RPC over HTTP, 127.0.0.1, bearer token
                         v
                  +-------------+
                  |    z0d      |  full validation, block store, P2P
                  +-------------+
```

* **Core crate `crates/z0-wallet`** holds everything a wallet does: the encrypted wallet
  file, the receive identity, the reward-note scanner, balance, and the node client. It has no
  UI toolkit dependency. The `z0-wallet` CLI is a thin shell over it; the desktop GUI must be
  one too (no wallet logic in the GUI layer); see *Desktop GUI* below.
* **Node-backed.** The wallet does not validate consensus. It runs alongside,
  or attaches to, a local `z0d` and trusts that node for block validity and best-chain
  selection. It checks what it can on its own: the node's chain id and protocol version match
  the wallet's, block parent links, and that each of its notes recomputes from the public
  opening to the commitment published in the block. A desktop install is expected to ship and
  start `z0d` with the wallet; stakers will stake from the wallet while running the node, so
  the node is not optional for them.

## What v0 does

* `create` / `restore` / `backup`: key management (below). `create` makes the keys from a 24-word recovery phrase ("Recovery phrase" below).
* `new-address`, `addresses`, `transfers`, `prove-payment`, `verify-payment`, `export-view-key`, `create-watch`, `show-phrase`: subaddresses, payment proofs and watch-only wallets (below).
* `address`: the wallet's z0 address (`z0dev1...`, see "Address format" below) and its short
  fingerprint. On note version 3 also the short address and whether it is usable yet. `address --hex` prints only the raw hex `RecipientCapability`, which a miner
  still passes as `payout` to `getblocktemplate`.
* `send --to` takes an address-book label, a z0 address or (legacy) a hex receive identity.
* `sync --node URL --token-file F`: scans the node's best chain with `getblocks`.
* Every command needs the passphrase (`--passphrase-env` / `--passphrase-file`): the wallet
  file is encrypted at rest (below).
* `balance`, `notes`: total, mature, immature and per-role (miner / development / staking)
  totals, and the note list.

### Scanning

Reward notes have public openings (`BlockBody::reward_openings`, see `docs/issuance.md`). A
note is the wallet's when the opening's capability bytes equal the wallet's capability. It is
recorded only if `RewardOpening::commitment(chain_id, protocol_version)` equals the
`reward_outputs` entry at the same index; otherwise it is ignored and counted
(`forged_ignored`). Each note keeps height, block id, index, role, amount, commitment, serial
and blinding (the last two are public and will be needed to spend).

Reorgs: the wallet keeps the ids of the last 1024 scanned blocks. Each sync first compares them
with the node's best chain (batched `getblocks`), rewinds to the highest common block and drops
notes above it, then scans forward in batches of 500. A block that does not link to the cursor
mid-sync restarts that check. A reorg deeper than the retained ids rescans from genesis.

Maturity: a note is mature when `note_height + maturity <= tip` (the wallet's synced tip), with the chain's reward maturity from the node's profile: 20,160 blocks on main, 2,880 on test, 10,080 on dev. This is
one block more conservative than `z0_core::unverified_reward_blocks_remaining`, which allows
consumption in block `tip + 1` once `tip + 1 - note_height >= 10080`; spending will use the
consensus rule when it exists.

### Wallet file (`z0-wallet.json`, version 2, encrypted at rest)

Since payments, the wallet file holds private data: the openings of received notes (amount,
blinding), the wallet's nullifiers, pending sends (recipient, amounts) and the capability that
links all of it to its owner. Version 2 encrypts everything except a minimal header.

```text
{ "format": "z0-wallet", "version": 2, "network": "z0-dev",
  "kdf": "argon2id-v19", "m_cost_kib": 65536, "t_cost": 3, "p_cost": 1, "salt": hex16,
  "nonce": hex12,
  "ciphertext": hex }

ciphertext = AES-256-GCM(data_key, nonce, AD = header, payload)
payload    = { "chain_id", "protocol_version", "capability",
               "keys": { "wrap_nonce", "wrapped_recovery_key", "encrypted_backup" },
               "scan": { "recent", "notes", "undecrypted", "nullifiers", "pending", "finalized", "anchor" } }
```

* **Header (plaintext):** format, version, network, KDF name, parameters and salt, nonce.
  Nothing that identifies the owner: no capability, chain state, notes or amounts. The network
  is there so the wallet can name the chain before it is unlocked. Unknown header fields are
  refused (`deny_unknown_fields`).
* **Keys.** `master = Argon2id(passphrase, salt)` (default 64 MiB, t=3, p=1; hostile
  parameters are refused before any work), then two subkeys split off with SHA3-256 as the PRF
  (an HKDF-style expand with distinct labels):
  `data_key = SHA3-256("z0.wallet.subkey.v2" || len || "data" || master)` and
  `wrap_key = SHA3-256("z0.wallet.subkey.v2" || len || "wrap" || master)`.
  * `data_key` encrypts the payload and the address book.
  * `wrap_key` wraps the 32-byte recovery key of the sealed key bundle, which is
    `WalletKeys::encrypted_backup` (AES-256-GCM under that random recovery key, AAD bound to
    chain id and protocol version), unchanged from v1. The wrap's AAD binds the chain id,
    protocol version, a hash of the capability, the KDF parameters and the salt. Unlocking
    also re-derives the capability from the decrypted keys and requires it to equal the stored
    one.
  * `wrap_key` is never kept. Unsealing the spending keys always re-runs Argon2id from the
    passphrase. A data key that leaks from memory therefore reveals the history but cannot
    spend.
* **Associated data** is a length-prefixed encoding of
  `"z0.wallet.file.v2", format, version, network, kdf name, m/t/p, salt, nonce`. Editing any
  header field makes opening fail. Changing the KDF parameters or salt also changes the
  derived key.
* **Writes** are atomic (temp file, fsync, rename, fsync of the directory; mode 0600 on unix).
  Every save draws a fresh random 96-bit nonce under the same data key. Random nonces are safe
  far beyond any realistic number of saves.
* Any decryption failure is reported as "wrong passphrase (or the wallet file was altered)".
  AES-GCM cannot tell the two apart.

API: `Wallet::open(path, passphrase)`, `Wallet::open_with_keys` (open and unseal the keys with
one Argon2id run), `from_bytes` / `to_bytes`, `save` (uses the in-memory data key, so no
passphrase is needed), `unlock(passphrase)` (spending keys), `migration_notice()`.

**Migration from version 1.** Version 1 kept the public part (network, chain id, capability,
scan state) in plaintext, with only the key bundle wrapped under
`Argon2id(passphrase, salt)` directly. `Wallet::open` with the correct passphrase works as
follows:

1. Unwrap the v1 recovery key and check that the key bundle opens and matches the capability.
2. Re-wrap the recovery key under the v2 `wrap_key`. The salt and parameters stay the same,
   so this takes a single Argon2id run.
3. Copy the original to `<file>.v1.bak` (0600) and write the v2 file.
4. Read the new file back and decrypt it. Require the payload to be identical and the keys
   to unwrap.
5. Delete `<file>.v1.bak`.

The CLI prints the outcome to stderr. The GUI shows it in the sign-in message.

If verification fails, the original is put back and the `.v1.bak` copy is kept. A wrong
passphrase changes nothing on disk. `Wallet::from_bytes` converts a v1 file in memory only.
Versions other than 1 and 2 are refused ("unsupported wallet file version N"). Deleting
the `.v1.bak` file is an ordinary unlink, not a secure erase. On SSDs, copy-on-write
filesystems and synced or backed-up folders, the old plaintext v1 data can survive elsewhere.

Crypto crates: `aes-gcm =0.11.1` and `argon2 =0.5.3` (as pinned in `Cargo.lock`), plus `sha3`,
`getrandom` and `zeroize` at the workspace's pinned versions.

### Threat model of the file

Protected (someone who reads the file, its backups or a cloud-synced copy, without the
passphrase):

* the capability, and so which on-chain rewards belong to the owner;
* every note: amounts, commitments, openings of received notes, block heights;
* nullifiers (which would show when the owner spent), pending sends, recipients and
  contact labels;
* the spending keys (sealed twice: under the recovery key, which is wrapped under `wrap_key`).

Integrity: any change to the header or ciphertext is detected on open. An attacker with write
access can still replace the whole file with an older version of itself. Rollback is not
detected; a resync from a trusted node repairs the chain state but not lost pending-send
records.

Not protected:

* **Brute force of a weak passphrase.** Argon2id (64 MiB, t=3) slows it down but cannot
  prevent it.
* **Metadata:** the network name, the KDF parameters, the file size (it grows with the number
  of notes and pending sends) and mtime/ctime (they show when the wallet last synced or
  sent).
* **Memory while signed in.** The GUI keeps the data key and the decrypted scan state
  (notes, nullifiers, pending sends) in memory for the whole session. Malware running as the
  user, a debugger, a core dump or swap can read them. The spending keys are in memory only
  during one action. The data key is zeroized on sign-out and on auto-lock. The decrypted
  scan state and intermediate JSON buffers are freed but only partly zeroized (best effort).
* **Malware that captures the passphrase** (keylogger, compromised GUI process) gets
  everything.
* The plaintext v1 data from before the migration, wherever it was copied
  (backups, sync folders).
* The backup file (next section), which deliberately contains the public capability.

### Passphrase-required sync model

Opening the file needs the passphrase, so sync does too.

* **CLI.** Every command that opens the wallet reads the passphrase from `--passphrase-env` /
  `--passphrase-file`: `address`, `sync`, `balance`, `notes`, `pending`, `receive`, `send`
  and `backup`.
  * `address`, `sync`, `balance`, `notes` and `pending` decrypt only the data.
  * `receive`, `send` and `backup` also unseal the spending keys, from the same Argon2id run.
  * Unattended sync (cron) therefore needs the passphrase available to that job, for example
    a 0600 `--passphrase-file`. Doing this gives up the at-rest protection on that machine.
    Running `sync` only while you are present is the alternative.
* **GUI.** Sign-in derives the keys once. It unseals the spending keys for the sign-in
  receive only, and keeps only the data key with the open wallet, so auto-sync can save
  progress every 30 s without asking again. The data key is wiped on sign-out and on the idle
  auto-lock (30 minutes without a user command by default, 15 minutes to 4 hours or never in Settings; not while a payment is being proved). Send
  and backup export still ask for the passphrase and unseal the spending keys only for that
  action.
* Chosen trade-off: a data key held in memory while signed in. The alternative was a
  separate, documented view-key cache. That would not protect more: whoever can read the
  process memory can also read the decrypted notes it displays. It would also add a second
  secret to manage.

### Backup and restore

`z0-wallet backup --backup-out B --recovery-key-out K` (or `create` with the same flags)
writes:

* `B`: JSON `{format: "z0-wallet-backup", version, network, chain_id, protocol_version,
  capability, encrypted_backup}`: the sealed key bundle, useless alone;
* `K`: the 32-byte recovery key in hex.

Store them apart (for example K on paper). `restore --backup B --recovery-key-file K` checks
the ciphertext opens and the keys re-derive the backup's capability, then writes a new wallet
file (version 2, encrypted) under the new passphrase. The recovery key is not
passphrase-derived; it is the random key from `EncryptedBackup::seal`. The backup format is
unchanged by the v2 wallet file (it stays `version: 1`).

What a backup reveals:

* `B` alone reveals the **capability**, the receive identity. It is public by design, since
  you hand it to payers and miners. Whoever holds `B` can recognize the owner's reward notes
  on chain, since reward openings are public. `B` does not reveal received payments, amounts,
  nullifiers, pending sends or contacts, because it holds no scan state.
* `B` + `K` is the spending keys: full control.
* `B` holds no history. A restored wallet starts with an empty scan state.
  * `sync` rescans the chain from genesis and re-finds reward notes from their public
    openings.
  * `receive`, or the GUI sign-in, re-finds received payments (and change) by trial
    decryption of every payment output with the keys, and re-learns the nullifiers.
  * `crates/z0-node/tests/wallet_send.rs` checks that restore, rescan and receive find a
    received payment, with the same notes and balance as the original wallet.
  * Pending sends that were not mined yet, and the address book, are not in the backup.

### Passphrase handling

All commands read the passphrase from the environment variable named by `--passphrase-env`
(default `Z0_WALLET_PASSPHRASE`) or from the first line of `--passphrase-file`; minimum 8
bytes when creating. See "Passphrase-required sync model" above. There is no interactive
prompt in the CLI (the GUI asks for it). The passphrase, recovery key, data key and RPC token
are held in zeroizing buffers and are never printed or logged.

### Node RPC used (z0d, `crates/z0-node/src/rpc.rs`)

* `getinfo` now also returns `chain_id` (hex) and `protocol_version`.
* `getblockcount` returns the best height.
* `getblocks {from, count}` (count 1..=500, default 100; read-only) returns
  `{tip_height, tip, blocks: [{height, id, parent, family, time, reward_outputs: [hex],
  reward_openings: [hex], payments}]}` for best-chain blocks from `from`, clipped at the tip.
  Height 0 is genesis (no rewards, `family` null).
* `getblocktemplate` accepts a hex capability as `payout` (previously refused by the
  128-byte label limit).
* Send: `getblocks {statements: true}` (payment statements per block), `getspendwitness`,
  `isspent`, `submitpayment`, and `getinfo`'s `payments`, `finalized_height`,
  `validation_tag` (shapes in `docs/payments.md`, "Send: the wallet side"). `getanchors`,
  `getnotepath`, `getoriginpath` and `getpaymentcontext` expose the same data piecewise.

* Light mode: `getheaders {from, count}` returns `{tip_height, tip, more, headers: [{height,
  id, header, seal, anchors, reward_outputs: [hex], reward_openings: [digest], payments:
  [{kind, statement, proof, reference_height, suite}], stake: [...]}]}`: the 181-byte header,
  the family seal, the digest of the anchor section (or null) and the body in digest form.
  Same limits as `getblocks`.

Auth is unchanged (bearer token from `<data_dir>/rpc-token`).

### Example

```
export Z0_WALLET_PASSPHRASE='...'
z0-wallet --wallet w.json create --backup-out w.backup.json --recovery-key-out w.recovery
z0-wallet --wallet w.json address --hex > payout.hex      # give to the miner / pool
z0-wallet --wallet w.json sync --node http://127.0.0.1:9930 --token-file z0-data/rpc-token
z0-wallet --wallet w.json balance
```

## Send

```
z0-wallet --wallet a.json send --to <contact label | hex identity> --amount 1.5 [--fee zero|low|normal|high|<Z0>] \
    --node http://127.0.0.1:9930 --token-file z0-data/rpc-token \
    --prover   pipeline/prover/target/release/z0-openvm-prover        (or Z0_PROVER)
    --openvm-toml pipeline/guest/openvm.toml                         (or Z0_OPENVM_TOML)
    --vmexe    pipeline/guest/openvm/release/z0-openvm-payment-guest.vmexe   (or Z0_VMEXE)
z0-wallet --wallet a.json send ... --dry-run     # build and check the witness, do not prove
z0-wallet --wallet a.json pending                # submitted payments not final yet
z0-wallet --wallet a.json receive                # sync + find payments to this wallet (passphrase)
```

The node must accept payments of the prover's suite (`payment_suites` in network.json,
`docs/payments.md`). z0d no longer verifies the OpenVM suite 1, so on a current node the
OpenVM prover below only serves tests with a test-double verifier. Flow (`crates/z0-wallet/src/send.rs`, `prover.rs`, `receive.rs`):

1. **Sync and receive** (keys unlocked): scan to the tip, trial-decrypt new payment outputs,
   learn the nullifiers of the wallet's notes.
2. **Select one input**: the smallest spendable note covering amount + fee. Spendable = not
   spent, not locked by a pending send, deep enough (its block at or below the node's
   `anchor_height`, so an eligible anchor contains it; not the same as final) and, for rewards, mature (`height + maturity <= tip`, 20,160 blocks on main, 2,880 on test).
   If no single note covers the amount the wallet says so (multi-input payments are next; the
   relation allows up to 8 inputs).
3. **Outputs**: ALWAYS two (shape padding, `docs/privacy.md`): the recipient's note from its
   `RecipientCapability` (address book or pasted hex) and a change note to the wallet's own
   capability, which is a zero-value note when amount + fee uses the whole input (the relation
   accepts zero amounts; `receive` does not track zero-value notes); fresh random serials and
   blindings; each opening sealed to its recipient's ML-KEM key with `seal_for_relation` under
   the output's encryption context; random output order. The fee is the statement's
   `native_fee` (public; the fee floor is burned and the rest goes to the miner, `docs/payments.md`). The wallet recommends the
   standard tiers `zero` (default), `low` 0.00001, `normal` 0.0001 and `high` 0.001 Z0
   (`FEE_TIERS`) and warns about any other amount, which would fingerprint the sender. The input
   count (always 1) is visible too.
4. **Witness from the node**: one `getspendwitness` call gives r (= tip), the anchor (newest
   eligible root), the note's membership path, its origin record fields and path in the snapshot
   at r, and the exact `TransportContext`. The wallet checks the answer matches its note (commitment,
   height, reward/ordinary) and its chain, and asks `isspent` first so a note spent elsewhere
   does not cost a 20-minute proof.
5. **Sign and check**: the nullifier from the nullifier secret, the authorization signature
   over the statement, `encode_private_transport_input`, then `evaluate_transport_payment` (the pinned
   relation, natively) against the node's context. Only a witness that passes is proved.
6. **Prove** (`prover::prove`): the private input is written to a fresh 0700 directory (file
   0600), `z0-openvm-prover <openvm.toml> <vmexe> <input.json> 20 1073741824 <out>` runs under
   `nice -n 10`, progress is reported from its log, Ctrl-C / Cancel kills it, and the input is
   overwritten with zeros and removed in every case. The prover and guest must be the
   operator's reviewed build (the node accepts only the pinned program).
7. **Submit** (`submitpayment` with `reference_height = r`) and record the send as pending in
   the wallet file: the input is locked; the payment can be mined until `valid_until_height`
   (r + payment_window + 1).
8. **Track**: every sync compares the input nullifiers of each block's payment statements with
   the wallet's nullifiers: the note becomes spent and the pending send mined; a pending send
   mined at or below the finalized height is done and dropped; one still unmined when the tip
   reaches `valid_until_height` can never be mined, so it is dropped and its note released.
   Reorgs rewind spent marks and mined heights above the fork.

**Receiving** (`receive`): payment outputs are encrypted, so finding the wallet's own needs the
keys. `sync` (decrypts the wallet data only) records the heights of blocks with payments (`undecrypted`);
`receive` (CLI), signing in and sending (GUI) fetch those blocks and try
`PaymentStatement::recover_recipient_output` on every output, which decrypts with the ML-KEM key
and checks the opening against the wallet's capability, nullifier secret and the published
commitment. A success is a `payment` note (a received payment or the wallet's change),
spendable once final. Cost: one decapsulation per output on chain (milliseconds each).

**Wallet file additions** (all optional fields, so older files load): per note `opening` (hex
private opening of payment notes: amount and blinding) and `spent_height`; in `scan`:
`undecrypted`, `nullifiers` (commitment -> nullifier, kept across rescans; links on-chain spends
to this wallet), `pending` (`{id, inputs, nullifiers, outputs, amount, fee, change, to,
reference_height, valid_until_height, created_unix, mined_height}`) and `finalized`. All of it
is inside the encrypted payload of the version 2 wallet file (see "Wallet file" above).

**Trust and privacy.** The wallet trusts its own node for the anchor, the paths and the context
and checks the complete witness against them locally before proving. Asking the node for a
note's path or a nullifier's status reveals which note is being spent: fine for the wallet's own
node (local, authenticated RPC). Against a public node the wallet hides its inputs among decoys
("Light mode" below). Proving is local; the private input never leaves the machine and is
wiped after use.

### Send: measured (OpenVM suite, dev network)

This run used the OpenVM suite of dev networks, which z0d no longer verifies. Real proof, from the since removed `wallet_send_e2e` test, run once on 2026-11-26 (20-core / 15 GB
dev machine, prover under `nice 10`; a GUI build at `nice 15 -j 4` ran during part of it, so the
proving time is slightly pessimistic). A normal dev z0d with the OpenVM verifier and
network.json pins, easiest SHA256d target. Wallet A's block-1 miner note (9.6 Z0) pays B
3.2 Z0 with fee 3 atoms and 6.39999997 Z0 change (1 input -> 2 outputs):

| step | measured |
| --- | --- |
| mine 10081 blocks (maturity) | 6.7 s |
| `prepare_send` (sync, witness RPC, sign, encrypt, local relation check) | 66 ms |
| real proof (`z0-openvm-prover`, 1 -> 2) | 1629.8 s (27.2 min), peak RSS 4.31 GB |
| proof size | 84.9 MB (hex in `submitpayment`: 170 MB) |
| `submitpayment` admission incl. STARK verification | 4.9 s |
| block connection (the ledger verifies again) | 5.4 s |
| whole test | 28 min wall |

Then A saw its note spent and found its change by trial decryption, B found the 3.2 Z0
payment, and after 60 blocks both were final and spendable (A 6.39999997 Z0, B 3.2 Z0). A 1 -> 2
proof takes longer than the 1 -> 1 fixture proofs (1193-1452 s): the second output's envelope
is checked in the guest.

## Light mode (public nodes)

A light wallet has no node of its own: it talks to public nodes (`z0d --public-rpc`, behind https; docs/deployment.md, "Public light-wallet RPC"). CLI: `z0-wallet --public-node https://a.example --public-node https://b.example ...` in place of `--node`/`--token-file`. Core: `z0_wallet::light` (`NodeChoice`, `connect`, `PublicNodes`).

* **Transport.** https with rustls and the built-in Mozilla root set (webpki-roots): no OpenSSL, no OS certificate store, the same on Linux and Windows. Plain http is accepted (the GUI should warn unless the host is loopback, e.g. an SSH tunnel). No token. A call times out after 60 s (`submitpayment` 900 s); answers are bounded to 96 MiB.
* **Failover.** The URLs are tried in order. A node that cannot be reached, times out, is busy or rate-limits (`429`/`502`/`503`/`504`), or does not answer like z0d, is skipped and the next one stays current. A node's own refusal (a payment refused, a method not public) is returned as is. Every node after the first answer must serve the same chain id (or the wallet's, when given).
* **Local.** Keys, view keys and scanning (trial decryption of every block's outputs) stay on the device. Proving is local.
* **Spend witnesses with decoys.** A payment needs the witness paths of its input notes; asking names them. Against a public node the wallet asks one `getspendwitness` of 8 commitments: its inputs and decoys, shuffled, under the newest final anchor. Decoys are real notes of the chain, of the kind of the inputs (reward or payment output) when the chain has them, half drawn uniformly over the final chain and half from the last 5,760 blocks. To find them the wallet downloads 8-block windows at random, and the window around each real input the same way, in random order. A retry (the tip moved) sends the same set. An input that is not under a final anchor yet is never named: the wallet asks the user to wait.
* **What the node still learns.** That one note of the set of 8 is about to be spent (2 of 8 for two inputs; up to 8 inputs leave no decoys), with the candidates' ages to weigh; the payment itself and the client's IP address at `submitpayment` (and the nullifiers checked with `isspent` just before, which the payment publishes anyway); what `resolveaddress` and `gettxstatus` look up; when the wallet syncs, and from which height (a restore hints at the wallet's birthday). Use Tor or a VPN to hide the address. Staking (bond creation, claims, votes) still names its notes and is not offered on public nodes.
* **Trust.** With the network's rules file the wallet checks the chain itself (next section). Without it a public node is trusted for the chain it serves: a lying node can hide incoming payments or show notes the real chain does not have (a spend of one is refused by honest nodes), and every sync says so in a warning. In both cases a node cannot spend and never sees a key.

### Light mode: what the wallet checks itself

Give the wallet the network's rules: `--network-dir <dir>` (or `Z0_NETWORK_DIR`), the directory that holds the network's `genesis.json` (a dev network: `network.json`), the same file every node of the network starts from. The desktop GUI reads it from its network bundle. Rules of another network than the wallet's are not used. Core: `headers::LightRules`, `light::connect_checked`, `headers::light_sync`; `sync` uses them whenever the client has rules. The rules never come from a node.

Checked for every block, with the functions the node itself uses (`z0_mining::headers`, `z0_mining::header::body_root_of_digest`, `z0_ledger::block_id_of_digest`), so a change of the difficulty or time rules reaches the wallet with the node:

1. **Linkage.** `getheaders` gives the header, the seal and the block body in digest form. The wallet computes the block id from the parent id, the height and the digests, and each header must name the id computed for the block before it, back to the genesis id of the rules file.
2. **Body root.** The header's body root is recomputed from the digests, so the header binds every reward output and the SHA3-512 of every opening, statement and proof of the block.
3. **Time.** After the median of the 11 blocks before it, not closer to the last block of its family than the family spacing, and not further ahead of this computer's clock than the network's limit (300 s on main and test).
4. **Difficulty per family.** The header's target must be exactly the one the difficulty rule gives for its family from the checked ancestry. A header that claims an easier target is refused even with real work for that target.
5. **Proof of work.** The seal (SHA256d AuxPoW, Scrypt AuxPoW or QPoW) must commit to this header and meet that target.
6. **Blocks.** A block from `getblocks` is scanned only when its id, parent, reward outputs and the SHA3-512 of every payment and stake statement equal what its checked header binds, and every reward opening is the carried one or recomputes to its output. A note, a spend of one of the wallet's notes or a payment therefore counts only inside a block with checked work: a node cannot add a note to a block, leave a spend out of a block it shows, or drop an opening.
7. **Spent or not.** Whether a note is spent comes from the wallet's own scan of checked blocks (every nullifier of every block passes through it), not from `isspent`. `isspent` is asked once before a send and can only make that send fail.
8. **Witness paths.** A note path from `getspendwitness` must lead from the wallet's own commitment to the anchor of the context the payment is proven in (`send::check_note_path`); a wrong path is refused before proving.

The proof that a note or a spend is in a block is a hash list (the block's reward outputs and one digest pair per transaction, about 130 bytes per output and 260 per transaction), not a Merkle path: the header has one flat body root. A wallet downloads every block for trial decryption anyway, so the list costs no extra round trip.

**Several nodes.** Every node of the list is followed at each sync. The chain with the most work is kept (the node's own order: higher score, then the smaller block id), whichever node showed it. Warnings, in plain words in the sync report (CLI: `warning: ...` lines):

* a node shows another chain than the one followed, from which height, and that payments shown here may be missing there;
* a node is more than 4 blocks behind the others;
* a node served a header or a block that failed a check, or could not be reached (it is not used);
* the newest block is more than 30 minutes old (the nodes may be behind or holding blocks back);
* the nodes report a lower final height than before.

**Limits. What a public node can still do:**

1. **Hold data back.** A node can stop showing new blocks, refuse a witness or drop a submitted payment. With one node the wallet sees an old but true chain and learns of it only from the clock (the 30 minute warning). A second node of another operator shows the rest. A spend or payment in a block the node does not show at all stays unseen until some node shows the block.
2. **Block validity is not checked.** The wallet does not verify payment or stake proofs, issuance amounts, double spends, the treasury rule, parent anchoring or registry updates. A false block needs real work at the chain's difficulty for itself and for every block after it; the wallet assumes the chain with the most work is valid, as full nodes make it so.
3. **Stake checkpoints are not checked.** A header does not commit to the checkpoint state, and checking votes needs the stake state of the full ledger. The final height is the lowest one the nodes on the followed chain report, never above the wallet's tip: all nodes lying together can call a block final early. Fork choice in the wallet is by work only; where full nodes prefer a justified checkpoint over more work the wallet follows the work and reports the disagreement.
4. **Note tree roots.** The anchor and the origin snapshot of a payment are not bound by any header. With several nodes all that know the heights must give the same context, else nothing is sent. One node alone can give a false root with a path that fits it: the payment is then proven for nothing and refused by honest nodes. No funds are lost.
5. **Registry and payment status.** The capability `resolveaddress` returns is checked against the short address by hash; that the registration is final, and what `gettxstatus` says about a payment proof, is the node's word.
6. **Deep reorganizations.** The wallet keeps 1,024 header states. A node whose chain left the wallet's more than about 1,000 blocks back is reported, not followed; a rescan follows it.
7. **First sync.** Every header and seal from the genesis is downloaded and checked, also for a restored wallet with a birthday (only the scan starts at the birthday). No header snapshot is pinned in a release yet.

**What a node learns in light mode.** As listed above under "What the node still learns", plus: `getheaders` follows the same pattern as `getblocks`; every node of the list sees the sync, not only the first; before a send every node is asked for the context of the anchor and reference heights (public values), which tells them a payment is being prepared. The decoy scheme covers one thing: which note of the set of 8 a witness is wanted for. It does not hide the payment at submission, the client's address, or what `resolveaddress` and `gettxstatus` look up.

Tests: `crates/z0-wallet/tests/light_headers.rs` (a real embedded node behind a lying public node: forged header, header with too little work, easier claimed target, block that does not match its header, dropped opening, withheld blocks, two nodes on different chains), `send::tests::a_note_path_must_lead_to_the_anchor`, `z0-mining` `a_headers_only_follower_applies_the_chain_rules`.

## Blocked / not yet

* **Payments with 5 or 7 inputs, or more than 2 outputs.** The pinned key package has the
  shapes 1x1, 1x2, 2x1, 2x2, 3x2, 4x2, 6x2 and 8x2.
* **Light mode.** Stake checkpoints and block validity are not checked by a light wallet
  ("Light mode: what the wallet checks itself" above). The desktop GUI takes the rules from
  the `genesis.json` of its network bundle and refuses bad headers and blocks, but does not
  show the sync warnings (nodes that disagree, an unchecked node) yet.
* Passphrase change (re-key: new salt, re-wrap, re-encrypt the wallet file and the address
  book) and rollback detection for the wallet file.
* Interactive passphrase prompt, wallet-file locking against two concurrent writers, and
  periodic saves during a long initial sync.

## Recovery phrase (24 words)

Code: `crates/z0-wallet/src/mnemonic.rs` (word codec), `recovery.rs` (key derivation), `store.rs` (sealed phrase).

1. **Words.** Standard BIP-39 English: 256 bits of entropy `E` from the operating system, an 8-bit SHA-256 checksum, 24 words of 11 bits from the official wordlist (`crates/z0-wallet/bip39/english.txt`, vendored byte for byte with its MIT license, SHA-256 `2f5eed53...24dbda`). The codec is checked against every official English test vector (`testdata/bip39-vectors.json`, trezor/python-mnemonic, MIT).
2. **Keys.** Only the word encoding of BIP-39 is used. The BIP-39 PBKDF2 seed and BIP-32 are not: each secret is SHAKE256 of `E` under its own label (lengths framed as u32 big-endian):

   ```text
   derive(label, n) = SHAKE256(len D || D || len label || label || len E || E)[..n]
                      D = "z0.wallet.recovery-phrase.v1"
   ML-DSA-87 seed    = derive("ml-dsa-87", 32)         -> AuthorizationKey::from_backup_seed
   ML-KEM-1024 seed  = derive("ml-kem-1024", 64)       -> RecipientKey::from_backup_seed
   nullifier secret  = derive("nullifier-secret", 32)  -> NullifierSecret::from_backup
   ```

   The same words always give the same keys and address (FIPS 203 and FIPS 204 key generation from a seed is deterministic). The words restore a z0 wallet only. They are not a Bitcoin wallet.
3. **No passphrase extension.** There is no 25th word. Anyone with the 24 words holds the wallet. A forgotten extension would be an unrecoverable loss, and it adds nothing against an attacker who already holds the paper. The wallet passphrase only encrypts the wallet file.
4. **Post-quantum margin.** 256 bits of entropy cost about 2^128 evaluations with Grover's algorithm, the PQ128 target of ML-DSA-87 and ML-KEM-1024. The checksum adds no security. It catches typing errors (a wrong last word passes with probability 1/256).
5. **Stored for Settings.** The wallet file (version 2) keeps `E` in its encrypted payload, additionally sealed with AES-256-GCM under the wrap key (the same Argon2id-derived subkey that guards the spending keys, AAD `z0.wallet.phrase-wrap.v1`, chain, protocol version, capability hash, KDF parameters, salt). Showing the words needs the passphrase. Before showing them the wallet re-derives the keys from `E` and checks they give its address.
6. **CLI.** `create` prints the words once with a warning (`--no-phrase` keeps the old random keys, for tests). `show-phrase` shows them again. `restore --phrase-file F` or `--phrase-env VAR`, with `--birthday <height>`: scanning starts at that height (`ScanState::birthday`). A backup restore (`--backup`, `--recovery-key-file`) is unchanged.
7. **GUI.** Create ends with the sheet "Write down your 24 words" and a quiz of three random positions. Welcome has "Restore from 24 words" (phrase, optional start height, new file and passphrase). Settings has "Recovery phrase: Show words" after the passphrase.
8. **Older wallets.** Wallets made before phrases existed (and `--no-phrase` wallets) have random keys. They keep working, and their keys cannot be shown as words. Back them up with `backup` (sealed bundle plus recovery key). Moving funds to a new phrase wallet is the way to get a phrase.
9. **Restore and subaddresses.** The phrase holds no subaddress list. A restore watches the next 50 unused subaddress indexes (`subaddress::LOOKAHEAD`), adds every subaddress it finds a payment to, then rescans once from the birthday so reward notes paid to those subaddresses are found too.

## Subaddresses

Code: `crates/z0-wallet/src/subaddress.rs`. CLI `new-address [--label L]`, `addresses`, `transfers`. Wallet RPC `new_address`, `list_addresses`, `get_transfers`.

1. **Binding check.** A capability is (chain, owner-key binding `SHA3-512(ML-DSA pk)`, nullifier binding `H(chain, nf)`, ML-KEM public key). A RecipientV2 note opening carries all three bindings and the commitment commits to them (`z0-relation` `note.rs`, `capability.rs`). Spending checks the owner key against the owner binding and the nullifier secret against the nullifier binding. Nothing requires one KEM key per owner key or per nullifier secret.
2. **Scheme.** Subaddress `i >= 1` keeps the wallet's ML-KEM key and ML-DSA owner key and changes only the nullifier secret: `nf_i = SHAKE256(len D || D || 4 || i || 32 || nf_0)[..32]`, `D = "z0.wallet.subaddress.nullifier-secret.v1"`. Index 0 is the primary address, so existing wallets get subaddresses without key changes.
3. **Scan cost.** One ML-KEM decapsulation per payment output, whatever the number of subaddresses. The opening's nullifier binding picks the subaddress from a map, then `NoteOpening::recover_recipient` runs the full check with that subaddress's capability and `nf_i`.
4. **Attribution.** `ScanState::address_of` maps each note commitment to its subaddress index. Reward notes paid to a subaddress are matched by capability as before.
5. **Spending.** One ML-DSA key signs for every subaddress. The input witness uses `nf_i`. Change goes to the primary address. Tested end to end: a note received on a subaddress is spent and the pinned relation accepts the witness (`crates/z0-node/tests/wallet_recovery.rs`).
6. **Privacy property.** Two subaddresses of one wallet share the ML-KEM public key and the owner binding, so they are linkable by anyone who sees both address strings. Payment outputs carry only a commitment and an ML-KEM ciphertext, so the chain does not link payments to different subaddresses (assuming ML-KEM ciphertexts do not reveal their public key and commitments hide their openings, and subject to the proofs not being zero-knowledge yet). Coinbase openings publish the payout capability, so rewards paid to several subaddresses of one wallet are linkable on chain.

### Note version 3 networks: one address, subaddresses by tag

A network with note version 3 (`getinfo.note_version`; docs/short-addresses.md) changes the scheme above. The owner key binding of the address is computed by `pa2-prover binding`: `--binding-prover`, else `Z0_PA2_PROVER`, else `pa2-prover` beside `z0-wallet` or on `PATH`; without one the wallet is not made. Main and test always take the form their rules fix (note version 3, `pa2-d2-pqzk` binding), never one read from the node; see "Address stability" below. A dev network takes the node's form (`--node`, `--token-file` or `--public-node`), else note version 2; there `--note-version` and `--binding-kind` override the node.

1. **One capability.** The wallet has one version 3 capability and one nullifier secret. A subaddress is a 4-byte tag in the note opening, which only the sender and the recipient see: `tag_i = PRP_k(i)`, a 32-bit Feistel permutation (8 rounds of SHAKE256) keyed by `k = SHAKE256("z0.wallet.subaddress.tag-key.v1", KEM seed)`. Index 0 has no tag. The permutation is invertible, so the scan reads the index from the tag; a view key of either level holds the KEM seed and does the same.
2. **Addresses.** Index 0 keeps the full address. Subaddress `i` is the wallet's short address with `tag_i` (69 characters). A sender can resolve it only after the capability is registered: `z0-wallet send --auto-register` registers it with a payment when the funds cover the burn too; `z0-wallet send --to self --amount 0 --register` registers alone, `z0-wallet receive --auto-register` and `z0-wallet-rpc --auto-register` register with the first incoming funds, the desktop wallet does so at sign in unless turned off in Settings, and `register_address` on the wallet server for exchanges. `create`, `address` and the receive screen show the long and the short address together, the short one marked not usable until registered. The registry burn is added to the fee and printed first: 0.01 Z0 on main and test, where a node that reports another amount (`getinfo.registry.burn`) is refused.
3. **Paying a short address.** `send --to <short address>` asks the node (`resolveaddress`), uses the answer only if the capability hashes to the address's handle and the registration is final, and puts the tag in the recipient's note.
4. **Burns.** A payment to the network's burn address (`getburns.burn_address`) is built as a burn: the output's opening is published in the payment, and the node counts the amount out of circulation. The wallet builds a burn in no other way.
5. **Not built yet.** `z0:` links and address book entries with short addresses, and staking from a wallet whose capability carries the d2 owner binding.

### Address stability

The same 24 words give the same mainnet address in every wallet release and after every protocol upgrade, and the coins stay spendable.

1. **Fixed form.** On main and test the address is note version 3 with the `pa2-d2-pqzk` owner binding (`AddressForm::main`, `node::MAIN_NOTE_VERSION`, `node::MAIN_PAYMENT_KIND`). The wallet never reads it from `getpaymentsuites`. The node is only asked whether an active suite still proves that binding: if it lists active suites and none does, create and restore stop with an error, never with another address. Any other form (version 2, the `SHA3-512(pk)` binding, another kind, a binder that returns `SHA3-512(pk)`) is refused on main and test, in the library, the CLI and the GUI.
2. **Stored form.** The wallet file records `address_form` (`{"note_version": 3, "binding": "pa2-d2-pqzk"}`). A file without it gets it from its keys at open. A main or test wallet of another form does not open: restore it from its words with this release.
3. **Binder check.** Before a main or test address is made, the binder is run on the key of the all-zero phrase and must give the pinned value (`store::MAIN_CHECK_BINDING`). A `pa2-prover` whose binding changed is refused instead of giving every phrase a new address.
4. **Pinned vectors.** `crates/z0-wallet/testdata/address-golden.json`: two phrases on `z0-main` and `z0-test`, with key hashes, d2 binding, capability hash, full address, handle, short address, three tagged short addresses and five tags. `tests/address_golden.rs` asserts every string; payment-air `tests/mldsa_d2.rs` pins the same bindings. A failing vector is a release blocker, not a value to regenerate.
5. **Test and main differ.** The same words give `z0t1...` on the test network and `z01...` on main. The chain id is inside the capability (it feeds the nullifier and KEM bindings), so the strings differ everywhere, and each network refuses the other's address. The keys, the binding and the tags are the same.
6. **Upgrades.** A new payment suite (new proof system, new keys, new parameters) must prove the version 3 note relation with the d2 binding; old notes then stay spendable under the new suite, and under the old one until its sunset. Changing the owner binding is a new note version with a turnstile, never a new suite (docs/payments.md).

### Genesis addresses (offline)

Main addresses (launch reserve, development, founders, pool) are made before main exists, with the wallet build of the final test network and no node:

```text
z0-wallet --wallet <file> address --network main [--binding-prover <pa2-prover>]
z0-wallet --wallet <file> address --network main --hex      # capability only, for genesis
z0-wallet --wallet <file> address --network test
```

The wallet file may be of any network; its keys are unsealed with the passphrase. The output is the full address, the short address and the capability hex, under the fixed form and the local `pa2-prover` (checked against the pinned binding first). It is the address a wallet restored from the same words on main shows when connected to a main node (`tests/cli_form.rs`, `offline_main_address_is_the_connected_one`). Procedure: restore each key holder's words on an offline machine, run `address --network main`, record the full address and the capability hex, and compare the fingerprint with a second run on another machine before the values go into genesis.

## Payment proofs (`z0pay1...`)

Code: `crates/z0-wallet/src/payproof.rs`. CLI `prove-payment <commitment | payment id>`, `verify-payment <proof | @file> [--address A]`. Wallet RPC `prove_payment`, `verify_payment`. Explorer search.

1. **Content.** Bech32m (prefix `z0pay`, no length limit as for addresses) of: version 1, creator (sender or recipient), chain id, block height, the RecipientV2 note opening of ONE output (410 bytes: chain, creation version, asset, amount, owner binding, nullifier binding, KEM key binding, serial, blinding, payment policy) and the recipient's capability. About 3,700 characters.
2. **Who can make one.** The sender keeps every recipient output's opening (`ScanState::sent`). The recipient has it from trial decryption. Reward notes have one from their public opening.
3. **Verification.** Decode, check the capability for the node's chain, check that the opening's three bindings equal the capability's and that it is a native payment note, recompute `C = SHA3-512(note-commitment domain, opening)`, ask the node `gettxstatus {commitment: C}` and require it on the best chain at the stated height. The result: commitment, amount, address, block, confirmations, final. z0 notes have no memo field, so proofs show none.
4. **What a proof reveals.** The amount, recipient address, serial and blinding of that one note, which let the verifier recompute its commitment and find its block. Not the note's nullifier: that needs the recipient's nullifier secret, so the verifier cannot tell whether or when the note was spent. Nothing about other outputs of the payment, the inputs, the sender, balances or keys.
5. **Refusals (tested).** A changed character (checksum), a re-encoded proof with another amount (its commitment is not on chain), another address (bindings differ), a wrong height, a proof for another network.

## View keys and watch-only wallets

Code: `crates/z0-wallet/src/viewkey.rs`. CLI `export-view-key --out F [--full]`, `create-watch --view-key F [--birthday H]`, then `sync`, `receive`, `balance`, `transfers`.

1. **Incoming-only view key.** The ML-KEM-1024 seed and the list of the wallet's addresses. Sees every incoming payment and reward note (amount, address, height) and the wallet's own change. Cannot compute nullifiers, so spends are invisible and the balance is an upper bound. Cannot derive new subaddresses.
2. **Full view key.** Also the primary nullifier secret and the ML-DSA-87 public key. Sees spends (exact balance) and derives new subaddresses.
3. **Never spends.** Neither level contains the ML-DSA signing key. A watch-only wallet file has no sealed key bundle: `unlock`, `backup`, `send` and the wallet RPC's `transfer` are refused. Tested.
4. **File.** `{format: "z0-view-key", version: 1, network, level, kem_seed, nullifier_secret?, owner_public_key?, primary, addresses}`, written mode 0600. A view key is a secret: it reveals the payment history.
5. **Checks.** Creating a watch-only wallet checks that the KEM seed gives the primary address's KEM key, that every listed subaddress shares the KEM key and owner binding, and (full level) that each re-derives from the nullifier secret.

## Transfers per address

`crates/z0-wallet/src/transfers.rs`: incoming notes per subaddress (excluding the change of the wallet's own payments) and outgoing payments, with height, confirmations (`tip - height + 1`) and `final` (block at or below the node's finalized height at the last sync).

## Exchange wallet server

`z0-wallet-rpc` (`crates/z0-wallet/src/wallet_rpc.rs`, binary `src/bin/z0-wallet-rpc.rs`): JSON-RPC over HTTP on localhost with a bearer token, like z0d. Methods and the integration guide: docs/exchanges.md.
## Staking

Code: `crates/z0-wallet/src/stake.rs` (keys, bonds, keystore, views), `stake_daemon.rs` (the
staking daemon), `stake_history.rs` + `stake_signer.rs` (anti-double-sign journal),
`crates/z0-wallet-gui/ui/pages/stake.slint` (Stake page). Rules and parameters:
`docs/staking-proposal.md` (P1/P4/P5/P6 status sections).

On main and test, stake transactions carry `sa2-pqzk` proofs. What staking publishes is listed
in `privacy.md`, "Staking". The rest of this paragraph describes the dev-native verifier of dev
networks.

**Dev-native staking is not private.** On a dev network that opts in, nodes verify stake transactions with
`NativeStakeVerifier`: the transaction carries the private witness (bond opening, stake
secret `k`, keys). Every node that sees one of your attestations learns your bond and can link
all of its epochs. z0d accepts stake transactions only when built with `dev-stake-native` on a
dev network that opts in (`dev_stake_native` in network.json). The wallet prints the warning
in every staking command and the GUI shows it as a red banner.

### What a staker does

```
z0-wallet stake --denomination 1000 --term 30      # one note of exactly 1000 Z0 (+ fee)
z0-wallet staking-daemon                            # foreground; attests and claims each epoch
z0-wallet bonds                                     # status, claims, missed epochs, estimate
z0-wallet unstake --bond 0                          # from epoch unlock + 7
z0-wallet recover-bonds                             # after a restore
```

* **Stake.** Denomination 1,000 / 10,000 / 100,000 Z0, term 30 / 90 / 180 / 360 epochs (1 epoch =
  2,880 blocks on main and test, 1,440 on dev, about a day). The bond relation (P1) spends 1..8 ordinary notes into one bond
  with `Sum inputs = denomination + fee` and **no change output**, and the wallet spends exactly
  one input. Without a spendable note of exactly that amount, `stake` explains it and proposes a
  send to yourself (`z0-wallet send --to self --amount 1000`, one normal payment proof of about
  25 to 42 s on a CPU, 4 to 5 s on an NVIDIA GPU; in the GUI the "Send myself exactly ..." button). The default fee is the `zero` tier.
  A bond created in epoch `c` attests epochs `c+2 ... c+1+term` and can exit from `c+2+term+7`;
  the creation must be mined in its own epoch (ledger rule), else the input is released.
* **Claims are automatic.** Each attestation mints that epoch's reward, exactly
  `floor(D*B_{E-1}/W_elig(E))`, to a **fresh capability** of this wallet (derived per bond and
  epoch), as a `staking` reward note that matures after the chain's reward maturity (20,160 blocks on main, 2,880 on test, 10,080 on dev). `sync` finds them;
  `bonds` and the GUI list them. Spending one uses its derived keys automatically.
* **Unstake** at or after `unlock + 7`: the exit (owner-signed) returns `denomination - fee` as
  an ordinary payment note to this wallet; no extra maturity. A bond removed from staking
  for a double attestation unstakes and exits the same way.
* **Offline** for a whole window only costs that epoch's reward; nothing is slashed for
  downtime. Two attestations for one epoch duty with different checkpoints remove the bond
  from staking; its coins come back through a normal exit. Two conflicting checkpoint votes of one session key remove that key from voting for the
  rest of its 360-block key period, and the bond is not forfeited.

### Open-ended bonds and any amount (note version 3 chains)

```
z0-wallet stake --amount 2350 --dry-run    # plan: 2 x 1000 + 3 x 100, 50 Z0 stays liquid
z0-wallet stake --amount 2350              # bonds one after another (queue survives a restart)
z0-wallet unstake --amount 1100            # unbond requests: whole bonds, smallest first
z0-wallet unstake --all | --bond 3
z0-wallet withdraw                         # exits every bond whose 7-epoch wait is over
```

A bond has no term: it attests until the owner requests the unbond (mined in epoch E; signed by
the owner key, no fee). It stops counting from E + 1 and can exit from E + 8. The split uses the
v3 menu (100, 1,000, 10,000, 100,000 Z0), at most 16 bonds per stake (`--max-bonds`; a warning
above 8); a remainder below 100 Z0 stays liquid. Change notes are prepared first (label "stake
preparation"). On a note version 2 chain `stake --denomination D --term T` and `unstake --bond`
work as before. Claim keys of an open bond are derived 400 epochs ahead and extended by
`stake` and at `staking-daemon` start (the spending keys are unlocked then) when fewer than 200
are left.

### Keys, keystore and the auto-lock

* **Derived bond keys.** `stake_root = SHA3-256(domain | owner ML-DSA seed | nullifier secret)`.
  Bond `i` gets its voting ML-DSA-87 key, bond nullifier secret, stake secret `k` (canonical in
  GF(2^255-19)), serial and blinding from `SHA3-512(domain | root | chain | i | label)`; claim
  keys of `(i, epoch)` likewise. The bond's owner key is the wallet's own key (needed only to
  create and exit; the daemon never has it). Fresh `k` per bond (a shared `k` would share fate).
* **Wallet file.** The v2 payload gets an optional `staking` section: `next_index`, the bonds
  (index, terms, commitment, exit tag, submitted creation/exit), the keystore key `K_s` and the
  auto-attest choice. It is omitted while empty (old wallets are unchanged). The scan state gets
  `claim_watch` (claim capability digests to look for) and `expected_outputs` (exit notes).
* **Staking keystore `<wallet>.staking`** (AES-256-GCM under `K_s`, 0600): per bond only the
  HOT material: the bond opening, `k`, the voting key seed, and the public claim capability of
  every epoch of the term. With it one can attest (and, dev-native, deanonymize the bond); one
  cannot spend anything (no owner key, no nullifier secrets, no claim keys).
* **Auto-lock design.** The GUI wipes the data key after 15 idle minutes, but staking must go
  on. Turning auto-attest on is an explicit opt-in with the passphrase (once per session); the
  worker then keeps only `K_s` in memory and runs the daemon in its own tick. The idle auto-lock
  signs the wallet out and **keeps the daemon running**; signing out by hand, switching
  auto-attest off or quitting stops it. The choice is remembered, so the next sign-in (which has
  the passphrase) resumes it. The CLI `staking-daemon` does the same in the foreground.
  *Trade-off:* while staking is on, a memory dump of the wallet process yields `K_s`, i.e. the hot
  keys (attest, deanonymize; not spend). A separate staking passphrase would avoid keeping a
  wallet-derived key in memory but adds a second secret people lose; the proposal (section 5.1) asks
  for exactly this hot/cold split, so `K_s` is random and only wrapped by the wallet file.

### The staking daemon

Per step (every 10 s): read `getstakinginfo`; for each keystore bond active in the next
block's epoch E: skip if its vote for E is on chain (`getvote`); otherwise wait for a **random
target height** drawn once per bond and epoch, uniformly over the first half of the window
(`E*1440+60 ... (E+1)*1440-1`); then build the attestation with the P1 transport against the
node's context (membership under the epoch snapshot anchor from `getnotepath` at `E*1440`; the
claim; a session key, claim serial and blinding **derived from the bond secrets, E and the
checkpoint**, so the statement for one checkpoint is always the same message), sign it through
the journal, check it against the relation locally and `submitattestation`. z0d relays it along
the Dandelion stem (P5), so the submitting node's IP is not trivially linked to the bond.

### Anti-double-sign (the main safety property)

The journal `<wallet>.stakesign` is an append-only, hash-chained file of
`(chain, duty, epoch, bond) -> (vote nullifier, checkpoint, signed message)` records, fsynced
**before** any signature exists, file-locked (one daemon per wallet). It refuses forever to sign
a different checkpoint (or message) for a recorded bond and epoch.

* **Crash between signing and submitting:** the statement is deterministic per checkpoint, so
  the restarted daemon rebuilds the identical message; the journal accepts it as idempotent
  and it is submitted (ML-DSA signatures are hedged; the message is what matters).
* **Reorg:** if the node's checkpoint for E changes after the daemon signed E, the journal
  refuses; the bond misses E's reward instead of equivocating.
* **Restore, lost, damaged or rolled-back journal:** the daemon keeps the journal's tip in its
  own encrypted log `<wallet>.staking-log`. At start it opens the journal at that tip; if the
  journal is missing, damaged or does not contain the tip, it is moved aside and a NEW journal
  starts with a **restore barrier** at the current epoch: `max(node epoch, min(clock epoch,
  node epoch + 1))` (a lagging node cannot pull it down by more than one epoch). No epoch at or
  below the barrier is ever signed from it. Because an attestation for epoch E is only valid
  inside E's window, nothing an older copy of the keys signed can be contradicted later. A new
  journal (first use or after a restore) therefore skips at most the current epoch.
* **On-chain check:** before signing, the bond's vote nullifier for E is looked up.
* **An optional independent anchor** (`stake_signer::TrustedAnchorDirectory`, unix) is still
  available to integrations that can keep a second, independently trusted copy of the tip.
* **NOT covered:** the same staking keys auto-attesting on two machines at once. Each has its
  own journal; if their nodes see different checkpoints for one epoch, both sign and the bond is
  slashed. The GUI and CLI warn about this.

### What a restore needs

Nothing beyond what restores the wallet itself: the 24-word recovery phrase, or the backup
(sealed spending keys `B` + recovery key `K`). Bond and claim keys are derived from the spending
keys, which the phrase determines. (Claims never use subaddresses: a subaddress shares the
wallet's owner and ML-KEM keys, and a claim opening publishes its capability, so each claim has
its own derived key set; see `stake.rs`.) `recover-bonds` (the GUI does it during restore when
the node is reachable) derives bond indices `0, 1, ...` and matches them against the public
registry (`getbonds`, the bond's denomination and epochs are public), stopping 20 unused
indices after the last match; it rebuilds the keystore; a rescan then finds every claim. The
GUI does this during both restores (backup files and 24 words) when the node is reachable. A
backup made before a bond existed still recovers it. The new machine gets a new journal with a
restore barrier at the current epoch (above). Not recovered: a bond creation that was submitted
but never mined (its input note is released again).

### RPC used

`getstakinginfo` (epoch, window, attestation context, budgets, weights), `getbond`,
`getbonds` (registry, slashed exit tags), `getvote` (accepted attestation by vote nullifier),
`getnotepath` (bond membership at the snapshot), `getspendwitness` (bond creation input and
exit), `submitbond`, `submitexit`, `submitattestation`, `submitunbond`, `getunbond` (a bond's
request), `getendedset` (the daemon's ended-set witness), and `getblocks {statements: true}`
(its `stake_statements`: bond inputs and exits spend, claims and exit outputs are found).

### Tests

* `crates/z0-node/tests/staking_wallet_e2e.rs`: embedded dev z0d with fake PoW: stake from an
  exact note -> the daemon attests and claims epochs automatically -> the wallet sees the claims
  (fresh capabilities, rebuildable with derived keys) -> unstake at unlock + 7; plus a crash
  between signing and submitting (identical resubmission), a changed checkpoint for a signed
  epoch (refused, epoch missed, next epoch normal), a restore on another machine (bonds and
  claims recovered, barrier refuses the current epoch even with the earlier vote hidden), and
  the one-daemon lock.
* `crates/z0-wallet/tests/stake_journal.rs`: barrier semantics, self-anchored open, and the
  daemon's journal start rule (first use, rollback, loss, lagging node).
* `crates/z0-wallet/tests/stake_{history,signer,ledger}.rs`: the journal and signer (fsync
  phases, damage, rollback with an independent anchor, conflicting checkpoints).
* `crates/z0-node/tests/stake_relay.rs`: P2P relay (stem, fluff, admission at every hop).
* `crates/z0-wallet-gui` (`model`, `worker` tests): Stake view model and the auto-attest
  opt-in, idle-lock and sign-out behaviour.

## Address format

The receive identity (`RecipientCapability`: chain id, owner-key and nullifier bindings, and
the 1568-byte ML-KEM-1024 public key; 1,789 bytes) is shown and pasted as a **z0 address**.
Code: `crates/z0-address/src/lib.rs` (re-exported as `z0_wallet::address`; z0d uses the same codec for
`getblocktemplate` payouts); vectors: `crates/z0-address/testdata/address-vectors.json`.

```text
address = hrp "1" data checksum                 Bech32m (BIP-350 checksum), lower case
hrp     = "z0"    network "z0", "z0-main", "z0-mainnet"   (mainnet; its name is not final)
        | "z0t"   network names starting "z0-test"
        | "z0dev" network names starting "z0-dev"         (the dev networks)
        | "z0dev" any other network name                  (development / private)
data    = 5-bit groups of F4Jumble(0x01 || capability bytes), zero padded (BIP-173 rules)
```

* **Prefix.** Every address starts with `z0`. The prefix comes from the network name
  (`NetworkParams.network`, which is also the chain id: the name zero-padded to 32 bytes).
  Two networks with the same prefix (say `z0-dev` and `z0-dev2`) are still told apart: the
  capability inside carries the chain id, and decoding checks it.
* **Length.** A dev address is 2,876 characters (`z0dev1` + 2,864 data + 6 checksum), mainnet
  2,873. It is long because it carries the recipient's ML-KEM-1024 public key; putting keys on
  chain to shorten it would link payments to recipients, so it is not done. Bech32m's 90
  character limit is lifted; decoding accepts up to 4,296.
* **Version.** The payload's first byte is the address version, `1`.
* **Jumbling (F4Jumble, ZIP-316).** Needed: most of a capability is constant on a network
  (domain string, version, chain id), and its tail is the ML-KEM key's public seed, which an
  attacker can copy into a key of their own. Without jumbling a forged address could match the
  first and last few dozen characters of the victim's, which is what people compare. F4Jumble
  (an unkeyed 4-round Feistel network over BLAKE2b, with ZIP-316's personalisations) makes every
  character depend on the whole capability, so matching `k` chosen characters costs about
  `2^(5k)` work. Implemented from the spec in `address::f4jumble`, checked against the ZIP-316
  test vectors and, at every length 48..400 and at the address length, against librustzcash's
  `f4jumble` crate (dev-dependency).
* **Errors.** The Bech32m checksum catches every single-character error at any length and
  every two-character error less than 1,023 positions apart. At this length it misses equal
  errors exactly 1,023 apart (its generator's period); those are caught behind it, since
  un-jumbling spreads any change over the first 64 bytes, which must decode to version `1` and
  the capability's 43-byte domain string, and the capability must then pass
  `RecipientCapability::from_bytes` for the wallet's chain (including ML-KEM key validation).
  Refused: mixed case, an unknown or other network's prefix ("a test-network address,
  z0t1..."), a capability for another chain, a bad checksum, characters outside the Bech32 set,
  bad padding, an unknown version, an invalid capability.
* **Case and whitespace.** Written lower case. Decoding accepts all lower or all upper case
  (QR codes) and refuses mixed case; whitespace and line breaks in a paste are ignored.
* **Fingerprint.** The short form `z0dev1lk92d47d...pk2sput2`: prefix, first 8 and last 8 data
  characters (80 bits; the last 6 are the checksum). Because of the jumbling both ends depend
  on the whole address. `Wallet::fingerprint`, `Contact::fingerprint` and `z0_wallet::fingerprint`
  return it (the old `xxxx-xxxx-...` SHA3 fingerprint remains only for bytes that are not a
  capability).
* **QR code.** The Receive page encodes the upper-case address in QR alphanumeric mode
  (every Bech32 character is in that set): about 2,880 characters need version 33 at level L
  (149 x 149 modules); version 40-L holds 4,296. Generated with `qrcodegen` 1.8.0; a test
  renders the code to an image, scans it with `rqrr` and decodes the address.
* **Legacy hex.** Everywhere an identity is pasted (CLI `send --to`, the address book, the GUI
  Send page) the old hex form is still accepted and checked the same way.

## Address book (core)

`z0_wallet::address_book::AddressBook` keeps labelled receive identities of other people. It
lives in the core so the desktop and mobile shells share it.

* Stored next to the wallet file as `<wallet stem>.contacts.json` (`wallet.json` ->
  `wallet.contacts.json`), written atomically with mode 0600 on unix like the wallet file.
  Choice: a separate file keeps the wallet file (and its sealed key blob) untouched by
  contact edits, and a damaged book cannot make the wallet unopenable. It holds no secrets but
  its labels reveal who the owner deals with, so it is encrypted like the wallet file.
* Format, version 2: `{format: "z0-address-book", version: 2, network, nonce, ciphertext}`.
  * `ciphertext` is AES-256-GCM under the **wallet's data key** with a fresh nonce per save.
  * The AD is the length-prefixed `"z0.address-book.file.v2", format, version, network,
    nonce`. The domain tag differs from the wallet file's, so a ciphertext cannot be moved
    between the two files.
  * The payload is `{chain_id, contacts: [{label, capability}]}`; `capability` holds the
    contact's z0 address. Books written before the address format held hex there: loading
    converts the entries and rewrites the file silently (same format version).
  * The book opens only with its own wallet. Another wallet's book, a book for another chain,
    and any altered byte are refused.
  * A version 1 (plaintext) book is rewritten as version 2 on load, with the same
    `.v1.bak`, verify and delete procedure as the wallet file. Unknown versions are refused.
* Every address (or pasted legacy hex) is checked as in "Address format" (checksum, prefix,
  then `RecipientCapability::from_bytes(bytes, wallet chain id)`) when added and again when the
  file is loaded, and stored as the canonical lower-case address. Labels are trimmed, 1..=64 characters, no control
  characters. Labels (case-insensitive) and capabilities are unique.
* API: `load_or_new(wallet_path, &wallet)`, `save(wallet_path, &wallet)`, `from_bytes` /
  `to_bytes`, `migration_notice`, `add`, `update`, `remove`, `search` (label or fingerprint
  substring, or any run of 12+ characters of the address), `Contact::fingerprint`.

## Desktop GUI (`crates/z0-wallet-gui`, Slint)

### Toolkit choice

The original architecture named Qt as the preferred toolkit for the desktop wallet (in the
spirit of Bitcoin-Qt). The project lead delegated the choice; **Slint** was picked because one Rust
codebase targets Windows, Linux and macOS now and Android and iOS later, it builds with cargo
alone (no Qt SDK, no moc, no system UI libraries at build time), and its royalty-free licence
fits a desktop and mobile application. Slint is used under the *Slint Royalty-free Desktop,
Mobile, and Web Applications License 2.0*; its attribution condition is met by the `AboutSlint`
widget on the About page. The version is pinned (`slint =1.18.1`, released 2026-09-21; 1.19
needs Rust 1.95, newer than the workspace's 1.94.1). For the same reason the crate pins Slint's
`vtable` / `vtable-macro` to `=0.5.0` (0.5.1 needs Rust 1.95), so a newer cargo does not
re-resolve them.

Because the GUI is a thin shell, the toolkit can be swapped (for Qt or anything else) without
touching wallet logic: only `src/main.rs` and `ui/*.slint` are Slint code.

### Architecture

```
 ui/*.slint            src/main.rs           src/lib.rs (no Slint)              z0-wallet core
 pages, theme,   <-->  copies view-model <-- worker thread: Core state machine --> store / scan /
 WalletState global    into properties,      model / format / schedule /           node / address_book
                       callbacks -> Command  settings / secret / platform               |
                                                                                   HTTP RPC (token)
                                                                                         v
                                                                                        z0d
```

* **Core vs shell.** Keys, the wallet file, scanning, sync, balance, backup and the address
  book are all `z0-wallet`. The GUI crate's library holds only presentation logic: number
  formatting (`format`), view-model snapshots (`model`), the auto-sync timer (`schedule`), the
  settings file (`settings`), the passphrase buffer and per-action key scope (`secret`), the
  worker with the idle auto-lock
  (`worker`) and OS seams (`platform`). It is unit-tested without a display.
* **UI contract.** `ui/state.slint` declares one global, `WalletState`: properties Rust fills
  and callbacks the pages raise. Pages contain no logic.
* **Worker.** A single background thread owns the open `Wallet` and `AddressBook` and runs
  every slow call (Argon2id, file I/O, node RPC). The UI thread sends `Command`s over a channel
  and receives `Event`s through `slint::invoke_from_event_loop`, so the UI never blocks.
* **Sync.** On sign-in and then every 30 s the worker calls `z0_wallet::sync` and saves the
  wallet file when blocks were scanned or rewound. While the node fails, retries back off
  (30, 60, 120 s cap); "Sync now" is always immediate. Without an open wallet it polls
  `getinfo` for the connection indicator. An unreachable node shows **Node offline**; a bad
  token, wrong network or bad data shows a warning state. Nothing crashes.
* **Node seam.** `platform::node::NodeProvider` returns an RPC client per sync. v0 ships
  `AttachToRunning` (a z0d you started). Launching and supervising z0d from the GUI is a second
  provider (spawn `z0d <data_dir> <rpc_addr>`, wait for `rpc-token`, stop on exit); mobile
  builds keep the attach-only provider.
* **Other seams.** `platform::dialogs` (native pickers via `rfd`; the XDG desktop portal on
  Linux, so no GTK; none on mobile) and default paths from environment variables only.

### Security

* The passphrase is copied once from the Slint field into a zeroizing `Secret`, the field is
  cleared in the same click handler, and the `Secret` is moved to the worker and dropped (wiped)
  as soon as its one action returns (`AutoLock::run`). Slint's own string storage is not
  zeroizing; keeping its lifetime to one event is the mitigation.
* Spending keys are unsealed only inside an action (sign-in receive, create, restore, send,
  backup export) and dropped before the action returns, also on error (`AutoLock::run`).
* The wallet **data key** (see "Wallet file") is derived at sign-in and held by the open
  `Wallet` in a zeroizing buffer, so sync and contact edits can be saved without asking again.
  It is wiped on Sign out and on the **idle auto-lock**: after the idle time of Settings (`auto_lock_minutes`: 15, 30, 60, 120 or 240 minutes, or 0 for never;
  30 by default, also while the wallet runs in the tray) without a user command, the worker signs out and says so. It does not do this while a payment
  is being proved, because the job must record the pending send. The decrypted notes shown on
  screen are in memory for the whole session (see the threat model).
* On disk there are only the encrypted wallet file and address book (written by the core). The
  passphrase is never stored. The settings file holds the node URL, token-file path, last
  wallet path and theme.
* Backup and recovery key are written by the core's `write_private` (atomic, 0600 on unix;
  on Windows the files inherit the folder's ACL, normally the user's profile). The UI warns to
  move both offline and keep them apart. Existing files are never overwritten.
* No secrets are logged or displayed (the app does no logging). The only network peer is the
  configured z0d; Settings warns when the URL is not on this computer.

### Screens (v0)

* **Welcome**: a two-column start screen (the brand promise with three short facts beside the
  four choices; stacked when narrow). **Create** is a stepped flow: (1) passphrase + confirm
  (8-byte minimum, strength meter, live match check) and the wallet file, (2) the optional
  backup and recovery key files, (3) the 24 words on a word sheet, (4) a three-word check.
  **Sign in** (wallet file + passphrase; the passphrase is forgotten after deriving the data
  key; a v1 file is upgraded and the message says so; a "Forgot it? Restore from 24 words"
  link), **Restore from 24 words** (phrase, optional start height, new passphrase) and
  **Restore from backup files** (backup file + recovery key file + new passphrase). Errors show
  as a red banner above the action; work in progress as animated dots with the step's text.
  Network: `z0-dev`.
* **Balance**: the hero total on the brand gradient with Send / Receive shortcuts and a bar
  splitting spendable from maturing; three cards: *Spendable now* (and the largest single
  note, which bounds one payment), *Maturing* (what it means: rewards unlock 20,160 blocks on main, about 7 days,
  2,880 on test, a day, after their block) and *Your node* (sync and node state). The **activity**
  list shows every note newest first: an icon per kind (mining reward, development reward,
  staking claim, payment received), block and short commitment, `+amount Z0`, a status pill
  (Spendable, Maturing, Confirming, Sending, Spent) and, while maturing, the blocks and time
  left with a progress bar. Before the first sync the list shows skeleton rows; with no notes
  an empty state with "Show my address"; if the node cannot be reached an error state with
  "Try again". Narrow windows stack the hero and show two-line rows (no table, no overflow).
* **Send** (three steps, with a stepper): **Details**: the recipient is one field where you
  paste a z0 address (Paste button, live check: valid with its fingerprint, or why not) or
  type to search your contacts (the picker opens under the field; the contacts button opens it
  too). A picked contact shows as a chip (avatar, name, fingerprint, change). A valid pasted
  address that is not saved yet offers **Save to contacts** (name, inline). "Manage contacts"
  opens the Contacts sub-view. The amount field has **Max** (the largest spendable note minus
  the fee) and a live check (total with fee, or why it is too much); the fee is one of the
  four **standard tiers** as chips (No fee, Low, Normal, High: the core's `FEE_TIERS`, so the
  public fee does not single out the sender). **Review**: the amount large, the recipient with
  its fingerprint, amount / fee / total, a reminder to compare the fingerprint, and the
  passphrase, then "Prove and send". **Proving screen**: Build, Prove, Submit, Done with a
  progress bar and percentage while the prover runs (seconds on an NVIDIA GPU, half a minute to a minute
  on a CPU, Cancel), then a success
  or failure state ("Send another", or "Back to the payment" with the draft kept). Send is
  enabled only when the prover is configured (Settings -> Payment prover); otherwise a banner
  links to Settings. The draft survives switching pages. All logic is in the core (`send`,
  `prover`, `receive`); the GUI sequences calls, and `model::{check_amount, max_amount,
  fee_tiers, filter_contacts, saved_contact}` compute what the form shows.
* **Contacts** (a sub-view, not a top-level item): reached from Send ("Manage contacts"), from
  Receive, from Settings -> Preferences and from the bar's overflow menu; its back link returns
  to where it was opened (the bar keeps Send highlighted). Add (name + z0 address with a live
  check and fingerprint), edit, delete (inline confirmation), copy and search; persisted
  encrypted by the core next to the wallet file. Empty and no-match states.
* **Receive**: the QR code of the shown address; the **fingerprint** in groups of four
  (`z0dev1 lk92 d47d ... pk2s put2`) in a highlighted panel with how to compare it; Copy address
  (and Copy raw hex for the primary address, for `getblocktemplate`), each confirming with a
  check; the full address in groups of five in a scrollable well (Copy gives it without
  spaces). **Your addresses** lists the primary address and the subaddresses; selecting one
  shows it, and **New address** (label + passphrase) derives the next subaddress with the
  core's `Wallet::new_address` and saves the wallet. The dev network notice explains prefixes.
* **Stake** (DEV staking, section "Staking"; renamed from "Stake / Claim": claims are shown on
  the same page): the red banner "Dev staking is not private yet" whenever the node verifies
  stake natively; an overview (staked, claimed, estimated reward per epoch, epoch and height,
  and the attestation window as a pill); **New bond**, amount-centric: the amount as three
  large choices (1,000 / 10,000 / 100,000 Z0, marked when an exact note is ready), the term as
  chips (30 / 90 / 180 / 360 epochs ~ days), a timeline of the bond's life (created, attests,
  unlocks, unstake from) with the estimate, the exact-note hint, the passphrase, and "Stake" or
  "Send myself exactly ..."; the **auto-attest** toggle (turning it on asks for the passphrase;
  the daemon's last status line below) and the **one machine per staking key** slashing
  warning; the bonds with status pills, claims, missed epochs, estimate and the unstake date,
  with **Unstake** once exitable; and the **claims** table with maturity.
* **Settings**: **Node** (status, RPC URL, token file, Save and reconnect), **Security**
  (auto-lock after 15 minutes to 4 hours or never, show the recovery phrase with the passphrase, export the backup
  files), **Payment prover** (paths, Ready / Not set up), **Preferences** (Contacts, theme as
  a System / Light / Dark segmented control), **Wallet file** (path, About, Sign out).
* **Vault**: placeholder: Vault (time-locked and multi-party protected funds) is on the
  roadmap after private payments.
* **About**: version, network, licences (MIT; Slint royalty-free licence; Inter under the SIL
  OFL 1.1), `AboutSlint` attribution, DEV warning.
* **Toasts**: bottom centre, dark in both themes, with a green check (success) or a red alert
  (error) and an accent bar; errors stay 9 s, others 6 s.

The window follows the system light/dark mode (Slint `Palette.color-scheme`) unless a theme is
chosen in Settings or in the bar's overflow menu.

### Design system

One system for the wallet and the explorer (`ui/theme.slint`; the explorer's CSS variables
mirror it). Brand **z0 Iris** (violet `#5b4bf0`) with an **Aqua** second hue; the signature
gradient (`#5038e6` -> `#1469a8`, 120 deg) appears at most once per screen (logo, balance hero,
progress bars). The logo is a slashed zero ring on the gradient.

* **Colour tokens** (light / dark): `bg`, `surface`, `raised`, `surface-alt` (wells, stripes),
  `hover`, `pressed`, `border`, `border-strong`, `input`; text `text`, `muted`, `faint`
  (captions only); `accent` (fills, white text on it), `accent-text` (links and accent text on
  surfaces), `accent-soft`, `accent-line`, `focus`; states `success`, `warning`, `danger` with
  `-soft` fills; data colours for miner, development, staking and received. Contrast (WCAG 2.1,
  computed): text on bg 17:1 / 17:1 (light / dark), muted on surface 6.8 / 7.8, faint on bg and
  surface-alt >= 4.7, accent-text on surface 7.1 / 7.6, white on accent 5.7, success / warning
  / danger on surface >= 5.0, white on both gradient stops >= 5.6 (85 % white >= 4.7): all AA.
* **Type**: Inter (embedded, `ui/fonts/Inter-Variable.ttf`, SIL OFL 1.1); display 40, title
  26, h2 18, heading 15, body 14, small 12.5, overline 11 (bold, tracked, upper case);
  monospace for addresses, fingerprints and hashes.
* **Spacing** on a 4-point scale (4, 8, 12, 16, 20, 24, 32, 40); page padding 28 (16 when
  narrow); card gap 16. **Radii** 6 / 10 / 16 / 22 and pills. **Elevation**: e1 cards (a faint
  shadow in light mode, borders in dark), e2 the floating bar and popovers, e3 sheets and
  toasts. **Motion**: 120 / 180 / 280 ms ease-out for hover, toggles and progress.
* **Components** (`ui/components.slint`): buttons (primary, secondary, ghost, soft, danger;
  small; loading dots), icon and link buttons, copy button with a "Copied" check, text field
  (leading icon, password reveal, invalid state, focus halo, context menu with cut / copy /
  paste / select all, trailing actions), growing text area, field (label, hint, error,
  success), toggle, check box, segmented control, selectable chips, stepper, progress bar
  (determinate and indeterminate), skeleton blocks, banners (info, warning, danger, success),
  pills, avatars, emblems and empty states, key-value rows, fingerprint text. Icons are one
  24-px line set (1.8 stroke, round caps) in `ui/icons/`.
* **Accessibility**: every custom control takes keyboard focus with Tab in reading order and
  activates with Enter or Space; the focus ring shows only for keyboard focus; controls expose
  an accessible role, label and state (checked, selected, value) to screen readers; body text
  is 14 px, nothing the user must read is under 11 px.

### Layout: floating top bar

There is no left sidebar. Navigation is a detached, centred **pill bar** floating at the top
(`ui/nav.slint`): rounded ends, a soft shadow, a slightly translucent surface, 16 px from the
window top and not touching any edge. It holds the logo, Balance, Send, Receive, Stake, Vault
and Settings (icon + label; the active item is filled with the accent colour and glows;
planned items carry a small dot), the node status dot with "DEV", and a "more" button whose
menu has the wallet fingerprint and node state, the theme switch (System / Light / Dark),
Contacts, About and Sign out. Contacts is not in the bar: it lives inside Send.

* Page content sits below with generous spacing (`Theme.content-top`), centred and at most
  1,080 px wide; scrolling pages scroll underneath the bar; a soft brand glow sits behind the
  top of the window.
* Below 1,040 px of window width the items collapse to icons; when even that does not fit the
  bar scrolls sideways. The window's minimum is 400 x 560, and every page is laid out for
  420 px (stacked cards, two-line activity rows, wrapped fee chips and forms).
* All logic stays in `src/` (view model and `model::*` helpers, `qr`, `format`); the `.slint`
  files only lay out `WalletState` and hold UI state such as the current step.
* Preview and screenshots: `cargo run -p z0-wallet-gui --example preview -- <page 0..7>
  [light|dark] [state options] [--size WxH] [--png out.png]` (0 Balance, 1 Send, 2 Receive,
  3 Vault, 4 Contacts, 5 Stake, 6 Settings, 7 About). State options: `welcome wmode=0..4
  cstep=1 phrase quiz`, `compose picker review proving submitted sendfailed noprover`, `empty
  loading failed`, `newaddr sub`, `editor nocontacts`, `nostake`, `toast toasterr`. With
  `--png` the window is rendered offscreen by Slint's software renderer (no display needed)
  and saved as PNG, with throwaway dev wallets' real addresses, fingerprints and QR codes.

### Building

Rust 1.94.1 (the workspace toolchain). The crate is a workspace member; build only it:

```
cargo build --release -p z0-wallet-gui
cargo test -p z0-wallet-gui
```

* **Windows** (MSVC toolchain): no extra packages. From a WSL checkout, build with the Windows
  cargo and a Windows target dir to avoid the slow WSL network filesystem:

  ```
  $env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\z0-gui-target"
  cd <checkout>
  cargo build --release -p z0-wallet-gui
  & "$env:LOCALAPPDATA\z0-gui-target\release\z0-wallet-gui.exe"
  ```

  Release builds use the Windows GUI subsystem (no console window).
* **Linux**: no `-dev` packages are needed to build (verified on Ubuntu under WSL without
  sudo; the binary links only libc, libm and libgcc_s). The winit backend loads X11 / Wayland
  and xkbcommon at run time, fontconfig is loaded at run time too (the crate enables Slint's
  `fontconfig-dlopen`; without it the build would need `libfontconfig-dev`), and `rfd` talks
  to the XDG desktop portal over D-Bus. Runtime packages on Debian/Ubuntu: `libxkbcommon0`
  (`libxkbcommon-x11-0` for X11), `libfontconfig1`, `libwayland-client0` or `libx11-6` /
  `libxcursor1` / `libxi6` / `libxrandr2`, an OpenGL driver (`libgl1` / `libegl1`, Mesa) for
  the femtovg renderer (the software renderer is the fallback), and `xdg-desktop-portal` (plus a
  backend such as `xdg-desktop-portal-gtk`) for the Browse buttons. Without the portal, type
  the paths.
* **macOS**: Xcode command line tools; no other packages (not yet built on a Mac).

Design preview without a wallet or node (sample data):
`cargo run --release -p z0-wallet-gui --example preview -- <page 0..7> [dark|light] [state options]`
(see "Layout: floating top bar").

### Running against a local z0d

1. Start a dev node: `z0d z0-data 127.0.0.1:9930` (defaults: data dir `z0-data` relative to
   the current directory, RPC `127.0.0.1:9930`). It writes `z0-data/rpc-token`.
2. Start `z0-wallet-gui`. On the Welcome screen the node indicator shows whether it can reach
   the node. In Settings set the RPC URL and the token file (default
   `<home>/z0-data/rpc-token`) and press *Save and reconnect*.
3. Create or open a wallet; it syncs immediately and then every 30 s.

Files: settings in `%APPDATA%\z0\wallet-gui.json` (Windows),
`~/Library/Application Support/z0/` (macOS), `$XDG_CONFIG_HOME/z0/` or `~/.config/z0/`
(Linux); new wallets default to `%APPDATA%\z0\wallet.json`, the same macOS folder, or
`~/.local/share/z0/wallet.json`. `Z0_WALLET_GUI_HOME=<dir>` puts both in `<dir>` (portable or
test setups).

### Mobile plan

Android and iOS use the same `z0-wallet` core and this crate's library (view model, worker,
schedule, settings, secret) with Slint's Android backend (`backend-android-activity-06`) and
its iOS support; the `.slint` pages are reused; the floating top bar already collapses to
icons and scrolls sideways, and every page has a 420 px layout. Platform seams to fill: file access through the OS share/document
pickers instead of `rfd`, app-private storage paths, and attach-only node access (a phone
connects to the user's own node; it does not spawn z0d).

### UX review and final design (before the release builds, 2026-11-30)

A walk through every screen and flow of the desktop wallet before the Windows, Linux and macOS
release builds. The project's decisions are kept: the floating top pill bar, the address book inside
Send, "Stake" (not "Stake / Claim"), the 24 words plus an encrypted wallet file (both open the same
wallet), addresses that start with `z0`, and a Vault page reserved for later.

#### Findings

| # | Where | Finding | Resolution |
|---|---|---|---|
| F1 | Bar, window title, Welcome, Balance, About, Receive, Contacts, Send | "DEV", "Build", `z0dev1...` and "Dev coins" were hard-coded, so a main-network build would still say DEV. | All of it now comes from the **network profile** (`src/network.rs`, from the wallet's network name): main shows no badge, no notice and the title `z0 Wallet`; test shows TEST and "coins have no value"; dev shows DEV; dev keeps the existing dev warnings. |
| F2 | Receive | No way to ask for an amount; the core has `z0:` request links (`uri.rs`). | New **Request a payment** card: amount, name and message (all optional), the link checked with the same rules a payer applies, Copy link. |
| F3 | Send | A pasted `z0:` link was refused as "neither a contact nor an identity". | Pasting a link fills the address and the amount and shows a **payment request** panel (who asks, the message, a reminder that both come from the link, not the chain); invalid links say why. The Review step repeats the request. |
| F4 | Balance, Settings | Payment proofs (`payproof.rs`) were CLI-only. | A shield button on each received payment copies its **payment proof**; Settings -> **Proofs and view keys** checks a pasted proof against the node and says amount, address, block, confirmations and finality, or why not. |
| F5 | Settings | No view keys in the GUI (`viewkey.rs`). | **View key** export: Incoming only / Full, file path (next to the wallet by default), passphrase, with a plain warning that it reveals the history and cannot be taken back. |
| F6 | Settings, Send | The prover section showed three OpenVM paths and "about 20 minutes" everywhere, even with the fast `pa2` prover. | **Prover status**: kind (fast prover on the graphics card or the processor, or the OpenVM prover), Ready / Problem / Not set up / Checking, the check made (keys against the node's `getpaymentsuites`), and how long one payment takes. "Check again". The OpenVM paths show only as a developer setup when the fast prover is not configured. Send and Review use the measured estimate. |
| F7 | Worker | The GUI submitted every proof as suite 1 and did not compare the fast prover's keys with the node before building a payment. | GUI worker (not the core): `check_suite` before the witness is built, and `submit_suite` with the proof's own suite. |
| F8 | Send | "Fees are public and currently burned." | "The fee goes to the miner who includes your payment." |
| F9 | Settings, Node | Only "attach to a running z0d"; nothing said how the release will work. | A **Built-in node / My own node** switch. Built-in explains what the release builds do (start z0d in the background, keep it while auto-attest is on, stop on quit). My own node keeps URL, token file and the warning that the node sees which notes you spend. The network is shown with its badge. |
| F10 | Stake | The three ways to stake and the offline policy were not explained. | **Three ways to stake** (this wallet with its node; your own always-on node with the CLI staking daemon; an optional small voter on a rented server that holds only the voting key) and **Offline is never punished** (you miss that epoch's reward; only voting twice with the same keys on two computers is punished). The dev privacy banner stays on dev only; the "node does not accept stakes" banner names dev build flags only on dev. |
| F11 | Everywhere | Long operations (proving, sync, Argon2id, prover check, proof check) | Already had stepper and progress for proving and skeletons for the first sync; added "Checking..." for the prover and a loading button for the proof check. |

Checked and kept as they were: Welcome (create with passphrase strength and match, optional
backup files, the 24 words and a three-word check; sign in; restore from words or files),
Balance (hero, maturity, activity, empty, loading and offline states), contacts inside Send
(search, pick, save a pasted address), the fingerprint check before sending, subaddresses on
Receive, toasts, the auto-lock.

#### Final design

* **Layout.** Floating pill bar (logo, Balance, Send, Receive, Stake, Vault, Settings, node dot,
  network badge when not main, "more" menu). Content centred, at most 1,080 px, from
  `Theme.content-top`; 420 px layouts for every page; the bar collapses to icons below 1,040 px.
* **Receive.** QR (address only) and address card with fingerprint; **Request a payment**
  (amount, from, message -> `z0:` link, Copy link; "the QR holds the address only: with an amount
  and a message the link is too long for one QR code"); Your addresses (subaddresses, New
  address with label and passphrase); the prefix note on non-main networks.
* **Send.** Details: To (address, `z0:` link or contact search; Paste; picker; Save to contacts;
  request panel), Amount (Max, live check), Fee (four standard tiers; to the miner). Review:
  amount, recipient with fingerprint, request line, totals, "Proof: made on this computer * about
  1 minute", fingerprint reminder, passphrase, Prove and send. Proving: Build -> Prove -> Submit ->
  Done with progress, Cancel.
* **Balance.** Unchanged, plus the payment-proof button on received payments.
* **Stake.** Dev banner (dev only), overview, Three ways to stake, Offline is never punished,
  New bond, Auto-attest with the one-machine warning, bonds, claims.
* **Settings.** Node (network, Built-in / My own node, URL, token, Save and reconnect),
  Security (auto-lock, recovery phrase, backup files), Payment prover (status, Check again,
  developer paths), Proofs and view keys (check a proof, export a view key), Preferences
  (contacts, theme), Wallet file.
* **Copy.** Plain words: "payment proof", "view key", "fast prover * graphics card", "offline is
  never punished". No "DEV", "dev-native", "OpenVM" or flag names on a main network.
* **Accessibility.** Colour pairs as in "Design system" (all WCAG AA in both themes; the new
  panels use the same tokens: `surface-alt`, `success-soft`, `danger-soft`, `accent-soft` with
  `text`/`muted`). Every new control is a library component, so it takes Tab focus, activates
  with Enter or Space and has an accessible label (the request panel, the badge and the proof
  button have explicit labels). Text wraps instead of clipping, so larger system font sizes
  grow cards rather than cut text; nothing new is under 12.5 px.

#### What the wallet core still lacks for a great UX

1. **A managed node provider**: shipping and supervising z0d (`NodeProvider`), plus
   `getsyncstatus` for a real "syncing 63 %" bar on first start.
2. **Short addresses**: the address is about 2,900 characters, so a payment link with amount and
   message does not fit one QR code (byte mode holds 2,953). A short handle or a two-part QR
   format would allow scanning requests.
3. **Payment proofs for sent payments in the GUI**: `prove_sent` needs the payment id, but the
   view model lists received notes only. An outgoing-payment list (`transfers.rs`) with ids in
   `WalletView` would let the activity show sends and their proofs.
4. **Multi-input payments**: one note pays one payment, so "Max" is the largest note, not the
   balance.
5. **Prover progress from the prover**: the percentage is an estimate from elapsed time; a
   progress line from `pa2-prover` would make it exact. The GPU estimate ("a few seconds") is
   not measured yet.
6. **Persisted node mode and network**: settings have no field for "built-in vs own node" or the
   network; release builds must default to `z0-main` (`DEFAULT_NETWORK` is still `z0-dev`).
7. **Watch-only wallets in the GUI**: `create-watch` from a view key exists in the CLI only.
8. **Passphrase change** and rollback detection (see "Blocked / not yet").
9. **Delegated voting status**: once `z0-voter` and session keys exist, the core should report
   per bond which machine votes and how many votes were included, for the Stake page.

#### Screenshots

`cargo run -p z0-wallet-gui --example preview -- <page> <light|dark> [options] --png out.png`;
new options: `net=main|test|dev`, `link` (Send with a pasted link), `request` (Receive with a
filled request), `provercpu`, `proverbad`, `noprover`, `proofok`, `proofbad`.

## Roadmap (later, not in v0)

* **Mobile wallet**: Slint Android/iOS over the same core (above).
* **Payments, next steps**: multi-input spends, a proof queue, an encrypted wallet file, and
  light-wallet witness retrieval without revealing the note to the node.
* **Vault / Safe**: time-locked and multi-party protected funds.
* **Staking, private**: the same flows with the P2 stake proof guests instead of the dev-native
  verifier (nothing in the wallet's key or keystore design changes).
* **Private smart contracts.**
* **Instant transfers backed by stake** (fast locks).
* **Launching z0d from the GUI** (a `NodeProvider` that spawns and supervises it).

## Payment-request links (`z0:` URIs)

A shop or a friend can ask for a payment with one link or QR code:

```text
z0:z0dev1...?amount=2.5&label=Test%20shop&message=Order%2042
```

- `z0-wallet address --request [--amount 2.5] [--label ...] [--message ...]` prints the link and the address fingerprint.
- `z0-wallet send --to '<link>'` takes the address and amount from the link and shows the label, message, fingerprint and amount before it proves anything. If `--amount` is also given, it must agree with the link; with neither, the wallet asks for `--amount`.
- `label` and `message` are display text only. They are never sent on chain and are not part of the payment.
- Rules: single recipient; the amount has up to 8 decimals and is greater than zero; each parameter at most once; unknown parameters are ignored, except `req-...` ones, which are refused (the request says they must be understood); label and message are percent-encoded UTF-8, at most 512 bytes, with no control characters.
- QR: a link without parameters can be upper-cased for the denser alphanumeric mode (`uri::qr_text`).
- Code: `crates/z0-wallet/src/uri.rs`.

