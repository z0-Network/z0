# Exchange integration guide

Status: z0 mainnet has been live since 12 December 2026, 00:00 UTC. Payment proofs are zero-knowledge proofs whose open cryptographic questions are listed in docs/privacy.md and docs/known-limitations.md.


| | |
|---|---|
| Network | `z0-main` |
| Mainnet launch | 12 December 2026, 00:00 UTC |
| Chain id | `7a302d6d61696e00000000000000000000000000000000000000000000000000` |
| Block time | 30 s, three proof-of-work families |
| Smallest unit | 1 Z0 = 100,000,000 atoms (8 decimals) |
| Maximum supply | 63,000,000 Z0 |
| Coinbase maturity | 20,160 blocks (7 days) |
| Address prefix | `z01` |
| Ports | RPC 9930, P2P 9931 |
| Payment proofs | suite 4, about 1.4 MB and 12-13 s on 8 threads for a withdrawal; suite 5 from block 60,480, about 1 MB |
| Docker | https://github.com/z0-Network/z0-Docker |

This guide covers deposits, withdrawals, confirmations, proofs and supply checks for an exchange, a payment processor or a pool. Everything runs on your own machines: a z0 node and a wallet server.

The short version:

1. Run your own `z0d` and point the wallet server at it.
2. Credit a deposit when `get_transfers` says `safe: true`, once, keyed by its `commitment`.
3. Send every withdrawal with an `idempotency_key` (your withdrawal id) and follow it with `get_transfer_status` or `list_jobs`. Never pay a withdrawal again while its job is `queued`, `proving`, `sent` or `unknown`.
4. Run the wallet server with `--keep-notes` so it always has notes to pay from.

## 1. Components

1. `z0d`: your own full node. It validates every block and serves a local JSON RPC with a bearer token (`<data_dir>/rpc-token`). See docs/payments.md and docs/deployment.md.
2. `z0-wallet-rpc`: the wallet server (crate `z0-wallet`, binary `z0-wallet-rpc`). JSON-RPC over HTTP on `127.0.0.1:9940` by default, bearer token in `--token-file` (generated, mode 0600, when missing). It holds one wallet file.
3. `z0-explorer` (optional): a read-only public explorer over your node (crate `z0-explorer`).

```text
z0d data/ 127.0.0.1:9930
z0-wallet-rpc --wallet hot.json --passphrase-file hot.pass \
  --node http://127.0.0.1:9930 --node-token-file data/rpc-token \
  --prover-kind pa2 --pa2-prover /opt/z0/pa2-prover --pa2-keys /opt/z0/payment-suites/pa2-main-d2g8 \
  --pa2-next-keys /opt/z0/payment-suites/pa2-main-d2w \
  --keep-notes 40 --credit-depth 40
```

Use your own node. A wallet server on public nodes takes their word for the chain tip, the anchor and the finalized height, and they see when your wallet asks for blocks. Your own node checks every block itself, tells the wallet about spends directly and answers `gettxstatus` for your withdrawals.

Keep both RPC ports on localhost. The wallet server prints a warning when told to listen elsewhere.

z0d keeps the proofs of the last day (2,880 blocks) and drops older ones; ids, statements and rewards stay. That is enough for the wallet server. A node follows a reorganization only as deep as the proofs it keeps: one day by default. `--prune-depth 20160` keeps seven days, `--archive` every block. Run `--archive` if the node also serves others as a seed or feeds an explorer (docs/deployment.md, section 2).

The wallet server syncs with z0d in the background, every `--sync-every` seconds (default 10) and at once on `refresh`. Reads (`get_balance`, `get_transfers`, `get_height`, `list_jobs`) answer from memory without waiting for the node, so poll as often as you like. `get_height.synced_unix` is the last sync that succeeded and `sync_error` says why the last one failed. The wallet file is written only when something in it changed. `--sync-every 0` syncs before every read instead.

## 2. Wallet setup

1. Create the wallet from a recovery phrase: `z0-wallet --wallet hot.json create`. It prints the 24 words once. Write them down and store them offline. They restore every key and every subaddress (docs/wallet.md, "Recovery phrase").
2. Record the current height as the birthday. A restore with `--birthday <height>` scans from there.
3. Export a view key for a watch-only server if you want deposits detected on a machine without spending keys (section 7).

## 3. Deposits: one subaddress per customer

z0 notes carry no memo. Customers are told apart by address: give every customer (or every deposit request) its own subaddress.

1. `new_address {label: "customer-1234"}` returns `{index, address, label}`. Store the index with the customer record.
2. A subaddress costs nothing on chain and nothing at scan time: every payment output is decrypted once with the wallet's single ML-KEM key, whatever the number of subaddresses. The decrypted note names its subaddress.
3. Hand out addresses in order. A wallet restored from its phrase watches the next 50 unused indexes past the highest known one (`subaddress::LOOKAHEAD`). Keep gaps below that.
4. Poll `get_transfers {out: false, min_height: H}`. Each incoming transfer has `subaddress`, `amount`, `height`, `confirmations`, `final` and `safe`. `get_transfers {subaddress: 7}` filters one customer.
5. Credit a deposit when `safe` is true (section 5), once, keyed by its `commitment`. A customer may pay the same address many times; each payment is its own transfer.
6. `get_balance.per_subaddress` and `list_addresses` show the notes the wallet holds now. They fall when the hot wallet spends a customer's note for somebody's withdrawal, and change returns to the primary address (index 0). Keep customer balances in your own ledger, from `get_transfers`; the transfer list does not change when a note is spent (its `spent` flag does).

What a subaddress hides: two of your subaddresses share the ML-KEM key and the owner binding, so a person who sees both address strings can tell they belong to the same wallet. Chain data does not link payments to different subaddresses (docs/privacy.md). A coinbase is different: reward openings publish the payout address in full.

The sender is private. Neither your wallet nor your node learns who paid or from which note, so you cannot credit by sender or return a deposit "to its sender" without asking the customer for an address. A customer who says they paid sends the `z0pay1...` proof from their wallet; `verify_payment {proof, address: <their deposit address>}` gives the amount, the block and whether it is final (section 6).

## 4. Withdrawals

1. Check the address when the customer gives it: `validate_address {address}`. It answers `{valid: false, error}` for a typo, a truncated address or another network's address, and `payable: false` with the reason for a well-formed address this network cannot pay (an address of another note version cannot be converted: ask for one of the network's version). `transfer` refuses such an address before a job exists.
2. Send `transfer {address, amount, fee, idempotency_key}` (atoms). It answers `{job, status}` at once; proving runs in the background. `idempotency_key` (also accepted as `request_id`, 1 to 64 printable ASCII characters) is your withdrawal id. Send the same key when you retry after a timeout or a restart: the repeat starts nothing and answers for the first call with `repeated: true`. The same key with another address, amount or fee is refused. Keys and finished jobs stay in the wallet file for `--keep-jobs-days` (default 30).
3. Follow the job with `get_transfer_status {job}`, or all of them with `list_jobs {state?, kind?, since?}`. `state` is one of:

   | state | meaning | what to do |
   |---|---|---|
   | `queued` | accepted, waiting for notes or a free prover | wait |
   | `proving` | the proof is being made or handed to the node | wait |
   | `sent` | the node took the payment (`payment_id`, `commitment`); not yet safe | wait |
   | `confirmed` | mined and `safe` (section 5) | done |
   | `failed` | nothing was paid, the inputs are free again (`error` says why) | pay again under a new key, or fix the cause |
   | `unknown` | the payment went out and the node's answer was lost | wait: never pay again |

   `status` keeps its older, finer names (`preparing`, `consolidating`, `proving`, `submitted`, `unconfirmed`, `failed`) for existing integrations.
4. The journal survives crashes. Every job is a record in the wallet file, and a payment is written there under its payment id before it goes to the node. A restarted server lifts the locks of proofs that did not finish, runs again the jobs that had sent nothing (when their record changed less than `--resume-jobs-within` seconds ago, default 7200; older ones fail with `no payment was sent`), and marks a job that stopped while handing its payment to the node `unknown`. An `unknown` job is never sent again: the server asks your node (`gettxstatus`), and the chain decides it, `sent` once the node has the payment, `failed` once its window has passed with its inputs unspent. A `sent` payment that leaves its window unmined also becomes `failed`.
5. Fees: use a standard tier (`0`, `1000`, `10000`, `100000` atoms); a non-standard fee fingerprints the sender. The wallet adds the network's fee floor on top (0.004 Z0 for a one-input withdrawal, burned). Blocks are ordered by fee per byte and a withdrawal is 1 to 1.4 MB, so use `10000` or more for withdrawals that should not wait when blocks are full.
6. From the 2.0.0 fork (payment suite 4) one payment can pay up to 7 withdrawals: `transfer_many {destinations: [{address, amount}, ...], fee, idempotency_key}`. It is one job, one proof and one fee floor for all of them, and the key covers the whole list in its order. The proof is one of 1 or 2 inputs and 4 or 8 outputs (the payments, your change and zero-value notes to yourself), so a batch of 7 takes less prover time than two single withdrawals and about the block space of one. `get_transfers` lists one outgoing transfer per destination, all with the same payment `id`. Before the fork, or with a prover whose keys have no such shape, a list of more than one destination is refused.
7. After mining, `get_transfers {in: false}` lists the withdrawal with its payment `id`, height, confirmations, `final` and `safe`, and z0d `gettxstatus {id: payment_id}` answers `in_mempool`, then `found` with `height` and `confirmations`.

### Notes and throughput

A withdrawal spends one note and makes two: the payment and your change. The change can be spent once it is 20 blocks deep (about 10 minutes). The input note is locked from the moment the job plans with it, so parallel withdrawals pick different notes. A wallet with k spendable notes therefore makes about k withdrawals per 10 minutes, whatever its balance.

`--keep-notes N` keeps at least N notes of at least `--keep-notes-min` atoms (default 1 Z0) spendable or on their way: while no job runs, the server splits its largest notes in two with payments to itself (job kind `auto-split`, each costing the fee floor). Choose N from your peak withdrawals per 10 minutes, with room to spare; it is off by default. With `max_inputs` 2 to 8 a withdrawal may spend that many notes; when it needs more, the wallet first merges notes in the background (`status: consolidating`) unless `consolidate: false`. A wallet that receives many small notes, such as a pool's, runs `--auto-consolidate 32` instead (section 10). `get_balance.payable_now` is what one payment can spend at this moment.

### Proving

`--prover-kind pa2` with `--pa2-prover <pa2-prover executable>` and `--pa2-keys <the suite's key directory>` runs the payment-air prover. The server starts `pa2-prover serve` at the first withdrawal and keeps it running. The payment suite, its kind and its key manifest are read from your node (`getpaymentsuites`) unless you give `--pa2-suite`, `--pa2-kind` or `--pa2-manifest`; before every proof the server checks them against the node and fails the withdrawal with a reason, before any note is locked, on a mismatch. `--prover-device auto|gpu|cpu` chooses where it runs.

The release prover with the keys of suite 3 (`pa2-d2g-pqzk`, live since block 18,750), on 8 threads of a fast x86-64 CPU. Times other than the first are approximate, scaled from it:

| shape | proof size | time | peak memory |
|---|---|---|---|
| 1 input, 2 outputs (a withdrawal) | 1.37-1.45 MB | 12.5 s | 0.8 GB |
| 8 inputs, 2 outputs (a merge) | 1.68 MB | about 40 s | 2.4 GB |

Suite 4 has the same circuit and the same times. Suite 5 takes no longer; its proofs are 987 KB for a withdrawal and 1,433 KB for a merge of eight.

Verification takes about 0.5 s. One prover makes one proof at a time, so an 8-core machine does about 4 withdrawals a minute when the wallet has the notes for them. `--provers N` runs N provers side by side (N times the memory, sharing the cores), and `--prover-remote host:port`, given once per remote prover, uses a `pa2-prover serve` on another machine over plain TCP: use loopback, a private link or an SSH tunnel, never an open port, because the connection carries the payment witness. A remote prover that fails or takes longer than `--prover-remote-timeout` seconds (default 1800) is replaced by the local one for that proof. `--prover-slot` makes several servers on one machine take turns.

## 5. Confirmations, finality and when to credit

1. `confirmations = tip - height + 1`.
2. `final` means the block is at or below the node's finalized height: the latest stake checkpoint that two thirds of the bonded stake signed. A final block is never reorganized away by an honest node.
3. Mainnet runs without finality for now. Checkpoints can become final only while the bonds eligible in a staking epoch hold at least a tenth of the coins issued and number at least 16, and then only once two thirds of that stake votes. Until then `getfinality.mode` is `none` and the finalized height stays 0, so `final` is false for every transfer and the credit depth (item 4, 40 blocks by default) is the only guarantee. If the stake falls below that floor later, checkpoints stop and the mode turns `stalled`. In `none` and `stalled` modes the chain is proof of work alone.
4. `safe` is what to credit on. While finality runs, `safe` means `final`: deposits become final 6 to 10 blocks after their block. While the chain has no finality, or no checkpoint was final in the last `--credit-depth` blocks, `safe` means at least `--credit-depth` confirmations deep (default 40 blocks, 20 minutes). z0 is merge-mined, so hashrate rented on a parent chain can build a short private branch cheaply: raise the depth for large amounts; `--credit-depth 0` makes `safe` wait for finality.
5. Watch `getfinality.reorg.deep_count`. If it goes up, a reorganization deeper than 20 blocks happened: stop crediting and look.
6. Payment notes are spendable once they are at or below the node's `anchor_height` (20 blocks deep, or under a final checkpoint if that comes first). That is the consensus anchor rule, not finality: `unlocked` in `get_balance` follows it.

## 6. Payment proofs

A payment proof (`z0pay1...`) shows a third party that one output pays an amount to an address, in a given block. Use it for withdrawal disputes and customer support.

1. Withdrawal proof: `prove_payment {id: <payment_id>}` (the sender keeps each recipient output's opening).
2. Deposit proof: `prove_payment {commitment}` for a note the wallet received. A watch-only server can produce it too.
3. Verification by anyone with a node: `verify_payment {proof, address?}` or `z0-wallet verify-payment <proof>`, or paste it in the explorer search. The answer has `amount`, `address`, `height`, `block_id`, `confirmations` and `final`.
4. A proof reveals that one note's amount, recipient, serial and blinding. It does not reveal the note's nullifier, so nobody can tell from it whether the note was spent. It reveals nothing about other outputs, inputs, balances or keys. Details in docs/wallet.md.

## 7. Cold storage and watch-only servers

1. Keep the spending wallet offline. Export a view key: `z0-wallet export-view-key --out view.json` (incoming only) or `--full`.
2. On the online server: `z0-wallet --wallet watch.json create-watch --view-key view.json --birthday H`, then run `z0-wallet-rpc --wallet watch.json`. `transfer` is refused: the file holds no spending key.
3. A watch-only wallet finds the subaddresses by itself: it recognises a deposit to any index up to 50 past the highest one it has seen used. An incoming-only view key sees every deposit but not spends, and cannot create addresses. A full view key also sees spends (exact balances) and derives new subaddresses, so the deposit server can hand out addresses while the signing key stays offline.
4. A view key is secret. It reveals all incoming payments (and with `--full` all spends) of the wallet.

## 8. Verifying supply

Every node can recompute the supply from its own ledger state.

1. `getsupply` on z0d: `max_supply` (63,000,000 Z0), `issued`, `issued_by.{miner, development, staking_claims, premine, founders}`, `reserved_staking` (open epoch budgets, not issued), `remaining`, `burned`, `circulating` (`issued - burned`), `fees.{total, burned, paid_to_miners}` and `outstanding`, in atoms. `consistent: true` means the parts of `issued_by` add up to the ledger's issued counter and every coinbase matches the issuance the ledger computed for it.
2. `getissuance {points}` samples the cumulative issuance over the chain. `getdevfund` lists the development fund's coinbase notes (public by design).
3. On main and test every payment burns a fee floor (docs/payments.md, `getinfo.fee_floor`: 0.001 Z0 plus 0.001 Z0 per input and per output, 0.004 Z0 for a withdrawal with one input) and the fee above it goes to the miner. The wallet adds the floor on top of the fee you pass to `transfer`. `getsupply` does not assume a rule: `paid_to_miners` is what miner notes carry above the miner issuance the ledger computed, and `burned` is the rest of the fee total. Fees are not issuance in either case.

## 9. RPC reference

Both servers take `{"method": "...", "params": {...}}` with `Authorization: Bearer <token>` and answer `{"result": ...}` or `{"error": "..."}`. Amounts are in atoms. A field written `name?` is optional. These tables are checked against the running servers by `crates/z0-node/tests/exchange_e2e.rs`: a method, parameter or result field listed here and not served fails the test, and so does one that is served and not listed here.

### Wallet server (`z0-wallet-rpc`)

| Method | Params | Result |
|---|---|---|
| `get_height` | | `{height, finalized_height, synced_unix, sync_error}` (`synced_unix`: the last sync with z0d that succeeded, `sync_error`: why the last one failed, else null) |
| `refresh` | | `{height}` after syncing and trial-decrypting now (reads answer from memory between background syncs, `--sync-every`) |
| `get_balance` | | `{balance, unlocked, immature, pending_out, confirming, confirming_at, payable_now, merging, height, finalized_height, watch_only, by_role: {miner, development, staking, founder, launch_reserve, received}, per_subaddress: [{index, balance, unlocked}]}` |
| `get_address` | | `{index, address, long_address, short_address, short_state, short_registered, short_usable}` (the primary address, index 0, in both forms. `short_address` is null on a network with note version 2. `short_state` is `not_registered`, `confirming`, `usable` or `unsupported`, null when the node did not answer. Give out the short address only when `short_usable` is true) |
| `register_addresses` | `addresses`, `fee?` | `{job, status, registering}`: one payment that registers up to 32 other wallets' long addresses (version 3) for their short form, each for the registry burn. `registering` lists the addresses not registered yet. `job` is null and `status` says why when there are none or the network has no registry |
| `register_address` | `fee?` | `{job, status}`: a payment to this wallet that registers its address for the short form, with the registry burn added to the fee. `job` is null and `status` says why when the network has no registry or the address is registered already |
| `get_registration` | | `{supported, short_address, registered, final, height, burn}` |
| `get_reward_account` | | `{supported, registered, maturity_blocks, total, claimable, credits}`: mining credits paid to this wallet's registered address (docs/issuance.md); each credit has `height`, `atoms` and `claimable_from` |
| `claim_rewards` | | `{requested, claimable, status}`: asks z0d to claim the mature credits as one note to this wallet, in the blocks built from z0d's templates. `requested` is false and `status` says why without an account or credits |
| `new_address` | `label?`, `require_registered?` | `{index, address, long_address, short_address, usable, warning, label}`. On note version 3 `address` is the tagged short address (69 characters) and `long_address` the wallet's long address, which has no tag. `usable` false: the short address is not usable yet and `warning` says why (else null). With `require_registered` true the call fails instead |
| `getnewaddress` | `label?`, `require_registered?` | `{index, address, long_address, short_address, usable, warning, label}`, the same as `new_address` |
| `list_addresses` | | `{addresses: [{index, address, label, balance}]}` |
| `get_transfers` | `in?`, `out?`, `min_height?`, `subaddress?` | `{transfers: [{type, amount, fee, subaddress, address, label, height, confirmations, final, safe, commitment, id, kind, spent}], height, finalized_height, credit_depth}` (`safe`: final, or at least `credit_depth` confirmations while finality is off or stalled) |
| `transfer` | `address`, `amount`, `fee?`, `max_inputs?`, `consolidate?`, `request_id?`, `idempotency_key?` | `{job, status}`. A repeat of a `request_id` (or `idempotency_key`, the same thing) answers for the first call and adds state, payment_id, commitment, commitments, error and repeated (true) |
| `transfer_many` | `destinations`, `fee?`, `max_inputs?`, `consolidate?`, `request_id?`, `idempotency_key?` | `{job, status}`, as `transfer`. `destinations` lists 1 to 7 objects, each with address and amount (atoms); the job's `commitments` lists the output of each, in order |
| `consolidate` | `merge_inputs?`, `many?`, `max_merges?` | `{job, status, merges}` |
| `get_transfer_status` | `job` | `{job, status, state, kind, request_id, created_unix, confirmations, elapsed_seconds, error, payment_id, commitment, commitments, amount, fee, merges}` (`state`: `queued`, `proving`, `sent`, `confirmed`, `failed` or `unknown`) |
| `list_jobs` | `state?`, `kind?`, `since?`, `limit?` | `{jobs: [{job, status, state, kind, request_id, created_unix, confirmations, elapsed_seconds, error, payment_id, commitment, commitments, amount, fee, merges}], height}`: the jobs in the wallet file, oldest first, as `get_transfer_status` shows them; `since` is unix seconds of the last change |
| `prove_payment` | `commitment` or `id` | `{proof}` |
| `verify_payment` | `proof`, `address?` | `{valid, commitment, amount, address, height, block_id, confirmations, final, kind, creator, memo: null}` |
| `validate_address` | `address` | `{valid, form, registered, network, fingerprint, subaddress, note_version, payable}`, or `{valid, form, registered, network, fingerprint, subaddress, note_version, payable, error}` when the address is well formed and not payable on this network (`payable` is false for a short address until the registry returns a matching capability and a settled or final registration), or `{valid: false, error}`. `form` is `short` or `long`, `registered` what the node's registry says (null without an answer or for a version 2 address) |

### Node (z0d)

Read-only methods an exchange polls (`crates/z0-node/src/explorer.rs`, and `getinfo`).

| Method | Params | Result |
|---|---|---|
| `getinfo` | | `{network, profile, version, chain_id, protocol_version, protocol_activations: [{version, height}], validation_tag, genesis_time, height, tip, finalized_height, anchor_height, mempool, payments, payment_window, anchor_window, note_version, registry: {activation_height, burn, max_per_block}, fee_floor: {base, per_item}, reward_accounts: {maturity_blocks}, peers, family_blocks, family_names, block_target_seconds, active_families, family_spacing_seconds, aux_chain_id, sha256d_treasury_script, quantus_treasury_preimage, staking: {enabled, epoch, eligible_weight, tallies, pool}, finality}` (`finality` as `getfinality` reports it for the network's finality mode) |
| `getsupply` | | `{height, unit, emission, max_supply, issued, issued_by: {miner, development, staking_claims, premine, founders}, premine, founders: {each, total, per_founder_total, blocks}, reserved_staking, open_staking_epochs: [{epoch, budget, claimed}], unreserved_capacity, remaining, fees: {total, paid_to_miners, burned, destination}, burned, supply_burned, circulating, burn_address, outstanding, consistent}` |
| `gettxstatus` | `commitment` (a note commitment) | `{found, kind, height, block_id, confirmations, tip_height, finalized_height, final}` or, when it is not on the best chain, `{found, kind}` |
| `gettxstatus` | `id` (a payment id) | `{found, kind, height, block_id, in_mempool, confirmations, tip_height, finalized_height, final}` or, when it is not in a block, `{found, kind, in_mempool, reference_height}` (`reference_height` is null unless it waits in the mempool) |
| `gettxstatus` | `nullifier` | `{found, kind, height, block_id, in_mempool, confirmations, tip_height, finalized_height, final}` or `{found, kind, in_mempool, spent}` |
| `getblockinfo` | `height` or `id` | `{height, id, parent, time, family, target_hex, size, anchors, confirmations, tip_height, finalized_height, final, rewards: [{role, amount, name, profile, address, commitment}], payment_fees, payments: [{id, fee, proof_suite, statement_bytes, proof_bytes, reference_height, nullifiers, commitments, suite_name}], stake, proofs_dropped}`; `proofs_dropped` is true when the node keeps the block in digest form, and its `proof_bytes` are then 0; a block with aggregated payments adds `aggregate` (version, root suite and its name, count, root proof size) and, on each aggregated payment, `aggregated` and `leaf_suite`; a reward entry's `role` is `miner`, `development`, `staking`, `founder`, `launch-reserve` or `claim`, `name` is a generic label of the role, and a founder entry also has `profile` (`core1` or `core2`) |
| `getblocksummary` | `from?`, `count?` | `{blocks: [{height, id, time, family, target_hex, size, miner, development, fees, payments, stake}], tip_height, finalized_height}` newest first, at most 100 |
| `getissuance` | `points?` | `{tip_height, max_supply, points: [{height, issued, miner, development, staking_claims, premine, founders, payment_fees}]}` |
| `getdevfund` | `from?`, `count?` | `{total, receipts, list: [{height, amount, commitment}]}` |
| `getburns` | `from?`, `count?` | `{supported, burned, supply_burned, outputs, registrations, fees, count, burn_address, burns: [{height, payment_id, kind, amount, final}]}` |
| `getregistrybucket` | `bucket` | `{bucket, registered, root, entries: [{handle, capability, height, index, final, settled}]}` |
| `resolveaddress` | `address` or `handle` | `{found, handle, tag, capability, address, height, index, final, settled}`, or `{found, handle, tag}` when nothing is registered under it |
| `getregistry` | | `{height, next_height, governance: {threshold, keys, delay, next_sequence}, treasury: {sha256d_script, quantus_rewards_preimage}, anchor_chains: [{id, name, ticker, active, activation, deactivation, treasury_script, treasury_share_ppm}], pending: [{sequence, action, detail, inclusion_height, activation_height, blocks_left, cancelled_at, status, id}], history: [{sequence, action, detail, inclusion_height, activation_height, blocks_left, cancelled_at, status, id}]}` (`governance` is null on a network without a key set, `anchor_chains` on one without an anchor registry; `keys` are SHA3-256 fingerprints; the treasury and anchor chains are those in force for the next block) |

Registry updates (docs/governance.md). `getregistry` is what a pool or exchange reads for the treasury scripts and anchor chains in force. Treasury scripts are fixed at genesis and change only with a new release. Anchor chains change by an update signed by the governance key set, at least 20,160 blocks after the block that includes it, and `pending` lists every scheduled change with `blocks_left`. A signed update is sent with `submitregistryupdate {update_hex}` (the output of `z0-wallet governance sign`).

Burns (`getburns`, newest first, at most 1,000 per call). `kind` is `output` (a payment output to the burn address, with its opening public in the payment), `registration` (the part of a payment's fee that is burned for each address it registers) or `fee` (the fee floors of one block's payments, one record per block with a zero payment id). `burned` equals `getsupply` `burned`, and `burned = outputs + registrations + fees`, the three sums over the whole list of `count` burns. `getsupply` `circulating` is `issued - burned`; burned coins are never issued again. `burn_address` is the network's burn address: a normal address whose keys are hash outputs. Its public key is uniform, with no trapdoor, so no secret key can exist that anyone knows. `supported` is false and `burn_address` is null on a network whose note version is 2 (the dev network), which has no burns.

Address registry (short-addresses.md). `getregistrybucket` returns every registered address whose handle starts with the 12 bits `bucket` (0 to 4095): `entries` ascend by handle; `registered` and `root` are the size and the tree root of the whole registry. `resolveaddress` takes a short address, a long address (is its short form registered) or a 32-byte hex handle. When an address is registered under it, `capability` is the registered capability (hex), `address` its full address, `tag` the subaddress tag of a tagged short address (hex, or null). Before paying, check that the capability hashes to the handle and that `final` is true.

`kind` is `output` or `reward_output` for a commitment, `payment` for a payment id and `spend` for a nullifier. `confirmations = tip_height - height + 1`; `final` is `height <= finalized_height`.

## 10. Mining pools

Mining payouts go to the wallet's normal address. Coinbase openings are public: anyone sees which address received which reward. A pool that wants its payouts less linkable can give each payout a fresh address from a separate wallet. Subaddresses of one wallet do not help here, because a coinbase publishes the full address, including the KEM key and owner binding that subaddresses share.

A pool should call `validate_address` when a miner logs in and refuse an address with `payable: false` there, so that no balance builds up for an address the pool cannot pay. Pay under a `request_id` per payout: after a restart of the wallet server the id answers for the job that was under way (section 4).

A pool's wallet receives many small reward notes. Run it with `--auto-consolidate 32`: every five minutes the server merges the smallest notes, 8 at a time and at most 4 merges per pass, while it holds more than 32 spendable notes, and pay with `max_inputs: 8`. A merged note is spent only once it is spendable (20 blocks); `--own-spend-wait <seconds>` adds a wait on top.

## 11. Troubleshooting

| symptom | cause and fix |
|---|---|
| Deposits never credit, `final` always false | The chain runs without finality (section 5). Credit on `safe`, not `final`. |
| `get_height.sync_error` is set, `synced_unix` old | The wallet server cannot reach z0d or z0d is behind. Check the node, its token file and `getinfo.height`; reads keep answering from the last good sync. |
| Withdrawals stay `queued` | No note is free yet: they wait for change and deposits to reach the spend depth (up to `--note-wait`, default 30 minutes), or for a free prover. Look at `get_balance.unlocked`, `confirming` and `confirming_at`, and raise `--keep-notes`. |
| `failed` with `insufficient` or `payable now: ...` | The wallet holds too little in notes one payment may spend, also counting the notes on their way, or they did not arrive within `--note-wait`. Fund it, or allow `max_inputs` above 1 with merging. |
| `failed` with a suite or manifest error | The prover or its keys do not match the node's payment suite. Install the `pa2-prover` and key directory of the node's release. |
| A job is `unknown` | The node's answer to the submission was lost. Do not pay again. It becomes `sent` once your node reports the payment, or `failed` once its window has passed with the inputs unspent. |
| `transfer` answers `request_id was used for a transfer with another address, amount or fee` | The key belongs to another withdrawal. Use one key per withdrawal and never reuse it. |
| Proofs take much longer than in section 4 | Another process holds the cores or the memory. Give the prover its own machine or `--prover-remote`, and `--prover-slot` to make provers on one machine take turns. |

## 12. Upgrading

Stop the wallet server and z0d, replace `z0d`, `z0-wallet-rpc` and `pa2-prover` with the new release, copy `network/payment-suites` and `network/stake-suites` into place, and start both. Unfinished jobs are taken up as in section 4. The server reads its payment suite from the node at every proof; when a release activates a new suite, its notes say from which block to point `--pa2-keys` at the new key directory. `getpaymentsuites` shows the suites and their heights.

2.0.0 is a network upgrade at height 40,320 with a new payment suite. A node still on 1.1 stops following the chain there. Withdrawals cross the upgrade in two steps:

1. Before block 40,320: replace the binaries and copy the suite directories as above. Add `--pa2-suite 3` to the wallet server so a restart before the next step keeps the current suite. Withdrawals continue as before.
2. After block 40,320 and before block 40,800: restart the wallet server with `--pa2-keys <payment-suites>/pa2-main-d2g8`, a new `--pa2-cache` directory and without `--pa2-suite`. It then proves with suite 4. From block 40,800 the node refuses suite 3 payments, so a server still on the suite 3 keys cannot withdraw.

Addresses, subaddresses, the API and confirmations stay the same.

## 13. Upgrading to 3.0.0

3.0.0 is a network upgrade at blocks 60,480 (2 January 2027), 63,360 (3 January) and 72,000 (6 January). A node older than 3.0.0 stops following the chain at block 60,480. Any time before that block:

1. Stop the wallet server and z0d, replace `z0d`, `z0-wallet-rpc` and `pa2-prover`, and copy the suite directories as in section 12. The first start of z0d replays its stored blocks once.
2. Start the wallet server with `--pa2-next-keys <payment-suites>/pa2-main-d2w` next to the current `--pa2-keys <payment-suites>/pa2-main-d2g8`, without `--pa2-suite`. Its start-up line names both suites. It proves with suite 4 until block 60,480 and with suite 5 from there, with no restart.

Suite 5 has the shapes of suite 4 and smaller proofs. The node accepts suite 4 payments until block 80,640 (9 January 2027), seven days after suite 5 starts. A wallet server without the suite 5 keys can withdraw until then and not after.

The proving keys of suite 5 go to `pa2-cache-pa2-main-d2w`, next to `--pa2-cache` when it is given, else next to the key directory. Remote provers (`--prover-remote`) prove suite 4 only; suite 5 proofs are made on this machine.

z0d now keeps one day of proofs by default, on every node, and follows a reorganization no deeper than that. Give it `--prune-depth 20160` to keep seven days or `--archive` to keep every block.

A pool also needs pool software that knows the parent reward split of block 72,000 (`POOL-OPERATORS.md` 7.5). The block reward changes at the same height (`issuance.md`).

Addresses, subaddresses, the API and confirmations stay the same.

## Short deposit addresses

Short addresses work on networks with note version 3 (docs/short-addresses.md); `getinfo.note_version` says which a network has. The main and test profiles have note version 3. A dev network without a profile block has note version 2, where every deposit address is the long form that `new_address` returns (about 2,880 characters) and `validate_address` and `transfer` refuse a short address (such a network has no registry). The integration test runs the flow below on a dev network with note version 3 (`version_3_exchange_registers_takes_short_tagged_deposits_and_burns`).

Every wallet has two addresses. The long one (about 2,900 characters) works at once. The short one (62 characters, 63 on test) works once it is registered on chain, which costs 0.01 Z0 burned plus the fee floor, about 0.015 Z0 in all.

On a note version 3 network:

1. Create the hot wallet for it (`z0-wallet create --network z0-main` with its node running: the address form comes from the node, docs/wallet.md). It prints both addresses. Fund the long one (`get_address.long_address`).
2. Register once. Either call `register_address {fee?}` (a payment to the wallet itself that carries the registration, the burn added to the fee) or start the server with `--auto-register`, which does the same with the first incoming funds. Wait until `get_address.short_usable` is true.
3. Hand out deposit addresses only then. `new_address {label}` returns a short address with the customer's tag (69 characters) and `usable`. While `usable` is false, `warning` says why and `require_registered: true` refuses instead. `get_transfers` and `get_balance.per_subaddress` credit by tag, on the hot wallet and on watch-only servers. Customers cannot be linked to each other on chain.
4. Withdrawals take both forms. `validate_address` reports `form` and `registered`. For a short address with `registered: false`, ask for the long address. If registration is still confirming, wait and check again. If the registry does not answer, a short address returns `registered: null` and `payable: false`. Retry validation when the node is available. A short address is looked up with the node's `resolveaddress`, and the wallet pays only if the answer hashes to the address's handle and the registration is `settled` (at or below the node's `anchor_height`, 20 blocks deep) or final.
5. To register customers' own addresses, `register_addresses {addresses}` registers up to 32 long addresses in one payment, one burn each.
6. `transfer` to the network's burn address (`getburns.burn_address`) burns the amount in public: `getsupply.circulating` falls by it and `getburns` lists the payment.
