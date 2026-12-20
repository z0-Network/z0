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
| Proof compression | Phase I pending |
| Docker | https://github.com/z0-Network/z0-Docker |

This guide covers deposits, withdrawals, confirmations, proofs and supply checks for an exchange, a payment processor or a pool. Everything runs on your own machines: a z0 node and a wallet server. No third-party server is involved.


## 1. Components

1. `z0d`: your own full node. It validates every block and serves a local JSON RPC with a bearer token (`<data_dir>/rpc-token`). See docs/payments.md and docs/deployment.md.
2. `z0-wallet-rpc`: the wallet server (crate `z0-wallet`, binary `z0-wallet-rpc`). JSON-RPC over HTTP on `127.0.0.1:9940` by default, bearer token in `--token-file` (generated, mode 0600, when missing). It holds one wallet file.
3. `z0-explorer` (optional): a read-only public explorer over your node (crate `z0-explorer`).

```text
z0d data/ 127.0.0.1:9930
z0-wallet-rpc --wallet hot.json --passphrase-file hot.pass \
  --node http://127.0.0.1:9930 --node-token-file data/rpc-token \
  --prover-kind pa2 --pa2-prover /opt/z0/pa2-prover --pa2-keys /opt/z0/payment-suites/pa2-main   # enables transfer
```

Keep both RPC ports on localhost. The wallet server prints a warning when told to listen elsewhere.

## 2. Wallet setup

1. Create the wallet from a recovery phrase: `z0-wallet --wallet hot.json create`. It prints the 24 words once. Write them down and store them offline. They restore every key and every subaddress (docs/wallet.md, "Recovery phrase").
2. Record the current height as the birthday. A restore with `--birthday <height>` scans from there.
3. Export a view key for a watch-only server if you want deposits detected on a machine without spending keys (section 7).

## 3. Deposits: one subaddress per customer

z0 notes carry no memo. Customers are told apart by address: give every customer (or every deposit request) its own subaddress.

1. `new_address {label: "customer-1234"}` returns `{index, address, label}`. Store the index with the customer record.
2. A subaddress costs nothing on chain and nothing at scan time: every payment output is decrypted once with the wallet's single ML-KEM key, whatever the number of subaddresses. The decrypted note names its subaddress.
3. Hand out addresses in order. A wallet restored from its phrase watches the next 50 unused indexes past the highest known one (`subaddress::LOOKAHEAD`). Keep gaps below that.
4. `get_transfers {out: false, min_height: H}` lists incoming transfers with `subaddress`, `amount`, `height`, `confirmations` and `final`. `get_transfers {subaddress: 7}` filters one customer.
5. Credit a deposit when `final` is true (section 5). Use the note `commitment` as the deposit's unique id.
6. `get_balance.per_subaddress` and `list_addresses` show the notes the wallet holds now. They fall when the hot wallet spends a customer's note for somebody's withdrawal, and change returns to the primary address (index 0). Keep customer balances in your own ledger, from `get_transfers`; the transfer list does not change when a note is spent (its `spent` flag does).

What a subaddress hides: two of your subaddresses share the ML-KEM key and the owner binding, so a person who sees both address strings can tell they belong to the same wallet. Chain data does not link payments to different subaddresses (docs/privacy.md). A coinbase is different: reward openings publish the payout address in full.

## 4. Withdrawals

1. Check the address first: `validate_address {address}` answers `{valid: false, error}` for a typo, a truncated address or another network's address, and tells you when the address is one of your own (`subaddress`). A well-formed address that this network cannot pay answers `payable: false` with the reason in `error`: an address is made for one note version (`note_version`), and an address of another version cannot be converted, because it names its owner in that version's way and does not carry the owner key. Ask the recipient for an address of the network's version. `transfer` refuses such an address in its answer, before a job exists. A service that stores payout addresses should check `payable` when the address is given to it, not when it pays.
2. `transfer {address, amount, fee, request_id}` (atoms) returns `{job, status}` at once. A bad address or a missing amount is refused in that answer. Proving runs in the background. `request_id` is optional and makes the call safe to repeat: choose one id per payout (1 to 64 printable ASCII characters, for example your withdrawal number) and send the same id when you retry after a timeout. A repeat starts nothing and answers `{job, status, payment_id, commitment, error, repeated: true}` for the first call, also after the wallet server restarted. The same id with another address, amount or fee is refused. A `failed` transfer stays failed under its id: pay again under a new id. Ids are kept in the wallet file for 7 days.
   Jobs survive a restart. Every transfer and consolidation is a record in the wallet file, and a payment is written there under its payment id before it goes to the node. A server that starts lifts the locks of proofs the server before it did not finish. A job that had sent nothing runs again when its record last changed less than `--resume-jobs-within` seconds ago (default 7200), and fails with `no payment was sent` when it is older, so a payout does not go out long after its time; pay those again under a new id. A job that stopped while its payment went to the node is `unconfirmed` until the chain decides: `submitted` once the payment is mined, `failed` once its window has passed with the inputs unspent. `get_transfer_status` answers for jobs from before the restart, and a repeated `request_id` answers for its job and never starts a second payment. `interrupted` is answered only for an id that a server older than this stored without a job record: check `get_transfers` before paying again under a new id.
3. The prover. `--prover-kind pa2` with `--pa2-prover <pa2-prover executable>` and `--pa2-keys <the suite's key directory>` runs the payment-air prover. The server starts `pa2-prover serve` at the first withdrawal and keeps it running, so later proofs of the same shape skip loading the proving key. The payment suite, its kind and its key manifest are read from your node (`getpaymentsuites`) unless you give `--pa2-suite`, `--pa2-kind` or `--pa2-manifest`; before every proof the server checks that the suite is active for the next block, that the key manifest is the node's, and that the prover build proves the suite's parameter set. A mismatch fails the withdrawal with a reason before any note is locked. A new suite (for example the zero-knowledge one) therefore needs the new `pa2-prover` and key directory and no other change. `--prover-device auto|gpu|cpu` chooses where it runs.
   Time and memory per withdrawal with the payment-air prover on a CPU, measured for the `fork-pq128-zk-m5pre-k2-list4` format on an Intel Core i9-13900H (Linux): 44 seconds for one input note and 51 seconds for two, and for eight 93 seconds with the release `pa2-prover` and the pinned main key package. Peak memory is about 1.74 GiB for one input note and about 5.37 GiB for eight. Building the proving key takes about 200 seconds per shape with an empty key cache, once per prover session; loading it from the cache takes 11 to 22 seconds. Proofs are 1.9 to 2.8 MB. The table and its caveats are in docs/why-z0.md, section 6. GPU times are in the same section. Size the machine for one proof at a time; `--prover-slot` makes several servers on one machine take turns.
   More than one proof at a time. `--provers N` (default 1) gives the server N provers, and N jobs are then in their proofs at the same time, each on notes no other job uses. A local prover is its own `pa2-prover serve` with the memory of one proof, so N local provers need N times the memory above and share the cores. `--prover-remote host:port`, given once per remote prover, uses a `pa2-prover serve` on another machine instead: the server speaks the same lines to it over plain TCP as to a local one over its pipes (on the far side, any listener that connects a TCP connection to the standard input and output of `pa2-prover serve --kind ... --keys ... --manifest ...`). The connection is not encrypted and carries the payment witness, so use loopback, a private link or an SSH tunnel, never an open port. The remote prover must report the parameter set of the local one or it gets no witness. When a remote prover cannot be reached, answers with an error or takes longer than `--prover-remote-timeout` seconds (default 1800) for a proof, the local `--pa2-prover` proves that payment instead and the next proof asks the remote one again; `--pa2-prover` and `--pa2-keys` are therefore still required. With `--prover-slot` set, local proofs take turns whatever `--provers` says; remote ones do not take the slot.
   `--prover-kind openvm` (`--prover`, `--openvm-toml`, `--vmexe`) runs the older OpenVM prover, suite 1, on dev networks only. Main and test refuse that suite. The integration tests run with stand-in proofs and do not measure proving.
4. Poll `get_transfer_status {job}`: `preparing`, `consolidating` (only with `max_inputs` above 1, see 6), `proving`, then `submitted` with `payment_id` and `commitment` (the recipient output), or `failed` with `error` (for example insufficient spendable funds; nothing stays locked). `unconfirmed` means the payment was sent and the node's answer was lost (`error` says how): it may be mined, its inputs stay locked until it is mined or its window passes, and it must not be sent again before `get_transfers` shows it or the lock is gone.
5. `submitted` means your node admitted the payment to its mempool. Follow it there with z0d `gettxstatus {id: payment_id}`: `in_mempool`, then `found` with `height` and `confirmations`, then `final`.
6. The input note is locked from `preparing` on, so parallel withdrawals pick different notes. A payment spends one note by default, so keep the hot wallet's balance split over several notes. With `max_inputs` 2 to 8 a payment may spend that many notes; when it needs more, the wallet first merges notes in the background (rounds of merges to itself, each waited for until final), unless `consolidate: false`. `consolidate {merge_inputs?, many?, max_merges?}` merges small notes ahead of time. A wallet that only receives small notes, such as a mining pool's wallet of block rewards, should run `z0-wallet-rpc --auto-consolidate 32`: every five minutes the server merges the smallest notes, 8 at a time and at most 4 merges per pass, while it holds more than 32 spendable notes, and it pays with `max_inputs: 8`. Jobs run at the same time. Each reserves the notes it plans with under one lock of the wallet, so no two jobs plan with the same note, and the merges of one round are proven side by side when the server has several provers: a round costs one wait until its merges are final however many merges it has (20 blocks, 10 minutes at 30 seconds a block, read from the node, not typed into the wallet). A merged note is never spent before it is final. `--own-spend-wait <seconds>` adds a wait counted in blocks of the node's block time on top of that; the default is 0. `get_balance.payable_now` is what one payment of up to 8 notes can spend at this moment, and `merging` is what sits in merges that are not final yet. A transfer with `consolidate: false` that needs more notes fails with `payable now: ...`, naming that amount.
7. Fees: use the standard tiers (`0`, `1000`, `10000`, `100000` atoms). A non-standard fee fingerprints the sender.
8. After mining, `get_transfers {in: false}` lists the withdrawal with its payment `id`, height, confirmations and `final`.

## 5. Confirmations and finality

1. `confirmations = tip - height + 1`.
2. `final` means the block is at or below the node's finalized height, and that height is the latest final stake checkpoint: two thirds of the bonded stake signed it. A final block is never reorganized away by an honest node. With checkpoints every 5 blocks a deposit is final 6 to 10 blocks after its block (3 to 5 minutes at 30 s).
3. Depth alone is never final. `getfinality` tells you what you have: `mode` is `checkpoint` in normal operation, `stalled` when the last final checkpoint is more than `stall_blocks` behind the tip (stakers offline), `none` before the first final checkpoint (until a tenth of the supply is bonded in at least 16 bonds). In `stalled` and `none` the chain runs on proof of work alone: `final` stays false for new blocks, and you apply your own confirmation count as on any proof-of-work chain. `getfinality.reorg.deep_count` going up means a reorganization deeper than 20 blocks happened: stop crediting and look.
4. Payment notes are spendable once they are at or below the node's `anchor_height`: 20 blocks deep, or under a final checkpoint if that comes first. That is the consensus anchor rule and it is not finality: `unlocked` in `get_balance` follows it, `final` does not.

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

## Crediting deposits

1. **By deposit address.** A deposit belongs to the customer whose subaddress it paid (`subaddress` in `get_transfers`). There is no memo and no other field to match on.
2. **The sender is private by default.** Neither your wallet nor your node learns who paid, from which note, or what else that payment did. You cannot credit by sender, and you cannot return a deposit "to its sender" without asking the customer for an address.
3. **Disputes use payment proofs.** A customer who says they paid sends you the `z0pay1...` proof from their wallet. `verify_payment {proof, address: <their deposit address>}` tells you the amount, the block and whether it is final, and fails when the proof is for another address or is not on your node's chain. For a withdrawal you made, `prove_payment {id}` gives the customer the same kind of proof (section 6).
4. **Amount, once, when final.** Credit the exact `amount` of each incoming transfer once, keyed by its `commitment`, when `final` is true. A customer may pay the same address many times; each payment is its own transfer.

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
| `get_transfers` | `in?`, `out?`, `min_height?`, `subaddress?` | `{transfers: [{type, amount, fee, subaddress, address, label, height, confirmations, final, safe, commitment, id, kind, spent}], height, finalized_height, credit_depth}` (`safe`: final, or at least `credit_depth` confirmations) |
| `transfer` | `address`, `amount`, `fee?`, `max_inputs?`, `consolidate?`, `request_id?`, `idempotency_key?` | `{job, status}`. A repeat of a `request_id` (or `idempotency_key`, the same thing) answers for the first call and adds state, payment_id, commitment, error and repeated (true) |
| `consolidate` | `merge_inputs?`, `many?`, `max_merges?` | `{job, status, merges}` |
| `get_transfer_status` | `job` | `{job, status, state, kind, request_id, created_unix, confirmations, elapsed_seconds, error, payment_id, commitment, amount, fee, merges}` (`state`: `queued`, `proving`, `sent`, `confirmed`, `failed` or `unknown`) |
| `list_jobs` | `state?`, `kind?`, `since?`, `limit?` | `{jobs: [{job, status, state, kind, request_id, created_unix, confirmations, elapsed_seconds, error, payment_id, commitment, amount, fee, merges}], height}`: the jobs in the wallet file, oldest first, as `get_transfer_status` shows them; `since` is unix seconds of the last change |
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
| `getblockinfo` | `height` or `id` | `{height, id, parent, time, family, target_hex, size, anchors, confirmations, tip_height, finalized_height, final, rewards: [{role, amount, name, profile, address, commitment}], payment_fees, payments: [{id, fee, proof_suite, statement_bytes, proof_bytes, reference_height, nullifiers, commitments, suite_name}], stake}`; a block with aggregated payments adds `aggregate` (version, root suite and its name, count, root proof size) and, on each aggregated payment, `aggregated` and `leaf_suite`; a reward entry's `role` is `miner`, `development`, `staking`, `founder`, `launch-reserve` or `claim`, `name` is a generic label of the role, and a founder entry also has `profile` (`core1` or `core2`) |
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

## 11. Upgrading to 1.1.0

The wallet server reads its payment suite from the node when it starts. Withdrawals cross the network upgrade in two steps:

1. Before block 18,750: stop the wallet server and z0d, replace `z0d`, `z0-wallet-rpc` and `pa2-prover` with the 1.1.0 binaries, copy `network/payment-suites` and `network/stake-suites` into place, and start both. Add `--pa2-suite 2` to the wallet server so a restart before the next step keeps the current suite. Withdrawals continue as before.
2. After block 18,750 and before block 19,230: restart the wallet server with `--pa2-keys <payment-suites>/pa2-main-d2g`, a new `--pa2-cache` directory and without `--pa2-suite`. It then proves with suite 3. From block 19,230 the node refuses suite 2 payments, so a server still on the suite 2 keys cannot withdraw.

`getpaymentsuites` shows the suites and their heights. Balances, addresses, subaddresses and the API do not change.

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
