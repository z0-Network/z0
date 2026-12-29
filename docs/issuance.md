# Native issuance (consensus)

The base subsidy of every block splits into 60% for miners, 30% for stakers and 10% for development. On main and test the development share ends with the founders' reward: from height 3,153,601 the split is 60% miners and 40% stakers. The main and test profiles also issue a genesis premine and a founders' reward. There is no protocol pool. Parent-chain revenue (DigiByte, Dogecoin and Quantus coinbases) follows a separate rule: 100% to the treasury addresses until block 72,000, then a share that passes to the miners step by step (`parent-chains.md`).

## Supply and allocation (main profile)

Source: `MAIN` in `crates/z0-core/src/params.rs`. The cap is 63,000,000 Z0 of cumulative issuance (6,300,000,000,000,000 atoms, 1 Z0 = 100,000,000 atoms). A compile-time assertion in that file checks that the three parts below sum to the cap.

| Allocation | Atoms | Z0 | Share of cap | Schedule |
|---|---:|---:|---:|---|
| Genesis premine (`genesis_premine_atoms`, recipient `launch_reserve`) | 189,000,000,000,000 | 1,890,000 | 3.00% | one output in the genesis block. Unlocked: no reward maturity, no vesting, spendable and bondable from genesis |
| Founders' reward (`founder_reward_atoms`, two recipients) | 2 x 126,000,000,000,000 | 2 x 1,260,000 = 2,520,000 | 4.00% | per block over heights 1 to 3,153,600 (`founder_reward_blocks`, three years at 30 s). Each output has the reward maturity |
| Base subsidy (`budget_atoms`) | 5,859,000,000,000,000 | 58,590,000 | 93.00% | geometric schedule, section "Base subsidy" |
| Total | 6,300,000,000,000,000 | 63,000,000 | 100.00% | |

The base subsidy splits per block:

| Share of the base subsidy | Rule | Z0 over the whole schedule | Share of cap |
|---|---|---:|---:|
| Miner | the rest: 60% plus every rounding atom | 35,154,000 | 55.80% |
| Staking budget | `floor(3c/10)`, from height 3,153,601 `floor(4c/10)`, paid only against claims | about 21,134,050 | 33.55% |
| Development | `floor(c/10)` through height 3,153,600, then 0 | about 2,301,950 | 3.65% |

1. Totals of 58,590,000 Z0 of base issuance, 23,019,503 Z0 of it in the first three years. Because of the floors the development and staking totals are slightly lower and the miner total slightly higher.
2. Premine, founders' reward and development share together: 1,890,000 + 2,520,000 + 2,301,950 = 6,711,950 Z0, 10.65% of the cap.
3. Staking budget that is not claimed is never issued, so the issued total can stay below 63,000,000 Z0 permanently.
4. The dev profile has no premine and no founders' reward and uses a different schedule (section "Dev profile amounts").

## Emission curve

![z0 block reward and total supply over 30 years](img/emission.svg)

1. The base block reward is 13.37671661 Z0 until block 72,000 (6 January 2027), where it is reset to 8.92 Z0. From there it falls by 1/75 every 87,600 blocks, about once a month at 30 s blocks. There is no halving.
2. After one year a block pays 7.70 Z0, after five years 4.04 Z0, after ten 1.81 Z0.
3. About 19% of the cap exists after one year, 60% after five, 83% after ten and 98% after twenty. The last block reward is paid about 25.5 years after launch (block 26,787,033), and the total is then exactly 63,000,000 Z0.
4. The chart counts the whole staking share. Staking budget that nobody claims is never issued, so the real supply can stay below the curve.
5. `scripts/emission-chart.py` draws the chart from the same integer rules as `z0-core`.

## Dev profile amounts (`z0-core`)

`planned_allocation(scheduled_subsidy(h))`:

| Share | Exact rule | Height 1 (16 Z0 subsidy) |
|---|---|---|
| Staking budget | `floor(3*c/10)` | 4.8 |
| Development | `floor(c/10)` | 1.6 |
| Miner | `c - staking - development` (60% plus every rounding atom) | 9.6 |

- The golden vectors (`research/emission/golden_vectors.csv`) come from an independent integer model, `research/emission/reference_model.py`. Its `--legacy` mode reproduces the retired 60/20/10/10 vectors byte for byte.
- **Unearned staking is never issued.** It is not redirected or burned; it simply never exists.

## Consensus rule (`z0-ledger::issuance::SplitIssuance`)

Each reward output is a RecipientV2 payment note. Its **public opening** is carried in `BlockBody::reward_openings` and contains:
- role;
- the recipient capability;
- amount;
- serial;
- blinding.

Every node rebuilds each note and requires the exact commitment. The shares come from the **capped** budget `SupplyState::new(issued_before, 0).block_budget(h)`, where `issued_before` is the cumulative issuance through the parent block (see "Issuance cap" below). Then, for each block at height `h >= 1`:

1. Exactly one **miner** note for exactly the miner share, to any capability on this chain.
2. Exactly one **development** note for exactly the development share, to the `development_capability` of the genesis parameters.
3. **No staking note in the coinbase**, now or later. Private stakers are paid by per-epoch claims carried by attestation transactions (see "Staking in the ledger" below). `SplitIssuance` refuses a `Staking` opening in the coinbase.
4. **A share of 0 has no note.** A note with amount 0 is invalid. The development share is 0 once the capped subsidy is below 10 atoms; both shares are 0 once the cap is reached, and blocks then carry no reward outputs.
5. The outputs and openings must match one to one. A block with extra, missing, overpaid or redirected notes is invalid.

The openings are bound into the block id and stored in the journal and block store.

### Several miner notes in one block (mainnet rules)

Under the emission v2 rule (`EmissionIssuance`: main, test and dev networks with a profile) the block producer may split the miner amount over up to 257 miner notes (256 paid miners and its own), so a pool pays its miners in the block it finds, with no payment proof. The dev rule above keeps exactly one miner note.

1. The miner notes come first, then development, founder 1, founder 2.
2. Their amounts add up to exactly the miner share plus the block's fees. The block issues the same atoms however the share is split.
3. At most 257 miner notes (`MAX_MINER_OUTPUTS`). With two or more, each is at least 0.01 Z0 (`MIN_MINER_OUTPUT_ATOMS`), each recipient is named by its registered handle (short-addresses.md) and no recipient appears twice. A single miner note needs no registration and has no minimum. Named by its full address, it registers that address for free (short-addresses.md section 2.3).
4. Each is an ordinary reward note: public opening, reward origin, the usual maturity. Development, founders and the staking budget are not affected.
5. A split coinbase with 257 miner notes is about 45 KB (174 bytes per note).

What is public: for every miner note, the recipient's short address and the amount, as for any reward note. A pool member who does not want its everyday address tied to mining registers a separate address for it. Spending a reward note later shows only a nullifier.

Templates: `getblocktemplate` takes `payouts: [{"to": address, "atoms": n}]`. Each listed registered address gets exactly its amount, `payout` gets the rest (0, or at least 0.01 Z0). An address that is not registered is left out and listed in `skipped` (docs/POOL-OPERATORS.md section 10).

Tests: `z0-ledger` `tests::split_coinbase` (every rule and its refusals, equal issuance, fees, reorg, encoding) and `issuance::tests::several_miner_notes_have_a_minimum_and_one_note_has_none`.

### Reward accounts (`z0-ledger::accounts`)

A chain with reward accounts (`Ledger::set_reward_accounts`, set before the first block, needs
the address registry) lets a block pay part of its miner amount as credits instead of notes. A
credit is `(handle, atoms)` in the block (41 bytes): no note, no leaf. The ledger keeps it under
the handle with the block's height. Credits count as miner notes for the rules above (minimum
0.01 Z0 when a block pays several, distinct recipients, the sum of notes and credits is the
miner share plus fees), with at most 256 credits per block next to the 257 notes. Issuance does
not change: a credit is issued in the block that pays it.

A claim turns every credit of one handle that is at least `maturity_blocks` old (20,160 under
mainnet rules, the reward maturity) into one note to the handle's registered address and removes
them. The claim is a reward opening `6 | handle | amount | serial | blinding` with one reward
output, after the block's notes and credits. Its amount must be exactly the mature sum, so a
claim takes everything that is mature or is refused. At most 16 claims per block, one per
handle. A claim issues nothing. Its note is an ordinary note, spendable like a received payment:
the credits already waited out the maturity. No signature is needed, because the note can only
go to the account's own address; anyone may ask for it (`claimrewards`), and the node that
builds the block includes it.

The state digest binds the maturity, the credited and claimed totals and a running digest of
every block's credits and claims. A reorg restores the accounts. At every height
credited = claimed + outstanding.

RPC: `getblocktemplate` `payouts` entries with `credit: true`, `getrewardaccount`,
`claimrewards`; `getinfo` shows `reward_accounts`; `getblocks` reports a claim note as a full
opening with role 5 (`RewardRole::Claim`) and counts them in `reward_claims`.

Main and test have reward accounts from genesis (`rules::reward_accounts`, the profile's
reward maturity: 20,160 blocks on main, 2,880 on test). A dev network sets them, or not, with the network.json field
`reward_accounts: {"maturity_blocks": n}`; `z0d genesis` writes the profile's value.

Wallet: `z0-wallet rewards` shows the account of the wallet's address (total, claimable now,
each credit with the height it matures at) and `z0-wallet claim-rewards` asks the node for the
claim; the wallet RPC has `get_reward_account` and `claim_rewards`. The claim note arrives as
an ordinary payment note.

Limits:

1. A claim request lives only in the node that was asked. Nodes do not relay claim requests to
   each other, so the claim is mined only in a block built from that node's templates. A wallet
   asks a node that mines, or the pool that paid the credits claims for its miners. A request
   is held in memory until the account is empty and is lost when the node restarts; ask again.
2. Per block: at most 257 miner notes, 256 credits and 16 claims.

### Issuance cap (63M Z0)

- The ledger keeps, for every block on the active branch, the epoch-model supply state (`EpochSupplyState`: cumulative issued atoms, including staking claims, plus the open staking budgets `B_e` and their claims), next to the cumulative fees. It is part of `Ledger::state_digest` (domain `z0.ledger.state.v4`). On a reorg it is reverted with the disconnected blocks.
- The ledger uses the **epoch model** for every block: it rolls the supply into the block's epoch (expiring closed claim windows), computes the block budget (`EpochSupplyState::block_budget`: the subsidy clipped to `ISSUANCE_CAP - issued - reserved`) and calls `RewardPolicy::check_budget(height, issued_before, &budget, ...)`. `SplitIssuance` pays exactly the miner and development shares of that budget. The ledger adds what the policy reports and **refuses any block for which `issued + reserved` would exceed `ISSUANCE_CAP`**, whatever the policy reports. (`RewardPolicy::check` and `SplitIssuance::rewards_for(height, issued_before, ...)` remain the per-block model; far from the cap both give identical coinbases.)
- Near the cap the reservation clips blocks earlier than the per-block model did: within an epoch, issued + reserved reaches the cap and later blocks issue nothing until a claim window expires and releases unclaimed budget to later blocks' own subsidies. The remainder still shrinks until the floors are 0 and the miner takes all of it, so the cap is reached **exactly**; after that every block issues nothing (`tests::cap` in `z0-ledger`).
- Burns do not restore capacity: the budget is computed from issued and reserved only, and the burned total is carried beside them (see "Burns").
- Node templates (`Node::template`) use `Ledger::next_block_budget()` and `SplitIssuance::rewards_for_budget`. A template for a side branch must use the parent's epoch supply (`Ledger::epoch_supply_at(parent height)`).
- On a live chain the cap is reached only after about 84M blocks. The ledger tests start from a genesis that already counts almost the whole cap (a test-only hook).

### Staking: epoch accounting (`z0-core`)

`z0_core::EpochSupplyState` implements the epoch model. It is accounting only. The ledger wiring is described in the next section.

- **Epochs.** The epoch length L is a profile value: 2,880 blocks on main and test, 1,440 on dev (`STAKING_EPOCH_BLOCKS`). `staking_epoch(h) = h / L` (genesis is in epoch 0).
- **Blocks.** `issue_block(h, coinbase_staking)` issues the miner and development shares at once. `coinbase_staking` must be 0 (`CoinbaseStakingRefused` otherwise). The block's staking share `floor(3c/10)` is added to `B_e` for `e = staking_epoch(h)`. `B_e` is a counter, not a pool: nothing is issued and no note exists.
- **Claims.** `issue_staking_claim(e, amount)` issues a private claim for a **closed** epoch (`e < current epoch`). It needs `0 < amount <= B_e - Sum claims(e)` and an open window. Claims count as issued.
- **Claim window K.** Claims for epoch `e` are accepted in blocks of epochs `e+1 ..= e+K`. Until height 60,480 on main `K = STAKING_CLAIM_WINDOW_EPOCHS = 1`: attestations for checkpoint `C_{e+1}` pay from `B_e` and are valid only during epoch `e+1`. From there (`EmissionParams::long_claim_window_from`, the first block of epoch 21) `K = LONG_CLAIM_WINDOW_EPOCHS = 7`: the epoch whose one-epoch window is open at that height, and every later one, keeps its budget claimable for a week, so a wallet opened once a week still collects every day. A compile-time assertion keeps `K*L` within the reward maturity, i.e. `K <= U = 7` (the unlock lag in epochs), so the attesting bond is still locked for every claim.
- **Expiry.** The first block of epoch `e + K + 1` discards `B_e - Sum claims(e)` (`expired_staking()` in its receipt). That budget is **never issued**: no pool, no redirection, no burn. A claim after the window is refused (`ClaimWindowClosed`).
- **Cap rule: reservation.** Open budgets are reserved against the cap: `reserved = Sum (B_e - claims(e))` over the current and still-claimable epochs. A block's subsidy is clipped to `ISSUANCE_CAP - issued - reserved`, so `issued + reserved <= 63M` after every step. A valid claim can therefore never cross the cap, even if every claim arrives, and is never refused for it. Near the cap, the capacity can run out mid-epoch; later blocks then issue nothing until a window expires. Expiry releases the reservation, but the released atoms are not issued to anyone. It only stops clipping later blocks' own scheduled subsidies, exactly as unearned staking does in the per-block model. Burns restore neither capacity nor budget.
- **Order within a block.** Apply the coinbase (`issue_block`) first, then that block's claims. The window is judged against the epoch of the last issued block.
- **Restore.** `EpochSupplyState::new(issued, burned, current_epoch, &open_epochs)` checks: `burned <= issued`; every listed epoch lies in `current - K ..= current` and appears once; `claimed <= budget`; the current epoch has no claims; and `issued + reserved <= cap`. Persist `open_epochs()` (at most `K + 1` counters: 2, and 8 once `K` is 7), the totals and the current epoch per block, for reorgs.
- **Per-block API kept.** `SupplyState::issue_block(h, earned_staking)` is the per-block model and is unchanged. Its golden vectors are unchanged too. Far from the cap, both models issue identical coinbases.
- **Vectors.** `research/emission/reference_model.py --staking-epochs` writes `staking_epochs.csv`. It has 9 scenarios and 65 steps: full, partial and zero claims; expiry; claims before close, after the window and over budget; a zero claim; an epoch gap; a mid-window restore; epoch 15 spanning the period boundary 21900/21901; near-cap full claims with cap exhaustion mid-epoch; and cap exhaustion followed by expiry. `crates/z0-core/tests/staking_epochs.rs` replays it block by block.

### Staking in the ledger

In short: 30% of every block subsidy (40% from height 3,153,601) goes to the staking budget of
its epoch (2,880 blocks, about a day). In the next epoch (from height 60,480 in any of the next seven) every active bond that attests is paid
its share of that budget, in proportion to its size, as a reward note that matures after 20,160
blocks (about 7 days). From height 63,360 the share also depends on the finality votes behind the
claim ("Claims" below). A bond that does not attest is not paid, and the part of the budget that
nobody claims is never issued. How to stake: `wallet.md`, "Staking".

- **Budget.** Every block adds its staking share to `B_e` of its epoch (above). The coinbase never pays staking.
- **Claims.** An attestation transaction for epoch E, included in a block of epoch E at height `>= E*L + 60` (or, while the claim window of `B_{E-1}` is open, in any later block), mints one claim note of exactly `floor(D * B_{E-1} / W_elig(E))` atoms, issued through `EpochSupplyState::issue_staking_claim(E - 1, amount)`. From height 63,360 on main (`EmissionParams::duty_weighted_claims_from`, the first block of epoch 22; votes count from 60,480, the first block of epoch 21) the attestation also names one of the bond's finality voting keys with that key's signature over the claim (stake statement v4). The key must have been registered for a bond of the claiming bond's denomination `D`; a key of another denomination does not back the claim. The note is at most `floor(D * B_{E-1} * voted / (W_elig(E) * periods))` atoms, where `voted` is the number of key periods of epoch `E-1` in which that key cast a counted vote and `periods = L / K` (8 on main: 2,880 / 360). A key that cast no vote in the epoch has nothing to claim; a key backs one claim per epoch; a claim without a key, or a key without a vote, is refused. The node keeps the votes per key for nine epochs (`getparticipation`). A weekly key votes for a whole week, so the votes of a bond's week are grouped under one key, and the number of periods a key voted in is public: anyone can read which registered keys were online in an epoch. `W_elig(E)` is the public weight of the bonds active in E (minus provably active slashed bonds). The claim note is a `RewardOpening` with role `Staking`, carried in the attestation statement (not in `reward_openings`), and enters the trees as a **reward-origin** note: it matures like any reward note (20,160 blocks on main and test).
- **Expiry.** Claims for `E - 1` are accepted in epoch E, and from height 60,480 through epoch `E + 6`. Whatever is unclaimed when the window closes is never issued. A bond attests each epoch once, late or not.
- **Issued counter.** `Ledger::total_issued()` = coinbase issuance + claims. Bond creation and exit move existing value (inputs into a bond, a bond back into an ordinary note); they issue nothing and their fees join `total_fees`.
- **Refusal.** Stake transactions are refused unless the ledger has a stake proof verifier. On main and test it is the `sa2-pqzk` suite. A dev network may use the dev-native verifier (feature `dev-stake-native`), which is not private and is refused on main and test.

### Privacy

Reward notes reveal their amount and recipient capability, like a transparent coinbase. The opening has no nullifier or spending secret, so later spends cannot be linked to it. Miners who care should use a fresh capability per payout.

### Maturity

Reward notes are reward-origin notes. Payments can spend them only after the profile's reward maturity: 20,160 blocks on main and test (one week at 30 s, `reward_maturity_blocks`), 10,080 blocks on dev. The genesis premine is not a reward-origin note and has no maturity.

## Fees, dev schedule and ticker

- **Fees.** The miner's reward note must be exactly the miner share plus the fees of every payment and bond create/exit in the block, less what is burned. Attestations and evidence carry no fee. On main and test every payment burns a fee floor of 0.001 Z0 plus 0.001 Z0 per input and per output (`FeeFloor`, `rules::FEE_FLOOR`, `getinfo.fee_floor`), and the part of a fee that pays for an address registration is burned as well. Burned amounts leave the supply and do not reach the miner; only the fee above them does. Bond creation and exit pay no floor, so their whole fee goes to the miner. The ledger checks the miner note after staging the block (`RewardPolicy::check_fees`), and templates compute it (`Ledger::miner_fees`, `rewards_for_budget_with_fees`). Fees are **not issuance**: they move existing value, so `total_issued` and the 63M cap are unaffected. `total_fees` still records the cumulative fees paid. The wallet's default fee tier is 0 and a node's default minimum relay fee is 0 (`MempoolLimits::min_fee_per_mib`), so by default a payment costs its proof and the burned floor.
- **Emission schedule (dev):** the dev network keeps the 120 s-era schedule (21,900-block periods), which at 60 s emits twice as fast in wall-clock time. It is `EmissionParams::dev()` and does not change. Mainnet uses emission v2 (next section).
- **Ticker:** `Z0` (`z0_core::TICKER`). The dev payment envelope magic `Z0ENV002` is a pinned wire constant and keeps its name.

## Mainnet emission (v2)

Implemented in `z0-core` as the profile parameters `EmissionParams::main()` (and `test()`, the same values with test placeholders). `EmissionParams::dev()` is a dev network's schedule, unchanged; it is the default of `EpochSupplyState::genesis()` / `new()`, so the dev network is byte-identical. `EpochSupplyState::genesis_for(params)` / `new_for(params, ...)` select a profile.

| Parameter | Main / test | Dev (unchanged) |
|---|---|---|
| Hard cap (cumulative issuance) | 63,000,000 Z0, no tail emission | 63,000,000 Z0, 0.5 Z0 tail until the cap |
| Block time (`block_target_seconds`) | 30 s (2,880 blocks a day; a 365-day year is 1,051,200 blocks) | 60 s |
| Base subsidy | geometric: -2% every 87,600 blocks (one "protocol month", about 30.4 days); from height 72,000 restarted at 8.92 Z0 with -1/75 per interval | frozen 240-period table, 21,900-block periods |
| Genesis premine | 1,890,000 Z0 (3%) to the launch reserve | none |
| Founders' reward | 1,260,000 Z0 (2%) to each of two founders, over heights 1 to 3,153,600 (three years at 30 s) | none |
| Base split | 60% miner / 30% staking budget / 10% development, 60% / 40% / 0 from height 3,153,601 | 60 / 30 / 10 |
| Staking epoch | 2,880 blocks (24 h) | 1,440 blocks |
| Reward maturity | 20,160 blocks (one week) | 10,080 blocks |
| Claim window K | 1 epoch; 7 epochs from height 60,480 | 1 epoch |
| Claims weighted by votes | from height 63,360: at most `floor(D*B*voted/(W*periods))` for the named voting key | never (`dev_duty_weighted_claims`: epoch 22) |

Every amount is a pure function of the height (`EmissionParams::block_reward(h)`, `base_subsidy(h)`, `founder_reward(h)`, `scheduled_issuance_through(h)`, `emission_end_height()`).

### Budget

`63,000,000 = 1,890,000 (premine) + 2 x 1,260,000 (founders) + 58,590,000 (base)`. The cap is on **cumulative issuance**. Burned coins are never re-issued (see "Burns").

### Base subsidy

- Interval `M = 87,600` blocks. The block at height `h >= 1` has reward index `h - 1` and period `k = floor((h - 1) / M)`.
- `s_0 = 1,337,671,661` atoms (13.37671661 Z0); `s_{k+1} = floor(s_k * 49 / 50)` (iterated floor, integers only).
- With `S(h) = M * Sum_{j<k} s_j + ((h - 1) - k*M) * s_k` (the base scheduled before `h`), the base subsidy is `min(s_k, 58,590,000 Z0 - S(h))`, and 0 once that is <= 0. The block that would cross the budget pays the remainder; every later block pays 0.
- **Choice of `s_0`.** The real series `M * s_0 * Sum 0.98^k = 50 * M * s_0` equals the budget for `s_0 = 1,337,671,232.88` atoms. The iterated floors lose a little in each period, so `s_0` is the **smallest integer whose iterated-floor series reaches the budget**: 1,337,671,661 atoms (428 atoms more). `s_0 - 1` falls short (test `v2_initial_subsidy_is_the_smallest_that_reaches_the_budget`). The base issuance therefore reaches exactly 58,590,000 Z0.
- **Reset at block 72,000** (the 2027 upgrade, voted December 2026; `BaseReset`). From height 72,000 the subsidy starts over at `r_0 = 892,000,000` atoms (8.92 Z0) and `r_{j+1} = floor(r_j * 74 / 75)`, one step per interval `M` counted from the reset height. Block 71,999 pays 13.37671661 Z0 (the reset comes before the first 2% step), block 72,000 pays 8.92 Z0. The interval and the 58,590,000 Z0 budget stay, so the cap does not move: the series still ends by paying the remainder of the same budget.
- **End of emission.** With the reset the base reaches its budget at height **26,787,033** (about 25.5 years at 30 s), while the subsidy is still 0.05918162 Z0: that block pays the remainder exactly. Total issuance is then exactly 63,000,000 Z0, and every later block pays nothing. Without the reset the series would have run to height 76,238,800 (about 72.5 years).
- 97.80% of the cap is scheduled by year 20.

### Initial rewards per block (height 1)

| Recipient | Atoms | Z0 |
|---|---:|---:|
| Miner of the block (its proof family) | 802,602,997 | 8.02602997 |
| Staking budget `B_e` (paid by claims) | 401,301,498 | 4.01301498 |
| Development | 133,767,166 | 1.33767166 |
| **Base subsidy** | **1,337,671,661** | **13.37671661** |
| Founder 1 | 39,954,338 | 0.39954338 |
| Founder 2 | 39,954,338 | 0.39954338 |
| **Block total** | **1,417,580,337** | **14.17580337** |

The split is the existing `planned_allocation`: staking `floor(3c/10)`, development `floor(c/10)`, miner the rest (60% plus every rounding atom). The first changes: 8.92 Z0 from block 72,000 (the reset), then 8.80106666 Z0 at 159,600.

### Per proof family (20 / 20 / 20)

A block is sealed by one proof family (SHA256d, Scrypt or QPoW), and its miner receives the whole 60% miner share of that block, plus the block's fees (unchanged). Each family runs its own difficulty adjustment at `block_target_seconds x active families` (90 s on main with all three mining, the most, `EmissionParams::family_block_target_seconds`), so each family mines a third of the blocks and its miners receive **20% of the base emission**. A family is active while its latest block is less than 20 block spacings of chain time older than the parent (10 minutes on main and test, `ACTIVE_SPACINGS`), so the chain aims at 30 s overall with one, two or three families. If a family stops, the others keep their 90 s pace until that window has passed without a block of it, then aim at 60 s each (30 s with one left), so the chain returns to 30 s and the remaining families share the absent family's blocks. The emission per block is unchanged, so the schedule by height is unchanged too. The staking epochs, the claim windows, the reservation cap rule and the one-week maturity are unchanged; on main they are counted in 30 s blocks (epoch 2,880, maturity 20,160).

### Founders' reward

- `F = 126,000,000,000,000` atoms per founder over `N = 3,153,600` blocks (3 x 365 x 2,880): `q = floor(F/N) = 39,954,337`, `r = F mod N = 2,836,800`; check `2,836,800 x 39,954,338 + 316,800 x 39,954,337 = 126,000,000,000,000`.
- Heights 1 to 2,836,800 pay **39,954,338** atoms to each founder; heights 2,836,801 to 3,153,600 pay **39,954,337**; later heights pay nothing. Each founder receives exactly 1,260,000.00000000 Z0. No vesting.
- They are separate outputs, in addition to the base subsidy (the miner, staking and development shares are not reduced), and they are within the 63M cap.
- Recipients: the two founder capabilities of `genesis.json` (`z0d genesis --founder1 --founder2`). The `RecipientSlot::Placeholder` values in `params.rs` only name the genesis field.

### Premine

- 1,890,000 Z0 (189,000,000,000,000 atoms), issued by the genesis block (height 0) to the launch reserve, unlocked. `EpochSupplyState::issue_block(0, 0)` issues it.
- Recipient: the launch-reserve capability of `genesis.json` (`z0d genesis --premine`). It is one capability. The protocol places no lock, vesting or spending rule on this output, and the code states no purpose for it beyond the name.

### Cumulative issuance (main, scheduled, with the reset at 72,000)

| Years (30 s) | Height | Total issued (Z0) | Share of cap | Base part (Z0) | Each founder (Z0) | Base subsidy then (atoms) |
|---|---:|---:|---:|---:|---:|---:|
| genesis | 0 | 1,890,000.00000000 | 3.00% | 0 | 0 | 0 |
| 1 | 1,051,200 | 11,857,780.59707706 | 18.82% | 9,127,780.59496506 | 420,000.00105600 | 769,555,367 |
| 2 | 2,102,400 | 20,201,841.95630768 | 32.07% | 16,631,841.95208368 | 840,000.00211200 | 655,066,429 |
| 3 | 3,153,600 | 27,429,502.78790277 | 43.54% | 23,019,502.78790277 | 1,260,000 | 557,610,338 |
| 5 | 5,256,000 | 37,495,273.52652716 | 59.52% | 33,085,273.52652716 | 1,260,000 | 404,037,577 |
| 8 | 8,409,600 | 47,643,564.21842548 | 75.62% | 43,233,564.21842548 | 1,260,000 | 249,205,809 |
| 10 | 10,512,000 | 52,142,133.08825793 | 82.77% | 47,732,133.08825793 | 1,260,000 | 180,571,454 |
| 20 | 21,024,000 | 61,613,563.21437598 | 97.80% | 57,203,563.21437598 | 1,260,000 | 36,066,459 |
| ~25.5 (end) | 26,787,033 | 63,000,000.00000000 | 100% | 58,590,000 | 1,260,000 | 5,918,162 |

"Scheduled" counts the whole 30% staking share. Staking budget that nobody claims is never issued (no pool, no redirection, as today), so a chain's issued counter can stay below these numbers and below 63M for ever; the schedule is never stretched to make up for it.

### Cap and remainder rules

1. The schedule itself sums to exactly 63,000,000 Z0 (a compile-time assertion on the budget split, and `v2_reaches_the_cap_exactly_and_stops`).
2. As a safety belt the ledger state still clips every block to the capacity left under the cap (`ISSUANCE_CAP - issued - reserved`), in the order premine, founder 1, founder 2, base subsidy (`BlockBudget::clipped_with`). On a chain that follows the schedule it never binds.
3. `BlockBudget::coinbase_issued()` (miner + development + founders + premine) is what a block issues; the staking share goes to `B_e` as before.

### Block time

Rewards are defined **per block**. The 30 s block time, the 87,600-block interval, the three-year founders' window (3,153,600 blocks), the epoch and the maturity are profile fields. If the block time changes (for example by an upgrade at an activation height), the per-block amounts and every total stay the same; only the wall-clock pace of the schedule changes. A deliberate wall-clock-preserving change would need new interval values at that height.

### Burns

Supply accounting separates three numbers: **issued** (cumulative issuance, which only the schedule and staking claims raise), **burned** (cumulative burns) and **circulating** = issued - burned (`SupplyState::circulating`, `EpochSupplyState::circulating`). Burns never restore issuance capacity, never refill a staking budget, and never re-issue anything: the 63M cap is on issued, not on circulating. `z0-core` has had this accounting (`burn`) since the start, and `getsupply` already reports `supply_burned` and `outstanding`.

**The ledger counts burns on chains whose note version is 3** (`Ledger::set_note_version(3)`: the main and test profiles). A chain with note version 2 (the dev network) has no burns and keeps its state digest byte for byte.

A payment statement on such a chain is statement version 3: the same fields as before and one more, the public **attachment** (`z0_relation::PaymentAttachment`, possibly empty). The attachment is inside the bytes the spender signs and inside the payment id; the proof does not look inside it. It holds two kinds of entry, and both burn:

- **Burn output.** A payment creates an output to the canonical **burn capability** `BURN = NUMS("z0.burn.capability.v1", chain_id)` (`z0_relation::burn_capability`). Every part of that capability is a hash output: the owner binding and the nullifier binding are SHA3-512 blocks, and the ML-KEM-1024 key is 1,024 coefficients below 3329 taken from the same hash stream by rejection sampling, with a hashed seed. The public key is uniform, with no trapdoor, so no secret key can exist that anyone knows. No one can authorize a spend of the note or decrypt anything sent to it. Independent vectors: `crates/z0-relation/testdata/burn-capability-vectors.py`.
- The attachment carries the **public opening** of that output: output index, amount, serial and blinding (73 bytes). The ledger rebuilds the note commitment from the opening with the burn capability as the recipient and requires it to equal the statement's output at that index (`RegistryReject::BurnMismatch` otherwise: a wrong amount, or an output that pays someone else). No proof-system change is needed: the output is a public commitment in the statement and the balance proof already covers its amount.
- **Registration burn.** Each address registration in the attachment burns the fixed `RegistryParams::burn` out of the payment's fee (short-addresses.md). That part of the fee does not reach the miner.

Accounting (`z0-ledger`, `registry.rs` and the supply path of `connect_body`):

- Both kinds add to `burned` in the block's `EpochSupplyState`; `Ledger::total_burned()` reads it. `circulating = issued - burned`. The burn output stays in the note tree as a note that can never be spent.
- Burned coins never restore issuance capacity or a staking budget: the cap rule uses issued and reserved only.
- `Ledger::burns()` is the burn index of the active branch: `BurnRecord { height, payment, kind, amount }`, kind `Output` or `Registration`. The amounts add up to `total_burned()`.
- A reorg reverts the counter, the index and the registrations of the disconnected blocks.
- The state digest of a version 3 chain (`z0.ledger.state.v6`) binds the note version, the registry rules, the registry root and count, and the burned total.
- Tests: `registry::tests` and `tests::burns_and_registrations_through_blocks` (burn counted, a note to another capability refused, a mismatched opening refused, reorg revert).

### Implementation

- `z0-ledger::issuance::EmissionIssuance`: reward roles `Founder` (3; founder 1's note, then founder 2's) and `LaunchReserve` (4; genesis only). Notes come in the order miner, development, founder 1, founder 2, one per nonzero share, with amounts from the ledger's epoch-model budget under the profile. Fees above the burns go to the miner as before. The dev rule (`SplitIssuance`) refuses both new roles.
- `Ledger::set_genesis_emission`: `EpochSupplyState::genesis_for(profile)` and the premine note in the genesis block, in the note and origin trees at height 0 as an **ordinary** origin: the premine is unlocked, so it has no reward maturity and can be spent or bonded at once (genesis is final). The wallet proves it with an ordinary origin claim (`Note::is_reward` is false for `LaunchReserve`). The genesis id binds the note. Blocks keep the profile (`EpochSupplyState::new_for`). `Ledger::new` and the dev genesis are unchanged.
- The node selects the profile from network.json (`z0_node::profile`). `getsupply` reports `emission`, `premine`, `founders`, `issued_by.{premine,founders}` and `burned`. `getblocks` serves the genesis premine opening, and the witness index holds it.
- `z0-mining`: `WorkParams::block_spacing` is 60 s on the dev and 30 s on main and test; each family aims at that times the families active in the last 20 block spacings (10 minutes on main and test; `family_spacing_at`): 90 s with three, 60 s with two, 30 s with one.
- Tests:
  - `z0-ledger/tests/emission_v2.rs`: every v2 golden vector through the policy, the genesis and 300 real blocks against the reference totals, and the refusals.
  - `z0-node/tests/profiles.rs`: a dev node with mainnet rules mines v2 blocks and replays them; main's genesis.json is written, loaded and checked.

Relation parameters and vectors:
- payment-air and stake-air take the reward maturity and the epoch length as suite parameters, fixed when the keys are exported. The notes are private, so the ledger cannot enforce maturity itself. The main key packages carry `maturity 20160` (payments) and `params 2880 20160 3` (stake), the ledger checks the stake parameters per verifier, and z0d checks both manifests against the profile at start.
- Vectors: `research/emission/reference_model.py --v2` writes `golden_vectors_v2.csv` (an independent model that derives `s_0` itself); `crates/z0-core/tests/emission_v2.rs` replays it, checks the cap and the end height, and regenerates the dev `golden_vectors.csv` from `EmissionParams::dev()` byte for byte.

## Dev networks

- `NetworkParams::dev()` fills `development_capability` with a **deterministic dev capability**, derived from a public label, so it is not secret.
- On dev networks, a pool payout that is not a hex capability (for example `z0-sha-pool`) maps to a deterministic dev capability for that label.
- Real networks require a hex `RecipientCapability`.
- `cargo run --example default_network_json -- <genesis>` prints a dev `network.json`.
