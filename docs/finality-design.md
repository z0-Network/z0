# Staking-checkpoint finality (S2 / P7): design

Status: **design, 2026-11-30; S2a is built** (see "S2a as built" below, which wins where it differs). It builds on
`docs/staking-proposal.md` (decisions D1-D14, phases P1-P6 and P2 as built), `docs/roadmap.md`
(gate 3: "staking checkpoints become finality"), `docs/privacy.md` and the AG-1 crypto-agility
proposal (proof suites with activation heights). Estimates are marked as estimates; everything marked
**[proposal]** is a proposal and needs a project or cryptographer decision (section 7).

---

## As built for mainnet (supersedes the depth rule wherever this document describes it)

1. Only a final stake checkpoint makes a block final. A node finalizes the height of the latest
   final checkpoint of its best chain and nothing else (`votes::apply_finality`). No node locks
   `tip - 20` on its own any more: that rule could leave two halves of a split network on two
   chains for good. Text below that says `max(F_ckpt, tip - finality_depth)` or "falls back to
   the depth rule" describes the earlier dev behaviour.
2. `finality_depth` (20) remains in two places. It is the consensus anchor rule
   (`Ledger::branch_final_height`): a payment may only spend against a note root 20 blocks below
   its parent or under a final checkpoint. And it is a hint: `getfinality.depth_hint_height`,
   with every reorganization deeper than it counted in `getfinality.reorg.deep_count` and
   logged.
3. Main parameters: a checkpoint every 5 blocks (N = 5), key period 360 blocks, vote delay 1,
   vote window 120, quorum 2/3 of the eligible weight of the registration epoch, rules on
   from height 2,880 (checkpoints start with the floor of item 4, not at a height). A block is final 6 to 10 blocks after it (mean 8: 4 minutes at 30 s blocks,
   2 minutes 40 s at 20 s). Block time enters through block counts only.
4. Stake floor (main and test, `min_stake_share` 1/10): the links of a key period justify only
   while the eligible stake is at least a tenth of everything issued by the start of its
   registration epoch. Below it votes are counted but nothing becomes final, so a small stake
   cannot finalize while most coins are unbonded. The registration epoch also needs at least 16
   eligible bonds (`min_stake_bonds`). On main and test the floor is what starts checkpoints, and
   it is checked per key period: when the stake drops below it, the chain runs on most work
   alone again and the last final checkpoint stays final.
5. Votes: one vote is 4,631 bytes (ML-DSA-87), a batch header 153. A block carries at most
   1 MiB of votes (226). With 100 voting keys one checkpoint costs 463 KB on chain when every
   key votes, 309 KB for the quorum alone.
6. No final checkpoint (before activation, below the floor, or more than a third of the stake
   offline): the chain runs on most work and claims no finality. `getfinality.mode` is `none`
   or `stalled`, `finalized_height` stays where it was, `final` stays false for newer blocks.
   What protects a payment then is work alone, as on any proof-of-work chain: the three-lane
   weight (one lane cannot outweigh the others), the anchor rule above and the reorg alarm.
   Voting resumes from the last justified checkpoint however old it is.
7. A node keeps undo data for 20,160 blocks (`votes::REORG_HORIZON`) when nothing is final. A
   branch that forks deeper is refused by that node (`BelowReorgHorizon`) and counted in
   `reorg.beyond_horizon`; this is a memory bound, not finality, and it is not a validity rule.
   Side branches that fork more than 20 blocks below the tip are taken by header only and
   their blocks fetched when the branch outweighs the tip (`z0-mining` `chain.rs`, detached
   blocks).
8. Penalty: a double or surround vote, proven by the two signatures (stake kind 6, anyone may
   submit it, once per key and branch, valid for 7 epochs), ejects the voting key: it stops
   counting for the rest of its key period and is listed in `getfinality.offences`. Two
   attestations for one epoch with different checkpoints reveal the bond's stake secret, which
   removes the bond from staking and returns its coins through a normal exit: its session keys are ejected and it attests
   and registers no more. No coins are taken at launch; loss of the whole bond is built behind
   `bond_forfeit` (off). Nothing else is penalized.

## Summary (one page)

**Before the mainnet rules above.** A z0 block was final when it was 20 blocks deep. Each node
applied that rule on its own. It could not be verified by anyone else, and a node that synced
from a bad peer could lock onto a wrong chain.

**What this design adds.** Stakers vote on **checkpoints**: one block every N blocks. When bonds
holding at least **2/3 of the eligible stake** vote for two consecutive checkpoints, the first one
becomes **final**. Final means that no node will reorganize below it, whatever the proof-of-work
says. The votes are carried inside normal PoW blocks, so any node can check them. Mining stays
permissionless: a miner needs no stake and no one's signature, and a block without votes is still
valid.

**How a vote stays private.** Once per *key period* (one hour by default, network parameter
`key_period_blocks`), every bond proves in a
stake proof that it is an eligible bond, without saying which one. That proof registers a fresh
**session key** (ML-DSA-87). The per-checkpoint votes are then ordinary ML-DSA-87 signatures by
that session key. A session key is a pseudonym: it shows "some bond of denomination D", never
which bond, and the next period's key cannot be linked to it. This is already half-built: the
S1 attestation statement publishes a `session_public_key` today (`z0-stake/src/attest.rs:161`),
and the staking daemon derives it from the bond secrets (`z0-wallet/src/stake_daemon.rs:495`).

**Why session keys and not one zero-knowledge proof per vote.** A proof per vote costs 26-47
minutes and 56 MB today, and still about 20 s and 150-400 KB with the dedicated circuits. That
cost would be paid by every bond at every checkpoint. A signature costs milliseconds and 4.6 KB.
Session keys also make double voting and "surround" voting detectable inside a period, which
pure per-vote proofs cannot (section 2.6). The price is that one bond's votes are linkable to each other
**within one key period**. Faster proofs shrink that period from a day to an hour or less.

**Safety rule.** Checkpoint links need 2/3 of the stake, and double votes and surround votes are
slashable offences, applied here to private stake. A session key that signs two
conflicting votes loses its bond, which is detectable from public data. Two conflicting final
checkpoints therefore need at least 1/3 of the stake to commit an offence. A surround across a
key-period boundary is signed by two keys of one bond: it needs the same 1/3, honest wallets
refuse it, but it is provable only when registrations name their bond (section 2.6).

**Liveness.** If fewer than 2/3 of the stake votes, nothing breaks: PoW keeps producing blocks,
and finality falls back to the depth rule until votes resume.

**Speed.**

| Stage | Finality after a payment's block (average / worst) |
|---|---|
| Today | 20 / 20 blocks (depth rule) |
| S2a dev, N = 10 | ~16 / 21 blocks (the depth rule still applies, so at most 20) |
| S2a dev, N = 1 | 2 / 3 blocks |
| S2b-S2c (fast circuits, vote aggregation) | 2-3 / 4 blocks at mainnet scale |
| Aegis | seconds, before the block (a separate lock duty) |

Proof speed is not what bounds the checkpoint votes. It bounds three other things: how short the
linkage window can be, how fast new bonds can join, and when votes can be aggregated, which
mainnet-sized stake sets need.

**Plan.**
- **S2a** (dev): signature votes backed by today's OpenVM stake proofs. There is no new guest and
  no new pin. It is activated at a height on the running chain without a reset.
- **S2b:** dedicated fast circuits, statement v3 (bond forfeiture for session-key offences, a
  handover lock, a claim-less enrolment), shorter key periods, and vote aggregation.
- **S2c:** checkpoints become the hard finality. N falls to 1, and the depth rule stays only as a
  stall fallback.
- **Aegis:** the same session keys sign payment locks within seconds.

---

## S2a as built (2026-11-30)

This section records what the S2a code does. Where it differs from section 2-section 6, this section wins.
Code: `z0-ledger/src/finality.rs`, `z0-ledger/src/stake.rs` (registrations),
`z0-mining/src/chain.rs` (fork choice), `z0-node/src/votes.rs` and `rpc.rs`,
`z0-wallet/src/vote_duty.rs` and `stake_daemon.rs`.

### Key period: a network parameter, one hour by default

- **K = `key_period_blocks`** in network.json `finality` (default **60 blocks = 1 hour**). K must
  divide 1440 and be a multiple of N. Key period q is heights `[q*K, (q+1)*K)`; a vote's period is
  `t*N / K` of its target.
- **Registration** is an attestation with duty `session_key_duty_id(q)` instead of the checkpoint
  duty. It is the same stake proof (bond in the epoch's snapshot, voting-key authorization, one
  vote nullifier per bond, epoch and duty), so a bond registers **at most once per period**.
  It pays **no claim**: the ledger mints nothing and `stake_leaf` reports no leaf. The daemon
  fills the claim fields with a throwaway capability, serial and blinding derived per period.
  With `bond_forfeit` (off on every profile at launch) the registration would name its bond's
  exit tag, and one bond's registrations would be linkable (section 2.5).
- **Window:** a registration for q is accepted in blocks `(q - R)*K <= h < q*K` with
  `R = registration_lead_periods` (default one epoch of periods: 24 for K = 60; see "Registrations
  proven a day ahead"), and only in blocks of one epoch, the period's **registration epoch**
  `E(q) = floor(((q - 1)*K - 60) / L)`, where attestations are (`h >= E*L + 60`). `E(q)` is the latest
  epoch with at least K attestation heights before q starts. The minimum `1 + ceil(60/K)` (2 for
  K = 60) exists because the first 60 blocks of an epoch carry no attestations: the registrations
  for the first `1 + ceil(60/K)` periods of an epoch come from the previous epoch. Epoch E registers
  the `L/K` periods `E*L/K + 1 + ceil(60/K)` and up. A registration in a block of any other epoch
  is refused (`WrongDuty`), also inside the R periods before q.
- **Denominator** of period q: `W_elig(E(q))`, the eligible weight of its registration epoch.
  Never the registered weight.
- The daily **checkpoint attestation** (with its claim) is unchanged and registers nothing.
- **Unlinkability:** a bond's votes are linkable within one hour, never across hours.
- **State is bounded:** at `finalize(F)` the ledger drops registrations and per-key links of
  periods below `(F - V)/K - 1`, and the tallies of links `s -> t` with `t*N + V <= F` (no block
  above F can vote them or revert them). It keeps the justified slots, the final slot, the link
  count and the ejected keys. With depth or checkpoint finality close to the tip that is about
  `(tip - F + V)/N` tallies, about 26 on main with honest votes, instead of one per slot forever. F is local, so no
  validity rule reads a pruned value (`retained_period`, tallies only within the vote window),
  and the journal replays the finalizations, so a restart prunes the same. Evidence against a
  pruned registration must carry its proof; evidence is accepted for `EVIDENCE_EPOCHS` = 7
  epochs after the offence's period (7 days on main), registrations stay in memory for about
  one key period below F.
- **Going to 10 minutes (K = 10):** a network.json change only. It multiplies the
  registrations by 6 (144 per bond and day). It should wait for the PQ+ZK stake suite (AG-1 stake
  suite 2) to make a registration small and cheap to verify. Today's numbers (below) make even one
  hour expensive for non-staking nodes at scale.
- **Decision (2026-11-30):** the public network uses K = 60 only with the compressed PQ+ZK
  stake suite. If that suite is not ready at launch, main starts with **K = 360 (6 hours)**. K = 60
  stays the default for dev and test networks (`docs/mainnet-plan.md`, finality row).
- **Dev activation waits for stake-air.** The dev network verifies OpenVM P2 stake proofs
  (`staking_proofs`), which take 26 to 47 minutes to prove, so hourly registration is impossible
  there. S2a is activated on the dev once stake-air is stake suite 2, with a registration program
  that takes the duty as a public input.

### Registrations proven a day ahead (the light voter proves nothing)

- **Window R = `registration_lead_periods`**, a network parameter. Its default is one epoch of
  periods (24 for K = 60), and never less than the minimum `1 + ceil(60/K)`. Valid values are
  `min ..= 1440/K + min`. A registration for q is accepted in blocks `(q - R)*K <= h < q*K` of
  its registration epoch `E = E(q)` that carry attestations (`h >= E*L + 60`). It is proven
  against E's context: the snapshot, the checkpoint, and `W_elig(E)`. A registration for a period
  in epoch E + 1 must therefore be mined before E ends. `getfinality.registration[].deadline_height`
  gives that last height.
- **One registration per bond and period** holds because a period has one registration epoch.
  The vote nullifier is per (bond, epoch, duty of q), and nothing public links a bond across
  epochs, so the ledger can only refuse a repeated nullifier. If two epochs could register for
  one period, a bond in both snapshots would get two nullifiers, two session keys and twice
  its weight. With one epoch per period a second registration of the bond has the same
  nullifier and is refused, and one on another branch for a different checkpoint is an
  offence (kind 4 evidence: the tag reveals k).
- **Pruning:** future periods are kept until they are voted and then pruned below
  `(F - V)/K - 1`. Up to R periods of future voter sets are held in memory: about 24 x 2.6 KB per
  staker, so 62 MB for 1000 stakers.
- **Wallet:** whenever it is online, the staking daemon proves the registration of every open
  period (one the current epoch registers, at most R periods ahead). A wallet that is online
  only once per epoch covers all of the epoch's periods when that is early in the epoch, before
  the first of them starts. It puts each one in a queue (`<wallet>.registrations`, 0600) with
  its own **random release height**, drawn uniformly and independently between the period's
  first registration height and its deadline. The voting duty releases each registration at its
  height, resubmits until the session key is on chain, and drops it after the deadline.
- **Light voter:** receives the queued registrations (public statements and proofs) together
  with the bundle. It only releases them and signs votes, so it needs no prover, which suits
  1 vCPU and 1 GB. Shipping the queue to the voter is part of the pairing protocol, which is
  not built yet. In the wallet's own daemon, the queue is local.
- **Restore barrier:** a new vote or stake journal skips its current epoch's registrations, as
  it does for attestations. The first epoch after a restore gets no votes.

**Privacy of publishing keys early.** A registration published hours before its period links
nothing by itself:
- each registration has its own session key, vote nullifier, duty and throwaway claim
  (capability, serial and blinding derived per period);
- what it shares with the bond's other registrations of that epoch, the epoch's context and
  the public denomination, it also shares with every other bond of that denomination;
- the session key is only used for votes of its own period.

What could link a bond's periods is **timing and the network path**: releasing a day of one
bond's registrations together (one block, one burst from one IP). The queue prevents that with
independent random release heights, each sent along the Dandelion stem.

Residual leaks, to weigh:
- **Compression at the epoch boundary.** Registrations for the next epoch's periods must be mined
  before the current epoch ends, so their release heights crowd into
  `[now, end of epoch]`. With few stakers, the registrations of one denomination appearing
  there are easier to group.
- **The node that relays them** sees all of a voter's submissions. Use your own node, as for
  `getnotepath`.
- **Count:** a bond that pre-registers shows the same number of registrations as one that does
  not, so nothing leaks there.

If the boundary compression matters, the alternative is to cap R at the periods remaining in the
epoch plus the minimum. That leaves the wallet to prove again early in each epoch, or the voter
covers less than a day. A better long-term fix is letting the proof carry the next epoch's
context (a snapshot taken one epoch earlier). That is a relation change for S2b.

```json
"finality": {
  "version": 1,
  "activation_height": 12345600,
  "checkpoint_interval": 10,
  "key_period_blocks": 60,
  "vote_delay": 1,
  "vote_window": 120,
  "quorum_numerator": 2,
  "quorum_denominator": 3
}
```

`deactivation_height` is optional. Every field except `version` and `activation_height` has the
default shown. The node's hard finality is `max(F_ckpt, tip - finality_depth)` (`hard = max`); the
separate `mode`, `stall_blocks`, `fallback_depth` and `hard` of section 5.7 are S2c fields and do not exist yet.

### Being offline is never an offence

- Only **double votes** and **surround votes** (and, through kind 4 evidence, two registrations
  of one bond and period for different checkpoints) are offences.
- An offline bond simply has no registration, or no vote, in that period. The chain cannot tell
  "offline" from "chose not to vote". The bond's weight stays in the denominator, so a period
  where more than 1/3 of the weight is offline does not finalize, and the depth rule carries on.
- S2a pays no per-vote or per-period reward. The daily checkpoint attestation still earns the
  epoch reward independently of votes. If vote rewards are added later (O5), an offline
  period would earn nothing for that period, and it would still never be slashed.
- In S2a an offence ejects the session key, and does not forfeit the bond (section 2.5).

### Delegated voting: a desktop or phone staker with an always-on voter

The hourly duty is to register a session key once per period and sign about K/N votes per
period. It can run in three places:

1. **The wallet's own staking daemon**, on a machine that is always on.
2. **The staker's own always-on node, or a VPS**, running the same duty with a voter bundle.
3. **A light `z0-voter`** (design requirement; not built yet). It runs on 1 vCPU and at most 1 GB RAM,
   follows recent headers and checkpoints from any node, and does not need the full chain.

**What the voter holds** (the pairing bundle, encrypted by the wallet):
- per bond, the **voting seed** and the **stake secret k** (`VoterBond`), plus the bond opening
  and its membership path for registrations;
- **never the spending key.** With the bundle, someone can vote with your bond's weight, register
  session keys, and equivocate. Equivocation is an offence: in S2a it gets the key ejected, and
  from S2b it forfeits the bond. They cannot move your coins or exit the bond. The exit needs the
  owner key.

**One signer per bond, enforced** (`z0-wallet/src/vote_duty.rs`):
- The session key of period q is derived from the bundle and a random **installation id**
  that each journal creates for itself. The chain accepts one registration per bond and period.
  The duty signs only when the registered key of that period is its own.
- So if the desktop wallet and the voter are both paired, only the one whose registration landed
  votes. The other reports `not registered by this installation` and stays silent. That also
  covers a restore on the same machine.
- Every link is reserved in the vote journal (fsynced, locked) before it is signed. Double and
  surround votes against the journal are refused forever, against every earlier link of the
  same bond, whichever session key signed it (a surround across key periods, section 2.6).
- Copying a journal file to a second machine defeats this, so pairing never transfers a journal.

**What the voting path needs:**
- RPCs `getvotetarget` (or `getfinality.vote_target`), `getvotekeys`, `submitvote` and
  `getfinality`. Nothing else is needed: a header and checkpoint follower that trusts one node
  for these answers is enough for voting. A wrong target from a lying node can cost a vote, but
  cannot cause an offence, because the journal checks every link.
- Peak RAM of the vote-signing path: the whole test process signing with 56 keys peaked at
  **13.9 MB RSS** (3.0 MB baseline). One ML-DSA-87 signature takes 0.7-2.4 ms.

**What the registration proof needs** (once per period):
- the bond opening, k, the voting seed (to authorize the statement), the bond's membership path
  under the epoch's snapshot anchor (`getnotepath` at `E*1440`), and the attestation context
  (`getstakinginfo`);
- a prover for the stake relation. On the dev it is dev-native: no proof, the witness is
  revealed (NOT private).
- With the stake-air circuits (not wired into z0d yet), one attestation proof takes 17-20 s on
  20 CPU threads (0.7-0.8 s on a GPU), peaks at **2.7-2.8 GB RSS**, and is **4.1 MB**. That does
  **not fit a 1 GB voter**. Options: the wallet proves on the desktop and hands
  the voter signed registrations (needs a registration window long enough to prove ahead, i.e. a
  larger R); a prover service that sees only the transport of a stake proof (it learns which
  bond); or a smaller PQ+ZK stake suite.
- **Privacy note:** `getnotepath` tells the queried node which bond is being registered. Ask
  only your own node, as today for attestations.
- **stake-air needs a change:** its attestation program fixes the checkpoint duty as a constant
  (stake-air DESIGN A2), so it cannot prove a registration. The duty must become a public input,
  or registration must become a second program, behind a new stake proof suite.

### Measured costs (i9-13900H, one thread for verification)

| What | Measured |
|---|---|
| ML-DSA-87 vote verification | 0.42-0.66 ms per signature |
| A full block of votes (256 KiB = 56 votes) | 23-37 ms, verified once: pool admission caches the fact, so the block that carries a pooled vote does not verify it again |
| Votes per non-staking node per day | at most 56 per block; with S stakers and N = 10, about 144*S signatures a day (S = 1000: 144k x 0.5 ms ~ 72 s of CPU a day) |
| Registration, stake-air v1 (when wired) | 4.1 MB, 0.39-0.58 s CPU verification each |
| Registrations per day | 24 per bond at K = 60: **98 MB and about 11 s of verification per bond and day** for every node |

So votes cost a non-staking node almost nothing, and **registrations dominate**. With 100 bonds,
hourly registrations under stake-air v1 would add about 9.8 GB of chain and 18 CPU-minutes of
verification per day. The default of one hour is affordable on the dev, where the verifier is
dev-native and nothing is proven. It is affordable on a public network only with a registration
proof well under 100 KB and well under 0.1 s to verify, or with aggregation of registrations.
That makes the PQ+ZK stake suite and proof compression a prerequisite for public hourly keys.
**This is a project decision:** hourly keys plus a compressed stake suite before release, or a
longer K (for example 360 = 6 h) at release.

### Node and network

- `apply_finality`: the node finalizes `max(F_ckpt, tip - finality_depth)` after every block and
  on replay.
- **Fork choice:** blocks never go below the final height; then the highest justified checkpoint
  wins, then the most work. Justification is known only after connecting a branch. So a side
  branch with more work, or one that carries votes, is connected on trial and kept only if
  `(justified slot, score)` beats the old tip's.
- **Vote pool:** holds single votes, admitted by `Ledger::check_vote`, at most 2400. A key with a
  second link for the same target slot is refused. Templates merge each link's votes into one
  batch.
- **Gossip:** a vote is a kind 5 stake transaction with one entry, relayed in the existing
  `NewStemStake` / `NewStake` messages with a short Dandelion embargo: 3 s + Exp(2 s), at most
  10 s. Vote evidence (kind 6) is fluffed at once. There are no separate vote messages.
- **RPC:** `getfinality`, `getcheckpoint`, `getvotekeys`, `getvotetarget`, `submitvote` and
  `submitvoteevidence`, plus `getinfo.finality`. Registrations go through `submitattestation`.

### Tests (S2a)

- **Ledger (`z0-ledger/tests/finality.rs`, 8 tests):** quorum boundary; skipped slots;
  direct-child finality; refusals; deduplication by message; double and surround votes on chain
  and as evidence (also from another branch); a reorg; the v4/v5 digest with a journal restart;
  hourly periods. The hourly-periods test covers the registration window, a duplicate
  registration, no claim, period-241 keys only, an offline bond still reaching quorum, and
  pruning.
- **Node (`z0-node/tests/finality.rs`):** RPC registrations and votes merged into one batch;
  checkpoint finality ahead of depth; a heavier branch with less justification stays a side
  branch; a fork below the final checkpoint is refused; a stall falls back to depth; votes
  resume with the next period's keys; evidence ejects a key; a restart replays the same state.
- **Wallet (`z0-wallet/tests/vote_duty.rs`):** the journal refuses double and surround votes
  across restarts, also a surround across its own key change; two installations with one
  bundle never both vote.
- **Pruning (`z0-ledger/tests/finality.rs`, `vote_state_stays_bounded_over_a_long_run`):** 27
  key periods of votes keep at most 20 tallies and only the open periods' voter sets; a journal
  restart gives the same state; a reorg above the final height votes again; evidence against a
  pruned registration inside the window is accepted with its proof.
- **Cross-period surround (`z0-ledger/tests/forfeit.rs`):** accepted on chain as two keys,
  proven by evidence with both named registrations (on the branch or with carried proofs);
  refused for two bonds, for links that do not surround, and for unnamed registrations.
- **Daemon against z0d (`z0-node/tests/finality_daemon.rs`):** a wallet stakes; its daemon
  proves the epoch's registrations ahead into the queue in one step; they are released at
  different heights; the daemon votes; checkpoints become final. A second installation of the
  same keys does not vote.
- **Ledger, R = 24:** a registration a day ahead (for the next epoch's period 264, from period
  241) is accepted, one for period 266 is refused, a second one for 264 is refused, and future
  voter sets survive pruning. A bond that is eligible in epochs 10 and 11 gets one key for
  period 266 (from epoch 11 only), and over many parameter sets every period takes
  registrations from exactly one epoch.
- **P2P (`z0-node/tests/finality_p2p.rs`):** three z0d nodes over the encrypted transport,
  N = 1, one voter per node. Votes go along the Dandelion stem to the outbound peer, then they
  are fluffed. Checkpoints are final two blocks behind the tip on all three nodes. Then C (1/3)
  is partitioned off. A and B keep finalizing, while C cannot finalize its longer branch. After
  the partition heals, C switches to the justified branch and agrees on finality.
- **Not covered yet:** censoring miners; more than three nodes; the activation on the running
  dev network (it waits for stake suite 2).

### Deviations from section 5.7 (activation on a dev network)

- Step 3 changes: period q's voters are its **registrations**, so voting can start only after
  stakers register for the first period. Registrations open at `activation_height - R*K`, and
  daemons register by themselves once `getfinality.enabled` is true.
- **Every node must upgrade before `activation_height - R*K`.** From then on, older nodes refuse
  registrations, and they would fork off.

---

## 1. Goals and threat model

### 1.1 Goals

1. **Objective finality.** Any node can verify from chain data that a block is final. A node
   never reorganizes below a final block.
2. **Fast confirmations.** Move from 20 blocks toward 1-2 blocks, and later to seconds (Aegis).
3. **Private stakers.** Votes must not reveal which bond voted, and must not link one bond's
   activity across key periods. Amounts are public only as the fixed denominations (D6, D11).
4. **Post-quantum.** Only ML-DSA-87 signatures, SHA3 hashing and STARK proofs. No BLS, no
   pairings and no elliptic-curve VRF. This also respects the architecture's ban on
   "newVRF/aggregatekey/weakersecurity" (APX-F:2312, cited in staking-proposal.md section 1b).
5. **Permissionless merged mining.** A miner needs no bond, no signer-approved template and no
   stake signature to produce a valid block (roadmap principle; `docs/parent-chains.md`).
6. **Live without stakers.** Finality may stall, but the chain, payments and anchors keep working.
7. **No weaker fallback.** A stall only delays finality. It never turns privacy off (APX-F:2312
   forbids a "transparent fallback").

### 1.2 Threats

| Threat | Without this design | With it |
|---|---|---|
| **PoW reorg** (a hashrate majority in one or more families) | Any reorg up to 20 blocks deep. Deeper ones are refused locally, but nodes can disagree. | Nothing reorganizes below the last final checkpoint, unless >= 1/3 of the stake commits a slashable offence. Reorgs above it are still PoW. |
| **Long-range attack** (old keys from bonds that have exited) | n/a | Votes count only inside a chain that contains their registrations and targets, and that chain must still win on work against synced nodes, who refuse anything below their final checkpoint. Fresh nodes follow work, the same as today (section 2.4). |
| **Nothing-at-stake** (voting on both forks) | n/a | Two votes by one session key for the same target slot, or a surround vote (section 2.6), are evidence. The session key is ejected; no coins are taken at launch. |
| **Stake-majority attack** (>= 2/3 colluding) | n/a | They can finalize a minority-work branch. This power is new, and it is the main reason S2 needs an explicit go-live decision (D14). |
| **Finality stall** (>= 1/3 offline or censoring) | n/a | Finality falls back to the depth rule. Payments and anchors keep working (section 2.7). |
| **Miner censorship of votes** | n/a | Votes are accepted for a whole vote window. Anyone can include them, across three PoW families. Censoring only delays finality. |
| **Deanonymizing stakers** (votes or network metadata linking bonds and epochs) | S1 attestations: one proof per bond per day, and the proofs are not ZK yet (P2) | A session key is linkable only within its key period, and never to a bond. Gossip goes through a stem relay. Proof bytes stay a dev caveat until the ZK parameters exist (section 1.3). |
| **Quantum adversary** | n/a | ML-DSA-87 votes and STARK proofs throughout. The suite ids from AG-1 allow later rotation (section 5.3). |
| **Grinding** | n/a | There is nothing to grind: checkpoint heights are fixed, there is no leader and no lottery (staking-proposal section 6.3). |

### 1.3 Honest caveats carried over

- The P2 stake proofs (OpenVM v2.1.0, 100-bit dev parameters) are **not zero-knowledge**. Until
  the ZK/PQ128 parameter set exists, a registration's proof bytes may leak which bond made it.
  S2a is therefore a dev mechanism, not a privacy claim.
- Stake concentration cannot be measured privately (staking-proposal section 6.4). The 2/3 rule cannot
  tell whether one person holds 2/3 of the stake.

---

## 2. The mechanism

### 2.1 Words used

| Term | Meaning |
|---|---|
| Epoch e | Heights `[e*L, (e+1)*L)` with L = 1440 (D3, unchanged). Rewards, `B_e` and `W_elig(e)` stay per epoch. |
| Checkpoint interval N | A checkpoint is every block at a height that is a multiple of N. Its slot number is `s = height / N`. |
| Checkpoint C_s | The block at height s*N on the voter's chain, named by its block id. |
| Key period | The lifetime of one session key: K = `key_period_blocks` blocks (default 60 = one hour; "S2a as built"). |
| Registration | A stake proof that publishes a session key for a coming key period: an attestation with the session-key duty of that period, no claim ("S2a as built"). |
| Vote (link) | A session-key signature on `source -> target`: two checkpoints with source slot < target slot. |
| Justified | Genesis or the activation root, or a target that has a >= 2/3 link from a justified source. |
| Final | A justified checkpoint J whose direct child slot J+1 is justified by a link `J -> J+1`. |

### 2.2 Who may vote, and with what weight

**[proposal]** These are the S2a rules.
- The voter set for key period p is the set of session keys registered during period p - 1 on
  this chain.
  - In S2a, p is an epoch. The registration is the existing attestation of epoch p - 1, which
    already carries `session_public_key`, `denomination` and a vote nullifier
    (`AttestationStatement`, `z0-stake/src/attest.rs`).
  - So **S2a needs no new guest and no new pin.** The key set is fixed when period p starts. Every
    session key gets a public index in registration order.
- The weight of a key is its registration's public denomination D (1k / 10k / 100k Z0).
  - Weight is therefore public and exact. No hidden amounts are summed, and no new aggregation
    primitive is needed. This is the "denomination-based count" choice.
  - It reveals nothing new: D is already public per attestation (D11).
- **The denominator is `W_elig(p - 1)`**, the full eligible weight of the epoch whose bonds could
  register. This matches the architecture's "full quorum denominator" (APX-F:2312).
  - Bonds that unlock at the boundary may still vote in period p. They are locked until
    unlock + 7 (P1 exit rule), so they can still be forfeited.
  - Bonds that activate in period p start voting in p + 1.
- **Quorum:** a link is supermajority when `3 * Sum D(distinct keys voting it) >= 2 * W_elig(p - 1)`.
  Each key counts once per link.
- Slashed keys (section 2.5) count in the denominator but cannot vote. Their weight is simply lost, the
  same as for unearned rewards.

### 2.3 What a vote is, and how it is cast

**The vote message** [proposal] is signed with ML-DSA-87 (FIPS 204 pure mode) under the context
string `z0 finality vote v1`:

```
m = H("z0.finality.vote.v1", chain_id, key_period p,
      source_slot, source_id, target_slot, target_id)
```

- `source_id` and `target_id` are the existing checkpoint ids
  `H("z0.ledger.checkpoint.v1", chain, slot, block_id(slot*N), block_id((slot-1)*N))`
  (`stake.rs:555`, extended from epochs to slots). Because the id chains the previous checkpoint
  block, a vote names a branch, not only a height.

**Honest voter rule** (enforced by the staking daemon, section 5.6):
1. Wait until block C_t has **vote delay d** confirmations (d = 1 in S2a, 0-1 in S2c).
2. Vote `J -> C_t`, where J is the highest justified checkpoint on the node's chain. C_t must
   descend from J and from the node's latest final checkpoint.
3. **Never** sign two different targets for the same target slot.
4. **Never** sign a link that surrounds, or is surrounded by, one of its own earlier links in the
   period (`s1 < s2 < t2 < t1`).
5. Rules 3 and 4 are checked against the durable anti-double-sign journal **before** signing.

A small d does not risk slashing. An honest voter signs once per slot, so a fork near the tip at
most splits honest votes for that slot, which costs liveness for that slot only.

**On chain** [proposal], a new stake kind `5 VoteBatch` carries:
- the header: `key_period, source_slot, source_id, target_slot, target_id`, 144 bytes;
- the entries: `(key_index u32, signature 4627 B)*`, sorted by key index with no duplicates.

Miners build batches from gossiped single votes (section 5.5). The ledger:
- checks each signature against the registered key;
- checks that both checkpoints are on this branch and that the source is justified on this
  branch;
- ignores (does not reject) keys that already voted the same link;
- keeps, per branch, each key's links in the current and previous period, for the
  double-vote and surround checks against its own chain.

**The certificate is the chain.** There is no separate certificate object. A link is
supermajority on a chain when the vote batches included on that chain add up to the quorum.
`getcheckpoint` (section 5.4) assembles them for clients and light verifiers.

**Vote window** [proposal]: votes for target slot t are valid in blocks at heights
`t*N + d ... t*N + V` with V = 120 blocks in S2a. This is generous against censorship and bounds
the state. In S2c, V shrinks to about 30.

### 2.4 Fork choice: PoW blocks under stake finality

PoW produces the blocks, a stake vote finalizes checkpoints, and the PoW chain must respect the
finalized point. The finality layer lives inside the PoW blocks. **[proposal]** A node's best chain is chosen as follows:

1. **Never below final.** Candidates must contain the node's latest final checkpoint F. The
   current dev rule already refuses blocks and reorgs at or below `finalized_height`
   (`Ledger::finalize`, `lib.rs:703`; `p2p.rs` `BelowFinality`). Only the source of F changes.
2. **Prefer the highest justified checkpoint.** Among the candidates, take those whose highest
   justified checkpoint has the largest slot, so the chain grows from the latest justified
   checkpoint. It stops a justified checkpoint from being
   reorged away by slightly more work, which would waste a round and invite honest vote splits.
   It is a new place where stake overrides work, so it is open question O2.
3. **Then most work:** the existing geometric-mean rule over the three families
   (`docs/parent-chains.md` "Fork choice"; `z0-mining/src/chain.rs` `cumulative_work`). Ties keep
   the tip.

Finality is applied when the block that completes the quorum for `J -> J+1` connects. J becomes
final and `Ledger::finalize(height(J))` is called. Finalization is permanent; it is never undone
on a reorg. Justification state, by contrast, is per branch and reverts with blocks.

**What miners must do:** nothing new. A template may include vote batches (stake section, like
attestations today), and the existing rules reject blocks below finality. No block needs a vote,
so a miner with no connection to stakers still mines valid blocks.

**Fresh nodes** sync by work, as today, and recompute finality from the votes inside the chain
they sync. Checkpoints therefore protect *synced* nodes from deep reorgs. They do not add a
weak-subjectivity requirement for fresh nodes, and they also do not protect a fresh node from a
heavier, fully fabricated history. That is the same as today's PoW, and the same reasoning as
staking-proposal section 6.1 (which needs review). Optional release checkpoints (assumevalid-style) are
open question O9.

**Conflicting finality alarm:** a node that sees valid supermajority evidence for a checkpoint
that conflicts with its own final one, for example a peer offering a chain whose votes finalize
a different block, stops advancing finality, logs a loud alarm and reports `conflict` in
`getfinality`. Such evidence implies that >= 1/3 of the stake committed an offence, or the
boundary gap of section 2.6. Operators then intervene. This is how Bitcoin-style nodes treat
invalid-chain alerts.

As built (`crates/z0-node/src/conflict.rs`): z0d reads the vote batches of every block it is
offered, also those it refuses. A link whose source or target is at or below its final slot
with another checkpoint id, or whose target slot is justified on its branch with another id,
is verified against the node's voter set of that period; once its weight is a quorum the alarm
is raised. A slot justified with two ids on its own branch (after a reorganization) raises it
too. The node then holds back every block and template, finalizes nothing more and keeps its
first final checkpoint. The alarm is written to `finality-conflict.json` in the data directory,
survives restarts, and is shown in `getfinality.conflict` (`mode: conflict`),
`getstallreport.finality_conflict` and `z0d status`. Operator steps: `docs/deployment.md` 5d.
Limits: the other side's votes count only with this node's voter set (registrations made
before the fork), and the justified history of its own branch is kept in memory only.

### 2.5 Punishing equivocation

**Offences** (by one session key, within its key period):
- **Double vote:** two links with the same target slot and different target ids.
- **Surround:** two links (s1 -> t1) and (s2 -> t2) with s1 < s2 < t2 < t1. Also by two keys of
  one bond in different periods; provable only when registrations name their bond (section 2.6).
- **Registration equivocation:** two registrations for one period by one bond. These carry the
  same vote nullifier, which the existing tag `t = a + c*k` already catches by revealing k,
  provided the challenge c includes the session key (S2b statement v3, question C4).

ML-DSA signing is randomized (hedged), so two signatures on the same message differ. Evidence and
deduplication therefore compare **messages**, never signature bytes.

**Evidence** is a new stake kind `6 VoteEvidence`: two signed vote messages plus the key's
registration (statement and proof, so that a registration from another branch can be checked
with its own context, like kind 4 today). Anyone may submit it, and it is fluffed at once.
It is accepted for U = 7 epochs after the offence (D5).

**Effects:**

| | S2a (dev) | S2b onwards |
|---|---|---|
| Session key | Ejected: its later votes are ignored on this branch. | Same. |
| Its weight | Stays in the denominator and cannot vote. | Same. |
| The bond | **Kept** at launch: `bond_forfeit` is off on main, test and dev, registrations stay unlinkable, and the bond registers a new key for the next period. The rule below is built and tested for a later, reviewed activation. With `bond_forfeit` a registration names its bond: its checkpoint id is the bond's exit tag and its ended root is pinned to that tag (one pair `(T-1, T+1)`), so the stake proof shows the tag without a circuit change. Evidence slashes the tag: no unbond request, exit, attestation or registration ever again, and its weight leaves W_elig from the epoch after the evidence. The cost: a bond's registrations are linkable to each other and to its unbond request and exit. | **Forfeited.** Statement v3 publishes a *slash handle* `h_p = H("z0.slash.v1", chain, k, p)` with each registration. Evidence puts `h_p` in a public slashed set. Every later registration proves in ZK that the bond's handles for the last U periods are not in that set. The exit proof does the same for every period of the term (at most 360). A slashed bond can never register again and never exit. |
| Its claims | Unmatured claims are not voided (staking-proposal P4 open question 3). | Same, until claim voiding is designed. |

Handles are pseudo-random per period, so the ledger cannot link two handles of an honest bond.
Proving that a handle is not in a sorted Merkle set costs two depth-~20 paths per period: about
7 x 2 x 20 hashes in a registration, and up to 360 x 2 x 20 in an exit (estimate: under a minute
in the dedicated Keccak AIR at about 12.7 ms per permutation).

**Downtime** is never slashed (D8): offline only means no vote (and, if vote rewards are ever added, no reward) for that period. From S2b it may lower the next claim (open question O5).

### 2.6 Safety argument, and the one gap

**Claim** (accountable safety): suppose two conflicting checkpoints
are both final. Then keys holding >= 1/3 of some period's denominator have committed a double
vote or a surround.

**Sketch:** finalizing X needs a supermajority link `X -> X+1`, and Y needs a chain of
supermajority links from a justified root. Any two quorums of >= 2/3 overlap in >= 1/3. The overlapping
voters must have voted both a conflicting pair at one target slot and a
surrounding pair. **Inside one key period every vote of a bond uses the same session key**, so
the offence is visible as two messages signed by one key, and it is slashable.

**The gap: key-period boundaries.** A link belongs to the period of its target slot, and its
source can be any justified slot. So the outer link of a surround can be in a later period than
the inner one: `X -> X+1` signed with a bond's period-p key, `s -> t` with `s < X` and `t` in
period p+1 or later signed with the same bond's later key. A double vote has one target slot,
hence one period and one key, so only surrounds cross. Nothing in the rules prevents such a
pair: the vote window and the period bind the target only.

**It cannot split the chain with less stake.** The argument above does not change: two
conflicting final checkpoints still need bonds holding >= 1/3 of the denominators to sign both
links of an offending pair. A cross-period pair is one bond signing twice, so it is part of that
1/3, not a way around it. What it changes is accountability: two unnamed registrations cannot be
tied to one bond, so the offence is real but not provable on chain. Ejection comes after the
fact in any case, so a split is prevented only by honest stake never signing such pairs. Before
this change an honest voter could: after a reorg to a branch with a lower justified checkpoint,
its next period's key would sign the honest target from that lower source, and the journal
compared links of one key only.

**As built (2026-12-07):**
- **Wallet.** The vote journal compares a new link with every earlier link of the same bond,
  whichever session key signed it (`VoteJournal::reserve_for`, records carry a local bond id),
  across restarts. An honest voter never signs a cross-period surround, so the honest 2/3 never
  contributes to one.
- **Ledger.** Kind 6 evidence may carry two registrations, one per key. It is accepted when the
  two links are of different periods and one surrounds the other, both signatures and both
  registrations check (a carried proof for each one that is not on the branch), and both
  registrations name the same bond, which they do only with `bond_forfeit`. Both keys and every
  key the bond registered for the earlier period or later are ejected, and the bond is forfeited.
  A pair from two bonds, a pair that is not a surround, or unnamed registrations are refused
  (`NotAnOffence`).
- **At launch** (`bond_forfeit` off on main, test and dev) registrations are unlinkable, so a
  cross-period surround stays unprovable. Proving it needs a public link between a bond's keys,
  and the only one the current proofs allow is the bond's exit tag, which links all of a bond's
  registrations, its unbond request and its exit. The owner chose
  unlinkable registrations; that costs the proof of this one offence, not safety. Turning
  `bond_forfeit` on gives both the proof and the forfeiture.
- **The handover lock is not enough.** A lock taken when the period-(p+1) registration is mined
  is up to R periods old (registrations are proven a day ahead), so the inner link's source can
  be far above it and the outer link can still go below that source. Unlinkable detection needs
  the S2b slash handle, with each registration proving its bond's handle of the previous period
  and that key's last link (question C1).

**Alternative considered: one ZK proof per vote**, with no session keys. Each vote is a stake
proof over the bond set with a per-(epoch, slot) duty, `duty_id = H("checkpoint-slot", s)`. The
existing vote nullifier and tag `t = a + c*k` then reveal k for a same-slot double vote. Votes
are fully unlinkable, even within a period. But surround votes are then **never** detectable,
because a bond's votes for different slots cannot be linked. So accountable safety only covers
double votes, and the cost is a proof per bond per slot (section 3, section 4). I recommend against it as the
main path (open question O1). It stays possible for one special use: a "privacy-max" duty where
latency does not matter.

### 2.7 Without a quorum: falling back to depth finality

The node keeps two heights:
- `F_ckpt`: the height of the latest final checkpoint (from votes, global, verifiable);
- `F_depth`: `tip - finality_depth`, the existing dev rule (local).

| Stage | Hard finality, used for reorg refusal and anchors |
|---|---|
| Today | `F_depth` |
| S2a, S2b | `max(F_ckpt, F_depth)`. Checkpoints can only make finality *earlier*. The depth rule still caps exposure at 20 blocks. |
| S2c | `F_ckpt` normally. If `tip - F_ckpt > stall_blocks` (proposal: 10), the node enters **fallback**: `max(F_ckpt, tip - fallback_depth)` with `fallback_depth` = 20, and `getfinality` reports `fallback`. Votes resuming end the fallback on their own. |

- Anchors keep using the hard finality height (`is_eligible_anchor_at`, `lib.rs:505`), so
  payments never stop during a stall.
- `anchor_window` (720) already covers `fallback_depth + payment_window + proving time`.
- A depth-finalized branch can conflict with later votes. This only happens if 2/3 of the stake
  was on a branch this node saw lose by more than `fallback_depth` blocks. Then the conflict
  alarm (section 2.4) fires; the node does not silently switch.

There is no "inactivity leak" and no shrinking denominator. The ledger cannot tell which bonds
are offline, only how much weight registered. Using registered weight as the denominator would
weaken the architecture's full-denominator rule (open question O3).

---

## 3. Timing

### 3.1 What sets the latency

Take a payment in block b. Let `c = ceil(b/N)*N` be the next checkpoint and `i` the inclusion delay
(1 block: votes cast after block h arrives land in h + 1).
- c is justified when the link `J -> c` reaches quorum, at about `c + d + i`.
- c (and so b) is final when `c -> c+N` reaches quorum, at about `c + N + d + i`.

Blocks after b until final: `(c - b) + N + d + i`. That is **worst `2N + d`** and **average
`1.5N + d + 0.5`** (with i = 1).

| N | d | Average | Worst | Notes |
|---|---|---|---|---|
| 60 | 1 | 92 | 121 | worse than today's depth rule |
| 10 | 1 | 16.5 | 21 | S2a start: comparable to depth 20 |
| 5 | 1 | 9 | 11 | |
| 2 | 1 | 4.5 | 5 | |
| 1 | 1 | 3 | 3 | |
| 1 | 0 | 2 | 2 | S2c target: b is final once b + 2 is mined, about 2 minutes |

With session-key votes, signing takes milliseconds. Votes propagate in about 1-3 s through the
stem (section 5.5). So **N = 1 works from S2a on the dev**. The limit is data per block (section 4), not proof
time.

### 3.2 Where proof time does matter

Each bond makes one registration proof per key period, and it must land inside the registration
window: the first half of the period, as the daemon does today.

| Proof regime | Registration proof | Smallest sensible key period K | CPU per bond per day | What it buys |
|---|---|---|---|---|
| Today (OpenVM, P2 measured) | 26-47 min wall, ~3 CPU-h, 56 MB | 1 epoch (1440 blocks, 24 h) | ~3 CPU-h | S2a works, but the linkage window is a full day. |
| M7 dedicated AIRs, CPU (~12-20 s, 30-75 s after PQ/ZK hardening) | ~20-75 s, 150-400 KB compressed | 60 blocks (1 h) | 24 x 20-75 s = 8-30 min | The linkage window falls to 1 h. Bonds join within an hour of activation. |
| M7 on GPU (target: seconds) | ~1-5 s | 10 blocks | 144 x 1-5 s = 2.4-12 min | Linkage window of 10 min. Affordable vote aggregation (section 4.2). |

**For comparison, ZK per vote** (the alternative in section 2.6):

| Regime | Per vote | Smallest N | Prover load per bond per day |
|---|---|---|---|
| Today | 26-47 min | >= 60 (worse than depth) | 72 CPU-h at N = 60, which is not feasible |
| M7 CPU | 20-75 s | ~10 | 48 min - 3 h |
| GPU | ~2 s | 1-2 | ~48 min |

On top of that, each vote is n x 150-400 KB per slot on chain, so ZK-per-vote also needs
recursion before it scales. This is why the design uses session keys.

### 3.3 The path from 20 blocks to 1-2

1. **S2a, today's proofs.** Start with N = 10 and d = 1 (average 16.5 blocks; the depth rule caps
   it at 20) to prove the mechanism. Then run N = 1 on the dev, which has only a handful of bonds:
   2-3 blocks.
2. **S2b, fast circuits.** Key periods of 1 h (CPU) or 10 min (GPU). Vote aggregation (section 4.2) lets
   N = 1-2 scale to thousands of bonds, with aggregation adding about 1 block: 3-4 blocks.
3. **S2c.** Checkpoints are the hard finality, with N = 1 and d = 0-1: **2-3 blocks** (2-3
   minutes). Anchors become eligible just as fast, so received funds are spendable after about
   2-3 blocks instead of 20+. The attestation start offset (`ATTESTATION_START_OFFSET = 60`,
   `stake.rs`) can drop to about 5.
4. **Faster than one block** needs something other than checkpoints, because a checkpoint is a
   block. That is Aegis (section 3.4).

### 3.4 What seconds need (the Aegis path)

Aegis lets stakers **lock a payment's input nullifiers** before any block, so that nodes refuse
conflicting spends. Built on this design:
- **The duty:** `lock:<period>` (staking-proposal section 2.3). The same session keys sign
  `lock(period, payment_id, nullifiers)`. Signing two different payments for one nullifier is
  equivocation and is slashed through the same evidence kind. No proof per lock, so it takes
  milliseconds.
- **Quorum:** 2/3 of the period's weight, collected by gossip within seconds. A lock certificate
  is the set of signatures, or an aggregate of them.
- **Consensus rule:** a block may not include a payment that spends a nullifier locked for a
  different payment. This needs a time-ordering rule for locks against blocks; that is Aegis's own
  design work.
- **Instant spendability:** the outputs of a locked, unmined payment must be spendable. The
  payment relation today requires a final anchor, so this needs a relation change (chained
  spends against a lock-certified commitment). That means a new payment pin, with sign-off.
- **Prerequisites:** fast proofs (a payment proven in seconds, otherwise "instant" does not
  matter), aggregation of lock signatures, a low-latency vote/lock gossip path (section 5.5), and the
  handover lock (C1).

---

## 4. Data and cost

### 4.1 Raw signature votes

| Item | Size |
|---|---|
| Session public key (ML-DSA-87) | 2592 B, once per bond per key period, already inside the registration statement |
| One vote entry | 4 B key index + 4627 B signature = **4631 B** |
| Batch header | 144 B per link per block |
| Votes per checkpoint | one per registered key. With n registered bonds, n votes. |
| Registration proof | today 56 MB (P2); M7 compressed 150-400 KB (estimate) |

**Bonds that fit in a vote budget.** As a proposal, cap raw votes at **256 KB per block**
(`MAX_BLOCK_VOTE_BYTES`), separate from payments. That is about 55 votes per block.

| n bonds | Bytes per slot | Smallest N under 256 KB/block | Chain growth per day from votes |
|---|---|---|---|
| 10 (dev) | 46 KB | 1 | 67 MB at N = 1 |
| 100 | 463 KB | 2 | 333 MB at N = 2 |
| 1,000 | 4.6 MB | 18 | 370 MB at N = 18 |
| 10,000 | 46 MB | 180 | needs aggregation |

For scale, a single dev payment proof today is 56-130 MB, and each S1 attestation is 56 MB per
bond per day. So votes are not the cost problem for the dev; registrations are (staking-proposal
section 7 gate).

The bond count follows from the denominations. Twenty million Z0 staked is 200 bonds at 100k
each, but 20,000 if everyone uses 1k bonds. Larger denominations keep votes cheap. The wallet
should suggest the largest denomination that fits.

### 4.2 Aggregation options (S2b)

1. **STARK aggregate of signatures.** Any node, typically a miner or a staker with a GPU, proves:
   "these m ML-DSA-87 signatures verify under keys `idx_1..m` of the period's key root, on this
   link". The output is the link, a signer bitmap (n/8 bytes) and the weight.
   - This is not an aggregate *key*, so it respects APX-F:2312.
   - It is the "ML-DSA-87 aggregated in a STARK" idea.
   - **Cost estimate:** a verification takes about 290 Keccak permutations, mostly ExpandA. The
     matrix A depends only on the public key. So the aggregator proves `A_i = ExpandA(rho_i)` once
     per key per period, and each vote then costs a few permutations plus the NTT work.
   - Estimate per vote: ~0.1-0.3 s CPU, ~10x less on GPU. That is minutes on CPU or seconds on GPU
     for 1000 votes, delivered one block late.
   - On chain: about 150-400 KB + n/8 bytes per link, whatever m is. Verifying it takes
     milliseconds.
   - The aggregate must bind the full statement before the first challenge (R1 rules).
2. **Recursion over per-vote ZK proofs:** only if per-vote ZK is chosen (O1).
3. **Committee sampling**: rejected for now. A private, ungrindable lottery is a VRF
   in all but name (APX-F:2312), and miners could grind its public randomness (section 6.3 of the
   proposal). See question C6.

Aggregation is **permissionless**: anyone may submit an aggregate, and raw votes stay valid
beside it. The ledger counts each key once per link, whichever form carried it.

### 4.3 Verifier cost per block

| Item | Today's tooling | Target |
|---|---|---|
| Raw vote verification | ML-DSA-87 native verify, about 0.1-0.5 ms each (estimate; measure in S2a). 55 votes ~ 5-30 ms per block. | Same |
| Aggregate | n/a | ~ms per link |
| Registrations | 3.9-5.0 s per proof (P2). With n bonds, n per day: 100 bonds is about 0.3 s per block on average. | 0.06-0.2 s per proof (M7 measured verify range) |
| Evidence | rare; two signatures plus one registration proof | same |
| Finality state | per-key link sets for two periods (bounded by n x V links), justification per slot | same |

Replay cost: a full re-verification of the chain adds the vote signatures. That is negligible
next to the payment and stake proofs (the P2 replay of three stake proofs took 147 s).

---

## 5. Ledger and network changes

### 5.1 New stake kinds and fields

| Kind | Content | When |
|---|---|---|
| 5 `VoteBatch` | header (period, source slot/id, target slot/id) + `(key_index, sig)*`. Reference height 0. | S2a |
| 6 `VoteEvidence` | two vote messages + signatures + the key's registration (statement, proof, branch context fields) | S2a |
| 7 `VoteAggregate` | link header + signer bitmap + aggregate proof | S2b |
| 3 `Attestation` (statement **v3**) | adds the slash handle `h_p`, the handover lock (ledger-derived input), the session key inside the tag challenge, and a claim-less variant for sub-epoch key periods | S2b, new stake guest and pin |
| all `StakeTx` | `proof_suite: u16` (AG-1, section 5.3) | S2a |

Encoding stays as today (`stake.rs` header comment): a body without new kinds hashes and journals
exactly as before. `block_id_full` and `body_root_full` append the kind, statement and proof
digests, so the new kinds are bound automatically.

### 5.2 Consensus rules (S2a)

1. **Key registry per branch:** the attestations accepted in epoch p - 1 define keys `0..n` of
   period p, in block order. Indices are fixed when the period starts.
2. **VoteBatch:**
   - its period must equal the period of the target block;
   - both checkpoints must be on this branch, and the source must be justified on this branch;
   - source slot < target slot, and the target must descend from the source (implied by being on
     the branch);
   - the block must be inside the vote window;
   - each signature must verify;
   - each key must not be ejected;
   - a key that already voted this exact link on this branch is skipped (not an error);
   - a key whose link would be a double or surround vote **against its own on-chain links**
     makes the block invalid. Miners must filter these; the pool refuses them.
3. **Justification and finality** are updated after each block, in slot order, using the 2/3
   integer rule (section 2.2). A newly final checkpoint calls `finalize`.
4. **VoteEvidence:** two messages signed by one registered key that form a double or surround
   vote. The key is ejected from now on, and in S2b onwards `h_p` joins the slashed set. Evidence
   also covers offences that happened entirely on other branches: the registration travels with
   it, the same as kind 4.
5. **Per-block limits:** `MAX_BLOCK_VOTE_BYTES = 256 KiB`, `MAX_BLOCK_VOTE_EVIDENCE = 16`.
6. **`state_digest` v5** adds: the key registries of two periods, the ejected keys, the per-key
   link sets, the justified and final checkpoints, and per-slot tallies. Like v3 -> v4, this
   invalidates old `DurableLedger` journals, but not z0d's block store, which replays blocks.

### 5.3 Proof-suite and signature-suite ids (AG-1)

- **`StakeTx.proof_suite: u16`**, the same as `PaymentTx.proof_suite` (`lib.rs:106`), hashed into
  the block id. In network.json, `stake_suites` mirrors `payment_suites` (`params.rs`): each entry
  has a suite id, kind (`openvm-stake-v1`, `stake-air-v3`, ...), pinned key digest, program commit
  or `params_id`, and activation/sunset heights.
  - Suite 1 is the dev-native verifier of dev networks (the OpenVM `staking_proofs` pins it
    once held are no longer supported).
  - The S2b guests register as suite 2 at height H with an overlap window, so registrations
    proven before H still land.
- **`sig_suite: u8`** in the VoteBatch header and in registrations:
  - 1 = ML-DSA-87 pure, context `z0 finality vote v1`.
  - A new signature scheme (say, after an ML-DSA break) becomes suite 2, registered with fresh
    session keys at a period boundary.
  - Because session keys live one period, a signature rotation needs **no migration**: the next
    period's registrations simply use the new suite. This is the main agility win of session keys.
- **`finality_version`** in network.json `finality` (section 5.7) selects the rule set: checkpoint finality v1, later the
  handover lock.

### 5.4 RPC

| Method | Returns |
|---|---|
| `getfinality` | `{mode: depth \| checkpoint \| fallback \| conflict, finalized_height, finalized_checkpoint {slot, height, block_id}, justified {slot, height}, f_ckpt, f_depth, current_slot, key_period, registered_weight, denominator, recent: [{slot, target, weight, count, quorum}]}` |
| `getcheckpoint {slot \| height}` | The checkpoint id, the link votes on the active chain (block heights, key indices, weight) and its status. This is the "certificate" for light clients. |
| `getvotekeys {period}` | The registered session keys (index, denomination, registration height). |
| `submitvote {vote}` | Admission plus relay through the stem. Used by the staking daemon. |
| `submitvoteevidence {evidence}` | Admission plus immediate fluff. |
| changed: `getinfo`, `getstakinginfo` | `finality_source` and a `finality` summary. **`finalized_height` keeps its meaning** (the hard finality height), so wallets, the explorer (`explorer.rs` `final`) and the exchange RPC need no change. |

### 5.5 P2P vote gossip

- **New messages** inside the encrypted channel: `Msg::NewStemVote` and `Msg::NewVote` (a single
  signed vote), plus `Msg::NewVoteEvidence`. Every hop admits before relaying, as for stake
  transactions today (`p2p.rs`, `Node::submit_stake`).
- **Why origin hiding is needed:** a session key is a pseudonym that votes every slot. If its
  votes always enter the network from the same IP, the IP links the key to the node for the whole
  period. The next period's key, voting from the same IP, then **links periods**, which defeats
  the point.
- **Dandelion++ stem, with a fast profile** [proposal]:
  - the same relay choice as payments (`dandelion.rs`: an outbound stem relay, fluff probability
    0.1);
  - but a vote embargo of 3 s + Exp(mean 2 s), capped at 10 s, instead of the payment embargo of 15 s + Exp(3 s);
  - a stem of about 10 hops adds about 1 s, which fits inside a 60 s slot.
  - Registrations use the normal (slow) payment profile, as today.
- **Also recommended:** the daemon adds a random 0-5 s delay before submitting; staking nodes run
  behind Tor (`--proxy`, an onion service) as `docs/privacy.md` describes; and a node relays
  votes of all keys alike (no per-key rate limit that reveals sources).
- **Miners** pool votes by link and build `VoteBatch`es. Templates take the votes with the most
  new weight first.
- In the dev, with two servers, the stem has at most one hop. The privacy value only shows on a
  bigger network.

### 5.6 Node and wallet

- **Node:** a vote pool (deduplicated by `(key, link)`, refusing double and surround votes against
  pool and chain), a finality tracker (`F_ckpt`, `F_depth`, stall timer), fork choice step 2
  (`z0-mining` and `z0-node`), and `apply_depth_finality` replaced by an `apply_finality` that
  uses section 2.7.
- **Staking daemon** (`z0-wallet/src/stake_daemon.rs`):
  - it re-derives the session secret key as today (`derived32(SESSION_DOMAIN, k, voting_seed, e,
    checkpoint_id)`);
  - it signs votes by the honest-voter rule (section 2.3);
  - it extends the anti-double-sign journal (`stake_history.rs`) with
    `(chain, period, target_slot) -> (source, target, message)` and a surround check, using the
    same order: fsync the reservation, then sign;
  - a restore barrier skips the current period, as P6 does for epochs.
- The GUI shows "finality: checkpoint, N blocks" and how many of the bond's votes were included
  this period.
- **Two machines with the same keys** become more dangerous, because they now equivocate at
  every slot instead of once a day. The daemon must take an exclusive lock, and the UI warning
  becomes a hard refusal when a second instance is detected via the node (the same key voting
  from elsewhere with a different message).

### 5.7 Activation on a dev network (no reset)

network.json gains, for example:

```json
"finality": {
  "version": 1,
  "mode": "checkpoint-dev",
  "activation_height": 12345600,
  "checkpoint_interval": 10,
  "vote_delay": 1,
  "vote_window": 120,
  "quorum": [2, 3],
  "stall_blocks": 10,
  "fallback_depth": 20,
  "hard": "max"
}
```

1. **Ship the code with `finality` absent:** behaviour is identical to today. Both servers
   upgrade, as for any consensus change.
2. **Pick `activation_height`** at an epoch boundary `E_a*L` at least one epoch in the future.
   Blocks below it validate exactly as before. Kinds 5-6 are refused before it, and block ids of
   old blocks are unchanged.
3. **Period E_a's voter set** is the session keys of the S1 attestations **already on chain** in
   epoch E_a - 1. The daemon already derives those keys, so no re-registration is needed.
   Finality can start within the first slot of E_a.
4. `hard: "max"` keeps `finality_depth = 20` in force (S2a and S2b). S2c is a second activation
   (`hard: "checkpoint"` at height H2, N = 1, d = 0).
5. **Rollback:** the finality rules are consensus. To disable them, set a deactivation height
   (votes ignored from then on). Finality already applied stays applied. That is safe, because
   `max` never finalized anything the depth rule would not have finalized within 20 blocks.
6. **Replay:** z0d's block store replays every block through the new rules from genesis and
   reproduces the same `F_ckpt`. The restart tests cover this.

---

## 6. Staged plan

### S2a: dev, signature votes over today's stake proofs

**Scope:** section 5.1 kinds 5 and 6, section 5.2 rules, `proof_suite` on `StakeTx`, the finality tracker, fork
choice step 2, `hard = max`, RPC, gossip, the daemon and journal. No new guest, no new pin, no
payment-pin change.

**Tests:**
- **Ledger unit tests (`z0-ledger/tests/finality.rs`):**
  - the exact 2/3 boundary (`3w = 2W` passes, `3w = 2W - 1` fails);
  - denomination sums;
  - justification chains with skipped slots;
  - finality only on a direct-child link;
  - double-vote and surround detection on chain and as evidence (including evidence from another
    branch);
  - ejected keys are ignored;
  - a reorg reverts justification and votes but never finalization;
  - votes outside the window, before activation, or with an unknown key or wrong period are
    refused;
  - deduplication compares messages, not signatures (two hedged signatures on one message count
    once);
  - the v5 digest.
- **Node e2e (fake PoW, 3 nodes, 4-8 bonds):**
  - finality advances at N = 10 and at N = 1;
  - <= 1/3 of the weight offline: still final;
  - > 1/3 offline: stall, then the depth rule, then recovery;
  - a partition into two halves: neither side finalizes a conflict;
  - a miner that censors votes: finality is delayed and other miners include them;
  - an equivocating daemon (injected): evidence ejects the key;
  - restart replay gives the same `F_ckpt`;
  - activation on a pre-existing chain: old block ids are unchanged and replay is identical.
- **Daemon tests:** journal crash, restore and rollback cases for slots, and a refusal to sign a
  surround.

**Acceptance:**
- Two weeks on a two-node dev network.
- With >= 2/3 of the weight online: `F_ckpt` lag p50 <= 1.5N + d + 1 and p99 <= 2N + d + 3.
- No conflict alarms, and no block refused for a finality reason that the depth rule would have
  accepted.
- A one-week run at N = 1 shows finality in <= 3 blocks at p95.
- RSS and verify cost per block as in section 4.3, +/-50 %.

### S2b: dedicated fast circuits

**Scope:**
- M7 stake AIRs: registration/attestation, bond creation and exit, differential against the P1
  native kernel.
- ZK/PQ128 parameters and compression.
- Statement v3: slash handle, non-membership proofs, session key inside the tag challenge, the
  handover lock as a ledger-derived input, and claim-less registration for key periods K < L.
- Registered as `stake_suites` suite 2 with an overlap window.
- The `VoteAggregate` kind and aggregator tool.
- Optional participation-weighted claims (O5).
- Bond forfeiture for session-key offences.

**Tests:**
- Differential equivalence with the native checker on all P1/v3 vectors.
- The R1 mutation suite: flip every proof field and public value and require rejection.
- Non-membership soundness: a slashed handle cannot register or exit.
- Handover-lock rules.
- Aggregate binding: wrong bitmap, wrong link or a dropped signature is refused.
- A suite-overlap test: registrations proven under suite 1 just before H land after H.

**Acceptance:**
- Registration <= 30 s CPU p50 on the 20-thread box and <= 5 s on GPU.
- Proof <= 400 KB.
- Key period K = 60 blocks on the dev.
- An aggregate of 1,000 votes verifies in <= 50 ms and is produced within one block on the GPU
  box.
- **C1 to C4 answered** before S2c.

### S2c: checkpoints become the finality; the depth rule is removed

**Scope:** `hard = checkpoint` at H2; N = 1, d = 0-1, V = 30; fallback only on stall; attestation
start offset lowered (about 5); wallet confirmation UI uses `getfinality`; docs updated
(`payments.md`, `privacy.md`, `roadmap.md`).

**Tests:**
- Fault injection: delay, partition, censorship, equivocation, an attempted deep reorg with more
  PoW (refused below `F_ckpt`).
- Stall -> fallback -> recovery.
- A finality conflict alarm in an artificial >= 1/3-equivocation scenario.
- Long runs at mainnet-like bond counts with aggregation.

**Acceptance:**
- Over 4 weeks with >= 2/3 online: final p50 <= 2 blocks and p99 <= 5 blocks after inclusion.
- Fallback triggers within `stall_blocks` and clears by itself.
- No conflicts.
- D14 (go-live) decided by the project.

### Aegis (after the first release)

**Scope:** the `lock` duty with session keys, lock certificates or aggregates, the consensus
conflict rule, the low-latency gossip profile, and the relation change for instant spendability
(new payment suite). It needs its own design document.

**Acceptance** (proposal): a lock certificate within 5 s p95 on a dev network of >= 20 nodes;
conflicting spends refused by every node; equivocating lockers slashed.

---

## 7. Open questions, each with a recommended answer

### Decisions


**Decisions (2026-11-30).** The release plan was approved in full, so the recommended answers to O1-O10 below are adopted for the dev: session-key votes (O1), justified-checkpoint fork choice (O2), the full `W_elig` denominator (O3), key ejection only in S2a (O4), bucketed participation pay from S2b (O5), N = 1 with a 256 KiB raw-vote budget (O6), the S2c conditions in O7, stall 10 / fallback 20 (O8), no release checkpoints in consensus (O9), and one-day linkage on the dev only (O10). The owner can override any of them. The cryptographer questions C1-C7 stay open and are listed in crypto-review.md.

| # | Question | Recommendation |
|---|---|---|
| O1 | Votes: session-key signatures (fast, accountable, but linkable within a key period) or one ZK proof per vote (unlinkable, but surround votes go unpunished, and slow and large)? | **Session keys.** Shrink the key period as proofs get faster (1 day -> 1 h -> 10 min). |
| O2 | Should fork choice prefer the highest justified checkpoint over more work (section 2.4 step 2)? | **Yes.** It needs the same 2/3 that finality already trusts, and it avoids wasted rounds. |
| O3 | Quorum denominator: the full `W_elig` (architecture) or the registered weight (better liveness)? | **Full `W_elig`**, with depth fallback for liveness. |
| O4 | In S2a, a session-key offence only ejects the key and does not forfeit the bond. Acceptable for the dev? | **Yes for the dev.** Forfeiture comes with statement v3 (S2b), before S2c. |
| O5 | Pay per registration (today) or by participation in the period's votes? | **S2b:** bucketed participation (for example full, 3/4, 1/2, 0 of the claim by share of slots voted). The ledger counts per key publicly, and the claim proves its own key privately. |
| O6 | Mainnet N and the vote budget per block. | **N = 1** with aggregation, and **256 KiB** for raw votes. |
| O7 | D14: when is S2c allowed on mainnet, given that concentration cannot be measured? | After S2b's sign-off, a full S2c dev run, and `W_elig` >= a project-chosen share of supply (suggested 10 %). |
| O8 | Stall threshold and fallback depth in S2c. | `stall_blocks` = 10 and `fallback_depth` = 20 (today's value). |
| O9 | Ship release checkpoints (assumevalid-style) for fresh nodes? | **No requirement.** Optional, informational, and never a consensus rule. |
| O10 | Linkage within a period: acceptable at one day in S2a (dev)? | **Yes for the dev only.** Do not use it on a public network before K <= 1 h and ZK proofs. |

### For the cryptographer

| # | Question | Recommendation |
|---|---|---|
| C1 | What is the smallest public link that restores accountable safety across key-period boundaries while keys stay unlinkable? | The handover lock alone does not (section 2.6: registrations are made up to R periods ahead). With named bonds (`bond_forfeit`) it is built. Unlinkable: prove inside the registration that the bond's previous key's last link (from a public per-key summary tree at period end) is not surrounded, with the S2b slash handle. |
| C2 | Slash handles `h_p = H(k, p)` and non-membership: are honest handles unlinkable, and is the sorted-Merkle non-membership sound against a prover who controls k? | SHA3-512 domain-separated PRF, sorted leaves with explicit predecessor/successor. |
| C3 | Session keys are derived deterministically from `(k, voting_seed, epoch, checkpoint_id)` (the daemon today). Is the public key independent of k for an observer, and safe if one period's secret key leaks? | Yes with a domain-separated KDF into ML-DSA KeyGen's seed. Keep the derivation, and add the period index explicitly. |
| C4 | Put the session public key into the tag challenge c, so that two registrations in one period reveal k? | **Yes** (statement v3). |
| C5 | Aggregation STARK: is the binding (key root, link, bitmap, weight) complete per R1, and is per-period ExpandA precomputation sound? | Bind all public values before the first challenge, and include the key root of the period. |
| C6 | Committee sampling to cut vote volume: acceptable under "no new VRF"? | **No.** Use aggregation instead. |
| C7 | The long-range argument for fresh nodes (section 2.4, staking-proposal section 6.1). | Review it together with C1. It is unchanged from the S1 proposal. |
