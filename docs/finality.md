# Finality

This page specifies staking-checkpoint finality on the main profile. Stakers vote on checkpoints
with short-lived session keys; a checkpoint that two consecutive quorum links reach is final, and
no node reorganizes below it. Blocks are still produced by proof of work, and mining needs no
stake and no signature.

Code: `z0-ledger/src/finality.rs`, `z0-ledger/src/stake.rs` (registrations),
`z0-mining/src/chain.rs` (fork choice), `z0-node/src/votes.rs`, `conflict.rs` and `rpc.rs`,
`z0-wallet/src/vote_duty.rs` and `stake_daemon.rs`.

## 1. Summary

- A checkpoint is every block at a height that is a multiple of N (5 on main).
- Once per key period (360 blocks on main) every eligible bond proves in a stake proof that it is
  an eligible bond, without saying which one, and registers a fresh ML-DSA-87 **session key**.
- Votes are ML-DSA-87 signatures by session keys on a link `source -> target` between two
  checkpoints. They travel inside normal proof-of-work blocks, so any node can check them.
- A link with at least 2/3 of the eligible stake justifies its target. A justified checkpoint
  whose direct child is justified by a link from it is **final**.
- Only a final checkpoint makes a block final. A block is final 6 to 10 blocks after it, 8 on
  average (4 minutes at 30-second blocks). Block time
  enters the rules through block counts only.
- Without a final checkpoint the chain runs on most work and claims no finality.
- A session key is a pseudonym: it shows "some bond of denomination D", never which bond, and
  keys of different periods cannot be linked.

## 2. Parameters (main)

| Parameter | Value |
|---|---|
| Epoch length L | 2,880 blocks |
| Checkpoint interval N (`checkpoint_interval`) | 5 blocks |
| Key period K (`key_period_blocks`) | 360 blocks |
| Vote delay d (`vote_delay`) | 1 block |
| Vote window V (`vote_window`) | 120 blocks |
| Quorum | 2/3 of the eligible weight of the registration epoch |
| Rules active from | height 2,880 |
| Stake floor (`min_stake_share`) | 1/10 of everything issued by the start of the registration epoch |
| Minimum eligible bonds (`min_stake_bonds`) | 16 |
| Registration lead R (`registration_lead_periods`) | one epoch of periods (L/K) |
| Anchor depth (`finality_depth`) | 20 blocks |
| Reorg horizon (`votes::REORG_HORIZON`) | 20,160 blocks |
| Evidence validity (`EVIDENCE_EPOCHS`) | 7 epochs |
| Vote data per block | at most 1 MiB |
| `bond_forfeit` | off |
| Weekly keys from (`weekly_from`) | 60,480, registered from 40,320 (release 2.0.0) |

K must divide L and be a multiple of N. The `finality` object in network.json carries
`version`, `activation_height`, `checkpoint_interval`, `key_period_blocks`, `vote_delay`,
`vote_window`, `quorum_numerator`, `quorum_denominator`, an optional `deactivation_height` and
an optional `weekly_from` (dev networks; main and test have it compiled in, outside the
validation tag).

## 3. Terms

| Term | Meaning |
|---|---|
| Epoch e | Heights `[e*L, (e+1)*L)`. Rewards, `B_e` and `W_elig(e)` are per epoch. |
| Slot s | The checkpoint at height `s*N`. |
| Checkpoint id | `H("z0.ledger.checkpoint.v1", chain, slot, block_id(slot*N), block_id((slot-1)*N))`. Because it chains the previous checkpoint block, a vote names a branch, not only a height. |
| Key period q | Heights `[q*K, (q+1)*K)`. A vote belongs to the period of its target: `t*N / K`. |
| Registration | A stake proof that publishes a session key for a coming key period. |
| Vote (link) | A session-key signature on `source -> target` with source slot < target slot. |
| Justified | The activation root, or a target that has a quorum link from a justified source. |
| Final | A justified checkpoint J whose direct child slot J+1 is justified by the link `J -> J+1`. |

## 4. Registration

- A registration is an attestation with duty `session_key_duty_id(q)` instead of the checkpoint
  duty. It is the same stake proof (bond in the epoch's snapshot, voting-key authorization, one
  vote nullifier per bond, epoch and duty), so a bond registers at most once per period.
- It pays no claim: the ledger mints nothing for it. The daemon fills the claim fields with a
  throwaway capability, serial and blinding derived per period.
- **Registration epoch.** Period q takes registrations only from blocks of one epoch,
  `E(q) = floor(((q - 1)*K - 60) / L)`, and only at heights that carry attestations
  (`h >= E*L + 60`). `E(q)` is the latest epoch with at least K attestation heights before q
  starts.
- **Window.** A registration for q is accepted in blocks `(q - R)*K <= h < q*K` of its
  registration epoch. R is at least `1 + ceil(60/K)` and at most `L/K + 1 + ceil(60/K)`. A
  registration in a block of any other epoch is refused (`WrongDuty`). A registration for a
  period in epoch E + 1 must be mined before E ends; `getfinality.registration[].deadline_height`
  gives that last height.
- **One key per bond and period** follows from one registration epoch per period: a second
  registration of the bond has the same vote nullifier and is refused. One on another branch for
  a different checkpoint reveals the bond's stake secret through the attestation tag (kind 4
  evidence).
- **Denominator** of period q: `W_elig(E(q))`, the full eligible weight of its registration
  epoch, never the registered weight.
- **Weight** of a key: its registration's public denomination (100, 1,000, 10,000 or 100,000
  Z0). Weight is public and exact and reveals nothing beyond what an attestation already shows.
- The daily checkpoint attestation, with its claim, is unchanged and registers nothing.

### Weekly keys

From `weekly_from` (a multiple of 7L, at least two weeks after activation) a bond can also
vote with one key for a whole week instead of one per key period. The first weekly keys are
registered in the week before; on main and test that week starts at the 2.0.0 upgrade, so no
block below it holds weekly data, and the finality digest binds `weekly_from` and the weekly
keys only from the start of that week.

- **Week** w: heights `[7wL, 7(w+1)L)`, 20,160 blocks on main (56 key periods).
- **Duty** `week_key_duty_id(w)`. One weekly key per bond and week (its vote nullifier).
- **Registration.** Proven against the first epoch of the week before, `E_w = 7(w-1)`, and mined
  in any block of week w-1 from `E_w*L + 60`. The proof's budget is that epoch's
  (`HeightEntry.supply` at `E_w*L`). From the first week with weekly keys (60,480 on main) the
  same registration is also accepted in week w itself, in any of its epochs but the last: a
  key mined in epoch e votes from the first period of epoch e + 1 to the end of the week, so a
  bond that pairs a voter or misses the week-before window waits one epoch instead of one week.
  The nullifier is the same, so a bond holds one key per week whichever way it registered.
- **Voters.** In every period of week w from its activation a weekly key votes after the
  period's own keys. `getvotekeys` returns both; each key carries `weekly`.
- **Two tallies.** A bond may hold a per-period key and a weekly key in the same period, so the
  two are never added. A link is justified when the per-period keys reach the quorum of
  `W_elig(E(q))` with the stake floor met, or the weekly keys reach the quorum of
  `W_elig(E_w)` with the floor met for `E_w`. Weight registered both ways is counted once in each
  tally and can push neither over its real weight.
- **Evidence.** A weekly key is one key across its week: a double or surround vote between two
  periods of the week is an offence like one inside a period.
- Per-period registrations stay valid. Once weekly keys carry nearly all the weight, a later
  fork can retire per-period registration. It is kept until then for liveness: while the
  weight is split between the two kinds, neither tally may reach 2/3 alone, and a staker who
  missed the weekly window still votes with per-period keys.

## 5. Votes

**Message.** Signed with ML-DSA-87 (FIPS 204 pure mode) under the context string
`z0 finality vote v1`:

```
m = H("z0.finality.vote.v1", chain_id, key_period,
      source_slot, source_id, target_slot, target_id)
```

ML-DSA signing is hedged, so two signatures on one message differ. Deduplication and evidence
compare messages, never signature bytes.

**Honest voter rule** (enforced by the voting duty):

1. Wait until checkpoint C_t has d confirmations.
2. Vote `J -> C_t`, where J is the highest justified checkpoint on the node's chain. C_t must
   descend from J and from the latest final checkpoint.
3. Never sign two different targets for one target slot.
4. Never sign a link that surrounds, or is surrounded by, an earlier link of the same bond
   (`s1 < s2 < t2 < t1`), whichever session key signed it.
5. Reserve the link in the durable vote journal (fsynced, locked) before signing.

**On chain.** Stake kind 5 `VoteBatch`: a header (key period, source slot and id, target slot and
id; 153 bytes) and entries `(key_index u32, signature)` sorted by key index without duplicates.
One entry is 4,631 bytes. With 100 voting keys one checkpoint costs 463 KB on chain when every
key votes, 309 KB for the quorum alone.

The ledger, for each batch:
- requires the period to equal the period of the target;
- requires both checkpoints on this branch and the source justified on this branch;
- requires the block to be inside `t*N + d ... t*N + V`;
- verifies each signature against the registered key and skips ejected keys;
- skips a key that already voted the same link on this branch;
- refuses the block if a link is a double or surround vote against the key's own links on this
  branch.

There is no separate certificate: a link has a quorum on a chain when the batches on that chain
add up to it. `getcheckpoint` assembles them for clients.

**Stake floor.** The links of a key period justify only while the eligible stake is at least
`min_stake_share` of everything issued by the start of its registration epoch, and the epoch has
at least `min_stake_bonds` eligible bonds. Below it votes are counted but nothing becomes final.
The floor is checked per key period and is what starts checkpoints. When stake drops below it,
the chain runs on most work alone and the last final checkpoint stays final.

## 6. Finality and fork choice

- **Finalization.** The node finalizes the height of the latest final checkpoint of its best
  chain and nothing else (`votes::apply_finality`), after every block and on replay.
  Finalization is never undone by a reorganization; justification is per branch and reverts
  with blocks.
- **Fork choice.**
  1. A candidate must contain the node's final checkpoint. Blocks and reorganizations at or below
     the final height are refused.
  2. Then the highest justified checkpoint wins.
  3. Then the most work, by the three-lane weight of `parent-chains.md`.
  Justification is known only after a branch is connected, so a side branch with more work, or
  one that carries votes, is connected on trial and kept only if `(justified slot, score)` beats
  the old tip's.
- **Anchor depth.** `finality_depth` (20) is the consensus anchor rule
  (`Ledger::branch_final_height`): a payment may spend only against a note root 20 blocks below
  its parent or under a final checkpoint. It is also a hint, `getfinality.depth_hint_height`.
  Every reorganization deeper than it is counted in `getfinality.reorg.deep_count` and logged.
- **Reorg horizon.** When nothing is final a node keeps undo data for 20,160 blocks. A branch
  that forks deeper is refused by that node (`BelowReorgHorizon`) and counted in
  `reorg.beyond_horizon`. This is a memory bound, not a validity rule. Side branches that fork
  more than 20 blocks below the tip are taken by header only and their blocks fetched when the
  branch outweighs the tip.
- **No final checkpoint** (before activation, below the floor, or more than a third of the stake
  offline): `getfinality.mode` is `none` or `stalled`, `finalized_height` stays where it was and
  `final` stays false for newer blocks. A payment is then protected by work alone: the three-lane
  weight, the anchor rule and the reorg alarm. Voting resumes from the last justified checkpoint,
  however old it is.
- **Fresh nodes** sync by work and recompute finality from the votes in the chain they sync.
  Checkpoints protect synced nodes from deep reorganizations; they add no weak-subjectivity
  requirement for fresh nodes.

## 7. Offences and penalties

Offences, by one session key or one bond:
- **Double vote:** two links with the same target slot and different target ids.
- **Surround:** two links `(s1 -> t1)` and `(s2 -> t2)` with `s1 < s2 < t2 < t1`.
- **Registration equivocation:** two attestations of one bond for one epoch and duty with
  different checkpoints.

Being offline is never an offence. An offline bond has no registration or no vote in that
period; its weight stays in the denominator. Votes earn no separate reward; the daily checkpoint
attestation earns the epoch reward independently of votes (`issuance.md`).

**Evidence** is stake kind 6 `VoteEvidence`: two signed vote messages plus the key's
registration (statement and proof, so a registration from another branch is checked in its own
context). Anyone may submit it, once per key and branch. It is valid for 7 epochs after the
offence's period and is relayed at once.

**Effects:**
- A double or surround vote ejects the session key: it stops counting for the rest of its key
  period, its weight stays in the denominator, and it is listed in `getfinality.offences`.
- Registration equivocation reveals the bond's stake secret. The bond leaves staking: its session
  keys are ejected, it attests and registers no more, and its coins return through a normal exit.
  From block 60,480 its own voting places stop counting instead, for weekly keys as well, and
  the keys are not ejected: a key that another bond registered too keeps voting for that bond.
  From the same block a key has one place in a list for each bond size that registered it.
- No coins are taken. Loss of the whole bond is implemented behind `bond_forfeit`, which is off.
  With it on, a registration names its bond through the bond's exit tag, evidence forfeits the
  bond, and kind 6 evidence may carry two registrations to prove a surround across key periods.
  The cost is that a bond's registrations become linkable to each other and to its exit.

## 8. Safety

**Claim.** If two conflicting checkpoints are both final, bonds holding at least 1/3 of a
period's denominator signed an offending pair.

**Sketch.** Finalizing X needs a quorum link `X -> X+1`; finalizing a conflicting Y needs a chain
of quorum links from a justified root. Two quorums of 2/3 overlap in at least 1/3, and the
overlap must have signed a double vote or a surround.

**Across key periods.** A link belongs to the period of its target and its source can be any
justified slot, so the outer link of a surround can be signed with a later key of the same bond.
That is still one bond signing twice, so a split still needs 1/3 of the stake. With unlinkable
registrations (`bond_forfeit` off) such a pair cannot be proven on chain. The wallet's vote
journal compares each new link with every earlier link of the bond, whichever key signed it, so
an honest voter never signs one.

**Weekly keys.** Each tally is a quorum of the full eligible weight of its own registration
epoch, so the overlap argument holds for either one alone. A bond in both tallies signs with two
keys, and the vote journal checks every link of the bond, whichever key signs.

**Limits.**
- While the weight is split between per-period and weekly keys, a split worse than 2/3 to 1/3
  stops finality (neither tally reaches its quorum). It never finalizes a wrong branch.
- More than 2/3 of the stake acting together can finalize a branch with less work.
- More than 1/3 offline or censoring stops finality, not the chain.
- Stake concentration cannot be measured privately: the 2/3 rule cannot tell whether one holder
  has 2/3 of the stake. The stake floor keeps a small stake from finalizing while most coins are
  unbonded.
- Miners may delay votes, but votes are valid for a whole vote window and any miner of three
  proof families can include them.

## 9. Conflicting finality alarm

z0d reads the vote batches of every block it is offered, also those it refuses. A link whose
source or target is at or below its final slot with another checkpoint id, or whose target slot
is justified on its branch with another id, is verified against the node's voter set of that
period. Once its weight is a quorum the alarm is raised. A slot justified with two ids on its own
branch after a reorganization raises it too.

The node then holds back every block and template, finalizes nothing more and keeps its first
final checkpoint. The alarm is written to `finality-conflict.json` in the data directory,
survives restarts, and is shown in `getfinality.conflict` (`mode: conflict`),
`getstallreport.finality_conflict` and `z0d status`. Operator steps are in `deployment.md`.

The other side's votes count only with this node's voter set (registrations made before the
fork), and the justified history of its own branch is kept in memory only.

## 10. Voting duty

The duty registers a session key once per period and signs about K/N votes per period. It runs in
the wallet's staking daemon on an always-on machine, or on the staker's own always-on node with a
voter bundle.

**Session keys.** The key of period q is derived from the bond secrets and a random installation
id that each vote journal creates for itself. The duty signs only when the registered key of the
period is its own. If two installations hold the same bundle, only the one whose registration
landed votes; the other reports `not registered by this installation`. Copying a journal to a
second machine defeats this, so pairing never transfers a journal.

**Voter bundle.** Per bond, the voting seed and the stake secret k, plus the bond opening and its
membership path for registrations. Never the spending key: the holder can vote with the bond's
weight but cannot move its coins or exit the bond.

**Registrations ahead of time.** Whenever it is online, the daemon proves the registration of
every open period (those the current epoch registers, at most R periods ahead) and queues each
one (`<wallet>.registrations`, mode 0600) with its own random release height, drawn uniformly
between the period's first registration height and its deadline. The duty releases each at its
height along the Dandelion stem, resubmits until the key is on chain, and drops it after the
deadline. A wallet that is online early in an epoch covers all of that epoch's periods.

**Weekly keys.** From the week before `weekly_from` the daemon registers one key per bond for
the next week (`getfinality.weekly.registration`) at a random height of the current week; a
bond without a key for the week it is in registers one for this week too
(`current_registration`), in the rest of the current epoch, and votes with it from the next
epoch. A bond that was not active in the epoch a week's keys are proven against has no weekly key
in that week. The daemon registers per-period keys only for a week whose weekly key is missing, and leaves a
week alone when a key of the bond is already on chain (another installation registered it). When a bond still votes
with per-period keys in a week that has weekly keys, the wallet says so. A staker opens the
wallet at least once a week, or pairs a `z0-voter` and lets the wallet register its keys.

**z0-voter.** A separate voter that holds voting keys only. It makes the weekly session keys from
a secret of its own and gives the wallet their public halves; the wallet proves the
registrations. The voter never holds a bond secret or a spending key, cannot move coins and is
never slashed for being offline. Pairing: `z0-voter init --address host:port` prints a code
(`z0v1:<host:port>:<fingerprint>:<secret>`; keep it private) for `z0-wallet voter-pair`, or `z0-voter pairing-file` writes
a file. Each week the daemon asks the voter (`POST /keys`) with a fresh ML-KEM-1024 key; the
answer is sealed to it and signed with the voter's ML-DSA-87 identity named by the fingerprint.
Without a connection: `z0-wallet voter-request`, `z0-voter answer`, `z0-wallet voter-import`.
`z0d --voter host:port` runs the voter beside the node. The wallet can also make the voter's
secret and hand it over once in a setup file (`z0-wallet voter-setup`, `z0d --voter-setup` or
`z0-voter import`); it keeps only the pairing, so the key votes from one place. A wallet pairs
with one voter at a time: pairing another one replaces the earlier pairing.
If the voter gives no key by the last epoch of the window, the daemon registers its own. The
voter runs on 1 vCPU and well under 1 GB beside the staker's own z0d.

**Claims follow the votes.** From height 63,360, for votes counted from 60,480 (`issuance.md`, "Claims") a bond's attestation
names one of its finality voting keys, registered for a bond of its denomination, and is paid for the key periods of the epoch before in
which that key voted: all of them for the full reward, none for nothing. The daemon picks the
bond's key with the most counted votes (`getparticipation`): the paired voter's weekly key,
whose signature over the claim it fetches from the voter (`POST /sign`, signed by the
pairing), its own weekly key, or a per-period key. A bond whose keys cast no vote in the epoch
gets an `unpaid` entry in the daemon log instead of an attestation. Since a weekly key votes for
the whole week, a bond's votes are grouped under one key for the week, and how many periods
each registered key voted in is visible to anyone who asks a node.

**Restore barrier.** A new vote or stake journal skips its current epoch's registrations. The
first epoch after a restore gets no votes.

**Calls used:** `getvotetarget` (or `getfinality.vote_target`), `getvotekeys`, `submitvote` and
`getfinality`. A wrong target from a lying node can cost a vote but not cause an offence, because
the journal checks every link. `getnotepath` tells the queried node which bond is being
registered, so ask only your own node.

Signing a vote takes 0.7 to 2.4 ms; verifying one 0.42 to 0.66 ms.

## 11. Privacy

- Each registration has its own session key, vote nullifier, duty and throwaway claim. What it
  shares with the bond's other registrations of an epoch (the epoch context and the
  denomination) it shares with every bond of that denomination.
- A session key is used only for votes of its own period, so a bond's votes are linkable within
  one key period and never across periods.
- Timing and network path could link periods. Independent random release heights and the
  Dandelion stem address that. Registrations for the next epoch's periods must be mined before
  the current epoch ends, so their release heights crowd toward the epoch's end; with few
  stakers they are easier to group.
- The node that relays a voter's submissions sees all of them. Use your own node, and see
  `privacy.md` for running behind Tor.

## 12. Node and network

- **Vote pool.** Holds single votes admitted by `Ledger::check_vote`, at most 2,400. A key with a
  second link for the same target slot is refused. Templates merge each link's votes into one
  batch, most new weight first.
- **Gossip.** A vote is a kind 5 stake transaction with one entry, relayed in `NewStemStake` and
  `NewStake` with a Dandelion embargo of 3 s + Exp(2 s), at most 10 s. Evidence (kind 6) is
  fluffed at once.
- **Verification.** Pool admission caches the signature check, so a block that carries a pooled
  vote does not verify it again.
- **Bounded state.** At `finalize(F)` the ledger drops registrations and per-key links of periods
  below `(F - V)/K - 1`, and the tallies of links `s -> t` with `t*N + V <= F`. It keeps the
  justified slots, the final slot, the link count and the ejected keys. Future periods' voter sets
  are kept until they are voted. Evidence against a pruned registration must carry its proof. The
  journal replays finalizations, so a restart prunes the same.

## 13. RPC

| Method | Returns |
|---|---|
| `getfinality` | mode, `finalized_height`, the final and justified checkpoints, `depth_hint_height`, `reorg` counters, `offences`, `registration` deadlines, `weekly` (the next week's registration window and context), `vote_target`, `conflict` |
| `getcheckpoint {slot \| height}` | the checkpoint id, the link votes on the active chain (block heights, key indices, weight) and its status |
| `getvotekeys {period}` | the registered session keys (index, denomination, registration height, `weekly`), the period's `week` when it has weekly keys, and both denominators |
| `getparticipation {epoch, key_id}` | the key periods of staking epoch `epoch` (of `periods`) in which the voting key cast a counted vote, whether the node keeps the key and whether it already backs a claim for `epoch + 1` |
| `getvotetarget` | the link an honest voter signs now |
| `submitvote {vote}` | admission and relay along the stem |
| `submitvoteevidence {evidence}` | admission and immediate relay |
| `getinfo.finality` | a summary |

Registrations are submitted with `submitattestation`. `finalized_height` keeps its meaning
everywhere, so wallets, the explorer and the exchange RPC read finality the same way.
