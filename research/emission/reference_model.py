"""Independent exact-integer reference model for z0 block issuance (golden_vectors.csv).

Written separately from the Rust code (crates/z0-core). Split of the capped subsidy:
  staking = floor(3c/10), development = floor(c/10), miner = c - staking - development
(miner gets every rounding atom). `--legacy` reproduces the retired 60/20/10/10 rule
(protocol pool) to prove this model matches the previously frozen vectors.
Usage: python3 reference_model.py [--legacy] > golden_vectors.csv
       python3 reference_model.py --staking-epochs > staking_epochs.csv  (epoch staking model, P3)
       python3 reference_model.py --v2 > golden_vectors_v2.csv  (mainnet emission v2)
"""
import csv, sys

CAP = 63_000_000 * 100_000_000
PERIOD = 21_900
SCHEDULE = {int(r["period"]): int(r["reward_atoms"]) for r in csv.DictReader(open(__file__.rsplit("/", 1)[0] + "/schedule.csv" if "/" in __file__ else "schedule.csv"))}
LONG = 50_000_000

def subsidy(h):
    if h == 0:
        return 0
    p = (h - 1) // PERIOD
    return SCHEDULE[p] if p < 240 else LONG

def split(c, legacy):
    if legacy:
        st, pool, dev = c * 2 // 10, c // 10, c // 10
        return c - st - pool - dev, st, pool, dev
    st, dev = c * 3 // 10, c // 10
    return c - st - dev, st, None, dev

def row(rid, h, issued, burned, earned, burn_after, legacy):
    rem = CAP - issued
    sched = subsidy(h)
    capped = min(sched, rem)
    miner, st, pool, dev = split(capped, legacy)
    assert earned <= st, rid
    actual = miner + (pool or 0) + dev + earned
    ia, ba = issued + actual, burned + burn_after
    assert ia <= CAP and ba <= ia
    out = dict(id=rid, height=h, reward_block_index="" if h == 0 else h - 1,
               cumulative_issued_before_atoms=issued, cumulative_burned_before_atoms=burned,
               remaining_cap_before_atoms=rem, scheduled_reward_atoms=sched, capped_reward_atoms=capped,
               miner_atoms=miner, staking_budget_atoms=st)
    if legacy:
        out["protocol_pool_atoms"] = pool
    out.update(development_maintenance_atoms=dev, earned_staking_atoms=earned, unearned_staking_atoms=st - earned,
               actual_issued_atoms=actual, burn_after_atoms=burn_after, cumulative_issued_after_atoms=ia,
               cumulative_burned_after_atoms=ba, outstanding_after_atoms=ia - ba, remaining_cap_after_atoms=CAP - ia)
    return out

FULL = "full"  # earned staking = the whole staking budget
CASES = [  # id, height, issued_before, burned_before, earned (int or FULL), burn_after
    ("genesis", 0, 0, 0, 0, 0),
    ("first_paid", 1, 0, 0, FULL, 0),
    ("first_period_last", 21900, 0, 0, FULL, 0),
    ("second_period_first", 21901, 0, 0, FULL, 0),
    ("half_life_first", 1051201, 0, 0, FULL, 0),
    ("decline_last", 5256000, 0, 0, FULL, 0),
    ("long_reward_first", 5256001, 0, 0, FULL, 0),
    ("maximum_height", 2**64 - 1, 0, 0, FULL, 0),
    ("staking_unavailable", 1, 0, 0, 0, 0),
    ("staking_partially_earned", 1, 0, 0, 123456789, 0),
    ("cap_clip_seven_atoms", 5256001, CAP - 7, 0, FULL, 0),
    ("cap_clip_one_atom", 5256001, CAP - 1, 0, FULL, 0),
    ("cap_clip_one_without_staking", 5256001, CAP - 1, 0, 0, 0),
    ("cap_clip_five_unearned_staking", 5256001, CAP - 5, 0, 0, 0),
    ("cap_clip_ten_partial_staking", 5256001, CAP - 10, 0, 1, 0),
    ("cap_exhausted", 5256001, CAP, 0, 0, 0),
    ("burn_does_not_reopen_cap", 5256001, CAP, 1000000000, 0, 0),
    ("burn_after_first_paid", 1, 0, 0, FULL, 300000000),
    ("cap_clip_after_burn", 5256001, CAP - 7, 99, FULL, 2),
    ("fully_earned_final_block", 83902342, CAP - 12117900, 0, FULL, 0),
]

def main():
    legacy = "--legacy" in sys.argv
    rows = []
    for rid, h, iss, bur, earned, ba in CASES:
        if earned == FULL:
            earned = split(min(subsidy(h), CAP - iss), legacy)[1]
        rows.append(row(rid, h, iss, bur, earned, ba, legacy))
    w = csv.DictWriter(sys.stdout, fieldnames=list(rows[0].keys()), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)

# ---------------------------------------------------------------------------------------------
# Epoch-level staking model (staking design D9, phase P3): python3 reference_model.py
# --staking-epochs > staking_epochs.csv. Written independently of crates/z0-core/src/staking.rs.
#   * epoch(h) = h // 1440; every block issues miner + development now and adds
#     floor(3c/10) to B[epoch(h)] (nothing issued);
#   * claims for epoch e are accepted while e < current epoch <= e + K (K = 1),
#     and sum to at most B[e];
#   * when the chain enters epoch > e + K, B[e] - claimed[e] is discarded (never issued);
#   * cap by reservation: c = min(scheduled, CAP - issued - reserved), where reserved is the
#     unclaimed budget of every epoch still in its window, so issued + reserved <= CAP always.
# ---------------------------------------------------------------------------------------------
EPOCH = 1440
K = 1


class EpochModel:
    def __init__(self, issued, burned, epoch, open_epochs):
        self.issued, self.burned, self.epoch = issued, burned, epoch
        self.budget = {}  # epoch -> [B_e, claimed]
        for e, b, c in open_epochs:
            assert epoch - K <= e <= epoch and e not in self.budget and c <= b
            assert e < epoch or c == 0
            self.budget[e] = [b, c]
        self._fill()
        assert burned <= issued and issued + self.reserved() <= CAP

    def _fill(self):
        for e in range(max(0, self.epoch - K), self.epoch + 1):
            self.budget.setdefault(e, [0, 0])

    def reserved(self):
        return sum(b - c for b, c in self.budget.values())

    def enter(self, epoch):
        """Advance to epoch; return the discarded unclaimed budget."""
        assert epoch >= self.epoch
        self.epoch = epoch
        expired = 0
        for e in sorted(self.budget):
            if e < epoch - K:
                b, c = self.budget.pop(e)
                expired += b - c
        self._fill()
        return expired

    def block(self, h):
        expired = self.enter(h // EPOCH)
        capped = min(subsidy(h), CAP - self.issued - self.reserved())
        st, dev = capped * 3 // 10, capped // 10
        miner = capped - st - dev
        self.issued += miner + dev
        self.budget[self.epoch][0] += st
        assert self.issued + self.reserved() <= CAP
        return miner, dev, st, expired

    def claim(self, e, amount):
        if e >= self.epoch:
            return "refused_epoch_not_closed"
        if self.epoch - e > K:
            return "refused_claim_window_closed"
        if amount == 0:
            return "refused_zero_claim"
        b, c = self.budget[e]
        if amount > b - c:
            return "refused_claim_exceeds_budget"
        self.budget[e][1] += amount
        self.issued += amount
        assert self.issued + self.reserved() <= CAP
        return "ok"

    def open_text(self):
        return ";".join(f"{e}:{b}:{c}" for e, (b, c) in sorted(self.budget.items()))


EPOCH_COLUMNS = ["scenario", "step", "op", "height_from", "height_to", "claim_epoch", "amount_atoms",
                 "outcome", "miner_atoms", "development_atoms", "staking_budget_atoms", "expired_atoms",
                 "issued_delta_atoms", "cumulative_issued_atoms", "cumulative_burned_atoms",
                 "current_epoch", "reserved_atoms", "remaining_cap_atoms", "unreserved_atoms",
                 "open_epochs"]

REST = "rest"  # claim amount: everything still claimable for that epoch
GENESIS = ("restore", 0, 0, 0, [])
FULL_B0 = 1439 * 480_000_000  # B_0: heights 1..1439 at 4.8 Z0 (genesis pays nothing)
NEAR = 3651 * EPOCH  # 5_257_440, first height of epoch 3651 (long-term 0.5 Z0 subsidy)

EPOCH_SCENARIOS = {
    "full_claims": [
        GENESIS,
        ("blocks", 0, 1439),
        ("claim", 0, 1),            # epoch 0 is still the current epoch
        ("blocks", 1440, 1440),     # closes epoch 0, opens its window
        ("claim", 0, 400_000_000_000),
        ("claim", 0, REST),
        ("claim", 0, 1),            # over-claim by one atom
        ("blocks", 1441, 2879),
        ("claim", 1, 1),            # epoch 1 is still current
        ("blocks", 2880, 2880),     # window of epoch 0 ends: nothing left to discard
        ("claim", 0, 1),            # after the window
        ("claim", 1, REST),
    ],
    "partial_claims": [
        GENESIS,
        ("blocks", 0, 1440),
        ("claim", 0, 123_456_789),
        ("claim", 0, 1_000_000_000),
        ("claim", 0, FULL_B0),      # more than what remains
        ("blocks", 1441, 2880),     # discards B_0 minus the claims
        ("claim", 0, 1),
    ],
    "zero_claims": [
        GENESIS,
        ("blocks", 0, 2880),        # B_0 discarded entirely at height 2880
        ("claim", 0, FULL_B0),      # window closed
        ("claim", 5, 1),            # future epoch
        ("claim", 1, 0),            # zero claim
        ("claim", 1, 7),
        ("blocks", 2881, 4320),     # discards B_1 minus 7
    ],
    "epoch_gap": [
        GENESIS,
        ("blocks", 0, 1439),
        ("blocks", 4320, 4320),     # jump to epoch 3: epochs 1 and 2 had no blocks
        ("claim", 0, 1),
        ("claim", 2, 1),            # open but empty
    ],
    "restore_mid_window": [
        ("restore", 21599 * 1_120_000_000, 5_000_000, 14, [(13, 691_200_000_000, 691_000_000_000),
                                                           (14, 691_200_000_000, 0)]),
        ("claim", 13, 200_000_000),
        ("claim", 13, 1),
        ("claim", 14, 1),
    ],
    "halving_boundary": [
        # Epoch 15 = heights 21600..23039 spans the period boundary 21900 | 21901.
        ("restore", 21599 * 1_120_000_000, 0, 14, [(14, 1440 * 480_000_000, 0)]),
        ("blocks", 21600, 21900),
        ("blocks", 21901, 23039),   # same epoch, second period subsidy
        ("claim", 14, REST),
        ("claim", 15, 1),
        ("blocks", 23040, 23040),
        ("claim", 15, REST),
        ("claim", 15, 1),
        ("blocks", 23041, 24480),   # nothing left of B_15 to discard; B_16 open
    ],
    "near_cap_full_claims": [
        # 1000 Z0 + 7 atoms left: epoch 3651 fits whole, epoch 3652 exhausts the cap mid-epoch.
        ("restore", CAP - 100_000_000_007, 0, 3650, []),
        ("blocks", NEAR, NEAR + EPOCH - 1),
        ("blocks", NEAR + EPOCH, NEAR + EPOCH + 559),
        ("blocks", NEAR + EPOCH + 560, NEAR + EPOCH + 560),   # clipped to 7 atoms
        ("blocks", NEAR + EPOCH + 561, NEAR + 2 * EPOCH - 1),  # nothing left to issue
        ("claim", 3651, REST),      # reserved, so never refused by the cap
        ("blocks", NEAR + 2 * EPOCH, NEAR + 2 * EPOCH),
        ("claim", 3652, REST),      # issuance reaches the cap exactly
        ("claim", 3652, 1),
        ("blocks", NEAR + 2 * EPOCH + 1, NEAR + 3 * EPOCH),
    ],
    "cap_exhaustion_expiry": [
        # Same start, no claims: expiry releases the reservation, later blocks issue again.
        ("restore", CAP - 100_000_000_007, 0, 3650, []),
        ("blocks", NEAR, NEAR + 2 * EPOCH - 1),
        ("blocks", NEAR + 2 * EPOCH, NEAR + 2 * EPOCH),  # discards B_3651
        ("blocks", NEAR + 2 * EPOCH + 1, NEAR + 3 * EPOCH - 1),
        ("claim", 3652, 1),
        ("blocks", NEAR + 3 * EPOCH, NEAR + 3 * EPOCH),  # discards B_3652 minus 1
        ("blocks", NEAR + 3 * EPOCH + 1, NEAR + 5 * EPOCH),
    ],
    "cap_exhausted_restore": [
        ("restore", CAP - 3, 0, 9000, [(8999, 3, 0)]),
        ("blocks", 9000 * EPOCH + 5, 9000 * EPOCH + 5),  # no unreserved capacity: issues 0
        ("claim", 8999, REST),
        ("blocks", 9001 * EPOCH, 9001 * EPOCH),
    ],
}


def epoch_rows():
    rows = []
    for name, steps in EPOCH_SCENARIOS.items():
        m = None
        for step, op in enumerate(steps):
            r = dict.fromkeys(EPOCH_COLUMNS, "")
            r.update(scenario=name, step=step, op=op[0])
            before = m.issued if m else 0
            if op[0] == "restore":
                _, iss, bur, ep, open_epochs = op
                m = EpochModel(iss, bur, ep, open_epochs)
                before = iss
                r["outcome"] = "ok"
            elif op[0] == "blocks":
                _, h0, h1 = op
                tot = [0, 0, 0, 0]
                for h in range(h0, h1 + 1):
                    tot = [a + b for a, b in zip(tot, m.block(h))]
                r.update(height_from=h0, height_to=h1, outcome="ok", miner_atoms=tot[0],
                         development_atoms=tot[1], staking_budget_atoms=tot[2], expired_atoms=tot[3])
            else:
                _, e, amount = op
                if amount == REST:
                    b, c = m.budget[e]
                    amount = b - c
                r.update(claim_epoch=e, amount_atoms=amount, outcome=m.claim(e, amount))
            r.update(issued_delta_atoms=m.issued - before, cumulative_issued_atoms=m.issued,
                     cumulative_burned_atoms=m.burned, current_epoch=m.epoch,
                     reserved_atoms=m.reserved(), remaining_cap_atoms=CAP - m.issued,
                     unreserved_atoms=CAP - m.issued - m.reserved(), open_epochs=m.open_text())
            rows.append(r)
    return rows


def epochs_main():
    w = csv.DictWriter(sys.stdout, fieldnames=EPOCH_COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(epoch_rows())


# ---------------------------------------------------------------------------------------------
# Mainnet emission v2 (owner decisions 2026-11-30): python3 reference_model.py --v2 >
# golden_vectors_v2.csv. Written independently of crates/z0-core/src/params.rs; the initial
# subsidy is derived here, not copied.
#   * cap 63M Z0 = premine 3% (genesis) + founders 2% + 2% (per block over 3 years) + base;
#   * base: s_0, then s_{k+1} = floor(s_k * 49 / 50) every 87,600 blocks; s_0 is the smallest
#     integer whose series reaches the base budget; the block that would cross the budget pays
#     the remainder, later blocks pay 0;
#   * from RESET_HEIGHT (the 2027 upgrade, community vote of December 2026) the base subsidy
#     restarts at 8.92 Z0 and drops 1/75 per interval; interval and budget stay, so the series
#     still ends by paying the remainder of the same budget;
#   * founders: q = F // N per block, plus 1 atom on heights 1..F % N;
#   * base split 60/30/10 exactly as above (staking floor(3c/10), dev floor(c/10), miner rest).
# ---------------------------------------------------------------------------------------------
V2_INTERVAL = 87_600
V2_PREMINE = 1_890_000 * 100_000_000
V2_FOUNDER = 1_260_000 * 100_000_000
V2_FOUNDER_BLOCKS = 3 * 365 * 2880  # 3,153,600: three 365-day years at 30 s (owner, 2026-12-03)
# From V2_FOUNDER_BLOCKS + 1 the development share ends: 60% miner, 40% staking (owner, 2026-12-09).
V2_BUDGET = CAP - V2_PREMINE - 2 * V2_FOUNDER
V2_YEAR = 365 * 2880


def v2_periods(s0):
    out = []
    while s0 > 0:
        out.append(s0)
        s0 = s0 * 49 // 50
    return out


def v2_initial():
    s0 = -(-V2_BUDGET // (50 * V2_INTERVAL))  # the real series sum is 50 * M * s0
    while V2_INTERVAL * sum(v2_periods(s0)) < V2_BUDGET:
        s0 += 1
    return s0


V2_S0 = v2_initial()
V2_PERIODS = v2_periods(V2_S0)
V2_BEFORE = [0]  # scheduled base issuance before each period
for _s in V2_PERIODS:
    V2_BEFORE.append(V2_BEFORE[-1] + V2_INTERVAL * _s)

# The 2027 upgrade: the base subsidy restarts at RESET_S0 and drops 1/75 per interval.
# The upgrade is scheduled for block 89,280, 12 January 2027 00:00 UTC.
RESET_HEIGHT = 72_000
RESET_S0 = 892_000_000


def reset_periods():
    out, s = [], RESET_S0
    while s > 0:
        out.append(s)
        s = s * 74 // 75
    return out


RESET_PERIODS = reset_periods()
RESET_BEFORE = [0]
for _s in RESET_PERIODS:
    RESET_BEFORE.append(RESET_BEFORE[-1] + V2_INTERVAL * _s)

_k, _off = divmod(RESET_HEIGHT - 2, V2_INTERVAL)
BEFORE_RESET = V2_BEFORE[_k] + (_off + 1) * V2_PERIODS[_k]


def v2_base(h):
    if h == 0:
        return 0
    if h >= RESET_HEIGHT:
        k, off = divmod(h - RESET_HEIGHT, V2_INTERVAL)
        if k >= len(RESET_PERIODS):
            return 0
        return max(0, min(RESET_PERIODS[k], V2_BUDGET - BEFORE_RESET - RESET_BEFORE[k] - off * RESET_PERIODS[k]))
    k, off = divmod(h - 1, V2_INTERVAL)
    if k >= len(V2_PERIODS):
        return 0
    return max(0, min(V2_PERIODS[k], V2_BUDGET - V2_BEFORE[k] - off * V2_PERIODS[k]))


def v2_base_through(h):
    if h == 0:
        return 0
    if h >= RESET_HEIGHT:
        k, off = divmod(h - RESET_HEIGHT, V2_INTERVAL)
        if k >= len(RESET_PERIODS):
            return V2_BUDGET
        return min(V2_BUDGET, BEFORE_RESET + RESET_BEFORE[k] + (off + 1) * RESET_PERIODS[k])
    k, off = divmod(h - 1, V2_INTERVAL)
    if k >= len(V2_PERIODS):
        return V2_BUDGET
    return min(V2_BUDGET, V2_BEFORE[k] + (off + 1) * V2_PERIODS[k])


def v2_founder(h):
    q, r = divmod(V2_FOUNDER, V2_FOUNDER_BLOCKS)
    return 0 if h == 0 or h > V2_FOUNDER_BLOCKS else q + (1 if h <= r else 0)


def v2_founder_through(h):
    q, r = divmod(V2_FOUNDER, V2_FOUNDER_BLOCKS)
    n = min(h, V2_FOUNDER_BLOCKS)
    return n * q + min(n, r)


def v2_end():
    k = len(RESET_PERIODS) - 1
    while BEFORE_RESET + RESET_BEFORE[k] >= V2_BUDGET:
        k -= 1
    left = V2_BUDGET - BEFORE_RESET - RESET_BEFORE[k]
    return max(V2_FOUNDER_BLOCKS, RESET_HEIGHT - 1 + k * V2_INTERVAL + -(-left // RESET_PERIODS[k]))


V2_END = v2_end()
V2_COLUMNS = ["id", "height", "period", "period_subsidy_atoms", "base_subsidy_atoms", "miner_atoms",
              "staking_budget_atoms", "development_atoms", "founder_1_atoms", "founder_2_atoms",
              "premine_atoms", "block_total_atoms", "premine_through_atoms",
              "founder_each_through_atoms", "base_through_atoms", "total_through_atoms",
              "remaining_cap_atoms"]
V2_CASES = [
    ("genesis", 0), ("first_paid", 1), ("second", 2), ("period_0_last", V2_INTERVAL),
    ("period_1_first", V2_INTERVAL + 1), ("reset_last_before", RESET_HEIGHT - 1),
    ("reset_first", RESET_HEIGHT), ("reset_period_0_last", RESET_HEIGHT + V2_INTERVAL - 1),
    ("reset_period_1_first", RESET_HEIGHT + V2_INTERVAL),
    ("founder_extra_last", V2_FOUNDER % V2_FOUNDER_BLOCKS),
    ("founder_extra_after", V2_FOUNDER % V2_FOUNDER_BLOCKS + 1),
    ("year_1", V2_YEAR), ("year_2", 2 * V2_YEAR), ("founder_last", V2_FOUNDER_BLOCKS), ("founder_after", V2_FOUNDER_BLOCKS + 1),
    ("year_3", 3 * V2_YEAR), ("year_5", 5 * V2_YEAR), ("year_8", 8 * V2_YEAR),
    ("year_10", 10 * V2_YEAR), ("year_20", 20 * V2_YEAR), ("year_30", 30 * V2_YEAR),
    ("year_50", 50 * V2_YEAR), ("subsidy_below_50_first", None), ("last_period_first", None),
    ("end_minus_one", V2_END - 1), ("end", V2_END), ("end_plus_one", V2_END + 1),
    ("after_series", RESET_HEIGHT + len(RESET_PERIODS) * V2_INTERVAL), ("maximum_height", 2**64 - 1),
]


def v2_row(rid, h):
    base = v2_base(h)
    if h > V2_FOUNDER_BLOCKS:
        st, dev = base * 4 // 10, 0
    else:
        st, dev = base * 3 // 10, base // 10
    f = v2_founder(h)
    pre = V2_PREMINE if h == 0 else 0
    if h >= RESET_HEIGHT:
        k = (h - RESET_HEIGHT) // V2_INTERVAL
        ps = RESET_PERIODS[k] if k < len(RESET_PERIODS) else 0
    else:
        k = (h - 1) // V2_INTERVAL if h else 0
        ps = V2_PERIODS[k] if h and k < len(V2_PERIODS) else 0
    through = V2_PREMINE + 2 * v2_founder_through(h) + v2_base_through(h)
    assert through <= CAP
    return dict(id=rid, height=h, period="" if h == 0 else k,
                period_subsidy_atoms=ps,
                base_subsidy_atoms=base, miner_atoms=base - st - dev, staking_budget_atoms=st,
                development_atoms=dev, founder_1_atoms=f, founder_2_atoms=f, premine_atoms=pre,
                block_total_atoms=pre + 2 * f + base, premine_through_atoms=V2_PREMINE,
                founder_each_through_atoms=v2_founder_through(h), base_through_atoms=v2_base_through(h),
                total_through_atoms=through, remaining_cap_atoms=CAP - through)


def v2_main():
    assert v2_founder_through(V2_FOUNDER_BLOCKS) == V2_FOUNDER
    assert v2_base_through(V2_END) == V2_BUDGET > v2_base_through(V2_END - 1)
    assert V2_PREMINE + 2 * V2_FOUNDER + V2_BUDGET == CAP
    assert BEFORE_RESET + V2_INTERVAL * sum(RESET_PERIODS) >= V2_BUDGET
    below = next(k for k, s in enumerate(RESET_PERIODS) if s < 50)
    last = max(k for k in range(len(RESET_PERIODS)) if BEFORE_RESET + RESET_BEFORE[k] < V2_BUDGET)
    rows = []
    for rid, h in V2_CASES:
        if rid == "subsidy_below_50_first":
            h = RESET_HEIGHT + below * V2_INTERVAL
        if rid == "last_period_first":
            h = RESET_HEIGHT + last * V2_INTERVAL
        rows.append(v2_row(rid, h))
    w = csv.DictWriter(sys.stdout, fieldnames=V2_COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)


if "--staking-epochs" in sys.argv:
    epochs_main()
elif "--v2" in sys.argv:
    v2_main()
else:
    main()
