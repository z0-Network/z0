//! Mainnet emission v2 (`EmissionParams::main`) against the independent reference model
//! (`research/emission/reference_model.py --v2`), and the dev profile against today's vectors.

use z0_core::{
    planned_allocation, scheduled_subsidy, Amount, BaseSchedule, EmissionParams,
    EpochStakingBudget, EpochSupplyState, RecipientSlot, SupplyState, ISSUANCE_CAP,
    ISSUANCE_CAP_ATOMIC, STAKING_CLAIM_WINDOW_EPOCHS,
};

const V2: &str = include_str!("../../../research/emission/golden_vectors_v2.csv");
const DEV_GOLDEN: &str = include_str!("../../../research/emission/golden_vectors.csv");
const DEV_SCHEDULE: &str = include_str!("../../../research/emission/schedule.csv");

const END: u64 = 26_787_033;

fn atoms(value: u64) -> Amount {
    Amount::from_atomic(value)
}

struct Row<'a> {
    columns: &'a [&'a str],
    fields: Vec<&'a str>,
}

impl Row<'_> {
    fn text(&self, name: &str) -> &str {
        let column = self.columns.iter().position(|c| *c == name).unwrap();
        self.fields[column]
    }
    fn value(&self, name: &str) -> u64 {
        self.text(name).parse().unwrap()
    }
    fn amount(&self, name: &str) -> Amount {
        atoms(self.value(name))
    }
}

fn v2_rows() -> Vec<(String, u64)> {
    let mut lines = V2.lines();
    let columns: Vec<&str> = lines.next().unwrap().split(',').collect();
    lines
        .map(|line| {
            let row = Row {
                columns: &columns,
                fields: line.split(',').collect(),
            };
            (row.text("id").to_string(), row.value("height"))
        })
        .collect()
}

#[test]
fn v2_pure_schedule_matches_every_reference_vector() {
    let main = EmissionParams::main();
    let mut lines = V2.lines();
    let columns: Vec<&str> = lines.next().unwrap().split(',').collect();
    assert_eq!(columns.len(), 17);
    let mut rows = 0;
    for line in lines {
        let row = Row {
            columns: &columns,
            fields: line.split(',').collect(),
        };
        assert_eq!(row.fields.len(), columns.len());
        let id = row.text("id");
        let h = row.value("height");
        let reward = main.block_reward(h);
        assert_eq!(reward.base, row.amount("base_subsidy_atoms"), "{id}");
        assert_eq!(reward.allocation.miner(), row.amount("miner_atoms"), "{id}");
        assert_eq!(
            reward.allocation.staking_budget(),
            row.amount("staking_budget_atoms"),
            "{id}"
        );
        assert_eq!(
            reward.allocation.development_maintenance(),
            row.amount("development_atoms"),
            "{id}"
        );
        assert_eq!(reward.founders[0], row.amount("founder_1_atoms"), "{id}");
        assert_eq!(reward.founders[1], row.amount("founder_2_atoms"), "{id}");
        assert_eq!(reward.premine, row.amount("premine_atoms"), "{id}");
        assert_eq!(reward.total(), row.amount("block_total_atoms"), "{id}");
        let through = main.scheduled_issuance_through(h);
        assert_eq!(through.premine, row.amount("premine_through_atoms"), "{id}");
        assert_eq!(
            through.founders,
            [row.amount("founder_each_through_atoms"); 2],
            "{id}"
        );
        assert_eq!(through.base, row.amount("base_through_atoms"), "{id}");
        assert_eq!(through.total(), row.amount("total_through_atoms"), "{id}");
        assert_eq!(
            ISSUANCE_CAP_ATOMIC - through.total().atomic(),
            row.value("remaining_cap_atoms"),
            "{id}"
        );
        rows += 1;
    }
    assert_eq!(rows, 29);
}

/// The epoch model under the main profile issues exactly the scheduled coinbase at every
/// vector height (restored as if every earlier staking budget had been claimed).
#[test]
fn v2_epoch_state_issues_the_vector_coinbases() {
    let main = EmissionParams::main();
    for (id, h) in v2_rows() {
        let mut state = if h == 0 {
            EpochSupplyState::genesis_for(main)
        } else {
            let before = main.scheduled_issuance_through(h - 1).total();
            EpochSupplyState::new_for(main, before, Amount::ZERO, main.staking_epoch(h), &[])
                .unwrap()
        };
        assert_eq!(state.params(), main);
        let issued_before = state.cumulative_issued();
        let reward = main.block_reward(h);
        let receipt = state.issue_block(h, Amount::ZERO).unwrap();
        assert_eq!(receipt.premine(), reward.premine, "{id}");
        assert_eq!(receipt.founders(), reward.founders, "{id}");
        assert_eq!(receipt.miner(), reward.allocation.miner(), "{id}");
        assert_eq!(
            receipt.development_maintenance(),
            reward.allocation.development_maintenance(),
            "{id}"
        );
        assert_eq!(
            receipt.staking_budget(),
            reward.allocation.staking_budget(),
            "{id}"
        );
        let coinbase = reward.total().atomic() - reward.allocation.staking_budget().atomic();
        assert_eq!(receipt.actual_issued(), atoms(coinbase), "{id}");
        assert_eq!(
            state.cumulative_issued(),
            atoms(issued_before.atomic() + coinbase),
            "{id}"
        );
        assert_eq!(state.reserved_staking(), reward.allocation.staking_budget());
        assert_eq!(state.circulating(), state.cumulative_issued());
        // The per-block quote agrees.
        let quote = SupplyState::new(issued_before, Amount::ZERO)
            .unwrap()
            .block_budget_for(main, h);
        assert_eq!(quote.coinbase_issued(), atoms(coinbase), "{id}");
    }
}

#[test]
fn v2_reaches_the_cap_exactly_and_stops() {
    let main = EmissionParams::main();
    assert_eq!(main.emission_end_height(), Some(END));
    assert_eq!(main.scheduled_issuance_through(END).total(), ISSUANCE_CAP);
    assert!(main.scheduled_issuance_through(END - 1).total() < ISSUANCE_CAP);
    assert!(main.base_subsidy(END) > Amount::ZERO);
    for h in [END + 1, END + 2, END + 87_600, u64::MAX] {
        assert_eq!(main.block_reward(h).total(), Amount::ZERO);
        assert_eq!(main.scheduled_issuance_through(h).total(), ISSUANCE_CAP);
    }
    // Every full period issues exactly M * s_k until the budget is reached: the launch
    // series up to the reset, the reset series after it. The reset comes inside period 0 of
    // the launch series, so every block before it pays the initial subsidy.
    let BaseSchedule::Geometric {
        initial_atoms,
        interval_blocks: m,
        ..
    } = main.base
    else {
        panic!()
    };
    let reset = main.base_reset.unwrap();
    assert!(reset.height <= m);
    assert_eq!(main.base_issued_through(reset.height - 1).atomic(), (reset.height - 1) * initial_atoms);
    assert_eq!(main.base_subsidy(1), atoms(initial_atoms));
    assert_eq!(main.base_subsidy(reset.height - 1), atoms(initial_atoms));
    assert_eq!(main.base_subsidy(reset.height), atoms(reset.initial_atoms));
    let mut s = reset.initial_atoms;
    for k in 0..((END - reset.height) / m) {
        let start = reset.height + k * m;
        let issued = main.base_issued_through(start + m - 1).atomic()
            - main.base_issued_through(start - 1).atomic();
        assert_eq!(issued, m * s, "reset period {k}");
        assert_eq!(main.base_subsidy(start), atoms(s));
        s = s * reset.ratio_numerator / reset.ratio_denominator;
    }
    // The cap clip never binds on a schedule-following chain, and a restored state at the
    // cap issues nothing.
    let mut full = EpochSupplyState::new_for(main, ISSUANCE_CAP, Amount::ZERO, 10, &[]).unwrap();
    let receipt = full.issue_block(10 * 2880 + 1, Amount::ZERO).unwrap();
    assert_eq!(receipt.actual_issued(), Amount::ZERO);
    assert_eq!(receipt.founders(), [Amount::ZERO; 2]);
    // Near the cap, founders are paid before the base subsidy and nothing crosses it.
    let mut near =
        EpochSupplyState::new_for(main, atoms(ISSUANCE_CAP_ATOMIC - 100), Amount::ZERO, 0, &[])
            .unwrap();
    let receipt = near.issue_block(5, Amount::ZERO).unwrap();
    assert_eq!(receipt.founders(), [atoms(100), Amount::ZERO]);
    assert_eq!(receipt.budget().capped(), Amount::ZERO);
    assert_eq!(near.cumulative_issued(), ISSUANCE_CAP);
}

#[test]
fn v2_initial_subsidy_is_the_smallest_that_reaches_the_budget() {
    let main = EmissionParams::main();
    let BaseSchedule::Geometric {
        initial_atoms,
        budget_atoms,
        ..
    } = main.base
    else {
        panic!()
    };
    assert_eq!(initial_atoms, 1_337_671_661);
    assert_eq!(budget_atoms, 5_859_000_000_000_000);
    assert_eq!(main.base_issued_through(u64::MAX), atoms(budget_atoms));
    let smaller = EmissionParams {
        base: match main.base {
            BaseSchedule::Geometric {
                interval_blocks,
                ratio_numerator,
                ratio_denominator,
                ..
            } => BaseSchedule::Geometric {
                initial_atoms: initial_atoms - 1,
                interval_blocks,
                ratio_numerator,
                ratio_denominator,
                budget_atoms,
            },
            _ => unreachable!(),
        },
        base_reset: None,
        ..*main
    };
    assert!(smaller.base_issued_through(u64::MAX) < atoms(budget_atoms));
}

#[test]
fn v2_reset_restarts_the_series_at_the_upgrade_height() {
    let main = EmissionParams::main();
    let r = main.base_reset.unwrap();
    assert_eq!(r.height, z0_core::UPGRADE_HEIGHT);
    assert_eq!(
        (r.initial_atoms, r.ratio_numerator, r.ratio_denominator),
        (892_000_000, 74, 75)
    );
    // The series restarts at the upgrade height and still spends the whole budget.
    assert!(main.base_subsidy(r.height - 1) > atoms(r.initial_atoms));
    assert_eq!(main.base_subsidy(r.height), atoms(r.initial_atoms));
    assert_eq!(main.base_subsidy(r.height + 87_600), atoms(r.initial_atoms * 74 / 75));
    // The dev and test profiles agree with main where they share the schedule.
    assert_eq!(EmissionParams::dev().base_reset, None);
    assert_eq!(EmissionParams::test().base_reset, main.base_reset);
}

#[test]
fn v2_founders_and_premine_are_exact() {
    let main = EmissionParams::main();
    let f = 126_000_000_000_000;
    assert_eq!(f / 3_153_600, 39_954_337);
    assert_eq!(f % 3_153_600, 2_836_800);
    assert_eq!(main.founder_reward(0), Amount::ZERO);
    assert_eq!(main.founder_reward(1), atoms(39_954_338));
    assert_eq!(main.founder_reward(2_836_800), atoms(39_954_338));
    assert_eq!(main.founder_reward(2_836_801), atoms(39_954_337));
    assert_eq!(main.founder_reward(3_153_600), atoms(39_954_337));
    assert_eq!(main.founder_reward(3_153_601), Amount::ZERO);
    assert_eq!(main.founder_reward_through(3_153_599), atoms(f - 39_954_337));
    assert_eq!(main.founder_reward_through(3_153_600), atoms(f));
    assert_eq!(main.founder_reward_through(u64::MAX), atoms(f));
    assert_eq!(main.genesis_premine(0), atoms(189_000_000_000_000));
    assert_eq!(main.genesis_premine(1), Amount::ZERO);
    assert_eq!(
        189_000_000_000_000 + 2 * f + 5_859_000_000_000_000,
        ISSUANCE_CAP_ATOMIC
    );
    // A short chain in the epoch model: genesis premine, then blocks with every staking
    // budget claimed in full. Issued plus the open budget equals the schedule.
    let mut state = EpochSupplyState::genesis_for(main);
    for h in 0..=3 * 2880 + 17 {
        state.issue_block(h, Amount::ZERO).unwrap();
        if h % 2880 == 0 && h > 0 {
            let e = main.staking_epoch(h) - 1;
            let rest = state.claimable(e);
            state.issue_staking_claim(e, rest).unwrap();
        }
        assert_eq!(
            atoms(state.cumulative_issued().atomic() + state.reserved_staking().atomic()),
            main.scheduled_issuance_through(h).total(),
            "height {h}"
        );
    }
    state.burn(atoms(1_000)).unwrap();
    assert_eq!(
        state.circulating().atomic() + 1_000,
        state.cumulative_issued().atomic()
    );
}

#[test]
fn v2_profile_intervals() {
    let main = EmissionParams::main();
    assert_eq!(main.block_target_seconds, 30);
    assert_eq!(main.blocks_per_day(), 2880);
    assert_eq!(main.pow_families, 3);
    assert_eq!(main.family_block_target_seconds(), 90);
    assert_eq!(main.staking_epoch_blocks, main.blocks_per_day());
    let days = if z0_core::ONE_DAY { 1 } else { 7 };
    assert_eq!(main.reward_maturity_blocks, days * main.blocks_per_day());
    assert_eq!(main.founder_reward_blocks, 3 * 365 * main.blocks_per_day());
    // The claim window must stay within the maturity (bond still locked, evidence can land).
    assert!(STAKING_CLAIM_WINDOW_EPOCHS * main.staking_epoch_blocks <= main.reward_maturity_blocks);
    // The 60/30/10 split at height 1, and 20% of the base per family (one family per block).
    let a = planned_allocation(main.base_subsidy(1));
    assert_eq!(
        (a.miner(), a.staking_budget(), a.development_maintenance()),
        (atoms(802_602_997), atoms(401_301_498), atoms(133_767_166))
    );
    // test() is main() with test placeholders, a one-day reward maturity and one-epoch staking
    // delays.
    let test = EmissionParams::test();
    assert_eq!((test.reward_maturity_blocks, test.staking_activation_epochs, test.staking_unlock_lag_epochs), (2_880, 1, 1));
    let main_timing = if z0_core::ONE_DAY { (2_880, 1, 1) } else { (20_160, 1, 7) };
    assert_eq!((main.reward_maturity_blocks, main.staking_activation_epochs, main.staking_unlock_lag_epochs), main_timing);
    assert_ne!(test.launch_reserve, main.launch_reserve);
    assert!(matches!(test.launch_reserve, RecipientSlot::Placeholder(_)));
    assert_eq!(
        EmissionParams {
            name: main.name,
            launch_reserve: main.launch_reserve,
            founders: main.founders,
            reward_maturity_blocks: main.reward_maturity_blocks,
            staking_activation_epochs: main.staking_activation_epochs,
            staking_unlock_lag_epochs: main.staking_unlock_lag_epochs,
            ..*test
        },
        *main
    );
    for slot in [main.launch_reserve, main.founders[0], main.founders[1]] {
        assert!(
            matches!(slot, RecipientSlot::Placeholder(text) if text.ends_with("(genesis.json)"))
        );
    }
}

/// Main and test are emission v2; the dev profile is not.
#[test]
fn only_main_and_test_are_emission_v2() {
    let main = EmissionParams::main();
    assert_eq!((main.staking_epoch_blocks, main.reward_maturity_blocks), (2880, if z0_core::ONE_DAY { 2880 } else { 20_160 }));
    assert_eq!(main.family_block_target_seconds(), 90);
    assert!(STAKING_CLAIM_WINDOW_EPOCHS * main.staking_epoch_blocks <= main.reward_maturity_blocks);
    assert!(!EmissionParams::dev().is_v2());
    assert!(EmissionParams::main().is_v2() && EmissionParams::test().is_v2());
}

/// `dev()` is today's schedule: same subsidies, same states, and it regenerates
/// `golden_vectors.csv` byte for byte.
#[test]
fn dev_profile_reproduces_todays_vectors_byte_for_byte() {
    let dev_net = EmissionParams::dev();
    assert_eq!(dev_net.emission_end_height(), None);
    assert_eq!(
        EpochSupplyState::genesis(),
        EpochSupplyState::genesis_for(dev_net)
    );
    assert_eq!(
        EpochSupplyState::new(
            atoms(5),
            Amount::ZERO,
            3,
            &[EpochStakingBudget::new(3, atoms(1), Amount::ZERO).unwrap()]
        )
        .unwrap(),
        EpochSupplyState::new_for(
            dev_net,
            atoms(5),
            Amount::ZERO,
            3,
            &[EpochStakingBudget::new(3, atoms(1), Amount::ZERO).unwrap()]
        )
        .unwrap()
    );
    for line in DEV_SCHEDULE.lines().skip(1) {
        let f: Vec<u64> = line
            .split(',')
            .take(6)
            .map(|x| x.parse().unwrap())
            .collect();
        for h in [f[3], f[4], f[4] + 1] {
            assert_eq!(dev_net.base_subsidy(h), scheduled_subsidy(h));
        }
    }
    for h in [0, 1, 5_256_000, 5_256_001, 83_902_342, u64::MAX] {
        assert_eq!(dev_net.base_subsidy(h), scheduled_subsidy(h));
        assert_eq!(dev_net.founder_reward(h), Amount::ZERO);
        assert_eq!(dev_net.genesis_premine(h), Amount::ZERO);
    }

    let mut lines = DEV_GOLDEN.lines();
    let header = lines.next().unwrap();
    let mut out = vec![header.to_string()];
    let columns: Vec<&str> = header.split(',').collect();
    for line in lines {
        let row = Row {
            columns: &columns,
            fields: line.split(',').collect(),
        };
        let h = row.value("height");
        let mut state = SupplyState::new(
            row.amount("cumulative_issued_before_atoms"),
            row.amount("cumulative_burned_before_atoms"),
        )
        .unwrap();
        let before = state;
        let budget = state.block_budget_for(dev_net, h);
        assert_eq!(budget, state.block_budget(h));
        let earned = row.amount("earned_staking_atoms");
        let receipt = state.issue_block(h, earned).unwrap();
        let burn = row.amount("burn_after_atoms");
        state.burn(burn).unwrap();
        let fields: Vec<String> = vec![
            row.text("id").to_string(),
            h.to_string(),
            h.checked_sub(1).map(|i| i.to_string()).unwrap_or_default(),
            before.cumulative_issued().atomic().to_string(),
            before.cumulative_burned().atomic().to_string(),
            before.remaining_issuance().atomic().to_string(),
            budget.scheduled().atomic().to_string(),
            budget.capped().atomic().to_string(),
            budget.miner().atomic().to_string(),
            budget.staking_budget().atomic().to_string(),
            budget.development_maintenance().atomic().to_string(),
            receipt.earned_staking().atomic().to_string(),
            receipt.unearned_staking().atomic().to_string(),
            receipt.actual_issued().atomic().to_string(),
            burn.atomic().to_string(),
            state.cumulative_issued().atomic().to_string(),
            state.cumulative_burned().atomic().to_string(),
            state.circulating().atomic().to_string(),
            state.remaining_issuance().atomic().to_string(),
        ];
        out.push(fields.join(","));
    }
    assert_eq!(out.join("\n") + "\n", DEV_GOLDEN);
}

#[test]
fn development_share_goes_to_stakers_when_the_founders_reward_ends() {
    let main = EmissionParams::main();
    let last = main.founder_reward_blocks;
    assert_eq!(main.development_reward_blocks, last);
    let base = main.base_subsidy(last);
    let before = main.allocation(last, base);
    assert_eq!(before.development_maintenance().atomic(), base.atomic() / 10);
    assert_eq!(before.staking_budget().atomic(), (base.atomic() as u128 * 3 / 10) as u64);
    let base = main.base_subsidy(last + 1);
    let after = main.allocation(last + 1, base);
    assert_eq!(after.development_maintenance(), Amount::ZERO);
    assert_eq!(after.staking_budget().atomic(), (base.atomic() as u128 * 4 / 10) as u64);
    assert_eq!(after.miner().atomic() + after.staking_budget().atomic(), base.atomic());
    assert_eq!(main.block_reward(last + 1).allocation, after);
    let dev = EmissionParams::dev();
    assert_eq!(dev.allocation(u64::MAX / 2, base), z0_core::planned_allocation(base));
}
