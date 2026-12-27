//! The live main genesis (`tests/fixtures/main-genesis.json`, as shipped in the network bundle)
//! under this release: it passes the main profile, keeps its genesis id and validation tag, and
//! the rules of the 2.0.0 upgrade stay compiled in, outside the tag and the genesis.

use z0_node::profile::{self, rules, Profile};
use z0_node::NetworkParams;

/// Values release 1.1.3 computes for the main genesis, and for the same genesis as a test network.
const MAIN_GENESIS_ID: &str = "8b7259fec053423dc773d9be0c484b5752139e0c90425091454633ac202145aee10a5058f53d94be1e7c8fefaa9e5f12d856d1a2edc592c919a5664aa14a18e1";
const MAIN_TAG: &str = "3da0431206f2f0453079318049aad9300aa9d06ddc7534d130359af1e00e4db0";
const TEST_TAG: &str = "3af2772ce05866a8c972198139b16ba2f6742cb1a253669b43589466be475695";

fn main_genesis() -> NetworkParams {
    serde_json::from_slice(include_bytes!("fixtures/main-genesis.json")).unwrap()
}

/// The main genesis as a test network: the test name, profile and finality.
fn as_test(main: &NetworkParams) -> NetworkParams {
    let mut test = main.clone();
    test.network = "z0-test".into();
    test.profile.as_mut().unwrap().name = "test".into();
    test.finality = Some(profile::finality(Profile::Test, test.emission()));
    test
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_main_genesis_passes_the_main_profile_with_its_genesis_id() {
    let main = main_genesis();
    assert_eq!(Profile::of(&main), Ok(Profile::Main));
    profile::check(&main).unwrap();
    assert_eq!(hex(&z0_node::node::genesis_id(&main).unwrap()), MAIN_GENESIS_ID);
    assert_eq!(main.finality, Some(profile::finality(Profile::Main, main.emission())));
}

#[test]
fn main_and_test_validation_tags_are_those_of_release_1_1_3() {
    let main = main_genesis();
    assert_eq!(hex(&main.validation_tag()), MAIN_TAG);
    assert_eq!(hex(&main.chain().validation_tag), MAIN_TAG);
    let test = as_test(&main);
    assert_eq!(hex(&test.validation_tag()), TEST_TAG);
}

#[test]
fn weekly_keys_on_main_are_a_compiled_rule_outside_the_tag() {
    let main = main_genesis();
    let fork = rules::WEEKLY_KEYS_FROM.expect("the 2.0.0 height");
    let week = z0_ledger::finality::WEEK_EPOCHS * main.emission().staking_epoch_blocks;
    for p in [main.clone(), as_test(&main)] {
        let f = p.finality_params().unwrap().unwrap();
        assert_eq!(f.weekly_from, Some(fork + week));
        f.validate_for(p.emission().staking_epoch_blocks).unwrap();
        // Weekly registrations, the first weekly data a block may hold, start with the upgrade.
        assert_eq!(f.weekly_start(p.emission().staking_epoch_blocks), Some(fork));
        assert_eq!(p.finality.as_ref().unwrap().weekly_from, None);
        assert_eq!(p.state_commit_height().unwrap(), Some(fork));
    }
    // Written into the file it changes no tag, and the profile refuses it.
    let mut with = main.clone();
    with.finality.as_mut().unwrap().weekly_from = Some(fork + week);
    assert_eq!(hex(&with.validation_tag()), MAIN_TAG);
    assert!(profile::check(&with).is_err());
    // Suite 4 starts at the upgrade too and suite 5 with the 2027 rules, above the fork floor,
    // outside the tag.
    let forks = main.payment_forks().unwrap();
    let at = |n| forks.iter().find(|f| f.suite.suite == n).map(|f| f.suite.activation_height);
    assert_eq!((at(4), at(5)), (Some(fork), Some(z0_ledger::z0_core::RULES_HEIGHT)));
    assert!(forks.iter().all(|f| f.suite.activation_height > rules::FORK_FLOOR));
    // Dev networks keep the file's value.
    let mut dev = NetworkParams::dev(1_900_000_000);
    dev.finality = Some(z0_node::params::FinalityPins { weekly_from: Some(30_240), ..z0_node::params::FinalityPins::dev(14_400) });
    assert_eq!(dev.finality_params().unwrap().unwrap().weekly_from, Some(30_240));
}
