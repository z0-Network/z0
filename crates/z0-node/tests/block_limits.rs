//! Consensus size limits in z0d: the profile's limits, and
//! templates that never exceed the block byte limit.

use z0_ledger::stake::{StakeKind, StakeTx};
use z0_ledger::{encode_block_body, BlockBody, BlockLimits, PaymentTx, DEFAULT_PROOF_SUITE, DEFAULT_STAKE_PROOF_SUITE};
use z0_node::node::{fit_block_bytes, fit_block_bytes_with, TEMPLATE_REWARD_RESERVE};
use z0_node::params::NetworkParams;
use z0_node::profile::{block_limits, rules, ProfilePins};

fn pay(n: u8, proof: usize) -> PaymentTx {
    PaymentTx { statement: vec![n; 300], proof: vec![n; proof], reference_height: 7, proof_suite: DEFAULT_PROOF_SUITE }
}

fn stake(n: u8, proof: usize) -> StakeTx {
    StakeTx { kind: StakeKind::Attestation, statement: vec![n; 200], proof: vec![n; proof], reference_height: 0, proof_suite: DEFAULT_STAKE_PROOF_SUITE }
}

fn size(p: &[PaymentTx], s: &[StakeTx]) -> usize {
    encode_block_body(&BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: p.to_vec(), reward_openings: vec![], aggregate: None }, s).len()
}

#[test]
fn profile_limits() {
    let dev = NetworkParams::dev(1_800_000_000);
    assert_eq!(block_limits(&dev), BlockLimits::legacy_dev(), "dev rules: suite 1 proofs up to the fixed ceiling, stated explicitly");
    let mut main = NetworkParams::dev(1_800_000_000);
    main.profile = Some(ProfilePins { name: "main".into(), launch_reserve: String::new(), founders: [String::new(), String::new()], dev_options: vec![] });
    let l = block_limits(&main);
    assert_eq!(l.max_block_bytes, Some(rules::MAX_BLOCK_BYTES));
    assert_eq!(l.payment_proof_limit(rules::PAYMENT_SUITE.0), rules::PAYMENT_PROOF_BYTES);
    assert_eq!(l.stake_proof_limit(rules::STAKE_SUITE.0), rules::STAKE_PROOF_BYTES);
    // A full block fits a p2p message of a node without payments.
    assert!(rules::MAX_BLOCK_BYTES <= z0_node::p2p::MAX_MESSAGE as usize / 2);
    assert!(rules::PAYMENT_PROOF_BYTES + TEMPLATE_REWARD_RESERVE < rules::MAX_BLOCK_BYTES);
}

#[test]
fn templates_stay_within_the_block_byte_limit() {
    let payments = vec![pay(1, 4000), pay(2, 9000), pay(3, 1000)];
    let stakes = vec![stake(4, 3000), stake(5, 500)];
    let all = size(&payments, &stakes);
    // No limit: everything is kept.
    let (p, s) = fit_block_bytes(&BlockLimits::default(), payments.clone(), stakes.clone());
    assert_eq!((p.len(), s.len()), (3, 2));
    // Room for everything at exactly the limit.
    let exact = BlockLimits { max_block_bytes: Some(all + TEMPLATE_REWARD_RESERVE + 16), ..Default::default() };
    let (p, s) = fit_block_bytes(&exact, payments.clone(), stakes.clone());
    assert_eq!((p.len(), s.len()), (3, 2));
    // Less room: the 9000-byte payment is skipped, the smaller ones after it still fit, and the
    // result is within the limit with the reward reserve left over.
    let max = TEMPLATE_REWARD_RESERVE + size(&[pay(1, 4000), pay(3, 1000)], &[stake(4, 3000), stake(5, 500)]) + 64;
    let tight = BlockLimits { max_block_bytes: Some(max), ..Default::default() };
    let (p, s) = fit_block_bytes(&tight, payments.clone(), stakes.clone());
    assert_eq!(p.iter().map(|t| t.statement[0]).collect::<Vec<_>>(), vec![1, 3]);
    assert_eq!(s.len(), 2);
    assert!(size(&p, &s) + TEMPLATE_REWARD_RESERVE <= max);
    // Nothing fits: an empty template.
    let none = BlockLimits { max_block_bytes: Some(TEMPLATE_REWARD_RESERVE + 200), ..Default::default() };
    let (p, s) = fit_block_bytes(&none, payments, stakes);
    assert!(p.is_empty() && s.is_empty());
}

/// The real zero-knowledge proofs of main's suites fit the limits: every payment proof
/// (PA2-MAIN, all shapes) and stake proof (SA2-MAIN, all programs) is below its suite's proof
/// limit, and a block with the largest of each (plus the reward reserve) is below the block
/// limit. `Z0_PROOF_FILES`: a directory of `pay_*.proof` and `stake_*.proof` files from
/// `pa2-prover prove` / `sa2-prover prove` against the pinned packages.
#[test]
#[ignore = "needs real proofs (see the doc comment)"]
fn real_pqzk_proofs_fit_the_limits() {
    let dir = std::path::PathBuf::from(std::env::var("Z0_PROOF_FILES").expect("set Z0_PROOF_FILES"));
    let (mut pays, mut stakes) = (vec![], vec![]);
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let len = std::fs::metadata(&p).unwrap().len() as usize;
        if name.starts_with("pay_") && name.ends_with(".proof") {
            pays.push((name, len));
        } else if name.starts_with("stake_") && name.ends_with(".proof") {
            stakes.push((name, len));
        }
    }
    assert!(!pays.is_empty() && !stakes.is_empty(), "payment and stake proofs in {}", dir.display());
    for (name, len) in pays.iter().chain(&stakes) {
        eprintln!("{name}: {len} bytes");
    }
    let max_pay = pays.iter().map(|x| x.1).max().unwrap();
    let max_stake = stakes.iter().map(|x| x.1).max().unwrap();
    assert!(max_pay <= rules::PAYMENT_PROOF_BYTES, "largest payment proof {max_pay} B above {}", rules::PAYMENT_PROOF_BYTES);
    assert!(max_stake <= rules::STAKE_PROOF_BYTES, "largest stake proof {max_stake} B above {}", rules::STAKE_PROOF_BYTES);
    let block = size(&[pay(1, max_pay)], &[stake(2, max_stake)]) + TEMPLATE_REWARD_RESERVE;
    assert!(block <= rules::MAX_BLOCK_BYTES, "block with the largest proofs {block} B above {}", rules::MAX_BLOCK_BYTES);
    eprintln!(
        "largest payment proof {max_pay} B, stake proof {max_stake} B; a block holds {} of the largest payments",
        (rules::MAX_BLOCK_BYTES - TEMPLATE_REWARD_RESERVE) / (max_pay + 400)
    );
}

#[test]
fn a_template_is_fitted_with_its_aggregate_section() {
    let payments = vec![pay(1, 4000), pay(2, 1000)];
    let max = TEMPLATE_REWARD_RESERVE + size(&payments, &[]) + 64;
    let limits = BlockLimits { max_block_bytes: Some(max), ..Default::default() };
    let section = |n: usize| z0_ledger::aggregate::AggregateSection { version: z0_ledger::aggregate::SECTION_VERSION, root_suite: 9, count: 2, root_proof: vec![1; n] };
    // Without a section, or with a small one, both fit; a large section leaves room for less.
    assert_eq!(fit_block_bytes_with(&limits, payments.clone(), vec![], None).0.len(), 2);
    assert_eq!(fit_block_bytes_with(&limits, payments.clone(), vec![], Some(&section(16))).0.len(), 2);
    let (p, _) = fit_block_bytes_with(&limits, payments, vec![], Some(&section(2000)));
    assert_eq!(p.iter().map(|t| t.statement[0]).collect::<Vec<_>>(), vec![2]);
}
