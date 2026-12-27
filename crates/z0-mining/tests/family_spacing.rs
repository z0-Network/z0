//! Per-family minimum spacing by header time (`work::family_min_time`) on main work rules:
//! what a block may be stamped, what a template stamps, and how many blocks one family can
//! add per hour whatever its hashrate.
use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::auxpow::PowHash;
use z0_mining::miner::{mine, mine_with_pow};
use z0_mining::parents::{build_coinbase, ProofFamily, LITECOIN};
use z0_mining::treasury::TreasuryParams;
use z0_mining::work::{family_min_time, states_after_block, median_time, MAINNET_FAMILY_MIN_SPACING, MAINNET_FUTURE_LIMIT, MAINNET_HALF_LIFE, MEDIAN_WINDOW};
use z0_mining::{expected_target, family_spacing_at, Chain, ChainError, FamilyParams, FamilyState, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;
const G: u64 = 1_800_000_000;
const SHA: usize = 0;
const QPOW: usize = 1;
const SCRYPT: usize = 2;

struct RejectProofs;
impl PaymentProofVerifier for RejectProofs {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments".into())
    }
}
struct TestRewards;
impl RewardPolicy for TestRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], _: &[Digest64], _: &[Vec<u8>]) -> Result<u64, String> {
        Ok(0)
    }
}

/// Main work rules with every initial target at 2^bits.
fn params(bits: u32, family_min_spacing: u64) -> WorkParams {
    let fam = |family| FamilyParams { family, initial_target: U320::pow2(bits), easiest_target: U320::pow2(255) };
    WorkParams {
        genesis_time: G,
        families: vec![fam(ProofFamily::Sha256dAuxPow), fam(ProofFamily::QuantusQpow), fam(ProofFamily::ScryptAuxPow)],
        aux_chain_id: CHAIN_ID,
        block_spacing: 30,
        half_life: MAINNET_HALF_LIFE,
        future_limit: MAINNET_FUTURE_LIMIT,
        family_min_spacing,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: TreasuryParams::dev(),
    }
}

fn chain() -> Chain {
    let lp = ChainParams { chain_id: [0x31; 32], protocol_version: 1, validation_tag: [0x42; 32], anchor_window: 1440, payment_window: 480 };
    Chain::new(lp, params(250, MAINNET_FAMILY_MIN_SPACING), Box::new(RejectProofs), Box::new(TestRewards)).unwrap()
}

fn seal_for(family: usize, commitment: [u8; 32], target: &U320) -> Seal {
    let t = TreasuryParams::dev();
    match family {
        SHA => Seal::AuxPow(mine(commitment, CHAIN_ID, target, None, 0)),
        QPOW => Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(0x51, t.quantus_rewards_preimage), commitment, &target.to_be_bytes().unwrap(), 1 << 22).expect("qpow")),
        _ => {
            let script = t.sha256d_script.clone();
            Seal::ScryptAuxPow(mine_with_pow(commitment, CHAIN_ID, target, None, 2, PowHash::Scrypt, move |root, size, nonce| {
                build_coinbase(&LITECOIN, 2_900_000, root, size, nonce, &[(1_000_000, script.clone())], b"").unwrap()
            }))
        }
    }
}

type Id = [u8; 64];

/// Mine a block of `family` on `parent` stamped `time` and submit it at local time `now`.
fn add_at(c: &mut Chain, parent: Id, family: usize, time: u64, now: u64) -> Result<(Id, Submitted), ChainError> {
    let mut reward = [family as u8; 64];
    reward[..8].copy_from_slice(&time.to_be_bytes());
    reward[8..40].copy_from_slice(&parent[..32]);
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![reward], payments: vec![], reward_openings: vec![], aggregate: None };
    let header = c.template(&parent, family, &b, time)?;
    b.header_commitment = header.commitment();
    let seal = seal_for(family, header.aux_hash(), &header.target_value());
    c.submit(&header, &seal, b, now)
}

fn add(c: &mut Chain, parent: Id, family: usize, time: u64) -> Result<(Id, Submitted), ChainError> {
    add_at(c, parent, family, time, time)
}

#[test]
fn a_block_44_s_after_its_family_ancestor_is_refused_and_45_s_is_accepted() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    // The first block of a family is bound from the genesis.
    assert_eq!(add(&mut c, g, SHA, G + 44), Err(ChainError::FamilySpacing));
    let (s1, _) = add(&mut c, g, SHA, G + 45).unwrap();
    let (q1, _) = add(&mut c, s1, QPOW, G + 46).unwrap();
    let (y1, _) = add(&mut c, q1, SCRYPT, G + 47).unwrap();
    // The rule looks at the nearest ancestor of the same family, not at the parent.
    assert_eq!(add(&mut c, y1, SHA, G + 89), Err(ChainError::FamilySpacing));
    assert_eq!(add(&mut c, y1, QPOW, G + 90), Err(ChainError::FamilySpacing));
    assert_eq!(add(&mut c, y1, SHA, G + 90).unwrap().1, Submitted::Extended);
    let tip = c.ledger().tip_id();
    assert_eq!(add(&mut c, tip, QPOW, G + 91).unwrap().1, Submitted::Extended);
    // It follows the branch: on y1 the Scrypt ancestor is y1 itself, whatever the tip holds.
    assert_eq!(add(&mut c, y1, SCRYPT, G + 91), Err(ChainError::FamilySpacing));
    assert_eq!(add(&mut c, y1, SCRYPT, G + 92).unwrap().1, Submitted::SideBranch);
}

#[test]
fn the_distance_follows_the_active_families() {
    let p = params(250, MAINNET_FAMILY_MIN_SPACING);
    let window = p.active_window();
    let now = G + 10 * window;
    let state = |time| FamilyState { blocks: 5, time, mark: time, lag: 0, anchor: 0, offset: 0 };
    let none = FamilyState::genesis(G);
    // Three, two and one active family: 45 s, 30 s and 15 s after the family's latest block,
    // half of the 90 s, 60 s and 30 s the family aims at.
    assert_eq!(family_min_time(&p, &[state(now - 60), state(now - 30), state(now)], now, 0, 1), Some(now - 15));
    assert_eq!(family_min_time(&p, &[state(now - 60), state(now - 30), none], now, 0, 1), Some(now - 30));
    assert_eq!(family_min_time(&p, &[state(now - 60), none, none], now, 0, 1), Some(now - 45));
    // A family silent for the whole window no longer counts; the returning one itself does.
    assert_eq!(family_min_time(&p, &[state(now - window), state(now - window), state(now)], now, 0, 1), Some(now - window + 30));
    assert_eq!(family_min_time(&p, &[state(now - window), state(now - window), state(now)], now, 2, 1), Some(now + 15));
    // Before its first block a family is bound from the genesis, with every family counted,
    // so the rule holds from the first block of a network.
    assert_eq!(family_min_time(&p, &[none, none, none], G, 2, 1), Some(G + 45));
    // The rule off (dev): no bound.
    assert_eq!(family_min_time(&params(250, 0), &[state(now - 60), state(now - 30), state(now)], now, 0, 1), None);
    // The distance may not exceed half the family spacing: a family can always run at twice
    // its schedule, so its difficulty can rise.
    assert!(params(250, 46).validate().is_err());
    assert!(params(250, 45).validate().is_ok());
}

/// Below the height of the second rules a family alone keeps the gap of two and a silence
/// eases without bound; from it, half its spacing and the easiest target at most.
#[test]
fn the_second_rules_start_at_their_height() {
    let mut p = params(250, MAINNET_FAMILY_MIN_SPACING);
    p.rules_v2_height = 1_000;
    let now = G + 10 * p.active_window();
    let state = FamilyState { blocks: 5, time: now, mark: now, lag: 0, anchor: 0, offset: 0 };
    let none = FamilyState::genesis(G);
    let alone = [state, none, none];
    assert_eq!(family_min_time(&p, &alone, now, 0, 999), Some(now + 30));
    assert_eq!(family_min_time(&p, &alone, now, 0, 1_000), Some(now + 15));
    // A day of silence, then a block: the first rules keep it all, the second only the cap.
    let late = now + 86_400;
    let old = states_after_block(&p, &alone, now, 0, late, 999)[0];
    let new = states_after_block(&p, &alone, now, 0, late, 1_000)[0];
    let target = |s: FamilyState| expected_target(&p, 0, &[s, none, none], s.mark);
    assert_eq!((target(old), target(new)), (U320::pow2(255), U320::pow2(255)));
    let after = |s: FamilyState, h| states_after_block(&p, &[s, none, none], s.time, 0, s.time + 15, h)[0];
    // Two early blocks: the first is still judged within the silence, the second is not.
    assert_eq!(target(after(after(old, 999), 999)), U320::pow2(255), "first rules: still far beyond the easiest");
    assert!(target(after(after(new, 1_001), 1_002)) < U320::pow2(255), "second rules: the difficulty rises");
}

#[test]
fn templates_take_the_later_of_the_median_and_the_family_bound() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    assert_eq!(c.min_time(&g, SHA), Ok(G + 45));
    let (s1, _) = add(&mut c, g, SHA, G + 100).unwrap();
    let (q1, _) = add(&mut c, s1, QPOW, G + 101).unwrap();
    // Scrypt has no block yet: its bound from the genesis has passed, the median rule decides.
    assert_eq!(c.min_time(&q1, SCRYPT), Ok(G + 101));
    // Every family counts from the genesis: 45 s after the family's own block.
    assert_eq!(c.min_time(&q1, SHA), Ok(G + 145));
    let (y1, _) = add(&mut c, q1, SCRYPT, G + 102).unwrap();
    assert_eq!(c.min_time(&y1, SHA), Ok(G + 145));
    assert_eq!(c.min_time(&y1, QPOW), Ok(G + 146));
    assert_eq!(c.min_time(&y1, SCRYPT), Ok(G + 147));
    assert_eq!(c.min_time(&y1, 3), Err(ChainError::BadFamily));
    assert_eq!(c.min_time(&[9; 64], SHA), Err(ChainError::UnknownParent));
    // A block stamped exactly there is valid, one second earlier is not.
    assert_eq!(add(&mut c, y1, SHA, G + 144), Err(ChainError::FamilySpacing));
    assert_eq!(add(&mut c, y1, SHA, G + 145).unwrap().1, Submitted::Extended);
}

/// One of three active families mining as fast as it can stamp: at local time `now` the
/// nodes take the blocks stamped up to `now` + 300 s, one per 45 s, and defer the next. Six
/// blocks of head start, then one more every 45 s of real time.
#[test]
fn one_family_cannot_run_more_than_the_future_limit_ahead() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let now = G + 1_000;
    let (s1, _) = add_at(&mut c, g, SHA, now - 2, now).unwrap();
    let (y1, _) = add_at(&mut c, s1, SCRYPT, now - 1, now).unwrap();
    let (mut tip, _) = add_at(&mut c, y1, QPOW, now, now).unwrap();
    let mut taken = 0;
    loop {
        let time = c.min_time(&tip, QPOW).unwrap();
        match add_at(&mut c, tip, QPOW, time, now) {
            Ok((id, how)) => {
                assert_eq!(how, Submitted::Extended);
                tip = id;
                taken += 1;
            }
            Err(e) => {
                assert_eq!(e, ChainError::Deferred);
                break;
            }
        }
    }
    assert_eq!(taken, MAINNET_FUTURE_LIMIT / MAINNET_FAMILY_MIN_SPACING);
    // One distance later the deferred block is taken, and only that one.
    let later = now + MAINNET_FAMILY_MIN_SPACING;
    let time = c.min_time(&tip, QPOW).unwrap();
    let (next, how) = add_at(&mut c, tip, QPOW, time, later).unwrap();
    assert_eq!(how, Submitted::Extended);
    let time = c.min_time(&next, QPOW).unwrap();
    assert_eq!(add_at(&mut c, next, QPOW, time, later), Err(ChainError::Deferred));
}

struct Rng(u64);
impl Rng {
    /// Uniform in (0, 1), xorshift64*.
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        ((self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
}

fn tf(t: U320) -> f64 {
    t.limbs().iter().enumerate().map(|(i, l)| *l as f64 * 2f64.powi(64 * i as i32)).sum()
}

/// Launch model on the consensus functions: three families, each a Poisson process against
/// its current target, where QPoW has `factor` times the hashrate its initial target assumes.
/// Miners stamp max(now, median + 1, family bound); a block stamped beyond now + limit is
/// held until the nodes take it. Returns the QPoW blocks with real time in the first ten
/// minutes and the first hour, and the highest QPoW count in any hour of the first six.
fn flood(family_min_spacing: u64, factor: f64, seed: u64) -> (usize, usize, usize) {
    let p = params(236, family_min_spacing);
    let base = 2f64.powi(256) / tf(p.families[0].initial_target) / 90.0;
    let rate = [base, base * factor, base];
    let mut rng = Rng(seed | 1);
    let mut now = G as f64;
    let mut states = vec![FamilyState::genesis(G); 3];
    let mut stamps = vec![G];
    let mut qpow = vec![];
    while now < G as f64 + 6.0 * 3600.0 {
        let parent = *stamps.last().unwrap();
        let median = median_time(&stamps[stamps.len().saturating_sub(MEDIAN_WINDOW)..]);
        let mut best: Option<(f64, usize, u64)> = None;
        for f in 0..3 {
            let per_second = rate[f] * tf(expected_target(&p, f, &states, parent)) / 2f64.powi(256);
            let found = now - rng.unit().ln() / per_second;
            let floor = family_min_time(&p, &states, parent, f, 1).unwrap_or(0).max(median + 1);
            let ready = found.max(floor as f64 - p.future_limit as f64);
            if best.map_or(true, |b| ready < b.0) {
                best = Some((ready, f, floor));
            }
        }
        let (ready, f, floor) = best.unwrap();
        now = ready;
        let stamp = (now as u64).max(floor);
        states[f] = states[f].after_block(&p, parent, stamp, family_spacing_at(&p, &states, parent, f));
        stamps.push(stamp);
        if f == QPOW {
            qpow.push(now - G as f64);
        }
    }
    assert!(states.iter().all(|s| s.blocks > 0));
    let within = |from: f64, to: f64| qpow.iter().filter(|t| **t >= from && **t < to).count();
    let worst_hour = (10..=300).map(|i| within(i as f64 * 60.0, i as f64 * 60.0 + 3600.0)).max().unwrap();
    (within(0.0, 600.0), within(0.0, 3600.0), worst_hour)
}

/// A family with 2000x, 100x or 10x the hashrate its target assumes adds at most one block
/// per 45 s plus the 300 s of future time, from the first block of the network: 87 in any
/// hour and 20 in the first ten minutes. Without the rule the fast half-life beyond the knee
/// holds the same 2000x launch to about as many.
#[test]
fn a_flooding_family_adds_at_most_87_blocks_per_hour() {
    for factor in [2000.0, 100.0, 10.0] {
        for seed in [3, 5, 7] {
            let (ten_minutes, hour, worst_hour) = flood(MAINNET_FAMILY_MIN_SPACING, factor, seed);
            assert!(worst_hour <= 87, "{factor}x seed {seed}: {worst_hour} in the worst hour");
            assert!(ten_minutes <= 20 && hour <= 87, "{factor}x seed {seed}: {ten_minutes} in ten minutes, {hour} in the first hour");
        }
    }
    let (ten_minutes, hour, _) = flood(0, 2000.0, 3);
    assert!(ten_minutes <= 30 && hour <= 87, "without the rule: {ten_minutes} in ten minutes, {hour} in the first hour");
}

/// QPoW mining alone with `factor` times the hashrate its initial target assumes at 30 s,
/// stamping max(now, median + 1, family bound). Returns the QPoW blocks in hours 2 to 6 and
/// the work of the last target over the initial one.
fn alone(family_min_spacing: u64, factor: f64, seed: u64) -> (usize, f64) {
    let p = params(236, family_min_spacing);
    let rate = 2f64.powi(256) / tf(p.families[QPOW].initial_target) / 30.0 * factor;
    let mut rng = Rng(seed | 1);
    let mut now = G as f64;
    let mut states = vec![FamilyState::genesis(G); 3];
    let mut stamps = vec![G];
    let mut times = vec![];
    while now < G as f64 + 6.0 * 3600.0 {
        let parent = *stamps.last().unwrap();
        let median = median_time(&stamps[stamps.len().saturating_sub(MEDIAN_WINDOW)..]);
        let per_second = rate * tf(expected_target(&p, QPOW, &states, parent)) / 2f64.powi(256);
        let found = now - rng.unit().ln() / per_second;
        let floor = family_min_time(&p, &states, parent, QPOW, 1).unwrap_or(0).max(median + 1);
        now = found.max(floor as f64 - p.future_limit as f64);
        let stamp = (now as u64).max(floor);
        states[QPOW] = states[QPOW].after_block(&p, parent, stamp, family_spacing_at(&p, &states, parent, QPOW));
        stamps.push(stamp);
        times.push(now - G as f64);
    }
    let last = expected_target(&p, QPOW, &states, *stamps.last().unwrap());
    let blocks = times.iter().filter(|t| **t >= 3600.0 && **t < 6.0 * 3600.0).count();
    (blocks, tf(p.families[QPOW].initial_target) / tf(last))
}

/// A family mining alone with more hashrate than its target asks for raises its difficulty
/// to meet that hashrate and settles at one block per 30 s: about 600 blocks in hours 2 to 6.
#[test]
fn a_family_mining_alone_raises_its_difficulty() {
    for factor in [1000.0, 30.0, 4.0] {
        for seed in [3, 5, 7] {
            let (blocks, raised) = alone(MAINNET_FAMILY_MIN_SPACING, factor, seed);
            assert!((540..=660).contains(&blocks), "{factor}x seed {seed}: {blocks} blocks in hours 2 to 6");
            assert!(raised > factor / 2.0 && raised < factor * 2.0, "{factor}x seed {seed}: difficulty raised {raised}x");
        }
    }
}

fn target_at(c: &Chain, parent: Id, family: usize, time: u64) -> U320 {
    let b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[family as u8; 64]], payments: vec![], reward_openings: vec![], aggregate: None };
    c.template(&parent, family, &b, time).unwrap().target_value()
}

/// A chain that stopped restarts on its own: once a block is stamped more than the stall
/// grace after its parent, every target follows the block time.
#[test]
fn a_stalled_chain_eases_with_the_clock() {
    let mut c = chain();
    let g = c.ledger().genesis_id();
    let grace = params(250, 0).stall_grace();
    assert_eq!(grace, 600);
    // Up to the grace a block cannot move its own target with its stamp.
    assert_eq!(target_at(&c, g, SHA, G + 45), U320::pow2(250));
    assert_eq!(target_at(&c, g, SHA, G + grace), U320::pow2(250));
    for f in [SHA, QPOW, SCRYPT] {
        assert_eq!(target_at(&c, g, f, G + grace + MAINNET_HALF_LIFE), U320::pow2(251));
        // Beyond the knee the work halves every tenth of a half-life.
        assert_eq!(target_at(&c, g, f, G + grace + MAINNET_HALF_LIFE + 120), U320::pow2(253));
    }
    // The block that ends the stall is valid at the eased target, and the other families
    // then see the whole silence at once.
    let late = G + grace + MAINNET_HALF_LIFE + 120;
    let (s1, how) = add(&mut c, g, SHA, late).unwrap();
    assert_eq!(how, Submitted::Extended);
    assert!(target_at(&c, s1, QPOW, late + 1) > U320::pow2(253));
    // The stalled block carries the relayed parent headers the silent blocks would have.
    assert_eq!(c.relay_budget(&g, G + 30), Some(1));
    assert_eq!(c.relay_budget(&g, G + 31), Some(2));
    assert_eq!(c.relay_budget(&g, G + 13 * 60), Some(26));
    assert_eq!(c.relay_budget(&g, late), Some(32));
    assert_eq!(c.relay_budget(&s1, late + 1), Some(1));
}
