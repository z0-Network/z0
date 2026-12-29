//! Fork choice (`work::block_weight`) against attackers on a three-family chain: one family
//! at a large multiple of its honest hashrate, a share of all three, a family that was idle,
//! a family far from equilibrium at launch, and one family offline. Every block is mined for
//! real at test targets; a block's time is also the local time of its submission.
use z0_ledger::{BlockBody, ChainParams, PaymentProofVerifier, RewardPolicy};
use z0_mining::auxpow::PowHash;
use z0_mining::miner::{mine, mine_with_pow};
use z0_mining::parents::{build_coinbase, ProofFamily, LITECOIN};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Chain, ChainError, ChildHeader, FamilyParams, Seal, Submitted, WorkParams, U320};
use z0_relation::{Digest64, TransportContext};

const CHAIN_ID: u32 = 0x7A30;
const G: u64 = 1_800_000_000;
const DEPTH: u64 = 20;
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

/// Main work rules with test targets 2^bits for [sha, qpow, scrypt].
fn params(bits: [u32; 3]) -> WorkParams {
    let fam = |family, bits| FamilyParams { family, initial_target: U320::pow2(bits), easiest_target: U320::pow2(255) };
    WorkParams {
        genesis_time: G,
        families: vec![fam(ProofFamily::Sha256dAuxPow, bits[0]), fam(ProofFamily::QuantusQpow, bits[1]), fam(ProofFamily::ScryptAuxPow, bits[2])],
        aux_chain_id: CHAIN_ID,
        block_spacing: 30,
        half_life: 7_200,
        future_limit: 300,
        family_min_spacing: 30,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: TreasuryParams::dev(),
    }
}

fn chain_with(bits: [u32; 3]) -> Chain {
    let lp = ChainParams { chain_id: [0x31; 32], protocol_version: 1, validation_tag: [0x42; 32], anchor_window: 1440, payment_window: 480 };
    Chain::new(lp, params(bits), Box::new(RejectProofs), Box::new(TestRewards)).unwrap()
}

fn chain() -> Chain {
    chain_with([250; 3])
}

fn chain_split(parent_split_height: u64) -> Chain {
    let lp = ChainParams { chain_id: [0x31; 32], protocol_version: 1, validation_tag: [0x42; 32], anchor_window: 1440, payment_window: 480 };
    let work = WorkParams { parent_split_height, tie_rank_height: parent_split_height, ..params([250; 3]) };
    Chain::new(lp, work, Box::new(RejectProofs), Box::new(TestRewards)).unwrap()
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
type Block = (ChildHeader, Seal, BlockBody);

/// A block of `family` on `parent` at `time`; `c` must know the parent.
fn build(c: &Chain, parent: Id, family: usize, time: u64) -> Block {
    // A distinct reward commitment per block (the ledger refuses a repeated one).
    let mut reward = [family as u8; 64];
    reward[..8].copy_from_slice(&time.to_be_bytes());
    reward[8..40].copy_from_slice(&parent[..32]);
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![reward], payments: vec![], reward_openings: vec![], aggregate: None };
    let header = c.template(&parent, family, &b, time).unwrap();
    b.header_commitment = header.commitment();
    let seal = seal_for(family, header.aux_hash(), &header.target_value());
    (header, seal, b)
}

fn offer(c: &mut Chain, b: &Block) -> (Id, Submitted) {
    c.submit(&b.0, &b.1, b.2.clone(), b.0.time).unwrap()
}

fn add(c: &mut Chain, parent: Id, family: usize, time: u64) -> (Id, Submitted) {
    let b = build(c, parent, family, time);
    offer(c, &b)
}

/// Extend the tip with one block per 30 s from `time`, families from `family(height)`.
/// Returns the block ids by height (index 0 is the genesis) appended to `ids`.
fn grow(c: &mut Chain, ids: &mut Vec<Id>, count: u64, family: impl Fn(u64) -> usize) {
    for _ in 0..count {
        let h = ids.len() as u64;
        let (id, how) = add(c, *ids.last().unwrap(), family(h), G + 30 * h);
        assert_eq!(how, Submitted::Extended);
        ids.push(id);
    }
}

/// A private branch from height `from` with one block per `step` seconds, families from
/// `family(index)`, offered to `c` block by block. Returns the 1-based index of the block
/// that made `c` reorganize, if any.
fn attack(c: &mut Chain, ids: &[Id], from: usize, count: u64, step: u64, family: impl Fn(u64) -> usize) -> Option<u64> {
    let mut parent = ids[from];
    for j in 1..=count {
        let (id, how) = add(c, parent, family(j), G + 30 * from as u64 + step * j + 1);
        match how {
            Submitted::SideBranch => parent = id,
            Submitted::Reorganized => return Some(j),
            other => panic!("attacker block {j}: {other:?}"),
        }
    }
    None
}

fn rotate(h: u64) -> usize {
    (h % 3) as usize
}

/// The reported attack: a thin Scrypt lane (two blocks in sixty), then a Scrypt-only branch
/// from twenty blocks below the tip. Two nodes one block apart apply the depth rule as z0d
/// does. Neither follows the branch and they stay on one chain.
#[test]
fn a_thin_family_cannot_replace_the_work_of_two() {
    let honest = |h: u64| if h == 5 || h == 25 { SCRYPT } else if h % 2 == 0 { SHA } else { QPOW };
    let deliver = |c: &mut Chain, b: &Block| {
        let r = c.submit(&b.0, &b.1, b.2.clone(), b.0.time.max(G + 30 * 61));
        let target = c.ledger().tip_height().saturating_sub(DEPTH);
        if target > c.ledger().finalized_height() {
            c.finalize(target).unwrap();
        }
        r
    };
    let (mut a, mut b, mut x) = (chain(), chain(), chain());
    for c in [&mut a, &mut b] {
        c.set_finality_depth(Some(DEPTH)).unwrap();
    }
    let mut ids = vec![x.ledger().genesis_id()];
    let mut blocks = vec![];
    for h in 1..=61u64 {
        let blk = build(&x, ids[h as usize - 1], honest(h), G + 30 * h);
        ids.push(offer(&mut x, &blk).0);
        if h <= 60 {
            assert_eq!(deliver(&mut a, &blk).unwrap().1, Submitted::Extended);
        }
        assert_eq!(deliver(&mut b, &blk).unwrap().1, Submitted::Extended);
        blocks.push(blk);
    }
    assert_eq!(x.tip_family_blocks(), vec![30, 29, 2]);
    assert_eq!((a.ledger().tip_height(), a.ledger().finalized_height()), (60, 40));
    assert_eq!((b.ledger().tip_height(), b.ledger().finalized_height()), (61, 41));

    // Forty Scrypt-only blocks from height 40, built on a node that never finalizes.
    let mut parent = ids[40];
    for j in 1..=40u64 {
        let blk = build(&x, parent, SCRYPT, G + 30 * 40 + 30 * j);
        let (id, how) = offer(&mut x, &blk);
        assert_eq!(how, Submitted::SideBranch, "Scrypt-only block {j} must not out-score the honest chain");
        parent = id;
        // Node A is at the fork depth and still takes the branch as a side branch.
        assert_eq!(deliver(&mut a, &blk).unwrap().1, Submitted::SideBranch, "node A, block {j}");
    }
    assert_eq!(x.ledger().tip_id(), ids[61]);
    assert_eq!(a.ledger().tip_id(), ids[60]);

    // The honest chain goes on and both nodes follow it.
    assert_eq!(deliver(&mut a, &blocks[60]).unwrap().1, Submitted::Extended);
    for h in 62..=100u64 {
        let blk = build(&x, ids[h as usize - 1], honest(h), G + 30 * h);
        ids.push(offer(&mut x, &blk).0);
        for c in [&mut a, &mut b] {
            assert_eq!(deliver(c, &blk).unwrap().1, Submitted::Extended);
        }
    }
    assert_eq!(a.ledger().tip_id(), b.ledger().tip_id());
    assert_eq!(a.ledger().state_digest(), b.ledger().state_digest());
    assert_eq!((a.ledger().finalized_height(), b.ledger().finalized_height()), (80, 80));
}

/// Steady state, three families in turn. One family mines twice the honest chain's blocks
/// from twenty below the tip (six times its own honest rate) and stays a side branch.
#[test]
fn one_family_at_a_multiple_of_its_hashrate_cannot_rewrite_twenty_blocks() {
    for family in [SHA, QPOW, SCRYPT] {
        let mut c = chain();
        let mut ids = vec![c.ledger().genesis_id()];
        grow(&mut c, &mut ids, 90, rotate);
        assert_eq!(attack(&mut c, &ids, 70, 40, 30, |_| family), None);
        assert_eq!(c.ledger().tip_id(), ids[90]);
    }
}

/// One family with any hashrate, stamping its blocks as densely as the minimum spacing allows
/// and as far ahead as the nodes take them: about 52 blocks against twenty, a quarter
/// weight each from the seventh on. Once the other families fall silent on the branch it
/// stamps every 15 s, half its spacing alone.
#[test]
fn one_family_mining_as_fast_as_timestamps_allow_cannot_rewrite_twenty_blocks() {
    for family in [SHA, QPOW, SCRYPT] {
        let mut c = chain();
        let mut ids = vec![c.ledger().genesis_id()];
        grow(&mut c, &mut ids, 90, rotate);
        let now = G + 30 * 90;
        let (mut parent, mut taken) = (ids[70], 0);
        loop {
            let b = build(&c, parent, family, c.min_time(&parent, family).unwrap());
            match c.submit(&b.0, &b.1, b.2.clone(), now) {
                Ok((id, how)) => {
                    assert_eq!(how, Submitted::SideBranch, "block {}", taken + 1);
                    parent = id;
                    taken += 1;
                }
                Err(e) => {
                    assert_eq!(e, ChainError::Deferred);
                    break;
                }
            }
        }
        assert!((48..=56).contains(&taken), "{taken} blocks");
        assert_eq!(c.ledger().tip_id(), ids[90]);
    }
}

/// The rule weighs work, it does not refuse reorganizations: two families with more blocks
/// than the honest chain win, and so does a majority of all three; a minority of all three
/// does not.
#[test]
fn more_work_in_two_or_three_families_reorganizes() {
    let mut c = chain();
    let mut ids = vec![c.ledger().genesis_id()];
    grow(&mut c, &mut ids, 90, rotate);
    // Fifteen blocks of all three families against twenty.
    assert_eq!(attack(&mut c, &ids, 70, 15, 20, |j| rotate(j + 1)), None);
    assert_eq!(c.ledger().tip_id(), ids[90]);
    // Twenty-two of all three: the heavier branch is taken near block 21.
    let at = attack(&mut c, &ids, 70, 24, 10, |j| rotate(j + 1)).expect("a majority of all three families reorganizes");
    assert!((20..=23).contains(&at), "reorganized at block {at}");

    let mut c = chain();
    let mut ids = vec![c.ledger().genesis_id()];
    grow(&mut c, &mut ids, 90, rotate);
    let at = attack(&mut c, &ids, 70, 24, 15, |j| if j % 2 == 0 { SHA } else { SCRYPT }).expect("two families with more work reorganize");
    assert!((20..=23).contains(&at), "reorganized at block {at}");
}

/// Scrypt stops for six hours of chain time, so its target eases by about 8x. A branch of
/// those cheap blocks, alone or with every seventh block from SHA256d, stays a side branch,
/// and the returning family's block is accepted on the honest chain.
#[test]
fn an_idle_family_gives_no_cheap_weight() {
    let mut c = chain();
    let mut ids = vec![c.ledger().genesis_id()];
    grow(&mut c, &mut ids, 120, rotate);
    let before = build(&c, ids[120], SCRYPT, G + 30 * 121).0.target_value();
    // 480 blocks, one per 45 s: SHA256d and QPoW each stay on their 90 s schedule.
    for i in 1..=480u64 {
        let (id, how) = add(&mut c, *ids.last().unwrap(), if i % 2 == 0 { SHA } else { QPOW }, G + 30 * 120 + 45 * i);
        assert_eq!(how, Submitted::Extended);
        ids.push(id);
    }
    let t0 = G + 30 * 120 + 45 * 480;
    let eased = build(&c, ids[600], SCRYPT, t0 + 30).0.target_value();
    assert!(eased > before.checked_mul_u64(6).unwrap(), "the idle family's target eased: {before:?} -> {eased:?}");

    let branch = |c: &mut Chain, shift: u64, family: &dyn Fn(u64) -> usize| {
        let mut parent = ids[580];
        for j in 1..=40u64 {
            let (id, how) = add(c, parent, family(j), t0 - 45 * 20 + shift + 30 * j);
            assert_eq!(how, Submitted::SideBranch, "cheap block {j}");
            parent = id;
        }
    };
    branch(&mut c, 0, &|_| SCRYPT);
    branch(&mut c, 1, &|j| if j % 7 == 0 { SHA } else { SCRYPT });
    assert_eq!(c.ledger().tip_id(), ids[600]);
    assert_eq!(add(&mut c, ids[600], SCRYPT, t0 + 45).1, Submitted::Extended);
}

/// Launch far from equilibrium: the Scrypt target starts 8x easier than the other two. Its
/// cheap blocks do not decide the chain.
#[test]
fn a_family_far_from_equilibrium_at_launch_does_not_decide() {
    let mut c = chain_with([250, 250, 253]);
    let mut ids = vec![c.ledger().genesis_id()];
    grow(&mut c, &mut ids, 30, rotate);
    assert_eq!(attack(&mut c, &ids, 10, 40, 30, |_| SCRYPT), None);
    assert_eq!(c.ledger().tip_id(), ids[30]);
    // From the first block on as well.
    let mut c = chain_with([250, 250, 253]);
    let mut ids = vec![c.ledger().genesis_id()];
    grow(&mut c, &mut ids, 20, |h| if h % 2 == 0 { SHA } else { QPOW });
    assert_eq!(attack(&mut c, &ids, 0, 40, 30, |_| SCRYPT), None);
    assert_eq!(c.ledger().tip_id(), ids[20]);
}

/// Scrypt never mines. SHA256d and QPoW keep the chain going, one of them alone cannot
/// rewrite twenty blocks, and the two together with more work still can.
#[test]
fn with_one_family_offline_two_keep_the_chain() {
    let two = |h: u64| if h % 2 == 0 { SHA } else { QPOW };
    for family in [SHA, QPOW] {
        let mut c = chain();
        let mut ids = vec![c.ledger().genesis_id()];
        grow(&mut c, &mut ids, 80, two);
        assert_eq!(c.tip_family_blocks(), vec![40, 40, 0]);
        assert_eq!(attack(&mut c, &ids, 60, 40, 30, |_| family), None);
        assert_eq!(c.ledger().tip_id(), ids[80]);
        grow(&mut c, &mut ids, 10, two);
        assert_eq!(c.ledger().tip_height(), 90);
    }
    let mut c = chain();
    let mut ids = vec![c.ledger().genesis_id()];
    grow(&mut c, &mut ids, 80, two);
    let at = attack(&mut c, &ids, 60, 24, 15, two).expect("both live families with more work reorganize");
    assert!((20..=23).contains(&at), "reorganized at block {at}");
}

/// Two blocks of one family on one parent weigh the same. Every node ends on the one with
/// the smaller id, whichever arrived first.
#[test]
fn equal_weight_tips_resolve_to_the_smaller_id_on_every_node() {
    let (mut x, mut y) = (chain(), chain());
    let mut ids = vec![x.ledger().genesis_id()];
    for h in 1..=6u64 {
        let blk = build(&x, ids[h as usize - 1], rotate(h), G + 30 * h);
        ids.push(offer(&mut x, &blk).0);
        offer(&mut y, &blk);
    }
    let (p, q) = (build(&x, ids[6], SHA, G + 30 * 7), build(&x, ids[6], SHA, G + 30 * 7 + 1));
    let (first, how) = offer(&mut x, &p);
    assert_eq!(how, Submitted::Extended);
    let (second, how) = offer(&mut x, &q);
    assert_eq!(how, if second < first { Submitted::Reorganized } else { Submitted::SideBranch });
    assert_eq!(offer(&mut y, &q).1, Submitted::Extended);
    assert_eq!(offer(&mut y, &p).1, if first < second { Submitted::Reorganized } else { Submitted::SideBranch });
    let winner = first.min(second);
    assert_eq!((x.ledger().tip_id(), y.ledger().tip_id()), (winner, winner));
}

/// A QPoW block on `parent` at `time` whose seal builds on Quantus height `number`.
fn build_qpow(c: &Chain, parent: Id, time: u64, number: u8) -> Block {
    let mut reward = [0x71; 64];
    reward[..8].copy_from_slice(&time.to_be_bytes());
    reward[8] = number;
    let mut b = BlockBody { header_commitment: [0; 64], reward_outputs: vec![reward], payments: vec![], reward_openings: vec![], aggregate: None };
    let header = c.template(&parent, QPOW, &b, time).unwrap();
    b.header_commitment = header.commitment();
    let preimage = TreasuryParams::dev().quantus_rewards_preimage;
    let seal = z0_qpow::mine(z0_qpow::test_header(number, preimage), header.aux_hash(), &header.target_value().to_be_bytes().unwrap(), 1 << 22).expect("qpow");
    (header, Seal::Qpow(seal), b)
}

/// From the tie rank height, two QPoW siblings of equal weight resolve to the seal on the higher
/// Quantus height, whichever arrives first and whatever their ids. Below it, and for any
/// other family, the smaller id still decides.
#[test]
fn equal_qpow_tips_resolve_to_the_newer_quantus_parent_from_the_split_height() {
    for (split, ranked) in [(7, true), (8, false), (0, false)] {
        let (mut x, mut y) = (chain_split(split), chain_split(split));
        let mut ids = vec![x.ledger().genesis_id()];
        for h in 1..=6u64 {
            let blk = build(&x, ids[h as usize - 1], rotate(h), G + 30 * h);
            ids.push(offer(&mut x, &blk).0);
            offer(&mut y, &blk);
        }
        // Pick a pair where the newer Quantus parent has the larger block id, so the rank and
        // the id disagree.
        let (old, new) = (1..)
            .map(|k| (build_qpow(&x, ids[6], G + 30 * 7, 0x40), build_qpow(&x, ids[6], G + 30 * 7 + k, 0x41)))
            .find(|(a, b)| id_of(a) < id_of(b))
            .unwrap();
        let (o, how) = offer(&mut x, &old);
        assert_eq!(how, Submitted::Extended);
        let (n, how) = offer(&mut x, &new);
        assert_eq!(how, if ranked { Submitted::Reorganized } else { Submitted::SideBranch }, "split {split}");
        assert_eq!(offer(&mut y, &new).1, Submitted::Extended);
        assert_eq!(offer(&mut y, &old).1, if ranked { Submitted::SideBranch } else { Submitted::Reorganized }, "split {split}");
        let winner = if ranked { n } else { o.min(n) };
        assert_eq!((x.ledger().tip_id(), y.ledger().tip_id()), (winner, winner), "split {split}");
    }
}

fn id_of(b: &Block) -> Id {
    z0_ledger::block_id_of_digest(&b.0.parent, b.0.height, &z0_ledger::BodyDigest::of(&b.2, &[]))
}

#[test]
fn equal_scores_are_one_total_order_across_ranked_and_unranked_tips() {
    use z0_mining::headers::beats;
    let score = U320::pow2(100);
    let id = |b: u8| [b; 64];
    // A QPoW tip of rank 7, an unranked tip and a QPoW tip of rank 5: no cycle, the highest rank wins.
    let tips = [(7u32, id(3)), (0, id(2)), (5, id(1))];
    for (ra, a) in &tips {
        for (rb, b) in &tips {
            if a != b {
                assert_ne!(beats(&score, *ra, a, &score, *rb, b), beats(&score, *rb, b, &score, *ra, a));
            }
        }
    }
    let best = tips.iter().find(|(r, a)| tips.iter().all(|(s, b)| a == b || beats(&score, *r, a, &score, *s, b))).unwrap();
    assert_eq!(best.0, 7);
    assert!(beats(&score, 0, &id(1), &score, 0, &id(2)), "unranked ties keep the smaller id");
    assert!(beats(&U320::pow2(101), 0, &id(9), &score, 7, &id(1)), "work first");
}
