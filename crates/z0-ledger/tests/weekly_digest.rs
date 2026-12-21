//! State digests of a chain with finality before and after the weekly start
//! (`FinalityParams::weekly_start`, the week before `weekly_from`).
//!
//! The blocks of `tests/fixtures/pre_finality_chain.bin` (13030 blocks with bond creations and
//! attestations) replay with finality from 2880. The state digests of all heights are chained
//! and compared with the chains computed by release 1.1.3, which had no weekly keys: below the
//! weekly start the digests are the same, from it on they bind the weekly start.

mod finality_fixture;
mod stake_fixtures;

use finality_fixture::*;
use sha3::{Digest, Sha3_512};
use stake_fixtures::MintRewards;
use z0_core::STAKING_EPOCH_BLOCKS as L;
use z0_ledger::finality::FinalityParams;
use z0_ledger::{decode_block_body, Ledger, NativeStakeVerifier, PaymentProofVerifier};
use z0_relation::{Digest64, TransportContext};

const ACTIVATION: u64 = 2 * L;
const WEEK: u64 = 7 * L;
/// SHA3-512 over the state digests of heights 1 to 10079 and 1 to 13030 (the tip), with
/// finality from 2880, as release 1.1.3 computes them.
const CHAIN_10079: &str = "8697a62f32324774c3c318df4345490c9ef1ed1c0d674eb1bdd440756055e1a040f472a44657f5d69915ffdc2b002ff980999012f700141be9c7c6875e21f187";
const CHAIN_TIP: &str = "3f61d470b054cf1ee3849cb3e1610d3203c0a4a1c57cdf552d3f534da26f7609b9cdbe24abfb3e7bce8d5f2d9b80cb51ca0f63ffa9d3e4186dc4ad7087064b4c";

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments".into())
    }
}

/// The state digest after every block of the fixture, with finality from 2880.
fn digests(weekly_from: Option<u64>) -> Vec<Digest64> {
    let f = decode_fixture(&std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pre_finality_chain.bin")).unwrap());
    let mut l = Ledger::new(params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: CHAIN, protocol: PROTOCOL }));
    l.set_stake_verifier(Box::new(NativeStakeVerifier)).unwrap();
    l.set_finality_depth(Some(DEPTH)).unwrap();
    let p = FinalityParams { weekly_from, ..FinalityParams::dev(ACTIVATION) };
    p.validate().unwrap();
    l.set_finality(p).unwrap();
    let mut special = f.special.iter().peekable();
    let mut out = vec![];
    for height in 1..=f.tip_height {
        let (body, stake) = match special.peek() {
            Some((h, bytes)) if *h == height => {
                special.next();
                decode_block_body(bytes).unwrap()
            }
            _ => (empty_body(height), vec![]),
        };
        let parent = l.tip_id();
        l.accept_block_full(parent, body, stake).unwrap();
        if height > DEPTH {
            l.finalize(height - DEPTH).unwrap();
        }
        out.push(l.state_digest());
    }
    assert_eq!(out.len() as u64, f.tip_height);
    out
}

fn chain(digests: &[Digest64]) -> String {
    let mut h = Sha3_512::new();
    for d in digests {
        h.update(d);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_chain_below_the_weekly_start_keeps_the_state_digests_of_release_1_1_3() {
    for weekly_from in [None, Some(3 * WEEK), Some(4 * WEEK)] {
        let d = digests(weekly_from);
        assert_eq!(chain(&d[..10_079]), CHAIN_10079, "{weekly_from:?}");
        assert_eq!(chain(&d), CHAIN_TIP, "{weekly_from:?}");
    }
}

#[test]
fn the_weekly_start_is_bound_from_the_week_before_weekly_keys() {
    let p = FinalityParams { weekly_from: Some(2 * WEEK), ..FinalityParams::dev(ACTIVATION) };
    assert_eq!(p.weekly_start(L), Some(WEEK));
    assert!(!p.weekly_started(WEEK - 1, L) && p.weekly_started(WEEK, L));
    assert_eq!(FinalityParams::dev(ACTIVATION).weekly_start(L), None);
    let (plain, weekly) = (digests(None), digests(Some(2 * WEEK)));
    // Index i holds the digest of the tip at height i + 1.
    let start = WEEK as usize - 1;
    assert_eq!(chain(&weekly[..start]), CHAIN_10079);
    assert_eq!(weekly[..start], plain[..start]);
    assert!(weekly[start..].iter().zip(&plain[start..]).all(|(a, b)| a != b));
}
