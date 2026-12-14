//! Merkle path AIRs against the Rust relation: membership (`MerklePath::root`) and origin
//! (`OriginFrontier` + `OriginRecord::check_inclusion`), depth 32, with negative traces.

mod common;

use common::{accepted, air_index};
use openvm_stark_backend::p3_field::PrimeCharacteristicRing;
use payment_air::{
    merkle::M_LEFT,
    program::evaluate,
    programs::{membership, membership_witness, origin, origin_witness, ORIGIN_NODE_DOMAIN},
    F,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha3::{Digest, Sha3_512};
use z0_relation::{MerklePath, OriginFrontier, OriginKindClaim, OriginRecord};

const DEPTH: usize = 32;

fn rand64(rng: &mut StdRng) -> [u8; 64] {
    let mut a = [0u8; 64];
    rng.fill(&mut a[..]);
    a
}

struct Membership {
    chain: [u8; 32],
    commitment: [u8; 64],
    index: u64,
    siblings: Vec<[u8; 64]>,
    anchor: [u8; 64],
}

fn membership_case(seed: u64) -> Membership {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut chain = [0u8; 32];
    rng.fill(&mut chain[..]);
    let commitment = rand64(&mut rng);
    let index: u64 = rng.random::<u32>() as u64;
    let siblings: Vec<[u8; 64]> = (0..DEPTH).map(|_| rand64(&mut rng)).collect();
    // the oracle: z0-relation's own membership root
    let anchor = MerklePath::new(index, siblings.clone()).unwrap().root(&chain, &commitment);
    Membership { chain, commitment, index, siblings, anchor }
}

#[test]
fn membership_matches_relation_root() {
    for seed in [1, 2] {
        let c = membership_case(seed);
        let (p, ids) = membership(DEPTH);
        let w = membership_witness(&ids, c.chain, c.commitment, c.index, &c.siblings, c.anchor);
        let n = evaluate(&p, &w);
        assert_eq!(&n.vals[ids.root as usize][..64], &c.anchor[..]);
        assert!(accepted(&p, &n, |_| {}), "seed {seed}");
    }
}

#[test]
fn membership_wrong_anchor_rejected() {
    let c = membership_case(3);
    let (p, ids) = membership(DEPTH);
    let mut anchor = c.anchor;
    anchor[0] ^= 1;
    let w = membership_witness(&ids, c.chain, c.commitment, c.index, &c.siblings, anchor);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}));
}

#[test]
fn membership_flipped_direction_rejected_even_if_consistent() {
    // Fully consistent trace for index ^ (1 << 7): every hash is right, the root is not.
    let c = membership_case(4);
    let (p, ids) = membership(DEPTH);
    let w = membership_witness(&ids, c.chain, c.commitment, c.index ^ (1 << 7), &c.siblings, c.anchor);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}));
}

#[test]
fn membership_wrong_sibling_rejected_even_if_consistent() {
    let c = membership_case(5);
    let (p, ids) = membership(DEPTH);
    let mut sibs = c.siblings.clone();
    sibs[20][13] ^= 0x40;
    let w = membership_witness(&ids, c.chain, c.commitment, c.index, &sibs, c.anchor);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}));
}

#[test]
fn membership_tampered_node_byte_rejected() {
    let c = membership_case(6);
    let (p, ids) = membership(DEPTH);
    let w = membership_witness(&ids, c.chain, c.commitment, c.index, &c.siblings, c.anchor);
    let n = evaluate(&p, &w);
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "merkle");
        let t = &mut b.traces[k].0;
        let c = 9 * t.width + M_LEFT + 3;
        t.values[c] += F::ONE;
    }));
}

// ------------------------------------------------------------------------------------------

fn framed(domain: &[u8], fields: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    for f in std::iter::once(domain).chain(fields.iter().copied()) {
        h.update((f.len() as u32).to_be_bytes());
        h.update(f);
    }
    h.finalize().into()
}

fn parent(chain: &[u8; 32], level: usize, a: &[u8; 64], b: &[u8; 64]) -> [u8; 64] {
    framed(ORIGIN_NODE_DOMAIN, &[&[0, 1], chain, &(level as u16).to_be_bytes(), a, b])
}

struct Origin {
    chain: [u8; 32],
    record: Vec<u8>,
    index: u64,
    count: u64,
    siblings: Vec<[u8; 64]>,
    root: [u8; 64],
}

/// A real origin tree of `count` records (built by `OriginFrontier`), the path of `index`
/// computed independently and checked with `OriginRecord::check_inclusion`.
fn origin_case(count: usize, index: usize) -> Origin {
    let mut rng = StdRng::seed_from_u64(count as u64 * 31 + index as u64);
    let mut chain = [0u8; 32];
    rng.fill(&mut chain[..]);
    let records: Vec<OriginRecord> = (0..count)
        .map(|i| {
            let kind = if i % 2 == 0 { OriginKindClaim::Ordinary } else { OriginKindClaim::Reward };
            OriginRecord::new(chain, rand64(&mut rng), 2, 1, [i as u8; 32], 1000 + i as u64, kind)
        })
        .collect();
    let mut frontier = OriginFrontier::new(chain);
    let mut snapshot = frontier.snapshot();
    for batch in records.chunks(8) {
        snapshot = frontier.append_batch(batch).unwrap();
    }
    // independent path computation
    let mut empty = [[0u8; 64]; DEPTH + 1];
    empty[0] = framed(b"z0.relation.origin-empty.v1", &[&[0, 1], &chain]);
    for l in 0..DEPTH {
        empty[l + 1] = parent(&chain, l, &empty[l], &empty[l]);
    }
    let mut nodes: Vec<[u8; 64]> = records.iter().map(|r| r.commitment()).collect();
    let mut siblings = vec![];
    let mut cursor = index;
    for l in 0..DEPTH {
        siblings.push(nodes.get(cursor ^ 1).copied().unwrap_or(empty[l]));
        nodes = nodes.chunks(2).map(|c| parent(&chain, l, &c[0], c.get(1).unwrap_or(&empty[l]))).collect();
        cursor >>= 1;
    }
    // the oracle accepts this path against the real snapshot
    records[index].check_inclusion(&snapshot, index as u64, &siblings).expect("oracle inclusion");
    assert_eq!(snapshot.leaf_count(), count as u64);
    Origin {
        chain,
        record: records[index].private_record().to_vec(),
        index: index as u64,
        count: count as u64,
        siblings,
        root: snapshot.root(),
    }
}

#[test]
fn origin_matches_relation_inclusion() {
    for (count, index) in [(5, 3), (11, 10)] {
        let c = origin_case(count, index);
        let (p, ids) = origin(DEPTH);
        let w = origin_witness(&ids, c.chain, &c.record, c.index, c.count, &c.siblings, c.root);
        let n = evaluate(&p, &w);
        assert_eq!(&n.vals[ids.root as usize][..64], &c.root[..]);
        assert!(accepted(&p, &n, |_| {}), "count {count} index {index}");
    }
}

#[test]
fn origin_index_not_below_count_rejected() {
    // Hashes all match the real root, but the public count says the leaf is not occupied:
    // check_inclusion refuses (index >= count), and so must the AIR.
    let c = origin_case(5, 3);
    let snapshot_count_3 = 3u64;
    let (p, ids) = origin(DEPTH);
    let w = origin_witness(&ids, c.chain, &c.record, c.index, snapshot_count_3, &c.siblings, c.root);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}));
}

#[test]
fn origin_wrong_record_rejected_even_if_consistent() {
    let c = origin_case(5, 3);
    let (p, ids) = origin(DEPTH);
    let mut record = c.record.clone();
    record[200] ^= 1; // the height field
    let w = origin_witness(&ids, c.chain, &record, c.index, c.count, &c.siblings, c.root);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}));
}

#[test]
fn origin_tampered_index_bit_rejected() {
    // Change the comparator's copy of one index bit only: the BIT bus no longer balances.
    let c = origin_case(5, 3);
    let (p, ids) = origin(DEPTH);
    let w = origin_witness(&ids, c.chain, &c.record, c.index, c.count, &c.siblings, c.root);
    let mut n = evaluate(&p, &w);
    n.index_bits[1] = !n.index_bits[1];
    assert!(!accepted(&p, &n, |_| {}));
}

// ---- circuit revision 2: node bytes as expressions, multiplicities preprocessed ----

fn narrow(mut p: payment_air::program::Program) -> payment_air::program::Program {
    p.narrow = true;
    p
}

#[test]
fn narrow_membership_and_origin_match_relation() {
    let c = membership_case(7);
    let (p, ids) = membership(DEPTH);
    let p = narrow(p);
    let w = membership_witness(&ids, c.chain, c.commitment, c.index, &c.siblings, c.anchor);
    let n = evaluate(&p, &w);
    assert_eq!(&n.vals[ids.root as usize][..64], &c.anchor[..]);
    assert!(accepted(&p, &n, |_| {}));
    let c = origin_case(11, 10);
    let (p, ids) = origin(DEPTH);
    let p = narrow(p);
    let w = origin_witness(&ids, c.chain, &c.record, c.index, c.count, &c.siblings, c.root);
    assert!(accepted(&p, &evaluate(&p, &w), |_| {}));
}

#[test]
fn narrow_membership_negatives_rejected() {
    let c = membership_case(8);
    let (p, ids) = membership(DEPTH);
    let p = narrow(p);
    let w = membership_witness(&ids, c.chain, c.commitment, c.index ^ (1 << 5), &c.siblings, c.anchor);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}), "flipped direction");
    let mut sibs = c.siblings.clone();
    sibs[2][60] ^= 1;
    let w = membership_witness(&ids, c.chain, c.commitment, c.index, &sibs, c.anchor);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}), "wrong sibling");
    let w = membership_witness(&ids, c.chain, c.commitment, c.index, &c.siblings, c.anchor);
    let n = evaluate(&p, &w);
    for col in [0usize, 1 + 3, 1 + 64 + 9] {
        assert!(!accepted(&p, &n, |b| {
            let k = air_index(b, "merkle");
            let t = &mut b.traces[k].0;
            let at = 9 * t.width + col;
            t.values[at] = if col == 0 { F::ONE - t.values[at] } else { t.values[at] + F::ONE };
        }), "merkle cell {col}");
    }
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "blob");
        let t = &mut b.traces[k].0;
        t.values[5] += F::from_u32(256);
    }), "blob byte out of range");
}

#[test]
fn narrow_origin_negatives_rejected() {
    let c = origin_case(5, 3);
    let (p, ids) = origin(DEPTH);
    let p = narrow(p);
    let w = origin_witness(&ids, c.chain, &c.record, c.index, 3, &c.siblings, c.root);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}), "index not below count");
    let w = origin_witness(&ids, c.chain, &c.record, c.index, c.count, &c.siblings, c.root);
    let mut n = evaluate(&p, &w);
    n.index_bits[1] = !n.index_bits[1];
    assert!(!accepted(&p, &n, |_| {}), "comparator bit");
}
