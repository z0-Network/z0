//! The native side of trees over several shapes: lifting, joining and the statement a root key
//! of one depth is checked against.

use openvm_stark_backend::p3_field::PrimeCharacteristicRing;
use p3_baby_bear::BabyBear;
use z0_recursion::{
    digest::{node_digest, root_values, tagged_digest, top_digest},
    mixed::{joined_top, joining_levels, lifted_top, mixed_statement, verify_mixed_root, MixedError, MixedKeys, MIX_TAG},
};

fn values(shape: usize, i: u32) -> Vec<BabyBear> {
    (0..3 + shape as u32).map(|k| BabyBear::from_u32(1000 * shape as u32 + 10 * i + k)).collect()
}

/// Keys with three shapes (3, 4 and 5 public values), fan-in 2, depths up to 3. `verify`
/// returns the public values the test gives as the proof.
struct Keys {
    dummies: Vec<Vec<BabyBear>>,
}

impl Keys {
    fn new() -> Self {
        Self { dummies: (0..3).map(|s| values(s, 999)).collect() }
    }
}

impl MixedKeys for Keys {
    fn fan_in(&self) -> usize {
        2
    }

    fn max_depth(&self) -> usize {
        3
    }

    fn shapes(&self) -> usize {
        3
    }

    fn leaf_len(&self, shape: usize) -> usize {
        3 + shape
    }

    fn dummy(&self, shape: usize) -> &[BabyBear] {
        &self.dummies[shape]
    }

    fn verify(&self, depth: usize, proof: &[u8]) -> Result<Vec<BabyBear>, String> {
        let (d, rest) = proof.split_first().ok_or("empty")?;
        if *d as usize != depth {
            return Err("the key of another depth".into());
        }
        Ok(rest.chunks(4).map(|c| BabyBear::from_u32(u32::from_le_bytes(c.try_into().unwrap()))).collect())
    }
}

fn proof(depth: usize, public: &[BabyBear]) -> Vec<u8> {
    use openvm_stark_backend::p3_field::PrimeField32;
    std::iter::once(depth as u8).chain(public.iter().flat_map(|v| v.as_canonical_u32().to_le_bytes())).collect()
}

#[test]
fn lifting_repeats_the_top_and_joining_digests_every_child() {
    let leaves: Vec<Vec<BabyBear>> = (0..3).map(|i| values(0, i)).collect();
    let top = top_digest(&leaves, 2);
    assert_eq!(lifted_top(&leaves, 2, 2), top, "at its own depth a subtree is unchanged");
    assert_eq!(lifted_top(&leaves, 2, 3), node_digest(&[top.clone(), top.clone()].concat()).to_vec());
    let tops: Vec<Vec<BabyBear>> = (0..3).map(|s| top_digest(&[values(s, 0)], 2)).collect();
    let d = |v: &Vec<BabyBear>| tagged_digest(MIX_TAG, v).to_vec();
    let level1 = [[d(&tops[0]), d(&tops[1])].concat(), d(&tops[2])];
    assert_eq!(joined_top(&tops, 2), [d(&level1[0]), d(&level1[1])].concat());
    assert_eq!(joining_levels(3, 2), vec![2, 1]);
    assert_eq!(joining_levels(2, 4), vec![1]);
    assert_eq!(joining_levels(9, 4), vec![3, 1]);
}

#[test]
fn the_statement_groups_by_shape_and_stands_in_dummies() {
    let keys = Keys::new();
    let a: Vec<Vec<BabyBear>> = (0..5).map(|i| values(0, i)).collect();
    let b = values(2, 0);
    let leaves: Vec<(usize, Vec<BabyBear>)> = vec![(0, a[0].clone()), (2, b.clone()), (0, a[1].clone()), (0, a[2].clone()), (0, a[3].clone()), (0, a[4].clone())];
    let (depth, public) = mixed_statement(&keys, &leaves).unwrap();
    assert_eq!(depth, 3, "the deepest shape sets the depth");
    let tops = vec![lifted_top(&a, 2, 3), lifted_top(&[keys.dummy(1)], 2, 3), lifted_top(&[b.clone()], 2, 3)];
    assert_eq!(public, root_values(6, &joined_top(&tops, 2)));
    assert_eq!(verify_mixed_root(&keys, &leaves, &proof(3, &public)), Ok(()));

    // Across shapes only the shape order counts; within a shape the block order does.
    let mut moved = leaves.clone();
    moved.swap(0, 1);
    assert_eq!(mixed_statement(&keys, &moved).unwrap().1, public);
    let mut swapped = leaves.clone();
    swapped.swap(0, 2);
    assert_ne!(mixed_statement(&keys, &swapped).unwrap().1, public);

    let refusals: Vec<(&str, Vec<(usize, Vec<BabyBear>)>)> = vec![
        ("a missing entry", leaves[..5].to_vec()),
        ("an extra entry, the last repeated", [leaves.clone(), vec![leaves[5].clone()]].concat()),
        ("another statement", [leaves[..5].to_vec(), vec![(0, values(0, 7))]].concat()),
        ("the dummy as a real proof", [leaves.clone(), vec![(1, keys.dummy(1).to_vec())]].concat()),
    ];
    for (what, list) in refusals {
        let r = verify_mixed_root(&keys, &list, &proof(3, &public));
        assert!(matches!(r, Err(MixedError::Statement) | Err(MixedError::Proof(_))), "{what}: {r:?}");
    }
    assert!(matches!(verify_mixed_root(&keys, &leaves, &proof(2, &public)), Err(MixedError::Proof(_))), "the key of another depth");
    assert_eq!(verify_mixed_root(&keys, &[(3, values(0, 0))], &proof(0, &public)), Err(MixedError::UnknownShape { index: 0, shape: 3 }));
    assert_eq!(verify_mixed_root(&keys, &[(1, values(0, 0))], &proof(0, &public)), Err(MixedError::LeafLength { index: 0, len: 3 }));
    let deep: Vec<(usize, Vec<BabyBear>)> = (0..9).map(|i| (0, values(0, i))).collect();
    assert_eq!(mixed_statement(&keys, &deep), Err(MixedError::TooDeep { depth: 4, max: 3 }));
    assert_eq!(mixed_statement::<_, Vec<BabyBear>>(&keys, &[]), Err(MixedError::Empty));
}

#[test]
fn a_shape_present_or_absent_gives_another_statement() {
    let keys = Keys::new();
    let one: Vec<(usize, Vec<BabyBear>)> = vec![(0, values(0, 0))];
    let (depth, alone) = mixed_statement(&keys, &one).unwrap();
    assert_eq!(depth, 0);
    let with_dummy = [one.clone(), vec![(1, keys.dummy(1).to_vec())]].concat();
    assert_ne!(mixed_statement(&keys, &with_dummy).unwrap().1, alone, "the count tells a dummy from a real proof");
}
