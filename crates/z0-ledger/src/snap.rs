//! Encoding of in-memory state for checkpoints. Not a wire or consensus format: a checkpoint
//! is only read by the build that wrote it, and checked against the ledger it restores.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::Arc;

use z0_core::{Amount, EpochStakingBudget, EpochSupplyState};
use z0_relation::{ChainId, CommitmentFrontier, Digest64, OriginFrontier, OriginKindClaim, FRONTIER_DEPTH, ORIGIN_DEPTH};

pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.bytes.len())?;
        let b = &self.bytes[self.at..end];
        self.at = end;
        Some(b)
    }

    pub fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    pub fn is_done(&self) -> bool {
        self.at == self.bytes.len()
    }

    /// A collection length, refused when it cannot fit in what is left.
    fn len(&mut self) -> Option<usize> {
        let n = usize::try_from(u64::take(self)?).ok()?;
        (n <= self.left()).then_some(n)
    }
}

pub trait Snap: Sized {
    fn put(&self, out: &mut Vec<u8>);
    fn take(r: &mut Reader<'_>) -> Option<Self>;
}

pub fn encode<T: Snap>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    v.put(&mut out);
    out
}

/// `Snap` for a struct, field by field; the fields after `default` are not written and come
/// back as their default (caches).
#[macro_export]
macro_rules! snap_struct {
    ($t:ty { $($f:ident),* $(,)? } $(default { $($d:ident),* $(,)? })?) => {
        impl $crate::snap::Snap for $t {
            fn put(&self, out: &mut Vec<u8>) {
                $( $crate::snap::Snap::put(&self.$f, out); )*
            }
            fn take(r: &mut $crate::snap::Reader<'_>) -> Option<Self> {
                Some(Self { $( $f: $crate::snap::Snap::take(r)?, )* $($( $d: Default::default(), )*)? })
            }
        }
    };
}

/// `Snap` for an enum of unit variants, by position in the list.
#[macro_export]
macro_rules! snap_units {
    ($t:ty { $($v:ident),* $(,)? }) => {
        impl $crate::snap::Snap for $t {
            fn put(&self, out: &mut Vec<u8>) {
                let all = [$(<$t>::$v),*];
                let i = all.iter().position(|v| v == self).expect("listed variant");
                out.push(i as u8);
            }
            fn take(r: &mut $crate::snap::Reader<'_>) -> Option<Self> {
                let all = [$(<$t>::$v),*];
                all.get(usize::from(u8::take(r)?)).copied()
            }
        }
    };
}

macro_rules! ints {
    ($($t:ty),*) => {$(
        impl Snap for $t {
            fn put(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }
            fn take(r: &mut Reader<'_>) -> Option<Self> {
                Some(<$t>::from_le_bytes(r.bytes(size_of::<$t>())?.try_into().ok()?))
            }
        }
    )*};
}
ints!(u8, u16, u32, u64, u128, i64);

impl Snap for usize {
    fn put(&self, out: &mut Vec<u8>) {
        (*self as u64).put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        usize::try_from(u64::take(r)?).ok()
    }
}

impl Snap for bool {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        match u8::take(r)? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

impl<const N: usize> Snap for [u8; N] {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        r.bytes(N)?.try_into().ok()
    }
}

impl<T: Snap> Snap for Option<T> {
    fn put(&self, out: &mut Vec<u8>) {
        match self {
            None => out.push(0),
            Some(v) => {
                out.push(1);
                v.put(out);
            }
        }
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        match u8::take(r)? {
            0 => Some(None),
            1 => Some(Some(T::take(r)?)),
            _ => None,
        }
    }
}

impl<T: Snap> Snap for Box<T> {
    fn put(&self, out: &mut Vec<u8>) {
        (**self).put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        T::take(r).map(Box::new)
    }
}

impl<T: Snap> Snap for Arc<T> {
    fn put(&self, out: &mut Vec<u8>) {
        (**self).put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        T::take(r).map(Arc::new)
    }
}

impl<A: Snap, B: Snap> Snap for (A, B) {
    fn put(&self, out: &mut Vec<u8>) {
        self.0.put(out);
        self.1.put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        Some((A::take(r)?, B::take(r)?))
    }
}

impl<A: Snap, B: Snap, C: Snap> Snap for (A, B, C) {
    fn put(&self, out: &mut Vec<u8>) {
        self.0.put(out);
        self.1.put(out);
        self.2.put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        Some((A::take(r)?, B::take(r)?, C::take(r)?))
    }
}

fn put_all<'a, T: Snap + 'a>(n: usize, items: impl Iterator<Item = &'a T>, out: &mut Vec<u8>) {
    n.put(out);
    for v in items {
        v.put(out);
    }
}

fn put_pairs<'a, K: Snap + 'a, V: Snap + 'a>(n: usize, items: impl Iterator<Item = (&'a K, &'a V)>, out: &mut Vec<u8>) {
    n.put(out);
    for (k, v) in items {
        k.put(out);
        v.put(out);
    }
}

impl<T: Snap> Snap for Vec<T> {
    fn put(&self, out: &mut Vec<u8>) {
        put_all(self.len(), self.iter(), out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        let n = r.len()?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(T::take(r)?);
        }
        Some(v)
    }
}

impl<T: Snap> Snap for VecDeque<T> {
    fn put(&self, out: &mut Vec<u8>) {
        put_all(self.len(), self.iter(), out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        Vec::take(r).map(VecDeque::from)
    }
}

impl<T: Snap + Eq + Hash> Snap for HashSet<T> {
    fn put(&self, out: &mut Vec<u8>) {
        put_all(self.len(), self.iter(), out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        let n = r.len()?;
        let mut s = HashSet::with_capacity(n);
        for _ in 0..n {
            s.insert(T::take(r)?);
        }
        (s.len() == n).then_some(s)
    }
}

impl<T: Snap + Ord> Snap for BTreeSet<T> {
    fn put(&self, out: &mut Vec<u8>) {
        put_all(self.len(), self.iter(), out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        let n = r.len()?;
        let mut s = BTreeSet::new();
        for _ in 0..n {
            s.insert(T::take(r)?);
        }
        (s.len() == n).then_some(s)
    }
}

impl<K: Snap + Eq + Hash, V: Snap> Snap for HashMap<K, V> {
    fn put(&self, out: &mut Vec<u8>) {
        put_pairs(self.len(), self.iter(), out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        let n = r.len()?;
        let mut m = HashMap::with_capacity(n);
        for _ in 0..n {
            let k = K::take(r)?;
            m.insert(k, V::take(r)?);
        }
        (m.len() == n).then_some(m)
    }
}

impl<K: Snap + Ord, V: Snap> Snap for BTreeMap<K, V> {
    fn put(&self, out: &mut Vec<u8>) {
        put_pairs(self.len(), self.iter(), out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        let n = r.len()?;
        let mut m = BTreeMap::new();
        for _ in 0..n {
            let k = K::take(r)?;
            m.insert(k, V::take(r)?);
        }
        (m.len() == n).then_some(m)
    }
}

impl Snap for OriginKindClaim {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(matches!(self, OriginKindClaim::Reward) as u8);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        match u8::take(r)? {
            0 => Some(OriginKindClaim::Ordinary),
            1 => Some(OriginKindClaim::Reward),
            _ => None,
        }
    }
}

impl Snap for CommitmentFrontier {
    fn put(&self, out: &mut Vec<u8>) {
        let (count, nodes, root) = self.parts();
        self.snapshot().chain_id().put(out);
        count.put(out);
        for n in &nodes {
            n.put(out);
        }
        root.put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        let chain = ChainId::take(r)?;
        let count = u64::take(r)?;
        let mut nodes = [[0u8; 64]; FRONTIER_DEPTH];
        for n in nodes.iter_mut() {
            *n = Digest64::take(r)?;
        }
        CommitmentFrontier::from_parts(chain, count, nodes, Digest64::take(r)?)
    }
}

impl Snap for OriginFrontier {
    fn put(&self, out: &mut Vec<u8>) {
        let (count, branches, root) = self.parts();
        self.snapshot().chain_id().put(out);
        count.put(out);
        for b in &branches {
            b.put(out);
        }
        root.put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        let chain = ChainId::take(r)?;
        let count = u64::take(r)?;
        let mut branches = [None; ORIGIN_DEPTH];
        for b in branches.iter_mut() {
            *b = <Option<Digest64> as Snap>::take(r)?;
        }
        OriginFrontier::from_parts(chain, count, branches, Digest64::take(r)?)
    }
}

/// Under the profile with the widest claim window: the ledger puts back its own, which
/// checks each epoch against its own window (`Ledger::restore`).
impl Snap for EpochSupplyState {
    fn put(&self, out: &mut Vec<u8>) {
        self.cumulative_issued().atomic().put(out);
        self.cumulative_burned().atomic().put(out);
        self.current_epoch().put(out);
        let open: Vec<(u64, u64, u64)> = self.open_epochs().map(|e| (e.epoch(), e.budget().atomic(), e.claimed().atomic())).collect();
        open.put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        let (issued, burned, epoch) = (u64::take(r)?, u64::take(r)?, u64::take(r)?);
        let open: Vec<(u64, u64, u64)> = Vec::take(r)?;
        let open: Vec<EpochStakingBudget> = open.into_iter().map(|(e, b, c)| EpochStakingBudget::new(e, Amount::from_atomic(b), Amount::from_atomic(c)).ok()).collect::<Option<_>>()?;
        EpochSupplyState::new_for(z0_core::EmissionParams::widest_claim_window(), Amount::from_atomic(issued), Amount::from_atomic(burned), epoch, &open).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Default)]
    struct S {
        a: u64,
        b: Vec<(u8, Option<[u8; 3]>)>,
        c: BTreeMap<u64, bool>,
        cache: Vec<u8>,
    }
    crate::snap_struct!(S { a, b, c } default { cache });

    #[test]
    fn a_supply_with_a_week_of_open_epochs_comes_back() {
        let open: Vec<EpochStakingBudget> = (0..=7u64)
            .map(|age| EpochStakingBudget::new(30 - age, Amount::from_atomic(1_000 + age), Amount::from_atomic(age)).unwrap())
            .collect();
        let s = EpochSupplyState::new_for(z0_core::EmissionParams::widest_claim_window(), Amount::from_atomic(1_000_000), Amount::from_atomic(5), 30, &open).unwrap();
        assert_eq!(s.open_epochs().count(), 8);
        let back = EpochSupplyState::take(&mut Reader::new(&encode(&s))).unwrap();
        assert_eq!(back.open_epochs().collect::<Vec<_>>(), s.open_epochs().collect::<Vec<_>>());
        assert_eq!((back.cumulative_issued(), back.cumulative_burned(), back.current_epoch()), (s.cumulative_issued(), s.cumulative_burned(), 30));
    }

    #[test]
    fn values_come_back_and_garbage_is_refused() {
        let s = S { a: 7, b: vec![(1, None), (2, Some([1, 2, 3]))], c: BTreeMap::from([(5, true)]), cache: vec![9] };
        let bytes = encode(&s);
        let back = S::take(&mut Reader::new(&bytes)).unwrap();
        assert_eq!(back, S { cache: vec![], ..s });
        assert!(S::take(&mut Reader::new(&bytes[..bytes.len() - 1])).is_none());
        let mut huge = bytes.clone();
        huge[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(S::take(&mut Reader::new(&huge)).is_none(), "a length past the end");
    }

    #[test]
    fn frontiers_come_back_only_with_their_root() {
        let chain = [3u8; 32];
        let mut f = CommitmentFrontier::new(chain);
        let mut o = OriginFrontier::new(chain);
        for i in 0..5u8 {
            f.append_batch(&[[i; 64]]).unwrap();
            o.append_batch(&[z0_relation::OriginRecord::new(chain, [i; 64], 2, 1, [0; 32], 1, OriginKindClaim::Ordinary)]).unwrap();
        }
        let back = CommitmentFrontier::take(&mut Reader::new(&encode(&f))).unwrap();
        assert_eq!((back.snapshot().root(), back.snapshot().leaf_count()), (f.snapshot().root(), 5));
        let back = OriginFrontier::take(&mut Reader::new(&encode(&o))).unwrap();
        assert_eq!(back.snapshot().root(), o.snapshot().root());
        let mut bad = encode(&f);
        bad[32 + 8 + 2] ^= 1;
        assert!(CommitmentFrontier::take(&mut Reader::new(&bad)).is_none());
    }
}
