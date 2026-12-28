//! z0 fork, feature `pq128`: the P24 sponge of [`crate::hasher_p24`] on AVX2 or AVX-512 lanes,
//! for builds compiled without those target features. The level is chosen once at run time
//! from the CPU, and a level is only used after `self_test` has matched it against the scalar
//! sponge; otherwise hashing stays scalar. Every lane computes exactly the scalar function, so
//! trees, commitments and proofs are the same at every level. `Z0_P24_SIMD=off|avx2|avx512`
//! forces a level.

use std::sync::OnceLock;

use p3_baby_bear::{
    default_babybear_poseidon2_24, BabyBear, BABYBEAR_RC24_EXTERNAL_FINAL, BABYBEAR_RC24_EXTERNAL_INITIAL,
    BABYBEAR_RC24_INTERNAL,
};
use p3_field::{Field, PackedValue, PrimeCharacteristicRing, PrimeField32};
use p3_maybe_rayon::prelude::*;

use crate::hasher_p24::{P24Digest, P24Sponge, P24_DIGEST_SIZE, P24_RATE, P24_WIDTH};

type Packed = <BabyBear as Field>::Packing;

const MAX_LANES: usize = 16;
/// Lane groups per parallel task.
const GROUPS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Off,
    Avx2,
    Avx512,
}

impl Level {
    pub fn lanes(self) -> usize {
        match self {
            Level::Off => 1,
            Level::Avx2 => 8,
            Level::Avx512 => 16,
        }
    }
}

/// The level used by the provers, chosen and self-tested on first use.
pub fn level() -> Level {
    static L: OnceLock<Level> = OnceLock::new();
    *L.get_or_init(|| {
        let (avx2, avx512) = detect();
        let l = match std::env::var("Z0_P24_SIMD").ok().as_deref() {
            Some("off") => Level::Off,
            Some("avx2") if avx2 => Level::Avx2,
            _ if avx512 => Level::Avx512,
            _ if avx2 => Level::Avx2,
            _ => Level::Off,
        };
        if l == Level::Off || self_test(l) {
            l
        } else {
            Level::Off
        }
    })
}

/// The levels this CPU can run, `Off` first.
pub fn available() -> Vec<Level> {
    let (avx2, avx512) = detect();
    let mut v = vec![Level::Off];
    if avx2 {
        v.push(Level::Avx2);
    }
    if avx512 {
        v.push(Level::Avx512);
    }
    v
}

#[cfg(target_arch = "x86_64")]
fn detect() -> (bool, bool) {
    (std::is_x86_feature_detected!("avx2"), std::is_x86_feature_detected!("avx512f"))
}

#[cfg(not(target_arch = "x86_64"))]
fn detect() -> (bool, bool) {
    (false, false)
}

const P: u32 = 0x7800_0001;
const MU: u32 = 0x8800_0001;
/// 2^64 mod P: Montgomery multiplication by it maps x to its Montgomery form.
const R2: u32 = ((1u128 << 64) % P as u128) as u32;

/// Round constants and the internal diagonal, in Montgomery form.
struct Consts {
    init: [[u32; 24]; 4],
    term: [[u32; 24]; 4],
    int: [u32; 21],
    diag: [u32; 24],
}

fn monty(x: BabyBear) -> u32 {
    ((u64::from(x.as_canonical_u32()) << 32) % u64::from(P)) as u32
}

fn consts() -> &'static Consts {
    static C: OnceLock<Consts> = OnceLock::new();
    C.get_or_init(|| {
        let h = BabyBear::TWO.inverse();
        let p = |k: u64| h.exp_u64(k);
        let n = |x: u32| BabyBear::from_u32(x);
        let diag = [
            -n(2),
            n(1),
            n(2),
            h,
            n(3),
            n(4),
            -h,
            -n(3),
            -n(4),
            p(8),
            p(2),
            p(3),
            p(4),
            p(7),
            p(9),
            p(27),
            -p(8),
            -p(2),
            -p(3),
            -p(4),
            -p(5),
            -p(6),
            -p(7),
            -p(27),
        ];
        Consts {
            init: BABYBEAR_RC24_EXTERNAL_INITIAL.map(|r| r.map(monty)),
            term: BABYBEAR_RC24_EXTERNAL_FINAL.map(|r| r.map(monty)),
            int: BABYBEAR_RC24_INTERNAL.map(monty),
            diag: diag.map(monty),
        }
    })
}

/// Hashes `level.lanes()` inputs of `len` elements at once with the sponge of tag `tag`.
/// `input[col * lanes + lane]` is element `col` of input `lane` (canonical) and
/// `out[d * lanes + lane]` receives digest element `d` (canonical).
pub fn sponge(level: Level, tag: u32, len: usize, input: &[u32], out: &mut [u32]) {
    let lanes = level.lanes();
    assert!(lanes > 1 && input.len() >= len * lanes && out.len() >= P24_DIGEST_SIZE * lanes);
    let tag = monty(BabyBear::from_u32(tag));
    match level {
        // SAFETY: `level()` and `available()` only return levels the CPU supports.
        #[cfg(target_arch = "x86_64")]
        Level::Avx2 => unsafe { avx2::sponge(consts(), tag, len, input, out) },
        // SAFETY: as above.
        #[cfg(target_arch = "x86_64")]
        Level::Avx512 => unsafe { avx512::sponge(consts(), tag, len, input, out) },
        _ => unreachable!("no SIMD sponge at {level:?}"),
    }
}

/// Leaf digests of `n` inputs of `len` elements, element `col` of input `row` being
/// `elem(row, col)`; the same as `P24Sponge::hash_generic` with the leaf tag.
pub fn hash_rows(level: Level, n: usize, len: usize, elem: impl Fn(usize, usize) -> BabyBear + Sync) -> Vec<P24Digest> {
    batch(level, n, len, P24Sponge::LEAF_TAG, |row, input, lanes, lane| {
        for col in 0..len {
            input[col * lanes + lane] = elem(row, col).as_canonical_u32();
        }
    })
}

/// Node digests `pair(i) = (left, right)`, `i < n`; the same as `P24Sponge::hash_pair` with
/// the node tag.
pub fn compress(level: Level, n: usize, pair: impl Fn(usize) -> (P24Digest, P24Digest) + Sync) -> Vec<P24Digest> {
    batch(level, n, 2 * P24_DIGEST_SIZE, P24Sponge::NODE_TAG, |i, input, lanes, lane| {
        let (l, r) = pair(i);
        for d in 0..P24_DIGEST_SIZE {
            input[d * lanes + lane] = l[d].as_canonical_u32();
            input[(P24_DIGEST_SIZE + d) * lanes + lane] = r[d].as_canonical_u32();
        }
    })
}

fn batch(
    level: Level,
    n: usize,
    len: usize,
    tag: u32,
    fill: impl Fn(usize, &mut [u32], usize, usize) + Sync,
) -> Vec<P24Digest> {
    let lanes = level.lanes();
    let mut out = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; n];
    out.par_chunks_mut(lanes * GROUPS).enumerate().for_each(|(ci, chunk)| {
        let mut input = vec![0u32; len * lanes];
        let mut res = [0u32; P24_DIGEST_SIZE * MAX_LANES];
        for (gi, group) in chunk.chunks_mut(lanes).enumerate() {
            let base = (ci * GROUPS + gi) * lanes;
            for lane in 0..lanes {
                fill((base + lane).min(n - 1), &mut input, lanes, lane);
            }
            sponge(level, tag, len, &input, &mut res);
            for (lane, o) in group.iter_mut().enumerate() {
                for d in 0..P24_DIGEST_SIZE {
                    o[d] = BabyBear::from_u32(res[d * lanes + lane]);
                }
            }
        }
    });
    out
}

/// [`hash_rows`] in the lanes of `BabyBear::Packing`, for targets whose SIMD is always on.
pub fn hash_rows_packed(n: usize, len: usize, elem: impl Fn(usize, usize) -> BabyBear + Sync) -> Vec<P24Digest> {
    let sponge = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::LEAF_TAG);
    batch_packed(n, |rows| sponge.hash_generic((0..len).map(|col| Packed::from_fn(|lane| elem(rows(lane), col)))))
}

/// [`compress`] in the lanes of `BabyBear::Packing`.
pub fn compress_packed(n: usize, pair: impl Fn(usize) -> (P24Digest, P24Digest) + Sync) -> Vec<P24Digest> {
    let sponge = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::NODE_TAG);
    batch_packed(n, |nodes| {
        let pairs: [_; Packed::WIDTH] = core::array::from_fn(|lane| pair(nodes(lane)));
        let left = core::array::from_fn(|d| Packed::from_fn(|lane| pairs[lane].0[d]));
        let right = core::array::from_fn(|d| Packed::from_fn(|lane| pairs[lane].1[d]));
        sponge.hash_pair(&left, &right)
    })
}

/// Digests `0..n`, one group of lanes at a time; the last group repeats its last index.
fn batch_packed(n: usize, hash: impl Fn(&dyn Fn(usize) -> usize) -> [Packed; P24_DIGEST_SIZE] + Sync) -> Vec<P24Digest> {
    let mut out = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; n];
    out.par_chunks_mut(Packed::WIDTH * GROUPS).enumerate().for_each(|(ci, chunk)| {
        for (gi, group) in chunk.chunks_mut(Packed::WIDTH).enumerate() {
            let base = (ci * GROUPS + gi) * Packed::WIDTH;
            let res = hash(&|lane| (base + lane).min(n - 1));
            for (lane, o) in group.iter_mut().enumerate() {
                *o = core::array::from_fn(|d| res[d].as_slice()[lane]);
            }
        }
    });
    out
}

/// Leaf sponges of `n` rows that absorb a few columns per call: after every column and then
/// the salts went in, `finish` gives the digests [`hash_rows`] gives on the whole rows.
pub struct RowStates {
    level: Level,
    n: usize,
    idx: usize,
    s: Vec<u32>,
}

impl RowStates {
    pub fn new(level: Level, n: usize, tag: u32) -> Self {
        let lanes = level.lanes();
        assert!(lanes > 1 && n > 0);
        let mut s = vec![0u32; n.div_ceil(lanes) * P24_WIDTH * lanes];
        let tag = monty(BabyBear::from_u32(tag));
        for g in s.chunks_mut(P24_WIDTH * lanes) {
            g[(P24_WIDTH - 1) * lanes..].fill(tag);
        }
        Self { level, n, idx: 0, s }
    }

    /// Absorbs columns `0..cols`, element `col` of row `row` being `elem(row, col)`.
    pub fn absorb(&mut self, cols: usize, elem: impl Fn(usize, usize) -> BabyBear + Sync) {
        let (level, n, idx) = (self.level, self.n, self.idx);
        let lanes = level.lanes();
        let words = P24_WIDTH * lanes;
        self.s.par_chunks_mut(words * GROUPS).enumerate().for_each(|(ci, chunk)| {
            let mut input = vec![0u32; cols * lanes];
            for (gi, st) in chunk.chunks_mut(words).enumerate() {
                let base = (ci * GROUPS + gi) * lanes;
                for lane in 0..lanes {
                    let row = (base + lane).min(n - 1);
                    for col in 0..cols {
                        input[col * lanes + lane] = elem(row, col).as_canonical_u32();
                    }
                }
                match level {
                    // SAFETY: `level()` and `available()` only return levels the CPU supports.
                    #[cfg(target_arch = "x86_64")]
                    Level::Avx2 => unsafe { avx2::absorb(consts(), st, idx, cols, &input) },
                    // SAFETY: as above.
                    #[cfg(target_arch = "x86_64")]
                    Level::Avx512 => unsafe { avx512::absorb(consts(), st, idx, cols, &input) },
                    _ => unreachable!("no SIMD sponge at {level:?}"),
                }
            }
        });
        self.idx = (idx + cols) % P24_RATE;
    }

    pub fn finish(self) -> Vec<P24Digest> {
        let (level, n, idx) = (self.level, self.n, self.idx);
        let lanes = level.lanes();
        let mut out = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; n];
        out.par_chunks_mut(lanes).zip(self.s.par_chunks(P24_WIDTH * lanes)).for_each(|(group, st)| {
            let mut res = [0u32; P24_DIGEST_SIZE * MAX_LANES];
            match level {
                // SAFETY: as in `absorb`.
                #[cfg(target_arch = "x86_64")]
                Level::Avx2 => unsafe { avx2::squeeze(consts(), st, idx, &mut res) },
                // SAFETY: as above.
                #[cfg(target_arch = "x86_64")]
                Level::Avx512 => unsafe { avx512::squeeze(consts(), st, idx, &mut res) },
                _ => unreachable!("no SIMD sponge at {level:?}"),
            }
            for (lane, o) in group.iter_mut().enumerate() {
                for d in 0..P24_DIGEST_SIZE {
                    o[d] = BabyBear::from_u32(res[d * lanes + lane]);
                }
            }
        });
        out
    }
}

/// True iff `level` gives the scalar sponge's digests on a set of probe inputs.
pub fn self_test(level: Level) -> bool {
    if level == Level::Off {
        return true;
    }
    let lanes = level.lanes();
    let mut x = 0x9e37_79b9u32;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        BabyBear::from_u32(x % P)
    };
    for (tag, len) in [(0, 1), (0, 8), (0, 11), (0, 24), (1, 32), (0, 77)] {
        let s = P24Sponge::new(default_babybear_poseidon2_24(), tag);
        let rows: Vec<Vec<BabyBear>> = (0..lanes).map(|_| (0..len).map(|_| next()).collect()).collect();
        let mut input = vec![0u32; len * lanes];
        for (lane, row) in rows.iter().enumerate() {
            for (col, v) in row.iter().enumerate() {
                input[col * lanes + lane] = v.as_canonical_u32();
            }
        }
        let mut out = vec![0u32; P24_DIGEST_SIZE * lanes];
        sponge(level, tag, len, &input, &mut out);
        let mut st = RowStates::new(level, lanes, tag);
        let split = len / 2;
        st.absorb(split, |r, c| rows[r][c]);
        st.absorb(len - split, |r, c| rows[r][split + c]);
        let streamed = st.finish();
        for (lane, row) in rows.iter().enumerate() {
            let want = s.hash_generic(row.iter().copied());
            if (0..P24_DIGEST_SIZE).any(|d| out[d * lanes + lane] != want[d].as_canonical_u32()) || streamed[lane] != want {
                return false;
            }
        }
    }
    true
}

macro_rules! kernel {
    ($feat:tt, $v:ty, $lanes:expr) => {
        const LANES: usize = $lanes;

        #[inline]
        #[target_feature(enable = $feat)]
        fn sbox(x: $v) -> $v {
            let x2 = mul(x, x);
            let x3 = mul(x2, x);
            let x4 = mul(x2, x2);
            mul(x3, x4)
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn mat4(s: &mut [$v; 24], i: usize) {
            let (x0, x1, x2, x3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
            let t01 = add(x0, x1);
            let t23 = add(x2, x3);
            let t0123 = add(t01, t23);
            let t01123 = add(t0123, x1);
            let t01233 = add(t0123, x3);
            s[i + 3] = add(t01233, add(x0, x0));
            s[i + 1] = add(t01123, add(x2, x2));
            s[i] = add(t01123, t01);
            s[i + 2] = add(t01233, t23);
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn external(s: &mut [$v; 24]) {
            for i in (0..24).step_by(4) {
                mat4(s, i);
            }
            let mut sums = [s[0], s[1], s[2], s[3]];
            for j in (4..24).step_by(4) {
                for k in 0..4 {
                    sums[k] = add(sums[k], s[j + k]);
                }
            }
            for i in 0..24 {
                s[i] = add(s[i], sums[i % 4]);
            }
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn rounds(s: &mut [$v; 24], rc: &[[u32; 24]; 4]) {
            for r in rc {
                for i in 0..24 {
                    s[i] = sbox(add(s[i], splat(r[i])));
                }
                external(s);
            }
        }

        #[inline]
        #[target_feature(enable = $feat)]
        fn permute(s: &mut [$v; 24], c: &Consts) {
            external(s);
            rounds(s, &c.init);
            let mut diag = [splat(0); 24];
            for i in 0..24 {
                diag[i] = splat(c.diag[i]);
            }
            for &rc in &c.int {
                s[0] = sbox(add(s[0], splat(rc)));
                let mut sum = s[0];
                for i in 1..24 {
                    sum = add(sum, s[i]);
                }
                for i in 0..24 {
                    s[i] = add(mul(s[i], diag[i]), sum);
                }
            }
            rounds(s, &c.term);
        }

        #[target_feature(enable = $feat)]
        pub(super) unsafe fn sponge(c: &Consts, tag: u32, len: usize, input: &[u32], out: &mut [u32]) {
            let r2 = splat(R2);
            let mut s = [splat(0); 24];
            s[23] = splat(tag);
            let mut idx = 0;
            for col in 0..len {
                s[idx] = mul(load(&input[col * LANES..col * LANES + LANES]), r2);
                idx += 1;
                if idx == 8 {
                    permute(&mut s, c);
                    idx = 0;
                }
            }
            if idx != 0 {
                permute(&mut s, c);
            }
            let one = splat(1);
            for d in 0..P24_DIGEST_SIZE {
                store(&mut out[d * LANES..d * LANES + LANES], mul(s[d], one));
            }
        }

        #[target_feature(enable = $feat)]
        pub(super) unsafe fn absorb(c: &Consts, st: &mut [u32], mut idx: usize, cols: usize, input: &[u32]) {
            let r2 = splat(R2);
            let mut s = [splat(0); 24];
            for i in 0..24 {
                s[i] = load(&st[i * LANES..i * LANES + LANES]);
            }
            for col in 0..cols {
                s[idx] = mul(load(&input[col * LANES..col * LANES + LANES]), r2);
                idx += 1;
                if idx == 8 {
                    permute(&mut s, c);
                    idx = 0;
                }
            }
            for i in 0..24 {
                store(&mut st[i * LANES..i * LANES + LANES], s[i]);
            }
        }

        #[target_feature(enable = $feat)]
        pub(super) unsafe fn squeeze(c: &Consts, st: &[u32], idx: usize, out: &mut [u32]) {
            let mut s = [splat(0); 24];
            for i in 0..24 {
                s[i] = load(&st[i * LANES..i * LANES + LANES]);
            }
            if idx != 0 {
                permute(&mut s, c);
            }
            let one = splat(1);
            for d in 0..P24_DIGEST_SIZE {
                store(&mut out[d * LANES..d * LANES + LANES], mul(s[d], one));
            }
        }
    };
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use core::arch::x86_64::*;

    use super::{Consts, MU, P, P24_DIGEST_SIZE, R2};

    #[inline]
    #[target_feature(enable = "avx2")]
    fn splat(x: u32) -> __m256i {
        _mm256_set1_epi32(x as i32)
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn add(a: __m256i, b: __m256i) -> __m256i {
        let t = _mm256_add_epi32(a, b);
        _mm256_min_epu32(t, _mm256_sub_epi32(t, splat(P)))
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn mul(a: __m256i, b: __m256i) -> __m256i {
        let (p, mu) = (splat(P), splat(MU));
        let te = _mm256_mul_epu32(a, b);
        let to = _mm256_mul_epu32(_mm256_srli_epi64::<32>(a), _mm256_srli_epi64::<32>(b));
        let ue = _mm256_mul_epu32(_mm256_mul_epu32(te, mu), p);
        let uo = _mm256_mul_epu32(_mm256_mul_epu32(to, mu), p);
        let th = _mm256_blend_epi32::<0b1010_1010>(_mm256_srli_epi64::<32>(te), to);
        let uh = _mm256_blend_epi32::<0b1010_1010>(_mm256_srli_epi64::<32>(ue), uo);
        let r = _mm256_sub_epi32(th, uh);
        _mm256_min_epu32(r, _mm256_add_epi32(r, p))
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn load(x: &[u32]) -> __m256i {
        assert_eq!(x.len(), LANES);
        // SAFETY: `x` holds exactly the 8 u32 an unaligned 256-bit load reads.
        unsafe { _mm256_loadu_si256(x.as_ptr().cast()) }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn store(x: &mut [u32], v: __m256i) {
        assert_eq!(x.len(), LANES);
        // SAFETY: `x` holds exactly the 8 u32 an unaligned 256-bit store writes.
        unsafe { _mm256_storeu_si256(x.as_mut_ptr().cast(), v) }
    }

    kernel!("avx2", __m256i, 8);
}

#[cfg(target_arch = "x86_64")]
mod avx512 {
    use core::arch::x86_64::*;

    use super::{Consts, MU, P, P24_DIGEST_SIZE, R2};

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn splat(x: u32) -> __m512i {
        _mm512_set1_epi32(x as i32)
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn add(a: __m512i, b: __m512i) -> __m512i {
        let t = _mm512_add_epi32(a, b);
        _mm512_min_epu32(t, _mm512_sub_epi32(t, splat(P)))
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn mul(a: __m512i, b: __m512i) -> __m512i {
        let (p, mu) = (splat(P), splat(MU));
        let te = _mm512_mul_epu32(a, b);
        let to = _mm512_mul_epu32(_mm512_srli_epi64::<32>(a), _mm512_srli_epi64::<32>(b));
        let ue = _mm512_mul_epu32(_mm512_mul_epu32(te, mu), p);
        let uo = _mm512_mul_epu32(_mm512_mul_epu32(to, mu), p);
        let th = _mm512_mask_blend_epi32(0xaaaa, _mm512_srli_epi64::<32>(te), to);
        let uh = _mm512_mask_blend_epi32(0xaaaa, _mm512_srli_epi64::<32>(ue), uo);
        let r = _mm512_sub_epi32(th, uh);
        _mm512_min_epu32(r, _mm512_add_epi32(r, p))
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn load(x: &[u32]) -> __m512i {
        assert_eq!(x.len(), LANES);
        // SAFETY: `x` holds exactly the 16 u32 an unaligned 512-bit load reads.
        unsafe { _mm512_loadu_si512(x.as_ptr().cast()) }
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn store(x: &mut [u32], v: __m512i) {
        assert_eq!(x.len(), LANES);
        // SAFETY: `x` holds exactly the 16 u32 an unaligned 512-bit store writes.
        unsafe { _mm512_storeu_si512(x.as_mut_ptr().cast(), v) }
    }

    kernel!("avx512f", __m512i, 16);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_level_matches_the_scalar_sponge() {
        let s = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::LEAF_TAG);
        let t = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::NODE_TAG);
        let elem = |r: usize, c: usize| BabyBear::from_u32((r as u32).wrapping_mul(0x9e37_79b9) ^ (c as u32 * 7919) % P);
        for l in available().into_iter().filter(|&l| l != Level::Off) {
            assert!(self_test(l), "{l:?}");
            for (n, len) in [(1, 5), (7, 8), (37, 13), (100, 16)] {
                let got = hash_rows(l, n, len, elem);
                for r in 0..n {
                    assert_eq!(got[r], s.hash_generic((0..len).map(|c| elem(r, c))), "{l:?} row {r}");
                }
            }
            let pair = |i: usize| -> (P24Digest, P24Digest) {
                (core::array::from_fn(|d| elem(i, d)), core::array::from_fn(|d| elem(i + 1000, d)))
            };
            for (n, splits) in [(1usize, &[3usize, 2][..]), (37, &[8, 5]), (100, &[16, 16, 7, 3])] {
                let len: usize = splits.iter().sum();
                let mut st = RowStates::new(l, n, P24Sponge::LEAF_TAG);
                let mut at = 0;
                for &k in splits {
                    st.absorb(k, |r, c| elem(r, at + c));
                    at += k;
                }
                assert_eq!(st.finish(), hash_rows(l, n, len, elem), "{l:?} streamed rows");
            }
            let got = compress(l, 45, pair);
            for i in 0..45 {
                let (a, b) = pair(i);
                assert_eq!(got[i], t.hash_pair(&a, &b), "{l:?} node {i}");
            }
        }
    }

    #[test]
    fn packed_lanes_match_the_scalar_sponge() {
        let s = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::LEAF_TAG);
        let t = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::NODE_TAG);
        let elem = |r: usize, c: usize| BabyBear::from_usize(r * 7919 + c * 31 + 1);
        for (n, len) in [(1, 5), (7, 8), (300, 13)] {
            let got = hash_rows_packed(n, len, elem);
            for r in 0..n {
                assert_eq!(got[r], s.hash_generic((0..len).map(|c| elem(r, c))), "row {r}");
            }
            let pair = |i: usize| -> (P24Digest, P24Digest) {
                (core::array::from_fn(|d| elem(i, d)), core::array::from_fn(|d| elem(i + 1000, d)))
            };
            let got = compress_packed(n, pair);
            for i in 0..n {
                let (a, b) = pair(i);
                assert_eq!(got[i], t.hash_pair(&a, &b), "node {i}");
            }
        }
    }

    #[test]
    #[ignore]
    fn sponge_speed() {
        let elem = |r: usize, c: usize| BabyBear::from_u32((r * 31 + c) as u32);
        for l in available() {
            let n = 1 << 16;
            let t = std::time::Instant::now();
            let v = if l == Level::Off {
                let s = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::LEAF_TAG);
                (0..n).map(|r| s.hash_generic((0..64).map(|c| elem(r, c)))).collect::<Vec<_>>()
            } else {
                hash_rows(l, n, 64, elem)
            };
            let ns = t.elapsed().as_nanos() as f64 / (n * 8) as f64;
            eprintln!("{l:?}: {ns:.1} ns per permutation (all threads), {:?}", v[n - 1][0]);
        }
    }
}
