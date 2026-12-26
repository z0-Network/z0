//! z0 fork: products in `F[X] / (X^10 - W)` with AVX2.
//!
//! The product takes centred representatives, `|x| <= P / 2`, so that several signed 64-bit
//! products add up before a reduction. `W b_j` comes out of one signed Montgomery product and is
//! a little wider, `|x| <= P / 2 + |W| / 2^33 P`. The sum of ten products is brought back in
//! range twice by adding or subtracting `P^2` according to its sign; `BOUNDS` checks that no sum
//! leaves an `i64` and that the last reduction ends in `(-P, P)`.

use core::arch::x86_64::*;

use crate::{BinomialExtensionData, FieldParameters, MontyField31};

/// The one degree this module takes. The functions are generic over it to fit the callers.
const DEGREE: usize = 10;

/// Products added before the first correction.
const HEAD: usize = 7;

struct Decic<FP, const WIDTH: usize>(core::marker::PhantomData<FP>);

impl<FP: FieldParameters + BinomialExtensionData<WIDTH>, const WIDTH: usize> Decic<FP, WIDTH> {
    const P: i64 = FP::PRIME as i64;
    const W: i64 = {
        let w = FP::W.value as i64;
        if w > Self::P / 2 { w - Self::P } else { w }
    };
    const BOUNDS: () = if WIDTH == DEGREE {
        let p = FP::PRIME as i128;
        let square = p * p;
        let w = if Self::W < 0 { -Self::W } else { Self::W } as i128;
        let half = p / 2 + 1;
        // |W b| after its reduction, and the largest product.
        let wide = ((half * w) >> 32) + half + 1;
        let term = half * wide;
        let head = HEAD as i128 * term;
        assert!(head < 1 << 63);
        let head = if head - square > square { head - square } else { square };
        let sum = head + (WIDTH - HEAD) as i128 * term;
        assert!(sum < 1 << 63);
        let sum = if sum - square > square { sum - square } else { square };
        assert!((sum >> 32) + half + 1 < p);
    };
}

/// `x - P` where `x > P / 2`.
#[inline(always)]
unsafe fn centre(x: __m256i, p: __m256i, half: __m256i) -> __m256i {
    unsafe { _mm256_sub_epi32(x, _mm256_and_si256(_mm256_cmpgt_epi32(x, half), p)) }
}

/// Montgomery reduction of signed 64-bit lanes, the result in their upper halves.
#[inline(always)]
unsafe fn reduce(c: __m256i, mu: __m256i, p: __m256i) -> __m256i {
    unsafe { _mm256_sub_epi32(c, _mm256_mul_epi32(_mm256_mul_epi32(c, mu), p)) }
}

/// The first eight elements of `a`, and the last two in the lower halves of 64-bit lanes.
#[inline(always)]
unsafe fn load<FP: FieldParameters, const WIDTH: usize>(a: &[MontyField31<FP>; WIDTH]) -> (__m256i, __m256i) {
    unsafe {
        let p = a.as_ptr();
        (_mm256_loadu_si256(p.cast()), _mm256_cvtepu32_epi64(_mm_loadl_epi64(p.add(8).cast())))
    }
}

/// Writes values in `(-P, P)` in canonical form: eight, and two in the upper halves of 64-bit
/// lanes.
#[inline(always)]
unsafe fn store<FP: FieldParameters, const WIDTH: usize>(lo: __m256i, hi: __m256i, p: __m256i, res: &mut [MontyField31<FP>; WIDTH]) {
    unsafe {
        let out = res.as_mut_ptr();
        let lo = _mm256_min_epu32(lo, _mm256_add_epi32(lo, p));
        let hi = _mm256_min_epu32(hi, _mm256_add_epi32(hi, p));
        _mm256_storeu_si256(out.cast(), lo);
        let hi = _mm_shuffle_epi32::<0b1101>(_mm256_castsi256_si128(hi));
        _mm_storel_epi64(out.add(8).cast(), hi);
    }
}

#[inline]
pub(crate) fn mul<FP, const WIDTH: usize>(a: &[MontyField31<FP>; WIDTH], b: &[MontyField31<FP>; WIDTH], res: &mut [MontyField31<FP>; WIDTH])
where
    FP: FieldParameters + BinomialExtensionData<WIDTH>,
{
    const { Decic::<FP, WIDTH>::BOUNDS };
    assert!(WIDTH == DEGREE);
    // SAFETY: AVX2 is enabled for this module; `MontyField31` is a transparent `u32`, and every
    // access stays in its array.
    unsafe {
        let p = _mm256_set1_epi64x(Decic::<FP, WIDTH>::P);
        let p32 = _mm256_set1_epi32(FP::PRIME as i32);
        let half = _mm256_set1_epi32((FP::PRIME / 2) as i32);
        let mu = _mm256_set1_epi32(FP::MONTY_MU as i32);
        let w = _mm256_set1_epi64x(Decic::<FP, WIDTH>::W);

        let (a_lo, a_hi) = load(a);
        let mut left = [0i32; 16];
        _mm256_storeu_si256(left.as_mut_ptr().cast(), centre(a_lo, p32, half));
        let a_hi = _mm256_permutevar8x32_epi32(a_hi, _mm256_setr_epi32(0, 2, 1, 1, 1, 1, 1, 1));
        _mm256_storeu_si256(left.as_mut_ptr().add(8).cast(), centre(a_hi, p32, half));

        // Lanes of 64 bits: W b_0, ..., W b_9, b_0, ..., b_9; the upper halves are not read.
        let (b_lo, b_hi) = load(b);
        let b_lo = centre(b_lo, p32, half);
        let b0 = _mm256_cvtepi32_epi64(_mm256_castsi256_si128(b_lo));
        let b4 = _mm256_cvtepi32_epi64(_mm256_extracti128_si256::<1>(b_lo));
        let b8 = centre(b_hi, p32, half);
        let wrapped = |x| _mm256_srli_epi64::<32>(reduce(_mm256_mul_epi32(x, w), mu, p));
        let mut right = [0i64; 24];
        let r = right.as_mut_ptr();
        _mm256_storeu_si256(r.cast(), wrapped(b0));
        _mm256_storeu_si256(r.add(4).cast(), wrapped(b4));
        _mm256_storeu_si256(r.add(8).cast(), wrapped(b8));
        _mm256_storeu_si256(r.add(10).cast(), b0);
        _mm256_storeu_si256(r.add(14).cast(), b4);
        _mm256_storeu_si256(r.add(18).cast(), b8);

        let square = _mm256_set1_epi64x(Decic::<FP, WIDTH>::P * Decic::<FP, WIDTH>::P);
        let minus = _mm256_set1_epi64x(-Decic::<FP, WIDTH>::P * Decic::<FP, WIDTH>::P);
        let correct = |x: __m256i| {
            let c = _mm256_blendv_pd(_mm256_castsi256_pd(minus), _mm256_castsi256_pd(square), _mm256_castsi256_pd(x));
            _mm256_add_epi64(x, _mm256_castpd_si256(c))
        };
        let mut sum = [_mm256_setzero_si256(); 3];
        for i in 0..WIDTH {
            if i == HEAD {
                sum = sum.map(correct);
            }
            let x = _mm256_set1_epi32(left[i]);
            for (j, s) in sum.iter_mut().enumerate() {
                let y = _mm256_loadu_si256(r.add(WIDTH - i + 4 * j).cast());
                *s = _mm256_add_epi64(*s, _mm256_mul_epi32(x, y));
            }
        }
        let [d0, d4, d8] = sum.map(|x| reduce(correct(x), mu, p));
        let lo = _mm256_shuffle_ps::<0b11011101>(_mm256_castsi256_ps(d0), _mm256_castsi256_ps(d4));
        let lo = _mm256_permute4x64_epi64::<0b11011000>(_mm256_castps_si256(lo));
        store(lo, d8, p32, res);
    }
}

#[inline]
pub(crate) fn base_mul<FP: FieldParameters, const WIDTH: usize>(a: &[MontyField31<FP>; WIDTH], b: MontyField31<FP>, res: &mut [MontyField31<FP>; WIDTH]) {
    assert!(WIDTH == DEGREE);
    // SAFETY: as in `mul`.
    unsafe {
        let p = _mm256_set1_epi32(FP::PRIME as i32);
        let mu = _mm256_set1_epi32(FP::MONTY_MU as i32);
        let b = _mm256_set1_epi32(b.value as i32);
        let times = |x| {
            let c = _mm256_mul_epu32(x, b);
            _mm256_sub_epi32(c, _mm256_mul_epu32(_mm256_mul_epu32(c, mu), p))
        };
        let (lo, hi) = load(a);
        let even = _mm256_srli_epi64::<32>(times(lo));
        let odd = times(_mm256_srli_epi64::<32>(lo));
        store(_mm256_blend_epi32::<0b10101010>(even, odd), times(hi), p, res);
    }
}
