//! z0 fork: products in `F[X] / (X^10 - W)` with NEON.
//!
//! The counterpart of `decic_avx2`: centred representatives, ten signed products per output
//! coefficient summed in 64-bit lanes, two corrections by `P^2` and one Montgomery reduction.

use core::arch::aarch64::*;

use crate::{BinomialExtensionData, FieldParameters, MontyField31};

/// The one degree this module takes. The functions are generic over it to fit the callers.
const DEGREE: usize = 10;

struct Decic<FP, const WIDTH: usize>(core::marker::PhantomData<FP>);

impl<FP: FieldParameters + BinomialExtensionData<WIDTH>, const WIDTH: usize> Decic<FP, WIDTH> {
    const P: i64 = FP::PRIME as i64;
    const W: i64 = {
        let w = FP::W.value as i64;
        if w > Self::P / 2 { w - Self::P } else { w }
    };
    /// Seven products fit an `i64`, so do three more after a correction, and the reduction ends
    /// in `(-P, P)`.
    const BOUNDS: () = if WIDTH == DEGREE {
        let p = FP::PRIME as i128;
        let square = p * p;
        let w = if Self::W < 0 { -Self::W } else { Self::W } as i128;
        let half = p / 2 + 1;
        let wide = ((half * w) >> 32) + half + 1;
        let term = half * wide;
        let head = 7 * term;
        assert!(head < 1 << 63);
        let head = if head - square > square { head - square } else { square };
        let sum = head + 3 * term;
        assert!(sum < 1 << 63);
        let sum = if sum - square > square { sum - square } else { square };
        assert!((sum >> 32) + half + 1 < p);
    };
}

/// `x - P` where `x > P / 2`.
#[inline(always)]
unsafe fn centre(x: uint32x4_t, p: uint32x4_t, half: uint32x4_t) -> int32x4_t {
    unsafe { vreinterpretq_s32_u32(vsubq_u32(x, vandq_u32(vcgtq_u32(x, half), p))) }
}

/// Values in `(-P, P)` in canonical form.
#[inline(always)]
unsafe fn canonical(x: int32x4_t, p: uint32x4_t) -> uint32x4_t {
    unsafe {
        let x = vreinterpretq_u32_s32(x);
        vminq_u32(x, vaddq_u32(x, p))
    }
}

/// Montgomery product with a constant `y`, `y_mu = y * MU`; the result is in `(-P, P)`.
#[inline(always)]
unsafe fn times(x: int32x4_t, y: int32x4_t, y_mu: int32x4_t, p: int32x4_t) -> int32x4_t {
    unsafe { vhsubq_s32(vqdmulhq_s32(x, y), vqdmulhq_s32(vmulq_s32(x, y_mu), p)) }
}

/// Montgomery reduction of four signed 64-bit lanes to `(-P, P)`.
#[inline(always)]
unsafe fn reduce(a: int64x2_t, b: int64x2_t, mu: int32x4_t, p: int32x4_t) -> int32x4_t {
    unsafe {
        let (a, b) = (vreinterpretq_s32_s64(a), vreinterpretq_s32_s64(b));
        let q = vmulq_s32(vuzp1q_s32(a, b), mu);
        vsubq_s32(vuzp2q_s32(a, b), vshrq_n_s32::<1>(vqdmulhq_s32(q, p)))
    }
}

#[inline]
pub(crate) fn mul<FP, const WIDTH: usize>(a: &[MontyField31<FP>; WIDTH], b: &[MontyField31<FP>; WIDTH], res: &mut [MontyField31<FP>; WIDTH])
where
    FP: FieldParameters + BinomialExtensionData<WIDTH>,
{
    const { Decic::<FP, WIDTH>::BOUNDS };
    assert!(WIDTH == DEGREE);
    // SAFETY: NEON is part of the target; `MontyField31` is a transparent `u32`, and every access
    // stays in its array.
    unsafe {
        let up = vdupq_n_u32(FP::PRIME);
        let half = vdupq_n_u32(FP::PRIME / 2);
        let p = vreinterpretq_s32_u32(up);
        let mu = vdupq_n_s32(FP::MONTY_MU as i32);
        let w = Decic::<FP, WIDTH>::W as i32;
        let (w, w_mu) = (vdupq_n_s32(w), vdupq_n_s32(w.wrapping_mul(FP::MONTY_MU as i32)));

        let a: *const u32 = a.as_ptr().cast();
        let b: *const u32 = b.as_ptr().cast();
        let load = |x: *const u32| centre(vld1q_u32(x), up, half);
        let load2 = |x: *const u32| centre(vcombine_u32(vld1_u32(x), vdup_n_u32(0)), up, half);
        let (a0, a4, a8) = (load(a), load(a.add(4)), load2(a.add(8)));

        // W b_0, ..., W b_9, b_0, ..., b_9
        let b0 = load(b);
        let r0 = times(b0, w, w_mu, p);
        let r1 = times(load(b.add(4)), w, w_mu, p);
        let r2 = vcombine_s32(vget_low_s32(times(load2(b.add(8)), w, w_mu, p)), vget_low_s32(b0));
        let r3 = load(b.add(2));
        let r4 = load(b.add(6));

        let mut s = [vdupq_n_s64(0); 5];
        // Adds a_i times the ten elements from 10 - i on; they start in lane $r of $x.
        macro_rules! row {
            ($a:ident, $lane:literal, $x:ident, $y:ident, $z:ident, $t:ident, $r:literal) => {
                let u = vextq_s32::<$r>($x, $y);
                let v = vextq_s32::<$r>($y, $z);
                let t = vextq_s32::<$r>($z, $t);
                s[0] = vmlal_laneq_s32::<$lane>(s[0], vget_low_s32(u), $a);
                s[1] = vmlal_high_laneq_s32::<$lane>(s[1], u, $a);
                s[2] = vmlal_laneq_s32::<$lane>(s[2], vget_low_s32(v), $a);
                s[3] = vmlal_high_laneq_s32::<$lane>(s[3], v, $a);
                s[4] = vmlal_laneq_s32::<$lane>(s[4], vget_low_s32(t), $a);
            };
        }
        let square = Decic::<FP, WIDTH>::P * Decic::<FP, WIDTH>::P;
        let (minus, twice) = (vdupq_n_s64(-square), vdupq_n_s64(2 * square));
        let correct = |x: int64x2_t| vaddq_s64(vaddq_s64(x, minus), vandq_s64(vshrq_n_s64::<63>(x), twice));

        row!(a0, 0, r2, r3, r4, r4, 2);
        row!(a0, 1, r2, r3, r4, r4, 1);
        row!(a0, 2, r2, r3, r4, r4, 0);
        row!(a0, 3, r1, r2, r3, r4, 3);
        row!(a4, 0, r1, r2, r3, r4, 2);
        row!(a4, 1, r1, r2, r3, r4, 1);
        row!(a4, 2, r1, r2, r3, r4, 0);
        s = s.map(correct);
        row!(a4, 3, r0, r1, r2, r3, 3);
        row!(a8, 0, r0, r1, r2, r3, 2);
        row!(a8, 1, r0, r1, r2, r3, 1);
        s = s.map(correct);

        let out: *mut u32 = res.as_mut_ptr().cast();
        vst1q_u32(out, canonical(reduce(s[0], s[1], mu, p), up));
        vst1q_u32(out.add(4), canonical(reduce(s[2], s[3], mu, p), up));
        vst1_u32(out.add(8), vget_low_u32(canonical(reduce(s[4], s[4], mu, p), up)));
    }
}

#[inline]
pub(crate) fn base_mul<FP: FieldParameters, const WIDTH: usize>(a: &[MontyField31<FP>; WIDTH], b: MontyField31<FP>, res: &mut [MontyField31<FP>; WIDTH]) {
    assert!(WIDTH == DEGREE);
    // SAFETY: as in `mul`.
    unsafe {
        let up = vdupq_n_u32(FP::PRIME);
        let p = vreinterpretq_s32_u32(up);
        let y = vdupq_n_s32(b.value as i32);
        let y_mu = vdupq_n_s32((b.value as i32).wrapping_mul(FP::MONTY_MU as i32));
        let a: *const u32 = a.as_ptr().cast();
        let out: *mut u32 = res.as_mut_ptr().cast();
        let f = |x| canonical(times(vreinterpretq_s32_u32(x), y, y_mu, p), up);
        vst1q_u32(out, f(vld1q_u32(a)));
        vst1q_u32(out.add(4), f(vld1q_u32(a.add(4))));
        vst1_u32(out.add(8), vget_low_u32(f(vcombine_u32(vld1_u32(a.add(8)), vdup_n_u32(0)))));
    }
}
