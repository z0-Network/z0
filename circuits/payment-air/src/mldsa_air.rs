//! ML-DSA-87 verification AIRs, d2 variant (the computation of [`crate::mldsa::verify_d2`]).
//!
//! | AIR | rows | role |
//! |---|---|---|
//! | [`ZDecodeAir`] | 896 | unpack z (20-bit, 2 coefficients per 5 signature bytes), `||z||inf < gamma1 - beta`, z mod q -> NTT |
//! | [`HintAir`] | 1 | HintBitUnpack with FIPS 204 strictness -> HINT `(poly, position)` |
//! | [`SignsAir`] | 1 | the 64 sign bits of SampleInBall -> SIGN `(i, +-1)` |
//! | [`SibAir`] | 264 | SampleInBall rejection loop over the SHAKE256(c~) stream, offline memory for c |
//! | [`CMemAir`] | 256 | memory init/final for c; c mod q -> NTT |
//! | NTT AIR (`ntt.rs`) | 18,432 | 7 NTT(z), NTT(c), 8 INTT(w) |
//! | [`PointwiseAir`] | 256 | `w_r = sum_s A^[r][s]*z^_s - c^*t^1'[r]` (A^, t^1' from the d2 commitment AIR) |
//! | [`UseHintAir`] | 1,024 | Decompose / UseHint on INTT(w), w1Encode bytes -> BYTE |
//! | program (sponges, Keccak-f, ...) | | mu, c~' = H(mu || w1Encode), c~' = c~, the SampleInBall stream, the d2 binding |
//!
//! Buses: POLY (coefficients), HINT `(poly, pos)`, SIGN `(i, s)`, MEM `(addr, value, ts)`, BYTE,
//! RANGE. All values entering the NTT are canonical mod q.

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus, PermutationCheckBus},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    AirRef, PartitionedBaseAir,
};

use crate::{
    bus::{BYTE_BUS, POLY_BUS},
    bytes::Prep,
    d2air::{D2_POLY_A, D2_POLY_T, D2_STAGE},
    mldsa::{
        sample_in_ball, D2Key, BETA, CTILDE_BYTES, D2_BINDING_DOMAIN, D2_TAG_A, D2_TAG_T, GAMMA1, GAMMA2, K, L,
        OMEGA, SIG_BYTES, TAU,
    },
    ntt::{apply, dsa_intt, dsa_ntt, eval_canon, ntt_air, range_bus, ModParams, Transform, Q_DSA},
    p2commit::{build_p2commit, CommitSpec},
    program::{build, evaluate, ObjId, Program, Seg, Witness},
    sponge::{RATE_SHA3_512, RATE_SHAKE256, SHA3_DOMAIN, SHAKE_DOMAIN},
    F, SC,
};

pub const HINT_BUS: u16 = 7;
pub const SIGN_BUS: u16 = 8;
pub const MEM_BUS: u16 = 9;

pub const POLY_Z: u32 = 10; // + s
pub const POLY_C: u32 = 20;
pub const POLY_W: u32 = 30; // + r
pub const NTT_OUT: u32 = 8; // dsa_ntt has 8 layers
pub const INTT_OUT: u32 = 9; // 8 GS layers + scaling
pub const STREAM_BLOCKS: usize = 2; // SHAKE256 output blocks for SampleInBall (272 bytes)
pub const SIB_ROWS: usize = STREAM_BLOCKS * 136 - 8;
pub const ALPHA: u64 = 2 * GAMMA2; // 523,776
/// POLY id stride between verification instances (input `u` uses ids `+ DSA_INST*u`).
pub const DSA_INST: u32 = 10_000;

const Q: u64 = Q_DSA;
const MP: ModParams = ModParams { q: Q };

fn fe(v: i64) -> F {
    if v >= 0 { F::from_u64(v as u64) } else { -F::from_u64((-v) as u64) }
}

/// Record a range lookup if the value is in range (otherwise the LogUp sum fails).
fn cnt(rc: &VariableRangeCheckerChip, v: i64, bits: usize) {
    if v >= 0 && v < (1 << bits) {
        rc.add_count(v as u32, bits);
    }
}

/// Split a non-negative value `< 2^(12 + hi_bits)` into (lo 12 bits, hi) and record lookups.
fn split(rc: &VariableRangeCheckerChip, v: i64, hi_bits: usize) -> [i64; 2] {
    let (lo, hi) = (v.rem_euclid(4096), v.div_euclid(4096));
    cnt(rc, lo, 12);
    cnt(rc, hi, hi_bits);
    [lo, hi]
}

fn canon_count(rc: &VariableRangeCheckerChip, v: u64) -> [u64; 4] {
    let g = MP.canon(v);
    cnt(rc, g[0] as i64, 12);
    cnt(rc, g[1] as i64, 11);
    cnt(rc, g[2] as i64, 12);
    cnt(rc, g[3] as i64, 11);
    g
}

fn rows_of<AB: AirBuilder>(m: &impl Matrix<AB::Var>, r: usize) -> Vec<AB::Expr> {
    m.row_slice(r).unwrap().iter().map(|x| x.clone().into()).collect()
}

macro_rules! base_air {
    ($t:ty, $w:expr, prep) => {
        impl<FF: Field> BaseAirWithPublicValues<FF> for $t {}
        impl<FF: Field> PartitionedBaseAir<FF> for $t {}
        impl<FF: Field> BaseAir<FF> for $t {
            fn width(&self) -> usize {
                $w
            }
            fn preprocessed_trace(&self) -> Option<RowMajorMatrix<FF>> {
                Some(self.prep.matrix())
            }
        }
    };
    ($t:ty, $w:expr) => {
        impl<FF: Field> BaseAirWithPublicValues<FF> for $t {}
        impl<FF: Field> PartitionedBaseAir<FF> for $t {}
        impl<FF: Field> BaseAir<FF> for $t {
            fn width(&self) -> usize {
                $w
            }
        }
    };
}

// ==========================================================================================
// z decoding

/// Row per coefficient pair. Preprocessed `[real, sig_off, poly, idx, sig_obj]`. Main: `b[5], lo,
/// hi`, then per coefficient `[u0, u1, v0, v1, neg, zq, canon(4)]`.
#[derive(Clone, Debug)]
pub struct ZDecodeAir {
    pub prep: Prep,
}
const ZD_PREP: usize = 5;
const ZD_COEF: usize = 7;
const ZD_PER: usize = 10;
pub const ZD_WIDTH: usize = ZD_COEF + 2 * ZD_PER;
base_air!(ZDecodeAir, ZD_WIDTH, prep);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for ZDecodeAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let real = p[0].clone();
        let rb = range_bus();
        let bb = LookupBus::new(BYTE_BUS);
        let c = |v: u64| AB::Expr::from_u64(v);
        for j in 0..5 {
            bb.lookup_key(builder, [p[4].clone(), p[1].clone() + c(j as u64), m[j].clone()], real.clone());
        }
        let (lo, hi) = (m[5].clone(), m[6].clone());
        builder.assert_eq(m[2].clone(), lo.clone() + hi.clone() * c(16));
        rb.range_check(lo.clone(), 4).eval(builder, real.clone());
        rb.range_check(hi.clone(), 4).eval(builder, real.clone());
        let raws = [
            m[0].clone() + m[1].clone() * c(256) + lo * c(65536),
            hi + m[3].clone() * c(16) + m[4].clone() * c(4096),
        ];
        let pb = PermutationCheckBus::new(POLY_BUS);
        for (e, raw) in raws.into_iter().enumerate() {
            let g = &m[ZD_COEF + ZD_PER * e..ZD_COEF + ZD_PER * (e + 1)];
            // u = raw - (beta + 1) >= 0 and v = 2gamma1 - beta - 1 - raw >= 0, both 20-bit
            builder.assert_eq(raw.clone() - c(BETA as u64 + 1), g[0].clone() + g[1].clone() * c(4096));
            builder.assert_eq(c((2 * GAMMA1 - BETA - 1) as u64) - raw.clone(), g[2].clone() + g[3].clone() * c(4096));
            rb.range_check(g[0].clone(), 12).eval(builder, real.clone());
            rb.range_check(g[1].clone(), 8).eval(builder, real.clone());
            rb.range_check(g[2].clone(), 12).eval(builder, real.clone());
            rb.range_check(g[3].clone(), 8).eval(builder, real.clone());
            // zq = gamma1 - raw + q*neg, canonical
            builder.assert_bool(g[4].clone());
            builder.assert_eq(g[5].clone(), c(GAMMA1 as u64) - raw + g[4].clone() * c(Q));
            eval_canon(builder, MP, g[5].clone(), &g[6..10], real.clone());
            pb.send(builder, [p[2].clone(), c(0), p[3].clone() + c(e as u64), g[5].clone()], real.clone());
        }
    }
}

// ==========================================================================================
// hint decoding (one row)

/// Row per instance. Preprocessed `[real, sig_obj, u]`. Main: `y[83]`, `cmask[8][75]`
/// (`cmask[i][k] = [k < end_i]`), `d[75]`. HINT messages `(poly + K*u, pos)`.
#[derive(Clone, Debug)]
pub struct HintAir {
    pub prep: Prep,
}
const H_Y: usize = 0;
const H_C: usize = OMEGA + K;
const H_D: usize = H_C + K * OMEGA;
pub const HINT_WIDTH: usize = H_D + OMEGA;
base_air!(HintAir, HINT_WIDTH, prep);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for HintAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, sig_obj, inst) = (p[0].clone(), p[1].clone(), p[2].clone());
        let base = (CTILDE_BYTES + L * 640) as u64;
        let bb = LookupBus::new(BYTE_BUS);
        for k in 0..OMEGA + K {
            bb.lookup_key(builder, [sig_obj.clone(), c(base + k as u64), m[H_Y + k].clone()], real.clone());
        }
        let cm = |i: usize, k: usize| m[H_C + OMEGA * i + k].clone();
        for i in 0..K {
            let mut sum = AB::Expr::ZERO;
            for k in 0..OMEGA {
                builder.assert_bool(cm(i, k));
                if k + 1 < OMEGA {
                    builder.assert_zero(cm(i, k + 1) * (one.clone() - cm(i, k)));
                }
                if i + 1 < K {
                    builder.assert_zero(cm(i, k) * (one.clone() - cm(i + 1, k)));
                }
                sum += cm(i, k);
            }
            // end_i = y[omega + i] (monotone across i and <= omega follow from the masks)
            builder.assert_eq(sum, m[H_Y + OMEGA + i].clone());
        }
        let in_ = |i: usize, k: usize| if i == 0 { cm(0, k) } else { cm(i, k) - cm(i - 1, k) };
        let rb = range_bus();
        let hb = PermutationCheckBus::new(HINT_BUS);
        for k in 0..OMEGA {
            let used = cm(K - 1, k);
            let y = m[H_Y + k].clone();
            builder.assert_zero((one.clone() - used.clone()) * y.clone());
            if k > 0 {
                let same = (0..K).fold(AB::Expr::ZERO, |a, i| a + in_(i, k) * in_(i, k - 1));
                builder.assert_eq(m[H_D + k].clone(), same * (y.clone() - m[H_Y + k - 1].clone() - one.clone()));
                rb.range_check(m[H_D + k].clone(), 8).eval(builder, real.clone());
            } else {
                builder.assert_zero(m[H_D].clone());
            }
            let poly = (0..K).fold(AB::Expr::ZERO, |a, i| a + in_(i, k) * c(i as u64)) + inst.clone() * c(K as u64);
            hb.send(builder, [poly, y], used * real.clone());
        }
    }
}

/// Row per hint position under feature `hint-rows`: the masks of [`HintAir`] read down the rows.
/// Preprocessed `[real, sig_obj, u, k, first, step, last]` (`step` = `k + 1 < omega`). Main: `y`,
/// `cm[8]`, `acc[8]` (masks summed down to this row), `end[8]`, `s` (same poly as the next row), `d`.
#[cfg(feature = "hint-rows")]
#[derive(Clone, Debug)]
pub struct HintRowsAir {
    pub prep: Prep,
}
#[cfg(feature = "hint-rows")]
const HR_C: usize = 1;
#[cfg(feature = "hint-rows")]
const HR_A: usize = HR_C + K;
#[cfg(feature = "hint-rows")]
const HR_E: usize = HR_A + K;
#[cfg(feature = "hint-rows")]
const HR_S: usize = HR_E + K;
#[cfg(feature = "hint-rows")]
pub const HINT_ROWS_WIDTH: usize = HR_S + 2;
#[cfg(feature = "hint-rows")]
base_air!(HintRowsAir, HINT_ROWS_WIDTH, prep);

#[cfg(feature = "hint-rows")]
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for HintRowsAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let n = rows_of::<AB>(&builder.main(), 1);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, sig_obj, inst, k) = (p[0].clone(), p[1].clone(), p[2].clone(), p[3].clone());
        let (first, step, last) = (p[4].clone(), p[5].clone(), p[6].clone());
        let base = (CTILDE_BYTES + L * 640) as u64;
        let bb = LookupBus::new(BYTE_BUS);
        bb.lookup_key(builder, [sig_obj.clone(), k + c(base), m[0].clone()], real.clone());
        for i in 0..K {
            bb.lookup_key(builder, [sig_obj.clone(), c(base + (OMEGA + i) as u64), m[HR_E + i].clone()], first.clone());
        }
        let cm = |r: &[AB::Expr], i: usize| r[HR_C + i].clone();
        let in_ = |r: &[AB::Expr], i: usize| if i == 0 { cm(r, 0) } else { cm(r, i) - cm(r, i - 1) };
        for i in 0..K {
            builder.assert_bool(cm(&m, i));
            if i + 1 < K {
                builder.assert_zero(cm(&m, i) * (one.clone() - cm(&m, i + 1)));
            }
            builder.assert_zero(step.clone() * cm(&n, i) * (one.clone() - cm(&m, i)));
            builder.assert_zero(first.clone() * (m[HR_A + i].clone() - cm(&m, i)));
            builder.assert_zero(step.clone() * (n[HR_A + i].clone() - m[HR_A + i].clone() - cm(&n, i)));
            builder.assert_zero(step.clone() * (n[HR_E + i].clone() - m[HR_E + i].clone()));
            builder.assert_zero(last.clone() * (m[HR_A + i].clone() - m[HR_E + i].clone()));
        }
        let used = cm(&m, K - 1);
        let y = m[0].clone();
        builder.assert_zero((one.clone() - used.clone()) * y.clone());
        let same = (0..K).fold(AB::Expr::ZERO, |a, i| a + in_(&m, i) * in_(&n, i));
        builder.assert_zero(step.clone() * (m[HR_S].clone() - same));
        let d = m[HR_S + 1].clone();
        builder.assert_zero(step.clone() * (d.clone() - m[HR_S].clone() * (n[0].clone() - y.clone() - one.clone())));
        builder.assert_zero((one.clone() - step) * d.clone());
        range_bus().range_check(d, 8).eval(builder, real.clone());
        let poly = (0..K).fold(AB::Expr::ZERO, |a, i| a + in_(&m, i) * c(i as u64)) + inst * c(K as u64);
        PermutationCheckBus::new(HINT_BUS).send(builder, [poly, y], used * real);
    }
}

// ==========================================================================================
// SampleInBall

/// Row per instance. Preprocessed `[real, stream_obj, u]`. Main `bytes[8]`, `bits[64]`; sends
/// SIGN `(256 - tau + k + 256*u, 1 - 2*bit_k)` for `k < tau`.
#[derive(Clone, Debug)]
pub struct SignsAir {
    pub prep: Prep,
}
pub const SIGNS_WIDTH: usize = 8 + 64;
base_air!(SignsAir, SIGNS_WIDTH, prep);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for SignsAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, stream_obj, inst) = (p[0].clone(), p[1].clone(), p[2].clone());
        let bb = LookupBus::new(BYTE_BUS);
        for j in 0..8 {
            bb.lookup_key(builder, [stream_obj.clone(), c(j as u64), m[j].clone()], real.clone());
            let byte = (0..8).fold(AB::Expr::ZERO, |a, t| a + m[8 + 8 * j + t].clone() * c(1 << t));
            builder.assert_eq(m[j].clone(), byte);
        }
        let sb = PermutationCheckBus::new(SIGN_BUS);
        for k in 0..64 {
            builder.assert_bool(m[8 + k].clone());
            if k < TAU {
                sb.send(builder, [c((256 - TAU + k) as u64) + inst.clone() * c(256), one.clone() - m[8 + k].clone() * c(2)], real.clone());
            }
        }
    }
}

/// Row per stream byte (offsets 8..) of each instance. Preprocessed `[real, off, T, stream_obj, u,
/// first, last]` (T = 3 t + 1; `first`/`last` delimit an instance, padding rows belong to the
/// last one). Main `[b, i, acc, done, inv, s, vj, t0, vi, t1, t2, rc, dt0, dt1, dt2]`.
/// SIGN indices and MEM addresses are offset by `256*u`.
#[derive(Clone, Debug)]
pub struct SibAir {
    pub prep: Prep,
}
const SIB_PREP: usize = 7;
const SIB_P_U: usize = 4;
const SIB_P_LAST: usize = 6;
pub const SIB_WIDTH: usize = 15;
base_air!(SibAir, SIB_WIDTH, prep);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for SibAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let main = builder.main();
        let m = rows_of::<AB>(&main, 0);
        let n = rows_of::<AB>(&main, 1);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, tt) = (p[0].clone(), p[2].clone());
        let (stream_obj, off256, first, last) = (p[3].clone(), p[SIB_P_U].clone() * c(256), p[5].clone(), p[SIB_P_LAST].clone());
        let (b, i, acc, done, inv, s) = (m[0].clone(), m[1].clone(), m[2].clone(), m[3].clone(), m[4].clone(), m[5].clone());
        let (vj, t0, vi, t1, t2) = (m[6].clone(), m[7].clone(), m[8].clone(), m[9].clone(), m[10].clone());
        builder.assert_zero(first * (i.clone() - c((256 - TAU) as u64)));
        builder.assert_bool(acc.clone());
        builder.assert_bool(done.clone());
        builder.assert_zero(done.clone() * (i.clone() - c(256)));
        builder.assert_zero((one.clone() - done.clone()) * ((i.clone() - c(256)) * inv - one.clone()));
        builder.assert_zero(acc.clone() * done.clone());
        builder.assert_zero(acc.clone() * (one.clone() - real.clone()));
        builder.when_transition().assert_zero((one.clone() - last.clone()) * (n[1].clone() - i.clone() - acc.clone()));
        builder.assert_zero(last * (one.clone() - done.clone()));
        // accept iff b <= i (while not done)
        builder.assert_eq(
            m[11].clone(),
            acc.clone() * (i.clone() - b.clone())
                + (one.clone() - acc.clone()) * (one.clone() - done.clone()) * (b.clone() - i.clone() - one.clone()),
        );
        let rb = range_bus();
        rb.range_check(m[11].clone(), 8).eval(builder, real.clone());
        LookupBus::new(BYTE_BUS).lookup_key(builder, [stream_obj, p[1].clone(), b.clone()], real.clone());
        PermutationCheckBus::new(SIGN_BUS).receive(builder, [i.clone() + off256.clone(), s.clone()], acc.clone());
        let (b, i) = (b + off256.clone(), i + off256);
        // memory: c[i] <- c[b]; c[b] <- s  (ops at T, T+1, T+2)
        let mb = PermutationCheckBus::new(MEM_BUS);
        mb.receive(builder, [b.clone(), vj.clone(), t0.clone()], acc.clone());
        mb.send(builder, [b.clone(), vj.clone(), tt.clone()], acc.clone());
        mb.receive(builder, [i.clone(), vi, t1.clone()], acc.clone());
        mb.send(builder, [i, vj.clone(), tt.clone() + one.clone()], acc.clone());
        mb.receive(builder, [b.clone(), vj, t2.clone()], acc.clone());
        mb.send(builder, [b, s, tt.clone() + c(2)], acc.clone());
        builder.assert_eq(m[12].clone(), tt.clone() - one.clone() - t0);
        builder.assert_eq(m[13].clone(), tt.clone() - t1);
        builder.assert_eq(m[14].clone(), tt + one - t2);
        for col in 12..15 {
            rb.range_check(m[col].clone(), 12).eval(builder, acc.clone());
        }
    }
}

/// Row per address a of each instance: sends MEM `(a + 256 u, 0, 0)`, receives the final
/// `(a + 256 u, v, ts)`, `v in {-1, 0, 1}`, sends `v mod q` on POLY. Preprocessed `[a, u, real]`;
/// main `[v, ts, vq]`.
#[derive(Clone, Debug)]
pub struct CMemAir {
    pub prep: Prep,
}
base_air!(CMemAir, 3, prep);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for CMemAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (a, v, ts, vq) = (p[0].clone(), m[0].clone(), m[1].clone(), m[2].clone());
        let (inst, real) = (p[1].clone(), p[2].clone());
        let addr = a.clone() + inst.clone() * c(256);
        builder.assert_zero(v.clone() * (v.clone() - one.clone()) * (v.clone() + one.clone()));
        let half = AB::Expr::from(AB::F::TWO.inverse());
        builder.assert_eq(vq.clone(), v.clone() + c(Q) * (v.clone() * v.clone() - v.clone()) * half);
        let mb = PermutationCheckBus::new(MEM_BUS);
        mb.send(builder, [addr.clone(), AB::Expr::ZERO, AB::Expr::ZERO], real.clone());
        mb.receive(builder, [addr, v, ts], real.clone());
        PermutationCheckBus::new(POLY_BUS).send(builder, [c(POLY_C as u64) + inst * c(DSA_INST as u64), c(0), a, vq], real);
        let _ = one;
    }
}

// ==========================================================================================
// pointwise

/// Product gadget columns: `[k0, k1, t0, t1, te0, te1, c0, c1]` for `a*b = k*q + t`.
const MULW: usize = 8;
/// Input value columns: `[x, x0, x1]`.
const INW: usize = 3;
const PW_IN: usize = L + 1 + K * L + K; // z_s, c, A[r][s], t1[r]
const PW_PROD: usize = K * L + K;
/// Sum columns per r: `[kk, w, canon(4)]`.
const SUMW: usize = 6;
pub const PW_WIDTH: usize = INW * PW_IN + MULW * PW_PROD + SUMW * K;

fn in_z(s: usize) -> usize {
    s
}
fn in_c() -> usize {
    L
}
fn in_a(r: usize, s: usize) -> usize {
    L + 1 + L * r + s
}
fn in_t(r: usize) -> usize {
    L + 1 + K * L + r
}
fn prod_az(r: usize, s: usize) -> usize {
    L * r + s
}
fn prod_ct(r: usize) -> usize {
    K * L + r
}

/// Row per coefficient index of each instance. Preprocessed `[i, u, real]`.
#[derive(Clone, Debug)]
pub struct PointwiseAir {
    pub prep: Prep,
    /// stage of t1' on POLY: 0 (d2: from the commitment AIR) or 8 (v1: NTT of the decoded t1)
    pub t_stage: u32,
}
base_air!(PointwiseAir, PW_WIDTH, prep);

fn eval_mul<AB: InteractionBuilder>(builder: &mut AB, a: [AB::Expr; 2], b: [AB::Expr; 2], g: &[AB::Expr], count: AB::Expr) -> AB::Expr {
    let c = |v: u64| AB::Expr::from_u64(v);
    let (q0, q1) = (c(Q & 4095), c(Q >> 12));
    let (k0, k1, t0, t1, c0, c1) = (g[0].clone(), g[1].clone(), g[2].clone(), g[3].clone(), g[6].clone(), g[7].clone());
    builder.assert_zero(a[0].clone() * b[0].clone() - k0.clone() * q0.clone() - t0.clone() - c0.clone() * c(4096));
    builder.assert_zero(
        a[0].clone() * b[1].clone() + a[1].clone() * b[0].clone() - k0 * q1.clone() - k1.clone() * q0 - t1.clone() + c0
            - c1.clone() * c(4096),
    );
    builder.assert_zero(a[1].clone() * b[1].clone() - k1 * q1 + c1.clone());
    let rb = range_bus();
    let one = count;
    rb.range_check(g[0].clone(), 12).eval(builder, one.clone());
    rb.range_check(g[1].clone(), 11).eval(builder, one.clone());
    rb.range_check(g[6].clone() + c(4096), 13).eval(builder, one.clone());
    rb.range_check(g[7].clone() + c(8192), 14).eval(builder, one.clone());
    let t = t0 + t1 * c(4096);
    eval_canon(builder, MP, t.clone(), &g[2..6], one);
    t
}

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for PointwiseAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let idx = p[0].clone();
        let poff = p[1].clone() * c(DSA_INST as u64);
        let one = p[2].clone(); // real: gates every interaction
        let rb = range_bus();
        let pb = PermutationCheckBus::new(POLY_BUS);
        let inp = |j: usize| -> [AB::Expr; 3] { [m[INW * j].clone(), m[INW * j + 1].clone(), m[INW * j + 2].clone()] };
        // inputs: limbs and POLY receives
        for j in 0..PW_IN {
            let [x, x0, x1] = inp(j);
            builder.assert_eq(x.clone(), x0.clone() + x1.clone() * c(4096));
            rb.range_check(x0, 12).eval(builder, one.clone());
            rb.range_check(x1, 11).eval(builder, one.clone());
            let (poly, stage) = if j < L {
                (POLY_Z + j as u32, NTT_OUT)
            } else if j == L {
                (POLY_C, NTT_OUT)
            } else if j < L + 1 + K * L {
                (D2_POLY_A + (j - L - 1) as u32, D2_STAGE)
            } else {
                (D2_POLY_T + (j - L - 1 - K * L) as u32, self.t_stage)
            };
            pb.receive(builder, [c(poly as u64) + poff.clone(), c(stage as u64), idx.clone(), x], one.clone());
        }
        let limbs = |j: usize| -> [AB::Expr; 2] { [m[INW * j + 1].clone(), m[INW * j + 2].clone()] };
        let pbase = INW * PW_IN;
        let sbase = pbase + MULW * PW_PROD;
        for r in 0..K {
            let mut acc = AB::Expr::ZERO;
            for s in 0..L {
                let g = &m[pbase + MULW * prod_az(r, s)..pbase + MULW * (prod_az(r, s) + 1)];
                acc += eval_mul(builder, limbs(in_a(r, s)), limbs(in_z(s)), g, one.clone());
            }
            let g = &m[pbase + MULW * prod_ct(r)..pbase + MULW * (prod_ct(r) + 1)];
            let u = eval_mul(builder, limbs(in_c()), limbs(in_t(r)), g, one.clone());
            let sg = &m[sbase + SUMW * r..sbase + SUMW * (r + 1)];
            // w = sum t + (q - u) - q*kk, kk < 8, w canonical
            builder.assert_eq(sg[1].clone(), acc + c(Q) - u - sg[0].clone() * c(Q));
            rb.range_check(sg[0].clone(), 3).eval(builder, one.clone());
            eval_canon(builder, MP, sg[1].clone(), &sg[2..6], one.clone());
            pb.send(builder, [c((POLY_W + r as u32) as u64) + poff.clone(), c(0), idx.clone(), sg[1].clone()], one.clone());
        }
    }
}

/// Row per coefficient index and row `r` of A under feature `pointwise-rows`. Preprocessed
/// `[i, u, real, r, first, step]` (`first` = `r == 0`, `step` = `r + 1 < K`). Main: `z_s` and `c`
/// (received on the first row, carried down), `A[r][s]`, `t1[r]` as `[x, x0, x1]`, the `L + 1`
/// products and the sum of row `r`.
#[cfg(feature = "pointwise-rows")]
#[derive(Clone, Debug)]
pub struct PointwiseRowsAir {
    pub prep: Prep,
    pub t_stage: u32,
}
#[cfg(feature = "pointwise-rows")]
const PR_IN: usize = 2 * L + 2;
#[cfg(feature = "pointwise-rows")]
pub const PR_WIDTH: usize = INW * PR_IN + MULW * (L + 1) + SUMW;
#[cfg(feature = "pointwise-rows")]
base_air!(PointwiseRowsAir, PR_WIDTH, prep);

#[cfg(feature = "pointwise-rows")]
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for PointwiseRowsAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let n = rows_of::<AB>(&builder.main(), 1);
        let c = |v: u64| AB::Expr::from_u64(v);
        let idx = p[0].clone();
        let poff = p[1].clone() * c(DSA_INST as u64);
        let (real, r, first, step) = (p[2].clone(), p[3].clone(), p[4].clone(), p[5].clone());
        let rb = range_bus();
        let pb = PermutationCheckBus::new(POLY_BUS);
        // inputs 0..L: z_s, L: c, L+1..2L+1: A[r][s], 2L+1: t1[r]
        for j in 0..PR_IN {
            let (x, x0, x1) = (m[INW * j].clone(), m[INW * j + 1].clone(), m[INW * j + 2].clone());
            builder.assert_eq(x.clone(), x0.clone() + x1.clone() * c(4096));
            let once = j <= L;
            let count = if once { first.clone() } else { real.clone() };
            rb.range_check(x0.clone(), 12).eval(builder, count.clone());
            rb.range_check(x1.clone(), 11).eval(builder, count.clone());
            if once {
                builder.assert_zero(step.clone() * (n[INW * j + 1].clone() - x0));
                builder.assert_zero(step.clone() * (n[INW * j + 2].clone() - x1));
            }
            let (poly, stage) = if j < L {
                (c((POLY_Z + j as u32) as u64), NTT_OUT)
            } else if j == L {
                (c(POLY_C as u64), NTT_OUT)
            } else if j < 2 * L + 1 {
                (c((D2_POLY_A + (j - L - 1) as u32) as u64) + r.clone() * c(L as u64), D2_STAGE)
            } else {
                (c(D2_POLY_T as u64) + r.clone(), self.t_stage)
            };
            pb.receive(builder, [poly + poff.clone(), c(stage as u64), idx.clone(), x], count);
        }
        let limbs = |j: usize| -> [AB::Expr; 2] { [m[INW * j + 1].clone(), m[INW * j + 2].clone()] };
        let pbase = INW * PR_IN;
        let sbase = pbase + MULW * (L + 1);
        let mut acc = AB::Expr::ZERO;
        for s in 0..L {
            let g = &m[pbase + MULW * s..pbase + MULW * (s + 1)];
            acc += eval_mul(builder, limbs(L + 1 + s), limbs(s), g, real.clone());
        }
        let g = &m[pbase + MULW * L..pbase + MULW * (L + 1)];
        let u = eval_mul(builder, limbs(L), limbs(2 * L + 1), g, real.clone());
        let sg = &m[sbase..sbase + SUMW];
        builder.assert_eq(sg[1].clone(), acc + c(Q) - u - sg[0].clone() * c(Q));
        rb.range_check(sg[0].clone(), 3).eval(builder, real.clone());
        eval_canon(builder, MP, sg[1].clone(), &sg[2..6], real.clone());
        pb.send(builder, [c(POLY_W as u64) + r + poff, c(0), idx, sg[1].clone()], real);
    }
}

// ==========================================================================================
// UseHint + w1Encode

/// Per coefficient: `[w, h, r1, inv, sp, a0, a1, b0, b1, r1c, pos, pc0, pc1, e, w1]`.
const UH_PER: usize = 15;
pub const UH_WIDTH: usize = 2 * UH_PER + 1;

/// Row per pair of coefficients `(2k, 2k+1)` of `w_r` of each instance. Preprocessed
/// `[r, k, u, w1e_obj, real]`.
#[derive(Clone, Debug)]
pub struct UseHintAir {
    pub prep: Prep,
}
const UH_PREP: usize = 5;
const UH_P_REAL: usize = 4;
base_air!(UseHintAir, UH_WIDTH, prep);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for UseHintAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (r, k) = (p[0].clone(), p[1].clone());
        let (inst, w1e_obj, real) = (p[2].clone(), p[3].clone(), p[UH_P_REAL].clone());
        let rb = range_bus();
        let pb = PermutationCheckBus::new(POLY_BUS);
        let hb = PermutationCheckBus::new(HINT_BUS);
        // `cnt` gates every interaction (padding rows: real = 0); `one` stays the constant 1
        let cnt = real.clone();
        let mut w1s = vec![];
        for e in 0..2 {
            let g = &m[UH_PER * e..UH_PER * (e + 1)];
            let (w, h, r1, inv, sp) = (g[0].clone(), g[1].clone(), g[2].clone(), g[3].clone(), g[4].clone());
            let idx = k.clone() * c(2) + c(e as u64);
            pb.receive(builder, [c(POLY_W as u64) + r.clone() + inst.clone() * c(DSA_INST as u64), c(INTT_OUT as u64), idx.clone(), w.clone()], cnt.clone());
            builder.assert_bool(h.clone());
            hb.receive(builder, [r.clone() + inst.clone() * c(K as u64), idx], h.clone() * cnt.clone());
            // r0 = w - r1*alpha with r0 + alpha/2 - 1 in [0, alpha)
            let r0 = w - r1.clone() * c(ALPHA);
            builder.assert_eq(r0.clone() + c(ALPHA / 2 - 1), g[5].clone() + g[6].clone() * c(4096));
            builder.assert_eq(c(ALPHA / 2) - r0.clone(), g[7].clone() + g[8].clone() * c(4096));
            rb.range_check(g[5].clone(), 12).eval(builder, cnt.clone());
            rb.range_check(g[6].clone(), 7).eval(builder, cnt.clone());
            rb.range_check(g[7].clone(), 12).eval(builder, cnt.clone());
            rb.range_check(g[8].clone(), 7).eval(builder, cnt.clone());
            // r1 in [0, 16]; sp = [r1 == 16] (the r - r0 = q - 1 case)
            builder.assert_eq(g[9].clone(), c(16) - r1.clone());
            rb.range_check(r1.clone(), 5).eval(builder, cnt.clone());
            rb.range_check(g[9].clone(), 5).eval(builder, cnt.clone());
            builder.assert_bool(sp.clone());
            builder.assert_zero(sp.clone() * g[9].clone());
            builder.assert_zero((one.clone() - sp.clone()) * (g[9].clone() * inv - one.clone()));
            let r1e = r1 - sp.clone() * c(16);
            let r0e = r0 - sp;
            // pos = [r0e > 0]
            let pos = g[10].clone();
            builder.assert_bool(pos.clone());
            builder.assert_eq(
                g[11].clone() + g[12].clone() * c(4096),
                pos.clone() * (r0e.clone() - one.clone()) + (one.clone() - pos.clone()) * (AB::Expr::ZERO - r0e),
            );
            rb.range_check(g[11].clone(), 12).eval(builder, cnt.clone());
            rb.range_check(g[12].clone(), 7).eval(builder, cnt.clone());
            // w1 = r1e + h (2 pos - 1) + 16 eps, eps in {-1, 0, 1}, w1 in [0, 16)
            let eps = g[13].clone();
            builder.assert_zero(eps.clone() * (eps.clone() - one.clone()) * (eps.clone() + one.clone()));
            builder.assert_eq(g[14].clone(), r1e + h * (pos * c(2) - one.clone()) + eps * c(16));
            rb.range_check(g[14].clone(), 4).eval(builder, cnt.clone());
            w1s.push(g[14].clone());
        }
        let byte = w1s[0].clone() + w1s[1].clone() * c(16);
        let kmult = m[2 * UH_PER].clone();
        builder.assert_zero(kmult.clone() * (one.clone() - real));
        LookupBus::new(BYTE_BUS).add_key_with_lookups(builder, [w1e_obj, r * c(128) + k, byte], kmult);
    }
}

// ==========================================================================================
// assembly

pub const SIGNATURE_CONTEXT: &[u8] = b"z0 authorization v2";

/// Objects of the ML-DSA hashes in a program.
#[derive(Clone, Copy, Debug)]
pub struct MldsaObjs {
    pub sig: ObjId,
    pub w1e: ObjId,
    pub stream: ObjId,
}

/// Program part of an ML-DSA-87 verification: mu = SHAKE256(tr || 0 || |ctx| || ctx || M'),
/// c~' = SHAKE256(mu || w1Encode) = c~ (first 64 signature bytes), the SampleInBall stream, and the
/// BYTE lookups of the decoders. `tr` and `msg` are segments of existing objects/constants.
pub fn add_mldsa_program(p: &mut Program, sig: ObjId, tr: Seg, ctx: &[u8], msg: Vec<Seg>) -> MldsaObjs {
    let w1e = p.external(K * 128);
    let mut mu_segs = vec![tr, Seg::Const(vec![0, ctx.len() as u8]), Seg::Const(ctx.to_vec())];
    mu_segs.extend(msg);
    let mu = p.hash(RATE_SHAKE256, SHAKE_DOMAIN, mu_segs, 1);
    let c2 = p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![Seg::Obj(mu, 0, 64), p.whole(w1e)], 1);
    p.assert_eq(c2, 0, sig, 0, CTILDE_BYTES);
    let stream = p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![Seg::Obj(sig, 0, CTILDE_BYTES)], STREAM_BLOCKS);
    p.lookup(sig, CTILDE_BYTES, L * 640 + OMEGA + K);
    p.lookup(stream, 0, 8 + SIB_ROWS);
    MldsaObjs { sig, w1e, stream }
}

/// Native intermediate values of one verification (best effort for malformed signatures).
pub struct MldsaNative {
    pub zbytes: Vec<u8>,
    pub ybytes: Vec<u8>,
    pub raw: Vec<i64>,
    pub zq: Vec<u64>,
    pub ends: Vec<usize>,
    pub hbits: Vec<[bool; 256]>,
    pub cpoly: Vec<u64>,
    pub z_hat: Vec<Vec<u64>>,
    pub c_hat: Vec<u64>,
    pub w_in: Vec<Vec<u64>>,
    pub w_out: Vec<Vec<u64>>,
    /// w1Encode bytes (the external object's value)
    pub w1e: Vec<u8>,
}

impl MldsaNative {
    pub fn new(a_hat: &[Vec<[u64; 256]>], t1_2d_hat: &[[u64; 256]], sig: &[u8]) -> Self {
        assert_eq!(sig.len(), SIG_BYTES);
        let ctilde = &sig[..CTILDE_BYTES];
        let zbytes = sig[CTILDE_BYTES..CTILDE_BYTES + L * 640].to_vec();
        let ybytes = sig[CTILDE_BYTES + L * 640..].to_vec();
        let raw: Vec<i64> = (0..L * 256)
            .map(|n| {
                let (pair, e) = (n / 2, n % 2);
                let b = &zbytes[5 * pair..5 * pair + 5];
                (if e == 0 {
                    b[0] as u64 | (b[1] as u64) << 8 | ((b[2] & 15) as u64) << 16
                } else {
                    (b[2] >> 4) as u64 | (b[3] as u64) << 4 | (b[4] as u64) << 12
                }) as i64
            })
            .collect();
        let zq: Vec<u64> = raw.iter().map(|&v| (GAMMA1 - v).rem_euclid(Q as i64) as u64).collect();
        let ends: Vec<usize> = (0..K).map(|i| (ybytes[OMEGA + i] as usize).min(OMEGA)).collect();
        let mut hbits = vec![[false; 256]; K];
        let mut start = 0;
        for (i, &e) in ends.iter().enumerate() {
            for kk in start..e.max(start) {
                hbits[i][ybytes[kk] as usize] = true;
            }
            start = start.max(e);
        }
        let cpoly = sample_in_ball(ctilde).to_vec();
        let z_hat: Vec<Vec<u64>> = (0..L).map(|s| apply(Q, &dsa_ntt(), &zq[256 * s..256 * (s + 1)]).pop().unwrap()).collect();
        let c_hat = apply(Q, &dsa_ntt(), &cpoly).pop().unwrap();
        let mut w_in = vec![vec![0u64; 256]; K];
        for r in 0..K {
            for i in 0..256 {
                let mut acc = 0u64;
                for s in 0..L {
                    acc = (acc + a_hat[r][s][i] * z_hat[s][i]) % Q;
                }
                w_in[r][i] = (acc + Q - c_hat[i] * t1_2d_hat[r][i] % Q) % Q;
            }
        }
        let w_out: Vec<Vec<u64>> = (0..K).map(|r| apply(Q, &dsa_intt(), &w_in[r]).pop().unwrap()).collect();
        let mut w1e = vec![0u8; K * 128];
        for r in 0..K {
            for k in 0..128 {
                let mut nib = [0u64; 2];
                for e in 0..2 {
                    nib[e] = use_hint_native(w_out[r][2 * k + e], hbits[r][2 * k + e]).0 as u64;
                }
                w1e[128 * r + k] = (nib[0] | nib[1] << 4) as u8;
            }
        }
        Self { zbytes, ybytes, raw, zq, ends, hbits, cpoly, z_hat, c_hat, w_in, w_out, w1e }
    }
}

/// (w1, r1, r0, sp, r0e, pos, eps) of Decompose/UseHint.
fn use_hint_native(w: u64, h: bool) -> (i64, i64, i64, bool, i64, bool, i64) {
    let r1 = ((w + ALPHA / 2 - 1) / ALPHA) as i64;
    let r0 = w as i64 - r1 * ALPHA as i64;
    let sp = r1 == 16;
    let r1e = if sp { 0 } else { r1 };
    let r0e = if sp { r0 - 1 } else { r0 };
    let pos = r0e > 0;
    let wv = if h { r1e + if pos { 1 } else { -1 } } else { r1e };
    let w1 = wv.rem_euclid(16);
    (w1, r1, r0, sp, r0e, pos, (w1 - wv) / 16)
}

/// One verification for [`build_mldsa_airs`]: instance `u` (POLY ids `+ DSA_INST*u`, HINT polys
/// `+ K*u`, SIGN indices and MEM addresses `+ 256*u`), its program objects, native values, the
/// key (A^, t^1') and the SampleInBall stream bytes.
pub struct MldsaIn<'a> {
    pub u: usize,
    pub objs: &'a MldsaObjs,
    pub nat: &'a MldsaNative,
    pub a_hat: &'a [Vec<[u64; 256]>],
    pub t1_2d_hat: &'a [[u64; 256]],
    pub stream: &'a [u8],
}

/// POLY id of instance `u`.
pub fn dsa_poly(u: usize, id: u32) -> u32 {
    id + DSA_INST * u as u32
}

/// Pad to a power of two by repeating row 0 with the preprocessed `real` column set to 0 (the
/// AIR gates every interaction by `real` and has no transition constraints).
/// Product gadget values of `a*b = k*q + t` into `g` (range counts included); returns `t`.
#[cfg(feature = "pointwise-rows")]
fn pw_mul(rc: &VariableRangeCheckerChip, g: &mut [F], a: u64, b: u64) -> u64 {
    let prod = a * b;
    let (k, t) = (prod / Q, prod % Q);
    let (a0, a1, b0, b1) = ((a & 4095) as i64, (a >> 12) as i64, (b & 4095) as i64, (b >> 12) as i64);
    let (k0, k1, t0, t1) = ((k & 4095) as i64, (k >> 12) as i64, (t & 4095) as i64, (t >> 12) as i64);
    let (q0, q1) = ((Q & 4095) as i64, (Q >> 12) as i64);
    let c0 = (a0 * b0 - k0 * q0 - t0) / 4096;
    let c1 = (a0 * b1 + a1 * b0 - k0 * q1 - k1 * q0 - t1 + c0) / 4096;
    cnt(rc, k0, 12);
    cnt(rc, k1, 11);
    cnt(rc, c0 + 4096, 13);
    cnt(rc, c1 + 8192, 14);
    let cg = canon_count(rc, t);
    g[0] = fe(k0);
    g[1] = fe(k1);
    for x in 0..4 {
        g[2 + x] = F::from_u64(cg[x]);
    }
    g[6] = fe(c0);
    g[7] = fe(c1);
    t
}

fn pad_rows(prep: &mut Prep, vals: &mut Vec<F>, width: usize, real_col: usize) {
    let h = prep.height();
    let target = h.next_power_of_two().max(1);
    let prow: Vec<u32> = prep.values[..prep.width].to_vec();
    let mrow: Vec<F> = vals[..width].to_vec();
    for _ in h..target {
        let mut r = prow.clone();
        r[real_col] = 0;
        prep.push(&r);
        vals.extend_from_slice(&mrow);
    }
}

/// AIRs of all verifications `ins` (one instance per AIR kind: decoders, SampleInBall,
/// pointwise, UseHint) plus the NTT transforms to add to the shared ML-DSA NTT AIR. A^ and t^1' of
/// instance `u` are received on POLY at `(dsa_poly(u, D2_POLY_A + 7 r + s), 0)` and
/// `(dsa_poly(u, D2_POLY_T + r), t_stage)`.
pub fn build_mldsa_airs(
    ins: &[MldsaIn<'_>],
    mult: &dyn Fn(u32, usize) -> u32,
    rc: &VariableRangeCheckerChip,
    t_stage: u32,
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>, Vec<Transform>) {
    let mut airs: Vec<AirRef<SC>> = vec![];
    let mut traces = vec![];
    let mut all_trs: Vec<Transform> = vec![];

    let mut zd_prep = Prep::new(ZD_PREP);
    let mut zd_vals = vec![];
    let mut h_prep = Prep::new(if cfg!(feature = "hint-rows") { 7 } else { 3 });
    let mut h_vals = vec![];
    let mut sg_prep = Prep::new(3);
    let mut sg_vals = vec![];
    let mut sib_prep = Prep::new(SIB_PREP);
    let mut sib_vals = vec![];
    let mut cm_prep = Prep::new(3);
    let mut cm_vals = vec![];
    let mut pw_prep = Prep::new(if cfg!(feature = "pointwise-rows") { 6 } else { 3 });
    let mut pw_vals = vec![];
    let mut uh_prep = Prep::new(UH_PREP);
    let mut uh_vals = vec![];
    let mut last_i = 256 - TAU;
    let mut last_stream_obj = 0;

    for inp in ins {
        let (u, nat, stream) = (inp.u, inp.nat, inp.stream);
        let (o_sig, o_stream, o_w1e) = (inp.objs.sig, inp.objs.stream, inp.objs.w1e);
        let (zbytes, ybytes, raw, zq, ends) = (&nat.zbytes, &nat.ybytes, &nat.raw, &nat.zq, &nat.ends);
        let (hbits, cpoly, z_hat, c_hat, w_in) = (&nat.hbits, &nat.cpoly, &nat.z_hat, &nat.c_hat, &nat.w_in);
        let uu = u as u32;

        // ---------------- UseHint ----------------
        for r in 0..K {
            for k in 0..128 {
                uh_prep.push(&[r as u32, k as u32, uu, o_w1e, 1]);
                let mut row = [F::ZERO; UH_WIDTH];
                for e in 0..2 {
                    let i = 2 * k + e;
                    let w = nat.w_out[r][i];
                    let h = hbits[r][i];
                    let (w1, r1, r0, sp, r0e, pos, eps) = use_hint_native(w, h);
                    let a = split(rc, r0 + (ALPHA / 2 - 1) as i64, 7);
                    let bq = split(rc, (ALPHA / 2) as i64 - r0, 7);
                    cnt(rc, r1, 5);
                    cnt(rc, 16 - r1, 5);
                    let pc = if pos { r0e - 1 } else { -r0e };
                    let pcs = split(rc, pc, 7);
                    cnt(rc, w1, 4);
                    let g = &mut row[UH_PER * e..UH_PER * (e + 1)];
                    g[0] = F::from_u64(w);
                    g[1] = F::from_bool(h);
                    g[2] = fe(r1);
                    g[3] = if sp { F::ZERO } else { fe(16 - r1).inverse() };
                    g[4] = F::from_bool(sp);
                    g[5] = fe(a[0]);
                    g[6] = fe(a[1]);
                    g[7] = fe(bq[0]);
                    g[8] = fe(bq[1]);
                    g[9] = fe(16 - r1);
                    g[10] = F::from_bool(pos);
                    g[11] = fe(pcs[0]);
                    g[12] = fe(pcs[1]);
                    g[13] = fe(eps);
                    g[14] = fe(w1);
                }
                row[2 * UH_PER] = F::from_u32(mult(o_w1e, 128 * r + k));
                uh_vals.extend(row);
            }
        }

        // ---------------- z decode ----------------
        for pair in 0..L * 128 {
            let (s, i0) = ((2 * pair) / 256, (2 * pair) % 256);
            zd_prep.push(&[1, (CTILDE_BYTES + 5 * pair) as u32, dsa_poly(u, POLY_Z + s as u32), i0 as u32, o_sig]);
            let b = &zbytes[5 * pair..5 * pair + 5];
            let (lo, hi) = ((b[2] & 15) as u64, (b[2] >> 4) as u64);
            let mut row = [F::ZERO; ZD_WIDTH];
            for j in 0..5 {
                row[j] = F::from_u8(b[j]);
            }
            row[5] = F::from_u64(lo);
            row[6] = F::from_u64(hi);
            cnt(rc, lo as i64, 4);
            cnt(rc, hi as i64, 4);
            for e in 0..2 {
                let rw = raw[2 * pair + e];
                let uv = split(rc, rw - BETA - 1, 8);
                let v = split(rc, 2 * GAMMA1 - BETA - 1 - rw, 8);
                let z = GAMMA1 - rw;
                let neg = z < 0;
                let zqv = (z + if neg { Q as i64 } else { 0 }) as u64;
                let g = &mut row[ZD_COEF + ZD_PER * e..ZD_COEF + ZD_PER * (e + 1)];
                g[0] = fe(uv[0]);
                g[1] = fe(uv[1]);
                g[2] = fe(v[0]);
                g[3] = fe(v[1]);
                g[4] = F::from_bool(neg);
                g[5] = F::from_u64(zqv);
                let cg = canon_count(rc, zqv);
                for t in 0..4 {
                    g[6 + t] = F::from_u64(cg[t]);
                }
            }
            zd_vals.extend(row);
        }

        // ---------------- hint (rows per instance) ----------------
        #[cfg(feature = "hint-rows")]
        for k in 0..OMEGA {
            let step = k + 1 < OMEGA;
            h_prep.push(&[1, o_sig, uu, k as u32, (k == 0) as u32, step as u32, !step as u32]);
            let mut row = vec![F::ZERO; HINT_ROWS_WIDTH];
            row[0] = F::from_u8(ybytes[k]);
            for i in 0..K {
                row[HR_C + i] = F::from_bool(k < ends[i]);
                row[HR_A + i] = F::from_u64((k + 1).min(ends[i]) as u64);
                row[HR_E + i] = F::from_u64(ends[i] as u64);
            }
            let inm = |i: usize, k: usize| -> bool { k < ends[i] && (i == 0 || k >= ends[i - 1]) };
            let s = step && (0..K).any(|i| inm(i, k) && inm(i, k + 1));
            row[HR_S] = F::from_bool(s);
            let d = if s { ybytes[k + 1] as i64 - ybytes[k] as i64 - 1 } else { 0 };
            row[HR_S + 1] = fe(d);
            cnt(rc, d, 8);
            h_vals.extend(row);
        }
        #[cfg(not(feature = "hint-rows"))]
        {
            h_prep.push(&[1, o_sig, uu]);
            let mut row = vec![F::ZERO; HINT_WIDTH];
            for k in 0..OMEGA + K {
                row[H_Y + k] = F::from_u8(ybytes[k]);
            }
            for i in 0..K {
                for k in 0..OMEGA {
                    row[H_C + OMEGA * i + k] = F::from_bool(k < ends[i]);
                }
            }
            let inm = |i: usize, k: usize| -> bool { k < ends[i] && (i == 0 || k >= ends[i - 1]) };
            for k in 1..OMEGA {
                let same = (0..K).any(|i| inm(i, k) && inm(i, k - 1));
                let d = if same { ybytes[k] as i64 - ybytes[k - 1] as i64 - 1 } else { 0 };
                row[H_D + k] = fe(d);
                cnt(rc, d, 8);
            }
            h_vals.extend(row);
        }

        // ---------------- signs + SampleInBall loop + memory ----------------
        {
            sg_prep.push(&[1, o_stream, uu]);
            let mut row = vec![F::ZERO; SIGNS_WIDTH];
            for j in 0..8 {
                row[j] = F::from_u8(stream[j]);
                for t in 0..8 {
                    row[8 + 8 * j + t] = F::from_u8((stream[j] >> t) & 1);
                }
            }
            sg_vals.extend(row);

            let signs = u64::from_le_bytes(stream[..8].try_into().unwrap());
            let mut mem: Vec<(i64, u64)> = vec![(0, 0); 256]; // (value, last ts)
            let mut i = 256 - TAU;
            for t in 0..SIB_ROWS {
                let tt = 3 * t as u64 + 1;
                sib_prep.push(&[1, (8 + t) as u32, tt as u32, o_stream, uu, (t == 0) as u32, (t + 1 == SIB_ROWS) as u32]);
                let b = stream[8 + t] as usize;
                let done = i == 256;
                let acc = !done && b <= i;
                let mut r = [F::ZERO; SIB_WIDTH];
                r[0] = F::from_u64(b as u64);
                r[1] = F::from_u64(i as u64);
                r[2] = F::from_bool(acc);
                r[3] = F::from_bool(done);
                r[4] = if done { F::ZERO } else { (F::from_u64(i as u64) - F::from_u64(256)).inverse() };
                let rcv = if acc { i as i64 - b as i64 } else if !done { b as i64 - i as i64 - 1 } else { 0 };
                r[11] = fe(rcv);
                cnt(rc, rcv, 8);
                // timestamp differences (constrained on every row, range-checked only when accepted)
                r[12] = fe(tt as i64 - 1);
                r[13] = F::from_u64(tt);
                r[14] = F::from_u64(tt + 1);
                if acc {
                    let s: i64 = if (signs >> (i + TAU - 256)) & 1 == 1 { -1 } else { 1 };
                    let (vj, t0) = mem[b];
                    mem[b] = (vj, tt);
                    let (vi, t1) = mem[i];
                    mem[i] = (vj, tt + 1);
                    let (_, t2) = mem[b];
                    mem[b] = (s, tt + 2);
                    r[5] = fe(s);
                    r[6] = fe(vj);
                    r[7] = F::from_u64(t0);
                    r[8] = fe(vi);
                    r[9] = F::from_u64(t1);
                    r[10] = F::from_u64(t2);
                    r[12] = F::from_u64(tt - 1 - t0);
                    r[13] = F::from_u64(tt - t1);
                    r[14] = F::from_u64(tt + 1 - t2);
                    cnt(rc, (tt - 1 - t0) as i64, 12);
                    cnt(rc, (tt - t1) as i64, 12);
                    cnt(rc, (tt + 1 - t2) as i64, 12);
                    i += 1;
                }
                sib_vals.extend(r);
            }
            last_i = i;
            last_stream_obj = o_stream;

            for a in 0..256 {
                cm_prep.push(&[a as u32, uu, 1]);
                let (v, ts) = mem[a];
                cm_vals.extend([fe(v), F::from_u64(ts), F::from_u64(v.rem_euclid(Q as i64) as u64)]);
                debug_assert_eq!(v.rem_euclid(Q as i64) as u64, cpoly[a]);
            }
        }

        // ---------------- NTTs ----------------
        for s in 0..L {
            all_trs.push(Transform { poly: dsa_poly(u, POLY_Z + s as u32), stage0: 0, layers: dsa_ntt(), input: zq[256 * s..256 * (s + 1)].to_vec() });
        }
        all_trs.push(Transform { poly: dsa_poly(u, POLY_C), stage0: 0, layers: dsa_ntt(), input: cpoly.to_vec() });
        for r in 0..K {
            all_trs.push(Transform { poly: dsa_poly(u, POLY_W + r as u32), stage0: 0, layers: dsa_intt(), input: w_in[r].clone() });
        }

        // ---------------- pointwise ----------------
        #[cfg(feature = "pointwise-rows")]
        for i in 0..256 {
            for r in 0..K {
                pw_prep.push(&[i as u32, uu, 1, r as u32, (r == 0) as u32, (r + 1 < K) as u32]);
                let mut row = vec![F::ZERO; PR_WIDTH];
                let mut input = vec![0u64; PR_IN];
                for s in 0..L {
                    input[s] = z_hat[s][i];
                    input[L + 1 + s] = inp.a_hat[r][s][i];
                }
                input[L] = c_hat[i];
                input[2 * L + 1] = inp.t1_2d_hat[r][i];
                for (j, &x) in input.iter().enumerate() {
                    let l = if j > L || r == 0 { split(rc, x as i64, 11) } else { [(x & 4095) as i64, (x >> 12) as i64] };
                    row[INW * j] = F::from_u64(x);
                    row[INW * j + 1] = fe(l[0]);
                    row[INW * j + 2] = fe(l[1]);
                }
                let pbase = INW * PR_IN;
                let mut acc = 0u64;
                for s in 0..L {
                    acc += pw_mul(rc, &mut row[pbase + MULW * s..pbase + MULW * (s + 1)], input[L + 1 + s], input[s]);
                }
                let uu2 = pw_mul(rc, &mut row[pbase + MULW * L..pbase + MULW * (L + 1)], input[L], input[2 * L + 1]);
                let total = acc + Q - uu2;
                let (kk, wv) = (total / Q, total % Q);
                debug_assert_eq!(wv, w_in[r][i]);
                cnt(rc, kk as i64, 3);
                let cg = canon_count(rc, wv);
                let g = &mut row[pbase + MULW * (L + 1)..];
                g[0] = F::from_u64(kk);
                g[1] = F::from_u64(wv);
                for x in 0..4 {
                    g[2 + x] = F::from_u64(cg[x]);
                }
                pw_vals.extend(row);
            }
        }
        #[cfg(not(feature = "pointwise-rows"))]
        for i in 0..256 {
            pw_prep.push(&[i as u32, uu, 1]);
            let mut row = vec![F::ZERO; PW_WIDTH];
            let mut input = vec![0u64; PW_IN];
            for s in 0..L {
                input[in_z(s)] = z_hat[s][i];
            }
            input[in_c()] = c_hat[i];
            for r in 0..K {
                for s in 0..L {
                    input[in_a(r, s)] = inp.a_hat[r][s][i];
                }
                input[in_t(r)] = inp.t1_2d_hat[r][i];
            }
            for (j, &x) in input.iter().enumerate() {
                let l = split(rc, x as i64, 11);
                row[INW * j] = F::from_u64(x);
                row[INW * j + 1] = fe(l[0]);
                row[INW * j + 2] = fe(l[1]);
            }
            let pbase = INW * PW_IN;
            let sbase = pbase + MULW * PW_PROD;
            let mul = |row: &mut Vec<F>, slot: usize, a: u64, b: u64| -> u64 {
                let prod = a * b;
                let (k, t) = (prod / Q, prod % Q);
                let (a0, a1, b0, b1) = ((a & 4095) as i64, (a >> 12) as i64, (b & 4095) as i64, (b >> 12) as i64);
                let (k0, k1, t0, t1) = ((k & 4095) as i64, (k >> 12) as i64, (t & 4095) as i64, (t >> 12) as i64);
                let (q0, q1) = ((Q & 4095) as i64, (Q >> 12) as i64);
                let c0 = (a0 * b0 - k0 * q0 - t0) / 4096;
                let c1 = (a0 * b1 + a1 * b0 - k0 * q1 - k1 * q0 - t1 + c0) / 4096;
                cnt(rc, k0, 12);
                cnt(rc, k1, 11);
                cnt(rc, c0 + 4096, 13);
                cnt(rc, c1 + 8192, 14);
                let cg = canon_count(rc, t);
                let g = &mut row[pbase + MULW * slot..pbase + MULW * (slot + 1)];
                g[0] = fe(k0);
                g[1] = fe(k1);
                for x in 0..4 {
                    g[2 + x] = F::from_u64(cg[x]);
                }
                g[6] = fe(c0);
                g[7] = fe(c1);
                t
            };
            for r in 0..K {
                let mut acc = 0u64;
                for s in 0..L {
                    acc += mul(&mut row, prod_az(r, s), input[in_a(r, s)], input[in_z(s)]);
                }
                let uu2 = mul(&mut row, prod_ct(r), input[in_c()], input[in_t(r)]);
                let total = acc + Q - uu2;
                let (kk, wv) = (total / Q, total % Q);
                debug_assert_eq!(wv, w_in[r][i]);
                cnt(rc, kk as i64, 3);
                let cg = canon_count(rc, wv);
                let g = &mut row[sbase + SUMW * r..sbase + SUMW * (r + 1)];
                g[0] = F::from_u64(kk);
                g[1] = F::from_u64(wv);
                for x in 0..4 {
                    g[2 + x] = F::from_u64(cg[x]);
                }
            }
            pw_vals.extend(row);
        }
    }

    // ---------------- z decode AIR ----------------
    {
        let prep = zd_prep.padded();
        while zd_vals.len() < prep.height() * ZD_WIDTH {
            // padding row: raw = 0 would violate u/v identities, so fill a consistent zero-value row
            let mut row = [F::ZERO; ZD_WIDTH];
            for e in 0..2 {
                let g = &mut row[ZD_COEF + ZD_PER * e..ZD_COEF + ZD_PER * (e + 1)];
                let uv = -(BETA + 1);
                let v = 2 * GAMMA1 - BETA - 1;
                g[0] = fe(uv);
                g[1] = F::ZERO;
                g[2] = fe(v.rem_euclid(4096));
                g[3] = fe(v.div_euclid(4096));
                g[5] = fe(GAMMA1 % Q as i64);
                let cg = MP.canon(GAMMA1 as u64 % Q);
                for t in 0..4 {
                    g[6 + t] = F::from_u64(cg[t]);
                }
            }
            zd_vals.extend(row);
        }
        airs.push(Arc::new(ZDecodeAir { prep }));
        traces.push((RowMajorMatrix::new(zd_vals, ZD_WIDTH), vec![]));
    }
    // hint, signs: padding rows are all zero with real = 0 (zero masks satisfy every identity)
    {
        let prep = h_prep.padded();
        #[cfg(not(feature = "hint-rows"))]
        {
            h_vals.resize(prep.height() * HINT_WIDTH, F::ZERO);
            airs.push(Arc::new(HintAir { prep }));
            traces.push((RowMajorMatrix::new(h_vals, HINT_WIDTH), vec![]));
        }
        #[cfg(feature = "hint-rows")]
        {
            h_vals.resize(prep.height() * HINT_ROWS_WIDTH, F::ZERO);
            airs.push(Arc::new(HintRowsAir { prep }));
            traces.push((RowMajorMatrix::new(h_vals, HINT_ROWS_WIDTH), vec![]));
        }
        let prep = sg_prep.padded();
        sg_vals.resize(prep.height() * SIGNS_WIDTH, F::ZERO);
        airs.push(Arc::new(SignsAir { prep }));
        traces.push((RowMajorMatrix::new(sg_vals, SIGNS_WIDTH), vec![]));
    }
    // SampleInBall loop: padding rows continue the last instance (counter fixed, T = 0); the
    // instance's `last` flag moves to the final padding row
    {
        let h = sib_prep.height();
        let target = h.next_power_of_two();
        if target > h {
            let lw = sib_prep.width;
            sib_prep.values[(h - 1) * lw + SIB_P_LAST] = 0;
            let u_last = sib_prep.values[(h - 1) * lw + SIB_P_U];
            for k in h..target {
                sib_prep.push(&[0, 0, 0, last_stream_obj, u_last, 0, (k + 1 == target) as u32]);
                let mut r = [F::ZERO; SIB_WIDTH];
                r[1] = F::from_u64(last_i as u64);
                r[3] = F::from_bool(last_i == 256);
                r[12] = -F::ONE; // T = 0 on padding rows
                r[14] = F::ONE;
                if last_i != 256 {
                    r[4] = (F::from_u64(last_i as u64) - F::from_u64(256)).inverse();
                }
                sib_vals.extend(r);
            }
        }
        airs.push(Arc::new(SibAir { prep: sib_prep }));
        traces.push((RowMajorMatrix::new(sib_vals, SIB_WIDTH), vec![]));
    }
    {
        pad_rows(&mut cm_prep, &mut cm_vals, 3, 2);
        airs.push(Arc::new(CMemAir { prep: cm_prep }));
        traces.push((RowMajorMatrix::new(cm_vals, 3), vec![]));
    }
    {
        #[cfg(not(feature = "pointwise-rows"))]
        {
            pad_rows(&mut pw_prep, &mut pw_vals, PW_WIDTH, 2);
            airs.push(Arc::new(PointwiseAir { prep: pw_prep, t_stage }));
            traces.push((RowMajorMatrix::new(pw_vals, PW_WIDTH), vec![]));
        }
        #[cfg(feature = "pointwise-rows")]
        {
            // padding repeats the first row with real, first and step off
            let h = pw_prep.height();
            let prow: Vec<u32> = pw_prep.values[..pw_prep.width].to_vec();
            let mrow: Vec<F> = pw_vals[..PR_WIDTH].to_vec();
            for _ in h..h.next_power_of_two() {
                pw_prep.push(&[prow[0], prow[1], 0, prow[3], 0, 0]);
                pw_vals.extend_from_slice(&mrow);
            }
            airs.push(Arc::new(PointwiseRowsAir { prep: pw_prep, t_stage }));
            traces.push((RowMajorMatrix::new(pw_vals, PR_WIDTH), vec![]));
        }
    }
    {
        let h = uh_prep.height();
        pad_rows(&mut uh_prep, &mut uh_vals, UH_WIDTH, UH_P_REAL);
        for r in h..uh_prep.height() {
            uh_vals[r * UH_WIDTH + 2 * UH_PER] = F::ZERO;
        }
        airs.push(Arc::new(UseHintAir { prep: uh_prep }));
        traces.push((RowMajorMatrix::new(uh_vals, UH_WIDTH), vec![]));
    }

    (airs, traces, all_trs)
}

/// Everything for one ML-DSA-87 (d2) verification of `sig` on `msg` (the M' bytes) with context
/// `ctx`, the committed key values `key`, and the expected owner binding.
pub fn build_mldsa_d2(
    key: &D2Key,
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
    expected_binding: [u8; 64],
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let rc = VariableRangeCheckerChip::new(range_bus());
    let nat_dsa = MldsaNative::new(&key.a_hat, &key.t1_2d_hat, sig);
    let mut p = Program::new();
    let o_sig = p.blob(SIG_BYTES);
    let o_tr = p.blob(64);
    let o_msg = p.public(msg.len());
    let o_bind = p.public(64);
    let o_ca = p.external(64);
    let o_ct = p.external(64);
    let tr_seg = p.whole(o_tr);
    let msg_seg = p.whole(o_msg);
    let objs = add_mldsa_program(&mut p, o_sig, tr_seg, ctx, vec![msg_seg]);
    let bind_segs = p.framed(D2_BINDING_DOMAIN, &[p.whole(o_tr), p.whole(o_ca), p.whole(o_ct)]);
    let o_b = p.hash(RATE_SHA3_512, SHA3_DOMAIN, bind_segs, 1);
    p.assert_eq(o_b, 0, o_bind, 0, 64);
    let mut w = Witness::default();
    w.bytes.insert(o_sig, sig.to_vec());
    w.bytes.insert(o_tr, key.tr.to_vec());
    w.bytes.insert(o_msg, msg.to_vec());
    w.bytes.insert(o_bind, expected_binding.to_vec());
    w.bytes.insert(o_ca, key.commit_a().to_vec());
    w.bytes.insert(o_ct, key.commit_t().to_vec());
    w.bytes.insert(objs.w1e, nat_dsa.w1e.clone());
    let nat = evaluate(&p, &w);
    let stream = nat.vals[objs.stream as usize].clone();
    let built = build(&p, &nat);
    let tally = built.byte_tally.clone();
    let mult = |o: u32, off: usize| *tally.get(&(o, off)).unwrap_or(&0);
    let mut airs = built.airs;
    let mut traces = built.traces;
    let (p2air, p2trace) = build_d2_commit_air(&[(0, key, o_ca, o_ct)], &mult, &rc);
    airs.push(Arc::new(p2air));
    traces.push((p2trace, vec![]));
    let ins = [MldsaIn { u: 0, objs: &objs, nat: &nat_dsa, a_hat: &key.a_hat, t1_2d_hat: &key.t1_2d_hat, stream: &stream }];
    let (a, t, trs) = build_mldsa_airs(&ins, &mult, &rc, D2_STAGE);
    airs.extend(a);
    traces.extend(t);
    let (air, t) = ntt_air(MP, &trs, &rc);
    airs.push(Arc::new(air));
    traces.push((t, vec![]));
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    (airs, traces)
}

/// The d2 commitment AIR (C_A, C_T) of every key `(u, key, o_ca, o_ct)` (instance `u`'s POLY
/// ids are offset by `DSA_INST*u`), outputs on BYTE objects `o_ca`, `o_ct`.
pub fn build_d2_commit_air(
    keys: &[(usize, &D2Key, ObjId, ObjId)],
    mult: &dyn Fn(u32, usize) -> u32,
    rc: &VariableRangeCheckerChip,
) -> (crate::p2commit::P2CommitAir, RowMajorMatrix<F>) {
    let mut specs = vec![];
    for &(u, key, o_ca, o_ct) in keys {
        let a_vals: Vec<u64> = key.a_hat.iter().flatten().flat_map(|p| p.iter().copied()).collect();
        let t_vals: Vec<u64> = key.t1_2d_hat.iter().flat_map(|p| p.iter().copied()).collect();
        specs.push(CommitSpec { tag: D2_TAG_A, values: a_vals, coord: Box::new(move |j| (dsa_poly(u, D2_POLY_A + (j / 256) as u32), (j % 256) as u32)), stage: D2_STAGE, obj: o_ca });
        specs.push(CommitSpec { tag: D2_TAG_T, values: t_vals, coord: Box::new(move |j| (dsa_poly(u, D2_POLY_T + (j / 256) as u32), (j % 256) as u32)), stage: D2_STAGE, obj: o_ct });
    }
    let (air, trace, _) = build_p2commit(&specs, mult, rc);
    (air, trace)
}


/// Bench workload from `bench/fixtures/mldsa87_case.bin` (pk || sig || u32 len || M').
pub fn bench_mldsa(path: &str) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let f = std::fs::read(path).expect("fixture (run the mldsa_air tests once)");
    let pk = &f[..crate::mldsa::PK_BYTES];
    let sig = &f[crate::mldsa::PK_BYTES..crate::mldsa::PK_BYTES + SIG_BYTES];
    let m = &f[crate::mldsa::PK_BYTES + SIG_BYTES + 4..];
    let key = D2Key::from_pk(pk);
    let binding = key.binding();
    build_mldsa_d2(&key, SIGNATURE_CONTEXT, m, sig, binding)
}
