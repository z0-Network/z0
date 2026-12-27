//! ML-KEM-1024 deterministic encapsulation check (FIPS 203 Encaps_internal + K-PKE.Encrypt),
//! the computation of [`crate::kem::encaps`]:
//!
//! | AIR | rows (one output) | role |
//! |---|---|---|
//! | [`EkDecodeAir`] | 512 | ByteDecode12 of t^ with the FIPS 203 modulus check (every coefficient < q) |
//! | [`SampleNttAir`] | 3,584 | SampleNTT rejection over 16 SHAKE128 streams -> A^ |
//! | [`CbdAir`] | 1,152 | SamplePolyCBD_2 of the 9 PRF outputs -> y, e1, e2 |
//! | NTT AIR | 9,344 | NTT(y) x4, INTT x5 |
//! | [`BasemulAir`] | 128 | A^^T o y^ and t^^T o y^ (base-case multiplication, 20 pair products per row) |
//! | [`CompressAir`] x2 | 128 + 32 | u = INTT + e1, v = INTT + e2 + Decompress1(m); Compress_11/5; ByteEncode -> BYTE |
//! | program | | H(ek), G(m || H(ek)) = (K, r), PRF, XOF; ciphertext = public KEM ciphertext |
//!
//! q = 3,329 arithmetic is native (products < 2^24 < p) with range-checked quotients.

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
    kem::{gamma, Encaps, DU, DV, KK, SAMPLE_BLOCKS},
    ntt::{eval_canon, kem_intt, kem_ntt, range_bus, ModParams, Transform, Q_KEM},
    program::{ObjId, Program, Seg},
    sponge::{RATE_SHA3_256, RATE_SHA3_512, RATE_SHAKE128, RATE_SHAKE256, SHA3_DOMAIN, SHAKE_DOMAIN},
    F, SC,
};

const Q: u64 = Q_KEM;
const MP: ModParams = ModParams { q: Q };

pub const KEM_NTT_OUT: u32 = 7;
pub const KEM_INTT_OUT: u32 = 8;

/// POLY ids of output `o`.
/// POLY id base of output `o` (every id of the output is `pid_base(o) + const`).
pub fn pid_base(o: usize) -> u32 {
    4000 + 100 * o as u32
}
pub fn pid_a(o: usize, i: usize, j: usize) -> u32 {
    4000 + 100 * o as u32 + 4 * i as u32 + j as u32
}
pub fn pid_t(o: usize, j: usize) -> u32 {
    4020 + 100 * o as u32 + j as u32
}
pub fn pid_y(o: usize, j: usize) -> u32 {
    4030 + 100 * o as u32 + j as u32
}
pub fn pid_e1(o: usize, i: usize) -> u32 {
    4040 + 100 * o as u32 + i as u32
}
pub fn pid_e2(o: usize) -> u32 {
    4045 + 100 * o as u32
}
pub fn pid_u(o: usize, i: usize) -> u32 {
    4050 + 100 * o as u32 + i as u32
}
pub fn pid_v(o: usize) -> u32 {
    4055 + 100 * o as u32
}

fn fe(v: i64) -> F {
    if v >= 0 { F::from_u64(v as u64) } else { -F::from_u64((-v) as u64) }
}
fn cnt(rc: &VariableRangeCheckerChip, v: i64, bits: usize) {
    if v >= 0 && v < (1 << bits) {
        rc.add_count(v as u32, bits);
    }
}
fn canon_small(rc: &VariableRangeCheckerChip, v: u64) -> [F; 4] {
    cnt(rc, v as i64, 12);
    cnt(rc, v as i64 + (4096 - Q as i64), 12);
    [F::from_u64(v), F::ZERO, fe(v as i64 + 4096 - Q as i64), F::ZERO]
}
fn rows_of<AB: AirBuilder>(m: &impl Matrix<AB::Var>, r: usize) -> Vec<AB::Expr> {
    m.row_slice(r).unwrap().iter().map(|x| x.clone().into()).collect()
}

macro_rules! base_air {
    ($t:ty, $w:expr) => {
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
}

// ------------------------------------------------------------------------------------------
/// Preprocessed `[real, obj, off, poly, idx]`; main `[b0, b1, b2, lo, hi, d1, d2, rc1, rc2]`.
#[derive(Clone, Debug)]
pub struct EkDecodeAir {
    pub prep: Prep,
}
base_air!(EkDecodeAir, 9);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for EkDecodeAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let real = p[0].clone();
        let bb = LookupBus::new(BYTE_BUS);
        for t in 0..3usize {
            bb.lookup_key(builder, [p[1].clone(), p[2].clone() + c(t as u64), m[t].clone()], real.clone());
        }
        let rb = range_bus();
        builder.assert_eq(m[1].clone(), m[3].clone() + m[4].clone() * c(16));
        rb.range_check(m[3].clone(), 4).eval(builder, real.clone());
        rb.range_check(m[4].clone(), 4).eval(builder, real.clone());
        builder.assert_eq(m[5].clone(), m[0].clone() + m[3].clone() * c(256));
        builder.assert_eq(m[6].clone(), m[4].clone() + m[2].clone() * c(16));
        for e in 0..2 {
            builder.assert_eq(m[7 + e].clone(), c(Q - 1) - m[5 + e].clone());
            rb.range_check(m[7 + e].clone(), 12).eval(builder, real.clone());
            PermutationCheckBus::new(POLY_BUS).send(
                builder,
                [p[3].clone(), c(0), p[4].clone() + c(e as u64), m[5 + e].clone()],
                real.clone(),
            );
        }
    }
}

// ------------------------------------------------------------------------------------------
/// Row per candidate pair. Preprocessed `[real, first, last, last_real, obj, off, poly]`.
/// Main `[b0, b1, b2, lo, hi, d1, d2, a1, a2, rc1, rc2, j, take1, done0, inv0, j1, done1, inv1, take2]`.
#[derive(Clone, Debug)]
pub struct SampleNttAir {
    pub prep: Prep,
}
pub const SN_WIDTH: usize = 19;
base_air!(SampleNttAir, SN_WIDTH);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for SampleNttAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let main = builder.main();
        let m = rows_of::<AB>(&main, 0);
        let n = rows_of::<AB>(&main, 1);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, first, last, last_real) = (p[0].clone(), p[1].clone(), p[2].clone(), p[3].clone());
        let bb = LookupBus::new(BYTE_BUS);
        for t in 0..3usize {
            bb.lookup_key(builder, [p[4].clone(), p[5].clone() + c(t as u64), m[t].clone()], real.clone());
        }
        let rb = range_bus();
        builder.assert_eq(m[1].clone(), m[3].clone() + m[4].clone() * c(16));
        rb.range_check(m[3].clone(), 4).eval(builder, real.clone());
        rb.range_check(m[4].clone(), 4).eval(builder, real.clone());
        builder.assert_eq(m[5].clone(), m[0].clone() + m[3].clone() * c(256));
        builder.assert_eq(m[6].clone(), m[4].clone() + m[2].clone() * c(16));
        for e in 0..2 {
            let (d, a, rcv) = (m[5 + e].clone(), m[7 + e].clone(), m[9 + e].clone());
            builder.assert_bool(a.clone());
            builder.assert_eq(rcv.clone(), a.clone() * (c(Q - 1) - d.clone()) + (one.clone() - a) * (d - c(Q)));
            rb.range_check(rcv, 12).eval(builder, real.clone());
        }
        let (j, take1, done0, inv0, j1, done1, inv1, take2) =
            (m[11].clone(), m[12].clone(), m[13].clone(), m[14].clone(), m[15].clone(), m[16].clone(), m[17].clone(), m[18].clone());
        for (v, done, inv) in [(j.clone(), done0.clone(), inv0), (j1.clone(), done1.clone(), inv1)] {
            builder.assert_bool(done.clone());
            builder.assert_zero(done.clone() * (v.clone() - c(256)));
            builder.assert_zero((one.clone() - done) * ((v - c(256)) * inv - one.clone()));
        }
        builder.assert_eq(take1.clone(), m[7].clone() * (one.clone() - done0));
        builder.assert_eq(j1.clone(), j.clone() + take1.clone());
        builder.assert_eq(take2.clone(), m[8].clone() * (one.clone() - done1));
        builder.assert_zero(first * j.clone());
        builder.when_transition().assert_zero((one.clone() - last) * (n[11].clone() - j1.clone() - take2.clone()));
        builder.assert_zero(last_real * (j1.clone() + take2.clone() - c(256)));
        let pb = PermutationCheckBus::new(POLY_BUS);
        pb.send(builder, [p[6].clone(), c(0), j, m[5].clone()], take1);
        pb.send(builder, [p[6].clone(), c(0), j1, m[6].clone()], take2);
    }
}

// ------------------------------------------------------------------------------------------
/// Row per PRF byte. Preprocessed `[real, obj, off, poly, idx]`; main `[byte, bits[8], f0q, n0, f1q, n1, g0[4], g1[4]]`.
#[derive(Clone, Debug)]
pub struct CbdAir {
    pub prep: Prep,
}
pub const CBD_WIDTH: usize = 9 + 4 + 8;
base_air!(CbdAir, CBD_WIDTH);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for CbdAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let real = p[0].clone();
        LookupBus::new(BYTE_BUS).lookup_key(builder, [p[1].clone(), p[2].clone(), m[0].clone()], real.clone());
        let mut byte = AB::Expr::ZERO;
        for t in 0..8 {
            builder.assert_bool(m[1 + t].clone());
            byte += m[1 + t].clone() * c(1 << t);
        }
        builder.assert_eq(m[0].clone(), byte);
        for e in 0..2 {
            let b = |k: usize| m[1 + 4 * e + k].clone();
            let f = b(0) + b(1) - b(2) - b(3);
            let (fq, nb) = (m[9 + 2 * e].clone(), m[10 + 2 * e].clone());
            builder.assert_bool(nb.clone());
            builder.assert_eq(fq.clone(), f + nb * c(Q));
            eval_canon(builder, MP, fq.clone(), &m[13 + 4 * e..17 + 4 * e], real.clone());
            PermutationCheckBus::new(POLY_BUS).send(builder, [p[3].clone(), c(0), p[4].clone() + c(e as u64), fq], real.clone());
        }
    }
}

// ------------------------------------------------------------------------------------------
// Base-case multiplication: row per pair index p.
// Inputs (receives): y^[j] (2 values each), A^[j][i] for u_i (32 values), t^[j] (8 values).
// Per (o, j) product: [k, t] with a1*b1 = k*q + t, t canonical (group 4).
// Per output o: [K0a, K0b, c0, K1a, K1b, c1] + canon groups for c0, c1.
const BM_IN: usize = 8 + 32 + 8;
const BM_PROD: usize = 5 * 4;
const BM_PRODW: usize = 6; // k, t, canon(4)
const BM_OUTW: usize = 6 + 8;
pub const BM_WIDTH: usize = BM_IN + BM_PRODW * BM_PROD + BM_OUTW * 5;

fn bm_y(j: usize, e: usize) -> usize {
    2 * j + e
}
fn bm_a(i: usize, j: usize, e: usize) -> usize {
    8 + 2 * (4 * i + j) + e
}
fn bm_t(j: usize, e: usize) -> usize {
    40 + 2 * j + e
}

const BM_PREP: usize = 4;
const BM_P_REAL: usize = 3;

/// Preprocessed `[p, gamma_p, pid_base(o), real]` (rows of every output; POLY ids are
/// `pid_base + const`).
#[derive(Clone, Debug)]
pub struct BasemulAir {
    pub prep: Prep,
}
base_air!(BasemulAir, BM_WIDTH);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for BasemulAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let (pp, gam, pbase, real) = (p[0].clone(), p[1].clone(), p[2].clone(), p[BM_P_REAL].clone());
        let one = real;
        // POLY id relative to the output's base: pid_x(o, ..) = pid_base(o) + (pid_x(0, ..) - pid_base(0))
        let pid = |id0: u32| pbase.clone() + c((id0 - pid_base(0)) as u64);
        let o = 0;
        let idx = |e: usize| pp.clone() * c(2) + c(e as u64);
        let pb = PermutationCheckBus::new(POLY_BUS);
        let rb = range_bus();
        for j in 0..KK {
            for e in 0..2 {
                pb.receive(builder, [pid(pid_y(o, j)), c(KEM_NTT_OUT as u64), idx(e), m[bm_y(j, e)].clone()], one.clone());
                pb.receive(builder, [pid(pid_t(o, j)), c(0), idx(e), m[bm_t(j, e)].clone()], one.clone());
                for i in 0..KK {
                    // u_i uses A^[j][i]
                    pb.receive(builder, [pid(pid_a(o, j, i)), c(0), idx(e), m[bm_a(i, j, e)].clone()], one.clone());
                }
            }
        }
        let prodbase = BM_IN;
        let outbase = BM_IN + BM_PRODW * BM_PROD;
        for out in 0..5 {
            let (mut s0, mut s1) = (AB::Expr::ZERO, AB::Expr::ZERO);
            for j in 0..KK {
                let (a0, a1) = if out < 4 {
                    (m[bm_a(out, j, 0)].clone(), m[bm_a(out, j, 1)].clone())
                } else {
                    (m[bm_t(j, 0)].clone(), m[bm_t(j, 1)].clone())
                };
                let (b0, b1) = (m[bm_y(j, 0)].clone(), m[bm_y(j, 1)].clone());
                let g = &m[prodbase + BM_PRODW * (4 * out + j)..prodbase + BM_PRODW * (4 * out + j + 1)];
                builder.assert_eq(a1.clone() * b1.clone(), g[0].clone() * c(Q) + g[1].clone());
                rb.range_check(g[0].clone(), 12).eval(builder, one.clone());
                eval_canon(builder, MP, g[1].clone(), &g[2..6], one.clone());
                s0 += a0.clone() * b0.clone() + g[1].clone() * gam.clone();
                s1 += a0 * b1 + a1 * b0;
            }
            let g = &m[outbase + BM_OUTW * out..outbase + BM_OUTW * (out + 1)];
            builder.assert_eq(s0, (g[0].clone() + g[1].clone() * c(256)) * c(Q) + g[2].clone());
            builder.assert_eq(s1, (g[3].clone() + g[4].clone() * c(256)) * c(Q) + g[5].clone());
            for x in [0, 1, 3, 4] {
                rb.range_check(g[x].clone(), 8).eval(builder, one.clone());
            }
            eval_canon(builder, MP, g[2].clone(), &g[6..10], one.clone());
            eval_canon(builder, MP, g[5].clone(), &g[10..14], one.clone());
            let poly = pid(if out < 4 { pid_u(o, out) } else { pid_v(o) });
            pb.send(builder, [poly.clone(), c(0), idx(0), g[2].clone()], one.clone());
            pb.send(builder, [poly, c(0), idx(1), g[5].clone()], one.clone());
        }
    }
}

/// Row per pair index and output polynomial under feature `basemul-rows`. Preprocessed
/// `[p, gamma_p, real, first, step, a_id, a_stride, out_id, pid_base(o)]`: the row multiplies the inputs of POLY
/// ids `a_id + a_stride * j` (row `out` of A^T, or t^) by y^, received on the first of the five rows
/// of each pair and carried down. Main: `y[4][2]`, `a[4][2]`, the four products, the output.
#[cfg(feature = "basemul-rows")]
#[derive(Clone, Debug)]
pub struct BasemulRowsAir {
    pub prep: Prep,
}
#[cfg(feature = "basemul-rows")]
pub const BR_WIDTH: usize = 16 + BM_PRODW * KK + BM_OUTW;
#[cfg(feature = "basemul-rows")]
const BR_PREP: usize = 9;
#[cfg(feature = "basemul-rows")]
base_air!(BasemulRowsAir, BR_WIDTH);

#[cfg(feature = "basemul-rows")]
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for BasemulRowsAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let n = rows_of::<AB>(&builder.main(), 1);
        let c = |v: u64| AB::Expr::from_u64(v);
        let (pp, gam, real, first, step) = (p[0].clone(), p[1].clone(), p[2].clone(), p[3].clone(), p[4].clone());
        let (a_id, a_stride, out_id, pbase) = (p[5].clone(), p[6].clone(), p[7].clone(), p[8].clone());
        let idx = |e: usize| pp.clone() * c(2) + c(e as u64);
        let pb = PermutationCheckBus::new(POLY_BUS);
        let rb = range_bus();
        let y = |j: usize, e: usize| m[2 * j + e].clone();
        let a = |j: usize, e: usize| m[8 + 2 * j + e].clone();
        for j in 0..KK {
            for e in 0..2 {
                pb.receive(builder, [pbase.clone() + c((pid_y(0, j) - pid_base(0)) as u64), c(KEM_NTT_OUT as u64), idx(e), y(j, e)], first.clone());
                builder.assert_zero(step.clone() * (n[2 * j + e].clone() - y(j, e)));
                let id = a_id.clone() + a_stride.clone() * c(j as u64);
                pb.receive(builder, [id, c(0), idx(e), a(j, e)], real.clone());
            }
        }
        let (mut s0, mut s1) = (AB::Expr::ZERO, AB::Expr::ZERO);
        for j in 0..KK {
            let g = &m[16 + BM_PRODW * j..16 + BM_PRODW * (j + 1)];
            builder.assert_eq(a(j, 1) * y(j, 1), g[0].clone() * c(Q) + g[1].clone());
            rb.range_check(g[0].clone(), 12).eval(builder, real.clone());
            eval_canon(builder, MP, g[1].clone(), &g[2..6], real.clone());
            s0 += a(j, 0) * y(j, 0) + g[1].clone() * gam.clone();
            s1 += a(j, 0) * y(j, 1) + a(j, 1) * y(j, 0);
        }
        let g = &m[16 + BM_PRODW * KK..];
        builder.assert_eq(s0, (g[0].clone() + g[1].clone() * c(256)) * c(Q) + g[2].clone());
        builder.assert_eq(s1, (g[3].clone() + g[4].clone() * c(256)) * c(Q) + g[5].clone());
        for x in [0, 1, 3, 4] {
            rb.range_check(g[x].clone(), 8).eval(builder, real.clone());
        }
        eval_canon(builder, MP, g[2].clone(), &g[6..10], real.clone());
        eval_canon(builder, MP, g[5].clone(), &g[10..14], real.clone());
        pb.send(builder, [out_id.clone(), c(0), idx(0), g[2].clone()], real.clone());
        pb.send(builder, [out_id, c(0), idx(1), g[5].clone()], real);
    }
}

// ------------------------------------------------------------------------------------------
// Compress + ByteEncode: row per 8 coefficients of one polynomial.
// Per coefficient: [w, e, kx, xg(4), y, rem, rem2, inv, wy, bits(d)] (+ x = xg[0]).
// v rows add [mbyte, mbits(8)] and receive mu from m.
fn cw(d: usize) -> usize {
    11 + d
}
pub fn compress_width(d: usize, mu: bool) -> usize {
    8 * cw(d) + if mu { 9 } else { 0 } + d // + d byte multiplicities
}

const CMP_PREP: usize = 8;
const CMP_P_REAL: usize = 7;

/// Preprocessed `[poly_in, poly_e, base_idx, ct_off, m_off, ct_obj, m_obj, real]` (rows of every
/// output).
#[derive(Clone, Debug)]
pub struct CompressAir {
    pub d: usize,
    pub mu: bool,
    pub prep: Prep,
}

impl<FF: Field> BaseAirWithPublicValues<FF> for CompressAir {}
impl<FF: Field> PartitionedBaseAir<FF> for CompressAir {}
impl<FF: Field> BaseAir<FF> for CompressAir {
    fn width(&self) -> usize {
        compress_width(self.d, self.mu)
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<FF>> {
        Some(self.prep.matrix())
    }
}

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for CompressAir {
    fn eval(&self, builder: &mut AB) {
        let d = self.d;
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let (ct_obj, m_obj, one) = (p[5].clone(), p[6].clone(), p[CMP_P_REAL].clone());
        let rb = range_bus();
        let pb = PermutationCheckBus::new(POLY_BUS);
        let mbase = 8 * cw(d);
        let mut mbits = vec![];
        if self.mu {
            LookupBus::new(BYTE_BUS).lookup_key(builder, [m_obj, p[4].clone(), m[mbase].clone()], one.clone());
            let mut byte = AB::Expr::ZERO;
            for t in 0..8 {
                builder.assert_bool(m[mbase + 1 + t].clone());
                byte += m[mbase + 1 + t].clone() * c(1 << t);
                mbits.push(m[mbase + 1 + t].clone());
            }
            builder.assert_eq(m[mbase].clone(), byte);
        }
        let mut allbits = vec![];
        for k in 0..8 {
            let g = &m[cw(d) * k..cw(d) * (k + 1)];
            let idx = p[2].clone() + c(k as u64);
            let in_stage = KEM_INTT_OUT as u64;
            pb.receive(builder, [p[0].clone(), c(in_stage), idx.clone(), g[0].clone()], one.clone());
            pb.receive(builder, [p[1].clone(), c(0), idx, g[1].clone()], one.clone());
            let mu = if self.mu { mbits[k].clone() * c(1665) } else { AB::Expr::ZERO };
            let x = g[3].clone();
            builder.assert_eq(x.clone(), g[0].clone() + g[1].clone() + mu - g[2].clone() * c(Q));
            let kx = g[2].clone();
            builder.assert_zero(kx.clone() * (kx.clone() - AB::Expr::ONE) * (kx - c(2)));
            eval_canon(builder, MP, x.clone(), &g[3..7], one.clone());
            // 2^(d+1)*x + q = 2q*y + rem, 0 <= rem < 2q: y = round(2^d*x / q) (q odd, no ties)
            let (y, rem, rem2) = (g[7].clone(), g[8].clone(), g[9].clone());
            builder.assert_eq(x * c(1 << (d + 1)) + c(Q), y.clone() * c(2 * Q) + rem.clone());
            builder.assert_eq(rem2.clone(), c(2 * Q - 1) - rem.clone());
            rb.range_check(rem, 13).eval(builder, one.clone());
            rb.range_check(rem2, 13).eval(builder, one.clone());
            rb.range_check(y.clone(), d + 1).eval(builder, one.clone());
            // Compress_d = y mod 2^d = sum bits: y - sum bits in {0, 2^d} (y <= 2^d)
            let bits: Vec<AB::Expr> = (0..d).map(|t| g[11 + t].clone()).collect();
            let mut val = AB::Expr::ZERO;
            for (t, b) in bits.iter().enumerate() {
                builder.assert_bool(b.clone());
                val += b.clone() * c(1 << t);
            }
            let wrap = (y - val) * AB::Expr::from(AB::F::from_u64(1 << d).inverse());
            builder.assert_bool(wrap);
            allbits.extend(bits);
        }
        // bytes (padding rows provide nothing: multiplicity 0 unless real)
        for b in 0..d {
            let byte = (0..8).fold(AB::Expr::ZERO, |a, t| a + allbits[8 * b + t].clone() * c(1 << t));
            let mult = m[mbase + if self.mu { 9 } else { 0 } + b].clone();
            builder.assert_zero(mult.clone() * (AB::Expr::ONE - one.clone()));
            LookupBus::new(BYTE_BUS).add_key_with_lookups(builder, [ct_obj.clone(), p[3].clone() + c(b as u64), byte], mult);
        }
    }
}

// ------------------------------------------------------------------------------------------
/// Program objects of one encapsulation.
#[derive(Clone, Debug)]
pub struct KemObjs {
    pub ek: ObjId,
    pub m: ObjId,
    pub g: ObjId,
    pub ct: ObjId,
    pub prf: Vec<ObjId>,
    pub streams: Vec<Vec<ObjId>>, // [i][j]
}

/// Add the encapsulation's hashes and the ciphertext equality to a program. `ek`, `m` are
/// existing objects; `ct_public` is the public KEM ciphertext object.
pub fn add_kem_hashes(p: &mut Program, ek: ObjId, m: ObjId, ct_public: ObjId) -> KemObjs {
    let h = p.hash(RATE_SHA3_256, SHA3_DOMAIN, vec![p.whole(ek)], 1);
    let g = p.hash(RATE_SHA3_512, SHA3_DOMAIN, vec![p.whole(m), Seg::Obj(h, 0, 32)], 1);
    let prf: Vec<ObjId> = (0..2 * KK + 1)
        .map(|n| p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![Seg::Obj(g, 32, 32), Seg::Const(vec![n as u8])], 1))
        .collect();
    let streams: Vec<Vec<ObjId>> = (0..KK)
        .map(|i| {
            (0..KK)
                .map(|j| {
                    p.hash(RATE_SHAKE128, SHAKE_DOMAIN, vec![Seg::Obj(ek, 384 * KK, 32), Seg::Const(vec![j as u8, i as u8])], SAMPLE_BLOCKS)
                })
                .collect()
        })
        .collect();
    let ct = p.external(crate::kem::CT_BYTES);
    p.assert_eq(ct, 0, ct_public, 0, crate::kem::CT_BYTES);
    p.lookup(ek, 0, 384 * KK);
    for &o in &prf {
        p.lookup(o, 0, 128);
    }
    for row in &streams {
        for &o in row {
            p.lookup(o, 0, SAMPLE_BLOCKS * 168);
        }
    }
    p.lookup(m, 0, 32);
    KemObjs { ek, m, g, ct, prf, streams }
}

/// One encapsulation for [`build_kem_airs`]: output index `o` (POLY ids), its program objects, the
/// native encapsulation and the message `m`.
pub struct KemOut<'a> {
    pub o: usize,
    pub objs: &'a KemObjs,
    pub en: &'a Encaps,
    pub m: &'a [u8; 32],
}

/// Pad a trace without transition constraints to a power of two by repeating row 0 with the
/// preprocessed `real` column (index `real_col`) set to 0. Every interaction of such an AIR is
/// gated by `real` (key multiplicities are forced to 0 off real rows), so padding rows are inert,
/// and the copied main values satisfy the row-local constraints.
pub(crate) fn pad_dup(prep: &mut Prep, vals: &mut Vec<F>, width: usize, real_col: usize) {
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

/// Build the encapsulation AIRs of all `outs` (one instance per AIR kind, rows of every output
/// concatenated), the NTT transforms to add to the shared NTT AIR, and the ciphertext byte
/// multiplicities from `byte_mult`.
pub fn build_kem_airs(
    outs: &[KemOut<'_>],
    byte_mult: &dyn Fn(u32, usize) -> u32,
    rc: &VariableRangeCheckerChip,
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>, Vec<Transform>) {
    let mut airs: Vec<AirRef<SC>> = vec![];
    let mut traces = vec![];

    // ek decode
    {
        let mut prep = Prep::new(5);
        let mut vals = vec![];
        for out in outs {
            let (o, objs, en) = (out.o, out.objs, out.en);
            for j in 0..KK {
                for t in 0..128 {
                    prep.push(&[1, objs.ek, (384 * j + 3 * t) as u32, pid_t(o, j), (2 * t) as u32]);
                    let (d1, d2) = (en.t_raw[j][2 * t], en.t_raw[j][2 * t + 1]);
                    let b0 = d1 & 255;
                    let lo = d1 >> 8;
                    let hi = d2 & 15;
                    let b2 = d2 >> 4;
                    cnt(rc, lo as i64, 4);
                    cnt(rc, hi as i64, 4);
                    cnt(rc, (Q - 1) as i64 - d1 as i64, 12);
                    cnt(rc, (Q - 1) as i64 - d2 as i64, 12);
                    vals.extend([
                        F::from_u64(b0),
                        F::from_u64(lo + 16 * hi),
                        F::from_u64(b2),
                        F::from_u64(lo),
                        F::from_u64(hi),
                        F::from_u64(d1),
                        F::from_u64(d2),
                        fe(Q as i64 - 1 - d1 as i64),
                        fe(Q as i64 - 1 - d2 as i64),
                    ]);
                }
            }
        }
        let prep = prep.padded();
        // padding rows: real = 0; zero bytes satisfy every identity except rc = q - 1
        while vals.len() < prep.height() * 9 {
            vals.extend([0, 0, 0, 0, 0, 0, 0, Q - 1, Q - 1].iter().map(|&x| F::from_u64(x)));
        }
        airs.push(Arc::new(EkDecodeAir { prep }));
        traces.push((RowMajorMatrix::new(vals, 9), vec![]));
    }

    // SampleNTT
    {
        let mut prep = Prep::new(7);
        let mut vals = vec![];
        let npairs = SAMPLE_BLOCKS * 168 / 3;
        for out in outs {
            let (o, objs, en) = (out.o, out.objs, out.en);
            for i in 0..KK {
                for j in 0..KK {
                    let s = &en.streams[i][j];
                    let mut cntj: i64 = 0;
                    for t in 0..npairs {
                        let ch = &s[3 * t..3 * t + 3];
                        let last = t + 1 == npairs;
                        prep.push(&[1, (t == 0) as u32, last as u32, last as u32, objs.streams[i][j], (3 * t) as u32, pid_a(o, i, j)]);
                        let (lo, hi) = ((ch[1] & 15) as i64, (ch[1] >> 4) as i64);
                        let d1 = ch[0] as i64 + 256 * lo;
                        let d2 = hi + 16 * ch[2] as i64;
                        let a1 = d1 < Q as i64;
                        let a2 = d2 < Q as i64;
                        cnt(rc, lo, 4);
                        cnt(rc, hi, 4);
                        let rcv = |d: i64, a: bool| if a { Q as i64 - 1 - d } else { d - Q as i64 };
                        cnt(rc, rcv(d1, a1), 12);
                        cnt(rc, rcv(d2, a2), 12);
                        let done0 = cntj == 256;
                        let take1 = a1 && !done0;
                        let j1 = cntj + take1 as i64;
                        let done1 = j1 == 256;
                        let take2 = a2 && !done1;
                        let inv = |v: i64| if v == 256 { F::ZERO } else { (fe(v) - F::from_u64(256)).inverse() };
                        vals.extend([
                            F::from_u8(ch[0]),
                            F::from_u8(ch[1]),
                            F::from_u8(ch[2]),
                            fe(lo),
                            fe(hi),
                            fe(d1),
                            fe(d2),
                            F::from_bool(a1),
                            F::from_bool(a2),
                            fe(rcv(d1, a1)),
                            fe(rcv(d2, a2)),
                            fe(cntj),
                            F::from_bool(take1),
                            F::from_bool(done0),
                            inv(cntj),
                            fe(j1),
                            F::from_bool(done1),
                            inv(j1),
                            F::from_bool(take2),
                        ]);
                        cntj = j1 + take2 as i64;
                    }
                }
            }
        }
        let prep_h = prep.height();
        let mut prep = prep;
        let h = prep_h.next_power_of_two();
        for _ in prep_h..h {
            prep.push(&[0, 0, 1, 0, 0, 0, 0]);
        }
        while vals.len() < h * SN_WIDTH {
            // zero bytes: d1 = d2 = 0 accepted shape with take = 0 requires done flags: use j = 256
            let inv0 = F::ZERO;
            vals.extend([
                F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO,
                F::ONE, F::ONE, fe(Q as i64 - 1), fe(Q as i64 - 1),
                F::from_u64(256), F::ZERO, F::ONE, inv0, F::from_u64(256), F::ONE, inv0, F::ZERO,
            ]);
        }
        airs.push(Arc::new(SampleNttAir { prep }));
        traces.push((RowMajorMatrix::new(vals, SN_WIDTH), vec![]));
    }

    // CBD
    {
        let mut prep = Prep::new(5);
        let mut vals = vec![];
        for out in outs {
            let (o, objs, en) = (out.o, out.objs, out.en);
            for n in 0..2 * KK + 1 {
                let poly = if n < KK { pid_y(o, n) } else if n < 2 * KK { pid_e1(o, n - KK) } else { pid_e2(o) };
                for t in 0..128 {
                    prep.push(&[1, objs.prf[n], t as u32, poly, (2 * t) as u32]);
                    let byte = en.prf[n][t];
                    let mut row = vec![F::from_u8(byte)];
                    for b in 0..8 {
                        row.push(F::from_u8((byte >> b) & 1));
                    }
                    let mut groups = vec![];
                    for e in 0..2 {
                        let bb = |k: usize| ((byte >> (4 * e + k)) & 1) as i64;
                        let f = bb(0) + bb(1) - bb(2) - bb(3);
                        let neg = f < 0;
                        let fq = (f + if neg { Q as i64 } else { 0 }) as u64;
                        row.push(F::from_u64(fq));
                        row.push(F::from_bool(neg));
                        groups.extend(canon_small(rc, fq));
                    }
                    row.extend(groups);
                    vals.extend(row);
                }
            }
        }
        let prep = prep.padded();
        while vals.len() < prep.height() * CBD_WIDTH {
            let mut row = vec![F::ZERO; 13];
            for _ in 0..2 {
                row.extend([F::ZERO, F::ZERO, fe(4096 - Q as i64), F::ZERO]);
            }
            vals.extend(row);
        }
        airs.push(Arc::new(CbdAir { prep }));
        traces.push((RowMajorMatrix::new(vals, CBD_WIDTH), vec![]));
    }

    // basemul, one row per pair index and output polynomial
    #[cfg(feature = "basemul-rows")]
    {
        let mut prep = Prep::new(BR_PREP);
        let mut vals = vec![];
        for out in outs {
            let (o, en) = (out.o, out.en);
            for pp in 0..128 {
                let gm = gamma(pp);
                for out in 0..5 {
                    let (a_id, a_stride, out_id) =
                        if out < 4 { (pid_a(o, 0, out), 4, pid_u(o, out)) } else { (pid_t(o, 0), 1, pid_v(o)) };
                    prep.push(&[pp as u32, gm as u32, 1, (out == 0) as u32, (out < 4) as u32, a_id, a_stride, out_id, pid_base(o)]);
                    let mut row = vec![F::ZERO; BR_WIDTH];
                    let (mut s0, mut s1) = (0u64, 0u64);
                    for j in 0..KK {
                        let (b0, b1) = (en.y_hat[j][2 * pp], en.y_hat[j][2 * pp + 1]);
                        let (a0, a1) = if out < 4 {
                            (en.a_hat[j][out][2 * pp], en.a_hat[j][out][2 * pp + 1])
                        } else {
                            (en.t_hat[j][2 * pp], en.t_hat[j][2 * pp + 1])
                        };
                        row[2 * j] = F::from_u64(b0);
                        row[2 * j + 1] = F::from_u64(b1);
                        row[8 + 2 * j] = F::from_u64(a0);
                        row[8 + 2 * j + 1] = F::from_u64(a1);
                        let pr = a1 * b1;
                        let (k, t) = (pr / Q, pr % Q);
                        cnt(rc, k as i64, 12);
                        let g = 16 + BM_PRODW * j;
                        row[g] = F::from_u64(k);
                        row[g + 1] = F::from_u64(t);
                        let cg = canon_small(rc, t);
                        row[g + 2..g + 6].copy_from_slice(&cg);
                        s0 += a0 * b0 + t * gm;
                        s1 += a0 * b1 + a1 * b0;
                    }
                    let g = 16 + BM_PRODW * KK;
                    let (k0, c0, k1, c1) = (s0 / Q, s0 % Q, s1 / Q, s1 % Q);
                    for (x, v) in [(0, k0 & 255), (1, k0 >> 8), (3, k1 & 255), (4, k1 >> 8)] {
                        row[g + x] = F::from_u64(v);
                        cnt(rc, v as i64, 8);
                    }
                    row[g + 2] = F::from_u64(c0);
                    row[g + 5] = F::from_u64(c1);
                    let cg0 = canon_small(rc, c0);
                    let cg1 = canon_small(rc, c1);
                    row[g + 6..g + 10].copy_from_slice(&cg0);
                    row[g + 10..g + 14].copy_from_slice(&cg1);
                    let want = if out < 4 { &en.u_hat[out] } else { &en.v_hat };
                    debug_assert_eq!((c0, c1), (want[2 * pp], want[2 * pp + 1]));
                    vals.extend(row);
                }
            }
        }
        // padding repeats the first row with real, first and step off
        let h = prep.height();
        let prow: Vec<u32> = prep.values[..BR_PREP].to_vec();
        let mrow: Vec<F> = vals[..BR_WIDTH].to_vec();
        for _ in h..h.next_power_of_two() {
            prep.push(&[prow[0], prow[1], 0, 0, 0, prow[5], prow[6], prow[7], prow[8]]);
            vals.extend_from_slice(&mrow);
        }
        airs.push(Arc::new(BasemulRowsAir { prep }));
        traces.push((RowMajorMatrix::new(vals, BR_WIDTH), vec![]));
    }
    #[cfg(not(feature = "basemul-rows"))]
    {
        let mut prep = Prep::new(BM_PREP);
        let mut vals = vec![];
        for out in outs {
            let (o, en) = (out.o, out.en);
            for pp in 0..128 {
                let gm = gamma(pp);
                prep.push(&[pp as u32, gm as u32, pid_base(o), 1]);
                let mut row = vec![F::ZERO; BM_WIDTH];
                let mut inp = vec![0u64; BM_IN];
                for j in 0..KK {
                    for e in 0..2 {
                        inp[bm_y(j, e)] = en.y_hat[j][2 * pp + e];
                        inp[bm_t(j, e)] = en.t_hat[j][2 * pp + e];
                        for i in 0..KK {
                            inp[bm_a(i, j, e)] = en.a_hat[j][i][2 * pp + e];
                        }
                    }
                }
                for (x, &v) in inp.iter().enumerate() {
                    row[x] = F::from_u64(v);
                }
                for out in 0..5 {
                    let (mut s0, mut s1) = (0u64, 0u64);
                    for j in 0..KK {
                        let (a0, a1) = if out < 4 { (inp[bm_a(out, j, 0)], inp[bm_a(out, j, 1)]) } else { (inp[bm_t(j, 0)], inp[bm_t(j, 1)]) };
                        let (b0, b1) = (inp[bm_y(j, 0)], inp[bm_y(j, 1)]);
                        let pr = a1 * b1;
                        let (k, t) = (pr / Q, pr % Q);
                        cnt(rc, k as i64, 12);
                        let g = BM_IN + BM_PRODW * (4 * out + j);
                        row[g] = F::from_u64(k);
                        row[g + 1] = F::from_u64(t);
                        let cg = canon_small(rc, t);
                        row[g + 2..g + 6].copy_from_slice(&cg);
                        s0 += a0 * b0 + t * gm;
                        s1 += a0 * b1 + a1 * b0;
                    }
                    let g = BM_IN + BM_PRODW * BM_PROD + BM_OUTW * out;
                    let (k0, c0, k1, c1) = (s0 / Q, s0 % Q, s1 / Q, s1 % Q);
                    for (x, v) in [(0, k0 & 255), (1, k0 >> 8), (3, k1 & 255), (4, k1 >> 8)] {
                        row[g + x] = F::from_u64(v);
                        cnt(rc, v as i64, 8);
                    }
                    row[g + 2] = F::from_u64(c0);
                    row[g + 5] = F::from_u64(c1);
                    let cg0 = canon_small(rc, c0);
                    let cg1 = canon_small(rc, c1);
                    row[g + 6..g + 10].copy_from_slice(&cg0);
                    row[g + 10..g + 14].copy_from_slice(&cg1);
                    let want = if out < 4 { &en.u_hat[out] } else { &en.v_hat };
                    debug_assert_eq!((c0, c1), (want[2 * pp], want[2 * pp + 1]));
                }
                vals.extend(row);
            }
        }
        pad_dup(&mut prep, &mut vals, BM_WIDTH, BM_P_REAL);
        airs.push(Arc::new(BasemulAir { prep }));
        traces.push((RowMajorMatrix::new(vals, BM_WIDTH), vec![]));
    }

    // compress u (d = 11) and v (d = 5)
    for (is_v, d) in [(false, DU), (true, DV)] {
        let w = compress_width(d, is_v);
        let mut prep = Prep::new(CMP_PREP);
        let mut vals = vec![];
        for out in outs {
            let (o, objs, en, m) = (out.o, out.objs, out.en, out.m);
            let polys: Vec<usize> = if is_v { vec![0] } else { (0..KK).collect() };
            for &pi in &polys {
                for k in 0..32 {
                    let (pin, pe) = if is_v { (pid_v(o), pid_e2(o)) } else { (pid_u(o, pi), pid_e1(o, pi)) };
                    let ct_off = if is_v { 352 * KK + 5 * k } else { 352 * pi + 11 * k };
                    prep.push(&[pin, pe, (8 * k) as u32, ct_off as u32, k as u32, objs.ct, objs.m, 1]);
                    let mut row = vec![];
                    let mut bitsall = vec![];
                    for t in 0..8 {
                        let n = 8 * k + t;
                        let (wv, ev) = if is_v { (en.v_intt[n], en.e2[n]) } else { (en.u_intt[pi][n], en.e1[pi][n]) };
                        let muv = if is_v { ((m[k] >> t) & 1) as u64 * 1665 } else { 0 };
                        let s = wv + ev + muv;
                        let (kx, x) = (s / Q, s % Q);
                        let num = (x << (d + 1)) + Q;
                        let (y, rem) = (num / (2 * Q), num % (2 * Q));
                        cnt(rc, rem as i64, 13);
                        cnt(rc, (2 * Q - 1 - rem) as i64, 13);
                        cnt(rc, y as i64, d + 1);
                        let cval = y % (1 << d);
                        row.push(F::from_u64(wv));
                        row.push(F::from_u64(ev));
                        row.push(F::from_u64(kx));
                        row.extend(canon_small(rc, x));
                        row.push(F::from_u64(y));
                        row.push(F::from_u64(rem));
                        row.push(F::from_u64(2 * Q - 1 - rem));
                        row.push(F::ZERO);
                        for b in 0..d {
                            let bit = (cval >> b) & 1;
                            row.push(F::from_u64(bit));
                            bitsall.push(bit);
                        }
                    }
                    if is_v {
                        row.push(F::from_u8(m[k]));
                        for t in 0..8 {
                            row.push(F::from_u8((m[k] >> t) & 1));
                        }
                    }
                    for b in 0..d {
                        row.push(F::from_u32(byte_mult(objs.ct, ct_off + b)));
                    }
                    debug_assert_eq!(row.len(), w);
                    vals.extend(row);
                }
            }
        }
        // padding rows copy row 0 with real = 0 and zero ciphertext-byte multiplicities
        let h = prep.height();
        pad_dup(&mut prep, &mut vals, w, CMP_P_REAL);
        let mbase = 8 * cw(d) + if is_v { 9 } else { 0 };
        for r in h..prep.height() {
            for b in 0..d {
                vals[r * w + mbase + b] = F::ZERO;
            }
        }
        airs.push(Arc::new(CompressAir { d, mu: is_v, prep }));
        traces.push((RowMajorMatrix::new(vals, w), vec![]));
    }

    // NTT transforms for the shared NTT AIR
    let mut trs = vec![];
    for out in outs {
        let (o, en) = (out.o, out.en);
        for j in 0..KK {
            trs.push(Transform { poly: pid_y(o, j), stage0: 0, layers: kem_ntt(), input: en.y[j].clone() });
        }
        for i in 0..KK {
            trs.push(Transform { poly: pid_u(o, i), stage0: 0, layers: kem_intt(), input: en.u_hat[i].clone() });
        }
        trs.push(Transform { poly: pid_v(o), stage0: 0, layers: kem_intt(), input: en.v_hat.clone() });
    }
    (airs, traces, trs)
}

/// Native ciphertext bytes (for the program's external object).
pub fn ct_bytes(en: &Encaps) -> Vec<u8> {
    en.ct.clone()
}

/// Standalone check of `cases` = (ek, m, public KEM ciphertext): program (hashes, equality),
/// encapsulation AIRs per case, one shared NTT AIR (q = 3329) and the range table.
pub fn build_kem_check(cases: &[(Vec<u8>, [u8; 32], Vec<u8>)]) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    use crate::program::{build, evaluate, Witness};
    let mut p = Program::new();
    let mut objs = vec![];
    let mut w = Witness::default();
    let mut ens = vec![];
    for (ek, m, ct_pub) in cases {
        let o_ek = p.blob(ek.len());
        let o_m = p.blob(32);
        let o_ct = p.public(ct_pub.len());
        let ko = add_kem_hashes(&mut p, o_ek, o_m, o_ct);
        let en = crate::kem::encaps(ek, m).expect("sampling");
        w.bytes.insert(o_ek, ek.clone());
        w.bytes.insert(o_m, m.to_vec());
        w.bytes.insert(o_ct, ct_pub.clone());
        w.bytes.insert(ko.ct, en.ct.clone());
        objs.push(ko);
        ens.push(en);
    }
    let built = build(&p, &evaluate(&p, &w));
    let tally = built.byte_tally.clone();
    let mult = move |o: u32, off: usize| *tally.get(&(o, off)).unwrap_or(&0);
    let rc = VariableRangeCheckerChip::new(range_bus());
    let (mut airs, mut traces) = (built.airs, built.traces);
    let mut trs = vec![];
    let outs: Vec<KemOut<'_>> =
        objs.iter().zip(&ens).zip(cases).enumerate().map(|(o, ((objs, en), (_, m, _)))| KemOut { o, objs, en, m }).collect();
    let (a, t, tr) = build_kem_airs(&outs, &mult, &rc);
    airs.extend(a);
    traces.extend(t);
    trs.extend(tr);
    let (ntt, nt) = crate::ntt::ntt_air(MP, &trs, &rc);
    airs.push(Arc::new(ntt));
    traces.push((nt, vec![]));
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    (airs, traces)
}

/// Bench workload: two encapsulations with random m to a fixed dev key (ek bytes from the
/// fixture `bench/fixtures/mlkem1024_ek.bin`).
pub fn bench_kem(path: &str) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let ek = std::fs::read(path).expect("fixture (run the kem_air tests once)");
    let cases: Vec<_> = (0..2u8)
        .map(|i| {
            let m = [i + 1; 32];
            let ct = crate::kem::encaps(&ek, &m).expect("sampling").ct;
            (ek.clone(), m, ct)
        })
        .collect();
    build_kem_check(&cases)
}
