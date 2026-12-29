//! v1 key mode of the ML-DSA-87 verification (relation v1 semantics, used for the differential
//! tests against `check_transport_payment`): the note binds `SHA3-512(pk)`, so the circuit derives
//! everything from the 2,592-byte public key itself:
//!
//! * `SHA3-512(pk)` (program; compared with the opening's owner binding),
//! * `tr = SHAKE256(pk, 64)` (program),
//! * ExpandA: 56 SHAKE128(rho || s || r) streams (program, 5 blocks each) and [`RejNttDsaAir`]
//!   (RejNTTPoly: 23-bit candidates, accepted if < q, 256 per stream) -> A^ on POLY,
//! * [`T1DecodeAir`]: SimpleBitUnpack of t1 (10 bits) and `t1 * 2^13` (always < q) -> NTT.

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
    d2air::{D2_POLY_A, D2_POLY_T},
    mldsa::{K, L, PK_BYTES, Q},
    mldsa_air::dsa_poly,
    ntt::{dsa_ntt, range_bus, Transform},
    program::{ObjId, Program, Seg},
    sponge::{RATE_SHA3_512, RATE_SHAKE128, RATE_SHAKE256, SHA3_DOMAIN, SHAKE_DOMAIN},
    F, SC,
};

pub const EXPANDA_BLOCKS: usize = 5;
const NCAND: usize = EXPANDA_BLOCKS * 168 / 3; // 280 candidates per stream

fn rows_of<AB: AirBuilder>(m: &impl Matrix<AB::Var>, r: usize) -> Vec<AB::Expr> {
    m.row_slice(r).unwrap().iter().map(|x| x.clone().into()).collect()
}
fn fe(v: i64) -> F {
    if v >= 0 { F::from_u64(v as u64) } else { -F::from_u64((-v) as u64) }
}
fn cnt(rc: &VariableRangeCheckerChip, v: i64, bits: usize) {
    if v >= 0 && v < (1 << bits) {
        rc.add_count(v as u32, bits);
    }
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

/// Row per candidate. Preprocessed `[real, first, last, last_real, obj, off, poly]`.
/// Main `[b0, b1, b2, lo7, top, v, a, rc0, rc1, j, take, done, inv]`.
#[derive(Clone, Debug)]
pub struct RejNttDsaAir {
    pub prep: Prep,
}
pub const RJ_WIDTH: usize = 13;
base_air!(RejNttDsaAir, RJ_WIDTH);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for RejNttDsaAir {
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
        let (lo7, top, v, a, rc0, rc1) = (m[3].clone(), m[4].clone(), m[5].clone(), m[6].clone(), m[7].clone(), m[8].clone());
        builder.assert_eq(m[2].clone(), lo7.clone() + top.clone() * c(128));
        builder.assert_bool(top);
        rb.range_check(lo7.clone(), 7).eval(builder, real.clone());
        builder.assert_eq(v.clone(), m[0].clone() + m[1].clone() * c(256) + lo7 * c(65536));
        builder.assert_bool(a.clone());
        builder.assert_eq(
            rc0.clone() + rc1.clone() * c(4096),
            a.clone() * (c(Q - 1) - v.clone()) + (one.clone() - a.clone()) * (v.clone() - c(Q)),
        );
        rb.range_check(rc0, 12).eval(builder, real.clone());
        rb.range_check(rc1, 11).eval(builder, real.clone());
        let (j, take, done, inv) = (m[9].clone(), m[10].clone(), m[11].clone(), m[12].clone());
        builder.assert_bool(done.clone());
        builder.assert_zero(done.clone() * (j.clone() - c(256)));
        builder.assert_zero((one.clone() - done.clone()) * ((j.clone() - c(256)) * inv - one.clone()));
        builder.assert_eq(take.clone(), a * (one.clone() - done));
        builder.assert_zero(first * j.clone());
        builder.when_transition().assert_zero((one.clone() - last) * (n[9].clone() - j.clone() - take.clone()));
        builder.assert_zero(last_real * (j.clone() + take.clone() - c(256)));
        PermutationCheckBus::new(POLY_BUS).send(builder, [p[6].clone(), c(0), j, v], take);
    }
}

/// Row per 5 bytes of t1 of each key. Preprocessed `[real, off, poly, idx, pk_obj]`.
/// Main `[b0..b4, l1, h1, l2, h2, l3, h3, c0..c3]`.
#[derive(Clone, Debug)]
pub struct T1DecodeAir {
    pub prep: Prep,
}
pub const T1_WIDTH: usize = 15;
base_air!(T1DecodeAir, T1_WIDTH);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for T1DecodeAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let real = p[0].clone();
        let bb = LookupBus::new(BYTE_BUS);
        for t in 0..5usize {
            bb.lookup_key(builder, [p[4].clone(), p[1].clone() + c(t as u64), m[t].clone()], real.clone());
        }
        let rb = range_bus();
        for (byte, lo, hi, lb, hbits) in [(1, 5, 6, 2, 6), (2, 7, 8, 4, 4), (3, 9, 10, 6, 2)] {
            builder.assert_eq(m[byte].clone(), m[lo].clone() + m[hi].clone() * c(1 << lb));
            rb.range_check(m[lo].clone(), lb).eval(builder, real.clone());
            rb.range_check(m[hi].clone(), hbits).eval(builder, real.clone());
        }
        let coefs = [
            m[0].clone() + m[5].clone() * c(256),
            m[6].clone() + m[7].clone() * c(64),
            m[8].clone() + m[9].clone() * c(16),
            m[10].clone() + m[4].clone() * c(4),
        ];
        for (e, ce) in coefs.into_iter().enumerate() {
            builder.assert_eq(m[11 + e].clone(), ce);
            PermutationCheckBus::new(POLY_BUS).send(
                builder,
                [p[2].clone(), c(0), p[3].clone() + c(e as u64), m[11 + e].clone() * c(1 << 13)],
                real.clone(),
            );
        }
    }
}

/// Program objects of the v1 key derivation.
#[derive(Clone, Debug)]
pub struct V1KeyObjs {
    pub pk: ObjId,
    pub binding: ObjId,
    pub tr: ObjId,
    pub streams: Vec<Vec<ObjId>>, // [r][s]
}

/// `SHA3-512(pk)`, `tr = SHAKE256(pk)`, the ExpandA streams and the decoder lookups.
pub fn add_v1_key_program(p: &mut Program, pk: ObjId) -> V1KeyObjs {
    let binding = p.hash(RATE_SHA3_512, SHA3_DOMAIN, vec![p.whole(pk)], 1);
    let tr = p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![p.whole(pk)], 1);
    let streams: Vec<Vec<ObjId>> = (0..K)
        .map(|r| {
            (0..L)
                .map(|s| p.hash(RATE_SHAKE128, SHAKE_DOMAIN, vec![Seg::Obj(pk, 0, 32), Seg::Const(vec![s as u8, r as u8])], EXPANDA_BLOCKS))
                .collect()
        })
        .collect();
    p.lookup(pk, 32, PK_BYTES - 32);
    for row in &streams {
        for &o in row {
            p.lookup(o, 0, EXPANDA_BLOCKS * 168);
        }
    }
    V1KeyObjs { pk, binding, tr, streams }
}

/// AIRs of the v1 key derivations of every key `(u, objs)` (one instance per AIR kind; POLY ids
/// of key `u` offset by `DSA_INST*u`) and the 8 NTT(t1*2^13) transforms per key (outputs at
/// stage 8, the `t_stage` the pointwise AIR then reads). `vals` are the program object values.
pub fn build_v1_key_airs(
    keys: &[(usize, &V1KeyObjs)],
    vals: &[Vec<u8>],
    rc: &VariableRangeCheckerChip,
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>, Vec<Transform>) {
    let mut airs: Vec<AirRef<SC>> = vec![];
    let mut traces = vec![];
    // RejNTTPoly
    {
        let mut prep = Prep::new(7);
        let mut rows = vec![];
        for &(u, objs) in keys {
        for r in 0..K {
            for s in 0..L {
                let o = objs.streams[r][s];
                let st = &vals[o as usize];
                let mut j: i64 = 0;
                for t in 0..NCAND {
                    let ch = &st[3 * t..3 * t + 3];
                    let last = t + 1 == NCAND;
                    prep.push(&[1, (t == 0) as u32, last as u32, last as u32, o, (3 * t) as u32, dsa_poly(u, D2_POLY_A + (7 * r + s) as u32)]);
                    let lo7 = (ch[2] & 127) as i64;
                    let top = (ch[2] >> 7) as i64;
                    let v = ch[0] as i64 + 256 * ch[1] as i64 + 65536 * lo7;
                    let a = v < Q as i64;
                    let rcv = if a { Q as i64 - 1 - v } else { v - Q as i64 };
                    cnt(rc, lo7, 7);
                    cnt(rc, rcv.rem_euclid(4096), 12);
                    cnt(rc, rcv.div_euclid(4096), 11);
                    let done = j == 256;
                    let take = a && !done;
                    let inv = if done { F::ZERO } else { (fe(j) - F::from_u64(256)).inverse() };
                    rows.extend([
                        F::from_u8(ch[0]),
                        F::from_u8(ch[1]),
                        F::from_u8(ch[2]),
                        fe(lo7),
                        fe(top),
                        fe(v),
                        F::from_bool(a),
                        fe(rcv.rem_euclid(4096)),
                        fe(rcv.div_euclid(4096)),
                        fe(j),
                        F::from_bool(take),
                        F::from_bool(done),
                        inv,
                    ]);
                    j += take as i64;
                }
            }
        }
        }
        let h = prep.height().next_power_of_two();
        while prep.height() < h {
            prep.push(&[0, 0, 1, 0, 0, 0, 0]);
            // zero candidate accepted shape with the counter at 256 (no output)
            rows.extend([
                F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ONE,
                fe((Q - 1) as i64 % 4096), fe((Q - 1) as i64 / 4096),
                F::from_u64(256), F::ZERO, F::ONE, F::ZERO,
            ]);
        }
        airs.push(Arc::new(RejNttDsaAir { prep }));
        traces.push((RowMajorMatrix::new(rows, RJ_WIDTH), vec![]));
    }
    // t1 decode
    let mut trs = vec![];
    {
        let mut prep = Prep::new(5);
        let mut rows = vec![];
        for &(u, objs) in keys {
        let pk = &vals[objs.pk as usize];
        let mut t1 = vec![vec![0u64; 256]; K];
        for k in 0..(K * 256 / 4) {
            let off = 32 + 5 * k;
            let (r, idx) = ((4 * k) / 256, (4 * k) % 256);
            prep.push(&[1, off as u32, dsa_poly(u, D2_POLY_T + r as u32), idx as u32, objs.pk]);
            let b = &pk[off..off + 5];
            let (l1, h1) = (b[1] & 3, b[1] >> 2);
            let (l2, h2) = (b[2] & 15, b[2] >> 4);
            let (l3, h3) = (b[3] & 63, b[3] >> 6);
            for (v, bits) in [(l1, 2), (h1, 6), (l2, 4), (h2, 4), (l3, 6), (h3, 2)] {
                cnt(rc, v as i64, bits);
            }
            let cs = [
                b[0] as u64 + 256 * l1 as u64,
                h1 as u64 + 64 * l2 as u64,
                h2 as u64 + 16 * l3 as u64,
                h3 as u64 + 4 * b[4] as u64,
            ];
            for e in 0..4 {
                t1[r][idx + e] = cs[e] << 13;
            }
            rows.extend(b.iter().map(|&x| F::from_u8(x)));
            rows.extend([l1, h1, l2, h2, l3, h3].iter().map(|&x| F::from_u8(x)));
            rows.extend(cs.iter().map(|&x| F::from_u64(x)));
        }
        trs.extend((0..K).map(|r| Transform { poly: dsa_poly(u, D2_POLY_T + r as u32), stage0: 0, layers: dsa_ntt(), input: t1[r].clone() }));
        }
        let prep = prep.padded();
        rows.resize(prep.height() * T1_WIDTH, F::ZERO);
        airs.push(Arc::new(T1DecodeAir { prep }));
        traces.push((RowMajorMatrix::new(rows, T1_WIDTH), vec![]));
    }
    (airs, traces, trs)
}
