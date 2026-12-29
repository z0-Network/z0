//! Shared NTT / inverse-NTT AIR for ML-DSA (q = 8,380,417) and ML-KEM (q = 3,329).
//!
//! One row per butterfly. Row kinds (preprocessed, one-hot):
//! * `ct` (Cooley-Tukey, forward):  `(x, y) -> (x + z*y, x - z*y)`
//! * `gs` (Gentleman-Sande, inverse): `(x, y) -> (x + y, z*(x - y))`
//! * `sc` (scaling): `x -> z*x` (final multiplication by `n^-1` of the inverse transforms).
//!
//! Values travel on the POLY permutation bus as `(poly, stage, index, value)`: a row receives its
//! inputs at `stage` and sends its outputs at `stage + 1`, so the preprocessed schedule (twiddles,
//! indices, stages) pins the transform. Every value is canonical (`< q`).
//!
//! Modular multiplication `t = z*m mod q`:
//! * ML-KEM: `z*m < 2^24 < p`, so `z*m = k*q + t` holds in BabyBear as an integer identity with
//!   `k < 2^12` and `t` canonical.
//! * ML-DSA: `z*m` is up to 2^46 > p. `z, m, k, t` are split into 12/11-bit limbs and the integer
//!   identity is checked column-wise with two range-checked signed carries
//!   (`|limb products| < 2^24`, so no term wraps mod p).
//!
//! Canonicity of `v < q` uses two range checks on `v` and on `v + (2^bits - q)` (limbs).
//! Range checks use OpenVM's `VariableRangeCheckerAir` (`openvm-circuit-primitives`, by path).

use std::sync::Arc;

use openvm_circuit_primitives::var_range::{VariableRangeCheckerBus, VariableRangeCheckerChip};
use openvm_stark_backend::{
    interaction::{InteractionBuilder, PermutationCheckBus},
    p3_air::{Air, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};

use crate::{bus::{POLY_BUS, RANGE_BUS}, bytes::Prep, F};

pub const Q_DSA: u64 = 8_380_417;
pub const Q_KEM: u64 = 3_329;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ct,
    Gs,
    Sc,
}

#[derive(Clone, Copy, Debug)]
pub struct Bfly {
    pub kind: Kind,
    pub z: u64,
    pub i0: usize,
    pub i1: usize,
}

fn pow_mod(mut b: u64, mut e: u64, q: u64) -> u64 {
    let mut a = 1;
    b %= q;
    while e > 0 {
        if e & 1 == 1 {
            a = a * b % q;
        }
        b = b * b % q;
        e >>= 1;
    }
    a
}

/// ML-DSA (FIPS 204 Alg. 41) forward NTT schedule: 8 layers of 128 CT butterflies.
pub fn dsa_ntt() -> Vec<Vec<Bfly>> {
    let zeta = |m: usize| pow_mod(1753, (m as u8).reverse_bits() as u64, Q_DSA);
    let (mut m, mut len, mut layers) = (0, 128, vec![]);
    while len >= 1 {
        let mut layer = vec![];
        let mut start = 0;
        while start < 256 {
            m += 1;
            for j in start..start + len {
                layer.push(Bfly { kind: Kind::Ct, z: zeta(m), i0: j, i1: j + len });
            }
            start += 2 * len;
        }
        layers.push(layer);
        len /= 2;
    }
    layers
}

/// ML-DSA (FIPS 204 Alg. 42) inverse NTT: 8 GS layers with `-zeta`, then scaling by 256^-1.
pub fn dsa_intt() -> Vec<Vec<Bfly>> {
    let zeta = |m: usize| pow_mod(1753, (m as u8).reverse_bits() as u64, Q_DSA);
    let (mut m, mut len, mut layers) = (256, 1, vec![]);
    while len < 256 {
        let mut layer = vec![];
        let mut start = 0;
        while start < 256 {
            m -= 1;
            for j in start..start + len {
                layer.push(Bfly { kind: Kind::Gs, z: (Q_DSA - zeta(m)) % Q_DSA, i0: j, i1: j + len });
            }
            start += 2 * len;
        }
        layers.push(layer);
        len *= 2;
    }
    layers.push((0..256).map(|j| Bfly { kind: Kind::Sc, z: 8_347_681, i0: j, i1: j }).collect());
    layers
}

/// ML-KEM (FIPS 203 Alg. 9) forward NTT: 7 layers of 128 CT butterflies.
pub fn kem_ntt() -> Vec<Vec<Bfly>> {
    let zeta = |i: usize| pow_mod(17, ((i as u8).reverse_bits() >> 1) as u64, Q_KEM);
    let (mut i, mut len, mut layers) = (1, 128, vec![]);
    while len >= 2 {
        let mut layer = vec![];
        let mut start = 0;
        while start < 256 {
            let z = zeta(i);
            i += 1;
            for j in start..start + len {
                layer.push(Bfly { kind: Kind::Ct, z, i0: j, i1: j + len });
            }
            start += 2 * len;
        }
        layers.push(layer);
        len /= 2;
    }
    layers
}

/// ML-KEM (FIPS 203 Alg. 10) inverse NTT: `f[j+len] = zeta*(f[j+len] - t)` = GS with `-zeta`,
/// then scaling by 3303 = 128^-1.
pub fn kem_intt() -> Vec<Vec<Bfly>> {
    let zeta = |i: usize| pow_mod(17, ((i as u8).reverse_bits() >> 1) as u64, Q_KEM);
    let (mut i, mut len, mut layers) = (127, 2, vec![]);
    while len <= 128 {
        let mut layer = vec![];
        let mut start = 0;
        while start < 256 {
            let z = zeta(i);
            i -= 1;
            for j in start..start + len {
                layer.push(Bfly { kind: Kind::Gs, z: (Q_KEM - z) % Q_KEM, i0: j, i1: j + len });
            }
            start += 2 * len;
        }
        layers.push(layer);
        len *= 2;
    }
    layers.push((0..256).map(|j| Bfly { kind: Kind::Sc, z: 3303, i0: j, i1: j }).collect());
    layers
}

/// Apply a schedule natively; returns the polynomial after every layer (`out[0]` = input).
pub fn apply(q: u64, layers: &[Vec<Bfly>], input: &[u64]) -> Vec<Vec<u64>> {
    let mut states = vec![input.to_vec()];
    for layer in layers {
        let mut w = states.last().unwrap().clone();
        for b in layer {
            let (x, y) = (w[b.i0], w[b.i1]);
            match b.kind {
                Kind::Ct => {
                    let t = b.z * y % q;
                    w[b.i0] = (x + t) % q;
                    w[b.i1] = (x + q - t) % q;
                }
                Kind::Gs => {
                    w[b.i0] = (x + y) % q;
                    w[b.i1] = b.z * ((x + q - y) % q) % q;
                }
                Kind::Sc => w[b.i0] = b.z * x % q,
            }
        }
        states.push(w);
    }
    states
}

// Column layout

pub const RANGE_MAX_BITS: usize = 14;

pub fn range_bus() -> VariableRangeCheckerBus {
    VariableRangeCheckerBus::new(RANGE_BUS, RANGE_MAX_BITS)
}

// preprocessed
const P_REAL: usize = 0;
const P_CT: usize = 1;
const P_GS: usize = 2;
const P_SC: usize = 3;
const P_Z0: usize = 4;
const P_Z1: usize = 5;
const P_POLY: usize = 6;
const P_STAGE: usize = 7;
const P_I0: usize = 8;
const P_I1: usize = 9;
pub const NTT_PREP_WIDTH: usize = 10;

// main
const X: usize = 0;
const Y: usize = 1;
const DIFF: usize = 2;
const WDIFF: usize = 3;
const M0: usize = 4;
const M1: usize = 5;
const K0: usize = 6;
const K1: usize = 7;
const T: usize = 8; // canonical group: [l0, l1, e0, e1]
const C0: usize = 12;
const C1: usize = 13;
const O1: usize = 14;
const W1: usize = 15;
const O2: usize = 16;
const W2: usize = 17;
const DIFF_L: usize = 18; // canonical group for diff
const O1_L: usize = 22; // canonical group for o1
const O2_L: usize = 26; // canonical group for o2
pub const NTT_WIDTH: usize = 30;

/// Limb parameters: big modulus 12 + 11 bits (value < 2^23), small modulus one 12-bit limb.
#[derive(Clone, Copy, Debug)]
pub struct ModParams {
    pub q: u64,
}

impl ModParams {
    pub fn big(&self) -> bool {
        self.q > 1 << 12
    }
    fn bits(&self) -> u32 {
        if self.big() { 23 } else { 12 }
    }
    /// `2^bits - q`
    fn offset(&self) -> u64 {
        (1u64 << self.bits()) - self.q
    }
    fn limbs(&self, v: u64) -> [u64; 2] {
        if self.big() { [v & 4095, v >> 12] } else { [v, 0] }
    }
    /// canonical group [l0, l1, e0, e1] of v (v < q)
    pub fn canon(&self, v: u64) -> [u64; 4] {
        let [l0, l1] = self.limbs(v);
        let [e0, e1] = self.limbs(v + self.offset());
        [l0, l1, e0, e1]
    }
    pub fn count_canon(&self, rc: &VariableRangeCheckerChip, v: u64) {
        let [l0, l1, e0, e1] = self.canon(v);
        if self.big() {
            rc.add_count(l0 as u32, 12);
            rc.add_count(l1 as u32, 11);
            rc.add_count(e0 as u32, 12);
            rc.add_count(e1 as u32, 11);
        } else {
            rc.add_count(l0 as u32, 12);
            rc.add_count(e0 as u32, 12);
        }
    }
}

/// Constrain `v` canonical with the group at `g` (and record the range lookups).
pub(crate) fn eval_canon<AB: InteractionBuilder>(
    builder: &mut AB,
    mp: ModParams,
    v: AB::Expr,
    g: &[AB::Expr],
    count: AB::Expr,
) {
    let rb = range_bus();
    let c4096 = AB::Expr::from_u32(4096);
    if mp.big() {
        builder.assert_eq(v.clone(), g[0].clone() + g[1].clone() * c4096.clone());
        builder.assert_eq(
            v + AB::Expr::from_u64(mp.offset()),
            g[2].clone() + g[3].clone() * c4096,
        );
        rb.range_check(g[0].clone(), 12).eval(builder, count.clone());
        rb.range_check(g[1].clone(), 11).eval(builder, count.clone());
        rb.range_check(g[2].clone(), 12).eval(builder, count.clone());
        rb.range_check(g[3].clone(), 11).eval(builder, count);
    } else {
        builder.assert_eq(v.clone(), g[0].clone());
        builder.assert_eq(v + AB::Expr::from_u64(mp.offset()), g[2].clone());
        builder.assert_zero(g[1].clone());
        builder.assert_zero(g[3].clone());
        rb.range_check(g[0].clone(), 12).eval(builder, count.clone());
        rb.range_check(g[2].clone(), 12).eval(builder, count);
    }
}

#[derive(Clone, Debug)]
pub struct NttAir {
    pub mp: ModParams,
    pub prep: Prep,
}

impl<FF: Field> BaseAirWithPublicValues<FF> for NttAir {}
impl<FF: Field> PartitionedBaseAir<FF> for NttAir {}
impl<FF: Field> BaseAir<FF> for NttAir {
    fn width(&self) -> usize {
        NTT_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<FF>> {
        Some(self.prep.matrix())
    }
}

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for NttAir {
    fn eval(&self, builder: &mut AB) {
        let mp = self.mp;
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        let (real, ct, gs, sc) = (p[P_REAL].clone(), p[P_CT].clone(), p[P_GS].clone(), p[P_SC].clone());
        let q = AB::Expr::from_u64(mp.q);
        let c4096 = AB::Expr::from_u32(4096);
        let rb = range_bus();
        for w in [WDIFF, W1, W2] {
            builder.assert_bool(m[w].clone());
        }
        // diff = x - y + q*wdiff (canonical)
        builder.assert_eq(m[DIFF].clone(), m[X].clone() - m[Y].clone() + q.clone() * m[WDIFF].clone());
        eval_canon(builder, mp, m[DIFF].clone(), &m[DIFF_L..DIFF_L + 4], real.clone());
        // multiplicand
        let mm = ct.clone() * m[Y].clone() + gs.clone() * m[DIFF].clone() + sc.clone() * m[X].clone();
        // t canonical
        let t = if mp.big() { m[T].clone() + m[T + 1].clone() * c4096.clone() } else { m[T].clone() };
        eval_canon(builder, mp, t.clone(), &m[T..T + 4], real.clone());
        if mp.big() {
            builder.assert_eq(mm, m[M0].clone() + m[M1].clone() * c4096.clone());
            rb.range_check(m[M0].clone(), 12).eval(builder, real.clone());
            rb.range_check(m[M1].clone(), 11).eval(builder, real.clone());
            rb.range_check(m[K0].clone(), 12).eval(builder, real.clone());
            rb.range_check(m[K1].clone(), 11).eval(builder, real.clone());
            rb.range_check(m[C0].clone() + AB::Expr::from_u32(4096), 13).eval(builder, real.clone());
            rb.range_check(m[C1].clone() + AB::Expr::from_u32(8192), 14).eval(builder, real.clone());
            let (q0, q1) = (AB::Expr::from_u64(mp.q & 4095), AB::Expr::from_u64(mp.q >> 12));
            let (z0, z1) = (p[P_Z0].clone(), p[P_Z1].clone());
            let (m0, m1, k0, k1) = (m[M0].clone(), m[M1].clone(), m[K0].clone(), m[K1].clone());
            let (t0, t1, c0, c1) = (m[T].clone(), m[T + 1].clone(), m[C0].clone(), m[C1].clone());
            builder.assert_zero(z0.clone() * m0.clone() - k0.clone() * q0.clone() - t0 - c0.clone() * c4096.clone());
            builder.assert_zero(
                z0 * m1.clone() + z1.clone() * m0 - k0 * q1.clone() - k1.clone() * q0 - t1 + c0
                    - c1.clone() * c4096,
            );
            builder.assert_zero(z1 * m1 - k1 * q1 + c1);
        } else {
            builder.assert_eq(mm, m[M0].clone());
            for c in [M1, K1, C0, C1] {
                builder.assert_zero(m[c].clone());
            }
            rb.range_check(m[K0].clone(), 12).eval(builder, real.clone());
            builder.assert_zero(p[P_Z0].clone() * m[M0].clone() - m[K0].clone() * q.clone() - t.clone());
        }
        // outputs
        let (x, y) = (m[X].clone(), m[Y].clone());
        builder.assert_eq(
            m[O1].clone(),
            ct.clone() * (x.clone() + t.clone()) + gs.clone() * (x.clone() + y) + sc * t.clone()
                - q.clone() * m[W1].clone(),
        );
        builder.assert_eq(
            m[O2].clone(),
            ct.clone() * (x - t.clone() + q * m[W2].clone()) + gs.clone() * t,
        );
        eval_canon(builder, mp, m[O1].clone(), &m[O1_L..O1_L + 4], real.clone());
        eval_canon(builder, mp, m[O2].clone(), &m[O2_L..O2_L + 4], real.clone());
        // POLY bus
        let bus = PermutationCheckBus::new(POLY_BUS);
        let pair = ct + gs;
        let (poly, stage) = (p[P_POLY].clone(), p[P_STAGE].clone());
        let next = stage.clone() + AB::Expr::ONE;
        bus.receive(builder, [poly.clone(), stage.clone(), p[P_I0].clone(), m[X].clone()], real.clone());
        bus.receive(builder, [poly.clone(), stage, p[P_I1].clone(), m[Y].clone()], pair.clone());
        bus.send(builder, [poly.clone(), next.clone(), p[P_I0].clone(), m[O1].clone()], real);
        bus.send(builder, [poly, next, p[P_I1].clone(), m[O2].clone()], pair);
    }
}

/// One transform instance: polynomial id, first stage, schedule, input values.
#[derive(Clone, Debug)]
pub struct Transform {
    pub poly: u32,
    pub stage0: u32,
    pub layers: Vec<Vec<Bfly>>,
    pub input: Vec<u64>,
}

impl Transform {
    pub fn stages(&self, q: u64) -> Vec<Vec<u64>> {
        apply(q, &self.layers, &self.input)
    }
    pub fn out_stage(&self) -> u32 {
        self.stage0 + self.layers.len() as u32
    }
}

/// Native rows for an NTT AIR: per row (preprocessed row, main row).
pub fn ntt_rows(mp: ModParams, transforms: &[Transform]) -> (Prep, Vec<[u64; NTT_WIDTH]>) {
    let q = mp.q;
    let mut prep = Prep::new(NTT_PREP_WIDTH);
    let mut rows = vec![];
    for tr in transforms {
        let states = tr.stages(q);
        for (l, layer) in tr.layers.iter().enumerate() {
            let w = &states[l];
            for b in layer {
                let (x, y) = (w[b.i0], if b.kind == Kind::Sc { 0 } else { w[b.i1] });
                let [z0, z1] = mp.limbs(b.z);
                prep.push(&[
                    1,
                    (b.kind == Kind::Ct) as u32,
                    (b.kind == Kind::Gs) as u32,
                    (b.kind == Kind::Sc) as u32,
                    z0 as u32,
                    z1 as u32,
                    tr.poly,
                    tr.stage0 + l as u32,
                    b.i0 as u32,
                    b.i1 as u32,
                ]);
                let mut r = [0u64; NTT_WIDTH];
                r[X] = x;
                r[Y] = y;
                let wdiff = x < y;
                let diff = x + q * wdiff as u64 - y;
                r[DIFF] = diff;
                r[WDIFF] = wdiff as u64;
                let mm = match b.kind {
                    Kind::Ct => y,
                    Kind::Gs => diff,
                    Kind::Sc => x,
                };
                let prod = b.z * mm;
                let (k, t) = (prod / q, prod % q);
                let [m0, m1] = mp.limbs(mm);
                let [k0, k1] = mp.limbs(k);
                r[M0] = m0;
                r[M1] = m1;
                r[K0] = k0;
                r[K1] = k1;
                r[T..T + 4].copy_from_slice(&mp.canon(t));
                let (o1, w1, o2, w2) = match b.kind {
                    Kind::Ct => {
                        let s = x + t;
                        let d = x + q - t;
                        (s % q, (s >= q) as u64, d % q, (d < q) as u64)
                    }
                    Kind::Gs => {
                        let s = x + y;
                        (s % q, (s >= q) as u64, t, 0)
                    }
                    Kind::Sc => (t, 0, 0, 0),
                };
                // for Ct: o2 = x - t + q*w2 where w2 = 1 iff x < t
                let w2 = if b.kind == Kind::Ct { (x < t) as u64 } else { w2 };
                r[O1] = o1;
                r[W1] = w1;
                r[O2] = o2;
                r[W2] = w2;
                r[DIFF_L..DIFF_L + 4].copy_from_slice(&mp.canon(diff));
                r[O1_L..O1_L + 4].copy_from_slice(&mp.canon(o1));
                r[O2_L..O2_L + 4].copy_from_slice(&mp.canon(o2));
                if mp.big() {
                    // carries of the limb identity
                    let (z0, z1, q0, q1) = (z0 as i64, z1 as i64, (q & 4095) as i64, (q >> 12) as i64);
                    let (m0, m1, k0, k1) = (m0 as i64, m1 as i64, k0 as i64, k1 as i64);
                    let [t0, t1] = mp.limbs(t);
                    let s0 = z0 * m0 - k0 * q0 - t0 as i64;
                    assert_eq!(s0 % 4096, 0);
                    let c0 = s0 / 4096;
                    let s1 = z0 * m1 + z1 * m0 - k0 * q1 - k1 * q0 - t1 as i64 + c0;
                    assert_eq!(s1 % 4096, 0);
                    let c1 = s1 / 4096;
                    assert_eq!(z1 * m1 - k1 * q1 + c1, 0);
                    r[C0] = (c0 + 4096) as u64; // stored offset; fixed below
                    r[C1] = (c1 + 8192) as u64;
                }
                rows.push(r);
            }
        }
    }
    (prep, rows)
}

/// Record the range lookups of native rows (values out of range are not recorded, so a
/// malicious row makes the LogUp sum fail instead of panicking here).
pub fn count_ntt_rows(mp: ModParams, rows: &[[u64; NTT_WIDTH]], rc: &VariableRangeCheckerChip) {
    let add = |v: u64, bits: usize| {
        if v < (1 << bits) {
            rc.add_count(v as u32, bits);
        }
    };
    for r in rows {
        if mp.big() {
            add(r[M0], 12);
            add(r[M1], 11);
            add(r[K0], 12);
            add(r[K1], 11);
            add(r[C0], 13);
            add(r[C1], 14);
        } else {
            add(r[K0], 12);
        }
        for g in [DIFF_L, T, O1_L, O2_L] {
            if mp.big() {
                add(r[g], 12);
                add(r[g + 1], 11);
                add(r[g + 2], 12);
                add(r[g + 3], 11);
            } else {
                add(r[g], 12);
                add(r[g + 2], 12);
            }
        }
    }
}

/// Main trace from native rows (carries stored with offsets are converted to field values).
pub fn ntt_trace(mp: ModParams, rows: &[[u64; NTT_WIDTH]], height: usize) -> RowMajorMatrix<F> {
    let mut values = F::zero_vec(height * NTT_WIDTH);
    // padding rows: all zero, but the canonical groups of the zero values must be filled
    let zero_canon = mp.canon(0);
    for i in rows.len()..height {
        for g in [DIFF_L, T, O1_L, O2_L] {
            for (j, &v) in zero_canon.iter().enumerate() {
                values[i * NTT_WIDTH + g + j] = F::from_u64(v);
            }
        }
    }
    for (i, r) in rows.iter().enumerate() {
        let out = &mut values[i * NTT_WIDTH..(i + 1) * NTT_WIDTH];
        for c in 0..NTT_WIDTH {
            out[c] = F::from_u64(r[c]);
        }
        if mp.big() {
            out[C0] = F::from_u64(r[C0]) - F::from_u32(4096);
            out[C1] = F::from_u64(r[C1]) - F::from_u32(8192);
        }
    }
    values.truncate(height * NTT_WIDTH);
    RowMajorMatrix::new(values, NTT_WIDTH)
}

/// Test / glue AIR: sends `(poly, stage, idx, value)` (inputs, canonical-checked) or receives
/// them (outputs). Preprocessed `[send, recv, poly, stage, idx]`; main `[value, canon group]`.
#[derive(Clone, Debug)]
pub struct PolyIoAir {
    pub mp: ModParams,
    pub prep: Prep,
}

impl<FF: Field> BaseAirWithPublicValues<FF> for PolyIoAir {}
impl<FF: Field> PartitionedBaseAir<FF> for PolyIoAir {}
impl<FF: Field> BaseAir<FF> for PolyIoAir {
    fn width(&self) -> usize {
        5
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<FF>> {
        Some(self.prep.matrix())
    }
}

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for PolyIoAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        eval_canon(builder, self.mp, m[0].clone(), &m[1..5], p[0].clone());
        builder.push_interaction(
            POLY_BUS,
            [p[2].clone(), p[3].clone(), p[4].clone(), m[0].clone()],
            p[0].clone() - p[1].clone(),
            1,
        );
    }
}

/// Prove NTT transforms: an NTT AIR, an IO AIR sending inputs and receiving outputs, and the
/// range-check table. Returns (airs, traces) in that order.
pub fn build_ntt(mp: ModParams, transforms: &[Transform]) -> (Vec<openvm_stark_backend::AirRef<crate::SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let (prep, rows) = ntt_rows(mp, transforms);
    build_ntt_from_rows(mp, transforms, prep, rows)
}

/// As [`build_ntt`] from (possibly mutated) native rows.
pub fn build_ntt_from_rows(
    mp: ModParams,
    transforms: &[Transform],
    prep: Prep,
    rows: Vec<[u64; NTT_WIDTH]>,
) -> (Vec<openvm_stark_backend::AirRef<crate::SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let rc = VariableRangeCheckerChip::new(range_bus());
    count_ntt_rows(mp, &rows, &rc);
    let prep = prep.padded();
    let ntt_t = ntt_trace(mp, &rows, prep.height());
    let mut io = Prep::new(5);
    let mut io_main: Vec<F> = vec![];
    for tr in transforms {
        let st = tr.stages(mp.q);
        for (i, &v) in st[0].iter().enumerate() {
            io.push(&[1, 0, tr.poly, tr.stage0, i as u32]);
            io_main.push(F::from_u64(v));
            io_main.extend(mp.canon(v).iter().map(|&x| F::from_u64(x)));
            mp.count_canon(&rc, v);
        }
        let out = st.last().unwrap();
        for (i, &v) in out.iter().enumerate() {
            io.push(&[0, 1, tr.poly, tr.out_stage(), i as u32]);
            io_main.push(F::from_u64(v));
            io_main.extend(mp.canon(v).iter().map(|&x| F::from_u64(x)));
            // receives are not range-counted (count = send flag only)
        }
    }
    let io = io.padded();
    while io_main.len() < io.height() * 5 {
        io_main.push(F::ZERO);
        io_main.extend(mp.canon(0).iter().map(|&x| F::from_u64(x)));
    }
    let range_t = rc.generate_trace::<F>();
    let airs: Vec<openvm_stark_backend::AirRef<crate::SC>> = vec![
        Arc::new(NttAir { mp, prep }),
        Arc::new(PolyIoAir { mp, prep: io }),
        Arc::new(rc.air),
    ];
    (airs, vec![(ntt_t, vec![]), (RowMajorMatrix::new(io_main, 5), vec![]), (range_t, vec![])])
}

/// The payment's transforms with random inputs (for benches): `"dsa"` = ML-DSA-87 verify with
/// d2 (7 NTT(z), 1 NTT(c), 8 INTT of w'); `"kem"` = two ML-KEM-1024 encapsulations
/// (per output 4 NTT(y), 4 INTT(u), 1 INTT(v)).
pub fn payment_transforms(kind: &str, seed: u64) -> (ModParams, Vec<Transform>) {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let mut rng = StdRng::seed_from_u64(seed);
    let (q, plan): (u64, Vec<Vec<Vec<Bfly>>>) = match kind {
        "dsa" => (Q_DSA, std::iter::repeat_n(dsa_ntt(), 8).chain(std::iter::repeat_n(dsa_intt(), 8)).collect()),
        "kem" => (Q_KEM, (0..2).flat_map(|_| std::iter::repeat_n(kem_ntt(), 4).chain(std::iter::repeat_n(kem_intt(), 5))).collect()),
        _ => panic!("kind must be dsa or kem"),
    };
    let trs = plan
        .into_iter()
        .enumerate()
        .map(|(i, layers)| Transform {
            poly: i as u32 + 1,
            stage0: 0,
            layers,
            input: (0..256).map(|_| rng.random_range(0..q)).collect(),
        })
        .collect();
    (ModParams { q }, trs)
}

/// NTT AIR and trace for `transforms`, recording range lookups in a shared checker (used when
/// the inputs/outputs are produced/consumed by other AIRs on POLY).
pub fn ntt_air(mp: ModParams, transforms: &[Transform], rc: &VariableRangeCheckerChip) -> (NttAir, RowMajorMatrix<F>) {
    let (prep, rows) = ntt_rows(mp, transforms);
    count_ntt_rows(mp, &rows, rc);
    let prep = prep.padded();
    let t = ntt_trace(mp, &rows, prep.height());
    (NttAir { mp, prep }, t)
}
