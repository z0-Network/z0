//! The AIRs that stake proofs add to payment-air's components. All read their bytes from the
//! BYTE bus `(obj, offset, byte)` at preprocessed object offsets (so the verifying key pins the
//! wiring), and range-check through the shared variable range checker.
//!
//! * [`CmpAir`]: `a <= b` or `a < b` for big-endian unsigned integers of `n` bytes (epochs,
//!   versions): one row per comparison.
//! * [`NeqAir`]: two 64-byte digests differ (`D = sum (a_i - b_i)^2`, `D * inv = 1`): one row per
//!   pair. Used for the key-distinctness rules (voting != owner, session != voting/owner,
//!   claim recipient != voting/owner).
//! * [`TagAir`]: the equivocation tag `t = (A + c*k) mod p`, p = 2^255 - 19, with `A` the
//!   512-bit mask digest, as the integer identity `A + c*k = t + q*p` over byte limbs with
//!   carries, plus `k < p` (canonical stake secret). `t < p` and `c` are public and checked /
//!   computed natively by the verifier.

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    AirRef, PartitionedBaseAir,
};
use payment_air::{bus::BYTE_BUS, bytes::Prep, ntt::range_bus, program::ObjId, program::Program, F, SC};

use crate::field::Fe;

fn row<AB: AirBuilder>(m: &impl Matrix<AB::Var>) -> Vec<AB::Expr> {
    m.row_slice(0).unwrap().iter().map(|x| x.clone().into()).collect()
}

fn lookups<AB: InteractionBuilder>(builder: &mut AB, obj: AB::Expr, off: AB::Expr, vals: &[AB::Expr], count: AB::Expr) {
    let bus = LookupBus::new(BYTE_BUS);
    for (k, v) in vals.iter().enumerate() {
        bus.lookup_key(builder, [obj.clone(), off.clone() + AB::Expr::from_usize(k), v.clone()], count.clone());
    }
}

fn cnt(rc: &VariableRangeCheckerChip, v: i64, bits: usize) {
    if v >= 0 && v < (1 << bits) {
        rc.add_count(v as u32, bits);
    }
}

fn fe(v: i64) -> F {
    if v >= 0 {
        F::from_u64(v as u64)
    } else {
        -F::from_u64((-v) as u64)
    }
}

/// A byte range of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loc {
    pub obj: ObjId,
    pub off: usize,
}

pub fn loc(obj: ObjId, off: usize) -> Loc {
    Loc { obj, off }
}

/// Borrow chain of `b - a - strict` (big endian): `d` bytes and borrows; no final borrow iff
/// `a + strict <= b`.
pub fn cmp_witness(a: &[u8], b: &[u8], strict: bool) -> (Vec<i64>, Vec<i64>, bool) {
    let n = a.len();
    let mut d = vec![0i64; n];
    let mut br = vec![0i64; n];
    let mut bin = strict as i64;
    for i in (0..n).rev() {
        let mut v = b[i] as i64 - a[i] as i64 - bin;
        let bo = (v < 0) as i64;
        v += 256 * bo;
        d[i] = v;
        br[i] = bo;
        bin = bo;
    }
    (d, br, bin == 0)
}

// ------------------------------------------------------------------------------------------
/// `a <= b` (strict = 0) or `a < b` (strict = 1) over `n`-byte big-endian integers. Preprocessed
/// `[real, obj_a, off_a, obj_b, off_b, strict]`; main `[a n, b n, d n, br n]`.
#[derive(Clone, Debug)]
pub struct CmpAir {
    pub n: usize,
    pub prep: Prep,
}
impl<T: Field> BaseAirWithPublicValues<T> for CmpAir {}
impl<T: Field> PartitionedBaseAir<T> for CmpAir {}
impl<T: Field> BaseAir<T> for CmpAir {
    fn width(&self) -> usize {
        4 * self.n
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<T>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for CmpAir {
    fn eval(&self, builder: &mut AB) {
        let n = self.n;
        let p = row::<AB>(&builder.preprocessed());
        let m = row::<AB>(&builder.main());
        let real = p[0].clone();
        let (a, b, d, br) = (&m[0..n], &m[n..2 * n], &m[2 * n..3 * n], &m[3 * n..4 * n]);
        lookups(builder, p[1].clone(), p[2].clone(), a, real.clone());
        lookups(builder, p[3].clone(), p[4].clone(), b, real.clone());
        let strict = p[5].clone();
        let rb = range_bus();
        let mut bin = strict;
        for i in (0..n).rev() {
            builder.assert_bool(br[i].clone());
            builder.assert_eq(b[i].clone() - a[i].clone() - bin.clone() + br[i].clone() * AB::Expr::from_u64(256), d[i].clone());
            rb.range_check(d[i].clone(), 8).eval(builder, real.clone());
            bin = br[i].clone();
        }
        // padding rows (real = 0) are all-zero with strict = 0, which satisfies the chain
        builder.assert_zero(bin);
    }
}

/// One comparison: `a (n bytes) <= b` or `a < b`.
#[derive(Clone, Copy, Debug)]
pub struct Cmp {
    pub a: Loc,
    pub b: Loc,
    pub n: usize,
    pub strict: bool,
}

// ------------------------------------------------------------------------------------------
/// 64-byte digests differ. Preprocessed `[real, obj_a, off_a, obj_b, off_b]`; main
/// `[a 64, b 64, dsum, inv]` with `dsum = sum (a_i - b_i)^2` (< 64*255^2 < p) and `real*(dsum*inv - 1) = 0`.
#[derive(Clone, Debug)]
pub struct NeqAir {
    pub prep: Prep,
}
pub const NEQ_WIDTH: usize = 64 + 64 + 2;
impl<T: Field> BaseAirWithPublicValues<T> for NeqAir {}
impl<T: Field> PartitionedBaseAir<T> for NeqAir {}
impl<T: Field> BaseAir<T> for NeqAir {
    fn width(&self) -> usize {
        NEQ_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<T>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for NeqAir {
    fn eval(&self, builder: &mut AB) {
        let p = row::<AB>(&builder.preprocessed());
        let m = row::<AB>(&builder.main());
        let real = p[0].clone();
        let (a, b) = (&m[0..64], &m[64..128]);
        lookups(builder, p[1].clone(), p[2].clone(), a, real.clone());
        lookups(builder, p[3].clone(), p[4].clone(), b, real.clone());
        let d = (0..64).fold(AB::Expr::ZERO, |acc, i| {
            let x = a[i].clone() - b[i].clone();
            acc + x.clone() * x
        });
        builder.assert_eq(m[128].clone(), d);
        builder.assert_zero(real * (m[128].clone() * m[129].clone() - AB::Expr::ONE));
    }
}

// ------------------------------------------------------------------------------------------
/// The equivocation tag relation. One row, no preprocessing. Main:
/// `[A 64 (BE), k 32 (BE), c 32 (BE), t 32 (BE), q 33 (LE limbs), carry 64, dk 32 (BE), brk 32]`.
#[derive(Clone, Debug)]
pub struct TagAir {
    /// mask digest `A`, stake secret `k`, challenge `c` (public), tag `t` (public)
    pub a: Loc,
    pub k: Loc,
    pub c: Loc,
    pub t: Loc,
}
pub const Q_LIMBS: usize = 33;
pub const LIMBS: usize = 64;
const T_A: usize = 0;
const T_K: usize = 64;
const T_C: usize = 96;
const T_T: usize = 128;
const T_Q: usize = 160;
const T_CARRY: usize = T_Q + Q_LIMBS;
const T_DK: usize = T_CARRY + LIMBS;
const T_BRK: usize = T_DK + 32;
pub const TAG_WIDTH: usize = T_BRK + 32;
/// carry_i + CARRY_OFFSET is range-checked to CARRY_BITS bits.
const CARRY_OFFSET: i64 = 256;
const CARRY_BITS: usize = 14;

impl<T: Field> BaseAirWithPublicValues<T> for TagAir {}
impl<T: Field> PartitionedBaseAir<T> for TagAir {}
impl<T: Field> BaseAir<T> for TagAir {
    fn width(&self) -> usize {
        TAG_WIDTH
    }
}
impl<AB: InteractionBuilder> Air<AB> for TagAir {
    fn eval(&self, builder: &mut AB) {
        let m = row::<AB>(&builder.main());
        let one = AB::Expr::ONE;
        let c = |v: u64| AB::Expr::from_u64(v);
        let ob = |l: Loc| (AB::Expr::from_u32(l.obj), AB::Expr::from_usize(l.off));
        for (l, base, n) in [(self.a, T_A, 64), (self.k, T_K, 32), (self.c, T_C, 32), (self.t, T_T, 32)] {
            let (o, off) = ob(l);
            lookups(builder, o, off, &m[base..base + n], one.clone());
        }
        // little-endian limb accessors
        let a = |i: usize| m[T_A + 63 - i].clone();
        let k = |i: usize| m[T_K + 31 - i].clone();
        let cc = |i: usize| m[T_C + 31 - i].clone();
        let t = |i: usize| m[T_T + 31 - i].clone();
        let q = |i: usize| m[T_Q + i].clone();
        let carry = |i: usize| m[T_CARRY + i].clone();
        let rb = range_bus();
        for i in 0..Q_LIMBS {
            rb.range_check(q(i), 8).eval(builder, one.clone());
        }
        for i in 0..LIMBS {
            let mut e = a(i);
            for j in 0..32 {
                if i >= j && i - j < 32 {
                    e += cc(j) * k(i - j);
                }
            }
            if i < 32 {
                e -= t(i);
            }
            if i < Q_LIMBS {
                e += q(i) * c(19);
            }
            if i >= 31 && i - 31 < Q_LIMBS {
                e -= q(i - 31) * c(128);
            }
            if i > 0 {
                e += carry(i - 1);
            }
            builder.assert_eq(e, carry(i) * c(256));
            if i + 1 < LIMBS {
                rb.range_check(carry(i) + c(CARRY_OFFSET as u64), CARRY_BITS).eval(builder, one.clone());
            }
        }
        builder.assert_zero(carry(LIMBS - 1));
        // k <= p - 1
        let pm1 = Fe::p_minus_1_bytes();
        let mut bin = AB::Expr::ZERO;
        for i in (0..32).rev() {
            let br = m[T_BRK + i].clone();
            let d = m[T_DK + i].clone();
            builder.assert_bool(br.clone());
            builder.assert_eq(c(pm1[i] as u64) - m[T_K + i].clone() - bin.clone() + br.clone() * c(256), d.clone());
            rb.range_check(d, 8).eval(builder, one.clone());
            bin = br;
        }
        builder.assert_zero(bin);
    }
}

// ------------------------------------------------------------------------------------------
// minimal unsigned big integers (little-endian u64 limbs) for the tag witness

fn big_from_be(b: &[u8]) -> Vec<u64> {
    let mut out = vec![0u64; b.len().div_ceil(8) + 1];
    for (i, &x) in b.iter().rev().enumerate() {
        out[i / 8] |= (x as u64) << (8 * (i % 8));
    }
    out
}
fn big_norm(mut v: Vec<u64>) -> Vec<u64> {
    while v.len() > 1 && *v.last().unwrap() == 0 {
        v.pop();
    }
    v
}
fn big_mul(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &y) in b.iter().enumerate() {
            let v = out[i + j] as u128 + x as u128 * y as u128 + carry;
            out[i + j] = v as u64;
            carry = v >> 64;
        }
        out[i + b.len()] = carry as u64;
    }
    big_norm(out)
}
fn big_add(a: &[u64], b: &[u64]) -> Vec<u64> {
    let n = a.len().max(b.len()) + 1;
    let mut out = vec![0u64; n];
    let mut carry = 0u128;
    for (i, o) in out.iter_mut().enumerate() {
        let v = *a.get(i).unwrap_or(&0) as u128 + *b.get(i).unwrap_or(&0) as u128 + carry;
        *o = v as u64;
        carry = v >> 64;
    }
    big_norm(out)
}
fn big_bit(a: &[u64], i: usize) -> bool {
    a.get(i / 64).is_some_and(|w| (w >> (i % 64)) & 1 == 1)
}
fn big_cmp(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in (0..n).rev() {
        let (x, y) = (*a.get(i).unwrap_or(&0), *b.get(i).unwrap_or(&0));
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}
fn big_sub(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = a.to_vec();
    let mut borrow = 0i128;
    for (i, o) in out.iter_mut().enumerate() {
        let v = *o as i128 - *b.get(i).unwrap_or(&0) as i128 - borrow;
        borrow = (v < 0) as i128;
        *o = (v + (borrow << 64)) as u64;
    }
    big_norm(out)
}
/// floor(a / d)
fn big_div(a: &[u64], d: &[u64]) -> Vec<u64> {
    let bits = 64 * a.len();
    let mut q = vec![0u64; a.len()];
    let mut r: Vec<u64> = vec![0];
    for i in (0..bits).rev() {
        // r = 2r + bit
        let mut nr = vec![0u64; r.len() + 1];
        let mut carry = big_bit(a, i) as u64;
        for (j, &w) in r.iter().enumerate() {
            nr[j] = (w << 1) | carry;
            carry = w >> 63;
        }
        nr[r.len()] = carry;
        r = big_norm(nr);
        if big_cmp(&r, d) != std::cmp::Ordering::Less {
            r = big_sub(&r, d);
            q[i / 64] |= 1 << (i % 64);
        }
    }
    big_norm(q)
}

/// Trace row of [`TagAir`] (honest prover: q = floor((A + c*k) / p); a wrong `t` leaves a
/// nonzero final carry, which the AIR refuses) and its range-check counts.
pub fn tag_row(a: &[u8; 64], k: &[u8; 32], c: &[u8; 32], t: &[u8; 32], rc: &VariableRangeCheckerChip) -> Vec<F> {
    let mut p_be = Fe::p_minus_1_bytes();
    p_be[31] += 1;
    let n = big_add(&big_from_be(a), &big_mul(&big_from_be(c), &big_from_be(k)));
    let qv = big_div(&n, &big_from_be(&p_be));
    let mut q = [0i64; Q_LIMBS];
    for (i, qi) in q.iter_mut().enumerate() {
        *qi = ((qv.get(i / 8).copied().unwrap_or(0) >> (8 * (i % 8))) & 0xff) as i64;
    }
    let le = |x: &[u8], i: usize| -> i64 { if i < x.len() { x[x.len() - 1 - i] as i64 } else { 0 } };
    let mut r = vec![F::ZERO; TAG_WIDTH];
    for i in 0..64 {
        r[T_A + i] = F::from_u8(a[i]);
    }
    for i in 0..32 {
        r[T_K + i] = F::from_u8(k[i]);
        r[T_C + i] = F::from_u8(c[i]);
        r[T_T + i] = F::from_u8(t[i]);
    }
    for i in 0..Q_LIMBS {
        r[T_Q + i] = fe(q[i]);
        cnt(rc, q[i], 8);
    }
    let mut carry = 0i64;
    for i in 0..LIMBS {
        let mut e = le(a, i);
        for j in 0..32 {
            if i >= j && i - j < 32 {
                e += le(c, j) * le(k, i - j);
            }
        }
        e -= le(t, i);
        if i < Q_LIMBS {
            e += 19 * q[i];
        }
        if i >= 31 && i - 31 < Q_LIMBS {
            e -= 128 * q[i - 31];
        }
        e += carry;
        carry = e.div_euclid(256);
        r[T_CARRY + i] = fe(carry);
        if i + 1 < LIMBS {
            cnt(rc, carry + CARRY_OFFSET, CARRY_BITS);
        }
    }
    let (d, br, _) = cmp_witness(k, &Fe::p_minus_1_bytes(), false);
    for i in 0..32 {
        r[T_DK + i] = fe(d[i]);
        r[T_BRK + i] = fe(br[i]);
        cnt(rc, d[i], 8);
    }
    r
}

// ------------------------------------------------------------------------------------------
/// The extra checks of one stake program: comparisons, distinct digests, an optional tag.
#[derive(Clone, Debug, Default)]
pub struct StakeChecks {
    pub cmps: Vec<Cmp>,
    pub neqs: Vec<(Loc, Loc)>,
    pub tag: Option<TagAir>,
}

impl StakeChecks {
    /// Register the BYTE lookups these AIRs make (call before `program::build`).
    pub fn register(&self, p: &mut Program) {
        for c in &self.cmps {
            p.lookup(c.a.obj, c.a.off, c.n);
            p.lookup(c.b.obj, c.b.off, c.n);
        }
        for (a, b) in &self.neqs {
            p.lookup(a.obj, a.off, 64);
            p.lookup(b.obj, b.off, 64);
        }
        if let Some(t) = &self.tag {
            p.lookup(t.a.obj, t.a.off, 64);
            p.lookup(t.k.obj, t.k.off, 32);
            p.lookup(t.c.obj, t.c.off, 32);
            p.lookup(t.t.obj, t.t.off, 32);
        }
    }

    /// AIRs and traces from the evaluated object values. Widths of comparisons are grouped:
    /// one [`CmpAir`] per distinct `n` (in increasing order).
    pub fn build(&self, vals: &[Vec<u8>], rc: &VariableRangeCheckerChip) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
        let get = |l: Loc, n: usize| -> Vec<u8> { vals[l.obj as usize][l.off..l.off + n].to_vec() };
        let mut airs: Vec<AirRef<SC>> = vec![];
        let mut traces = vec![];
        let mut widths: Vec<usize> = self.cmps.iter().map(|c| c.n).collect();
        widths.sort();
        widths.dedup();
        for n in widths {
            let mut prep = Prep::new(6);
            let mut main = vec![];
            for c in self.cmps.iter().filter(|c| c.n == n) {
                prep.push(&[1, c.a.obj, c.a.off as u32, c.b.obj, c.b.off as u32, c.strict as u32]);
                let (a, b) = (get(c.a, n), get(c.b, n));
                let (d, br, _) = cmp_witness(&a, &b, c.strict);
                main.extend(a.iter().chain(&b).map(|&x| F::from_u8(x)));
                main.extend(d.iter().map(|&x| fe(x)));
                main.extend(br.iter().map(|&x| fe(x)));
                for &x in &d {
                    cnt(rc, x, 8);
                }
            }
            let prep = prep.padded();
            main.resize(prep.height() * 4 * n, F::ZERO);
            airs.push(Arc::new(CmpAir { n, prep }) as AirRef<SC>);
            traces.push((RowMajorMatrix::new(main, 4 * n), vec![]));
        }
        if !self.neqs.is_empty() {
            let mut prep = Prep::new(5);
            let mut main = vec![];
            for (a, b) in &self.neqs {
                prep.push(&[1, a.obj, a.off as u32, b.obj, b.off as u32]);
                let (x, y) = (get(*a, 64), get(*b, 64));
                main.extend(x.iter().chain(&y).map(|&v| F::from_u8(v)));
                let d: i64 = (0..64).map(|i| (x[i] as i64 - y[i] as i64).pow(2)).sum();
                main.push(fe(d));
                main.push(if d == 0 { F::ZERO } else { fe(d).inverse() });
            }
            let prep = prep.padded();
            main.resize(prep.height() * NEQ_WIDTH, F::ZERO);
            airs.push(Arc::new(NeqAir { prep }) as AirRef<SC>);
            traces.push((RowMajorMatrix::new(main, NEQ_WIDTH), vec![]));
        }
        if let Some(t) = &self.tag {
            let a: [u8; 64] = get(t.a, 64).try_into().unwrap();
            let k: [u8; 32] = get(t.k, 32).try_into().unwrap();
            let c: [u8; 32] = get(t.c, 32).try_into().unwrap();
            let tv: [u8; 32] = get(t.t, 32).try_into().unwrap();
            let r = tag_row(&a, &k, &c, &tv, rc);
            airs.push(Arc::new(t.clone()) as AirRef<SC>);
            traces.push((RowMajorMatrix::new(r, TAG_WIDTH), vec![]));
        }
        (airs, traces)
    }
}
