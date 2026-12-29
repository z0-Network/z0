//! Codec, comparison and conservation checks for an n_in -> n_out payment (fixed shape).
//!
//! * `ConstAir` (in `program.rs`, via [`crate::program::Program::assert_const`]): fixed bytes of
//!   the 410-byte opening and the 207-byte origin record (frames, domains, versions, policy).
//! * [`VersionLeAir`] (row per input): input note `creation_version <= protocol_version` (u32 big endian).
//! * [`MaturityAir`] (row per input): origin maturity, `h <= T_kind` with `T_ordinary = parent_height` and
//!   `T_reward = parent_height + 1 - maturity` (both computed by the verifier; `t1_valid = 0` when
//!   the reward threshold does not exist, which then refuses reward origins), kind byte boolean.
//!   `maturity` is the suite's (`payment::DEV_MATURITY` 10,080 for PA2-V1 / PA2-D2, a `maturity`
//!   line of the pinned manifest otherwise, e.g. 20,160 for the mainnet suite); the AIR itself
//!   does not depend on it.
//! * [`ConservationAir`]: per-asset `sum inputs = sum outputs (+ fee, native)` over u64 for every
//!   asset (pairwise asset-equality flags, byte limbs with carries, no total reaching 2^64): exactly
//!   the v1 per-asset map equality with zero amounts skipped and `checked_add` overflow refused.
//!
//! All bytes come from the BYTE bus at fixed object offsets.

use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::Matrix,
    PartitionedBaseAir,
};

use crate::{bus::BYTE_BUS, ntt::range_bus, program::ObjId};

/// Opening field offsets. Note version 2 (RecipientV2, 410 bytes) is 12 framed fields (a 4-byte
/// length before each); the first is the domain string, so every later offset follows from its
/// length. Note version 3 (418 bytes) is the same 12 fields under its own domain of the same
/// length, then a 13th framed field, the 4-byte subaddress tag. Every offset below is therefore
/// the same in both versions. The tag bytes are not constrained by any AIR (any tag is a valid
/// note; the zero tag means no subaddress): they are bound like every other opening byte, by the
/// note commitment and, for an output, by the envelope ciphertext.
pub mod opening {
    pub const DOMAIN: &[u8] = b"z0.relation.note-opening.v2";
    pub const DOMAIN_V3: &[u8] = b"z0.relation.note-opening.v3";
    const D: usize = DOMAIN.len();
    const _: [(); D] = [(); DOMAIN_V3.len()];
    /// Length of a version 2 opening.
    pub const LEN: usize = 383 + D;
    /// Length of a version 3 opening: the frame and the 4 bytes of the tag more.
    pub const LEN_V3: usize = LEN + 8;
    /// The subaddress tag of a version 3 opening (4 bytes).
    pub const TAG: usize = LEN + 4;
    /// Length of an opening of `note_version` (2 or 3).
    pub const fn len(note_version: u16) -> usize {
        if note_version == 3 {
            LEN_V3
        } else {
            LEN
        }
    }
    pub const CHAIN: usize = 14 + D;
    pub const CREATION_VERSION: usize = 50 + D;
    pub const ASSET: usize = 58 + D;
    pub const AMOUNT: usize = 94 + D;
    pub const OWNER_BINDING: usize = 106 + D;
    pub const NF_BINDING: usize = 174 + D;
    pub const RECIPIENT_BINDING: usize = 242 + D;
    pub const POLICY: usize = 382 + D;
    /// `(offset, bytes)` of every constant part of a version 2 opening.
    pub fn constants() -> Vec<(usize, Vec<u8>)> {
        constants_v(2)
    }
    /// `(offset, bytes)` of every constant part of an opening of `note_version` (2 or 3): frame
    /// lengths, domain, encoding version, policy; for version 3 also the frame length of the tag.
    pub fn constants_v(note_version: u16) -> Vec<(usize, Vec<u8>)> {
        let fields: [(usize, usize); 12] = [
            (0, D),
            (4 + D, 2),
            (10 + D, 32),
            (46 + D, 4),
            (54 + D, 32),
            (90 + D, 8),
            (102 + D, 64),
            (170 + D, 64),
            (238 + D, 64),
            (306 + D, 32),
            (342 + D, 32),
            (378 + D, 1),
        ];
        let mut c: Vec<(usize, Vec<u8>)> = fields.iter().map(|&(off, n)| (off, (n as u32).to_be_bytes().to_vec())).collect();
        c.push((4, if note_version == 3 { DOMAIN_V3 } else { DOMAIN }.to_vec()));
        c.push((8 + D, note_version.to_be_bytes().to_vec())); // RECIPIENT_NOTE_VERSION / TAGGED_NOTE_VERSION
        c.push((POLICY, vec![0])); // NotePolicy::Payment
        if note_version == 3 {
            c.push((LEN, 4u32.to_be_bytes().to_vec()));
        }
        c
    }
}

/// Origin record (207 bytes) field offsets: 9 framed fields, the first is the domain string.
pub mod record {
    pub const DOMAIN: &[u8] = b"z0.relation.origin-leaf.v1";
    const D: usize = DOMAIN.len();
    pub const LEN: usize = 181 + D;
    pub const CHAIN: usize = 14 + D;
    pub const NOTE: usize = 50 + D;
    pub const NOTE_VERSION: usize = 118 + D;
    pub const PROTOCOL: usize = 124 + D;
    pub const HEIGHT: usize = 168 + D;
    pub const KIND: usize = 180 + D;
    pub fn constants() -> Vec<(usize, Vec<u8>)> {
        let fields: [(usize, usize); 9] =
            [(0, D), (4 + D, 2), (10 + D, 32), (46 + D, 64), (114 + D, 2), (120 + D, 4), (128 + D, 32), (164 + D, 8), (176 + D, 1)];
        let mut c: Vec<(usize, Vec<u8>)> = fields.iter().map(|&(off, n)| (off, (n as u32).to_be_bytes().to_vec())).collect();
        c.push((4, DOMAIN.to_vec()));
        c.push((8 + D, 1u16.to_be_bytes().to_vec())); // ORIGIN_BINDING_VERSION
        c
    }
}
fn rows_of<AB: AirBuilder>(m: &impl Matrix<AB::Var>, r: usize) -> Vec<AB::Expr> {
    m.row_slice(r).unwrap().iter().map(|x| x.clone().into()).collect()
}

/// `a <= b` for big-endian byte strings (columns `a[n], b[n], d[n], br[n]`): from the least
/// significant byte, `b_i - a_i - borrow_in + 256*borrow_out = d_i`, `d_i` a byte, no final borrow.
/// Range lookups counted with `count`.
fn eval_le<AB: InteractionBuilder>(builder: &mut AB, a: &[AB::Expr], b: &[AB::Expr], d: &[AB::Expr], br: &[AB::Expr], count: AB::Expr) {
    let n = a.len();
    let rb = range_bus();
    let mut bin = AB::Expr::ZERO;
    for i in (0..n).rev() {
        builder.assert_bool(br[i].clone());
        builder.assert_eq(
            b[i].clone() - a[i].clone() - bin.clone() + br[i].clone() * AB::Expr::from_u64(256),
            d[i].clone(),
        );
        rb.range_check(d[i].clone(), 8).eval(builder, count.clone());
        bin = br[i].clone();
    }
    builder.assert_zero(bin);
}

pub fn le_witness(a: &[u8], b: &[u8]) -> (Vec<u64>, Vec<u64>) {
    let n = a.len();
    let mut d = vec![0u64; n];
    let mut br = vec![0u64; n];
    let mut bin = 0i64;
    for i in (0..n).rev() {
        let mut v = b[i] as i64 - a[i] as i64 - bin;
        let bo = (v < 0) as i64;
        v += 256 * bo;
        d[i] = v as u64;
        br[i] = bo as u64;
        bin = bo;
    }
    (d, br)
}

fn byte_lookups<AB: InteractionBuilder>(builder: &mut AB, obj: AB::Expr, off: usize, vals: &[AB::Expr], count: AB::Expr) {
    let bus = LookupBus::new(BYTE_BUS);
    for (k, v) in vals.iter().enumerate() {
        bus.lookup_key(builder, [obj.clone(), AB::Expr::from_usize(off + k), v.clone()], count.clone());
    }
}

fn objc<AB: AirBuilder>(o: ObjId) -> AB::Expr {
    AB::Expr::from_u32(o)
}

/// Row per input note: `creation_version <= protocol_version`. Preprocessed `[real, opening_obj]`;
/// main `[a4, b4, d4, br4]`.
#[derive(Clone, Debug)]
pub struct VersionLeAir {
    pub b: (ObjId, usize),
    pub prep: Prep,
}
impl<F: Field> BaseAirWithPublicValues<F> for VersionLeAir {}
impl<F: Field> PartitionedBaseAir<F> for VersionLeAir {}
impl<F: Field> BaseAir<F> for VersionLeAir {
    fn width(&self) -> usize {
        16
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for VersionLeAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let real = p[0].clone();
        byte_lookups(builder, p[1].clone(), opening::CREATION_VERSION, &m[0..4], real.clone());
        byte_lookups(builder, objc::<AB>(self.b.0), self.b.1, &m[4..8], real.clone());
        eval_le(builder, &m[0..4], &m[4..8], &m[8..12], &m[12..16], real);
    }
}

/// Row per input's origin record: maturity. Preprocessed `[real, record_obj]`;
/// main `[h8, kind, t0_8, t1_8, t1v, thr8, d8, br8]`.
#[derive(Clone, Debug)]
pub struct MaturityAir {
    pub t0: (ObjId, usize),
    pub t1: (ObjId, usize),
    pub t1v: (ObjId, usize),
    pub prep: Prep,
}
pub const MAT_WIDTH: usize = 8 + 1 + 8 + 8 + 1 + 8 + 8 + 8;
impl<F: Field> BaseAirWithPublicValues<F> for MaturityAir {}
impl<F: Field> PartitionedBaseAir<F> for MaturityAir {}
impl<F: Field> BaseAir<F> for MaturityAir {
    fn width(&self) -> usize {
        MAT_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for MaturityAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let one = AB::Expr::ONE;
        let (real, rec) = (p[0].clone(), p[1].clone());
        let (h, kind, t0, t1, t1v, thr) = (&m[0..8], m[8].clone(), &m[9..17], &m[17..25], m[25].clone(), &m[26..34]);
        byte_lookups(builder, rec.clone(), record::HEIGHT, h, real.clone());
        byte_lookups(builder, rec, record::KIND, &[kind.clone()], real.clone());
        byte_lookups(builder, objc::<AB>(self.t0.0), self.t0.1, t0, real.clone());
        byte_lookups(builder, objc::<AB>(self.t1.0), self.t1.1, t1, real.clone());
        byte_lookups(builder, objc::<AB>(self.t1v.0), self.t1v.1, &[t1v.clone()], real.clone());
        builder.assert_bool(kind.clone());
        builder.assert_bool(t1v.clone());
        builder.assert_zero(kind.clone() * (one.clone() - t1v));
        for i in 0..8 {
            builder.assert_eq(thr[i].clone(), kind.clone() * t1[i].clone() + (one.clone() - kind.clone()) * t0[i].clone());
        }
        eval_le(builder, h, thr, &m[34..42], &m[42..50], real);
    }
}

/// Per-asset conservation of an `n_in -> n_out` payment, exactly the v1 rule: for every asset,
/// `sum inputs = sum outputs (+ fee if native)` over u64 with `checked_add` (no total may reach 2^64),
/// zero amounts skipped.
///
/// Items `x` = inputs, outputs, then the fee (asset = the native id `0^32`). For every pair the
/// asset-equality flag `e(x, y)` (`D = sum_b (a_x[b] - a_y[b])^2` < p, `e = [D = 0]`). For every item
/// `x`: `L_x = sum_in e(x, j)*amount_j` and `R_x = sum_out e(x, k)*amount_k + e(x, fee)*fee` per byte
/// limb; `L_x` normalised with carries and no final carry (`L_x < 2^64`), and `L_x - R_x = 0` by a
/// signed carry chain. Requiring this for every item (zero ones included) is equivalent to the
/// per-asset map equality: an asset carried only by zero items has totals 0 on both sides.
///
/// One row (all items): amounts `[T][8]` (big endian), assets `[T-1][32]`, pairs `[D, inv, e]`,
/// per item `[ln8, lc8, dc8]`.
#[derive(Clone, Debug)]
pub struct ConservationAir {
    pub inputs: Vec<ObjId>,
    pub outputs: Vec<ObjId>,
    pub fee: (ObjId, usize),
}
impl ConservationAir {
    fn t(&self) -> usize {
        self.inputs.len() + self.outputs.len() + 1
    }
    fn pairs(&self) -> Vec<(usize, usize)> {
        let t = self.t();
        (0..t).flat_map(|x| (x + 1..t).map(move |y| (x, y))).collect()
    }
    fn am(&self, x: usize) -> usize {
        8 * x
    }
    fn asset(&self, x: usize) -> usize {
        8 * self.t() + 32 * x
    }
    fn pair_base(&self) -> usize {
        8 * self.t() + 32 * (self.t() - 1)
    }
    fn item_base(&self) -> usize {
        self.pair_base() + 3 * self.pairs().len()
    }
    pub fn width(&self) -> usize {
        self.item_base() + 24 * self.t()
    }
}
impl<F: Field> BaseAirWithPublicValues<F> for ConservationAir {}
impl<F: Field> PartitionedBaseAir<F> for ConservationAir {}
impl<F: Field> BaseAir<F> for ConservationAir {
    fn width(&self) -> usize {
        ConservationAir::width(self)
    }
}
impl<AB: InteractionBuilder> Air<AB> for ConservationAir {
    fn eval(&self, builder: &mut AB) {
        let m = rows_of::<AB>(&builder.main(), 0);
        let one = AB::Expr::ONE;
        let c = |v: u64| AB::Expr::from_u64(v);
        let (n_in, t) = (self.inputs.len(), self.t());
        let fee_x = t - 1;
        let am = |x: usize| &m[self.am(x)..self.am(x) + 8];
        let asset = |x: usize, b: usize| -> AB::Expr { if x == fee_x { AB::Expr::ZERO } else { m[self.asset(x) + b].clone() } };
        for (x, &o) in self.inputs.iter().chain(&self.outputs).enumerate() {
            byte_lookups(builder, objc::<AB>(o), opening::AMOUNT, am(x), one.clone());
            byte_lookups(builder, objc::<AB>(o), opening::ASSET, &m[self.asset(x)..self.asset(x) + 32], one.clone());
        }
        byte_lookups(builder, objc::<AB>(self.fee.0), self.fee.1, am(fee_x), one.clone());
        // asset equality flags
        let pairs = self.pairs();
        let mut e = vec![vec![one.clone(); t]; t];
        for (k, &(x, y)) in pairs.iter().enumerate() {
            let g = &m[self.pair_base() + 3 * k..self.pair_base() + 3 * k + 3];
            let d = (0..32).fold(AB::Expr::ZERO, |a, b| {
                let diff = asset(x, b) - asset(y, b);
                a + diff.clone() * diff
            });
            builder.assert_eq(g[0].clone(), d);
            builder.assert_bool(g[2].clone());
            builder.assert_zero(g[2].clone() * g[0].clone());
            builder.assert_zero((one.clone() - g[2].clone()) * (g[0].clone() * g[1].clone() - one.clone()));
            e[x][y] = g[2].clone();
            e[y][x] = g[2].clone();
        }
        let rb = range_bus();
        for x in 0..t {
            let g = &m[self.item_base() + 24 * x..self.item_base() + 24 * (x + 1)];
            let (ln, lc, dc) = (&g[0..8], &g[8..16], &g[16..24]);
            // limb l = byte 7 - l (little-endian limbs of big-endian amounts)
            let side = |items: &mut dyn Iterator<Item = usize>, l: usize| -> AB::Expr {
                items.fold(AB::Expr::ZERO, |a, j| a + e[x][j].clone() * am(j)[7 - l].clone())
            };
            let (mut lin, mut din) = (AB::Expr::ZERO, AB::Expr::ZERO);
            for l in 0..8 {
                let lhs = side(&mut (0..n_in), l);
                let rhs = side(&mut (n_in..t), l);
                // normalisation: lhs + c_{l-1} = ln_l + 256 c_l, ln a byte, c < 2^4
                builder.assert_eq(lhs.clone() + lin.clone(), ln[l].clone() + lc[l].clone() * c(256));
                rb.range_check(ln[l].clone(), 8).eval(builder, one.clone());
                rb.range_check(lc[l].clone(), 4).eval(builder, one.clone());
                lin = lc[l].clone();
                // difference: lhs - rhs + d_{l-1} = 256 d_l, |d| < 2^5 (range-checked with offset)
                builder.assert_eq(lhs - rhs + din.clone(), dc[l].clone() * c(256));
                rb.range_check(dc[l].clone() + c(32), 6).eval(builder, one.clone());
                din = dc[l].clone();
            }
            builder.assert_zero(lin);
            builder.assert_zero(din);
        }
    }
}

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{p3_matrix::dense::RowMajorMatrix, AirRef};

use crate::{bytes::Prep, program::Program, F, SC};

/// Object layout of the checks of one `n_in -> n_out` payment (`records[i]` = input `i`'s
/// origin record).
#[derive(Clone, Debug)]
pub struct ChecksSpec {
    pub inputs: Vec<ObjId>,
    pub outputs: Vec<ObjId>,
    pub records: Vec<ObjId>,
    pub protocol_version: (ObjId, usize),
    pub fee: (ObjId, usize),
    pub t0: (ObjId, usize),
    pub t1: (ObjId, usize),
    pub t1v: (ObjId, usize),
}

/// Register constants and the BYTE lookups of the checks (call before `build`), for version 2
/// openings.
pub fn register_checks(p: &mut Program, s: &ChecksSpec) {
    register_checks_v(p, s, 2)
}

/// [`register_checks`] for openings of `note_version` (2 or 3). The checks themselves read the
/// same offsets in both versions.
pub fn register_checks_v(p: &mut Program, s: &ChecksSpec, note_version: u16) {
    for &o in s.inputs.iter().chain(&s.outputs) {
        for (off, bytes) in opening::constants_v(note_version) {
            p.assert_const(o, off, &bytes);
        }
        p.lookup(o, opening::AMOUNT, 8);
        p.lookup(o, opening::ASSET, 32);
    }
    for &r in &s.records {
        for (off, bytes) in record::constants() {
            p.assert_const(r, off, &bytes);
        }
        p.lookup(r, record::HEIGHT, 8);
        p.lookup(r, record::KIND, 1);
        p.lookup(s.t0.0, s.t0.1, 8);
        p.lookup(s.t1.0, s.t1.1, 8);
        p.lookup(s.t1v.0, s.t1v.1, 1);
    }
    for &i in &s.inputs {
        p.lookup(i, opening::CREATION_VERSION, 4);
        p.lookup(s.protocol_version.0, s.protocol_version.1, 4);
    }
    p.lookup(s.fee.0, s.fee.1, 8);
}

fn fe(v: i64) -> F {
    if v >= 0 { F::from_u64(v as u64) } else { -F::from_u64((-v) as u64) }
}

fn cnt(rc: &VariableRangeCheckerChip, v: i64, bits: usize) {
    if v >= 0 && v < (1 << bits) {
        rc.add_count(v as u32, bits);
    }
}

/// AIRs and traces of the checks from the program's object values.
pub fn build_checks(s: &ChecksSpec, vals: &[Vec<u8>], rc: &VariableRangeCheckerChip) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let v = |o: ObjId, off: usize, n: usize| -> Vec<u8> { vals[o as usize][off..off + n].to_vec() };
    let mut airs: Vec<AirRef<SC>> = vec![];
    let mut traces = vec![];
    // version (row per input)
    {
        let mut prep = Prep::new(2);
        let mut rows = vec![];
        let b = v(s.protocol_version.0, s.protocol_version.1, 4);
        for &i in &s.inputs {
            prep.push(&[1, i]);
            let a = v(i, opening::CREATION_VERSION, 4);
            let (d, br) = le_witness(&a, &b);
            rows.extend(a.iter().chain(&b).map(|&x| F::from_u8(x)));
            rows.extend(d.iter().map(|&x| F::from_u64(x)));
            rows.extend(br.iter().map(|&x| F::from_u64(x)));
            for &x in &d {
                cnt(rc, x as i64, 8);
            }
        }
        let prep = prep.padded();
        rows.resize(prep.height() * 16, F::ZERO);
        airs.push(Arc::new(VersionLeAir { b: s.protocol_version, prep }));
        traces.push((RowMajorMatrix::new(rows, 16), vec![]));
    }
    // maturity (row per input)
    {
        let mut prep = Prep::new(2);
        let mut rows = vec![];
        let t0 = v(s.t0.0, s.t0.1, 8);
        let t1 = v(s.t1.0, s.t1.1, 8);
        let t1v = vals[s.t1v.0 as usize][s.t1v.1];
        for &r in &s.records {
            prep.push(&[1, r]);
            let h = v(r, record::HEIGHT, 8);
            let kind = vals[r as usize][record::KIND];
            let thr: Vec<u8> = if kind == 1 { t1.clone() } else { t0.clone() };
            let (d, br) = le_witness(&h, &thr);
            rows.extend(h.iter().map(|&x| F::from_u8(x)));
            rows.push(F::from_u8(kind));
            rows.extend(t0.iter().map(|&x| F::from_u8(x)));
            rows.extend(t1.iter().map(|&x| F::from_u8(x)));
            rows.push(F::from_u8(t1v));
            // threshold columns follow the constraint `kind*t1 + (1 - kind)*t0` even for kind > 1
            for i in 0..8 {
                rows.push(F::from_u8(kind) * F::from_u8(t1[i]) + (F::ONE - F::from_u8(kind)) * F::from_u8(t0[i]));
            }
            rows.extend(d.iter().map(|&x| F::from_u64(x)));
            rows.extend(br.iter().map(|&x| F::from_u64(x)));
            for &x in &d {
                cnt(rc, x as i64, 8);
            }
        }
        let prep = prep.padded();
        rows.resize(prep.height() * MAT_WIDTH, F::ZERO);
        airs.push(Arc::new(MaturityAir { t0: s.t0, t1: s.t1, t1v: s.t1v, prep }));
        traces.push((RowMajorMatrix::new(rows, MAT_WIDTH), vec![]));
    }
    // conservation (one row)
    {
        let air = ConservationAir { inputs: s.inputs.clone(), outputs: s.outputs.clone(), fee: s.fee };
        let t = air.t();
        let n_in = s.inputs.len();
        let mut row = vec![F::ZERO; air.width()];
        let mut amounts: Vec<Vec<u8>> = vec![];
        let mut assets: Vec<Vec<u8>> = vec![];
        for &o in s.inputs.iter().chain(&s.outputs) {
            amounts.push(v(o, opening::AMOUNT, 8));
            assets.push(v(o, opening::ASSET, 32));
        }
        amounts.push(v(s.fee.0, s.fee.1, 8));
        assets.push(vec![0; 32]);
        for x in 0..t {
            for b in 0..8 {
                row[air.am(x) + b] = F::from_u8(amounts[x][b]);
            }
            if x + 1 < t {
                for b in 0..32 {
                    row[air.asset(x) + b] = F::from_u8(assets[x][b]);
                }
            }
        }
        let mut e = vec![vec![1i64; t]; t];
        for (k, &(x, y)) in air.pairs().iter().enumerate() {
            let d: i64 = (0..32).map(|b| (assets[x][b] as i64 - assets[y][b] as i64).pow(2)).sum();
            let g = air.pair_base() + 3 * k;
            row[g] = fe(d);
            row[g + 1] = if d == 0 { F::ZERO } else { fe(d).inverse() };
            row[g + 2] = F::from_bool(d == 0);
            e[x][y] = (d == 0) as i64;
            e[y][x] = (d == 0) as i64;
        }
        for x in 0..t {
            let g = air.item_base() + 24 * x;
            let (mut lin, mut din) = (0i64, 0i64);
            for l in 0..8 {
                let lhs: i64 = (0..n_in).map(|j| e[x][j] * amounts[j][7 - l] as i64).sum();
                let rhs: i64 = (n_in..t).map(|j| e[x][j] * amounts[j][7 - l] as i64).sum();
                let tl = lhs + lin;
                let (ln, lc) = (tl.rem_euclid(256), tl.div_euclid(256));
                row[g + l] = fe(ln);
                row[g + 8 + l] = fe(lc);
                cnt(rc, ln, 8);
                cnt(rc, lc, 4);
                lin = lc;
                let td = lhs - rhs + din;
                let dc = td.div_euclid(256);
                row[g + 16 + l] = fe(dc);
                cnt(rc, dc + 32, 6);
                din = dc;
            }
        }
        let w = air.width();
        airs.push(Arc::new(air));
        traces.push((RowMajorMatrix::new(row, w), vec![]));
    }
    (airs, traces)
}
