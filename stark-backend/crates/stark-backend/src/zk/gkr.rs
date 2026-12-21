//! z0 fork, ZK milestone 3.2: zero-knowledge LogUp-GKR (fractional sumcheck) component.
//!
//! Proves that the fractional sum of the leaves `sum_i p_i / q_i` is zero, revealing only masked
//! values, and returns masked claims on the leaf polynomials for the next stage (the batch
//! constraint sumcheck, M3.3).
//!
//! Layer `l` (`l = 0` the root, `l = R` the leaves) has the multilinear polynomials `P_l, Q_l` on
//! `l` variables; variable 1 is the child bit (bit 0 of the node index). For `l >= 1` the protocol
//! works with the masked polynomials
//!
//! ```text
//!   P'_l(x) = P_l(x) + V_l(x) A^P_l(x_1),   Q'_l(x) = Q_l(x) + V_l(x) A^Q_l(x_1),
//!   V_1(x) = x_1 (1 - x_1),  V_l(x) = x_2 (1 - x_2) for l >= 2,
//!   A_1 constant, A_l(x_1) = a_0 + a_1 x_1 for l >= 2,
//! ```
//!
//! which agree with `P_l, Q_l` on the hypercube; every claim the verifier ever sees is a value of a
//! masked polynomial at a point where `V_l != 0`.
//!
//! * Root step: `0 = P_0 = sum_{b in {0,1}} P'_1(b) Q'_1(1 - b)`, a 1-variable masked sumcheck of
//!   degree 4, ending in the claims `P'_1(r_0), Q'_1(1 - r_0)`. `Q_0` is never revealed (the
//!   verifier no longer checks `Q_0 != 0`; [CR] see section 13.6).
//! * Layer `l` (`1 <= l < R`): the claims on layer `l` (two for `l = 1`, four at `(b, r)` for
//!   `l >= 2`) are batched with `lambda` (and `beta`) into `c`; with `K` the (secret) mask part of
//!   the batched claims, `c - K = sum_y E(y) F(P'_{l+1}(., y), Q'_{l+1}(., y))` over `H_l`, proven by
//!   a Libra-masked sumcheck of degree 5 whose hidden offset `K` is folded into the mask
//!   (`g* = g + K / (rho 2^l)`); it ends in the four claims on layer `l + 1` at `(b, r)`.
//! * Every masked sumcheck's `g*(r)` is a linear functional of the committed mask vector; all of
//!   them are opened at the end with one batched [`LinearMaskOracle`] opening.

use p3_field::{ExtensionField, Field, PrimeCharacteristicRing};
use p3_maybe_rayon::prelude::*;
use rand::RngCore;

use super::{
    mask_vector::{LinearClaim, LinearMaskOracle, LinearMaskVerifier},
    masked_sumcheck::{interpolate_at, uniform_ext, MaskPoly},
};
use crate::{
    prover::{fractional_sumcheck_gkr::Frac, poly::evals_eq_hypercube},
    FiatShamirTranscript, StarkProtocolConfig,
};

/// Round-polynomial degree of the root step (products of two degree-2 masked columns).
pub const ROOT_DEGREE: usize = 4;
/// Round-polynomial degree of the layer sumchecks (eq x two degree-2 masked columns in round 0).
pub const LAYER_DEGREE: usize = 5;

/// All masks of one ZK-GKR proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkGkrMasks<EF> {
    /// Libra masks: `g[0]` for the root step (1 variable), `g[l]` for layer `l` (`l` variables).
    pub g: Vec<MaskPoly<EF>>,
    /// `(a_0, a_1)` of `A^P_l` and `A^Q_l` for layers `l = 1..=R` (index `l - 1`).
    pub ap: Vec<[EF; 2]>,
    pub aq: Vec<[EF; 2]>,
}

impl<EF: Field> ZkGkrMasks<EF> {
    pub fn sample<F: p3_field::PrimeField64>(num_layers: usize, rng: &mut impl RngCore) -> Self
    where
        EF: ExtensionField<F>,
    {
        let mut g = vec![MaskPoly::sample::<F>(1, ROOT_DEGREE, rng)];
        for l in 1..num_layers {
            g.push(MaskPoly::sample::<F>(l, LAYER_DEGREE, rng));
        }
        let mut a = || [uniform_ext::<F, EF>(rng), uniform_ext::<F, EF>(rng)];
        let ap = (0..num_layers).map(|_| a()).collect();
        let aq = (0..num_layers).map(|_| a()).collect();
        Self { g, ap, aq }
    }

    /// All-zero masks (unmasked control for tests).
    pub fn zero(num_layers: usize) -> Self {
        let mut g = vec![MaskPoly::zero(1, ROOT_DEGREE)];
        for l in 1..num_layers {
            g.push(MaskPoly::zero(l, LAYER_DEGREE));
        }
        Self {
            g,
            ap: vec![[EF::ZERO; 2]; num_layers],
            aq: vec![[EF::ZERO; 2]; num_layers],
        }
    }

    pub fn num_layers(&self) -> usize {
        self.ap.len()
    }

    /// The committed vector: all `g` coefficients, then `(ap_l, aq_l)` for `l = 1..=R`.
    pub fn vector(&self) -> Vec<EF> {
        let mut v: Vec<EF> = self.g.iter().flat_map(|g| g.coeffs()).collect();
        for l in 0..self.num_layers() {
            v.extend(self.ap[l]);
            v.extend(self.aq[l]);
        }
        v
    }
}

/// Offsets of the mask blocks in [`ZkGkrMasks::vector`].
fn g_offset(l: usize) -> usize {
    // g[0]: 1 + 1 * (ROOT_DEGREE + 1); g[k]: 1 + k (LAYER_DEGREE + 1)
    if l == 0 {
        return 0;
    }
    let mut off = 1 + (ROOT_DEGREE + 1);
    for k in 1..l {
        off += 1 + k * (LAYER_DEGREE + 1);
    }
    off
}

fn a_offset(num_layers: usize, layer: usize) -> usize {
    g_offset(num_layers) + 4 * (layer - 1)
}

/// Length of the mask vector for `num_layers` layers.
pub fn mask_vector_len(num_layers: usize) -> usize {
    a_offset(num_layers, 1) + 4 * num_layers
}

/// One masked sumcheck of the protocol.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ZkGkrStep<EF> {
    /// `G = sum_y g(y)`.
    pub mask_sum: EF,
    /// Round polynomials by their values at `1..=d`.
    pub round_polys: Vec<Vec<EF>>,
    /// Masked claims on the next layer (2 after the root step, 4 after a layer step).
    pub claims: Vec<EF>,
    /// `g*(r)`, proven by the mask opening.
    pub mask_eval: EF,
}

#[derive(Clone, Debug)]
pub struct ZkGkrProof<EF, C, O> {
    pub mask_commitment: C,
    pub steps: Vec<ZkGkrStep<EF>>,
    pub mask_opening: O,
}

/// What the next stage receives: masked leaf claims and their points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkGkrOutput<EF> {
    /// For `R = 1`: `[P'_1(r), Q'_1(1 - r)]` at `points = [r, 1 - r]` (1 variable).
    /// For `R >= 2`: `[P'_R(0, r), P'_R(1, r), Q'_R(0, r), Q'_R(1, r)]`, `points = [(0, r), (1, r)]`.
    pub claims: Vec<EF>,
    pub points: Vec<Vec<EF>>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ZkGkrError {
    #[error("the fractional sum of the leaves is not zero")]
    NonZeroRootSum,
    #[error("proof shape")]
    Shape,
    #[error("step {0}: final check failed")]
    FinalCheck(usize),
    #[error("mask opening: {0}")]
    MaskOpening(String),
    #[error("step {0}: rho is zero")]
    ZeroChallenge(usize),
}

/// Columns of one masked sumcheck: values on the hypercube plus, per column, the coefficient `a`
/// of the round-0 term `X (1 - X) a` (the vanishing mask of a masked column in the first variable).
struct MaskedCols<F, EF> {
    cols: Vec<Col<F, EF>>,
    quad: Vec<EF>,
}

/// A sumcheck column; a base-field one becomes an extension one at its first fold.
/// `Pairs(e, beta)` is the column `e[y >> 1]` times 1 or `beta` by the low bit of `y`.
enum Col<F, EF> {
    Base(Vec<F>),
    Ext(Vec<EF>),
    Pairs(Vec<EF>, EF),
}

impl<F: Field, EF: ExtensionField<F>> Col<F, EF> {
    fn len(&self) -> usize {
        match self {
            Col::Base(v) => v.len(),
            Col::Ext(v) => v.len(),
            Col::Pairs(e, _) => 2 * e.len(),
        }
    }

    fn at(&self, i: usize) -> EF {
        match self {
            Col::Base(v) => v[i].into(),
            Col::Ext(v) => v[i],
            Col::Pairs(e, beta) => if i & 1 == 0 { e[i >> 1] } else { *beta * e[i >> 1] },
        }
    }

    /// `(t1, t1 - t0)` of the pair `y`.
    #[inline]
    fn step(&self, y: usize) -> (EF, EF) {
        match self {
            Col::Base(v) => (v[2 * y + 1].into(), (v[2 * y + 1] - v[2 * y]).into()),
            Col::Ext(v) => (v[2 * y + 1], v[2 * y + 1] - v[2 * y]),
            Col::Pairs(e, beta) => {
                let t1 = *beta * e[y];
                (t1, t1 - e[y])
            }
        }
    }

    fn fold(&self, r: EF, shift: EF) -> Vec<EF> {
        match self {
            Col::Base(v) => v.par_chunks_exact(2).map(|t| r * (t[1] - t[0]) + t[0] + shift).collect(),
            Col::Ext(v) => v.par_chunks_exact(2).map(|t| t[0] + (t[1] - t[0]) * r + shift).collect(),
            Col::Pairs(e, beta) => e.par_iter().map(|&t0| t0 + (*beta * t0 - t0) * r + shift).collect(),
        }
    }
}

/// The leaf layer as columns of the even and odd leaves: numerators in the base field.
pub struct LeafCols<F, EF> {
    pub p: [Vec<F>; 2],
    pub q: [Vec<EF>; 2],
}

impl<F: Field, EF: ExtensionField<F>> LeafCols<F, EF> {
    pub fn half(&self) -> usize {
        self.q[0].len()
    }

    #[inline]
    fn pair(&self, y: usize) -> Frac<EF> {
        let (p, q) = (&self.p, &self.q);
        Frac::new(q[1][y] * p[0][y] + q[0][y] * p[1][y], q[0][y] * q[1][y])
    }

    /// The leaves in order.
    pub fn into_fracs(self) -> Vec<Frac<EF>> {
        let Self { p: [p0, p1], q: [q0, q1] } = self;
        (0..2 * q0.len())
            .map(|i| match i & 1 {
                0 => Frac::new(p0[i >> 1].into(), q0[i >> 1]),
                _ => Frac::new(p1[i >> 1].into(), q1[i >> 1]),
            })
            .collect()
    }
}

/// Most columns of a step (the layer step: two eq tables and four child columns).
const MAX_COLS: usize = 6;
/// Highest round degree (`LAYER_DEGREE`).
const MAX_DEG: usize = 5;

/// Values of the round polynomial at `1..=degree` (summed over the half-cube). Allocation-free:
/// the linear extension is stepped by additions (`t(x + 1) = t(x) + (t1 - t0)`) and the round-0
/// terms `x (1 - x) a` are precomputed per `x` (M3.4 perf; same values as the generic evaluator).
fn round_values<F: Field, EF: ExtensionField<F>>(
    mc: &MaskedCols<F, EF>,
    first_round: bool,
    degree: usize,
    combiner: &(impl Fn(&[EF]) -> EF + Sync),
) -> Vec<EF> {
    let m = mc.cols.len();
    assert!(m <= MAX_COLS && degree <= MAX_DEG);
    let mut quad = [[EF::ZERO; MAX_COLS]; MAX_DEG];
    if first_round {
        for x in 1..=degree {
            let xe = EF::from_usize(x);
            let c = xe * (EF::ONE - xe);
            for i in 0..m {
                quad[x - 1][i] = c * mc.quad[i];
            }
        }
    }
    let h = mc.cols[0].len();
    let sum = (0..h / 2)
        .into_par_iter()
        .map(|y| {
            let mut cur = [EF::ZERO; MAX_COLS];
            let mut diff = [EF::ZERO; MAX_COLS];
            for i in 0..m {
                (cur[i], diff[i]) = mc.cols[i].step(y);
            }
            let mut out = [EF::ZERO; MAX_DEG];
            for x in 1..=degree {
                if x > 1 {
                    for i in 0..m {
                        cur[i] += diff[i];
                    }
                }
                out[x - 1] = if first_round {
                    let mut v = cur;
                    for i in 0..m {
                        v[i] += quad[x - 1][i];
                    }
                    combiner(&v[..m])
                } else {
                    combiner(&cur[..m])
                };
            }
            out
        })
        .reduce(
            || [EF::ZERO; MAX_DEG],
            |mut a, b| {
                for k in 0..MAX_DEG {
                    a[k] += b[k];
                }
                a
            },
        );
    sum[..degree].to_vec()
}

fn fold_cols<F: Field, EF: ExtensionField<F>>(mc: &mut MaskedCols<F, EF>, first_round: bool, r: EF) {
    for (c, &a) in mc.cols.iter_mut().zip(&mc.quad) {
        let shift = if first_round { r * (EF::ONE - r) * a } else { EF::ZERO };
        *c = Col::Ext(c.fold(r, shift));
    }
}

/// Prover side of one masked sumcheck with public claim `c` and secret offset `k`
/// (`sum_y f(y) = c - k`). Returns the step, the point and the final column values.
#[allow(clippy::too_many_arguments)]
fn prove_step<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    ts: &mut TS,
    mut mc: MaskedCols<SC::F, SC::EF>,
    degree: usize,
    combiner: impl Fn(&[SC::EF]) -> SC::EF + Sync,
    k: SC::EF,
    g: &MaskPoly<SC::EF>,
    revealed: &[usize],
) -> (ZkGkrStep<SC::EF>, Vec<SC::EF>, SC::EF, SC::EF) {
    let n = g.n();
    let mask_sum = g.cube_sum();
    ts.observe_ext(mask_sum);
    let rho = ts.sample_ext();
    let delta = k * (rho * SC::EF::from_u64(1u64 << n)).inverse();
    let mut gstar = g.clone();
    gstar.a0 += delta;
    let mut r = Vec::with_capacity(n);
    let mut round_polys = Vec::with_capacity(n);
    for t in 0..n {
        let f = round_values(&mc, t == 0, degree, &combiner);
        let s: Vec<SC::EF> = (1..=degree)
            .map(|x| f[x - 1] + rho * gstar.round_value(t, &r, SC::EF::from_usize(x)))
            .collect();
        for &v in &s {
            ts.observe_ext(v);
        }
        round_polys.push(s);
        let rt = ts.sample_ext();
        fold_cols(&mut mc, t == 0, rt);
        r.push(rt);
    }
    let claims: Vec<SC::EF> = revealed.iter().map(|&i| mc.cols[i].at(0)).collect();
    let mask_eval = gstar.eval(&r);
    for &v in &claims {
        ts.observe_ext(v);
    }
    ts.observe_ext(mask_eval);
    (
        ZkGkrStep {
            mask_sum,
            round_polys,
            claims,
            mask_eval,
        },
        r,
        rho,
        delta,
    )
}

/// Verifier side of one step; returns `(r, rho)` after the round checks and the final check
/// `combiner(public, claims) + rho g*(r) = s(r)`.
#[allow(clippy::too_many_arguments)]
fn verify_step<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    ts: &mut TS,
    step: &ZkGkrStep<SC::EF>,
    idx: usize,
    n: usize,
    degree: usize,
    num_claims: usize,
    claim: SC::EF,
    final_value: impl Fn(&[SC::EF], &[SC::EF]) -> SC::EF,
) -> Result<(Vec<SC::EF>, SC::EF), ZkGkrError> {
    if step.round_polys.len() != n
        || step.round_polys.iter().any(|s| s.len() != degree)
        || step.claims.len() != num_claims
    {
        return Err(ZkGkrError::Shape);
    }
    ts.observe_ext(step.mask_sum);
    let rho = ts.sample_ext();
    let mut running = claim + rho * step.mask_sum;
    let mut r = Vec::with_capacity(n);
    for s in &step.round_polys {
        let s0 = running - s[0];
        for &v in s {
            ts.observe_ext(v);
        }
        let rt = ts.sample_ext();
        running = interpolate_at(s0, s, rt);
        r.push(rt);
    }
    for &v in &step.claims {
        ts.observe_ext(v);
    }
    ts.observe_ext(step.mask_eval);
    if final_value(&r, &step.claims) + rho * step.mask_eval != running {
        return Err(ZkGkrError::FinalCheck(idx));
    }
    Ok((r, rho))
}

/// Weights of `g*_step(r) = g_step(r) + delta` on the mask vector, where `delta` is the linear
/// functional of the `A` block of `layer` with coefficients `a_coeffs` (on `ap0, ap1, aq0, aq1`).
fn functional<EF: Field>(
    num_layers: usize,
    step: usize,
    degree: usize,
    r: &[EF],
    a: Option<(usize, [EF; 4])>,
) -> Vec<EF> {
    let mut w = vec![EF::ZERO; mask_vector_len(num_layers)];
    let gw = MaskPoly::<EF>::eval_weights(r.len(), degree, r);
    let off = g_offset(step);
    w[off..off + gw.len()].copy_from_slice(&gw);
    if let Some((layer, coeffs)) = a {
        let ao = a_offset(num_layers, layer);
        for (i, c) in coeffs.into_iter().enumerate() {
            w[ao + i] += c;
        }
    }
    w
}

/// The fraction tree: `layers[l]` holds the `2^l` nodes of layer `l`, the leaves last. Each step
/// takes the layer it reads, so a layer is freed once used.
struct FracTree<F, EF> {
    layers: Vec<Vec<Frac<EF>>>,
    /// The leaves as columns, when given that way. The leaf entry of `layers` and those of the
    /// lowest layers are then empty: they are summed from the leaves when their step comes.
    leaf_cols: Option<LeafCols<F, EF>>,
}

/// Layers above the leaves left to be summed from the leaves when used.
const LAZY_LAYERS: usize = 2;

impl<F: Field, EF: ExtensionField<F>> FracTree<F, EF> {
    fn root(&self) -> Frac<EF> {
        self.layers[0][0]
    }

    fn leaf_layer(&self) -> usize {
        self.layers.len() - 1
    }

    /// Node `i` of `layer`, summed from the leaf columns.
    fn node_from_leaves(&self, layer: usize, i: usize) -> Frac<EF> {
        let leaves = self.leaf_cols.as_ref().unwrap();
        let s = 1usize << (self.leaf_layer() - layer - 1);
        (i * s..(i + 1) * s).map(|y| leaves.pair(y)).reduce(|a, b| a + b).unwrap()
    }

    fn take(&mut self, layer: usize) -> Vec<Frac<EF>> {
        if self.leaf_cols.is_some() && self.layers[layer].is_empty() {
            if layer == self.leaf_layer() {
                return self.leaf_cols.take().unwrap().into_fracs();
            }
            return (0..1usize << layer).into_par_iter().map(|i| self.node_from_leaves(layer, i)).collect();
        }
        std::mem::take(&mut self.layers[layer])
    }

    /// The columns `[p, p, q, q]` of the even and odd entries of `layer`, which is freed.
    fn take_cols(&mut self, layer: usize) -> [Col<F, EF>; 4] {
        if self.leaf_cols.is_some() && self.layers[layer].is_empty() {
            if layer == self.leaf_layer() {
                let LeafCols { p: [p0, p1], q: [q0, q1] } = self.leaf_cols.take().unwrap();
                return [Col::Base(p0), Col::Base(p1), Col::Ext(q0), Col::Ext(q1)];
            }
            let half = 1usize << (layer - 1);
            let mut cols: [Vec<EF>; 4] = std::array::from_fn(|_| EF::zero_vec(half));
            let [p0, p1, q0, q1] = &mut cols;
            p0.par_iter_mut().zip(p1.par_iter_mut()).zip(q0.par_iter_mut()).zip(q1.par_iter_mut()).enumerate().for_each(
                |(y, (((p0, p1), q0), q1))| {
                    let (e, o) = (self.node_from_leaves(layer, 2 * y), self.node_from_leaves(layer, 2 * y + 1));
                    (*p0, *p1, *q0, *q1) = (e.p, o.p, e.q, o.q);
                },
            );
            return cols.map(Col::Ext);
        }
        let child = std::mem::take(&mut self.layers[layer]);
        let half = child.len() / 2;
        let col_p = |b: usize| Col::Ext((0..half).into_par_iter().map(|y| child[2 * y + b].p).collect());
        let col_q = |b: usize| Col::Ext((0..half).into_par_iter().map(|y| child[2 * y + b].q).collect());
        [col_p(0), col_p(1), col_q(0), col_q(1)]
    }
}

fn build_tree<F: Field, EF: ExtensionField<F>>(leaves: Vec<Frac<EF>>) -> FracTree<F, EF> {
    let r = leaves.len().trailing_zeros() as usize;
    let mut layers = vec![leaves];
    for _ in 0..r {
        let hi = layers.last().unwrap();
        let lo = (0..hi.len() / 2).into_par_iter().map(|i| hi[2 * i] + hi[2 * i + 1]).collect();
        layers.push(lo);
    }
    layers.reverse();
    FracTree { layers, leaf_cols: None }
}

/// The tree over the leaf columns, keeping neither the leaves nor the lowest layers.
fn build_tree_from_cols<F: Field, EF: ExtensionField<F>>(cols: LeafCols<F, EF>) -> FracTree<F, EF> {
    let leaf = 1 + cols.half().trailing_zeros() as usize;
    // the lowest layer kept; layer 1 at least, which the root step reads
    let low = leaf.saturating_sub(1 + LAZY_LAYERS).max(1).min(leaf - 1);
    let mut tree = FracTree { layers: vec![Vec::new(); leaf + 1], leaf_cols: Some(cols) };
    let base: Vec<Frac<EF>> = (0..1usize << low).into_par_iter().map(|i| tree.node_from_leaves(low, i)).collect();
    for (l, layer) in build_tree::<F, EF>(base).layers.into_iter().enumerate() {
        tree.layers[l] = layer;
    }
    tree
}

/// Batched claim, its secret-offset coefficients on `(ap0, ap1, aq0, aq1)` of the claimed layer,
/// and the claim points, for the layer-`l` step (`l >= 1`).
fn layer_claim<EF: Field>(
    l: usize,
    prev_r: &[EF],
    claims: &[EF],
    lambda: EF,
    beta: EF,
) -> (EF, [EF; 4], Vec<Vec<EF>>) {
    if l == 1 {
        let z = prev_r[0];
        let v = z * (EF::ONE - z);
        (
            claims[0] + lambda * claims[1],
            [v, EF::ZERO, lambda * v, EF::ZERO],
            vec![vec![z], vec![EF::ONE - z]],
        )
    } else {
        let v = prev_r[0] * (EF::ONE - prev_r[0]);
        let one_b = EF::ONE + beta;
        let mut p0 = vec![EF::ZERO];
        p0.extend_from_slice(prev_r);
        let mut p1 = vec![EF::ONE];
        p1.extend_from_slice(prev_r);
        (
            claims[0] + lambda * claims[2] + beta * (claims[1] + lambda * claims[3]),
            [v * one_b, v * beta, v * lambda * one_b, v * lambda * beta],
            vec![p0, p1],
        )
    }
}

/// Prover. `leaves.len() = 2^R` with `R >= 1`.
#[allow(clippy::type_complexity)]
pub fn prove_zk_gkr<SC, TS, O>(
    ts: &mut TS,
    oracle: &mut O,
    masks: &ZkGkrMasks<SC::EF>,
    leaves: &[Frac<SC::EF>],
) -> Result<(ZkGkrProof<SC::EF, O::Commitment, O::Opening>, ZkGkrOutput<SC::EF>), ZkGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
    O: LinearMaskOracle<SC>,
{
    let num_layers = leaves.len().trailing_zeros() as usize;
    assert!(num_layers >= 1 && leaves.len() == 1 << num_layers);
    assert_eq!(masks.num_layers(), num_layers);
    let tree = build_tree::<SC::F, _>(leaves.to_vec());
    if tree.root().p != SC::EF::ZERO {
        return Err(ZkGkrError::NonZeroRootSum);
    }
    let mask_commitment = oracle.commit(ts, &masks.vector());
    let (steps, functionals, output) = prove_zk_gkr_steps_on_tree::<SC, TS>(ts, masks, tree);
    let mask_opening = oracle.open(ts, &functionals);
    Ok((
        ZkGkrProof {
            mask_commitment,
            steps,
            mask_opening,
        },
        output,
    ))
}

/// The ZK-GKR steps alone, for callers that commit the mask vector themselves (the masks of
/// [`ZkGkrMasks::vector`] must sit at offset 0 of the committed vector) and open all functionals
/// of a proof at once (feature `zk`, M3.4). Returns the steps, the mask-vector functionals
/// `g*_step(r)` (offset 0) and the leaf claims.
#[allow(clippy::type_complexity)]
pub fn prove_zk_gkr_steps<SC, TS>(
    ts: &mut TS,
    masks: &ZkGkrMasks<SC::EF>,
    leaves: &[Frac<SC::EF>],
) -> Result<(Vec<ZkGkrStep<SC::EF>>, Vec<LinearClaim<SC::EF>>, ZkGkrOutput<SC::EF>), ZkGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    prove_zk_gkr_steps_owned::<SC, TS>(ts, masks, leaves.to_vec())
}

/// [`prove_zk_gkr_steps`] on owned leaves, freed as soon as the leaf step has read them.
#[allow(clippy::type_complexity)]
pub fn prove_zk_gkr_steps_owned<SC, TS>(
    ts: &mut TS,
    masks: &ZkGkrMasks<SC::EF>,
    leaves: Vec<Frac<SC::EF>>,
) -> Result<(Vec<ZkGkrStep<SC::EF>>, Vec<LinearClaim<SC::EF>>, ZkGkrOutput<SC::EF>), ZkGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    let num_layers = leaves.len().trailing_zeros() as usize;
    assert!(num_layers >= 1 && leaves.len() == 1 << num_layers);
    assert_eq!(masks.num_layers(), num_layers);
    let tree = build_tree::<SC::F, _>(leaves);
    if tree.root().p != SC::EF::ZERO {
        return Err(ZkGkrError::NonZeroRootSum);
    }
    Ok(prove_zk_gkr_steps_on_tree::<SC, TS>(ts, masks, tree))
}

/// [`prove_zk_gkr_steps_owned`] on the leaf layer given as columns of the even and odd leaves
/// (`cols.p[b][y]` the numerator of leaf `2 y + b`): the leaf step reads them as they are, with no
/// second copy of the leaves.
#[allow(clippy::type_complexity)]
pub fn prove_zk_gkr_steps_cols<SC, TS>(
    ts: &mut TS,
    masks: &ZkGkrMasks<SC::EF>,
    cols: LeafCols<SC::F, SC::EF>,
) -> Result<(Vec<ZkGkrStep<SC::EF>>, Vec<LinearClaim<SC::EF>>, ZkGkrOutput<SC::EF>), ZkGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    let half = cols.half();
    assert!(half >= 1 && half.is_power_of_two() && cols.p.iter().all(|c| c.len() == half) && cols.q[1].len() == half);
    let num_layers = 1 + half.trailing_zeros() as usize;
    assert_eq!(masks.num_layers(), num_layers);
    let tree = build_tree_from_cols(cols);
    if tree.root().p != SC::EF::ZERO {
        return Err(ZkGkrError::NonZeroRootSum);
    }
    Ok(prove_zk_gkr_steps_on_tree::<SC, TS>(ts, masks, tree))
}

/// Offset in [`ZkGkrMasks::vector`] of the leaf-layer masks `(ap_R0, ap_R1, aq_R0, aq_R1)`.
pub fn leaf_mask_offset(num_layers: usize) -> usize {
    a_offset(num_layers, num_layers)
}

#[allow(clippy::type_complexity)]
fn prove_zk_gkr_steps_on_tree<SC, TS>(
    ts: &mut TS,
    masks: &ZkGkrMasks<SC::EF>,
    mut tree: FracTree<SC::F, SC::EF>,
) -> (Vec<ZkGkrStep<SC::EF>>, Vec<LinearClaim<SC::EF>>, ZkGkrOutput<SC::EF>)
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    let num_layers = masks.num_layers();
    let mut steps = Vec::with_capacity(num_layers);
    let mut functionals = Vec::with_capacity(num_layers);

    // Root step: 0 = sum_b P'_1(b) Q'_1(1 - b).
    let l1 = tree.take(1);
    let mc = MaskedCols {
        cols: vec![Col::Ext(vec![l1[0].p, l1[1].p]), Col::Ext(vec![l1[1].q, l1[0].q])],
        quad: vec![masks.ap[0][0], masks.aq[0][0]],
    };
    let (step, r0, _rho, _) = prove_step::<SC, TS>(
        ts,
        mc,
        ROOT_DEGREE,
        |c: &[SC::EF]| c[0] * c[1],
        SC::EF::ZERO,
        &masks.g[0],
        &[0, 1],
    );
    functionals.push(LinearClaim {
        weights: functional(num_layers, 0, ROOT_DEGREE, &r0, None),
        value: step.mask_eval,
    });
    let mut claims = step.claims.clone();
    steps.push(step);
    let mut prev_r = r0;

    for l in 1..num_layers {
        let lambda: SC::EF = ts.sample_ext();
        let beta: SC::EF = if l >= 2 { ts.sample_ext() } else { SC::EF::ZERO };
        let (_c, k_coeffs, points) = layer_claim(l, &prev_r, &claims, lambda, beta);
        let (ap, aq) = (masks.ap[l - 1], masks.aq[l - 1]);
        let k = k_coeffs[0] * ap[0] + k_coeffs[1] * ap[1] + k_coeffs[2] * aq[0] + k_coeffs[3] * aq[1];
        let fracs = tree.take_cols(l + 1);
        debug_assert_eq!(fracs[0].len(), 1usize << l);
        // Above layer 1 both eq tables are the same one: one column serves both.
        let mut cols = if l == 1 {
            vec![Col::Ext(evals_eq_hypercube(&points[0])), Col::Ext(evals_eq_hypercube(&points[1]))]
        } else {
            // eq((0, r), y) + beta eq((1, r), y) = eq(r, y >> 1) * (1 or beta by the low bit).
            vec![Col::Pairs(evals_eq_hypercube(&prev_r), beta)]
        };
        let o = cols.len();
        cols.extend(fracs);
        let (cap, caq) = (masks.ap[l], masks.aq[l]);
        let mut quad = vec![SC::EF::ZERO; o];
        quad.extend([cap[0], cap[0] + cap[1], caq[0], caq[0] + caq[1]]);
        let mc = MaskedCols { cols, quad };
        let comb = move |c: &[SC::EF]| {
            let (e_p, e_q, f) = (c[0], c[o - 1], &c[o..]);
            e_p * (f[0] * f[3] + f[1] * f[2]) + lambda * e_q * (f[2] * f[3])
        };
        let (step, r, rho, _) =
            prove_step::<SC, TS>(ts, mc, LAYER_DEGREE, comb, k, &masks.g[l], &[o, o + 1, o + 2, o + 3]);
        let scale = (rho * SC::EF::from_u64(1u64 << l)).inverse();
        functionals.push(LinearClaim {
            weights: functional(num_layers, l, LAYER_DEGREE, &r, Some((l, k_coeffs.map(|x| x * scale)))),
            value: step.mask_eval,
        });
        claims = step.claims.clone();
        steps.push(step);
        prev_r = r;
    }
    let output = output_of(num_layers, &prev_r, &claims);
    (steps, functionals, output)
}

fn output_of<EF: Field>(num_layers: usize, r: &[EF], claims: &[EF]) -> ZkGkrOutput<EF> {
    let points = if num_layers == 1 {
        vec![vec![r[0]], vec![EF::ONE - r[0]]]
    } else {
        let mut p0 = vec![EF::ZERO];
        p0.extend_from_slice(r);
        let mut p1 = vec![EF::ONE];
        p1.extend_from_slice(r);
        vec![p0, p1]
    };
    ZkGkrOutput {
        claims: claims.to_vec(),
        points,
    }
}

/// Verifier for `num_layers = R` (the leaf count `2^R` is public).
pub fn verify_zk_gkr<SC, TS, V>(
    ts: &mut TS,
    oracle: &V,
    num_layers: usize,
    proof: &ZkGkrProof<SC::EF, V::Commitment, V::Opening>,
) -> Result<ZkGkrOutput<SC::EF>, ZkGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
    V: LinearMaskVerifier<SC>,
{
    if num_layers == 0 || proof.steps.len() != num_layers {
        return Err(ZkGkrError::Shape);
    }
    oracle.observe(ts, &proof.mask_commitment);
    let (functionals, output) = verify_zk_gkr_steps::<SC, TS>(ts, num_layers, &proof.steps)?;
    oracle
        .verify(ts, &proof.mask_commitment, &functionals, &proof.mask_opening)
        .map_err(ZkGkrError::MaskOpening)?;
    Ok(output)
}

/// Verifier of the steps alone (counterpart of [`prove_zk_gkr_steps`]): the caller observes the
/// mask commitment before and verifies the returned functionals (offset 0) with all others.
#[allow(clippy::type_complexity)]
pub fn verify_zk_gkr_steps<SC, TS>(
    ts: &mut TS,
    num_layers: usize,
    steps: &[ZkGkrStep<SC::EF>],
) -> Result<(Vec<LinearClaim<SC::EF>>, ZkGkrOutput<SC::EF>), ZkGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    if num_layers == 0 || steps.len() != num_layers {
        return Err(ZkGkrError::Shape);
    }
    let mut functionals = Vec::with_capacity(num_layers);
    let s0 = &steps[0];
    let (r0, _) = verify_step::<SC, TS>(ts, s0, 0, 1, ROOT_DEGREE, 2, SC::EF::ZERO, |_, c| c[0] * c[1])?;
    functionals.push(LinearClaim {
        weights: functional(num_layers, 0, ROOT_DEGREE, &r0, None),
        value: s0.mask_eval,
    });
    let mut claims = s0.claims.clone();
    let mut prev_r = r0;
    for l in 1..num_layers {
        let lambda: SC::EF = ts.sample_ext();
        let beta: SC::EF = if l >= 2 { ts.sample_ext() } else { SC::EF::ZERO };
        let (c, k_coeffs, points) = layer_claim(l, &prev_r, &claims, lambda, beta);
        let step = &steps[l];
        let final_value = |r: &[SC::EF], cl: &[SC::EF]| {
            let eq = |pt: &[SC::EF]| -> SC::EF {
                pt.iter()
                    .zip(r)
                    .map(|(&a, &b)| a * b + (SC::EF::ONE - a) * (SC::EF::ONE - b))
                    .product()
            };
            let (e_p, e_q) = if l == 1 {
                (eq(&points[0]), eq(&points[1]))
            } else {
                let e = eq(&points[0]) + beta * eq(&points[1]);
                (e, e)
            };
            e_p * (cl[0] * cl[3] + cl[1] * cl[2]) + lambda * e_q * (cl[2] * cl[3])
        };
        let (r, rho) = verify_step::<SC, TS>(ts, step, l, l, LAYER_DEGREE, 4, c, final_value)?;
        let scale = (rho * SC::EF::from_u64(1u64 << l)).try_inverse().ok_or(ZkGkrError::ZeroChallenge(l))?;
        functionals.push(LinearClaim {
            weights: functional(num_layers, l, LAYER_DEGREE, &r, Some((l, k_coeffs.map(|x| x * scale)))),
            value: step.mask_eval,
        });
        claims = step.claims.clone();
        prev_r = r;
    }
    Ok((functionals, output_of(num_layers, &prev_r, &claims)))
}
