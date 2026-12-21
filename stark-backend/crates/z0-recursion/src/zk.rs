//! The zero-knowledge layer of the inner proof (engine feature `zk`): the transcript positions of
//! its messages, a replay of its native checks, and its arithmetic as program gates.
//!
//! What the native `zk::protocol::ZkVerifier` adds to a proof without the layer:
//! * ZK-GKR replaces GKR: one masked sumcheck per layer (the root step of degree 4, layer steps of
//!   degree 5), each with a mask sum, its `rho`, the round polynomials, the next claims and the
//!   mask evaluation; `mu_x` then folds the four leaf claims to `p(xi)`, `q(xi)`;
//! * the batch sumcheck adds `rho_b S` to its claim and `rho_b g*(r)` to the final evaluation, and
//!   its univariate round has degree `(d + 1)(2^l - 1) + d D_EF` (the column claims are blinded
//!   by `Z_D(r_0) B_t(r_0)`);
//! * the stacked reduction adds `sum_k gamma^(k+1) v_k + rho_s G` to its claim and, to its final
//!   sum, the mask term `sum_c W_c(u) M_c(u)` (the mask functionals of all masked sumchecks and
//!   the blinding offsets of the column claims, as weights on the mask columns) and
//!   `rho_s (R_1(u) eq(u, zeta_1) + R_2(u) eq(u, zeta_2))`.
//!
//! The mask table and the `R` columns are extra stacked columns of the common main commitment,
//! after rows reserved at the end of every trace column ([`zk_common_layout`]). WHIR needs nothing
//! new besides the salted leaves.
//!
//! In the circuit all of it is gates of the stacked reduction's final program ([`gkr_program`],
//! [`stack_terms`]) and one product in the batch program. [`BatchClaimAir`](crate::batch::BatchClaimAir)
//! and [`StackClaimAir`](crate::stack::StackClaimAir) exchange `p(xi)`, `q(xi)` and their claim
//! offsets with that program on its output bus, under the prefix [`ZK_PREFIX`].

use openvm_stark_backend::{
    p3_field::{Field, PrimeCharacteristicRing, TwoAdicField},
    zk::{
        gkr::{leaf_mask_offset, mask_vector_len, LAYER_DEGREE, ROOT_DEGREE},
        masked_sumcheck::interpolate_at,
    },
    SystemParams,
};
use p3_baby_bear::BabyBear;

use crate::{
    batch::{BatchLayout, TraceShape},
    ef10::{self, Ef10, D},
    keccak::{bits_term, BitClaim, KeccakGeometry, KeccakSection},
    program::{Node, Program},
    stack_final::eq_uni,
};

/// First element of the messages between the claim AIRs and the program; the second is 0 for
/// `p(xi)`, 1 for `q(xi)`, 2 for the batch claim offset, 3 for the stacked one.
pub const ZK_PREFIX: u32 = 0x7a6b;

/// Public geometry of the mask vector (the native `ZkLayout`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkGeometry {
    pub l_skip: usize,
    pub n_stack: usize,
    /// ZK-GKR layers `l_skip + n_logup`.
    pub gkr_layers: usize,
    pub num_traces: usize,
    pub n_max: usize,
    pub constraint_deg: usize,
    /// Base coefficients per blinder.
    pub blind_deg: usize,
    /// Per column claim, in the stacked reduction's order: whether its rotation is claimed.
    pub claim_rots: Vec<bool>,
    pub log_len: usize,
    /// Rows reserved at the end of every trace column of the common main.
    pub reserve_rows: usize,
    /// The Keccak GKR, for keys with linked AIRs present in the proof.
    pub keccak: Option<KeccakGeometry>,
    pad: usize,
}

impl ZkGeometry {
    /// `traces` in the native sorted order; `n_logup` as the batch shape has it.
    pub fn new(params: &SystemParams, max_constraint_degree: usize, traces: &[TraceShape], n_logup: usize) -> Self {
        let l_skip = params.l_skip;
        assert!(traces.iter().any(|t| t.interactions > 0), "a proof without interactions has no ZK-GKR");
        let shared = cfg!(feature = "shared-preprocessed");
        let mut claim_rots: Vec<bool> = traces.iter().flat_map(|t| t.rot[0].iter().copied()).collect();
        if shared {
            for t in traces.iter().filter(|t| t.has_preprocessed) {
                claim_rots.extend(&t.rot[1]);
            }
        }
        for t in traces {
            let skip = 1 + usize::from(shared && t.has_preprocessed);
            claim_rots.extend(t.rot[skip..].iter().flatten());
        }
        let mut g = Self {
            l_skip,
            n_stack: params.n_stack,
            gkr_layers: l_skip + n_logup,
            num_traces: traces.len(),
            n_max: traces.iter().map(|t| t.n.max(0) as usize).max().unwrap_or(0),
            constraint_deg: max_constraint_degree,
            blind_deg: D,
            claim_rots,
            log_len: 0,
            reserve_rows: 0,
            keccak: None,
            pad: 0,
        };
        let q0 = params.whir.rounds.first().map_or(0, |r| r.num_queries);
        g.pad = (q0 << params.whir.k) + 64;
        g.log_len = (g.len() + g.pad).next_power_of_two().trailing_zeros() as usize;
        let full = ((q0 << params.whir.k) + 2).div_ceil(1 << l_skip) << l_skip;
        g.reserve_rows = full.min(g.stacked_height() / 2).max(1 << l_skip);
        g
    }

    /// The geometry with the Keccak GKR of the linked traces (`None`: no linked AIR present).
    pub fn with_keccak(mut self, keccak: Option<KeccakGeometry>) -> Self {
        assert!(keccak.as_ref().is_none_or(|k| k.per_col > 0), "Keccak GKR shape");
        self.keccak = keccak;
        self.log_len = (self.len() + self.pad).next_power_of_two().trailing_zeros() as usize;
        self
    }

    pub fn num_claims(&self) -> usize {
        self.claim_rots.len()
    }

    /// Start of the Keccak GKR's segment of the mask vector.
    pub fn keccak_offset(&self) -> usize {
        self.blind_offset() + 2 * self.num_claims()
    }

    /// Stacked columns of Keccak bits, the first ZK columns.
    pub fn bit_cols(&self) -> usize {
        self.keccak.as_ref().map_or(0, |k| k.cols)
    }

    pub fn air_offset(&self) -> usize {
        mask_vector_len(self.gkr_layers)
    }

    pub fn batch_offset(&self) -> usize {
        self.air_offset() + 2 * self.num_traces
    }

    pub fn batch_deg(&self) -> usize {
        self.constraint_deg + 1
    }

    /// Degree of the blinded univariate round of the batch sumcheck.
    pub fn batch_d0(&self) -> usize {
        (self.constraint_deg + 1) * ((1 << self.l_skip) - 1) + self.constraint_deg * self.blind_deg
    }

    pub fn blind_offset(&self) -> usize {
        self.batch_offset() + 1 + self.batch_d0() + 1 + self.n_max * (self.batch_deg() + 1)
    }

    /// Structured cells of the mask vector.
    pub fn len(&self) -> usize {
        self.keccak_offset() + self.keccak.as_ref().map_or(0, |k| k.mask_len)
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn table_len(&self) -> usize {
        1 << self.log_len
    }

    pub fn stacked_height(&self) -> usize {
        1 << (self.l_skip + self.n_stack)
    }

    pub fn mask_cols(&self) -> usize {
        (self.blind_deg * self.table_len()).div_ceil(self.stacked_height())
    }

    /// Keccak bit columns, mask columns, `R_1`, `R_2` and `R_w`.
    pub fn zk_cols(&self) -> usize {
        self.bit_cols() + self.mask_cols() + 3
    }

    /// Rows of a mask column that can be nonzero.
    pub fn mask_region(&self) -> usize {
        (self.blind_deg * self.table_len()).next_power_of_two().min(self.stacked_height()).max(1 << self.l_skip)
    }

    /// The mask cell of the blinder of claim `claim` (`rot`: of its rotation).
    pub fn blinder_cell(&self, claim: usize, rot: bool) -> usize {
        self.blind_offset() + 2 * claim + usize::from(rot)
    }

    /// Panics unless this geometry is the native one: the circuit copies `ZkLayout`, so a later
    /// change on either side is caught when the circuit is built.
    #[cfg(feature = "zk-inner")]
    pub fn check_native(&self, native: &openvm_stark_backend::zk::protocol::ZkLayout) {
        let ours = (self.l_skip, self.n_stack, self.gkr_layers, self.num_traces, self.n_max, self.constraint_deg, self.blind_deg);
        let theirs = (native.l_skip, native.n_stack, native.gkr_layers, native.num_traces, native.n_max, native.constraint_deg, native.blind_deg);
        assert_eq!(ours, theirs, "ZK layout parameters");
        assert_eq!(self.num_claims(), native.num_claims, "ZK claims");
        assert_eq!((self.log_len, self.reserve_rows), (native.log_len, native.reserve_rows), "mask table length, reserved rows");
        assert_eq!(
            (self.air_offset(), self.batch_offset(), self.blind_offset(), self.len()),
            (native.air_offset(), native.batch_offset(), native.blind_offset(), native.len()),
            "mask vector offsets"
        );
        assert_eq!((self.mask_cols(), self.zk_cols(), self.mask_region()), (native.mask_cols(), native.zk_cols(), native.mask_region()), "ZK columns");
        for claim in 0..self.num_claims() {
            for rot in [false, true] {
                assert_eq!(self.blinder_cell(claim, rot), native.blinder_cell(claim, rot), "blinder cell of claim {claim}");
            }
        }
        assert_eq!(self.keccak_offset(), native.keccak_offset(), "Keccak mask segment");
        assert_eq!(self.keccak, native.keccak.as_ref().map(KeccakGeometry::from_native), "Keccak GKR layout");
    }
}

/// Offset of the mask polynomial of ZK-GKR step `l` in the mask vector.
fn g_offset(l: usize) -> usize {
    if l == 0 {
        return 0;
    }
    (1..l).fold(1 + ROOT_DEGREE + 1, |off, k| off + 1 + k * (LAYER_DEGREE + 1))
}

/// Offset of the `A` masks of layer `layer >= 1`.
fn a_offset(layers: usize, layer: usize) -> usize {
    g_offset(layers) + 4 * (layer - 1)
}

/// One slice of a stacked column: matrix, column, stacked column, first row, log height.
pub type Slice = (usize, usize, usize, usize, usize);

/// The common main commitment under the layer, as the native `StackedLayout::new_zk`: a column
/// takes trace slices up to `reserve_rows` rows below its top, and the `extra_cols` ZK columns
/// follow the trace columns. `sorted`: `(width, log_height)` per trace, by decreasing height.
/// Returns the width and the slices.
pub fn zk_common_layout(l_skip: usize, log_stacked_height: usize, sorted: &[(usize, usize)], extra_cols: usize, reserve_rows: usize) -> (usize, Vec<Slice>) {
    let cap = (1usize << log_stacked_height).saturating_sub(reserve_rows.max(1 << l_skip));
    let mut slices = Vec::new();
    let (mut col_idx, mut row_idx) = (0, 0);
    for (mat, &(width, log_height)) in sorted.iter().enumerate() {
        if width == 0 {
            continue;
        }
        let slice_len = 1usize << log_height.max(l_skip);
        assert!(slice_len <= cap, "a trace of the full stacked height does not fit the ZK layout");
        for j in 0..width {
            if row_idx + slice_len > cap {
                col_idx += 1;
                row_idx = 0;
            }
            slices.push((mat, j, col_idx, row_idx, log_height));
            row_idx += slice_len;
        }
    }
    (col_idx + usize::from(row_idx != 0) + extra_cols, slices)
}

/// Transcript positions of one ZK-GKR step.
#[derive(Clone, Debug)]
pub struct ZkStep {
    pub t_lambda: Option<usize>,
    pub t_beta: Option<usize>,
    pub t_mask_sum: usize,
    pub t_rho: usize,
    /// Per round: the first evaluation (`s(1)`, the others follow) and the challenge.
    pub rounds: Vec<(usize, usize)>,
    pub degree: usize,
    pub t_claims: usize,
    pub num_claims: usize,
    pub t_eval: usize,
}

/// Transcript positions of ZK-GKR, after `alpha`, `beta`.
#[derive(Clone, Debug)]
pub struct ZkGkrLayout {
    pub steps: Vec<ZkStep>,
    pub t_mu_x: usize,
    pub end: usize,
}

impl ZkGkrLayout {
    pub fn new(start: usize, layers: usize) -> Self {
        assert!(layers >= 2, "ZK-GKR has at least two layers");
        let mut at = start;
        let mut take = |n: usize| {
            at += n * D;
            at - n * D
        };
        let mut steps = Vec::with_capacity(layers);
        for l in 0..layers {
            let t_lambda = (l >= 1).then(|| take(1));
            let t_beta = (l >= 2).then(|| take(1));
            let t_mask_sum = take(1);
            let t_rho = take(1);
            let (n, degree, num_claims) = if l == 0 { (1, ROOT_DEGREE, 2) } else { (l, LAYER_DEGREE, 4) };
            let rounds = (0..n).map(|_| (take(degree), take(1))).collect();
            let t_claims = take(num_claims);
            let t_eval = take(1);
            steps.push(ZkStep { t_lambda, t_beta, t_mask_sum, t_rho, rounds, degree, t_claims, num_claims, t_eval });
        }
        let t_mu_x = take(1);
        Self { steps, t_mu_x, end: at }
    }

    /// Positions of `xi = (mu_x, r)`, `r` the last step's challenges.
    pub fn t_xi(&self) -> Vec<usize> {
        core::iter::once(self.t_mu_x).chain(self.steps.last().unwrap().rounds.iter().map(|&(_, t)| t)).collect()
    }

    /// Positions of the sampled elements.
    pub fn samples(&self) -> Vec<usize> {
        let mut out = Vec::new();
        for s in &self.steps {
            out.extend(s.t_lambda);
            out.extend(s.t_beta);
            out.push(s.t_rho);
            out.extend(s.rounds.iter().map(|&(_, t)| t));
        }
        out.push(self.t_mu_x);
        out
    }
}

/// The batch-constraint messages of the layer.
#[derive(Clone, Debug)]
pub struct BatchZk {
    pub geo: ZkGeometry,
    pub gkr: ZkGkrLayout,
    /// `S` and `rho_b`, after `mu`.
    pub t_mask_sum: usize,
    pub t_rho: usize,
    /// `g*(r)`, after the column openings.
    pub t_mask_eval: usize,
}

impl BatchZk {
    /// Positions of the mask evaluations `v_k` that the stacked reduction batches with `gamma`.
    pub fn t_values(&self) -> Vec<usize> {
        self.gkr.steps.iter().map(|s| s.t_eval).chain([self.t_mask_eval]).collect()
    }
}

/// The stacked-reduction messages of the layer, between `lambda` and the univariate round.
#[derive(Clone, Debug)]
pub struct StackZk {
    /// The Keccak GKR, for proofs with linked traces; it comes first.
    pub keccak: Option<KeccakSection>,
    pub t_gamma: usize,
    pub t_zeta: [Vec<usize>; 2],
    pub t_mask_sum: usize,
    pub t_rho: usize,
}

impl StackZk {
    /// The messages that end where the univariate coefficients start.
    pub fn before(t_coeffs: usize, n_stack: usize) -> Self {
        let t_rho = t_coeffs - D;
        let t_mask_sum = t_rho - D;
        let zeta_start = t_mask_sum - 2 * (n_stack + 1) * D;
        let zeta = |i: usize| (0..=n_stack).map(|j| zeta_start + (i * (n_stack + 1) + j) * D).collect();
        Self { keccak: None, t_gamma: zeta_start - D, t_zeta: [zeta(0), zeta(1)], t_mask_sum, t_rho }
    }

    /// Where the messages start: the Keccak GKR, or `gamma`.
    pub fn start(&self) -> usize {
        self.keccak.as_ref().map_or(self.t_gamma, |k| k.start)
    }

    pub fn samples(&self) -> Vec<usize> {
        let mut out = self.keccak.as_ref().map_or_else(Vec::new, KeccakSection::samples);
        out.push(self.t_gamma);
        out.extend(self.t_zeta.iter().flatten());
        out.push(self.t_rho);
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Replay of the native checks.
// ---------------------------------------------------------------------------------------------

fn ext_at(transcript: &[BabyBear], at: usize) -> Ef10 {
    ef10::from_coeffs(&core::array::from_fn(|k| transcript[at + k]))
}

fn eq_point(a: &[Ef10], b: &[Ef10]) -> Ef10 {
    a.iter().zip(b).map(|(&x, &y)| x * y + (Ef10::ONE - x) * (Ef10::ONE - y)).product()
}

/// `ZkVerifier::verify_gkr` on the transcript: `(p(xi), q(xi))` and whether every step's final
/// check holds.
pub fn gkr_replay(gkr: &ZkGkrLayout, transcript: &[BabyBear]) -> (Ef10, Ef10, bool) {
    let ext = |at: usize| ext_at(transcript, at);
    let mut accepted = true;
    let (mut claims, mut prev_r): (Vec<Ef10>, Vec<Ef10>) = (Vec::new(), Vec::new());
    for (l, step) in gkr.steps.iter().enumerate() {
        let lambda = step.t_lambda.map(ext).unwrap_or(Ef10::ZERO);
        let beta = step.t_beta.map(ext).unwrap_or(Ef10::ZERO);
        let claim = match l {
            0 => Ef10::ZERO,
            1 => claims[0] + lambda * claims[1],
            _ => claims[0] + lambda * claims[2] + beta * (claims[1] + lambda * claims[3]),
        };
        let rho = ext(step.t_rho);
        let mut running = claim + rho * ext(step.t_mask_sum);
        let mut r = Vec::with_capacity(step.rounds.len());
        for &(t, tr) in &step.rounds {
            let s: Vec<Ef10> = (0..step.degree).map(|i| ext(t + i * D)).collect();
            let rt = ext(tr);
            running = interpolate_at(running - s[0], &s, rt);
            r.push(rt);
        }
        let cl: Vec<Ef10> = (0..step.num_claims).map(|i| ext(step.t_claims + i * D)).collect();
        let value = if l == 0 {
            cl[0] * cl[1]
        } else {
            let (e_p, e_q) = if l == 1 {
                (eq_point(&[prev_r[0]], &r), eq_point(&[Ef10::ONE - prev_r[0]], &r))
            } else {
                let p0: Vec<Ef10> = core::iter::once(Ef10::ZERO).chain(prev_r.iter().copied()).collect();
                let p1: Vec<Ef10> = core::iter::once(Ef10::ONE).chain(prev_r.iter().copied()).collect();
                let e = eq_point(&p0, &r) + beta * eq_point(&p1, &r);
                (e, e)
            };
            e_p * (cl[0] * cl[3] + cl[1] * cl[2]) + lambda * e_q * (cl[2] * cl[3])
        };
        accepted &= value + rho * ext(step.t_eval) == running;
        claims = cl;
        prev_r = r;
    }
    let mu_x = ext(gkr.t_mu_x);
    (claims[0] + mu_x * (claims[1] - claims[0]), claims[2] + mu_x * (claims[3] - claims[2]), accepted)
}

/// `rho_b S`, added to the batch claim.
pub fn batch_offset(bz: &BatchZk, transcript: &[BabyBear]) -> Ef10 {
    ext_at(transcript, bz.t_rho) * ext_at(transcript, bz.t_mask_sum)
}

/// The offset that the stacked reduction's final program sends to `StackClaimAir`, on the
/// transcript. With the Keccak GKR the functional values are computed, not sent, so this is the
/// witness of the offset in every case.
pub fn program_offset(program: &Program, transcript: &[BabyBear]) -> Ef10 {
    let out = program.outputs.iter().find(|o| !o.receive && o.prefix == [ZK_PREFIX, 3]).expect("the stacked claim offset");
    program.eval(transcript)[out.node]
}

/// `sum_k gamma^(k+1) v_k + rho_s G`, added to the stacked claim of a proof without the Keccak GKR.
pub fn stack_offset(bz: &BatchZk, sz: &StackZk, transcript: &[BabyBear]) -> Ef10 {
    let gamma = ext_at(transcript, sz.t_gamma);
    let (mut v, mut gp) = (Ef10::ZERO, gamma);
    for t in bz.t_values() {
        v += gp * ext_at(transcript, t);
        gp *= gamma;
    }
    v + ext_at(transcript, sz.t_rho) * ext_at(transcript, sz.t_mask_sum)
}

// ---------------------------------------------------------------------------------------------
// The arithmetic as program gates.
// ---------------------------------------------------------------------------------------------

/// A linear functional of the mask vector: `(cell, weight)` pairs and its claimed value.
pub struct Functional {
    pub weights: Vec<(usize, Node)>,
    pub value: Node,
}

/// The polynomial of degree `s.len()` through `(0, s0)`, `(i, s[i - 1])`, at `x`.
pub(crate) fn interpolate(p: &mut Program, s0: Node, s: &[Node], x: Node) -> Node {
    let pts: Vec<Node> = core::iter::once(s0).chain(s.iter().copied()).collect();
    let d = pts.len();
    let lin: Vec<Node> = (0..d)
        .map(|j| {
            let c = p.constant(BabyBear::from_usize(j));
            p.sub(x, c)
        })
        .collect();
    let one = p.one();
    let mut prefix = vec![one; d];
    for j in 1..d {
        prefix[j] = p.mul(prefix[j - 1], lin[j - 1]);
    }
    let mut suffix = vec![one; d];
    for j in (0..d - 1).rev() {
        suffix[j] = p.mul(suffix[j + 1], lin[j + 1]);
    }
    let mut acc = p.zero();
    for i in 0..d {
        let den: BabyBear = (0..d).filter(|&j| j != i).map(|j| BabyBear::from_usize(i) - BabyBear::from_usize(j)).product();
        let basis = p.mul(prefix[i], suffix[i]);
        let term = p.scale(basis, den.inverse());
        acc = p.muladd(term, pts[i], acc);
    }
    acc
}

pub(crate) fn eq_nodes(p: &mut Program, a: &[Node], b: &[Node]) -> Node {
    let mut acc = p.one();
    for (&x, &y) in a.iter().zip(b) {
        let f = p.eq1(x, y);
        acc = p.mul(acc, f);
    }
    acc
}

/// `[1, x, .., x^n]`.
pub(crate) fn powers(p: &mut Program, x: Node, n: usize) -> Vec<Node> {
    let mut out = vec![p.one()];
    for i in 0..n {
        let next = p.mul(out[i], x);
        out.push(next);
    }
    out
}

/// ZK-GKR (`verify_zk_gkr_steps` and the end of `ZkVerifier::verify_gkr`), the batch claim offset
/// and the batch mask functional (`begin_batch`, `end_batch`). Receives `p(xi)`, `q(xi)` from
/// `BatchClaimAir` and sends it `rho_b S`. Returns the functionals, in the native order.
pub fn gkr_program(p: &mut Program, bl: &BatchLayout) -> Vec<Functional> {
    let bz = bl.zk.as_ref().expect("a layout with the ZK layer");
    let g = &bz.geo;
    let layers = g.gkr_layers;
    let (one, zero) = (p.one(), p.zero());
    let mut functionals = Vec::with_capacity(layers + 1);
    let (mut claims, mut prev_r): (Vec<Node>, Vec<Node>) = (Vec::new(), Vec::new());
    for (l, step) in bz.gkr.steps.iter().enumerate() {
        let lambda = step.t_lambda.map(|t| p.ext(t)).unwrap_or(zero);
        let beta = step.t_beta.map(|t| p.ext(t)).unwrap_or(zero);
        // The batched claim and the coefficients of its secret part on `(ap0, ap1, aq0, aq1)`.
        let (claim, k_coeffs) = match l {
            0 => (zero, None),
            1 => {
                let not_z = p.sub(one, prev_r[0]);
                let v = p.mul(prev_r[0], not_z);
                let lv = p.mul(lambda, v);
                (p.muladd(lambda, claims[1], claims[0]), Some([v, zero, lv, zero]))
            }
            _ => {
                let not_z = p.sub(one, prev_r[0]);
                let v = p.mul(prev_r[0], not_z);
                let one_b = p.add(one, beta);
                let a = p.muladd(lambda, claims[2], claims[0]);
                let b = p.muladd(lambda, claims[3], claims[1]);
                let c = p.muladd(beta, b, a);
                let (vb1, vb) = (p.mul(v, one_b), p.mul(v, beta));
                let (lvb1, lvb) = (p.mul(lambda, vb1), p.mul(lambda, vb));
                (c, Some([vb1, vb, lvb1, lvb]))
            }
        };
        let rho = p.ext(step.t_rho);
        let mask_sum = p.ext(step.t_mask_sum);
        let mut running = p.muladd(rho, mask_sum, claim);
        let mut r = Vec::with_capacity(step.rounds.len());
        for &(t, tr) in &step.rounds {
            let s: Vec<Node> = (0..step.degree).map(|i| p.ext(t + i * D)).collect();
            let rt = p.ext(tr);
            let s0 = p.sub(running, s[0]);
            running = interpolate(p, s0, &s, rt);
            r.push(rt);
        }
        let cl: Vec<Node> = (0..step.num_claims).map(|i| p.ext(step.t_claims + i * D)).collect();
        let value = if l == 0 {
            p.mul(cl[0], cl[1])
        } else {
            let (e_p, e_q) = if l == 1 {
                let not_z = p.sub(one, prev_r[0]);
                (eq_nodes(p, &[prev_r[0]], &r), eq_nodes(p, &[not_z], &r))
            } else {
                let p0: Vec<Node> = core::iter::once(zero).chain(prev_r.iter().copied()).collect();
                let p1: Vec<Node> = core::iter::once(one).chain(prev_r.iter().copied()).collect();
                let (e0, e1) = (eq_nodes(p, &p0, &r), eq_nodes(p, &p1, &r));
                let e = p.muladd(beta, e1, e0);
                (e, e)
            };
            let cross = p.mul(cl[0], cl[3]);
            let cross = p.muladd(cl[1], cl[2], cross);
            let qq = p.mul(cl[2], cl[3]);
            let lq = p.mul(lambda, e_q);
            let lq = p.mul(lq, qq);
            p.muladd(e_p, cross, lq)
        };
        let eval = p.ext(step.t_eval);
        let lhs = p.muladd(rho, eval, value);
        let diff = p.sub(lhs, running);
        p.assert_zero(diff);

        // `g*(r) = g(r) + K / (rho 2^l)` on the mask vector.
        let mut weights = vec![(g_offset(l), one)];
        let mut at = g_offset(l) + 1;
        for &rj in &r {
            for pw in powers(p, rj, step.degree) {
                weights.push((at, pw));
                at += 1;
            }
        }
        if let Some(k) = k_coeffs {
            let scaled = p.scale(rho, BabyBear::from_u64(1u64 << l));
            let inv = p.inv(scaled);
            let ao = a_offset(layers, l);
            for (i, c) in k.into_iter().enumerate() {
                let w = p.mul(c, inv);
                weights.push((ao + i, w));
            }
        }
        functionals.push(Functional { weights, value: eval });
        claims = cl;
        prev_r = r;
    }

    let mu_x = p.ext(bz.gkr.t_mu_x);
    let dp = p.sub(claims[1], claims[0]);
    let numer = p.muladd(mu_x, dp, claims[0]);
    let dq = p.sub(claims[3], claims[2]);
    let denom = p.muladd(mu_x, dq, claims[2]);
    p.receive([ZK_PREFIX, 0], numer);
    p.receive([ZK_PREFIX, 1], denom);

    // The leaf offsets as per-trace offsets, batched with `mu` and scaled.
    let not_z = p.sub(one, prev_r[0]);
    let v = p.mul(prev_r[0], not_z);
    let vmu = p.mul(v, mu_x);
    let lo = leaf_mask_offset(layers);
    let t = g.num_traces;
    let off = g.air_offset();
    let minus_one = p.constant(-BabyBear::ONE);
    let mut air: Vec<[Vec<(usize, Node)>; 2]> = (0..t - 1).map(|i| [vec![(off + 2 * i, one)], vec![(off + 2 * i + 1, one)]]).collect();
    let mut last_p = vec![(lo, v), (lo + 1, vmu)];
    let mut last_q = vec![(lo + 2, v), (lo + 3, vmu)];
    for i in 0..t - 1 {
        last_p.push((off + 2 * i, minus_one));
        last_q.push((off + 2 * i + 1, minus_one));
    }
    air.push([last_p, last_q]);
    let mu = p.ext(bl.t_mu);
    let rho_b = p.ext(bz.t_rho);
    let s = p.ext(bz.t_mask_sum);
    let offset = p.mul(rho_b, s);
    p.send([ZK_PREFIX, 2], offset);
    let scaled = p.scale(rho_b, BabyBear::from_u64(1u64 << (g.l_skip + g.n_max)));
    let mut pw = p.inv(scaled);
    let mut delta = Vec::new();
    for [e, f] in &air {
        for &(i, w) in e {
            delta.push((i, p.mul(w, pw)));
        }
        pw = p.mul(pw, mu);
        for &(i, w) in f {
            delta.push((i, p.mul(w, pw)));
        }
        pw = p.mul(pw, mu);
    }

    // `g*(r_0, r)`.
    let rs: Vec<Node> = bl.t_r().into_iter().map(|t| p.ext(t)).collect();
    let mut weights = vec![(g.batch_offset(), one)];
    let mut at = g.batch_offset() + 1;
    for pw in powers(p, rs[0], g.batch_d0()) {
        weights.push((at, pw));
        at += 1;
    }
    for &rj in &rs[1..=g.n_max] {
        for pw in powers(p, rj, g.batch_deg()) {
            weights.push((at, pw));
            at += 1;
        }
    }
    weights.extend(delta);
    let value = p.ext(bz.t_mask_eval);
    functionals.push(Functional { weights, value });
    functionals
}

/// The claim offset of the stacked reduction (sent to `StackClaimAir`) and the term the layer
/// adds to its final sum (`ZkVerifier::begin_stack`, `end_stack`). `bits`: the claims of the
/// Keccak GKR on the bit columns, batched after the functionals. `u`: `u_0 ..= u_n_stack`;
/// `t_zk_openings`: transcript position of the stacking opening of the first ZK column.
#[allow(clippy::too_many_arguments)]
pub fn stack_terms(p: &mut Program, bl: &BatchLayout, sz: &StackZk, functionals: &[Functional], bits: &[BitClaim], lambda: Node, u: &[Node], t_zk_openings: usize) -> Node {
    let bz = bl.zk.as_ref().expect("a layout with the ZK layer");
    let g = &bz.geo;
    let (one, zero) = (p.one(), p.zero());
    let l = 1usize << g.l_skip;
    let gamma = p.ext(sz.t_gamma);
    let rho = p.ext(sz.t_rho);
    let mask_sum = p.ext(sz.t_mask_sum);
    let r0 = p.ext(bl.t_r0);

    let mut gammas = Vec::with_capacity(functionals.len());
    let (mut gp, mut v) = (gamma, zero);
    for f in functionals {
        v = p.muladd(gp, f.value, v);
        gammas.push(gp);
        gp = p.mul(gp, gamma);
    }
    let mut bit_gammas = Vec::with_capacity(bits.len());
    for c in bits {
        v = p.muladd(gp, c.value, v);
        bit_gammas.push(gp);
        gp = p.mul(gp, gamma);
    }
    let offset = p.muladd(rho, mask_sum, v);
    p.send([ZK_PREFIX, 3], offset);

    // Row `x` of a mask column has weight `eq_uni(u_0, omega^(x mod l)) eq(u[1..1+m], x / l)
    // prod (1 - u[1+m..])` (`eval_region`); base coordinate `c` of cell `i` is at row
    // `(c mod (h / t)) t + i` of column `c t / h`.
    let (t_len, h, region) = (g.table_len(), g.stacked_height(), g.mask_region());
    assert!(t_len >= l && t_len <= h, "mask table and stacked height out of range");
    let m = (region / l).trailing_zeros() as usize;
    let low_bits = (t_len / l).trailing_zeros() as usize;
    assert!(low_bits <= m);
    let omega = BabyBear::two_adic_generator(g.l_skip);
    let mut z = BabyBear::ONE;
    let mut skip = Vec::with_capacity(l);
    for _ in 0..l {
        let c = p.constant(z);
        skip.push(eq_uni(p, g.l_skip, u[0], c));
        z *= omega;
    }
    let mut cube = vec![one];
    for &uj in &u[1..1 + low_bits] {
        let not_u = p.sub(one, uj);
        let lo: Vec<Node> = cube.iter().map(|&e| p.mul(e, not_u)).collect();
        let hi: Vec<Node> = cube.iter().map(|&e| p.mul(e, uj)).collect();
        cube = [lo, hi].concat();
    }
    let eq_low = |p: &mut Program, i: usize| -> Node { p.mul(skip[i % l], cube[i / l]) };

    // `A = sum_k gamma^(k+1) <w_k, eq_low>`.
    let mut a = zero;
    for (f, &gk) in functionals.iter().zip(&gammas) {
        let mut inner = zero;
        for &(i, w) in &f.weights {
            let e = eq_low(p, i);
            inner = p.muladd(w, e, inner);
        }
        a = p.muladd(gk, inner, a);
    }
    for (c, &gk) in bits.iter().zip(&bit_gammas) {
        for &(i, w) in &c.mask {
            let e = eq_low(p, i);
            let gw = p.mul(gk, w);
            a = p.muladd(gw, e, a);
        }
    }
    // The blinding offsets `Z_D(r_0) sum_j lambda^(2j) (eq_low(B_j) + rot lambda eq_low(B'_j))`;
    // coordinate `c` of a blinder has weight `r_0^c`.
    let lambda_sqr = p.square(lambda);
    let (mut b, mut lpow) = (zero, one);
    for (j, &rot) in g.claim_rots.iter().enumerate() {
        let mut e = eq_low(p, g.blinder_cell(j, false));
        if rot {
            let er = eq_low(p, g.blinder_cell(j, true));
            e = p.muladd(lambda, er, e);
        }
        b = p.muladd(lpow, e, b);
        lpow = p.mul(lpow, lambda_sqr);
    }
    for (c, &gk) in bits.iter().zip(&bit_gammas) {
        for &(i, w) in &c.blind {
            let e = eq_low(p, i);
            let gw = p.mul(gk, w);
            b = p.muladd(gw, e, b);
        }
    }
    let mut zd = r0;
    for _ in 0..g.l_skip {
        zd = p.square(zd);
    }
    let zd = p.sub(zd, one);
    let b = p.mul(zd, b);

    // Per mask column, coordinate `c` adds `eq_high(c) (X^c A + r_0^c B)`.
    let mut hi = one;
    for &uj in &u[1 + m..] {
        let not_u = p.sub(one, uj);
        hi = p.mul(hi, not_u);
    }
    let per_col = h / t_len;
    let x = p.x();
    let x_pows = powers(p, x, g.blind_deg - 1);
    let r0_pows = powers(p, r0, g.blind_deg - 1);
    let bc = g.bit_cols();
    let mut term = zero;
    for col in 0..g.mask_cols() {
        let mut sum = zero;
        for c in (0..g.blind_deg).filter(|c| c / per_col == col) {
            let c_low = c % per_col;
            let mut e = hi;
            for bit in 0..m - low_bits {
                let uj = u[1 + low_bits + bit];
                let f = if (c_low >> bit) & 1 == 1 { uj } else { p.sub(one, uj) };
                e = p.mul(e, f);
            }
            let xa = p.mul(x_pows[c], a);
            let inner = p.muladd(r0_pows[c], b, xa);
            sum = p.muladd(e, inner, sum);
        }
        let open = p.ext(t_zk_openings + (bc + col) * D);
        term = p.muladd(sum, open, term);
    }

    // `rho_s (R_1(u) eq_prism(u, zeta_1) + R_2(u) eq_prism(u, zeta_2))`.
    let mc = g.mask_cols();
    for (i, t_zeta) in sz.t_zeta.iter().enumerate() {
        let zeta: Vec<Node> = t_zeta.iter().map(|&t| p.ext(t)).collect();
        let e0 = eq_uni(p, g.l_skip, u[0], zeta[0]);
        let rest = eq_nodes(p, &u[1..], &zeta[1..]);
        let e = p.mul(e0, rest);
        let open = p.ext(t_zk_openings + (bc + mc + i) * D);
        let re = p.mul(e, open);
        term = p.muladd(rho, re, term);
    }
    if !bits.is_empty() {
        let claims: Vec<(Node, &BitClaim)> = bit_gammas.into_iter().zip(bits).collect();
        let bt = bits_term(p, g, u, &claims, t_zk_openings);
        term = p.add(term, bt);
    }
    term
}
