//! z0 fork, ZK milestones 3.4-3.6 (feature `zk`): the masked protocol in the real SWIRL prover and
//! verifier.
//!
//! **Randomness of one proof** (sampled from the OS CSPRNG before the common-main commitment):
//!
//! * the EF *mask vector* (blocks, in order): ZK-GKR masks ([`ZkGkrMasks`]); `2T` per-AIR LogUp
//!   offsets; the batch-constraint Libra mask (a [`SkipMask`] whose univariate part has the
//!   blinded round-0 degree); one *blinder* cell per column claim and rotation (M3.5, zero for
//!   the public preprocessed columns); fresh
//!   random padding up to a power of two (at least the main WHIR's initial query footprint,
//!   **[CR]** pre-M4 heuristic);
//! * two random base-field columns `R_1, R_2` of the stacked height (M3.6, masks the stacked
//!   reduction);
//! * one random block (`2^l_skip` cells) at the end of every trace stacked column of the common
//!   main matrix (M3.5, hides the stacking openings; [`StackedLayout::new_zk`]).
//!
//! The mask vector (as `D_EF` base columns) and `R_1, R_2` are **extra stacked columns of the
//! common-main salted commitment** (M3.6): no separate mask commitment, no separate WHIR proof.
//!
//! **ZK-GKR and per-AIR terms** (M3.4): as before; the leaf claims are combined at
//! `xi = (mu_x, r)`; per-AIR LogUp terms carry mask offsets summing to the leaf offsets.
//!
//! **Batch-constraint sumcheck** (M3.4 masking, M3.5 blinding): every column claim `t(r)` (and
//! rotation claim) is replaced by `t'(r) = t(r) + Z_D(r_0) B_t(r_0)` with
//! `Z_D(Z) = Z^{2^l} - 1` and `B_t(Z) = sum_{k < D_EF} c_k Z^k` whose base-field coefficients are
//! the coordinates of the claim's blinder cell. `B_t(r_0)` is uniform in EF for `r_0` of full
//! degree, so the revealed claims are uniform. The round-0 kernels evaluate the constraints on the
//! virtually blinded columns (they vanish on `D`, so every constraint, LogUp message and domain
//! sum is unchanged); rounds `>= 1` see a per-column constant shift. The committed trace is not
//! blinded: the stacked reduction removes the offsets.
//!
//! **Stacked reduction** (M3.6): one sumcheck proves, together with the trace claims,
//! (a) all mask functionals `g*(r)` of ZK-GKR and the batch sumcheck, batched by `gamma`, and the
//! blinding offsets `K`, as a dense-weight term `sum_x M(x) W(x)` over the mask columns, and
//! (b) a masking term `rho (R_1 E_1 + R_2 E_2)` with `E_i = eq_prism(., zeta_i)` and public
//! `G = sum (R_1 E_1 + R_2 E_2)`. The final check uses the stacking openings of the mask and `R`
//! columns, which the main WHIR proof opens with everything else.
//!
//! Not hidden: PCS openings (M4, HVZK-WHIR).

use p3_field::{BasedVectorSpace, ExtensionField, Field, PrimeCharacteristicRing, PrimeField64, TwoAdicField};
use p3_maybe_rayon::prelude::*;
use rand::{rngs::StdRng, RngCore, SeedableRng};

use super::{
    gkr::{leaf_mask_offset, mask_vector_len, prove_zk_gkr_steps, prove_zk_gkr_steps_owned, verify_zk_gkr_steps, ZkGkrError, ZkGkrMasks, ZkGkrOutput, ZkGkrStep},
    mask_vector::LinearClaim,
    masked_skip_sumcheck::{skip_domain, SkipMask},
    masked_sumcheck::{uniform_ext, MaskPoly},
};
use crate::{
    calculate_n_logup,
    poly_common::{eval_eq_prism, eval_eq_uni},
    prover::{fractional_sumcheck_gkr::Frac, poly::evals_eq_hypercube},
    FiatShamirTranscript, StarkProtocolConfig, SystemParams,
};

/// Sparse linear functional of the mask vector: `(index, weight)` pairs.
type Sparse<EF> = Vec<(usize, EF)>;

fn sparse_eval<EF: Field>(v: &[EF], s: &[(usize, EF)]) -> EF {
    s.iter().map(|&(i, w)| v[i] * w).sum()
}

fn sparse_scale<EF: Field>(s: &[(usize, EF)], c: EF) -> Sparse<EF> {
    s.iter().map(|&(i, w)| (i, w * c)).collect()
}

/// Public shape of one present trace (sorted proof order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkTraceShape {
    pub num_interactions: usize,
    pub log_height: usize,
    pub need_rot: bool,
    pub has_preprocessed: bool,
    /// Part widths in opening order: common main, preprocessed (if any), cached mains.
    pub parts: Vec<usize>,
    /// Per part, per column: the column has a rotation claim (read on the next row).
    pub rot: Vec<Vec<bool>>,
}

impl ZkTraceShape {
    pub fn from_vk<F, D>(vk: &crate::keygen::types::StarkVerifyingKey<F, D>, log_height: usize) -> Self {
        let w = &vk.params.width;
        let mut parts = vec![w.common_main];
        parts.extend(w.preprocessed);
        parts.extend(w.cached_mains.iter().copied());
        Self {
            num_interactions: vk.num_interactions(),
            log_height,
            need_rot: vk.params.need_rot,
            has_preprocessed: w.preprocessed.is_some(),
            parts,
            rot: vk.rot_columns(),
        }
    }
}

/// Public geometry of a proof's ZK randomness; prover, verifier and decoder derive it from the same
/// public data (parameters, AIR set, trace heights).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkLayout {
    pub l_skip: usize,
    pub n_stack: usize,
    /// ZK-GKR layers `R = l_skip + n_logup`, or 0 without interactions.
    pub gkr_layers: usize,
    pub num_traces: usize,
    pub n_max: usize,
    /// Global max constraint degree `D`.
    pub constraint_deg: usize,
    /// Base-field coefficients per blinder (`D_EF`).
    pub blind_deg: usize,
    pub traces: Vec<ZkTraceShape>,
    /// Number of column claims (one per column of every part; rotation claims share the index).
    pub num_claims: usize,
    /// `log2` of the mask table length.
    pub log_len: usize,
    /// Reserved random rows at the end of every trace stacked column of the common main (M3.5 /
    /// M4): `q_0 2^k + 2` rounded up to a multiple of `2^l_skip`, so that the initial-round WHIR
    /// opened symbols of a column and its stacking opening are covered by fresh randomness.
    pub reserve_rows: usize,
    reserve_full: usize,
    common_base: Vec<usize>,
    other_base: Vec<usize>,
    #[cfg(feature = "shared-preprocessed")]
    prep_base: Vec<usize>,
}

impl ZkLayout {
    /// `traces` in sorted proof order.
    pub fn new(params: &SystemParams, max_constraint_degree: usize, d_ef: usize, traces: Vec<ZkTraceShape>) -> Self {
        let l_skip = params.l_skip;
        let total_interactions: u64 = traces
            .iter()
            .map(|t| (t.num_interactions as u64) << t.log_height.max(l_skip))
            .sum();
        let gkr_layers = if total_interactions == 0 {
            0
        } else {
            l_skip + calculate_n_logup(l_skip, total_interactions)
        };
        let n_max = traces.iter().map(|t| t.log_height.saturating_sub(l_skip)).max().unwrap_or(0);
        let mut common_base = Vec::with_capacity(traces.len());
        let mut j = 0;
        for t in &traces {
            common_base.push(j);
            j += t.parts[0];
        }
        // z0 fork, feature `shared-preprocessed` (M5): all preprocessed claims (commit 1, trace
        // order) come before the cached ones.
        #[cfg(feature = "shared-preprocessed")]
        let prep_base: Vec<usize> = traces
            .iter()
            .map(|t| {
                let b = j;
                if t.has_preprocessed {
                    j += t.parts[1];
                }
                b
            })
            .collect();
        let mut other_base = Vec::with_capacity(traces.len());
        for t in &traces {
            other_base.push(j);
            #[cfg(feature = "shared-preprocessed")]
            let first_other = 1 + usize::from(t.has_preprocessed);
            #[cfg(not(feature = "shared-preprocessed"))]
            let first_other = 1;
            j += t.parts[first_other..].iter().sum::<usize>();
        }
        let mut layout = Self {
            l_skip,
            n_stack: params.n_stack,
            gkr_layers,
            num_traces: traces.len(),
            n_max,
            constraint_deg: max_constraint_degree,
            blind_deg: d_ef,
            traces,
            num_claims: j,
            log_len: 0,
            reserve_rows: 0,
            reserve_full: 0,
            common_base,
            other_base,
            #[cfg(feature = "shared-preprocessed")]
            prep_base,
        };
        // Padding: the main WHIR opens `q_0 2^k` codeword rows of every mask column; keep at least
        // that many fresh random cells besides the structured ones ([CR], pre-M4 heuristic).
        let q0 = params.whir.rounds.first().map(|r| r.num_queries).unwrap_or(0);
        let pad = (q0 << params.whir.k) + 64;
        let total = layout.len() + pad;
        layout.log_len = total.next_power_of_two().trailing_zeros() as usize;
        // M4: every trace stacked column reveals `q_0 2^k` codeword symbols (initial WHIR round)
        // and one stacking opening; reserve at least that many fresh random cells ([CR] rank).
        // Capped at half the stacked height: below `2 (q_0 2^k + 2)` rows the opened symbols are only
        // partly covered (see [`Self::openings_fully_hidden`]; toy and small presets only).
        let full = ((q0 << params.whir.k) + 2).div_ceil(1 << l_skip) << l_skip;
        layout.reserve_rows = full.min(layout.stacked_height() / 2).max(1 << l_skip);
        layout.reserve_full = full;
        layout
    }

    /// Whether the reserved rows cover every initial-round opened symbol (M4 hiding); false only
    /// for stacked heights below `2 (q_0 2^k + 2)`.
    pub fn openings_fully_hidden(&self) -> bool {
        self.reserve_rows >= self.reserve_full
    }

    pub fn gkr_len(&self) -> usize {
        if self.gkr_layers == 0 {
            0
        } else {
            mask_vector_len(self.gkr_layers)
        }
    }

    pub fn air_offset(&self) -> usize {
        self.gkr_len()
    }

    pub fn batch_offset(&self) -> usize {
        self.air_offset() + 2 * self.num_traces
    }

    /// Batch round-polynomial degree `D + 1`.
    pub fn batch_deg(&self) -> usize {
        self.constraint_deg + 1
    }

    /// Degree of the blinded batch univariate round: `(D+1)(2^l - 1) + D * blind_deg`.
    pub fn batch_d0(&self) -> usize {
        zk_batch_round0_deg(self.l_skip, self.constraint_deg, self.blind_deg)
    }

    pub fn blind_offset(&self) -> usize {
        self.batch_offset() + SkipMask::<u8>::len_d0_static(self.batch_d0(), self.n_max, self.batch_deg())
    }

    /// Structured mask cells (before padding).
    pub fn len(&self) -> usize {
        self.blind_offset() + 2 * self.num_claims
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

    /// Stacked columns per base coordinate of the mask table.
    /// Base cells of the mask table (`D_EF` coordinates of every EF cell), packed contiguously:
    /// coordinate `c` of cell `i` is cell `c * table_len + i`.
    fn mask_base_cells(&self) -> usize {
        self.blind_deg * self.table_len()
    }

    /// Number of mask columns (`ceil(D_EF table_len / stacked height)`).
    pub fn mask_cols(&self) -> usize {
        self.mask_base_cells().div_ceil(self.stacked_height())
    }

    /// Extra stacked columns of the common-main commitment: mask columns, `R_1`, `R_2` (stacked
    /// masking) and `R_w` (M4: makes the WHIR-batched polynomial uniform).
    pub fn zk_cols(&self) -> usize {
        self.mask_cols() + 3
    }

    /// Rows of a mask column that can be nonzero (a power of two `>= 2^l_skip`).
    pub fn mask_region(&self) -> usize {
        self.mask_base_cells()
            .next_power_of_two()
            .min(self.stacked_height())
            .max(1 << self.l_skip)
    }

    /// `(mask column, row)` of base coordinate `c` of mask cell `i`.
    pub fn mask_pos(&self, i: usize, c: usize) -> (usize, usize) {
        let h = self.stacked_height();
        let idx = c * self.table_len() + i;
        (idx / h, idx % h)
    }

    /// Claim index (stacked-reduction `t_claims` order) of column `col` of part `part`.
    pub fn claim_index(&self, trace: usize, part: usize, col: usize) -> usize {
        if part == 0 {
            return self.common_base[trace] + col;
        }
        #[cfg(feature = "shared-preprocessed")]
        {
            let t = &self.traces[trace];
            if t.has_preprocessed {
                if part == 1 {
                    return self.prep_base[trace] + col;
                }
                return self.other_base[trace] + t.parts[2..part].iter().sum::<usize>() + col;
            }
        }
        self.other_base[trace] + self.traces[trace].parts[1..part].iter().sum::<usize>() + col
    }

    pub fn blinder_cell(&self, claim: usize, rot: bool) -> usize {
        self.blind_offset() + 2 * claim + usize::from(rot)
    }

    /// Blinder cells of the batch prover's view matrices of trace `trace`, in the order of
    /// `EvalHelper::view_mats` (preprocessed, cached..., common; each followed by its rotation when
    /// the AIR needs rotations), per column.
    pub fn view_blinder_cells(&self, trace: usize) -> Vec<Vec<usize>> {
        let t = &self.traces[trace];
        let mut parts = Vec::new();
        if t.has_preprocessed {
            parts.push(1);
        }
        for k in 0..t.parts.len() - 1 - usize::from(t.has_preprocessed) {
            parts.push(1 + usize::from(t.has_preprocessed) + k);
        }
        parts.push(0);
        let mut out = Vec::new();
        for p in parts {
            let cells = |rot| (0..t.parts[p]).map(|c| self.blinder_cell(self.claim_index(trace, p, c), rot)).collect();
            out.push(cells(false));
            if t.need_rot {
                out.push(cells(true));
            }
        }
        out
    }

    fn air_offset_functionals<EF: Field>(&self, k_p: &[(usize, EF)], k_q: &[(usize, EF)]) -> Vec<[Sparse<EF>; 2]> {
        let t = self.num_traces;
        let off = self.air_offset();
        let mut out: Vec<[Sparse<EF>; 2]> = (0..t.saturating_sub(1))
            .map(|i| [vec![(off + 2 * i, EF::ONE)], vec![(off + 2 * i + 1, EF::ONE)]])
            .collect();
        if t >= 1 {
            let mut last_p: Sparse<EF> = k_p.to_vec();
            let mut last_q: Sparse<EF> = k_q.to_vec();
            for i in 0..t - 1 {
                last_p.push((off + 2 * i, -EF::ONE));
                last_q.push((off + 2 * i + 1, -EF::ONE));
            }
            out.push([last_p, last_q]);
        }
        out
    }

    fn batch_offset_functional<EF: Field>(air: &[[Sparse<EF>; 2]], mu: EF) -> Sparse<EF> {
        let mut out = Vec::new();
        let mut pow = EF::ONE;
        for [e, f] in air {
            out.extend(sparse_scale(e, pow));
            pow *= mu;
            out.extend(sparse_scale(f, pow));
            pow *= mu;
        }
        out
    }

    fn leaf_offsets<EF: Field>(&self, mu_x: EF, r: &[EF]) -> (Sparse<EF>, Sparse<EF>) {
        let off = leaf_mask_offset(self.gkr_layers);
        let v = r[0] * (EF::ONE - r[0]);
        (
            vec![(off, v), (off + 1, v * mu_x)],
            vec![(off + 2, v), (off + 3, v * mu_x)],
        )
    }

    /// Dense weights `W[c][i]` on base coordinate `c` of mask cell `i`: the `gamma`-batched mask
    /// functionals (`gamma^{k+1} w_k`) plus the blinding offsets
    /// `K = sum_j lambda^{2j} Z_D(r_0) B_j(r_0) + lambda^{2j+1} Z_D(r_0) B'_j(r_0)`.
    fn dense_weights<F: Field, EF: ExtensionField<F>>(
        &self,
        functionals: &[LinearClaim<EF>],
        gamma: EF,
        lambda: EF,
        r0: EF,
    ) -> Vec<Vec<EF>> {
        let n = self.table_len();
        // z0 fork, M5: parallel over table cells (exact field arithmetic: same result as the
        // serial loop; the verifier pays this per proof).
        const CHUNK: usize = 1 << 12;
        let gammas: Vec<EF> = gamma.powers().skip(1).take(functionals.len()).collect();
        let mut cell = vec![EF::ZERO; n];
        cell.par_chunks_mut(CHUNK).enumerate().for_each(|(ci, chunk)| {
            let base = ci * CHUNK;
            for (f, &g) in functionals.iter().zip(&gammas) {
                let end = f.weights.len().min(base + chunk.len());
                if end <= base {
                    continue;
                }
                for (c, &w) in chunk.iter_mut().zip(&f.weights[base..end]) {
                    *c += g * w;
                }
            }
        });
        let basis: Vec<EF> = (0..self.blind_deg).map(|c| EF::ith_basis_element(c).unwrap()).collect();
        let mut out: Vec<Vec<EF>> = basis
            .par_iter()
            .map(|&e| cell.par_iter().map(|&w| w * e).collect())
            .collect();
        let zd = r0.exp_power_of_2(self.l_skip) - EF::ONE;
        let r0_pows: Vec<EF> = r0.powers().take(self.blind_deg).collect();
        let mut lam = EF::ONE;
        // Claims in t_claims order: claim j has weight lambda^{2j} (plain) and lambda^{2j+1} (rot);
        // a rotation claim exists only for a column read on the next row.
        let mut need_rot = vec![false; self.num_claims];
        for (trace, t) in self.traces.iter().enumerate() {
            for p in 0..t.parts.len() {
                for c in 0..t.parts[p] {
                    need_rot[self.claim_index(trace, p, c)] = t.rot[p][c];
                }
            }
        }
        for (j, &rot) in need_rot.iter().enumerate() {
            let plain = lam * zd;
            let cell_p = self.blinder_cell(j, false);
            for k in 0..self.blind_deg {
                out[k][cell_p] += plain * r0_pows[k];
            }
            if rot {
                let rotc = lam * lambda * zd;
                let cell_r = self.blinder_cell(j, true);
                for k in 0..self.blind_deg {
                    out[k][cell_r] += rotc * r0_pows[k];
                }
            }
            lam *= lambda * lambda;
        }
        out
    }

    /// The weight table of mask column `col` over its region rows.
    fn mask_column_weights<EF: Field>(&self, dense: &[Vec<EF>], col: usize) -> Vec<EF> {
        let h = self.stacked_height();
        let (t, total) = (self.table_len(), self.mask_base_cells());
        (0..self.mask_region())
            .into_par_iter()
            .map(|row| {
                let idx = col * h + row;
                if idx < total { dense[idx / t][idx % t] } else { EF::ZERO }
            })
            .collect()
    }
}

/// Degree of the blinded batch-constraint univariate round.
pub const fn zk_batch_round0_deg(l_skip: usize, d: usize, blind_deg: usize) -> usize {
    (d + 1) * ((1 << l_skip) - 1) + d * blind_deg
}

/// Degree in `Z` of the blinded constraint / LogUp polynomial of an AIR of degree `d`.
pub const fn zk_constraint_round0_deg(l_skip: usize, d: usize, blind_deg: usize) -> usize {
    d * ((1 << l_skip) - 1 + blind_deg)
}

/// Cosets of `D` needed to interpolate a polynomial of degree `deg` (`deg + 1` points).
pub const fn zk_num_cosets(l_skip: usize, deg_plus_one: usize) -> usize {
    deg_plus_one.div_ceil(1 << l_skip)
}

impl<EF> SkipMask<EF> {
    /// `SkipMask::len_d0` without a field bound (layout arithmetic).
    pub fn len_d0_static(d0: usize, n: usize, deg: usize) -> usize {
        1 + d0 + 1 + n * (deg + 1)
    }
}

/// `Z_D(z) B(z)` for base-field blinder coefficients `c` at a base-field point `z`.
fn blind_value_base<F: Field>(l_skip: usize, c: &[F], z: F) -> F {
    (z.exp_power_of_2(l_skip) - F::ONE) * c.iter().rev().fold(F::ZERO, |acc, &v| acc * z + v)
}

/// `Z_D(r_0) B(r_0)` at an extension-field point.
pub fn blind_value_at<F: Field, EF: ExtensionField<F>>(l_skip: usize, c: &[F], r0: EF) -> EF {
    (r0.exp_power_of_2(l_skip) - EF::ONE) * c.iter().rev().fold(EF::ZERO, |acc, &v| acc * r0 + v)
}

/// Blinding values of the round-0 kernels: for the cosets `g^{1+ci} D` (`ci < num_cosets`), every
/// point `z = g^{1+ci} omega^{z_idx}` and column, `Z_D(z) B_col(z)`, flattened as
/// `[(ci << l_skip | z_idx) * width + col]` (the kernels' coset-major order).
pub fn blind_table<F: TwoAdicField>(l_skip: usize, num_cosets: usize, cols: &[Vec<F>]) -> Vec<F> {
    let w = cols.len();
    let g = F::GENERATOR;
    let omega = F::two_adic_generator(l_skip);
    let mut out = F::zero_vec(num_cosets * (w << l_skip));
    for ci in 0..num_cosets {
        let shift = g.exp_u64(1 + ci as u64);
        let mut z = shift;
        for z_idx in 0..1usize << l_skip {
            for (col, c) in cols.iter().enumerate() {
                out[((ci << l_skip) | z_idx) * w + col] = blind_value_base(l_skip, c, z);
            }
            z *= omega;
        }
    }
    out
}

/// The ZK section of a proof (feature `zk`).
#[derive(derivative::Derivative, serde::Serialize, serde::Deserialize)]
#[derivative(Clone(bound = ""), Debug(bound = ""), PartialEq(bound = ""), Eq(bound = ""))]
#[serde(bound = "")]
pub struct ZkProofData<SC: StarkProtocolConfig> {
    /// ZK-GKR: one masked sumcheck per layer (`R` steps, none without interactions).
    pub gkr_steps: Vec<ZkGkrStep<SC::EF>>,
    /// Batch-constraint sumcheck: `G = sum g` and `g*(r_0, r)`.
    pub batch_mask_sum: SC::EF,
    pub batch_mask_eval: SC::EF,
    /// Stacked reduction: `G = sum_x R_1 E_1 + R_2 E_2`.
    pub stack_mask_sum: SC::EF,
}

impl<SC: StarkProtocolConfig> ZkProofData<SC> {
    /// An empty ZK section, for the experimental producers that assemble a `Proof`
    /// outside the coordinator. The `zk` verifier rejects it.
    pub fn empty_for_experimental() -> Self {
        Self {
            gkr_steps: Vec::new(),
            batch_mask_sum: SC::EF::ZERO,
            batch_mask_eval: SC::EF::ZERO,
            stack_mask_sum: SC::EF::ZERO,
        }
    }
}

/// Test hooks (feature `test-utils` only): deterministic, scaled or zero ZK randomness for
/// statistical controls and rank tests. Thread-local; the prover samples on the calling thread.
#[cfg(feature = "test-utils")]
pub mod test_hooks {
    use std::cell::RefCell;

    thread_local! {
        static SEED: RefCell<Option<u64>> = const { RefCell::new(None) };
        static ZERO: RefCell<bool> = const { RefCell::new(false) };
        static SCALE: RefCell<u64> = const { RefCell::new(1) };
        static BLINDERS: RefCell<Option<u64>> = const { RefCell::new(None) };
        static SALTS: RefCell<u64> = const { RefCell::new(0) };
    }

    /// Draw the blinder cells from this seed, independently of the other randomness and of the
    /// scale (rank tests: the batch messages are affine in the other masks for fixed blinders).
    pub fn set_fixed_blinders(seed: Option<u64>) {
        BLINDERS.with(|s| *s.borrow_mut() = seed);
    }

    pub(crate) fn blinders() -> Option<u64> {
        BLINDERS.with(|s| *s.borrow())
    }

    /// Seed the ZK RNG and the Merkle salts of the next proofs on this thread (`None`: OS
    /// CSPRNG).
    pub fn set_mask_seed(seed: Option<u64>) {
        SEED.with(|s| *s.borrow_mut() = seed);
        SALTS.with(|s| *s.borrow_mut() = 0);
    }

    pub(crate) fn salt_seed() -> Option<u64> {
        let seed = seed()?;
        let n = SALTS.with(|s| {
            let mut s = s.borrow_mut();
            *s += 1;
            *s
        });
        Some(seed ^ n.wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }

    /// All ZK randomness zero (the unmasked control).
    pub fn set_zero_masks(on: bool) {
        ZERO.with(|s| *s.borrow_mut() = on);
    }

    /// Multiply all ZK randomness by this constant (affinity checks of the rank tests).
    pub fn set_mask_scale(k: u64) {
        SCALE.with(|s| *s.borrow_mut() = k);
    }

    pub(crate) fn seed() -> Option<u64> {
        SEED.with(|s| *s.borrow())
    }

    pub(crate) fn factor() -> u64 {
        if ZERO.with(|s| *s.borrow()) {
            0
        } else {
            SCALE.with(|s| *s.borrow())
        }
    }
}

fn zk_rng() -> StdRng {
    #[cfg(feature = "test-utils")]
    if let Some(seed) = test_hooks::seed() {
        return StdRng::seed_from_u64(seed);
    }
    StdRng::try_from_os_rng().expect("OS CSPRNG")
}

fn rand_factor() -> u64 {
    #[cfg(feature = "test-utils")]
    return test_hooks::factor();
    #[cfg(not(feature = "test-utils"))]
    1
}

fn uniform_base<F: PrimeField64>(rng: &mut impl RngCore) -> F {
    let p = F::ORDER_U64;
    let bits = u64::BITS - (p - 1).leading_zeros();
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    loop {
        let x = rng.next_u64() & mask;
        if x < p {
            return F::from_u64(x);
        }
    }
}

/// In-place radix-2 DFT (natural order in and out) of extension-field values with a base-field
/// root of unity `omega` of order `a.len()`: `a_k <- sum_i a_i omega^{ik}`.
fn ntt<F: Field, EF: ExtensionField<F>>(a: &mut [EF], omega: F) {
    let n = a.len();
    let bits = n.trailing_zeros();
    if n <= 1 {
        return;
    }
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - bits);
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let w = omega.exp_u64((n / len) as u64);
        for start in (0..n).step_by(len) {
            let mut t = F::ONE;
            for k in 0..len / 2 {
                let u = a[start + k];
                let v = a[start + k + len / 2] * t;
                a[start + k] = u + v;
                a[start + k + len / 2] = u - v;
                t *= w;
            }
        }
        len <<= 1;
    }
}

/// Values on the skip domain `D` (order `2^l`, natural order of `omega^z`) of a polynomial of
/// degree `< 2^l`, extended to the subgroup of order `2^{l+1}`.
fn extend_to_double<F: TwoAdicField, EF: ExtensionField<F>>(vals: &[EF], l_skip: usize) -> Vec<EF> {
    let l = vals.len();
    let mut c = vals.to_vec();
    ntt::<F, EF>(&mut c, F::two_adic_generator(l_skip).inverse());
    let inv = F::from_usize(l).inverse();
    c.iter_mut().for_each(|x| *x *= inv);
    c.resize(2 * l, EF::ZERO);
    ntt::<F, EF>(&mut c, F::two_adic_generator(l_skip + 1));
    c
}

/// Coefficients (`2 (2^l - 1) + 1`) of the polynomial with the given values on the subgroup of
/// order `2^{l+1}`.
fn coeffs_from_double<F: TwoAdicField, EF: ExtensionField<F>>(mut vals: Vec<EF>, l_skip: usize) -> Vec<EF> {
    let n = vals.len();
    ntt::<F, EF>(&mut vals, F::two_adic_generator(l_skip + 1).inverse());
    let inv = F::from_usize(n).inverse();
    vals.iter_mut().for_each(|x| *x *= inv);
    vals.truncate(n - 1);
    vals
}

/// Lagrange weights `L_z(u0)` of the skip domain.
fn skip_lagrange<F: TwoAdicField, EF: ExtensionField<F>>(l_skip: usize, u0: EF) -> Vec<EF> {
    skip_domain::<F, EF>(l_skip).into_iter().map(|z| eval_eq_uni(l_skip, z, u0)).collect()
}

/// A product term `coef * sum_x A(x) B(x)` over a region of one stacked column (mask dense
/// weights; the `R E` masking terms after round 0).
struct DenseTerm<EF> {
    coef: EF,
    a: Vec<EF>,
    b: Vec<EF>,
}

/// The masking term `coef * sum_x R(x) E(x)` with `E = eq_prism(., zeta)` factorized as
/// `L(Z, zeta_0) eq(Y, zeta_rest)`: round 0 is `L(Z, zeta_0) P(Z)` with
/// `P(z) = sum_y R(z, y) eq(y, zeta_rest)`, an `O(H)` weighted sum (no per-block interpolation).
struct RTerm<F, EF> {
    coef: EF,
    r: Vec<F>,
    lz: Vec<EF>,
    ey: Vec<EF>,
    zeta0: EF,
    /// `P` on the skip domain.
    p: Vec<EF>,
}

impl<F: TwoAdicField, EF: ExtensionField<F> + TwoAdicField> RTerm<F, EF> {
    fn new(l_skip: usize, r: Vec<F>, zeta: &[EF], coef: EF) -> Self {
        let lz = skip_lagrange::<F, EF>(l_skip, zeta[0]);
        let ey = evals_eq_hypercube(&zeta[1..]);
        let l = lz.len();
        let p = r
            .par_chunks_exact(l)
            .zip(ey.par_iter())
            .map(|(blk, &e)| blk.iter().map(|&x| e * x).collect::<Vec<EF>>())
            .reduce(
                || vec![EF::ZERO; l],
                |mut a, b| {
                    a.iter_mut().zip(b).for_each(|(x, y)| *x += y);
                    a
                },
            );
        Self { coef, r, lz, ey, zeta0: zeta[0], p }
    }

    /// `sum_x R(x) E(x)`.
    fn sum(&self) -> EF {
        self.lz.iter().zip(&self.p).map(|(&a, &b)| a * b).sum()
    }

    fn round0(&self, l_skip: usize) -> Vec<EF> {
        let a = extend_to_double::<F, EF>(&self.lz, l_skip);
        let b = extend_to_double::<F, EF>(&self.p, l_skip);
        coeffs_from_double::<F, EF>(a.into_iter().zip(b).map(|(x, y)| x * y * self.coef).collect(), l_skip)
    }

    fn fold0(self, l_skip: usize, u0: EF) -> DenseTerm<EF> {
        let lu = skip_lagrange::<F, EF>(l_skip, u0);
        let l = lu.len();
        let a = self
            .r
            .par_chunks_exact(l)
            .map(|blk| blk.iter().zip(&lu).map(|(&x, &w)| w * x).sum())
            .collect();
        let c = eval_eq_uni(l_skip, u0, self.zeta0);
        let b = self.ey.iter().map(|&e| e * c).collect();
        DenseTerm { coef: self.coef, a, b }
    }
}

impl<EF: TwoAdicField> DenseTerm<EF> {
    /// Round-0 polynomial (coefficients, `2 (2^l - 1) + 1` of them), via evaluations on the
    /// subgroup of order `2^{l+1}` (radix-2 DFTs per block).
    fn round0<F: TwoAdicField>(&self, l_skip: usize) -> Vec<EF>
    where
        EF: ExtensionField<F>,
    {
        let l = 1usize << l_skip;
        let blocks = self.a.len() / l;
        let acc = (0..blocks)
            .into_par_iter()
            .map(|y| {
                let va = extend_to_double::<F, EF>(&self.a[y * l..(y + 1) * l], l_skip);
                let vb = extend_to_double::<F, EF>(&self.b[y * l..(y + 1) * l], l_skip);
                va.into_iter().zip(vb).map(|(x, y)| x * y).collect::<Vec<EF>>()
            })
            .reduce(
                || vec![EF::ZERO; 2 * l],
                |mut a, b| {
                    a.iter_mut().zip(b).for_each(|(x, y)| *x += y);
                    a
                },
            );
        coeffs_from_double::<F, EF>(acc.into_iter().map(|c| c * self.coef).collect(), l_skip)
    }

    /// Fold `Z = u0` with the skip domain's Lagrange weights (`O(l)` per block).
    fn fold0<F: TwoAdicField>(&mut self, l_skip: usize, u0: EF)
    where
        EF: ExtensionField<F>,
    {
        let lu = skip_lagrange::<F, EF>(l_skip, u0);
        let l = lu.len();
        let f = |t: &[EF]| -> Vec<EF> {
            t.par_chunks_exact(l).map(|blk| blk.iter().zip(&lu).map(|(&x, &w)| x * w).sum()).collect()
        };
        self.a = f(&self.a);
        self.b = f(&self.b);
    }

    /// Round values at `X = 1, 2`.
    fn round(&self) -> [EF; 2] {
        let (a, b) = (&self.a, &self.b);
        let v = if a.len() == 1 {
            [EF::ZERO, a[0] * b[0]]
        } else {
            (0..a.len() / 2)
                .into_par_iter()
                .map(|y| {
                    let (a0, a1, b0, b1) = (a[2 * y], a[2 * y + 1], b[2 * y], b[2 * y + 1]);
                    [a1 * b1, (a1.double() - a0) * (b1.double() - b0)]
                })
                .reduce(|| [EF::ZERO; 2], |x, y| [x[0] + y[0], x[1] + y[1]])
        };
        [v[0] * self.coef, v[1] * self.coef]
    }

    fn fold(&mut self, u: EF) {
        let f = |t: &[EF]| -> Vec<EF> {
            if t.len() == 1 {
                vec![t[0] * (EF::ONE - u)]
            } else {
                t.par_chunks_exact(2).map(|p| p[0] + (p[1] - p[0]) * u).collect()
            }
        };
        self.a = f(&self.a);
        self.b = f(&self.b);
    }
}

/// `sum_rows W(row) eq_prism(u, row)` for a weight table on the first `rows` rows (a power of two
/// `>= 2^l_skip`) of a stacked column; the other rows have zero weight.
fn eval_region<F: TwoAdicField, EF: ExtensionField<F>>(l_skip: usize, w: &[EF], u: &[EF]) -> EF {
    let l = 1usize << l_skip;
    let m = (w.len() / l).trailing_zeros() as usize;
    let lz: Vec<EF> = skip_domain::<F, EF>(l_skip).into_iter().map(|z| eval_eq_uni(l_skip, u[0], z)).collect();
    let mut ey = evals_eq_hypercube(&u[1..1 + m]);
    let hi: EF = u[1 + m..].iter().map(|&x| EF::ONE - x).product();
    ey.iter_mut().for_each(|e| *e *= hi);
    (0..w.len()).into_par_iter().map(|x| w[x] * lz[x % l] * ey[x / l]).sum()
}

struct ActiveSkip<EF> {
    rho: EF,
    gstar: SkipMask<EF>,
    delta: Sparse<EF>,
}

/// Prover state of the ZK layer of one proof.
pub struct ZkProver<'a, SC: StarkProtocolConfig> {
    _life: core::marker::PhantomData<&'a ()>,
    layout: ZkLayout,
    vector: Vec<SC::EF>,
    r_cols: [Vec<SC::F>; 3],
    reserve_rng: StdRng,
    factor: SC::F,
    gkr_masks: Option<ZkGkrMasks<SC::EF>>,
    batch_mask: SkipMask<SC::EF>,
    functionals: Vec<LinearClaim<SC::EF>>,
    gkr_steps: Vec<ZkGkrStep<SC::EF>>,
    k_p: Sparse<SC::EF>,
    k_q: Sparse<SC::EF>,
    air: Vec<[Sparse<SC::EF>; 2]>,
    batch: Option<ActiveSkip<SC::EF>>,
    batch_mask_sum: SC::EF,
    batch_mask_eval: SC::EF,
    stack_terms: Vec<DenseTerm<SC::EF>>,
    stack_r_terms: Vec<RTerm<SC::F, SC::EF>>,
    stack_mask_sum: SC::EF,
    /// The device computes the `rho (R_1 E_1 + R_2 E_2)` round values itself.
    external_r_terms: bool,
    stack_params: Option<(SC::EF, [Vec<SC::EF>; 2])>,
}

impl<SC: StarkProtocolConfig> ZkProver<'_, SC> {
    /// Samples all ZK randomness of the proof (OS CSPRNG).
    pub fn new(layout: ZkLayout) -> Self {
        let mut rng = zk_rng();
        let factor = SC::F::from_u64(rand_factor());
        let ef_factor = SC::EF::from(factor);
        let mut vector: Vec<SC::EF> = (0..layout.table_len())
            .map(|_| uniform_ext::<SC::F, SC::EF>(&mut rng) * ef_factor)
            .collect();
        #[cfg(feature = "test-utils")]
        if let Some(seed) = test_hooks::blinders() {
            let mut b = StdRng::seed_from_u64(seed);
            for v in &mut vector[layout.blind_offset()..layout.len()] {
                *v = uniform_ext::<SC::F, SC::EF>(&mut b);
            }
        }
        // preprocessed traces are public: no blinder, so a verifier can evaluate their openings
        for (trace, t) in layout.traces.iter().enumerate().filter(|(_, t)| t.has_preprocessed) {
            for c in 0..t.parts[1] {
                let j = layout.claim_index(trace, 1, c);
                vector[layout.blinder_cell(j, false)] = SC::EF::ZERO;
                vector[layout.blinder_cell(j, true)] = SC::EF::ZERO;
            }
        }
        let h = layout.stacked_height();
        let r_cols = [0, 1, 2].map(|_| (0..h).map(|_| uniform_base::<SC::F>(&mut rng) * factor).collect());
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let reserve_rng = StdRng::from_seed(seed);
        // Structured masks are views of the vector.
        let gkr_masks = (layout.gkr_layers > 0).then(|| {
            let mut m = ZkGkrMasks::<SC::EF>::zero(layout.gkr_layers);
            let mut i = 0;
            for poly in m.g.iter_mut() {
                *poly = parse_mask_poly(poly, &vector, &mut i);
            }
            for lay in 0..m.ap.len() {
                m.ap[lay] = [vector[i], vector[i + 1]];
                m.aq[lay] = [vector[i + 2], vector[i + 3]];
                i += 4;
            }
            debug_assert_eq!(i, layout.gkr_len());
            m
        });
        let batch_mask = {
            let (d0, n, deg) = (layout.batch_d0(), layout.n_max, layout.batch_deg());
            let mut i = layout.batch_offset();
            let a0 = vector[i];
            i += 1;
            let g0 = vector[i..i + d0 + 1].to_vec();
            i += d0 + 1;
            let g = (0..n).map(|j| vector[i + j * (deg + 1)..i + (j + 1) * (deg + 1)].to_vec()).collect();
            SkipMask { a0, g0, g }
        };
        Self {
            _life: core::marker::PhantomData,
            layout,
            vector,
            r_cols,
            reserve_rng,
            factor,
            gkr_masks,
            batch_mask,
            functionals: Vec::new(),
            gkr_steps: Vec::new(),
            k_p: Vec::new(),
            k_q: Vec::new(),
            air: Vec::new(),
            batch: None,
            batch_mask_sum: SC::EF::ZERO,
            batch_mask_eval: SC::EF::ZERO,
            stack_terms: Vec::new(),
            stack_r_terms: Vec::new(),
            stack_mask_sum: SC::EF::ZERO,
            external_r_terms: false,
            stack_params: None,
        }
    }

    pub fn layout(&self) -> &ZkLayout {
        &self.layout
    }

    pub fn mask_vector(&self) -> &[SC::EF] {
        &self.vector
    }

    /// The extra stacked columns of the common-main commitment (mask columns, `R_1`, `R_2`), each
    /// of the stacked height.
    pub fn zk_columns(&self) -> Vec<Vec<SC::F>> {
        let l = &self.layout;
        let h = l.stacked_height();
        let mut cols = vec![SC::F::zero_vec(h); l.mask_cols()];
        for (i, v) in self.vector.iter().enumerate() {
            for (c, &b) in v.as_basis_coefficients_slice().iter().enumerate() {
                let (col, row) = l.mask_pos(i, c);
                cols[col][row] = b;
            }
        }
        cols.extend(self.r_cols.iter().cloned());
        cols
    }

    /// A fresh random value for a reserved cell of the common-main stacked matrix.
    pub fn reserved_cell(&mut self) -> SC::F {
        uniform_base::<SC::F>(&mut self.reserve_rng) * self.factor
    }

    /// Blinder coefficients of the batch prover's view matrices of trace `trace` (per view matrix,
    /// per column, `D_EF` base-field coefficients).
    pub fn trace_blinding(&self, trace: usize) -> Vec<Vec<Vec<SC::F>>> {
        self.layout
            .view_blinder_cells(trace)
            .into_iter()
            .map(|cells| cells.into_iter().map(|i| self.vector[i].as_basis_coefficients_slice().to_vec()).collect())
            .collect()
    }

    /// ZK-GKR on the LogUp input layer; returns the batch point `xi = (mu_x, r)` (empty
    /// without interactions).
    pub fn prove_gkr<TS: FiatShamirTranscript<SC>>(
        &mut self,
        ts: &mut TS,
        leaves: &[Frac<SC::EF>],
    ) -> Result<Vec<SC::EF>, String> {
        self.prove_gkr_with(ts, leaves.len(), |ts, masks| prove_zk_gkr_steps::<SC, TS>(ts, masks, leaves))
    }

    /// [`Self::prove_gkr`] on owned leaves, freed as soon as they are read.
    pub fn prove_gkr_owned<TS: FiatShamirTranscript<SC>>(
        &mut self,
        ts: &mut TS,
        leaves: Vec<Frac<SC::EF>>,
    ) -> Result<Vec<SC::EF>, String> {
        let n = leaves.len();
        self.prove_gkr_with(ts, n, |ts, masks| prove_zk_gkr_steps_owned::<SC, TS>(ts, masks, leaves))
    }

    /// [`Self::prove_gkr`] on the leaves as columns of the even and odd leaves.
    pub fn prove_gkr_cols<TS: FiatShamirTranscript<SC>>(
        &mut self,
        ts: &mut TS,
        cols: crate::zk::gkr::LeafCols<SC::F, SC::EF>,
    ) -> Result<Vec<SC::EF>, String> {
        let n = 2 * cols.half();
        self.prove_gkr_with(ts, n, |ts, masks| crate::zk::gkr::prove_zk_gkr_steps_cols::<SC, TS>(ts, masks, cols))
    }

    /// [`Self::prove_gkr`] with device-supplied ZK-GKR steps (e.g. a GPU implementation of
    /// [`prove_zk_gkr_steps`] on its own copy of the `num_leaves` leaves). `steps` receives
    /// the transcript and the proof's ZK-GKR masks and must run exactly the transcript operations
    /// of [`prove_zk_gkr_steps`].
    #[allow(clippy::type_complexity)]
    pub fn prove_gkr_with<TS, P>(&mut self, ts: &mut TS, num_leaves: usize, steps: P) -> Result<Vec<SC::EF>, String>
    where
        TS: FiatShamirTranscript<SC>,
        P: FnOnce(
            &mut TS,
            &ZkGkrMasks<SC::EF>,
        ) -> Result<(Vec<ZkGkrStep<SC::EF>>, Vec<LinearClaim<SC::EF>>, ZkGkrOutput<SC::EF>), ZkGkrError>,
    {
        let Some(masks) = &self.gkr_masks else {
            if num_leaves != 0 {
                return Err("leaves without GKR masks".into());
            }
            return Ok(Vec::new());
        };
        if num_leaves != 1usize << self.layout.gkr_layers {
            return Err("GKR leaf count".into());
        }
        let (steps, functionals, out) = steps(ts, masks).map_err(|e| e.to_string())?;
        self.functionals.extend(functionals);
        self.gkr_steps = steps;
        let mu_x = ts.sample_ext();
        let r = &out.points[0][1..];
        (self.k_p, self.k_q) = self.layout.leaf_offsets(mu_x, r);
        let mut xi = vec![mu_x];
        xi.extend_from_slice(r);
        Ok(xi)
    }

    pub fn air_term_offsets(&mut self) -> Vec<(SC::EF, SC::EF)> {
        self.air = self.layout.air_offset_functionals(&self.k_p, &self.k_q);
        self.air
            .iter()
            .map(|[e, f]| (sparse_eval(&self.vector, e), sparse_eval(&self.vector, f)))
            .collect()
    }

    pub fn begin_batch<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, mu: SC::EF) {
        let l = &self.layout;
        let k = ZkLayout::batch_offset_functional(&self.air, mu);
        let domain = skip_domain::<SC::F, SC::EF>(l.l_skip);
        let mask_sum = self.batch_mask.domain_sum(&domain);
        ts.observe_ext(mask_sum);
        let rho: SC::EF = ts.sample_ext();
        let scale = (rho * SC::EF::from_usize(1 << l.l_skip) * SC::EF::from_u64(1u64 << l.n_max)).inverse();
        let delta = sparse_scale(&k, scale);
        let mut gstar = self.batch_mask.clone();
        gstar.a0 += sparse_eval(&self.vector, &delta);
        self.batch_mask_sum = mask_sum;
        self.batch = Some(ActiveSkip { rho, gstar, delta });
    }

    pub fn batch_round0(&self) -> Vec<SC::EF> {
        let a = self.batch.as_ref().expect("begin_batch");
        a.gstar.round0_poly().into_iter().map(|c| a.rho * c).collect()
    }

    pub fn batch_round(&self, t: usize, r0: SC::EF, prefix: &[SC::EF], x: SC::EF) -> SC::EF {
        let a = self.batch.as_ref().expect("begin_batch");
        a.rho * a.gstar.round_value(t, r0, prefix, x)
    }

    pub fn end_batch<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, r0: SC::EF, r: &[SC::EF]) {
        let a = self.batch.as_ref().expect("begin_batch");
        let l = &self.layout;
        let eval = a.gstar.eval(r0, r);
        ts.observe_ext(eval);
        self.batch_mask_eval = eval;
        self.functionals.push(batch_functional(l, &a.delta, r0, r, eval));
    }

    /// The device computes the masking term `rho (R_1 E_1 + R_2 E_2)` of the stacked reduction
    /// itself (both `R` columns are committed columns of the common main): the host then adds only
    /// the mask-column term in `stack_round0` / `stack_round`; the device reads `rho, zeta_1,
    /// zeta_2` from [`Self::stack_masking_params`] after `begin_stack` and adds `rho * (its round
    /// values)` to the messages. `G` is still computed on the host (`O(H)`).
    pub fn set_external_stack_masking(&mut self, on: bool) {
        self.external_r_terms = on;
    }

    /// `(rho, [zeta_1, zeta_2])` of the stacked-reduction masking term (after `begin_stack`).
    pub fn stack_masking_params(&self) -> Option<(SC::EF, [Vec<SC::EF>; 2])> {
        self.stack_params.clone()
    }

    /// After the stacked-reduction `lambda`: sample `gamma`, `zeta_1`, `zeta_2`, observe `G`,
    /// sample `rho` and set up the terms.
    pub fn begin_stack<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, lambda: SC::EF, r0: SC::EF) {
        let l = self.layout.clone();
        let gamma: SC::EF = ts.sample_ext();
        let zetas: [Vec<SC::EF>; 2] = [0, 1].map(|_| (0..=l.n_stack).map(|_| ts.sample_ext()).collect());
        let mut r_terms: Vec<RTerm<SC::F, SC::EF>> = (0..2)
            .map(|i| RTerm::new(l.l_skip, self.r_cols[i].clone(), &zetas[i], SC::EF::ONE))
            .collect();
        let g: SC::EF = r_terms.iter().map(|t| t.sum()).sum();
        ts.observe_ext(g);
        let rho: SC::EF = ts.sample_ext();
        self.stack_mask_sum = g;
        self.stack_params = Some((rho, zetas));
        r_terms.iter_mut().for_each(|t| t.coef = rho);
        let dense = l.dense_weights::<SC::F, SC::EF>(&self.functionals, gamma, lambda, r0);
        let cols = self.zk_columns();
        let region = l.mask_region();
        self.stack_terms = (0..l.mask_cols())
            .map(|col| DenseTerm {
                coef: SC::EF::ONE,
                a: cols[col][..region].iter().map(|&x| SC::EF::from(x)).collect(),
                b: l.mask_column_weights(&dense, col),
            })
            .collect();
        self.stack_r_terms = if self.external_r_terms { Vec::new() } else { r_terms };
    }

    pub fn stack_round0(&self) -> Vec<SC::EF> {
        let l_skip = self.layout.l_skip;
        let mut out = vec![SC::EF::ZERO; (2 << l_skip) - 1];
        for c in self
            .stack_terms
            .iter()
            .map(|t| t.round0::<SC::F>(l_skip))
            .chain(self.stack_r_terms.iter().map(|t| t.round0(l_skip)))
        {
            for (o, v) in out.iter_mut().zip(c) {
                *o += v;
            }
        }
        out
    }

    pub fn stack_fold0(&mut self, u0: SC::EF) {
        let l_skip = self.layout.l_skip;
        self.stack_terms.iter_mut().for_each(|t| t.fold0::<SC::F>(l_skip, u0));
        let r_terms = std::mem::take(&mut self.stack_r_terms);
        self.stack_terms.extend(r_terms.into_iter().map(|t| t.fold0(l_skip, u0)));
    }

    pub fn stack_round(&self) -> [SC::EF; 2] {
        self.stack_terms.iter().fold([SC::EF::ZERO; 2], |acc, t| {
            let v = t.round();
            [acc[0] + v[0], acc[1] + v[1]]
        })
    }

    pub fn stack_fold(&mut self, u: SC::EF) {
        self.stack_terms.iter_mut().for_each(|t| t.fold(u));
    }

    pub fn finish(self) -> ZkProofData<SC> {
        debug_assert!(self.functionals.iter().all(|c| {
            c.weights.iter().zip(&self.vector).map(|(&w, &m)| w * m).sum::<SC::EF>() == c.value
        }));
        ZkProofData {
            gkr_steps: self.gkr_steps,
            batch_mask_sum: self.batch_mask_sum,
            batch_mask_eval: self.batch_mask_eval,
            stack_mask_sum: self.stack_mask_sum,
        }
    }
}

fn parse_mask_poly<EF: Field>(shape: &MaskPoly<EF>, v: &[EF], i: &mut usize) -> MaskPoly<EF> {
    let a0 = v[*i];
    *i += 1;
    let g = shape
        .g
        .iter()
        .map(|gj| {
            let s = v[*i..*i + gj.len()].to_vec();
            *i += gj.len();
            s
        })
        .collect();
    MaskPoly { a0, g }
}

/// The functional `g*(r_0, r) = g(r_0, r) + delta` of the batch mask.
fn batch_functional<EF: Field>(l: &ZkLayout, delta: &[(usize, EF)], r0: EF, r: &[EF], value: EF) -> LinearClaim<EF> {
    let mut weights = vec![EF::ZERO; l.batch_offset()];
    weights.extend(SkipMask::<EF>::eval_weights_d0(l.batch_d0(), l.n_max, l.batch_deg(), r0, r));
    for &(i, w) in delta {
        if i >= weights.len() {
            weights.resize(i + 1, EF::ZERO);
        }
        weights[i] += w;
    }
    LinearClaim { weights, value }
}

/// Verifier state of the ZK layer of one proof.
pub struct ZkVerifier<'a, SC: StarkProtocolConfig> {
    layout: ZkLayout,
    data: &'a ZkProofData<SC>,
    functionals: Vec<LinearClaim<SC::EF>>,
    k_p: Sparse<SC::EF>,
    k_q: Sparse<SC::EF>,
    air: Vec<[Sparse<SC::EF>; 2]>,
    rho: SC::EF,
    delta: Sparse<SC::EF>,
    stack: Option<(SC::EF, SC::EF, SC::EF, SC::EF, [Vec<SC::EF>; 2])>,
}

impl<'a, SC: StarkProtocolConfig> ZkVerifier<'a, SC> {
    pub fn new(layout: ZkLayout, data: &'a ZkProofData<SC>) -> Self {
        Self {
            layout,
            data,
            functionals: Vec::new(),
            k_p: Vec::new(),
            k_q: Vec::new(),
            air: Vec::new(),
            rho: SC::EF::ZERO,
            delta: Vec::new(),
            stack: None,
        }
    }

    pub fn layout(&self) -> &ZkLayout {
        &self.layout
    }

    #[allow(clippy::type_complexity)]
    pub fn verify_gkr<TS: FiatShamirTranscript<SC>>(
        &mut self,
        ts: &mut TS,
        alpha: SC::EF,
    ) -> Result<(Vec<SC::EF>, SC::EF, SC::EF), String> {
        let r_layers = self.layout.gkr_layers;
        if r_layers == 0 {
            if !self.data.gkr_steps.is_empty() {
                return Err("GKR steps without interactions".into());
            }
            return Ok((Vec::new(), SC::EF::ZERO, alpha));
        }
        let (functionals, out) =
            verify_zk_gkr_steps::<SC, TS>(ts, r_layers, &self.data.gkr_steps).map_err(|e| e.to_string())?;
        self.functionals.extend(functionals);
        let mu_x: SC::EF = ts.sample_ext();
        let r = &out.points[0][1..];
        (self.k_p, self.k_q) = self.layout.leaf_offsets(mu_x, r);
        let c = &out.claims;
        let p = c[0] + mu_x * (c[1] - c[0]);
        let q = c[2] + mu_x * (c[3] - c[2]);
        let mut xi = vec![mu_x];
        xi.extend_from_slice(r);
        Ok((xi, p, q))
    }

    /// After `mu`; returns `rho G` (added to the batch sum claim).
    pub fn begin_batch<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, mu: SC::EF) -> SC::EF {
        self.air = self.layout.air_offset_functionals(&self.k_p, &self.k_q);
        let k = ZkLayout::batch_offset_functional(&self.air, mu);
        let sum = self.data.batch_mask_sum;
        ts.observe_ext(sum);
        let rho: SC::EF = ts.sample_ext();
        let l = &self.layout;
        let scale = (rho * SC::EF::from_usize(1 << l.l_skip) * SC::EF::from_u64(1u64 << l.n_max)).inverse();
        self.rho = rho;
        self.delta = sparse_scale(&k, scale);
        rho * sum
    }

    /// After the column openings; returns `rho g*(r_0, r)` (added to the evaluated claim).
    pub fn end_batch<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, r0: SC::EF, r: &[SC::EF]) -> SC::EF {
        let eval = self.data.batch_mask_eval;
        ts.observe_ext(eval);
        self.functionals.push(batch_functional(&self.layout, &self.delta, r0, r, eval));
        self.rho * eval
    }

    /// After the stacked-reduction `lambda`; returns the claim addition
    /// `sum_k gamma^{k+1} v_k + rho G`.
    pub fn begin_stack<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, lambda: SC::EF, r0: SC::EF) -> SC::EF {
        let gamma: SC::EF = ts.sample_ext();
        let n_stack = self.layout.n_stack;
        let zetas: [Vec<SC::EF>; 2] = [0, 1].map(|_| (0..=n_stack).map(|_| ts.sample_ext()).collect());
        let g = self.data.stack_mask_sum;
        ts.observe_ext(g);
        let rho: SC::EF = ts.sample_ext();
        let mut v = SC::EF::ZERO;
        let mut gp = gamma;
        for f in &self.functionals {
            v += gp * f.value;
            gp *= gamma;
        }
        self.stack = Some((gamma, lambda, r0, rho, zetas));
        v + rho * g
    }

    /// The final-check addition `sum_c W_c(u) M_c(u) + rho (R_1(u) E_1(u) + R_2(u) E_2(u))`, from
    /// the stacking openings of the ZK columns.
    pub fn end_stack(&self, u: &[SC::EF], zk_openings: &[SC::EF]) -> SC::EF {
        let (gamma, lambda, r0, rho, zetas) = self.stack.as_ref().expect("begin_stack");
        let l = &self.layout;
        let dense = l.dense_weights::<SC::F, SC::EF>(&self.functionals, *gamma, *lambda, *r0);
        let mc = l.mask_cols();
        let mut out = SC::EF::ZERO;
        for col in 0..mc {
            let w = l.mask_column_weights(&dense, col);
            out += eval_region::<SC::F, SC::EF>(l.l_skip, &w, u) * zk_openings[col];
        }
        for (i, z) in zetas.iter().enumerate() {
            out += *rho * eval_eq_prism(l.l_skip, u, z) * zk_openings[mc + i];
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use p3_baby_bear::BabyBear as F;
    use p3_field::{extension::BinomialExtensionField, PrimeCharacteristicRing};
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;
    use crate::zk::masked_skip_sumcheck::{horner, interpolate_on_domain};

    type EF = BinomialExtensionField<F, 4>;

    /// The DFT-based round 0 / fold 0 equal the direct interpolation (byte-identical proofs).
    #[test]
    fn dense_and_r_terms_match_direct_interpolation() {
        let mut rng = StdRng::seed_from_u64(5);
        for l_skip in [0usize, 1, 2, 4] {
            let l = 1usize << l_skip;
            let n = 3;
            let h = l << n;
            let domain = skip_domain::<F, EF>(l_skip);
            let a: Vec<EF> = (0..h).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
            let b: Vec<EF> = (0..h).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
            let naive = |a: &[EF], b: &[EF]| -> Vec<EF> {
                let mut p = vec![EF::ZERO; 2 * l - 1];
                for y in 0..a.len() / l {
                    let ca = interpolate_on_domain(&a[y * l..(y + 1) * l], &domain);
                    let cb = interpolate_on_domain(&b[y * l..(y + 1) * l], &domain);
                    for (i, &x) in ca.iter().enumerate() {
                        for (j, &z) in cb.iter().enumerate() {
                            p[i + j] += x * z;
                        }
                    }
                }
                p
            };
            let coef = uniform_ext::<F, EF>(&mut rng);
            let t = DenseTerm { coef, a: a.clone(), b: b.clone() };
            let want: Vec<EF> = naive(&a, &b).into_iter().map(|c| c * coef).collect();
            assert_eq!(t.round0::<F>(l_skip), want, "dense round 0, l_skip {l_skip}");
            let u0 = uniform_ext::<F, EF>(&mut rng);
            let mut t2 = DenseTerm { coef, a: a.clone(), b: b.clone() };
            t2.fold0::<F>(l_skip, u0);
            let fa: Vec<EF> = a.chunks(l).map(|blk| horner(&interpolate_on_domain(blk, &domain), u0)).collect();
            assert_eq!(t2.a, fa, "dense fold 0");
            // R term against the dense term with the full eq_prism table.
            let r: Vec<F> = (0..h).map(|_| uniform_base::<F>(&mut rng)).collect();
            let zeta: Vec<EF> = (0..=n).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
            let lz = skip_lagrange::<F, EF>(l_skip, zeta[0]);
            let ey = evals_eq_hypercube(&zeta[1..]);
            let e: Vec<EF> = (0..h).map(|x| lz[x % l] * ey[x / l]).collect();
            let ra: Vec<EF> = r.iter().map(|&x| EF::from(x)).collect();
            let rt = RTerm::new(l_skip, r, &zeta, coef);
            let want: Vec<EF> = naive(&ra, &e).into_iter().map(|c| c * coef).collect();
            assert_eq!(rt.round0(l_skip), want, "R round 0");
            assert_eq!(rt.sum(), ra.iter().zip(&e).map(|(&x, &y)| x * y).sum::<EF>(), "R sum");
            let folded = rt.fold0(l_skip, u0);
            let fe: Vec<EF> = e.chunks(l).map(|blk| horner(&interpolate_on_domain(blk, &domain), u0)).collect();
            assert_eq!(folded.b, fe, "R fold 0 weights");
        }
    }
}
