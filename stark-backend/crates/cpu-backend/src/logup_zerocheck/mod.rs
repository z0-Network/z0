//! Row-major LogupZerocheck implementation.
//!
//! Optimizations over the reference backend:
//! 1. Eliminates full row-major → col-major conversion for round 0 sumcheck
//! 2. Uses batch DFT on extracted row-major blocks, leveraging SIMD through plonky3's butterfly
//!    operations (PackedField in apply_to_rows)
//! 3. Direct row-major access for constraint/interaction evaluation

use std::{
    cmp::max,
    iter::{self, zip},
    mem::take,
    ops::{Add, Mul, Neg, Sub},
};

use itertools::{izip, Itertools};
use openvm_stark_backend::{
    air_builders::symbolic::{
        symbolic_expression::SymbolicEvaluator,
        symbolic_variable::{Entry, SymbolicVariable},
        SymbolicConstraints, SymbolicConstraintsDag, SymbolicExpressionDag, SymbolicExpressionNode,
    },
    calculate_n_logup,
    dft::Radix2BowersSerial,
    interaction::SymbolicInteraction,
    poly_common::{eq_uni_poly, eval_eq_mle, eval_eq_sharp_uni, eval_eq_uni, UnivariatePoly},
    proof::{column_openings_by_rot_cols, BatchConstraintProof, GkrProof},
    prover::{
        error::LogupZerocheckError,
        fractional_sumcheck_gkr::{fractional_sumcheck_owned, Frac},
        poly::{eq_sharp_uni_poly, evals_eq_hypercubes},
        stacked_pcs::StackedLayout,
        sumcheck::sumcheck_round0_deg,
        AirProvingContext, DeviceMultiStarkProvingKey, MatrixDimensions, ProverBackend,
        ProvingContext,
    },
    FiatShamirTranscript, StarkProtocolConfig,
};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{
    batch_multiplicative_inverse, ExtensionField, Field, PackedValue, PrimeCharacteristicRing,
    TwoAdicField,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_util::log2_strict_usize;
use tracing::{debug, info_span, instrument};

use crate::backend::CpuBackend;

// ============================================================================
// Batch DFT helpers for row-major sumcheck
// ============================================================================

/// Extract `2^l_skip` rows from a row-major matrix for hypercube point `x`.
/// Returns a RowMajorMatrix suitable for batch DFT.
///
/// For the hyperprism D_n evaluation, the rows for point `x` are:
///   row[(x << l_skip) + z + offset] for z = 0..2^l_skip
/// where offset=1 for rotation, 0 otherwise.
#[inline]
fn extract_rm_block<F: TwoAdicField>(
    rm: &RowMajorMatrix<F>,
    x: usize,
    l_skip: usize,
    offset: usize,
) -> RowMajorMatrix<F> {
    let height = rm.values.len() / rm.width;
    let w = rm.width;
    let sz = 1usize << l_skip;
    let base = x << l_skip;
    let mut vals = Vec::with_capacity(sz * w);
    for z in 0..sz {
        let r = (base + z + offset) % height;
        let start = r * w;
        vals.extend_from_slice(&rm.values[start..start + w]);
    }
    RowMajorMatrix::new(vals, w)
}

/// Batch coset DFT: given iDFT'd coefficients in a RowMajorMatrix,
/// evaluate on the coset `shift * D` where D = <omega_skip>.
///
/// Steps: 1. Multiply row i by shift^i (twisting)
///        2. Forward batch DFT
#[inline]
fn batch_coset_dft<F: TwoAdicField>(coeffs: &RowMajorMatrix<F>, shift: F) -> RowMajorMatrix<F> {
    let w = coeffs.width;
    let mut mat = coeffs.clone();
    // Twist: multiply row i by shift^i
    let mut s = F::ONE;
    for chunk in mat.values.chunks_exact_mut(w) {
        if s != F::ONE {
            for v in chunk.iter_mut() {
                *v *= s;
            }
        }
        s *= shift;
    }
    Radix2BowersSerial.dft_batch(mat)
}

/// Extract blocks from selector/trace matrices, iDFT them, and compute coset evaluations.
///
/// Shared between `sumcheck_uni_round0_batch` and `sumcheck_uni_round0_zerocheck_packed`.
fn extract_and_dft_blocks<F: TwoAdicField>(
    x: usize,
    l_skip: usize,
    rm_mats: &[(&RowMajorMatrix<F>, bool)],
    sels_rm: &RowMajorMatrix<F>,
    coset_shifts: &[F],
    blind: &[Option<&[F]>],
) -> (Vec<RowMajorMatrix<F>>, Vec<Vec<RowMajorMatrix<F>>>) {
    let dft = Radix2BowersSerial;

    let sels_block = extract_rm_block(sels_rm, x, l_skip, 0);
    let sels_coeffs = dft.idft_batch(sels_block);
    let sels_cosets = coset_shifts
        .iter()
        .map(|&shift| batch_coset_dft(&sels_coeffs, shift))
        .collect();

    let mat_coeffs: Vec<RowMajorMatrix<F>> = rm_mats
        .iter()
        .map(|(rm, is_rot)| {
            let block = extract_rm_block(rm, x, l_skip, usize::from(*is_rot));
            dft.idft_batch(block)
        })
        .collect();
    #[allow(unused_mut)]
    let mut mat_cosets: Vec<Vec<RowMajorMatrix<F>>> = mat_coeffs
        .iter()
        .map(|coeffs| {
            coset_shifts
                .iter()
                .map(|&shift| batch_coset_dft(coeffs, shift))
                .collect()
        })
        .collect();
    // z0 fork, feature `zk` (M3.5): virtual blinding `T + Z_D B` at every coset point; `blind[i]`
    // is the `blind_table` of matrix `i` (`[(coset << l_skip | z) * width + col]`).
    for (cosets, b) in mat_cosets.iter_mut().zip(blind) {
        if let Some(table) = b {
            for (ci, m) in cosets.iter_mut().enumerate() {
                let len = m.values.len();
                for (v, &t) in m.values.iter_mut().zip(&table[ci * len..(ci + 1) * len]) {
                    *v += t;
                }
            }
        }
    }

    (sels_cosets, mat_cosets)
}

/// Barycentric weights of the PLE fold at `r`: `omega^i / (r - omega^i)` per row of a coset and
/// the factor `(r^N - 1) / N`, `N = 2^l_skip`.
struct PleWeights<EF> {
    col_scale: Vec<EF>,
    scaling: EF,
}

impl<EF: Field> PleWeights<EF> {
    fn new<F>(l_skip: usize, r: EF) -> Self
    where
        F: TwoAdicField,
        EF: ExtensionField<F>,
    {
        let omega_pows: Vec<F> = F::two_adic_generator(l_skip).powers().take(1 << l_skip).collect_vec();
        let denoms: Vec<EF> = omega_pows.iter().map(|&x| r - EF::from(x)).collect_vec();
        let inv_denoms = batch_multiplicative_inverse(&denoms);
        let col_scale = omega_pows.iter().zip(&inv_denoms).map(|(&sg, &inv)| inv * sg).collect_vec();
        let scaling = (r.exp_power_of_2(l_skip) - EF::ONE) * EF::from_usize(1 << l_skip).inverse();
        Self { col_scale, scaling }
    }
}

/// Row `x` of the PLE fold of `rm` (read one row down when `is_rot`), plus `shifts` per column.
fn ple_row<F: Field, EF: ExtensionField<F>>(
    l_skip: usize,
    rm: &RowMajorMatrix<F>,
    is_rot: bool,
    w: &PleWeights<EF>,
    x: usize,
    shifts: &[EF],
    out: &mut [EF],
) {
    let width = rm.width;
    let height = rm.values.len() / width;
    out.fill(EF::ZERO);
    for (z, &c) in w.col_scale.iter().enumerate() {
        let row_idx = ((x << l_skip) + z + usize::from(is_rot)) % height;
        let row = &rm.values[row_idx * width..][..width];
        for (o, &val) in out.iter_mut().zip(row) {
            *o += c * val;
        }
    }
    for o in out.iter_mut() {
        *o *= w.scaling;
    }
    for (o, &s) in out.iter_mut().zip(shifts) {
        *o += s;
    }
}

/// Fold PLE evaluations directly from row-major data: each output row is a weighted sum of
/// `2^l_skip` contiguous input rows (barycentric interpolation at `r`).
fn fold_ple_evals_rowmajor<F, EF>(
    l_skip: usize,
    rm: &RowMajorMatrix<F>,
    is_rot: bool,
    r: EF,
    shifts: &[EF],
) -> RowMajorMatrix<EF>
where
    F: TwoAdicField,
    EF: ExtensionField<F> + TwoAdicField,
{
    let width = rm.width;
    let height = rm.values.len() / width;
    let new_height = height.max(1 << l_skip) >> l_skip;
    let w = PleWeights::new::<F>(l_skip, r);
    let mut values = EF::zero_vec(new_height * width);
    values
        .par_chunks_mut(width)
        .enumerate()
        .for_each(|(x, out)| ple_row(l_skip, rm, is_rot, &w, x, shifts, out));
    RowMajorMatrix::new(values, width)
}

/// Run the round-0 sumcheck using batch DFT from row-major data.
///
/// This replaces the pattern of: to_col_major_owned → sumcheck_uni_round0_poly
/// with direct row-major block extraction → batch iDFT → batch coset DFT → callback.
///
/// Key optimizations:
/// 1. No full matrix transpose (saves ~100-200ms allocation + O(n) work)
/// 2. Batch DFT processes all columns at once; butterfly `apply_to_rows` uses PackedField SIMD
/// 3. Row extraction from row-major is contiguous (cache-friendly)
fn sumcheck_uni_round0_batch<F, EF, FN, const WD: usize>(
    l_skip: usize,
    n: usize,
    d: usize,
    rm_mats: &[(&RowMajorMatrix<F>, bool)],
    sels_rm: &RowMajorMatrix<F>,
    blind: &[Option<&[F]>],
    w: FN,
) -> [UnivariatePoly<EF>; WD]
where
    F: TwoAdicField,
    EF: ExtensionField<F> + TwoAdicField,
    FN: Fn(F, usize, &[Vec<F>]) -> [EF; WD] + Sync,
{
    if d == 0 {
        return std::array::from_fn(|_| UnivariatePoly::new(vec![]));
    }
    let g = F::GENERATOR;
    let omega_skip = F::two_adic_generator(l_skip);
    let coset_shifts: Vec<F> = g.powers().skip(1).take(d).collect_vec();
    let skip_sz = 1usize << l_skip;

    // Map-Reduce over x ∈ H_n
    let evals = (0..1usize << n).into_par_iter().map(|x| {
        let (sels_cosets, mat_cosets) =
            extract_and_dft_blocks(x, l_skip, rm_mats, sels_rm, &coset_shifts, blind);

        // Pre-allocate row_parts buffers: reused across all z-points to avoid
        // per-z-point allocation (saves ~1.4GB of allocations for keccakf)
        let sels_w = sels_cosets[0].width;
        let mut row_parts: Vec<Vec<F>> = Vec::with_capacity(1 + mat_cosets.len());
        row_parts.push(vec![F::ZERO; sels_w]);
        for mc in &mat_cosets {
            row_parts.push(vec![F::ZERO; mc[0].width]);
        }

        // Evaluate callback at each z-point across all cosets
        let mut results = Vec::with_capacity(d * skip_sz);
        for (z_idx, z) in omega_skip.powers().take(skip_sz).enumerate() {
            for (ci, &shift) in coset_shifts.iter().enumerate() {
                // Copy into pre-allocated buffers (no new allocation)
                let ss = z_idx * sels_w;
                row_parts[0].copy_from_slice(&sels_cosets[ci].values[ss..ss + sels_w]);

                for (mat_idx, mc) in mat_cosets.iter().enumerate() {
                    let mw = mc[ci].width;
                    let ms = z_idx * mw;
                    row_parts[1 + mat_idx].copy_from_slice(&mc[ci].values[ms..ms + mw]);
                }

                results.push(w(shift * z, x, &row_parts));
            }
        }
        results
    });

    // Reduce: sum over H_n
    let hypercube_sum = |mut acc: Vec<[EF; WD]>, x: Vec<[EF; WD]>| {
        for (acc_i, x_i) in acc.iter_mut().zip(x) {
            for (a, b) in acc_i.iter_mut().zip(x_i) {
                *a += b;
            }
        }
        acc
    };
    cfg_if::cfg_if! {
        if #[cfg(feature = "parallel")] {
            let evals = evals.reduce(
                || vec![[EF::ZERO; WD]; d << l_skip],
                hypercube_sum,
            );
        } else {
            let evals: Vec<_> = evals.collect();
            let evals = evals.into_iter().fold(
                vec![[EF::ZERO; WD]; d << l_skip],
                hypercube_sum,
            );
        }
    }

    // Assemble polynomial from coset evaluations
    std::array::from_fn(|i| {
        let values: Vec<EF> = evals.iter().map(|x| x[i]).collect_vec();
        UnivariatePoly::from_geometric_cosets_evals_idft(RowMajorMatrix::new(values, d), g, g)
    })
}

/// Packed SIMD zerocheck round 0: evaluates the constraint DAG for WIDTH
/// z-points simultaneously using F::Packing, reducing DAG walks by WIDTH×.
///
/// On aarch64/NEON (WIDTH=4): reduces 32 DAG walks to 8 per x-point.
/// On x86/AVX2 (WIDTH=8): reduces 32 DAG walks to 4 per x-point.
///
/// The zerofier `(shift*z)^(2^l_skip) - 1 = shift^(2^l_skip) - 1` is
/// constant per coset (since z^(2^l_skip) = 1 for z in D_{l_skip}),
/// so we precompute zerofier_inv per coset.
fn sumcheck_uni_round0_zerocheck_packed<SC>(
    l_skip: usize,
    n: usize,
    d: usize,
    rm_mats: &[(&RowMajorMatrix<SC::F>, bool)],
    sels_rm: &RowMajorMatrix<SC::F>,
    blind: &[Option<&[SC::F]>],
    helper: &RowMajorEvalHelper<'_, SC>,
    eq_xi: &[SC::EF],
    lambda_pows: &[SC::EF],
) -> UnivariatePoly<SC::EF>
where
    SC: StarkProtocolConfig,
    SC::F: TwoAdicField,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
{
    if d == 0 {
        return UnivariatePoly::new(vec![]);
    }
    let g = SC::F::GENERATOR;
    let coset_shifts: Vec<SC::F> = g.powers().skip(1).take(d).collect_vec();
    let skip_sz = 1usize << l_skip;
    let width = <SC::F as Field>::Packing::WIDTH;

    // Precompute zerofier_inv per coset: shift^(2^l_skip) - 1 is constant per coset
    let zerofier_invs: Vec<SC::F> = coset_shifts
        .iter()
        .map(|&shift| (shift.exp_power_of_2(l_skip) - SC::F::ONE).inverse())
        .collect();

    // Map-Reduce over x ∈ H_n
    let evals = (0..1usize << n).into_par_iter().map(|x| {
        let eq = eq_xi[x];

        let (sels_cosets, mat_cosets) =
            extract_and_dft_blocks(x, l_skip, rm_mats, sels_rm, &coset_shifts, blind);

        // Pre-allocate packed row_parts buffers
        let sels_w = sels_cosets[0].width;
        let mut packed_row_parts: Vec<Vec<<SC::F as Field>::Packing>> =
            Vec::with_capacity(1 + mat_cosets.len());
        packed_row_parts.push(vec![<SC::F as Field>::Packing::default(); sels_w]);
        for mc in &mat_cosets {
            packed_row_parts.push(vec![<SC::F as Field>::Packing::default(); mc[0].width]);
        }

        // Pre-allocate DAG node buffer (reused across all packed evaluations)
        let mut node_buf: Vec<<SC::F as Field>::Packing> =
            Vec::with_capacity(helper.constraints_dag.nodes.len());

        // Results: d * skip_sz evaluations in EF
        let mut results: Vec<SC::EF> = vec![SC::EF::ZERO; d * skip_sz];

        // Process z-points in packs of WIDTH
        for z_base in (0..skip_sz).step_by(width) {
            let z_count = width.min(skip_sz - z_base);

            for (ci, &zerofier_inv) in zerofier_invs.iter().enumerate() {
                // Pack WIDTH z-points' column values into F::Packing vectors
                // Selectors (3 columns)
                for col in 0..sels_w {
                    packed_row_parts[0][col] = <SC::F as Field>::Packing::from_fn(|lane| {
                        if lane < z_count {
                            sels_cosets[ci].values[(z_base + lane) * sels_w + col]
                        } else {
                            SC::F::ZERO
                        }
                    });
                }

                // Trace matrices
                for (mat_idx, mc) in mat_cosets.iter().enumerate() {
                    let mw = mc[ci].width;
                    for col in 0..mw {
                        packed_row_parts[1 + mat_idx][col] =
                            <SC::F as Field>::Packing::from_fn(|lane| {
                                if lane < z_count {
                                    mc[ci].values[(z_base + lane) * mw + col]
                                } else {
                                    SC::F::ZERO
                                }
                            });
                    }
                }

                // Evaluate DAG once for WIDTH z-points simultaneously
                let evaluator = helper.evaluator_packed(&packed_row_parts);
                eval_nodes_into(&evaluator, &helper.constraints_dag.nodes, &mut node_buf);

                // Unpack lanes: accumulate constraint_eval per lane, multiply by eq * zerofier_inv
                for lane in 0..z_count {
                    let constraint_eval: SC::EF =
                        zip(lambda_pows, &helper.constraints_dag.constraint_idx)
                            .fold(SC::EF::ZERO, |acc, (&lp, &idx)| {
                                acc + lp * node_buf[idx].as_slice()[lane]
                            });
                    let z_idx = z_base + lane;
                    results[z_idx * d + ci] += eq * constraint_eval * zerofier_inv;
                }
            }
        }
        results
    });

    // Reduce: sum over H_n
    let hypercube_sum = |mut acc: Vec<SC::EF>, x: Vec<SC::EF>| {
        for (a, b) in acc.iter_mut().zip(x) {
            *a += b;
        }
        acc
    };
    cfg_if::cfg_if! {
        if #[cfg(feature = "parallel")] {
            let evals = evals.reduce(
                || vec![SC::EF::ZERO; d << l_skip],
                hypercube_sum,
            );
        } else {
            let evals: Vec<_> = evals.collect();
            let evals = evals.into_iter().fold(
                vec![SC::EF::ZERO; d << l_skip],
                hypercube_sum,
            );
        }
    }

    // Assemble polynomial from coset evaluations
    let values: Vec<SC::EF> = evals;
    UnivariatePoly::from_geometric_cosets_evals_idft(RowMajorMatrix::new(values, d), g, g)
}

// ============================================================================
// Constraint evaluator (duplicated from stark-backend since it's pub(super))
// ============================================================================

struct ViewPair<T> {
    local: *const T,
    next: Option<*const T>,
}

// SAFETY: ViewPair is safe to send between threads as long as the underlying
// data (pointed to by the raw pointers) is valid and shared immutably.
unsafe impl<T: Send> Send for ViewPair<T> {}
unsafe impl<T: Sync> Sync for ViewPair<T> {}

impl<T> ViewPair<T> {
    fn new(local: &[T], next: Option<&[T]>) -> Self {
        Self {
            local: local.as_ptr(),
            next: next.map(|nxt| nxt.as_ptr()),
        }
    }

    /// SAFETY: no matrix bounds checks are done.
    unsafe fn get(&self, row_offset: usize, column_idx: usize) -> &T {
        match row_offset {
            0 => &*self.local.add(column_idx),
            1 => &*self.next.unwrap_unchecked().add(column_idx),
            _ => panic!("row offset {row_offset} not supported"),
        }
    }
}

struct ConstraintEvaluator<'a, F, EF> {
    preprocessed: Option<ViewPair<EF>>,
    partitioned_main: Vec<ViewPair<EF>>,
    is_first_row: EF,
    is_last_row: EF,
    is_transition: EF,
    public_values: &'a [F],
}

impl<F: Field, EF: ExtensionField<F>> SymbolicEvaluator<F, EF> for ConstraintEvaluator<'_, F, EF> {
    fn eval_const(&self, c: F) -> EF {
        c.into()
    }
    fn eval_is_first_row(&self) -> EF {
        self.is_first_row
    }
    fn eval_is_last_row(&self) -> EF {
        self.is_last_row
    }
    fn eval_is_transition(&self) -> EF {
        self.is_transition
    }

    fn eval_var(&self, symbolic_var: SymbolicVariable<F>) -> EF {
        let index = symbolic_var.index;
        match symbolic_var.entry {
            Entry::Preprocessed { offset } => unsafe {
                *self
                    .preprocessed
                    .as_ref()
                    .unwrap_unchecked()
                    .get(offset, index)
            },
            Entry::Main { part_index, offset } => unsafe {
                *self.partitioned_main[part_index].get(offset, index)
            },
            Entry::Public => unsafe { EF::from(*self.public_values.get_unchecked(index)) },
            Entry::Challenge => unreachable!("challenge not supported"),
        }
    }
}

// ============================================================================
// Packed constraint evaluator (SIMD: evaluates DAG in F::Packing)
// ============================================================================

/// Evaluates the constraint DAG using packed base field (F::Packing), processing
/// WIDTH independent evaluations simultaneously via SIMD.
///
/// On aarch64/NEON: WIDTH=4, on x86/AVX2: WIDTH=8, scalar fallback: WIDTH=1.
/// This reduces the number of DAG walks from N to ceil(N/WIDTH), cutting
/// cache misses on the ~30K-node DAG by WIDTH×.
struct PackedConstraintEvaluator<'a, F: Field> {
    preprocessed: Option<ViewPair<F::Packing>>,
    partitioned_main: Vec<ViewPair<F::Packing>>,
    is_first_row: F::Packing,
    is_last_row: F::Packing,
    is_transition: F::Packing,
    public_values: &'a [F],
}

impl<F: Field> SymbolicEvaluator<F, F::Packing> for PackedConstraintEvaluator<'_, F> {
    fn eval_const(&self, c: F) -> F::Packing {
        F::Packing::from_fn(|_| c)
    }
    fn eval_is_first_row(&self) -> F::Packing {
        self.is_first_row
    }
    fn eval_is_last_row(&self) -> F::Packing {
        self.is_last_row
    }
    fn eval_is_transition(&self) -> F::Packing {
        self.is_transition
    }

    fn eval_var(&self, symbolic_var: SymbolicVariable<F>) -> F::Packing {
        let index = symbolic_var.index;
        match symbolic_var.entry {
            Entry::Preprocessed { offset } => unsafe {
                *self
                    .preprocessed
                    .as_ref()
                    .unwrap_unchecked()
                    .get(offset, index)
            },
            Entry::Main { part_index, offset } => unsafe {
                *self.partitioned_main[part_index].get(offset, index)
            },
            Entry::Public => unsafe {
                F::Packing::from_fn(|_| *self.public_values.get_unchecked(index))
            },
            Entry::Challenge => unreachable!("challenge not supported"),
        }
    }
}

/// Evaluate DAG nodes into a pre-allocated buffer, avoiding per-call allocation.
/// The buffer is cleared and reused across calls, saving ~120KB allocation per
/// invocation for typical KeccakAir DAGs (~30K nodes).
#[inline]
fn eval_nodes_into<F, E>(
    evaluator: &impl SymbolicEvaluator<F, E>,
    nodes: &[SymbolicExpressionNode<F>],
    buf: &mut Vec<E>,
) where
    F: Field,
    E: Add<E, Output = E> + Sub<E, Output = E> + Mul<E, Output = E> + Neg<Output = E> + Clone,
{
    buf.clear();
    for node in nodes {
        let val = match *node {
            SymbolicExpressionNode::Variable(var) => evaluator.eval_var(var),
            SymbolicExpressionNode::Constant(c) => evaluator.eval_const(c),
            SymbolicExpressionNode::Add {
                left_idx,
                right_idx,
                ..
            } => buf[left_idx].clone() + buf[right_idx].clone(),
            SymbolicExpressionNode::Sub {
                left_idx,
                right_idx,
                ..
            } => buf[left_idx].clone() - buf[right_idx].clone(),
            SymbolicExpressionNode::Neg { idx, .. } => -buf[idx].clone(),
            SymbolicExpressionNode::Mul {
                left_idx,
                right_idx,
                ..
            } => buf[left_idx].clone() * buf[right_idx].clone(),
            SymbolicExpressionNode::IsFirstRow => evaluator.eval_is_first_row(),
            SymbolicExpressionNode::IsLastRow => evaluator.eval_is_last_row(),
            SymbolicExpressionNode::IsTransition => evaluator.eval_is_transition(),
        };
        buf.push(val);
    }
}

// ============================================================================
// RowMajorEvalHelper
// ============================================================================

/// Evaluation helper for a single AIR, storing preprocessed trace as row-major.
pub(crate) struct RowMajorEvalHelper<'a, SC: StarkProtocolConfig> {
    pub constraints_dag: &'a SymbolicExpressionDag<SC::F>,
    pub interactions: Vec<SymbolicInteraction<SC::F>>,
    pub public_values: Vec<SC::F>,
    pub preprocessed_trace: Option<&'a RowMajorMatrix<SC::F>>,
    pub needs_next: bool,
    /// Per opening part, per column: the rotated opening is sent (a constraint reads it).
    pub rot: Vec<Vec<bool>>,
    pub constraint_degree: u8,
}

impl<'a, SC: StarkProtocolConfig> RowMajorEvalHelper<'a, SC>
where
    SC::F: TwoAdicField,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
{
    pub fn has_preprocessed(&self) -> bool {
        self.preprocessed_trace.is_some()
    }

    /// Returns list of (&RowMajorMatrix, is_rot) in order:
    /// - (if preprocessed) (preprocessed, false), (preprocessed, true)
    /// - for each cached: (cached_i, false), (cached_i, true)
    /// - (common, false), (common, true)
    pub fn view_mats_rowmaj(
        &self,
        ctx: &'a AirProvingContext<CpuBackend<SC>>,
    ) -> Vec<(&'a RowMajorMatrix<SC::F>, bool)> {
        let base_mats = usize::from(self.has_preprocessed()) + 1 + ctx.cached_mains.len();
        let cap = if self.needs_next {
            2 * base_mats
        } else {
            base_mats
        };
        let mut mats = Vec::with_capacity(cap);
        if let Some(pp) = self.preprocessed_trace {
            mats.push((pp, false));
            if self.needs_next {
                mats.push((pp, true));
            }
        }
        for cd in &ctx.cached_mains {
            mats.push((&cd.trace, false));
            if self.needs_next {
                mats.push((&cd.trace, true));
            }
        }
        mats.push((&ctx.common_main, false));
        if self.needs_next {
            mats.push((&ctx.common_main, true));
        }
        mats
    }

    /// Build view pairs from row_parts, splitting preprocessed from main partitions.
    fn build_view_pairs<T>(&self, row_parts: &[Vec<T>]) -> (Option<ViewPair<T>>, Vec<ViewPair<T>>) {
        let mut view_pairs = if self.needs_next {
            let mut chunks = row_parts[1..].chunks_exact(2);
            let pairs = chunks
                .by_ref()
                .map(|pair| ViewPair::new(&pair[0], Some(&pair[1][..])))
                .collect_vec();
            debug_assert!(chunks.remainder().is_empty());
            pairs
        } else {
            row_parts[1..]
                .iter()
                .map(|part| ViewPair::new(part, None))
                .collect_vec()
        };
        let preprocessed = if self.has_preprocessed() {
            Some(view_pairs.remove(0))
        } else {
            None
        };
        (preprocessed, view_pairs)
    }

    fn evaluator<FF: ExtensionField<SC::F>>(
        &self,
        row_parts: &[Vec<FF>],
    ) -> ConstraintEvaluator<'_, SC::F, FF> {
        let sels = &row_parts[0];
        let (preprocessed, partitioned_main) = self.build_view_pairs(row_parts);
        ConstraintEvaluator {
            preprocessed,
            partitioned_main,
            is_first_row: sels[0],
            is_transition: sels[1],
            is_last_row: sels[2],
            public_values: &self.public_values,
        }
    }

    pub fn acc_constraints<FF: ExtensionField<SC::F>, EF: ExtensionField<FF>>(
        &self,
        row_parts: &[Vec<FF>],
        lambda_pows: &[EF],
    ) -> EF {
        let evaluator = self.evaluator(row_parts);
        let nodes = evaluator.eval_nodes(&self.constraints_dag.nodes);
        zip(lambda_pows, &self.constraints_dag.constraint_idx)
            .fold(EF::ZERO, |acc, (&lambda_pow, &idx)| {
                acc + lambda_pow * nodes[idx]
            })
    }

    fn evaluator_packed(
        &self,
        row_parts: &[Vec<<SC::F as Field>::Packing>],
    ) -> PackedConstraintEvaluator<'_, SC::F> {
        let sels = &row_parts[0];
        let (preprocessed, partitioned_main) = self.build_view_pairs(row_parts);
        PackedConstraintEvaluator {
            preprocessed,
            partitioned_main,
            is_first_row: sels[0],
            is_transition: sels[1],
            is_last_row: sels[2],
            public_values: &self.public_values,
        }
    }

    pub fn acc_interactions<FF, EF>(
        &self,
        row_parts: &[Vec<FF>],
        beta_pows: &[EF],
        eq_3bs: &[EF],
    ) -> [EF; 2]
    where
        FF: ExtensionField<SC::F>,
        EF: ExtensionField<FF> + ExtensionField<SC::F>,
    {
        let interaction_evals = self.eval_interactions(row_parts, beta_pows);
        let mut numer = EF::ZERO;
        let mut denom = EF::ZERO;
        for (&eq_3b, eval) in zip(eq_3bs, interaction_evals) {
            numer += eq_3b * eval.0;
            denom += eq_3b * eval.1;
        }
        [numer, denom]
    }

    pub fn eval_interactions<FF, EF>(
        &self,
        row_parts: &[Vec<FF>],
        beta_pows: &[EF],
    ) -> Vec<(FF, EF)>
    where
        FF: ExtensionField<SC::F>,
        EF: ExtensionField<FF> + ExtensionField<SC::F>,
    {
        let evaluator = self.evaluator(row_parts);
        self.interactions
            .iter()
            .map(|interaction| {
                let b = SC::F::from_u32(interaction.bus_index as u32 + 1);
                let msg_len = interaction.message.len();
                assert!(msg_len <= beta_pows.len());
                let denom = zip(&interaction.message, beta_pows).fold(
                    beta_pows[msg_len] * b,
                    |h_beta, (msg_j, &beta_j)| {
                        let msg_j_eval = evaluator.eval_expr(msg_j);
                        h_beta + beta_j * msg_j_eval
                    },
                );
                let numer = evaluator.eval_expr(&interaction.count);
                (numer, denom)
            })
            .collect()
    }
}

// ============================================================================
// LogupZerocheckRowMajor
// ============================================================================

pub(crate) struct LogupZerocheckRowMajor<'a, SC: StarkProtocolConfig> {
    pub beta_pows: Vec<SC::EF>,

    pub l_skip: usize,
    pub n_logup: usize,

    pub omega_skip_pows: Vec<SC::F>,

    pub interactions_layout: StackedLayout,
    pub(crate) eval_helpers: Vec<RowMajorEvalHelper<'a, SC>>,
    pub constraint_degree: usize,
    pub n_per_trace: Vec<isize>,
    max_num_constraints: usize,

    pub xi: Vec<SC::EF>,
    lambda_pows: Vec<SC::EF>,
    eq_xi_per_trace: Vec<Vec<SC::EF>>,
    eq_3b_per_trace: Vec<Vec<SC::EF>>,
    sels_per_trace_base: Vec<RowMajorMatrix<SC::F>>,
    pub mat_evals_per_trace: Vec<Vec<RowMajorMatrix<SC::EF>>>,
    pub sels_per_trace: Vec<RowMajorMatrix<SC::EF>>,
    /// Traces whose PLE fold is not kept: round 1 reads it a block at a time from the trace,
    /// and its fold at `r_1` is the first one stored. Empty for the others.
    ple_base: Vec<Vec<(&'a RowMajorMatrix<SC::F>, bool)>>,
    ple_shifts: Vec<Vec<Vec<SC::EF>>>,
    ple_weights: Option<PleWeights<SC::EF>>,
    pub(crate) zerocheck_tilde_evals: Vec<SC::EF>,
    pub(crate) logup_tilde_evals: Vec<[SC::EF; 2]>,

    pub(crate) prev_s_eval: SC::EF,
    pub(crate) eq_ns: Vec<SC::EF>,
    pub(crate) eq_sharp_ns: Vec<SC::EF>,

    /// z0 fork, feature `zk` (M3.5): per trace, per view matrix, per column, the blinder
    /// coefficients of the virtually blinded column `T + Z_D B` (empty: no blinding).
    pub zk_blind: Vec<Vec<Vec<Vec<SC::F>>>>,
}

/// z0 fork (M3.5): blinding degree and the per-matrix round-0 tables of one trace for `cosets`.
fn zk_tables<F: TwoAdicField>(blind: Option<&Vec<Vec<Vec<F>>>>, l_skip: usize, cosets: usize) -> Vec<Vec<F>> {
    match blind {
        None => Vec::new(),
        Some(mats) => mats.iter().map(|cols| blind_table_cpu(l_skip, cosets, cols)).collect(),
    }
}

#[cfg(feature = "zk")]
fn blind_table_cpu<F: TwoAdicField>(l_skip: usize, cosets: usize, cols: &[Vec<F>]) -> Vec<F> {
    openvm_stark_backend::zk::protocol::blind_table(l_skip, cosets, cols)
}

#[cfg(not(feature = "zk"))]
fn blind_table_cpu<F: TwoAdicField>(_: usize, _: usize, _: &[Vec<F>]) -> Vec<F> {
    unreachable!("blinding needs feature zk")
}

fn blind_deg_of<F>(blind: Option<&Vec<Vec<Vec<F>>>>) -> usize {
    blind.and_then(|b| b.first()).and_then(|c| c.first()).map_or(0, |c| c.len())
}

impl<'a, SC: StarkProtocolConfig> LogupZerocheckRowMajor<'a, SC>
where
    SC::F: TwoAdicField,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
    CpuBackend<SC>: ProverBackend<Val = SC::F, Matrix = RowMajorMatrix<SC::F>>,
{
    pub fn new(
        pk: &'a DeviceMultiStarkProvingKey<CpuBackend<SC>>,
        ctx: &ProvingContext<CpuBackend<SC>>,
        n_logup: usize,
        interactions_layout: StackedLayout,
        _alpha_logup: SC::EF,
        beta_logup: SC::EF,
    ) -> Self {
        let l_skip = pk.params.l_skip;
        let omega_skip = SC::F::two_adic_generator(l_skip);
        let omega_skip_pows = omega_skip.powers().take(1 << l_skip).collect_vec();
        let num_airs_present = ctx.per_trace.len();

        let constraint_degree = pk.max_constraint_degree;
        let max_interaction_length = ctx
            .per_trace
            .iter()
            .flat_map(|(air_idx, _)| {
                pk.per_air[*air_idx]
                    .vk
                    .symbolic_constraints
                    .interactions
                    .iter()
                    .map(|i| i.message.len())
            })
            .max()
            .unwrap_or(0);
        let beta_pows = beta_logup
            .powers()
            .take(max_interaction_length + 1)
            .collect_vec();

        let n_per_trace: Vec<isize> = ctx
            .common_main_traces()
            .map(|(_, t)| log2_strict_usize(MatrixDimensions::height(t)) as isize - l_skip as isize)
            .collect_vec();
        let n_max: usize = n_per_trace[0].max(0) as usize;

        let eval_helpers: Vec<RowMajorEvalHelper<SC>> = ctx
            .per_trace
            .iter()
            .map(|(air_idx, trace_ctx)| {
                let pk = &pk.per_air[*air_idx];
                let constraints = &pk.vk.symbolic_constraints.constraints;
                let public_values = trace_ctx.public_values.clone();
                let preprocessed_trace: Option<&RowMajorMatrix<SC::F>> =
                    pk.preprocessed_data.as_ref().map(|cd| &cd.trace);
                // Validate index bounds
                let mut rotation = 0;
                for node in &constraints.nodes {
                    if let SymbolicExpressionNode::Variable(var) = node {
                        match var.entry {
                            Entry::Preprocessed { offset } => {
                                rotation = max(rotation, offset);
                                assert!(
                                    var.index < preprocessed_trace.unwrap().width,
                                    "col_index={} >= preprocessed width={}",
                                    var.index,
                                    preprocessed_trace.unwrap().width
                                );
                            }
                            Entry::Main { part_index, offset } => {
                                rotation = max(rotation, offset);
                                // Get width of the partition
                                let part_width = if part_index < trace_ctx.cached_mains.len() {
                                    trace_ctx.cached_mains[part_index].trace.width
                                } else {
                                    trace_ctx.common_main.width
                                };
                                assert!(
                                    var.index < part_width,
                                    "col_index={} >= main partition {} width={}",
                                    var.index,
                                    part_index,
                                    part_width
                                );
                            }
                            Entry::Public => {
                                assert!(var.index < public_values.len());
                            }
                            Entry::Challenge => unreachable!("challenge not supported"),
                        }
                    }
                }
                let needs_next = pk.vk.params.need_rot;
                debug_assert_eq!(needs_next, rotation > 0);
                let symbolic_constraints = SymbolicConstraints::from(&pk.vk.symbolic_constraints);
                RowMajorEvalHelper {
                    constraints_dag: &pk.vk.symbolic_constraints.constraints,
                    interactions: symbolic_constraints.interactions,
                    public_values,
                    preprocessed_trace,
                    needs_next,
                    rot: pk.vk.rot_columns(),
                    constraint_degree: pk.vk.max_constraint_degree,
                }
            })
            .collect();

        let max_num_constraints = pk
            .per_air
            .iter()
            .map(|pk| pk.vk.symbolic_constraints.constraints.constraint_idx.len())
            .max()
            .unwrap_or(0);

        let zerocheck_tilde_evals = vec![SC::EF::ZERO; num_airs_present];
        let logup_tilde_evals = vec![[SC::EF::ZERO; 2]; num_airs_present];
        Self {
            beta_pows,
            l_skip,
            n_logup,
            omega_skip_pows,
            interactions_layout,
            constraint_degree,
            max_num_constraints,
            n_per_trace,
            eval_helpers,
            xi: vec![],
            lambda_pows: vec![],
            sels_per_trace_base: vec![],
            eq_xi_per_trace: vec![],
            eq_3b_per_trace: vec![],
            mat_evals_per_trace: vec![],
            sels_per_trace: vec![],
            ple_base: vec![],
            ple_shifts: vec![],
            ple_weights: None,
            zerocheck_tilde_evals,
            logup_tilde_evals,
            prev_s_eval: SC::EF::ZERO,
            eq_ns: Vec::with_capacity(n_max + 1),
            eq_sharp_ns: Vec::with_capacity(n_max + 1),
            zk_blind: Vec::new(),
        }
    }

    pub fn sumcheck_uni_round0_polys(
        &mut self,
        ctx: &ProvingContext<CpuBackend<SC>>,
        lambda: SC::EF,
    ) -> Vec<UnivariatePoly<SC::EF>> {
        let n_logup = self.n_logup;
        let l_skip = self.l_skip;
        let xi = &self.xi;
        self.lambda_pows = lambda.powers().take(self.max_num_constraints).collect_vec();

        self.eq_3b_per_trace = self
            .eval_helpers
            .par_iter()
            .zip(&self.n_per_trace)
            .enumerate()
            .map(|(trace_idx, (helper, &n))| {
                let n_lift = n.max(0) as usize;
                if helper.interactions.is_empty() {
                    return vec![];
                }
                let mut b_vec = vec![SC::F::ZERO; n_logup - n_lift];
                (0..helper.interactions.len())
                    .map(|i| {
                        let stacked_idx =
                            self.interactions_layout.get(trace_idx, i).unwrap().row_idx;
                        debug_assert!(stacked_idx.trailing_zeros() as usize >= n_lift + l_skip);
                        let mut b_int = stacked_idx >> (l_skip + n_lift);
                        for b in &mut b_vec {
                            *b = SC::F::from_bool(b_int & 1 == 1);
                            b_int >>= 1;
                        }
                        eval_eq_mle(&xi[l_skip + n_lift..l_skip + n_logup], &b_vec)
                    })
                    .collect_vec()
            })
            .collect::<Vec<_>>();

        self.eq_xi_per_trace = self
            .n_per_trace
            .par_iter()
            .map(|&n| {
                let n_lift = n.max(0) as usize;
                evals_eq_hypercubes(n_lift, xi[l_skip..l_skip + n_lift].iter().rev())
            })
            .collect();

        self.sels_per_trace_base = self
            .n_per_trace
            .iter()
            .map(|&n| {
                let log_height = l_skip.checked_add_signed(n).unwrap();
                let height = 1 << log_height;
                let lifted_height = height.max(1 << l_skip);
                // Row-major: each row is [is_first, is_transition, is_last]
                let mut vals = SC::F::zero_vec(3 * lifted_height);
                for i in 0..lifted_height {
                    let row_in_period = i % height;
                    vals[i * 3] = SC::F::from_bool(row_in_period == 0); // is_first
                    vals[i * 3 + 1] = SC::F::from_bool(row_in_period != height - 1); // is_transition
                    vals[i * 3 + 2] = SC::F::from_bool(row_in_period == height - 1);
                    // is_last
                }
                RowMajorMatrix::new(vals, 3)
            })
            .collect_vec();

        // Zerocheck round 0 — uses batch DFT from row-major data
        let sp_0_zerochecks = self
            .eval_helpers
            .par_iter()
            .enumerate()
            .map(|(trace_idx, helper)| {
                let trace_ctx = &ctx.per_trace[trace_idx].1;
                let n_lift = log2_strict_usize(trace_ctx.height()).saturating_sub(l_skip);
                let rm_mats = helper.view_mats_rowmaj(trace_ctx);
                let eq_xi = &self.eq_xi_per_trace[trace_idx][(1 << n_lift) - 1..(2 << n_lift) - 1];
                let sels_cm = &self.sels_per_trace_base[trace_idx];

                let constraint_deg = helper.constraint_degree as usize;
                if constraint_deg == 0 {
                    return UnivariatePoly::new(vec![]);
                }
                // z0 fork (M3.5): with blinding the degree is `d (2^l - 1 + D_EF)` and the
                // quotient by `Z_D` needs `deg + 1 - 2^l` points.
                let blind = self.zk_blind.get(trace_idx);
                let bd = blind_deg_of(blind);
                let (num_cosets, sp_0_deg) = if bd == 0 {
                    (constraint_deg - 1, sumcheck_round0_deg(l_skip, constraint_deg))
                } else {
                    let deg = constraint_deg * ((1 << l_skip) - 1 + bd);
                    ((deg + 1 - (1 << l_skip)).div_ceil(1 << l_skip), deg)
                };
                let tables = zk_tables(blind, l_skip, num_cosets);
                let refs: Vec<Option<&[SC::F]>> = tables.iter().map(|t| Some(t.as_slice())).collect();
                let q = sumcheck_uni_round0_zerocheck_packed::<SC>(
                    l_skip,
                    n_lift,
                    num_cosets,
                    &rm_mats,
                    sels_cm,
                    &refs,
                    helper,
                    eq_xi,
                    &self.lambda_pows,
                );
                let coeffs = (0..=sp_0_deg)
                    .map(|i| {
                        let mut c = -*q.coeffs().get(i).unwrap_or(&SC::EF::ZERO);
                        if i >= 1 << l_skip {
                            c += q.coeffs()[i - (1 << l_skip)];
                        }
                        c
                    })
                    .collect_vec();
                debug_assert_eq!(
                    coeffs.iter().step_by(1 << l_skip).copied().sum::<SC::EF>(),
                    SC::EF::ZERO,
                    "Zerocheck sum is not zero for air_id: {}",
                    ctx.per_trace[trace_idx].0
                );
                UnivariatePoly::new(coeffs)
            })
            .collect::<Vec<_>>();

        // Logup round 0 — uses batch DFT from row-major data
        let sp_0_logups = self
            .eval_helpers
            .par_iter()
            .enumerate()
            .flat_map(|(trace_idx, helper)| {
                if helper.interactions.is_empty() {
                    return [(); 2].map(|_| UnivariatePoly::new(vec![]));
                }
                let trace_ctx = &ctx.per_trace[trace_idx].1;
                let log_height = log2_strict_usize(trace_ctx.height());
                let n_lift = log_height.saturating_sub(l_skip);
                let rm_mats = helper.view_mats_rowmaj(trace_ctx);
                let eq_xi = &self.eq_xi_per_trace[trace_idx][(1 << n_lift) - 1..(2 << n_lift) - 1];
                let eq_3bs = &self.eq_3b_per_trace[trace_idx];
                let sels_cm = &self.sels_per_trace_base[trace_idx];
                let norm_factor_denom = 1 << l_skip.saturating_sub(log_height);
                let norm_factor = SC::F::from_usize(norm_factor_denom).inverse();

                let blind = self.zk_blind.get(trace_idx);
                let bd = blind_deg_of(blind);
                let cosets = if bd == 0 {
                    helper.constraint_degree as usize
                } else {
                    (helper.constraint_degree as usize * ((1 << l_skip) - 1 + bd) + 1).div_ceil(1 << l_skip)
                };
                let tables = zk_tables(blind, l_skip, cosets);
                let refs: Vec<Option<&[SC::F]>> = tables.iter().map(|t| Some(t.as_slice())).collect();
                let [mut numer, denom] = sumcheck_uni_round0_batch::<SC::F, SC::EF, _, 2>(
                    l_skip,
                    n_lift,
                    cosets,
                    &rm_mats,
                    sels_cm,
                    &refs,
                    |_z, x, row_parts| {
                        let eq = eq_xi[x];
                        let [numer, denom] =
                            helper.acc_interactions(row_parts, &self.beta_pows, eq_3bs);
                        [eq * numer, eq * denom]
                    },
                );
                for p in numer.coeffs_mut() {
                    *p *= norm_factor;
                }
                [numer, denom]
            })
            .collect::<Vec<_>>();

        sp_0_logups.into_iter().chain(sp_0_zerochecks).collect()
    }

    /// Fold PLE evaluations using randomness r_0.
    /// Reads directly from row-major matrices via barycentric interpolation,
    /// avoiding the O(n*m) transpose to col-major (saves ~3s for keccakf).
    pub fn fold_ple_evals(&mut self, ctx: &'a ProvingContext<CpuBackend<SC>>, r_0: SC::EF) {
        let l_skip = self.l_skip;
        let shifts: Vec<Vec<Vec<SC::EF>>> = (0..ctx.per_trace.len()).map(|t| self.zk_shifts(t, r_0)).collect();
        let base: Vec<_> = self.eval_helpers.iter().zip(&ctx.per_trace).collect();
        self.mat_evals_per_trace = base
            .par_iter()
            .zip(&self.n_per_trace)
            .zip(&shifts)
            .map(|((&(helper, (_, trace_ctx)), &n), shifts)| {
                if n >= 1 {
                    return Vec::new();
                }
                helper
                    .view_mats_rowmaj(trace_ctx)
                    .into_iter()
                    .enumerate()
                    .map(|(m, (rm, is_rot))| {
                        let s = shifts.get(m).map_or(&[][..], |s| &s[..]);
                        fold_ple_evals_rowmajor(l_skip, rm, is_rot, r_0, s)
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        self.ple_base = base
            .iter()
            .zip(&self.n_per_trace)
            .map(|(&(helper, (_, trace_ctx)), &n)| if n >= 1 { helper.view_mats_rowmaj(trace_ctx) } else { Vec::new() })
            .collect();
        self.ple_shifts = shifts;
        self.ple_weights = Some(PleWeights::new::<SC::F>(l_skip, r_0));
        self.sels_per_trace = take(&mut self.sels_per_trace_base)
            .iter()
            .map(|rm| fold_ple_evals_rowmajor(l_skip, rm, false, r_0, &[]))
            .collect();
        let eq_r0 = eval_eq_uni(l_skip, self.xi[0], r_0);
        let eq_sharp_r0 = eval_eq_sharp_uni(&self.omega_skip_pows, &self.xi[..l_skip], r_0);
        self.eq_ns.push(eq_r0);
        self.eq_sharp_ns.push(eq_sharp_r0);
        self.eq_xi_per_trace.iter_mut().for_each(|eq| {
            if eq.len() > 1 {
                eq.truncate(eq.len() / 2);
            }
        });
    }

    /// z0 fork, feature `zk` (M3.5): per view matrix of trace `t`, the shift `Z_D(r_0) B(r_0)`
    /// of each blinded column.
    fn zk_shifts(&self, t: usize, r_0: SC::EF) -> Vec<Vec<SC::EF>> {
        #[cfg(feature = "zk")]
        if let Some(blind) = self.zk_blind.get(t) {
            return blind
                .iter()
                .map(|cols| {
                    cols.iter()
                        .map(|c| openvm_stark_backend::zk::protocol::blind_value_at(self.l_skip, c, r_0))
                        .collect()
                })
                .collect();
        }
        let _ = (t, r_0);
        Vec::new()
    }

    /// Round-1 values `[zerocheck, numerator, denominator]` of trace `t` from its unstored PLE
    /// fold, made a block of rows at a time.
    fn ple_round1(&self, t: usize) -> [Vec<SC::EF>; 3] {
        const BLOCK: usize = 64;
        let (l_skip, sp_deg) = (self.l_skip, self.constraint_degree);
        let (lambda_pows, beta_pows) = (&self.lambda_pows, &self.beta_pows);
        let helper = &self.eval_helpers[t];
        let eq_3bs = &self.eq_3b_per_trace[t];
        let w = self.ple_weights.as_ref().unwrap();
        let (base, shifts) = (&self.ple_base[t], &self.ple_shifts[t]);
        let sels = &self.sels_per_trace[t];
        let height = 1usize << self.n_per_trace[t];
        let eq_xi = &self.eq_xi_per_trace[t][height / 2 - 1..];
        let block = BLOCK.min(height);
        (0..height / block)
            .into_par_iter()
            .map(|k| {
                let rows = k * block..(k + 1) * block;
                let sel = RowMajorMatrix::new(
                    sels.values[rows.start * sels.width..rows.end * sels.width].to_vec(),
                    sels.width,
                );
                let mats: Vec<RowMajorMatrix<SC::EF>> = base
                    .iter()
                    .enumerate()
                    .map(|(m, &(rm, is_rot))| {
                        let s = shifts.get(m).map_or(&[][..], |s| &s[..]);
                        let mut values = SC::EF::zero_vec(block * rm.width);
                        for (out, x) in values.chunks_mut(rm.width).zip(rows.clone()) {
                            ple_row(l_skip, rm, is_rot, w, x, s, out);
                        }
                        RowMajorMatrix::new(values, rm.width)
                    })
                    .collect();
                let parts: Vec<&RowMajorMatrix<SC::EF>> = iter::once(&sel).chain(mats.iter()).collect();
                let y0 = k * block / 2;
                crate::row_major_ops::sumcheck_round_poly_evals_rm::<_, _, 3>(
                    log2_strict_usize(block),
                    sp_deg,
                    &parts,
                    |_x, y, row_parts| {
                        let eq = eq_xi[y0 + y];
                        let zc = eq * helper.acc_constraints(row_parts, lambda_pows);
                        if helper.interactions.is_empty() {
                            return [zc, SC::EF::ZERO, SC::EF::ZERO];
                        }
                        let [numer, denom] = helper.acc_interactions(row_parts, beta_pows, eq_3bs);
                        [zc, eq * numer, eq * denom]
                    },
                )
            })
            .reduce(
                || std::array::from_fn(|_| SC::EF::zero_vec(sp_deg)),
                |mut a, b| {
                    for (u, v) in a.iter_mut().zip(b) {
                        for (x, y) in u.iter_mut().zip(v) {
                            *x += y;
                        }
                    }
                    a
                },
            )
    }

    /// The matrices of trace `t` after round 1: its PLE fold folded at `r`, made from the trace.
    fn ple_fold1(&self, t: usize, r: SC::EF) -> Vec<RowMajorMatrix<SC::EF>> {
        const BLOCK: usize = 32;
        let l_skip = self.l_skip;
        let w = self.ple_weights.as_ref().unwrap();
        let half = 1usize << (self.n_per_trace[t] - 1);
        let one_minus_r = SC::EF::ONE - r;
        self.ple_base[t]
            .iter()
            .enumerate()
            .map(|(m, &(rm, is_rot))| {
                let width = rm.width;
                let s = self.ple_shifts[t].get(m).map_or(&[][..], |s| &s[..]);
                let mut values = SC::EF::zero_vec(half * width);
                values.par_chunks_mut(BLOCK * width).enumerate().for_each(|(k, out)| {
                    let mut rows = SC::EF::zero_vec(2 * width);
                    for (y, o) in out.chunks_mut(width).enumerate() {
                        let x = 2 * (k * BLOCK + y);
                        let (r0, r1) = rows.split_at_mut(width);
                        ple_row(l_skip, rm, is_rot, w, x, s, r0);
                        ple_row(l_skip, rm, is_rot, w, x + 1, s, r1);
                        for ((v, &a), &b) in o.iter_mut().zip(&*r0).zip(&*r1) {
                            *v = a * one_minus_r + b * r;
                        }
                    }
                });
                RowMajorMatrix::new(values, width)
            })
            .collect()
    }

    /// After PLE folding, operates on small RowMajorMatrix<EF> via RM sumcheck.
    pub fn sumcheck_polys_eval(&mut self, round: usize, r_prev: SC::EF) -> Vec<Vec<SC::EF>> {
        let sp_deg = self.constraint_degree;
        let lazy: Vec<Option<[Vec<SC::EF>; 3]>> = (0..self.n_per_trace.len())
            .map(|t| (round == 1 && self.ple_base.get(t).is_some_and(|b| !b.is_empty())).then(|| self.ple_round1(t)))
            .collect();
        let sp_zerocheck_evals: Vec<Vec<SC::EF>> = izip!(
            &self.eval_helpers,
            &mut self.zerocheck_tilde_evals,
            &self.n_per_trace,
            &self.mat_evals_per_trace,
            &self.sels_per_trace,
            &self.eq_xi_per_trace,
            &lazy
        )
        .map(|(helper, tilde_eval, &n, mats, sels, eq_xi_tree, lazy)| {
            if let Some([zc, ..]) = lazy {
                return zc.clone();
            }
            let n_lift = n.max(0) as usize;
            if round > n_lift {
                if round == n_lift + 1 {
                    // Height is 1 — extract single row as Vec
                    let parts: Vec<Vec<SC::EF>> = iter::once(sels)
                        .chain(mats.iter())
                        .map(|mat| mat.values.to_vec())
                        .collect();
                    let eq_r_acc = *self.eq_ns.last().unwrap();
                    *tilde_eval = eq_r_acc * helper.acc_constraints(&parts, &self.lambda_pows);
                } else {
                    *tilde_eval *= r_prev;
                };
                vec![*tilde_eval]
            } else {
                let log_num_y = n_lift - round;
                let num_y = 1 << log_num_y;
                let eq_xi = &eq_xi_tree[num_y - 1..];
                let parts_vec: Vec<&RowMajorMatrix<SC::EF>> =
                    iter::once(sels).chain(mats.iter()).collect();
                let [s] = crate::row_major_ops::sumcheck_round_poly_evals_rm(
                    log_num_y + 1,
                    sp_deg,
                    &parts_vec,
                    |_x, y, row_parts| {
                        let eq = eq_xi[y];
                        let constraint_eval = helper.acc_constraints(row_parts, &self.lambda_pows);
                        [eq * constraint_eval]
                    },
                );
                s
            }
        })
        .collect();

        let sp_logup_evals: Vec<Vec<SC::EF>> = izip!(
            &self.eval_helpers,
            &mut self.logup_tilde_evals,
            &self.n_per_trace,
            &self.mat_evals_per_trace,
            &self.sels_per_trace,
            &self.eq_xi_per_trace,
            &self.eq_3b_per_trace,
            &lazy
        )
        .flat_map(|(helper, tilde_eval, &n, mats, sels, eq_xi_tree, eq_3bs, lazy)| {
            if helper.interactions.is_empty() {
                return [vec![SC::EF::ZERO; sp_deg], vec![SC::EF::ZERO; sp_deg]];
            }
            let n_lift = n.max(0) as usize;
            let norm_factor_denom = 1 << (-n).max(0);
            let norm_factor = SC::F::from_usize(norm_factor_denom).inverse();
            if let Some([_, numer, denom]) = lazy {
                return [numer.iter().map(|&p| p * norm_factor).collect(), denom.clone()];
            }
            if round > n_lift {
                if round == n_lift + 1 {
                    // Height is 1 — extract single row as Vec
                    let parts: Vec<Vec<SC::EF>> = iter::once(sels)
                        .chain(mats.iter())
                        .map(|mat| mat.values.to_vec())
                        .collect();
                    let eq_sharp_r_acc = *self.eq_sharp_ns.last().unwrap();
                    *tilde_eval = helper
                        .acc_interactions(&parts, &self.beta_pows, eq_3bs)
                        .map(|x| eq_sharp_r_acc * x);
                    tilde_eval[0] *= norm_factor;
                } else {
                    for x in tilde_eval.iter_mut() {
                        *x *= r_prev;
                    }
                };
                tilde_eval.map(|tilde_eval| vec![tilde_eval])
            } else {
                let parts_vec: Vec<&RowMajorMatrix<SC::EF>> =
                    iter::once(sels).chain(mats.iter()).collect();
                let log_num_y = n_lift - round;
                let num_y = 1 << log_num_y;
                let eq_xi = &eq_xi_tree[num_y - 1..];
                let [mut numer, denom] = crate::row_major_ops::sumcheck_round_poly_evals_rm(
                    log_num_y + 1,
                    sp_deg,
                    &parts_vec,
                    |_x, y, row_parts| {
                        let eq = eq_xi[y];
                        helper
                            .acc_interactions(row_parts, &self.beta_pows, eq_3bs)
                            .map(|eval| eq * eval)
                    },
                );
                for p in &mut numer {
                    *p *= norm_factor;
                }
                [numer, denom]
            }
        })
        .collect();

        sp_logup_evals
            .into_iter()
            .chain(sp_zerocheck_evals)
            .collect()
    }

    pub fn fold_mle_evals(&mut self, round: usize, r_round: SC::EF) {
        let mats = take(&mut self.mat_evals_per_trace)
            .into_iter()
            .enumerate()
            .map(|(t, mats)| match self.ple_base.get(t) {
                Some(b) if !b.is_empty() => self.ple_fold1(t, r_round),
                _ => crate::row_major_ops::batch_fold_mle_evals_rm(mats, r_round),
            })
            .collect_vec();
        self.mat_evals_per_trace = mats;
        self.ple_base.clear();
        self.ple_shifts.clear();
        self.sels_per_trace =
            crate::row_major_ops::batch_fold_mle_evals_rm(take(&mut self.sels_per_trace), r_round);
        self.eq_xi_per_trace.par_iter_mut().for_each(|eq| {
            if eq.len() > 1 {
                eq.truncate(eq.len() / 2);
            }
        });
        let xi = self.xi[self.l_skip + round - 1];
        let eq_r = eval_eq_mle(&[xi], &[r_round]);
        self.eq_ns.push(self.eq_ns[round - 1] * eq_r);
        self.eq_sharp_ns.push(self.eq_sharp_ns[round - 1] * eq_r);
    }

    pub fn into_column_openings(&mut self) -> Vec<Vec<Vec<SC::EF>>> {
        let num_airs_present = self.mat_evals_per_trace.len();
        let mut column_openings = Vec::with_capacity(num_airs_present);
        for (helper, mut mat_evals) in self
            .eval_helpers
            .iter()
            .zip(take(&mut self.mat_evals_per_trace))
        {
            // All matrices have height 1 at this point — values IS the single row
            let openings_of_air: Vec<Vec<SC::EF>> = if helper.needs_next {
                let common_main_rot = mat_evals.pop().unwrap();
                let common_main = mat_evals.pop().unwrap();
                // a rotation nothing reads on the next row is not sent
                iter::once(&[common_main, common_main_rot] as &[_])
                    .chain(mat_evals.chunks_exact(2))
                    .zip(&helper.rot)
                    .map(|(pair, rot)| {
                        pair[0]
                            .values
                            .iter()
                            .zip(pair[1].values.iter())
                            .zip(rot)
                            .flat_map(|((&claim, &claim_rot), &r)| iter::once(claim).chain(r.then_some(claim_rot)))
                            .collect_vec()
                    })
                    .collect_vec()
            } else {
                let common_main = mat_evals.pop().unwrap();
                iter::once(common_main)
                    .chain(mat_evals.into_iter())
                    .map(|mat| mat.values)
                    .collect_vec()
            };
            column_openings.push(openings_of_air);
        }
        column_openings
    }
}

// ============================================================================
// prove_zerocheck_and_logup
// ============================================================================

/// The DAG nodes the interactions of `dag` read, in topological order.
fn interaction_nodes<F>(dag: &SymbolicConstraintsDag<F>) -> Vec<usize> {
    let nodes = &dag.constraints.nodes;
    let mut used = vec![false; nodes.len()];
    for i in &dag.interactions {
        for &k in i.message.iter().chain([&i.count]) {
            used[k] = true;
        }
    }
    for k in (0..nodes.len()).rev() {
        if !used[k] {
            continue;
        }
        match nodes[k] {
            SymbolicExpressionNode::Add { left_idx, right_idx, .. }
            | SymbolicExpressionNode::Sub { left_idx, right_idx, .. }
            | SymbolicExpressionNode::Mul { left_idx, right_idx, .. } => {
                used[left_idx] = true;
                used[right_idx] = true;
            }
            SymbolicExpressionNode::Neg { idx, .. } => used[idx] = true,
            _ => {}
        }
    }
    (0..nodes.len()).filter(|&k| used[k]).collect()
}

/// `(numerator, denominator)` of every interaction of a trace on row `i`, evaluating only the DAG
/// nodes in `needed` (the same values as [`RowMajorEvalHelper::eval_interactions`]).
fn eval_interactions_at_row<SC>(
    helper: &RowMajorEvalHelper<'_, SC>,
    dag: &SymbolicConstraintsDag<SC::F>,
    needed: &[usize],
    trace_ctx: &AirProvingContext<CpuBackend<SC>>,
    i: usize,
    beta_pows: &[SC::EF],
    buf: &mut Vec<SC::F>,
) -> Vec<(SC::F, SC::EF)>
where
    SC: StarkProtocolConfig,
    SC::F: TwoAdicField,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
    CpuBackend<SC>: ProverBackend<Val = SC::F, Matrix = RowMajorMatrix<SC::F>>,
{
    let height = MatrixDimensions::height(&trace_ctx.common_main);
    let at = |m: &RowMajorMatrix<SC::F>, offset: usize, col: usize| {
        let h = m.values.len() / m.width;
        m.values[((i + offset) % h) * m.width + col]
    };
    let nodes = &dag.constraints.nodes;
    buf.resize(nodes.len(), SC::F::ZERO);
    for &k in needed {
        buf[k] = match nodes[k] {
            SymbolicExpressionNode::Variable(ref v) => match v.entry {
                Entry::Preprocessed { offset } => at(helper.preprocessed_trace.unwrap(), offset, v.index),
                Entry::Main { part_index, offset } => match trace_ctx.cached_mains.get(part_index) {
                    Some(cd) => at(&cd.trace, offset, v.index),
                    None => at(&trace_ctx.common_main, offset, v.index),
                },
                Entry::Public => helper.public_values[v.index],
                Entry::Challenge => unreachable!("challenge not supported"),
            },
            SymbolicExpressionNode::Constant(c) => c,
            SymbolicExpressionNode::Add { left_idx, right_idx, .. } => buf[left_idx] + buf[right_idx],
            SymbolicExpressionNode::Sub { left_idx, right_idx, .. } => buf[left_idx] - buf[right_idx],
            SymbolicExpressionNode::Mul { left_idx, right_idx, .. } => buf[left_idx] * buf[right_idx],
            SymbolicExpressionNode::Neg { idx, .. } => -buf[idx],
            SymbolicExpressionNode::IsFirstRow => SC::F::from_bool(i == 0),
            SymbolicExpressionNode::IsLastRow => SC::F::from_bool(i == height - 1),
            SymbolicExpressionNode::IsTransition => SC::F::from_bool(i != height - 1),
        };
    }
    dag.interactions
        .iter()
        .map(|it| {
            let b = SC::F::from_u32(it.bus_index as u32 + 1);
            let len = it.message.len();
            assert!(len <= beta_pows.len());
            let denom = zip(&it.message, beta_pows)
                .fold(beta_pows[len] * b, |h, (&k, &beta)| h + beta * buf[k]);
            (buf[it.count], denom)
        })
        .collect()
}

/// The LogUp input layer of GKR as columns of its even and odd leaves, numerators `p` in the
/// base field. Leaf `row_idx + i` of an interaction's slice holds that interaction on row `i` of
/// its trace (repeated for a trace lower than `2^l_skip`, the numerator scaled to match), `q`
/// offset by `alpha`; padding leaves are `(0, alpha)`. Each interaction writes straight into its
/// own part of the columns, a block of rows at a time.
#[allow(clippy::type_complexity)]
fn gkr_leaf_cols<SC>(
    prover: &LogupZerocheckRowMajor<'_, SC>,
    mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
    ctx: &ProvingContext<CpuBackend<SC>>,
    log_leaves: usize,
    alpha: SC::EF,
) -> ([Vec<SC::F>; 2], [Vec<SC::EF>; 2])
where
    SC: StarkProtocolConfig,
    SC::F: TwoAdicField,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
    CpuBackend<SC>: ProverBackend<Val = SC::F, Matrix = RowMajorMatrix<SC::F>>,
{
    const BLOCK: usize = 1 << 12;
    type Parts<'b, F, E> = ([&'b mut [F]; 2], [&'b mut [E]; 2]);
    let half = 1usize << (log_leaves - 1);
    let mut p_cols = [SC::F::zero_vec(half), SC::F::zero_vec(half)];
    let mut q_cols = [vec![alpha; half], vec![alpha; half]];
    let mut spans: Vec<(usize, usize, usize, usize)> = prover
        .interactions_layout
        .sorted_cols
        .iter()
        .map(|&(t, j, s)| {
            assert_eq!(s.col_idx, 0);
            assert_eq!(1 << s.log_height(), s.len(0));
            (s.row_idx, s.len(0), t, j)
        })
        .collect();
    spans.sort_unstable();
    fn cut<'b, T>(rest: &mut [&'b mut [T]; 2], skip: usize, len: usize) -> [&'b mut [T]; 2] {
        std::array::from_fn(|k| {
            let (_, tail) = std::mem::take(&mut rest[k]).split_at_mut(skip);
            let (part, tail) = tail.split_at_mut(len);
            rest[k] = tail;
            part
        })
    }
    let mut per_trace: Vec<Vec<(usize, Parts<'_, SC::F, SC::EF>)>> =
        (0..ctx.per_trace.len()).map(|_| Vec::new()).collect();
    {
        let mut rest_p = p_cols.each_mut().map(|c| c.as_mut_slice());
        let mut rest_q = q_cols.each_mut().map(|c| c.as_mut_slice());
        let mut at = 0;
        for (start, len, t, j) in spans {
            assert!(start % 2 == 0 && len % 2 == 0 && start >= at);
            let (skip, n) = ((start - at) / 2, len / 2);
            per_trace[t].push((j, (cut(&mut rest_p, skip, n), cut(&mut rest_q, skip, n))));
            at = start + len;
        }
    }
    per_trace.into_par_iter().enumerate().for_each(|(trace_idx, mut slices)| {
        if slices.is_empty() {
            return;
        }
        let helper = &prover.eval_helpers[trace_idx];
        let trace_ctx = &ctx.per_trace[trace_idx].1;
        let height = MatrixDimensions::height(&trace_ctx.common_main);
        let norms: Vec<SC::F> = slices
            .iter()
            .map(|(_, (s, _))| {
                assert_eq!((2 * s[0].len()) % height, 0);
                SC::F::from_usize(2 * s[0].len() / height).inverse()
            })
            .collect();
        let dag = &mpk.per_air[ctx.per_trace[trace_idx].0].vk.symbolic_constraints;
        let needed = interaction_nodes(dag);
        let leaf = |i: usize, buf: &mut Vec<SC::F>| {
            eval_interactions_at_row::<SC>(helper, dag, &needed, trace_ctx, i, &prover.beta_pows, buf)
        };
        if height == 1 {
            let evals_at_z = leaf(0, &mut Vec::new());
            for ((j, (sp, sq)), &norm) in slices.iter_mut().zip(&norms) {
                let (numer, denom) = evals_at_z[*j];
                let (p, q) = (numer * norm, denom + alpha);
                sp.iter_mut().for_each(|c| c.fill(p));
                sq.iter_mut().for_each(|c| c.fill(q));
            }
            return;
        }
        let block = BLOCK.min(height);
        let mut blocks: Vec<Vec<(usize, Parts<'_, SC::F, SC::EF>)>> =
            (0..height / block).map(|_| Vec::with_capacity(slices.len())).collect();
        for (j, (sp, sq)) in slices.iter_mut() {
            let [a, b] = sp.each_mut().map(|x| x[..height / 2].chunks_mut(block / 2));
            let [c, d] = sq.each_mut().map(|x| x[..height / 2].chunks_mut(block / 2));
            for (k, (((a, b), c), d)) in a.zip(b).zip(c).zip(d).enumerate() {
                blocks[k].push((*j, ([a, b], [c, d])));
            }
        }
        blocks.into_par_iter().enumerate().for_each(|(k, mut out)| {
            let mut buf = Vec::new();
            for r in 0..block {
                let evals_at_z = leaf(k * block + r, &mut buf);
                let (w, y) = (r & 1, r >> 1);
                for ((j, (sp, sq)), &norm) in out.iter_mut().zip(&norms) {
                    let (numer, denom) = evals_at_z[*j];
                    sp[w][y] = numer * norm;
                    sq[w][y] = denom + alpha;
                }
            }
        });
        // a trace lower than 2^l_skip is lifted: its leaves repeat
        fn repeat<T: Copy>(col: &mut [T], height: usize) {
            for k in 1..2 * col.len() / height {
                col.copy_within(0..height / 2, k * height / 2);
            }
        }
        for (_, (sp, sq)) in slices.iter_mut() {
            sp.iter_mut().for_each(|c| repeat(c, height));
            sq.iter_mut().for_each(|c| repeat(c, height));
        }
    });
    (p_cols, q_cols)
}

#[instrument(level = "info", skip_all)]
pub fn prove_zerocheck_and_logup<SC: StarkProtocolConfig, TS>(
    transcript: &mut TS,
    mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
    ctx: &ProvingContext<CpuBackend<SC>>,
) -> Result<(GkrProof<SC>, BatchConstraintProof<SC>, Vec<SC::EF>), LogupZerocheckError>
where
    TS: FiatShamirTranscript<SC>,
    SC::F: TwoAdicField,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
    CpuBackend<SC>: ProverBackend<Val = SC::F, Matrix = RowMajorMatrix<SC::F>>,
{
    prove_zerocheck_and_logup_with::<SC, TS>(transcript, mpk, ctx, None)
}

/// z0 fork: [`prove_zerocheck_and_logup`] with the optional ZK layer (feature `zk`: ZK-GKR and
/// the masked batch-constraint sumcheck; the optimized kernels are unchanged).
#[allow(clippy::type_complexity)]
pub fn prove_zerocheck_and_logup_with<SC: StarkProtocolConfig, TS>(
    transcript: &mut TS,
    mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
    ctx: &ProvingContext<CpuBackend<SC>>,
    mut zk: Option<&mut openvm_stark_backend::prover::ZkP<'_, SC>>,
) -> Result<(GkrProof<SC>, BatchConstraintProof<SC>, Vec<SC::EF>), LogupZerocheckError>
where
    TS: FiatShamirTranscript<SC>,
    SC::F: TwoAdicField,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
    CpuBackend<SC>: ProverBackend<Val = SC::F, Matrix = RowMajorMatrix<SC::F>>,
{
    let l_skip = mpk.params.l_skip;
    let constraint_degree = mpk.max_constraint_degree;
    let num_traces = ctx.per_trace.len();

    let n_max = log2_strict_usize(MatrixDimensions::height(&ctx.per_trace[0].1.common_main))
        .saturating_sub(l_skip);
    let mut total_interactions = 0u64;
    let interactions_meta: Vec<_> = ctx
        .per_trace
        .iter()
        .map(|(air_idx, trace_ctx)| {
            let pk = &mpk.per_air[*air_idx];
            let num_interactions = pk.vk.symbolic_constraints.interactions.len();
            let height = MatrixDimensions::height(&trace_ctx.common_main);
            let log_height = log2_strict_usize(height);
            let log_lifted_height = log_height.max(l_skip);
            total_interactions += (num_interactions as u64) << log_lifted_height;
            (num_interactions, log_lifted_height)
        })
        .collect();
    let n_logup = calculate_n_logup(l_skip, total_interactions);
    debug!(%n_logup);
    let interactions_layout = StackedLayout::new(0, l_skip + n_logup, interactions_meta)?;

    let logup_pow_witness = transcript.grind(mpk.params.logup.pow_bits);
    let alpha_logup = transcript.sample_ext();
    let beta_logup = transcript.sample_ext();
    debug!(%alpha_logup, %beta_logup);

    let mut prover = LogupZerocheckRowMajor::new(
        mpk,
        ctx,
        n_logup,
        interactions_layout,
        alpha_logup,
        beta_logup,
    );

    // GKR: compute logup input layer using row-major access
    let has_interactions = !prover.interactions_layout.sorted_cols.is_empty();
    let gkr_input_span = info_span!("prover.gkr_input", phase = "prover").entered();
    let gkr_input_cols = if !has_interactions {
        ([vec![], vec![]], [vec![], vec![]])
    } else {
        gkr_leaf_cols(&prover, mpk, ctx, l_skip + n_logup, alpha_logup)
    };
    drop(gkr_input_span);

    // z0 fork, feature `zk`: ZK-GKR on the same leaves (plan 13.10 item 3).
    let gkr_span = info_span!("prover.gkr", phase = "prover").entered();
    let (gkr_claims, mut xi) = match zk.as_deref_mut() {
        #[cfg(feature = "zk")]
        Some(zk) => {
            let xi = zk
                .prove_gkr_cols(transcript, openvm_stark_backend::zk::gkr::LeafCols { p: gkr_input_cols.0, q: gkr_input_cols.1 })
                .map_err(LogupZerocheckError::Zk)?;
            (None, xi)
        }
        _ => {
            let ([p0, p1], [q0, q1]) = gkr_input_cols;
            let gkr_input_evals: Vec<Frac<SC::EF>> = (0..2 * q0.len())
                .map(|i| match i & 1 {
                    0 => Frac::new(p0[i >> 1].into(), q0[i >> 1]),
                    _ => Frac::new(p1[i >> 1].into(), q1[i >> 1]),
                })
                .collect();
            drop((p0, p1, q0, q1));
            let (frac_sum_proof, xi) =
                fractional_sumcheck_owned::<SC, _>(transcript, gkr_input_evals, true)?;
            (Some(frac_sum_proof), xi)
        }
    };
    drop(gkr_span);

    let n_global = max(n_max, n_logup);
    debug!(%n_global);
    while xi.len() != l_skip + n_global {
        xi.push(transcript.sample_ext());
    }
    debug!(?xi);
    prover.xi = xi;

    // Begin batch sumcheck
    let mut sumcheck_round_polys = Vec::with_capacity(n_max);
    let mut r = Vec::with_capacity(n_max + 1);
    let lambda = transcript.sample_ext();
    debug!(%lambda);

    // z0 fork, feature `zk` (M3.5): virtual column blinding.
    #[cfg(feature = "zk")]
    let zk_bd = match zk.as_deref() {
        Some(zk) => {
            prover.zk_blind = (0..num_traces).map(|t| zk.trace_blinding(t)).collect();
            zk.layout().blind_deg
        }
        None => 0,
    };
    let sp_0_polys = info_span!("prover.batch_constraints.round0", phase = "prover")
        .in_scope(|| prover.sumcheck_uni_round0_polys(ctx, lambda));
    let sp_0_deg = sumcheck_round0_deg(l_skip, constraint_degree);
    let s_deg = constraint_degree + 1;
    let s_0_deg = sumcheck_round0_deg(l_skip, s_deg);
    #[cfg(feature = "zk")]
    let (sp_0_deg, s_0_deg) = (sp_0_deg + constraint_degree * zk_bd, s_0_deg + constraint_degree * zk_bd);
    let large_uni_domain = (s_0_deg + 1).next_power_of_two();
    let dft = Radix2BowersSerial;
    let s_0_logup_polys = {
        let eq_sharp_uni = eq_sharp_uni_poly(&prover.xi[..l_skip]);
        let mut eq_coeffs = eq_sharp_uni.into_coeffs();
        eq_coeffs.resize(large_uni_domain, SC::EF::ZERO);
        let eq_evals = dft.dft(eq_coeffs);

        let width = 2 * num_traces;
        let mut sp_coeffs_mat = SC::EF::zero_vec(width * large_uni_domain);
        for (i, coeffs) in sp_0_polys[..2 * num_traces].iter().enumerate() {
            for (j, &c_j) in coeffs.coeffs().iter().enumerate().take(sp_0_deg + 1) {
                unsafe {
                    *sp_coeffs_mat.get_unchecked_mut(j * width + i) = c_j;
                }
            }
        }
        let mut s_evals = dft.dft_batch(RowMajorMatrix::new(sp_coeffs_mat, width));
        for (eq, row) in zip(eq_evals, s_evals.values.chunks_mut(width)) {
            for x in row {
                *x *= eq;
            }
        }
        dft.idft_batch(s_evals)
    };

    let skip_domain_size = SC::F::from_usize(1 << l_skip);
    // z0 fork, feature `zk`: the revealed per-AIR LogUp terms carry mask offsets.
    #[cfg(feature = "zk")]
    let zk_air_offsets = zk.as_deref_mut().map(|zk| zk.air_term_offsets());
    let (numerator_term_per_air, denominator_term_per_air): (Vec<_>, Vec<_>) = (0..num_traces)
        .map(|trace_idx| {
            let [sum_claim_p, sum_claim_q] = [0, 1].map(|is_denom| {
                (0..=s_0_deg)
                    .step_by(1 << l_skip)
                    .map(|j| unsafe {
                        *s_0_logup_polys
                            .values
                            .get_unchecked(j * 2 * num_traces + 2 * trace_idx + is_denom)
                    })
                    .sum::<SC::EF>()
                    * skip_domain_size
            });
            #[cfg(feature = "zk")]
            let (sum_claim_p, sum_claim_q) = match &zk_air_offsets {
                Some(o) => (sum_claim_p + o[trace_idx].0, sum_claim_q + o[trace_idx].1),
                None => (sum_claim_p, sum_claim_q),
            };
            transcript.observe_ext(sum_claim_p);
            transcript.observe_ext(sum_claim_q);
            (sum_claim_p, sum_claim_q)
        })
        .unzip();

    let mu = transcript.sample_ext();
    debug!(%mu);
    let mu_pows = mu.powers().take(3 * num_traces).collect_vec();
    #[cfg(feature = "zk")]
    let zk_round0 = zk.as_deref_mut().map(|zk| {
        zk.begin_batch(transcript, mu);
        zk.batch_round0()
    });

    let s_0_zc_poly = {
        let eq_uni = eq_uni_poly::<SC::F, _>(l_skip, prover.xi[0]);
        let mut eq_coeffs = eq_uni.into_coeffs();
        eq_coeffs.resize(large_uni_domain, SC::EF::ZERO);
        let eq_evals = dft.dft(eq_coeffs);

        let mut sp_coeffs = SC::EF::zero_vec(large_uni_domain);
        let mus = &mu_pows[2 * num_traces..];
        let polys = &sp_0_polys[2 * num_traces..];
        for (j, batch_coeff) in sp_coeffs.iter_mut().enumerate().take(sp_0_deg + 1) {
            for (&mu, poly) in zip(mus, polys) {
                *batch_coeff += mu * *poly.coeffs().get(j).unwrap_or(&SC::EF::ZERO);
            }
        }
        let mut s_evals = dft.dft(sp_coeffs);
        for (eq, x) in zip(eq_evals, &mut s_evals) {
            *x *= eq;
        }
        dft.idft(s_evals)
    };

    let s_0_poly = UnivariatePoly::new(
        zip(
            s_0_logup_polys.values.chunks_exact(2 * num_traces),
            s_0_zc_poly,
        )
        .take(s_0_deg + 1)
        .enumerate()
        .map(|(_j, (logup_row, batched_zc))| {
            let coeff = batched_zc
                + zip(&mu_pows, logup_row)
                    .map(|(&mu_j, &x)| mu_j * x)
                    .sum::<SC::EF>();
            // z0 fork, feature `zk`: the observed message is `s_0 + rho g*_0`.
            #[cfg(feature = "zk")]
            let coeff_msg = match &zk_round0 {
                Some(g) => coeff + g[_j],
                None => coeff,
            };
            #[cfg(not(feature = "zk"))]
            let coeff_msg = coeff;
            transcript.observe_ext(coeff_msg);
            coeff
        })
        .collect(),
    );
    #[cfg(feature = "zk")]
    let univariate_round_coeffs: Vec<SC::EF> = match &zk_round0 {
        Some(g) => s_0_poly.coeffs().iter().zip(g).map(|(&a, &b)| a + b).collect(),
        None => s_0_poly.coeffs().to_vec(),
    };
    #[cfg(not(feature = "zk"))]
    let univariate_round_coeffs = s_0_poly.coeffs().to_vec();

    let r_0 = transcript.sample_ext();
    r.push(r_0);
    debug!(round = 0, r_round = %r_0);
    prover.prev_s_eval = s_0_poly.eval_at_point(r_0);
    debug!("s_0(r_0) = {}", prover.prev_s_eval);

    info_span!("prover.batch_constraints.fold_ple", phase = "prover").in_scope(|| prover.fold_ple_evals(ctx, r_0));

    // MLE rounds
    let _mle_rounds_span =
        info_span!("prover.batch_constraints.mle_rounds", phase = "prover").entered();
    debug!(%s_deg);
    for round in 1..=n_max {
        let sp_round_evals = prover.sumcheck_polys_eval(round, r[round - 1]);
        let tail_start = prover
            .n_per_trace
            .iter()
            .find_position(|&&n| round as isize > n)
            .map(|(i, _)| i)
            .unwrap_or(num_traces);
        let mut sp_head_zc = vec![SC::EF::ZERO; constraint_degree];
        let mut sp_head_logup = vec![SC::EF::ZERO; constraint_degree];
        let mut sp_tail = SC::EF::ZERO;
        for trace_idx in 0..num_traces {
            let zc_idx = 2 * num_traces + trace_idx;
            let numer_idx = 2 * trace_idx;
            let denom_idx = numer_idx + 1;
            if trace_idx < tail_start {
                for i in 0..constraint_degree {
                    sp_head_zc[i] += mu_pows[zc_idx] * sp_round_evals[zc_idx][i];
                    sp_head_logup[i] += mu_pows[numer_idx] * sp_round_evals[numer_idx][i]
                        + mu_pows[denom_idx] * sp_round_evals[denom_idx][i];
                }
            } else {
                sp_tail += mu_pows[zc_idx] * sp_round_evals[zc_idx][0]
                    + mu_pows[numer_idx] * sp_round_evals[numer_idx][0]
                    + mu_pows[denom_idx] * sp_round_evals[denom_idx][0];
            }
        }
        let mut sp_head_evals = vec![SC::EF::ZERO; s_deg];
        for i in 0..constraint_degree {
            sp_head_evals[i + 1] = prover.eq_ns[round - 1] * sp_head_zc[i]
                + prover.eq_sharp_ns[round - 1] * sp_head_logup[i];
        }
        let xi_cur = prover.xi[l_skip + round - 1];
        {
            let eq_xi_0 = SC::EF::ONE - xi_cur;
            let eq_xi_1 = xi_cur;
            sp_head_evals[0] =
                (prover.prev_s_eval - eq_xi_1 * sp_head_evals[1] - sp_tail) * eq_xi_0.inverse();
        }
        let sp_head = UnivariatePoly::lagrange_interpolate(
            &(0..s_deg).map(SC::F::from_usize).collect_vec(),
            &sp_head_evals,
        );
        let batch_s = {
            let mut coeffs = sp_head.into_coeffs();
            coeffs.push(SC::EF::ZERO);
            let b = SC::EF::ONE - xi_cur;
            let a = xi_cur - b;
            for i in (0..s_deg).rev() {
                coeffs[i + 1] = a * coeffs[i] + b * coeffs[i + 1];
            }
            coeffs[0] *= b;
            coeffs[1] += sp_tail;
            UnivariatePoly::new(coeffs)
        };
        let batch_s_evals = (1..=s_deg)
            .map(|i| batch_s.eval_at_point(SC::EF::from_usize(i)))
            .collect_vec();
        // z0 fork, feature `zk`: masked round message `s_t + rho g*_t`.
        #[cfg(feature = "zk")]
        let batch_s_evals = match zk.as_deref() {
            Some(zk) => (1..=s_deg)
                .map(|i| {
                    batch_s_evals[i - 1]
                        + zk.batch_round(round, r[0], &r[1..round], SC::EF::from_usize(i))
                })
                .collect_vec(),
            None => batch_s_evals,
        };
        for &eval in &batch_s_evals {
            transcript.observe_ext(eval);
        }
        sumcheck_round_polys.push(batch_s_evals);

        let r_round = transcript.sample_ext();
        debug!(%round, %r_round);
        r.push(r_round);
        prover.prev_s_eval = batch_s.eval_at_point(r_round);

        prover.fold_mle_evals(round, r_round);
    }
    drop(_mle_rounds_span);
    assert_eq!(r.len(), n_max + 1);

    let column_openings = prover.into_column_openings();

    // Observe openings
    for (helper, openings) in prover.eval_helpers.iter().zip(column_openings.iter()) {
        for (claim, claim_rot) in column_openings_by_rot_cols(&openings[0], &helper.rot[0]).expect("openings") {
            transcript.observe_ext(claim);
            transcript.observe_ext(claim_rot);
        }
    }
    for (helper, openings) in prover.eval_helpers.iter().zip(column_openings.iter()) {
        for (part, rot) in openings.iter().zip(&helper.rot).skip(1) {
            for (claim, claim_rot) in column_openings_by_rot_cols(part, rot).expect("openings") {
                transcript.observe_ext(claim);
                transcript.observe_ext(claim_rot);
            }
        }
    }
    #[cfg(feature = "zk")]
    if let Some(zk) = zk.as_deref_mut() {
        zk.end_batch(transcript, r[0], &r[1..]);
    }
    #[cfg(not(feature = "zk"))]
    let _ = &mut zk;
    drop(s_0_poly);

    let batch_constraint_proof = BatchConstraintProof::<SC> {
        numerator_term_per_air,
        denominator_term_per_air,
        univariate_round_coeffs,
        sumcheck_round_polys,
        column_openings,
    };
    // Under `zk` the plain GKR fields are empty (`q0_claim = 0`); ZK-GKR lives in the ZK section.
    let gkr_proof = match gkr_claims {
        Some(frac_sum_proof) => GkrProof::<SC> {
            logup_pow_witness,
            q0_claim: frac_sum_proof.fractional_sum.1,
            claims_per_layer: frac_sum_proof.claims_per_layer,
            sumcheck_polys: frac_sum_proof.sumcheck_polys,
        },
        None => GkrProof::<SC> {
            logup_pow_witness,
            q0_claim: SC::EF::ZERO,
            claims_per_layer: Vec::new(),
            sumcheck_polys: Vec::new(),
        },
    };
    Ok((gkr_proof, batch_constraint_proof, r))
}
