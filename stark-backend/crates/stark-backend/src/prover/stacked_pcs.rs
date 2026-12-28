use getset::{CopyGetters, Getters};
use itertools::Itertools;
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::{ExtensionField, Field, TwoAdicField};
use p3_maybe_rayon::prelude::*;
use p3_util::log2_strict_usize;
use serde::{Deserialize, Serialize};
use tracing::instrument;

use crate::{
    config::MerkleLeaf,
    hasher::{coset_leaf_input, MerkleHasher},
    prover::{
        col_maj_idx, error::StackedPcsError, poly::eval_to_coeff_rs_message, ColMajorMatrix,
        MatrixDimensions, MatrixView, StridedColMajorMatrixView,
    },
};

#[derive(Clone, Serialize, Deserialize, Debug, CopyGetters)]
pub struct StackedLayout {
    /// The minimum log2 height of a stacked slice. When stacking columns with smaller height, the
    /// column is expanded to `2^l_skip` by striding.
    #[getset(get_copy = "pub")]
    l_skip: usize,
    /// Stacked height
    #[getset(get_copy = "pub")]
    height: usize,
    /// Stacked width
    #[getset(get_copy = "pub")]
    width: usize,
    /// The columns of the unstacked matrices in sorted order. Each entry `(matrix index, column
    /// index, coordinate)` contains the pointer `(matrix index, column index)` to a column of the
    /// unstacked collection of matrices as well as `coordinate` which is a pointer to where the
    /// column starts in the stacked matrix.
    pub sorted_cols: Vec<(
        usize, /* unstacked matrix index */
        usize, /* unstacked column index */
        StackedSlice,
    )>,
    /// `mat_starts[mat_idx]` is the index in `sorted_cols` where the matrix with index `mat_idx`
    /// starts.
    pub mat_starts: Vec<usize>,
}

/// Pointer to the location of a sub-column within the stacked matrix.
/// This struct contains length information, but information from [StackedLayout] (namely `l_skip`)
/// is needed to determine if this is a strided slice or not.
#[derive(Copy, Clone, Debug, Serialize, Deserialize, CopyGetters, derive_new::new)]
pub struct StackedSlice {
    pub col_idx: usize,
    pub row_idx: usize,
    /// The true log height. If `>= l_skip`, no striding. Otherwise striding by `2^{l_skip -
    /// log_height}`.
    #[getset(get_copy = "pub")]
    log_height: usize,
}

impl StackedSlice {
    #[inline(always)]
    pub fn len(&self, l_skip: usize) -> usize {
        Self::_len(self.log_height, l_skip)
    }

    #[inline(always)]
    pub fn stride(&self, l_skip: usize) -> usize {
        1 << l_skip.saturating_sub(self.log_height)
    }

    #[inline(always)]
    fn _len(log_height: usize, l_skip: usize) -> usize {
        if l_skip <= log_height {
            1 << log_height
        } else {
            1 << l_skip
        }
    }
}

#[derive(Clone, Debug, Getters, CopyGetters, Serialize, Deserialize)]
pub struct MerkleTree<F, Digest> {
    /// The matrix that is used to form the leaves of the Merkle tree, which are
    /// in turn hashed into the bottom digest layer.
    ///
    /// This is typically the codeword matrix in hash-based PCS.
    #[getset(get = "pub")]
    pub(crate) backing_matrix: ColMajorMatrix<F>,
    #[getset(get = "pub")]
    pub(crate) digest_layers: Vec<Vec<Digest>>,
    #[getset(get_copy = "pub")]
    pub(crate) rows_per_query: usize,
    /// z0 fork: per-query-group salts, row-major `query_stride x salt_width`; empty when the
    /// tree is not hiding. See [`crate::hiding`].
    #[cfg(feature = "hiding-merkle")]
    pub(crate) salts: Vec<F>,
}

#[derive(Clone, Serialize, Deserialize, derive_new::new)]
pub struct StackedPcsData<F, Digest> {
    /// Layout of the unstacked collection of matrices within the stacked matrix.
    pub layout: StackedLayout,
    /// The stacked matrix of evaluations with height `2^{l_skip + n_stack}`.
    pub matrix: ColMajorMatrix<F>,
    /// Merkle tree of the Reed-Solomon codewords of the stacked matrix.
    /// Depends on `k_whir` parameter.
    pub tree: MerkleTree<F, Digest>,
}

impl<F, Digest: Clone> StackedPcsData<F, Digest> {
    /// Returns the root of the Merkle tree.
    pub fn commit(&self) -> Result<Digest, StackedPcsError> {
        self.tree.root()
    }

    pub fn mat_view(&self, unstacked_mat_idx: usize) -> StridedColMajorMatrixView<'_, F> {
        self.layout.mat_view(unstacked_mat_idx, &self.matrix)
    }

}

#[instrument(level = "info", skip_all)]
#[allow(clippy::type_complexity)]
pub fn stacked_commit<H: MerkleHasher>(
    hasher: &H,
    l_skip: usize,
    n_stack: usize,
    log_blowup: usize,
    k_whir: usize,
    traces: &[&ColMajorMatrix<H::F>],
) -> Result<(H::Digest, StackedPcsData<H::F, H::Digest>), StackedPcsError>
where
    H::F: TwoAdicField + Ord,
    H::Digest: Copy,
{
    stacked_commit_with(hasher, l_skip, n_stack, log_blowup, k_whir, MerkleLeaf::Row, traces)
}

/// [`stacked_commit`] with Merkle leaves `leaf`.
#[allow(clippy::type_complexity)]
pub fn stacked_commit_with<H: MerkleHasher>(
    hasher: &H,
    l_skip: usize,
    n_stack: usize,
    log_blowup: usize,
    k_whir: usize,
    leaf: MerkleLeaf,
    traces: &[&ColMajorMatrix<H::F>],
) -> Result<(H::Digest, StackedPcsData<H::F, H::Digest>), StackedPcsError>
where
    H::F: TwoAdicField + Ord,
    H::Digest: Copy,
{
    let (q_trace, layout) = stacked_matrix(l_skip, n_stack, traces)?;
    let rs_matrix = rs_code_matrix(l_skip, log_blowup, &q_trace)?;
    let tree = MerkleTree::new(hasher, rs_matrix, 1 << k_whir, leaf)?;
    let root = tree.root()?;
    let data = StackedPcsData::new(layout, q_trace, tree);
    Ok((root, data))
}

/// z0 fork: like [`stacked_commit`] but the Merkle tree is hiding (salted leaves, see
/// [`crate::hiding`]) with at least `salt_elems` base-field salt coefficients per query group.
/// Use only for witness-dependent traces; public traces must use [`stacked_commit`].
#[cfg(feature = "hiding-merkle")]
#[instrument(level = "info", skip_all)]
#[allow(clippy::type_complexity)]
pub fn stacked_commit_hiding<H: MerkleHasher>(
    hasher: &H,
    l_skip: usize,
    n_stack: usize,
    log_blowup: usize,
    k_whir: usize,
    salt_elems: usize,
    leaf: MerkleLeaf,
    traces: &[&ColMajorMatrix<H::F>],
) -> Result<(H::Digest, StackedPcsData<H::F, H::Digest>), StackedPcsError>
where
    H::F: TwoAdicField + Ord + p3_field::PrimeField64,
    H::Digest: Copy,
{
    let (q_trace, layout) = stacked_matrix(l_skip, n_stack, traces)?;
    let rs_matrix = rs_code_matrix(l_skip, log_blowup, &q_trace)?;
    let tree = MerkleTree::new_hiding(hasher, rs_matrix, 1 << k_whir, salt_elems, leaf)?;
    let root = tree.root()?;
    let data = StackedPcsData::new(layout, q_trace, tree);
    Ok((root, data))
}

impl StackedLayout {
    /// z0 fork, feature `zk` (M3.5/M3.6): the layout of the common-main commitment. Like
    /// [`Self::new`], but the last `2^l_skip` rows of every trace stacked column are reserved (filled
    /// with fresh random values, so every stacking opening is uniform), and `extra_cols` ZK columns
    /// (mask table, `R_1`, `R_2`) follow the trace columns. A trace of the full stacked height does
    /// not fit.
    #[cfg(feature = "zk")]
    pub fn new_zk(
        l_skip: usize,
        log_stacked_height: usize,
        sorted: Vec<(usize, usize)>,
        extra_cols: usize,
        reserve_rows: usize,
    ) -> Result<Self, StackedPcsError> {
        debug_assert!(sorted.is_sorted_by(|a, b| a.1 >= b.1));
        let cap = (1usize << log_stacked_height).saturating_sub(reserve_rows.max(1 << l_skip));
        let mut sorted_cols = Vec::with_capacity(sorted.len());
        let mut mat_starts = Vec::new();
        let mut col_idx = 0;
        let mut row_idx = 0;
        for (mat_idx, (width, log_ht)) in sorted.into_iter().enumerate() {
            mat_starts.push(sorted_cols.len());
            if width == 0 {
                continue;
            }
            let slice_len = StackedSlice::_len(log_ht, l_skip);
            if slice_len > cap {
                return Err(StackedPcsError::LayoutHeightExceeded {
                    log_height: log_ht,
                    log_stacked_height: log_stacked_height.saturating_sub(1),
                });
            }
            for j in 0..width {
                if row_idx + slice_len > cap {
                    col_idx += 1;
                    row_idx = 0;
                }
                sorted_cols.push((mat_idx, j, StackedSlice { col_idx, row_idx, log_height: log_ht }));
                row_idx += slice_len;
            }
        }
        let trace_width = col_idx + usize::from(row_idx != 0);
        Ok(Self {
            l_skip,
            height: 1 << log_stacked_height,
            width: trace_width + extra_cols,
            sorted_cols,
            mat_starts,
        })
    }

    /// Computes the layout of greedily stacking columns with dimension metadata given by `sorted`
    /// into a stacked matrix.
    /// - `l_skip` is a threshold log2 height: if a column has height less than `2^l_skip`, it is
    ///   stacked as a column of height `2^l_skip` with stride `2^{l_skip - log_height}`.
    /// - `log_stacked_height` is the log2 height of the stacked matrix.
    /// - `sorted` is Vec of `(width, log_height)` that must already be **sorted** in descending
    ///   order of `log_height`.
    pub fn new(
        l_skip: usize,
        log_stacked_height: usize,
        sorted: Vec<(usize /* width */, usize /* log_height */)>,
    ) -> Result<Self, StackedPcsError> {
        debug_assert!(l_skip <= log_stacked_height);
        debug_assert!(sorted.is_sorted_by(|a, b| a.1 >= b.1));
        let mut sorted_cols = Vec::with_capacity(sorted.len());
        let mut mat_starts = Vec::new();
        let mut col_idx = 0;
        let mut row_idx = 0;
        for (mat_idx, (width, log_ht)) in sorted.into_iter().enumerate() {
            mat_starts.push(sorted_cols.len());
            if width == 0 {
                continue;
            }
            if log_ht > log_stacked_height {
                return Err(StackedPcsError::LayoutHeightExceeded {
                    log_height: log_ht,
                    log_stacked_height,
                });
            }
            for j in 0..width {
                let slice_len = StackedSlice::_len(log_ht, l_skip);
                if row_idx + slice_len > (1 << log_stacked_height) {
                    if row_idx != 1 << log_stacked_height {
                        return Err(StackedPcsError::LayoutRowOverflow {
                            col_idx,
                            stacked_height: 1 << log_stacked_height,
                        });
                    }
                    col_idx += 1;
                    row_idx = 0;
                }
                let slice = StackedSlice {
                    col_idx,
                    row_idx,
                    log_height: log_ht,
                };
                sorted_cols.push((mat_idx, j, slice));
                row_idx += slice_len;
            }
        }
        let stacked_width = col_idx + usize::from(row_idx != 0);
        debug_assert_eq!(
            stacked_width,
            sorted_cols
                .iter()
                .map(|(_, _, slice)| slice.col_idx + 1)
                .max()
                .unwrap_or(0)
        );
        Ok(Self {
            l_skip,
            height: 1 << log_stacked_height,
            width: stacked_width,
            sorted_cols,
            mat_starts,
        })
    }

    /// Raw unsafe constructor
    pub fn from_raw_parts(
        l_skip: usize,
        log_stacked_height: usize,
        sorted_cols: Vec<(usize, usize, StackedSlice)>,
    ) -> Result<Self, StackedPcsError> {
        let height = 1 << log_stacked_height;
        let width = sorted_cols
            .iter()
            .map(|(_, _, slice)| slice.col_idx + 1)
            .max()
            .unwrap_or(0);
        let mut mat_starts = Vec::new();
        for (idx, (mat_idx, _, _)) in sorted_cols.iter().enumerate() {
            if idx == 0 || *mat_idx + 1 != mat_starts.len() {
                if *mat_idx != mat_starts.len() {
                    return Err(StackedPcsError::LayoutRawPartsMatIdx {
                        mat_idx: *mat_idx,
                        mat_starts_len: mat_starts.len(),
                    });
                }
                mat_starts.push(idx);
            }
        }
        Ok(Self {
            l_skip,
            height,
            width,
            sorted_cols,
            mat_starts,
        })
    }

    pub fn unstacked_slices_iter(&self) -> impl Iterator<Item = &StackedSlice> {
        self.sorted_cols.iter().map(|(_, _, s)| s)
    }

    /// `(mat_idx, col_idx)` should be indexing into the unstacked collection of matrices.
    pub fn get(&self, mat_idx: usize, col_idx: usize) -> Option<&StackedSlice> {
        let idx = self.mat_starts[mat_idx];
        if idx + col_idx >= self.sorted_cols.len() {
            return None;
        }
        let (mat_idx1, col_idx1, s) = &self.sorted_cols[idx + col_idx];
        debug_assert_eq!(*mat_idx1, mat_idx);
        debug_assert_eq!(*col_idx1, col_idx);
        Some(s)
    }

    pub fn width_of(&self, mat_idx: usize) -> usize {
        let start_idx = self.mat_starts[mat_idx];
        debug_assert_eq!(self.sorted_cols[start_idx].0, mat_idx);
        debug_assert_eq!(self.sorted_cols[start_idx].1, 0);
        let next_idx = *self
            .mat_starts
            .get(mat_idx + 1)
            .unwrap_or(&self.sorted_cols.len());
        debug_assert_ne!(next_idx, usize::MAX);
        next_idx - start_idx
    }

    /// Due to the definition of stacking, in a column major matrix the lifted columns of the
    /// unstacked matrix will always be contiguous in memory within the stacked matrix, so we
    /// can return the sub-view.
    pub fn mat_view<'a, F>(
        &self,
        unstacked_mat_idx: usize,
        stacked_matrix: &'a ColMajorMatrix<F>,
    ) -> StridedColMajorMatrixView<'a, F> {
        let col_slices = self
            .sorted_cols
            .iter()
            .filter(|(m, _, _)| *m == unstacked_mat_idx)
            .collect_vec();
        let width = col_slices.len();
        let s = &col_slices[0].2;
        let lifted_height = s.len(self.l_skip);
        let stride = s.stride(self.l_skip);
        let start = col_maj_idx(s.row_idx, s.col_idx, stacked_matrix.height());
        StridedColMajorMatrixView::new(
            &stacked_matrix.values[start..start + lifted_height * width],
            width,
            stride,
        )
    }
}

/// The `traces` **must** already be in height-sorted order.
#[instrument(skip_all)]
pub fn stacked_matrix<F: Field>(
    l_skip: usize,
    n_stack: usize,
    traces: &[&ColMajorMatrix<F>],
) -> Result<(ColMajorMatrix<F>, StackedLayout), StackedPcsError> {
    let sorted_meta = traces
        .iter()
        .map(|trace| {
            // height cannot be zero:
            let log_height = log2_strict_usize(trace.height());
            (trace.width(), log_height)
        })
        .collect_vec();
    let mut layout = StackedLayout::new(l_skip, l_skip + n_stack, sorted_meta)?;
    let total_cells: usize = traces
        .iter()
        .map(|t| t.height().max(1 << l_skip) * t.width())
        .sum();
    let height = 1usize << (l_skip + n_stack);
    let width = total_cells.div_ceil(height);

    let mut q_mat = F::zero_vec(
        width
            .checked_mul(height)
            .ok_or(StackedPcsError::StackedMatrixOverflow)?,
    );
    for (mat_idx, j, s) in &mut layout.sorted_cols {
        let start = s.col_idx * height + s.row_idx;
        let t_col = traces[*mat_idx].column(*j);
        debug_assert_eq!(t_col.len(), 1 << s.log_height);
        if s.log_height >= l_skip {
            q_mat[start..start + t_col.len()].copy_from_slice(t_col);
        } else {
            // t_col height is smaller than 2^l_skip, so we stride
            let stride = s.stride(l_skip);
            for (i, val) in t_col.iter().enumerate() {
                q_mat[start + i * stride] = *val;
            }
        }
    }
    Ok((ColMajorMatrix::new(q_mat, width), layout))
}

/// z0 fork, feature `zk`: the common-main stacked matrix ([`StackedLayout::new_zk`]): trace
/// slices, random reserved blocks (`fill`), then the ZK columns.
#[cfg(feature = "zk")]
pub fn stacked_matrix_zk<F: Field>(
    l_skip: usize,
    n_stack: usize,
    traces: &[&ColMajorMatrix<F>],
    zk_cols: &[Vec<F>],
    reserve_rows: usize,
    mut fill: impl FnMut() -> F,
) -> Result<(ColMajorMatrix<F>, StackedLayout), StackedPcsError> {
    let sorted_meta = traces
        .iter()
        .map(|trace| (trace.width(), log2_strict_usize(trace.height())))
        .collect_vec();
    let layout = StackedLayout::new_zk(l_skip, l_skip + n_stack, sorted_meta, zk_cols.len(), reserve_rows)?;
    let reserve_rows = reserve_rows.max(1 << l_skip);
    let height = 1usize << (l_skip + n_stack);
    let width = layout.width;
    let trace_width = width - zk_cols.len();
    let mut q_mat = F::zero_vec(width.checked_mul(height).ok_or(StackedPcsError::StackedMatrixOverflow)?);
    for (mat_idx, j, s) in &layout.sorted_cols {
        let start = s.col_idx * height + s.row_idx;
        let t_col = traces[*mat_idx].column(*j);
        if s.log_height >= l_skip {
            q_mat[start..start + t_col.len()].copy_from_slice(t_col);
        } else {
            let stride = s.stride(l_skip);
            for (i, val) in t_col.iter().enumerate() {
                q_mat[start + i * stride] = *val;
            }
        }
    }
    for col in 0..trace_width {
        for row in height - reserve_rows..height {
            q_mat[col * height + row] = fill();
        }
    }
    for (k, zc) in zk_cols.iter().enumerate() {
        debug_assert_eq!(zc.len(), height);
        q_mat[(trace_width + k) * height..(trace_width + k + 1) * height].copy_from_slice(zc);
    }
    Ok((ColMajorMatrix::new(q_mat, width), layout))
}

/// z0 fork, feature `zk`: salted commitment of [`stacked_matrix_zk`].
#[cfg(feature = "zk")]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn stacked_commit_hiding_zk<H: MerkleHasher>(
    hasher: &H,
    l_skip: usize,
    n_stack: usize,
    log_blowup: usize,
    k_whir: usize,
    salt_elems: usize,
    leaf: MerkleLeaf,
    traces: &[&ColMajorMatrix<H::F>],
    zk_cols: &[Vec<H::F>],
    reserve_rows: usize,
    fill: impl FnMut() -> H::F,
) -> Result<(H::Digest, StackedPcsData<H::F, H::Digest>), StackedPcsError>
where
    H::F: TwoAdicField + Ord + p3_field::PrimeField64,
    H::Digest: Copy,
{
    let (q_trace, layout) = stacked_matrix_zk(l_skip, n_stack, traces, zk_cols, reserve_rows, fill)?;
    let rs_matrix = rs_code_matrix(l_skip, log_blowup, &q_trace)?;
    let tree = MerkleTree::new_hiding(hasher, rs_matrix, 1 << k_whir, salt_elems, leaf)?;
    let root = tree.root()?;
    let data = StackedPcsData::new(layout, q_trace, tree);
    Ok((root, data))
}

/// Computes the Reed-Solomon codeword of each column vector of `eval_matrix` where the rate is
/// `2^{-log_blowup}`. The column vectors are treated as evaluations of a prismalinear extension on
/// a hyperprism.
#[instrument(skip_all)]
pub fn rs_code_matrix<F: TwoAdicField + Ord>(
    l_skip: usize,
    log_blowup: usize,
    eval_matrix: &ColMajorMatrix<F>,
) -> Result<ColMajorMatrix<F>, StackedPcsError> {
    let height = eval_matrix.height();
    let rs_height = height
        .checked_shl(log_blowup as u32)
        .ok_or(StackedPcsError::RsCodeShiftOverflow { height, log_blowup })?;
    let codewords: Vec<_> = eval_matrix
        .values
        .par_chunks_exact(height)
        .map(|column_evals| {
            // Convert column evaluations on `D × {0,1}^n` directly into the eval-to-coeff RS
            // coefficient vector, avoiding redundant interpolation work.
            let mut coeffs = eval_to_coeff_rs_message(l_skip, column_evals);

            // Compute RS codeword on the resulting univariate polynomial in coefficient form.
            let dft = Radix2DitParallel::default();
            coeffs.resize(rs_height, F::ZERO);
            dft.dft(coeffs)
        })
        .collect::<Vec<_>>()
        .concat();

    Ok(ColMajorMatrix::new(codewords, eval_matrix.width()))
}

impl<F, Digest> MerkleTree<F, Digest> {
    pub fn query_stride(&self) -> usize {
        self.digest_layers[0].len()
    }

    pub fn proof_depth(&self) -> usize {
        self.digest_layers.len() - 1
    }
}

impl<F, Digest: Clone> MerkleTree<F, Digest> {
    pub fn root(&self) -> Result<Digest, StackedPcsError> {
        Ok(self
            .digest_layers
            .last()
            .ok_or(StackedPcsError::MerkleTreeNoRoot)?[0]
            .clone())
    }

    /// z0 fork: number of salt elements (of the tree's value type) per query group; 0 if the
    /// tree is not hiding.
    #[cfg(feature = "hiding-merkle")]
    pub fn salt_width(&self) -> usize {
        self.salts.len() / self.query_stride()
    }

    /// z0 fork: the salt of query group `query_idx` (empty if the tree is not hiding).
    #[cfg(feature = "hiding-merkle")]
    pub fn query_salt(&self, query_idx: usize) -> Result<Vec<F>, StackedPcsError>
    where
        F: Clone,
    {
        let stride = self.query_stride();
        if query_idx >= stride {
            return Err(StackedPcsError::MerkleTreeQueryOutOfBounds {
                query_idx,
                query_stride: stride,
            });
        }
        let w = self.salt_width();
        Ok(self.salts[query_idx * w..(query_idx + 1) * w].to_vec())
    }

    pub fn query_merkle_proof(&self, query_idx: usize) -> Result<Vec<Digest>, StackedPcsError> {
        let stride = self.query_stride();
        if query_idx >= stride {
            return Err(StackedPcsError::MerkleTreeQueryOutOfBounds {
                query_idx,
                query_stride: stride,
            });
        }

        let mut idx = query_idx;
        let mut proof = Vec::with_capacity(self.proof_depth());
        for layer in self.digest_layers.iter().take(self.proof_depth()) {
            let sibling = layer[idx ^ 1].clone();
            proof.push(sibling);
            idx >>= 1;
        }
        Ok(proof)
    }
}

impl<EF: Field, Digest> MerkleTree<EF, Digest>
where
    Digest: Copy + Send + Sync,
{
    /// A tree with no codeword and no layers, for data that is committed later as a whole.
    #[cfg(feature = "shared-preprocessed")]
    pub(crate) fn placeholder(rows_per_query: usize) -> Self {
        Self {
            backing_matrix: ColMajorMatrix::empty(),
            digest_layers: Vec::new(),
            rows_per_query,
            #[cfg(feature = "hiding-merkle")]
            salts: Vec::new(),
        }
    }

    #[instrument(name = "merkle_tree", skip_all)]
    pub fn new<H: MerkleHasher<Digest = Digest>>(
        hasher: &H,
        matrix: ColMajorMatrix<EF>,
        rows_per_query: usize,
        leaf: MerkleLeaf,
    ) -> Result<Self, StackedPcsError>
    where
        EF: ExtensionField<H::F>,
    {
        Self::new_with_salts(hasher, matrix, rows_per_query, leaf, None)
    }

    /// z0 fork: hiding Merkle tree. Every query group gets a fresh CSPRNG salt carrying at least
    /// `salt_elems` base-field coefficients, hashed after each of the group's rows.
    #[cfg(feature = "hiding-merkle")]
    #[instrument(name = "merkle_tree_hiding", skip_all)]
    pub fn new_hiding<H: MerkleHasher<Digest = Digest>>(
        hasher: &H,
        matrix: ColMajorMatrix<EF>,
        rows_per_query: usize,
        salt_elems: usize,
        leaf: MerkleLeaf,
    ) -> Result<Self, StackedPcsError>
    where
        EF: ExtensionField<H::F>,
        H::F: p3_field::PrimeField64,
    {
        if salt_elems == 0 {
            return Err(StackedPcsError::HidingSaltEmpty);
        }
        let height = matrix.height();
        let num_leaves = height.next_power_of_two();
        if height == 0 || !rows_per_query.is_power_of_two() || rows_per_query > num_leaves {
            // Let `new_with_salts` report the precise error.
            return Self::new_with_salts(hasher, matrix, rows_per_query, leaf, None);
        }
        let width = crate::hiding::salt_width::<H::F, EF>(salt_elems);
        let salts = crate::hiding::sample_salts::<H::F, EF>(num_leaves / rows_per_query, width)?;
        Self::new_with_salts(hasher, matrix, rows_per_query, leaf, Some((salts, width)))
    }

    fn new_with_salts<H: MerkleHasher<Digest = Digest>>(
        hasher: &H,
        matrix: ColMajorMatrix<EF>,
        rows_per_query: usize,
        leaf: MerkleLeaf,
        #[allow(unused_variables)] salts: Option<(Vec<EF>, usize)>,
    ) -> Result<Self, StackedPcsError>
    where
        EF: ExtensionField<H::F>,
    {
        let height = matrix.height();
        if height == 0 {
            return Err(StackedPcsError::MerkleTreeEmptyMatrix);
        }
        if !rows_per_query.is_power_of_two() {
            return Err(StackedPcsError::MerkleTreeRowsPerQueryNotPow2 { rows_per_query });
        }
        let num_leaves = height.next_power_of_two();
        if rows_per_query > num_leaves {
            return Err(StackedPcsError::MerkleTreeRowsPerQueryExceeded {
                rows_per_query,
                num_leaves,
            });
        }
        let query_stride = num_leaves / rows_per_query;
        #[cfg(feature = "hiding-merkle")]
        let (salts, salt_width) = salts.unwrap_or_default();
        #[cfg(not(feature = "hiding-merkle"))]
        let (salts, salt_width): (Vec<EF>, usize) = (Vec::new(), 0);
        let salt = |g: usize| &salts[g * salt_width..(g + 1) * salt_width];
        // A coset leaf hashes the rows `g + t * query_stride` of query `g` at once; row leaves
        // are compressed pairwise below.
        let (row_hashes, rows_per_leaf): (Vec<_>, usize) = match leaf {
            MerkleLeaf::Coset => {
                let hashes = (0..query_stride)
                    .into_par_iter()
                    .map(|g| {
                        let rows = (0..rows_per_query)
                            .map(|t| Self::row_iter(&matrix, t * query_stride + g).collect_vec())
                            .collect_vec();
                        hasher.hash_slice(&coset_leaf_input::<H::F, EF, _>(&rows, salt(g)))
                    })
                    .collect();
                (hashes, 1)
            }
            MerkleLeaf::Row => {
                let salt_at = |r: usize, j: usize| salts[(r % query_stride) * salt_width + j];
                #[cfg(feature = "pq128")]
                let fast = p24_fast::rows(hasher, &matrix, num_leaves, salt_width, &salt_at);
                #[cfg(not(feature = "pq128"))]
                let fast = {
                    let _ = salt_at;
                    None::<Vec<H::Digest>>
                };
                let hashes = fast.unwrap_or_else(|| {
                    (0..num_leaves)
                        .into_par_iter()
                        .map(|r| {
                            let row = Self::row_iter(&matrix, r).collect_vec();
                            hasher.hash_slice(&coset_leaf_input::<H::F, EF, _>([&row], salt(r % query_stride)))
                        })
                        .collect()
                });
                (hashes, rows_per_query)
            }
        };

        let mut query_digest_layer = row_hashes;
        // For the first log2(rows_per_query) layers, we hash in `query_stride` pairs and don't
        // need to store the digest layers
        for _ in 0..log2_strict_usize(rows_per_leaf) {
            let prev_layer = query_digest_layer;
            query_digest_layer = compress_layer(hasher, prev_layer.len() / 2, |i| {
                let x = i / query_stride;
                let y = i % query_stride;
                (prev_layer[2 * x * query_stride + y], prev_layer[(2 * x + 1) * query_stride + y])
            });
        }

        let mut digest_layers = vec![query_digest_layer];
        while digest_layers
            .last()
            .ok_or(StackedPcsError::MerkleTreeNoRoot)?
            .len()
            > 1
        {
            let prev_layer = digest_layers
                .last()
                .ok_or(StackedPcsError::MerkleTreeNoRoot)?;
            let layer = compress_layer(hasher, prev_layer.len() / 2, |i| (prev_layer[2 * i], prev_layer[2 * i + 1]));
            digest_layers.push(layer);
        }

        Ok(Self {
            backing_matrix: matrix,
            digest_layers,
            rows_per_query,
            #[cfg(feature = "hiding-merkle")]
            salts,
        })
    }

    /// Construct a `MerkleTree` from pre-computed parts without validation.
    ///
    /// # Safety
    ///
    /// The caller must guarantee:
    /// - `digest_layers` form a valid Merkle tree over `backing_matrix`: the leaf layer contains
    ///   correct hashes of the matrix rows and each subsequent layer contains correct compressions
    ///   of consecutive pairs from the previous layer, terminating in a single root digest.
    /// - `rows_per_query` is a power of two and does not exceed the number of leaves (i.e.,
    ///   `backing_matrix.height().next_power_of_two()`).
    /// - The leaf layer length equals `backing_matrix.height().next_power_of_two() /
    ///   rows_per_query`.
    ///
    /// Violating these invariants will produce incorrect Merkle proofs or panics
    /// in downstream query/verification code.
    pub unsafe fn from_raw_parts(
        backing_matrix: ColMajorMatrix<EF>,
        digest_layers: Vec<Vec<Digest>>,
        rows_per_query: usize,
    ) -> Self {
        Self {
            backing_matrix,
            digest_layers,
            rows_per_query,
            #[cfg(feature = "hiding-merkle")]
            salts: Vec::new(),
        }
    }

    /// Returns the ordered set of opened rows for the given query index.
    /// The rows are { query_idx + t * query_stride() } for t in 0..rows_per_query.
    pub fn get_opened_rows(&self, index: usize) -> Result<Vec<Vec<EF>>, StackedPcsError> {
        let query_stride = self.query_stride();
        if index >= query_stride {
            return Err(StackedPcsError::MerkleTreeOpenedRowsOutOfBounds {
                index,
                query_stride,
            });
        }

        let rows_per_query = self.rows_per_query;
        let width = self.backing_matrix.width();
        let mut preimage = Vec::with_capacity(rows_per_query);
        for row_offset in 0..rows_per_query {
            let row_idx = row_offset * query_stride + index;
            let row = Self::row_iter(&self.backing_matrix, row_idx).collect_vec();
            debug_assert_eq!(
                row.len(),
                width,
                "row width mismatch: expected {width}, got {}",
                row.len()
            );
            preimage.push(row);
        }
        Ok(preimage)
    }

    fn row_iter(matrix: &ColMajorMatrix<EF>, index: usize) -> impl Iterator<Item = EF> + '_ {
        (0..matrix.width()).map(move |c| matrix.get(index, c).copied().unwrap_or(EF::ZERO))
    }
}

/// One Merkle layer: `pair(i)` compressed for every `i < n`.
fn compress_layer<H: MerkleHasher>(
    hasher: &H,
    n: usize,
    pair: impl Fn(usize) -> (H::Digest, H::Digest) + Sync,
) -> Vec<H::Digest> {
    #[cfg(feature = "pq128")]
    if let Some(layer) = p24_fast::compress(hasher, n, &pair) {
        return layer;
    }
    (0..n)
        .into_par_iter()
        .map(|i| {
            let (left, right) = pair(i);
            hasher.compress(left, right)
        })
        .collect()
}

/// z0 fork: rows and nodes of a P24 tree on the run-time selected SIMD sponge. Engages only
/// when the hasher is `P24MerkleHasher` and a SIMD level passed its self test; the digests are
/// the scalar ones.
#[cfg(feature = "pq128")]
mod p24_fast {
    use std::any::Any;

    use p3_baby_bear::BabyBear;
    use p3_field::{ExtensionField, Field, PackedValue};

    use crate::{
        hasher::MerkleHasher,
        hasher_p24::{P24Digest, P24MerkleHasher},
        hasher_p24_simd::{self as simd, Level},
        prover::{ColMajorMatrix, MatrixDimensions, MatrixView},
    };

    /// `Off` stands for the packed field, on targets that have one.
    fn level<H: MerkleHasher>(hasher: &H) -> Option<Level> {
        (hasher as &dyn Any).downcast_ref::<P24MerkleHasher>()?;
        Some(simd::level()).filter(|&l| l != Level::Off || <BabyBear as Field>::Packing::WIDTH > 1)
    }

    fn base<F: Field>(x: F) -> BabyBear {
        *(&x as &dyn Any).downcast_ref::<BabyBear>().expect("P24 leaves are BabyBear")
    }

    fn digest<D: 'static>(d: &D) -> P24Digest {
        *(d as &dyn Any).downcast_ref::<P24Digest>().expect("P24 digests")
    }

    fn back<D: 'static>(v: Vec<P24Digest>) -> Vec<D> {
        *(Box::new(v) as Box<dyn Any>).downcast::<Vec<D>>().expect("P24 digests")
    }

    pub(super) fn rows<H: MerkleHasher, EF: ExtensionField<H::F>>(
        hasher: &H,
        matrix: &ColMajorMatrix<EF>,
        n: usize,
        n_salt: usize,
        salt: &(impl Fn(usize, usize) -> EF + Sync),
    ) -> Option<Vec<H::Digest>> {
        let level = level(hasher)?;
        let (d, w) = (EF::DIMENSION, matrix.width());
        let elem = |r: usize, k: usize| {
            let c = k / d;
            let e = if c < w { matrix.get(r, c).copied().unwrap_or(EF::ZERO) } else { salt(r, c - w) };
            base(e.as_basis_coefficients_slice()[k % d])
        };
        let len = (w + n_salt) * d;
        Some(back(match level {
            Level::Off => simd::hash_rows_packed(n, len, elem),
            _ => simd::hash_rows(level, n, len, elem),
        }))
    }

    pub(super) fn compress<H: MerkleHasher>(
        hasher: &H,
        n: usize,
        pair: &(impl Fn(usize) -> (H::Digest, H::Digest) + Sync),
    ) -> Option<Vec<H::Digest>> {
        let level = level(hasher).filter(|_| n > 0)?;
        let pair = |i| {
            let (l, r) = pair(i);
            (digest(&l), digest(&r))
        };
        Some(back(match level {
            Level::Off => simd::compress_packed(n, pair),
            _ => simd::compress(level, n, pair),
        }))
    }
}

#[cfg(test)]
mod tests {
    use itertools::Itertools;
    use openvm_stark_sdk::config::baby_bear_poseidon2::*;
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::prover::ColMajorMatrix;

    #[test]
    fn test_stacked_matrix_manual_0() {
        let columns = [vec![1, 2, 3, 4], vec![5, 6], vec![7]]
            .map(|v| v.into_iter().map(F::from_u32).collect_vec());
        let mats = columns
            .into_iter()
            .map(|c| ColMajorMatrix::new(c, 1))
            .collect_vec();
        let mat_refs = mats.iter().collect_vec();
        let (stacked_mat, layout) = stacked_matrix(0, 2, &mat_refs).unwrap();
        assert_eq!(stacked_mat.height(), 4);
        assert_eq!(stacked_mat.width(), 2);
        assert_eq!(
            stacked_mat.values,
            [1, 2, 3, 4, 5, 6, 7, 0].map(F::from_u32).to_vec()
        );
        assert_eq!(layout.mat_starts, vec![0, 1, 2]);
    }

    #[test]
    fn test_stacked_matrix_manual_strided_0() {
        let columns = [vec![1, 2, 3, 4], vec![5, 6], vec![7]]
            .map(|v| v.into_iter().map(F::from_u32).collect_vec());
        let mats = columns
            .into_iter()
            .map(|c| ColMajorMatrix::new(c, 1))
            .collect_vec();
        let mat_refs = mats.iter().collect_vec();
        let (stacked_mat, _layout) = stacked_matrix(2, 0, &mat_refs).unwrap();
        assert_eq!(stacked_mat.height(), 4);
        assert_eq!(stacked_mat.width(), 3);
        assert_eq!(
            stacked_mat.values,
            [1, 2, 3, 4, 5, 0, 6, 0, 7, 0, 0, 0]
                .map(F::from_u32)
                .to_vec()
        );
    }

    #[test]
    fn test_stacked_matrix_manual_strided_1() {
        let columns = [vec![1, 2, 3, 4], vec![5, 6], vec![7]]
            .map(|v| v.into_iter().map(F::from_u32).collect_vec());
        let mats = columns
            .into_iter()
            .map(|c| ColMajorMatrix::new(c, 1))
            .collect_vec();
        let mat_refs = mats.iter().collect_vec();
        let (stacked_mat, _layout) = stacked_matrix(3, 0, &mat_refs).unwrap();
        assert_eq!(stacked_mat.height(), 8);
        assert_eq!(stacked_mat.width(), 3);
        assert_eq!(
            stacked_mat.values,
            [
                [1, 0, 2, 0, 3, 0, 4, 0],
                [5, 0, 0, 0, 6, 0, 0, 0],
                [7, 0, 0, 0, 0, 0, 0, 0]
            ]
            .into_iter()
            .flatten()
            .map(F::from_u32)
            .collect_vec()
        );
    }

    /// The P24 tree built at the SIMD level picked for this process (`Z0_P24_SIMD`) equals the
    /// one-row-at-a-time scalar tree, with and without salts, over the base field and an extension.
    #[cfg(all(feature = "pq128", feature = "hiding-merkle"))]
    #[test]
    fn p24_tree_matches_the_scalar_tree() {
        use p3_field::{extension::BinomialExtensionField, BasedVectorSpace};

        use crate::hasher_p24::p24_merkle_hasher;

        fn check<EF: ExtensionField<F>>(width: usize, height: usize, rows_per_query: usize, salt_width: usize) {
            let h = p24_merkle_hasher();
            let mut x = 0x2545_f491u32;
            let mut next = || {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                EF::from_basis_coefficients_fn(|i| F::from_u32(x.rotate_left(i as u32 * 7) % 0x7800_0001))
            };
            let m = ColMajorMatrix::new((0..width * height).map(|_| next()).collect_vec(), width);
            let leaves = height.next_power_of_two();
            let stride = leaves / rows_per_query;
            let salts = (0..stride * salt_width).map(|_| next()).collect_vec();
            let row = |r: usize| {
                let mut v = (0..width)
                    .flat_map(|c| m.get(r, c).copied().unwrap_or(EF::ZERO).as_basis_coefficients_slice().to_vec())
                    .collect_vec();
                for s in &salts[(r % stride) * salt_width..(r % stride + 1) * salt_width] {
                    v.extend_from_slice(s.as_basis_coefficients_slice());
                }
                h.hash_slice(&v)
            };
            let mut layer = (0..leaves).map(row).collect_vec();
            for _ in 0..log2_strict_usize(rows_per_query) {
                layer = (0..layer.len() / 2)
                    .map(|i| h.compress(layer[2 * (i / stride) * stride + i % stride], layer[(2 * (i / stride) + 1) * stride + i % stride]))
                    .collect_vec();
            }
            let mut want = vec![layer];
            while want.last().unwrap().len() > 1 {
                let l = want.last().unwrap();
                want.push(l.chunks_exact(2).map(|p| h.compress(p[0], p[1])).collect_vec());
            }
            let salted = (salt_width > 0).then(|| (salts.clone(), salt_width));
            let tree = MerkleTree::new_with_salts(&h, m, rows_per_query, crate::config::MerkleLeaf::Row, salted).unwrap();
            assert!(tree.digest_layers == want, "width {width} height {height} salts {salt_width}");
        }
        check::<F>(5, 32, 4, 0);
        check::<F>(11, 64, 2, 3);
        check::<BinomialExtensionField<F, 4>>(3, 64, 8, 2);
        check::<BinomialExtensionField<F, 4>>(1, 16, 1, 0);
    }
}
