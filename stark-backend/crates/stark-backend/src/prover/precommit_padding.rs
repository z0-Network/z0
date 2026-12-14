//! Explicit caller-supplied unused-tail padding BEFORE ordinary native commitment.
//!
//! Declared slice spans include every structural stride hole. Only the physical suffix
//! after ALL declared spans is filled. The actual native stacking, RS encoding and Merkle
//! construction remain authoritative; the default commitment helpers are unchanged.
//!
//! Padding is supplied as typed base-field elements, with no byte decoding, RNG or entropy
//! claim here. Nonzero padding compatibility is not a joint hiding/ZK result. In particular
//! these ordinary proofs still disclose raw opened rows and other source/PCS messages.

use p3_field::TwoAdicField;

use crate::{
    prover::{
        stacked_pcs::{
            rs_code_matrix, stacked_matrix, MerkleTree, StackedLayout, StackedPcsData,
        },
        ColMajorMatrix, MatrixDimensions, StackedPcsError,
    },
    StarkProtocolConfig,
};

/// Explicit per-commitment admission limits, chosen by the local caller. No defaults.
/// These count native matrix cells, not measured RAM, native scratch or elapsed time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnclaimedTailLimits {
    pub max_stacked_cells: usize,
    pub max_rs_cells: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum UnclaimedTailError {
    #[error("invalid unclaimed-tail parameters: {0}")]
    InvalidParameters(&'static str),
    #[error("invalid declared trace {index}: {reason}")]
    InvalidTrace { index: usize, reason: &'static str },
    #[error("{section} requires {cells} cells, local limit is {limit}")]
    CellLimit { section: &'static str, cells: usize, limit: usize },
    #[error("unclaimed tail has {actual} elements, expected exactly {expected}")]
    TailLength { expected: usize, actual: usize },
    #[error("actual native layout rejected: {0}")]
    LayoutMismatch(&'static str),
    #[error("unclaimed-tail dimensions/storage overflow")]
    DimensionOverflow,
    #[error("unclaimed-tail metadata reservation failed")]
    AllocationFailed,
    #[error("native stacking/RS/Merkle construction rejected: {0}")]
    Native(StackedPcsError),
}

struct Geometry {
    log_height: usize,
    height: usize,
    rs_height: usize,
    rows_per_query: usize,
    width: usize,
    stacked_cells: usize,
    rs_cells: usize,
    occupied: usize,
    columns: usize,
}

fn pow2(bits: usize) -> Result<usize, UnclaimedTailError> {
    u32::try_from(bits).ok().and_then(|bits| 1usize.checked_shl(bits))
        .ok_or(UnclaimedTailError::DimensionOverflow)
}

fn storage<T>(count: usize) -> Result<(), UnclaimedTailError> {
    count.checked_mul(core::mem::size_of::<T>())
        .filter(|bytes| *bytes <= isize::MAX as usize)
        .ok_or(UnclaimedTailError::DimensionOverflow)?;
    Ok(())
}

fn limit(section: &'static str, cells: usize, cap: usize) -> Result<(), UnclaimedTailError> {
    if cells > cap {
        return Err(UnclaimedTailError::CellLimit { section, cells, limit: cap });
    }
    Ok(())
}

/// Inspect scalar metadata only. No native layout/matrix/RS/hash allocation is reached
/// before exact input storage, cell caps and caller tail length have all been checked.
fn preflight<SC: StarkProtocolConfig>(
    config: &SC,
    traces: &[&ColMajorMatrix<SC::F>],
    tail_len: usize,
    limits: UnclaimedTailLimits,
) -> Result<Geometry, UnclaimedTailError> {
    let params = config.params();
    if traces.is_empty() {
        return Err(UnclaimedTailError::InvalidParameters("no declared traces"));
    }
    // Every admitted trace has positive width, so this also bounds metadata allocation.
    limit("declared traces", traces.len(), limits.max_stacked_cells)?;
    let log_height = params.l_skip.checked_add(params.n_stack)
        .ok_or(UnclaimedTailError::DimensionOverflow)?;
    let log_rs = log_height.checked_add(params.log_blowup)
        .ok_or(UnclaimedTailError::DimensionOverflow)?;
    if params.l_skip > SC::F::TWO_ADICITY || log_rs > SC::F::TWO_ADICITY
        || params.k_whir() == 0 || params.k_whir() > log_rs
    {
        return Err(UnclaimedTailError::InvalidParameters("native subgroup/query dimensions"));
    }
    let height = pow2(log_height)?;
    let min_height = pow2(params.l_skip)?;
    let rs_height = pow2(log_rs)?;
    let rows_per_query = pow2(params.k_whir())?;
    let mut occupied = 0usize;
    let mut columns = 0usize;
    let mut previous_height = usize::MAX;
    for (index, trace) in traces.iter().enumerate() {
        let h = trace.height();
        let w = trace.width();
        if h == 0 || !h.is_power_of_two() || h > height || w == 0 {
            return Err(UnclaimedTailError::InvalidTrace {
                index, reason: "height/width must be positive, height a supported power of two",
            });
        }
        if h > previous_height {
            return Err(UnclaimedTailError::InvalidTrace {
                index, reason: "traces must be sorted by descending height",
            });
        }
        previous_height = h;
        let input_cells = h.checked_mul(w).ok_or(UnclaimedTailError::DimensionOverflow)?;
        if trace.values.len() != input_cells {
            return Err(UnclaimedTailError::InvalidTrace {
                index, reason: "backing values length differs from declared height times width",
            });
        }
        storage::<SC::F>(input_cells)?;
        columns = columns.checked_add(w).ok_or(UnclaimedTailError::DimensionOverflow)?;
        let span = h.max(min_height).checked_mul(w)
            .ok_or(UnclaimedTailError::DimensionOverflow)?;
        occupied = occupied.checked_add(span).ok_or(UnclaimedTailError::DimensionOverflow)?;
    }
    let width = occupied.checked_add(height - 1)
        .ok_or(UnclaimedTailError::DimensionOverflow)? / height;
    let stacked_cells = height.checked_mul(width).ok_or(UnclaimedTailError::DimensionOverflow)?;
    let rs_cells = rs_height.checked_mul(width).ok_or(UnclaimedTailError::DimensionOverflow)?;
    limit("stacked", stacked_cells, limits.max_stacked_cells)?;
    limit("RS", rs_cells, limits.max_rs_cells)?;
    storage::<SC::F>(stacked_cells)?;
    storage::<SC::F>(rs_cells)?;
    storage::<(usize, usize, crate::prover::stacked_pcs::StackedSlice)>(columns)?;
    storage::<(usize, usize)>(traces.len())?;
    // Actual native row hashing and the retained tree also index digest buffers.
    storage::<SC::Digest>(rs_height.checked_mul(2)
        .ok_or(UnclaimedTailError::DimensionOverflow)?)?;
    let expected = stacked_cells.checked_sub(occupied)
        .ok_or(UnclaimedTailError::DimensionOverflow)?;
    if tail_len != expected {
        return Err(UnclaimedTailError::TailLength { expected, actual: tail_len });
    }
    Ok(Geometry {
        log_height, height, rs_height, rows_per_query, width, stacked_cells,
        rs_cells, occupied, columns,
    })
}

/// Check the actual native slice coordinates, including complete lifted spans. A stride
/// hole belongs to its declared span and can never become unclaimed tail padding.
fn occupied_prefix<F>(
    layout: &StackedLayout,
    traces: &[&ColMajorMatrix<F>],
    l_skip: usize,
    geometry: &Geometry,
) -> Result<usize, UnclaimedTailError> {
    if layout.l_skip() != l_skip || layout.height() != geometry.height
        || layout.width() != geometry.width || layout.mat_starts.len() != traces.len()
        || layout.sorted_cols.len() != geometry.columns
    {
        return Err(UnclaimedTailError::LayoutMismatch("native dimensions/metadata counts"));
    }
    let min_height = pow2(l_skip)?;
    let mut cursor = 0usize;
    let mut column = 0usize;
    for (mat_idx, trace) in traces.iter().enumerate() {
        if layout.mat_starts[mat_idx] != column {
            return Err(UnclaimedTailError::LayoutMismatch("native matrix-column start"));
        }
        let span = trace.height().max(min_height);
        let log_trace = trace.height().trailing_zeros() as usize;
        for col_idx in 0..trace.width() {
            let &(actual_mat, actual_col, slice) = layout.sorted_cols.get(column)
                .ok_or(UnclaimedTailError::LayoutMismatch("missing native column slice"))?;
            let start = slice.col_idx.checked_mul(geometry.height)
                .and_then(|start| start.checked_add(slice.row_idx))
                .ok_or(UnclaimedTailError::DimensionOverflow)?;
            let row_end = slice.row_idx.checked_add(span)
                .ok_or(UnclaimedTailError::DimensionOverflow)?;
            if actual_mat != mat_idx || actual_col != col_idx || slice.log_height() != log_trace
                || slice.col_idx >= geometry.width || row_end > geometry.height
                || start != cursor
            {
                return Err(UnclaimedTailError::LayoutMismatch("declared spans are not a dense prefix"));
            }
            cursor = cursor.checked_add(span).ok_or(UnclaimedTailError::DimensionOverflow)?;
            column += 1;
        }
    }
    if cursor != geometry.occupied || cursor > geometry.stacked_cells {
        return Err(UnclaimedTailError::LayoutMismatch("native occupied-prefix boundary"));
    }
    Ok(cursor)
}

/// Construct an UNSALTED ordinary native commitment with explicit precommit tail values.
///
/// Use the same sorted declared matrices and config as native `stacked_commit`. Supply
/// EXACTLY the suffix length after all full declared lifted spans in the physical stack.
/// Values are already typed base-field elements. This helper generates no randomness and
/// does not certify canonical byte encodings, entropy, hiding, ZK or a security profile.
/// Caps are caller-owned admission bounds; native algorithms still allocate their scratch.
///
/// The returned owned matrix/tree must stay consistent after commitment. Mutating its
/// matrix does not update its root or authorize the changed polynomial in later openings.
pub fn stacked_commit_with_unclaimed_tail<SC: StarkProtocolConfig>(
    config: &SC,
    traces: &[&ColMajorMatrix<SC::F>],
    tail: &[SC::F],
    limits: UnclaimedTailLimits,
) -> Result<(SC::Digest, StackedPcsData<SC::F, SC::Digest>), UnclaimedTailError>
where
    SC::F: Ord,
{
    let geometry = preflight::<SC>(config, traces, tail.len(), limits)?;
    let params = config.params();
    let mut shapes = Vec::new();
    shapes.try_reserve_exact(traces.len()).map_err(|_| UnclaimedTailError::AllocationFailed)?;
    for trace in traces {
        shapes.push((trace.width(), trace.height().trailing_zeros() as usize));
    }
    let expected_layout = StackedLayout::new(params.l_skip, geometry.log_height, shapes)
        .map_err(UnclaimedTailError::Native)?;
    let expected_end = occupied_prefix(&expected_layout, traces, params.l_skip, &geometry)?;
    // Do not retain duplicate layout metadata across the native matrix allocation.
    drop(expected_layout);
    let (mut matrix, layout) = stacked_matrix(params.l_skip, params.n_stack, traces)
        .map_err(UnclaimedTailError::Native)?;
    let actual_end = occupied_prefix(&layout, traces, params.l_skip, &geometry)?;
    if actual_end != expected_end || matrix.height() != geometry.height
        || matrix.width() != geometry.width || matrix.values.len() != geometry.stacked_cells
        || matrix.values.len().checked_sub(actual_end) != Some(tail.len())
    {
        return Err(UnclaimedTailError::LayoutMismatch("actual stack/tail dimensions"));
    }
    // The ONLY mutation: caller values enter before RS encoding and Merkle construction.
    matrix.values[actual_end..].copy_from_slice(tail);
    let rs_matrix = rs_code_matrix(params.l_skip, params.log_blowup, &matrix)
        .map_err(UnclaimedTailError::Native)?;
    if rs_matrix.height() != geometry.rs_height || rs_matrix.width() != geometry.width
        || rs_matrix.values.len() != geometry.rs_cells
    {
        return Err(UnclaimedTailError::LayoutMismatch("actual RS dimensions"));
    }
    let tree = MerkleTree::new(config.hasher(), rs_matrix, geometry.rows_per_query, params.whir.leaf)
        .map_err(UnclaimedTailError::Native)?;
    let root = tree.root().map_err(UnclaimedTailError::Native)?;
    Ok((root, StackedPcsData::new(layout, matrix, tree)))
}
