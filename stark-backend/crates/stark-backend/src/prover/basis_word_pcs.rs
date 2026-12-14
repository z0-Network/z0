//! Isolated public binding of one E10 word and one base-field singleton.
//!
//! Derived from this crate's native prover/whir.rs and verifier/whir.rs active
//! one-round algorithms, under the same upstream license and notices.
//! The first ten FULL-HEIGHT F columns are canonical coordinates of ONE E word.
//! Their weights are the actual basis vectors; only the second logical word
//! receives the random outer batching weight. No coordinate claims are exposed.
//!
//! This test-utils mode supports only the checked app11 geometry and ordinary
//! commitments. It is a public PCS component, not a source/AIR/payment verifier,
//! hiding argument, or security certificate. Existing ordinary WHIR is untouched.

use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField64, TwoAdicField};

use crate::{
    poly_common::{
        eval_mle_evals_at_point, eval_mobius_eq_mle, horner_eval,
        interpolate_quadratic_at_012, Squarable,
    },
    proof::WhirProof,
    prover::{
        poly::{eval_to_coeff_rs_message, evals_mobius_eq_hypercube, Mle},
        stacked_pcs::StackedPcsData,
        MatrixDimensions,
    },
    verifier::whir::{binary_k_fold, merkle_verify},
    FiatShamirTranscript, StarkProtocolConfig, SystemParams, WhirProximityStrategy,
};

pub const BASIS_WORD_HEIGHT: usize = 2048;
pub const BASIS_WORD_RS_HEIGHT: usize = 8192;
pub const BASIS_WORD_COORDINATES: usize = 10;
pub const BASIS_WORD_POINT_LEN: usize = 8;
pub const BASIS_WORD_QUERIES: usize = 384;
const LOG_HEIGHT: usize = 11;
const K: usize = 4;
const ROWS_PER_QUERY: usize = 16;
const QUERY_BITS: usize = 9;
const FINAL_LEN: usize = 128;
const WIDTHS: [usize; 2] = [10, 1];
const MODE: &[u8] = b"z0/native-two-word-pcs/babybear-ef10/ordinary/app11/v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BasisWordPcsError {
    #[error("basis-word PCS does not support hiding-merkle")]
    HidingUnsupported,
    #[error("unsupported basis-word PCS profile: {0}")]
    Profile(&'static str),
    #[error("basis-word PCS parameters differ from the independently expected statement")]
    ParamsMismatch,
    #[error("basis-word prism point has {actual} coordinates, expected {expected}")]
    PointLength { expected: usize, actual: usize },
    #[error("word {word} has invalid {section}")]
    DataShape { word: usize, section: &'static str },
    #[error("word {word} root differs from its independently expected root")]
    RootMismatch { word: usize },
    #[error("invalid basis-word proof shape: {0}")]
    ProofShape(&'static str),
    #[error("basis-word mu proof of work failed")]
    MuPoW,
    #[error("basis-word folding proof of work failed")]
    FoldingPoW,
    #[error("basis-word query proof of work failed")]
    QueryPoW,
    #[error("basis-word Merkle authentication failed")]
    Merkle,
    #[error("basis-word native final polynomial equation failed")]
    FinalConstraint,
    #[error("native basis-word commitment data refused the query")]
    NativeData,
}

/// Independently expected PUBLIC statement, not values extracted from a proof.
///
/// The ordered roles are E10 word, then F singleton. The singleton's
/// coefficients remain in F even though its value at this point may lie in E.
/// This stores only a public SystemParams snapshot, not SC/RNG/PCS state.
pub struct BasisWordPcsStatement<SC: StarkProtocolConfig> {
    params: SystemParams,
    roots: [SC::Digest; 2],
    point: [SC::EF; BASIS_WORD_POINT_LEN],
    claims: [SC::EF; 2],
}

impl<SC: StarkProtocolConfig> BasisWordPcsStatement<SC> {
    pub fn new(
        config: &SC,
        roots: [SC::Digest; 2],
        point: &[SC::EF],
        claims: [SC::EF; 2],
    ) -> Result<Self, BasisWordPcsError> {
        validate_basis_word_profile(config)?;
        let point = <[SC::EF; BASIS_WORD_POINT_LEN]>::try_from(point)
            .map_err(|_| BasisWordPcsError::PointLength {
                expected: BASIS_WORD_POINT_LEN, actual: point.len(),
            })?;
        Ok(Self { params: config.params().clone(), roots, point, claims })
    }

    pub fn roots(&self) -> [SC::Digest; 2] { self.roots }
    pub fn point(&self) -> &[SC::EF; BASIS_WORD_POINT_LEN] { &self.point }
    pub fn claims(&self) -> [SC::EF; 2] { self.claims }
    pub fn params(&self) -> &SystemParams { &self.params }
}

/// Pure profile admission. A successful check is not a proof verdict.
///
/// No unchecked derived SystemParams arithmetic is used before exact fields
/// and the one-element round list are checked.
pub fn validate_basis_word_profile<SC: StarkProtocolConfig>(
    config: &SC,
) -> Result<(), BasisWordPcsError> {
    if cfg!(feature = "hiding-merkle") {
        return Err(BasisWordPcsError::HidingUnsupported);
    }
    let p = config.params();
    if SC::F::ORDER_U64 != 2013265921
        || <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION != BASIS_WORD_COORDINATES
        || SC::F::TWO_ADICITY < 13
    {
        return Err(BasisWordPcsError::Profile("BabyBear/degree-ten field"));
    }
    if p.l_skip != 4 || p.n_stack != 7 || p.w_stack != 2048
        || p.log_blowup != 2 || p.max_constraint_degree != 3
        || p.logup.max_interaction_count != (1u32 << 30)
        || p.logup.log_max_message_length != 7 || p.logup.pow_bits != 0
    {
        return Err(BasisWordPcsError::Profile("exact checked app11 geometry"));
    }
    if p.whir.k != K || p.whir.rounds.len() != 1
        || p.whir.mu_pow_bits != 0 || p.whir.folding_pow_bits != 0
        || p.whir.query_phase_pow_bits != 0
        || p.whir.proximity != WhirProximityStrategy::UniqueDecoding
    {
        return Err(BasisWordPcsError::Profile("one-round unique-decoding WHIR"));
    }
    if p.whir.rounds[0].num_queries != BASIS_WORD_QUERIES {
        return Err(BasisWordPcsError::Profile("384 native queries"));
    }
    Ok(())
}

fn validate_statement<SC: StarkProtocolConfig>(
    config: &SC,
    statement: &BasisWordPcsStatement<SC>,
) -> Result<(), BasisWordPcsError> {
    validate_basis_word_profile(config)?;
    if config.params() != &statement.params {
        return Err(BasisWordPcsError::ParamsMismatch);
    }
    Ok(())
}

fn cube_point<SC: StarkProtocolConfig>(
    statement: &BasisWordPcsStatement<SC>,
) -> [SC::EF; LOG_HEIGHT] {
    let z = statement.point[0];
    let mut u = [SC::EF::ZERO; LOG_HEIGHT];
    u[0] = z;
    for i in 1..4 { u[i] = u[i - 1].square(); }
    u[4..].copy_from_slice(&statement.point[1..]);
    u
}

fn basis<SC: StarkProtocolConfig>() -> [SC::EF; BASIS_WORD_COORDINATES] {
    core::array::from_fn(|b| SC::EF::from_basis_coefficients_fn(
        |c| if b == c { SC::F::ONE } else { SC::F::ZERO },
    ))
}

fn observe_u64<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    ts: &mut TS,
    value: u64,
) {
    // Fixed 64-bit little-endian framing is injective even for the characteristic.
    for bit in 0..64 { ts.observe(SC::F::from_bool(value & (1u64 << bit) != 0)); }
}

fn observe_frame<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    ts: &mut TS,
    statement: &BasisWordPcsStatement<SC>,
    u: &[SC::EF; LOG_HEIGHT],
    e: &[SC::EF; BASIS_WORD_COORDINATES],
) {
    observe_u64::<SC, TS>(ts, MODE.len() as u64);
    for &byte in MODE { ts.observe(SC::F::from_u8(byte)); }
    let p = &statement.params;
    // All SystemParams fields, including the inactive LogUp metadata, are bound.
    for value in [
        SC::F::ORDER_U64, 10, p.l_skip as u64, p.n_stack as u64,
        p.w_stack as u64, p.log_blowup as u64, p.max_constraint_degree as u64,
        p.logup.max_interaction_count as u64, p.logup.log_max_message_length as u64,
        p.logup.pow_bits as u64, p.whir.k as u64, p.whir.rounds.len() as u64,
        p.whir.rounds[0].num_queries as u64, p.whir.mu_pow_bits as u64,
        p.whir.folding_pow_bits as u64, p.whir.query_phase_pow_bits as u64,
        0, // UniqueDecoding, already pinned by profile admission.
        2, 10, 1, BASIS_WORD_HEIGHT as u64, BASIS_WORD_RS_HEIGHT as u64,
        BASIS_WORD_POINT_LEN as u64, LOG_HEIGHT as u64, FINAL_LEN as u64,
    ] { observe_u64::<SC, TS>(ts, value); }
    // Bind actual basis order AND multiplication, not Rust type names or an
    // assumed generator-power representation. SC/hash/TS are trusted caller types.
    for &b in e { ts.observe_ext(b); }
    for &left in e { for &right in e { ts.observe_ext(left * right); } }
    for (role, &root) in statement.roots.iter().enumerate() {
        observe_u64::<SC, TS>(ts, role as u64);
        ts.observe_commit(root);
    }
    for &x in &statement.point { ts.observe_ext(x); }
    for &x in u { ts.observe_ext(x); }
    for &claim in &statement.claims { ts.observe_ext(claim); }
}

fn validate_data_shape<SC: StarkProtocolConfig>(
    words: [&StackedPcsData<SC::F, SC::Digest>; 2],
) -> Result<(), BasisWordPcsError> {
    for (word, data) in words.into_iter().enumerate() {
        let width = WIDTHS[word];
        let bad = |section| BasisWordPcsError::DataShape { word, section };
        // Exact stored metadata AND exact backing length, before any column slicing.
        if data.matrix.width() != width || data.matrix.height() != BASIS_WORD_HEIGHT
            || data.matrix.values.len() != BASIS_WORD_HEIGHT * width
        { return Err(bad("matrix backing/height/width")); }
        let l = &data.layout;
        if l.l_skip() != 4 || l.height() != BASIS_WORD_HEIGHT || l.width() != width
            || l.mat_starts.as_slice() != [0] || l.sorted_cols.len() != width
        { return Err(bad("full-height aligned layout")); }
        for (b, &(mat, col, slice)) in l.sorted_cols.iter().enumerate() {
            if mat != 0 || col != b || slice.col_idx != b || slice.row_idx != 0
                || slice.log_height() != LOG_HEIGHT
            { return Err(bad("coordinate order/alignment")); }
        }
        let tree = &data.tree;
        let codeword = tree.backing_matrix();
        if codeword.width() != width || codeword.height() != BASIS_WORD_RS_HEIGHT
            || codeword.values.len() != BASIS_WORD_RS_HEIGHT * width
            || tree.rows_per_query() != ROWS_PER_QUERY
        { return Err(bad("RS backing/query grouping")); }
        // Raw-parts trees are unsafe upstream; still refuse malformed lengths
        // before root()/query_stride()/proof_depth() can index or underflow.
        if tree.digest_layers().len() != QUERY_BITS + 1 {
            return Err(bad("Merkle layer count"));
        }
        for (depth, layer) in tree.digest_layers().iter().enumerate() {
            if layer.len() != (1usize << QUERY_BITS) >> depth {
                return Err(bad("Merkle layer width"));
            }
        }
    }
    Ok(())
}

fn validate_proof_shape<SC: StarkProtocolConfig>(
    proof: &WhirProof<SC>,
) -> Result<(), BasisWordPcsError> {
    let bad = BasisWordPcsError::ProofShape;
    if proof.whir_sumcheck_polys.len() != K || proof.folding_pow_witnesses.len() != K
        || proof.query_phase_pow_witnesses.len() != 1
    { return Err(bad("one-round sumcheck/PoW counts")); }
    if !proof.codeword_commits.is_empty() || !proof.ood_values.is_empty()
        || !proof.codeword_opened_values.is_empty() || !proof.codeword_merkle_proofs.is_empty()
    { return Err(bad("no noninitial round fields")); }
    if proof.final_poly.len() != FINAL_LEN {
        return Err(bad("final coefficient count"));
    }
    if proof.initial_round_opened_rows.len() != 2
        || proof.initial_round_merkle_proofs.len() != 2
    { return Err(bad("two physical roots")); }
    for (word, &width) in WIDTHS.iter().enumerate() {
        let rows = &proof.initial_round_opened_rows[word];
        let paths = &proof.initial_round_merkle_proofs[word];
        if rows.len() != BASIS_WORD_QUERIES || paths.len() != BASIS_WORD_QUERIES {
            return Err(bad("query count"));
        }
        for (query_rows, path) in rows.iter().zip(paths) {
            if query_rows.len() != ROWS_PER_QUERY || path.len() != QUERY_BITS {
                return Err(bad("query coset/path length"));
            }
            if query_rows.iter().any(|row| row.len() != width) {
                return Err(bad("physical row width"));
            }
        }
    }
    Ok(())
}

/// Prove the TWO expected public native PLE claims with real one-round WHIR.
///
/// Borrows the two original native commitment objects. It neither clones nor
/// recommits them. Shape/root refusal precedes transcript mutation. The caller
/// supplies independently expected statement values, never an accepting callback.
pub fn prove_basis_word_pcs<SC, TS>(
    config: &SC,
    ts: &mut TS,
    statement: &BasisWordPcsStatement<SC>,
    words: [&StackedPcsData<SC::F, SC::Digest>; 2],
) -> Result<WhirProof<SC>, BasisWordPcsError>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    TS: FiatShamirTranscript<SC>,
{
    validate_statement(config, statement)?;
    validate_data_shape::<SC>(words)?;
    for (word, data) in words.iter().enumerate() {
        let root = data.commit().map_err(|_| BasisWordPcsError::NativeData)?;
        if root != statement.roots[word] { return Err(BasisWordPcsError::RootMismatch { word }); }
    }
    let u = cube_point(statement);
    let e = basis::<SC>();
    observe_frame::<SC, TS>(ts, statement, &u, &e);
    let params = &statement.params.whir;
    let mu_pow_witness = ts.grind(params.mu_pow_bits);
    let rho = ts.sample_ext();

    // Actual native transform and subset-zeta, now combined INSIDE the E word
    // with its fixed basis and only ACROSS logical words by rho.
    let mut f_evals = vec![SC::EF::ZERO; BASIS_WORD_HEIGHT];
    for (word, data) in words.iter().enumerate() {
        for col in 0..WIDTHS[word] {
            let mut values = eval_to_coeff_rs_message(4, data.matrix.column(col));
            Mle::coeffs_to_evals_inplace(&mut values);
            let weight = if word == 0 { e[col] } else { rho };
            for (target, value) in f_evals.iter_mut().zip(values) { *target += weight * value; }
        }
    }
    let mut w_evals = evals_mobius_eq_hypercube(&u);
    let mut whir_sumcheck_polys = Vec::with_capacity(K);
    let mut folding_pow_witnesses = Vec::with_capacity(K);
    for round in 0..K {
        let half = f_evals.len() / 2;
        let mut s = [SC::EF::ZERO; 2];
        for (node, slot) in s.iter_mut().enumerate() {
            let x = SC::F::from_usize(node + 1);
            for y in 0..half {
                let f0 = f_evals[2 * y];
                let f1 = f_evals[2 * y + 1];
                let w0 = w_evals[2 * y];
                let w1 = w_evals[2 * y + 1];
                *slot += (f0 + (f1 - f0) * x) * (w0 + (w1 - w0) * x);
            }
        }
        for &value in &s { ts.observe_ext(value); }
        whir_sumcheck_polys.push(s);
        folding_pow_witnesses.push(ts.grind(params.folding_pow_bits));
        let alpha = ts.sample_ext();
        for y in 0..half {
            f_evals[y] = f_evals[2 * y] + alpha * (f_evals[2 * y + 1] - f_evals[2 * y]);
            w_evals[y] = w_evals[2 * y] + alpha * (w_evals[2 * y + 1] - w_evals[2 * y]);
        }
        f_evals.truncate(half);
        w_evals.truncate(half);
        debug_assert_eq!(f_evals.len(), BASIS_WORD_HEIGHT >> (round + 1));
    }
    let final_poly = Mle::from_evaluations(&f_evals).into_coeffs();
    for &coeff in &final_poly { ts.observe_ext(coeff); }
    drop(f_evals);
    drop(w_evals);

    let query_phase_pow_witnesses = vec![ts.grind(params.query_phase_pow_bits)];
    let indices: Vec<_> = (0..BASIS_WORD_QUERIES)
        .map(|_| ts.sample_bits(QUERY_BITS) as usize).collect();
    let mut initial_round_opened_rows = vec![
        Vec::with_capacity(BASIS_WORD_QUERIES), Vec::with_capacity(BASIS_WORD_QUERIES),
    ];
    let mut initial_round_merkle_proofs = vec![
        Vec::with_capacity(BASIS_WORD_QUERIES), Vec::with_capacity(BASIS_WORD_QUERIES),
    ];
    for index in indices {
        for word in 0..2 {
            initial_round_opened_rows[word].push(words[word].tree.get_opened_rows(index)
                .map_err(|_| BasisWordPcsError::NativeData)?);
            initial_round_merkle_proofs[word].push(words[word].tree.query_merkle_proof(index)
                .map_err(|_| BasisWordPcsError::NativeData)?);
        }
    }
    // Native verifier samples final gamma even though the prover has no next state.
    let _gamma = ts.sample_ext();
    Ok(WhirProof {
        mu_pow_witness, whir_sumcheck_polys, codeword_commits: Vec::new(),
        ood_values: Vec::new(), folding_pow_witnesses, query_phase_pow_witnesses,
        initial_round_opened_rows, initial_round_merkle_proofs,
        codeword_opened_values: Vec::new(), codeword_merkle_proofs: Vec::new(),
        final_poly,
        #[cfg(feature = "hiding-merkle")]
        initial_round_salts: Vec::new(),
        #[cfg(feature = "hiding-merkle")]
        codeword_salts: Vec::new(),
    })
}

/// Verify only the two independently expected native word claims.
///
/// Uses actual per-row Merkle hashing, full paths, native k-folding, all four
/// quadratic checks and the actual one-round final polynomial equation.
/// Success is a public PCS binding component result, not payment/AIR acceptance.
/// Profile and ALL nested proof dimensions are checked before transcript/crypto.
pub fn verify_basis_word_pcs<SC, TS>(
    config: &SC,
    ts: &mut TS,
    statement: &BasisWordPcsStatement<SC>,
    proof: &WhirProof<SC>,
) -> Result<(), BasisWordPcsError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    validate_statement(config, statement)?;
    validate_proof_shape(proof)?;
    let u = cube_point(statement);
    let e = basis::<SC>();
    observe_frame::<SC, TS>(ts, statement, &u, &e);
    let params = &statement.params.whir;
    if !ts.check_witness(params.mu_pow_bits, proof.mu_pow_witness) {
        return Err(BasisWordPcsError::MuPoW);
    }
    let rho = ts.sample_ext();
    let mut claim = statement.claims[0] + rho * statement.claims[1];
    let mut alphas = [SC::EF::ZERO; K];
    for round in 0..K {
        let [ev1, ev2] = proof.whir_sumcheck_polys[round];
        ts.observe_ext(ev1);
        ts.observe_ext(ev2);
        if !ts.check_witness(params.folding_pow_bits, proof.folding_pow_witnesses[round]) {
            return Err(BasisWordPcsError::FoldingPoW);
        }
        let alpha = ts.sample_ext();
        alphas[round] = alpha;
        claim = interpolate_quadratic_at_012(&[claim - ev1, ev1, ev2], alpha);
    }
    for &coeff in &proof.final_poly { ts.observe_ext(coeff); }
    if !ts.check_witness(params.query_phase_pow_bits, proof.query_phase_pow_witnesses[0]) {
        return Err(BasisWordPcsError::QueryPoW);
    }
    // Sample ALL indices before any deterministic row/path authentication.
    let indices: Vec<_> = (0..BASIS_WORD_QUERIES)
        .map(|_| ts.sample_bits(QUERY_BITS) as usize).collect();
    let omega = SC::F::two_adic_generator(13);
    let mut zs = Vec::with_capacity(BASIS_WORD_QUERIES);
    let mut ys = Vec::with_capacity(BASIS_WORD_QUERIES);
    for (query, index) in indices.into_iter().enumerate() {
        let zi_root = omega.exp_u64(index as u64);
        let zi = zi_root.exp_power_of_2(K);
        let mut values = vec![SC::EF::ZERO; ROWS_PER_QUERY];
        for word in 0..2 {
            let rows = &proof.initial_round_opened_rows[word][query];
            // The basis words are committed with row leaves (`stacked_commit`).
            let digest = crate::config::MerkleLeaf::Row.query_digest::<_, SC::F, _>(config.hasher(), rows, &[]);
            merkle_verify(
                config.hasher(), statement.roots[word], index as u32, digest,
                &proof.initial_round_merkle_proofs[word][query],
            ).map_err(|_| BasisWordPcsError::Merkle)?;
            for col in 0..WIDTHS[word] {
                let weight = if word == 0 { e[col] } else { rho };
                for row in 0..ROWS_PER_QUERY { values[row] += weight * rows[row][col]; }
            }
        }
        ys.push(binary_k_fold::<SC::F, SC::EF>(values, &alphas, zi_root));
        zs.push(zi);
    }
    let gamma = ts.sample_ext();
    for (yi, gamma_pow) in ys.iter().zip(gamma.powers().skip(2)) {
        claim += *yi * gamma_pow;
    }
    // Exact native one-round specialization of verifier/whir.rs333-361.
    // Cloning this FIXED 128-element public final polynomial is the native
    // destructive-MLE scratch, not a transcript/PCS/proof replay.
    let mut final_scratch = proof.final_poly.clone();
    let mut acc = eval_mobius_eq_mle(&u[..K], &alphas)
        * eval_mle_evals_at_point(&mut final_scratch, &u[K..]);
    for (zi, gamma_pow) in zs.iter().zip(gamma.powers().skip(2)) {
        // Here j=t=K, so the native empty equality factor is one.
        acc += gamma_pow * horner_eval::<SC::EF, SC::F, SC::EF>(&proof.final_poly, *zi);
    }
    if acc != claim { return Err(BasisWordPcsError::FinalConstraint); }
    Ok(())
}
