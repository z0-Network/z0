//! z0 fork, ZK milestone 3.1: masked (Libra-style) sumcheck, generic in the extension field.
//!
//! Proves `sum_{y in {0,1}^n} F(T_1(y), ..., T_m(y)) = C` for multilinear columns `T_i` (given by
//! their evaluations on the hypercube) and a polynomial combiner `F` of total degree `d` (the
//! GKR-layer and stacked-reduction shapes of SWIRL). Variable `j` is bit `j` of the row index
//! (least significant first), as in the backend's `fold_mle_evals` / `eval_mle_evals_at_point`.
//!
//! Protocol (Chiesa-Forbes-Spooner / Libra masking):
//!
//! 1. The prover samples `g(Y) = a_0 + sum_j g_j(Y_j)` with `deg g_j = d` and uniform coefficients,
//!    commits to the coefficient vector through a [`MaskOracle`] (absorbed into the transcript) and
//!    sends `G = sum_y g(y)`.
//! 2. The verifier samples `rho`; prover and verifier run the ordinary sumcheck for `F + rho g`
//!    with claim `C + rho G`, the prover sending each round polynomial by its values at `1..=d`.
//! 3. At the final point `r` the prover sends the column evaluations `T_i(r)` (returned to the
//!    caller as opening claims, exactly as in the unmasked protocol) and `g(r)`, proven through the
//!    mask oracle. The verifier checks `F(T(r)) + rho g(r) = s_{n-1}(r_{n-1})`.
//!
//! What this gives (and does not): with `rho != 0` and an ideal mask oracle, every round polynomial
//! is uniform subject to `s_j(0) + s_j(1) = claim_j`, independently of the columns (tested exactly by
//! a rank computation and statistically in `tests/zk_masked_sumcheck.rs`). The column evaluations
//! `T_i(r)` are still witness dependent: hiding them is the job of blinded trace extensions (M3,
//! later step). The real mask oracle [`WhirMaskOracle`] opens `g(r)` by an inner-product sumcheck
//! and an ordinary WHIR opening, which are sound but NOT hiding; with HVZK-WHIR (M4) the mask
//! opening becomes a zero-knowledge weighted-sum opening. Not a zero-knowledge proof system yet.

use p3_field::{BasedVectorSpace, ExtensionField, Field, PrimeCharacteristicRing, TwoAdicField};
use p3_maybe_rayon::prelude::*;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::{
    proof::WhirProof,
    prover::{
        poly::{evals_eq_hypercube, Ple},
        stacked_pcs::StackedPcsData,
        whir::prove_whir_opening,
        ColMajorMatrix,
    },
    verifier::whir::verify_whir,
    FiatShamirTranscript, StarkProtocolConfig,
};

/// Errors of the masked sumcheck verifier.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MaskedSumcheckError {
    #[error("proof shape does not match the statement")]
    Shape,
    #[error("round {0}: s(0) + s(1) differs from the running claim")]
    RoundSum(usize),
    #[error("final check F(T(r)) + rho g(r) failed")]
    FinalCheck,
    #[error("mask opening rejected: {0}")]
    MaskOpening(String),
}

/// Uniform element of a prime field (rejection sampling on the bit length of p).
fn uniform_base<F: p3_field::PrimeField64>(rng: &mut impl RngCore) -> F {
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

/// Uniform extension-field element.
pub fn uniform_ext<F: p3_field::PrimeField64, EF: ExtensionField<F>>(rng: &mut impl RngCore) -> EF {
    EF::from_basis_coefficients_fn(|_| uniform_base::<F>(rng))
}

/// Univariate polynomial evaluation (coefficients low to high).
fn horner<EF: Field>(coeffs: &[EF], x: EF) -> EF {
    coeffs.iter().rev().fold(EF::ZERO, |acc, &c| acc * x + c)
}

/// The Libra mask `g(Y) = a_0 + sum_j g_j(Y_j)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskPoly<EF> {
    pub a0: EF,
    /// `g[j]` = coefficients of `g_j`, low to high, length `d + 1`.
    pub g: Vec<Vec<EF>>,
}

impl<EF: Field> MaskPoly<EF> {
    pub fn sample<F: p3_field::PrimeField64>(n: usize, degree: usize, rng: &mut impl RngCore) -> Self
    where
        EF: ExtensionField<F>,
    {
        Self {
            a0: uniform_ext::<F, EF>(rng),
            g: (0..n)
                .map(|_| (0..=degree).map(|_| uniform_ext::<F, EF>(rng)).collect())
                .collect(),
        }
    }

    /// The all-zero mask (unmasked control; never used by the prover in production).
    pub fn zero(n: usize, degree: usize) -> Self {
        Self {
            a0: EF::ZERO,
            g: vec![vec![EF::ZERO; degree + 1]; n],
        }
    }

    pub fn n(&self) -> usize {
        self.g.len()
    }

    /// Coefficient vector `[a_0, g_0[0..=d], ..., g_{n-1}[0..=d]]`.
    pub fn coeffs(&self) -> Vec<EF> {
        std::iter::once(self.a0)
            .chain(self.g.iter().flatten().copied())
            .collect()
    }

    pub fn eval(&self, r: &[EF]) -> EF {
        self.a0 + self.g.iter().zip(r).map(|(gj, &rj)| horner(gj, rj)).sum::<EF>()
    }

    /// `sum_{y in {0,1}^n} g(y)`.
    pub fn cube_sum(&self) -> EF {
        let n = self.n();
        let pow = |k: usize| EF::from_u64(1u64 << k);
        let ends: EF = self.g.iter().map(|gj| horner(gj, EF::ZERO) + horner(gj, EF::ONE)).sum();
        if n == 0 {
            return self.a0;
        }
        pow(n) * self.a0 + pow(n - 1) * ends
    }

    /// Round-`t` contribution `sum_{y in {0,1}^{n-t-1}} g(r_0..r_{t-1}, x, y)`.
    pub fn round_value(&self, t: usize, prefix: &[EF], x: EF) -> EF {
        let n = self.n();
        let rest = n - t - 1;
        let fixed: EF = self.a0
            + self.g[..t].iter().zip(prefix).map(|(gj, &rj)| horner(gj, rj)).sum::<EF>()
            + horner(&self.g[t], x);
        let mut v = EF::from_u64(1u64 << rest) * fixed;
        if rest >= 1 {
            let ends: EF = self.g[t + 1..]
                .iter()
                .map(|gj| horner(gj, EF::ZERO) + horner(gj, EF::ONE))
                .sum();
            v += EF::from_u64(1u64 << (rest - 1)) * ends;
        }
        v
    }

    /// Weight vector `w(r)` with `g(r) = <coeffs, w(r)>`.
    pub fn eval_weights(n: usize, degree: usize, r: &[EF]) -> Vec<EF> {
        let mut w = Vec::with_capacity(1 + n * (degree + 1));
        w.push(EF::ONE);
        for &rj in &r[..n] {
            let mut p = EF::ONE;
            for _ in 0..=degree {
                w.push(p);
                p *= rj;
            }
        }
        w
    }
}

/// A commitment scheme for the mask coefficients with an evaluation-opening proof.
pub trait MaskOracle<SC: StarkProtocolConfig> {
    type Commitment: Clone;
    type Opening: Clone;

    /// Commits to the mask (the prover side); absorbs the commitment into the transcript.
    fn commit<TS: FiatShamirTranscript<SC>>(
        &mut self,
        transcript: &mut TS,
        mask: &MaskPoly<SC::EF>,
    ) -> Self::Commitment;

    /// Proves `g(r) = value` for the committed mask.
    fn open<TS: FiatShamirTranscript<SC>>(
        &mut self,
        transcript: &mut TS,
        mask: &MaskPoly<SC::EF>,
        r: &[SC::EF],
    ) -> Self::Opening;
}

/// Verifier side of a [`MaskOracle`].
pub trait MaskOracleVerifier<SC: StarkProtocolConfig> {
    type Opening;
    type Commitment: Clone;

    fn observe<TS: FiatShamirTranscript<SC>>(&self, transcript: &mut TS, commitment: &Self::Commitment);

    #[allow(clippy::too_many_arguments)]
    fn verify<TS: FiatShamirTranscript<SC>>(
        &self,
        transcript: &mut TS,
        commitment: &Self::Commitment,
        n: usize,
        degree: usize,
        r: &[SC::EF],
        value: SC::EF,
        opening: &Self::Opening,
    ) -> Result<(), String>;
}

/// Masked sumcheck proof.
#[derive(Clone, Debug)]
pub struct MaskedSumcheckProof<EF, C, O> {
    pub mask_commitment: C,
    /// `G = sum_y g(y)`.
    pub mask_sum: EF,
    /// Round polynomials `s_j` by their values at `1..=d`.
    pub round_polys: Vec<Vec<EF>>,
    /// `T_i(r)` for every column (the opening claims handed to the caller).
    pub column_evals: Vec<EF>,
    /// `g(r)`.
    pub mask_eval: EF,
    pub mask_opening: O,
}

/// Values of the univariate polynomial of degree <= d through `(0, s0), (1..=d, evals)` at `x`.
pub fn interpolate_at<EF: Field>(s0: EF, evals: &[EF], x: EF) -> EF {
    let pts: Vec<EF> = std::iter::once(s0).chain(evals.iter().copied()).collect();
    let d = pts.len();
    let mut acc = EF::ZERO;
    for i in 0..d {
        let xi = EF::from_usize(i);
        let mut num = EF::ONE;
        let mut den = EF::ONE;
        for j in 0..d {
            if j != i {
                let xj = EF::from_usize(j);
                num *= x - xj;
                den *= xi - xj;
            }
        }
        acc += pts[i] * num * den.inverse();
    }
    acc
}

/// Round polynomial values of `sum_y F(T(prefix, x, y))` at `x = 1..=d` (unmasked part).
fn round_evals<EF: Field>(cols: &[Vec<EF>], degree: usize, combiner: &(impl Fn(&[EF]) -> EF + Sync)) -> Vec<EF> {
    let h = cols[0].len();
    (0..h / 2)
        .into_par_iter()
        .map(|y| {
            let mut row: Vec<EF> = cols.iter().map(|c| c[2 * y + 1]).collect();
            let delta: Vec<EF> = cols.iter().map(|c| c[2 * y + 1] - c[2 * y]).collect();
            let mut out = Vec::with_capacity(degree);
            for x in 1..=degree {
                if x > 1 {
                    for (t, &dt) in row.iter_mut().zip(&delta) {
                        *t += dt;
                    }
                }
                out.push(combiner(&row));
            }
            out
        })
        .reduce(
            || vec![EF::ZERO; degree],
            |a, b| a.into_iter().zip(b).map(|(x, y)| x + y).collect(),
        )
}

fn fold<EF: Field>(col: &[EF], r: EF) -> Vec<EF> {
    col.par_chunks_exact(2)
        .map(|t| t[0] + (t[1] - t[0]) * r)
        .collect()
}

/// Prover. `cols` are the multilinear columns (all of height `2^n`), `combiner` evaluates `F` on
/// one row, `degree` bounds its total degree, `claim` is `sum_y F(T(y))`. Returns the proof and
/// the final point `r`.
#[allow(clippy::type_complexity)]
pub fn prove_masked_sumcheck<SC, TS, O>(
    transcript: &mut TS,
    oracle: &mut O,
    mask: &MaskPoly<SC::EF>,
    mut cols: Vec<Vec<SC::EF>>,
    degree: usize,
    combiner: impl Fn(&[SC::EF]) -> SC::EF + Sync,
    claim: SC::EF,
) -> (MaskedSumcheckProof<SC::EF, O::Commitment, O::Opening>, Vec<SC::EF>)
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
    O: MaskOracle<SC>,
{
    let n = mask.n();
    debug_assert!(cols.iter().all(|c| c.len() == 1 << n));
    debug_assert!(mask.g.iter().all(|gj| gj.len() == degree + 1));
    let mask_commitment = oracle.commit(transcript, mask);
    let mask_sum = mask.cube_sum();
    transcript.observe_ext(claim);
    transcript.observe_ext(mask_sum);
    let rho = transcript.sample_ext();
    let mut r = Vec::with_capacity(n);
    let mut round_polys = Vec::with_capacity(n);
    for t in 0..n {
        let f_part = round_evals(&cols, degree, &combiner);
        let s: Vec<SC::EF> = (1..=degree)
            .map(|x| f_part[x - 1] + rho * mask.round_value(t, &r, SC::EF::from_usize(x)))
            .collect();
        for &v in &s {
            transcript.observe_ext(v);
        }
        round_polys.push(s);
        let rt = transcript.sample_ext();
        cols = cols.iter().map(|c| fold(c, rt)).collect();
        r.push(rt);
    }
    let column_evals: Vec<SC::EF> = cols.iter().map(|c| c[0]).collect();
    let mask_eval = mask.eval(&r);
    for &v in &column_evals {
        transcript.observe_ext(v);
    }
    transcript.observe_ext(mask_eval);
    let mask_opening = oracle.open(transcript, mask, &r);
    (
        MaskedSumcheckProof {
            mask_commitment,
            mask_sum,
            round_polys,
            column_evals,
            mask_eval,
            mask_opening,
        },
        r,
    )
}

/// Verifier. Returns the final point `r` and the column evaluation claims `T_i(r)` (to be checked
/// by the caller's PCS), after checking every round and the final relation.
#[allow(clippy::too_many_arguments)]
pub fn verify_masked_sumcheck<SC, TS, V>(
    transcript: &mut TS,
    oracle: &V,
    proof: &MaskedSumcheckProof<SC::EF, V::Commitment, V::Opening>,
    n: usize,
    num_cols: usize,
    degree: usize,
    combiner: impl Fn(&[SC::EF]) -> SC::EF,
    claim: SC::EF,
) -> Result<(Vec<SC::EF>, Vec<SC::EF>), MaskedSumcheckError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
    V: MaskOracleVerifier<SC>,
{
    if proof.round_polys.len() != n
        || proof.round_polys.iter().any(|s| s.len() != degree)
        || proof.column_evals.len() != num_cols
    {
        return Err(MaskedSumcheckError::Shape);
    }
    oracle.observe(transcript, &proof.mask_commitment);
    transcript.observe_ext(claim);
    transcript.observe_ext(proof.mask_sum);
    let rho = transcript.sample_ext();
    let mut running = claim + rho * proof.mask_sum;
    let mut r = Vec::with_capacity(n);
    for s in &proof.round_polys {
        // s(0) is implied by the claim.
        let s0 = running - s[0];
        for &v in s {
            transcript.observe_ext(v);
        }
        let rt = transcript.sample_ext();
        running = interpolate_at(s0, s, rt);
        r.push(rt);
    }
    for &v in &proof.column_evals {
        transcript.observe_ext(v);
    }
    transcript.observe_ext(proof.mask_eval);
    if combiner(&proof.column_evals) + rho * proof.mask_eval != running {
        return Err(MaskedSumcheckError::FinalCheck);
    }
    oracle
        .verify(
            transcript,
            &proof.mask_commitment,
            n,
            degree,
            &r,
            proof.mask_eval,
            &proof.mask_opening,
        )
        .map_err(MaskedSumcheckError::MaskOpening)?;
    Ok((r, proof.column_evals.clone()))
}

// =============================================================================================
// Ideal mask oracle (tests: models a zero-knowledge PCS; reveals nothing but g(r))
// =============================================================================================

/// Ideal functionality: the commitment is a placeholder, the opening is trusted. Only for testing
/// the masking of the round messages in isolation (it is not binding).
#[derive(Clone, Debug, Default)]
pub struct IdealMaskOracle;

impl<SC: StarkProtocolConfig> MaskOracle<SC> for IdealMaskOracle {
    type Commitment = ();
    type Opening = ();
    fn commit<TS: FiatShamirTranscript<SC>>(&mut self, _: &mut TS, _: &MaskPoly<SC::EF>) {}
    fn open<TS: FiatShamirTranscript<SC>>(&mut self, _: &mut TS, _: &MaskPoly<SC::EF>, _: &[SC::EF]) {}
}

impl<SC: StarkProtocolConfig> MaskOracleVerifier<SC> for IdealMaskOracle {
    type Opening = ();
    type Commitment = ();
    fn observe<TS: FiatShamirTranscript<SC>>(&self, _: &mut TS, _: &()) {}
    fn verify<TS: FiatShamirTranscript<SC>>(
        &self,
        _: &mut TS,
        _: &(),
        _: usize,
        _: usize,
        _: &[SC::EF],
        _: SC::EF,
        _: &(),
    ) -> Result<(), String> {
        Ok(())
    }
}

// =============================================================================================
// WHIR-backed mask oracle (sound; not hiding until HVZK-WHIR, M4)
// =============================================================================================

/// Opening of the mask: an inner-product sumcheck reducing `g(r) = <m, w(r)>` to the multilinear
/// value `m~(z)`, the per-base-column values `m~_c(z)` and a WHIR proof for them.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct WhirMaskOpening<SC: StarkProtocolConfig> {
    /// Inner-product sumcheck round polynomials (values at 1 and 2).
    pub ip_round_polys: Vec<[SC::EF; 2]>,
    /// `m~_c(z)` for the `D_EF` base-field columns of the mask table.
    pub column_openings: Vec<SC::EF>,
    pub whir: WhirProof<SC>,
}

/// Mask table layout: coefficient `i` of the mask vector (zero-padded with fresh uniform cells to
/// `2^log_len`) is row `i`; the `D_EF` basis coefficients are the columns. Committed with the
/// stacked PCS at `l_skip = 0`, `n_stack = log_len` (the stacked matrix is the table itself), so a
/// WHIR opening at `z` proves the column MLE values `m~_c(z)`.
pub struct WhirMaskOracle<'a, SC: StarkProtocolConfig> {
    config: &'a SC,
    log_len: usize,
    pad: Vec<SC::EF>,
    data: Option<(SC::Digest, StackedPcsData<SC::F, SC::Digest>, Vec<SC::EF>)>,
}

impl<'a, SC: StarkProtocolConfig> WhirMaskOracle<'a, SC> {
    /// `config.params()` must have `l_skip = 0` and `n_stack = log_len`. `pad` fills the unused
    /// cells (fresh uniform values in production: extra mask entropy for the PCS leakage budget).
    pub fn new(config: &'a SC, pad: Vec<SC::EF>) -> Self {
        let p = config.params();
        assert_eq!(p.l_skip, 0, "mask PCS uses l_skip = 0");
        Self {
            config,
            log_len: p.n_stack,
            pad,
            data: None,
        }
    }

    pub fn commitment(&self) -> SC::Digest {
        self.data.as_ref().expect("committed").0
    }
}

pub(crate) fn mask_table<SC: StarkProtocolConfig>(vec: &[SC::EF]) -> ColMajorMatrix<SC::F> {
    let h = vec.len();
    let mut values = SC::F::zero_vec(h * SC::D_EF);
    for (i, v) in vec.iter().enumerate() {
        for (c, &b) in v.as_basis_coefficients_slice().iter().enumerate() {
            values[c * h + i] = b;
        }
    }
    ColMajorMatrix::new(values, SC::D_EF)
}

/// Column MLE values at `z` (LSB-first variables), via the backend's own prismalinear evaluator at
/// `l_skip = 0` so they are exactly the values WHIR proves.
pub(crate) fn table_column_mle_values<SC: StarkProtocolConfig>(table: &ColMajorMatrix<SC::F>, z: &[SC::EF]) -> Vec<SC::EF> {
    table
        .columns()
        .map(|col| Ple::from_evaluations(0, col).eval_at_point(0, SC::EF::ZERO, z))
        .collect()
}

pub(crate) fn ip_round<EF: Field>(m: &[EF], w: &[EF]) -> [EF; 2] {
    // s(x) = sum_y m(x, y) w(x, y) with x the lowest variable; values at 1 and 2.
    (0..m.len() / 2)
        .map(|y| {
            let (m0, m1, w0, w1) = (m[2 * y], m[2 * y + 1], w[2 * y], w[2 * y + 1]);
            [m1 * w1, (m1 + m1 - m0) * (w1 + w1 - w0)]
        })
        .fold([EF::ZERO; 2], |a, b| [a[0] + b[0], a[1] + b[1]])
}

impl<SC> MaskOracle<SC> for WhirMaskOracle<'_, SC>
where
    SC: StarkProtocolConfig,
    SC::F: TwoAdicField + Ord,
    SC::EF: TwoAdicField + Ord,
{
    type Commitment = SC::Digest;
    type Opening = WhirMaskOpening<SC>;

    fn commit<TS: FiatShamirTranscript<SC>>(
        &mut self,
        transcript: &mut TS,
        mask: &MaskPoly<SC::EF>,
    ) -> SC::Digest {
        let mut vec = mask.coeffs();
        let len = 1usize << self.log_len;
        assert!(vec.len() + self.pad.len() >= len, "pad too short for the mask table");
        assert!(vec.len() <= len, "mask does not fit the table");
        vec.extend(self.pad.iter().take(len - vec.len()).copied());
        let table = mask_table::<SC>(&vec);
        let p = self.config.params();
        #[cfg(feature = "hiding-merkle")]
        let (commit, data) = crate::prover::stacked_pcs::stacked_commit_hiding(
            self.config.hasher(),
            0,
            p.n_stack,
            p.log_blowup,
            p.k_whir(),
            SC::MERKLE_SALT_ELEMS,
            p.whir.leaf,
            &[&table],
        )
        .expect("mask commitment");
        #[cfg(not(feature = "hiding-merkle"))]
        let (commit, data) =
            crate::prover::stacked_pcs::stacked_commit_with(self.config.hasher(), 0, p.n_stack, p.log_blowup, p.k_whir(), p.whir.leaf, &[&table])
                .expect("mask commitment");
        transcript.observe_commit(commit);
        self.data = Some((commit, data, vec));
        commit
    }

    fn open<TS: FiatShamirTranscript<SC>>(
        &mut self,
        transcript: &mut TS,
        mask: &MaskPoly<SC::EF>,
        r: &[SC::EF],
    ) -> WhirMaskOpening<SC> {
        let (_, data, vec) = self.data.as_ref().expect("committed");
        let len = vec.len();
        let degree = mask.g.first().map_or(0, |g| g.len() - 1);
        let mut w = MaskPoly::<SC::EF>::eval_weights(mask.n(), degree, r);
        w.resize(len, SC::EF::ZERO);
        let mut m = vec.clone();
        let mut z = Vec::with_capacity(self.log_len);
        let mut ip_round_polys = Vec::with_capacity(self.log_len);
        for _ in 0..self.log_len {
            let s = ip_round(&m, &w);
            transcript.observe_ext(s[0]);
            transcript.observe_ext(s[1]);
            ip_round_polys.push(s);
            let zt = transcript.sample_ext();
            m = fold(&m, zt);
            w = fold(&w, zt);
            z.push(zt);
        }
        let column_openings = table_column_mle_values::<SC>(&data.matrix, &z);
        for &v in &column_openings {
            transcript.observe_ext(v);
        }
        let p = self.config.params();
        let whir = prove_whir_opening::<SC, TS>(
            transcript,
            self.config.hasher(),
            0,
            p.log_blowup,
            p.whir(),
            &[(&data.matrix, &data.tree)],
            &z,
        )
        .expect("mask WHIR opening");
        WhirMaskOpening {
            ip_round_polys,
            column_openings,
            whir,
        }
    }
}

/// Verifier side of [`WhirMaskOracle`].
pub struct WhirMaskVerifier<'a, SC: StarkProtocolConfig> {
    pub config: &'a SC,
}

impl<SC> MaskOracleVerifier<SC> for WhirMaskVerifier<'_, SC>
where
    SC: StarkProtocolConfig,
    SC::EF: TwoAdicField,
{
    type Opening = WhirMaskOpening<SC>;
    type Commitment = SC::Digest;

    fn observe<TS: FiatShamirTranscript<SC>>(&self, transcript: &mut TS, commitment: &SC::Digest) {
        transcript.observe_commit(*commitment);
    }

    fn verify<TS: FiatShamirTranscript<SC>>(
        &self,
        transcript: &mut TS,
        commitment: &SC::Digest,
        n: usize,
        degree: usize,
        r: &[SC::EF],
        value: SC::EF,
        opening: &WhirMaskOpening<SC>,
    ) -> Result<(), String> {
        let p = self.config.params();
        let log_len = p.n_stack;
        if p.l_skip != 0
            || opening.ip_round_polys.len() != log_len
            || opening.column_openings.len() != SC::D_EF
            || 1 + n * (degree + 1) > (1 << log_len)
        {
            return Err("mask opening shape".into());
        }
        let mut running = value;
        let mut z = Vec::with_capacity(log_len);
        for s in &opening.ip_round_polys {
            let s0 = running - s[0];
            transcript.observe_ext(s[0]);
            transcript.observe_ext(s[1]);
            let zt = transcript.sample_ext();
            running = interpolate_at(s0, s, zt);
            z.push(zt);
        }
        // m~(z) from the base-field columns, and w~(z) computed directly (|w| is small).
        let m_z: SC::EF = opening
            .column_openings
            .iter()
            .enumerate()
            .map(|(c, &v)| v * SC::EF::ith_basis_element(c).unwrap())
            .sum();
        let w = MaskPoly::<SC::EF>::eval_weights(n, degree, r);
        let eq = evals_eq_hypercube(&z);
        let w_z: SC::EF = w.iter().zip(&eq).map(|(&a, &b)| a * b).sum();
        if m_z * w_z != running {
            return Err("inner-product final check".into());
        }
        for &v in &opening.column_openings {
            transcript.observe_ext(v);
        }
        verify_whir::<SC, TS>(
            transcript,
            self.config,
            &opening.whir,
            &[opening.column_openings.clone()],
            &[*commitment],
            &z,
        )
        .map_err(|e| format!("{e:?}"))
    }
}


/// Multilinear fold of one table in its lowest variable.
pub(crate) fn mle_fold<EF: Field>(col: &[EF], r: EF) -> Vec<EF> {
    fold(col, r)
}
