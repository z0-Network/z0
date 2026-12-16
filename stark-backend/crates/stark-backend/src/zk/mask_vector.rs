//! z0 fork, ZK milestone 3.2: commitments to a vector of mask coefficients with batched openings
//! of linear functionals `<m, w_i> = v_i`.
//!
//! The ZK protocols commit all masks of a proof in one vector before the first challenge and, at
//! the end, prove the values of linear functionals of it that the verifier needs (each masked
//! sumcheck's `g(r) + delta`). Openings are batched with a random `gamma`.
//!
//! * [`IdealLinearMaskOracle`]: tests only; models a zero-knowledge opening (reveals nothing).
//! * [`WhirLinearMaskOracle`]: the vector (padded with fresh random cells) as `D_EF` base columns
//!   of a salted stacked commitment; the batched functional is reduced by an inner-product
//!   sumcheck to `m~(z)` and proven by WHIR. Sound, NOT hiding (M4: HVZK-WHIR weighted opening).

use p3_field::{BasedVectorSpace, Field, TwoAdicField};

use super::masked_sumcheck::{interpolate_at, ip_round, mle_fold, mask_table, table_column_mle_values};
use crate::{
    proof::WhirProof,
    prover::{poly::evals_eq_hypercube, stacked_pcs::StackedPcsData, whir::prove_whir_opening},
    verifier::whir::verify_whir_with_params,
    FiatShamirTranscript, StarkProtocolConfig, SystemParams,
};

/// One linear functional `<m, weights> = value` (weights shorter than the vector are zero-padded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinearClaim<EF> {
    pub weights: Vec<EF>,
    pub value: EF,
}

pub(crate) fn batch<EF: Field>(claims: &[LinearClaim<EF>], gamma: EF, len: usize) -> (Vec<EF>, EF) {
    let mut w = vec![EF::ZERO; len];
    let mut v = EF::ZERO;
    let mut g = EF::ONE;
    for c in claims {
        for (wi, &ci) in w.iter_mut().zip(&c.weights) {
            *wi += g * ci;
        }
        v += g * c.value;
        g *= gamma;
    }
    (w, v)
}

pub trait LinearMaskOracle<SC: StarkProtocolConfig> {
    type Commitment: Clone;
    type Opening: Clone;
    fn commit<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, vector: &[SC::EF]) -> Self::Commitment;
    fn open<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, claims: &[LinearClaim<SC::EF>]) -> Self::Opening;
}

pub trait LinearMaskVerifier<SC: StarkProtocolConfig> {
    type Commitment: Clone;
    type Opening;
    fn observe<TS: FiatShamirTranscript<SC>>(&self, ts: &mut TS, c: &Self::Commitment);
    fn verify<TS: FiatShamirTranscript<SC>>(
        &self,
        ts: &mut TS,
        c: &Self::Commitment,
        claims: &[LinearClaim<SC::EF>],
        opening: &Self::Opening,
    ) -> Result<(), String>;
}

/// Tests only: no commitment, trusted openings.
#[derive(Clone, Debug, Default)]
#[cfg(any(test, feature = "test-utils"))]
pub struct IdealLinearMaskOracle;

#[cfg(any(test, feature = "test-utils"))]
impl<SC: StarkProtocolConfig> LinearMaskOracle<SC> for IdealLinearMaskOracle {
    type Commitment = ();
    type Opening = ();
    fn commit<TS: FiatShamirTranscript<SC>>(&mut self, _: &mut TS, _: &[SC::EF]) {}
    fn open<TS: FiatShamirTranscript<SC>>(&mut self, _: &mut TS, _: &[LinearClaim<SC::EF>]) {}
}

#[cfg(any(test, feature = "test-utils"))]
impl<SC: StarkProtocolConfig> LinearMaskVerifier<SC> for IdealLinearMaskOracle {
    type Commitment = ();
    type Opening = ();
    fn observe<TS: FiatShamirTranscript<SC>>(&self, _: &mut TS, _: &()) {}
    fn verify<TS: FiatShamirTranscript<SC>>(
        &self,
        _: &mut TS,
        _: &(),
        _: &[LinearClaim<SC::EF>],
        _: &(),
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Opening proof of [`WhirLinearMaskOracle`].
#[derive(derivative::Derivative, serde::Serialize, serde::Deserialize)]
#[derivative(Clone(bound = ""), Debug(bound = ""), PartialEq(bound = ""), Eq(bound = ""))]
#[serde(bound = "")]
pub struct WhirLinearOpening<SC: StarkProtocolConfig> {
    pub ip_round_polys: Vec<[SC::EF; 2]>,
    pub column_openings: Vec<SC::EF>,
    pub whir: WhirProof<SC>,
}

/// Mask vector in a salted stacked commitment (`params`: `l_skip = 0`,
/// `n_stack = log2(table length)`), padded with the given fresh random cells.
pub struct WhirLinearMaskOracle<'a, SC: StarkProtocolConfig> {
    hasher: &'a SC::Hasher,
    params: SystemParams,
    pad: Vec<SC::EF>,
    data: Option<(StackedPcsData<SC::F, SC::Digest>, Vec<SC::EF>)>,
}

impl<'a, SC: StarkProtocolConfig> WhirLinearMaskOracle<'a, SC> {
    pub fn new(config: &'a SC, pad: Vec<SC::EF>) -> Self {
        Self::with_params(config.hasher(), config.params().clone(), pad)
    }

    /// The configuration's hasher with explicit mask-table parameters (feature `zk`).
    pub fn with_params(hasher: &'a SC::Hasher, params: SystemParams, pad: Vec<SC::EF>) -> Self {
        assert_eq!(params.l_skip, 0, "mask PCS uses l_skip = 0");
        Self { hasher, params, pad, data: None }
    }
}

impl<SC> LinearMaskOracle<SC> for WhirLinearMaskOracle<'_, SC>
where
    SC: StarkProtocolConfig,
    SC::F: TwoAdicField + Ord,
    SC::EF: TwoAdicField + Ord,
{
    type Commitment = SC::Digest;
    type Opening = WhirLinearOpening<SC>;

    fn commit<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, vector: &[SC::EF]) -> SC::Digest {
        let p = &self.params;
        let len = 1usize << p.n_stack;
        assert!(vector.len() <= len && vector.len() + self.pad.len() >= len, "mask table size");
        let mut vec = vector.to_vec();
        vec.extend(self.pad.iter().take(len - vector.len()).copied());
        let table = mask_table::<SC>(&vec);
        #[cfg(feature = "hiding-merkle")]
        let (commit, data) = crate::prover::stacked_pcs::stacked_commit_hiding(
            self.hasher,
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
        let (commit, data) = crate::prover::stacked_pcs::stacked_commit_with(
            self.hasher,
            0,
            p.n_stack,
            p.log_blowup,
            p.k_whir(),
            p.whir.leaf,
            &[&table],
        )
        .expect("mask commitment");
        ts.observe_commit(commit);
        self.data = Some((data, vec));
        commit
    }

    fn open<TS: FiatShamirTranscript<SC>>(&mut self, ts: &mut TS, claims: &[LinearClaim<SC::EF>]) -> WhirLinearOpening<SC> {
        let (data, vec) = self.data.as_ref().expect("committed");
        let gamma = ts.sample_ext();
        let (mut w, _) = batch(claims, gamma, vec.len());
        let mut m = vec.clone();
        let log_len = self.params.n_stack;
        let mut z = Vec::with_capacity(log_len);
        let mut ip_round_polys = Vec::with_capacity(log_len);
        for _ in 0..log_len {
            let s = ip_round(&m, &w);
            ts.observe_ext(s[0]);
            ts.observe_ext(s[1]);
            ip_round_polys.push(s);
            let zt = ts.sample_ext();
            m = mle_fold(&m, zt);
            w = mle_fold(&w, zt);
            z.push(zt);
        }
        let column_openings = table_column_mle_values::<SC>(&data.matrix, &z);
        for &v in &column_openings {
            ts.observe_ext(v);
        }
        let p = &self.params;
        let whir = prove_whir_opening::<SC, TS>(
            ts,
            self.hasher,
            0,
            p.log_blowup,
            p.whir(),
            &[(&data.matrix, &data.tree)],
            &z,
        )
        .expect("mask WHIR opening");
        WhirLinearOpening { ip_round_polys, column_openings, whir }
    }
}

/// Verifier side of [`WhirLinearMaskOracle`].
pub struct WhirLinearMaskVerifier<'a, SC: StarkProtocolConfig> {
    pub config: &'a SC,
}

impl<SC> LinearMaskVerifier<SC> for WhirLinearMaskVerifier<'_, SC>
where
    SC: StarkProtocolConfig,
    SC::EF: TwoAdicField,
{
    type Commitment = SC::Digest;
    type Opening = WhirLinearOpening<SC>;

    fn observe<TS: FiatShamirTranscript<SC>>(&self, ts: &mut TS, c: &SC::Digest) {
        ts.observe_commit(*c);
    }

    fn verify<TS: FiatShamirTranscript<SC>>(
        &self,
        ts: &mut TS,
        c: &SC::Digest,
        claims: &[LinearClaim<SC::EF>],
        opening: &WhirLinearOpening<SC>,
    ) -> Result<(), String> {
        verify_whir_linear_opening::<SC, TS>(ts, self.config.params(), self.config.hasher(), c, claims, opening)
    }
}

/// Verifier of a [`WhirLinearOpening`] for explicit mask-table parameters.
pub fn verify_whir_linear_opening<SC, TS>(
    ts: &mut TS,
    p: &SystemParams,
    hasher: &SC::Hasher,
    c: &SC::Digest,
    claims: &[LinearClaim<SC::EF>],
    opening: &WhirLinearOpening<SC>,
) -> Result<(), String>
where
    SC: StarkProtocolConfig,
    SC::EF: TwoAdicField,
    TS: FiatShamirTranscript<SC>,
{
    let log_len = p.n_stack;
    let len = 1usize << log_len;
    if p.l_skip != 0
        || opening.ip_round_polys.len() != log_len
        || opening.column_openings.len() != SC::D_EF
        || claims.iter().any(|c| c.weights.len() > len)
    {
        return Err("mask opening shape".into());
    }
    let gamma = ts.sample_ext();
    let (w, v) = batch(claims, gamma, len);
    let mut running = v;
    let mut z = Vec::with_capacity(log_len);
    for s in &opening.ip_round_polys {
        let s0 = running - s[0];
        ts.observe_ext(s[0]);
        ts.observe_ext(s[1]);
        let zt = ts.sample_ext();
        running = interpolate_at(s0, s, zt);
        z.push(zt);
    }
    let m_z: SC::EF = opening
        .column_openings
        .iter()
        .enumerate()
        .map(|(c, &val)| val * SC::EF::ith_basis_element(c).unwrap())
        .sum();
    let eq = evals_eq_hypercube(&z);
    let w_z: SC::EF = w.iter().zip(&eq).map(|(&a, &b)| a * b).sum();
    if m_z * w_z != running {
        return Err("inner-product final check".into());
    }
    for &val in &opening.column_openings {
        ts.observe_ext(val);
    }
    verify_whir_with_params::<SC, TS>(
        ts,
        p,
        hasher,
        &opening.whir,
        &[opening.column_openings.clone()],
        &[*c],
        &z,
    )
    .map_err(|e| format!("{e:?}"))
}

