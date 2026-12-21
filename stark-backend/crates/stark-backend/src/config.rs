use core::fmt::Debug;

use getset::Getters;
use p3_field::{BasedVectorSpace, ExtensionField, PrimeField64, TwoAdicField};
use serde::{Deserialize, Serialize};

use crate::{hasher::MerkleHasher, interaction::LogUpSecurityParameters};

/// Trait that holds the associated types for the SWIRL protocol. These are the types needed by the
/// verifier and must be independent of the prover backend.
///
/// This trait only holds the associated types and the struct implementing the trait does not hold
/// the system parameters. System parameters are specified and stored separated in [SystemParams].
///
/// The trait has an **implicit** associated Fiat-Shamir transcript type, including the hash used.
/// There is no explicit associated type because the concrete implementation of the transcript may
/// differ between prover and verifier and the verifier may further employ different implementations
/// for logging or debugging purposes. The trait controlling concrete implementations of the
/// transcript is specified by [`FiatShamirTranscript`](crate::FiatShamirTranscript).
pub trait StarkProtocolConfig: 'static + Clone + Send + Sync {
    /// The prime base field.
    type F: TwoAdicField + PrimeField64;
    /// The extension field, used for random challenges.
    type EF: TwoAdicField + ExtensionField<Self::F>;
    /// The digest type used for commitments.
    type Digest: Copy
        + Send
        + Sync
        + Debug
        + Default
        + PartialEq
        + Eq
        + Serialize
        + for<'de> Deserialize<'de>;
    /// The merkle tree hasher used by the polynomial commitment scheme.
    type Hasher: MerkleHasher<F = Self::F, Digest = Self::Digest>;

    /// Degree of the extension field.
    const D_EF: usize = <Self::EF as BasedVectorSpace<Self::F>>::DIMENSION;

    /// z0 fork: base-field salt coefficients per query group of a hiding Merkle commitment.
    /// Must be nonzero; see [`crate::hiding`].
    #[cfg(feature = "hiding-merkle")]
    const MERKLE_SALT_ELEMS: usize = crate::hiding::DEFAULT_MERKLE_SALT_ELEMS;

    fn params(&self) -> &SystemParams;

    fn hasher(&self) -> &Self::Hasher;
}

/// Type alias for backwards compatibility. New implementations should use `SC::F`.
pub type Val<SC> = <SC as StarkProtocolConfig>::F;
/// Type alias for backwards compatibility. New implementations should use `SC::Digest`.
pub type Com<SC> = <SC as StarkProtocolConfig>::Digest;

#[derive(Clone, Debug, PartialEq, Eq, Getters)]
pub struct SystemParams {
    pub l_skip: usize,
    pub n_stack: usize,
    /// Maximum number of stacked polynomials (i.e. stacked matrix width). This implies a max
    /// stacked cell count of `w_stack * 2^(n_stack + l_skip)`.
    pub w_stack: usize,
    /// `-log_2` of the rate for the initial Reed-Solomon code.
    pub log_blowup: usize,
    #[getset(get = "pub")]
    pub whir: WhirConfig,
    pub logup: LogUpSecurityParameters,
    /// Global max constraint degree enforced across all AIR and Interaction constraints
    pub max_constraint_degree: usize,
    /// z0 fork: in a build with feature `zk`, proofs of these parameters run without the ZK
    /// layer (no masks, no salts). For proofs over public data only, such as proofs of a
    /// verifier circuit. Part of the verifying key.
    pub plain: bool,
}

impl SystemParams {
    /// Whether proofs of these parameters carry the ZK layer.
    pub fn zk(&self) -> bool {
        cfg!(feature = "zk") && !self.plain
    }

    /// The same parameters, proved without the ZK layer.
    pub fn with_plain(mut self) -> Self {
        self.plain = true;
        self
    }

    /// The same parameters with Merkle leaves `leaf` in the WHIR commitments.
    pub fn with_leaf(mut self, leaf: MerkleLeaf) -> Self {
        self.whir.leaf = leaf;
        self
    }

    pub fn logup_pow_bits(&self) -> usize {
        self.logup.pow_bits
    }

    pub fn k_whir(&self) -> usize {
        self.whir.k
    }

    #[inline]
    pub fn log_stacked_height(&self) -> usize {
        self.l_skip + self.n_stack
    }

    #[inline]
    pub fn log_final_poly_len(&self) -> usize {
        self.whir.log_final_poly_len(self.log_stacked_height())
    }

    #[inline]
    pub fn num_whir_rounds(&self) -> usize {
        self.whir.num_whir_rounds()
    }

    #[inline]
    pub fn num_whir_sumcheck_rounds(&self) -> usize {
        self.whir.num_sumcheck_rounds()
    }

    /// Constructor with many configuration options. Only `k_whir`, `max_constraint_degree`,
    /// `query_phase_pow_bits` are preset with constants.
    ///
    /// The `security_bits` is the target bits of security. It is used to select the number of WHIR
    /// queries, but does **not** guarantee the target security level is achieved by the overall
    /// protocol using these parameters. Use the soundness calculator to ensure the target security
    /// level is met.
    ///
    /// This function should only be used for internal cryptography libraries. Most users should
    /// instead use preset parameters provided in SDKs.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        log_blowup: usize,
        l_skip: usize,
        n_stack: usize,
        w_stack: usize,
        log_final_poly_len: usize,
        folding_pow_bits: usize,
        mu_pow_bits: usize,
        proximity: WhirProximityStrategy,
        security_bits: usize,
        logup: LogUpSecurityParameters,
        max_constraint_degree: usize,
        whir_query_phase_pow_bits: usize,
        k_whir: usize,
    ) -> SystemParams {
        let log_stacked_height = l_skip + n_stack;

        SystemParams {
            l_skip,
            n_stack,
            w_stack,
            log_blowup,
            whir: WhirConfig::new(
                log_blowup,
                log_stacked_height,
                WhirParams {
                    k: k_whir,
                    log_final_poly_len,
                    query_phase_pow_bits: whir_query_phase_pow_bits,
                    proximity,
                    folding_pow_bits,
                    mu_pow_bits,
                },
                security_bits,
            ),
            logup,
            max_constraint_degree,
            plain: false,
        }
    }
}

// As for `WhirConfig`: parameters with the ZK layer encode as before `plain` existed; plain
// ones are written behind a tag that no `l_skip` can take.
const PLAIN_TAG: u64 = u64::MAX;

#[derive(Serialize, Deserialize)]
#[serde(rename = "SystemParams")]
struct SystemParamsFields<W> {
    l_skip: usize,
    n_stack: usize,
    w_stack: usize,
    log_blowup: usize,
    whir: W,
    logup: LogUpSecurityParameters,
    max_constraint_degree: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(rename = "SystemParams")]
struct SystemParamsText {
    l_skip: usize,
    n_stack: usize,
    w_stack: usize,
    log_blowup: usize,
    whir: WhirConfig,
    logup: LogUpSecurityParameters,
    max_constraint_degree: usize,
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    plain: bool,
}

impl Serialize for SystemParams {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        if s.is_human_readable() {
            return SystemParamsText {
                l_skip: self.l_skip,
                n_stack: self.n_stack,
                w_stack: self.w_stack,
                log_blowup: self.log_blowup,
                whir: self.whir.clone(),
                logup: self.logup,
                max_constraint_degree: self.max_constraint_degree,
                plain: self.plain,
            }
            .serialize(s);
        }
        let fields = SystemParamsFields {
            l_skip: self.l_skip,
            n_stack: self.n_stack,
            w_stack: self.w_stack,
            log_blowup: self.log_blowup,
            whir: &self.whir,
            logup: self.logup,
            max_constraint_degree: self.max_constraint_degree,
        };
        if !self.plain {
            return fields.serialize(s);
        }
        let mut t = s.serialize_tuple(2)?;
        t.serialize_element(&PLAIN_TAG)?;
        t.serialize_element(&fields)?;
        t.end()
    }
}

impl<'de> Deserialize<'de> for SystemParams {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, SeqAccess, Visitor};
        if d.is_human_readable() {
            let t = SystemParamsText::deserialize(d)?;
            return Ok(SystemParams {
                l_skip: t.l_skip,
                n_stack: t.n_stack,
                w_stack: t.w_stack,
                log_blowup: t.log_blowup,
                whir: t.whir,
                logup: t.logup,
                max_constraint_degree: t.max_constraint_degree,
                plain: t.plain,
            });
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SystemParams;
            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                f.write_str("system parameters")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<SystemParams, A::Error> {
                let missing = || A::Error::custom("system parameters too short");
                let first: u64 = seq.next_element()?.ok_or_else(missing)?;
                let (plain, l_skip) = if first == PLAIN_TAG {
                    (true, seq.next_element::<u64>()?.ok_or_else(missing)?)
                } else {
                    (false, first)
                };
                Ok(SystemParams {
                    l_skip: usize::try_from(l_skip).map_err(|_| A::Error::custom("l_skip out of range"))?,
                    n_stack: seq.next_element()?.ok_or_else(missing)?,
                    w_stack: seq.next_element()?.ok_or_else(missing)?,
                    log_blowup: seq.next_element()?.ok_or_else(missing)?,
                    whir: seq.next_element()?.ok_or_else(missing)?,
                    logup: seq.next_element()?.ok_or_else(missing)?,
                    max_constraint_degree: seq.next_element()?.ok_or_else(missing)?,
                    plain,
                })
            }
        }
        d.deserialize_tuple(8, V)
    }
}

/// Configurable parameters that are used to determine the [WhirConfig] for a target security level.
///
/// The `*_pow_bits` fields set proof-of-work grinding difficulty in *bits*, i.e. hash evaluations.
/// The security those bits provide depends on the cost of the grinding hash (the transcript hash):
/// cheaper hashes make each grinding attempt cheaper for an attacker. When changing the
/// configuration—especially the hash function—revisit the PoW difficulty so it still meets the
/// intended security against an attacker grinding with that hash. See [`crate::soundness`].
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WhirParams {
    pub k: usize,
    /// WHIR rounds will stop as soon as `log2` of the final polynomial length is `<=
    /// log_final_poly_len`.
    pub log_final_poly_len: usize,
    pub query_phase_pow_bits: usize,
    /// Proximity regime to use within each WHIR round. This is used to determine the number of
    /// queries in each round for a target security level.
    pub proximity: WhirProximityStrategy,
    /// Number of bits of grinding to increase security of each folding step.
    pub folding_pow_bits: usize,
    /// Number of bits of grinding before sampling the μ batching challenge.
    pub mu_pow_bits: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhirConfig {
    /// Constant folding factor. This means that `2^k` terms are folded per round.
    pub k: usize,
    pub rounds: Vec<WhirRoundConfig>,
    /// Number of bits of grinding before sampling the μ batching challenge.
    pub mu_pow_bits: usize,
    /// Number of bits of grinding for the query phase of each WHIR round.
    /// The PoW bits can vary per round, but for simplicity we use the same number for all rounds.
    pub query_phase_pow_bits: usize,
    /// Number of bits of grinding before sampling folding randomness in each WHIR round.
    /// The folding PoW bits can vary per round, but for simplicity (and efficiency of the
    /// recursion circuit) we use the same number for all rounds.
    pub folding_pow_bits: usize,
    /// Proximity regimes for WHIR rounds. We use only proven error bounds.
    ///
    /// Note: this field is not needed by the verifier as it is only used to determine the number
    /// of queries in the `rounds` field. However we store it in `WhirConfig` for security analysis
    /// purposes.
    pub proximity: WhirProximityStrategy,
    /// z0 fork: what one Merkle leaf of a WHIR commitment holds. Part of the verifying key, so
    /// it is bound to the transcript through the key's pre-hash.
    pub leaf: MerkleLeaf,
}

/// z0 fork: the Merkle leaf of the WHIR commitments of a proof.
///
/// `Row`: every opened row is a leaf, `H(row || salt)`, and the `2^k` rows of a query are
/// compressed pairwise into the query digest (the launch format). `Coset`: the query digest is
/// one hash of the whole opened coset, `H(row_0 || ... || row_{2^k-1} || salt)`. The opened data
/// and the paths above the query digest are the same in both.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum MerkleLeaf {
    #[default]
    Row,
    Coset,
}

impl MerkleLeaf {
    pub fn is_row(&self) -> bool {
        *self == MerkleLeaf::Row
    }

    /// The query digest of the opened `rows` of one query and its `salt` (empty for a tree
    /// that is not hiding).
    pub fn query_digest<H, T, R>(self, hasher: &H, rows: &[R], salt: &[T]) -> H::Digest
    where
        H: MerkleHasher,
        T: ExtensionField<H::F>,
        R: AsRef<[T]>,
    {
        use crate::hasher::coset_leaf_input;
        match self {
            MerkleLeaf::Row => hasher.tree_compress(
                rows.iter()
                    .map(|row| hasher.hash_slice(&coset_leaf_input::<H::F, T, _>([row], salt)))
                    .collect(),
            ),
            MerkleLeaf::Coset => hasher.hash_slice(&coset_leaf_input::<H::F, T, _>(rows, salt)),
        }
    }
}

// Keys and proof parameters are hashed and stored as postcard bytes. A `Row` config encodes
// exactly as the struct did before `leaf` existed, so launch keys keep their bytes and
// pre-hashes. Any other leaf is written behind a tag that no `k` can take.
const LEAF_TAG: u64 = u64::MAX;

#[derive(Serialize, Deserialize)]
#[serde(rename = "WhirConfig")]
struct WhirConfigFields<R, P> {
    k: usize,
    rounds: R,
    mu_pow_bits: usize,
    query_phase_pow_bits: usize,
    folding_pow_bits: usize,
    proximity: P,
}

#[derive(Serialize, Deserialize)]
#[serde(rename = "WhirConfig")]
struct WhirConfigText {
    k: usize,
    rounds: Vec<WhirRoundConfig>,
    mu_pow_bits: usize,
    query_phase_pow_bits: usize,
    folding_pow_bits: usize,
    proximity: WhirProximityStrategy,
    #[serde(default, skip_serializing_if = "MerkleLeaf::is_row")]
    leaf: MerkleLeaf,
}

impl Serialize for WhirConfig {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        if s.is_human_readable() {
            return WhirConfigText {
                k: self.k,
                rounds: self.rounds.clone(),
                mu_pow_bits: self.mu_pow_bits,
                query_phase_pow_bits: self.query_phase_pow_bits,
                folding_pow_bits: self.folding_pow_bits,
                proximity: self.proximity,
                leaf: self.leaf,
            }
            .serialize(s);
        }
        let fields = WhirConfigFields {
            k: self.k,
            rounds: &self.rounds,
            mu_pow_bits: self.mu_pow_bits,
            query_phase_pow_bits: self.query_phase_pow_bits,
            folding_pow_bits: self.folding_pow_bits,
            proximity: &self.proximity,
        };
        if self.leaf.is_row() {
            return fields.serialize(s);
        }
        let mut t = s.serialize_tuple(3)?;
        t.serialize_element(&LEAF_TAG)?;
        t.serialize_element(&self.leaf)?;
        t.serialize_element(&fields)?;
        t.end()
    }
}

impl<'de> Deserialize<'de> for WhirConfig {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, SeqAccess, Visitor};
        if d.is_human_readable() {
            let t = WhirConfigText::deserialize(d)?;
            return Ok(WhirConfig {
                k: t.k,
                rounds: t.rounds,
                mu_pow_bits: t.mu_pow_bits,
                query_phase_pow_bits: t.query_phase_pow_bits,
                folding_pow_bits: t.folding_pow_bits,
                proximity: t.proximity,
                leaf: t.leaf,
            });
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = WhirConfig;
            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                f.write_str("a WHIR config")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<WhirConfig, A::Error> {
                let missing = || A::Error::custom("WHIR config too short");
                let first: u64 = seq.next_element()?.ok_or_else(missing)?;
                let (leaf, k) = if first == LEAF_TAG {
                    let leaf: MerkleLeaf = seq.next_element()?.ok_or_else(missing)?;
                    if leaf.is_row() {
                        return Err(A::Error::custom("row leaves are written untagged"));
                    }
                    (leaf, seq.next_element::<u64>()?.ok_or_else(missing)?)
                } else {
                    (MerkleLeaf::Row, first)
                };
                Ok(WhirConfig {
                    k: usize::try_from(k).map_err(|_| A::Error::custom("k out of range"))?,
                    rounds: seq.next_element()?.ok_or_else(missing)?,
                    mu_pow_bits: seq.next_element()?.ok_or_else(missing)?,
                    query_phase_pow_bits: seq.next_element()?.ok_or_else(missing)?,
                    folding_pow_bits: seq.next_element()?.ok_or_else(missing)?,
                    proximity: seq.next_element()?.ok_or_else(missing)?,
                    leaf,
                })
            }
        }
        // Read as a flat sequence: the tag, if present, is followed by the leaf and the
        // untagged fields, so at most eight elements.
        d.deserialize_tuple(8, V)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WhirRoundConfig {
    /// Number of in-domain queries sampled in this WHIR round.
    pub num_queries: usize,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum WhirProximityStrategy {
    /// Unique decoding regime in every WHIR round.
    UniqueDecoding,
    /// Unique decoding regime in the initial `list_start_round` WHIR rounds. Then list decoding
    /// regime with the same proximity radius derived from `m` (see `ListDecoding`) for all
    /// subsequent WHIR rounds (0-indices `>= list_start_round`). Note that a WHIR round
    /// consists of codewords of different degrees with the same rate. The WHIR round changes
    /// when the rate changes.
    SplitUniqueList { m: usize, list_start_round: usize },
    /// List decoding regime in every WHIR round, with the same proximity radius derived from `m`,
    /// where `m = ceil(sqrt(\rho) / 2 \eta), \eta = 1 - sqrt(\rho) - \delta, where \delta is the
    /// proximity radius.
    ListDecoding { m: usize },
    /// The initial WHIR round (with the initial batching) at multiplicity `first`, every later
    /// round at `rest`, both as in `ListDecoding`; a multiplicity of 0 selects unique decoding
    /// for those rounds. Later rounds work on shorter codes, so they leave room for a larger
    /// multiplicity under the same proximity-gap bound.
    PerRound { first: usize, rest: usize },
}

impl WhirProximityStrategy {
    pub fn initial_round(&self) -> ProximityRegime {
        self.in_round(0)
    }

    pub fn in_round(&self, whir_round: usize) -> ProximityRegime {
        match *self {
            Self::UniqueDecoding => ProximityRegime::UniqueDecoding,
            Self::SplitUniqueList {
                m,
                list_start_round,
            } => {
                if whir_round < list_start_round {
                    ProximityRegime::UniqueDecoding
                } else {
                    ProximityRegime::ListDecoding { m }
                }
            }
            Self::ListDecoding { m } => ProximityRegime::ListDecoding { m },
            Self::PerRound { first, rest } => {
                let m = if whir_round == 0 { first } else { rest };
                if m == 0 {
                    ProximityRegime::UniqueDecoding
                } else {
                    ProximityRegime::ListDecoding { m }
                }
            }
        }
    }
}

/// Defines the proximity regime for the proof system.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProximityRegime {
    /// Unique decoding guarantees a single valid witness.
    UniqueDecoding,
    /// List decoding bounded by multiplicity `m`.
    ListDecoding { m: usize },
}

impl ProximityRegime {
    /// Maximum fraction of the RS domain on which a far word can agree with a codeword (the
    /// per-query evasion probability under ideal uniform query sampling).
    ///
    /// - `UniqueDecoding`: `(1 + ρ) / 2`.
    /// - `ListDecoding { m }`: finite-multiplicity Guruswami-Sudan threshold, `sqrt(ρ) (1 +
    ///   1/(2m))`.
    pub fn max_agreement(&self, log_inv_rate: usize) -> f64 {
        let rho = 2.0_f64.powf(-(log_inv_rate as f64));
        let max_agreement = match *self {
            ProximityRegime::UniqueDecoding => (1.0 + rho) / 2.0,
            ProximityRegime::ListDecoding { m } => {
                let m = m.max(1) as f64;
                // The stronger bound of sqrt(ρ(1 + 1/m)) could be used for the Guruswami-Sudan
                // threshold, but to match the explicit statement in the WHIR paper, we use the
                // weaker Taylor series expansion to sqrt(ρ) * (1 + 1/(2m))
                rho.sqrt() * (1.0 + 1.0 / (2.0 * m))
            }
        };
        // Keep the `log2` well-defined.
        max_agreement.clamp(f64::MIN_POSITIVE, 1.0)
    }

    /// Returns total security bits for `num_queries` WHIR queries under ideal (uniform) query
    /// sampling. See [`crate::soundness::SoundnessCalculator`] for the variant that additionally
    /// charges the `sample_bits` sampling bias.
    pub fn whir_query_security_bits(&self, num_queries: usize, log_inv_rate: usize) -> f64 {
        -(num_queries as f64) * self.max_agreement(log_inv_rate).log2()
    }

    /// Returns the per-query security bits for WHIR query sampling.
    pub fn whir_per_query_security_bits(&self, log_inv_rate: usize) -> f64 {
        self.whir_query_security_bits(1, log_inv_rate)
    }
}

impl WhirConfig {
    /// Sets parameters targeting `security_bits` of provable security (including grinding), using
    /// the given proximity regime.
    pub fn new(
        log_blowup: usize,
        log_stacked_height: usize,
        whir_params: WhirParams,
        security_bits: usize,
    ) -> Self {
        let query_phase_pow_bits = whir_params.query_phase_pow_bits;
        let protocol_security_level = security_bits.saturating_sub(query_phase_pow_bits);
        let k_whir = whir_params.k;
        let num_rounds = log_stacked_height
            .saturating_sub(whir_params.log_final_poly_len)
            .div_ceil(k_whir);
        let mut log_inv_rate = log_blowup;
        let proximity = whir_params.proximity;

        let mut round_parameters = Vec::with_capacity(num_rounds);
        for round in 0..num_rounds {
            // Queries are set w.r.t. to old rate, while the rest to the new rate
            let next_rate = log_inv_rate + (k_whir - 1);

            let num_queries = Self::queries(
                proximity.in_round(round),
                protocol_security_level,
                log_inv_rate,
            );
            round_parameters.push(WhirRoundConfig { num_queries });

            log_inv_rate = next_rate;
        }

        Self {
            k: k_whir,
            rounds: round_parameters,
            mu_pow_bits: whir_params.mu_pow_bits,
            query_phase_pow_bits,
            folding_pow_bits: whir_params.folding_pow_bits,
            proximity,
            leaf: MerkleLeaf::Row,
        }
    }

    #[inline]
    pub fn log_final_poly_len(&self, log_stacked_height: usize) -> usize {
        log_stacked_height - self.num_whir_rounds() * self.k
    }

    pub fn num_whir_rounds(&self) -> usize {
        self.rounds.len()
    }

    #[inline]
    pub fn num_sumcheck_rounds(&self) -> usize {
        self.num_whir_rounds() * self.k
    }

    /// Pure function to calculate the number of queries necessary for a given WHIR round.
    /// - `protocol_security_level` refers to the target bits of security without grinding.
    /// - `log_inv_rate` is the log blowup for the WHIR round we want to calculate the number of
    ///   queries for.
    // Source: https://github.com/WizardOfMenlo/whir/blob/cf1599b56ff50e09142ebe6d2e2fbd86875c9986/src/whir/parameters.rs#L457
    pub fn queries(
        proximity_regime: ProximityRegime,
        protocol_security_level: usize,
        log_inv_rate: usize,
    ) -> usize {
        let per_query_bits = proximity_regime.whir_per_query_security_bits(log_inv_rate);
        let num_queries_f = (protocol_security_level as f64) / per_query_bits;
        num_queries_f.ceil() as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_whir_list_decoding_query_bits_monotone_in_num_queries() {
        let regime = ProximityRegime::ListDecoding { m: 2 };
        let sec_10 = regime.whir_query_security_bits(10, 1);
        let sec_20 = regime.whir_query_security_bits(20, 1);
        assert!(sec_20 > sec_10);
        assert!(sec_10 > 0.0);
    }
}
