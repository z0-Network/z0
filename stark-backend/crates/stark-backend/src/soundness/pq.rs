//! z0 fork, feature `pq128`: post-quantum estimator mode.
//!
//! Wraps the upstream [`SoundnessCalculator`] (proven round-by-round bounds) with the security
//! model of the z0 engine plan:
//!
//! * **M-QROM (target).** Fiat-Shamir of a round-by-round knowledge-sound IOP in the quantum random
//!   oracle model with at most `T = 2^128` quantum oracle queries. The Fiat-Shamir loss is taken to
//!   be quadratic, `eps_FS(T) <= c (T + 1)^2 eps_rbr` (CMS19-type bound), so a 128-bit claim needs
//!   `eps_rbr <= 2^-256`; the plan targets **`eps_rbr <= 2^-260`** (4 bits for `c` and the round
//!   count). Merkle binding uses the QROM collision bound `O(T^3 / 2^n)` (BHT), so digests must have
//!   `n >= 384` bits.
//! * **M-ROM (comparison only).** Classical ROM, `eps_rbr <= 2^-128`, digests `n >= 256` bits.
//!
//! In both models: only proven proximity bounds are used (the caller chooses the WHIR proximity
//! regime; the M-QROM presets use unique decoding), and **no grinding is credited**: every
//! `*_pow_bits` of the parameter set is zeroed before running the calculator. Proof-of-work that
//! the parameters keep is reported but never counted.
//!
//! The estimator *refuses* parameter sets below target: [`PqEstimate::check`] returns an error
//! listing every failing term. This is an engineering estimate, not a security proof; the model
//! itself is question A2/H of the plan's cryptographer sign-off.

use core::fmt;

use serde::{Deserialize, Serialize};

use p3_util::log2_ceil_usize;

use super::{base_field_order, challenge_field_bits, GapBound, SoundnessCalculator};
use crate::{keygen::types::MultiStarkVerifyingKey, StarkProtocolConfig, SystemParams};

/// Number of quantum (or classical) oracle queries the attacker may make, as `log2(T)`.
pub const PQ_QUERY_BUDGET_LOG2: f64 = 128.0;

/// Bits reserved in the M-QROM target for the constant `c` and the round count of the
/// Fiat-Shamir loss (plan, section 4.1, assumption 2).
pub const PQ_QROM_FS_MARGIN_BITS: f64 = 4.0;

/// Security model of the estimate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqModel {
    /// Quantum random-oracle model, quadratic Fiat-Shamir loss (the z0 target).
    Qrom,
    /// Classical random-oracle model (reported for comparison; never converted into a PQ claim).
    Rom,
}

/// Security target: a model plus the claimed security level in bits.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct PqTarget {
    pub model: PqModel,
    /// Claimed security level (128 for the z0 presets).
    pub security_bits: f64,
}

impl PqTarget {
    /// M-QROM, 128 bits: `eps_rbr <= 2^-260`, digests >= 384 bits.
    pub const QROM_128: Self = Self {
        model: PqModel::Qrom,
        security_bits: 128.0,
    };
    /// M-ROM, 128 bits: `eps_rbr <= 2^-128`, digests >= 256 bits.
    pub const ROM_128: Self = Self {
        model: PqModel::Rom,
        security_bits: 128.0,
    };

    /// Required round-by-round soundness in bits (`-log2 eps_rbr`).
    pub fn required_rbr_bits(&self) -> f64 {
        match self.model {
            PqModel::Qrom => 2.0 * self.security_bits + PQ_QROM_FS_MARGIN_BITS,
            PqModel::Rom => self.security_bits,
        }
    }

    /// Security bits of an `n`-bit collision-resistant hash in this model (generic attacks:
    /// birthday `n/2` classically, BHT `n/3` with quantum queries).
    pub fn hash_collision_bits(&self, digest_bits: f64) -> f64 {
        match self.model {
            PqModel::Qrom => digest_bits / 3.0,
            PqModel::Rom => digest_bits / 2.0,
        }
    }

    /// Security bits of a sponge transcript with `capacity_bits` of capacity in this model
    /// (generic sponge bound `c/2` classically; `c/3` used as the quantum analogue).
    pub fn sponge_capacity_bits(&self, capacity_bits: f64) -> f64 {
        match self.model {
            PqModel::Qrom => capacity_bits / 3.0,
            PqModel::Rom => capacity_bits / 2.0,
        }
    }

    /// Security level implied by an RBR soundness of `rbr_bits` in this model.
    pub fn security_from_rbr(&self, rbr_bits: f64) -> f64 {
        match self.model {
            PqModel::Qrom => (rbr_bits - PQ_QROM_FS_MARGIN_BITS) / 2.0,
            PqModel::Rom => rbr_bits,
        }
    }
}

/// Hash functions of a configuration, as seen by the estimator.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PqHashSpec {
    /// Human-readable identifier, e.g. `"poseidon2-babybear-24/c16/d16"` or `"sha3-512"`.
    pub merkle_hash: String,
    /// Merkle digest length in bits.
    pub merkle_digest_bits: f64,
    /// Fiat-Shamir transcript identifier.
    pub transcript: String,
    /// Capacity of the transcript sponge in bits.
    pub transcript_capacity_bits: f64,
}

/// Circuit-family assumptions the soundness terms depend on (same meaning as the arguments of
/// [`SoundnessCalculator::calculate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqWorkload {
    pub max_constraints_per_air: usize,
    pub num_airs: usize,
    pub max_constraint_degree: usize,
    pub max_log_trace_height: usize,
    pub num_trace_columns: usize,
    pub num_stacked_columns: usize,
    pub n_logup: usize,
}

impl PqWorkload {
    /// Upstream App-VM assumptions (`app_params_with_100_bits_security`): <= 5000 constraints per
    /// AIR, <= 100 AIRs, <= 30000 columns, `n_logup` 24; height and stacking from `params`.
    pub fn app_family(params: &SystemParams) -> Self {
        Self {
            max_constraints_per_air: 5000,
            num_airs: 100,
            max_constraint_degree: params.max_constraint_degree,
            max_log_trace_height: params.log_stacked_height(),
            num_trace_columns: 30000,
            num_stacked_columns: params.w_stack,
            n_logup: 24,
        }
    }

    /// Upstream recursion-circuit assumptions (leaf/internal/root presets): <= 1000 constraints
    /// per AIR, <= 50 AIRs, <= 100 interactions per AIR, <= 2000 columns. `n_logup` is the
    /// verifier's shape bound `log2(50) + log2(100) + log_height - l_skip` (rounded up).
    pub fn recursion_family(params: &SystemParams) -> Self {
        Self {
            max_constraints_per_air: 1000,
            num_airs: 50,
            max_constraint_degree: params.max_constraint_degree,
            max_log_trace_height: params.log_stacked_height(),
            num_trace_columns: 2000,
            num_stacked_columns: params.w_stack.max(2),
            n_logup: (6 + 7 + params.log_stacked_height()).saturating_sub(params.l_skip),
        }
    }
}

/// Copy of `params` with every proof-of-work parameter set to zero ("no grinding credit").
pub fn without_grinding(params: &SystemParams) -> SystemParams {
    let mut p = params.clone();
    p.logup.pow_bits = 0;
    p.whir.mu_pow_bits = 0;
    p.whir.folding_pow_bits = 0;
    p.whir.query_phase_pow_bits = 0;
    p
}

/// Sum of the proof-of-work bits configured in `params` (reported, never credited).
pub fn configured_grinding_bits(params: &SystemParams) -> usize {
    params.logup.pow_bits
        + params.whir.mu_pow_bits
        + params.whir.folding_pow_bits
        + params.whir.query_phase_pow_bits
}

/// Result of the conditional PQ estimator.
///
/// Public and deserialized reports are not authenticated evidence of their inputs. The checking
/// methods revalidate their numeric domains and internal consistency, but callers must run the
/// estimator themselves for trusted parameters and independently justify the model assumptions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqEstimate {
    pub target: PqTarget,
    pub extension_degree: usize,
    pub challenge_field_bits: f64,
    pub log_blowup: usize,
    pub whir_queries: Vec<usize>,
    pub hash: PqHashSpec,
    pub workload: PqWorkload,
    /// Proof-of-work bits present in the parameters (not credited).
    pub ignored_grinding_bits: usize,
    /// Per-component RBR bits without grinding.
    pub logup_bits: f64,
    pub gkr_bits: f64,
    pub zerocheck_bits: f64,
    pub constraint_batching_bits: f64,
    pub stacked_reduction_bits: f64,
    pub whir_bits: f64,
    /// z0 fork, feature `zk` (M3.4-M3.6): the extra challenges and degrees of the masked protocol,
    /// see [`zk_masking_bits`].
    #[cfg(feature = "zk")]
    pub zk_masking_bits: f64,
    /// `-log2 eps_rbr`: minimum of the component terms.
    pub rbr_bits: f64,
    pub required_rbr_bits: f64,
    /// `log2 eps_FS(T)` at `T = 2^128` (QROM: `2 log2(T) - rbr`; ROM: `log2(T) - rbr`), without
    /// the constant `c`.
    pub fs_error_log2_at_budget: f64,
    /// Security level implied by `rbr_bits` in the model.
    pub protocol_security_bits: f64,
    /// Generic collision security of the Merkle hash in the model.
    pub merkle_security_bits: f64,
    /// Generic security of the transcript sponge capacity in the model.
    pub transcript_security_bits: f64,
    /// `min(protocol, merkle, transcript)`.
    pub security_bits: f64,
    /// Cached diagnostic reasons for refusal. Checking methods also revalidate the public fields;
    /// clearing this cache does not make an invalid report meet the conditional target.
    pub failures: Vec<String>,
}

/// z0 fork, feature `zk` (M3.4-M3.6): round-by-round bits of the terms the masked protocol adds
/// on top of the upstream calculator (each a Schwartz-Zippel bound over the challenge field):
///
/// * the blinded batch-constraint univariate round has degree
///   `d0 = (D + 1)(2^l_skip - 1) + D * D_EF` instead of `(D + 1)(2^l_skip - 1)`;
/// * ZK-GKR layer sumchecks have degree 5 (root: 4) instead of 3;
/// * the masking challenges `rho` (one per masked sumcheck: every ZK-GKR step, the batch and the
///   stacked reduction), `mu_x` (two leaf claims to one point) and the stacked-reduction masking
///   points `zeta_1, zeta_2` enter linearly (error `1 / |EF|` each);
/// * `gamma` batches at most `R + 2` mask functionals (`R = l_skip + n_logup` ZK-GKR steps, the
///   batch mask) into the stacked reduction (error `(R + 1) / |EF|`).
///
/// M4 (hidden PCS openings) adds no challenge and no degree: the WHIR-batched polynomial is
/// masked by a committed random column `R_w` and the opened rows by reserved random cells, both
/// inside the common-main commitment, so the WHIR terms of the calculator are unchanged (the extra
/// columns only add to the batched width, bounded by `w_stack` plus the ZK columns).
///
/// The reported value is `log2 |EF| - log2 max(d0, 5, R + 2)`. **[CR]** to be confirmed with the
/// full round-by-round analysis of the masked protocol.
#[cfg(feature = "zk")]
pub fn zk_masking_bits(challenge_bits: f64, l_skip: usize, max_constraint_degree: usize, n_logup: usize, d_ef: usize) -> f64 {
    let d = max_constraint_degree as f64;
    let d0 = (d + 1.0) * ((1u64 << l_skip) as f64 - 1.0) + d * d_ef as f64;
    let r = (l_skip + n_logup) as f64;
    challenge_bits - d0.max(5.0).max(r + 2.0).log2()
}

/// z0 fork, feature `keccak-gkr`: round-by-round bits of the Keccak GKR of keys with `linked`
/// linked AIRs, folded into [`zk_masking_bits`] (each a Schwartz-Zippel bound over the challenge
/// field, at the largest shape the keys allow):
///
/// * layer rounds of degree at most 11 and the batching of at most 6 incoming claims per step;
/// * the output point and the booleanity point, `11 + MAX_LOG_INSTANCES` elements each;
/// * the limb link: `200 linked` limb claims batched by powers of one challenge;
/// * the stacked reduction's `gamma` over the mask functionals, now also the 73 GKR steps and
///   `2 + linked` claims on the bit columns (`R + 77 + linked` in all, `R = l_skip + n_logup`).
#[cfg(feature = "keccak-gkr")]
pub fn keccak_gkr_bits(challenge_bits: f64, linked: usize, l_skip: usize, n_logup: usize) -> f64 {
    use crate::zk::keccak_gkr::{MAX_LOG_INSTANCES, STATE_VARS};
    let t = linked as f64;
    let r = (l_skip + n_logup) as f64;
    let worst = 11f64.max(6.0).max((STATE_VARS + MAX_LOG_INSTANCES) as f64).max(200.0 * t).max(r + 77.0 + t);
    challenge_bits - worst.log2()
}

/// Error returned when a parameter set is below the PQ target.
#[derive(Clone, Debug, thiserror::Error)]
#[error("parameter set below the {model:?} {bits}-bit target: {failures:?}")]
pub struct PqBelowTarget {
    pub model: PqModel,
    pub bits: f64,
    pub failures: Vec<String>,
    pub estimate: Box<PqEstimate>,
}

impl PqEstimate {
    /// Runs the estimator for explicit circuit-family assumptions.
    pub fn estimate(
        params: &SystemParams,
        base_field_order: f64,
        extension_degree: usize,
        hash: PqHashSpec,
        workload: PqWorkload,
        target: PqTarget,
    ) -> Self {
        Self::estimate_with_bound(
            GapBound::Bchks25,
            params,
            base_field_order,
            extension_degree,
            hash,
            workload,
            target,
        )
    }

    /// [`Self::estimate`] with the list-decoding terms taken from `bound` (the default is
    /// [`GapBound::Bchks25`]; [`GapBound::Bciks20`] gives the figure on refereed bounds).
    pub fn estimate_with_bound(
        bound: GapBound,
        params: &SystemParams,
        base_field_order: f64,
        extension_degree: usize,
        hash: PqHashSpec,
        workload: PqWorkload,
        target: PqTarget,
    ) -> Self {
        Self::estimate_with(bound, params, base_field_order, extension_degree, hash, workload, target, 0)
    }

    /// [`Self::estimate_with_bound`] for keys with `linked` Keccak-linked AIRs (feature `keccak-gkr`).
    #[allow(clippy::too_many_arguments)]
    fn estimate_with(
        bound: GapBound,
        params: &SystemParams,
        base_field_order: f64,
        extension_degree: usize,
        hash: PqHashSpec,
        workload: PqWorkload,
        target: PqTarget,
        #[allow(unused_variables)] linked: usize,
    ) -> Self {
        let challenge_bits = extension_degree as f64 * base_field_order.log2();
        let mut failures =
            Self::input_failures(extension_degree, challenge_bits, &hash, &workload, target);
        if !base_field_order.is_finite() || base_field_order <= 1.0 {
            failures.push("base_field_order must be finite and greater than one".into());
        }
        // Validate before entering upstream arithmetic, which assumes a nonempty workload.
        let skip_degree = u32::try_from(params.l_skip)
            .ok()
            .and_then(|shift| 1usize.checked_shl(shift))
            .and_then(|size| size.checked_sub(1));
        let arithmetic_valid = skip_degree.is_some_and(|skip| {
            workload
                .max_constraint_degree
                .checked_add(1)
                .and_then(|degree| degree.checked_mul(skip))
                .is_some()
                && skip.checked_mul(2).is_some()
                && workload
                    .max_constraints_per_air
                    .checked_sub(1)
                    .and_then(|count| count.checked_add(skip))
                    .and_then(|count| {
                        count.checked_add(
                            workload
                                .max_log_trace_height
                                .saturating_sub(params.l_skip)
                                .saturating_sub(workload.n_logup)
                                .max(3),
                        )
                    })
                    .is_some()
        }) && params
            .l_skip
            .checked_add(workload.n_logup)
            .is_some_and(|rounds| rounds > 0);
        if !arithmetic_valid {
            failures.push(
                "workload and l_skip exceed calculator arithmetic bounds or have no GKR round"
                    .into(),
            );
        }
        let calc = if failures.is_empty() {
            let p0 = without_grinding(params);
            Some(SoundnessCalculator::calculate_with_bound(
                bound,
                &p0,
                base_field_order,
                challenge_bits,
                workload.max_constraints_per_air,
                workload.num_airs,
                workload.max_constraint_degree,
                workload.max_log_trace_height,
                workload.num_trace_columns,
                workload.num_stacked_columns,
                workload.n_logup,
            ))
        } else {
            None
        };
        let mut estimate = Self::from_calculator(
            params,
            extension_degree,
            challenge_bits,
            hash,
            workload,
            target,
            calc.as_ref(),
            linked,
        );
        estimate.failures.extend(failures);
        estimate
    }

    /// Runs the estimator for the circuit fixed by a verifying key, with grinding zeroed. Uses the
    /// same verifier-side upper bounds as [`SoundnessCalculator::calculate_from_vk`] (an AIR
    /// without constraints counts as one constraint, which only makes the bound more conservative;
    /// the upstream function rejects constraint-free circuits).
    pub fn estimate_for_vk<SC: StarkProtocolConfig>(
        vk: &MultiStarkVerifyingKey<SC>,
        hash: PqHashSpec,
        target: PqTarget,
    ) -> Self {
        Self::estimate_for_vk_with_bound(GapBound::Bchks25, vk, hash, target)
    }

    /// [`Self::estimate_for_vk`] with the list-decoding terms taken from `bound`.
    pub fn estimate_for_vk_with_bound<SC: StarkProtocolConfig>(
        bound: GapBound,
        vk: &MultiStarkVerifyingKey<SC>,
        hash: PqHashSpec,
        target: PqTarget,
    ) -> Self {
        let params = &vk.inner.params;
        let per_air = &vk.inner.per_air;
        let num_airs = per_air.len().max(1);
        let max_constraints_per_air = per_air
            .iter()
            .map(|a| a.symbolic_constraints.constraints.constraint_idx.len())
            .max()
            .unwrap_or(0)
            .max(1);
        let max_interactions_per_air = per_air
            .iter()
            .map(|a| a.symbolic_constraints.interactions.len())
            .max()
            .unwrap_or(0);
        let num_trace_columns: usize = per_air.iter().map(|a| a.params.width.total_width()).sum();
        // Same two bounds as `soundness::vk` (interaction-count limit and vk shape).
        let l_skip = params.l_skip;
        let max_count = params.logup.max_interaction_count as usize;
        let from_limit = if max_count == 0 {
            0
        } else {
            log2_ceil_usize(max_count).saturating_sub(l_skip)
        };
        let from_shape = if max_interactions_per_air == 0 {
            0
        } else {
            (log2_ceil_usize(num_airs)
                + log2_ceil_usize(max_interactions_per_air)
                + params.log_stacked_height())
            .saturating_sub(l_skip)
        };
        let workload = PqWorkload {
            max_constraints_per_air,
            num_airs,
            max_constraint_degree: params.max_constraint_degree,
            max_log_trace_height: params.log_stacked_height(),
            num_trace_columns: num_trace_columns.max(1),
            num_stacked_columns: params.w_stack.max(2),
            n_logup: from_limit.min(from_shape),
        };
        #[cfg(feature = "keccak-gkr")]
        let linked = vk.inner.keccak.len();
        #[cfg(not(feature = "keccak-gkr"))]
        let linked = 0;
        let est = Self::estimate_with(
            bound,
            params,
            base_field_order::<SC>(),
            SC::D_EF,
            hash,
            workload,
            target,
            linked,
        );
        debug_assert!((est.challenge_field_bits - challenge_field_bits::<SC>()).abs() < 1e-9);
        est
    }

    #[allow(clippy::too_many_arguments)]
    fn from_calculator(
        params: &SystemParams,
        extension_degree: usize,
        challenge_bits: f64,
        hash: PqHashSpec,
        workload: PqWorkload,
        target: PqTarget,
        calc: Option<&SoundnessCalculator>,
        #[allow(unused_variables)] linked: usize,
    ) -> Self {
        // NaN marks an estimate that was refused before evaluating the calculator.
        let gkr_bits = calc.map_or(f64::NAN, |c| c.gkr_sumcheck_bits.min(c.gkr_batching_bits));
        let rbr_bits = calc.map_or(f64::NAN, |c| c.total_bits);
        #[cfg(feature = "zk")]
        let zk_bits = zk_masking_bits(
            challenge_bits,
            params.l_skip,
            workload.max_constraint_degree,
            workload.n_logup,
            extension_degree,
        );
        #[cfg(feature = "keccak-gkr")]
        let zk_bits = if linked > 0 {
            zk_bits.min(keccak_gkr_bits(challenge_bits, linked, params.l_skip, workload.n_logup))
        } else {
            zk_bits
        };
        #[cfg(feature = "zk")]
        let rbr_bits = rbr_bits.min(zk_bits);
        let required_rbr_bits = target.required_rbr_bits();
        let fs_error_log2_at_budget = match target.model {
            PqModel::Qrom => 2.0 * PQ_QUERY_BUDGET_LOG2 - rbr_bits,
            PqModel::Rom => PQ_QUERY_BUDGET_LOG2 - rbr_bits,
        };
        let protocol_security_bits = target.security_from_rbr(rbr_bits);
        let merkle_security_bits = target.hash_collision_bits(hash.merkle_digest_bits);
        let transcript_security_bits = target.sponge_capacity_bits(hash.transcript_capacity_bits);
        let security_bits = protocol_security_bits
            .min(merkle_security_bits)
            .min(transcript_security_bits);

        let mut estimate = Self {
            target,
            extension_degree,
            challenge_field_bits: challenge_bits,
            log_blowup: params.log_blowup,
            whir_queries: params.whir.rounds.iter().map(|r| r.num_queries).collect(),
            hash,
            workload,
            ignored_grinding_bits: configured_grinding_bits(params),
            logup_bits: calc.map_or(f64::NAN, |c| c.logup_bits),
            gkr_bits,
            zerocheck_bits: calc.map_or(f64::NAN, |c| c.zerocheck_sumcheck_bits),
            constraint_batching_bits: calc.map_or(f64::NAN, |c| c.constraint_batching_bits),
            stacked_reduction_bits: calc.map_or(f64::NAN, |c| c.stacked_reduction_bits),
            whir_bits: calc.map_or(f64::NAN, |c| c.whir_bits),
            #[cfg(feature = "zk")]
            zk_masking_bits: zk_bits,
            rbr_bits,
            required_rbr_bits,
            fs_error_log2_at_budget,
            protocol_security_bits,
            merkle_security_bits,
            transcript_security_bits,
            security_bits,
            failures: Vec::new(),
        };
        estimate.failures = estimate.validation_failures();
        estimate
    }

    fn input_failures(
        extension_degree: usize,
        challenge_bits: f64,
        hash: &PqHashSpec,
        workload: &PqWorkload,
        target: PqTarget,
    ) -> Vec<String> {
        let mut failures = Vec::new();
        for (name, value) in [
            ("target.security_bits", target.security_bits),
            ("required_rbr_bits", target.required_rbr_bits()),
            ("challenge_field_bits", challenge_bits),
            ("merkle_digest_bits", hash.merkle_digest_bits),
            ("transcript_capacity_bits", hash.transcript_capacity_bits),
        ] {
            if !value.is_finite() || value <= 0.0 {
                failures.push(format!("{name} must be finite and positive (got {value})"));
            }
        }
        if extension_degree == 0 {
            failures.push("extension_degree must be positive".into());
        }
        for (name, value) in [
            ("max_constraints_per_air", workload.max_constraints_per_air),
            ("num_airs", workload.num_airs),
            ("max_constraint_degree", workload.max_constraint_degree),
            ("num_trace_columns", workload.num_trace_columns),
        ] {
            if value == 0 {
                failures.push(format!("workload.{name} must be positive"));
            }
        }
        if workload.num_stacked_columns < 2 {
            failures.push("workload.num_stacked_columns must be at least two".into());
        }
        if workload.max_constraints_per_air.checked_add(3).is_none() {
            failures.push(
                "workload.max_constraints_per_air exceeds calculator arithmetic bounds".into(),
            );
        }
        if workload.num_airs.checked_mul(3).is_none() {
            failures.push("workload.num_airs exceeds calculator arithmetic bounds".into());
        }
        if workload.max_constraint_degree.checked_add(1).is_none() {
            failures
                .push("workload.max_constraint_degree exceeds calculator arithmetic bounds".into());
        }
        // Zero log-height (one row) and zero LogUp depth (no interactions) are valid.
        for (name, value) in [
            ("max_log_trace_height", workload.max_log_trace_height),
            ("n_logup", workload.n_logup),
        ] {
            if value >= usize::BITS as usize {
                failures.push(format!(
                    "workload.{name} exceeds representable trace dimensions"
                ));
            }
        }
        failures
    }

    fn validation_failures(&self) -> Vec<String> {
        let mut failures = Self::input_failures(
            self.extension_degree,
            self.challenge_field_bits,
            &self.hash,
            &self.workload,
            self.target,
        );
        let required = self.target.required_rbr_bits();
        let components = [
            ("logup", self.logup_bits),
            ("gkr", self.gkr_bits),
            ("zerocheck", self.zerocheck_bits),
            ("constraint_batching", self.constraint_batching_bits),
            ("stacked_reduction", self.stacked_reduction_bits),
            ("whir", self.whir_bits),
            #[cfg(feature = "zk")]
            ("zk_masking", self.zk_masking_bits),
        ];
        for (name, bits) in components {
            // The upstream LogUp bound is +infinity when there are no interactions. All other
            // reported component minima have finite terms for a valid, finite challenge field.
            let absent_logup = name == "logup" && bits == f64::INFINITY;
            if (!bits.is_finite() && !absent_logup) || !(bits >= required) {
                failures.push(format!(
                    "{name}: {bits} RBR bits must be >= {required} required"
                ));
            }
        }
        let rbr_bits = components
            .iter()
            .map(|(_, bits)| *bits)
            .fold(f64::INFINITY, f64::min);
        let protocol = self.target.security_from_rbr(rbr_bits);
        let merkle = self
            .target
            .hash_collision_bits(self.hash.merkle_digest_bits);
        let transcript = self
            .target
            .sponge_capacity_bits(self.hash.transcript_capacity_bits);
        let fs_error = match self.target.model {
            PqModel::Qrom => 2.0 * PQ_QUERY_BUDGET_LOG2 - rbr_bits,
            PqModel::Rom => PQ_QUERY_BUDGET_LOG2 - rbr_bits,
        };
        for (name, actual, expected) in [
            ("rbr_bits", self.rbr_bits, rbr_bits),
            ("required_rbr_bits", self.required_rbr_bits, required),
            (
                "fs_error_log2_at_budget",
                self.fs_error_log2_at_budget,
                fs_error,
            ),
            (
                "protocol_security_bits",
                self.protocol_security_bits,
                protocol,
            ),
            ("merkle_security_bits", self.merkle_security_bits, merkle),
            (
                "transcript_security_bits",
                self.transcript_security_bits,
                transcript,
            ),
            (
                "security_bits",
                self.security_bits,
                protocol.min(merkle).min(transcript),
            ),
        ] {
            // Allow only round-off from serialization, without relaxing any threshold check.
            let tolerance = 32.0 * f64::EPSILON * expected.abs().max(1.0);
            if !actual.is_finite() || !expected.is_finite() || (actual - expected).abs() > tolerance
            {
                failures.push(format!(
                    "{name}: {actual} is not the finite derived value {expected}"
                ));
            }
        }
        for (name, bits) in [("merkle hash", merkle), ("transcript", transcript)] {
            if !bits.is_finite() || !(bits >= self.target.security_bits) {
                failures.push(format!(
                    "{name}: {bits} security bits < {} required",
                    self.target.security_bits
                ));
            }
        }
        for reason in &self.failures {
            if !failures.contains(reason) {
                failures.push(reason.clone());
            }
        }
        failures
    }

    /// Whether this report is internally valid and meets the conditional estimator target.
    /// This does not authenticate a deserialized report or establish the model assumptions.
    pub fn meets_target(&self) -> bool {
        self.validation_failures().is_empty()
    }

    /// Revalidates the report and returns every reason for refusing the conditional target.
    pub fn check(mut self) -> Result<Self, PqBelowTarget> {
        self.failures = self.validation_failures();
        if self.failures.is_empty() {
            Ok(self)
        } else {
            Err(PqBelowTarget {
                model: self.target.model,
                bits: self.target.security_bits,
                failures: self.failures.clone(),
                estimate: Box::new(self),
            })
        }
    }
}

impl fmt::Display for PqEstimate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "model {:?}, target {} bits (RBR >= {:.0}), EF = BabyBear^{} ({:.1} bits), log_blowup {}, WHIR queries {:?} (total {})",
            self.target.model,
            self.target.security_bits,
            self.required_rbr_bits,
            self.extension_degree,
            self.challenge_field_bits,
            self.log_blowup,
            self.whir_queries,
            self.whir_queries.iter().sum::<usize>(),
        )?;
        writeln!(
            f,
            "  RBR bits (no grinding; {} PoW bits ignored): logup {:.1}, gkr {:.1}, zerocheck {:.1}, batching {:.1}, stacked {:.1}, whir {:.1} => min {:.1}",
            self.ignored_grinding_bits,
            self.logup_bits,
            self.gkr_bits,
            self.zerocheck_bits,
            self.constraint_batching_bits,
            self.stacked_reduction_bits,
            self.whir_bits,
            self.rbr_bits,
        )?;
        writeln!(
            f,
            "  log2 eps_FS(T=2^{:.0}) <= {:.1} + log2(c); protocol {:.1} bits, merkle {} ({:.0}-bit) {:.1} bits, transcript {} ({:.0}-bit capacity) {:.1} bits => {:.1} bits",
            PQ_QUERY_BUDGET_LOG2,
            self.fs_error_log2_at_budget,
            self.protocol_security_bits,
            self.hash.merkle_hash,
            self.hash.merkle_digest_bits,
            self.merkle_security_bits,
            self.hash.transcript,
            self.hash.transcript_capacity_bits,
            self.transcript_security_bits,
            self.security_bits,
        )?;
        #[cfg(feature = "zk")]
        writeln!(
            f,
            "  zk masking (blinded batch round 0, ZK-GKR degree 5, rho / mu_x / gamma challenges): {:.1} RBR bits",
            self.zk_masking_bits,
        )?;
        let failures = self.validation_failures();
        if failures.is_empty() {
            write!(f, "  MEETS CONDITIONAL ESTIMATOR TARGET")
        } else {
            write!(f, "  BELOW TARGET: {}", failures.join("; "))
        }
    }
}
