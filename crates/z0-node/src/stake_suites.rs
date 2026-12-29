//! Stake proof suites beyond suite 1 (AG-1; network.json `stake_suites`), the stake counterpart
//! of `payment_suites`. Suite 1 stays the verifier of `stake_verifier.rs` (dev-native
//! or none) and is encoded nowhere, so blocks and journals without other suites keep
//! their exact bytes.
//!
//! Two kinds, the same stake-air programs: `sa2-v1` (dedicated AIRs on openvm-stark-backend
//! v2.1.0, 100-bit, NOT zero-knowledge; feature `stake-air`; dev networks) and `sa2-pqzk` (the
//! z0 fork's zero-knowledge PQ128 build; feature `pqzk`; the only kind of main and test). One
//! pinned verifying key per program (`attest`, `exit`, `create<n>`, and `unbond` for key
//! sets with note version 3: the unbond request of stake statement v3) in a key directory whose
//! `manifest.txt` is pinned by SHA3-512. The attestation key proves both the checkpoint duty
//! and finality session-key registrations (the duty is a public input). Without the kind's
//! feature a configured suite refuses to start (better than rejecting blocks peers accept).

use std::path::Path;

use serde::{Deserialize, Serialize};
use z0_ledger::{StakeProofVerifier, StakeSuite};

use crate::node::NodeError;
use crate::params::NetworkParams;

/// One stake proof suite beyond suite 1 (network.json `stake_suites`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeSuitePins {
    /// Suite id carried by `StakeTx.proof_suite` (>= 2).
    pub suite: u16,
    /// Human-readable name, e.g. `SA2-V1`.
    pub name: String,
    /// Verifier kind: `sa2-v1` (stake-air, upstream backend, feature `stake-air`) or `sa2-pqzk`
    /// (zero-knowledge, feature `pqzk`).
    pub kind: String,
    /// Statement protocol version this suite verifies (default: the chain's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    /// First block height that may carry this suite.
    pub activation_height: u64,
    /// First block height that may no longer carry it (absent = no sunset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_height: Option<u64>,
    /// Key directory (relative paths are under the data directory): `manifest.txt` and one
    /// verifying key per program.
    pub keys: String,
    /// Hex SHA3-512 of `manifest.txt` (128 hex chars).
    pub manifest_sha3_512: String,
    /// The proof parameter set the keys were made for (see [`stake_kind_params_id`]).
    pub params_id: String,
}

/// The parameter set a stake suite kind needs (`None`: unknown kind).
pub fn stake_kind_params_id(kind: &str) -> Option<&'static str> {
    match kind {
        "sa2-v1" => Some(crate::params::UPSTREAM_PARAMS_ID),
        "sa2-pqzk" => Some(crate::params::PQZK_PARAMS_ID),
        _ => None,
    }
}

impl StakeSuitePins {
    /// Static checks (no file access): suite id, kind, window, digest format, parameter set.
    pub fn check(&self) -> Result<(), String> {
        let who = format!("stake_suites[suite {}]", self.suite);
        if self.suite < 2 {
            return Err(format!("{who}: suite ids below 2 are reserved (1 = dev-native)"));
        }
        let Some(want_params) = stake_kind_params_id(&self.kind) else {
            return Err(format!("{who}: unknown kind `{}`", self.kind));
        };
        if self.sunset_height.is_some_and(|s| s <= self.activation_height) {
            return Err(format!("{who}: sunset_height must be above activation_height"));
        }
        let d = self.manifest_sha3_512.trim();
        if d.len() != 128 || !d.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("{who}: manifest_sha3_512 must be 128 hex characters"));
        }
        if self.params_id != want_params {
            return Err(format!("{who}: kind `{}` needs params_id `{want_params}`, not `{}`", self.kind, self.params_id));
        }
        Ok(())
    }
}

/// A configured stake suite (for `getstakesuites`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStakeSuite {
    pub suite: u16,
    pub name: String,
    pub kind: String,
    pub manifest_sha3_512: String,
    pub params_id: String,
    pub protocol_version: u32,
    pub activation_height: u64,
    pub sunset_height: Option<u64>,
}

impl NodeStakeSuite {
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.sunset_height.is_none_or(|s| height < s)
    }
}

/// `check`, with a panic inside it taken as a failed check.
#[cfg(any(feature = "stake-air", feature = "pqzk"))]
fn guarded<T>(check: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(check)).unwrap_or_else(|_| Err("proof check failed".into()))
}

/// The stake-air verifier: pinned keys per program, a rebuild of every public value from the
/// statement and the ledger's context; the upstream build (`sa2-v1`) or the zero-knowledge build
/// (`sa2-pqzk`).
#[cfg(any(feature = "stake-air", feature = "pqzk"))]
macro_rules! stake_air_suite {
    ($krate:ident, $name:ident, $load:ident, $feature:literal) => {
        struct $name($krate::verifier::StakeVerifier);

        impl StakeProofVerifier for $name {
            fn verify_bond_create(&self, statement: &[u8], proof: &[u8], context: &z0_stake::TransportBondCreateContext) -> Result<(), String> {
                guarded(|| self.0.verify_bond_create(statement, proof, context))
            }
            fn verify_bond_exit(&self, statement: &[u8], proof: &[u8], context: &z0_stake::TransportBondExitContext) -> Result<(), String> {
                guarded(|| self.0.verify_bond_exit(statement, proof, context))
            }
            fn verify_attestation(&self, statement: &[u8], proof: &[u8], context: &z0_stake::TransportAttestationContext) -> Result<(), String> {
                guarded(|| self.0.verify_attestation(statement, proof, context))
            }
            fn verify_session_registration(
                &self,
                statement: &[u8],
                proof: &[u8],
                context: &z0_stake::TransportAttestationContext,
                duty: &[u8; 32],
            ) -> Result<(), String> {
                guarded(|| self.0.verify_attestation_for_duty(statement, proof, context, duty))
            }
            fn verify_unbond(&self, statement: &[u8], proof: &[u8], context: &z0_stake::TransportUnbondContext) -> Result<(), String> {
                guarded(|| self.0.verify_unbond(statement, proof, context))
            }
            /// The manifest's `params` line (main: 2880 / 20,160), or the dev values.
            fn relation_params(&self) -> z0_stake::StakeParams {
                self.0.params
            }
            fn public_values(&self, kind: z0_ledger::StakeKind, statement: &[u8], context: &z0_ledger::StakeContext) -> Result<Vec<u32>, String> {
                use z0_ledger::{StakeContext as C, StakeKind as K};
                guarded(|| {
                    let (program, expected) = match (kind, context) {
                        (K::BondCreate, C::Create(c)) => self.0.expected_bond_create(statement, c)?,
                        (K::BondExit, C::Exit(c)) => self.0.expected_bond_exit(statement, c)?,
                        (K::Unbond, C::Unbond(c)) => self.0.expected_unbond(statement, c)?,
                        (K::Attestation, C::Attestation(c, duty)) => {
                            self.0.expected_attestation_for_duty(statement, c, &duty.unwrap_or_else(z0_stake::checkpoint_duty_id))?
                        }
                        _ => return Err(format!("no {kind:?} proof against this context")),
                    };
                    self.0.public_values(program, &expected)
                })
            }
        }

        fn $load(pins: &StakeSuitePins, dir: &Path) -> Result<Box<dyn StakeProofVerifier>, NodeError> {
            let want = stake_kind_params_id(&pins.kind).unwrap_or_default();
            if $krate::suite::PARAMS_ID != want || $krate::suite::KIND != pins.kind {
                return Err(NodeError::Params(format!(
                    "stake_suites[suite {}]: this z0d's `{}` build is kind `{}` (params `{}`), not `{}` (`{want}`); refusing to start",
                    pins.suite, $feature, $krate::suite::KIND, $krate::suite::PARAMS_ID, pins.kind
                )));
            }
            let keys = dir.join(&pins.keys);
            let v = $krate::suite::load_cached(&keys, &pins.manifest_sha3_512, 20, Some(&dir.join(crate::node::VERIFIER_CACHE)))
                .map_err(|e| NodeError::Params(format!("stake_suites[suite {}] {}: {e}; refusing to start", pins.suite, keys.display())))?;
            Ok(Box::new($name(v)))
        }
    };
}

#[cfg(feature = "stake-air")]
stake_air_suite!(stake_air, StakeAirVerifier, upstream_suite_verifier, "stake-air");
#[cfg(feature = "pqzk")]
stake_air_suite!(stake_air_zk, StakeAirZkVerifier, pqzk_suite_verifier, "pqzk");

#[cfg(not(feature = "stake-air"))]
fn upstream_suite_verifier(pins: &StakeSuitePins, _: &Path) -> Result<Box<dyn StakeProofVerifier>, NodeError> {
    Err(NodeError::Params(format!(
        "network.json configures stake suite {} ({}) but this z0d was built without the `stake-air` feature; refusing to start",
        pins.suite, pins.kind
    )))
}

#[cfg(not(feature = "pqzk"))]
fn pqzk_suite_verifier(pins: &StakeSuitePins, _: &Path) -> Result<Box<dyn StakeProofVerifier>, NodeError> {
    Err(NodeError::Params(format!(
        "network.json configures stake suite {} ({}) but this z0d was built without the `pqzk` feature; refusing to start",
        pins.suite, pins.kind
    )))
}

pub(crate) fn suite_verifier(pins: &StakeSuitePins, dir: &Path) -> Result<Box<dyn StakeProofVerifier>, NodeError> {
    if pins.kind == "sa2-pqzk" {
        pqzk_suite_verifier(pins, dir)
    } else {
        upstream_suite_verifier(pins, dir)
    }
}

/// What the first line of a stake key manifest for `p` is (`stake_air::suite::params_line`):
/// `params <epoch> <maturity>`, with ` 3` after it for note version 3. The dev values with
/// note version 2 have no line.
pub fn params_line(p: &z0_stake::StakeParams) -> String {
    match (*p == z0_stake::StakeParams::DEV, p.note_version) {
        (true, _) => "its manifest has no `params` line".into(),
        (false, z0_relation::RECIPIENT_NOTE_VERSION) => format!("its manifest starts with `params {} {}`", p.epoch_blocks, p.reward_maturity_blocks),
        (false, v) => format!("its manifest starts with `params {} {} {v}`", p.epoch_blocks, p.reward_maturity_blocks),
    }
}

/// The stake suites of network.json (checked, keys loaded and pinned): the ledger registry and
/// the RPC description.
pub fn configured_stake_suites(params: &NetworkParams, dir: &Path) -> Result<(Vec<StakeSuite>, Vec<NodeStakeSuite>), NodeError> {
    let chain_pv = params.chain().protocol_version;
    let (mut registry, mut described): (Vec<StakeSuite>, Vec<NodeStakeSuite>) = (vec![], vec![]);
    for pins in &params.stake_suites {
        pins.check().map_err(NodeError::Params)?;
        let pv = pins.protocol_version.unwrap_or(chain_pv);
        if described.iter().any(|s| s.suite == pins.suite && s.protocol_version == pv) {
            return Err(NodeError::Params(format!("stake_suites: suite {} listed twice", pins.suite)));
        }
        let verifier = suite_verifier(pins, dir)?;
        // The keys' relation parameters must be the profile's: refusing to start beats refusing
        // every stake transaction later (`StakeReject::WrongEpoch`).
        let want = z0_stake::StakeParams::from_emission(params.emission()).with_note_version(params.note_version());
        let got = verifier.relation_params();
        if got != want {
            return Err(NodeError::Params(format!(
                "stake_suites[suite {}]: the key manifest is for epoch {} / maturity {} / note version {}, this network needs {} / {} / {} ({}); refusing to start",
                pins.suite,
                got.epoch_blocks,
                got.reward_maturity_blocks,
                got.note_version,
                want.epoch_blocks,
                want.reward_maturity_blocks,
                want.note_version,
                params_line(&want)
            )));
        }
        registry.push(StakeSuite {
            suite: pins.suite,
            protocol_version: pv,
            activation_height: pins.activation_height,
            sunset_height: pins.sunset_height,
            verifier,
        });
        described.push(NodeStakeSuite {
            suite: pins.suite,
            name: pins.name.clone(),
            kind: pins.kind.clone(),
            manifest_sha3_512: pins.manifest_sha3_512.trim().to_ascii_lowercase(),
            params_id: pins.params_id.clone(),
            protocol_version: pv,
            activation_height: pins.activation_height,
            sunset_height: pins.sunset_height,
        });
    }
    Ok((registry, described))
}

/// `getstakesuites` entries for the next block (`height`): what a wallet's sa2 prover compares.
pub fn suites_json(suites: &[NodeStakeSuite], next_height: u64) -> serde_json::Value {
    serde_json::json!({
        "next_height": next_height,
        "suites": suites.iter().map(|s| serde_json::json!({
            "suite": s.suite,
            "name": s.name,
            "kind": s.kind,
            "manifest_sha3_512": s.manifest_sha3_512,
            "params_id": s.params_id,
            "protocol_version": s.protocol_version,
            "activation_height": s.activation_height,
            "sunset_height": s.sunset_height,
            "active_next": s.active_at(next_height),
        })).collect::<Vec<_>>(),
    })
}
