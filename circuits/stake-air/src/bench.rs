//! Bench workloads for the CPU bench (`stake-bench`) and the Windows GPU bench: an
//! input fixture (written by the differential tests, `bench/fixtures/*.bin`; its carried
//! context is the expected one) -> AIRs, traces and the expected public values.

use openvm_stark_backend::{keygen::types::MultiStarkVerifyingKey, p3_matrix::dense::RowMajorMatrix, proof::Proof, AirRef};
use payment_air::{
    program::Program,
    verifier::{shape_airs, ExpectedStatement, ShapeVerifier},
    Engine, F, SC,
};

use crate::{attest, create, exit, unbond};

pub struct Workload {
    pub kind: String,
    pub airs: Vec<AirRef<SC>>,
    pub traces: Vec<(RowMajorMatrix<F>, Vec<F>)>,
    pub program: Program,
    pub n_extra: usize,
    pub expected: ExpectedStatement,
    pub names: Vec<String>,
}

impl Workload {
    pub fn cells(&self) -> usize {
        self.traces.iter().map(|(t, _)| t.values.len()).sum()
    }
    /// Per-AIR `(name, height, width)`; extra (non-program) AIRs are named by index.
    pub fn shape(&self) -> Vec<(String, usize, usize)> {
        self.traces
            .iter()
            .enumerate()
            .map(|(i, (t, _))| (self.names.get(i).cloned().unwrap_or_else(|| format!("extra{}", i - self.names.len())), t.values.len() / t.width.max(1), t.width))
            .collect()
    }
    /// Verification against the expected public values with a verifying key (from keygen of `airs`).
    pub fn verify(&self, engine: Engine, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> Result<(), String> {
        let (_, names) = shape_airs(&self.program);
        let v = ShapeVerifier { engine, vk: vk.clone(), program: self.program.clone(), names, extra_airs: self.n_extra, prep: None, encoding: Default::default() };
        v.verify(proof, &self.expected).map_err(|e| format!("{e:?}"))
    }
}

/// Key period of the registration fixture (`bench/fixtures/register.bin`, `tests/register_air.rs`).
pub const BENCH_REGISTRATION_PERIOD: u64 = 725;

/// `kind` = attest | register | exit | create (the fixture's input count selects the creation
/// shape; `register` expects duty `session_key_duty_id(BENCH_REGISTRATION_PERIOD)`).
pub fn workload(kind: &str, path: &str) -> Workload {
    workload_with(kind, path, &z0_stake::StakeParams::DEV)
}

/// [`workload`] under relation parameters `params`: the fixture's exit output or creation inputs
/// must be notes of `params.note_version`. The heights are the fixture's own (those of `params`,
/// else the dev values), which no AIR contains.
pub fn workload_with(kind: &str, path: &str, params: &z0_stake::StakeParams) -> Workload {
    workload_m(kind, path, params, create::KeyMode::V1)
}

/// [`workload_with`] with the creation inputs' owner key binding `mode` (a `create` fixture of
/// [`create::KeyMode::D2`] holds notes whose capabilities carry the d2 binding).
pub fn workload_m(kind: &str, path: &str, params: &z0_stake::StakeParams, mode: create::KeyMode) -> Workload {
    // The fixture's own heights: those of `params` (a fixture written under STAKE_PARAMS=main
    // for a `--params 2880,20160` export), or the dev's (the keys depend on neither).
    let dev = z0_stake::StakeParams::DEV.with_note_version(params.note_version);
    let main = *params;
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e} (run the differential tests once)"));
    macro_rules! wl {
        ($b:expr, $exp:expr) => {{
            let b = $b;
            let n_extra = b.airs.len() - b.n_program_airs;
            let (_, names) = shape_airs(&b.program);
            Workload { kind: kind.to_string(), expected: $exp(&b.ids), airs: b.airs, traces: b.traces, program: b.program, n_extra, names }
        }};
    }
    match kind {
        "attest" | "register" => {
            let duty = if kind == "attest" {
                z0_stake::checkpoint_duty_id()
            } else {
                z0_stake::session_key_duty_id(BENCH_REGISTRATION_PERIOD)
            };
            let f = attest::parse_attestation_input(&bytes).expect("attestation fixture");
            let pubs = attest::public_attestation(&f.statement, &f.context, &duty).unwrap();
            wl!(attest::build_attestation_for_duty(&f, &f.context, &duty).unwrap(), |ids| attest::expected_statement(ids, &pubs))
        }
        "exit" => {
            let f = exit::parse_exit_input(&bytes).expect("exit fixture");
            let params = if exit::public_exit_with(&f.statement, &f.context, &main).is_ok() { main } else { dev };
            let pubs = exit::public_exit_with(&f.statement, &f.context, &params).unwrap();
            wl!(exit::build_exit_with(&f, &f.context, &params).unwrap(), |ids| exit::expected_statement(ids, &pubs))
        }
        "create" => {
            let f = create::parse_create_input(&bytes).expect("creation fixture");
            let params = if create::public_create_with(&f.statement, &f.context, &main).is_ok() { main } else { dev };
            let pubs = create::public_create_with(&f.statement, &f.context, &params).unwrap();
            wl!(create::build_create_m(&f, &f.context, &params, mode).unwrap(), |ids| create::expected_statement(ids, &pubs))
        }
        "unbond" => {
            let f = unbond::parse_unbond_input(&bytes).expect("unbond fixture");
            let params = if unbond::public_unbond_with(&f.statement, &f.context, &main).is_ok() { main } else { dev };
            let pubs = unbond::public_unbond_with(&f.statement, &f.context, &params).unwrap();
            wl!(unbond::build_unbond_with(&f, &f.context, &params).unwrap(), |ids| unbond::expected_statement(ids, &pubs))
        }
        _ => panic!("kind must be attest, register, exit, create or unbond"),
    }
}
