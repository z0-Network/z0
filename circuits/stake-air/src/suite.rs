//! Stake proof suite `SA2-V1` (DESIGN section 9): one pinned verifying key per stake program,
//! loaded from a key directory whose manifest is pinned by digest, exactly as payment-air's
//! `PA2-V1` (`payment_air::suite`).
//!
//! Key directory layout (written by `examples/export_keys.rs` from the operator's own build):
//! `manifest.txt` with one line per program, `<program> <sha3-512 hex of the key file> <file>`,
//! where `<program>` is `attest` (attestation + claim and session-key registrations: the duty is
//! a public input), `exit`, `create<n>` (bond creation with n inputs) or `unbond` (the unbond
//! request of stake statement v3: key sets with note version 3 only), and the key files
//! (`postcard` encoding of the `MultiStarkVerifyingKey`). The node pins `SHA3-512(manifest.txt)`;
//! every key file must hash to its manifest line.
//!
//! Relation parameters (staking epoch length, reward maturity): an optional first line
//! `params <epoch_blocks> <reward_maturity_blocks>` fixes them for the key set (absent: the dev
//! values 1440 / 10,080, so the `SA2-V1` dev manifest is unchanged). They are not in the AIRs:
//! the verifier derives the bond creation and exit epochs and the maturity threshold with them,
//! so a manifest with a `params` line is another pin (e.g. `sa2-main`: 2880 / 20,160) over the
//! same key files.
//!
//! Owner key binding of the bond creation inputs: an optional line `binding d2` (after the
//! `params` line, if any) makes the key set's creation programs prove the d2 binding
//! ([`KeyMode::D2`], the binding version 3 capabilities carry under a `pa2-d2...` payment suite);
//! absent, `SHA3-512(pk)` ([`KeyMode::V1`]), so every manifest written before it is unchanged.
//! The exit and attestation programs do not depend on it.

use std::path::Path;

use openvm_stark_backend::AirRef;
use z0_stake::StakeParams;

use payment_air::{
    program::Program,
    suite::{decode_vk, sha3_hex},
    prep_cache::Rebuild,
    verifier::ShapeVerifier,
    SC,
};

use crate::{
    attest::{self, attestation_program_v, parse_attestation_input, AttestationVerifier},
    create::{self, create_program_m, parse_create_input, CreateVerifier, KeyMode, NOTE_V2, NOTE_V3},
    exit::{self, exit_program_v, parse_exit_input, ExitVerifier},
    unbond::{self, parse_unbond_input, unbond_program, UnbondVerifier},
    verifier::StakeVerifier,
};

pub const MANIFEST: &str = "manifest.txt";

/// The proof parameter set of these keys: payment-air's configuration, which this crate's AIRs
/// and engine come from (`upstream-100bit-ls20` by default, the fork's zk id under `pqzk`).
pub const PARAMS_ID: &str = payment_air::PARAMS_ID;

/// The suite kind name (network.json `stake_suites[].kind`).
#[cfg(not(feature = "pqzk"))]
pub const KIND: &str = "sa2-v1";
/// The suite kind name (network.json `stake_suites[].kind`): the zero-knowledge build.
#[cfg(feature = "pqzk")]
pub const KIND: &str = "sa2-pqzk";

/// One fixed stake program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StakeProgram {
    /// Attestation + claim, and finality session-key registrations (duty is public).
    Attest,
    Exit,
    /// Bond creation with this many inputs (1..=8).
    Create(usize),
    /// Unbond request of an open-ended bond (stake statement v3, note version 3 key sets).
    Unbond,
}

impl StakeProgram {
    pub fn name(&self) -> String {
        match self {
            Self::Attest => "attest".into(),
            Self::Exit => "exit".into(),
            Self::Create(n) => format!("create{n}"),
            Self::Unbond => "unbond".into(),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "attest" => Some(Self::Attest),
            "exit" => Some(Self::Exit),
            "unbond" => Some(Self::Unbond),
            _ => {
                let n: usize = s.strip_prefix("create")?.parse().ok()?;
                (1..=z0_stake::MAX_BOND_INPUTS).contains(&n).then_some(Self::Create(n))
            }
        }
    }

    /// The program for a chain with note version 2.
    pub fn program(&self) -> Program {
        self.program_v(NOTE_V2)
    }

    /// The program for a chain with note version `note_version` (2 or 3). Note version 3 is
    /// stake statement v3: the attestation proves ended-set non-membership.
    pub fn program_v(&self, note_version: u16) -> Program {
        self.program_m(note_version, KeyMode::V1)
    }

    /// [`Self::program_v`] with the creation inputs' owner key binding `mode` (only the
    /// creation programs depend on it).
    pub fn program_m(&self, note_version: u16, mode: KeyMode) -> Program {
        match self {
            Self::Attest => attestation_program_v(note_version == NOTE_V3).0,
            Self::Exit => exit_program_v(note_version).0,
            Self::Create(n) => create_program_m(*n, note_version, mode).0,
            Self::Unbond => unbond_program().0,
        }
    }

    /// The program of a private prover stake input (its domain header decides).
    pub fn of_input(bytes: &[u8]) -> Option<Self> {
        if parse_attestation_input(bytes).is_some() {
            return Some(Self::Attest);
        }
        if parse_exit_input(bytes).is_some() {
            return Some(Self::Exit);
        }
        if parse_unbond_input(bytes).is_some() {
            return Some(Self::Unbond);
        }
        parse_create_input(bytes).map(|f| Self::Create(f.inputs.len()))
    }
}

/// The manifest line that fixes a key set's relation parameters:
/// `params <epoch_blocks> <reward_maturity_blocks>`, with ` 3` after it for note version 3
/// (`params 2880 20160 3`; no third number = note version 2, so the manifests written before
/// the note version existed are unchanged). Absent = [`StakeParams::DEV`] (so the dev `SA2-V1`
/// manifest and its pin are unchanged); present, it must come first and must not repeat the
/// dev values (one manifest text per parameter set).
pub fn params_line(p: &StakeParams) -> Option<String> {
    if *p == StakeParams::DEV {
        return None;
    }
    Some(if p.note_version == NOTE_V2 {
        format!("params {} {}\n", p.epoch_blocks, p.reward_maturity_blocks)
    } else {
        format!("params {} {} {}\n", p.epoch_blocks, p.reward_maturity_blocks, p.note_version)
    })
}

/// The manifest line of the d2 owner binding (see the module docs).
pub const BINDING_D2_LINE: &str = "binding d2\n";

/// The manifest line that fixes a key set's input owner binding: [`BINDING_D2_LINE`] for
/// [`KeyMode::D2`], none for [`KeyMode::V1`].
pub fn binding_line(mode: KeyMode) -> Option<&'static str> {
    (mode == KeyMode::D2).then_some(BINDING_D2_LINE)
}

/// The manifest of `dir` after checking it against its pin: `(program, key digest (lowercase
/// hex), file name)` per line; nonempty, plain file names, no program twice.
pub fn manifest_entries(dir: &Path, manifest_sha3_512: &str) -> Result<Vec<(StakeProgram, String, String)>, String> {
    manifest_with_mode(dir, manifest_sha3_512).map(|(_, _, e)| e)
}

/// The relation parameters a pinned key directory is for (its `params` line, or the dev's).
pub fn manifest_params(dir: &Path, manifest_sha3_512: &str) -> Result<StakeParams, String> {
    manifest_with_mode(dir, manifest_sha3_512).map(|(p, _, _)| p)
}

/// The owner key binding of a pinned key directory's creation programs (its `binding` line).
pub fn manifest_key_mode(dir: &Path, manifest_sha3_512: &str) -> Result<KeyMode, String> {
    manifest_with_mode(dir, manifest_sha3_512).map(|(_, m, _)| m)
}

/// The pinned manifest: its relation parameters and its program lines.
pub fn manifest(dir: &Path, manifest_sha3_512: &str) -> Result<(StakeParams, Vec<(StakeProgram, String, String)>), String> {
    manifest_with_mode(dir, manifest_sha3_512).map(|(p, _, e)| (p, e))
}

/// The pinned manifest: its relation parameters, its creation inputs' owner binding and its
/// program lines.
pub fn manifest_with_mode(dir: &Path, manifest_sha3_512: &str) -> Result<(StakeParams, KeyMode, Vec<(StakeProgram, String, String)>), String> {
    let manifest = std::fs::read(dir.join(MANIFEST)).map_err(|e| format!("{}: {e}", dir.join(MANIFEST).display()))?;
    if sha3_hex(&manifest) != manifest_sha3_512.trim().to_ascii_lowercase() {
        return Err("manifest digest differs from the pin".into());
    }
    let text = String::from_utf8(manifest).map_err(|_| "manifest is not UTF-8")?;
    let mut out: Vec<(StakeProgram, String, String)> = vec![];
    let mut params = StakeParams::DEV;
    let mut mode = KeyMode::V1;
    for (k, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let bad = || format!("manifest line {}: `{line}`", k + 1);
        if f.first() == Some(&"params") {
            if k != 0 || (f.len() != 3 && f.len() != 4) {
                return Err(bad());
            }
            let note_version = match f.get(3) {
                Some(v) => v.parse().map_err(|_| bad())?,
                None => NOTE_V2,
            };
            let p = StakeParams { epoch_blocks: f[1].parse().map_err(|_| bad())?, reward_maturity_blocks: f[2].parse().map_err(|_| bad())?, note_version };
            if !p.is_valid() || p == StakeParams::DEV || params_line(&p).as_deref() != Some(&format!("{line}\n")) {
                return Err(bad());
            }
            params = p;
            continue;
        }
        if f.first() == Some(&"binding") {
            // first, or right after the params line; only `d2` (v1 is the absence of the line)
            let first = k == 0 || (k == 1 && params != StakeParams::DEV);
            if !first || !out.is_empty() || mode != KeyMode::V1 || format!("{line}\n") != BINDING_D2_LINE {
                return Err(bad());
            }
            mode = KeyMode::D2;
            continue;
        }
        if f.len() != 3 {
            return Err(bad());
        }
        let program = StakeProgram::parse(f[0]).ok_or_else(bad)?;
        if f[2].contains('/') || f[2].contains('\\') || f[2].starts_with('.') || f[1].len() != 128 || !f[1].chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(bad());
        }
        if out.iter().any(|(p, _, _)| *p == program) {
            return Err(format!("program {} listed twice", program.name()));
        }
        out.push((program, f[1].to_ascii_lowercase(), f[2].to_string()));
    }
    if out.is_empty() {
        return Err("manifest lists no program".into());
    }
    Ok((params, mode, out))
}

/// Add the verifier of `program` with verifying key `vk` to `v`.
pub fn add_verifier(
    v: &mut StakeVerifier,
    program: StakeProgram,
    vk: openvm_stark_backend::keygen::types::MultiStarkVerifyingKey<payment_air::SC>,
    log_stacked_height: usize,
) -> Result<(), String> {
    add_verifier_cached(v, program, vk, log_stacked_height, None)
}

/// [`add_verifier`] with the preprocessed commitment cached in the directory `cache` (pqzk
/// build, see `payment_air::prep_cache`).
pub fn add_verifier_cached(
    v: &mut StakeVerifier,
    program: StakeProgram,
    vk: openvm_stark_backend::keygen::types::MultiStarkVerifyingKey<payment_air::SC>,
    log_stacked_height: usize,
    cache: Option<&Path>,
) -> Result<(), String> {
    let engine = payment_air::engine(log_stacked_height);
    let file = cache.map(|c| c.join(format!("prep_{}.bin", program.name())));
    let cache = file.as_deref();
    // the preprocessed commitment is rebuilt from the program's AIRs and must be the key's;
    // a tree read from the cache file is rebuilt again if a proof fails against it
    let keep = |inner: &ShapeVerifier, airs: Box<dyn Fn() -> Result<Vec<AirRef<SC>>, String> + Send + Sync>| {
        cache.filter(|_| inner.prep.is_some()).map(|file| Rebuild::new(airs, file))
    };
    let rebuild = match program {
        StakeProgram::Attest => {
            let (p, ids) = attestation_program_v(v.params.open_bonds());
            let open = v.params.open_bonds();
            let airs = move || Ok(attest::setup_airs(open));
            let inner = ShapeVerifier::from_vk(engine, p, vk)?.with_prep_cached(airs, cache)?;
            let r = keep(&inner, Box::new(airs));
            v.attestation = Some(AttestationVerifier { inner, ids });
            r
        }
        StakeProgram::Unbond => {
            if !v.params.open_bonds() {
                return Err("an unbond key in a key set without open-ended bonds (note version 2)".into());
            }
            let (p, ids) = unbond_program();
            let airs = || Ok(unbond::setup_airs());
            let inner = ShapeVerifier::from_vk(engine, p, vk)?.with_prep_cached(airs, cache)?;
            let r = keep(&inner, Box::new(airs));
            v.unbond = Some(UnbondVerifier { inner, ids, params: v.params });
            r
        }
        StakeProgram::Exit => {
            let (p, ids) = exit_program_v(v.params.note_version);
            let nv = v.params.note_version;
            let airs = move || exit::setup_airs(nv);
            let inner = ShapeVerifier::from_vk(engine, p, vk)?.with_prep_cached(airs, cache)?;
            let r = keep(&inner, Box::new(airs));
            v.exit = Some(ExitVerifier { inner, ids, params: v.params });
            r
        }
        StakeProgram::Create(n) => {
            let (p, ids) = create_program_m(n, v.params.note_version, v.key_mode);
            let (nv, km) = (v.params.note_version, v.key_mode);
            let airs = move || Ok(create::setup_airs(n, nv, km));
            let inner = ShapeVerifier::from_vk(engine, p, vk)?.with_prep_cached(airs, cache)?;
            let r = keep(&inner, Box::new(airs));
            v.create.retain(|c| c.ids.n_in != n);
            v.create.push(CreateVerifier { inner, ids, params: v.params });
            r
        }
    };
    v.rebuild.retain(|(p, _)| *p != program);
    if let Some(r) = rebuild {
        v.rebuild.push((program, r));
    }
    Ok(())
}

/// Load `dir` (manifest + key files) into a [`StakeVerifier`] with the manifest's relation
/// parameters; refuses unless `SHA3-512(manifest) == manifest_sha3_512` and every key file
/// matches its manifest digest. Programs absent from the manifest stay absent (their proofs
/// are refused).
pub fn load(dir: &Path, manifest_sha3_512: &str, log_stacked_height: usize) -> Result<StakeVerifier, String> {
    load_cached(dir, manifest_sha3_512, log_stacked_height, None)
}

/// [`load`] with the preprocessed commitments cached in `cache`, in a directory per manifest.
pub fn load_cached(dir: &Path, manifest_sha3_512: &str, log_stacked_height: usize, cache: Option<&Path>) -> Result<StakeVerifier, String> {
    let pin = manifest_sha3_512.trim().to_ascii_lowercase();
    let cache = cache.map(|c| c.join(format!("sa2-{}", &pin[..32.min(pin.len())])));
    let (params, mode, entries) = manifest_with_mode(dir, manifest_sha3_512)?;
    let mut v = StakeVerifier::with_params(params);
    v.key_mode = mode;
    for (program, digest, file) in entries {
        let bytes = std::fs::read(dir.join(&file)).map_err(|e| format!("{file}: {e}"))?;
        if sha3_hex(&bytes) != digest {
            return Err(format!("key file {file} differs from its manifest digest"));
        }
        add_verifier_cached(&mut v, program, decode_vk(&bytes)?, log_stacked_height, cache.as_deref())?;
    }
    Ok(v)
}
