//! Node-side `PA2-D2` / `PA2-V1` suite verifier (DESIGN section 15): one pinned verifying key per
//! shape, loaded from a key directory whose manifest is pinned by digest, and verification of
//! (statement bytes, proof bytes, ledger context) exactly like [`PaymentVerifier::verify`].
//!
//! Key directory layout (written by `examples/export_keys.rs` from the operator's own build):
//! `manifest.txt` with an optional first line `maturity <blocks>` (the suite's reward maturity,
//! fixed when the keys are exported; absent = [`DEV_MATURITY`], the suites, whose
//! manifests therefore stay byte-identical), then one line per shape,
//! `<n_in> <n_out> <sha3-512 hex of the key file> <file>`, and the key files (`postcard` encoding
//! of the `MultiStarkVerifyingKey`). The node pins `SHA3-512(manifest.txt)`, which pins the
//! maturity too; every key file must hash to its manifest line.
//!
//! A suite whose notes have version 3 has the line `note 3` after the maturity line (if any) and
//! before the shapes; without it the notes have version 2, so the manifests of the version 2
//! suites stay byte-identical. The node checks the suite's note version against its chain's.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

use openvm_stark_backend::{keygen::types::MultiStarkVerifyingKey, p3_field::PrimeField32, proof::Proof, AirRef};
use sha3::{Digest, Sha3_512};
use z0_relation::{TransportContext, PaymentStatement};

use crate::{
    payment::{payment_program_v, setup_airs, KeyMode, PaymentVerifier, Shape, DEV_MATURITY, NOTE_V2, NOTE_V3},
    verifier::{shape_names, ShapeVerifier},
    Engine, SC,
};

pub const MANIFEST: &str = "manifest.txt";

/// The payment suite kinds this build proves and verifies (network.json `payment_suites[].kind`):
/// `pa2-v1` / `pa2-d2` (upstream, 100-bit, NOT zero-knowledge) or, under `pqzk`, the
/// zero-knowledge `pa2-v1-pqzk` / `pa2-d2-pqzk`. The kind names the key binding (v1 or d2).
#[cfg(not(feature = "pqzk"))]
pub const KINDS: [(&str, crate::payment::KeyMode); 2] = [("pa2-v1", crate::payment::KeyMode::V1), ("pa2-d2", crate::payment::KeyMode::D2)];
/// The payment suite kinds this build proves and verifies (network.json `payment_suites[].kind`):
/// the zero-knowledge `pa2-v1-pqzk` / `pa2-d2-pqzk`, and `pa2-d2n-pqzk` (d2 binding, circuit
/// revision 2).
#[cfg(feature = "pqzk")]
pub const KINDS: [(&str, crate::payment::KeyMode); 5] = [
    ("pa2-v1-pqzk", crate::payment::KeyMode::V1),
    ("pa2-d2-pqzk", crate::payment::KeyMode::D2),
    ("pa2-d2n-pqzk", crate::payment::KeyMode::D2N),
    ("pa2-d2g-pqzk", crate::payment::KeyMode::D2G),
    ("pa2-d2w-pqzk", crate::payment::KeyMode::D2W),
];

/// The key binding of a suite kind of this build (`None`: a kind of another build or unknown).
/// `pa2-d2g-pqzk` and `pa2-d2w-pqzk` belong to builds with the Keccak GKR only.
pub fn kind_mode(kind: &str) -> Option<crate::payment::KeyMode> {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, m)| *m)
        .filter(|m| cfg!(feature = "keccak-gkr") || !m.gkr())
}

impl ShapeVerifier {
    /// A verifier from a pinned verifying key (no keygen): the AIR layout and public values come
    /// from `program`; the key must be the key of exactly this program's AIRs followed by the
    /// shape's other AIRs (a key of another program fails every proof).
    pub fn from_vk(engine: Engine, program: crate::program::Program, vk: MultiStarkVerifyingKey<SC>) -> Result<Self, String> {
        crate::verifier::required_airs(&vk).map_err(|e| format!("verifying key: {e:?}"))?;
        let names = shape_names(&program);
        let total = vk.inner.per_air.len();
        if total < names.len() {
            return Err(format!("verifying key has {total} AIRs, the program alone has {}", names.len()));
        }
        Ok(Self { engine, extra_airs: total - names.len(), vk, program, names, prep: None, encoding: Default::default() })
    }
}

impl PaymentVerifier {
    /// A verifier for `(mode, shape)` from its pinned verifying key (maturity).
    pub fn from_vk(engine: Engine, mode: KeyMode, shape: Shape, vk: MultiStarkVerifyingKey<SC>) -> Result<Self, String> {
        Self::from_vk_m(engine, mode, shape, vk, DEV_MATURITY)
    }

    /// A verifier for `(mode, shape)` from its pinned verifying key, for a suite whose reward
    /// maturity is `maturity` blocks.
    pub fn from_vk_m(engine: Engine, mode: KeyMode, shape: Shape, vk: MultiStarkVerifyingKey<SC>, maturity: u64) -> Result<Self, String> {
        Self::from_vk_v(engine, mode, shape, vk, maturity, NOTE_V2)
    }

    /// [`Self::from_vk_m`] for a suite whose notes have version `note_version` (2 or 3).
    pub fn from_vk_v(
        engine: Engine,
        mode: KeyMode,
        shape: Shape,
        vk: MultiStarkVerifyingKey<SC>,
        maturity: u64,
        note_version: u16,
    ) -> Result<Self, String> {
        Self::from_vk_cached(engine, mode, shape, vk, maturity, note_version, None)
    }

    /// [`Self::from_vk_v`] with the preprocessed commitment read from (or written to) the cache
    /// file `cache` (see `prep_cache`).
    pub fn from_vk_cached(
        engine: Engine,
        mode: KeyMode,
        shape: Shape,
        vk: MultiStarkVerifyingKey<SC>,
        maturity: u64,
        note_version: u16,
        cache: Option<&Path>,
    ) -> Result<Self, String> {
        Self::from_vk_airs(engine, mode, shape, vk, maturity, note_version, cache, None)
    }

    /// [`Self::from_vk_cached`] with the shape's AIRs when the caller has them already.
    #[allow(clippy::too_many_arguments)]
    fn from_vk_airs(
        engine: Engine,
        mode: KeyMode,
        shape: Shape,
        vk: MultiStarkVerifyingKey<SC>,
        maturity: u64,
        note_version: u16,
        cache: Option<&Path>,
        airs: Option<Vec<AirRef<SC>>>,
    ) -> Result<Self, String> {
        if note_version != NOTE_V2 && note_version != NOTE_V3 {
            return Err(format!("note version {note_version} is not supported"));
        }
        let (program, ids) = payment_program_v(mode, shape, note_version);
        let airs = || airs.map_or_else(|| setup_airs(mode, shape, note_version), Ok);
        let inner = ShapeVerifier::from_vk(engine, program, vk)?
            .with_prep_cached(airs, cache)?
            .with_encoding(crate::wire::Encoding::of(mode));
        let rebuild = cache.filter(|_| inner.prep.is_some()).map(|file| crate::prep_cache::Rebuild::new(move || setup_airs(mode, shape, note_version), file));
        Ok(Self { inner, ids, maturity, rebuild })
    }
}

pub fn encode_vk(vk: &MultiStarkVerifyingKey<SC>) -> Vec<u8> {
    postcard::to_allocvec(vk).expect("verifying key encodes")
}

pub fn decode_vk(bytes: &[u8]) -> Result<MultiStarkVerifyingKey<SC>, String> {
    let vk = match postcard::take_from_bytes(bytes) {
        Ok((vk, [])) => vk,
        Ok((_, rest)) => return Err(format!("verifying key decode: {} trailing bytes", rest.len())),
        Err(e) => return Err(format!("verifying key decode: {e}")),
    };
    // the Keccak links are an optional last element: a key has one encoding only
    if encode_vk(&vk) != bytes {
        return Err("verifying key decode: not the key's own encoding".into());
    }
    Ok(vk)
}

/// A key proves with the Keccak GKR exactly when its shape's circuit does, and then links the
/// sponge columns of that circuit. Returns the shape's AIRs when they were built for the check.
fn check_circuit(
    vk: &MultiStarkVerifyingKey<SC>,
    mode: KeyMode,
    shape: Shape,
    note_version: u16,
) -> Result<Option<Vec<AirRef<SC>>>, String> {
    #[cfg(feature = "keccak-gkr")]
    {
        let wrong = || format!("the key is not of the {mode:?} circuit of this shape");
        if !mode.gkr() {
            return if vk.inner.keccak.is_empty() { Ok(None) } else { Err(wrong()) };
        }
        let airs = setup_airs(mode, shape, note_version)?;
        if vk.inner.keccak.is_empty() || vk.inner.keccak != crate::keccak_links(&airs) {
            return Err(wrong());
        }
        Ok(Some(airs))
    }
    #[cfg(not(feature = "keccak-gkr"))]
    {
        let _ = (vk, mode, shape, note_version);
        Ok(None)
    }
}

pub fn sha3_hex(bytes: &[u8]) -> String {
    Sha3_512::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The manifest of `dir` after checking it against its pin: `(shape, key digest (lowercase hex),
/// file name)` per line; nonempty, plain file names.
pub fn manifest_entries(dir: &Path, manifest_sha3_512: &str) -> Result<Vec<(Shape, String, String)>, String> {
    read_manifest(dir, manifest_sha3_512).map(|(_, e)| e)
}

/// The `maturity` line of a manifest (`None` without one): written by `export_keys` only for a
/// maturity other than [`DEV_MATURITY`].
pub fn maturity_line(maturity: u64) -> Option<String> {
    (maturity != DEV_MATURITY).then(|| format!("maturity {maturity}\n"))
}

/// The `note` line of a manifest (`None` for note version 2, which has none): written by
/// `export_keys --note 3`.
pub fn note_line(note_version: u16) -> Option<String> {
    (note_version != NOTE_V2).then(|| format!("note {note_version}\n"))
}

/// A pinned manifest: the suite's parameters and its shapes.
#[derive(Clone, Debug)]
pub struct Manifest {
    /// reward maturity (the `maturity` line, else [`DEV_MATURITY`])
    pub maturity: u64,
    /// note version (the `note` line, else 2)
    pub note_version: u16,
    /// `(shape, key digest (lowercase hex), file name)` per shape
    pub entries: Vec<(Shape, String, String)>,
}

/// [`manifest_entries`] and the suite's reward maturity (its `maturity` line, else
/// [`DEV_MATURITY`]).
pub fn read_manifest(dir: &Path, manifest_sha3_512: &str) -> Result<(u64, Vec<(Shape, String, String)>), String> {
    read_suite_manifest(dir, manifest_sha3_512).map(|m| (m.maturity, m.entries))
}

/// The manifest of `dir` after checking it against its pin, with the suite's parameters.
pub fn read_suite_manifest(dir: &Path, manifest_sha3_512: &str) -> Result<Manifest, String> {
    let manifest = std::fs::read(dir.join(MANIFEST)).map_err(|e| format!("{}: {e}", dir.join(MANIFEST).display()))?;
    if sha3_hex(&manifest) != manifest_sha3_512.trim().to_ascii_lowercase() {
        return Err("manifest digest differs from the pin".into());
    }
    let text = String::from_utf8(manifest).map_err(|_| "manifest is not UTF-8")?;
    let mut out = vec![];
    let mut maturity = None;
    let mut note = None;
    for (k, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let bad = || format!("manifest line {}: `{line}`", k + 1);
        if f.first() == Some(&"maturity") {
            // first line only, once, canonical decimal, positive, not the default
            let m: u64 = match f.as_slice() {
                [_, v] if k == 0 && !v.starts_with('0') && v.bytes().all(|b| b.is_ascii_digit()) => v.parse().map_err(|_| bad())?,
                _ => return Err(bad()),
            };
            if m == DEV_MATURITY || maturity.is_some() {
                return Err(bad());
            }
            maturity = Some(m);
            continue;
        }
        if f.first() == Some(&"note") {
            // once, after the maturity line (which is the first line) and before every shape;
            // canonical, and version 3 only: version 2 is the form without the line
            if f.as_slice() != ["note", "3"] || note.is_some() || !out.is_empty() {
                return Err(bad());
            }
            note = Some(NOTE_V3);
            continue;
        }
        if f.len() != 4 {
            return Err(bad());
        }
        let (n_in, n_out): (usize, usize) = (f[0].parse().map_err(|_| bad())?, f[1].parse().map_err(|_| bad())?);
        let shape = Shape::new(n_in, n_out).ok_or_else(bad)?;
        if f[3].contains('/') || f[3].contains('\\') || f[3].starts_with('.') || f[2].len() != 128 {
            return Err(bad());
        }
        out.push((shape, f[2].to_ascii_lowercase(), f[3].to_string()));
    }
    if out.is_empty() {
        return Err("manifest lists no shape".into());
    }
    Ok(Manifest { maturity: maturity.unwrap_or(DEV_MATURITY), note_version: note.unwrap_or(NOTE_V2), entries: out })
}

/// The verifier of one shape, built when the shape is first used. The key is held until a build
/// succeeds: a failed one (a cache that cannot be read, say) is tried again on the next use.
pub struct LazyVerifier {
    vk: Mutex<Option<MultiStarkVerifyingKey<SC>>>,
    built: OnceLock<PaymentVerifier>,
}

/// One suite: a verifier per shape.
pub struct SuiteVerifier {
    pub mode: KeyMode,
    /// the suite's reward maturity (blocks), from the pinned manifest: a node checks it against
    /// its chain profile
    pub maturity: u64,
    /// the suite's note version (2, or 3 from the manifest's `note 3` line): a node checks it
    /// against its chain's note version
    pub note_version: u16,
    shapes: HashMap<Shape, LazyVerifier>,
    /// where the preprocessed commitments are cached, one file per shape
    cache: Option<PathBuf>,
    /// one shape is built at a time (the build peaks at about 1.5 GB)
    building: Mutex<()>,
}

impl SuiteVerifier {
    /// Load `dir` (manifest + key files); refuses unless `SHA3-512(manifest) == manifest_sha3_512`
    /// and every key file matches its manifest digest. Each shape is verified with its own key's
    /// parameters ([`crate::stacked_height_of`]).
    pub fn load(dir: &Path, manifest_sha3_512: &str, mode: KeyMode) -> Result<Self, String> {
        Self::load_cached(dir, manifest_sha3_512, mode, None)
    }

    /// [`Self::load`] with the preprocessed commitments cached in `cache` (pqzk build), in a
    /// directory per manifest. Keys are read and checked here; a shape's verifier is built when
    /// the shape is first used (or by [`Self::build_all`]).
    pub fn load_cached(dir: &Path, manifest_sha3_512: &str, mode: KeyMode, cache: Option<&Path>) -> Result<Self, String> {
        let mut shapes = HashMap::new();
        let Manifest { maturity, note_version, entries } = read_suite_manifest(dir, manifest_sha3_512)?;
        for (shape, digest, file) in entries {
            let bytes = std::fs::read(dir.join(&file)).map_err(|e| format!("{file}: {e}"))?;
            if sha3_hex(&bytes) != digest {
                return Err(format!("key file {file} differs from its manifest digest"));
            }
            let vk = decode_vk(&bytes)?;
            crate::verifier::required_airs(&vk).map_err(|e| format!("{file}: {e:?}"))?;
            if shapes.insert(shape, LazyVerifier { vk: Mutex::new(Some(vk)), built: OnceLock::new() }).is_some() {
                return Err(format!("shape {}x{} listed twice", shape.n_in, shape.n_out));
            }
        }
        let pin = manifest_sha3_512.trim().to_ascii_lowercase();
        let cache = cache.map(|c| c.join(format!("pa2-{}", &pin[..32.min(pin.len())])));
        Ok(Self { mode, maturity, note_version, shapes, cache, building: Mutex::new(()) })
    }

    /// The shapes this suite has keys for.
    pub fn shapes(&self) -> Vec<Shape> {
        self.shapes.keys().copied().collect()
    }

    /// The verifier of `shape`, built on first use.
    pub fn shape(&self, shape: Shape) -> Result<&PaymentVerifier, String> {
        let lazy = self.shapes.get(&shape).ok_or_else(|| format!("no pinned key for shape {}x{}", shape.n_in, shape.n_out))?;
        if let Some(v) = lazy.built.get() {
            return Ok(v);
        }
        let _one = self.building.lock().unwrap_or_else(|e| e.into_inner());
        if lazy.built.get().is_none() {
            let v = self.build(shape, lazy).map_err(|e| format!("shape {}x{}: {e}", shape.n_in, shape.n_out))?;
            let _ = lazy.built.set(v);
        }
        lazy.built.get().ok_or_else(|| "verifier not built".into())
    }

    fn build(&self, shape: Shape, lazy: &LazyVerifier) -> Result<PaymentVerifier, String> {
        let mut key = lazy.vk.lock().unwrap_or_else(|e| e.into_inner());
        let vk = key.clone().ok_or("verifying key already used")?;
        let path = self.cache.as_ref().map(|c| c.join(format!("prep_{}x{}.bin", shape.n_in, shape.n_out)));
        let mode = self.mode;
        let airs = check_circuit(&vk, mode, shape, self.note_version)?;
        let engine = crate::engine_of(&vk, mode)?;
        let v = PaymentVerifier::from_vk_airs(engine, mode, shape, vk, self.maturity, self.note_version, path.as_deref(), airs)?;
        *key = None;
        Ok(v)
    }

    /// Build every shape now (to have the first payments verified without the wait).
    pub fn build_all(&self) -> Result<(), String> {
        let mut shapes = self.shapes();
        shapes.sort_by_key(|s| (s.n_in, s.n_out));
        shapes.into_iter().try_for_each(|s| self.shape(s).map(|_| ()))
    }

    /// The shape of a payment statement.
    pub fn shape_of(statement: &[u8]) -> Result<Shape, String> {
        let st = PaymentStatement::from_bytes(statement).map_err(|e| format!("statement: {e:?}"))?;
        Shape::new(st.input_nullifiers.len(), st.outputs.len()).ok_or_else(|| "unsupported shape".into())
    }

    /// The public values of a proof of `statement` against `ctx`
    /// ([`PaymentVerifier::public_values`]) as canonical field values.
    pub fn public_values(&self, statement: &[u8], ctx: &TransportContext) -> Result<Vec<u32>, String> {
        let v = self.shape(Self::shape_of(statement)?)?;
        let values = v.public_values(statement, ctx).map_err(|e| format!("{e:?}"))?;
        Ok(values.iter().map(|x| x.as_canonical_u32()).collect())
    }

    /// The whole proof of wire bytes `proof` and the key it verifies under, once it verifies
    /// against `statement` and `ctx` ([`PaymentVerifier::full_proof`]).
    pub fn full_proof(&self, statement: &[u8], proof: &[u8], ctx: &TransportContext) -> Result<(Shape, &MultiStarkVerifyingKey<SC>, Proof<SC>), String> {
        let shape = Self::shape_of(statement)?;
        let v = self.shape(shape)?;
        let full = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v.full_proof(proof, statement, ctx)))
            .map_err(|_| "proof check failed".to_string())?
            .map_err(|e| format!("{e:?}"))?;
        Ok((shape, &v.inner.vk, full))
    }

    /// Verify a payment: the statement's shape selects the pinned key; the proof bytes decode as
    /// a stark-backend proof; public values are rebuilt from the statement and `ctx`.
    pub fn verify(&self, statement: &[u8], proof: &[u8], ctx: &TransportContext) -> Result<(), String> {
        let st = PaymentStatement::from_bytes(statement).map_err(|e| format!("statement: {e:?}"))?;
        let shape = Shape::new(st.input_nullifiers.len(), st.outputs.len()).ok_or("unsupported shape")?;
        let v = self.shape(shape)?;
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v.verify_bytes(proof, statement, ctx)))
            .map_err(|_| "proof check failed".to_string())?
            .map_err(|e| format!("{e:?}"))
    }
}
