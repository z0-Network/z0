//! Wallet-side prover (DESIGN section 17): input bytes in, encoded proof bytes out,
//! with proving keys cached on disk and bound to the node's pinned manifest.
//!
//! * The key directory is the suite's (`manifest.txt` pinned by SHA3-512, one verifying key per
//!   shape, `suite.rs`). Proving keys are not shipped: keygen is deterministic, so a missing one
//!   is generated from the shape and written to the cache (`pk2_<n>x<m>.bin` and its file digest). **Every load
//!   recomputes `pk.get_vk()` and compares its SHA3-512 with the manifest line**; a mismatch
//!   (stale or tampered cache, other parameters) is regenerated, and a freshly generated key that
//!   still differs is an error (this build cannot prove for that manifest).
//! * Compact cache (format 2): the cached key has no preprocessed prover data (the stacked
//!   matrix, its Reed-Solomon codeword and Merkle tree: ~777 MB per shape in format 1). Those are
//!   rebuilt on every load from the AIRs' preprocessed traces (witness-independent) by the
//!   engine's own trace committer (on the GPU in the CUDA build), and each rebuilt commitment must
//!   equal the one in the verifying key, which itself matched the manifest. Format-1 files
//!   (`pk_<n>x<m>.bin`) are deleted when seen.
//! * Before returning, the proof is verified with the suite verifier from the pinned keys (the
//!   node's code path), so a proof the node would refuse is never handed out.
//! * Host hygiene: the parsed input's secret fields are zeroed after witness generation; trace
//!   matrices are moved into the backend's proving context and freed there (the CPU backend frees
//!   them unzeroed: a residual, see DESIGN 17.4); device memory is handled by `zeroize-on-free`
//!   in the GPU build.

use std::{
    path::{Path, PathBuf},
    time::Instant,
};

use openvm_stark_backend::{
    keygen::types::MultiStarkProvingKey,
    p3_air::BaseAir,
    p3_matrix::dense::RowMajorMatrix,
    proof::{BatchConstraintProof, GkrProof, StackingProof, WhirProof},
    prover::{
        AirProvingContext, CommittedTraceData, DeviceDataTransporter, DeviceMultiStarkProvingKey, MultiRapProver, OpeningProver,
        ProverBackend, ProvingContext, TraceCommitter,
    },
    ProverError, StarkEngine,
};
use sha3::{Digest, Sha3_512};
use z0_relation::TransportContext;

use crate::{
    payment::{build_payment_v, parse_transport_input, KeyMode, TransportFields, Shape},
    suite::{encode_vk, manifest_entries, read_suite_manifest, sha3_hex, SuiteVerifier},
    F, SC,
};

/// One progress event (no secrets).
#[derive(Clone, Debug)]
pub struct Progress {
    pub phase: &'static str,
    pub elapsed_s: f64,
}

/// A prover bound to one suite's key directory and manifest pin.
pub struct Prover {
    pub keys: PathBuf,
    pub manifest_sha3_512: String,
    pub mode: KeyMode,
    pub cache: PathBuf,
}

fn zero_fields(f: &mut TransportFields) {
    for i in &mut f.inputs {
        i.secret.iter_mut().for_each(|b| *b = 0);
        i.opening.iter_mut().for_each(|b| *b = 0);
        i.sig.iter_mut().for_each(|b| *b = 0);
    }
    for o in &mut f.outputs {
        o.opening.iter_mut().for_each(|b| *b = 0);
        o.m = [0; 32];
    }
}

/// The shape of a payment input (the parsed copy is zeroed).
fn input_shape(input: &[u8]) -> Result<Shape, String> {
    let mut fields = parse_transport_input(input).ok_or("the input is not a supported payment input")?;
    let shape = fields.shape();
    zero_fields(&mut fields);
    Ok(shape)
}

impl Prover {
    pub fn pk_path(&self, shape: Shape) -> PathBuf {
        self.cache.join(format!("pk2_{}x{}.bin", shape.n_in, shape.n_out))
    }

    /// Format-1 cache file (full preprocessed prover data), deleted when seen.
    fn legacy_pk_path(&self, shape: Shape) -> PathBuf {
        self.cache.join(format!("pk_{}x{}.bin", shape.n_in, shape.n_out))
    }

    /// The manifest digest of `shape`'s verifying key.
    fn pinned_vk_digest(&self, shape: Shape) -> Result<String, String> {
        manifest_entries(&self.keys, &self.manifest_sha3_512)?
            .into_iter()
            .find(|(s, _, _)| *s == shape)
            .map(|(_, d, _)| d)
            .ok_or_else(|| format!("shape {}x{} is not in the pinned manifest", shape.n_in, shape.n_out))
    }

    /// The pinned verifying key of `shape` (its file must match its manifest line).
    pub fn pinned_vk(&self, shape: Shape) -> Result<openvm_stark_backend::keygen::types::MultiStarkVerifyingKey<SC>, String> {
        let (_, digest, file) = manifest_entries(&self.keys, &self.manifest_sha3_512)?
            .into_iter()
            .find(|(s, _, _)| *s == shape)
            .ok_or_else(|| format!("shape {}x{} is not in the pinned manifest", shape.n_in, shape.n_out))?;
        let bytes = std::fs::read(self.keys.join(&file)).map_err(|e| format!("{file}: {e}"))?;
        if sha3_hex(&bytes) != digest {
            return Err(format!("key file {file} differs from its manifest digest"));
        }
        crate::suite::decode_vk(&bytes)
    }

    /// The parameters most of the suite's keys have, for an engine that serves several shapes.
    pub fn common_params(&self) -> Result<openvm_stark_backend::SystemParams, String> {
        let mut sets: Vec<(openvm_stark_backend::SystemParams, usize)> = vec![];
        for (shape, _, _) in manifest_entries(&self.keys, &self.manifest_sha3_512)? {
            let params = crate::params_of(&self.pinned_vk(shape)?, self.mode)?;
            match sets.iter_mut().find(|(p, _)| *p == params) {
                Some((_, n)) => *n += 1,
                None => sets.push((params, 1)),
            }
        }
        sets.into_iter().max_by_key(|(_, n)| *n).map(|(p, _)| p).ok_or_else(|| "the manifest names no shape".into())
    }

    /// The CPU engine of `shape`: the parameters of its pinned key ([`crate::stacked_height_of`]).
    pub fn shape_engine(&self, shape: Shape) -> Result<crate::Engine, String> {
        crate::engine_of(&self.pinned_vk(shape)?, self.mode)
    }

    /// The proving key of `shape` for `airs` (the shape's AIRs, witness-independent): from the
    /// cache if its verifying key matches the manifest, else regenerated and cached.
    pub fn proving_key(
        &self,
        shape: Shape,
        airs: &[openvm_stark_backend::AirRef<SC>],
        progress: &mut dyn FnMut(Progress),
        started: Instant,
    ) -> Result<MultiStarkProvingKey<SC>, String> {
        self.check_cache_dir()?;
        self.seed(&format!("pk2_{}x{}.bin", shape.n_in, shape.n_out));
        let want = self.pinned_vk_digest(shape)?;
        let legacy = self.legacy_pk_path(shape);
        let _ = std::fs::remove_file(legacy.with_extension("sha3"));
        let _ = std::fs::remove_file(&legacy);
        let path = self.pk_path(shape);
        let sum = path.with_extension("sha3");
        // why the cache is not used (reported as a phase before `keygen`; no secrets)
        let miss: &'static str = match (std::fs::read(&path), std::fs::read_to_string(&sum)) {
            (Err(_), _) | (_, Err(_)) => "cache_absent",
            // the file digest recorded at creation (local integrity: a damaged cache is rebuilt),
            // then the pinned verifying key (a cache made for other keys is rebuilt)
            (Ok(bytes), Ok(recorded)) if sha3_hex(&bytes) != recorded.trim() => "cache_damaged",
            (Ok(bytes), Ok(_)) => match postcard::from_bytes::<MultiStarkProvingKey<SC>>(&bytes) {
                Err(_) => "cache_undecodable",
                Ok(pk) if sha3_hex(&encode_vk(&pk.get_vk())) != want => "cache_other_keys",
                Ok(pk) if pk.per_air.len() != airs.len() || pk.per_air.iter().any(|p| p.preprocessed_data.is_some()) => {
                    "cache_other_format"
                }
                Ok(pk) => return Ok(pk),
            },
        };
        progress(Progress { phase: miss, elapsed_s: started.elapsed().as_secs_f64() });
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&sum);
        progress(Progress { phase: "keygen", elapsed_s: started.elapsed().as_secs_f64() });
        let (mut pk, vk) = crate::keygen(&self.shape_engine(shape)?, airs);
        if sha3_hex(&encode_vk(&vk)) != want {
            return Err("the generated verifying key differs from the pinned manifest (other build or parameters)".into());
        }
        // format 2: the preprocessed prover data is rebuilt on load (`device_proving_key`)
        pk.per_air.iter_mut().for_each(|p| p.preprocessed_data = None);
        std::fs::create_dir_all(&self.cache).map_err(|e| format!("{}: {e}", self.cache.display()))?;
        let bytes = postcard::to_allocvec(&pk).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::write(&sum, sha3_hex(&bytes)).map_err(|e| format!("{}: {e}", sum.display()))?;
        Ok(pk)
    }

    /// Prove input `input` against `ctx` (CPU engine). Returns the encoded proof,
    /// already verified with the pinned suite keys.
    pub fn prove(&self, input: &[u8], ctx: &TransportContext, progress: &mut dyn FnMut(Progress)) -> Result<Vec<u8>, String> {
        let engine = self.shape_engine(input_shape(input)?)?;
        self.prove_on(&engine, &mut |_, t| t, input, ctx, progress)
    }

    /// [`Self::serve`] on the CPU, with the engine of each shape's pinned key. Unless `hold_key`,
    /// a proof frees its key when done and the next one reads it again from the cache (checked
    /// against its recorded digest and the manifest on every read); a `warm` key is held until
    /// the next proof.
    pub fn serve_cpu(
        &self,
        ready_line: &str,
        hold_key: bool,
        input: &mut dyn std::io::BufRead,
        out: &mut dyn std::io::Write,
    ) -> Result<(), String> {
        let keep = std::cell::RefCell::new(None);
        let engine = std::cell::RefCell::new(None::<(Shape, crate::Engine)>);
        let engine_of = |shape: Shape| -> Result<std::cell::RefMut<'_, crate::Engine>, String> {
            let mut e = engine.borrow_mut();
            if e.as_ref().is_none_or(|(s, _)| *s != shape) {
                *e = Some((shape, self.shape_engine(shape)?));
            }
            Ok(std::cell::RefMut::map(e, |e| &mut e.as_mut().unwrap().1))
        };
        self.serve_with(
            ready_line,
            input,
            out,
            &mut |bytes, ctx, shape, progress| {
                let e = engine_of(shape)?;
                let proof = self.prove_with(&*e, &mut |_, t| t, bytes, ctx, progress, &mut keep.borrow_mut());
                if !hold_key {
                    *keep.borrow_mut() = None;
                }
                proof
            },
            &mut |shape, progress| {
                let e = engine_of(shape)?;
                self.warm_with(&*e, &mut |_, t| t, shape, progress, &mut keep.borrow_mut())
            },
        )
    }

    /// As [`Self::prove`] on any engine of this configuration (CPU or CUDA). `upload` turns each
    /// host trace into the backend's matrix (the CUDA build copies it to the device and zeroes
    /// the host copy, which then holds no witness).
    pub fn prove_on<E>(
        &self,
        engine: &E,
        upload: &mut dyn FnMut(&E, RowMajorMatrix<F>) -> <E::PB as ProverBackend>::Matrix,
        input: &[u8],
        ctx: &TransportContext,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Vec<u8>, String>
    where
        E: StarkEngine<SC = SC>,
        <E::PD as MultiRapProver<E::PB, E::TS>>::Artifacts: Into<<E::PD as OpeningProver<E::PB, E::TS>>::OpeningPoints>,
        <E::PD as MultiRapProver<E::PB, E::TS>>::PartialProof: Into<(GkrProof<SC>, BatchConstraintProof<SC>)>,
        <E::PD as OpeningProver<E::PB, E::TS>>::OpeningProof: Into<(StackingProof<SC>, WhirProof<SC>)>,
        ProverError<E>: std::fmt::Debug,
    {
        self.prove_with(engine, upload, input, ctx, progress, &mut None)
    }

    /// As [`Self::prove_on`], keeping the last shape's loaded key (`keep`: host key, device key
    /// with its rebuilt preprocessed data, verifier) for the next call: a session proving the
    /// same shape again skips the cache read and the preprocessed rebuild. The manifest pin is
    /// re-read on every call and must still name the kept key's verifying key.
    pub fn prove_with<E>(
        &self,
        engine: &E,
        upload: &mut dyn FnMut(&E, RowMajorMatrix<F>) -> <E::PB as ProverBackend>::Matrix,
        input: &[u8],
        ctx: &TransportContext,
        progress: &mut dyn FnMut(Progress),
        keep: &mut Option<Loaded<E::PB>>,
    ) -> Result<Vec<u8>, String>
    where
        E: StarkEngine<SC = SC>,
        <E::PD as MultiRapProver<E::PB, E::TS>>::Artifacts: Into<<E::PD as OpeningProver<E::PB, E::TS>>::OpeningPoints>,
        <E::PD as MultiRapProver<E::PB, E::TS>>::PartialProof: Into<(GkrProof<SC>, BatchConstraintProof<SC>)>,
        <E::PD as OpeningProver<E::PB, E::TS>>::OpeningProof: Into<(StackingProof<SC>, WhirProof<SC>)>,
        ProverError<E>: std::fmt::Debug,
    {
        let started = Instant::now();
        let mut fields = parse_transport_input(input).ok_or("the input is not a supported payment input")?;
        let shape = fields.shape();
        progress(Progress { phase: "witness", elapsed_s: 0.0 });
        // the suite's maturity and note version come from the pinned manifest (the node reads
        // the same lines); an input whose openings have another note version is refused
        let manifest = read_suite_manifest(&self.keys, &self.manifest_sha3_512);
        let built = manifest.and_then(|m| build_payment_v(&fields, ctx, self.mode, m.maturity, m.note_version));
        let statement = fields.statement.clone();
        zero_fields(&mut fields);
        let built = built?;
        // the witness traces are zeroed on every exit path, including an unwinding panic (a GPU
        // out-of-memory in a server that then retries on the CPU)
        let mut traces = WipeTraces(built.traces);
        self.load(engine, upload, shape, &built.airs, built.maturity, built.note_version, progress, started, keep)?;
        let loaded = keep.as_ref().expect("loaded above");
        progress(Progress { phase: "prove", elapsed_s: started.elapsed().as_secs_f64() });
        // each trace leaves the guard only when it is handed to `upload` (which zeroes the host copy
        // in the CUDA build); the ones not yet handed over stay in the guard
        let pctx = ProvingContext::new(
            traces
                .0
                .iter_mut()
                .map(|(t, pv)| {
                    let width = t.width.max(1);
                    let t = std::mem::replace(t, RowMajorMatrix::new(Vec::new(), width));
                    AirProvingContext::simple(upload(engine, t), std::mem::take(pv))
                })
                .enumerate()
                .collect(),
        );
        drop(traces);
        let proof = engine.prove(&loaded.d_pk, pctx).map_err(|e| format!("prover: {e:?}"))?;
        progress(Progress { phase: "verify", elapsed_s: started.elapsed().as_secs_f64() });
        let bytes = loaded.verifier.encode(&proof).map_err(|e| format!("self-check: {e}"))?;
        loaded.verifier.verify_bytes(&bytes, &statement, ctx).map_err(|e| format!("self-check: {e:?}"))?;
        progress(Progress { phase: "done", elapsed_s: started.elapsed().as_secs_f64() });
        Ok(bytes)
    }

    /// Load `shape`'s key into `keep` as its first proof would (key cache or keygen, preprocessed
    /// rebuild, verifier): the `warm` request of a server, so the wallet's first send proves at once.
    pub fn warm_with<E>(
        &self,
        engine: &E,
        upload: &mut dyn FnMut(&E, RowMajorMatrix<F>) -> <E::PB as ProverBackend>::Matrix,
        shape: Shape,
        progress: &mut dyn FnMut(Progress),
        keep: &mut Option<Loaded<E::PB>>,
    ) -> Result<(), String>
    where
        E: StarkEngine<SC = SC>,
    {
        let started = Instant::now();
        let m = read_suite_manifest(&self.keys, &self.manifest_sha3_512)?;
        let airs = crate::payment::setup_airs(self.mode, shape, m.note_version)?;
        self.load(engine, upload, shape, &airs, m.maturity, m.note_version, progress, started, keep)
    }

    #[allow(clippy::too_many_arguments)]
    fn load<E>(
        &self,
        engine: &E,
        upload: &mut dyn FnMut(&E, RowMajorMatrix<F>) -> <E::PB as ProverBackend>::Matrix,
        shape: Shape,
        airs: &[openvm_stark_backend::AirRef<SC>],
        maturity: u64,
        note_version: u16,
        progress: &mut dyn FnMut(Progress),
        started: Instant,
        keep: &mut Option<Loaded<E::PB>>,
    ) -> Result<(), String>
    where
        E: StarkEngine<SC = SC>,
    {
        let want = self.pinned_vk_digest(shape)?;
        if keep.as_ref().is_some_and(|k| k.shape != shape || k.vk_digest != want) {
            // free the other shape's device data before loading this one
            *keep = None;
        }
        if keep.is_none() {
            let pk = self.proving_key(shape, airs, progress, started)?;
            if engine.params() != &pk.params {
                return Err(format!("the engine's parameters differ from the pinned key of shape {}x{}", shape.n_in, shape.n_out));
            }
            progress(Progress { phase: "preprocessed", elapsed_s: started.elapsed().as_secs_f64() });
            let d_pk = device_proving_key(engine, upload, &pk, airs)?;
            // the pk's verifying key matched the manifest line: verify exactly as the node will,
            // with the verifier's preprocessed tree cached beside the key
            let name = format!("prep_{}x{}.bin", shape.n_in, shape.n_out);
            self.seed(&name);
            let prep = self.cache.join(name);
            let vk = pk.get_vk();
            let verifier = crate::payment::PaymentVerifier::from_vk_cached(
                crate::engine_of(&vk, self.mode)?,
                self.mode,
                shape,
                vk,
                maturity,
                note_version,
                Some(&prep),
            )?;
            *keep = Some(Loaded { shape, vk_digest: want, d_pk, verifier });
        }
        Ok(())
    }

    /// The manifest is readable and matches the pin (a server checks this before `ready`).
    pub fn check_pin(&self) -> Result<(), String> {
        manifest_entries(&self.keys, &self.manifest_sha3_512).map(|_| ())
    }

    /// Copies `name` from the key package's `cache/` when the cache has none: a release ships the
    /// proving keys (with their `.sha3`) and the verifier trees of the common shapes there. The
    /// copy is checked on load like any cache file.
    fn seed(&self, name: &str) {
        let (from, to) = (self.keys.join("cache").join(name), self.cache.join(name));
        let sum = from.with_extension("sha3");
        let key = name.starts_with("pk2_");
        if to.exists() || !from.is_file() || (key && !sum.is_file()) || std::fs::create_dir_all(&self.cache).is_err() {
            return;
        }
        let tmp = to.with_extension("seed");
        if std::fs::copy(&from, &tmp).is_ok() && (!key || std::fs::copy(&sum, to.with_extension("sha3")).is_ok()) {
            let _ = std::fs::rename(&tmp, &to);
        }
        let _ = std::fs::remove_file(&tmp);
    }

    /// An empty cache path would put the keys in the working directory (and miss them from
    /// another one): refused.
    fn check_cache_dir(&self) -> Result<(), String> {
        match self.cache.as_os_str().is_empty() {
            true => Err("no proving-key cache directory (--cache)".into()),
            false => Ok(()),
        }
    }

    /// `pa2-prover serve`: prove requests from a local byte channel (the server's stdin/stdout
    /// pipes, owned by the wallet process) until end of input, keeping the last shape's loaded
    /// key between proofs ([`Self::prove_with`]).
    ///
    /// The manifest pin is checked first, then `ready_line` is written. Each request is one line
    /// `prove <hex of the input>`; the answer is progress lines (`{"phase": ..}`) then
    /// `{"proof":"<hex>"}` or `{"error": ..}` (the server keeps serving after a failed proof).
    /// A line `warm <n>x<m>` loads that shape's key ahead of its first proof (progress lines,
    /// then `{"warm":"<n>x<m>"}` or `{"error": ..}`); it carries no secret.
    /// The request line and the decoded input are zeroed after each proof. End of input (the
    /// wallet closed the pipe or exited) or a line `quit` ends the server; any other line is a
    /// protocol error and ends it too.
    pub fn serve<E>(
        &self,
        engine: &E,
        upload: &mut dyn FnMut(&E, RowMajorMatrix<F>) -> <E::PB as ProverBackend>::Matrix,
        ready_line: &str,
        input: &mut dyn std::io::BufRead,
        out: &mut dyn std::io::Write,
    ) -> Result<(), String>
    where
        E: StarkEngine<SC = SC>,
        <E::PD as MultiRapProver<E::PB, E::TS>>::Artifacts: Into<<E::PD as OpeningProver<E::PB, E::TS>>::OpeningPoints>,
        <E::PD as MultiRapProver<E::PB, E::TS>>::PartialProof: Into<(GkrProof<SC>, BatchConstraintProof<SC>)>,
        <E::PD as OpeningProver<E::PB, E::TS>>::OpeningProof: Into<(StackingProof<SC>, WhirProof<SC>)>,
        ProverError<E>: std::fmt::Debug,
    {
        let keep = std::cell::RefCell::new(None);
        let upload = std::cell::RefCell::new(upload);
        self.serve_with(
            ready_line,
            input,
            out,
            &mut |bytes, ctx, _shape, progress| self.prove_with(engine, &mut **upload.borrow_mut(), bytes, ctx, progress, &mut keep.borrow_mut()),
            &mut |shape, progress| self.warm_with(engine, &mut **upload.borrow_mut(), shape, progress, &mut keep.borrow_mut()),
        )
    }

    /// The `serve` loop with the proof itself left to `prove` (input bytes, their context and
    /// shape, progress): a server choosing its engine per request (GPU or CPU) uses this.
    pub fn serve_with(
        &self,
        ready_line: &str,
        input: &mut dyn std::io::BufRead,
        out: &mut dyn std::io::Write,
        prove: &mut dyn FnMut(&[u8], &TransportContext, Shape, &mut dyn FnMut(Progress)) -> Result<Vec<u8>, String>,
        warm: &mut dyn FnMut(Shape, &mut dyn FnMut(Progress)) -> Result<(), String>,
    ) -> Result<(), String> {
        let io = |e: std::io::Error| format!("channel: {e}");
        self.check_pin()?;
        self.check_cache_dir()?;
        writeln!(out, "{ready_line}").and_then(|_| out.flush()).map_err(io)?;
        loop {
            let mut line = Wipe(Vec::new());
            if input.read_until(b'\n', &mut line.0).map_err(io)? == 0 {
                return Ok(());
            }
            let text = line.0.strip_suffix(b"\n").unwrap_or(&line.0);
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            if text == b"quit" {
                return Ok(());
            }
            if let Some(name) = text.strip_prefix(b"warm ") {
                let shape = std::str::from_utf8(name)
                    .ok()
                    .and_then(|n| n.split_once('x'))
                    .and_then(|(i, o)| Shape::new(i.parse().ok()?, o.parse().ok()?));
                let mut progress =
                    |e: Progress| _ = writeln!(out, "{{\"phase\":\"{}\",\"elapsed_s\":{:.3}}}", e.phase, e.elapsed_s).and_then(|_| out.flush());
                let answer = match shape {
                    Some(shape) => warm(shape, &mut progress).map(|_| shape),
                    None => Err("protocol: expected `warm <inputs>x<outputs>`".into()),
                };
                match answer {
                    Ok(sh) => writeln!(out, "{{\"warm\":\"{}x{}\"}}", sh.n_in, sh.n_out),
                    Err(e) => writeln!(out, "{{\"error\":{}}}", json_string(&e)),
                }
                .and_then(|_| out.flush())
                .map_err(io)?;
                continue;
            }
            let Some(hex) = text.strip_prefix(b"prove ") else {
                return Err("protocol: expected `prove <hex>`, `warm <n>x<m>` or `quit`".into());
            };
            let answer = (|| {
                let bytes = Wipe(hex_decode(hex).ok_or("protocol: the request is not hex")?);
                let mut fields = parse_transport_input(&bytes.0).ok_or("the input is not a supported payment input")?;
                let (ctx, shape) = (fields.context.clone(), fields.shape());
                zero_fields(&mut fields);
                drop(fields);
                let mut progress =
                    |e: Progress| _ = writeln!(out, "{{\"phase\":\"{}\",\"elapsed_s\":{:.3}}}", e.phase, e.elapsed_s).and_then(|_| out.flush());
                prove(&bytes.0, &ctx, shape, &mut progress)
            })();
            drop(line);
            match answer {
                Ok(proof) => writeln!(out, "{{\"proof\":\"{}\"}}", hex_encode(&proof)),
                Err(e) => writeln!(out, "{{\"error\":{}}}", json_string(&e)),
            }
            .and_then(|_| out.flush())
            .map_err(io)?;
        }
    }

    /// Verify with the pinned keys of this suite (what the node will do).
    pub fn self_check(&self, statement: &[u8], proof: &[u8], ctx: &TransportContext) -> Result<(), String> {
        let v = SuiteVerifier::load(&self.keys, &self.manifest_sha3_512, self.mode)?;
        v.verify(statement, proof, ctx).map_err(|e| format!("self-check: {e}"))
    }
}

/// One shape's loaded key, kept by a session between proofs ([`Prover::prove_with`]).
pub struct Loaded<PB: ProverBackend> {
    pub shape: Shape,
    /// Manifest digest of the verifying key this was loaded for.
    pub vk_digest: String,
    pub d_pk: DeviceMultiStarkProvingKey<PB>,
    pub verifier: crate::payment::PaymentVerifier,
}

/// Witness traces (and public values) of one proof, zeroed on drop, also while unwinding.
struct WipeTraces(Vec<(RowMajorMatrix<F>, Vec<F>)>);

impl Drop for WipeTraces {
    fn drop(&mut self) {
        use openvm_stark_backend::p3_field::PrimeCharacteristicRing;
        for (t, pv) in &mut self.0 {
            t.values.iter_mut().for_each(|v| *v = F::ZERO);
            pv.iter_mut().for_each(|v| *v = F::ZERO);
        }
        std::hint::black_box(&self.0);
    }
}

/// A byte buffer zeroed on drop (request lines and decoded inputs of `serve`).
struct Wipe(Vec<u8>);

impl Drop for Wipe {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|b| *b = 0);
        std::hint::black_box(&self.0);
    }
}

fn hex_decode(hex: &[u8]) -> Option<Vec<u8>> {
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    if hex.len() % 2 != 0 {
        return None;
    }
    hex.chunks(2).map(|p| Some(nib(p[0])? << 4 | nib(p[1])?)).collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

/// A JSON string literal (error messages; no secrets).
pub fn json_string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// The device proving key from a format-2 key (no preprocessed prover data): each AIR's
/// preprocessed trace is regenerated, uploaded and committed by the engine's trace committer, and
/// the commitment must equal the verifying key's (bound to the manifest by the caller).
fn device_proving_key<E: StarkEngine<SC = SC>>(
    engine: &E,
    upload: &mut dyn FnMut(&E, RowMajorMatrix<F>) -> <E::PB as ProverBackend>::Matrix,
    pk: &MultiStarkProvingKey<SC>,
    airs: &[openvm_stark_backend::AirRef<SC>],
) -> Result<DeviceMultiStarkProvingKey<E::PB>, String> {
    let mut d_pk = engine.device().transport_pk_to_device(pk);
    rebuild_preprocessed(engine, upload, &mut d_pk, airs)?;
    Ok(d_pk)
}

/// Regenerate, commit and install the preprocessed prover data of `d_pk` (stake-air's prover
/// calls this too). The verifying keys take one of two forms, and this accepts both:
///
/// * one commitment per AIR (upstream, and the fork without `shared-preprocessed`): each
///   preprocessed trace is committed alone;
/// * one commitment shared by all AIRs (the fork's `shared-preprocessed`, suite kinds `*-pqzk`
///   on the m5 backend): every AIR's key holds the same commitment, of all preprocessed traces
///   stacked in the order of `keygen::shared_preprocessed_order` (descending height, then AIR
///   index), and every AIR gets the same prover data.
///
/// The form is read from the keys: several preprocessed AIRs that all hold one commitment are
/// tried as shared first. Either way the rebuilt commitment must equal the pinned one.
pub fn rebuild_preprocessed<E: StarkEngine<SC = SC>>(
    engine: &E,
    upload: &mut dyn FnMut(&E, RowMajorMatrix<F>) -> <E::PB as ProverBackend>::Matrix,
    d_pk: &mut DeviceMultiStarkProvingKey<E::PB>,
    airs: &[openvm_stark_backend::AirRef<SC>],
) -> Result<(), String> {
    // (AIR index, pinned commitment, hypercube dimension, uploaded trace)
    let mut prep = vec![];
    for (i, (dp, air)) in d_pk.per_air.iter().zip(airs).enumerate() {
        let pinned = dp.vk.preprocessed_data.as_ref().map(|d| (d.commit, d.hypercube_dim));
        match (pinned, BaseAir::<F>::preprocessed_trace(air.as_ref())) {
            (None, None) => {}
            (Some((commit, dim)), Some(trace)) => prep.push((i, commit, dim, upload(engine, trace))),
            _ => return Err(format!("AIR {i} ({}): preprocessed trace presence differs from the verifying key", dp.air_name)),
        }
    }
    if prep.len() > 1 && prep.iter().all(|p| p.1 == prep[0].1) {
        let mut order: Vec<usize> = (0..prep.len()).collect();
        order.sort_by_key(|&k| (std::cmp::Reverse(prep[k].2), prep[k].0));
        let stacked: Vec<_> = order.iter().map(|&k| &prep[k].3).collect();
        if let Ok((commitment, data)) = engine.device().commit(&stacked) {
            if commitment == prep[0].1 {
                let data = std::sync::Arc::new(data);
                for (i, _, _, trace) in prep {
                    d_pk.per_air[i].preprocessed_data = Some(CommittedTraceData { commitment, trace, data: data.clone() });
                }
                return Ok(());
            }
        }
    }
    for (i, pinned, _, m) in prep {
        let dp = &mut d_pk.per_air[i];
        let (commitment, data) = engine.device().commit(&[&m]).map_err(|e| format!("AIR {i} ({}): preprocessed commit: {e:?}", dp.air_name))?;
        if commitment != pinned {
            return Err(format!("AIR {i} ({}): the rebuilt preprocessed commitment differs from the verifying key", dp.air_name));
        }
        dp.preprocessed_data = Some(CommittedTraceData { commitment, trace: m, data: std::sync::Arc::new(data) });
    }
    Ok(())
}

/// The owner key binding a suite of key mode `mode` proves for the ML-DSA-87 public key `pk`:
/// what a wallet puts into its version 3 capability (`RecipientCapability::new_v3`). V1:
/// `SHA3-512(pk)` (the relation's `key_binding`); D2: the d2 binding (DESIGN section 10).
pub fn owner_binding(mode: KeyMode, pk: &[u8]) -> Result<[u8; 64], String> {
    if pk.len() != crate::mldsa::PK_BYTES {
        return Err(format!("the public key has {} bytes, ML-DSA-87 has {}", pk.len(), crate::mldsa::PK_BYTES));
    }
    Ok(match mode {
        KeyMode::V1 => Sha3_512::digest(pk).into(),
        KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W => crate::mldsa::D2Key::from_pk(pk).binding(),
    })
}

/// SHA3-512 hex of a file (for key directories and manifests).
pub fn file_sha3(path: &Path) -> Result<String, String> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Sha3_512::digest(&b).iter().map(|x| format!("{x:02x}")).collect())
}
