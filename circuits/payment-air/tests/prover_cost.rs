//! Prover time and memory of one payment shape under a chosen parameter set, through the same
//! steps as the wallet's prover (compact key from a cache, preprocessed rebuild, verifier tree
//! from a cache, prove, encode, verify from bytes).
//!
//! `PA2_STAGE=keygen` writes the key, the input and the verifier tree to `PA2_DIR`, then
//! `PA2_STAGE=prove` (a fresh process) proves from them and prints one `cost` line. `PA2_SPEC` is
//! `launch` or `b<log blowup>k<k>h<log height>[l<m>][f<log final len>]` for the launch circuit, or
//! `suite` or `b<log blowup>k<k>h<log height>m<first>r<rest>w<width>[f<log final len>]` for the
//! circuit of suite `pa2-d2g-pqzk` (`m`, `r`: multiplicity of round 0 and later); `PA2_SEED` fixes the
//! zero-knowledge randomness; `PA2_TRACE=1` prints span timings, `PA2_RSS=<file>` samples the
//! resident set every 50 ms, `PA2_AIRS=1` prints the widths and column openings of each AIR.
//! `PA2_MODE=d2w` takes the circuit of suite `pa2-d2w-pqzk` for those specs (`suite`: its preset
//! at stacked height 19).
#![cfg(feature = "pqzk")]
#[path = "common/fixture.rs"]
mod fixture;

use std::{path::PathBuf, time::Instant};

#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use fixture::{Keys, Opts};
use openvm_stark_backend::{
    keygen::types::MultiStarkProvingKey,
    p3_matrix::Matrix,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    soundness::pq::{PqEstimate, PqTarget},
    MerkleLeaf, StarkEngine, SystemParams, WhirProximityStrategy as Px,
};
use openvm_stark_sdk::config::pq::{pq_app_params_tuned, refereed_estimate, WhirTuning};
use payment_air::{
    payment::{build_payment_v, parse_transport_input, KeyMode, PaymentVerifier, Shape},
    prover::rebuild_preprocessed,
    Engine, SC,
};

const MATURITY: u64 = 10_080;
const NOTE: u16 = 3;

/// The circuit a spec is for.
fn spec_mode(spec: &str) -> KeyMode {
    if spec == "suite" || spec.contains('m') {
        if std::env::var("PA2_MODE").as_deref() == Ok("d2w") {
            KeyMode::D2W
        } else {
            KeyMode::D2G
        }
    } else {
        KeyMode::D2
    }
}

fn spec_params(spec: &str) -> SystemParams {
    if spec == "suite" {
        return match spec_mode(spec) {
            KeyMode::D2W => payment_air::params_for(KeyMode::D2W, 19),
            m => payment_air::params_for(m, 20),
        };
    }
    if spec == "launch" {
        return payment_air::params(20);
    }
    let num = |tag: char| -> Option<usize> {
        let at = spec.find(tag)? + 1;
        spec[at..].chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok()
    };
    if let (Some(first), Some(rest), Some(w_stack)) = (num('m'), num('r'), num('w')) {
        let t = WhirTuning {
            log_stacked_height: num('h').unwrap_or(20),
            log_blowup: num('b').unwrap_or(2),
            k: num('k').unwrap_or(2),
            log_final_poly_len: num('f').unwrap_or(10),
            first,
            rest,
            w_stack,
        };
        return pq_app_params_tuned(t).unwrap_or_else(|e| panic!("{spec}: {e:?}")).with_leaf(MerkleLeaf::Coset);
    }
    let px = match num('l') {
        Some(m) => Px::ListDecoding { m },
        None => Px::UniqueDecoding,
    };
    let h = num('h').unwrap_or(20);
    let b = openvm_stark_sdk::config::pq::pq_app_params_fold2(h).unwrap();
    SystemParams::new(
        num('b').unwrap_or(2),
        b.l_skip,
        b.n_stack,
        b.w_stack,
        num('f').unwrap_or(10),
        0,
        0,
        px,
        261,
        b.logup,
        b.max_constraint_degree,
        0,
        num('k').unwrap_or(2),
    )
}

fn status(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
        .unwrap_or(0)
}

fn mark(name: &str) {
    println!("mem {name} {}", status("VmRSS:"));
}

fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn sample_rss(path: PathBuf) {
    std::thread::spawn(move || {
        use std::io::Write;
        let mut f = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
        let t = Instant::now();
        loop {
            let _ = writeln!(f, "{:.3} {}", t.elapsed().as_secs_f64(), status("VmRSS:"));
            let _ = f.flush();
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });
}

#[test]
#[ignore]
fn shape_cost() {
    let shape = std::env::var("PA2_SHAPE").unwrap_or_else(|_| "1x2".into());
    let spec = std::env::var("PA2_SPEC").unwrap_or_else(|_| "launch".into());
    let stage = std::env::var("PA2_STAGE").unwrap_or_else(|_| "keygen".into());
    let dir = PathBuf::from(std::env::var("PA2_DIR").unwrap_or_else(|_| format!("/tmp/pa2-cost-{shape}-{spec}")));
    let (n_in, n_out): (usize, usize) = shape.split_once('x').map(|(i, o)| (i.parse().unwrap(), o.parse().unwrap())).unwrap();
    let (params, mode) = (spec_params(&spec), spec_mode(&spec));
    if spec == "b2k2h20l4" {
        assert_eq!(format!("{params:?}"), format!("{:?}", payment_air::params(20)));
    }
    if stage == "keygen" {
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Keys::generate(n_in, n_out);
        let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
        let a = fixture::build_v(&keys, 61, true, o, MATURITY, fixture::PARENT, NOTE);
        let built = build_payment_v(&a.fields, &a.fields.context, mode, MATURITY, NOTE).unwrap();
        let heights: Vec<usize> = built.traces.iter().map(|(t, _)| t.height()).collect();
        let cells: usize = built.traces.iter().map(|(t, _)| t.values.len().max(t.width << 4)).sum();
        eprintln!("{shape}: {} AIRs, {cells} main cells, max height {}", built.airs.len(), heights.iter().max().unwrap());
        let e: Engine = StarkEngine::new(params.clone());
        let (mut pk, vk) = payment_air::keygen(&e, &built.airs);
        pk.per_air.iter_mut().for_each(|p| p.preprocessed_data = None);
        std::fs::write(dir.join("pk.bin"), postcard::to_allocvec(&pk).unwrap()).unwrap();
        std::fs::write(dir.join("input.bin"), fixture::encode(&a.fields)).unwrap();
        PaymentVerifier::from_vk_cached(e, mode, a.fields.shape(), vk, MATURITY, NOTE, Some(&dir.join("prep.bin"))).unwrap();
        return;
    }

    if std::env::var("PA2_TRACE").as_deref() == Ok("1") {
        use tracing_subscriber::fmt::{format::FmtSpan, time::Uptime};
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("openvm_stark_backend=info,openvm_cpu_backend=info"))
            .with_span_events(FmtSpan::CLOSE)
            .with_timer(Uptime::default())
            .with_writer(std::io::stderr)
            .init();
    }
    if let Some(path) = std::env::var_os("PA2_RSS") {
        sample_rss(path.into());
    }
    let seed = std::env::var("PA2_SEED").ok().map(|s| s.parse::<u64>().unwrap());
    openvm_stark_backend::zk::protocol::test_hooks::set_mask_seed(seed);
    let t0 = Instant::now();
    let input = std::fs::read(dir.join("input.bin")).unwrap();
    let fields = parse_transport_input(&input).unwrap();
    let built = build_payment_v(&fields, &fields.context, mode, MATURITY, NOTE).unwrap();
    let air_names: Vec<String> = built.airs.iter().map(|a| a.name()).collect();
    mark("traces");
    let e: Engine = StarkEngine::new(params.clone());
    let pk: MultiStarkProvingKey<SC> = postcard::from_bytes(&std::fs::read(dir.join("pk.bin")).unwrap()).unwrap();
    mark("pk_decoded");
    let mut d_pk = e.device().transport_pk_to_device(&pk);
    mark("pk_device");
    rebuild_preprocessed(&e, &mut |_, t| t, &mut d_pk, &built.airs).unwrap();
    mark("pk_prep");
    let vk = pk.get_vk();
    drop(pk);
    mark("pk_host_dropped");
    let verifier = PaymentVerifier::from_vk_cached(
        StarkEngine::new(params.clone()),
        mode,
        Shape::new(n_in, n_out).unwrap(),
        vk.clone(),
        MATURITY,
        NOTE,
        Some(&dir.join("prep.bin")),
    )
    .unwrap();
    mark("verifier");
    let load_s = t0.elapsed().as_secs_f64();
    let load_peak = status("VmHWM:");
    reset_peak();

    let t = Instant::now();
    let ctx = ProvingContext::new(
        built
            .traces
            .into_iter()
            .map(|(t, pv)| AirProvingContext::simple(t, pv))
            .enumerate()
            .collect::<Vec<(usize, AirProvingContext<_>)>>(),
    );
    let proof = e.prove(&d_pk, ctx).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    let prove_peak = status("VmHWM:");
    let bytes = verifier.encode(&proof).unwrap();
    let t = Instant::now();
    verifier.verify_bytes(&bytes, &fields.statement, &fields.context).expect("verifies from bytes");
    let verify_s = t.elapsed().as_secs_f64();
    let mut bad = bytes.clone();
    let at = bad.len() / 2;
    bad[at] ^= 1;
    assert!(verifier.verify_bytes(&bad, &fields.statement, &fields.context).is_err(), "a flipped byte is refused");

    if std::env::var("PA2_AIRS").as_deref() == Ok("1") {
        let mut order: Vec<usize> = (0..vk.inner.per_air.len()).filter(|&i| proof.trace_vdata[i].is_some()).collect();
        order.sort_by_key(|&i| (std::cmp::Reverse(proof.trace_vdata[i].as_ref().unwrap().log_height), i));
        for (t, &i) in order.iter().enumerate() {
            let w = &vk.inner.per_air[i].params.width;
            let parts: Vec<usize> = proof.batch_constraint_proof.column_openings[t].iter().map(|p| p.len()).collect();
            eprintln!(
                "air {i} {} log_h {} common {} prep {:?} cached {:?} openings {parts:?}",
                air_names[i],
                proof.trace_vdata[i].as_ref().unwrap().log_height,
                w.common_main,
                w.preprocessed,
                w.cached_mains,
            );
        }
    }
    if std::env::var("PA2_PARTS").as_deref() == Ok("1") {
        use openvm_stark_backend::{pruned_paths, verifier::verify_queries, StarkProtocolConfig};
        let queries = verify_queries(e.config(), &vk, &proof, &mut e.initial_transcript()).unwrap();
        let sib = pruned_paths::sent_siblings(&proof, e.config().hasher(), params.whir.leaf, &queries, true).unwrap();
        let w = &proof.whir_proof;
        let rows: Vec<usize> = w
            .initial_round_opened_rows
            .iter()
            .enumerate()
            .map(|(c, q)| if c == pruned_paths::PREP_COMMIT { 0 } else { q.iter().flatten().map(Vec::len).sum() })
            .collect();
        let salts: Vec<usize> = w.initial_round_salts.iter().map(|q| q.iter().map(Vec::len).sum()).collect();
        let later: Vec<usize> = w.codeword_opened_values.iter().map(|r| r.iter().map(Vec::len).sum()).collect();
        let later_salts: Vec<usize> = w.codeword_salts.iter().map(|r| r.iter().map(Vec::len).sum()).collect();
        let openings: usize = proof.batch_constraint_proof.column_openings.iter().flatten().map(Vec::len).sum();
        let qn: Vec<usize> = queries.iter().map(Vec::len).collect();
        eprintln!(
            "parts queries {qn:?} rows_base {rows:?} salts_base {salts:?} later_ext {later:?} later_salts_ext {later_salts:?} \
             siblings {sib:?} openings_ext {openings} sumcheck {} ood {}",
            w.whir_sumcheck_polys.len(),
            w.ood_values.len(),
        );
        let polys = |r: &Vec<Vec<_>>| r.iter().map(Vec::len).sum::<usize>();
        let z = &proof.zk;
        let (k_steps, k_polys, k_claims) = z.keccak.as_ref().map_or((0, 0, 0), |k| {
            (k.steps.len(), k.steps.iter().map(|s| polys(&s.round_polys)).sum(), k.steps.iter().map(|s| s.claims.len()).sum())
        });
        let g_polys: usize = z.gkr_steps.iter().map(|s| polys(&s.round_polys)).sum();
        let g_claims: usize = z.gkr_steps.iter().map(|s| s.claims.len() + 2).sum();
        let b = &proof.batch_constraint_proof;
        let st = &proof.stacking_proof;
        eprintln!(
            "parts2 keccak steps {k_steps} polys_ext {k_polys} claims_ext {k_claims} logup steps {} polys_ext {g_polys} \
             claims_ext {g_claims} batch terms_ext {} univ_ext {} polys_ext {} stack univ_ext {} polys_ext {} openings_ext {}",
            z.gkr_steps.len(),
            b.numerator_term_per_air.len() + b.denominator_term_per_air.len(),
            b.univariate_round_coeffs.len(),
            polys(&b.sumcheck_round_polys),
            st.univariate_round_coeffs.len(),
            st.sumcheck_round_polys.len() * 2,
            polys(&st.stacking_openings),
        );
        if let Some(k) = &z.keccak {
            let per: Vec<String> = k.steps.iter().map(|s| format!("{}x{}+{}", s.round_polys.len(), s.round_polys.first().map_or(0, Vec::len), s.claims.len())).collect();
            eprintln!("parts3 keccak {}", per.join(" "));
        }
    }
    let refereed = refereed_estimate(&params).security_bits;
    let est = PqEstimate::estimate_for_vk(&vk, openvm_stark_sdk::config::pq::p24_hash_spec(), PqTarget::QROM_128);
    let queries: Vec<usize> = vk.inner.params.whir.rounds.iter().map(|r| r.num_queries).collect();
    let widths: Vec<usize> = proof.whir_proof.initial_round_opened_rows.iter().map(|c| c[0][0].len()).collect();
    let digest = seed.map(|_| {
        use sha3::Digest;
        sha3::Sha3_256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect::<String>()
    });
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    eprintln!(
        "cost {{\"shape\":\"{shape}\",\"spec\":\"{spec}\",\"bytes\":{},\"load_s\":{load_s:.2},\"prove_s\":{prove_s:.2},\
         \"verify_s\":{verify_s:.3},\"peak_load_kb\":{load_peak},\"peak_prove_kb\":{prove_peak},\"queries\":{queries:?},\
         \"widths\":{widths:?},\"rbr\":{:.2},\"security\":{:.2},\"met\":{},\"refereed\":{refereed:.2},\"sha3\":\"{}\",\"threads\":{},\"loadavg\":\"{}\"}}",
        bytes.len(),
        est.rbr_bits,
        est.security_bits,
        est.meets_target(),
        digest.unwrap_or_default(),
        rayon_threads(),
        load.split_whitespace().take(3).collect::<Vec<_>>().join(" "),
    );
}

/// Queries and estimator bits of the parameter sets in `PA2_SPECS` (no proof).
#[test]
#[ignore]
fn spec_estimates() {
    use openvm_stark_backend::soundness::pq::PqWorkload;
    use openvm_stark_sdk::config::pq::{estimate, whir_round_query_bits};
    let specs = std::env::var("PA2_SPECS").unwrap_or_else(|_| "launch".into());
    for spec in specs.split_whitespace() {
        let Ok(p) = std::panic::catch_unwind(|| spec_params(spec)) else {
            eprintln!("spec {spec}: below the target");
            continue;
        };
        let est = estimate::<SC>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
        let q: Vec<usize> = p.whir.rounds.iter().map(|r| r.num_queries).collect();
        let bits: Vec<String> = whir_round_query_bits(&p).iter().map(|b| format!("{b:.1}")).collect();
        eprintln!(
            "spec {spec}: queries {q:?} bits [{}] rbr {:.2} security {:.2} met {} refereed {:.2}",
            bits.join(", "),
            est.rbr_bits,
            est.security_bits,
            est.meets_target(),
            refereed_estimate(&p).security_bits
        );
    }
}

fn rayon_threads() -> usize {
    std::env::var("RAYON_NUM_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
}
