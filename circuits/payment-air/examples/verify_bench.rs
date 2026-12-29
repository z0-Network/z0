//! Standalone node-side verification time of a payment proof (what every node pays per payment):
//!
//!   verify_bench <v1|d2|d2n|d2g|d2w> <keys dir> <manifest sha3-512> <input> <proof file> [repeats]
//!
//! Loads the pinned suite keys (`SuiteVerifier`, as the node), then times `verify` (decode +
//! statement binding + STARK verification) `repeats` times and prints one JSON line. The first
//! verification of a shape builds its verifier (`first_s`); `PREP_CACHE=DIR` caches the
//! preprocessed commitments there (pqzk build). Threads:
//! `RAYON_NUM_THREADS` (1 = single-threaded). `VERIFY_TRACE=1` prints the verifier's tracing
//! spans with their durations to stderr (batch constraints / stacked reduction / WHIR, the last
//! holding the Merkle openings).
use std::time::Instant;

use payment_air::{
    payment::{parse_transport_input, KeyMode},
    suite::SuiteVerifier,
    PARAMS_ID,
};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 6 {
        eprintln!("usage: verify_bench <v1|d2|d2n|d2g|d2w> <keys dir> <manifest> <input> <proof> [repeats]");
        std::process::exit(2);
    }
    if std::env::var("VERIFY_TRACE").as_deref() == Ok("1") {
        use tracing_subscriber::fmt::format::FmtSpan;
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("openvm_stark_backend=debug"))
            .with_span_events(FmtSpan::CLOSE)
            .with_writer(std::io::stderr)
            .init();
    }
    let mode = match a[1].as_str() {
        "v1" => KeyMode::V1,
        "d2" => KeyMode::D2,
        "d2n" => KeyMode::D2N,
        "d2g" => KeyMode::D2G,
        "d2w" => KeyMode::D2W,
        m => {
            eprintln!("unknown key mode {m} (v1, d2, d2n, d2g or d2w)");
            std::process::exit(2);
        }
    };
    let repeats: usize = a.get(6).map(|r| r.parse().unwrap()).unwrap_or(3);
    let t = Instant::now();
    let cache = std::env::var_os("PREP_CACHE").map(std::path::PathBuf::from);
    let v = SuiteVerifier::load_cached(std::path::Path::new(&a[2]), &a[3], mode, cache.as_deref()).expect("suite keys");
    let load_s = t.elapsed().as_secs_f64();
    let input = std::fs::read(&a[4]).expect("input");
    let fields = parse_transport_input(&input).expect("input");
    let shape = fields.shape();
    let proof = std::fs::read(&a[5]).expect("proof");
    let t = Instant::now();
    if std::env::var("BUILD_ALL").as_deref() == Ok("1") {
        v.build_all().expect("every shape builds");
        eprintln!("build_all: {:.3} s, {}", t.elapsed().as_secs_f64(), memory());
    }
    let t = Instant::now();
    v.verify(&fields.statement, &proof, &fields.context).expect("the proof verifies");
    let first_s = t.elapsed().as_secs_f64();
    let mut times = vec![];
    for _ in 0..repeats {
        let t = Instant::now();
        v.verify(&fields.statement, &proof, &fields.context).expect("the proof verifies");
        times.push(t.elapsed().as_secs_f64());
    }
    times.sort_by(f64::total_cmp);
    eprintln!("after: {}", memory());
    let threads = std::env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "all".into());
    println!(
        "{{\"params_id\":\"{PARAMS_ID}\",\"shape\":\"{}x{}\",\"proof_bytes\":{},\"threads\":\"{threads}\",\"key_load_s\":{load_s:.3},\"first_s\":{first_s:.3},\"verify_min_s\":{:.3},\"verify_median_s\":{:.3},\"repeats\":{repeats}}}",
        shape.n_in,
        shape.n_out,
        proof.len(),
        times[0],
        times[times.len() / 2]
    );
}

/// VmRSS, RssAnon and RssFile of this process (Linux).
fn memory() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status.lines().filter(|l| l.starts_with("VmRSS") || l.starts_with("RssAnon") || l.starts_with("RssFile")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join(", ")
}
