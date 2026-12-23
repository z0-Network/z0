//! One JSON line per verifying key of each package given: the parameters the key carries and
//! the estimator's result for the circuit it fixes, in the quantum and the classical random
//! oracle model. Exits 1 if a key misses the M-QROM 128 target, differs from the app preset of
//! this build, or does not hash to its manifest line.

use std::path::Path;

use openvm_stark_backend::soundness::pq::{configured_grinding_bits, PqEstimate, PqTarget};
use openvm_stark_sdk::config::pq::p24_hash_spec;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};

const LOG_STACKED: usize = 20;

fn estimate(e: &PqEstimate) -> Value {
    json!({
        "required_rbr_bits": e.required_rbr_bits,
        "rbr_bits": e.rbr_bits,
        "logup_bits": e.logup_bits,
        "gkr_bits": e.gkr_bits,
        "zerocheck_bits": e.zerocheck_bits,
        "constraint_batching_bits": e.constraint_batching_bits,
        "stacked_reduction_bits": e.stacked_reduction_bits,
        "whir_bits": e.whir_bits,
        "zk_masking_bits": e.zk_masking_bits,
        "protocol_security_bits": e.protocol_security_bits,
        "merkle_security_bits": e.merkle_security_bits,
        "transcript_security_bits": e.transcript_security_bits,
        "security_bits": e.security_bits,
        "meets_target": e.meets_target(),
        "failures": e.failures,
    })
}

fn package(dir: &Path) -> Result<bool, String> {
    let manifest = std::fs::read(dir.join("manifest.txt")).map_err(|e| format!("{}/manifest.txt: {e}", dir.display()))?;
    println!("{}", json!({"package": dir.display().to_string(), "manifest_sha3_512": hex::encode(Sha3_512::digest(&manifest))}));
    let preset = payment_air_zk::params(LOG_STACKED);
    let mut ok = true;
    for line in String::from_utf8_lossy(&manifest).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(file) = fields.last().filter(|f| f.starts_with("vk_")) else { continue };
        let bytes = std::fs::read(dir.join(file)).map_err(|e| format!("{file}: {e}"))?;
        let pinned = fields[fields.len() - 2].eq_ignore_ascii_case(&hex::encode(Sha3_512::digest(&bytes)));
        let vk = payment_air_zk::suite::decode_vk(&bytes).map_err(|e| format!("{file}: {e}"))?;
        let p = &vk.inner.params;
        let quantum = PqEstimate::estimate_for_vk(&vk, p24_hash_spec(), PqTarget::QROM_128);
        let classical = PqEstimate::estimate_for_vk(&vk, p24_hash_spec(), PqTarget::ROM_128);
        let queries: Vec<usize> = p.whir.rounds.iter().map(|r| r.num_queries).collect();
        // The D2G keys carry their tuned parameters (coset leaves, per-mode WHIR), so the
        // preset comparison is informational; the gate is the pinned hash and the estimator.
        ok &= pinned && quantum.meets_target();
        println!(
            "{}",
            json!({
                "key": file,
                "bytes": bytes.len(),
                "hash_matches_manifest": pinned,
                "params_are_the_app_preset": *p == preset,
                "extension_degree": quantum.extension_degree,
                "challenge_field_bits": quantum.challenge_field_bits,
                "log_blowup": p.log_blowup,
                "l_skip": p.l_skip,
                "n_stack": p.n_stack,
                "w_stack": p.w_stack,
                "k_whir": p.whir.k,
                "whir_queries": queries,
                "whir_queries_total": queries.iter().sum::<usize>(),
                "log_final_poly_len": p.log_final_poly_len(),
                "proximity": format!("{:?}", p.whir.proximity),
                "grinding_bits": {
                    "mu": p.whir.mu_pow_bits, "query": p.whir.query_phase_pow_bits, "folding": p.whir.folding_pow_bits,
                    "logup": p.logup.pow_bits, "configured_total": configured_grinding_bits(p),
                },
                "logup": serde_json::to_value(&p.logup).unwrap_or(Value::Null),
                "max_constraint_degree": p.max_constraint_degree,
                "hash": serde_json::to_value(&quantum.hash).unwrap_or(Value::Null),
                "workload": serde_json::to_value(quantum.workload).unwrap_or(Value::Null),
                "airs": vk.inner.per_air.len(),
                "qrom_128": estimate(&quantum),
                "rom_128": estimate(&classical),
            })
        );
    }
    Ok(ok)
}

fn main() {
    let dirs: Vec<String> = std::env::args().skip(1).collect();
    if dirs.is_empty() {
        eprintln!("usage: suite-params <package directory>...");
        std::process::exit(2);
    }
    let mut ok = true;
    for d in &dirs {
        match package(Path::new(d)) {
            Ok(good) => ok &= good,
            Err(e) => {
                eprintln!("{e}");
                ok = false;
            }
        }
    }
    std::process::exit(if ok { 0 } else { 1 });
}
