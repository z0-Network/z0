//! A payment proven with fixed zero-knowledge randomness under the pinned fork keys
//! (`pa2-d2g-pqzk`, 1x2, maturity 20,160, note version 3). The proof has the recorded bytes and
//! verifies through the suite verifier, so prover work that keeps the proof format is checked
//! against the proofs of the previous prover byte for byte.
//!
//! `Z0_PA2_D2G_KEYS` is the key package directory (PA2-MAIN-D2G or a package holding its 1x2
//! key); the proving-key cache goes to a temporary directory.
//!
//!   Z0_PA2_D2G_KEYS=<dir> cargo test --release --offline --manifest-path pqzk/Cargo.toml \
//!     --test pinned_proof -- --ignored --nocapture
#![cfg(feature = "pqzk")]

use payment_air::{
    payment::{parse_transport_input, KeyMode},
    prover::Prover,
    suite::{sha3_hex, SuiteVerifier, MANIFEST},
};
use sha3::Digest;

/// Manifest line digest of the 1x2 key of PA2-MAIN-D2G.
const VK_1X2: &str = "4fd692374fd9c5470adaf855631b957931ab43e40799ee18c3a1150fa03408aeae5f49ce82c706613d46f089a33815e4467a45b905225f90d785be6e1335982c";
/// SHA3-256 of the proof of `fixtures/payment_1x2.bin` with mask seed 7.
const PROOF_SHA3_256: &str = "cbba49117e94a5db2fa919ec71f0767311cb9a57ea17cc9c1b6eb441d454bd2d";

#[test]
#[ignore]
fn a_seeded_payment_proof_keeps_its_bytes_under_the_pinned_key() {
    let Ok(dir) = std::env::var("Z0_PA2_D2G_KEYS") else {
        eprintln!("Z0_PA2_D2G_KEYS not set: skipped");
        return;
    };
    let keys = std::path::PathBuf::from(dir);
    let manifest = std::fs::read(keys.join(MANIFEST)).expect("manifest");
    let pin = sha3_hex(&manifest);
    assert!(String::from_utf8_lossy(&manifest).lines().any(|l| l.starts_with("1 2 ") && l.contains(VK_1X2)), "the package holds the pinned 1x2 key");
    let cache = std::env::temp_dir().join(format!("pa2-pinned-proof-{}", std::process::id()));
    let prover = Prover { keys: keys.clone(), manifest_sha3_512: pin.clone(), mode: KeyMode::D2G, cache: cache.clone() };

    let input = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/payment_1x2.bin")).expect("fixture");
    let fields = parse_transport_input(&input).expect("fixture parses");
    openvm_stark_backend::zk::protocol::test_hooks::set_mask_seed(Some(7));
    let proof = prover.prove(&input, &fields.context, &mut |_| {}).expect("proves");
    openvm_stark_backend::zk::protocol::test_hooks::set_mask_seed(None);
    std::fs::remove_dir_all(&cache).ok();

    let digest: String = sha3::Sha3_256::digest(&proof).iter().map(|b| format!("{b:02x}")).collect();
    eprintln!("1x2 proof: {} bytes, sha3-256 {digest}", proof.len());
    let suite = SuiteVerifier::load(&keys, &pin, KeyMode::D2G).expect("suite loads");
    suite.verify(&fields.statement, &proof, &fields.context).expect("the proof verifies under the pinned key");
    assert_eq!(digest, PROOF_SHA3_256, "proof bytes");
}
