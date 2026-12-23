//! Suite PA2-D2-PQZK only: the keys this build generates are the launch keys.
//!
//! `Z0_LAUNCH_KEYS` is the launch key directory (manifest pinned below, as the node pins it).
//! Every stored key decodes, re-encodes to its bytes and its pre-hash recomputes; the keys of
//! the shapes in `Z0_LAUNCH_SHAPES` (default `1x2`) are generated again and must equal the
//! stored ones byte for byte.
//!
//!   Z0_LAUNCH_KEYS=<dir> cargo test --release --offline --manifest-path pqzk/Cargo.toml \
//!     --test launch_keys -- --ignored --nocapture
#![cfg(feature = "pqzk")]

#[path = "common/fixture.rs"]
mod fixture;

use openvm_stark_backend::{keygen::compute_vk_pre_hash, StarkEngine};
use payment_air::{
    payment::{build_payment, KeyMode},
    suite::{decode_vk, encode_vk, read_suite_manifest, sha3_hex},
    PARAMS_ID,
};

/// SHA3-512 of the PA2-MAIN manifest of main (note version 3, maturity 20,160).
const PA2_MAIN_MANIFEST: &str = "cfd0fffd44e4d2f136d1d36201a1200897271910459dccfad99b6615a25bd8836b605fa63c55a5dc7a9d7809f0c933033102426b1f251b49af09331e66eb8b30";

#[test]
#[ignore]
fn launch_keys_are_unchanged() {
    let Ok(dir) = std::env::var("Z0_LAUNCH_KEYS") else {
        eprintln!("Z0_LAUNCH_KEYS not set: skipped");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    assert_eq!(PARAMS_ID, "fork-pq128-zk-m5pre-k2-list4");
    let manifest = read_suite_manifest(&dir, PA2_MAIN_MANIFEST).expect("pinned launch manifest");
    assert_eq!((manifest.maturity, manifest.note_version), (20_160, 3));
    let engine = payment_air::engine(20);
    for (shape, digest, name) in &manifest.entries {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(&sha3_hex(&bytes), digest, "{name}");
        let vk = decode_vk(&bytes).expect("launch key decodes");
        assert_eq!(encode_vk(&vk), bytes, "{name} re-encodes to its bytes");
        assert_eq!(compute_vk_pre_hash(engine.config(), &vk.inner), vk.pre_hash, "{name} pre-hash");
        eprintln!("{}x{}: stored key checked", shape.n_in, shape.n_out);
    }
    let shapes = std::env::var("Z0_LAUNCH_SHAPES").unwrap_or_else(|_| "1x2".into());
    for s in shapes.split(',') {
        let (i, o) = s.split_once('x').expect("shape like 1x2");
        let (n_in, n_out): (usize, usize) = (i.parse().unwrap(), o.parse().unwrap());
        let (_, digest, name) = manifest
            .entries
            .iter()
            .find(|(sh, _, _)| (sh.n_in, sh.n_out) == (n_in, n_out))
            .expect("shape in the launch manifest");
        // As `export_keys d2 <dir> --maturity 20160 --note 3`.
        let keys = fixture::Keys::generate(n_in, n_out);
        let opts = fixture::Opts { reward: false, fee: 1, multi_asset: false, skew: 0 };
        let fx = fixture::build_v(&keys, 7, true, opts, 10_080, fixture::PARENT, 3);
        let built = build_payment(&fx.fields, &fx.fields.context, KeyMode::D2).expect("setup build");
        let (_, vk) = payment_air::keygen(&engine, &built.airs);
        assert_eq!(&sha3_hex(&encode_vk(&vk)), digest, "{name} generated again");
        eprintln!("{n_in}x{n_out}: generated key equals the launch key");
    }
}
