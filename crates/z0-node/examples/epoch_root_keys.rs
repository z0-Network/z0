//! Builds the epoch root keys of one payment shape and writes them as a root key package
//! (`epoch_verifier`): the leaf, node and root circuits of every depth up to the one asked for,
//! from one sample payment proof of the shape (`vk.postcard`, the payment key, and `proof.bin`,
//! the whole proof, as tests/epoch_root_mainnet.rs writes them). Prints the manifest pin.
//!
//!   cargo run --release -p z0-node --features pqzk --example epoch_root_keys -- \
//!     <sample dir> <suite> <payment suite manifest sha3-512> <n_in>x<n_out> <max depth> <out dir>
//!
//! Keys depend on the shape only. One leaf and one node per depth are proved (minutes each, up
//! to about 5 GB); `RAYON_NUM_THREADS` sets the threads.

use std::path::PathBuf;

use openvm_stark_backend::codec::Decode;
use openvm_stark_backend::proof::Proof;
use payment_air_zk::payment::Shape;
use z0_node::epoch_verifier::{self, Package, SuiteKeys, TreeParams};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 6 {
        eprintln!("usage: epoch_root_keys <sample dir> <suite> <payment suite manifest sha3-512> <n_in>x<n_out> <max depth> <out dir>");
        std::process::exit(2);
    }
    let fail = |what: &str| -> ! {
        eprintln!("epoch_root_keys: {what}");
        std::process::exit(1)
    };
    let sample = PathBuf::from(&args[0]);
    let suite: u16 = args[1].parse().unwrap_or_else(|_| fail("suite"));
    let leaf_key: [u8; 64] = hex::decode(args[2].trim()).ok().and_then(|b| b.try_into().ok()).unwrap_or_else(|| fail("manifest digest"));
    let shape = args[3]
        .split_once('x')
        .and_then(|(a, b)| Shape::new(a.parse().ok()?, b.parse().ok()?))
        .unwrap_or_else(|| fail("shape"));
    let max_depth: usize = args[4].parse().unwrap_or_else(|_| fail("max depth"));
    let out = PathBuf::from(&args[5]);

    let vk = std::fs::read(sample.join("vk.postcard")).map_err(|e| e.to_string()).and_then(|b| payment_air_zk::suite::decode_vk(&b));
    let vk = vk.unwrap_or_else(|e| fail(&format!("vk.postcard: {e}")));
    let proof = std::fs::read(sample.join("proof.bin")).map_err(|e| e.to_string()).and_then(|b| Proof::decode_from_bytes(&b).map_err(|e| e.to_string()));
    let proof = proof.unwrap_or_else(|e| fail(&format!("proof.bin: {e}")));

    let tp = TreeParams::EPOCH;
    let t = std::time::Instant::now();
    let keys = epoch_verifier::root_keys(&tp, &vk, proof, max_depth);
    let package = Package { fan_in: tp.fan_in, suites: vec![SuiteKeys { suite, leaf_key, shapes: vec![(shape, keys)] }] };
    let pin = epoch_verifier::write_package(&out, &package).unwrap_or_else(|e| fail(&e));
    eprintln!("root keys of depths 0..={max_depth} in {:.0} s", t.elapsed().as_secs_f64());
    println!("{pin}");
}
