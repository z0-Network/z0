//! Export a suite key directory (DESIGN 15): one verifying key per shape and the manifest.
//! Usage: export_keys <v1|d2|d2n|d2g|d2w> <out dir> [--maturity <blocks>] [--note <2|3>] <n_in>x<n_out>[@<h>|@l<i>] [...]
//! (prints SHA3-512 of the manifest). `@<h>` sets the stacked height of the mode's preset, `@l<i>`
//! takes the mode's listed parameter set `i`. The maturity (default `SUITE_MATURITY`: 10,080 for
//! the build, 20,160 for `pqzk`) is the suite's, fixed here: a `maturity` line heads the manifest unless it is
//! the 10,080. `--note 3` exports the keys of the note version 3 programs (418-byte openings with
//! the subaddress tag); a `note 3` line then follows the maturity line.
#[path = "../tests/common/fixture.rs"]
mod fixture;

use openvm_stark_backend::StarkEngine;
use payment_air::{
    payment::{build_payment, KeyMode},
    suite::{encode_vk, maturity_line, note_line, sha3_hex, MANIFEST},
};

fn main() {
    let a: Vec<String> = std::env::args().collect();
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
    let dir = std::path::PathBuf::from(&a[2]);
    std::fs::create_dir_all(&dir).unwrap();
    let mut shapes: Vec<&String> = a[3..].iter().collect();
    let mut maturity = payment_air::SUITE_MATURITY;
    if let Some(k) = shapes.iter().position(|s| *s == "--maturity") {
        maturity = shapes.get(k + 1).expect("--maturity <blocks>").parse().expect("--maturity <blocks>");
        shapes.drain(k..k + 2);
    }
    let mut note = 2u16;
    if let Some(k) = shapes.iter().position(|s| *s == "--note") {
        note = shapes.get(k + 1).expect("--note <2|3>").parse().expect("--note <2|3>");
        assert!(note == 2 || note == 3, "--note <2|3>");
        shapes.drain(k..k + 2);
    }
    let mut manifest = maturity_line(maturity).unwrap_or_default();
    manifest.push_str(&note_line(note).unwrap_or_default());
    for s in shapes {
        let (s, params) = match s.split_once('@') {
            Some((s, l)) if l.starts_with('l') => {
                let i: usize = l[1..].parse().expect("shape like 2x2@l0");
                (s, payment_air::listed_params(mode).get(i).cloned().expect("no listed parameter set with that index"))
            }
            Some((s, h)) => (s, height_params(mode, h.parse().expect("shape like 2x2@19"))),
            None => (s.as_str(), height_params(mode, 20)),
        };
        let (i, o) = s.split_once(char::from(120)).expect("shape like 2x2");
        let (n_in, n_out): (usize, usize) = (i.parse().unwrap(), o.parse().unwrap());
        let keys = fixture::Keys::generate(n_in, n_out);
        let opts = fixture::Opts { reward: false, fee: 1, multi_asset: false, skew: 0 };
        let fx = fixture::build_v(&keys, 7, mode.d2(), opts, 10_080, fixture::PARENT, note);
        let built = build_payment(&fx.fields, &fx.fields.context, mode).expect("setup build");
        let (_, vk) = payment_air::keygen(&payment_air::Engine::new(params), &built.airs);
        let bytes = encode_vk(&vk);
        let name = format!("vk_{}x{}.bin", n_in, n_out);
        std::fs::write(dir.join(&name), &bytes).unwrap();
        manifest.push_str(&format!("{n_in} {n_out} {} {name}\n", sha3_hex(&bytes)));
        eprintln!("{n_in}x{n_out}: {} bytes", bytes.len());
    }
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    println!("{}", sha3_hex(manifest.as_bytes()));
}

fn height_params(mode: KeyMode, h: usize) -> openvm_stark_backend::SystemParams {
    assert!(payment_air::STACKED_HEIGHTS.contains(&h), "stacked height {h} is outside {:?}", payment_air::STACKED_HEIGHTS);
    payment_air::params_for(mode, h)
}
