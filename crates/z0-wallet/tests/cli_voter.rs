//! `z0-wallet voter-pair`, `voter-unpair` and `voter-setup` need the passphrase, as a payment
//! does, and the pairing they write verifies only with this wallet's keys.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use z0_wallet::store::{MIN_KDF_M_COST_KIB, MIN_KDF_T_COST};
use z0_wallet::voter::{pairing_path, Pairing, PairingCode, VoterKey};
use z0_wallet::{KdfParams, Wallet};

const PASS: &str = "cli voter passphrase";

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0wallet-cli-voter-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn wallet_cli(wallet: &Path, pass: Option<&str>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_z0-wallet"));
    c.arg("--wallet").arg(wallet).args(args).env_remove("Z0_WALLET_PASSPHRASE");
    if let Some(p) = pass {
        c.env("Z0_WALLET_PASSPHRASE", p);
    }
    c.output().unwrap()
}

#[test]
fn voter_pairing_changes_need_the_passphrase() {
    let d = dir("pair");
    let wallet = d.join("w.json");
    // The command line refuses the test KDF: the weakest it takes.
    let kdf = KdfParams { m_cost_kib: MIN_KDF_M_COST_KIB, t_cost: MIN_KDF_T_COST, p_cost: 1 };
    Wallet::create("z0-dev", PASS.as_bytes(), kdf).unwrap().save_new(&wallet).unwrap();
    let v = VoterKey::generate().unwrap();
    let at = "203.0.113.5:39771";
    let code = PairingCode { address: at.into(), fingerprint: v.fingerprint().unwrap(), secret: Some(v.pairing(at)) }.to_string();

    for pass in [None, Some("not the passphrase")] {
        let out = wallet_cli(&wallet, pass, &["voter-pair", &code]);
        assert!(!out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        assert!(!pairing_path(&wallet).exists());
    }
    let out = wallet_cli(&wallet, Some(PASS), &["voter-pair", &code]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let mut w = Wallet::open(&wallet, PASS.as_bytes()).unwrap();
    let key = z0_wallet::stake::keystore_key(&mut w).unwrap();
    assert_eq!(Pairing::load(&wallet, &key).unwrap().map(|p| p.address), Some(at.to_string()));
    assert_eq!(Pairing::load(&wallet, &[0u8; 32]).unwrap(), None, "another key");

    let out = wallet_cli(&wallet, None, &["voter-unpair"]);
    assert!(!out.status.success() && pairing_path(&wallet).exists());
    let out = wallet_cli(&wallet, Some(PASS), &["voter-unpair"]);
    assert!(out.status.success() && !pairing_path(&wallet).exists(), "{}", String::from_utf8_lossy(&out.stderr));

    let setup = d.join("setup.json");
    let out = wallet_cli(&wallet, Some("not the passphrase"), &["voter-setup", "--address", at, setup.to_str().unwrap()]);
    assert!(!out.status.success() && !setup.exists() && !pairing_path(&wallet).exists());
    let _ = std::fs::remove_dir_all(&d);
}
