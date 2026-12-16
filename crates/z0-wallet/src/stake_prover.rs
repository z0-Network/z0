//! Stake proofs through the external OpenVM prover (staking phase P2).
//!
//! The wallet still builds and checks the P1 private prover transport (bond creation, bond
//! exit, attestation + claim) for every verifier. What it SUBMITS depends on the node's stake
//! verifier (`getstakinginfo.verifier`):
//!
//! * `openvm`: the transport is the private input of the pinned bond guest (creation, exit) or
//!   stake guest (attestation + claim); `z0-openvm-prover` runs it like a payment proof
//!   ([`crate::prover::prove`]: private work directory, input wiped afterwards) and the wallet
//!   submits `app.proof`. The bond opening, the stake secret `k`, the keys and paths stay on
//!   this machine. These proofs are NOT zero-knowledge yet (OpenVM v2.1.0, the same engine as
//!   payments), and are below z0's PQ128 target.
//! * `dev-native` (older nodes report nothing): the transport itself is submitted, which
//!   REVEALS the witness to every node (DEV only).
//!
//! Cost (measured): one attestation proof is about as
//! expensive as a 1-input payment, every epoch, per bond.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use zeroize::Zeroizing;

use crate::prover::{prove, ProveProgress, ProverConfig};
use crate::stake::StakingInfo;
use crate::WalletError;

/// Which pinned stake program proves a transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakeProgram {
    /// `guest-bond`: bond creation and bond exit.
    Bond,
    /// `guest-stake`: attestation + claim.
    Stake,
}

/// The external prover and the two pinned stake guests (`z0-wallet stake --bond-vmexe ...`), or
/// the stake-air prover of a stake suite >= 2 (`sa2`, [`crate::sa2_prover`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakeProver {
    pub bond: ProverConfig,
    pub stake: ProverConfig,
    /// Prove every stake transaction for this stake-air suite instead (the OpenVM paths are then
    /// unused). The transactions carry `proof_suite = sa2.suite`.
    pub sa2: Option<crate::sa2_prover::Sa2Config>,
    /// The machine's prover slot ([`crate::prover_slot`]): taken before a stake witness is built
    /// and held while proving. The default is no slot.
    pub slot: crate::prover_slot::ProverSlot,
}

impl StakeProver {
    /// Both guests use the same VM config (`openvm.toml`) as the payment guest.
    pub fn new(prover: PathBuf, openvm_toml: PathBuf, bond_vmexe: PathBuf, stake_vmexe: PathBuf) -> Self {
        Self {
            bond: ProverConfig::new(prover.clone(), openvm_toml.clone(), bond_vmexe),
            stake: ProverConfig::new(prover, openvm_toml, stake_vmexe),
            sa2: None,
            slot: Default::default(),
        }
    }

    /// The stake-air prover of stake suite `sa2.suite` (`sa2-prover`, CPU).
    pub fn sa2(sa2: crate::sa2_prover::Sa2Config) -> Self {
        Self { bond: ProverConfig::default(), stake: ProverConfig::default(), sa2: Some(sa2), slot: Default::default() }
    }

    /// Take `slot` before building a stake witness (see [`crate::prover_slot`]).
    pub fn with_slot(mut self, slot: crate::prover_slot::ProverSlot) -> Self {
        self.slot = slot;
        self
    }

    /// Run the prover at normal priority (`None`) or under `nice -n <n>`.
    pub fn with_nice(mut self, nice: Option<i32>) -> Self {
        self.bond.nice = nice;
        self.stake.nice = nice;
        if let Some(s) = &mut self.sa2 {
            s.nice = nice;
        }
        self
    }

    pub fn check(&self) -> Result<(), WalletError> {
        if let Some(s) = &self.sa2 {
            return s.check();
        }
        self.bond.check()?;
        self.stake.check()
    }

    /// The stake proof suite this prover's transactions carry.
    pub fn proof_suite(&self) -> u16 {
        self.sa2.as_ref().map_or(z0_ledger::DEFAULT_STAKE_PROOF_SUITE, |s| s.suite)
    }

    pub fn config(&self, program: StakeProgram) -> &ProverConfig {
        match program {
            StakeProgram::Bond => &self.bond,
            StakeProgram::Stake => &self.stake,
        }
    }
}

/// Whether the node wants OpenVM stake proofs (and so needs a [`StakeProver`]).
pub fn needs_prover(info: &StakingInfo) -> bool {
    info.enabled && !info.dev_native
}

/// Refuse early (before any signing) when the node needs OpenVM proofs and none is configured.
/// An sa2 prover is always checked (its suite is the wallet's choice, checked against the node
/// with [`crate::sa2_prover::check_stake_suite`]).
pub fn require_prover(info: &StakingInfo, prover: Option<&StakeProver>) -> Result<(), WalletError> {
    if let Some(p) = prover.filter(|p| p.sa2.is_some()) {
        return p.check();
    }
    if needs_prover(info) {
        match prover {
            Some(p) => p.check()?,
            None => {
                return Err(WalletError::Format(
                    "the node verifies OpenVM stake proofs: configure the stake prover (--prover, --openvm-toml, --bond-vmexe, --stake-vmexe or Z0_PROVER, Z0_OPENVM_TOML, Z0_BOND_VMEXE, Z0_STAKE_VMEXE)".into(),
                ))
            }
        }
    }
    Ok(())
}

/// The prover's stdin file for a transport (`{"input":["0x01<hex>"]}`). SECRET.
pub fn prover_input(transport: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut s = Zeroizing::new(String::with_capacity(16 + 2 * transport.len()));
    s.push_str("{\"input\":[\"0x01");
    s.push_str(&hex::encode(transport));
    s.push_str("\"]}");
    Zeroizing::new(s.as_bytes().to_vec())
}

/// What to submit as the "proof" of a checked dev `transport`: an OpenVM proof of `program` when
/// the node verifies OpenVM stake proofs, the transport itself for a dev-native node.
pub fn stake_proof(
    info: &StakingInfo,
    prover: Option<&StakeProver>,
    program: StakeProgram,
    transport: &[u8],
    progress: &mut dyn FnMut(&ProveProgress),
    cancel: &AtomicBool,
) -> Result<Vec<u8>, WalletError> {
    stake_proof_suite(info, prover, program, transport, None, progress, cancel).map(|(proof, _)| proof)
}

/// As [`stake_proof`], returning the proof and the stake proof suite it is for (the transaction's
/// `proof_suite`). With an sa2 prover the proof is a stake-air proof of `sa2.suite`; `duty` is the
/// attestation duty the ledger expects (a session-key registration: `session_key_duty_id(q)`;
/// `None`: the checkpoint duty, or a bond transaction). The OpenVM guests and the dev-native
/// transport are suite 1 (their duty is carried by the statement).
pub fn stake_proof_suite(
    info: &StakingInfo,
    prover: Option<&StakeProver>,
    program: StakeProgram,
    transport: &[u8],
    duty: Option<&[u8; 32]>,
    progress: &mut dyn FnMut(&ProveProgress),
    cancel: &AtomicBool,
) -> Result<(Vec<u8>, u16), WalletError> {
    if let Some(s) = prover.and_then(|p| p.sa2.as_ref()) {
        let proof = crate::sa2_prover::prove_sa2(s, transport, duty, progress, cancel)?;
        return Ok((proof, s.suite));
    }
    let suite = z0_ledger::DEFAULT_STAKE_PROOF_SUITE;
    if !needs_prover(info) {
        return Ok((transport.to_vec(), suite));
    }
    require_prover(info, prover)?;
    let cfg = prover.expect("checked").config(program);
    Ok((prove(cfg, &prover_input(transport), progress, cancel)?.proof, suite))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_native_nodes_get_the_transport_and_openvm_nodes_need_a_prover() {
        let dev_net = StakingInfo { enabled: true, dev_native: true, ..Default::default() };
        let no = AtomicBool::new(false);
        assert_eq!(stake_proof(&dev_net, None, StakeProgram::Stake, b"t", &mut |_| {}, &no).unwrap(), b"t");
        let openvm = StakingInfo { enabled: true, dev_native: false, ..Default::default() };
        let e = stake_proof(&openvm, None, StakeProgram::Bond, b"t", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("OpenVM stake proofs"), "{e}");
        let missing = StakeProver::new("/nonexistent/p".into(), "/nonexistent/t".into(), "/nonexistent/b".into(), "/nonexistent/s".into());
        assert!(require_prover(&openvm, Some(&missing)).is_err());
        assert!(require_prover(&dev_net, None).is_ok());
        assert_eq!(&*prover_input(&[0xAB, 0x01]), b"{\"input\":[\"0x01ab01\"]}");
    }

    /// A fake prover script stands in for z0-openvm-prover: the right guest is used per program
    /// and app.proof is what gets submitted.
    #[cfg(unix)]
    #[test]
    fn runs_the_guest_of_each_program() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-wallet-stake-prover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let file = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        // $2 = vmexe, $3 = input.json, $6 = out dir: app.proof = "<guest name>:<input>".
        let script = file("p.sh", "#!/bin/sh\nmkdir -p \"$6\" && { cat \"$2\"; printf :; cat \"$3\"; } > \"$6/app.proof\"\n");
        let (toml, bond, stake) = (file("t", ""), file("b", "bond"), file("s", "stake"));
        let p = StakeProver::new(script, toml, bond, stake).with_nice(None);
        let info = StakingInfo { enabled: true, dev_native: false, ..Default::default() };
        let no = AtomicBool::new(false);
        let out = stake_proof(&info, Some(&p), StakeProgram::Stake, &[1, 2], &mut |_| {}, &no).unwrap();
        assert_eq!(out, b"stake:{\"input\":[\"0x010102\"]}");
        let out = stake_proof(&info, Some(&p), StakeProgram::Bond, &[3], &mut |_| {}, &no).unwrap();
        assert_eq!(out, b"bond:{\"input\":[\"0x0103\"]}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
