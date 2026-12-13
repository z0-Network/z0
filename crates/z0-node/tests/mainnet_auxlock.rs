//! Mainnet blocks under the merged-mining lock. From a copy of the mainnet block store:
//! - every AuxPoW seal from `FROM` on is put through the lock's slot rule, and only Scrypt
//!   seals that leave Dogecoin's slot occupied without declaring Dogecoin may fail it;
//! - the whole store replays with the lock scheduled past the tip, and with the lock active
//!   from the block after the last such seal.
//!
//! `Z0_MAINNET_SNAPSHOT` names a directory holding `blocks-snap.z0` (a copy of a node's
//! `blocks.z0`), `genesis-snap.json` (the main genesis) and the release's `payment-suites`
//! and `stake-suites` directories. Skipped when unset.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use z0_mining::anchor::check_slots;
use z0_mining::auxpow::{expected_chain_index, merged_mining_commitment};
use z0_mining::header::sha256d;
use z0_mining::parents::ProofFamily;
use z0_mining::registry::DOGE_AUX_CHAIN_ID;
use z0_mining::{AnchorError, AnchorProof, AuxPow, BlockSeal, ChildHeader, Seal};
use z0_node::params::AuxLockPins;
use z0_node::store::BlockStore;
use z0_node::{NetworkParams, Node};

const FROM: u64 = 4250;
const DOGE: u8 = 2;

fn snapshot() -> Option<PathBuf> {
    std::env::var_os("Z0_MAINNET_SNAPSHOT").map(PathBuf::from)
}

fn data_dir(snap: &Path, name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0-auxlock-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::copy(snap.join("blocks-snap.z0"), d.join("blocks.z0")).unwrap();
    std::fs::copy(snap.join("genesis-snap.json"), d.join("genesis.json")).unwrap();
    for kind in ["payment-suites", "stake-suites"] {
        copy_dir(&snap.join(kind), &d.join(kind));
    }
    d
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// Where Dogecoin's slot is in the seal's tree: z0's own, in an all-zero subtree of z0's
/// branch, or next to other leaves.
fn doge_slot(aux: &AuxPow) -> &'static str {
    let (_, _, nonce) = merged_mining_commitment(&aux.coinbase_tx).unwrap();
    let slot = expected_chain_index(nonce, DOGE_AUX_CHAIN_ID, aux.chain_branch.len() as u32);
    if slot == aux.chain_index {
        return "z0's";
    }
    let level = (31 - (slot ^ aux.chain_index).leading_zeros()) as usize;
    let mut zero = [0u8; 32];
    for _ in 0..level {
        zero = sha256d(&[zero, zero].concat());
    }
    if aux.chain_branch[level] == zero {
        "empty"
    } else {
        "occupied"
    }
}

fn describe(seal: &BlockSeal) -> String {
    let anchors: Vec<String> = seal
        .anchors
        .iter()
        .flat_map(|s| &s.anchors)
        .map(|a| match a {
            AnchorProof::Parent { chain } => format!("parent {chain}"),
            AnchorProof::CoChild { chain, .. } => format!("cochild {chain}"),
            AnchorProof::Vacant { chain, .. } => format!("vacant {chain}"),
        })
        .collect();
    let anchors = anchors.join(", ");
    match &seal.seal {
        Seal::AuxPow(a) => format!("sha256d [{anchors}] depth {}", a.chain_branch.len()),
        Seal::ScryptAuxPow(a) => format!("scrypt [{anchors}] depth {} doge slot {}", a.chain_branch.len(), doge_slot(a)),
        Seal::Qpow(_) => format!("qpow [{anchors}]"),
    }
}

fn replay(snap: &Path, lock_at: u64, blocks: usize, tip: u64) {
    let d = data_dir(snap, &format!("lock-{lock_at}"));
    let (node, report) = Node::open_existing_with_aux_lock(&d, AuxLockPins { height: lock_at, free_parents: false }).unwrap_or_else(|e| panic!("replay with the lock at {lock_at}: {e:?}"));
    assert_eq!(report.replayed, blocks);
    assert_eq!(node.height(), tip, "lock at {lock_at}");
    drop(node);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn mainnet_blocks_under_the_aux_lock() {
    let Some(snap) = snapshot() else {
        eprintln!("Z0_MAINNET_SNAPSHOT unset: skipped");
        return;
    };
    let d = data_dir(&snap, "read");
    let params = NetworkParams::load(&d).unwrap().expect("genesis");
    let registry = params.anchoring.as_ref().expect("anchoring").params(false).unwrap();
    let (_, blocks, truncated) = BlockStore::open(&d.join("blocks.z0")).unwrap();
    let _ = std::fs::remove_dir_all(&d);
    assert!(!truncated);

    let mut counts: BTreeMap<(String, &str), usize> = BTreeMap::new();
    let mut tip = 0;
    let mut last_refused = None;
    for b in &blocks {
        let header = ChildHeader::from_bytes(&b.header).unwrap();
        tip = tip.max(header.height);
        if header.height < FROM {
            continue;
        }
        let seal = BlockSeal::from_bytes(&b.seal).expect("stored seal");
        let anchors = seal.anchors.as_ref().map_or(&[][..], |s| &s.anchors[..]);
        let verdict = match &seal.seal {
            Seal::AuxPow(a) => check_slots(&registry, header.height, ProofFamily::Sha256dAuxPow, a, anchors),
            Seal::ScryptAuxPow(a) => check_slots(&registry, header.height, ProofFamily::ScryptAuxPow, a, anchors),
            Seal::Qpow(_) => Ok(()),
        };
        let verdict = match verdict {
            Ok(()) => "passes",
            Err(e) => {
                let declared = anchors.iter().any(|a| matches!(a, AnchorProof::CoChild { chain: DOGE, .. }));
                assert!(matches!(seal.seal, Seal::ScryptAuxPow(_)) && !declared, "height {}: {e:?}", header.height);
                assert_eq!(e, AnchorError::HiddenChild(DOGE), "height {}", header.height);
                last_refused = Some(last_refused.unwrap_or(0).max(header.height));
                "refused: Dogecoin slot undeclared"
            }
        };
        *counts.entry((describe(&seal), verdict)).or_default() += 1;
    }
    assert!(tip >= FROM, "snapshot tip {tip} below {FROM}");
    eprintln!("blocks {FROM}..={tip} ({} in the store):", blocks.len());
    for ((pattern, verdict), n) in &counts {
        eprintln!("  {n:4}  {pattern}: {verdict}");
    }

    // Before activation nothing changes; after it, the store replays under the full lock.
    replay(&snap, tip + 1, blocks.len(), tip);
    let after = last_refused.map_or(FROM, |h| h + 1);
    eprintln!("full replay with the lock active from {after}");
    if after <= tip {
        replay(&snap, after, blocks.len(), tip);
    }
}
