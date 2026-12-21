//! State commitments (`commitment`) and the block history (`history`): what each height
//! commits to, through archives, snapshots and reorganizations.

use super::*;
use std::path::PathBuf;

const FROM: u64 = 50;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0-ledger-commit-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn committing() -> Ledger {
    let mut l = ledger();
    l.set_state_commitments(FROM).unwrap();
    l
}

fn body(h: u64) -> BlockBody {
    let mut c = [0xC1; 64];
    c[..8].copy_from_slice(&h.to_be_bytes());
    block(h, &[c], vec![])
}

fn grow(ls: &mut [&mut Ledger], to: u64) {
    for h in ls[0].tip_height() + 1..=to {
        let b = body(h);
        for l in ls.iter_mut() {
            l.accept_block(l.tip_id(), b.clone()).unwrap();
            if h > 5 {
                l.finalize(h - 5).unwrap();
            }
        }
    }
}

#[test]
fn each_height_commits_to_the_state_after_its_parent() {
    let mut l = committing();
    grow(&mut [&mut l], 80);
    for h in 1..FROM {
        assert_eq!(l.commit_at(h), None);
    }
    for h in FROM..=80 {
        let parent = l.chain_state(h - 1).unwrap();
        assert_eq!((parent.height, Some(parent.id)), (h - 1, l.block_at(h - 1)));
        assert_eq!(l.commit_at(h), Some(parent.commitment(&CHAIN)));
        assert_eq!(parent.history_root, l.history_root(h).unwrap());
        assert_eq!(parent.anchor_height, h - 1, "depth 0: the parent itself");
    }
    assert_eq!(l.commit_at(81), None);
    assert_eq!(l.state_commitment_after(&l.tip_id()), Some(l.chain_state(80).unwrap().commitment(&CHAIN)));
    // Every block proves to the newest committed history root.
    let root = l.chain_state(79).unwrap().history_root;
    for h in [0, 1, 31, 49, 79] {
        assert_eq!(l.history_proof(h, 80).unwrap().root_for(&l.block_at(h).unwrap()), Some(root));
    }
    // A ledger that never commits keeps its exact state digest.
    let mut plain = ledger();
    grow(&mut [&mut plain], 80);
    assert_eq!(plain.state_digest(), l.state_digest());
    assert_eq!(plain.tip_id(), l.tip_id());
}

#[test]
fn an_archived_ledger_commits_like_one_in_memory() {
    let d = dir("archive");
    let mut a = committing();
    a.set_archive(&d).unwrap();
    let mut plain = committing();
    grow(&mut [&mut plain, &mut a], 400);
    assert!(a.archive_base() > 250, "base {}", a.archive_base());
    for h in 0..=400 {
        assert_eq!(a.commit_at(h), plain.commit_at(h), "height {h}");
    }
    for leaves in [1, 2, 63, 64, 65, 300, 401] {
        assert_eq!(a.history_root(leaves), plain.history_root(leaves), "{leaves} leaves");
    }
    let root = a.history_root(401).unwrap();
    for h in [0, 7, 255, 299, 400] {
        let p = a.history_proof(h, 401).unwrap();
        assert_eq!(p, plain.history_proof(h, 401).unwrap());
        assert_eq!(p.root_for(&a.block_at(h).unwrap()), Some(root));
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn snapshots_keep_the_commitments_and_rebuild_the_history() {
    let d = dir("snap");
    let mut a = committing();
    a.set_archive(&d).unwrap();
    let mut plain = committing();
    grow(&mut [&mut plain, &mut a], 300);
    a.sync_archive().unwrap();
    let snap = a.snapshot().unwrap();
    drop(a);
    let restored = |d: &PathBuf| {
        let mut b = committing();
        b.restore(&snap, d, |_| true).unwrap();
        grow(&mut [&mut b], 360);
        b
    };
    grow(&mut [&mut plain], 360);
    let check = |b: &Ledger| {
        for h in 0..=360 {
            assert_eq!(b.commit_at(h), plain.commit_at(h), "height {h}");
        }
        assert_eq!(b.history_root(361), plain.history_root(361));
        assert_eq!(b.history_proof(3, 361), plain.history_proof(3, 361));
        assert_eq!(b.state_commitment_after(&b.tip_id()), plain.state_commitment_after(&plain.tip_id()));
    };
    check(&restored(&d));
    // An archive without the history column (written before it existed) is rebuilt from the
    // archived block ids.
    let d2 = dir("snap-rebuilt");
    std::fs::create_dir_all(&d2).unwrap();
    for f in std::fs::read_dir(&d).unwrap() {
        let p = f.unwrap().path();
        if p.file_name().unwrap() != "history.col" {
            std::fs::copy(&p, d2.join(p.file_name().unwrap())).unwrap();
        }
    }
    check(&restored(&d2));
    // A snapshot cut short in its commitments is refused.
    let mut b = committing();
    assert!(b.restore(&snap[..snap.len() - 8], &d, |_| true).is_err());
    assert_eq!(b.tip_height(), 0);
    let _ = std::fs::remove_dir_all(d);
    let _ = std::fs::remove_dir_all(d2);
}

#[test]
fn a_branch_commits_to_its_own_states_and_is_learned_on_trial() {
    let mut l = ledger();
    l.set_state_commitments(2).unwrap();
    let mut tip = l.genesis_id();
    for h in 1..=6 {
        tip = l.accept_block(tip, body(h)).unwrap().0;
    }
    let fork = l.block_at(3).unwrap();
    // The same branch built directly, for reference.
    let mut other = ledger();
    other.set_state_commitments(2).unwrap();
    let mut t = other.genesis_id();
    for h in 1..=3 {
        t = other.accept_block(t, body(h)).unwrap().0;
    }
    let mut branch = vec![];
    let mut parent = fork;
    for h in 4..=8 {
        let b = block(100 + h, &[[0xD0 + h as u8; 64]], vec![]);
        let (id, how) = l.accept_block(parent, b.clone()).unwrap();
        assert_eq!(how, Accepted::StoredSideBranch);
        assert_eq!(other.accept_block(t, b).unwrap().0, id);
        t = id;
        parent = id;
        branch.push(id);
    }
    // A side block on an active parent is held to the commitment of that parent.
    assert_eq!(l.state_commitment_after(&fork), l.commit_at(4));
    // One whose parent never connected is learned on trial; the tip does not move.
    assert_eq!(l.state_commitment_after(&branch[2]), None);
    let digest = l.state_digest();
    let learned = l.state_commitment_by_trial(&branch[2]).unwrap();
    assert_eq!((l.tip_id(), l.state_digest()), (tip, digest));
    assert_eq!(Some(learned), other.commit_at(7));
    assert_eq!(l.state_commitment_after(&branch[1]), other.commit_at(6), "kept from the trial");
    // After a reorganization the commitments and the history are the branch's own.
    l.reorganize_to(branch[4]).unwrap();
    for h in 0..=8 {
        assert_eq!(l.commit_at(h), other.commit_at(h), "height {h}");
    }
    assert_eq!(l.history_root(9), other.history_root(9));
    assert!(l.state_commitment_after(&tip).is_some(), "kept from when it was the tip");
    l.reorganize_to(tip).unwrap();
    assert_eq!(l.state_commitment_after(&branch[4]), other.state_commitment_after(&branch[4]));
    assert_eq!(l.history_root(7).unwrap(), l.chain_state(6).unwrap().history_root);
}

#[test]
fn a_trial_that_cannot_go_back_stops_the_ledger() {
    let mut l = ledger();
    l.set_state_commitments(2).unwrap();
    let mut tip = l.genesis_id();
    for h in 1..=6 {
        tip = l.accept_block(tip, body(h)).unwrap().0;
    }
    let mut parent = l.block_at(3).unwrap();
    let mut branch = vec![];
    for h in 4..=7 {
        parent = l.accept_block(parent, block(200 + h, &[[0xE0 + h as u8; 64]], vec![])).unwrap().0;
        branch.push(parent);
    }
    // One failure on the way back is retried.
    let digest = l.state_digest();
    l.fail_way_back = 1;
    l.state_commitment_by_trial(&branch[1]).unwrap();
    assert_eq!((l.tip_id(), l.state_digest(), l.is_stranded()), (tip, digest, false));
    // A second one leaves the ledger refusing everything instead of carrying on off its branch.
    l.fail_way_back = 2;
    assert!(matches!(l.state_commitment_by_trial(&branch[3]), Err(LedgerError::Internal(_))));
    assert!(l.is_stranded());
    assert!(matches!(l.accept_block(l.tip_id(), body(8)), Err(LedgerError::Internal(_))));
    assert!(matches!(l.reorganize_to(tip), Err(LedgerError::Internal(_))));
    assert!(matches!(l.finalize(1), Err(LedgerError::Internal(_))));
}
