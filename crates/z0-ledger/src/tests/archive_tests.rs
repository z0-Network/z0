//! Per-height data below the reorganization horizon on disk (`archived`), and the snapshots
//! a node checkpoint holds (`checkpoint`).

use super::*;
use std::path::PathBuf;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0-ledger-archive-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn tagged(tag: u8, n: u64) -> Digest64 {
    let mut d = [tag; 64];
    d[..8].copy_from_slice(&n.to_be_bytes());
    d
}

/// Block `h` on the tip of `l`: one reward note and, every third height, a payment.
fn next_body(l: &Ledger, h: u64) -> BlockBody {
    let mut payments = vec![];
    if h % 3 == 0 {
        let anchor = l.note_root_at(l.finalized_height()).unwrap();
        payments.push(pay(l, anchor, &[tagged(0xA1, h)], &[tagged(0xA2, h)]));
    }
    block(h, &[tagged(0xA3, h)], payments)
}

fn archived(name: &str) -> (Ledger, PathBuf) {
    let d = dir(name);
    let mut l = ledger();
    l.set_archive(&d).unwrap();
    (l, d)
}

/// Extends both ledgers to `to`, final five blocks below the tip, checking they agree.
fn grow(plain: &mut Ledger, a: &mut Ledger, to: u64, bodies: &mut Vec<BlockBody>, digests: &mut Vec<Digest64>) {
    for h in plain.tip_height() + 1..=to {
        let body = next_body(plain, h);
        let (id, _) = plain.accept_block(plain.tip_id(), body.clone()).unwrap();
        assert_eq!(a.accept_block(a.tip_id(), body.clone()).unwrap().0, id);
        if h > 5 {
            plain.finalize(h - 5).unwrap();
            a.finalize(h - 5).unwrap();
        }
        assert_eq!(a.state_digest(), plain.state_digest(), "height {h}");
        bodies.push(body);
        digests.push(plain.state_digest());
    }
}

#[test]
fn archived_ledger_answers_like_one_in_memory() {
    let (mut a, d) = archived("same");
    let mut plain = ledger();
    let (mut bodies, mut digests) = (vec![], vec![]);
    grow(&mut plain, &mut a, 400, &mut bodies, &mut digests);
    assert!(a.archive_base() > 250, "base {}", a.archive_base());
    assert_eq!(plain.archive_base(), 0);
    let c = a.archive_counts().unwrap();
    assert_eq!(c.heights, a.archive_base());
    assert!(c.leaves > 390 && c.nullifiers > 120, "{c:?}");
    assert!(a.memory().commitments * 10 < plain.memory().commitments);
    for h in 0..=401 {
        assert_eq!(a.block_at(h), plain.block_at(h), "height {h}");
        assert_eq!(a.note_root_at(h), plain.note_root_at(h), "height {h}");
    }
    for h in 1..=401 {
        for d in [tagged(0xA1, h), tagged(0xB1, h)] {
            assert_eq!(a.is_spent(&d), plain.is_spent(&d));
        }
        for d in [tagged(0xA2, h), tagged(0xA3, h), tagged(0xB2, h)] {
            assert_eq!(a.has_commitment(&d), plain.has_commitment(&d));
        }
    }
    // An archived nullifier or commitment is refused again.
    let anchor = a.note_root_at(a.finalized_height()).unwrap();
    for tx in [pay(&a, anchor, &[tagged(0xA1, 3)], &[tagged(0xB2, 1)]), pay(&a, anchor, &[tagged(0xB1, 1)], &[tagged(0xA3, 2)])] {
        let body = block(9000, &[], vec![tx]);
        let (x, y) = (a.accept_block(a.tip_id(), body.clone()), plain.accept_block(plain.tip_id(), body));
        assert!(x.is_err() && format!("{x:?}") == format!("{y:?}"), "{x:?}");
    }
    assert_eq!(a.state_digest(), plain.state_digest());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn archived_ledger_reorganizes_above_the_horizon_only() {
    let (mut a, d) = archived("reorg");
    let mut plain = ledger();
    let (mut bodies, mut digests) = (vec![], vec![]);
    grow(&mut plain, &mut a, 300, &mut bodies, &mut digests);
    let old_tip = a.tip_id();
    let mut tip = plain.block_at(297).unwrap();
    for h in 0..5u64 {
        let body = block(5000 + h, &[tagged(0xC3, h)], vec![]);
        let (id, _) = plain.accept_block(tip, body.clone()).unwrap();
        assert_eq!(a.accept_block(tip, body).unwrap().0, id);
        tip = id;
    }
    assert_eq!(a.tip_id(), old_tip);
    a.reorganize_to(tip).unwrap();
    plain.reorganize_to(tip).unwrap();
    assert_eq!(a.tip_id(), tip);
    assert_eq!(a.state_digest(), plain.state_digest());
    let back = plain.block_at(290).unwrap();
    assert_eq!(a.reorganize_to(back), plain.reorganize_to(back));
    assert!(a.reorganize_to(back).is_err());
    a.reorganize_to(old_tip).unwrap();
    plain.reorganize_to(old_tip).unwrap();
    assert_eq!(a.state_digest(), digests[299]);
    a.reorganize_to(tip).unwrap();
    plain.reorganize_to(tip).unwrap();
    // Below the archive base the parent is gone from memory.
    let old = a.block_at(10).unwrap();
    assert!(a.archive_base() > 10);
    assert!(a.accept_block(old, block(7000, &[], vec![])).is_err());
    assert_eq!(a.state_digest(), plain.state_digest());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn snapshot_restores_and_continues_like_the_original() {
    let (mut a, d) = archived("snap");
    let mut plain = ledger();
    let (mut bodies, mut digests) = (vec![], vec![]);
    grow(&mut plain, &mut a, 300, &mut bodies, &mut digests);
    a.sync_archive().unwrap();
    let snap = a.snapshot().unwrap();
    // The original goes on writing past the snapshot before it dies.
    grow(&mut plain, &mut a, 420, &mut bodies, &mut digests);
    drop(a);

    let mut b = ledger();
    b.restore(&snap, &d, |_| true).unwrap();
    assert_eq!(b.tip_height(), 300);
    assert_eq!(b.state_digest(), digests[299]);
    for (i, body) in bodies[300..].iter().enumerate() {
        let h = 301 + i as u64;
        b.accept_block(b.tip_id(), body.clone()).unwrap();
        b.finalize(h - 5).unwrap();
        assert_eq!(b.state_digest(), digests[h as usize - 1], "height {h}");
    }
    for h in 0..=420 {
        assert_eq!(b.block_at(h), plain.block_at(h));
        assert_eq!(b.note_root_at(h), plain.note_root_at(h));
    }
    assert!(b.is_spent(&tagged(0xA1, 3)) && b.has_commitment(&tagged(0xA3, 1)));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn bad_snapshots_leave_the_ledger_fresh() {
    let (mut a, d) = archived("bad");
    let mut plain = ledger();
    let (mut bodies, mut digests) = (vec![], vec![]);
    grow(&mut plain, &mut a, 250, &mut bodies, &mut digests);
    a.sync_archive().unwrap();
    let snap = a.snapshot().unwrap();
    drop(a);
    let fresh = ledger().state_digest();
    let refused = |bytes: &[u8], accept: bool| {
        let mut b = ledger();
        assert!(b.restore(bytes, &d, |_| accept).is_err());
        assert_eq!((b.tip_height(), b.state_digest(), b.archive_counts()), (0, fresh, None));
        b
    };
    refused(&snap[..snap.len() - 1], true);
    refused(&[snap.as_slice(), &[0]].concat(), true);
    refused(&snap, false);
    for at in [10, 80, snap.len() - 9] {
        let mut bad = snap.clone();
        bad[at] ^= 1;
        refused(&bad, true);
    }
    // Another chain's snapshot.
    let mut other = Ledger::new(params(), [5; 64], Box::new(ContextBoundTestVerifier), Box::new(TestRewards));
    other.set_finality_depth(Some(0)).unwrap();
    assert!(other.restore(&snap, &d, |_| true).is_err());
    // Restoring once more needs a fresh ledger.
    let mut b = ledger();
    b.restore(&snap, &d, |_| true).unwrap();
    assert_eq!(b.restore(&snap, &d, |_| true), Err(LedgerError::RulesLocked));
    assert_eq!(b.state_digest(), digests[249]);
    drop(b);
    // An archive shorter than the snapshot.
    let heights = d.join("heights.col");
    let len = std::fs::metadata(&heights).unwrap().len();
    std::fs::OpenOptions::new().write(true).open(&heights).unwrap().set_len(len / 2).unwrap();
    refused(&snap, true);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn snapshot_needs_a_working_archive() {
    let mut plain = ledger();
    plain.accept_block(plain.genesis_id(), block(1, &[commit(1)], vec![])).unwrap();
    assert!(plain.snapshot().is_none());
}

#[test]
fn side_bodies_are_dropped_as_the_chain_grows() {
    let shelf = Shelf::default();
    let mut l = ledger();
    l.set_body_source(Box::new(shelf.clone()), 1);
    let mut main = vec![l.genesis_id()];
    let mut sides = vec![];
    for h in 1..=40u64 {
        let body = block(h, &[tagged(0xD3, h)], vec![]);
        let (id, _) = l.accept_block(*main.last().unwrap(), body.clone()).unwrap();
        shelf.0.lock().unwrap().0.insert(id, body);
        main.push(id);
        if h % 7 == 0 {
            let body = block(8000 + h, &[tagged(0xD4, h)], vec![]);
            let (side, how) = l.accept_block(main[h as usize - 1], body.clone()).unwrap();
            assert_eq!(how, Accepted::StoredSideBranch);
            shelf.0.lock().unwrap().0.insert(side, body);
            sides.push(side);
        }
        assert!(l.memory().bodies_held <= 3, "height {h}: {}", l.memory().bodies_held);
    }
    assert_eq!(l.memory().bodies_held, 2, "genesis and the tip");
    let digest = l.state_digest();
    l.reorganize_to(sides[0]).unwrap();
    l.reorganize_to(main[40]).unwrap();
    assert_eq!(l.state_digest(), digest);
}

#[test]
fn a_failed_archive_write_leaves_the_committed_state_as_a_clean_node_computes_it() {
    let d = dir("fault");
    let mut a = ledger();
    a.set_state_commitments(2).unwrap();
    a.set_archive(&d).unwrap();
    let mut plain = ledger();
    plain.set_state_commitments(2).unwrap();
    let (mut bodies, mut digests) = (vec![], vec![]);
    grow(&mut plain, &mut a, 200, &mut bodies, &mut digests);
    let counted = a.archive_counts().unwrap();
    // Ten blocks are dropped from the undo data in one batch, which fails after six writes:
    // some of its leaves and at least one nullifier reached the columns.
    a.archive.as_mut().unwrap().fail_after = Some(6);
    for h in 201..=210 {
        let body = next_body(&plain, h);
        plain.accept_block(plain.tip_id(), body.clone()).unwrap();
        a.accept_block(a.tip_id(), body).unwrap();
    }
    plain.finalize(205).unwrap();
    a.finalize(205).unwrap();
    assert!(a.archive.as_ref().unwrap().failed.is_some());
    let after = a.archive_counts().unwrap();
    assert_eq!((after.leaves, after.nullifiers), (counted.leaves, counted.nullifiers), "the failed batch is not counted");
    assert_eq!(a.state_digest(), plain.state_digest());
    grow(&mut plain, &mut a, 260, &mut bodies, &mut digests);
    for h in 200..=261 {
        assert_eq!(a.commit_at(h), plain.commit_at(h), "height {h}");
    }
    assert_eq!(a.tip_state(), plain.tip_state());
    for h in 1..=260 {
        assert_eq!(a.is_spent(&tagged(0xA1, h)), plain.is_spent(&tagged(0xA1, h)), "height {h}");
        assert_eq!(a.has_commitment(&tagged(0xA3, h)), plain.has_commitment(&tagged(0xA3, h)), "height {h}");
    }
    let _ = std::fs::remove_dir_all(d);
}

fn with_genesis_notes() -> (Ledger, usize) {
    use super::split_coinbase::rule;
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule()));
    l.set_finality_depth(Some(0)).unwrap();
    l.set_note_version(3).unwrap();
    let (outs, opens) = rule().genesis_rewards(&[0; 64]).unwrap();
    let opens = l.compact_reward_openings(opens);
    l.set_genesis_emission(z0_core::EmissionParams::main(), outs.clone(), opens).unwrap();
    (l, outs.len())
}

#[test]
fn a_new_archive_counts_the_genesis_notes_and_restores_at_the_genesis() {
    let d = dir("genesis");
    let (mut a, notes) = with_genesis_notes();
    assert!(notes > 0);
    a.set_archive(&d).unwrap();
    assert_eq!(a.archived_leaves(), notes as u64);
    a.sync_archive().unwrap();
    let snap = a.snapshot().unwrap();
    let digest = a.state_digest();
    drop(a);
    let (mut b, _) = with_genesis_notes();
    b.restore(&snap, &d, |_| true).unwrap();
    assert_eq!((b.tip_height(), b.state_digest(), b.archived_leaves()), (0, digest, notes as u64));
    let _ = std::fs::remove_dir_all(d);
}
