//! State digests of a copy of the mainnet block store, for comparing two releases.
//!
//! `Z0_MAINNET_SNAPSHOT` names a directory holding `blocks-snap.z0` (a copy of a node's
//! `blocks.z0`), `genesis-snap.json` (the main genesis) and the release's `payment-suites` and
//! `stake-suites` directories. The store is replayed under the main profile in steps of
//! `Z0_REPLAY_STEP` heights (default 500) and at the heights listed in `Z0_REPLAY_AT` (comma
//! separated, for a checkpoint candidate): each step adds the next records to the store and
//! opens the node again from the checkpoint the last step wrote, as a node does after a
//! restart. Each step gives one line `<tip height> <tip id> <state digest>`; a last replay of
//! the whole store from the genesis must end in the same line. With `Z0_REPLAY_OUT` the lines
//! are written to that file, with `Z0_REPLAY_EXPECT` they must equal that file's. Offline: no
//! peer is contacted.
//!
//! `scripts/mainnet-replay.sh` runs it under the release a node runs today and under this
//! checkout and compares the two.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use z0_node::store::{BlockStore, StoreError};
use z0_node::Node;

fn data_dir(snap: &Path, name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0-replay-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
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

/// Append bytes `from..to` of the snapshot store to the store of `dir`.
fn extend_store(snap: &Path, dir: &Path, from: u64, to: u64) {
    let mut src = std::fs::File::open(snap.join("blocks-snap.z0")).unwrap();
    src.seek(SeekFrom::Start(from)).unwrap();
    let mut buf = vec![0; (to - from) as usize];
    src.read_exact(&mut buf).unwrap();
    let mut dst = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("blocks.z0")).unwrap();
    dst.write_all(&buf).unwrap();
    dst.sync_all().unwrap();
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn state_line(node: &Node) -> String {
    let l = node.chain().ledger();
    format!("{} {} {}", l.tip_height(), hex(&l.tip_id()), hex(&l.state_digest()))
}

#[test]
#[ignore]
fn mainnet_state_digests() {
    let Some(snap) = std::env::var_os("Z0_MAINNET_SNAPSHOT").map(PathBuf::from) else {
        eprintln!("Z0_MAINNET_SNAPSHOT unset: skipped");
        return;
    };
    let step: u64 = std::env::var("Z0_REPLAY_STEP").map_or(500, |s| s.parse().expect("Z0_REPLAY_STEP"));
    // Record offsets and heights, in store order.
    let scan = data_dir(&snap, "scan");
    std::fs::copy(snap.join("blocks-snap.z0"), scan.join("blocks.z0")).unwrap();
    let mut records = vec![];
    let (_, truncated) = BlockStore::open_with(&scan.join("blocks.z0"), |r, b| {
        records.push((r.offset - 8, b.header.height));
        Ok::<(), StoreError>(())
    })
    .unwrap();
    let end = std::fs::metadata(scan.join("blocks.z0")).unwrap().len();
    let _ = std::fs::remove_dir_all(&scan);
    assert!(!truncated, "a whole store");
    let tip = records.iter().map(|r| r.1).max().expect("blocks");

    let d = data_dir(&snap, "steps");
    let (mut done, mut stored) = (0u64, 0usize);
    let mut lines = vec![];
    let mut heights: Vec<u64> = (step..tip).step_by(step as usize).collect();
    if let Ok(at) = std::env::var("Z0_REPLAY_AT") {
        heights.extend(at.split(',').map(|h| h.trim().parse::<u64>().expect("Z0_REPLAY_AT")).filter(|h| *h > 0 && *h < tip));
    }
    heights.sort_unstable();
    heights.dedup();
    let cuts = heights.into_iter().map(|h| records.iter().position(|r| r.1 > h).unwrap()).chain([records.len()]);
    for upto in cuts {
        let to = records.get(upto).map_or(end, |r| r.0);
        extend_store(&snap, &d, done, to);
        let (mut node, report) = Node::open_existing(&d).unwrap_or_else(|e| panic!("replay to record {upto}: {e:?}"));
        assert_eq!(report.replayed, upto - stored, "every new block replays");
        lines.push(state_line(&node));
        eprintln!("{}", lines.last().unwrap());
        node.checkpoint().unwrap();
        drop(node);
        (done, stored) = (to, upto);
    }
    let _ = std::fs::remove_dir_all(&d);

    let whole = data_dir(&snap, "whole");
    std::fs::copy(snap.join("blocks-snap.z0"), whole.join("blocks.z0")).unwrap();
    let (node, report) = Node::open_existing(&whole).expect("replay of the whole store");
    assert_eq!(report.replayed, records.len());
    assert_eq!(&state_line(&node), lines.last().unwrap(), "the whole replay ends where the steps did");
    drop(node);
    let _ = std::fs::remove_dir_all(&whole);
    eprintln!("tip {tip}, {} blocks in the store", records.len());

    let text = lines.join("\n") + "\n";
    if let Some(out) = std::env::var_os("Z0_REPLAY_OUT") {
        std::fs::write(out, &text).unwrap();
    }
    if let Some(expect) = std::env::var_os("Z0_REPLAY_EXPECT") {
        assert_eq!(text, std::fs::read_to_string(expect).unwrap(), "state digests differ");
    }
}
