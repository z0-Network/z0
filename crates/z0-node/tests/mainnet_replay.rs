//! State digests of a copy of the mainnet block store, for comparing two releases.
//!
//! `Z0_MAINNET_SNAPSHOT` names a directory holding `blocks-snap.z0` (a copy of a node's
//! `blocks.z0`), `genesis-snap.json` (the main genesis) and the release's `payment-suites` and
//! `stake-suites` directories. The store is cut after every `Z0_REPLAY_STEP` heights (default
//! 500) and replayed under the main profile, then replayed whole; each replay gives one line
//! `<tip height> <tip id> <state digest>`. With `Z0_REPLAY_OUT` the lines are written to that
//! file, with `Z0_REPLAY_EXPECT` they must equal that file's. Offline: no peer is contacted.
//!
//! `scripts/mainnet-replay.sh` runs it under the release a node runs today and under this
//! checkout and compares the two.

use std::path::{Path, PathBuf};
use z0_node::store::{BlockStore, StoreError};
use z0_node::Node;

fn data_dir(snap: &Path, name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0-replay-{name}-{}", std::process::id()));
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Replay the store of `snap` up to the record at offset `cut` (all of it with `None`).
fn replay(snap: &Path, cut: Option<u64>, blocks: usize) -> String {
    let d = data_dir(snap, &cut.map_or("all".into(), |c| c.to_string()));
    let mut kept = blocks;
    if let Some(at) = cut {
        kept -= BlockStore::cut(&d.join("blocks.z0"), at).unwrap();
    }
    let (node, report) = Node::open_existing(&d).unwrap_or_else(|e| panic!("replay to {cut:?}: {e:?}"));
    assert_eq!(report.replayed, kept, "every kept block replays");
    let l = node.chain().ledger();
    let line = format!("{} {} {}", l.tip_height(), hex(&l.tip_id()), hex(&l.state_digest()));
    drop(node);
    let _ = std::fs::remove_dir_all(&d);
    line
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
    let mut records = vec![];
    let d = data_dir(&snap, "scan");
    let (_, truncated) = BlockStore::open_with(&d.join("blocks.z0"), |r, b| {
        records.push((r.offset - 8, b.header.height));
        Ok::<(), StoreError>(())
    })
    .unwrap();
    let _ = std::fs::remove_dir_all(&d);
    assert!(!truncated, "a whole store");
    let tip = records.iter().map(|r| r.1).max().expect("blocks");
    let mut lines = vec![];
    for h in (step..tip).step_by(step as usize) {
        let at = records.iter().find(|r| r.1 > h).expect("a later block").0;
        lines.push(replay(&snap, Some(at), records.len()));
        eprintln!("{}", lines.last().unwrap());
    }
    lines.push(replay(&snap, None, records.len()));
    eprintln!("{} (all {} blocks)", lines.last().unwrap(), records.len());
    let text = lines.join("\n") + "\n";
    if let Some(out) = std::env::var_os("Z0_REPLAY_OUT") {
        std::fs::write(out, &text).unwrap();
    }
    if let Some(expect) = std::env::var_os("Z0_REPLAY_EXPECT") {
        assert_eq!(text, std::fs::read_to_string(expect).unwrap(), "state digests differ");
    }
}
