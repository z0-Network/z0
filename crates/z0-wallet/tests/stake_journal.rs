//! Anti-double-sign journal: restore barrier, self-anchored reopen, and the staking daemon's
//! journal start rule (first use, rollback, loss, concurrent daemons). The full sign/submit
//! path against a real node is in `z0-node/tests/staking_wallet_e2e.rs`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};
use z0_wallet::stake::{daemon_log_path, journal_path};
use z0_wallet::stake_daemon::{read_daemon_log, DaemonConfig, StakingDaemon};
use z0_wallet::stake_history::{HistoryError, ReservationKey, StakeHistory, BARRIER_DUTY};
use z0_wallet::{NodeRpc, WalletError};
use zeroize::Zeroizing;

const CHAIN: [u8; 32] = [0x42; 32];
const OTHER: [u8; 32] = [0x43; 32];
const DUTY: [u8; 32] = [0x07; 32];
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Self {
        let d = std::env::temp_dir().join(format!("z0-stake-journal-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
    fn wallet(&self) -> PathBuf {
        self.0.join("wallet.json")
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn key(chain: [u8; 32], epoch: u64, bond: u8) -> ReservationKey {
    ReservationKey { chain_id: chain, duty_id: DUTY, epoch, bond_commitment: [bond; 64] }
}

fn reserve(h: &mut StakeHistory, k: ReservationKey, checkpoint: u8) -> Result<(), HistoryError> {
    let mut vote = [0u8; 64];
    vote[..8].copy_from_slice(&k.epoch.to_be_bytes());
    vote[8] = k.bond_commitment[0];
    h.reserve(k, vote, [checkpoint; 64], [checkpoint ^ 0x55; 64]).map(drop)
}

#[test]
fn barrier_refuses_at_or_below_its_epoch_per_chain_and_survives_reopen() {
    let t = Tmp::new();
    let p = t.0.join("journal");
    let mut h = StakeHistory::create_new(&p).unwrap();
    reserve(&mut h, key(CHAIN, 9, 1), 0xA1).unwrap();
    h.add_barrier(CHAIN, 10).unwrap();
    assert!(matches!(reserve(&mut h, key(CHAIN, 10, 2), 0xA2), Err(HistoryError::BelowBarrier)));
    assert!(matches!(reserve(&mut h, key(CHAIN, 3, 2), 0xA2), Err(HistoryError::BelowBarrier)));
    // An existing identical reservation stays idempotent below the barrier (crash recovery).
    reserve(&mut h, key(CHAIN, 9, 1), 0xA1).unwrap();
    // Another checkpoint for it is still a conflict, never a signature.
    assert!(matches!(reserve(&mut h, key(CHAIN, 9, 1), 0xA9), Err(HistoryError::Conflict)));
    // The restore check reserves below the barrier on purpose, with every other rule intact.
    let after_restore = |h: &mut StakeHistory, k: ReservationKey, c: u8| {
        let mut vote = [0u8; 64];
        vote[..8].copy_from_slice(&k.epoch.to_be_bytes());
        vote[8] = k.bond_commitment[0];
        h.reserve_after_restore(k, vote, [c; 64], [c ^ 0x55; 64]).map(drop)
    };
    after_restore(&mut h, key(CHAIN, 10, 2), 0xA2).unwrap();
    assert!(matches!(after_restore(&mut h, key(CHAIN, 10, 2), 0xA8), Err(HistoryError::Conflict)));
    assert!(matches!(reserve(&mut h, key(CHAIN, 10, 2), 0xA8), Err(HistoryError::Conflict)));
    reserve(&mut h, key(CHAIN, 11, 2), 0xA3).unwrap();
    reserve(&mut h, key(OTHER, 5, 2), 0xA4).unwrap();
    // A barrier never goes down; a barrier key cannot be reserved as a duty.
    let tip = h.add_barrier(CHAIN, 4).unwrap();
    assert_eq!(h.barrier(&CHAIN), Some(10));
    let barrier_key = ReservationKey { chain_id: CHAIN, duty_id: BARRIER_DUTY, epoch: 20, bond_commitment: [0; 64] };
    assert!(matches!(h.reserve(barrier_key, [1; 64], [1; 64], [1; 64]), Err(HistoryError::Conflict)));
    drop(h);
    for anchored in [true, false] {
        let mut h = if anchored { StakeHistory::open(&p, Some(tip)).unwrap() } else { StakeHistory::open_self_anchored(&p).unwrap() };
        assert_eq!(h.barrier(&CHAIN), Some(10));
        assert_eq!(h.barrier(&OTHER), None);
        assert!(matches!(reserve(&mut h, key(CHAIN, 10, 3), 0xB0), Err(HistoryError::BelowBarrier)));
        assert!(matches!(reserve(&mut h, key(CHAIN, 11, 2), 0xB1), Err(HistoryError::Conflict)), "different checkpoint after restart");
        assert_eq!(h.reservation(&key(CHAIN, 11, 2)).unwrap().checkpoint_id(), [0xA3; 64]);
    }
}

#[test]
fn self_anchored_open_refuses_damage_like_the_anchored_one() {
    let t = Tmp::new();
    let p = t.0.join("journal");
    let mut h = StakeHistory::create_new(&p).unwrap();
    reserve(&mut h, key(CHAIN, 9, 1), 0xA1).unwrap();
    drop(h);
    let mut bytes = std::fs::read(&p).unwrap();
    let n = bytes.len();
    bytes[n - 5] ^= 1;
    std::fs::write(&p, &bytes).unwrap();
    assert!(matches!(StakeHistory::open_self_anchored(&p), Err(HistoryError::Corrupt)));
    bytes[n - 5] ^= 1;
    bytes.push(0);
    std::fs::write(&p, &bytes).unwrap();
    assert!(matches!(StakeHistory::open_self_anchored(&p), Err(HistoryError::Corrupt)), "partial record");
}

/// Just enough of z0d for the daemon's start: staking info and genesis time.
struct FakeNode {
    height: u64,
    genesis_time: u64,
}

impl NodeRpc for FakeNode {
    fn call(&mut self, method: &str, _: Value) -> Result<Value, WalletError> {
        let epoch = (self.height + 1) / 1440;
        Ok(match method {
            "getstakinginfo" => json!({
                "enabled": true, "height": self.height,
                "attestation_window": {"epoch": epoch, "first_height": epoch * 1440 + 60, "last_height": epoch * 1440 + 1439},
                "eligible_weight": 0, "next_epoch_eligible_weight": 0, "attestation_context": null, "open_epochs": [],
            }),
            "getinfo" => json!({"genesis_time": self.genesis_time}),
            // the tip block's time: one block a minute from genesis
            "getblocks" => json!({"blocks": [{"height": self.height, "time": self.genesis_time.saturating_add(self.height * 60)}]}),
            m => return Err(WalletError::Node(format!("fake node: {m}"))),
        })
    }
}

fn far_future() -> u64 {
    u64::MAX / 2
}

fn start(w: &Path, node: &mut FakeNode) -> Result<(StakingDaemon, z0_wallet::stake_daemon::StartReport), WalletError> {
    StakingDaemon::start(w, Zeroizing::new([9; 32]), CHAIN, node, DaemonConfig::default())
}

#[test]
fn daemon_journal_start_rule() {
    let t = Tmp::new();
    let w = t.wallet();
    let mut node = FakeNode { height: 20 * 1440 + 5, genesis_time: far_future() };

    // First use: new journal, barrier at the node's epoch; the tip goes to the encrypted log.
    let (d, s) = start(&w, &mut node).unwrap();
    assert!(s.new_journal);
    assert_eq!(s.barrier, Some(20));
    // A second daemon for the same wallet is refused while the first holds the journal.
    let e = start(&w, &mut node).err().unwrap().to_string();
    assert!(e.contains("already running"), "{e}");
    drop(d);
    let log = read_daemon_log(&w, &[9; 32], &CHAIN).unwrap();
    assert_eq!(log.barrier, Some(20));
    assert!(read_daemon_log(&w, &[8; 32], &CHAIN).is_err(), "log is encrypted under K_s");

    // Normal restart: same journal.
    let (d, s) = start(&w, &mut node).unwrap();
    assert!(!s.new_journal, "{}", s.note);
    drop(d);

    // ROLLBACK: keep a copy, add a record (as a signature would), let the daemon record the new
    // tip, then put the old copy back. The daemon must not trust it: it is moved aside and a new
    // journal starts with a barrier at the current epoch.
    let jp = journal_path(&w);
    let old = std::fs::read(&jp).unwrap();
    {
        let mut h = StakeHistory::open_self_anchored(&jp).unwrap();
        reserve(&mut h, key(CHAIN, 21, 1), 0xC1).unwrap();
    }
    node.height = 21 * 1440 + 100;
    drop(start(&w, &mut node).unwrap().0); // records the tip with the epoch-21 reservation
    std::fs::write(&jp, &old).unwrap();
    let (d, s) = start(&w, &mut node).unwrap();
    assert!(s.new_journal, "{}", s.note);
    assert!(s.note.contains("refused"), "{}", s.note);
    assert_eq!(s.barrier, Some(21), "epoch 21 (possibly signed) can never be signed from the new journal");
    assert!(std::fs::read_dir(&t.0).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains("broken")), "old journal kept aside");
    drop(d);
    let mut h = StakeHistory::open_self_anchored(&jp).unwrap();
    assert!(matches!(reserve(&mut h, key(CHAIN, 21, 1), 0xC2), Err(HistoryError::BelowBarrier)));
    drop(h);

    // LOSS: the journal disappears but the log remembers a tip (restore of the wallet files
    // without the journal): new journal with a barrier.
    std::fs::remove_file(&jp).unwrap();
    node.height = 22 * 1440 + 1;
    let (d, s) = start(&w, &mut node).unwrap();
    assert!(s.new_journal && s.note.contains("missing"), "{}", s.note);
    assert_eq!(s.barrier, Some(22));
    drop(d);

    // A LAGGING node: the barrier is the node's epoch (22), raised by one (never more) when its
    // tip is old (here 18 epochs) -> barrier 23.
    let t2 = Tmp::new();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut lagging = FakeNode { height: 22 * 1440, genesis_time: now - 40 * 1440 * 60 };
    let (_, s) = start(&t2.wallet(), &mut lagging).unwrap();
    assert_eq!(s.barrier, Some(23));
    assert!(daemon_log_path(&t2.wallet()).exists());
}

/// A journal the wallet cannot read (a file error, not damage) is kept, not replaced: the start
/// fails and the next one opens it as before.
#[cfg(unix)]
#[test]
fn an_unreadable_journal_is_kept_and_the_start_fails() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    let w = t.wallet();
    let mut node = FakeNode { height: 20 * 1440 + 5, genesis_time: far_future() };
    drop(start(&w, &mut node).unwrap());
    let jp = journal_path(&w);
    let before = std::fs::read(&jp).unwrap();
    std::fs::set_permissions(&jp, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&jp).is_ok() {
        // Root reads a mode-0 file: nothing to test.
        return;
    }
    let e = start(&w, &mut node).err().expect("unreadable journal fails the start").to_string();
    assert!(e.contains("could not be read"), "{e}");
    std::fs::set_permissions(&jp, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read(&jp).unwrap(), before, "untouched");
    assert!(!std::fs::read_dir(&t.0).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains("broken")));
    let (_, s) = start(&w, &mut node).unwrap();
    assert!(!s.new_journal, "{}", s.note);
}

/// The staking files of an earlier wallet (journal, encrypted log and keystore as wallets
/// 1.1.3 through 2.1.0 write them, under the test key) open in this build as they are: no new
/// journal, the old barrier, every reservation kept.
#[test]
fn earlier_staking_files_open_without_a_new_journal() {
    let t = Tmp::new();
    let w = t.wallet();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/staking-files");
    for name in ["wallet.json.stakesign", "wallet.json.staking-log"] {
        std::fs::copy(src.join(name), t.0.join(name)).unwrap();
    }
    let mut node = FakeNode { height: 30 * 1440 + 5, genesis_time: far_future() };
    let (d, s) = start(&w, &mut node).unwrap();
    assert!(!s.new_journal, "{}", s.note);
    assert_eq!(s.barrier, Some(20), "the barrier the files were made with, far below the current epoch");
    assert!(s.note.contains("opened (3 records)"), "{}", s.note);
    drop(d);
    let mut h = StakeHistory::open_self_anchored(&journal_path(&w)).unwrap();
    assert!(matches!(reserve(&mut h, key(CHAIN, 22, 1), 0xC2), Err(HistoryError::Conflict)), "the epoch-22 reservation of the files is kept");
    reserve(&mut h, key(CHAIN, 30, 1), 0xD0).unwrap();
}

/// Writes the fixture files of the test above from the current code (run by hand when the
/// format changes on purpose: Z0_WRITE_STAKING_FIXTURES=<dir>).
#[test]
fn write_staking_fixture_files() {
    let Ok(dir) = std::env::var("Z0_WRITE_STAKING_FIXTURES") else { return };
    let dir = PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = dir.join("wallet.json");
    let mut node = FakeNode { height: 20 * 1440 + 5, genesis_time: far_future() };
    drop(start(&w, &mut node).unwrap());
    {
        let mut h = StakeHistory::open_self_anchored(&journal_path(&w)).unwrap();
        reserve(&mut h, key(CHAIN, 21, 1), 0xB1).unwrap();
        reserve(&mut h, key(CHAIN, 22, 1), 0xC1).unwrap();
    }
    node.height = 22 * 1440 + 100;
    drop(start(&w, &mut node).unwrap());
    assert!(daemon_log_path(&w).exists());
}
