//! The prover slot: one memory-heavy proof at a time on this machine.
//!
//! A proof takes gigabytes of RAM, so a machine that runs several wallets, a staking daemon or
//! other provers shares one exclusive lock file (`--prover-slot <file>`, `Z0_PROVER_SLOT`): an
//! advisory `flock` lock, the same one the `flock(1)` tool takes, so shell scripts can share it.
//!
//! Stake and payment witnesses have a short life (the reference height must stay inside the
//! node's window, a bond creation must be mined in the epoch of its reference), so a wallet takes
//! the slot before it asks the node for the witness, holds it while proving, releases it, and
//! submits at once. Waiting for the slot never makes a witness stale. The external prover must
//! then not take the same lock itself (it would wait for its own parent).

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::{file_lock, WalletError};

/// Where the slot lock lives; `None`: no slot (prove whenever asked).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProverSlot {
    pub path: Option<PathBuf>,
}

/// Holds the slot until dropped.
#[derive(Debug)]
pub struct SlotGuard {
    file: Option<File>,
}

impl SlotGuard {
    /// Whether a real lock is held (false for a wallet without a slot).
    pub fn is_held(&self) -> bool {
        self.file.is_some()
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Some(f) = self.file.take() {
            let _ = file_lock::unlock(&f);
        }
    }
}

impl ProverSlot {
    pub fn none() -> Self {
        Self { path: None }
    }

    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: Some(path.into()) }
    }

    /// `Z0_PROVER_SLOT` when set and not empty.
    pub fn from_env() -> Self {
        Self { path: std::env::var_os("Z0_PROVER_SLOT").filter(|v| !v.is_empty()).map(PathBuf::from) }
    }

    fn open(path: &Path) -> Result<File, WalletError> {
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| WalletError::Format(format!("prover slot {}: {e}", path.display())))
    }

    /// Wait for the slot. `waiting` is called once if another job holds it.
    pub fn acquire(&self, waiting: &mut dyn FnMut()) -> Result<SlotGuard, WalletError> {
        let Some(path) = &self.path else { return Ok(SlotGuard { file: None }) };
        let f = Self::open(path)?;
        match file_lock::try_lock(&f) {
            Ok(()) => return Ok(SlotGuard { file: Some(f) }),
            Err(std::fs::TryLockError::WouldBlock) => waiting(),
            Err(std::fs::TryLockError::Error(e)) => return Err(WalletError::Format(format!("prover slot {}: {e}", path.display()))),
        }
        file_lock::lock(&f).map_err(|e| WalletError::Format(format!("prover slot {}: {e}", path.display())))?;
        Ok(SlotGuard { file: Some(f) })
    }

    /// Take the slot only if it is free now.
    pub fn try_acquire(&self) -> Result<Option<SlotGuard>, WalletError> {
        let Some(path) = &self.path else { return Ok(Some(SlotGuard { file: None })) };
        let f = Self::open(path)?;
        match file_lock::try_lock(&f) {
            Ok(()) => Ok(Some(SlotGuard { file: Some(f) })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(WalletError::Format(format!("prover slot {}: {e}", path.display()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_holder_at_a_time_and_released_on_drop() {
        let p = std::env::temp_dir().join(format!("z0-wallet-slot-{}", std::process::id()));
        let slot = ProverSlot::at(&p);
        let g = slot.acquire(&mut || panic!("free slot")).unwrap();
        assert!(g.is_held());
        // A second holder (another open file description, as another process) must wait.
        assert!(slot.try_acquire().unwrap().is_none());
        let t = {
            let slot = slot.clone();
            std::thread::spawn(move || {
                let mut waited = false;
                let g = slot.acquire(&mut || waited = true).unwrap();
                assert!(g.is_held());
                waited
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(g);
        assert!(t.join().unwrap(), "the second holder waited for the first");
        assert!(slot.try_acquire().unwrap().is_some());
        assert!(!ProverSlot::none().acquire(&mut || panic!()).unwrap().is_held());
        let _ = std::fs::remove_file(&p);
    }
}
