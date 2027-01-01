//! The finality voting duty (S2a, `docs/finality.md` section 10).
//!
//! Separate from the full wallet: it needs only
//! * the node RPCs `getvotetarget`, `getvotekeys`, `submitvote` (and `getfinality` for status),
//! * per bond a [`VoterBond`]: the voting seed and the stake secret (never the spending key),
//! * its own journal file.
//!
//! The same code runs in the wallet's staking daemon, on the staker's own always-on node, or in
//! a light `z0-voter` (header/checkpoint follower, 1 vCPU, <= 1 GB). The signing path holds one
//! ML-DSA-87 key at a time (peak RSS of the whole process measured at about 14 MB with 56 keys).
//!
//! # Session keys and the one-signer rule
//!
//! The session key of a bond for key period q is derived from the bond's voting seed and stake
//! secret, the chain, q and the journal's random installation id:
//! `seed = SHA3-256(len-framed "z0.wallet.finality-session.v1", k, voting seed, chain, q, install)`.
//! The chain accepts one registration per bond and period (its vote nullifier), so for every
//! period at most one installation's key is in the voter set. Before signing, the duty looks its
//! own derived key up in `getvotekeys`; a period registered by another machine (or by this
//! machine before a restore) has a different key, and the duty does not vote in it. Two
//! machines paired with the same bundle therefore never both vote: the one whose registration
//! landed votes, the other reports `registered elsewhere`. Copying a journal file (and with it
//! the installation id) to a second machine would defeat this, which is why pairing never
//! transfers the journal, and why a journal is bound to the machine that made it (a hash of the
//! machine id): a copy opened on another machine is refused. Moving it aside starts a new
//! installation, which votes from its next registration.
//!
//! # Anti-double-sign journal
//!
//! Every link is reserved in the journal (rewritten atomically and fsynced) before it is
//! signed. A link that would be a double vote (same target slot, another link) or a surround
//! vote (`s1 < s2 < t2 < t1`) against an earlier record of the same bond is refused forever,
//! also after a crash, a reorg, a restart or a change of session key (a surround across key
//! periods is the same offence, signed by two keys); re-signing the same link is allowed (the message
//! is the same; ML-DSA is hedged, so the signature bytes differ, and the chain counts the
//! message once). The journal is locked (`<journal>.lock`): one duty per journal. A damaged
//! journal is refused.
//!
//! Records whose target is at or below the final slot are dropped ([`VoteJournal::prune_final`]);
//! the journal keeps that slot as its floor and refuses every link whose source is below it.
//! A link that conflicts with a dropped record (target `t1 <= floor`) needs a source below `t1`,
//! so nothing it could refuse before is signed after.
//!
//! A journal put back from an older copy has the installation's keys but not its latest
//! votes. Before signing, the duty compares the links the chain has counted for its key
//! (`getvotekeys`) with the journal: a counted link the journal does not hold means the journal
//! is behind, and the key does not vote again in that period.
//!
//! # Registrations proven ahead
//!
//! A light voter proves nothing. The wallet, whenever it is online, proves the registrations of
//! every key period the next block may register for (up to `registration_lead_periods`, one
//! day by default) and puts them in the [`RegistrationQueue`]. The voter releases each one on
//! its own: at a height drawn uniformly at random (independently per period) between the
//! period's first registration height and its `deadline_height` (the last block that can carry a
//! registration proven with that epoch's context), along the Dandelion stem. Publishing early
//! links nothing by itself: each registration has its own session key, vote nullifier, duty and
//! throwaway claim. Releasing a bond's registrations together would link them by timing, which
//! is what the independent random release heights prevent. On a chain with bond forfeiture
//! (`bond_forfeit`) every registration names its bond's end tag, so they are linkable anyway.
//!
//! Being offline is never an offence: a period without a registration or a vote only loses that
//! period's vote.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use z0_ledger::finality::{key_id, VoteLink, VoteSigner};
use z0_relation::{ChainId, Digest64};
use zeroize::Zeroizing;

use crate::node::{CallFailure, NodeRpc};
use crate::WalletError;

const SESSION_DOMAIN: &[u8] = b"z0.wallet.finality-session.v1";
const WEEK_SESSION_DOMAIN: &[u8] = b"z0.wallet.finality-week-session.v1";
const JOURNAL_FORMAT: &str = "z0-vote-journal";
const JOURNAL_VERSION: u32 = 1;
const HOST_DOMAIN: &[u8] = b"z0.wallet.vote-journal-host.v1";
const BOND_DOMAIN: &[u8] = b"z0.wallet.vote-journal-bond.v1";

/// This machine's id, hashed: `/etc/machine-id` (or the D-Bus copy), else the computer name.
/// None when there is neither; the journal is then not bound.
pub fn machine_id() -> Option<[u8; 32]> {
    let id = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok().filter(|s| !s.is_empty()))?;
    let mut h = Sha3_256::new();
    h.update(HOST_DOMAIN);
    h.update(id.as_bytes());
    Some(h.finalize().into())
}

/// What a voter needs of one bond (the pairing bundle's content). No spending key.
pub struct VoterBond {
    /// Wallet-local label (bond index).
    pub label: u32,
    pub voting_seed: Zeroizing<[u8; 32]>,
    pub stake_secret: Zeroizing<[u8; 32]>,
}

/// The session key seed of `bond` for key period `period` on this installation.
pub fn session_seed(bond: &VoterBond, chain: &ChainId, period: u64, installation: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    for p in [SESSION_DOMAIN, bond.stake_secret.as_slice(), bond.voting_seed.as_slice(), chain.as_slice(), &period.to_be_bytes(), installation.as_slice()] {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    Zeroizing::new(h.finalize().into())
}

/// The weekly session key seed of `bond` for week `week` on this installation.
pub fn week_session_seed(bond: &VoterBond, chain: &ChainId, week: u64, installation: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    for p in [WEEK_SESSION_DOMAIN, bond.stake_secret.as_slice(), bond.voting_seed.as_slice(), chain.as_slice(), &week.to_be_bytes(), installation.as_slice()] {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    Zeroizing::new(h.finalize().into())
}

/// What a registration covers: one key period, or a whole week.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyTerm {
    Period(u64),
    Week(u64),
}

impl KeyTerm {
    pub fn duty_id(&self) -> [u8; 32] {
        match *self {
            KeyTerm::Period(q) => z0_ledger::finality::session_key_duty_id(q),
            KeyTerm::Week(w) => z0_stake::week_key_duty_id(w),
        }
    }
}

impl std::fmt::Display for KeyTerm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyTerm::Period(q) => write!(f, "key period {q}"),
            KeyTerm::Week(w) => write!(f, "week {w}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Header {
    format: String,
    version: u32,
    chain: String,
    installation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    /// Records with a target at or below this slot were dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    floor: Option<u64>,
}

/// The journal's local name of a bond: one value for all its session keys.
pub fn bond_id(bond: &VoterBond, chain: &ChainId) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in [BOND_DOMAIN, bond.stake_secret.as_slice(), chain.as_slice()] {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// One reserved link of one session key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteRecord {
    pub period: u64,
    pub key_id: String,
    pub source_slot: u64,
    pub target_slot: u64,
    /// The signed message (hex): equal messages are the same vote.
    pub message: String,
    /// The bond whose key signed it ([`bond_id`], hex). Absent in older journals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalRefusal {
    DoubleVote,
    SurroundVote,
    /// The source is below the journal's floor: the records it would be checked against
    /// are gone.
    BelowFinal,
}

/// The locked anti-double-sign journal of votes, rewritten atomically on every change.
pub struct VoteJournal {
    path: PathBuf,
    _lock: File,
    chain: ChainId,
    installation: [u8; 32],
    host: Option<[u8; 32]>,
    floor: Option<u64>,
    records: Vec<VoteRecord>,
}

fn jerr(m: impl std::fmt::Display) -> WalletError {
    WalletError::Format(format!("vote journal: {m}"))
}

/// Attempts to take the journal's lock, 50 ms apart.
const LOCK_TRIES: u32 = 5;

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    path.with_file_name(name)
}

impl VoteJournal {
    /// Open `path`, or create it with a fresh random installation id. A damaged journal, or one
    /// made on another machine, is refused.
    pub fn open_or_create(path: &Path, chain: ChainId) -> Result<Self, WalletError> {
        Self::open_on(path, chain, machine_id())
    }

    /// As [`Self::open_or_create`] on the machine `host` ([`machine_id`]). A journal without a
    /// host (older, or made where there is no machine id) is bound to `host` on open.
    pub fn open_on(path: &Path, chain: ChainId, host: Option<[u8; 32]>) -> Result<Self, WalletError> {
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lock_path(path))?;
        // A program this process has just started holds a copy of an open lock for a moment,
        // until it runs its own image.
        let mut tries = 0;
        while crate::file_lock::try_lock(&lock).is_err() {
            tries += 1;
            if tries == LOCK_TRIES {
                return Err(jerr("locked: another voting duty uses this journal"));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut j = Self { path: path.to_path_buf(), _lock: lock, chain, installation: [0; 32], host, floor: None, records: vec![] };
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                getrandom::fill(&mut j.installation).map_err(|e| jerr(format!("entropy: {e}")))?;
                j.write(&[])?;
                return Ok(j);
            }
            Err(e) => return Err(jerr(format!("unreadable: {e}"))),
        };
        let damaged = |why: String| jerr(format!("{} is damaged ({why}); refusing to vote with it", path.display()));
        let text = std::str::from_utf8(&bytes).map_err(|_| damaged("not text".into()))?;
        let body = text.strip_suffix('\n').ok_or_else(|| damaged("empty or incomplete last line".into()))?;
        let mut lines = body.split('\n');
        let header: Header = serde_json::from_str(lines.next().unwrap_or_default()).map_err(|e| damaged(format!("header: {e}")))?;
        if header.format != JOURNAL_FORMAT || header.version != JOURNAL_VERSION || header.chain != hex::encode(chain) {
            return Err(jerr("wrong format, version or chain"));
        }
        j.installation = hex::decode(&header.installation).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| jerr("installation id"))?;
        j.floor = header.floor;
        for (i, line) in lines.enumerate() {
            j.records.push(serde_json::from_str(line).map_err(|e| damaged(format!("record {}: {e}", i + 1)))?);
        }
        match (header.host, host) {
            (Some(made), Some(here)) if made != hex::encode(here) => {
                return Err(jerr(format!(
                    "{} was made on another machine; a copy must not vote (move it aside to start a new installation)",
                    path.display()
                )))
            }
            (None, Some(_)) => j.write(&j.records)?,
            _ => {}
        }
        Ok(j)
    }

    /// Atomically replace the file with the header and `records`.
    fn write(&self, records: &[VoteRecord]) -> Result<(), WalletError> {
        let h = Header {
            format: JOURNAL_FORMAT.into(),
            version: JOURNAL_VERSION,
            chain: hex::encode(self.chain),
            installation: hex::encode(self.installation),
            host: self.host.map(hex::encode),
            floor: self.floor,
        };
        let mut out = serde_json::to_string(&h).expect("header serializes");
        out.push('\n');
        for r in records {
            out.push_str(&serde_json::to_string(r).expect("record serializes"));
            out.push('\n');
        }
        crate::store::write_private(&self.path, out.as_bytes())
    }

    pub fn installation(&self) -> [u8; 32] {
        self.installation
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn records(&self) -> &[VoteRecord] {
        &self.records
    }

    /// The slot at or below which records were dropped.
    pub fn floor(&self) -> Option<u64> {
        self.floor
    }

    /// Drop the records whose target is at or below `final_slot` and raise the floor to it.
    /// The file is replaced in one rename, so a crash leaves the old or the new journal.
    /// Returns the number of records dropped.
    pub fn prune_final(&mut self, final_slot: u64) -> Result<usize, WalletError> {
        if self.floor.is_some_and(|f| f >= final_slot) {
            return Ok(0);
        }
        let keep: Vec<VoteRecord> = self.records.iter().filter(|r| r.target_slot > final_slot).cloned().collect();
        let dropped = self.records.len() - keep.len();
        let old = self.floor.replace(final_slot);
        if let Err(e) = self.write(&keep) {
            self.floor = old;
            return Err(e);
        }
        self.records = keep;
        Ok(dropped)
    }

    /// Whether the journal holds a vote of key `kid` in `period` for the link `source -> target`.
    pub fn holds(&self, kid: &Digest64, period: u64, source_slot: u64, target_slot: u64) -> bool {
        let kid = hex::encode(kid);
        self.records.iter().any(|r| r.key_id == kid && r.period == period && (r.source_slot, r.target_slot) == (source_slot, target_slot))
    }

    /// Check `link` for key `kid` against every earlier record of that key, and reserve it.
    pub fn reserve(&mut self, link: &VoteLink, kid: &Digest64) -> Result<Result<(), JournalRefusal>, WalletError> {
        self.reserve_link(link, kid, None)
    }

    /// As [`Self::reserve`], also against the records of every other session key of `bond`
    /// ([`bond_id`]): the chain sees a surround across key periods only when the bond is named,
    /// but it is the same offence, so the journal never signs one.
    pub fn reserve_for(&mut self, link: &VoteLink, kid: &Digest64, bond: &[u8; 32]) -> Result<Result<(), JournalRefusal>, WalletError> {
        self.reserve_link(link, kid, Some(hex::encode(bond)))
    }

    fn reserve_link(&mut self, link: &VoteLink, kid: &Digest64, bond: Option<String>) -> Result<Result<(), JournalRefusal>, WalletError> {
        let message = hex::encode(link.message(&self.chain));
        let kid = hex::encode(kid);
        let (s2, t2) = (link.source_slot, link.target_slot);
        if self.floor.is_some_and(|f| s2 < f) {
            return Ok(Err(JournalRefusal::BelowFinal));
        }
        let ours = |r: &VoteRecord| (r.key_id == kid && r.period == link.period) || (bond.is_some() && r.bond == bond);
        for r in self.records.iter().filter(|r| ours(r)) {
            if r.message == message {
                return Ok(Ok(())); // the same vote again
            }
            let (s1, t1) = (r.source_slot, r.target_slot);
            if t1 == t2 {
                return Ok(Err(JournalRefusal::DoubleVote));
            }
            if (s1 < s2 && t2 < t1) || (s2 < s1 && t1 < t2) {
                return Ok(Err(JournalRefusal::SurroundVote));
            }
        }
        let r = VoteRecord { period: link.period, key_id: kid, source_slot: s2, target_slot: t2, message, bond };
        self.records.push(r);
        if let Err(e) = self.write(&self.records) {
            self.records.pop();
            return Err(e);
        }
        Ok(Ok(()))
    }
}

/// A registration proven ahead (public statement and its proof), waiting for its release height.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRegistration {
    pub bond: u32,
    pub period: u64,
    pub statement_hex: String,
    pub proof_hex: String,
    pub deadline_height: u64,
    pub release_height: u64,
    #[serde(default)]
    pub submitted_height: Option<u64>,
    /// Stake proof suite of `proof_hex` (absent in older queue files = 1).
    #[serde(default = "suite_one", skip_serializing_if = "is_suite_one")]
    pub proof_suite: u16,
    /// A weekly key for this week; `period` is then the week's first key period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub week: Option<u64>,
}

fn suite_one() -> u16 {
    z0_ledger::DEFAULT_STAKE_PROOF_SUITE
}

fn is_suite_one(s: &u16) -> bool {
    *s == z0_ledger::DEFAULT_STAKE_PROOF_SUITE
}

/// Registrations proven ahead, released one by one (file `<wallet>.registrations`, 0600).
pub struct RegistrationQueue {
    path: PathBuf,
    items: Vec<PendingRegistration>,
}

impl RegistrationQueue {
    pub fn open(path: &Path) -> Result<Self, WalletError> {
        let items = match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| WalletError::Format(format!("registration queue: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e.into()),
        };
        Ok(Self { path: path.to_path_buf(), items })
    }

    pub fn items(&self) -> &[PendingRegistration] {
        &self.items
    }

    pub fn contains(&self, bond: u32, period: u64) -> bool {
        self.items.iter().any(|i| i.bond == bond && i.period == period && i.week.is_none())
    }

    pub fn contains_week(&self, bond: u32, week: u64) -> bool {
        self.items.iter().any(|i| i.bond == bond && i.week == Some(week))
    }

    fn save(&self) -> Result<(), WalletError> {
        crate::store::write_private(&self.path, &serde_json::to_vec(&self.items).expect("queue serializes"))
    }

    /// Queue the registration of `term`, released at `release` (clamped into `window`);
    /// `period` is its first key period. The caller draws the release height, so a daemon
    /// under test controls it through its own number source.
    #[allow(clippy::too_many_arguments)]
    pub fn push_term(&mut self, bond: u32, term: KeyTerm, period: u64, statement: &[u8], proof: &[u8], proof_suite: u16, window: (u64, u64), release: u64) -> Result<(), WalletError> {
        let week = match term {
            KeyTerm::Period(_) if self.contains(bond, period) => return Ok(()),
            KeyTerm::Week(w) if self.contains_week(bond, w) => return Ok(()),
            KeyTerm::Week(w) => Some(w),
            KeyTerm::Period(_) => None,
        };
        let (earliest, deadline) = window;
        let release_height = if deadline <= earliest { earliest } else { release.clamp(earliest, deadline) };
        self.items.push(PendingRegistration {
            bond,
            period,
            statement_hex: hex::encode(statement),
            proof_hex: hex::encode(proof),
            deadline_height: deadline,
            release_height,
            submitted_height: None,
            proof_suite,
            week,
        });
        self.save()
    }

    /// Submit every registration due for the next block; drop those whose session key is on
    /// chain or whose deadline passed. Returns (released, dropped as expired). A registration
    /// the node refuses stays queued and the ones after it are still submitted; when the node
    /// cannot be reached the rest stays queued untried. Either way the first error is returned
    /// after the queue is saved.
    pub fn release(&mut self, rpc: &mut dyn NodeRpc, key_on_chain: impl Fn(&mut dyn NodeRpc, &PendingRegistration) -> bool) -> Result<(usize, usize), WalletError> {
        let height = rpc.call("getblockcount", json!({}))?.as_u64().unwrap_or(0);
        let next = height.saturating_add(1);
        let (mut released, mut expired) = (0, 0);
        let mut keep = vec![];
        let mut failed = None;
        let mut queue = std::mem::take(&mut self.items).into_iter();
        while let Some(mut it) = queue.next() {
            if key_on_chain(rpc, &it) {
                continue;
            }
            if next > it.deadline_height {
                expired += 1;
                continue;
            }
            let resubmit = it.submitted_height.is_some_and(|h| next > h + 10);
            if next >= it.release_height && (it.submitted_height.is_none() || resubmit) {
                let r = rpc.request(
                    "submitattestation",
                    crate::stake::with_suite(json!({"statement_hex": it.statement_hex, "proof_hex": it.proof_hex}), it.proof_suite),
                );
                match r {
                    Ok(_) => {
                        released += 1;
                        it.submitted_height = Some(height);
                    }
                    Err(CallFailure::Answer(WalletError::Node(m))) if m.contains("already pending") || m.contains("conflicts") || m.contains("VoteNullifierUsed") => it.submitted_height = Some(height),
                    Err(CallFailure::Answer(e)) => {
                        failed.get_or_insert(e);
                    }
                    Err(f) => {
                        failed.get_or_insert(f.into_error());
                        keep.push(it);
                        keep.extend(queue);
                        break;
                    }
                }
            }
            keep.push(it);
        }
        self.items = keep;
        self.save()?;
        match failed {
            Some(e) => Err(e),
            None => Ok((released, expired)),
        }
    }
}

/// The session key id a queued registration publishes (to see whether it is on chain).
pub fn registration_key_id(it: &PendingRegistration) -> Option<Digest64> {
    let bytes = hex::decode(&it.statement_hex).ok()?;
    let s = z0_stake::AttestationStatement::from_bytes(&bytes).ok()?;
    Some(key_id(&s.session_public_key))
}

/// Whether the session key of `it` is in its period's voter set.
pub fn registered_on_chain(rpc: &mut dyn NodeRpc, it: &PendingRegistration) -> bool {
    let Some(kid) = registration_key_id(it).map(hex::encode) else { return false };
    let Ok(keys) = rpc.call("getvotekeys", json!({"period": it.period})) else { return false };
    keys.get("keys").and_then(Value::as_array).is_some_and(|ks| ks.iter().any(|k| k.get("key_id").and_then(Value::as_str) == Some(kid.as_str())))
}

/// Blocks the chain may be ahead of the height a wallet has checked.
pub const HEIGHT_MARGIN: u64 = 240;

/// What the answers of a third-party node are held to: the network's own rules and the highest
/// block the chain can have by the headers the wallet checked itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeLimit {
    /// The height the wallet checked.
    pub checked: u64,
    /// The highest height that is believed.
    pub height: u64,
    pub epoch_blocks: u64,
    /// `(checkpoint interval, key period)` in blocks; none on a chain without finality.
    pub finality: Option<(u64, u64)>,
}

impl NodeLimit {
    /// Under `rules`, for a wallet that checked the chain up to `checked`, `elapsed` ago.
    pub fn new(rules: &crate::headers::LightRules, checked: u64, elapsed: std::time::Duration) -> Self {
        // Blocks may come a little faster than their target time.
        let since = elapsed.as_secs().saturating_mul(9) / (8 * rules.timing.block_seconds.max(1));
        Self {
            checked,
            height: checked.saturating_add(since).saturating_add(HEIGHT_MARGIN),
            epoch_blocks: rules.timing.epoch_blocks.max(1),
            finality: rules.finality.map(|p| (p.checkpoint_interval.max(1), p.key_period_blocks.max(1))),
        }
    }

    /// The staking epoch of the block at `height`.
    pub fn epoch_of(&self, height: u64) -> u64 {
        height / self.epoch_blocks
    }

    /// Whether `link` is a link of this chain up to the limit: its target is a checkpoint the
    /// chain can have, in the key period the link names.
    pub fn allows(&self, link: &VoteLink) -> bool {
        let Some((interval, period)) = self.finality else { return false };
        let target = link.target_slot.checked_mul(interval).filter(|h| *h <= self.height);
        link.source_slot < link.target_slot && target.is_some_and(|h| h / period == link.period)
    }

    /// Whether a key for `term` may be registered yet: next week's, or one of the next two epochs.
    pub fn may_register(&self, term: KeyTerm) -> bool {
        match term {
            KeyTerm::Week(w) => w <= self.epoch_of(self.height) / z0_ledger::finality::WEEK_EPOCHS + 1,
            KeyTerm::Period(q) => self.finality.is_some_and(|(_, k)| q <= self.height.saturating_add(2 * self.epoch_blocks) / k),
        }
    }

    /// The last height a registration window can end at.
    pub fn last_deadline(&self) -> u64 {
        self.height.saturating_add(2 * z0_ledger::finality::WEEK_EPOCHS * self.epoch_blocks)
    }
}

/// A step that did not vote: the third-party node's target is not one the wallet can check.
pub const TARGET_NOT_CHECKED: &str = "no vote through a public node: its target is not on the chain this wallet has checked";

/// What one duty step did, per bond.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoteReport {
    pub target: Option<(u64, u64, u64)>,
    /// Bonds that voted with a per-period key in a week that has weekly keys.
    pub period_keys: Vec<u32>,
    /// Registrations released from the queue this step, and dropped as expired.
    pub released: usize,
    pub expired: usize,
    /// Why the node refused a queued registration, or why there was no vote.
    pub notes: Vec<String>,
    /// (bond label, status): `voted`, `pending`, `not registered by this installation` (no
    /// registration, or another machine's), `ejected`, `journal behind the chain` (an older
    /// copy of the journal: no vote in this period), `refused: ...`, `not accepted: ...`.
    pub bonds: Vec<(u32, String)>,
}

/// The voting duty of a set of bonds against one node.
pub struct VoteDuty {
    chain: ChainId,
    journal: VoteJournal,
    queue: Option<RegistrationQueue>,
    limit: Option<NodeLimit>,
}

impl VoteDuty {
    pub fn new(chain: ChainId, journal: VoteJournal) -> Self {
        Self { chain, journal, queue: None, limit: None }
    }

    /// What a third-party node is held to. Without it no vote goes through one.
    pub fn set_limit(&mut self, limit: Option<NodeLimit>) {
        self.limit = limit;
    }

    /// Release pre-proven registrations from `queue` before voting.
    pub fn with_queue(mut self, queue: RegistrationQueue) -> Self {
        self.queue = Some(queue);
        self
    }

    pub fn queue(&self) -> Option<&RegistrationQueue> {
        self.queue.as_ref()
    }

    pub fn queue_mut(&mut self) -> Option<&mut RegistrationQueue> {
        self.queue.as_mut()
    }

    pub fn journal(&self) -> &VoteJournal {
        &self.journal
    }

    /// The session public key of `bond` for `period` (what its registration must carry).
    pub fn session_public_key(&self, bond: &VoterBond, period: u64) -> Vec<u8> {
        VoteSigner::from_seed(&session_seed(bond, &self.chain, period, &self.journal.installation)).public_key()
    }

    /// The session key seed of `bond` for `period` (the registration's session key).
    pub fn session_seed(&self, bond: &VoterBond, period: u64) -> Zeroizing<[u8; 32]> {
        session_seed(bond, &self.chain, period, &self.journal.installation)
    }

    /// The session key seed of `bond` for a key period or a week.
    pub fn term_seed(&self, bond: &VoterBond, term: KeyTerm) -> Zeroizing<[u8; 32]> {
        match term {
            KeyTerm::Period(q) => self.session_seed(bond, q),
            KeyTerm::Week(w) => week_session_seed(bond, &self.chain, w, &self.journal.installation),
        }
    }

    pub fn term_public_key(&self, bond: &VoterBond, term: KeyTerm) -> Vec<u8> {
        VoteSigner::from_seed(&self.term_seed(bond, term)).public_key()
    }

    /// The claim binding signature of `bond`'s key for `term` over `message`
    /// (`z0_stake::voter_binding_message`).
    pub fn sign_binding(&self, bond: &VoterBond, term: KeyTerm, message: &Digest64) -> Result<Vec<u8>, WalletError> {
        VoteSigner::from_seed(&self.term_seed(bond, term)).sign_binding(message).map_err(WalletError::Keys)
    }

    /// Sign the node's current vote target with every bond whose key of the target's period is
    /// this installation's registered key.
    pub fn step(&mut self, rpc: &mut dyn NodeRpc, bonds: &[VoterBond]) -> Result<VoteReport, WalletError> {
        let mut rep = VoteReport::default();
        if let Some(q) = self.queue.as_mut() {
            // A registration the node refuses holds back no votes.
            match q.release(rpc, registered_on_chain) {
                Ok(done) => (rep.released, rep.expired) = done,
                Err(e @ WalletError::Node(_)) => rep.notes.push(format!("registration: {e}")),
                Err(e) => return Err(e),
            }
        }
        let t = rpc.call("getvotetarget", json!({}))?;
        if t.is_null() {
            return Ok(rep);
        }
        let bad = || WalletError::Format("node response: vote target".into());
        let link = VoteLink::from_bytes(&hex::decode(t.get("link_hex").and_then(Value::as_str).ok_or_else(bad)?).map_err(|_| bad())?).ok_or_else(bad)?;
        rep.target = Some((link.period, link.source_slot, link.target_slot));
        if rpc.third_party() {
            // Records and floor stay as they are: only the wallet's own node says what is final.
            if !self.limit.is_some_and(|l| l.allows(&link)) {
                rep.notes.push(TARGET_NOT_CHECKED.into());
                return Ok(rep);
            }
        } else if let Some(f) = rpc.call("getfinality", json!({})).ok().and_then(|f| f.get("final_slot").and_then(Value::as_u64)) {
            self.journal.prune_final(f.min(link.source_slot))?;
        }
        let floor = self.journal.floor().unwrap_or(0);
        let keys = rpc.call("getvotekeys", json!({"period": link.period}))?;
        let week = keys.get("week").and_then(Value::as_u64);
        let keys = keys.get("keys").and_then(Value::as_array).cloned().unwrap_or_default();
        for b in bonds {
            let mut registered = false;
            for term in [Some(KeyTerm::Period(link.period)), week.map(KeyTerm::Week)].into_iter().flatten() {
                let Some(status) = self.vote_with(rpc, &link, floor, &keys, b, term)? else { continue };
                registered = true;
                if week.is_some() && matches!(term, KeyTerm::Period(_)) {
                    rep.period_keys.push(b.label);
                }
                rep.bonds.push((b.label, status));
            }
            if !registered {
                rep.bonds.push((b.label, "not registered by this installation".into()));
            }
        }
        Ok(rep)
    }

    fn vote_with(&mut self, rpc: &mut dyn NodeRpc, link: &VoteLink, floor: u64, keys: &[Value], b: &VoterBond, term: KeyTerm) -> Result<Option<String>, WalletError> {
        let seed = self.term_seed(b, term);
        let bond = bond_id(b, &self.chain);
        vote_with_seed(&mut self.journal, &self.chain, rpc, link, floor, keys, &seed, &bond)
    }
}

/// Sign `link` with the session key of `seed` if it is among `keys` (a `getvotekeys` answer),
/// through `journal` under the bond tag `bond`. None when the key is not registered.
#[allow(clippy::too_many_arguments)]
pub fn vote_with_seed(
    journal: &mut VoteJournal,
    chain: &ChainId,
    rpc: &mut dyn NodeRpc,
    link: &VoteLink,
    floor: u64,
    keys: &[Value],
    seed: &Zeroizing<[u8; 32]>,
    bond: &[u8; 32],
) -> Result<Option<String>, WalletError> {
    let signer = VoteSigner::from_seed(seed);
    let kid = key_id(&signer.public_key());
    let kid_hex = hex::encode(kid);
    // a key may be listed more than once: it votes at every place that names it
    let mut status = None;
    for k in keys.iter().filter(|k| k.get("key_id").and_then(Value::as_str) == Some(kid_hex.as_str())) {
        let s = vote_at(journal, chain, rpc, link, floor, k, &signer, &kid, bond)?;
        if status.is_none() || s == "voted" {
            status = Some(s);
        }
    }
    Ok(status)
}

#[allow(clippy::too_many_arguments)]
fn vote_at(
    journal: &mut VoteJournal,
    chain: &ChainId,
    rpc: &mut dyn NodeRpc,
    link: &VoteLink,
    floor: u64,
    k: &Value,
    signer: &VoteSigner,
    kid: &Digest64,
    bond: &[u8; 32],
) -> Result<String, WalletError> {
    let bad = || WalletError::Format("node response: vote keys".into());
    if k.get("ejected").and_then(Value::as_bool) == Some(true) {
        return Ok("ejected".into());
    }
    let index = k.get("index").and_then(Value::as_u64).ok_or_else(bad)?;
    let counted = k.get("links").and_then(Value::as_array).cloned().unwrap_or_default();
    let unknown = counted.iter().any(|l| match (l.get(0).and_then(Value::as_u64), l.get(1).and_then(Value::as_u64)) {
        (Some(s), Some(t)) => t > floor && !journal.holds(kid, link.period, s, t),
        _ => true,
    });
    if unknown {
        return Ok("journal behind the chain".into());
    }
    if let Err(r) = journal.reserve_for(link, kid, bond)? {
        return Ok(format!("refused: {r:?} against this journal"));
    }
    let sig = signer.sign(chain, link).map_err(|e| WalletError::Keys(format!("vote signature: {e:?}")))?;
    let r = rpc.call("submitvote", json!({"link_hex": hex::encode(link.to_bytes()), "key_index": index, "signature_hex": hex::encode(sig)}));
    Ok(match r {
        Ok(_) => "voted".to_string(),
        Err(WalletError::Node(m)) if m.contains("already pending") || m.contains("AlreadyCounted") => "pending".to_string(),
        Err(e) => format!("not accepted: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node at height 100 that refuses the registration with statement `refuse`, or cannot
    /// be reached for any submission (`down`).
    struct Node {
        refuse: &'static str,
        down: bool,
        submitted: Vec<String>,
    }

    impl NodeRpc for Node {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            self.request(method, params).map_err(CallFailure::into_error)
        }

        fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
            match method {
                "getblockcount" => Ok(json!(100)),
                "submitattestation" if self.down => Err(CallFailure::Unreachable("cannot reach node".into())),
                "submitattestation" => {
                    let s = params["statement_hex"].as_str().unwrap().to_string();
                    self.submitted.push(s.clone());
                    match s == self.refuse {
                        true => Err(CallFailure::Answer(WalletError::Node("refused: WrongDuty".into()))),
                        false => Ok(json!({})),
                    }
                }
                m => Err(CallFailure::Answer(WalletError::Node(format!("unexpected {m}")))),
            }
        }
    }

    /// A node with one vote target and the voter's key registered; `links` are the links the
    /// chain has counted for that key.
    struct VoteNode {
        link: VoteLink,
        key_id: String,
        links: Vec<[u64; 2]>,
        votes: usize,
        final_slot: Option<u64>,
        third_party: bool,
        /// Refuses every registration.
        refuses: bool,
    }

    impl VoteNode {
        fn new(link: VoteLink, key_id: String) -> Self {
            Self { link, key_id, links: vec![], votes: 0, final_slot: None, third_party: false, refuses: false }
        }
    }

    impl NodeRpc for VoteNode {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            self.request(method, params).map_err(CallFailure::into_error)
        }

        fn request(&mut self, method: &str, _: Value) -> Result<Value, CallFailure> {
            match method {
                "getvotetarget" => Ok(json!({"link_hex": hex::encode(self.link.to_bytes())})),
                "getvotekeys" => Ok(json!({"keys": [{"index": 0, "key_id": self.key_id, "ejected": false, "links": self.links}]})),
                "getfinality" => Ok(json!({"final_slot": self.final_slot})),
                "getblockcount" => Ok(json!(100)),
                "submitattestation" if self.refuses => Err(CallFailure::Answer(WalletError::Node("refused: WrongDuty".into()))),
                "submitvote" => {
                    self.votes += 1;
                    Ok(json!({}))
                }
                m => Err(CallFailure::Answer(WalletError::Node(format!("unexpected {m}")))),
            }
        }

        fn third_party(&self) -> bool {
            self.third_party
        }
    }

    /// A public node that names slots far ahead of the chain leaves no trace in the journal, and
    /// the wallet's own node goes on from where it was.
    #[test]
    fn a_public_node_cannot_move_the_journal_past_the_chain() {
        let d = std::env::temp_dir().join(format!("z0wallet-votelimit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let chain: ChainId = [7; 32];
        let path = d.join("w.votes");
        let bond = VoterBond { label: 1, voting_seed: Zeroizing::new([1; 32]), stake_secret: Zeroizing::new([2; 32]) };
        let link = |period: u64, s: u64, t: u64| VoteLink { sig_suite: 1, period, source_slot: s, source_id: [3; 64], target_slot: t, target_id: [4; 64] };
        let mut duty = VoteDuty::new(chain, VoteJournal::open_or_create(&path, chain).unwrap());
        let kid = |duty: &VoteDuty, q: u64| hex::encode(key_id(&duty.session_public_key(&bond, q)));
        // A checkpoint every 10 blocks, key periods of 60; the chain is at about block 260.
        let limit = NodeLimit { checked: 200, height: 260, epoch_blocks: 1440, finality: Some((10, 60)) };
        let far = 1u64 << 62;
        for (period, s, t, set) in [
            (far / 60, far - 1, far, Some(limit)),
            (u64::MAX / 60, u64::MAX - 1, u64::MAX, Some(limit)),
            // the next slot after the limit, a slot in another key period, a source after its target
            (4, 25, 27, Some(limit)),
            (9, 24, 25, Some(limit)),
            (4, 25, 25, Some(limit)),
            // an honest link, for a wallet that knows no rules
            (4, 24, 25, None),
        ] {
            let mut node = VoteNode { third_party: true, final_slot: Some(u64::MAX), ..VoteNode::new(link(period, s, t), kid(&duty, period)) };
            duty.set_limit(set);
            let rep = duty.step(&mut node, std::slice::from_ref(&bond)).unwrap();
            assert_eq!((rep.notes, node.votes), (vec![TARGET_NOT_CHECKED.to_string()], 0), "{s} -> {t}");
            assert_eq!((duty.journal().floor(), duty.journal().records().len()), (None, 0), "{s} -> {t}");
        }
        // An honest target is voted for, and a false final slot drops nothing.
        duty.set_limit(Some(limit));
        let mut node = VoteNode { third_party: true, final_slot: Some(u64::MAX), ..VoteNode::new(link(4, 24, 25), kid(&duty, 4)) };
        assert_eq!(duty.step(&mut node, std::slice::from_ref(&bond)).unwrap().bonds, vec![(1, "voted".to_string())]);
        assert_eq!((duty.journal().floor(), duty.journal().records().len()), (None, 1));
        node.link = VoteLink { target_id: [5; 64], ..link(4, 24, 25) };
        assert_eq!(duty.step(&mut node, std::slice::from_ref(&bond)).unwrap().bonds, vec![(1, "refused: DoubleVote against this journal".to_string())]);
        drop(duty);

        let mut duty = VoteDuty::new(chain, VoteJournal::open_or_create(&path, chain).unwrap());
        let mut own = VoteNode { links: vec![[24, 25]], final_slot: Some(24), ..VoteNode::new(link(4, 25, 26), kid(&duty, 4)) };
        assert_eq!(duty.step(&mut own, std::slice::from_ref(&bond)).unwrap().bonds, vec![(1, "voted".to_string())]);
        assert_eq!(duty.journal().floor(), Some(24));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_refused_registration_holds_back_no_votes() {
        let d = std::env::temp_dir().join(format!("z0wallet-regvote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let chain: ChainId = [7; 32];
        let bond = VoterBond { label: 1, voting_seed: Zeroizing::new([1; 32]), stake_secret: Zeroizing::new([2; 32]) };
        let mut q = RegistrationQueue::open(&d.join("w.registrations")).unwrap();
        q.push_term(1, KeyTerm::Period(5), 5, &[1], &[0xAA], z0_ledger::DEFAULT_STAKE_PROOF_SUITE, (50, 200), 50).unwrap();
        let mut duty = VoteDuty::new(chain, VoteJournal::open_or_create(&d.join("w.votes"), chain).unwrap()).with_queue(q);
        let link = VoteLink { sig_suite: 1, period: 4, source_slot: 9, source_id: [3; 64], target_slot: 10, target_id: [4; 64] };
        let kid = hex::encode(key_id(&duty.session_public_key(&bond, 4)));
        let mut node = VoteNode { refuses: true, ..VoteNode::new(link, kid) };
        let rep = duty.step(&mut node, std::slice::from_ref(&bond)).unwrap();
        assert_eq!((rep.bonds, node.votes), (vec![(1, "voted".to_string())], 1));
        assert!(rep.notes.len() == 1 && rep.notes[0].contains("WrongDuty"), "{:?}", rep.notes);
        assert_eq!(duty.queue().unwrap().items().len(), 1, "tried again until its deadline");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn an_older_copy_of_the_journal_does_not_vote_again() {
        let d = std::env::temp_dir().join(format!("z0wallet-votejournal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let chain: ChainId = [7; 32];
        let (path, backup) = (d.join("w.votes"), d.join("backup.votes"));
        let bond = VoterBond { label: 1, voting_seed: Zeroizing::new([1; 32]), stake_secret: Zeroizing::new([2; 32]) };
        let link = |target_slot: u64, tag: u8| VoteLink { sig_suite: 1, period: 4, source_slot: 9, source_id: [3; 64], target_slot, target_id: [tag; 64] };

        // The journal as it is backed up: no vote yet.
        let mut duty = VoteDuty::new(chain, VoteJournal::open_or_create(&path, chain).unwrap());
        std::fs::copy(&path, &backup).unwrap();
        let key_id = hex::encode(key_id(&duty.session_public_key(&bond, 4)));
        let mut node = VoteNode::new(link(10, 0xA), key_id);
        let rep = duty.step(&mut node, std::slice::from_ref(&bond)).unwrap();
        assert_eq!((rep.bonds, node.votes), (vec![(1, "voted".to_string())], 1));
        // The vote is counted on the chain; the same journal goes on to the next slot.
        node.links = vec![[9, 10]];
        node.link = link(11, 0xB);
        let rep = duty.step(&mut node, std::slice::from_ref(&bond)).unwrap();
        assert_eq!((rep.bonds, node.votes), (vec![(1, "voted".to_string())], 2));
        // It never signs another block for a slot it voted on.
        node.link = link(11, 0xC);
        let rep = duty.step(&mut node, std::slice::from_ref(&bond)).unwrap();
        assert_eq!((rep.bonds, node.votes), (vec![(1, "refused: DoubleVote against this journal".to_string())], 2));
        drop(duty);

        // The backup is put back: same keys, no record of the two votes. The chain has
        // counted them, so this journal signs nothing in the period, not even for a new slot.
        std::fs::copy(&backup, &path).unwrap();
        let mut duty = VoteDuty::new(chain, VoteJournal::open_or_create(&path, chain).unwrap());
        node.links = vec![[9, 10], [9, 11]];
        for (slot, tag) in [(11, 0xC), (12, 0xD)] {
            node.link = link(slot, tag);
            let rep = duty.step(&mut node, std::slice::from_ref(&bond)).unwrap();
            assert_eq!((rep.bonds, node.votes), (vec![(1, "journal behind the chain".to_string())], 2));
        }
    }

    #[test]
    fn the_next_key_period_does_not_surround_the_last_one() {
        let d = std::env::temp_dir().join(format!("z0wallet-votekeys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let chain: ChainId = [7; 32];
        let bond = VoterBond { label: 1, voting_seed: Zeroizing::new([1; 32]), stake_secret: Zeroizing::new([2; 32]) };
        let link = |period: u64, s: u64, t: u64| VoteLink { sig_suite: 1, period, source_slot: s, source_id: [3; 64], target_slot: t, target_id: [4; 64] };
        let mut duty = VoteDuty::new(chain, VoteJournal::open_or_create(&d.join("w.votes"), chain).unwrap());
        let kid = |duty: &VoteDuty, q: u64| hex::encode(key_id(&duty.session_public_key(&bond, q)));
        let mut node = VoteNode::new(link(4, 9, 10), kid(&duty, 4));
        assert_eq!(duty.step(&mut node, std::slice::from_ref(&bond)).unwrap().bonds, vec![(1, "voted".to_string())]);
        // Period 5 has another key. After a reorg the node offers 8 -> 30, which surrounds 9 -> 10.
        node.link = link(5, 8, 30);
        node.key_id = kid(&duty, 5);
        let rep = duty.step(&mut node, std::slice::from_ref(&bond)).unwrap();
        assert_eq!((rep.bonds, node.votes), (vec![(1, "refused: SurroundVote against this journal".to_string())], 1));
        node.link = link(5, 10, 30);
        assert_eq!(duty.step(&mut node, std::slice::from_ref(&bond)).unwrap().bonds, vec![(1, "voted".to_string())]);
        assert!(duty.journal().records().iter().all(|r| r.bond == Some(hex::encode(bond_id(&bond, &chain)))));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn final_records_are_dropped_and_stay_refused() {
        let d = std::env::temp_dir().join(format!("z0wallet-voteprune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let chain: ChainId = [7; 32];
        let path = d.join("w.votes");
        let (kid, bond) = ([5; 64], [6; 32]);
        let link = |s: u64, t: u64, tag: u8| VoteLink { sig_suite: 1, period: 4, source_slot: s, source_id: [3; 64], target_slot: t, target_id: [tag; 64] };
        let mut j = VoteJournal::open_on(&path, chain, Some([1; 32])).unwrap();
        for t in 10..20 {
            assert_eq!(j.reserve_for(&link(t - 1, t, 0xA), &kid, &bond).unwrap(), Ok(()));
        }
        assert_eq!(j.prune_final(14).unwrap(), 5);
        assert_eq!(j.prune_final(12).unwrap(), 0, "the floor never goes down");
        assert_eq!(j.records().len(), 5);
        // What the dropped records refused is still refused.
        assert_eq!(j.reserve_for(&link(12, 13, 0xB), &kid, &bond).unwrap(), Err(JournalRefusal::BelowFinal));
        assert_eq!(j.reserve_for(&link(8, 30, 0xB), &kid, &bond).unwrap(), Err(JournalRefusal::BelowFinal));
        assert_eq!(j.reserve_for(&link(15, 17, 0xB), &kid, &bond).unwrap(), Err(JournalRefusal::DoubleVote));
        assert_eq!(j.reserve_for(&link(19, 20, 0xA), &kid, &bond).unwrap(), Ok(()));
        let before = (j.floor(), j.records().to_vec());
        drop(j);

        // A crash after the temporary file was written and before the rename: the journal
        // opens as it was.
        std::fs::write(d.join("w.votes.tmp-1"), b"{\"format\":").unwrap();
        let j = VoteJournal::open_on(&path, chain, Some([1; 32])).unwrap();
        assert_eq!((j.floor(), j.records().to_vec()), before);
        drop(j);

        // The duty prunes to the node's final slot, never above the source it signs from, and
        // counted links below the floor do not make the journal look behind.
        let bond = VoterBond { label: 1, voting_seed: Zeroizing::new([1; 32]), stake_secret: Zeroizing::new([2; 32]) };
        let path = d.join("d.votes");
        let mut duty = VoteDuty::new(chain, VoteJournal::open_or_create(&path, chain).unwrap());
        let key_id = hex::encode(key_id(&duty.session_public_key(&bond, 4)));
        let mut node = VoteNode::new(link(9, 10, 0xA), key_id);
        for t in 10..14 {
            node.link = link(t - 1, t, 0xA);
            assert_eq!(duty.step(&mut node, std::slice::from_ref(&bond)).unwrap().bonds, vec![(1, "voted".to_string())]);
            node.links.push([t - 1, t]);
        }
        node.final_slot = Some(40);
        node.link = link(12, 14, 0xA);
        assert_eq!(duty.step(&mut node, std::slice::from_ref(&bond)).unwrap().bonds, vec![(1, "voted".to_string())]);
        assert_eq!(duty.journal().floor(), Some(12));
        assert_eq!(duty.journal().records().iter().map(|r| r.target_slot).collect::<Vec<_>>(), vec![13, 14]);
        drop(duty);
        let duty = VoteDuty::new(chain, VoteJournal::open_or_create(&path, chain).unwrap());
        assert_eq!((duty.journal().floor(), duty.journal().records().len()), (Some(12), 2), "after a restart");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_failed_release_keeps_the_registrations_after_it() {
        let d = std::env::temp_dir().join(format!("z0wallet-regqueue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("w.registrations");
        let mut q = RegistrationQueue::open(&path).unwrap();
        for period in 1..=4u64 {
            // Due now (release height 50), in time until height 200.
            q.push_term(0, KeyTerm::Period(period), period, &[period as u8], &[0xAA], z0_ledger::DEFAULT_STAKE_PROOF_SUITE, (50, 50), 50).unwrap();
            q.items[period as usize - 1].deadline_height = 200;
        }
        q.save().unwrap();
        let never = |_: &mut dyn NodeRpc, _: &PendingRegistration| false;

        // The node refuses the second one: it stays queued, and so do the two after it, which
        // were submitted all the same.
        let mut node = Node { refuse: "02", down: false, submitted: vec![] };
        let e = q.release(&mut node, never).unwrap_err();
        assert!(e.to_string().contains("WrongDuty"), "{e}");
        assert_eq!(node.submitted, vec!["01", "02", "03", "04"]);
        let state = |q: &RegistrationQueue| q.items().iter().map(|i| (i.period, i.submitted_height)).collect::<Vec<_>>();
        assert_eq!(state(&q), vec![(1, Some(100)), (2, None), (3, Some(100)), (4, Some(100))]);
        assert_eq!(state(&RegistrationQueue::open(&path).unwrap()), state(&q), "saved");

        // The node cannot be reached: nothing is lost and nothing is marked as submitted.
        for it in &mut q.items {
            it.submitted_height = None;
        }
        let mut node = Node { refuse: "", down: true, submitted: vec![] };
        assert!(q.release(&mut node, never).unwrap_err().to_string().contains("cannot reach"));
        assert_eq!(state(&q), vec![(1, None), (2, None), (3, None), (4, None)]);
        assert_eq!(RegistrationQueue::open(&path).unwrap().items().len(), 4);

        // Back again: all four go out.
        let mut node = Node { refuse: "", down: false, submitted: vec![] };
        assert_eq!(q.release(&mut node, never).unwrap(), (4, 0));
        assert_eq!(state(&q).iter().filter(|(_, s)| *s == Some(100)).count(), 4);
        std::fs::remove_dir_all(&d).ok();
    }
}
