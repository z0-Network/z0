//! Wallet staking (phase P6): bond keys, bond creation
//! and exit, the staking keystore and the wallet's view of its bonds and claims.
//!
//! **NOT PRIVATE.** Until the stake proof engine (P2) exists, nodes verify stake transactions
//! with `NativeStakeVerifier`: the "proof" is the private prover transport, which reveals
//! the bond opening, the stake secret `k` and the keys to every node. Anyone who sees one of
//! this wallet's stake transactions can link all epochs of that bond. The wallet says so on
//! every staking screen while the node reports a dev-native verifier.
//!
//! # Keys (one set per bond, derived)
//!
//! `stake_root = SHA3-256("z0.wallet.stake-root.v1" | owner ML-DSA seed | nullifier secret)`,
//! from the wallet's spending keys (which every backup holds). Bond `i` of chain `c` gets, from
//! `SHA3-512(domain | root | c | i | label)`: its voting ML-DSA-87 seed, its bond nullifier secret,
//! its stake secret `k` (canonical in GF(2^255-19)), serial and blinding. The bond's owner key
//! is the wallet's own ML-DSA key (bond creation and exit need it; the daemon never does).
//! Claims deliberately do NOT use subaddresses (`crate::subaddress`): a subaddress shares the
//! wallet's ML-DSA owner key and ML-KEM key, the P1 checker refuses a claim to the bond's owner
//! key, and a claim opening publishes its capability in full, so claims to subaddresses would
//! all be linkable to each other and to the wallet. Each claim has its own derived key set.
//! Each epoch's claim note goes to a FRESH capability (proposal section 3.2): claim keys of
//! `(bond i, epoch e)` derive from the same root, so the wallet can spend them and a restore
//! finds them again. Consequences:
//!
//! * **Restore needs nothing new.** The existing backup (sealed spending keys + recovery key)
//!   is enough: [`recover_bonds`] derives bond `0, 1, 2, ...` and matches them against the public
//!   bond registry (`getbonds`), then a rescan finds every claim. A backup made before a bond
//!   existed still recovers it. Up to [`RECOVERY_GAP`] unused indices are tried past the last hit.
//! * **One phrase, several computers.** Each wallet file matches the registry entries added
//!   since it last looked ([`recover_bonds_from`]), and a creation takes [`next_unused_index`]:
//!   never an index already on chain, whichever file made it.
//! * The wallet file additionally keeps (encrypted, in the v2 payload) each bond's index, terms,
//!   commitment and transactions ([`StakingState`]), and the keystore key.
//!
//! # Staking keystore (separate from the idle auto-lock)
//!
//! The daemon needs, per bond, only the HOT material: the bond opening, `k`, the voting key seed
//! and the public claim capabilities (precomputed for every epoch of the term). It can sign
//! attestations and deanonymize its bonds, but it cannot spend anything: no owner key, no
//! nullifier secrets, no claim keys. This lives in `<wallet>.staking`, AES-256-GCM under a
//! random 32-byte keystore key `K_s` that is stored inside the encrypted wallet payload. Opting
//! in to auto-attest unlocks the wallet once (passphrase -> data key -> `K_s`) and hands only
//! `K_s` to the daemon, which keeps it in memory for the session; the GUI's idle auto-lock wipes
//! the data key but not `K_s`, so the daemon keeps attesting while the wallet is locked. Turning
//! auto-attest off, signing out or quitting wipes it. Trade-off: while staking is on, a memory
//! dump of the wallet process yields `K_s` (hot keys: attest and deanonymize, not spend); the
//! alternative, a separate staking passphrase, would add a second secret users lose.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256, Sha3_512};
use z0_core::Amount;
use z0_crypto::{seal_for_relation, AuthorizationKey, RecipientKey};
use z0_relation::{
    output_encryption_context, ChainId, InputWitness, TransportContext, MerklePath, NoteOpening, NoteParameters, NotePolicy,
    NullifierSecret, OriginKindClaim, OriginRecord, PaymentOutput, RecipientCapability, WalletKeys, NATIVE_ASSET_ID,
};
use z0_stake::{
    activation_delay_for, check_transport_bond_create_bound, check_transport_bond_exit_with, check_transport_unbond, decode_transport_bond_create_input,
    decode_transport_bond_exit_input, decode_transport_unbond_input, denominations_for, encode_private_transport_bond_create,
    encode_private_transport_bond_exit, encode_private_transport_unbond, unbond_leave_epoch, BondCreateStatement, BondCreateWitness,
    BondExitStatement, BondExitWitness, BondNote, BondParameters, ExitOutputWitness, StakeParams, TransportBondCreateContext,
    TransportBondExitContext, TransportStakeOriginWitness, TransportUnbondContext, StakeSecret, UnbondStatement, UnbondWitness,
    DENOMINATIONS, EPOCH_BLOCKS, OPEN_TERM_EPOCHS, OPEN_UNLOCK_EPOCH, TERM_MENU_EPOCHS, UNLOCK_LAG_EPOCHS,
};
use zeroize::Zeroizing;

use crate::node::{node_info, NodeRpc};
use crate::scan::{hex64, ExpectedOutput, Note, PendingSpend, ScanState};
use crate::send::{parse_context, spent_or_pending};
use crate::{format_amount, Wallet, WalletError};

/// Unused bond indices tried past the last one found when recovering bonds.
pub const RECOVERY_GAP: u32 = 20;
const CLAIM_KEY_THREADS: usize = 4;
/// Bond creation and exit fee in atoms (the standard `zero` tier; fees are burned).
pub const DEFAULT_STAKE_FEE: u64 = 0;
/// What is not final about the proofs this wallet makes (payments and stake transactions).
/// Shown with every staking and sending command and on the About page, on every network.
pub const PROOF_NOTICE: &str = "main and test proofs are zero-knowledge, PQ128 (fork-pq128-zk-m5pre-k2-list4) under the list-decoding bound of BCHKS25, not yet refereed, about 117 bits under refereed bounds; dev networks with upstream-suites use the 100-bit, non-zero-knowledge set";
/// Shown in addition when the node verifies stake transactions natively (dev networks only):
/// the stake witness itself is published.
pub const DEV_NATIVE_NOTICE: &str = "dev-native staking: this node publishes the stake witness (NOT private; dev networks only)";

const ROOT_DOMAIN: &[u8] = b"z0.wallet.stake-root.v1";
const BOND_DOMAIN: &[u8] = b"z0.wallet.stake-bond.v1";
const CLAIM_DOMAIN: &[u8] = b"z0.wallet.stake-claim.v1";
const KEYSTORE_FORMAT: &str = "z0-staking-keystore";
const KEYSTORE_VERSION: u32 = 1;

fn err(m: impl Into<String>) -> WalletError {
    WalletError::Format(m.into())
}

fn keys_err(e: impl std::fmt::Debug) -> WalletError {
    WalletError::Keys(format!("{e:?}"))
}

fn framed(hash: &mut impl Digest, field: &[u8]) {
    hash.update((field.len() as u32).to_be_bytes());
    hash.update(field);
}

// Derivation

/// The wallet's staking root (secret: derives every bond and claim key).
pub struct StakeRoot(Zeroizing<[u8; 32]>);

/// One bond's derived secrets. No Debug or Clone.
pub struct BondSecrets {
    pub index: u32,
    pub voting_seed: Zeroizing<[u8; 32]>,
    pub voting: AuthorizationKey,
    pub nullifier: NullifierSecret,
    pub stake: StakeSecret,
    pub serial: [u8; 32],
    pub blinding: [u8; 32],
}

impl StakeRoot {
    pub fn from_keys(keys: &WalletKeys) -> Self {
        let mut h = Sha3_256::new();
        framed(&mut h, ROOT_DOMAIN);
        framed(&mut h, keys.authorization_key().export_backup_seed().as_slice());
        framed(&mut h, keys.nullifier_secret().export_backup().as_slice());
        Self(Zeroizing::new(h.finalize().into()))
    }

    fn wide(&self, domain: &[u8], chain: &ChainId, index: u32, label: &[u8], extra: &[u8]) -> Zeroizing<[u8; 64]> {
        let mut h = Sha3_512::new();
        framed(&mut h, domain);
        framed(&mut h, self.0.as_slice());
        framed(&mut h, chain);
        framed(&mut h, &index.to_be_bytes());
        framed(&mut h, label);
        framed(&mut h, extra);
        Zeroizing::new(h.finalize().into())
    }

    fn take32(w: &[u8; 64]) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&w[..32]);
        out
    }

    /// The secrets of bond `index` on `chain`.
    pub fn bond(&self, chain: &ChainId, index: u32) -> Result<BondSecrets, WalletError> {
        let voting_seed = Self::take32(&self.wide(BOND_DOMAIN, chain, index, b"voting", b""));
        let voting = AuthorizationKey::from_backup_seed(voting_seed.clone()).map_err(keys_err)?;
        let nullifier = NullifierSecret::from_bytes(*Self::take32(&self.wide(BOND_DOMAIN, chain, index, b"nullifier", b"")));
        // k must be canonical in GF(2^255 - 19): clear the top bit, and on the (2^-250) chance
        // of a value in [p, 2^255) take the next counter.
        let mut stake = None;
        for counter in 0u32..16 {
            let mut k = Self::take32(&self.wide(BOND_DOMAIN, chain, index, b"stake-secret", &counter.to_be_bytes()));
            k[0] &= 0x7F;
            if let Ok(s) = StakeSecret::from_backup(k) {
                stake = Some(s);
                break;
            }
        }
        let stake = stake.ok_or_else(|| WalletError::Keys("stake secret derivation".into()))?;
        Ok(BondSecrets {
            index,
            voting_seed,
            voting,
            nullifier,
            stake,
            serial: *Self::take32(&self.wide(BOND_DOMAIN, chain, index, b"serial", b"")),
            blinding: *Self::take32(&self.wide(BOND_DOMAIN, chain, index, b"blinding", b"")),
        })
    }

    /// The spending keys of the claim note of bond `index` for `epoch` (a fresh capability per
    /// claim).
    pub fn claim_keys(&self, chain: &ChainId, index: u32, epoch: u64) -> Result<WalletKeys, WalletError> {
        let e = epoch.to_be_bytes();
        let auth = Self::take32(&self.wide(CLAIM_DOMAIN, chain, index, b"owner", &e));
        let kem = self.wide(CLAIM_DOMAIN, chain, index, b"recipient", &e);
        let nf = Self::take32(&self.wide(CLAIM_DOMAIN, chain, index, b"nullifier", &e));
        Ok(WalletKeys::from_parts(
            AuthorizationKey::from_backup_seed(auth).map_err(keys_err)?,
            RecipientKey::from_backup_seed(kem).map_err(keys_err)?,
            NullifierSecret::from_bytes(*nf),
        ))
    }

    /// The public claim capability of bond `index` for `epoch`, in `form` (the form of the
    /// wallet's own capability, [`ClaimForm::of`]).
    pub fn claim_capability(&self, chain: &ChainId, index: u32, epoch: u64, form: &ClaimForm) -> Result<Vec<u8>, WalletError> {
        Ok(form.capability(&self.claim_keys(chain, index, epoch)?, chain)?.to_bytes())
    }

    /// [`Self::claim_capability`] for each of `epochs`, on a few threads: a bond has hundreds.
    fn claim_capabilities(&self, chain: &ChainId, index: u32, epochs: &[u64], form: &ClaimForm) -> Result<Vec<Vec<u8>>, WalletError> {
        let derive = |part: &[u64]| part.iter().map(|e| self.claim_capability(chain, index, *e, form)).collect::<Result<Vec<_>, _>>();
        let derive = &derive;
        std::thread::scope(|s| {
            let parts: Vec<_> = epochs.chunks(epochs.len().div_ceil(CLAIM_KEY_THREADS).max(1)).map(|part| s.spawn(move || derive(part))).collect();
            let mut all = Vec::with_capacity(epochs.len());
            for part in parts {
                all.extend(part.join().map_err(|_| err("claim keys"))??);
            }
            Ok(all)
        })
    }
}

/// The form of the capabilities a wallet derives for its staking claims: that of its own
/// capability, so a claim note is a note of the chain's note version (a version 3 chain pays
/// claims to version 3 capabilities only) whose owner binding the chain's payment suite proves.
#[derive(Clone, Debug)]
pub enum ClaimForm {
    /// A version 2 capability (note version 2 chains).
    V2,
    /// A version 3 capability with the owner binding `SHA3-512(pk)` (the v1-binding suites).
    V3,
    /// A version 3 capability with the d2 owner binding of each claim key (the `pa2-d2...`
    /// suites), from the wallet's [`crate::OwnerBinder`].
    D2(crate::OwnerBinder),
}

impl PartialEq for ClaimForm {
    fn eq(&self, other: &Self) -> bool {
        matches!((self, other), (Self::V2, Self::V2) | (Self::V3, Self::V3) | (Self::D2(_), Self::D2(_)))
    }
}

/// The error of a claim key that needs the payment prover where none was found.
pub const NO_BINDER: &str = "this wallet's address has the d2 owner binding, which the payment prover computes: give --pa2-prover, set Z0_PA2_PROVER or put pa2-prover beside z0-wallet";

impl ClaimForm {
    /// The form of the wallet whose own capability is `own` and whose owner key is `keys`'.
    /// A capability with the d2 binding needs `binder` (the chain's payment suite), which must
    /// give exactly that binding for the owner key.
    pub fn of(own: &[u8], chain: &ChainId, keys: &WalletKeys, binder: Option<&crate::OwnerBinder>) -> Result<Self, WalletError> {
        let cap = RecipientCapability::from_bytes(own, *chain).map_err(keys_err)?;
        if cap.version() != z0_relation::TAGGED_CAPABILITY_VERSION {
            return Ok(Self::V2);
        }
        let pk = keys.authorization_key().public_key();
        if cap.owner_key_binding() == z0_relation::key_binding(&pk).map_err(keys_err)? {
            return Ok(Self::V3);
        }
        let Some(binder) = binder else {
            return Err(err(NO_BINDER));
        };
        if binder.binding(&pk)? != cap.owner_key_binding() {
            return Err(err("this wallet's capability has an owner binding that is neither SHA3-512 of its key nor the d2 binding of the chain's payment suite"));
        }
        Ok(Self::D2(binder.clone()))
    }

    /// The form of `wallet` (spending keys `keys`), with the wallet's owner binder.
    pub fn of_wallet(wallet: &Wallet, keys: &WalletKeys) -> Result<Self, WalletError> {
        Self::of(wallet.capability(), &wallet.chain_id(), keys, wallet.owner_binder())
    }

    /// The capability of `keys` in this form.
    pub fn capability(&self, keys: &WalletKeys, chain: &ChainId) -> Result<RecipientCapability, WalletError> {
        match self {
            Self::V2 => keys.recipient_capability(*chain),
            Self::V3 => keys.recipient_capability_v3(*chain, None),
            Self::D2(b) => keys.recipient_capability_v3(*chain, Some(b.binding(&keys.authorization_key().public_key())?)),
        }
        .map_err(keys_err)
    }
}

/// The derived keys that own `note` and their capability (a staking claim), or `None` for a note
/// of the wallet's own keys.
pub fn claim_owner(wallet: &Wallet, keys: &WalletKeys, note: &Note) -> Result<Option<(WalletKeys, RecipientCapability)>, WalletError> {
    let chain = wallet.chain_id();
    let Some(k) = keys_for_note(keys, &chain, note)? else { return Ok(None) };
    let cap = ClaimForm::of_wallet(wallet, keys)?.capability(&k, &chain)?;
    Ok(Some((k, cap)))
}

impl BondSecrets {
    /// The bond note for these secrets with the given public terms, owned by `owner_public_key`.
    pub fn note(&self, chain: ChainId, protocol: u32, owner_public_key: &[u8], denomination: u64, activation: u64, unlock: u64) -> Result<BondNote, WalletError> {
        BondNote::new(
            BondParameters {
                chain_id: chain,
                creation_version: protocol,
                denomination: Amount::from_atomic(denomination),
                activation_epoch: activation,
                unlock_epoch: unlock,
                serial: self.serial,
            },
            owner_public_key,
            &self.voting.public_key(),
            &self.nullifier,
            &self.stake,
            self.blinding,
        )
        .map_err(|e| err(format!("bond note: {e}")))
    }
}

/// Scan-watch key of a claim capability: the first 16 bytes of its SHA3-256, hex.
pub fn capability_digest(capability: &[u8]) -> String {
    hex::encode(&Sha3_256::digest(capability)[..16])
}

/// The note key of a claim (`Note::key`).
pub fn claim_note_key(index: u32, epoch: u64) -> String {
    format!("claim:{index}:{epoch}")
}

/// Parse a claim note key.
pub fn parse_claim_note_key(key: &str) -> Option<(u32, u64)> {
    let rest = key.strip_prefix("claim:")?;
    let (i, e) = rest.split_once(':')?;
    Some((i.parse().ok()?, e.parse().ok()?))
}

/// The keys that own `note`: the wallet's own, or a derived claim key.
pub fn keys_for_note(keys: &WalletKeys, chain: &ChainId, note: &Note) -> Result<Option<WalletKeys>, WalletError> {
    match note.key.as_deref() {
        None => Ok(None),
        Some(k) => {
            let (index, epoch) = parse_claim_note_key(k).ok_or_else(|| err(format!("unknown note key {k}")))?;
            Ok(Some(StakeRoot::from_keys(keys).claim_keys(chain, index, epoch)?))
        }
    }
}

// Wallet state (encrypted payload)

fn is_false(v: &bool) -> bool {
    !*v
}

/// Staking part of the wallet payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakingState {
    /// Next bond index to derive.
    #[serde(default)]
    pub next_index: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bonds: Vec<BondEntry>,
    /// Hex keystore key `K_s` (see the module docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keystore_key: Option<String>,
    /// Automatic attestation is on (the GUI restarts the daemon on unlock).
    #[serde(default)]
    pub auto_attest: bool,
    /// The user turned automatic attestation off: a wallet with a stake does not turn it on
    /// by itself.
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_attest_off: bool,
    /// Open-ended bonds (stake statement v3): the unbond requests this wallet submitted, by bond
    /// index, until the bond exits.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unbonds: BTreeMap<u32, UnbondEntry>,
    /// The any-amount stake queue ([`queue_stake`], [`run_stake_queue`]): bond denominations
    /// (atoms) still to create, in order. Survives a restart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stake_queue: Vec<u64>,
    /// Genesis time of the chain the bonds and the queue belong to (0: not known yet).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub genesis_time: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// An unbond request of an open-ended bond (stake statement v3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnbondEntry {
    /// Pool id (hex).
    pub id: String,
    pub reference_height: u64,
    /// The epoch the request was proven for (it must be mined in it).
    pub request_epoch: u64,
    /// Unix seconds.
    pub created_unix: u64,
    /// Height of the block that mined it (from the node's record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mined_height: Option<u64>,
}

impl StakingState {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn bond(&self, index: u32) -> Option<&BondEntry> {
        self.bonds.iter().find(|b| b.index == index)
    }
}

/// One of this wallet's bonds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondEntry {
    pub index: u32,
    /// Atoms.
    pub denomination: u64,
    pub term_epochs: u64,
    pub creation_epoch: u64,
    pub activation_epoch: u64,
    /// Exclusive: attests `[activation, unlock)`.
    pub unlock_epoch: u64,
    /// Hex bond commitment.
    pub commitment: String,
    /// Hex exit tag (public once the bond exits; refused forever if the bond is slashed).
    pub exit_tag: String,
    /// The submitted creation, until it is seen in the registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation: Option<StakeSubmission>,
    /// Height of the block that registered the bond (best chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<StakeSubmission>,
    /// Height of the block that mined the exit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exited_height: Option<u64>,
    /// Equivocation evidence slashed this bond (its exit tag is refused forever).
    #[serde(default)]
    pub slashed: bool,
    /// Equivocation evidence removed this bond from staking; it unstakes and exits as usual.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ejected: bool,
    /// The chain's unlock lag ([`StakeParams::unlock_lag_epochs`]): 7 epochs on the dev and on
    /// main, 1 on test.
    #[serde(default = "default_unlock_lag")]
    pub unlock_lag_epochs: u64,
}

fn default_unlock_lag() -> u64 {
    UNLOCK_LAG_EPOCHS
}

/// The chain's stake relation parameters as this wallet knows them: the node's epoch length,
/// the wallet's reward maturity and the chain's note version.
fn relation_params(wallet: &Wallet, epoch_blocks: u64, note_version: u16) -> StakeParams {
    StakeParams { epoch_blocks, reward_maturity_blocks: wallet.reward_maturity(), note_version }
}

impl BondEntry {
    /// First epoch at which the exit relation accepts the bond (`unlock` + the unlock lag). An
    /// open-ended bond without a mined unbond request has none (`u64::MAX`).
    pub fn exit_epoch(&self) -> u64 {
        self.unlock_epoch.saturating_add(self.unlock_lag_epochs)
    }

    /// An open-ended bond (stake statement v3: term 0). Its `unlock_epoch` is `u64::MAX` until
    /// its unbond request is mined in epoch `E`, then `E + 1` (the first epoch it no longer
    /// attests), so [`bond_status`] and [`Self::exit_epoch`] (`E + 1` + the lag) hold for both
    /// kinds.
    pub fn is_open(&self) -> bool {
        self.term_epochs == OPEN_TERM_EPOCHS
    }

    /// The unlock epoch inside the bond note (`u64::MAX` for an open-ended bond).
    pub fn note_unlock_epoch(&self) -> u64 {
        if self.is_open() {
            OPEN_UNLOCK_EPOCH
        } else {
            self.unlock_epoch
        }
    }

    /// The first height at which an exit of this bond can be mined (`exit_epoch * epoch_blocks`),
    /// `None` while it has no exit epoch.
    pub fn exit_height(&self, epoch_blocks: u64) -> Option<u64> {
        let eb = if epoch_blocks == 0 { EPOCH_BLOCKS } else { epoch_blocks };
        (self.unlock_epoch != OPEN_UNLOCK_EPOCH).then(|| self.exit_epoch().saturating_mul(eb))
    }
}

/// A stake transaction this wallet submitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakeSubmission {
    /// Pool id (hex).
    pub id: String,
    pub reference_height: u64,
    pub fee: u64,
    /// Unix seconds.
    pub created_unix: u64,
    /// Exit: the output note's commitment (hex) and amount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

/// What the wallet shows for a bond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BondStatus {
    /// Submitted, not in the registry yet.
    Submitted,
    /// Registered; attests from its activation epoch.
    PendingActivation,
    Active,
    /// Term over; waiting `unlock + 7` (the evidence window).
    Unlocking,
    Exitable,
    /// Exit submitted, not mined yet.
    Exiting,
    Exited,
    /// Forfeited by equivocation evidence.
    Slashed,
    /// Removed from staking by equivocation evidence; unstake to get the coins back.
    Ejected,
}

impl BondStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::PendingActivation => "pending activation",
            Self::Active => "active",
            Self::Unlocking => "unlocking",
            Self::Exitable => "exitable",
            Self::Exiting => "exiting",
            Self::Exited => "exited",
            Self::Slashed => "slashed",
            Self::Ejected => "ejected (unstake to get the coins back)",
        }
    }
}

/// Status of `b` when the next block is in `epoch`.
pub fn bond_status(b: &BondEntry, epoch: u64) -> BondStatus {
    if b.slashed {
        BondStatus::Slashed
    } else if b.exited_height.is_some() {
        BondStatus::Exited
    } else if b.exit.is_some() {
        BondStatus::Exiting
    } else if b.registered_height.is_none() {
        BondStatus::Submitted
    } else if b.ejected && epoch < b.unlock_epoch {
        BondStatus::Ejected
    } else if epoch < b.activation_epoch {
        BondStatus::PendingActivation
    } else if epoch < b.unlock_epoch {
        BondStatus::Active
    } else if epoch < b.exit_epoch() {
        BondStatus::Unlocking
    } else {
        BondStatus::Exitable
    }
}

// Node staking info

/// `getstakinginfo`, as the wallet needs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StakingInfo {
    pub enabled: bool,
    pub height: u64,
    /// Epoch of the next block.
    pub epoch: u64,
    /// Blocks per staking epoch (`epoch_blocks`; [`EPOCH_BLOCKS`] when the node does not say).
    pub epoch_blocks: u64,
    pub window_first: u64,
    pub window_last: u64,
    /// `W_elig` of the next block's epoch and of the one after (atoms).
    pub eligible_weight: u64,
    pub next_epoch_eligible_weight: u64,
    /// Budget of the last open epoch (what claims in the next epoch are paid from), atoms.
    pub reward_budget: u64,
    /// The node verifies stake transactions with the dev-native verifier (NOT private). False
    /// when it reports `verifier: "openvm"` (P2 proofs; see [`crate::stake_prover`]); nodes that
    /// report nothing are dev-native.
    pub dev_native: bool,
    pub context: Option<z0_stake::TransportAttestationContext>,
    /// Stake statement v3 (`open_bonds`): bonds have no term, unstaking is an unbond request and
    /// the menu starts at 100 Z0 ([`menu_for`]).
    pub open_bonds: bool,
    /// The ended-set root the attestation of `context` names (stake statement v3).
    pub ended_root: Option<[u8; 64]>,
    /// From this height a claim names the bond's finality voting key and is paid for the key
    /// periods that key voted in the epoch before (`getstakinginfo.duty_weighted_from`).
    pub duty_weighted_from: Option<u64>,
    /// Key periods per staking epoch (`getstakinginfo.vote_periods`; 0 without finality).
    pub vote_periods: u64,
    /// Epochs from a bond's creation to its activation, and the unlock lag (when the node does
    /// not say: the lag 7 and the delay of the epoch length, 2 on the dev and 1 on main).
    pub activation_epochs: u64,
    pub unlock_lag_epochs: u64,
    /// Earlier epochs the next block still accepts attestations for, oldest first, with their
    /// contexts (the long claim window).
    pub late: Vec<(u64, z0_stake::TransportAttestationContext)>,
}

fn h32(v: &Value, k: &str) -> Result<[u8; 32], WalletError> {
    v.get(k).and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok()).ok_or_else(|| err(format!("node response: {k}")))
}

fn h64(v: &Value, k: &str) -> Result<[u8; 64], WalletError> {
    v.get(k).and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok()).ok_or_else(|| err(format!("node response: {k}")))
}

fn u(v: &Value, k: &str) -> Result<u64, WalletError> {
    v.get(k).and_then(Value::as_u64).ok_or_else(|| err(format!("node response: {k}")))
}

/// The highest height or epoch taken from a node: far past any chain, and small enough that
/// sums and the first height of such an epoch stay in a u64.
pub(crate) const MAX_HEIGHT: u64 = 1 << 40;
/// The longest staking epoch taken from a node, in blocks (the profiles have 1440 and 2880).
const MAX_EPOCH_BLOCKS: u64 = 1 << 20;
/// The most key periods per staking epoch taken from a node (the networks have 8 and 24); each
/// one may cost a call.
const MAX_VOTE_PERIODS: u64 = 288;
/// The longest activation delay or unlock lag taken from a node, in epochs.
const MAX_LAG_EPOCHS: u64 = 10_000;
/// The most bonds or unbond requests read from a node.
const MAX_REGISTRY: u64 = 1_000_000;

/// The height or epoch `k` of a node's answer.
pub(crate) fn height_field(v: &Value, k: &str) -> Result<u64, WalletError> {
    at_most(k, u(v, k)?, MAX_HEIGHT)
}

fn at_most(k: &str, n: u64, max: u64) -> Result<u64, WalletError> {
    if n > max {
        return Err(err(format!("node response: {k} {n}")));
    }
    Ok(n)
}

/// An attestation context as the node reports it (`getstakinginfo`, `getfinality.weekly`).
pub fn attestation_context(c: &Value) -> Result<z0_stake::TransportAttestationContext, WalletError> {
    Ok(z0_stake::TransportAttestationContext {
        chain_id: h32(c, "chain_id")?,
        protocol_version: u32::try_from(u(c, "protocol_version")?).map_err(|_| err("protocol_version"))?,
        validation_tag: h32(c, "validation_tag")?,
        snapshot_anchor: h64(c, "snapshot_anchor")?,
        epoch: height_field(c, "epoch")?,
        checkpoint_id: h64(c, "checkpoint_id")?,
        reward_budget: Amount::from_atomic(u(c, "reward_budget")?),
        eligible_weight: Amount::from_atomic(u(c, "eligible_weight")?),
    })
}

pub fn staking_info(rpc: &mut dyn NodeRpc) -> Result<StakingInfo, WalletError> {
    let v = rpc.call("getstakinginfo", json!({}))?;
    let w = v.get("attestation_window").cloned().unwrap_or(Value::Null);
    let context = match v.get("attestation_context") {
        Some(c) if c.is_object() => Some(attestation_context(c)?),
        _ => None,
    };
    let reward_budget = match &context {
        Some(c) => c.reward_budget.atomic(),
        None => v.get("open_epochs").and_then(Value::as_array).and_then(|a| a.iter().rev().find_map(|e| e.get("budget").and_then(Value::as_u64))).unwrap_or(0),
    };
    let epoch_blocks = at_most("epoch_blocks", v.get("epoch_blocks").and_then(Value::as_u64).filter(|b| *b > 0).unwrap_or(EPOCH_BLOCKS), MAX_EPOCH_BLOCKS)?;
    let unlock_lag_epochs = at_most("unlock_lag_epochs", v.get("unlock_lag_epochs").and_then(Value::as_u64).unwrap_or(UNLOCK_LAG_EPOCHS), MAX_LAG_EPOCHS)?;
    let activation_epochs = v.get("activation_epochs").and_then(Value::as_u64).unwrap_or(activation_delay_for(epoch_blocks).min(unlock_lag_epochs));
    let epoch = height_field(&w, "epoch")?;
    let (window_first, window_last) = (height_field(&w, "first_height")?, height_field(&w, "last_height")?);
    if window_first > window_last {
        return Err(err("node response: attestation_window"));
    }
    let mut late = Vec::new();
    for item in v.get("late_attestations").and_then(Value::as_array).into_iter().flatten() {
        if let Some(c) = item.get("context").filter(|c| c.is_object()) {
            let (e, c) = (height_field(item, "epoch")?, attestation_context(c)?);
            // Only epochs a claim window can hold, each once.
            if c.epoch == e && e < epoch && e + z0_core::LONG_CLAIM_WINDOW_EPOCHS >= epoch {
                late.push((e, c));
            }
        }
    }
    late.sort_by_key(|(e, _)| *e);
    late.dedup_by_key(|(e, _)| *e);
    Ok(StakingInfo {
        enabled: v.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        height: height_field(&v, "height")?,
        epoch,
        epoch_blocks,
        window_first,
        window_last,
        eligible_weight: v.get("eligible_weight").and_then(Value::as_u64).unwrap_or(0),
        next_epoch_eligible_weight: v.get("next_epoch_eligible_weight").and_then(Value::as_u64).unwrap_or(0),
        reward_budget,
        dev_native: v.get("verifier").and_then(Value::as_str).is_none_or(|s| s == "dev-native"),
        open_bonds: v.get("open_bonds").and_then(Value::as_bool).unwrap_or(false),
        activation_epochs: at_most("activation_epochs", activation_epochs, MAX_LAG_EPOCHS)?,
        unlock_lag_epochs,
        ended_root: match v.get("attestation_context").and_then(|c| c.get("ended_root")) {
            Some(Value::String(_)) => Some(h64(v.get("attestation_context").expect("present"), "ended_root")?),
            _ => None,
        },
        duty_weighted_from: v.get("duty_weighted_from").and_then(Value::as_u64),
        vote_periods: at_most("vote_periods", v.get("vote_periods").and_then(Value::as_u64).unwrap_or(0), MAX_VOTE_PERIODS)?,
        context,
        late,
    })
}

impl StakingInfo {
    /// Whether claims for staking epoch `epoch` name a voting key and are paid by its votes.
    pub fn duty_weighted(&self, epoch: u64) -> bool {
        self.duty_weighted_from.is_some_and(|h| epoch >= h / self.epoch_blocks.max(1))
    }

    /// The context an attestation for `epoch` is checked against in the next block: the current
    /// epoch's or, inside the claim window, an earlier one's.
    pub fn context_of(&self, epoch: u64) -> Option<&TransportAttestationContext> {
        let late = self.late.iter().filter(|(e, _)| *e == epoch).map(|(_, c)| c);
        self.context.iter().chain(late).find(|c| c.epoch == epoch)
    }
}

pub use z0_stake::TransportAttestationContext;

/// A placeholder attestation context for epoch `epoch` (zero ids): only for views and tests
/// that need "a window is open", never for signing.
#[doc(hidden)]
pub fn sample_context(epoch: u64) -> TransportAttestationContext {
    TransportAttestationContext {
        chain_id: [0; 32],
        protocol_version: 1,
        validation_tag: [0; 32],
        snapshot_anchor: [0; 64],
        epoch,
        checkpoint_id: [0; 64],
        reward_budget: Amount::ZERO,
        eligible_weight: Amount::ZERO,
    }
}

/// Estimated reward per attested epoch for a bond of `denomination` atoms: `floor(D*B/W)` with
/// the current budget and the eligible weight (plus `denomination` itself when `add_self`).
pub fn estimate_epoch_reward(denomination: u64, info: &StakingInfo, add_self: bool) -> u64 {
    let w = info.eligible_weight.max(info.next_epoch_eligible_weight).saturating_add(if add_self { denomination } else { 0 });
    if w == 0 {
        return 0;
    }
    u64::try_from(u128::from(denomination) * u128::from(info.reward_budget) / u128::from(w)).unwrap_or(u64::MAX)
}

// Helpers shared with the daemon

pub(crate) fn rfield<'a>(v: &'a Value, k: &str) -> Result<&'a Value, WalletError> {
    v.get(k).ok_or_else(|| err(format!("node response: missing {k}")))
}

pub(crate) fn rsiblings(v: &Value) -> Result<Vec<[u8; 64]>, WalletError> {
    rfield(v, "siblings")?
        .as_array()
        .ok_or_else(|| err("siblings"))?
        .iter()
        .map(|s| s.as_str().ok_or_else(|| err("sibling")).and_then(|s| hex64(s, "sibling")))
        .collect()
}

fn random<const N: usize>() -> Result<[u8; N], WalletError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
    Ok(b)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `(anchor_height, context, leaf_index, siblings, origin json)` for one commitment.
fn bond_witness(rpc: &mut dyn NodeRpc, commitment: &[u8; 64]) -> Result<(u64, TransportContext, MerklePath, Value), WalletError> {
    let own = hex::encode(commitment);
    let request = if rpc.third_party() {
        let top = crate::light::anchor_height(rpc)?;
        json!({"commitments": bond_group(rpc, &own, top)?, "anchor_height": top})
    } else {
        json!({"commitments": [own]})
    };
    let w = rpc.call("getspendwitness", request)?;
    read_witness(&w, commitment)
}

fn read_witness(w: &Value, commitment: &[u8; 64]) -> Result<(u64, TransportContext, MerklePath, Value), WalletError> {
    let context = parse_context(rfield(w, "context")?)?;
    let reference = u(w, "reference_height")?;
    if context.parent_height != reference {
        return Err(err("node witness: context does not match the reference height"));
    }
    let items = rfield(w, "inputs")?.as_array().ok_or_else(|| err("node witness: inputs"))?;
    let item = items.iter().find(|i| h64(i, "commitment").is_ok_and(|c| c == *commitment)).ok_or_else(|| err("node witness: the note is missing"))?;
    let np = rfield(item, "note_path")?;
    let path = MerklePath::new(u(np, "leaf_index")?, rsiblings(np)?).map_err(|e| err(format!("note path: {e:?}")))?;
    Ok((u(w, "anchor_height")?, context, path, rfield(item, "origin")?.clone()))
}

// Exact-amount input (P1: one input of exactly denomination + fee, no change)

/// Whether the wallet holds a spendable note of exactly `denomination + fee`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExactNote {
    Found(Note),
    /// None; `spendable` is the wallet's spendable total, `covering` the smallest note above
    /// the amount (a send-to-self of exactly the amount from it makes the note).
    Missing { need: u64, spendable: u64, covering: Option<u64> },
}

pub fn find_exact_note(scan: &ScanState, need: u64) -> ExactNote {
    let spendable: Vec<&Note> = scan.notes.iter().filter(|n| scan.is_spendable(n)).collect();
    if let Some(n) = spendable.iter().find(|n| n.amount == need) {
        return ExactNote::Found((*n).clone());
    }
    ExactNote::Missing {
        need,
        spendable: spendable.iter().map(|n| n.amount).sum(),
        covering: spendable.iter().map(|n| n.amount).filter(|a| *a > need).min(),
    }
}

/// The user-facing explanation when no exact note exists.
pub fn explain_missing(need: u64, spendable: u64, covering: Option<u64>) -> String {
    let base = format!(
        "a bond is created from ONE note of exactly {} (denomination + fee; the bond relation has no change output)",
        format_amount(need)
    );
    match covering {
        Some(_) => format!(
            "{base}. This wallet has no such note. Send yourself exactly {} first (Send, to your own address, or `z0-wallet send --to self --amount {}`); after it is mined and final, stake again.",
            format_amount(need),
            format_amount(need)
        ),
        None => format!("{base}. This wallet has {} spendable, not enough.", format_amount(spendable)),
    }
}

// Timing of stake proofs (prover slot, reference window, epoch boundary)

/// When a stake witness is built and when a finished proof is still worth submitting.
///
/// A stake transaction names a reference height `r` (its witness is the chain at `r`): the ledger
/// accepts it only while `tip - r` is inside the node's window (`payment_window`, 240 blocks on
/// the dev profile), and a bond creation only in the epoch of `r + 1`. A proof that waited for
/// the machine's prover slot, or ran across an epoch boundary, is refused. So the wallet takes
/// the slot first, builds the witness at the tip, proves, releases the slot, checks the tip again
/// and submits at once, or builds a new witness and proves again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakeTiming {
    /// A bond creation needs at least this many blocks left in its epoch to be proven and mined
    /// (`--epoch-margin`); with fewer, the wallet waits for the next epoch and proves for it.
    pub epoch_margin: u64,
    /// Build a new witness when fewer than this many blocks of the reference window would be
    /// left at submission (`--window-margin`).
    pub window_margin: u64,
    /// Witnesses built and proven before giving up.
    pub attempts: u32,
    /// Seconds between node polls while waiting for the next epoch.
    pub poll_secs: u64,
    /// Give up waiting when the node's height does not move for this long (seconds).
    pub stall_secs: u64,
}

impl Default for StakeTiming {
    fn default() -> Self {
        Self { epoch_margin: 30, window_margin: 40, attempts: 3, poll_secs: 10, stall_secs: 3 * 3600 }
    }
}

impl StakeTiming {
    /// No margins (dev-native transports are built in milliseconds): build at once.
    pub fn immediate() -> Self {
        Self { epoch_margin: 0, window_margin: 0, attempts: 1, ..Self::default() }
    }

    /// The default for a wallet with `prover` (a proof takes time), else [`Self::immediate`].
    pub fn for_prover(prover: Option<&crate::stake_prover::StakeProver>) -> Self {
        if prover.is_some() {
            Self::default()
        } else {
            Self::immediate()
        }
    }
}

/// Whether a bond creation may be built with the chain at `tip`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BondStart {
    /// Build now; it registers in `creation_epoch`.
    Now { creation_epoch: u64 },
    /// Fewer than the margin's blocks are left in the epoch of the next block: wait until the
    /// chain is at `tip_height` (the next block is the first of `epoch`) and build for `epoch`.
    Wait { epoch: u64, tip_height: u64 },
}

/// See [`BondStart`]. `epoch_blocks` 0 means [`EPOCH_BLOCKS`].
pub fn bond_start(tip: u64, epoch_blocks: u64, margin: u64) -> BondStart {
    let eb = if epoch_blocks == 0 { EPOCH_BLOCKS } else { epoch_blocks };
    let next = tip + 1;
    let epoch = next / eb;
    let end = (epoch + 1) * eb; // first height of the next epoch
    if end - next < margin {
        BondStart::Wait { epoch: epoch + 1, tip_height: end - 1 }
    } else {
        BondStart::Now { creation_epoch: epoch }
    }
}

/// Whether a stake transaction with reference height `reference` can still be mined in the block
/// after `tip`, with `margin` blocks of the `window` to spare; `epoch`: it must also be mined in
/// that epoch (a bond creation). `Err` says why not.
pub fn check_fresh(reference: u64, tip: u64, window: u64, margin: u64, epoch: Option<(u64, u64)>) -> Result<(), String> {
    let age = tip.saturating_sub(reference);
    if tip < reference {
        return Err(format!("the node is at height {tip}, below the reference height {reference} (reorg?)"));
    }
    if age > window.saturating_sub(margin) {
        return Err(format!("the reference height {reference} is {age} blocks old (window {window}, margin {margin})"));
    }
    if let Some((epoch, eb)) = epoch {
        let eb = if eb == 0 { EPOCH_BLOCKS } else { eb };
        let next = (tip + 1) / eb;
        if next != epoch {
            return Err(format!("the chain moved on to epoch {next}; a creation made for epoch {epoch} can no longer be mined"));
        }
    }
    Ok(())
}

fn block_count(rpc: &mut dyn NodeRpc) -> Result<u64, WalletError> {
    rpc.call("getblockcount", json!({}))?.as_u64().ok_or_else(|| err("node response: getblockcount"))
}

/// Wait until the node's height is at least `height` (polling every `timing.poll_secs`).
pub fn wait_for_height(rpc: &mut dyn NodeRpc, height: u64, timing: &StakeTiming) -> Result<u64, WalletError> {
    let mut last = block_count(rpc)?;
    let mut moved = std::time::Instant::now();
    while last < height {
        if moved.elapsed().as_secs() > timing.stall_secs {
            return Err(WalletError::Node(format!("the node stayed at height {last} for {} s while waiting for height {height}", timing.stall_secs)));
        }
        std::thread::sleep(std::time::Duration::from_secs(timing.poll_secs));
        let h = block_count(rpc)?;
        if h != last {
            last = h;
            moved = std::time::Instant::now();
        }
    }
    Ok(last)
}

// Bond creation

/// A submitted bond creation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedBond {
    pub index: u32,
    pub commitment: String,
    pub id: String,
    pub creation_epoch: u64,
    pub activation_epoch: u64,
    pub unlock_epoch: u64,
}

fn check_menu(open: bool, denomination: u64, term: u64) -> Result<(), WalletError> {
    let menu = denominations_for(open);
    if !menu.iter().any(|d| d.atomic() == denomination) {
        return Err(err(format!(
            "denomination must be one of {}",
            menu.iter().map(|d| format_amount(d.atomic())).collect::<Vec<_>>().join(", ")
        )));
    }
    if !open && !TERM_MENU_EPOCHS.contains(&term) {
        return Err(err(format!("term must be one of {:?} epochs", TERM_MENU_EPOCHS)));
    }
    Ok(())
}

/// Create (prove natively and submit) a bond of `denomination` atoms for `term` epochs from a
/// note of exactly `denomination + fee`. Records the bond, locks the input, updates the
/// keystore. The caller saves the wallet. For a dev-native node only; a node that verifies
/// OpenVM stake proofs needs [`create_bond_proven`]. On a chain with open-ended bonds
/// (stake statement v3, [`StakingInfo::open_bonds`]) `term` is ignored: the bond has no term.
pub fn create_bond(wallet: &mut Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, path: &Path, denomination: u64, term: u64, fee: u64) -> Result<CreatedBond, WalletError> {
    create_bond_proven(wallet, keys, rpc, path, denomination, term, fee, None, &mut |_| {})
}

/// Add `proof_suite` to a stake submit request when it is not suite 1 (suite-1 requests keep
/// their exact pre-suite form).
pub fn with_suite(mut request: Value, suite: u16) -> Value {
    if suite != z0_ledger::DEFAULT_STAKE_PROOF_SUITE {
        request["proof_suite"] = json!(suite);
    }
    request
}

/// As [`create_bond`], with the bond guest proven by `prover` when the node verifies OpenVM
/// stake proofs (P2; minutes, `progress` about once a second). The private transport never
/// leaves this machine then. Timing: [`StakeTiming::for_prover`], no notices.
#[allow(clippy::too_many_arguments)]
pub fn create_bond_proven(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    path: &Path,
    denomination: u64,
    term: u64,
    fee: u64,
    prover: Option<&crate::stake_prover::StakeProver>,
    progress: &mut dyn FnMut(&crate::prover::ProveProgress),
) -> Result<CreatedBond, WalletError> {
    create_bond_timed(wallet, keys, rpc, path, denomination, term, fee, prover, &StakeTiming::for_prover(prover), progress, &mut |_| {})
}

/// As [`create_bond_proven`] with explicit `timing` ([`StakeTiming`]): the prover slot is taken
/// before the witness is built; near the end of an epoch the wallet waits for the next one and
/// proves for it; a proof whose reference left the window (or whose epoch passed) is rebuilt.
/// `notice` tells the user what the wallet is waiting for.
#[allow(clippy::too_many_arguments)]
pub fn create_bond_timed(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    path: &Path,
    denomination: u64,
    term: u64,
    fee: u64,
    prover: Option<&crate::stake_prover::StakeProver>,
    timing: &StakeTiming,
    progress: &mut dyn FnMut(&crate::prover::ProveProgress),
    notice: &mut dyn FnMut(&str),
) -> Result<CreatedBond, WalletError> {
    let chain = wallet.chain_id();
    let info = node_info(rpc)?;
    if info.chain_id != chain || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    let sinfo = staking_info(rpc)?;
    if !sinfo.enabled {
        return Err(WalletError::Node("this node does not accept stake transactions (no stake verifier)".into()));
    }
    let open = sinfo.open_bonds;
    let term = if open { OPEN_TERM_EPOCHS } else { term };
    check_menu(open, denomination, term)?;
    crate::stake_prover::require_prover(&sinfo, prover)?;
    let eb = if sinfo.epoch_blocks == 0 { EPOCH_BLOCKS } else { sinfo.epoch_blocks };
    let need = denomination.checked_add(fee).ok_or_else(|| err("amount overflows"))?;
    let note = match find_exact_note(wallet.scan(), need) {
        ExactNote::Found(n) => n,
        ExactNote::Missing { need, spendable, covering } => return Err(err(explain_missing(need, spendable, covering))),
    };
    let opening = crate::send::rebuild_opening(wallet, keys, &note)?;
    let commitment = opening.commitment();
    // The input may have been paid to a subaddress (same owner key, its own nullifier secret)
    // or be a staking claim (its own derived keys).
    let claim_keys = claim_owner(wallet, keys, &note)?;
    let (input_nf, input_cap, input_signer) = match &claim_keys {
        Some((k, cap)) => (NullifierSecret::from_backup(k.nullifier_secret().export_backup()), cap.clone(), k.authorization_key()),
        None => {
            let index = wallet.scan().address_index(&note.commitment);
            let raw = wallet.address_capability(index).ok_or_else(|| err(format!("note paid to unknown subaddress {index}")))?;
            (
                crate::subaddress::nullifier_secret(keys.nullifier_secret(), wallet.nullifier_index(index)),
                RecipientCapability::from_bytes(&raw, chain).map_err(keys_err)?,
                keys.authorization_key(),
            )
        }
    };
    let nullifier = opening.nullifier(&input_nf).map_err(keys_err)?;
    // The input's owner binding is the one the chain's payment suite proves: SHA3-512 of the key,
    // or the d2 binding from the wallet's binder.
    let signer_pk = input_signer.public_key();
    let input_binding = match wallet.owner_binder() {
        Some(b) if z0_relation::key_binding(&signer_pk).map_err(keys_err)? != input_cap.owner_key_binding() => b.binding(&signer_pk)?,
        _ => z0_relation::key_binding(&signer_pk).map_err(keys_err)?,
    };
    let index = next_unused_index(wallet, keys, rpc)?;
    let root = StakeRoot::from_keys(keys);
    let secrets = root.bond(&chain, index)?;
    let owner_pk = keys.authorization_key().public_key();
    let slot = prover.map(|p| p.slot.clone()).unwrap_or_default();

    let mut attempt = 0u32;
    let params = relation_params(wallet, eb, info.note_version);
    let (statement, r, reference, creation_epoch, activation, unlock) = loop {
        let (spent, pending) = spent_or_pending(rpc, &[nullifier])?[0];
        if spent || pending {
            return Err(WalletError::Node("the selected note is already spent or pending; sync and try again".into()));
        }
        // 1. The prover slot first: waiting for it must not age the witness.
        let guard = slot.acquire(&mut || notice("another proof holds the prover slot: waiting for it before building the bond witness"))?;
        // 2. Enough of the epoch left to prove and mine the creation?
        let tip = block_count(rpc)?;
        if let BondStart::Wait { epoch, tip_height } = bond_start(tip, eb, timing.epoch_margin) {
            drop(guard);
            notice(&format!(
                "epoch {} ends at height {}: fewer than {} blocks are left to prove and mine the bond in it, so the wallet waits for epoch {epoch} and makes the bond for that epoch",
                epoch - 1,
                tip_height,
                timing.epoch_margin
            ));
            wait_for_height(rpc, tip_height, timing)?;
            continue;
        }
        // 3. The witness at the tip, the transport, the proof (slot held).
        let input = crate::light::RealInput { commitment, height: note.height, reward: note.is_reward() };
        let w = crate::light::spend_witness_kept(rpc, &[input], &wallet.scan().witness_sets)?;
        let (_, context, membership, og) = read_witness(&w, &commitment)?;
        let reward = match og.get("kind").and_then(Value::as_str) {
            Some("reward") => true,
            Some("ordinary") => false,
            _ => return Err(err("node witness: origin kind")),
        };
        if u(&og, "height")? != note.height || reward != note.is_reward() {
            return Err(err("node witness: origin record does not match the note"));
        }
        let record = OriginRecord::new(
            chain,
            commitment,
            u16::try_from(u(&og, "note_version")?).map_err(|_| err("note_version"))?,
            u32::try_from(u(&og, "creation_protocol")?).map_err(|_| err("creation_protocol"))?,
            context.validation_tag,
            note.height,
            if reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary },
        );
        let origin = TransportStakeOriginWitness::new(record, u(&og, "index")?, rsiblings(&og)?).map_err(|e| err(format!("origin path: {e:?}")))?;

        // Terms: the bond registers in the epoch of the block after the reference height.
        let creation_epoch = (context.parent_height + 1) / eb;
        let activation = creation_epoch + params.activation_delay_epochs();
        let unlock = if open { OPEN_UNLOCK_EPOCH } else { activation + term };
        let bond = secrets.note(chain, context.protocol_version, &owner_pk, denomination, activation, unlock)?;
        let statement = BondCreateStatement {
            chain_id: chain,
            protocol_version: context.protocol_version,
            validation_tag: context.validation_tag,
            anchor: context.anchor,
            input_nullifiers: vec![nullifier],
            bond_commitment: bond.commitment(),
            denomination: Amount::from_atomic(denomination),
            term_epochs: term,
            creation_epoch,
            native_fee: Amount::from_atomic(fee),
        };
        let message = statement.authorization_message().map_err(|e| err(format!("{e}")))?;
        let auth = statement.authorization_context().map_err(|e| err(format!("{e}")))?;
        let witness = BondCreateWitness {
            inputs: vec![InputWitness {
                opening: crate::send::rebuild_opening(wallet, keys, &note)?,
                nullifier_secret: NullifierSecret::from_backup(input_nf.export_backup()),
                membership,
                owner_public_key: input_signer.public_key(),
                authorization: input_signer.sign(&auth, &message).map_err(keys_err)?,
            }],
            bond,
        };
        let transport_context = TransportBondCreateContext {
            chain_id: context.chain_id,
            protocol_version: context.protocol_version,
            validation_tag: context.validation_tag,
            anchor: context.anchor,
            origin_count: context.origin_count,
            origin_root: context.origin_root,
            parent_height: context.parent_height,
        };
        let transport = encode_private_transport_bond_create(&statement, &transport_context, &witness, std::slice::from_ref(&input_cap), &[origin]).map_err(|e| err(format!("bond transport: {e:?}")))?;
        let input = decode_transport_bond_create_input(&transport).map_err(|e| err(format!("{e:?}")))?;
        // under the chain's relation parameters (epoch length, reward maturity, note version)
        let owner_binding = |pk: &[u8]| if pk == signer_pk.as_slice() { Ok(input_binding) } else { z0_stake::v1_owner_binding(pk) };
        check_transport_bond_create_bound(&input, &transport_context, &params, &owner_binding)
            .map_err(|e| err(format!("the bond creation does not pass the relation locally: {e:?}")))?;
        drop(input);
        let (proof, suite) =
            crate::stake_prover::stake_proof_suite(&sinfo, prover, crate::stake_prover::StakeProgram::Bond, &transport, None, progress, &std::sync::atomic::AtomicBool::new(false))?;
        drop(guard);
        // 4. Still minable? Submit at once; otherwise a new witness and proof. A creation that
        // reaches the node after its epoch ended (WrongEpoch) is proven again for the new one.
        let tip = block_count(rpc)?;
        let why = match check_fresh(context.parent_height, tip, info.payment_window, timing.window_margin, Some((creation_epoch, eb))) {
            Ok(()) => {
                // Another file of this phrase may have registered a bond on the index while this
                // one was proving: a second bond there would share its vote and end tag.
                if index_taken(wallet, keys, rpc, index, &hex::encode(statement.bond_commitment))? {
                    return Err(WalletError::Refused(format!("another wallet with this recovery phrase took bond #{index} while this one was proving; sync and stake again")));
                }
                let statement_bytes = statement.canonical_bytes().map_err(|e| err(format!("{e}")))?;
                let request = json!({"statement_hex": hex::encode(&statement_bytes), "proof_hex": hex::encode(&proof), "reference_height": context.parent_height});
                match rpc.call("submitbond", with_suite(request, suite)) {
                    Ok(r) => break (statement, r, context.parent_height, creation_epoch, activation, unlock),
                    Err(WalletError::Node(m)) if is_late(&m) => format!("the node refused the creation as late ({m})"),
                    Err(e) => return Err(e),
                }
            }
            Err(why) => why,
        };
        attempt += 1;
        if attempt >= timing.attempts.max(1) {
            return Err(WalletError::Node(format!("bond proof is stale ({why}); gave up after {attempt} attempt(s)")));
        }
        notice(&format!("{why}: building a new witness and proving again"));
    };
    let id = r.get("id").and_then(Value::as_str).unwrap_or_default().to_string();

    // Record: the bond, the locked input, the keystore entry and the claim watch list.
    let commitment_hex = hex::encode(statement.bond_commitment);
    let entry = BondEntry {
        index,
        denomination,
        term_epochs: term,
        creation_epoch,
        activation_epoch: activation,
        unlock_epoch: unlock,
        commitment: commitment_hex.clone(),
        exit_tag: hex::encode(secrets.stake.exit_tag(&chain)),
        creation: Some(StakeSubmission { id: id.clone(), reference_height: reference, fee, created_unix: now_unix(), output: None }),
        registered_height: None,
        exit: None,
        exited_height: None,
        slashed: false,
        ejected: false,
        unlock_lag_epochs: params.unlock_lag_epochs(),
    };
    let scan = wallet.scan_mut();
    scan.nullifiers.insert(note.commitment.clone(), hex::encode(nullifier));
    scan.pending.push(PendingSpend {
        id: id.clone(),
        inputs: vec![note.commitment.clone()],
        nullifiers: vec![hex::encode(nullifier)],
        outputs: vec![commitment_hex.clone()],
        amount: denomination,
        fee,
        change: 0,
        to: format!("bond #{index}"),
        reference_height: reference,
        // A creation must be mined in its own epoch (ledger rule `epoch(r + 1) = epoch(h)`).
        valid_until_height: ((creation_epoch + 1) * eb).min(reference + 1 + CREATION_WINDOW_BLOCKS),
        created_unix: now_unix(),
        mined_height: None,
        registration: false,
    });
    let st = wallet.staking_mut();
    st.next_index = index + 1;
    st.bonds.push(entry.clone());
    let form = ClaimForm::of_wallet(wallet, keys)?;
    watch_claims(wallet, &root, &entry, form)?;
    // Fresh keys, made here: the staking daemon's first journal need not skip this bond's first
    // epochs (see `crate::stake_daemon`, restore barrier).
    write_keystore_bond(wallet, path, &root, keys, &entry, true)?;
    Ok(CreatedBond { index, commitment: commitment_hex, id, creation_epoch, activation_epoch: activation, unlock_epoch: unlock })
}

/// Whether a node refusal means the transaction reached it after its epoch (rebuild for the
/// next one).
fn is_late(m: &str) -> bool {
    m.contains("WrongEpoch") || m.contains("wrong epoch")
}

/// Claim keys of an open-ended bond are derived this many epochs ahead of the wallet's view of
/// the chain ([`claim_horizon`]); [`top_up_open_bonds`] extends them (the daemon holds no keys
/// that derive more).
pub const OPEN_CLAIM_HORIZON_EPOCHS: u64 = 400;
/// [`top_up_open_bonds`] extends the claim keys when fewer than this many epochs are left.
pub const OPEN_CLAIM_TOP_UP_EPOCHS: u64 = 200;

/// The epochs `[activation, end)` whose claim keys the wallet watches and the keystore holds:
/// the term of a fixed-term bond; for an open-ended bond up to its end, at most
/// [`OPEN_CLAIM_HORIZON_EPOCHS`] past `now_epoch`.
pub fn claim_horizon(b: &BondEntry, now_epoch: u64) -> std::ops::Range<u64> {
    let end = if b.is_open() { b.unlock_epoch.min(now_epoch.max(b.activation_epoch).saturating_add(OPEN_CLAIM_HORIZON_EPOCHS)) } else { b.unlock_epoch };
    b.activation_epoch..end.max(b.activation_epoch)
}

/// The wallet's view of the current epoch (its scan tip; the bond's creation epoch at least).
fn wallet_epoch(wallet: &Wallet, b: &BondEntry) -> u64 {
    // The scan tip in epochs of the wallet's maturity profile (2880 blocks on main, 60 on dev).
    let eb = wallet.chain_timing().epoch_blocks.max(1);
    b.creation_epoch.max(wallet.scan().cursor().map_or(0, |c| c.height) / eb)
}

/// Add the claim capabilities of `b` ([`claim_horizon`]) to the scanner's watch list.
fn watch_claims(wallet: &mut Wallet, root: &StakeRoot, b: &BondEntry, form: ClaimForm) -> Result<(), WalletError> {
    let chain = wallet.chain_id();
    let watched: BTreeSet<&String> = wallet.scan().claim_watch.values().collect();
    let new: Vec<u64> = claim_horizon(b, wallet_epoch(wallet, b)).filter(|e| !watched.contains(&claim_note_key(b.index, *e))).collect();
    let caps = root.claim_capabilities(&chain, b.index, &new, &form)?;
    let add: Vec<_> = caps.iter().zip(&new).map(|(c, e)| (capability_digest(c), claim_note_key(b.index, *e))).collect();
    wallet.scan_mut().claim_watch.extend(add);
    Ok(())
}

/// Extend the claim keys of every live open-ended bond (watch list and keystore) when fewer
/// than [`OPEN_CLAIM_TOP_UP_EPOCHS`] are left past `now_epoch`. Needs the spending keys (the
/// daemon cannot do it): call it whenever the wallet is unlocked (the GUI on unlock and after
/// each refresh). Returns the bonds extended; the caller saves the wallet.
pub fn top_up_open_bonds(wallet: &mut Wallet, keys: &WalletKeys, path: &Path, now_epoch: u64) -> Result<usize, WalletError> {
    let root = StakeRoot::from_keys(keys);
    let chain = wallet.chain_id();
    let key = keystore_key(wallet)?;
    let ks = read_keystore(path, &key, &chain)?;
    let bonds: Vec<BondEntry> = wallet.staking().bonds.iter().filter(|b| b.is_open() && !b.slashed && !b.ejected && b.exited_height.is_none() && b.unlock_epoch == OPEN_UNLOCK_EPOCH).cloned().collect();
    let mut n = 0;
    for b in bonds {
        let held = ks.bonds.iter().find(|h| h.index == b.index).map_or(0, |h| h.claim_capabilities.len() as u64);
        let held_until = b.activation_epoch.saturating_add(held);
        if held_until >= now_epoch.max(b.activation_epoch).saturating_add(OPEN_CLAIM_TOP_UP_EPOCHS) {
            continue;
        }
        watch_claims(wallet, &root, &b, ClaimForm::of_wallet(wallet, keys)?)?;
        let created_here = ks.bonds.iter().find(|h| h.index == b.index).is_some_and(|h| h.created_here);
        write_keystore_bond_at(wallet, path, &root, keys, &b, created_here, now_epoch)?;
        n += 1;
    }
    Ok(n)
}

// Bond exit

/// Exit bond `index` (at `unlock + 7` or later): its principal minus `fee` returns as an ordinary
/// note to this wallet. The caller saves the wallet. For a dev-native node only; a node that
/// verifies OpenVM stake proofs needs [`exit_bond_proven`].
pub fn exit_bond(wallet: &mut Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, index: u32, fee: u64) -> Result<String, WalletError> {
    exit_bond_proven(wallet, keys, rpc, index, fee, None, &mut |_| {})
}

/// As [`exit_bond`], with the bond guest proven by `prover` when the node verifies OpenVM stake
/// proofs (P2).
pub fn exit_bond_proven(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    index: u32,
    fee: u64,
    prover: Option<&crate::stake_prover::StakeProver>,
    progress: &mut dyn FnMut(&crate::prover::ProveProgress),
) -> Result<String, WalletError> {
    exit_bond_timed(wallet, keys, rpc, index, fee, prover, &StakeTiming::for_prover(prover), progress, &mut |_| {})
}

/// As [`exit_bond_proven`] with explicit `timing`: the prover slot is taken before the witness
/// is built, and a proof whose reference height left the window is rebuilt ([`StakeTiming`]).
#[allow(clippy::too_many_arguments)]
pub fn exit_bond_timed(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    index: u32,
    fee: u64,
    prover: Option<&crate::stake_prover::StakeProver>,
    timing: &StakeTiming,
    progress: &mut dyn FnMut(&crate::prover::ProveProgress),
    notice: &mut dyn FnMut(&str),
) -> Result<String, WalletError> {
    let chain = wallet.chain_id();
    let b = wallet.staking().bond(index).cloned().ok_or_else(|| err(format!("no bond #{index} in this wallet")))?;
    let info = staking_info(rpc)?;
    if b.is_open() && b.unlock_epoch == OPEN_UNLOCK_EPOCH && bond_status(&b, info.epoch) != BondStatus::Slashed {
        return Err(err(format!("bond #{index} is staked until you unstake it: request unstaking first (it can exit 7 epochs after the epoch of the request)")));
    }
    match bond_status(&b, info.epoch) {
        BondStatus::Exitable => {}
        BondStatus::Slashed => return Err(err("this bond was slashed (equivocation): it can never exit")),
        s => {
            return Err(err(format!(
                "bond #{index} is {}; it can exit from epoch {} (now {})",
                s.label(),
                b.exit_epoch(),
                info.epoch
            )))
        }
    }
    crate::stake_prover::require_prover(&info, prover)?;
    let root = StakeRoot::from_keys(keys);
    let secrets = root.bond(&chain, index)?;
    let commitment = hex64(&b.commitment, "bond commitment")?;
    let eb = if info.epoch_blocks == 0 { EPOCH_BLOCKS } else { info.epoch_blocks };
    let ninfo = node_info(rpc)?;
    let window = ninfo.payment_window;
    let params = relation_params(wallet, eb, ninfo.note_version);
    let slot = prover.map(|p| p.slot.clone()).unwrap_or_default();
    let mut attempt = 0u32;
    let (statement, proof, suite, reference, output_note, output_commitment, amount) = loop {
        let guard = slot.acquire(&mut || notice("another proof holds the prover slot: waiting for it before building the exit witness"))?;
        let (_, context, membership, _) = bond_witness(rpc, &commitment)?;
        let owner_pk = keys.authorization_key().public_key();
        let bond = secrets.note(chain, context.protocol_version, &owner_pk, b.denomination, b.activation_epoch, b.note_unlock_epoch())?;
        if bond.commitment() != commitment {
            return Err(err("derived bond does not match its recorded commitment"));
        }
        let amount = b.denomination.checked_sub(fee).ok_or_else(|| err("fee above the denomination"))?;
        // The wallet's own capability (version 3 on a version 3 wallet, with its stored owner
        // binding): the exit note is a note of the chain's note version, to the primary address.
        let own = RecipientCapability::from_bytes(wallet.capability(), chain).map_err(keys_err)?;
        let serial = random::<32>()?;
        let blinding = random::<32>()?;
        let output_note = NoteOpening::new_recipient(
            NoteParameters { chain_id: chain, creation_version: context.protocol_version, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(amount), serial, policy: NotePolicy::Payment },
            &own,
            blinding,
        )
        .map_err(|e| err(format!("exit note: {e:?}")))?;
        let output_commitment = output_note.commitment();
        let enc = output_encryption_context(chain, context.protocol_version, context.validation_tag, 0, &output_commitment).map_err(|e| err(format!("{e:?}")))?;
        let (envelope, encryption) = seal_for_relation(own.recipient_public_key(), &enc, &output_note.private_opening_bytes()).map_err(keys_err)?;
        let statement = BondExitStatement {
            chain_id: chain,
            protocol_version: context.protocol_version,
            validation_tag: context.validation_tag,
            anchor: context.anchor,
            bond_nullifier: bond.nullifier(&secrets.nullifier).map_err(|e| err(format!("{e}")))?,
            exit_tag: bond.exit_tag(&secrets.stake).map_err(|e| err(format!("{e}")))?,
            denomination: Amount::from_atomic(b.denomination),
            exit_epoch: (context.parent_height + 1) / eb,
            output: PaymentOutput { commitment: output_commitment, envelope },
            native_fee: Amount::from_atomic(fee),
    };
    let message = statement.authorization_message().map_err(|e| err(format!("{e}")))?;
    let auth = statement.authorization_context().map_err(|e| err(format!("{e}")))?;
    let witness = BondExitWitness {
        bond,
        nullifier_secret: NullifierSecret::from_backup(secrets.nullifier.export_backup()),
        stake_secret: StakeSecret::from_backup(secrets.stake.export_backup()).map_err(|e| err(format!("{e}")))?,
        membership,
        owner_public_key: owner_pk,
        authorization: keys.authorization_key().sign(&auth, &message).map_err(keys_err)?,
        output: ExitOutputWitness { capability: own, serial, blinding: Zeroizing::new(blinding), encryption },
    };
    let transport_context = TransportBondExitContext {
        chain_id: context.chain_id,
        protocol_version: context.protocol_version,
        validation_tag: context.validation_tag,
        anchor: context.anchor,
        parent_height: context.parent_height,
    };
    let proof = encode_private_transport_bond_exit(&statement, &transport_context, &witness).map_err(|e| err(format!("exit transport: {e:?}")))?;
    let input = decode_transport_bond_exit_input(&proof).map_err(|e| err(format!("{e:?}")))?;
    check_transport_bond_exit_with(&input, &transport_context, &params).map_err(|e| err(format!("the bond exit does not pass the relation locally: {e:?}")))?;
    drop(input);
    let (proof, suite) =
        crate::stake_prover::stake_proof_suite(&info, prover, crate::stake_prover::StakeProgram::Bond, &proof, None, progress, &std::sync::atomic::AtomicBool::new(false))?;
    drop(guard);
    let tip = block_count(rpc)?;
    match check_fresh(context.parent_height, tip, window, timing.window_margin, None) {
        Ok(()) => break (statement, proof, suite, context.parent_height, output_note, output_commitment, amount),
        Err(why) => {
            attempt += 1;
            if attempt >= timing.attempts.max(1) {
                return Err(WalletError::Node(format!("exit proof is stale ({why}); gave up after {attempt} attempt(s)")));
            }
            notice(&format!("{why}: building a new witness and proving again"));
        }
    }
    };
    let statement_bytes = statement.canonical_bytes().map_err(|e| err(format!("{e}")))?;
    let r = rpc.call("submitexit", with_suite(json!({"statement_hex": hex::encode(&statement_bytes), "proof_hex": hex::encode(&proof), "reference_height": reference}), suite))?;
    let id = r.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
    let out_hex = hex::encode(output_commitment);
    wallet.scan_mut().expected_outputs.insert(
        out_hex.clone(),
        ExpectedOutput { amount, opening: hex::encode(&*output_note.private_opening_bytes()), bond_nullifier: hex::encode(statement.bond_nullifier) },
    );
    if let Some(e) = wallet.staking_mut().bonds.iter_mut().find(|x| x.index == index) {
        e.exit = Some(StakeSubmission { id: id.clone(), reference_height: reference, fee, created_unix: now_unix(), output: Some(out_hex) });
    }
    Ok(id)
}

// Unstaking an open-ended bond (stake statement v3)

/// Which bonds [`request_unstake`] ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnstakeTarget {
    /// One bond (its index).
    Bond(u32),
    /// Every staked open-ended bond.
    All,
    /// At least this many atoms: whole bonds, smallest first (the remaining stake keeps the
    /// large bonds); the next amount up when the bonds cannot make it exactly.
    Amount(u64),
}

/// Bonds that can be unstaked now: open-ended, registered, not slashed, no request yet.
pub fn unstakeable(wallet: &Wallet) -> Vec<&BondEntry> {
    let st = wallet.staking();
    st.bonds
        .iter()
        .filter(|b| b.is_open() && b.registered_height.is_some() && !b.slashed && b.exit.is_none() && b.unlock_epoch == OPEN_UNLOCK_EPOCH && !st.unbonds.contains_key(&b.index))
        .collect()
}

/// The bond indices `target` selects (pure; [`request_unstake`] uses it). For an amount: the
/// smallest bonds first until the amount is reached.
pub fn unstake_selection(wallet: &Wallet, target: UnstakeTarget) -> Result<Vec<u32>, WalletError> {
    let mut live = unstakeable(wallet);
    match target {
        UnstakeTarget::Bond(i) => {
            let b = wallet.staking().bond(i).ok_or_else(|| err(format!("no bond #{i} in this wallet")))?;
            if !b.is_open() {
                return Err(err(format!("bond #{i} has a fixed term: it can exit from epoch {}", b.exit_epoch())));
            }
            if !live.iter().any(|x| x.index == i) {
                return Err(err(format!("bond #{i} is not staked now (submitted, already unstaking, exited or slashed)")));
            }
            Ok(vec![i])
        }
        UnstakeTarget::All => Ok(live.iter().map(|b| b.index).collect()),
        UnstakeTarget::Amount(amount) => {
            if amount == 0 {
                return Err(err("the amount to unstake is zero"));
            }
            let total: u64 = live.iter().map(|b| b.denomination).sum();
            if amount > total {
                return Err(err(format!("only {} is staked and can be unstaked", format_amount(total))));
            }
            live.sort_by_key(|b| (b.denomination, b.index));
            Ok(pick_bonds_for_amount(&live.iter().map(|b| (b.index, b.denomination)).collect::<Vec<_>>(), amount))
        }
    }
}

/// Whole bonds `(index, denomination)` that add up to at least `amount` (at most the total):
/// fill from the largest bond not above what is left, then the smallest bond that covers the
/// rest, so the result is exact when the bonds allow it and otherwise the next amount up.
pub fn pick_bonds_for_amount(bonds: &[(u32, u64)], amount: u64) -> Vec<u32> {
    let mut rest: Vec<(u32, u64)> = bonds.to_vec();
    rest.sort_by_key(|(i, d)| (*d, std::cmp::Reverse(*i)));
    let mut picked = Vec::new();
    let mut left = amount;
    while left > 0 && !rest.is_empty() {
        let (i, d) = match rest.iter().rposition(|(_, d)| *d <= left) {
            Some(p) => rest.remove(p),
            None => rest.remove(0),
        };
        left = left.saturating_sub(d);
        picked.push(i);
    }
    picked.sort_unstable();
    picked
}

/// A submitted unbond request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnstakeRequested {
    pub index: u32,
    pub id: String,
    /// The epoch it must be mined in; the bond still attests (and earns) this epoch.
    pub request_epoch: u64,
    /// First epoch (`request_epoch + 8`) and first height of the exit: the funds return then.
    pub exit_epoch: u64,
    pub exit_height: u64,
}

/// End open-ended bonds (stake statement v3): for each bond `target` selects, an unbond request
/// signed with the OWNER key and proven for the current epoch. The bond attests and earns until
/// the end of that epoch, waits 7 epochs, and can then exit ([`exit_bond_timed`]; "Withdraw").
/// A request cannot be cancelled. Near the end of an epoch (fewer than `timing.epoch_margin`
/// blocks left) the wallet waits for the next epoch; a proof that ages out or reaches the node
/// late is rebuilt ([`StakeTiming`]). The caller saves the wallet.
#[allow(clippy::too_many_arguments)]
pub fn request_unstake(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    path: &Path,
    target: UnstakeTarget,
    prover: Option<&crate::stake_prover::StakeProver>,
    timing: &StakeTiming,
    progress: &mut dyn FnMut(&crate::prover::ProveProgress),
    notice: &mut dyn FnMut(&str),
) -> Result<Vec<UnstakeRequested>, WalletError> {
    let chain = wallet.chain_id();
    let info = node_info(rpc)?;
    if info.chain_id != chain || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    let sinfo = staking_info(rpc)?;
    if !sinfo.open_bonds {
        return Err(err("this chain has fixed-term bonds: a bond exits at the end of its term (no unbond request)"));
    }
    if !sinfo.enabled {
        return Err(WalletError::Node("this node does not accept stake transactions (no stake verifier)".into()));
    }
    crate::stake_prover::require_prover(&sinfo, prover)?;
    refresh_bonds(wallet, rpc, path)?;
    let selected = unstake_selection(wallet, target)?;
    let eb = if sinfo.epoch_blocks == 0 { EPOCH_BLOCKS } else { sinfo.epoch_blocks };
    let params = relation_params(wallet, eb, z0_relation::TAGGED_NOTE_VERSION);
    let root = StakeRoot::from_keys(keys);
    let owner = keys.authorization_key();
    let slot = prover.map(|p| p.slot.clone()).unwrap_or_default();
    let mut out = Vec::new();
    for index in selected {
        let b = wallet.staking().bond(index).cloned().ok_or_else(|| err(format!("no bond #{index}")))?;
        let secrets = root.bond(&chain, index)?;
        let commitment = hex64(&b.commitment, "bond commitment")?;
        let mut attempt = 0u32;
        let (id, reference, request_epoch) = loop {
            let guard = slot.acquire(&mut || notice("another proof holds the prover slot: waiting for it before building the unstake request"))?;
            let tip = block_count(rpc)?;
            if let BondStart::Wait { epoch, tip_height } = bond_start(tip, eb, timing.epoch_margin) {
                drop(guard);
                notice(&format!("epoch {} ends at height {tip_height}: the request joins epoch {epoch} (funds back one epoch later)", epoch - 1));
                wait_for_height(rpc, tip_height, timing)?;
                continue;
            }
            let (_, context, membership, _) = bond_witness(rpc, &commitment)?;
            let bond = secrets.note(chain, context.protocol_version, &owner.public_key(), b.denomination, b.activation_epoch, OPEN_UNLOCK_EPOCH)?;
            if bond.commitment() != commitment {
                return Err(err("derived bond does not match its recorded commitment"));
            }
            let request_epoch = (context.parent_height + 1) / eb;
            let statement = UnbondStatement {
                chain_id: chain,
                protocol_version: context.protocol_version,
                validation_tag: context.validation_tag,
                anchor: context.anchor,
                end_tag: bond.exit_tag(&secrets.stake).map_err(|e| err(format!("{e}")))?,
                denomination: Amount::from_atomic(b.denomination),
                request_epoch,
                leave_epoch: unbond_leave_epoch(request_epoch, b.activation_epoch),
            };
            let message = statement.authorization_message().map_err(|e| err(format!("{e}")))?;
            let auth = statement.authorization_context().map_err(|e| err(format!("{e}")))?;
            let witness = UnbondWitness {
                bond,
                stake_secret: StakeSecret::from_backup(secrets.stake.export_backup()).map_err(|e| err(format!("{e}")))?,
                membership,
                owner_public_key: owner.public_key(),
                authorization: owner.sign(&auth, &message).map_err(keys_err)?,
            };
            let transport_context = TransportUnbondContext {
                chain_id: context.chain_id,
                protocol_version: context.protocol_version,
                validation_tag: context.validation_tag,
                anchor: context.anchor,
                parent_height: context.parent_height,
            };
            let transport = encode_private_transport_unbond(&statement, &transport_context, &witness).map_err(|e| err(format!("unbond transport: {e:?}")))?;
            let input = decode_transport_unbond_input(&transport).map_err(|e| err(format!("{e:?}")))?;
            check_transport_unbond(&input, &transport_context, &params).map_err(|e| err(format!("the unstake request does not pass the relation locally: {e:?}")))?;
            drop(input);
            let (proof, suite) =
                crate::stake_prover::stake_proof_suite(&sinfo, prover, crate::stake_prover::StakeProgram::Bond, &transport, None, progress, &std::sync::atomic::AtomicBool::new(false))?;
            drop(guard);
            let tip = block_count(rpc)?;
            let why = match check_fresh(context.parent_height, tip, info.payment_window, timing.window_margin, Some((request_epoch, eb))) {
                Ok(()) => {
                    let bytes = statement.canonical_bytes().map_err(|e| err(format!("{e}")))?;
                    let request = json!({"statement_hex": hex::encode(&bytes), "proof_hex": hex::encode(&proof), "reference_height": context.parent_height});
                    match rpc.call("submitunbond", with_suite(request, suite)) {
                        Ok(r) => break (r.get("id").and_then(Value::as_str).unwrap_or_default().to_string(), context.parent_height, request_epoch),
                        Err(WalletError::Node(m)) if is_late(&m) => format!("the node refused the request as late ({m})"),
                        Err(e) => return Err(e),
                    }
                }
                Err(why) => why,
            };
            attempt += 1;
            if attempt >= timing.attempts.max(1) {
                return Err(WalletError::Node(format!("unstake proof is stale ({why}); gave up after {attempt} attempt(s)")));
            }
            notice(&format!("{why}: building a new witness and proving again"));
        };
        wallet.staking_mut().unbonds.insert(index, UnbondEntry { id: id.clone(), reference_height: reference, request_epoch, created_unix: now_unix(), mined_height: None });
        let exit_epoch = request_epoch + 1 + params.unlock_lag_epochs();
        out.push(UnstakeRequested { index, id, request_epoch, exit_epoch, exit_height: exit_epoch * eb });
    }
    Ok(out)
}

/// Bonds whose exit is open now ("Withdraw"): pass each to [`exit_bond_timed`].
pub fn exitable_bonds(wallet: &Wallet, epoch: u64) -> Vec<u32> {
    wallet.staking().bonds.iter().filter(|b| bond_status(b, epoch) == BondStatus::Exitable).map(|b| b.index).collect()
}

// Any-amount staking: split, queue

/// Most bonds one Stake action creates (the smallest are dropped first).
pub const MAX_BONDS_PER_STAKE: usize = 16;
/// Above this many bonds the wallet shows the daily cost and the lighter alternatives.
pub const WARN_BONDS: usize = 8;

/// An amount split into bonds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StakeSplit {
    /// Bond denominations (atoms), largest first.
    pub bonds: Vec<u64>,
    /// Their sum.
    pub staked: u64,
    /// What stays in the balance: `amount - staked` (or, for a round-up, 0).
    pub liquid: u64,
    /// A round-up needs this much more than the amount typed.
    pub add: u64,
}

impl StakeSplit {
    /// `(denomination, count)`, largest first, e.g. 3 x 10,000, 7 x 1,000, 4 x 100.
    pub fn classes(&self) -> Vec<(u64, usize)> {
        let mut out: Vec<(u64, usize)> = Vec::new();
        for d in &self.bonds {
            match out.last_mut() {
                Some((x, n)) if x == d => *n += 1,
                _ => out.push((*d, 1)),
            }
        }
        out
    }
}

/// The wallet's proposal for an amount typed in "Amount to stake".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakePlan {
    pub amount: u64,
    pub split: StakeSplit,
    /// The bond cap dropped bonds (more than `max_bonds` were needed).
    pub capped: bool,
    /// Lighter choices with fewer bonds: fewer size classes (round down), and the next
    /// multiple of the largest size used (round up, `add` more), each only if it has fewer bonds.
    pub alternatives: Vec<StakeSplit>,
}

/// Greedy split of `amount` into `menu` sizes (largest first), at most `max_bonds` bonds (the
/// smallest dropped first). `menu`: atoms, any order.
pub fn split_amount(amount: u64, menu: &[u64], max_bonds: usize) -> StakeSplit {
    let mut sizes: Vec<u64> = menu.iter().copied().filter(|d| *d > 0).collect();
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    let mut bonds = Vec::new();
    let mut left = amount;
    for d in sizes {
        while left >= d {
            bonds.push(d);
            left -= d;
        }
    }
    bonds.truncate(max_bonds);
    let staked = bonds.iter().sum();
    StakeSplit { bonds, staked, liquid: amount - staked, add: 0 }
}

/// Plan the any-amount stake of `amount` atoms (docs/wallet.md "Staking on main"): the split, whether the cap cut
/// it, and the lighter alternatives. Refuses an amount below the smallest denomination.
pub fn plan_stake(amount: u64, menu: &[u64], max_bonds: usize) -> Result<StakePlan, WalletError> {
    let min = menu.iter().copied().filter(|d| *d > 0).min().ok_or_else(|| err("no denominations"))?;
    if amount < min {
        return Err(err(format!("the minimum stake is {}", format_amount(min))));
    }
    let max_bonds = max_bonds.max(1);
    let full = split_amount(amount, menu, usize::MAX);
    let split = split_amount(amount, menu, max_bonds);
    let capped = full.bonds.len() > split.bonds.len();
    let mut alternatives: Vec<StakeSplit> = Vec::new();
    let classes = split.classes();
    // Round down: keep only the k largest size classes of the split.
    for k in (1..classes.len()).rev() {
        let kept: Vec<u64> = classes[..k].iter().map(|(d, _)| *d).collect();
        let s = split_amount(amount, &kept, max_bonds);
        if !s.bonds.is_empty() && s.bonds.len() < split.bonds.len() && !alternatives.contains(&s) {
            alternatives.push(s);
        }
    }
    // Round up: the next multiple of the largest size used.
    if let Some((top, _)) = classes.first() {
        let n = amount.div_ceil(*top);
        if let Some(total) = n.checked_mul(*top) {
            let count = usize::try_from(n).unwrap_or(usize::MAX);
            if total > amount && count < split.bonds.len() && count <= max_bonds {
                alternatives.push(StakeSplit { bonds: vec![*top; count], staked: total, liquid: 0, add: total - amount });
            }
        }
    }
    Ok(StakePlan { amount, split, capped, alternatives })
}

/// The `to` label of the self-payments that prepare the exact notes of queued bonds.
pub const STAKE_PREP_LABEL: &str = "stake preparation";

/// Whether a preparation of a note of exactly `need` is in flight: its self-payment is not
/// mined yet, or its note is not deep enough to spend. A mined preparation stays in `pending`
/// until it is final, which can take long; it no longer blocks the queue.
pub fn stake_prep_waiting(scan: &ScanState, need: u64) -> bool {
    scan.pending.iter().any(|p| p.to == STAKE_PREP_LABEL && p.mined_height.is_none())
        || scan.notes.iter().any(|n| n.amount == need && n.spent_height.is_none() && !scan.is_pending(n) && n.height > scan.spendable_height())
}

/// Append bonds (atoms each, from [`StakePlan`]) to the wallet's stake queue; the caller saves
/// the wallet, then runs [`run_stake_queue`] (now, or after a restart).
pub fn queue_stake(wallet: &mut Wallet, bonds: &[u64]) {
    let genesis = wallet.scan().genesis_time;
    let st = wallet.staking_mut();
    // A wallet that never staked before belongs to this chain from its first stake.
    if st.genesis_time == 0 && st.bonds.is_empty() && st.stake_queue.is_empty() {
        st.genesis_time = genesis;
    }
    st.stake_queue.extend_from_slice(bonds);
}

/// Drop the stake queue (the bonds already created stay).
pub fn clear_stake_queue(wallet: &mut Wallet) {
    wallet.staking_mut().stake_queue.clear();
}

/// Notes a bond's exact note may be built from (4 -> 2 and 4 -> 1 are pinned by every
/// payment-air key package). Smaller notes are merged first.
pub const BOND_NOTE_INPUTS: usize = 4;

/// Run the stake queue to the end: for each queued bond, a self-payment of exactly
/// `denomination + fee` when no such note exists (proven by `prove_send`, as a merge; all of
/// them at once when other notes cover them, so their waits overlap; from up to `max_inputs`
/// notes, merging small notes `merge_inputs` at a time first when more would be needed),
/// waiting until it can be
/// spent, then the bond creation ([`create_bond_timed`], `term` only on
/// fixed-term chains). Saves through `save` after every step, so a restart resumes without a
/// double spend or a duplicate bond. Stops with an error (the queue and the bonds made so far
/// stay) when the balance runs out or the node stalls. Returns the bonds created.
#[allow(clippy::too_many_arguments)]
pub fn run_stake_queue(
    wallet: &mut Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    path: &Path,
    term: u64,
    fee: u64,
    send_fee: u64,
    max_inputs: usize,
    merge_inputs: usize,
    prover: Option<&crate::stake_prover::StakeProver>,
    timing: &StakeTiming,
    prove_send: &mut crate::consolidate::MergeProve<'_>,
    progress: &mut dyn FnMut(&crate::prover::ProveProgress),
    notice: &mut dyn FnMut(&str),
    save: &mut dyn FnMut(&Wallet) -> Result<(), WalletError>,
) -> Result<Vec<CreatedBond>, WalletError> {
    let mut made = Vec::new();
    let mut last = (u64::MAX, std::time::Instant::now());
    let slot = prover.map(|p| p.slot.clone()).unwrap_or_default();
    loop {
        crate::node::sync(wallet, rpc)?;
        crate::receive::receive(wallet, keys, rpc)?;
        forget_other_chain(wallet, rpc, path)?;
        save(wallet)?;
        let Some(&d) = wallet.staking().stake_queue.first() else { return Ok(made) };
        let total = wallet.staking().stake_queue.len() + made.len();
        let need = d.checked_add(fee).ok_or_else(|| err("amount overflows"))?;
        if let ExactNote::Found(_) = find_exact_note(wallet.scan(), need) {
            notice(&format!("bond {} of {total}: {}", made.len() + 1, format_amount(d)));
            let created = create_bond_timed(wallet, keys, rpc, path, d, term, fee, prover, timing, progress, notice)?;
            wallet.staking_mut().stake_queue.remove(0);
            save(wallet)?;
            made.push(created);
            continue;
        }
        // A self-payment of exactly the bond + fee for every queued bond still without such a
        // note, each from another spendable note, so their waits for finality overlap. The change
        // returns to this wallet.
        let queue = wallet.staking().stake_queue.clone();
        // Never spend a note one of the queued bonds is waiting for.
        let reserved: Vec<u64> = queue.iter().filter_map(|q| q.checked_add(fee)).collect();
        for (i, q) in queue.iter().enumerate() {
            let n = q.checked_add(fee).ok_or_else(|| err("amount overflows"))?;
            let wanted = queue[..=i].iter().filter(|x| *x == q).count();
            if exact_supply(wallet.scan(), n) >= wanted {
                continue;
            }
            if i == 0 && merge_needed(wallet, rpc, n, send_fee, &reserved, max_inputs)? {
                let floor = crate::send::fee_floor(wallet, &crate::node::node_info(rpc)?, max_inputs)?;
                notice(&format!("bond {} of {total}: merging small notes first", made.len() + 1));
                crate::consolidate::consolidate_for_payment(
                    wallet,
                    keys,
                    rpc,
                    n.saturating_add(send_fee.max(floor)),
                    max_inputs,
                    merge_inputs.max(2),
                    send_fee,
                    &slot,
                    prove_send,
                    notice,
                    save,
                    timing.poll_secs,
                    timing.stall_secs,
                )?;
                break;
            }
            notice(&format!("bond {} of {total}: preparing a note of exactly {} (a payment to this wallet)", made.len() + i + 1, format_amount(n)));
            let guard = slot.acquire(&mut || notice("another proof holds the prover slot: waiting for it"))?;
            // The first bond takes what the wallet has; a later one waits for change.
            let Some(prepared) = prepare_bond_note(wallet, keys, rpc, n, send_fee, &reserved, if i == 0 { max_inputs } else { 0 })? else { break };
            let (proof, suite) = prove_send(&prepared)?;
            drop(guard);
            crate::send::submit_and_record(wallet, rpc, &prepared, &proof, suite, now_unix())?;
            save(wallet)?;
            last = (u64::MAX, std::time::Instant::now());
        }
        let scan = wallet.scan();
        let h = scan.cursor().map_or(0, |c| c.height);
        if h != last.0 {
            last = (h, std::time::Instant::now());
        } else if last.1.elapsed().as_secs() > timing.stall_secs {
            return Err(WalletError::Node(format!("the node stayed at height {h} for {} s while a stake preparation was pending", timing.stall_secs)));
        }
        std::thread::sleep(std::time::Duration::from_secs(timing.poll_secs));
    }
}

/// Whether the note of exactly `need` must wait for merges: no single spendable note outside
/// `reserved` covers it, and neither do `max_inputs` notes together.
fn merge_needed(wallet: &Wallet, rpc: &mut dyn NodeRpc, need: u64, send_fee: u64, reserved: &[u64], max_inputs: usize) -> Result<bool, WalletError> {
    if max_inputs < 2 || single_bond_input(wallet, rpc, need, send_fee, reserved)?.is_some() {
        return Ok(false);
    }
    let floor = crate::send::fee_floor(wallet, &crate::node::node_info(rpc)?, max_inputs)?;
    let cover = need.saturating_add(send_fee.max(floor));
    Ok(crate::consolidate::plan_for_payment(wallet.scan(), cover, max_inputs, max_inputs).is_ok_and(|p| !p.groups.is_empty()))
}

fn single_bond_input(wallet: &Wallet, rpc: &mut dyn NodeRpc, need: u64, send_fee: u64, reserved: &[u64]) -> Result<Option<crate::scan::Note>, WalletError> {
    let floor = crate::send::fee_floor(wallet, &crate::node::node_info(rpc)?, 1)?;
    let scan = wallet.scan();
    Ok(scan
        .notes
        .iter()
        .filter(|x| scan.is_spendable(x) && x.amount >= need.saturating_add(send_fee.max(floor)) && !reserved.contains(&x.amount))
        .min_by_key(|x| x.amount)
        .cloned())
}

/// The self-payment that makes one note of exactly `need` for a bond, from the smallest
/// spendable note that covers it and whose amount is not in `reserved` (with `max_inputs`
/// above 0, from up to that many notes when no single one does). It can pay only this wallet: the recipient is the
/// wallet's own address and the change returns to it. `None`: no such input.
pub fn prepare_bond_note(
    wallet: &Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    need: u64,
    send_fee: u64,
    reserved: &[u64],
    max_inputs: usize,
) -> Result<Option<crate::send::PreparedSend>, WalletError> {
    let req = crate::send::SendRequest { recipient: wallet.capability().to_vec(), label: STAKE_PREP_LABEL.into(), amount: need, fee: send_fee };
    match single_bond_input(wallet, rpc, need, send_fee, reserved)? {
        Some(x) => crate::send::prepare_send_notes_with(wallet, keys, rpc, &req, vec![x], &crate::send::SendOptions::default()).map(Some),
        None if max_inputs > 0 => crate::send::prepare_send_inputs(wallet, keys, rpc, &req, max_inputs).map(Some),
        None => Ok(None),
    }
}

/// Blocks until every bond of `bonds` (each `amount + fee`) has a spendable note of its exact
/// amount: `Some(0)` now, `None` while some note is neither there nor on its way.
pub fn bond_notes_ready_in(scan: &ScanState, bonds: &[u64], fee: u64) -> Option<u64> {
    let tip = scan.cursor().map_or(0, |c| c.height);
    let lag = tip.saturating_sub(scan.spendable_height());
    let mut worst = 0;
    let mut sizes: Vec<u64> = bonds.iter().filter_map(|b| b.checked_add(fee)).collect();
    sizes.sort_unstable();
    sizes.dedup();
    for need in sizes {
        let count = bonds.iter().filter(|b| b.checked_add(fee) == Some(need)).count();
        let mut waits: Vec<u64> = scan
            .notes
            .iter()
            .filter(|n| n.amount == need && n.spent_height.is_none() && !scan.is_pending(n))
            .map(|n| if scan.is_spendable(n) { 0 } else { n.height.saturating_sub(scan.spendable_height()).max(1) })
            .collect();
        let sent = scan.pending.iter().filter(|p| p.to == STAKE_PREP_LABEL && p.mined_height.is_none() && p.amount == need).count();
        waits.extend(std::iter::repeat_n(lag + 1, sent));
        waits.sort_unstable();
        worst = worst.max(*waits.get(count - 1)?);
    }
    Some(worst)
}

/// Notes of exactly `need` this wallet has or is making: unspent ones (spendable or waiting to
/// be deep enough) and stake preparations not mined yet.
pub fn exact_supply(scan: &ScanState, need: u64) -> usize {
    let notes = scan.notes.iter().filter(|n| n.amount == need && n.spent_height.is_none() && !scan.is_pending(n)).count();
    let sent = scan.pending.iter().filter(|p| p.to == STAKE_PREP_LABEL && p.mined_height.is_none() && p.amount == need).count();
    notes + sent
}

// Refresh from the node, recovery after restore

/// Update every bond's registry state from the node (`getbonds`): registration, slashing and,
/// with the scan state, exits. The keystore at `path` loses the bonds dropped here and those the
/// wallet no longer holds. Returns how many bonds changed.
pub fn refresh_bonds(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, path: &Path) -> Result<usize, WalletError> {
    let (mut forgotten, mut dropped) = drop_other_chain(wallet, rpc)?;
    if wallet.staking().bonds.is_empty() {
        let _ = prune_keystore(wallet, path, &dropped);
        return Ok(forgotten);
    }
    let registry = get_registry(rpc)?;
    let eb = staking_info(rpc).map(|i| i.epoch_blocks).ok().filter(|b| *b > 0).unwrap_or(EPOCH_BLOCKS);
    let exited: BTreeMap<String, u64> = wallet
        .scan()
        .notes
        .iter()
        .filter_map(|n| wallet.scan().expected_outputs.get(&n.commitment).map(|_| (n.commitment.clone(), n.height)))
        .collect();
    let tip = wallet.scan().cursor().map_or(0, |c| c.height);
    // Open-ended bonds: the node's record of each live bond's unbond request (by its end tag).
    let mut requests: BTreeMap<u32, Option<(u64, u64)>> = BTreeMap::new();
    let live: Vec<&BondEntry> = wallet.staking().bonds.iter().filter(|b| b.is_open() && b.registered_height.is_some() && b.exited_height.is_none() && !b.slashed).collect();
    if rpc.third_party() && !live.is_empty() {
        // The whole list: asking for one end tag would name the bond before it leaves.
        let all = unbond_requests(rpc)?;
        requests.extend(live.iter().map(|b| (b.index, all.get(&b.exit_tag).copied())));
    } else {
        for b in live {
            let v = rpc.call("getunbond", json!({"end_tag": b.exit_tag}))?;
            let rec = if v.get("requested").and_then(Value::as_bool) == Some(true) { Some((height_field(&v, "request_epoch")?, height_field(&v, "height")?)) } else { None };
            requests.insert(b.index, rec);
        }
    }
    let mut unbonds = std::mem::take(&mut wallet.staking_mut().unbonds);
    let mut changed = 0;
    let mut unmined = Vec::new();
    for b in &mut wallet.staking_mut().bonds {
        let before = b.clone();
        if let Some(rec) = requests.get(&b.index) {
            match rec {
                Some((epoch, height)) => {
                    b.unlock_epoch = epoch + 1;
                    let e = unbonds.entry(b.index).or_insert_with(|| UnbondEntry { id: String::new(), reference_height: 0, request_epoch: *epoch, created_unix: 0, mined_height: None });
                    if e.mined_height != Some(*height) || e.request_epoch != *epoch {
                        e.mined_height = Some(*height);
                        e.request_epoch = *epoch;
                        changed += 1;
                    }
                }
                None => {
                    // Not on the best chain (yet, or any more after a reorg).
                    b.unlock_epoch = OPEN_UNLOCK_EPOCH;
                    if let Some(e) = unbonds.get_mut(&b.index) {
                        if e.mined_height.take().is_some() {
                            changed += 1;
                        }
                        // Never mined in its epoch: dropped, the bond can request again.
                        if tip >= (e.request_epoch + 1) * eb + 2 * eb.min(120) {
                            unbonds.remove(&b.index);
                            changed += 1;
                        }
                    }
                }
            }
        }
        b.registered_height = registry.bonds.get(&b.commitment).copied();
        if b.registered_height.is_some() {
            b.creation = None;
        } else if b.exit.is_none() && tip >= creation_deadline(b, eb) + DROP_MARGIN_BLOCKS {
            // Never mined: the creation can no longer be mined and its input is spendable again.
            unmined.push(b.index);
            dropped.push((b.index, b.commitment.clone()));
            continue;
        }
        b.slashed = registry.forfeited.contains(&b.exit_tag);
        b.ejected = !b.slashed && registry.slashed.contains(&b.exit_tag);
        if let Some(out) = b.exit.as_ref().and_then(|e| e.output.clone()) {
            b.exited_height = exited.get(&out).copied();
        }
        if b.exited_height.is_some() && unbonds.remove(&b.index).is_some() {
            changed += 1;
        }
        if *b != before {
            changed += 1;
        }
    }
    if !unmined.is_empty() {
        for i in &unmined {
            unbonds.remove(i);
        }
        wallet.staking_mut().bonds.retain(|b| !unmined.contains(&b.index));
        changed += unmined.len();
    }
    wallet.staking_mut().unbonds = unbonds;
    forgotten += changed;
    let _ = prune_keystore(wallet, path, &dropped);
    Ok(forgotten)
}

/// Blocks after its reference in which a creation can still be mined.
const CREATION_WINDOW_BLOCKS: u64 = 240;

/// Blocks past a creation deadline before an unregistered bond is dropped.
const DROP_MARGIN_BLOCKS: u64 = 6;

/// The last height that can mine the creation of `b`: the end of its creation epoch, or the
/// payment window of its reference when that ends first. A bond without its submission (one an
/// older wallet stopped tracking) uses the end of its creation epoch.
fn creation_deadline(b: &BondEntry, eb: u64) -> u64 {
    let epoch_end = (b.creation_epoch + 1) * eb;
    b.creation.as_ref().map_or(epoch_end, |c| epoch_end.min(c.reference_height + 1 + CREATION_WINDOW_BLOCKS))
}

struct Registry {
    /// commitment -> registering height.
    bonds: BTreeMap<String, u64>,
    /// (commitment, denomination, term, creation, activation, unlock, height).
    list: Vec<(String, u64, u64, u64, u64, u64, u64)>,
    slashed: Vec<String>,
    /// Slashed tags whose exit is refused (all of them from a node that does not say).
    forfeited: Vec<String>,
}

/// After the network started again from a new genesis: drop the stake queue and the bonds of
/// the earlier chain, so nothing planned there is carried out here. A bond the node's registry
/// knows, or one submitted since the genesis, stays; the keystore at `path` keeps only those.
/// Returns how many entries were dropped.
pub fn forget_other_chain(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, path: &Path) -> Result<usize, WalletError> {
    let (n, dropped) = drop_other_chain(wallet, rpc)?;
    if !dropped.is_empty() {
        let _ = prune_keystore(wallet, path, &dropped);
    }
    Ok(n)
}

/// [`forget_other_chain`] without the keystore: also returns the bonds dropped.
fn drop_other_chain(wallet: &mut Wallet, rpc: &mut dyn NodeRpc) -> Result<(usize, Vec<(u32, String)>), WalletError> {
    let genesis = wallet.scan().genesis_time;
    if genesis == 0 || wallet.staking().genesis_time == genesis {
        return Ok((0, Vec::new()));
    }
    let registry = if wallet.staking().bonds.is_empty() { None } else { Some(get_registry(rpc)?) };
    let st = wallet.staking_mut();
    let before = st.bonds.len() + st.stake_queue.len() + st.unbonds.len();
    st.stake_queue.clear();
    let (kept, gone): (Vec<BondEntry>, Vec<BondEntry>) = std::mem::take(&mut st.bonds).into_iter().partition(|b| {
        registry.as_ref().is_some_and(|r| r.bonds.contains_key(&b.commitment))
            || b.creation.as_ref().is_some_and(|c| c.created_unix.saturating_add(3600) >= genesis)
    });
    st.bonds = kept;
    let kept: BTreeSet<u32> = st.bonds.iter().map(|b| b.index).collect();
    st.unbonds.retain(|i, _| kept.contains(i));
    st.genesis_time = genesis;
    let n = before - (st.bonds.len() + st.stake_queue.len() + st.unbonds.len());
    Ok((n, gone.into_iter().map(|b| (b.index, b.commitment)).collect()))
}

/// Entries asked for in one page of the registry or the unbond list.
const PAGE: usize = 1000;

/// The length of a paged list, as its first page `first` gave it: entries added while it is read
/// wait for the next reading. A list or a page beyond its bound is refused.
fn page_total(page: &Value, first: &mut Option<u64>, len: usize) -> Result<u64, WalletError> {
    let total = *first.get_or_insert(at_most("total", u(page, "total")?, MAX_REGISTRY)?);
    if len > PAGE {
        return Err(err(format!("node response: a page of {len} entries")));
    }
    Ok(total)
}

/// Every unbond request on the best chain: end tag -> (request epoch, height).
fn unbond_requests(rpc: &mut dyn NodeRpc) -> Result<BTreeMap<String, (u64, u64)>, WalletError> {
    let mut all = BTreeMap::new();
    let (mut from, mut first) = (0u64, None);
    loop {
        let v = rpc.call("getunbonds", json!({"from": from, "count": PAGE}))?;
        let list = rfield(&v, "unbonds")?.as_array().ok_or_else(|| err("unbonds"))?;
        let total = page_total(&v, &mut first, list.len())?;
        for r in list {
            let tag = r.get("end_tag").and_then(Value::as_str).ok_or_else(|| err("unbond end tag"))?;
            all.insert(tag.to_string(), (height_field(r, "request_epoch")?, height_field(r, "height")?));
        }
        from += list.len() as u64;
        if list.is_empty() || from >= total {
            return Ok(all);
        }
    }
}

/// Bonds asked for together on a third-party node.
const BOND_GROUP: usize = 8;

/// The commitments to ask a third-party node for when the wallet needs the path of its bond
/// `commitment` (hex) under the anchor at `height`: the bond's group, the registry's bonds of
/// one denomination taken eight at a time in creation order. Every owner in a group asks for
/// the same set, now and later, so the set names none of them. A last group still short of
/// eight is filled with the bonds before it.
pub(crate) fn bond_group(rpc: &mut dyn NodeRpc, commitment: &str, height: u64) -> Result<Vec<String>, WalletError> {
    group_of(&get_registry(rpc)?.list, commitment, height).ok_or_else(|| WalletError::Node("the bond is not under a final anchor yet; try again in a few blocks".into()))
}

fn group_of(list: &[(String, u64, u64, u64, u64, u64, u64)], commitment: &str, height: u64) -> Option<Vec<String>> {
    let denomination = list.iter().find(|b| b.0 == commitment)?.1;
    let same: Vec<_> = list.iter().filter(|b| b.1 == denomination && b.6 <= height).collect();
    let start = same.iter().position(|b| b.0 == commitment)? / BOND_GROUP * BOND_GROUP;
    let start = start.min(same.len().saturating_sub(BOND_GROUP));
    Some(same[start..].iter().take(BOND_GROUP).map(|b| b.0.clone()).collect())
}

/// Whether the node's registry holds the bond `commitment` (hex), without naming it.
pub(crate) fn in_registry(rpc: &mut dyn NodeRpc, commitment: &str) -> Result<bool, WalletError> {
    Ok(get_registry(rpc)?.bonds.contains_key(commitment))
}

fn get_registry(rpc: &mut dyn NodeRpc) -> Result<Registry, WalletError> {
    let mut reg = Registry { bonds: BTreeMap::new(), list: Vec::new(), slashed: Vec::new(), forfeited: Vec::new() };
    let (mut from, mut first) = (0u64, None);
    loop {
        let v = rpc.call("getbonds", json!({"from": from, "count": PAGE}))?;
        let list = rfield(&v, "bonds")?.as_array().ok_or_else(|| err("bonds"))?;
        let total = page_total(&v, &mut first, list.len())?;
        for b in list {
            let c = b.get("commitment").and_then(Value::as_str).ok_or_else(|| err("bond commitment"))?.to_string();
            let h = height_field(b, "height")?;
            reg.bonds.insert(c.clone(), h);
            // An open-ended bond (stake statement v3) has no unlock epoch in the registry.
            let unlock = if b.get("open").and_then(Value::as_bool) == Some(true) { OPEN_UNLOCK_EPOCH } else { height_field(b, "unlock_epoch")? };
            reg.list.push((c, u(b, "denomination")?, height_field(b, "term_epochs")?, height_field(b, "creation_epoch")?, height_field(b, "activation_epoch")?, unlock, h));
        }
        let tags = |f: &Value| f.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect::<Vec<_>>()).unwrap_or_default();
        reg.slashed = tags(rfield(&v, "slashed")?);
        reg.forfeited = v.get("forfeited").map_or_else(|| reg.slashed.clone(), tags);
        from += list.len() as u64;
        if list.is_empty() || from >= total {
            return Ok(reg);
        }
    }
}

/// After a restore (or to repair state): derive bond indices `0..` and match them against the
/// public registry; every match becomes a [`BondEntry`] with its claim watch list and keystore
/// entry. Stops [`RECOVERY_GAP`] indices after the last match. Returns the number of bonds
/// added. The caller then rescans (a `reset` of the scan state) to find the claims, and saves.
pub fn recover_bonds(wallet: &mut Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, path: &Path) -> Result<usize, WalletError> {
    recover_bonds_from(wallet, keys, rpc, path, 0)
}

/// As [`recover_bonds`], matching only the registry entries from position `from` on (those
/// registered since an earlier search): bonds the same keys made on another computer.
pub fn recover_bonds_from(wallet: &mut Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, path: &Path, from: usize) -> Result<usize, WalletError> {
    if set_aside_foreign_files(wallet, path)? {
        rebuild_keystore(wallet, keys, path)?;
    }
    let chain = wallet.chain_id();
    let registry = get_registry(rpc)?;
    let lag = staking_info(rpc)?.unlock_lag_epochs;
    let root = StakeRoot::from_keys(keys);
    let list = &registry.list[from.min(registry.list.len())..];
    let (hits, last_hit) = match_registry(wallet, keys, &root, list)?;
    let mut found: Vec<BondEntry> = Vec::new();
    for (index, at) in hits {
        let (c, d, term, creation, activation, unlock, height) = &list[at];
        // A second bond on an index already held (made by a wallet that reused it) is left out.
        if wallet.staking().bonds.iter().chain(&found).any(|b| b.commitment == *c || b.index == index) {
            continue;
        }
        let secrets = root.bond(&chain, index)?;
        found.push(BondEntry {
            index,
            denomination: *d,
            term_epochs: *term,
            creation_epoch: *creation,
            activation_epoch: *activation,
            unlock_epoch: *unlock,
            commitment: c.clone(),
            exit_tag: hex::encode(secrets.stake.exit_tag(&chain)),
            creation: None,
            registered_height: Some(*height),
            exit: None,
            exited_height: None,
            slashed: registry.forfeited.contains(&hex::encode(secrets.stake.exit_tag(&chain))),
            ejected: !registry.forfeited.contains(&hex::encode(secrets.stake.exit_tag(&chain)))
                && registry.slashed.contains(&hex::encode(secrets.stake.exit_tag(&chain))),
            unlock_lag_epochs: lag,
        });
    }
    let added = found.len();
    if added > 0 {
        // The wallet lists a bond once its keys are on disk: after an error the next search
        // finds it again.
        let hot = found.iter().map(|b| hot_bond(wallet, &root, keys, b, false, wallet_epoch(wallet, b))).collect::<Result<Vec<_>, _>>()?;
        write_hot_bonds(wallet, path, hot)?;
        for b in &found {
            watch_claims(wallet, &root, b, ClaimForm::of_wallet(wallet, keys)?)?;
        }
        wallet.staking_mut().bonds.extend(found);
    }
    let next = last_hit.map_or(0, |h| h + 1).max(wallet.staking().next_index);
    wallet.staking_mut().next_index = next;
    wallet.staking_mut().bonds.sort_by_key(|b| b.index);
    // Open-ended bonds: their unbond requests (the node's record) set the unlock epochs. Without
    // an answer the next refresh sets them.
    if added > 0 {
        let _ = refresh_bonds(wallet, rpc, path);
    }
    Ok(added)
}

/// The number of bonds in the node's registry (`getbonds` total): a change means bonds to
/// look through with [`recover_bonds_from`].
pub fn registry_size(rpc: &mut dyn NodeRpc) -> Result<usize, WalletError> {
    let v = rpc.call("getbonds", json!({"from": 0, "count": 1}))?;
    usize::try_from(u(&v, "total")?).map_err(|_| err("bonds total"))
}

/// The bond index the next creation uses: past the wallet's own and past every bond of these
/// keys in the registry, also those made from another wallet file. An index used twice gives
/// two bonds one stake secret: one vote per epoch between them, and one end tag, so only one of
/// them can ever leave.
pub fn next_unused_index(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc) -> Result<u32, WalletError> {
    let registry = get_registry(rpc)?;
    let (_, last_hit) = match_registry(wallet, keys, &StakeRoot::from_keys(keys), &registry.list)?;
    Ok(last_hit.map_or(0, |h| h + 1).max(wallet.staking().next_index))
}

/// Whether the registry holds a bond of these keys on `index` other than `commitment` (hex).
pub fn index_taken(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, index: u32, commitment: &str) -> Result<bool, WalletError> {
    let registry = get_registry(rpc)?;
    let (hits, _) = match_registry(wallet, keys, &StakeRoot::from_keys(keys), &registry.list)?;
    Ok(hits.iter().any(|(i, at)| *i == index && registry.list[*at].0 != commitment))
}

/// Indices of these keys with more than one bond in the registry (made by wallet files that did
/// not see each other's bonds). Such bonds share one vote per epoch and one end tag.
pub fn reused_indices(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc) -> Result<Vec<u32>, WalletError> {
    let registry = get_registry(rpc)?;
    let (hits, _) = match_registry(wallet, keys, &StakeRoot::from_keys(keys), &registry.list)?;
    let mut twice: Vec<u32> = hits.windows(2).filter(|w| w[0].0 == w[1].0).map(|w| w[0].0).collect();
    twice.dedup();
    Ok(twice)
}

/// Bond indices `0..` of these keys matched against `list`: every `(index, position)` hit in
/// index order, and the last index hit. Stops [`RECOVERY_GAP`] indices past the last hit and
/// the wallet's `next_index`.
#[allow(clippy::type_complexity)]
fn match_registry(wallet: &Wallet, keys: &WalletKeys, root: &StakeRoot, list: &[(String, u64, u64, u64, u64, u64, u64)]) -> Result<(Vec<(u32, usize)>, Option<u32>), WalletError> {
    let chain = wallet.chain_id();
    let protocol = wallet.protocol_version();
    let owner_pk = keys.authorization_key().public_key();
    let mut hits = Vec::new();
    let mut last_hit: Option<u32> = None;
    let mut index = 0u32;
    while !list.is_empty() && index <= last_hit.map_or(0, |h| h + 1).max(wallet.staking().next_index) + RECOVERY_GAP {
        let secrets = root.bond(&chain, index)?;
        for (at, (c, d, _, _, activation, unlock, _)) in list.iter().enumerate() {
            if hex::encode(secrets.note(chain, protocol, &owner_pk, *d, *activation, *unlock)?.commitment()) == *c {
                hits.push((index, at));
                last_hit = Some(index);
            }
        }
        index += 1;
    }
    Ok((hits, last_hit))
}

// Keystore file

/// The hot staking material of one bond (see the module docs).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HotBond {
    pub index: u32,
    pub commitment: String,
    pub denomination: u64,
    pub activation_epoch: u64,
    pub unlock_epoch: u64,
    /// Hex `BondNote::private_opening_bytes`.
    pub opening: String,
    /// Hex stake secret `k`.
    pub stake_secret: String,
    /// Hex voting key seed.
    pub voting_seed: String,
    /// Hex claim capability for each epoch `activation + i`.
    pub claim_capabilities: Vec<String>,
    /// Created by `stake` in this installation (fresh keys that never signed anything), not
    /// recovered or rebuilt: the staking daemon's very first journal starts its restore barrier
    /// below the bond's activation instead of at the clock's epoch.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub created_here: bool,
}

/// The decrypted keystore.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keystore {
    pub bonds: Vec<HotBond>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeystoreFile {
    format: String,
    version: u32,
    chain_id: String,
    nonce: String,
    ciphertext: String,
}

/// `<wallet>.staking`.
pub fn keystore_path(wallet_path: &Path) -> PathBuf {
    sibling(wallet_path, "staking")
}

/// `<wallet>.stakesign`: the anti-double-sign journal.
pub fn journal_path(wallet_path: &Path) -> PathBuf {
    sibling(wallet_path, "stakesign")
}

/// `<wallet>.staking-log`: the daemon's encrypted log and recorded journal tip.
pub fn daemon_log_path(wallet_path: &Path) -> PathBuf {
    sibling(wallet_path, "staking-log")
}

/// Move the staking journals of an earlier chain of the network (signing and vote journals,
/// registration queue, daemon log) into `<wallet>.previous-chain-<n>/`. The keystore stays.
/// Returns the folder when anything was moved.
pub fn set_aside_chain_files(wallet_path: &Path) -> std::io::Result<Option<PathBuf>> {
    let files: Vec<PathBuf> = [journal_path(wallet_path), daemon_log_path(wallet_path), wallet_path.with_extension("votes"), wallet_path.with_extension("votes.lock"), wallet_path.with_extension("registrations")]
        .into_iter()
        .filter(|f| f.exists())
        .collect();
    if files.is_empty() {
        return Ok(None);
    }
    let dir = (1..).map(|n| sibling(wallet_path, &format!("previous-chain-{n}"))).find(|d| !d.exists()).expect("a free name");
    std::fs::create_dir_all(&dir)?;
    for f in files {
        std::fs::rename(&f, dir.join(f.file_name().expect("a file name")))?;
    }
    Ok(Some(dir))
}

fn sibling(wallet_path: &Path, ext: &str) -> PathBuf {
    let mut name = wallet_path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".{ext}"));
    wallet_path.with_file_name(name)
}

/// The keystore key `K_s` (created on first use). Holding it opens the hot keystore only.
pub fn keystore_key(wallet: &mut Wallet) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    if let Some(k) = stored_keystore_key(wallet)? {
        return Ok(k);
    }
    let k = Zeroizing::new(random::<32>()?);
    wallet.staking_mut().keystore_key = Some(hex::encode(*k));
    Ok(k)
}

/// The keystore key `K_s` if the wallet has one.
pub fn stored_keystore_key(wallet: &Wallet) -> Result<Option<Zeroizing<[u8; 32]>>, WalletError> {
    let Some(k) = wallet.staking().keystore_key.as_deref() else { return Ok(None) };
    let v = Zeroizing::new(hex::decode(k).map_err(|_| err("keystore key"))?);
    let mut out = Zeroizing::new([0u8; 32]);
    if v.len() != 32 {
        return Err(err("keystore key length"));
    }
    out.copy_from_slice(&v);
    Ok(Some(out))
}

fn aead_ad(chain_id: &str, nonce: &[u8; 12], what: &[u8]) -> Vec<u8> {
    let mut ad = Vec::new();
    for f in [what, KEYSTORE_FORMAT.as_bytes(), &KEYSTORE_VERSION.to_be_bytes(), chain_id.as_bytes(), nonce] {
        ad.extend_from_slice(&(f.len() as u32).to_be_bytes());
        ad.extend_from_slice(f);
    }
    ad
}

/// Encrypt `plain` under `key` for the file kind `what` (keystore or daemon log).
pub(crate) fn seal_file(key: &[u8; 32], chain: &ChainId, what: &[u8], plain: &[u8]) -> Result<Vec<u8>, WalletError> {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| err("key"))?;
    let nonce = random::<12>()?;
    let chain_hex = hex::encode(chain);
    let ad = aead_ad(&chain_hex, &nonce, what);
    let mut buf = plain.to_vec();
    cipher.encrypt_in_place(&aes_gcm::Nonce::from(nonce), &ad, &mut buf).map_err(|_| err("encrypt"))?;
    let f = KeystoreFile { format: KEYSTORE_FORMAT.into(), version: KEYSTORE_VERSION, chain_id: chain_hex, nonce: hex::encode(nonce), ciphertext: hex::encode(buf) };
    Ok(serde_json::to_vec_pretty(&f).expect("keystore serializes"))
}

/// Decrypt what [`seal_file`] wrote.
pub(crate) fn open_file(key: &[u8; 32], chain: &ChainId, what: &[u8], bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    let f: KeystoreFile = serde_json::from_slice(bytes).map_err(|e| err(format!("staking file: {e}")))?;
    if f.format != KEYSTORE_FORMAT || f.version != KEYSTORE_VERSION || f.chain_id != hex::encode(chain) {
        return Err(err("staking file: wrong format, version or chain"));
    }
    let nonce: [u8; 12] = hex::decode(&f.nonce).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| err("staking file: nonce"))?;
    let mut buf = Zeroizing::new(hex::decode(&f.ciphertext).map_err(|_| err("staking file: ciphertext"))?);
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| err("key"))?;
    cipher
        .decrypt_in_place(&aes_gcm::Nonce::from(nonce), &aead_ad(&f.chain_id, &nonce, what), &mut *buf)
        .map_err(|_| WalletError::Keys("staking file does not open with this wallet's keystore key".into()))?;
    Ok(buf)
}

/// Read the keystore (empty if the file does not exist).
pub fn read_keystore(path: &Path, key: &[u8; 32], chain: &ChainId) -> Result<Keystore, WalletError> {
    let p = keystore_path(path);
    match std::fs::read(&p) {
        Ok(bytes) => {
            let plain = open_file(key, chain, b"keystore", &bytes)?;
            serde_json::from_slice(&plain).map_err(|e| err(format!("keystore: {e}")))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Keystore::default()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
pub(crate) fn save_keystore_for_tests(path: &Path, key: &[u8; 32], chain: &ChainId, bonds: Vec<HotBond>) {
    write_keystore(path, key, chain, &Keystore { bonds }).unwrap();
}

fn write_keystore(path: &Path, key: &[u8; 32], chain: &ChainId, ks: &Keystore) -> Result<(), WalletError> {
    let plain = Zeroizing::new(serde_json::to_vec(ks).expect("keystore serializes"));
    crate::store::write_private(&keystore_path(path), &seal_file(key, chain, b"keystore", &plain)?)
}

/// Add (or replace) one bond's hot material in the keystore. `created_here`: the bond was just
/// created by this wallet (its keys never signed anything).
fn write_keystore_bond(wallet: &mut Wallet, path: &Path, root: &StakeRoot, keys: &WalletKeys, b: &BondEntry, created_here: bool) -> Result<(), WalletError> {
    let now = wallet_epoch(wallet, b);
    write_keystore_bond_at(wallet, path, root, keys, b, created_here, now)
}

/// As `write_keystore_bond` with the claim keys of [`claim_horizon`] from `now_epoch`.
fn write_keystore_bond_at(wallet: &mut Wallet, path: &Path, root: &StakeRoot, keys: &WalletKeys, b: &BondEntry, created_here: bool, now_epoch: u64) -> Result<(), WalletError> {
    let hot = hot_bond(wallet, root, keys, b, created_here, now_epoch)?;
    write_hot_bonds(wallet, path, vec![hot])
}

fn hot_bond(wallet: &Wallet, root: &StakeRoot, keys: &WalletKeys, b: &BondEntry, created_here: bool, now_epoch: u64) -> Result<HotBond, WalletError> {
    let chain = wallet.chain_id();
    let secrets = root.bond(&chain, b.index)?;
    let note = secrets.note(chain, wallet.protocol_version(), &keys.authorization_key().public_key(), b.denomination, b.activation_epoch, b.note_unlock_epoch())?;
    let form = ClaimForm::of_wallet(wallet, keys)?;
    let epochs: Vec<u64> = claim_horizon(b, now_epoch).collect();
    let caps = root.claim_capabilities(&chain, b.index, &epochs, &form)?.iter().map(hex::encode).collect();
    Ok(HotBond {
        index: b.index,
        commitment: b.commitment.clone(),
        denomination: b.denomination,
        activation_epoch: b.activation_epoch,
        unlock_epoch: b.note_unlock_epoch(),
        opening: hex::encode(&*note.private_opening_bytes()),
        stake_secret: hex::encode(*secrets.stake.export_backup()),
        voting_seed: hex::encode(*secrets.voting_seed),
        claim_capabilities: caps,
        created_here,
    })
}

/// Add (or replace) `hot` in the keystore, in one write: a bond takes megabytes.
fn write_hot_bonds(wallet: &mut Wallet, path: &Path, hot: Vec<HotBond>) -> Result<(), WalletError> {
    let chain = wallet.chain_id();
    let key = keystore_key(wallet)?;
    let mut ks = read_keystore(path, &key, &chain)?;
    let held = HeldBonds::of(wallet);
    ks.bonds.retain(|x| held.holds(x) && hot.iter().all(|h| h.index != x.index));
    ks.bonds.extend(hot);
    ks.bonds.sort_by_key(|x| x.index);
    write_keystore(path, &key, &chain, &ks)
}

/// Remove from the keystore the bonds of `dropped` and those the wallet no longer holds.
/// Returns how many entries went.
fn prune_keystore(wallet: &Wallet, path: &Path, dropped: &[(u32, String)]) -> Result<usize, WalletError> {
    let Some(key) = stored_keystore_key(wallet)? else { return Ok(0) };
    if !keystore_path(path).exists() {
        return Ok(0);
    }
    let chain = wallet.chain_id();
    let mut ks = read_keystore(path, &key, &chain)?;
    let held = HeldBonds::of(wallet);
    let before = ks.bonds.len();
    ks.bonds.retain(|x| held.holds(x) && !dropped.iter().any(|(i, c)| *i == x.index && *c == x.commitment));
    let n = before - ks.bonds.len();
    if n > 0 {
        write_keystore(path, &key, &chain, &ks)?;
    }
    Ok(n)
}

/// The bonds of a wallet by index and commitment, for matching keystore entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldBonds {
    next_index: u32,
    bonds: BTreeMap<u32, String>,
}

impl HeldBonds {
    pub fn of(wallet: &Wallet) -> Self {
        let st = wallet.staking();
        Self { next_index: st.next_index, bonds: st.bonds.iter().map(|b| (b.index, b.commitment.clone())).collect() }
    }

    /// Whether `hb` is one of these bonds. An index at or past `next_index` counts too: a bond
    /// made since by another copy of the wallet.
    pub fn holds(&self, hb: &HotBond) -> bool {
        match self.bonds.get(&hb.index) {
            Some(c) => *c == hb.commitment,
            None => hb.index >= self.next_index,
        }
    }
}

/// Rename the keystore and the daemon log next to `path` when they are sealed with a key this
/// wallet does not hold: another wallet file of that name left them. The signing journal stays.
/// Returns whether a file was renamed; the keystore is then rebuilt.
pub fn set_aside_foreign_files(wallet: &Wallet, path: &Path) -> Result<bool, WalletError> {
    let key = stored_keystore_key(wallet)?;
    let chain = wallet.chain_id();
    let mut found = false;
    for (file, what) in [(keystore_path(path), &b"keystore"[..]), (daemon_log_path(path), b"daemon-log")] {
        let bytes = match std::fs::read(&file) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let foreign = key.as_ref().is_none_or(|k| matches!(open_file(k, &chain, what, &bytes), Err(WalletError::Keys(_))));
        if foreign {
            std::fs::rename(&file, sibling(&file, &format!("broken-{}", now_unix())))?;
            found = true;
        }
    }
    Ok(found)
}

/// Rebuild the keystore from the wallet's bonds (after a restore, or if it was lost).
pub fn rebuild_keystore(wallet: &mut Wallet, keys: &WalletKeys, path: &Path) -> Result<(), WalletError> {
    let root = StakeRoot::from_keys(keys);
    let bonds = wallet.staking().bonds.clone();
    let live = bonds.iter().filter(|b| !b.slashed && b.exited_height.is_none());
    let hot = live.map(|b| hot_bond(wallet, &root, keys, b, false, wallet_epoch(wallet, b))).collect::<Result<Vec<_>, _>>()?;
    if hot.is_empty() {
        return Ok(());
    }
    write_hot_bonds(wallet, path, hot)
}

/// A bond as the CLI and GUI show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondView {
    pub index: u32,
    pub denomination: u64,
    /// 0 for an open-ended bond (stake statement v3).
    pub term_epochs: u64,
    /// Open-ended bond: staked until unstaked. Its `unlock_epoch` and `exit_epoch` are
    /// `u64::MAX` until its unbond request is mined (`exit_height` `None`).
    pub open: bool,
    /// An unbond request was submitted and is not on the chain yet (shown as "unstaking").
    pub unstake_requested: bool,
    /// The epoch of the mined unbond request (the last epoch the bond earns).
    pub unbond_epoch: Option<u64>,
    /// First height at which the exit can be mined ("funds back at block ..."), if known.
    pub exit_height: Option<u64>,
    pub activation_epoch: u64,
    pub unlock_epoch: u64,
    pub exit_epoch: u64,
    pub status: BondStatus,
    /// Claim notes found on chain, and their sum (atoms).
    pub claims: u64,
    pub claimed: u64,
    /// Completed epochs of the term without a claim (offline, or skipped).
    pub missed: u64,
    /// Estimated reward per attested epoch at the current budget and weight (atoms).
    pub estimate_per_epoch: u64,
    pub commitment: String,
}

/// Views of every bond of the wallet with the next block in `info.epoch`.
pub fn bond_views(wallet: &Wallet, info: &StakingInfo) -> Vec<BondView> {
    wallet
        .staking()
        .bonds
        .iter()
        .map(|b| {
            let claims: Vec<&Note> = wallet
                .scan()
                .notes
                .iter()
                .filter(|n| n.key.as_deref().and_then(parse_claim_note_key).is_some_and(|(i, _)| i == b.index))
                .collect();
            let claimed_epochs: Vec<u64> = claims.iter().filter_map(|n| n.key.as_deref().and_then(parse_claim_note_key).map(|(_, e)| e)).collect();
            let done_until = info.epoch.min(b.unlock_epoch);
            let missed = if b.registered_height.is_some() {
                (b.activation_epoch..done_until).filter(|e| !claimed_epochs.contains(e)).count() as u64
            } else {
                0
            };
            BondView {
                index: b.index,
                denomination: b.denomination,
                term_epochs: b.term_epochs,
                activation_epoch: b.activation_epoch,
                unlock_epoch: b.unlock_epoch,
                exit_epoch: b.exit_epoch(),
                open: b.is_open(),
                unstake_requested: wallet.staking().unbonds.get(&b.index).is_some_and(|u| u.mined_height.is_none()),
                unbond_epoch: wallet.staking().unbonds.get(&b.index).and_then(|u| u.mined_height.map(|_| u.request_epoch)),
                exit_height: b.exit_height(info.epoch_blocks),
                status: bond_status(b, info.epoch),
                claims: claims.len() as u64,
                claimed: claims.iter().map(|n| n.amount).sum(),
                missed,
                estimate_per_epoch: estimate_epoch_reward(b.denomination, info, false),
                commitment: b.commitment.clone(),
            }
        })
        .collect()
}

/// Atoms in this wallet's bonds: those starting, staked, unbonding and not withdrawn yet. A bond
/// counts while its input is out of [`crate::scan::Balance::total`] and until its withdrawal is
/// a note in it; a forfeited one does not count.
pub fn staked(wallet: &Wallet) -> u64 {
    let scan = wallet.scan();
    let tip = scan.cursor().map_or(0, |c| c.height);
    let created = |b: &BondEntry| b.registered_height.is_some() || scan.pending.iter().any(|p| p.outputs.contains(&b.commitment));
    let withdrawn = |b: &BondEntry| {
        let output = b.exit.as_ref().and_then(|e| e.output.as_ref());
        b.exited_height.is_some_and(|h| h <= tip) || output.is_some_and(|c| scan.notes.iter().any(|n| n.commitment == *c))
    };
    wallet.staking().bonds.iter().filter(|b| !b.slashed && created(b) && !withdrawn(b)).fold(0, |sum, b| sum.saturating_add(b.denomination))
}

/// The staking parameters, for menus (fixed-term chains: stake statement v2).
pub fn menu() -> (Vec<u64>, Vec<u64>) {
    (DENOMINATIONS.iter().map(|d| d.atomic()).collect(), TERM_MENU_EPOCHS.to_vec())
}

/// The menu of a chain: denominations (atoms) and terms (epochs). With open-ended bonds
/// (`open`, [`StakingInfo::open_bonds`]) the terms are empty: a bond stays until unstaked.
pub fn menu_for(open: bool) -> (Vec<u64>, Vec<u64>) {
    if open {
        (denominations_for(true).iter().map(|d| d.atomic()).collect(), Vec::new())
    } else {
        menu()
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn journals_of_an_earlier_chain_are_set_aside_and_the_keystore_stays() {
        let d = std::env::temp_dir().join(format!("z0-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let w = d.join("w.json");
        assert!(set_aside_chain_files(&w).unwrap().is_none());
        for f in [keystore_path(&w), journal_path(&w), daemon_log_path(&w), w.with_extension("votes"), w.with_extension("registrations")] {
            std::fs::write(f, "x").unwrap();
        }
        let dir = set_aside_chain_files(&w).unwrap().unwrap();
        assert_eq!(dir, d.join("w.json.previous-chain-1"));
        assert!(keystore_path(&w).exists());
        assert!(!journal_path(&w).exists() && !w.with_extension("votes").exists() && !w.with_extension("registrations").exists());
        assert!(dir.join("w.json.stakesign").exists() && dir.join("w.registrations").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
    use super::*;

    #[test]
    fn owners_in_a_group_ask_for_the_same_bonds() {
        let bond = |i: usize| (format!("c{i}"), if i % 3 == 0 { 100 } else { 1000 }, 0, 0, 0, 0, i as u64);
        let mut list: Vec<_> = (0..40).map(bond).collect();
        let group = group_of(&list, "c0", 40).unwrap();
        assert_eq!(group, ["c0", "c3", "c6", "c9", "c12", "c15", "c18", "c21"]);
        for c in &group {
            assert_eq!(group_of(&list, c, 40).unwrap(), group);
        }
        assert_eq!(group_of(&list, "c1", 40).unwrap().len(), BOND_GROUP);
        // Later bonds never change a full group.
        list.extend((40..90).map(bond));
        assert_eq!(group_of(&list, "c0", 90).unwrap(), group);
        // Bonds above the anchor have no path under it.
        assert_eq!(group_of(&list, "c0", 7).unwrap(), ["c0", "c3", "c6"]);
        assert!(group_of(&list, "c9", 7).is_none() && group_of(&list, "other", 90).is_none());
        // A short last group takes the bonds before it; the full group they are from stays.
        assert_eq!(group_of(&list, "c24", 30).unwrap(), ["c9", "c12", "c15", "c18", "c21", "c24", "c27", "c30"]);
        assert_eq!(group_of(&list, "c30", 30), group_of(&list, "c24", 30));
        assert_eq!(group_of(&list, "c21", 30).unwrap(), group);
        assert_eq!(group_of(&list, "c24", 45).unwrap(), ["c24", "c27", "c30", "c33", "c36", "c39", "c42", "c45"]);
    }

    /// Answers every call with the same value.
    struct Says(Value, usize);

    impl NodeRpc for Says {
        fn call(&mut self, _: &str, _: Value) -> Result<Value, WalletError> {
            self.1 += 1;
            Ok(self.0.clone())
        }
    }

    #[test]
    fn staking_info_refuses_values_no_chain_has() {
        let context = |e: u64| {
            json!({
                "chain_id": "11".repeat(32), "protocol_version": 1, "validation_tag": "22".repeat(32), "snapshot_anchor": "33".repeat(64),
                "epoch": e, "checkpoint_id": "44".repeat(64), "reward_budget": u64::MAX, "eligible_weight": 1,
            })
        };
        let late = |e: u64| json!({"epoch": e, "context": context(e)});
        let good = json!({
            "enabled": true, "height": 28_870, "epoch_blocks": 1440, "vote_periods": 24, "attestation_context": context(20),
            "attestation_window": {"epoch": 20, "first_height": 28_860, "last_height": 30_239},
            "late_attestations": [late(19), late(13), late(12), late(20), late(19), {"epoch": 18, "context": context(17)}],
        });
        let info = staking_info(&mut Says(good.clone(), 0)).unwrap();
        assert_eq!(info.late.iter().map(|(e, _)| *e).collect::<Vec<_>>(), [13, 19], "each epoch of the claim window once");
        assert_eq!(estimate_epoch_reward(1000, &info, true), u64::MAX);
        for (field, wrong) in [
            ("height", json!(u64::MAX)),
            ("epoch_blocks", json!(u64::MAX)),
            ("vote_periods", json!(1_000_000)),
            ("unlock_lag_epochs", json!(u64::MAX)),
            ("activation_epochs", json!(u64::MAX)),
            ("attestation_window", json!({"epoch": u64::MAX, "first_height": 1, "last_height": 2})),
            ("attestation_window", json!({"epoch": 20, "first_height": 3, "last_height": 2})),
            ("attestation_context", context(u64::MAX)),
            ("late_attestations", json!([late(u64::MAX)])),
        ] {
            let mut v = good.clone();
            v[field] = wrong;
            assert!(staking_info(&mut Says(v, 0)).is_err(), "{field}");
        }
    }

    #[test]
    fn a_registry_that_never_ends_is_not_read_for_ever() {
        let request = json!({"end_tag": "aa", "request_epoch": 3, "height": 5000});
        let bond = json!({"commitment": "bb", "height": 5, "open": true, "denomination": 1, "term_epochs": 0, "creation_epoch": 0, "activation_epoch": 1});
        let page = |total: u64, n: usize| json!({"unbonds": vec![request.clone(); n], "bonds": vec![bond.clone(); n], "slashed": [], "total": total});
        let mut node = Says(page(3, 1), 0);
        assert_eq!((unbond_requests(&mut node).unwrap().len(), node.1), (1, 3));
        node.1 = 0;
        assert_eq!((get_registry(&mut node).unwrap().list.len(), node.1), (3, 3));
        for wrong in [page(u64::MAX, 1), page(3, PAGE + 1)] {
            let mut node = Says(wrong, 0);
            assert!(unbond_requests(&mut node).is_err() && get_registry(&mut node).is_err());
            assert_eq!(node.1, 2);
        }
        let mut far = bond.clone();
        far["creation_epoch"] = json!(u64::MAX);
        assert!(get_registry(&mut Says(json!({"bonds": [far], "slashed": [], "total": 1}), 0)).is_err());
        // The first page decides the length.
        let mut first = Some(2);
        assert_eq!(page_total(&page(9, 1), &mut first, 1).unwrap(), 2);
    }

    #[test]
    fn a_mined_preparation_does_not_wait_for_finality() {
        let need = 100_001_000;
        let prep = PendingSpend {
            id: "aa".into(),
            inputs: vec!["c1".into()],
            nullifiers: vec!["n1".into()],
            outputs: vec!["o1".into(), "o2".into()],
            amount: need,
            fee: 0,
            change: 5,
            to: STAKE_PREP_LABEL.into(),
            reference_height: 70,
            valid_until_height: 130,
            created_unix: 1,
            mined_height: None,
            registration: false,
        };
        let note = |height| Note { height, block_id: String::new(), index: 0, role: crate::scan::NoteRole::Payment, amount: need, commitment: "o1".into(), serial: String::new(), blinding: String::new(), opening: None, spent_height: None, key: None };
        // No final checkpoint: finalized stays 0, the anchor height follows the tip.
        let mut s = ScanState::default();
        s.anchor = 80;
        s.pending.push(prep);
        assert!(stake_prep_waiting(&s, need), "not mined yet");
        assert_eq!((exact_supply(&s, need), exact_supply(&s, need + 1)), (1, 0), "a note on its way");
        assert_eq!(bond_notes_ready_in(&s, &[need], 0), Some(1));
        assert_eq!(bond_notes_ready_in(&s, &[need, need], 0), None, "one note for two bonds");
        s.pending[0].mined_height = Some(85);
        s.notes.push(note(85));
        assert!(stake_prep_waiting(&s, need), "mined, its note above the anchor height");
        assert_eq!(exact_supply(&s, need), 1, "counted once: as the note, not also as the payment");
        assert_eq!(bond_notes_ready_in(&s, &[need], 0), Some(5), "mined at 85, spendable from anchor 85");
        s.anchor = 95;
        assert!(!stake_prep_waiting(&s, need), "spendable: the queue goes on while the send waits for finality");
        assert!(matches!(find_exact_note(&s, need), ExactNote::Found(_)));
        assert_eq!(bond_notes_ready_in(&s, &[need - 1000], 1000), Some(0));
        s.notes[0].spent_height = Some(96);
        assert!(!stake_prep_waiting(&s, need), "used by the bond; the next bond prepares its own note");
        assert_eq!(exact_supply(&s, need), 0);
    }

    #[test]
    fn derivation_is_deterministic_and_separated() {
        let keys = WalletKeys::generate().unwrap();
        let chain = crate::chain_id_for_network("z0-dev");
        let r1 = StakeRoot::from_keys(&keys);
        let r2 = StakeRoot::from_keys(&keys);
        let (a, b) = (r1.bond(&chain, 0).unwrap(), r2.bond(&chain, 0).unwrap());
        assert_eq!(a.voting.public_key(), b.voting.public_key());
        assert_eq!(*a.stake.export_backup(), *b.stake.export_backup());
        let c = r1.bond(&chain, 1).unwrap();
        assert_ne!(*a.stake.export_backup(), *c.stake.export_backup(), "fresh k per bond (shared k means shared fate)");
        assert_ne!(a.voting.public_key(), keys.authorization_key().public_key(), "voting key differs from the owner key");
        let other = crate::chain_id_for_network("z0-test");
        assert_ne!(*r1.bond(&other, 0).unwrap().stake.export_backup(), *a.stake.export_backup());
        // Claim capabilities: fresh per epoch, spendable by the derived keys, never the wallet's.
        let (c9, c10) = (r1.claim_capability(&chain, 0, 9, &ClaimForm::V2).unwrap(), r1.claim_capability(&chain, 0, 10, &ClaimForm::V2).unwrap());
        assert_ne!(c9, c10);
        assert_ne!(c9, keys.recipient_capability(chain).unwrap().to_bytes());
        assert_eq!(c9, r2.claim_keys(&chain, 0, 9).unwrap().recipient_capability(chain).unwrap().to_bytes());
        // A version 3 wallet derives version 3 claim capabilities (a version 3 chain pays claims to
        // nothing else) from the same claim keys.
        let own3 = keys.recipient_capability_v3(chain, None).unwrap().to_bytes();
        assert_eq!(ClaimForm::of(&own3, &chain, &keys, None).unwrap(), ClaimForm::V3);
        assert_eq!(ClaimForm::of(&keys.recipient_capability(chain).unwrap().to_bytes(), &chain, &keys, None).unwrap(), ClaimForm::V2);
        let c9v3 = r1.claim_capability(&chain, 0, 9, &ClaimForm::V3).unwrap();
        let cap = RecipientCapability::from_bytes(&c9v3, chain).unwrap();
        assert_eq!(cap.version(), z0_relation::TAGGED_CAPABILITY_VERSION);
        assert_eq!(c9v3, r2.claim_keys(&chain, 0, 9).unwrap().recipient_capability_v3(chain, None).unwrap().to_bytes());
        assert_ne!(c9v3, own3);
        // A d2-bound wallet (pa2-d2 suite): its claim capabilities carry each claim key's d2
        // binding, from the wallet's binder; without the binder, or with another binding, the
        // form is refused.
        let d2 = |pk: &[u8]| -> Result<[u8; 64], WalletError> { Ok(Sha3_512::digest([b"test d2 binding".as_slice(), pk].concat()).into()) };
        let binder = crate::OwnerBinder::new(d2);
        let own_d2 = keys.recipient_capability_v3(chain, Some(d2(&keys.authorization_key().public_key()).unwrap())).unwrap().to_bytes();
        let form = ClaimForm::of(&own_d2, &chain, &keys, Some(&binder)).unwrap();
        assert_eq!(form, ClaimForm::D2(binder.clone()));
        assert!(ClaimForm::of(&own_d2, &chain, &keys, None).is_err());
        let other = crate::OwnerBinder::new(|_: &[u8]| Ok([7u8; 64]));
        assert!(ClaimForm::of(&own_d2, &chain, &keys, Some(&other)).is_err());
        assert_eq!(ClaimForm::of(&own3, &chain, &keys, Some(&binder)).unwrap(), ClaimForm::V3);
        let c9d2 = r1.claim_capability(&chain, 0, 9, &form).unwrap();
        let k9 = r2.claim_keys(&chain, 0, 9).unwrap();
        assert_eq!(RecipientCapability::from_bytes(&c9d2, chain).unwrap().owner_key_binding(), d2(&k9.authorization_key().public_key()).unwrap());
        assert_eq!(c9d2, k9.recipient_capability_v3(chain, Some(d2(&k9.authorization_key().public_key()).unwrap())).unwrap().to_bytes());
        assert_ne!(c9d2, c9v3);
        assert_eq!(parse_claim_note_key(&claim_note_key(3, 77)), Some((3, 77)));
    }

    /// A node whose registry holds `bonds` (commitments).
    struct Registered(Vec<String>);

    impl NodeRpc for Registered {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            self.request(method, params).map_err(crate::node::CallFailure::into_error)
        }

        fn request(&mut self, method: &str, _: Value) -> Result<Value, crate::node::CallFailure> {
            assert_eq!(method, "getbonds");
            let bonds: Vec<Value> = self.0.iter().map(|c| json!({"commitment": c, "height": 5, "open": true, "denomination": 1, "term_epochs": 0, "creation_epoch": 0, "activation_epoch": 1})).collect();
            Ok(json!({"bonds": bonds, "total": self.0.len(), "slashed": [], "forfeited": []}))
        }
    }

    #[test]
    fn a_bond_index_another_wallet_file_registered_meanwhile_is_taken() {
        let pass = b"correct horse battery";
        let w = Wallet::create("z0-dev", pass, crate::KdfParams::insecure_for_tests()).unwrap();
        let keys = w.unlock(pass).unwrap();
        let chain = w.chain_id();
        let owner = keys.authorization_key().public_key();
        // As the mock registry lists it: 1 atom, active from epoch 1, open-ended.
        let theirs = hex::encode(StakeRoot::from_keys(&keys).bond(&chain, 0).unwrap().note(chain, w.protocol_version(), &owner, 1, 1, OPEN_UNLOCK_EPOCH).unwrap().commitment());
        assert!(!index_taken(&w, &keys, &mut Registered(vec![]), 0, "ours").unwrap());
        assert!(index_taken(&w, &keys, &mut Registered(vec![theirs.clone()]), 0, "ours").unwrap());
        assert!(!index_taken(&w, &keys, &mut Registered(vec![theirs.clone()]), 0, &theirs).unwrap(), "the bond itself");
        assert!(!index_taken(&w, &keys, &mut Registered(vec![theirs.clone()]), 1, "ours").unwrap(), "another index");
        assert!(!index_taken(&w, &keys, &mut Registered(vec!["0f".repeat(32)]), 0, "ours").unwrap(), "not these keys");
    }

    #[test]
    fn a_new_chain_drops_the_stake_plan_of_the_earlier_one() {
        let genesis = 1_765_497_600;
        let bond = |index: u32, commitment: &str, created: Option<u64>| BondEntry {
            index,
            denomination: 10,
            term_epochs: 0,
            creation_epoch: 0,
            activation_epoch: 1,
            unlock_epoch: OPEN_UNLOCK_EPOCH,
            commitment: commitment.into(),
            exit_tag: String::new(),
            unlock_lag_epochs: 7,
            creation: created.map(|t| StakeSubmission { id: String::new(), reference_height: 1, fee: 0, created_unix: t, output: None }),
            registered_height: Some(9),
            exit: None,
            exited_height: None,
            slashed: false,
            ejected: false,
        };
        let mut w = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        w.scan_mut().genesis_time = genesis;
        let st = w.staking_mut();
        st.bonds = vec![bond(0, "old", None), bond(1, "kept", None), bond(2, "new", Some(genesis + 60)), bond(3, "stale", Some(genesis - 86_400))];
        st.stake_queue = vec![10, 10, 10];
        st.unbonds.insert(0, UnbondEntry { id: String::new(), reference_height: 0, request_epoch: 0, created_unix: 0, mined_height: None });
        let nowhere = std::env::temp_dir().join("z0-no-keystore").join("w.json");
        assert_eq!(forget_other_chain(&mut w, &mut Registered(vec!["kept".into()]), &nowhere).unwrap(), 6);
        let st = w.staking();
        assert_eq!(st.bonds.iter().map(|b| b.index).collect::<Vec<_>>(), vec![1, 2]);
        assert!(st.stake_queue.is_empty() && st.unbonds.is_empty());
        assert_eq!(st.genesis_time, genesis);
        // Once per chain: a plan made on this one stays.
        w.staking_mut().stake_queue = vec![10];
        assert_eq!(forget_other_chain(&mut w, &mut Registered(vec![]), &nowhere).unwrap(), 0);
        assert_eq!(w.staking().stake_queue, vec![10]);
    }

    #[test]
    fn bonds_of_an_earlier_chain_leave_the_keystore() {
        let d = std::env::temp_dir().join(format!("z0-stale-keystore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("w.json");
        let genesis = 1_765_497_600;
        let pass = b"correct horse battery";
        let mut w = Wallet::create("z0-dev", pass, crate::KdfParams::insecure_for_tests()).unwrap();
        let keys = w.unlock(pass).unwrap();
        let bond = |index: u32, commitment: &str, created: Option<u64>| BondEntry {
            index,
            denomination: denominations_for(true)[0].atomic(),
            term_epochs: 0,
            creation_epoch: 0,
            activation_epoch: 1,
            unlock_epoch: OPEN_UNLOCK_EPOCH,
            commitment: commitment.into(),
            exit_tag: String::new(),
            unlock_lag_epochs: 7,
            creation: created.map(|t| StakeSubmission { id: String::new(), reference_height: 1, fee: 0, created_unix: t, output: None }),
            registered_height: Some(9),
            exit: None,
            exited_height: None,
            slashed: false,
            ejected: false,
        };
        w.scan_mut().genesis_time = genesis;
        let st = w.staking_mut();
        st.bonds = vec![bond(0, "old", None), bond(1, "kept", None), bond(2, "new", Some(genesis + 60)), bond(3, "stale", Some(genesis - 86_400))];
        st.next_index = 4;
        rebuild_keystore(&mut w, &keys, &path).unwrap();
        let key = keystore_key(&mut w).unwrap();
        let chain = w.chain_id();
        let held = || read_keystore(&path, &key, &chain).unwrap().bonds.iter().map(|b| (b.index, b.commitment.clone())).collect::<Vec<_>>();
        assert_eq!(held().len(), 4);

        // The first sync on the new genesis.
        assert_eq!(forget_other_chain(&mut w, &mut Registered(vec!["kept".into()]), &path).unwrap(), 2);
        assert_eq!(held(), vec![(1, "kept".to_string()), (2, "new".to_string())]);

        // A bond the wallet lost without the keystore hearing of it goes at the next write; one
        // made past the wallet's last index (another copy of the wallet) stays.
        w.staking_mut().bonds.retain(|b| b.index != 2);
        let other = bond(4, "other", Some(genesis + 60));
        w.staking_mut().bonds.push(other.clone());
        rebuild_keystore(&mut w, &keys, &path).unwrap();
        w.staking_mut().bonds.retain(|b| b.index != 4);
        let root = StakeRoot::from_keys(&keys);
        let kept = w.staking().bonds[0].clone();
        write_keystore_bond(&mut w, &path, &root, &keys, &kept, false).unwrap();
        assert_eq!(held(), vec![(1, "kept".to_string()), (4, "other".to_string())]);
        assert_eq!(prune_keystore(&w, &path, &[]).unwrap(), 0);
        assert_eq!(prune_keystore(&w, &path, &[(1, "kept".into())]).unwrap(), 1);
        assert_eq!(held(), vec![(4, "other".to_string())]);

        // Files another wallet file left at this path do not open: they make room for new ones.
        let log = seal_file(&key, &chain, b"daemon-log", b"{}").unwrap();
        std::fs::write(daemon_log_path(&path), &log).unwrap();
        std::fs::write(journal_path(&path), "x").unwrap();
        assert!(!set_aside_foreign_files(&w, &path).unwrap(), "its own files");
        for other in [None, Some("07".repeat(32))] {
            w.staking_mut().keystore_key = other;
            std::fs::write(daemon_log_path(&path), &log).unwrap();
            assert!(set_aside_foreign_files(&w, &path).unwrap());
            assert!(!keystore_path(&path).exists() && !daemon_log_path(&path).exists() && journal_path(&path).exists());
            rebuild_keystore(&mut w, &keys, &path).unwrap();
            let key = stored_keystore_key(&w).unwrap().unwrap();
            assert_eq!(read_keystore(&path, &key, &chain).unwrap().bonds.len(), w.staking().bonds.len());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A registry of open-ended bonds that does not answer about unbond requests.
    struct NoUnbonds(Registered);

    impl NodeRpc for NoUnbonds {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            match method {
                "getbonds" => self.0.call(method, params),
                "getstakinginfo" => Ok(json!({"height": 5, "attestation_window": {"epoch": 0, "first_height": 0, "last_height": 1}})),
                _ => Err(WalletError::Node("offline".into())),
            }
        }
    }

    #[test]
    fn a_search_that_cannot_write_the_keystore_finds_the_bonds_again() {
        let d = std::env::temp_dir().join(format!("z0-recover-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let path = d.join("w.json");
        let pass = b"correct horse battery";
        let mut w = Wallet::create("z0-dev", pass, crate::KdfParams::insecure_for_tests()).unwrap();
        let keys = w.unlock(pass).unwrap();
        let (chain, owner) = (w.chain_id(), keys.authorization_key().public_key());
        let root = StakeRoot::from_keys(&keys);
        let commitment = |i| hex::encode(root.bond(&chain, i).unwrap().note(chain, w.protocol_version(), &owner, 1, 1, OPEN_UNLOCK_EPOCH).unwrap().commitment());
        let mut node = NoUnbonds(Registered(vec![commitment(0), commitment(1)]));

        // The folder of the wallet file is missing.
        assert!(recover_bonds(&mut w, &keys, &mut node, &path).is_err());
        assert!(w.staking().bonds.is_empty() && w.staking().next_index == 0);

        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(recover_bonds(&mut w, &keys, &mut node, &path).unwrap(), 2);
        let key = stored_keystore_key(&w).unwrap().unwrap();
        assert_eq!(read_keystore(&path, &key, &chain).unwrap().bonds.len(), 2);
        assert_eq!((w.staking().bonds.len(), w.staking().next_index), (2, 2));
        assert_eq!(recover_bonds(&mut w, &keys, &mut node, &path).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_first_stake_belongs_to_the_chain_it_is_made_on() {
        let mut w = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        w.scan_mut().genesis_time = 1_765_497_600;
        queue_stake(&mut w, &[10, 10]);
        assert_eq!(forget_other_chain(&mut w, &mut Registered(vec![]), Path::new("w.json")).unwrap(), 0);
        assert_eq!(w.staking().stake_queue, vec![10, 10]);
    }

    #[test]
    fn creation_deadline_ends_with_epoch_or_window() {
        let mut b = BondEntry {
            index: 0,
            denomination: 1,
            term_epochs: 30,
            creation_epoch: 7,
            activation_epoch: 9,
            unlock_epoch: 39,
            commitment: String::new(),
            exit_tag: String::new(),
            unlock_lag_epochs: 7,
            creation: None,
            registered_height: None,
            exit: None,
            exited_height: None,
            slashed: false,
            ejected: false,
        };
        assert_eq!(creation_deadline(&b, 100), 800);
        b.creation = Some(StakeSubmission { id: String::new(), reference_height: 710, fee: 0, created_unix: 0, output: None });
        assert_eq!(creation_deadline(&b, 100), 800);
        b.creation = Some(StakeSubmission { id: String::new(), reference_height: 120, fee: 0, created_unix: 0, output: None });
        assert_eq!(creation_deadline(&b, 2880), 361);
    }

    #[test]
    fn status_follows_the_epoch() {
        let mut b = BondEntry {
            index: 0,
            denomination: 1,
            term_epochs: 30,
            creation_epoch: 7,
            activation_epoch: 9,
            unlock_epoch: 39,
            commitment: String::new(),
            exit_tag: String::new(),
            unlock_lag_epochs: 7,
            creation: None,
            registered_height: None,
            exit: None,
            exited_height: None,
            slashed: false,
            ejected: false,
        };
        assert_eq!(bond_status(&b, 7), BondStatus::Submitted);
        b.registered_height = Some(10_081);
        assert_eq!(bond_status(&b, 8), BondStatus::PendingActivation);
        assert_eq!(bond_status(&b, 9), BondStatus::Active);
        assert_eq!(bond_status(&b, 38), BondStatus::Active);
        assert_eq!(bond_status(&b, 39), BondStatus::Unlocking);
        assert_eq!(bond_status(&b, 45), BondStatus::Unlocking);
        assert_eq!(bond_status(&b, 46), BondStatus::Exitable);
        b.slashed = true;
        assert_eq!(bond_status(&b, 46), BondStatus::Slashed);
    }

    #[test]
    fn open_bond_status_and_dates() {
        let mut b = BondEntry {
            index: 0,
            denomination: 1,
            term_epochs: OPEN_TERM_EPOCHS,
            creation_epoch: 7,
            activation_epoch: 9,
            unlock_epoch: OPEN_UNLOCK_EPOCH,
            commitment: String::new(),
            exit_tag: String::new(),
            unlock_lag_epochs: 7,
            creation: None,
            registered_height: Some(10_081),
            exit: None,
            exited_height: None,
            slashed: false,
            ejected: false,
        };
        assert!(b.is_open());
        assert_eq!(b.note_unlock_epoch(), OPEN_UNLOCK_EPOCH);
        assert_eq!((bond_status(&b, 8), bond_status(&b, 9), bond_status(&b, 1_000_000)), (BondStatus::PendingActivation, BondStatus::Active, BondStatus::Active));
        assert_eq!((b.exit_epoch(), b.exit_height(2880)), (u64::MAX, None));
        // The request is mined in epoch 42: it earns 42, unlocks for 7 epochs, exits from 50.
        b.unlock_epoch = 43;
        assert_eq!(b.note_unlock_epoch(), OPEN_UNLOCK_EPOCH, "the note keeps its unlock");
        assert_eq!((bond_status(&b, 42), bond_status(&b, 43), bond_status(&b, 49), bond_status(&b, 50)), (BondStatus::Active, BondStatus::Unlocking, BondStatus::Unlocking, BondStatus::Exitable));
        // Ejected for a double attestation: no longer staking, but it unstakes and exits as usual.
        b.ejected = true;
        assert_eq!((bond_status(&b, 42), bond_status(&b, 43), bond_status(&b, 50)), (BondStatus::Ejected, BondStatus::Unlocking, BondStatus::Exitable));
        b.ejected = false;
        assert_eq!((b.exit_epoch(), b.exit_height(2880), b.exit_height(0)), (50, Some(50 * 2880), Some(50 * EPOCH_BLOCKS)));
        // Claim keys: an open bond's run a horizon ahead, a fixed bond's cover its term.
        b.unlock_epoch = OPEN_UNLOCK_EPOCH;
        assert_eq!(claim_horizon(&b, 100), 9..100 + OPEN_CLAIM_HORIZON_EPOCHS);
        assert_eq!(claim_horizon(&b, 0), 9..9 + OPEN_CLAIM_HORIZON_EPOCHS);
        b.unlock_epoch = 43;
        assert_eq!(claim_horizon(&b, 100), 9..43);
        let fixed = BondEntry { term_epochs: 30, unlock_epoch: 39, ..b.clone() };
        assert_eq!(claim_horizon(&fixed, 1000), 9..39);
        assert_eq!(menu_for(false), menu());
        assert_eq!(menu_for(true), (vec![100 * COIN, 1_000 * COIN, 10_000 * COIN, 100_000 * COIN], vec![]));
    }

    const COIN: u64 = 100_000_000;

    fn v3_menu() -> Vec<u64> {
        menu_for(true).0
    }

    #[test]
    fn any_amount_split_and_alternatives() {
        // 37,450 Z0 -> 3 x 10,000 + 7 x 1,000 + 4 x 100, 50 Z0 liquid.
        let plan = plan_stake(37_450 * COIN, &v3_menu(), MAX_BONDS_PER_STAKE).unwrap();
        assert_eq!(plan.split.classes(), vec![(10_000 * COIN, 3), (1_000 * COIN, 7), (100 * COIN, 4)]);
        assert_eq!((plan.split.staked, plan.split.liquid, plan.split.bonds.len(), plan.capped), (37_400 * COIN, 50 * COIN, 14, false));
        let alt: Vec<(u64, usize, u64)> = plan.alternatives.iter().map(|s| (s.staked / COIN, s.bonds.len(), s.add / COIN)).collect();
        assert_eq!(alt, vec![(37_000, 10, 0), (30_000, 3, 0), (40_000, 4, 2_550)]);
        // The minimum is the smallest denomination.
        assert!(plan_stake(99 * COIN, &v3_menu(), 16).unwrap_err().to_string().contains("minimum stake is 100"));
        let one = plan_stake(100 * COIN, &v3_menu(), 16).unwrap();
        assert_eq!((one.split.bonds.clone(), one.split.liquid, one.alternatives.len()), (vec![100 * COIN], 0, 0));
        // The cap drops the smallest bonds first.
        let big = plan_stake(999_900 * COIN, &v3_menu(), MAX_BONDS_PER_STAKE).unwrap();
        assert!(big.capped);
        assert_eq!(big.split.classes(), vec![(100_000 * COIN, 9), (10_000 * COIN, 7)]);
        assert_eq!(big.split.liquid, 29_900 * COIN);
        // The dev menu (fixed terms) starts at 1,000.
        assert!(plan_stake(500 * COIN, &menu().0, 16).is_err());
        // Properties over many amounts: never above the amount, minimal count, cap held,
        // remainder below the smallest size unless capped.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let amount = 100 * COIN + x % (3_000_000 * COIN);
            let p = plan_stake(amount, &v3_menu(), MAX_BONDS_PER_STAKE).unwrap();
            assert!(p.split.staked <= amount && p.split.staked + p.split.liquid == amount);
            assert!(p.split.bonds.len() <= MAX_BONDS_PER_STAKE && !p.split.bonds.is_empty());
            assert!(p.split.bonds.windows(2).all(|w| w[0] >= w[1]), "largest first");
            if !p.capped {
                assert!(p.split.liquid < 100 * COIN);
                let digits: u64 = [100_000, 10_000, 1_000].iter().fold((amount / COIN, 0), |(rest, n), d| (rest % d, n + rest / d)).1 + (amount / COIN % 1_000) / 100;
                assert_eq!(p.split.bonds.len() as u64, digits, "greedy is minimal for decimal sizes");
            }
            for a in &p.alternatives {
                assert!(a.bonds.len() < p.split.bonds.len());
                assert_eq!(a.staked, a.bonds.iter().sum::<u64>());
                assert!(a.add == 0 && a.staked <= amount || a.add > 0 && a.staked == amount + a.add);
            }
        }
    }

    #[test]
    fn partial_unstake_picks_whole_bonds() {
        let bonds = [(0, 10_000), (1, 1_000), (2, 1_000), (3, 100), (4, 100), (5, 10_000)];
        assert_eq!(pick_bonds_for_amount(&bonds, 1_200), vec![1, 3, 4]);
        assert_eq!(pick_bonds_for_amount(&bonds, 1_000), vec![1]);
        // Not exact: the next amount up (500 from bonds of 1,000 and up -> one 1,000 bond).
        assert_eq!(pick_bonds_for_amount(&[(0, 1_000), (1, 10_000)], 500), vec![0]);
        assert_eq!(pick_bonds_for_amount(&bonds, 22_200), vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(pick_bonds_for_amount(&bonds, 0), Vec::<u32>::new());
    }

    #[test]
    fn keystore_file_round_trip_and_binding() {
        let key = [7u8; 32];
        let chain = crate::chain_id_for_network("z0-dev");
        let sealed = seal_file(&key, &chain, b"keystore", b"{\"bonds\":[]}").unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("bonds"));
        assert_eq!(&*open_file(&key, &chain, b"keystore", &sealed).unwrap(), b"{\"bonds\":[]}");
        assert!(open_file(&[8; 32], &chain, b"keystore", &sealed).is_err(), "wrong key");
        assert!(open_file(&key, &chain, b"daemon-log", &sealed).is_err(), "file kind is bound");
        assert!(open_file(&key, &crate::chain_id_for_network("z0-test"), b"keystore", &sealed).is_err(), "chain is bound");
    }
}
