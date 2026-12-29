//! The wallet file.
//!
//! JSON, version 2 (encrypted at rest):
//!
//! ```text
//! { "format": "z0-wallet", "version": 2, "network": "z0-dev",
//!   "kdf": "argon2id-v19", "m_cost_kib", "t_cost", "p_cost", "salt": hex16,
//!   "nonce": hex12,
//!   "ciphertext": hex }   // AES-256-GCM(data key, nonce, AD = header, payload JSON)
//! ```
//!
//! The plaintext header holds only what is needed to derive the key and pick the chain: the
//! format and version, the network name, the Argon2id parameters and salt, and the nonce.
//! Nothing in it identifies the owner (no capability, no chain state). Everything else is the
//! encrypted payload:
//!
//! ```text
//! { "chain_id": hex32, "protocol_version": 1, "capability": hex,
//!   "keys": { "wrap_nonce": hex12, "wrapped_recovery_key": hex48, "encrypted_backup": hex },
//!   "scan": { "recent", "notes", "undecrypted", "nullifiers", "pending", "finalized",
//!             "claim_watch", "expected_outputs" },
//!   "staking": { "next_index", "bonds", "keystore_key", "auto_attest" },    // optional
//!   "address_form": { "note_version": 3, "binding": "pa2-d2-pqzk" } }       // optional
//! ```
//!
//! `staking` (`crate::stake`) is omitted while empty. It holds the bond list and the keystore
//! key `K_s`. `address_form` ([`AddressForm`]) is written by this release; a file without it
//! gets it from its keys when opened. On main and test a wallet of another form is refused.
//!
//! Keys: `master = Argon2id(passphrase, salt, params)` (32 bytes), then two subkeys split off
//! with SHA3-256 as a PRF (HKDF-style expand with distinct labels):
//!
//! * `data_key = SHA3-256("z0.wallet.subkey.v2" || len || "data" || master)` encrypts the
//!   payload (and the address book). The GUI keeps it in memory while signed in so it can save
//!   sync progress; it is zeroized when the [`Wallet`] is dropped (sign-out, auto-lock).
//! * `wrap_key = SHA3-256("z0.wallet.subkey.v2" || len || "wrap" || master)` wraps the
//!   recovery key of the sealed key bundle (`WalletKeys::encrypted_backup`, unchanged from v1).
//!   It is never kept: unsealing the spending keys re-runs Argon2id from the passphrase, so a
//!   leaked data key reveals the payment history but cannot spend.
//!
//! The AD of the payload encryption is a length-prefixed encoding of every header field (and
//! the nonce), so editing any of them makes opening fail. The wrap AAD binds the chain id,
//! protocol version, a hash of the capability, the KDF parameters and the salt; unlocking also
//! re-derives the capability from the decrypted keys and requires it to equal the stored one.
//! Every save draws a fresh random 96-bit nonce and replaces the file atomically (temp file +
//! fsync + rename, mode 0600 on unix).
//!
//! Version 1 (plaintext public part, see `docs/wallet.md`) is still read: [`Wallet::open`]
//! with the correct passphrase rewrites it as version 2, keeping `<file>.v1.bak` until the new
//! file has been read back and verified, then deleting it. Unknown versions are refused.

use std::fmt;
use std::path::{Path, PathBuf};

use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use z0_crypto::{BackupRecoveryKey, Context, EncryptedBackup};
use z0_relation::{RecipientCapability, WalletKeys};
use zeroize::Zeroizing;

use crate::scan::{Balance, ScanState};
use crate::subaddress::AddressEntry;
use crate::viewkey::WatchKeys;
use crate::stake::StakingState;
use crate::{chain_id_for_network, fingerprint, WalletError};

const FORMAT: &str = "z0-wallet";
const BACKUP_FORMAT: &str = "z0-wallet-backup";
/// Current wallet file version (encrypted at rest).
pub const VERSION: u32 = 2;
/// The legacy plaintext version, read only to migrate it.
const V1: u32 = 1;
/// The backup file format is unchanged (sealed keys + public capability).
const BACKUP_VERSION: u32 = 1;
const KDF_NAME: &str = "argon2id-v19";
const SALT_BYTES: usize = 16;
/// Protocol version wallets are created for (the dev node's `ChainParams::protocol_version`).
pub const PROTOCOL_VERSION: u32 = 1;
/// Minimum passphrase length accepted when creating or restoring a wallet.
pub const MIN_PASSPHRASE_BYTES: usize = 8;

/// Argon2id cost parameters (stored in the file, so they can be raised later).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes, 1 lane (OWASP-style interactive setting).
    fn default() -> Self {
        Self { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 1 }
    }
}

/// Lowest Argon2id cost accepted (OWASP floor: 19 MiB, 2 passes).
pub const MIN_KDF_M_COST_KIB: u32 = 19 * 1024;
pub const MIN_KDF_T_COST: u32 = 2;

/// Set once a process asks for [`KdfParams::insecure_for_tests`]: only test code does.
static TEST_KDF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl KdfParams {
    /// Cheap parameters for TESTS ONLY. Calling this lets the process use weak parameters.
    pub fn insecure_for_tests() -> Self {
        TEST_KDF.store(true, std::sync::atomic::Ordering::Relaxed);
        Self { m_cost_kib: 64, t_cost: 1, p_cost: 1 }
    }

    /// Refuse parameters a hostile file could use to exhaust memory or time, and parameters
    /// too weak to protect the keys.
    fn check(&self) -> Result<(), WalletError> {
        self.check_with(cfg!(test) || TEST_KDF.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn check_with(&self, allow_weak: bool) -> Result<(), WalletError> {
        if self.m_cost_kib > 4 * 1024 * 1024 || self.t_cost == 0 || self.t_cost > 64 || self.p_cost == 0 || self.p_cost > 16 {
            return Err(WalletError::Format("kdf parameters out of range".into()));
        }
        if !allow_weak && (self.m_cost_kib < MIN_KDF_M_COST_KIB || self.t_cost < MIN_KDF_T_COST) {
            return Err(WalletError::Format("kdf parameters too weak".into()));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// On-disk structures.

/// Version 2 file: plaintext header fields + the encrypted payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileV2 {
    format: String,
    version: u32,
    network: String,
    kdf: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// The encrypted part of a version 2 file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    chain_id: String,
    protocol_version: u32,
    capability: String,
    /// Empty in a watch-only wallet (it holds no spending keys).
    #[serde(default, skip_serializing_if = "SealedKeys::is_empty")]
    keys: SealedKeys,
    scan: ScanState,
    /// Recovery phrase entropy sealed under the wrap key (wallets created from a phrase).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phrase: Option<SealedPhrase>,
    /// Generated subaddresses (index 1..).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<AddressEntry>,
    /// View keys of a watch-only wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    watch: Option<WatchKeys>,
    #[serde(default, skip_serializing_if = "StakingState::is_empty")]
    staking: StakingState,
    /// The address form the capability was made with ([`AddressForm`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address_form: Option<AddressForm>,
}

/// [`Payload`] for writing, without a copy of the wallet.
#[derive(Serialize)]
struct PayloadRef<'a> {
    chain_id: &'a str,
    protocol_version: u32,
    capability: &'a str,
    #[serde(skip_serializing_if = "SealedKeys::is_empty")]
    keys: &'a SealedKeys,
    scan: &'a ScanState,
    #[serde(skip_serializing_if = "Option::is_none")]
    phrase: &'a Option<SealedPhrase>,
    #[serde(skip_serializing_if = "no_addresses")]
    addresses: &'a [AddressEntry],
    #[serde(skip_serializing_if = "Option::is_none")]
    watch: &'a Option<WatchKeys>,
    #[serde(skip_serializing_if = "StakingState::is_empty")]
    staking: &'a StakingState,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_form: &'a Option<AddressForm>,
}

fn no_addresses(a: &&[AddressEntry]) -> bool {
    a.is_empty()
}

/// How a version 2 file ends after its ciphertext.
const FILE_END: &[u8] = b"\"\n}";

/// The key bundle sealed by `WalletKeys::encrypted_backup` and its wrapped recovery key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedKeys {
    wrap_nonce: String,
    wrapped_recovery_key: String,
    encrypted_backup: String,
}

impl SealedKeys {
    fn is_empty(&self) -> bool {
        self.encrypted_backup.is_empty()
    }
}

/// The recovery phrase's 32-byte entropy, AES-256-GCM under the wrap key (so showing the words
/// needs the passphrase, like spending). AAD: `wrap_aad("z0.wallet.phrase-wrap.v1", ...)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedPhrase {
    nonce: String,
    ciphertext: String,
}

/// Version 1 (legacy, plaintext public part), read only for migration.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileV1 {
    format: String,
    version: u32,
    network: String,
    chain_id: String,
    protocol_version: u32,
    capability: String,
    keys: KeyBlobV1,
    scan: ScanState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KeyBlobV1 {
    kdf: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
    wrap_nonce: String,
    wrapped_recovery_key: String,
    encrypted_backup: String,
}

/// Just enough to dispatch on the version.
#[derive(Deserialize)]
struct Probe {
    format: String,
    version: u32,
}

/// Public backup: the sealed key bundle and what is needed to check it. Useless without the
/// recovery key, which is exported separately and must be stored apart from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFile {
    pub format: String,
    pub version: u32,
    pub network: String,
    pub chain_id: String,
    pub protocol_version: u32,
    pub capability: String,
    pub encrypted_backup: String,
}

/// An opened (decrypted) wallet. Holds the public state and the data key in memory; the
/// spending keys stay sealed until [`unlock`](Self::unlock). The data key is zeroized on drop.
#[derive(Clone)]
pub struct Wallet {
    network: String,
    chain_id: [u8; 32],
    protocol_version: u32,
    capability: Vec<u8>,
    capability_hex: String,
    kdf: KdfParams,
    salt: Vec<u8>,
    keys: SealedKeys,
    scan: ScanState,
    staking: StakingState,
    data_key: Zeroizing<[u8; 32]>,
    migration_notice: Option<String>,
    phrase: Option<SealedPhrase>,
    addresses: Vec<AddressEntry>,
    watch: Option<WatchKeys>,
    form: Option<AddressForm>,
    /// Not stored: the d2 owner binding of the chain's payment suite ([`OwnerBinder`]).
    owner_binder: Option<OwnerBinder>,
}

impl fmt::Debug for Wallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wallet").field("network", &self.network).field("fingerprint", &self.fingerprint()).finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// Key derivation and AEAD helpers.

/// Subkeys of one passphrase + salt.
struct FileKeys {
    data: Zeroizing<[u8; 32]>,
    wrap: Zeroizing<[u8; 32]>,
}

fn subkey(master: &[u8; 32], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(b"z0.wallet.subkey.v2");
    h.update((label.len() as u32).to_be_bytes());
    h.update(label);
    h.update(master);
    Zeroizing::new(h.finalize().into())
}

fn derive_master(passphrase: &[u8], salt: &[u8], kdf: &KdfParams) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    kdf.check()?;
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32)).map_err(|e| WalletError::Format(format!("kdf parameters: {e}")))?;
    let mut master = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, master.as_mut_slice())
        .map_err(|e| WalletError::Keys(format!("kdf: {e}")))?;
    Ok(master)
}

fn split(master: &[u8; 32]) -> FileKeys {
    FileKeys { data: subkey(master, b"data"), wrap: subkey(master, b"wrap") }
}

fn derive_keys(passphrase: &[u8], salt: &[u8], kdf: &KdfParams) -> Result<FileKeys, WalletError> {
    let master = derive_master(passphrase, salt, kdf)?;
    Ok(split(&master))
}

fn put(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

/// AD of the payload encryption: every header field, length-prefixed.
fn header_ad(version: u32, network: &str, kdf: &KdfParams, salt: &[u8], nonce: &[u8; 12]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(128);
    put(&mut ad, b"z0.wallet.file.v2");
    put(&mut ad, FORMAT.as_bytes());
    ad.extend_from_slice(&version.to_be_bytes());
    put(&mut ad, network.as_bytes());
    put(&mut ad, KDF_NAME.as_bytes());
    for v in [kdf.m_cost_kib, kdf.t_cost, kdf.p_cost] {
        ad.extend_from_slice(&v.to_be_bytes());
    }
    put(&mut ad, salt);
    put(&mut ad, nonce);
    ad
}

fn backup_context(chain_id: [u8; 32], protocol_version: u32) -> Context {
    let mut h = Sha3_256::new();
    h.update(b"z0.wallet.key-backup-context.v1");
    Context { chain_id, protocol_version, output_tag: h.finalize().into() }
}

/// AAD of the recovery-key wrap. `tag` is `z0.wallet.key-wrap.v1` (legacy) or `.v2`.
fn wrap_aad(tag: &[u8], chain_id: &[u8; 32], protocol_version: u32, capability: &[u8], kdf: &KdfParams, salt: &[u8]) -> Vec<u8> {
    let mut cap = Sha3_256::new();
    cap.update(b"z0.wallet.key-wrap.capability.v1");
    cap.update(capability);
    let cap: [u8; 32] = cap.finalize().into();
    let mut aad = Vec::with_capacity(128);
    aad.extend_from_slice(tag);
    aad.extend_from_slice(chain_id);
    aad.extend_from_slice(&protocol_version.to_be_bytes());
    aad.extend_from_slice(&cap);
    for v in [kdf.m_cost_kib, kdf.t_cost, kdf.p_cost] {
        aad.extend_from_slice(&v.to_be_bytes());
    }
    aad.extend_from_slice(&(salt.len() as u32).to_be_bytes());
    aad.extend_from_slice(salt);
    aad
}

const WRAP_V1: &[u8] = b"z0.wallet.key-wrap.v1";
const WRAP_V2: &[u8] = b"z0.wallet.key-wrap.v2";
const PHRASE_WRAP: &[u8] = b"z0.wallet.phrase-wrap.v1";

fn random<const N: usize>() -> Result<[u8; N], WalletError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
    Ok(b)
}

fn cipher(key: &[u8; 32]) -> Result<Aes256Gcm, WalletError> {
    Aes256Gcm::new_from_slice(key).map_err(|_| WalletError::Keys("key".into()))
}

/// AES-256-GCM encrypt `plaintext` under `key` with a fresh random nonce.
fn seal(key: &[u8; 32], ad_for: impl FnOnce(&[u8; 12]) -> Vec<u8>, plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), WalletError> {
    let nonce: [u8; 12] = random()?;
    let mut buf = plaintext.to_vec();
    cipher(key)?.encrypt_in_place(&Nonce::from(nonce), &ad_for(&nonce), &mut buf).map_err(|_| WalletError::Keys("encryption failed".into()))?;
    Ok((nonce, buf))
}

/// AES-256-GCM decrypt; any failure (wrong key, altered AD or ciphertext) is `WrongPassphrase`.
fn unseal(key: &[u8; 32], nonce: &[u8; 12], ad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    cipher(key)?.decrypt_in_place(&Nonce::from(*nonce), ad, &mut *buf).map_err(|_| WalletError::WrongPassphrase)?;
    Ok(buf)
}

fn keys_err(e: impl fmt::Debug) -> WalletError {
    WalletError::Keys(format!("{e:?}"))
}

fn check_passphrase(passphrase: &[u8]) -> Result<(), WalletError> {
    if passphrase.len() < MIN_PASSPHRASE_BYTES {
        return Err(WalletError::Keys(format!("passphrase must be at least {MIN_PASSPHRASE_BYTES} bytes")));
    }
    Ok(())
}

fn bad(m: impl Into<String>) -> WalletError {
    WalletError::Format(m.into())
}

fn hex_array<const N: usize>(s: &str, what: &str) -> Result<[u8; N], WalletError> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad(format!("{what}: expected {N} hex bytes")))
}

fn check_salt(salt: &[u8]) -> Result<(), WalletError> {
    if !(SALT_BYTES..=64).contains(&salt.len()) {
        return Err(bad("salt length"));
    }
    Ok(())
}

/// Read the version of a JSON wallet or address book file, checking its format name.
pub(crate) fn probe_version(bytes: &[u8], format: &str, what: &str) -> Result<u32, WalletError> {
    let p: Probe = serde_json::from_slice(bytes).map_err(|e| bad(format!("{what}: {e}")))?;
    if p.format != format {
        return Err(bad(format!("not a z0 {what}")));
    }
    Ok(p.version)
}

// ---------------------------------------------------------------------------------------------
// Parsed version 2 header.

struct Header {
    network: String,
    chain_id: [u8; 32],
    kdf: KdfParams,
    salt: Vec<u8>,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

impl Header {
    fn parse(bytes: &[u8]) -> Result<Self, WalletError> {
        let f: FileV2 = serde_json::from_slice(bytes).map_err(|e| bad(format!("wallet file: {e}")))?;
        if f.format != FORMAT {
            return Err(bad("not a z0 wallet file"));
        }
        if f.version != VERSION {
            return Err(bad(format!("unsupported wallet file version {}", f.version)));
        }
        if f.kdf != KDF_NAME {
            return Err(bad("unsupported kdf"));
        }
        let kdf = KdfParams { m_cost_kib: f.m_cost_kib, t_cost: f.t_cost, p_cost: f.p_cost };
        kdf.check()?;
        let salt = hex::decode(&f.salt).map_err(|_| bad("salt: not hex"))?;
        check_salt(&salt)?;
        let nonce = hex_array::<12>(&f.nonce, "nonce")?;
        let ciphertext = hex::decode(&f.ciphertext).map_err(|_| bad("ciphertext: not hex"))?;
        Ok(Self { chain_id: chain_id_for_network(&f.network), network: f.network, kdf, salt, nonce, ciphertext })
    }

    fn ad(&self) -> Vec<u8> {
        header_ad(VERSION, &self.network, &self.kdf, &self.salt, &self.nonce)
    }

    fn open(&self, data_key: &[u8; 32]) -> Result<Payload, WalletError> {
        let plain = unseal(data_key, &self.nonce, &self.ad(), &self.ciphertext)?;
        serde_json::from_slice(&plain).map_err(|e| bad(format!("wallet payload: {e}")))
    }
}

/// Error if `path` exists.
pub fn refuse_existing(path: &Path) -> Result<(), WalletError> {
    if path.exists() {
        return Err(WalletError::Exists(path.display().to_string()));
    }
    Ok(())
}

/// `<path>.v1.bak`: where a version 1 file is kept while it is being rewritten.
pub fn v1_backup_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_else(|| "wallet".into());
    name.push(".v1.bak");
    path.with_file_name(name)
}

/// Replace the version 1 file at `path` (contents `old`) by `new`: keep `<path>.v1.bak` until
/// `verify` accepted the file read back from disk, then delete it. On failure the original is
/// put back and the `.v1.bak` copy is kept. Returns a message for the user.
pub(crate) fn rewrite_v1(path: &Path, old: &[u8], new: &[u8], verify: impl FnOnce(&[u8]) -> Result<(), WalletError>) -> Result<String, WalletError> {
    let bak = v1_backup_path(path);
    write_private(&bak, old)?;
    let r = write_private(path, new).and_then(|()| verify(&std::fs::read(path)?));
    if let Err(e) = r {
        let restored = write_private(path, old).is_ok();
        return Err(bad(format!(
            "upgrading {} to the encrypted format failed ({e}); {}a copy of the original is in {}",
            path.display(),
            if restored { "the original was put back and " } else { "" },
            bak.display()
        )));
    }
    Ok(match std::fs::remove_file(&bak) {
        Ok(()) => format!(
            "{} was upgraded to the encrypted format (version 2); the temporary copy {} was verified and deleted",
            path.display(),
            bak.display()
        ),
        Err(e) => format!(
            "{} was upgraded to the encrypted format (version 2), but the temporary copy {} could not be deleted ({e}): delete it by hand, it holds the unencrypted old data",
            path.display(),
            bak.display()
        ),
    })
}

/// Which capability a new wallet gets. It must be the note version of the wallet's chain
/// (`getinfo.note_version`, [`crate::node::capability_form`]). Main and test accept only the
/// form their rules fix ([`AddressForm::main`]).
#[derive(Clone, Copy)]
pub enum CapabilityForm<'a> {
    /// Note version 2: a version 2 capability, subaddresses with their own nullifier secrets.
    V2,
    /// Note version 3: a version 3 capability, subaddresses by tag. The suite kind names the
    /// owner key binding and the function computes it for an ML-DSA-87 public key (the d2
    /// binding, from `pa2-prover binding`); `None`: `SHA3-512(pk)`, what the v1-binding suites
    /// prove.
    V3(Option<(&'a str, &'a dyn Fn(&[u8]) -> Result<[u8; 64], WalletError>)>),
}

impl CapabilityForm<'static> {
    /// The main form with a stand-in binding ([`test_binding`]), for tests.
    #[doc(hidden)]
    pub fn main_for_tests() -> Self {
        Self::V3(Some((crate::node::MAIN_PAYMENT_KIND, &test_binding)))
    }
}

/// A stand-in for the d2 binding in tests: the pinned value for the key of the check phrase
/// (so the binder check passes), else a hash of the key that is not `SHA3-512(pk)`.
#[doc(hidden)]
pub fn test_binding(pk: &[u8]) -> Result<[u8; 64], WalletError> {
    if pk == check_key()?.as_slice() {
        return Ok(main_check_binding());
    }
    let mut out = [0u8; 64];
    crate::recovery::shake_framed(&[b"z0.wallet.test-binding", pk], &mut out);
    Ok(out)
}

/// The address form of a wallet: the note version of its capability and, on note version 3,
/// the payment suite kind whose owner key binding it carries (`None`: `SHA3-512(pk)`). Stored
/// in the wallet file; the same words give the same address only under the same form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressForm {
    pub note_version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<String>,
}

impl AddressForm {
    /// The form of main and test: note version 3, the pa2-d2-pqzk owner binding.
    pub fn main() -> Self {
        Self { note_version: crate::node::MAIN_NOTE_VERSION, binding: Some(crate::node::MAIN_PAYMENT_KIND.into()) }
    }

    /// The form the rules of `network` fix (main and test), if any.
    pub fn fixed_for(network: &str) -> Option<Self> {
        crate::node::mainnet_rules(network).then(Self::main)
    }

    /// The form of `capability` held by `keys`.
    fn of(capability: &RecipientCapability, keys: &WalletKeys) -> Result<Self, WalletError> {
        if capability.version() != z0_relation::TAGGED_CAPABILITY_VERSION {
            return Ok(Self { note_version: capability.version(), binding: None });
        }
        let sha3 = z0_relation::key_binding(&keys.authorization_key().public_key()).map_err(keys_err)?;
        let binding = (capability.owner_key_binding() != sha3).then(|| crate::node::MAIN_PAYMENT_KIND.to_string());
        Ok(Self { note_version: capability.version(), binding })
    }

    /// Refuse a form other than the one the rules of `network` fix.
    pub fn check(&self, network: &str) -> Result<(), WalletError> {
        match Self::fixed_for(network) {
            Some(fixed) if *self != fixed => Err(WalletError::Format(format!(
                "{network} addresses have {fixed}; this wallet has {self}, which is not the address its recovery phrase has on {network}. \
                 Restore the wallet from its 24 words with this release"
            ))),
            _ => Ok(()),
        }
    }
}

impl fmt::Display for AddressForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.note_version, &self.binding) {
            (3, Some(kind)) => write!(f, "note version 3 with the {kind} owner binding"),
            (3, None) => f.write_str("note version 3 with the SHA3-512 owner binding"),
            (v, _) => write!(f, "note version {v}"),
        }
    }
}

/// A wallet's address on another network ([`Wallet::address_on`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkAddress {
    pub network: String,
    pub capability: Vec<u8>,
    pub address: String,
    pub short: String,
}

/// `main` and `test` as the profile names (`z0-main`, `z0-test`); other names unchanged.
pub fn network_name(name: &str) -> String {
    match name {
        "main" | "mainnet" => "z0-main".into(),
        "test" | "testnet" => "z0-test".into(),
        n => n.into(),
    }
}

/// The ML-DSA-87 public key of the all-zero phrase ("abandon" x 23, "art"), the binder check key.
fn check_key() -> Result<Vec<u8>, WalletError> {
    Ok(crate::recovery::keys_from_entropy(&[0; 32])?.authorization_key().public_key())
}

/// The d2 owner binding of [`check_key`] (tests/address_golden.rs pins the same value).
pub const MAIN_CHECK_BINDING: &str = "576e9fcc03f9864aa870fece61310c6079c98a0de077769fa4cd8dabe0b1c1cab1688ce31ad310b87068d197992e22cdb57454eee3a7ca48c2d29449a2d99005";

fn main_check_binding() -> [u8; 64] {
    hex::decode(MAIN_CHECK_BINDING).ok().and_then(|b| b.try_into().ok()).expect("pinned binding is 64 bytes")
}

/// Check a binder against the pinned d2 binding: a prover whose binding changed would give
/// every phrase another address.
pub fn check_binder(binding: &dyn Fn(&[u8]) -> Result<[u8; 64], WalletError>) -> Result<(), WalletError> {
    if binding(&check_key()?)? != main_check_binding() {
        return Err(WalletError::Format(format!(
            "the payment prover computes another {} owner binding than this wallet release pins: its addresses would not be the ones these words have. Use the pa2-prover of this release",
            crate::node::MAIN_PAYMENT_KIND
        )));
    }
    Ok(())
}

/// The owner key binding a d2 payment suite proves for an ML-DSA-87 public key
/// (`pa2-prover binding`, [`crate::prover::owner_binding`]), with a cache by key. A wallet whose
/// capability has the d2 binding needs it for its staking claims (each claim key's capability
/// carries that key's d2 binding): set it on the opened wallet with [`Wallet::set_owner_binder`].
#[derive(Clone)]
pub struct OwnerBinder {
    binding: std::sync::Arc<dyn Fn(&[u8]) -> Result<[u8; 64], WalletError> + Send + Sync>,
    cache: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], [u8; 64]>>>,
}

impl OwnerBinder {
    /// A binder from a binding function.
    pub fn new(binding: impl Fn(&[u8]) -> Result<[u8; 64], WalletError> + Send + Sync + 'static) -> Self {
        Self { binding: std::sync::Arc::new(binding), cache: Default::default() }
    }

    /// The binder of a payment-air prover executable for suite kind `kind` (`pa2-d2...`).
    pub fn prover(exe: PathBuf, kind: String) -> Self {
        Self::new(move |pk| crate::prover::owner_binding(&exe, &kind, pk))
    }

    /// The owner key binding of `public_key`.
    pub fn binding(&self, public_key: &[u8]) -> Result<[u8; 64], WalletError> {
        let id: [u8; 32] = Sha3_256::digest(public_key).into();
        if let Some(b) = self.cache.lock().map_err(|_| WalletError::Format("owner binder cache poisoned".into()))?.get(&id) {
            return Ok(*b);
        }
        let b = (self.binding)(public_key)?;
        self.cache.lock().map_err(|_| WalletError::Format("owner binder cache poisoned".into()))?.insert(id, b);
        Ok(b)
    }
}

impl fmt::Debug for OwnerBinder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnerBinder")
    }
}

impl CapabilityForm<'_> {
    pub fn form(&self) -> AddressForm {
        match self {
            Self::V2 => AddressForm { note_version: 2, binding: None },
            Self::V3(b) => AddressForm { note_version: 3, binding: b.map(|(kind, _)| kind.to_string()) },
        }
    }

    fn capability(&self, network: &str, keys: &WalletKeys, chain_id: [u8; 32]) -> Result<(Vec<u8>, AddressForm), WalletError> {
        let form = self.form();
        form.check(network)?;
        let pk = keys.authorization_key().public_key();
        let cap = match self {
            Self::V2 => keys.recipient_capability(chain_id),
            Self::V3(None) => keys.recipient_capability_v3(chain_id, None),
            Self::V3(Some((_, binding))) => {
                if AddressForm::fixed_for(network).is_some() {
                    check_binder(binding)?;
                }
                let b = binding(&pk)?;
                if b == z0_relation::key_binding(&pk).map_err(keys_err)? {
                    return Err(WalletError::Format("the binder gave SHA3-512 of the key, not the suite's owner binding".into()));
                }
                keys.recipient_capability_v3(chain_id, Some(b))
            }
        }
        .map_err(keys_err)?;
        Ok((cap.to_bytes(), form))
    }
}

/// The form of the constructors that take none: version 2, which main and test cannot pay.
fn dev_form(network: &str) -> Result<CapabilityForm<'static>, WalletError> {
    if crate::node::mainnet_rules(network) {
        return Err(WalletError::Format(format!("{network} makes note version 3 notes: create the wallet with the network's address form (node::new_wallet_form)")));
    }
    Ok(CapabilityForm::V2)
}

impl Wallet {
    /// Set the d2 owner binding of the chain's payment suite (a wallet whose capability has the
    /// d2 binding, on a `pa2-d2...` chain): staking claims are paid to capabilities with it.
    pub fn set_owner_binder(&mut self, binder: OwnerBinder) {
        self.owner_binder = Some(binder);
    }

    /// The binder set with [`Self::set_owner_binder`].
    pub fn owner_binder(&self) -> Option<&OwnerBinder> {
        self.owner_binder.as_ref()
    }

    /// A new wallet with fresh keys and a note version 2 address, for a dev network only (main
    /// and test are refused: use [`from_keys_as`](Self::from_keys_as) with the chain's form).
    pub fn create(network: &str, passphrase: &[u8], kdf: KdfParams) -> Result<Self, WalletError> {
        let keys = WalletKeys::generate().map_err(keys_err)?;
        Self::from_keys(&keys, network, passphrase, kdf)
    }

    /// A wallet holding `keys` for `network`, sealed under `passphrase`, with a note version 2
    /// address: dev networks only, as [`create`](Self::create).
    pub fn from_keys(keys: &WalletKeys, network: &str, passphrase: &[u8], kdf: KdfParams) -> Result<Self, WalletError> {
        Self::from_keys_as(keys, network, passphrase, kdf, dev_form(network)?)
    }

    /// [`from_keys`](Self::from_keys) with the capability form of the wallet's chain.
    pub fn from_keys_as(keys: &WalletKeys, network: &str, passphrase: &[u8], kdf: KdfParams, form: CapabilityForm<'_>) -> Result<Self, WalletError> {
        check_passphrase(passphrase)?;
        let chain_id = chain_id_for_network(network);
        let (capability, form) = form.capability(network, keys, chain_id)?;
        let (sealed, recovery) = keys.encrypted_backup(&backup_context(chain_id, PROTOCOL_VERSION)).map_err(keys_err)?;
        let mut w = Self::assemble(network, chain_id, PROTOCOL_VERSION, capability, &sealed, &recovery, passphrase, kdf, None)?;
        w.form = Some(form);
        Ok(w)
    }

    /// Restore from a backup file and its recovery key; the new file is sealed under
    /// `passphrase`. The keys are decrypted and checked against the backup's capability first.
    /// The restored wallet has no scan state: a sync rescans the chain from genesis and
    /// `receive` re-finds received payments by trial decryption.
    pub fn restore(backup: &BackupFile, recovery_key: Zeroizing<[u8; 32]>, passphrase: &[u8], kdf: KdfParams) -> Result<Self, WalletError> {
        check_passphrase(passphrase)?;
        if backup.format != BACKUP_FORMAT || backup.version != BACKUP_VERSION {
            return Err(bad("not a z0 wallet backup (format/version)"));
        }
        let chain_id = chain_id_for_network(&backup.network);
        if hex::encode(chain_id) != backup.chain_id {
            return Err(bad("backup chain_id does not match its network"));
        }
        let capability = hex::decode(&backup.capability).map_err(|_| bad("backup capability: not hex"))?;
        let expected = RecipientCapability::from_bytes(&capability, chain_id).map_err(|e| bad(format!("backup capability: {e:?}")))?;
        let sealed = EncryptedBackup::from_bytes(&hex::decode(&backup.encrypted_backup).map_err(|_| bad("encrypted_backup: not hex"))?)
            .map_err(|e| bad(format!("encrypted_backup: {e}")))?;
        let recovery = BackupRecoveryKey::from_bytes(recovery_key);
        // Authenticates the ciphertext with the recovery key and re-derives the capability.
        let keys = WalletKeys::recover_backup(&backup_context(chain_id, backup.protocol_version), &sealed, &recovery, &expected)
            .map_err(|_| WalletError::Keys("backup does not open with this recovery key (or does not match its capability)".into()))?;
        let form = AddressForm::of(&expected, &keys)?;
        form.check(&backup.network)?;
        let mut w = Self::assemble(&backup.network, chain_id, backup.protocol_version, capability, &sealed, &recovery, passphrase, kdf, None)?;
        w.form = Some(form);
        Ok(w)
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        network: &str,
        chain_id: [u8; 32],
        protocol_version: u32,
        capability: Vec<u8>,
        sealed: &EncryptedBackup,
        recovery: &BackupRecoveryKey,
        passphrase: &[u8],
        kdf: KdfParams,
        phrase_entropy: Option<&[u8; 32]>,
    ) -> Result<Self, WalletError> {
        let salt: [u8; SALT_BYTES] = random()?;
        let fk = derive_keys(passphrase, &salt, &kdf)?;
        let keys = Self::wrap(&fk.wrap, &chain_id, protocol_version, &capability, &kdf, &salt, &recovery.export_backup(), sealed.to_bytes().to_vec())?;
        let phrase = match phrase_entropy {
            None => None,
            Some(e) => {
                let aad = wrap_aad(PHRASE_WRAP, &chain_id, protocol_version, &capability, &kdf, &salt);
                let (nonce, ct) = seal(&fk.wrap, |_| aad, e)?;
                Some(SealedPhrase { nonce: hex::encode(nonce), ciphertext: hex::encode(ct) })
            }
        };
        let mut w = Self {
            network: network.into(),
            chain_id,
            protocol_version,
            capability_hex: hex::encode(&capability),
            capability,
            kdf,
            salt: salt.to_vec(),
            keys,
            scan: ScanState::default(),
            staking: StakingState::default(),
            data_key: fk.data,
            migration_notice: None,
            phrase: None,
            addresses: Vec::new(),
            watch: None,
            form: None,
            owner_binder: None,
        };
        w.phrase = phrase;
        Ok(w)
    }

    #[allow(clippy::too_many_arguments)]
    fn wrap(
        wrap_key: &[u8; 32],
        chain_id: &[u8; 32],
        protocol_version: u32,
        capability: &[u8],
        kdf: &KdfParams,
        salt: &[u8],
        recovery: &[u8; 32],
        sealed: Vec<u8>,
    ) -> Result<SealedKeys, WalletError> {
        let aad = wrap_aad(WRAP_V2, chain_id, protocol_version, capability, kdf, salt);
        let (nonce, wrapped) = seal(wrap_key, |_| aad, recovery)?;
        Ok(SealedKeys { wrap_nonce: hex::encode(nonce), wrapped_recovery_key: hex::encode(wrapped), encrypted_backup: hex::encode(sealed) })
    }

    /// Build a wallet from a decrypted payload, checking it against the header.
    fn from_payload(h: &Header, p: Payload, data_key: Zeroizing<[u8; 32]>) -> Result<Self, WalletError> {
        if p.chain_id != hex::encode(h.chain_id) {
            return Err(bad("chain_id does not match network"));
        }
        let capability = hex::decode(&p.capability).map_err(|_| bad("capability: not hex"))?;
        let cap = RecipientCapability::from_bytes(&capability, h.chain_id).map_err(|e| bad(format!("capability: {e:?}")))?;
        if p.keys.is_empty() != p.watch.is_some() {
            return Err(bad("a wallet holds either spending keys or watch-only view keys"));
        }
        if let Some(f) = &p.address_form {
            if f.note_version != cap.version() || (f.binding.is_some() && f.note_version != 3) {
                return Err(bad("address form does not match the capability"));
            }
            f.check(&h.network)?;
        }
        Ok(Self {
            network: h.network.clone(),
            chain_id: h.chain_id,
            protocol_version: p.protocol_version,
            capability_hex: hex::encode(&capability),
            capability,
            kdf: h.kdf,
            salt: h.salt.clone(),
            keys: p.keys,
            scan: p.scan,
            staking: p.staking,
            data_key,
            migration_notice: None,
            phrase: p.phrase,
            addresses: p.addresses,
            watch: p.watch,
            form: p.address_form,
            owner_binder: None,
        })
    }

    /// Decrypt a version 2 file.
    fn parse_v2(bytes: &[u8], passphrase: &[u8]) -> Result<(Self, FileKeys), WalletError> {
        let h = Header::parse(bytes)?;
        let fk = derive_keys(passphrase, &h.salt, &h.kdf)?;
        let p = h.open(&fk.data)?;
        let w = Self::from_payload(&h, p, fk.data.clone())?;
        Ok((w, fk))
    }

    /// Read a version 1 file with `passphrase` and convert it in memory (same salt and KDF
    /// parameters; the recovery key is re-wrapped under the v2 wrap subkey). The passphrase
    /// and the stored key bundle are both checked first.
    fn parse_v1(bytes: &[u8], passphrase: &[u8]) -> Result<(Self, FileKeys), WalletError> {
        let d: FileV1 = serde_json::from_slice(bytes).map_err(|e| bad(format!("wallet file: {e}")))?;
        if d.format != FORMAT || d.version != V1 {
            return Err(bad("not a z0 wallet file version 1"));
        }
        let k = &d.keys;
        if k.kdf != KDF_NAME {
            return Err(bad("unsupported kdf"));
        }
        let kdf = KdfParams { m_cost_kib: k.m_cost_kib, t_cost: k.t_cost, p_cost: k.p_cost };
        kdf.check()?;
        let chain_id = chain_id_for_network(&d.network);
        if hex::encode(chain_id) != d.chain_id {
            return Err(bad("chain_id does not match network"));
        }
        let capability = hex::decode(&d.capability).map_err(|_| bad("capability: not hex"))?;
        let expected = RecipientCapability::from_bytes(&capability, chain_id).map_err(|e| bad(format!("capability: {e:?}")))?;
        let salt = hex::decode(&k.salt).map_err(|_| bad("salt"))?;
        check_salt(&salt)?;
        let nonce = hex_array::<12>(&k.wrap_nonce, "wrap_nonce")?;
        let wrapped = hex::decode(&k.wrapped_recovery_key).map_err(|_| bad("wrapped_recovery_key"))?;
        if wrapped.len() != 48 {
            return Err(bad("wrapped_recovery_key length"));
        }
        // v1: the Argon2id output itself was the wrap key.
        let master = derive_master(passphrase, &salt, &kdf)?;
        let raw = unseal(&master, &nonce, &wrap_aad(WRAP_V1, &chain_id, d.protocol_version, &capability, &kdf, &salt), &wrapped)?;
        let mut rk = Zeroizing::new([0u8; 32]);
        rk.copy_from_slice(&raw[..32]);
        let sealed_bytes = hex::decode(&k.encrypted_backup).map_err(|_| bad("encrypted_backup: not hex"))?;
        let sealed = EncryptedBackup::from_bytes(&sealed_bytes).map_err(|e| bad(format!("encrypted_backup: {e}")))?;
        WalletKeys::recover_backup(&backup_context(chain_id, d.protocol_version), &sealed, &BackupRecoveryKey::from_bytes(rk.clone()), &expected)
            .map_err(|_| WalletError::Keys("stored key bundle does not open or does not match the capability".into()))?;
        let fk = split(&master);
        let keys = Self::wrap(&fk.wrap, &chain_id, d.protocol_version, &capability, &kdf, &salt, &rk, sealed_bytes)?;
        let w = Self {
            network: d.network,
            chain_id,
            protocol_version: d.protocol_version,
            capability_hex: hex::encode(&capability),
            capability,
            kdf,
            salt,
            keys,
            scan: d.scan,
            staking: Default::default(),
            data_key: fk.data.clone(),
            migration_notice: None,
            phrase: None,
            addresses: Vec::new(),
            watch: None,
            form: None,
            owner_binder: None,
        };
        Ok((w, fk))
    }

    /// Decrypt (v2) or convert (v1) `bytes`; the bool is true for a v1 file.
    fn parse_any(bytes: &[u8], passphrase: &[u8]) -> Result<(Self, FileKeys, bool), WalletError> {
        match probe_version(bytes, FORMAT, "wallet file")? {
            VERSION => Self::parse_v2(bytes, passphrase).map(|(w, k)| (w, k, false)),
            V1 => Self::parse_v1(bytes, passphrase).map(|(w, k)| (w, k, true)),
            v => Err(bad(format!("unsupported wallet file version {v} (this build reads versions 1 and 2)"))),
        }
    }

    /// Decrypt a wallet file's bytes with `passphrase` (a version 1 file is converted in
    /// memory only; [`open`](Self::open) also rewrites it on disk).
    pub fn from_bytes(bytes: &[u8], passphrase: &[u8]) -> Result<Self, WalletError> {
        Self::parse_any(bytes, passphrase).map(|(w, _, _)| w)
    }

    /// Whether the file of `other` would hold the same.
    pub fn same_content(&self, other: &Self) -> bool {
        self.scan == other.scan
            && self.staking == other.staking
            && self.addresses == other.addresses
            && self.keys == other.keys
            && self.phrase == other.phrase
            && self.watch == other.watch
            && self.form == other.form
            && self.capability == other.capability
            && (&self.chain_id, self.protocol_version) == (&other.chain_id, other.protocol_version)
    }

    /// The encrypted file contents, with a fresh nonce.
    pub fn to_bytes(&self) -> Result<Vec<u8>, WalletError> {
        let chain_id = hex::encode(self.chain_id);
        let payload = PayloadRef {
            chain_id: &chain_id,
            protocol_version: self.protocol_version,
            capability: &self.capability_hex,
            keys: &self.keys,
            scan: &self.scan,
            phrase: &self.phrase,
            addresses: &self.addresses,
            watch: &self.watch,
            staking: &self.staking,
            address_form: &self.form,
        };
        let plain = Zeroizing::new(serde_json::to_vec(&payload).expect("wallet payload serializes"));
        let (nonce, ct) = seal(&self.data_key, |n| header_ad(VERSION, &self.network, &self.kdf, &self.salt, n), &plain)?;
        drop(plain);
        let f = FileV2 {
            format: FORMAT.into(),
            version: VERSION,
            network: self.network.clone(),
            kdf: KDF_NAME.into(),
            m_cost_kib: self.kdf.m_cost_kib,
            t_cost: self.kdf.t_cost,
            p_cost: self.kdf.p_cost,
            salt: hex::encode(&self.salt),
            nonce: hex::encode(nonce),
            ciphertext: String::new(),
        };
        // The ciphertext is the last field: its hex goes in before the closing quote.
        let mut out = serde_json::to_vec_pretty(&f).expect("wallet file serializes");
        let end = out.split_off(out.len() - FILE_END.len());
        debug_assert_eq!(end, FILE_END);
        let at = out.len();
        out.reserve_exact(ct.len() * 2 + end.len());
        out.resize(at + ct.len() * 2, 0);
        hex::encode_to_slice(&ct, &mut out[at..]).expect("sized above");
        out.extend_from_slice(&end);
        Ok(out)
    }

    fn open_inner(path: &Path, passphrase: &[u8]) -> Result<(Self, FileKeys), WalletError> {
        let bytes = Zeroizing::new(std::fs::read(path)?);
        let (mut w, fk, v1) = Self::parse_any(&bytes, passphrase)?;
        if w.form.is_none() && w.watch.is_none() {
            let cap = RecipientCapability::from_bytes(&w.capability, w.chain_id).map_err(keys_err)?;
            let form = AddressForm::of(&cap, &w.keys_with(&fk.wrap)?)?;
            form.check(&w.network)?;
            w.form = Some(form);
        }
        if v1 {
            let new = w.to_bytes()?;
            let notice = rewrite_v1(path, &bytes, &new, |back| {
                let h = Header::parse(back)?;
                let p = h.open(&w.data_key)?;
                let r = Self::from_payload(&h, p, w.data_key.clone())?;
                if r.scan != w.scan || r.keys != w.keys || r.addresses != w.addresses || r.capability != w.capability || r.protocol_version != w.protocol_version {
                    return Err(bad("the rewritten file does not read back identically"));
                }
                r.keys_with(&fk.wrap).map(drop)
            })?;
            w.migration_notice = Some(notice);
        }
        Ok((w, fk))
    }

    /// Open (decrypt) the wallet file at `path`. A version 1 file is rewritten as version 2
    /// (see [`migration_notice`](Self::migration_notice)).
    pub fn open(path: &Path, passphrase: &[u8]) -> Result<Self, WalletError> {
        Self::open_inner(path, passphrase).map(|(w, _)| w)
    }

    /// [`open`](Self::open) and also unseal the spending keys, with one Argon2id run.
    pub fn open_with_keys(path: &Path, passphrase: &[u8]) -> Result<(Self, WalletKeys), WalletError> {
        let (w, fk) = Self::open_inner(path, passphrase)?;
        let keys = w.keys_with(&fk.wrap)?;
        Ok((w, keys))
    }

    /// When [`open`](Self::open) upgraded a version 1 file: what was done, for the user.
    pub fn migration_notice(&self) -> Option<&str> {
        self.migration_notice.as_deref()
    }

    /// Unwrap the recovery key with the wrap subkey.
    fn recovery_with(&self, wrap_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, WalletError> {
        self.require_spending_keys()?;
        let nonce = hex_array::<12>(&self.keys.wrap_nonce, "wrap_nonce")?;
        let wrapped = hex::decode(&self.keys.wrapped_recovery_key).map_err(|_| bad("wrapped_recovery_key"))?;
        if wrapped.len() != 48 {
            return Err(bad("wrapped_recovery_key length"));
        }
        let aad = wrap_aad(WRAP_V2, &self.chain_id, self.protocol_version, &self.capability, &self.kdf, &self.salt);
        let raw = unseal(wrap_key, &nonce, &aad, &wrapped)?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw[..32]);
        Ok(out)
    }

    fn keys_with(&self, wrap_key: &[u8; 32]) -> Result<WalletKeys, WalletError> {
        let recovery = BackupRecoveryKey::from_bytes(self.recovery_with(wrap_key)?);
        let expected = RecipientCapability::from_bytes(&self.capability, self.chain_id).map_err(keys_err)?;
        WalletKeys::recover_backup(&backup_context(self.chain_id, self.protocol_version), &self.sealed()?, &recovery, &expected)
            .map_err(|_| WalletError::Keys("stored key bundle does not open or does not match the capability".into()))
    }

    /// Recover the recovery key with `passphrase` (re-runs Argon2id; the data key cannot).
    fn recovery_key(&self, passphrase: &[u8]) -> Result<Zeroizing<[u8; 32]>, WalletError> {
        let fk = derive_keys(passphrase, &self.salt, &self.kdf)?;
        self.recovery_with(&fk.wrap)
    }

    fn sealed(&self) -> Result<EncryptedBackup, WalletError> {
        self.require_spending_keys()?;
        let raw = hex::decode(&self.keys.encrypted_backup).map_err(|_| bad("encrypted_backup: not hex"))?;
        EncryptedBackup::from_bytes(&raw).map_err(|e| bad(format!("encrypted_backup: {e}")))
    }

    /// Decrypt the spending key bundle (re-derives from `passphrase`). Checks the capability.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<WalletKeys, WalletError> {
        let fk = derive_keys(passphrase, &self.salt, &self.kdf)?;
        self.keys_with(&fk.wrap)
    }

    /// The public backup and its recovery key (verified to open the keys first).
    pub fn export_backup(&self, passphrase: &[u8]) -> Result<(BackupFile, Zeroizing<[u8; 32]>), WalletError> {
        self.require_spending_keys()?;
        self.unlock(passphrase)?;
        let recovery = self.recovery_key(passphrase)?;
        let backup = BackupFile {
            format: BACKUP_FORMAT.into(),
            version: BACKUP_VERSION,
            network: self.network.clone(),
            chain_id: hex::encode(self.chain_id),
            protocol_version: self.protocol_version,
            capability: self.capability_hex.clone(),
            encrypted_backup: self.keys.encrypted_backup.clone(),
        };
        Ok((backup, recovery))
    }

    /// Encrypt `plaintext` under this wallet's data key (fresh nonce); for sibling files such
    /// as the address book. `ad_for` builds the associated data from the nonce.
    pub(crate) fn seal_data(&self, ad_for: impl FnOnce(&[u8; 12]) -> Vec<u8>, plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), WalletError> {
        seal(&self.data_key, ad_for, plaintext)
    }

    /// Decrypt what [`seal_data`](Self::seal_data) produced.
    pub(crate) fn open_data(&self, nonce: &[u8; 12], ad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        unseal(&self.data_key, nonce, ad, ciphertext)
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    /// The chain timing this wallet applies: its network's on main and test, otherwise the
    /// reward maturity learned at sync with the dev epoch and block time.
    pub fn chain_timing(&self) -> crate::ChainTiming {
        crate::ChainTiming::for_network(&self.network).unwrap_or_else(|| crate::ChainTiming::for_maturity(self.scan.maturity()))
    }

    /// The reward maturity this wallet applies ([`Self::chain_timing`]), also before its first
    /// sync.
    pub fn reward_maturity(&self) -> u64 {
        self.chain_timing().reward_maturity
    }

    pub fn chain_id(&self) -> [u8; 32] {
        self.chain_id
    }

    pub fn protocol_version(&self) -> u32 {
        self.protocol_version
    }

    /// `RecipientCapability::to_bytes()`: the public receive identity.
    pub fn capability(&self) -> &[u8] {
        &self.capability
    }

    pub fn capability_hex(&self) -> &str {
        &self.capability_hex
    }

    /// The address form stored in the wallet file (`None`: a watch-only wallet from before
    /// forms were stored).
    pub fn address_form(&self) -> Option<&AddressForm> {
        self.form.as_ref()
    }

    /// The z0 address of the receive identity (`z0dev1...` on dev networks, see `address`).
    pub fn address(&self) -> String {
        crate::address::encode_unchecked(&self.capability, crate::address::hrp_for_chain(&self.chain_id))
    }

    /// The display fingerprint: the short form of [`address`](Self::address).
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.capability)
    }

    /// The address `keys` have on `network` (main or test), offline: the form the network's
    /// rules fix with the binding of `binder`. What a wallet restored from the same words on
    /// that network shows; genesis takes the capability.
    pub fn address_on(&self, keys: &WalletKeys, network: &str, binder: &dyn Fn(&[u8]) -> Result<[u8; 64], WalletError>) -> Result<NetworkAddress, WalletError> {
        if !self.owns(keys)? {
            return Err(WalletError::Keys("these keys are not this wallet's".into()));
        }
        let network = network_name(network);
        let Some(fixed) = AddressForm::fixed_for(&network) else {
            return Err(WalletError::Format(format!("{network} has no fixed address form: offline addresses are for main and test")));
        };
        let kind = fixed.binding.clone().unwrap_or_default();
        let chain_id = chain_id_for_network(&network);
        let (capability, _) = CapabilityForm::V3(Some((&kind, binder))).capability(&network, keys, chain_id)?;
        let short = crate::address::short::ShortAddress::of_capability(&chain_id, &capability).encode(&chain_id);
        Ok(NetworkAddress { address: crate::address::encode_unchecked(&capability, crate::address::hrp_for_chain(&chain_id)), short, capability, network })
    }

    pub fn scan(&self) -> &ScanState {
        &self.scan
    }

    pub fn scan_mut(&mut self) -> &mut ScanState {
        &mut self.scan
    }

    /// The staking state (bonds, keystore key; `crate::stake`).
    pub fn staking(&self) -> &StakingState {
        &self.staking
    }

    pub fn staking_mut(&mut self) -> &mut StakingState {
        &mut self.staking
    }

    pub fn balance(&self) -> Balance {
        self.scan.balance_with(&self.capability_hex)
    }

    /// Atomically replace the wallet file (encrypted, fresh nonce, mode 0600 on unix).
    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        write_private(path, &self.to_bytes()?)
    }

    /// Write a new wallet file; refuses to overwrite.
    pub fn save_new(&self, path: &Path) -> Result<(), WalletError> {
        refuse_existing(path)?;
        self.save(path)
    }
}

// ---------------------------------------------------------------------------------------------
// Recovery phrase, subaddresses and watch-only wallets.

impl Wallet {
    /// A new wallet whose keys come from fresh 256-bit entropy, returned as its 24-word recovery
    /// phrase. Show the words to the user once; they can be shown again later with the
    /// passphrase ([`recovery_phrase`](Self::recovery_phrase)). A note version 2 address: dev
    /// networks only, as [`create`](Self::create).
    pub fn create_with_phrase(network: &str, passphrase: &[u8], kdf: KdfParams) -> Result<(Self, Zeroizing<String>), WalletError> {
        Self::create_with_phrase_as(network, passphrase, kdf, dev_form(network)?)
    }

    /// [`create_with_phrase`](Self::create_with_phrase) with the capability form of the chain.
    pub fn create_with_phrase_as(network: &str, passphrase: &[u8], kdf: KdfParams, form: CapabilityForm<'_>) -> Result<(Self, Zeroizing<String>), WalletError> {
        let entropy = crate::mnemonic::generate_entropy()?;
        let w = Self::from_entropy(network, &entropy, passphrase, kdf, 0, form)?;
        Ok((w, crate::mnemonic::entropy_to_mnemonic(entropy.as_slice())?))
    }

    /// Restore from a 24-word phrase. Scanning starts at `birthday` (a height at or below the
    /// wallet's first transaction; 0 scans the whole chain). A note version 2 address: dev
    /// networks only, as [`create`](Self::create).
    pub fn restore_from_phrase(network: &str, phrase: &str, passphrase: &[u8], kdf: KdfParams, birthday: u64) -> Result<Self, WalletError> {
        Self::restore_from_phrase_as(network, phrase, passphrase, kdf, birthday, dev_form(network)?)
    }

    /// [`restore_from_phrase`](Self::restore_from_phrase) with the capability form of the chain
    /// (the phrase does not say which: a restore with the wrong form finds nothing).
    pub fn restore_from_phrase_as(network: &str, phrase: &str, passphrase: &[u8], kdf: KdfParams, birthday: u64, form: CapabilityForm<'_>) -> Result<Self, WalletError> {
        let entropy = crate::mnemonic::phrase_to_entropy(phrase)?;
        Self::from_entropy(network, &entropy, passphrase, kdf, birthday, form)
    }

    fn from_entropy(network: &str, entropy: &[u8; 32], passphrase: &[u8], kdf: KdfParams, birthday: u64, form: CapabilityForm<'_>) -> Result<Self, WalletError> {
        check_passphrase(passphrase)?;
        let keys = crate::recovery::keys_from_entropy(entropy)?;
        let chain_id = chain_id_for_network(network);
        let (capability, form) = form.capability(network, &keys, chain_id)?;
        let (sealed, recovery) = keys.encrypted_backup(&backup_context(chain_id, PROTOCOL_VERSION)).map_err(keys_err)?;
        let mut w = Self::assemble(network, chain_id, PROTOCOL_VERSION, capability, &sealed, &recovery, passphrase, kdf, Some(entropy))?;
        w.scan.birthday = birthday;
        w.form = Some(form);
        Ok(w)
    }

    /// Whether this wallet was created from a recovery phrase (older and `--no-phrase` wallets
    /// were not: their random keys have no word form; back them up with `backup`).
    pub fn has_phrase(&self) -> bool {
        self.phrase.is_some()
    }

    /// The 24 words (re-runs Argon2id; `None` for a wallet without a phrase). The stored
    /// entropy is re-derived into keys and checked against this wallet's address first.
    pub fn recovery_phrase(&self, passphrase: &[u8]) -> Result<Option<Zeroizing<String>>, WalletError> {
        let Some(sp) = &self.phrase else { return Ok(None) };
        let fk = derive_keys(passphrase, &self.salt, &self.kdf)?;
        let nonce = hex_array::<12>(&sp.nonce, "phrase nonce")?;
        let ct = hex::decode(&sp.ciphertext).map_err(|_| bad("phrase ciphertext"))?;
        let aad = wrap_aad(PHRASE_WRAP, &self.chain_id, self.protocol_version, &self.capability, &self.kdf, &self.salt);
        let raw = unseal(&fk.wrap, &nonce, &aad, &ct)?;
        let entropy: [u8; 32] = raw.as_slice().try_into().map_err(|_| bad("phrase length"))?;
        let entropy = Zeroizing::new(entropy);
        let keys = crate::recovery::keys_from_entropy(&entropy)?;
        if !self.owns(&keys)? {
            return Err(WalletError::Keys("the stored recovery phrase does not match this wallet's keys".into()));
        }
        Ok(Some(crate::mnemonic::entropy_to_mnemonic(entropy.as_slice())?))
    }

    /// Whether this is a watch-only wallet (no spending keys).
    pub fn is_watch_only(&self) -> bool {
        self.watch.is_some()
    }

    /// The view keys of a watch-only wallet.
    pub fn watch_keys(&self) -> Option<&WatchKeys> {
        self.watch.as_ref()
    }

    fn require_spending_keys(&self) -> Result<(), WalletError> {
        if self.watch.is_some() || self.keys.is_empty() {
            return Err(WalletError::Keys("this is a watch-only wallet: it has no spending keys and can never spend".into()));
        }
        Ok(())
    }

    /// A watch-only wallet from a view key, sealed under `passphrase` (file encryption only).
    pub fn create_watch_only(view: &crate::viewkey::ViewKey, passphrase: &[u8], kdf: KdfParams, birthday: u64) -> Result<Self, WalletError> {
        check_passphrase(passphrase)?;
        let chain_id = chain_id_for_network(&view.network);
        let primary = view.primary()?;
        let capability = primary.to_bytes();
        let salt: [u8; SALT_BYTES] = random()?;
        let fk = derive_keys(passphrase, &salt, &kdf)?;
        let mut w = Self {
            network: view.network.clone(),
            chain_id,
            protocol_version: PROTOCOL_VERSION,
            capability_hex: hex::encode(&capability),
            capability,
            kdf,
            salt: salt.to_vec(),
            keys: SealedKeys::default(),
            scan: ScanState::default(),
            staking: StakingState::default(),
            data_key: fk.data,
            migration_notice: None,
            phrase: None,
            addresses: view.addresses.clone(),
            watch: Some(view.watch_keys()),
            form: None,
            owner_binder: None,
        };
        w.scan.birthday = birthday;
        // Every listed subaddress must belong to this view key's KEM key and owner.
        crate::viewkey::view_set(&w)?;
        Ok(w)
    }

    /// Generated subaddresses (index 1..), oldest first.
    pub fn addresses(&self) -> &[AddressEntry] {
        &self.addresses
    }

    /// Capability bytes of address `index` (0 = primary). A note version 3 wallet has one
    /// capability, whatever the index.
    pub fn address_capability(&self, index: u32) -> Option<Vec<u8>> {
        if index == 0 || self.is_tagged() {
            return Some(self.capability.clone());
        }
        self.addresses.iter().find(|a| a.index == index).and_then(|a| hex::decode(&a.capability).ok())
    }

    /// z0 address of `index` (0 = primary). In a note version 3 wallet a subaddress is the
    /// short address with its tag ([`short_address`](Self::short_address)): payable once the
    /// wallet's capability is registered.
    pub fn address_of(&self, index: u32) -> Option<String> {
        if self.is_tagged() && index != 0 {
            return self.short_address(index);
        }
        self.address_capability(index).map(|c| crate::address::encode_unchecked(&c, crate::address::hrp_for_chain(&self.chain_id)))
    }

    /// Whether this wallet has a version 3 capability (a chain with note version 3):
    /// subaddresses are tags, addresses can be registered for a short form.
    pub fn is_tagged(&self) -> bool {
        const DOMAIN: &[u8] = b"z0.relation.recipient-capability.v3";
        self.capability.get(4..4 + DOMAIN.len()) == Some(DOMAIN)
    }

    /// The index of the nullifier secret that owns notes credited to subaddress `index`: the
    /// index itself, or 0 in a note version 3 wallet (one secret, subaddresses by tag).
    pub fn nullifier_index(&self, index: u32) -> u32 {
        if self.is_tagged() {
            0
        } else {
            index
        }
    }

    /// Whether `keys` are this wallet's spending keys. For a version 3 capability the KEM key
    /// and the nullifier secret are recomputed; the owner key binding is the stored one (a d2
    /// binding cannot be recomputed here; it was computed when the wallet was made).
    pub fn owns(&self, keys: &WalletKeys) -> Result<bool, WalletError> {
        let own = RecipientCapability::from_bytes(&self.capability, self.chain_id).map_err(keys_err)?;
        Ok(keys.capability_like(&own).map_err(keys_err)? == own)
    }

    /// The tag of subaddress `index` of a note version 3 wallet.
    pub fn tag_of(&self, index: u32) -> Option<[u8; 4]> {
        let a = self.addresses.iter().find(|a| a.index == index)?;
        hex::decode(a.tag.as_deref()?).ok()?.try_into().ok()
    }

    /// The short address of a note version 3 wallet: the handle of its capability, with the
    /// tag of subaddress `index` (0: no tag). A sender can resolve it only after the capability
    /// is registered on the chain.
    pub fn short_address(&self, index: u32) -> Option<String> {
        if !self.is_tagged() {
            return None;
        }
        let short = crate::address::short::ShortAddress::of_capability(&self.chain_id, &self.capability);
        match index {
            0 => Some(short.encode(&self.chain_id)),
            i => Some(short.with_tag(self.tag_of(i)?).encode(&self.chain_id)),
        }
    }

    /// Derive and remember the next subaddress. Needs the spending keys (`keys`) or a full view
    /// key in a watch-only wallet. The caller saves the wallet.
    pub fn new_address(&mut self, keys: Option<&WalletKeys>, label: &str) -> Result<AddressEntry, WalletError> {
        let label = label.trim();
        if label.chars().count() > 128 || label.chars().any(char::is_control) {
            return Err(bad("address label: at most 128 characters, no control characters"));
        }
        if self.addresses.len() >= crate::subaddress::MAX_ADDRESSES {
            return Err(bad("too many subaddresses in one wallet file"));
        }
        let mut index = self.addresses.iter().map(|a| a.index).max().unwrap_or(0) + 1;
        if index >= crate::subaddress::MAX_INDEX {
            return Err(bad("subaddress index space exhausted"));
        }
        if self.is_tagged() {
            // One capability; the subaddress is a tag from the KEM seed (keys or any view key).
            let key = match (keys, &self.watch) {
                (Some(k), None) => {
                    if !self.owns(k)? {
                        return Err(WalletError::Keys("keys do not belong to this wallet".into()));
                    }
                    crate::subaddress::TagKey::from_kem_seed(k.recipient_key().export_backup_seed().as_slice())
                }
                (_, Some(w)) => w.tag_key()?,
                (None, None) => return Err(WalletError::Keys("unlock the wallet to derive a new address".into())),
            };
            while !key.usable(index) {
                index += 1;
                if index >= crate::subaddress::MAX_INDEX {
                    return Err(bad("subaddress index space exhausted"));
                }
            }
            let entry = AddressEntry { index, label: label.to_string(), capability: self.capability_hex.clone(), tag: Some(hex::encode(key.tag(index))) };
            self.addresses.push(entry.clone());
            return Ok(entry);
        }
        let cap = match (keys, &self.watch) {
            (Some(k), None) => {
                if !self.owns(k)? {
                    return Err(WalletError::Keys("keys do not belong to this wallet".into()));
                }
                crate::subaddress::capability(self.chain_id, &k.authorization_key().public_key(), &k.recipient_key().public_key(), k.nullifier_secret(), index)?
            }
            (_, Some(w)) => w.derive_capability(self.chain_id, index)?,
            (None, None) => return Err(WalletError::Keys("unlock the wallet to derive a new address".into())),
        };
        let entry = AddressEntry { index, label: label.to_string(), capability: hex::encode(cap.to_bytes()), tag: None };
        self.addresses.push(entry.clone());
        Ok(entry)
    }

    /// Remember subaddress `index`, found by a scan in the lookahead window.
    pub(crate) fn add_found_address(&mut self, index: u32, capability: Vec<u8>) {
        if self.addresses.iter().all(|a| a.index != index) {
            self.addresses.push(AddressEntry { index, label: String::from("found by scan"), capability: hex::encode(capability), tag: None });
            self.addresses.sort_by_key(|a| a.index);
        }
    }

    /// Remember subaddress `index` of a note version 3 wallet, found by its tag in a scan.
    pub(crate) fn add_found_tagged(&mut self, index: u32, tag: [u8; 4]) {
        if self.addresses.iter().all(|a| a.index != index) {
            self.addresses.push(AddressEntry { index, label: String::from("found by scan"), capability: self.capability_hex.clone(), tag: Some(hex::encode(tag)) });
            self.addresses.sort_by_key(|a| a.index);
        }
    }

    /// Change the label of subaddress `index`.
    pub fn set_address_label(&mut self, index: u32, label: &str) -> Result<(), WalletError> {
        let a = self.addresses.iter_mut().find(|a| a.index == index).ok_or_else(|| bad(format!("no subaddress {index}")))?;
        a.label = label.trim().to_string();
        Ok(())
    }
}

impl BackupFile {
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).expect("backup serializes")
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, WalletError> {
        serde_json::from_slice(bytes).map_err(|e| bad(format!("backup file: {e}")))
    }
}

/// Write `bytes` to `path` via a temporary file + rename, readable only by the owner on unix.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), WalletError> {
    use std::io::Write;
    let name = path.file_name().ok_or_else(|| bad("path has no file name"))?;
    let mut tmp_name = name.to_os_string();
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::scan::{Note, NoteRole, PendingSpend};
    use crate::BlockRef;
    use serde_json::Value;

    const PASS: &[u8] = b"correct horse battery";

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z0wallet-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn new_wallet() -> Wallet {
        Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap()
    }

    /// A scan state with private data: a payment note with its opening, a nullifier, a pending
    /// send. Distinctive values so the plaintext check can grep for them.
    fn private_scan() -> ScanState {
        let mut s = ScanState::default();
        s.recent.push(BlockRef { height: 7, id: "ab".repeat(64) });
        s.notes.push(Note {
            height: 7,
            block_id: "ab".repeat(64),
            index: 0,
            role: NoteRole::Payment,
            amount: 987_654_321_123,
            commitment: "c0ffee".repeat(21) + "c0",
            serial: String::new(),
            blinding: String::new(),
            opening: Some("0badf00d".repeat(8)),
            spent_height: None,
            key: None,
        });
        s.nullifiers.insert("c0ffee".repeat(21) + "c0", "deadbeef".repeat(8));
        s.pending.push(PendingSpend {
            id: "feedface".repeat(16),
            inputs: vec!["c0ffee".repeat(21) + "c0"],
            nullifiers: vec!["deadbeef".repeat(8)],
            outputs: vec!["5eed".repeat(32)],
            amount: 123_456_789_987,
            fee: 3,
            change: 5,
            to: "Alice".into(),
            reference_height: 7,
            valid_until_height: 70,
            created_unix: 1,
            mined_height: None,
            registration: false,
        });
        s.finalized = 7;
        s
    }

    fn json(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap()
    }

    fn edit(bytes: &[u8], f: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut v = json(bytes);
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    }

    /// Write a version 1 file exactly as the previous release did.
    pub(crate) fn v1_file(keys: &WalletKeys, network: &str, passphrase: &[u8], kdf: KdfParams, scan: &ScanState) -> Vec<u8> {
        let chain_id = chain_id_for_network(network);
        let capability = keys.recipient_capability(chain_id).unwrap().to_bytes();
        let (sealed, recovery) = keys.encrypted_backup(&backup_context(chain_id, PROTOCOL_VERSION)).unwrap();
        let salt: [u8; 16] = random().unwrap();
        let kek = derive_master(passphrase, &salt, &kdf).unwrap();
        let aad = wrap_aad(WRAP_V1, &chain_id, PROTOCOL_VERSION, &capability, &kdf, &salt);
        let (nonce, wrapped) = seal(&kek, |_| aad, recovery.export_backup().as_slice()).unwrap();
        let d = FileV1 {
            format: FORMAT.into(),
            version: V1,
            network: network.into(),
            chain_id: hex::encode(chain_id),
            protocol_version: PROTOCOL_VERSION,
            capability: hex::encode(&capability),
            keys: KeyBlobV1 {
                kdf: KDF_NAME.into(),
                m_cost_kib: kdf.m_cost_kib,
                t_cost: kdf.t_cost,
                p_cost: kdf.p_cost,
                salt: hex::encode(salt),
                wrap_nonce: hex::encode(nonce),
                wrapped_recovery_key: hex::encode(wrapped),
                encrypted_backup: hex::encode(sealed.to_bytes()),
            },
            scan: scan.clone(),
        };
        serde_json::to_vec_pretty(&d).unwrap()
    }

    #[test]
    fn file_round_trip_and_permissions() {
        let d = tmp("roundtrip");
        let path = d.join("wallet.json");
        let mut w = new_wallet();
        *w.scan_mut() = private_scan();
        w.save_new(&path).unwrap();
        assert!(matches!(w.save_new(&path), Err(WalletError::Exists(_))));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let back = Wallet::open(&path, PASS).unwrap();
        assert!(back.migration_notice().is_none());
        assert_eq!(back.capability(), w.capability());
        assert_eq!(back.scan(), w.scan());
        assert_eq!(back.network(), "z0-dev");
        assert_eq!(back.protocol_version(), PROTOCOL_VERSION);
        let keys = back.unlock(PASS).unwrap();
        assert_eq!(keys.recipient_capability(back.chain_id()).unwrap().to_bytes(), w.capability());
        // open_with_keys: same keys with a single Argon2id run.
        let (w2, k2) = Wallet::open_with_keys(&path, PASS).unwrap();
        assert_eq!(k2.recipient_capability(w2.chain_id()).unwrap().to_bytes(), w.capability());
        // Save again (atomic replace) with the in-memory data key: no passphrase needed.
        back.save(&path).unwrap();
        Wallet::open(&path, PASS).unwrap().unlock(PASS).unwrap();
        // from_bytes / to_bytes.
        assert_eq!(Wallet::from_bytes(&w.to_bytes().unwrap(), PASS).unwrap().scan(), w.scan());
        // Debug never shows key material.
        assert!(!format!("{w:?}").contains(&hex::encode(*w.data_key)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn header_holds_only_the_minimum() {
        let w = new_wallet();
        let v = json(&w.to_bytes().unwrap());
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["ciphertext", "format", "kdf", "m_cost_kib", "network", "nonce", "p_cost", "salt", "t_cost", "version"]);
        assert_eq!(v["version"], 2);
        assert_eq!(v["network"], "z0-dev");
    }

    #[test]
    fn plaintext_file_reveals_no_private_data() {
        let d = tmp("plaintext");
        let path = d.join("wallet.json");
        let mut w = new_wallet();
        *w.scan_mut() = private_scan();
        w.save(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let s = private_scan();
        let mut needles: Vec<String> = vec![
            w.capability_hex().to_string(),
            w.capability_hex()[..64].to_string(),
            w.capability_hex()[w.capability_hex().len() - 64..].to_string(),
            w.fingerprint(),
            s.notes[0].commitment.clone(),
            s.notes[0].opening.clone().unwrap(),
            s.notes[0].amount.to_string(),
            s.pending[0].amount.to_string(),
            s.pending[0].id.clone(),
            s.pending[0].outputs[0].clone(),
            s.nullifiers.values().next().unwrap().clone(),
            "ab".repeat(64),
            hex::encode(w.chain_id()),
            w.keys.encrypted_backup[..64].to_string(),
            w.keys.wrapped_recovery_key.clone(),
            hex::encode(*w.data_key),
        ];
        for field in ["capability", "amount", "commitment", "nullifier", "notes", "pending", "opening", "chain_id", "scan", "Alice"] {
            needles.push(field.to_string());
        }
        for n in &needles {
            assert!(!text.contains(n.as_str()), "plaintext wallet file contains {n:?}");
        }
        // Not even as raw bytes.
        for raw in [w.capability().to_vec(), hex::decode(&s.notes[0].commitment).unwrap()] {
            assert!(!bytes.windows(32).any(|win| win == &raw[..32]));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn fresh_nonce_on_every_save() {
        let d = tmp("nonce");
        let path = d.join("wallet.json");
        let w = new_wallet();
        let mut nonces = std::collections::BTreeSet::new();
        let mut cts = std::collections::BTreeSet::new();
        for _ in 0..5 {
            w.save(&path).unwrap();
            let v = json(&std::fs::read(&path).unwrap());
            nonces.insert(v["nonce"].as_str().unwrap().to_string());
            cts.insert(v["ciphertext"].as_str().unwrap().to_string());
            assert_eq!(v["salt"], json(&w.to_bytes().unwrap())["salt"], "the salt (and so the key) stays");
            Wallet::open(&path, PASS).unwrap();
        }
        assert_eq!((nonces.len(), cts.len()), (5, 5));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn kdf_floor() {
        let p = |m, t| KdfParams { m_cost_kib: m, t_cost: t, p_cost: 1 };
        assert!(KdfParams::default().check_with(false).is_ok());
        assert!(p(MIN_KDF_M_COST_KIB, MIN_KDF_T_COST).check_with(false).is_ok());
        for weak in [KdfParams::insecure_for_tests(), p(MIN_KDF_M_COST_KIB - 1, 3), p(64 * 1024, 1)] {
            assert!(weak.check_with(false).is_err(), "{weak:?}");
            assert!(weak.check_with(true).is_ok(), "{weak:?} (tests)");
        }
        // Upper bounds hold for tests too.
        assert!(p(8 * 1024 * 1024, 3).check_with(true).is_err());
    }

    #[test]
    fn wrong_passphrase_and_tampering() {
        let w = new_wallet();
        let file = w.to_bytes().unwrap();
        assert!(matches!(Wallet::from_bytes(&file, b"incorrect horse battery"), Err(WalletError::WrongPassphrase)));
        assert!(matches!(w.unlock(b"incorrect horse battery"), Err(WalletError::WrongPassphrase)));
        assert!(matches!(w.export_backup(b"nope nope nope"), Err(WalletError::WrongPassphrase)));
        assert!(matches!(Wallet::create("z0-dev", b"short", KdfParams::insecure_for_tests()), Err(WalletError::Keys(_))));
        Wallet::from_bytes(&file, PASS).unwrap();

        // Header fields are bound: each edit makes opening fail.
        let wrong = |f: &dyn Fn(&mut Value)| {
            let t = edit(&file, f);
            assert!(Wallet::from_bytes(&t, PASS).is_err(), "accepted {}", String::from_utf8_lossy(&t));
        };
        wrong(&|v| v["network"] = "z0-dev2".into());
        wrong(&|v| v["t_cost"] = 2.into());
        wrong(&|v| v["m_cost_kib"] = 128.into());
        wrong(&|v| v["salt"] = hex::encode([0u8; 16]).into());
        wrong(&|v| v["nonce"] = hex::encode([0u8; 12]).into());
        wrong(&|v| v["version"] = 3.into());
        wrong(&|v| v["kdf"] = "scrypt".into());
        wrong(&|v| v["format"] = "other".into());
        // No extra plaintext fields (e.g. someone re-adding the capability).
        wrong(&|v| v["capability"] = "00".into());
        // Hostile KDF parameters are refused before any work.
        wrong(&|v| v["m_cost_kib"] = u32::MAX.into());
        // The ciphertext is authenticated: flip one bit, truncate, or append.
        let ct = json(&file)["ciphertext"].as_str().unwrap().to_string();
        let mut raw = hex::decode(&ct).unwrap();
        raw[10] ^= 1;
        let flipped = hex::encode(&raw);
        let t = edit(&file, |v| v["ciphertext"] = flipped.clone().into());
        assert!(matches!(Wallet::from_bytes(&t, PASS), Err(WalletError::WrongPassphrase)));
        let t = edit(&file, |v| v["ciphertext"] = ct[..ct.len() - 2].into());
        assert!(matches!(Wallet::from_bytes(&t, PASS), Err(WalletError::WrongPassphrase)));
        // The AD: the right key and nonce but different associated data does not open...
        let h = Header::parse(&file).unwrap();
        let fk = derive_keys(PASS, &h.salt, &h.kdf).unwrap();
        assert!(unseal(&fk.data, &h.nonce, &h.ad(), &h.ciphertext).is_ok());
        let mut ad = h.ad();
        *ad.last_mut().unwrap() ^= 1;
        assert!(matches!(unseal(&fk.data, &h.nonce, &ad, &h.ciphertext), Err(WalletError::WrongPassphrase)));
        assert!(unseal(&fk.data, &h.nonce, b"", &h.ciphertext).is_err());
        // ...and a ciphertext from another save (other nonce) does not fit this header.
        let other = w.to_bytes().unwrap();
        let other_ct = json(&other)["ciphertext"].clone();
        let t = edit(&file, |v| v["ciphertext"] = other_ct.clone());
        assert!(matches!(Wallet::from_bytes(&t, PASS), Err(WalletError::WrongPassphrase)));
        // Another wallet's ciphertext under this header (same passphrase): refused.
        let stranger = json(&new_wallet().to_bytes().unwrap())["ciphertext"].clone();
        let t = edit(&file, |v| v["ciphertext"] = stranger.clone());
        assert!(Wallet::from_bytes(&t, PASS).is_err());
        assert!(Wallet::from_bytes(b"{}", PASS).is_err());
        assert!(Wallet::from_bytes(b"not json", PASS).is_err());
    }

    #[test]
    fn unknown_versions_refused() {
        let file = new_wallet().to_bytes().unwrap();
        for v in [0, 3, 99] {
            let t = edit(&file, |j| j["version"] = v.into());
            let e = Wallet::from_bytes(&t, PASS).unwrap_err().to_string();
            assert!(e.contains(&format!("unsupported wallet file version {v}")), "{e}");
        }
    }

    #[test]
    fn v1_file_is_migrated_on_open() {
        let d = tmp("migrate");
        let path = d.join("wallet.json");
        let keys = WalletKeys::generate().unwrap();
        let scan = private_scan();
        let v1 = v1_file(&keys, "z0-dev", PASS, KdfParams::insecure_for_tests(), &scan);
        std::fs::write(&path, &v1).unwrap();
        let cap = hex::encode(keys.recipient_capability(chain_id_for_network("z0-dev")).unwrap().to_bytes());
        assert!(String::from_utf8_lossy(&v1).contains(&cap), "v1 had the capability in plaintext");

        // Wrong passphrase: refused, file untouched, no backup copy left.
        assert!(matches!(Wallet::open(&path, b"wrong wrong wrong"), Err(WalletError::WrongPassphrase)));
        assert_eq!(std::fs::read(&path).unwrap(), v1);
        assert!(!v1_backup_path(&path).exists());

        // In memory only: from_bytes converts, nothing is written.
        assert_eq!(Wallet::from_bytes(&v1, PASS).unwrap().scan(), &scan);
        assert_eq!(std::fs::read(&path).unwrap(), v1);

        // Correct passphrase: rewritten as v2, verified, .v1.bak deleted.
        let (w, k) = Wallet::open_with_keys(&path, PASS).unwrap();
        let notice = w.migration_notice().expect("migration reported").to_string();
        assert!(notice.contains("verified and deleted"), "{notice}");
        assert!(!v1_backup_path(&path).exists());
        assert_eq!(v1_backup_path(&path), d.join("wallet.json.v1.bak"));
        assert_eq!(w.capability_hex(), cap);
        assert_eq!(w.scan(), &scan);
        assert_eq!(hex::encode(k.recipient_capability(w.chain_id()).unwrap().to_bytes()), cap);
        let now = std::fs::read(&path).unwrap();
        assert_eq!(json(&now)["version"], 2);
        assert!(!String::from_utf8_lossy(&now).contains(&cap));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Reopens as v2 (no second migration), keys and backup still work.
        let again = Wallet::open(&path, PASS).unwrap();
        assert!(again.migration_notice().is_none());
        assert_eq!(again.scan(), &scan);
        again.unlock(PASS).unwrap();
        let (backup, rk) = again.export_backup(PASS).unwrap();
        assert_eq!(backup.capability, cap);
        Wallet::restore(&backup, rk, b"new passphrase", KdfParams::insecure_for_tests()).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn failed_migration_keeps_the_original() {
        let d = tmp("migrate-fail");
        let path = d.join("w.json");
        std::fs::write(&path, b"old").unwrap();
        let e = rewrite_v1(&path, b"old", b"new", |_| Err(bad("simulated"))).unwrap_err().to_string();
        assert!(e.contains("simulated") && e.contains("put back"), "{e}");
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert_eq!(std::fs::read(v1_backup_path(&path)).unwrap(), b"old");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn recovery_phrase_sealed_and_restorable() {
        let (w, phrase) = Wallet::create_with_phrase("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
        assert!(w.has_phrase());
        let back = Wallet::from_bytes(&w.to_bytes().unwrap(), PASS).unwrap();
        assert_eq!(back.recovery_phrase(PASS).unwrap().unwrap(), phrase);
        assert!(matches!(back.recovery_phrase(b"wrong passphrase"), Err(WalletError::WrongPassphrase)));
        // The words are not in the file, not even encrypted under the data key alone.
        let text = String::from_utf8(w.to_bytes().unwrap()).unwrap();
        assert!(!text.contains(phrase.as_str()));
        let r = Wallet::restore_from_phrase("z0-dev", &phrase, b"other passphrase", KdfParams::insecure_for_tests(), 1234).unwrap();
        assert_eq!(r.capability(), w.capability());
        assert_eq!(r.scan().next_height(), 1234, "scanning starts at the birthday");
        assert_eq!(r.recovery_phrase(b"other passphrase").unwrap().unwrap(), phrase);
        // Older wallets have none.
        assert!(!new_wallet().has_phrase());
        assert!(new_wallet().recovery_phrase(PASS).unwrap().is_none());
        assert!(Wallet::restore_from_phrase("z0-dev", "abandon abandon", PASS, KdfParams::insecure_for_tests(), 0).is_err());
    }

    #[test]
    fn backup_restore() {
        let w = new_wallet();
        let (backup, recovery) = w.export_backup(PASS).unwrap();
        assert_eq!(backup.version, 1, "backup format unchanged");
        let backup = BackupFile::from_json(&backup.to_json()).unwrap();
        let r = Wallet::restore(&backup, Zeroizing::new(*recovery), b"a different passphrase", KdfParams::insecure_for_tests()).unwrap();
        assert_eq!(r.capability(), w.capability());
        assert_eq!(r.fingerprint(), w.fingerprint());
        assert_eq!(r.scan(), &ScanState::default(), "a restore starts from an empty scan state");
        r.unlock(b"a different passphrase").unwrap();
        assert!(matches!(r.unlock(PASS), Err(WalletError::WrongPassphrase)));
        assert!(matches!(Wallet::from_bytes(&r.to_bytes().unwrap(), PASS), Err(WalletError::WrongPassphrase)));
        // Wrong recovery key.
        assert!(Wallet::restore(&backup, Zeroizing::new([7; 32]), PASS, KdfParams::insecure_for_tests()).is_err());
        // A backup claiming someone else's capability does not restore.
        let other = new_wallet();
        let mut forged = backup.clone();
        forged.capability = other.capability_hex().to_string();
        assert!(Wallet::restore(&forged, Zeroizing::new(*recovery), PASS, KdfParams::insecure_for_tests()).is_err());
    }

    /// A wallet for a note version 3 chain: one version 3 capability; subaddresses are tags of
    /// its short address; phrase restore, backup restore and view keys give the same wallet.
    #[test]
    fn version_3_wallet_one_capability_and_tagged_subaddresses() {
        let kdf = KdfParams::insecure_for_tests;
        let (mut w, phrase) = Wallet::create_with_phrase_as("z0-dev", PASS, kdf(), CapabilityForm::V3(None)).unwrap();
        assert!(w.is_tagged() && !new_wallet().is_tagged());
        let keys = w.unlock(PASS).unwrap();
        let cap = RecipientCapability::from_bytes(w.capability(), w.chain_id()).unwrap();
        assert_eq!(cap.version(), 3);
        assert!(cap == keys.recipient_capability_v3(w.chain_id(), None).unwrap());
        assert!(w.owns(&keys).unwrap() && !w.owns(&WalletKeys::generate().unwrap()).unwrap());
        assert_eq!(w.recovery_phrase(PASS).unwrap().unwrap().as_str(), phrase.as_str());

        // Subaddresses: the same capability, a tag each, the short address with the tag.
        let a1 = w.new_address(Some(&keys), "one").unwrap();
        let a2 = w.new_address(Some(&keys), "two").unwrap();
        assert_eq!((a1.index, a2.index, a1.capability.as_str()), (1, 2, w.capability_hex()));
        assert!(a1.tag.is_some() && a1.tag != a2.tag);
        assert_eq!(w.address_capability(2).as_deref(), Some(w.capability()));
        assert_eq!(w.nullifier_index(2), 0);
        let short = w.short_address(0).unwrap();
        let s1 = w.address_of(1).unwrap();
        let decoded = crate::address::short::ShortAddress::decode(&s1, &w.chain_id()).unwrap();
        assert!(decoded.matches(&w.chain_id(), w.capability()));
        assert_eq!((decoded.tag, s1 == short), (w.tag_of(1), false));
        assert!(new_wallet().short_address(0).is_none());
        // The primary address stays the full one.
        assert_eq!(crate::address::decode(&w.address_of(0).unwrap(), w.chain_id()).unwrap(), w.capability());

        // The file, the phrase and the backup all give the same address and tags.
        let back = Wallet::from_bytes(&w.to_bytes().unwrap(), PASS).unwrap();
        assert_eq!((back.capability(), back.tag_of(2)), (w.capability(), w.tag_of(2)));
        let mut again = Wallet::restore_from_phrase_as("z0-dev", &phrase, PASS, kdf(), 0, CapabilityForm::V3(None)).unwrap();
        assert_eq!(again.capability(), w.capability());
        let again_keys = again.unlock(PASS).unwrap();
        assert_eq!(again.new_address(Some(&again_keys), "").unwrap().tag, a1.tag);
        assert_ne!(Wallet::restore_from_phrase("z0-dev", &phrase, PASS, kdf(), 0).unwrap().capability(), w.capability(), "the version 2 form is another address");
        let (backup, recovery) = w.export_backup(PASS).unwrap();
        assert_eq!(Wallet::restore(&backup, recovery, PASS, kdf()).unwrap().capability(), w.capability());

        // Watch-only, either level: the same tags from the KEM seed.
        for level in [crate::viewkey::ViewLevel::Incoming, crate::viewkey::ViewLevel::Full] {
            let view = crate::viewkey::ViewKey::from_wallet(&w, &keys, level).unwrap();
            let mut watch = Wallet::create_watch_only(&view, PASS, kdf(), 0).unwrap();
            assert_eq!((watch.is_tagged(), watch.tag_of(1), watch.tag_of(2)), (true, w.tag_of(1), w.tag_of(2)));
            let a3 = watch.new_address(None, "three").unwrap();
            let key = crate::subaddress::TagKey::from_kem_seed(keys.recipient_key().export_backup_seed().as_slice());
            assert_eq!((a3.index, a3.tag), (3, Some(hex::encode(key.tag(3)))));
        }

        // An owner key binding given by the payment suite (d2): kept in the address, and the
        // keys still open the wallet.
        let binding = |_: &[u8]| -> Result<[u8; 64], WalletError> { Ok([9; 64]) };
        let (d2, _) = Wallet::create_with_phrase_as("z0-dev", PASS, kdf(), CapabilityForm::V3(Some(("pa2-d2", &binding)))).unwrap();
        let d2_keys = d2.unlock(PASS).unwrap();
        assert_eq!(RecipientCapability::from_bytes(d2.capability(), d2.chain_id()).unwrap().owner_key_binding(), [9; 64]);
        assert!(d2.owns(&d2_keys).unwrap());
        let failing = |_: &[u8]| -> Result<[u8; 64], WalletError> { Err(WalletError::Format("no prover".into())) };
        assert!(Wallet::create_with_phrase_as("z0-dev", PASS, kdf(), CapabilityForm::V3(Some(("pa2-d2", &failing)))).is_err());
    }

    #[test]
    fn main_and_test_take_only_their_form() {
        let kdf = KdfParams::insecure_for_tests;
        let phrase = format!("{} art", ["abandon"; 23].join(" "));
        let sha3 = |pk: &[u8]| z0_relation::key_binding(pk).map_err(keys_err);
        let drifted = |pk: &[u8]| test_binding(pk).map(|mut b| {
            b[0] ^= 1;
            b
        });
        for net in ["z0-main", "z0-test"] {
            let w = Wallet::restore_from_phrase_as(net, &phrase, PASS, kdf(), 0, CapabilityForm::main_for_tests()).unwrap();
            assert_eq!(w.address_form(), Some(&AddressForm::main()));
            let refused = [
                CapabilityForm::V2,
                CapabilityForm::V3(None),
                CapabilityForm::V3(Some(("pa3-d3-pqzk", &test_binding))),
                CapabilityForm::V3(Some((crate::node::MAIN_PAYMENT_KIND, &sha3))),
                CapabilityForm::V3(Some((crate::node::MAIN_PAYMENT_KIND, &drifted))),
            ];
            for form in refused {
                assert!(Wallet::restore_from_phrase_as(net, &phrase, PASS, kdf(), 0, form).is_err(), "{net} {}", form.form());
            }

            // Stored and checked on open; a file without the form gets it from its keys.
            let back = Wallet::from_bytes(&w.to_bytes().unwrap(), PASS).unwrap();
            assert_eq!(back.address_form(), Some(&AddressForm::main()));
            let d = std::env::temp_dir().join(format!("z0wallet-form-{net}-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            let mut old = w.clone();
            old.form = None;
            old.save(&d.join("old.json")).unwrap();
            assert_eq!(Wallet::open(&d.join("old.json"), PASS).unwrap().address_form(), Some(&AddressForm::main()));

            // The fallback form, as a release that inferred it from the node made it: refused.
            let mut fallback = Wallet::restore_from_phrase_as("z0-dev", &phrase, PASS, kdf(), 0, CapabilityForm::V3(None)).unwrap();
            let keys = fallback.unlock(PASS).unwrap();
            let chain = chain_id_for_network(net);
            let cap = keys.recipient_capability_v3(chain, None).unwrap().to_bytes();
            let (sealed, recovery) = keys.encrypted_backup(&backup_context(chain, PROTOCOL_VERSION)).unwrap();
            fallback = Wallet::assemble(net, chain, PROTOCOL_VERSION, cap, &sealed, &recovery, PASS, kdf(), None).unwrap();
            fallback.save(&d.join("fallback.json")).unwrap();
            let e = Wallet::open(&d.join("fallback.json"), PASS).unwrap_err().to_string();
            assert!(e.contains("SHA3-512 owner binding") && e.contains("pa2-d2-pqzk"), "{e}");
            let (backup, rk) = fallback.export_backup(PASS).unwrap();
            assert!(Wallet::restore(&backup, rk, PASS, kdf()).is_err());
            std::fs::remove_dir_all(&d).ok();
        }
        let dev = Wallet::restore_from_phrase_as("z0-dev", &phrase, PASS, kdf(), 0, CapabilityForm::V3(None)).unwrap();
        assert_eq!(dev.address_form(), Some(&AddressForm { note_version: 3, binding: None }));
    }

    #[test]
    fn maturity_before_the_first_sync() {
        let phrase = format!("{} art", ["abandon"; 23].join(" "));
        let test = z0_core::EmissionParams::test().reward_maturity_blocks;
        let main = if z0_core::ONE_DAY { 2880 } else { 20_160 };
        for (net, maturity) in [("z0-main", main), ("z0-test", test)] {
            let w = Wallet::restore_from_phrase_as(net, &phrase, PASS, KdfParams::insecure_for_tests(), 0, CapabilityForm::main_for_tests()).unwrap();
            assert_eq!(w.scan().reward_maturity, 0, "not synced");
            assert_eq!(w.reward_maturity(), maturity, "{net}");
        }
        let dev = Wallet::restore_from_phrase_as("z0-dev", &phrase, PASS, KdfParams::insecure_for_tests(), 0, CapabilityForm::V3(None)).unwrap();
        assert_eq!(dev.reward_maturity(), crate::REWARD_MATURITY);
    }
}
