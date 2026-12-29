//! Weekly keys held by a separate voter (`z0-voter`).
//!
//! The voter makes the session keys itself, from a secret that never leaves it, one per bond
//! and week. The wallet asks it for next week's public keys and proves their registrations; it
//! never learns the private keys, and the voter never sees a bond secret. A voter that goes
//! offline only loses votes.
//!
//! Pairing is a code (`z0v1:<host:port>:<fingerprint>:<pairing secret>`) or a pairing file.
//! Each key request carries a fresh ML-KEM-1024 key of the wallet; the answer is sealed to it
//! and signed with the voter's ML-DSA-87 identity, whose fingerprint the pairing names. Over the
//! network a request also carries the pairing's id and a MAC under its secret, which the voter
//! derives from its own secret; it answers no other request, and counts the keys it gives out
//! per pairing. The same request and answer also travel as files when the wallet cannot reach
//! the voter.
//!
//! The wallet can also make the voter's secret itself and hand it over once as a setup file
//! (`z0-voter import`, `z0d --voter-setup`); it keeps only the pairing.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use z0_crypto::{AuthorizationKey, Context, RecipientKey, SealedNote};
use z0_ledger::finality::{key_id, VoteLink, VoteSigner};
use z0_relation::{ChainId, Digest64};
use zeroize::Zeroizing;

use crate::node::NodeRpc;
use crate::vote_duty::{vote_with_seed, VoteJournal};
use crate::WalletError;

const SIGN_DOMAIN: &[u8] = b"z0.voter.identity.v1";
const SESSION_DOMAIN: &[u8] = b"z0.voter.week-session.v1";
const REF_DOMAIN: &[u8] = b"z0.voter.bond-ref.v1";
const CONTEXT_DOMAIN: &[u8] = b"z0.voter.keys.v1";
const PAIR_DOMAIN: &[u8] = b"z0.voter.pairing.v1";
const MAC_DOMAIN: &[u8] = b"z0.voter.request-mac.v1";
const STORE_DOMAIN: &[u8] = b"z0.voter.pairing-store.v1";
const CODE_PREFIX: &str = "z0v1";
/// Bonds per request: an answer must fit one sealed envelope.
pub const MAX_BONDS_PER_REQUEST: usize = 4;
const VOTE_KEY_BYTES: usize = 2592;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

fn bad(m: impl Into<String>) -> WalletError {
    WalletError::Format(m.into())
}

/// Serde for a secret held as `Zeroizing<String>`: the same text in the file.
mod secret_text {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(s: &Zeroizing<String>, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(de).map(Zeroizing::new)
    }
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn context(chain: &ChainId) -> Context {
    Context { chain_id: *chain, protocol_version: 1, output_tag: hash(&[CONTEXT_DOMAIN]) }
}

pub fn fingerprint(signing_public_key: &[u8]) -> [u8; 16] {
    hash(&[SIGN_DOMAIN, signing_public_key])[..16].try_into().expect("16 bytes")
}

/// The name the wallet gives one of its bonds towards a voter: stable, and unlinkable to the
/// bond without its stake secret.
pub fn bond_ref(stake_secret: &[u8; 32], voter: &[u8; 16]) -> [u8; 32] {
    hash(&[REF_DOMAIN, stake_secret, voter])
}

/// The voter's secret (file mode 0600).
pub struct VoterKey(Zeroizing<[u8; 32]>);

impl VoterKey {
    pub fn create(path: &Path) -> Result<Self, WalletError> {
        if path.exists() {
            return Err(WalletError::Exists(path.display().to_string()));
        }
        let k = Self::generate()?;
        k.save(path)?;
        Ok(k)
    }

    pub fn generate() -> Result<Self, WalletError> {
        let mut s = Zeroizing::new([0u8; 32]);
        getrandom::fill(s.as_mut_slice()).map_err(|_| WalletError::Keys("no randomness".into()))?;
        Ok(Self(s))
    }

    fn save(&self, path: &Path) -> Result<(), WalletError> {
        crate::store::write_private(path, hex::encode(self.0.as_slice()).as_bytes())
    }

    fn from_hex(text: &str) -> Result<Self, WalletError> {
        let bytes = Zeroizing::new(hex::decode(text.trim()).map_err(|_| bad("voter key"))?);
        let s: [u8; 32] = bytes.as_slice().try_into().map_err(|_| bad("voter key"))?;
        Ok(Self(Zeroizing::new(s)))
    }

    pub fn open(path: &Path) -> Result<Self, WalletError> {
        let text = Zeroizing::new(std::fs::read_to_string(path)?);
        Self::from_hex(&text).map_err(|_| bad("voter key file"))
    }

    fn identity(&self) -> Result<AuthorizationKey, WalletError> {
        AuthorizationKey::from_backup_seed(Zeroizing::new(hash(&[SIGN_DOMAIN, self.0.as_slice()]))).map_err(|e| WalletError::Keys(format!("{e:?}")))
    }

    pub fn signing_public_key(&self) -> Result<Vec<u8>, WalletError> {
        Ok(self.identity()?.public_key())
    }

    pub fn fingerprint(&self) -> Result<[u8; 16], WalletError> {
        Ok(fingerprint(&self.signing_public_key()?))
    }

    /// The pairing for wallets that reach this voter at `address`.
    pub fn pairing(&self, address: &str) -> PairingSecret {
        let id: [u8; 8] = hash(&[PAIR_DOMAIN, b"id", self.0.as_slice(), address.as_bytes()])[..8].try_into().expect("8 bytes");
        PairingSecret { id, key: self.pairing_key(&id) }
    }

    fn pairing_key(&self, id: &[u8; 8]) -> [u8; 32] {
        hash(&[PAIR_DOMAIN, b"key", self.0.as_slice(), id])
    }

    /// The pairing a request is authenticated with; `None` if it carries none or its MAC is wrong.
    fn pairing_of(&self, req: &KeyRequest) -> Option<[u8; 8]> {
        let id: [u8; 8] = hex::decode(req.pairing.as_ref()?).ok()?.try_into().ok()?;
        let mac = hex::decode(req.mac.as_ref()?).ok()?;
        same(&mac, &request_mac(&self.pairing_key(&id), req)).then_some(id)
    }

    pub fn session_seed(&self, chain: &ChainId, bond: &[u8; 32], week: u64) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hash(&[SESSION_DOMAIN, self.0.as_slice(), chain, bond, &week.to_be_bytes()]))
    }

    /// The pairing a signing request is authenticated with; `None` if it carries none or its
    /// MAC is wrong.
    fn pairing_of_sign(&self, req: &SignRequest) -> Option<[u8; 8]> {
        let id: [u8; 8] = hex::decode(req.pairing.as_ref()?).ok()?.try_into().ok()?;
        let mac = hex::decode(req.mac.as_ref()?).ok()?;
        same(&mac, &sign_request_mac(&self.pairing_key(&id), req)).then_some(id)
    }

    /// Sign the claim binding `message` with the weekly key of `bond` for `week`.
    pub fn sign_binding(&self, chain: &ChainId, bond: &[u8; 32], week: u64, message: &Digest64) -> Result<SignAnswer, WalletError> {
        let signer = VoteSigner::from_seed(&self.session_seed(chain, bond, week));
        let signature = signer.sign_binding(message).map_err(WalletError::Keys)?;
        Ok(SignAnswer { key_id: hex::encode(key_id(&signer.public_key())), signature: hex::encode(signature) })
    }

    /// The sealed and signed public keys for `req`.
    pub fn answer(&self, chain: &ChainId, req: &KeyRequest) -> Result<KeyAnswer, WalletError> {
        if req.chain_id != hex::encode(chain) {
            return Err(bad("the request is for another chain"));
        }
        let bonds = req.bonds()?;
        let mut plain = Zeroizing::new(Vec::with_capacity(12 + bonds.len() * (32 + VOTE_KEY_BYTES)));
        plain.extend_from_slice(&req.week.to_be_bytes());
        plain.extend_from_slice(&(bonds.len() as u32).to_be_bytes());
        for b in &bonds {
            plain.extend_from_slice(b);
            plain.extend_from_slice(&VoteSigner::from_seed(&self.session_seed(chain, b, req.week)).public_key());
        }
        let id = self.identity()?;
        let ctx = context(chain);
        let sig = id.sign(&ctx, &signed_message(req, &plain)).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
        let mut body = Zeroizing::new(plain.to_vec());
        body.extend_from_slice(&sig);
        let kem = hex::decode(&req.kem_public_key).map_err(|_| bad("request: kem_public_key"))?;
        let sealed = z0_crypto::seal(&kem, &ctx, &body).map_err(|e| bad(format!("seal: {e:?}")))?;
        Ok(KeyAnswer { signing_public_key: hex::encode(id.public_key()), sealed: hex::encode(sealed.to_bytes().map_err(|e| bad(format!("{e:?}")))?) })
    }
}

fn signed_message(req: &KeyRequest, plain: &[u8]) -> Vec<u8> {
    let r = serde_json::to_vec(req).expect("request serializes");
    let mut m = hash(&[CONTEXT_DOMAIN, &r]).to_vec();
    m.extend_from_slice(plain);
    m
}

/// A wallet's request for the weekly public keys of some bonds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRequest {
    pub chain_id: String,
    pub week: u64,
    pub bonds: Vec<String>,
    pub kem_public_key: String,
    /// The pairing's id, and the MAC of the request under its secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

fn request_mac(key: &[u8; 32], req: &KeyRequest) -> [u8; 32] {
    let unsigned = KeyRequest { mac: None, ..req.clone() };
    hash(&[MAC_DOMAIN, key, &serde_json::to_vec(&unsigned).expect("request serializes")])
}

impl KeyRequest {
    pub fn bonds(&self) -> Result<Vec<[u8; 32]>, WalletError> {
        if self.bonds.is_empty() || self.bonds.len() > MAX_BONDS_PER_REQUEST {
            return Err(bad(format!("request: 1 to {MAX_BONDS_PER_REQUEST} bonds")));
        }
        self.bonds.iter().map(|b| hex::decode(b).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad("request: bond"))).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAnswer {
    pub signing_public_key: String,
    pub sealed: String,
}

/// A wallet's request that the voter's weekly key of `bond` for `week` sign the claim binding
/// `message` (`z0_stake::voter_binding_message`, hex), signed by a pairing like a key request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequest {
    pub chain_id: String,
    pub week: u64,
    pub bond: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

fn sign_request_mac(key: &[u8; 32], req: &SignRequest) -> [u8; 32] {
    let unsigned = SignRequest { mac: None, ..req.clone() };
    hash(&[MAC_DOMAIN, b"sign", key, &serde_json::to_vec(&unsigned).expect("request serializes")])
}

/// The voter's answer: the key's id and its signature (hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignAnswer {
    pub key_id: String,
    pub signature: String,
}

/// A request in flight: its KEM key stays with the wallet until the answer is opened.
pub struct PendingRequest {
    pub request: KeyRequest,
    kem: RecipientKey,
}

impl PendingRequest {
    pub fn new(chain: &ChainId, week: u64, bonds: &[[u8; 32]]) -> Result<Self, WalletError> {
        let kem = RecipientKey::generate().map_err(|e| WalletError::Keys(format!("{e:?}")))?;
        Self::with_kem(chain, week, bonds, kem)
    }

    /// As [`Self::new`] with a stored KEM seed (a request written to a file).
    pub fn from_seed(chain: &ChainId, week: u64, bonds: &[[u8; 32]], seed: &[u8]) -> Result<Self, WalletError> {
        let seed: [u8; 64] = seed.try_into().map_err(|_| bad("request seed"))?;
        let kem = RecipientKey::from_backup_seed(Zeroizing::new(seed)).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
        Self::with_kem(chain, week, bonds, kem)
    }

    fn with_kem(chain: &ChainId, week: u64, bonds: &[[u8; 32]], kem: RecipientKey) -> Result<Self, WalletError> {
        if bonds.is_empty() || bonds.len() > MAX_BONDS_PER_REQUEST {
            return Err(bad(format!("1 to {MAX_BONDS_PER_REQUEST} bonds per request")));
        }
        let request = KeyRequest {
            chain_id: hex::encode(chain),
            week,
            bonds: bonds.iter().map(hex::encode).collect(),
            kem_public_key: hex::encode(kem.public_key()),
            pairing: None,
            mac: None,
        };
        Ok(Self { request, kem })
    }

    /// Sign the request with the pairing's secret, as a voter on the network requires.
    pub fn authenticate(&mut self, secret: &PairingSecret) {
        self.request.pairing = Some(hex::encode(secret.id));
        self.request.mac = None;
        self.request.mac = Some(hex::encode(request_mac(&secret.key, &self.request)));
    }

    pub fn kem_seed(&self) -> Zeroizing<[u8; 64]> {
        self.kem.export_backup_seed()
    }

    /// Open `answer` from the voter with fingerprint `voter`: (bond ref, public key) per bond.
    pub fn open(&self, chain: &ChainId, voter: &[u8; 16], answer: &KeyAnswer) -> Result<Vec<([u8; 32], Vec<u8>)>, WalletError> {
        let spk = hex::decode(&answer.signing_public_key).map_err(|_| bad("answer: signing key"))?;
        if &fingerprint(&spk) != voter {
            return Err(WalletError::Refused("the answer is not from the paired voter".into()));
        }
        let sealed = SealedNote::from_bytes(&hex::decode(&answer.sealed).map_err(|_| bad("answer: sealed"))?).map_err(|e| bad(format!("answer: {e:?}")))?;
        let ctx = context(chain);
        let body = self.kem.open(&ctx, &sealed).map_err(|_| WalletError::Refused("the answer does not open with this request's key".into()))?;
        let split = body.len().checked_sub(z0_crypto::AUTHORIZATION_SIGNATURE_BYTES).ok_or_else(|| bad("answer: short"))?;
        let (plain, sig) = body.split_at(split);
        z0_crypto::verify_authorization(&spk, &ctx, &signed_message(&self.request, plain), sig).map_err(|_| WalletError::Refused("the voter's signature does not verify".into()))?;
        let want = self.request.bonds()?;
        let ok = plain.len() == 12 + want.len() * (32 + VOTE_KEY_BYTES)
            && plain[..8] == self.request.week.to_be_bytes()
            && plain[8..12] == (want.len() as u32).to_be_bytes();
        if !ok {
            return Err(bad("answer: does not match the request"));
        }
        let mut out = Vec::with_capacity(want.len());
        for (i, chunk) in plain[12..].chunks(32 + VOTE_KEY_BYTES).enumerate() {
            let (b, pk) = chunk.split_at(32);
            if b != want[i] {
                return Err(bad("answer: does not match the request"));
            }
            out.push((want[i], pk.to_vec()));
        }
        Ok(out)
    }
}

/// The secret a wallet shares with a voter at pairing: an id the voter derives the key from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PairingSecret {
    pub id: [u8; 8],
    pub key: [u8; 32],
}

impl PairingSecret {
    const HEX_LEN: usize = 80;

    fn to_hex(self) -> String {
        hex::encode([&self.id[..], &self.key[..]].concat())
    }

    fn from_hex(text: &str) -> Option<Self> {
        let b = hex::decode(text).ok().filter(|_| text.len() == Self::HEX_LEN)?;
        Some(Self { id: b[..8].try_into().ok()?, key: b[8..].try_into().ok()? })
    }
}

impl std::fmt::Debug for PairingSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PairingSecret({})", hex::encode(self.id))
    }
}

/// Where a voter listens, who it is, and the pairing secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingCode {
    pub address: String,
    pub fingerprint: [u8; 16],
    pub secret: PairingSecret,
}

impl PairingCode {
    pub fn parse(code: &str) -> Result<Self, WalletError> {
        let code = code.trim();
        let rest = code.strip_prefix(CODE_PREFIX).and_then(|r| r.strip_prefix(':')).ok_or_else(|| bad("not a z0 voter pairing code"))?;
        let (rest, s) = rest.rsplit_once(':').ok_or_else(|| bad("pairing code: no secret"))?;
        let secret = PairingSecret::from_hex(s).ok_or_else(|| bad("pairing code: secret"))?;
        let (address, fp) = rest.rsplit_once(':').ok_or_else(|| bad("pairing code: no fingerprint"))?;
        let fingerprint = hex::decode(fp).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad("pairing code: fingerprint"))?;
        if address.is_empty() {
            return Err(bad("pairing code: no address"));
        }
        Ok(Self { address: address.to_string(), fingerprint, secret })
    }
}

impl std::fmt::Display for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{CODE_PREFIX}:{}:{}:{}", self.address, hex::encode(self.fingerprint), self.secret.to_hex())
    }
}

/// The pairing file a voter writes (`z0-voter pairing-file`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingFile {
    pub format: String,
    pub address: String,
    pub signing_public_key: String,
    #[serde(with = "secret_text")]
    pub secret: Zeroizing<String>,
}

impl PairingFile {
    pub const FORMAT: &'static str = "z0-voter-pairing-v1";

    /// The pairing file of the voter with key `key` for wallets that reach it at `address`.
    pub fn for_voter(key: &VoterKey, address: &str) -> Result<Self, WalletError> {
        Ok(Self { format: Self::FORMAT.into(), address: address.to_string(), signing_public_key: hex::encode(key.signing_public_key()?), secret: Zeroizing::new(key.pairing(address).to_hex()) })
    }

    pub fn code(&self) -> Result<PairingCode, WalletError> {
        if self.format != Self::FORMAT {
            return Err(bad("not a z0 voter pairing file"));
        }
        let spk = hex::decode(&self.signing_public_key).map_err(|_| bad("pairing file: key"))?;
        let secret = PairingSecret::from_hex(&self.secret).ok_or_else(|| bad("pairing file: secret"))?;
        Ok(PairingCode { address: self.address.clone(), fingerprint: fingerprint(&spk), secret })
    }

    /// Write the file readable only by its owner: it carries the pairing secret.
    pub fn write(&self, path: &Path) -> Result<(), WalletError> {
        crate::store::write_private(path, &Zeroizing::new(serde_json::to_vec_pretty(self).expect("pairing file serializes")))
    }
}

/// A voter secret the wallet made, for one voter to import (mode 0600; the voter removes it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoterSetup {
    pub format: String,
    pub chain_id: String,
    pub address: String,
    #[serde(with = "secret_text")]
    pub secret: Zeroizing<String>,
}

impl VoterSetup {
    pub const FORMAT: &'static str = "z0-voter-setup-v1";

    /// A new voter secret for `chain`, reached at `address`, and the wallet's pairing with it.
    pub fn create(chain: &ChainId, address: &str) -> Result<(Self, Pairing), WalletError> {
        if address.trim().is_empty() || !address.contains(':') {
            return Err(bad("voter address: host:port"));
        }
        let k = VoterKey::generate()?;
        let address = address.trim();
        let code = PairingCode { address: address.to_string(), fingerprint: k.fingerprint()?, secret: k.pairing(address) };
        let setup = Self { format: Self::FORMAT.into(), chain_id: hex::encode(chain), address: code.address.clone(), secret: Zeroizing::new(hex::encode(k.0.as_slice())) };
        Ok((setup, Pairing::new(&code)))
    }

    pub fn read(path: &Path) -> Result<Self, WalletError> {
        let s: Self = serde_json::from_slice(&Zeroizing::new(std::fs::read(path)?)).map_err(|e| bad(format!("voter setup file: {e}")))?;
        if s.format != Self::FORMAT {
            return Err(bad("not a z0 voter setup file"));
        }
        Ok(s)
    }

    pub fn write(&self, path: &Path) -> Result<(), WalletError> {
        crate::store::write_private(path, &Zeroizing::new(serde_json::to_vec_pretty(self).expect("setup serializes")))
    }

    /// Install the secret as the voter in `dir`, pinned to the setup's chain. A voter that
    /// already holds another secret is refused. Returns the pairing code.
    pub fn install(&self, dir: &Path) -> Result<PairingCode, WalletError> {
        let chain: ChainId = hex::decode(&self.chain_id).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad("voter setup file: chain_id"))?;
        let k = VoterKey::from_hex(&self.secret)?;
        let path = dir.join("voter.key");
        match VoterKey::open(&path) {
            Ok(old) if old.0 != k.0 => return Err(WalletError::Exists(format!("{} holds another voter key", path.display()))),
            Ok(_) => {}
            Err(_) if path.exists() => return Err(bad("voter key file")),
            Err(_) => {
                std::fs::create_dir_all(dir)?;
                k.save(&path)?;
            }
        }
        Voter::open(dir, Some(chain))?;
        Ok(PairingCode { address: self.address.clone(), fingerprint: k.fingerprint()?, secret: k.pairing(&self.address) })
    }
}

/// The wallet's side of a pairing (`<wallet>.voter`, mode 0600): the voter, and the public keys
/// it gave per (week, bond index). The file carries a MAC under a key derived from the wallet's
/// keystore key `K_s`, which the staking daemon holds as well.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    pub address: String,
    pub fingerprint: String,
    /// The pairing secret (hex).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(default)]
    pub keys: std::collections::BTreeMap<String, String>,
    /// A request written to a file, waiting for its answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingFile>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingFile {
    pub week: u64,
    /// (bond index, bond ref)
    pub bonds: Vec<(u32, String)>,
    pub kem_seed: String,
}

pub fn pairing_path(wallet: &Path) -> std::path::PathBuf {
    wallet.with_extension("voter")
}

impl Pairing {
    pub fn new(code: &PairingCode) -> Self {
        Self { address: code.address.clone(), fingerprint: hex::encode(code.fingerprint), secret: code.secret.to_hex(), ..Default::default() }
    }

    /// The pairing secret, if the pairing has one.
    pub fn secret(&self) -> Option<PairingSecret> {
        PairingSecret::from_hex(&self.secret)
    }

    /// A key request for `bonds` (refs) for `week`, signed with the pairing secret if there is one.
    pub fn request(&self, chain: &ChainId, week: u64, bonds: &[[u8; 32]]) -> Result<PendingRequest, WalletError> {
        let mut req = PendingRequest::new(chain, week, bonds)?;
        if let Some(s) = self.secret() {
            req.authenticate(&s);
        }
        Ok(req)
    }

    /// A request that the voter's key of `bond` (ref) for `week` sign the claim binding
    /// `message`, signed with the pairing secret if there is one.
    pub fn sign_request(&self, chain: &ChainId, week: u64, bond: [u8; 32], message: &Digest64) -> SignRequest {
        let mut req = SignRequest { chain_id: hex::encode(chain), week, bond: hex::encode(bond), message: hex::encode(message), pairing: None, mac: None };
        if let Some(s) = self.secret() {
            req.pairing = Some(hex::encode(s.id));
            req.mac = Some(hex::encode(sign_request_mac(&s.key, &req)));
        }
        req
    }

    /// The pairing of the wallet at `wallet`, checked under its keystore key `key`. A file that
    /// does not verify counts as no pairing.
    pub fn load(wallet: &Path, key: &[u8; 32]) -> Result<Option<Self>, WalletError> {
        let path = pairing_path(wallet);
        let bytes = match std::fs::read(&path) {
            Ok(b) => Zeroizing::new(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let p: Self = serde_json::from_slice(&bytes).map_err(|e| bad(format!("voter pairing: {e}")))?;
        if !same(p.mac.as_bytes(), hex::encode(p.mac_under(key)).as_bytes()) {
            eprintln!("z0-wallet: {} does not verify with this wallet's keys; no voter is paired", path.display());
            return Ok(None);
        }
        Ok(Some(p))
    }

    pub fn save(&self, wallet: &Path, key: &[u8; 32]) -> Result<(), WalletError> {
        let signed = Self { mac: hex::encode(self.mac_under(key)), ..self.clone() };
        crate::store::write_private(&pairing_path(wallet), &Zeroizing::new(serde_json::to_vec_pretty(&signed).expect("pairing serializes")))
    }

    fn mac_under(&self, key: &[u8; 32]) -> [u8; 32] {
        let unsigned = Self { mac: String::new(), ..self.clone() };
        let file_key = Zeroizing::new(hash(&[STORE_DOMAIN, b"key", key]));
        hash(&[STORE_DOMAIN, file_key.as_slice(), &Zeroizing::new(serde_json::to_vec(&unsigned).expect("pairing serializes"))])
    }

    pub fn voter(&self) -> Result<[u8; 16], WalletError> {
        hex::decode(&self.fingerprint).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad("voter pairing: fingerprint"))
    }

    pub fn key(&self, week: u64, bond: u32) -> Option<Vec<u8>> {
        self.keys.get(&format!("{week}:{bond}")).and_then(|k| hex::decode(k).ok())
    }

    pub fn set_key(&mut self, week: u64, bond: u32, public_key: &[u8]) {
        self.keys.insert(format!("{week}:{bond}"), hex::encode(public_key));
    }

    /// A key request for `bonds` (index, stake secret) for `week`, to carry to the voter as a
    /// file; its answer is taken by [`Self::import`].
    pub fn request_file(&mut self, chain: &ChainId, week: u64, bonds: &[(u32, [u8; 32])]) -> Result<KeyRequest, WalletError> {
        let voter = self.voter()?;
        let refs: Vec<(u32, [u8; 32])> = bonds.iter().map(|(i, k)| (*i, bond_ref(k, &voter))).collect();
        let r: Vec<[u8; 32]> = refs.iter().map(|(_, r)| *r).collect();
        let req = self.request(chain, week, &r)?;
        self.pending = Some(PendingFile { week, bonds: refs.iter().map(|(i, r)| (*i, hex::encode(r))).collect(), kem_seed: hex::encode(req.kem_seed().as_slice()) });
        Ok(req.request)
    }

    /// Take the voter's answer to the pending request file. Returns the keys taken.
    pub fn import(&mut self, chain: &ChainId, answer: &KeyAnswer) -> Result<usize, WalletError> {
        let p = self.pending.clone().ok_or_else(|| WalletError::Refused("no key request is waiting for an answer".into()))?;
        let refs: Vec<[u8; 32]> = p.bonds.iter().map(|(_, r)| hex::decode(r).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad("pending request"))).collect::<Result<_, _>>()?;
        let seed = Zeroizing::new(hex::decode(&p.kem_seed).map_err(|_| bad("pending request"))?);
        let mut req = PendingRequest::from_seed(chain, p.week, &refs, &seed)?;
        if let Some(s) = self.secret() {
            req.authenticate(&s);
        }
        let keys = req.open(chain, &self.voter()?, answer)?;
        for ((index, _), (_, pk)) in p.bonds.iter().zip(&keys) {
            self.set_key(p.week, *index, pk);
        }
        self.pending = None;
        Ok(keys.len())
    }

    /// Drop the keys of weeks before `week`.
    pub fn prune(&mut self, week: u64) {
        self.keys.retain(|k, _| k.split(':').next().and_then(|w| w.parse::<u64>().ok()).is_some_and(|w| w >= week));
    }
}

/// Ask the voter at `address` (one HTTP request).
pub fn fetch(address: &str, req: &KeyRequest) -> Result<KeyAnswer, WalletError> {
    post(address, "/keys", serde_json::to_value(req).expect("request serializes"))
}

/// Ask the voter at `address` for a claim binding signature (`POST /sign`).
pub fn fetch_signature(address: &str, req: &SignRequest) -> Result<SignAnswer, WalletError> {
    post(address, "/sign", serde_json::to_value(req).expect("request serializes"))
}

fn post<T: serde::de::DeserializeOwned>(address: &str, route: &str, body: Value) -> Result<T, WalletError> {
    let url = if address.contains("://") { format!("{address}{route}") } else { format!("http://{address}{route}") };
    let agent = ureq::AgentBuilder::new().timeout_connect(std::time::Duration::from_secs(10)).timeout(std::time::Duration::from_secs(30)).build();
    let r = agent.post(&url).send_json(body).map_err(|e| match e {
        // the voter answers a refusal with its reason
        ureq::Error::Status(code, r) => match r.into_json::<Value>().ok().and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string)) {
            Some(reason) => WalletError::Node(format!("voter: {reason}")),
            None => WalletError::Node(format!("voter: {url}: status code {code}")),
        },
        e => WalletError::Node(format!("voter: {e}")),
    })?;
    r.into_json().map_err(|e| WalletError::Node(format!("voter: {e}")))
}

/// Keys a voter gives out per pairing and week at most.
pub const MAX_KEYS_PER_WEEK: usize = 256;

#[derive(Default, Serialize, Deserialize)]
struct VoterState {
    chain_id: String,
    issued: Vec<(String, u64)>,
    /// Keys given out per (pairing id, week); requests from files without a pairing count as "".
    #[serde(default)]
    counted: Vec<(String, u64, usize)>,
}

/// The voter in its directory: `voter.key`, `voter.json` (its chain and the keys it gave out)
/// and its vote journal `votes`.
pub struct Voter {
    dir: PathBuf,
    chain: ChainId,
    key: VoterKey,
    journal: VoteJournal,
    issued: BTreeSet<([u8; 32], u64)>,
    counted: std::collections::BTreeMap<(String, u64), usize>,
}

impl Voter {
    /// Open the voter in `dir` for `chain`; the first open pins the chain.
    pub fn open(dir: &Path, chain: Option<ChainId>) -> Result<Self, WalletError> {
        let key = VoterKey::open(&dir.join("voter.key"))?;
        let state: VoterState = match std::fs::read(dir.join("voter.json")) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| bad(format!("voter.json: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => VoterState::default(),
            Err(e) => return Err(e.into()),
        };
        let pinned: Option<ChainId> = match state.chain_id.as_str() {
            "" => None,
            c => Some(hex::decode(c).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad("voter.json: chain_id"))?),
        };
        let chain = match (pinned, chain) {
            (Some(p), Some(c)) if p != c => return Err(WalletError::WrongChain { wallet: hex::encode(p), node: hex::encode(c) }),
            (Some(p), _) | (None, Some(p)) => p,
            (None, None) => return Err(WalletError::Refused("run the voter against its node once first".into())),
        };
        let issued = state
            .issued
            .iter()
            .map(|(b, w)| hex::decode(b).ok().and_then(|v| v.try_into().ok()).map(|b| (b, *w)).ok_or_else(|| bad("voter.json: issued")))
            .collect::<Result<_, _>>()?;
        let counted = state.counted.iter().map(|(p, w, n)| ((p.clone(), *w), *n)).collect();
        let journal = VoteJournal::open_or_create(&dir.join("votes"), chain)?;
        let v = Self { dir: dir.to_path_buf(), chain, key, journal, issued, counted };
        v.save()?;
        Ok(v)
    }

    pub fn chain(&self) -> ChainId {
        self.chain
    }

    pub fn key(&self) -> &VoterKey {
        &self.key
    }

    fn save(&self) -> Result<(), WalletError> {
        let state = VoterState {
            chain_id: hex::encode(self.chain),
            issued: self.issued.iter().map(|(b, w)| (hex::encode(b), *w)).collect(),
            counted: self.counted.iter().map(|((p, w), n)| (p.clone(), *w, *n)).collect(),
        };
        crate::store::write_private(&self.dir.join("voter.json"), &serde_json::to_vec_pretty(&state).expect("state serializes"))
    }

    /// Answer a key request carried by hand (a file); `next_week` (the week now registering),
    /// when known, bounds the weeks asked for. A request signed by a pairing counts for it.
    pub fn answer(&mut self, req: &KeyRequest, next_week: Option<u64>) -> Result<KeyAnswer, WalletError> {
        let pairing = self.key.pairing_of(req).map(hex::encode).unwrap_or_default();
        self.answer_for(&pairing, req, next_week)
    }

    /// Answer a key request that came over the network: only one signed by a pairing.
    pub fn answer_paired(&mut self, req: &KeyRequest, next_week: Option<u64>) -> Result<KeyAnswer, WalletError> {
        let Some(id) = self.key.pairing_of(req) else {
            return Err(WalletError::Refused("the request is not signed with a pairing of this voter; pair the wallet again with the voter's current code".into()));
        };
        self.answer_for(&hex::encode(id), req, next_week)
    }

    /// Sign a claim binding with the weekly key this voter gave out for the request's bond and
    /// week: only for a request signed by a pairing, and only for a key it has given out.
    pub fn sign_paired(&self, req: &SignRequest) -> Result<SignAnswer, WalletError> {
        if self.key.pairing_of_sign(req).is_none() {
            return Err(WalletError::Refused("the request is not signed with a pairing of this voter; pair the wallet again with the voter's current code".into()));
        }
        if req.chain_id != hex::encode(self.chain) {
            return Err(bad("the request is for another chain"));
        }
        let bond: [u8; 32] = hex::decode(&req.bond).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| bad("request: bond"))?;
        let message: Digest64 = hex::decode(&req.message).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| bad("request: message"))?;
        if !self.issued.contains(&(bond, req.week)) {
            return Err(WalletError::Refused(format!("this voter gave out no key of that bond for week {}", req.week)));
        }
        self.key.sign_binding(&self.chain, &bond, req.week, &message)
    }

    fn answer_for(&mut self, pairing: &str, req: &KeyRequest, next_week: Option<u64>) -> Result<KeyAnswer, WalletError> {
        if let Some(n) = next_week {
            if req.week.saturating_add(1) < n || req.week > n.saturating_add(1) {
                return Err(WalletError::Refused(format!("week {} is not open (next: {n})", req.week)));
            }
        }
        let bonds = req.bonds()?;
        let new: Vec<([u8; 32], u64)> = bonds.iter().map(|b| (*b, req.week)).filter(|k| !self.issued.contains(k)).collect();
        let slot = (pairing.to_string(), req.week);
        let used = self.counted.get(&slot).copied().unwrap_or(0);
        if used + new.len() > MAX_KEYS_PER_WEEK {
            return Err(WalletError::Refused("too many keys for this week".into()));
        }
        let a = self.key.answer(&self.chain, req)?;
        if !new.is_empty() {
            self.counted.insert(slot, used + new.len());
            self.issued.extend(new);
            self.save()?;
        }
        Ok(a)
    }

    /// Vote on the node's current target with every key given out for its week. Returns
    /// (key, status) for the keys that are registered.
    pub fn step(&mut self, rpc: &mut dyn NodeRpc) -> Result<Vec<(String, String)>, WalletError> {
        if rpc.third_party() {
            return Err(WalletError::Refused("a voter needs its own node".into()));
        }
        let t = rpc.call("getvotetarget", json!({}))?;
        if t.is_null() {
            return Ok(vec![]);
        }
        let badt = || bad("node response: vote target");
        let link = VoteLink::from_bytes(&hex::decode(t.get("link_hex").and_then(Value::as_str).ok_or_else(badt)?).map_err(|_| badt())?).ok_or_else(badt)?;
        if let Some(f) = rpc.call("getfinality", json!({}))?.get("final_slot").and_then(Value::as_u64) {
            self.journal.prune_final(f.min(link.source_slot))?;
        }
        let floor = self.journal.floor().unwrap_or(0);
        let keys = rpc.call("getvotekeys", json!({"period": link.period}))?;
        let Some(week) = keys.get("week").and_then(Value::as_u64) else { return Ok(vec![]) };
        let keys = keys.get("keys").and_then(Value::as_array).cloned().unwrap_or_default();
        let mine: Vec<[u8; 32]> = self.issued.iter().filter(|(_, w)| *w == week).map(|(b, _)| *b).collect();
        let mut out = vec![];
        for b in mine {
            let seed = self.key.session_seed(&self.chain, &b, week);
            if let Some(status) = vote_with_seed(&mut self.journal, &self.chain, rpc, &link, floor, &keys, &seed, &b)? {
                out.push((hex::encode(&b[..4]), status));
            }
        }
        let before = self.issued.len() + self.counted.len();
        self.issued.retain(|(_, w)| still_signs(*w, week));
        self.counted.retain(|(_, w), _| still_signs(*w, week));
        if self.issued.len() + self.counted.len() != before {
            self.save()?;
        }
        Ok(out)
    }
}

/// Whether the keys of week `w` are kept in week `now`: the claim window is a week long and a
/// claim names a key of the epoch before, so a late claim early in week `now` can still need a
/// key of the week before last.
fn still_signs(w: u64, now: u64) -> bool {
    w.saturating_add(2) >= now
}

const MAX_REQUEST_BYTES: u64 = 64 * 1024;
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// Time a client has to send its whole request.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Requests read or answered at once; a connection beyond them is answered 503 at once.
const MAX_CONNECTIONS: usize = 8;

type Refusal = (u16, String);

/// Answer `POST /keys` on `listen` from a thread of its own, each request on a thread of its
/// own; `next_week` is the week the node registers now (0 until known). Returns the address it
/// listens on.
pub fn serve(listen: &str, voter: Arc<Mutex<Voter>>, next_week: Arc<AtomicU64>) -> Result<String, WalletError> {
    let listener = TcpListener::bind(listen).map_err(|e| WalletError::Refused(format!("listen on {listen}: {e}")))?;
    let at = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| listen.to_string());
    let open = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("z0-voter-keys".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                };
                let slot = Slot::take(&open);
                if slot.is_none() {
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    respond(&mut stream, 503, &json!({"error": "busy"}));
                    continue;
                }
                let (voter, next_week) = (voter.clone(), next_week.clone());
                let _ = std::thread::Builder::new().name("z0-voter-request".into()).spawn(move || {
                    let _slot = slot;
                    answer_connection(stream, &voter, &next_week);
                });
            }
        })
        .map_err(|e| bad(format!("key server thread: {e}")))?;
    Ok(at)
}

/// One of the [`MAX_CONNECTIONS`], given back when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(open: &Arc<AtomicUsize>) -> Option<Self> {
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(open.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn answer_connection(mut stream: TcpStream, voter: &Mutex<Voter>, next_week: &AtomicU64) {
    let _ = stream.set_write_timeout(Some(REQUEST_DEADLINE));
    let r = read_request(&mut stream, Instant::now() + REQUEST_DEADLINE).and_then(|(route, body)| {
        if route == "/sign" {
            let k = serde_json::from_slice::<SignRequest>(&body).map_err(|e| (400, format!("request: {e}")))?;
            let a = voter.lock().unwrap_or_else(|e| e.into_inner()).sign_paired(&k).map_err(|e| (400, e.to_string()))?;
            return Ok(serde_json::to_value(&a).expect("answer serializes"));
        }
        let k = serde_json::from_slice::<KeyRequest>(&body).map_err(|e| (400, format!("request: {e}")))?;
        match Some(next_week.load(Ordering::Relaxed)).filter(|w| *w > 0) {
            None => Err((503, "the voter's node has no weekly keys open".to_string())),
            n => voter.lock().unwrap_or_else(|e| e.into_inner()).answer_paired(&k, n).map(|a| serde_json::to_value(&a).expect("answer serializes")).map_err(|e| (400, e.to_string())),
        }
    });
    match r {
        Ok(a) => respond(&mut stream, 200, &a),
        Err((code, m)) => respond(&mut stream, code, &json!({"error": m})),
    }
}

fn respond(stream: &mut TcpStream, code: u16, body: &Value) {
    let body = body.to_string();
    let reason = match code {
        200 => "OK",
        404 => "Not Found",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    let head = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(head.as_bytes()).and_then(|_| stream.write_all(body.as_bytes()));
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

/// The route and body of a `POST /keys` or `POST /sign` on `stream`, all of it sent by
/// `deadline`. A body over [`MAX_REQUEST_BYTES`] is refused by its length, before it is read.
fn read_request(stream: &mut TcpStream, deadline: Instant) -> Result<(String, Vec<u8>), Refusal> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err((431, "request head too large".into()));
        }
        let n = read_some(stream, &mut chunk, deadline)?;
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| (400, "bad request".to_string()))?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let route = match (first.next(), first.next()) {
        (Some("POST"), Some(r @ ("/keys" | "/sign"))) => r.to_string(),
        _ => return Err((404, "not found".into())),
    };
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        if name.trim().eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<u64>().map_err(|_| (400, "bad Content-Length".to_string()))?);
        } else if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            return Err((411, "Content-Length required".into()));
        }
    }
    let length = length.ok_or((411, "Content-Length required".to_string()))?;
    if length > MAX_REQUEST_BYTES {
        return Err((413, "request too large".into()));
    }
    let mut body = buf.split_off(end + 4);
    while (body.len() as u64) < length {
        let n = read_some(stream, &mut chunk, deadline)?;
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length as usize);
    Ok((route, body))
}

fn read_some(stream: &mut TcpStream, chunk: &mut [u8], deadline: Instant) -> Result<usize, Refusal> {
    let timed_out = || (408, "request not sent in time".to_string());
    let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(timed_out)?;
    stream.set_read_timeout(Some(left)).map_err(|e| (400, e.to_string()))?;
    match stream.read(chunk) {
        Ok(0) => Err((400, "request cut short".into())),
        Ok(n) => Ok(n),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Err(timed_out()),
        Err(e) => Err((400, e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_opens_only_for_its_request_and_voter() {
        let dir = std::env::temp_dir().join(format!("z0-voter-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v = VoterKey::create(&dir.join("voter.key")).unwrap();
        let chain = [7u8; 32];
        let fp = v.fingerprint().unwrap();
        let bonds = [[1u8; 32], [2u8; 32]];
        let p = PendingRequest::new(&chain, 9, &bonds).unwrap();
        let a = v.answer(&chain, &p.request).unwrap();
        let keys = p.open(&chain, &fp, &a).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].1, VoteSigner::from_seed(&v.session_seed(&chain, &bonds[0], 9)).public_key());
        assert_ne!(keys[0].1, keys[1].1);

        // another voter, another request, another chain
        let w = VoterKey::create(&dir.join("other.key")).unwrap();
        assert!(p.open(&chain, &fp, &w.answer(&chain, &p.request).unwrap()).is_err());
        let q = PendingRequest::new(&chain, 9, &bonds).unwrap();
        assert!(q.open(&chain, &fp, &a).is_err());
        assert!(v.answer(&[8u8; 32], &p.request).is_err());

        // a request written to a file opens its answer later
        let seed = p.kem_seed();
        let again = PendingRequest::from_seed(&chain, 9, &bonds, seed.as_slice()).unwrap();
        assert_eq!(again.request, p.request);
        assert_eq!(again.open(&chain, &fp, &a).unwrap(), keys);

        let code = PairingCode { address: "203.0.113.7:39771".into(), fingerprint: fp, secret: v.pairing("203.0.113.7:39771") };
        assert_eq!(PairingCode::parse(&code.to_string()).unwrap(), code);
        assert!(PairingCode::parse(&format!("z0v1:203.0.113.7:39771:{}", hex::encode(fp))).is_err(), "no secret");
        assert!(PairingCode::parse("z0v1:host").is_err());
        assert!(PendingRequest::new(&chain, 9, &[[0u8; 32]; MAX_BONDS_PER_REQUEST + 1]).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_setup_installs_once_and_pairs_the_wallet() {
        let chain = [7u8; 32];
        let dir = std::env::temp_dir().join(format!("z0-voter-setup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (setup, pairing) = VoterSetup::create(&chain, "203.0.113.5:39771").unwrap();
        let file = dir.join("setup.json");
        std::fs::create_dir_all(&dir).unwrap();
        setup.write(&file).unwrap();
        let code = VoterSetup::read(&file).unwrap().install(&dir.join("v")).unwrap();
        assert_eq!(hex::encode(code.fingerprint), pairing.fingerprint);
        assert_eq!(code.address, pairing.address);
        assert!(setup.install(&dir.join("v")).is_ok());
        let (other, _) = VoterSetup::create(&chain, "203.0.113.5:39771").unwrap();
        assert!(matches!(other.install(&dir.join("v")), Err(WalletError::Exists(_))));
        let (wrong, _) = VoterSetup::create(&[8u8; 32], "203.0.113.5:39771").unwrap();
        assert!(wrong.install(&dir.join("w")).is_ok());
        assert!(VoterSetup { chain_id: hex::encode([7u8; 32]), ..wrong }.install(&dir.join("w")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_voter_on_the_network_answers_only_its_pairings_and_counts_keys_per_pairing() {
        let dir = std::env::temp_dir().join(format!("z0-voter-paired-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let chain = [5u8; 32];
        let key = VoterKey::create(&dir.join("voter.key")).unwrap();
        let (home, away) = (key.pairing("127.0.0.1:39771"), key.pairing("203.0.113.5:39771"));
        assert_ne!(home, away);
        let mut v = Voter::open(&dir, Some(chain)).unwrap();
        let fp = v.key().fingerprint().unwrap();
        let request = |n: u32, secret: Option<&PairingSecret>| {
            let bonds: Vec<[u8; 32]> = (0..MAX_BONDS_PER_REQUEST as u32).map(|i| hash(&[&n.to_be_bytes(), &i.to_be_bytes()])).collect();
            let mut p = PendingRequest::new(&chain, 4, &bonds).unwrap();
            if let Some(s) = secret {
                p.authenticate(s);
            }
            p
        };
        // Unsigned, signed with another voter's secret, or altered after signing: refused.
        assert!(v.answer_paired(&request(0, None).request, Some(4)).is_err());
        let stranger = VoterKey::generate().unwrap().pairing("127.0.0.1:39771");
        assert!(v.answer_paired(&request(0, Some(&stranger)).request, Some(4)).is_err());
        let mut altered = request(0, Some(&home)).request;
        altered.week = 5;
        assert!(v.answer_paired(&altered, Some(4)).is_err());
        // A signed request for a week that is not open, the last one included.
        for week in [0, 6, u64::MAX] {
            let mut far = PendingRequest::new(&chain, week, &[[9u8; 32]]).unwrap();
            far.authenticate(&home);
            let refused = v.answer_paired(&far.request, Some(4)).unwrap_err();
            assert!(refused.to_string().contains("is not open"), "{refused}");
        }
        assert!(v.answer_paired(&request(0, Some(&home)).request, Some(u64::MAX)).is_err());
        // A signed request opens as before.
        let p = request(0, Some(&home));
        assert_eq!(p.open(&chain, &fp, &v.answer_paired(&p.request, Some(4)).unwrap()).unwrap().len(), MAX_BONDS_PER_REQUEST);
        // One pairing that uses up its keys for the week leaves the other's untouched.
        for n in 1..(MAX_KEYS_PER_WEEK / MAX_BONDS_PER_REQUEST) as u32 {
            v.answer_paired(&request(n, Some(&home)).request, Some(4)).unwrap();
        }
        let refused = v.answer_paired(&request(999, Some(&home)).request, Some(4)).unwrap_err();
        assert!(refused.to_string().contains("too many keys"), "{refused}");
        v.answer_paired(&request(1000, Some(&away)).request, Some(4)).unwrap();
        // The counts survive a restart.
        drop(v);
        let mut v = Voter::open(&dir, Some(chain)).unwrap();
        assert!(v.answer_paired(&request(999, Some(&home)).request, Some(4)).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_pairing_file_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("z0-voter-pairing-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = VoterKey::create(&dir.join("voter.key")).unwrap();
        let file = PairingFile::for_voter(&key, "203.0.113.5:39771").unwrap();
        let out = dir.join("pairing.json");
        file.write(&out).unwrap();
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
        let read: PairingFile = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(read.code().unwrap().secret, key.pairing("203.0.113.5:39771"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn keys_are_kept_while_a_late_claim_can_name_them() {
        let weekly = z0_ledger::finality::WEEK_EPOCHS;
        for now in 20..60u64 {
            // the oldest epoch whose claim is still open, paid for the votes of the one before
            let oldest = (now - z0_core::LONG_CLAIM_WINDOW_EPOCHS - 1) / weekly;
            assert!(still_signs(oldest, now / weekly), "epoch {now}");
        }
        assert!(still_signs(3, 5) && !still_signs(2, 5));
    }

    #[test]
    fn a_paired_wallet_gets_a_claim_binding_signed_by_the_key_the_voter_gave_out() {
        let dir = std::env::temp_dir().join(format!("z0-voter-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let chain = [9u8; 32];
        VoterKey::create(&dir.join("voter.key")).unwrap();
        let voter = Arc::new(Mutex::new(Voter::open(&dir, Some(chain)).unwrap()));
        let (fp, secret) = {
            let v = voter.lock().unwrap();
            (v.key().fingerprint().unwrap(), v.key().pairing("127.0.0.1:39772"))
        };
        let at = serve("127.0.0.1:0", voter.clone(), Arc::new(AtomicU64::new(5))).unwrap();
        let bond = [0x5A; 32];
        let mut p = PendingRequest::new(&chain, 5, &[bond]).unwrap();
        p.authenticate(&secret);
        let keys = p.open(&chain, &fp, &fetch(&at, &p.request).unwrap()).unwrap();
        let public_key = keys[0].1.clone();
        let pairing = Pairing { secret: secret.to_hex(), address: at.clone(), fingerprint: hex::encode(fp), ..Default::default() };
        let message = z0_stake::voter_binding_message(&chain, 23, &[0x11; 64], &key_id(&public_key));

        let a = fetch_signature(&at, &pairing.sign_request(&chain, 5, bond, &message)).unwrap();
        assert_eq!(a.key_id, hex::encode(key_id(&public_key)));
        let sig = hex::decode(&a.signature).unwrap();
        assert!(z0_ledger::finality::verify_binding(&public_key, &message, &sig));
        assert!(!z0_ledger::finality::verify_binding(&public_key, &[0x12; 64], &sig), "another message");

        // A bond the voter gave no key for, another week, and a request without the pairing.
        let e = fetch_signature(&at, &pairing.sign_request(&chain, 5, [0x5B; 32], &message)).unwrap_err();
        assert!(e.to_string().contains("no key of that bond"), "{e}");
        let e = fetch_signature(&at, &pairing.sign_request(&chain, 6, bond, &message)).unwrap_err();
        assert!(e.to_string().contains("no key of that bond"), "{e}");
        let unsigned = Pairing { address: at.clone(), fingerprint: hex::encode(fp), ..Default::default() };
        let e = fetch_signature(&at, &unsigned.sign_request(&chain, 5, bond, &message)).unwrap_err();
        assert!(e.to_string().contains("not signed with a pairing"), "{e}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The status code of the answer on `s`.
    fn status(s: &mut TcpStream) -> u16 {
        s.set_read_timeout(Some(REQUEST_DEADLINE + Duration::from_secs(5))).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
    }

    #[test]
    fn a_stalled_or_oversized_request_does_not_hold_up_the_key_server() {
        let dir = std::env::temp_dir().join(format!("z0-voter-stall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let chain = [6u8; 32];
        VoterKey::create(&dir.join("voter.key")).unwrap();
        let voter = Arc::new(Mutex::new(Voter::open(&dir, Some(chain)).unwrap()));
        let (fp, secret) = {
            let v = voter.lock().unwrap();
            (v.key().fingerprint().unwrap(), v.key().pairing("127.0.0.1:39771"))
        };
        let at = serve("127.0.0.1:0", voter, Arc::new(AtomicU64::new(4))).unwrap();
        let ask = |n: u8| {
            let mut p = PendingRequest::new(&chain, 4, &[[n; 32]]).unwrap();
            p.authenticate(&secret);
            let answer = fetch(&at, &p.request).unwrap();
            assert_eq!(p.open(&chain, &fp, &answer).unwrap().len(), 1);
        };

        // A body that never comes, and a head that never ends.
        let mut stalled = TcpStream::connect(&at).unwrap();
        stalled.write_all(b"POST /keys HTTP/1.1\r\nContent-Length: 900\r\n\r\n{\"week\"").unwrap();
        let mut trickled = TcpStream::connect(&at).unwrap();
        trickled.write_all(b"POST /keys HTTP/1.1\r\nHost: x").unwrap();
        let start = Instant::now();
        ask(1);
        assert!(start.elapsed() < Duration::from_secs(5));

        // A body over the limit is refused by its length, without being read.
        let mut large = TcpStream::connect(&at).unwrap();
        large.write_all(format!("POST /keys HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_REQUEST_BYTES + 1).as_bytes()).unwrap();
        assert_eq!(status(&mut large), 413);

        // Past the deadline the stalled requests are cut off.
        assert_eq!(status(&mut stalled), 408);
        assert_eq!(status(&mut trickled), 408);
        assert!(start.elapsed() < REQUEST_DEADLINE + Duration::from_secs(5));

        // Connections beyond the limit are turned away at once, and served once one is free.
        let held: Vec<TcpStream> = (0..MAX_CONNECTIONS).map(|_| TcpStream::connect(&at).unwrap()).collect();
        std::thread::sleep(Duration::from_millis(300));
        let mut extra = TcpStream::connect(&at).unwrap();
        assert_eq!(status(&mut extra), 503);
        drop(held);
        std::thread::sleep(Duration::from_millis(300));
        ask(2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_pairing_file_changed_without_the_wallet_keys_counts_as_no_pairing() {
        let dir = std::env::temp_dir().join(format!("z0-voter-pairing-mac-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("w.json");
        let (key, other) = ([5u8; 32], [6u8; 32]);
        let v = VoterKey::generate().unwrap();
        let code = PairingCode { address: "203.0.113.5:39771".into(), fingerprint: v.fingerprint().unwrap(), secret: v.pairing("203.0.113.5:39771") };
        let mut p = Pairing::new(&code);
        p.set_key(3, 0, &[9; 8]);
        p.save(&wallet, &key).unwrap();
        assert_eq!(Pairing::load(&wallet, &key).unwrap().unwrap().key(3, 0), Some(vec![9; 8]));
        assert_eq!(Pairing::load(&wallet, &other).unwrap(), None, "another wallet's keys");

        // Another voter put in its place: the file no longer verifies.
        let text = std::fs::read_to_string(pairing_path(&wallet)).unwrap();
        std::fs::write(pairing_path(&wallet), text.replace("203.0.113.5:39771", "198.51.100.9:39771")).unwrap();
        assert_eq!(Pairing::load(&wallet, &key).unwrap(), None);
        let mut tampered: Value = serde_json::from_str(&text).unwrap();
        tampered["fingerprint"] = json!(hex::encode([1u8; 16]));
        std::fs::write(pairing_path(&wallet), serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert_eq!(Pairing::load(&wallet, &key).unwrap(), None);

        // A file without a MAC is no pairing either, and stays as it is.
        let mut bare: Value = serde_json::from_str(&text).unwrap();
        bare.as_object_mut().unwrap().remove("mac");
        let bare = serde_json::to_vec(&bare).unwrap();
        std::fs::write(pairing_path(&wallet), &bare).unwrap();
        assert_eq!(Pairing::load(&wallet, &key).unwrap(), None);
        assert_eq!(std::fs::read(pairing_path(&wallet)).unwrap(), bare);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn voter_secrets_keep_their_file_format() {
        let v = VoterKey::generate().unwrap();
        let file = PairingFile::for_voter(&v, "203.0.113.5:39771").unwrap();
        let text: Value = serde_json::to_value(&file).unwrap();
        assert_eq!(text["secret"].as_str(), Some(v.pairing("203.0.113.5:39771").to_hex().as_str()));
        assert_eq!(serde_json::from_value::<PairingFile>(text).unwrap(), file);
        assert!(serde_json::from_str::<PairingFile>(r#"{"format":"z0-voter-pairing-v1","address":"a:1","signing_public_key":""}"#).is_err());
        let (setup, _) = VoterSetup::create(&[7u8; 32], "203.0.113.5:39771").unwrap();
        let text = serde_json::to_value(&setup).unwrap();
        assert_eq!(text["secret"].as_str().map(str::len), Some(64));
        assert_eq!(serde_json::from_value::<VoterSetup>(text).unwrap(), setup);
    }

    #[test]
    fn four_bonds_fit_one_answer() {
        let dir = std::env::temp_dir().join(format!("z0-voter-four-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v = VoterKey::create(&dir.join("voter.key")).unwrap();
        let chain = [3u8; 32];
        let bonds: Vec<[u8; 32]> = (0..MAX_BONDS_PER_REQUEST as u8).map(|i| [i; 32]).collect();
        let p = PendingRequest::new(&chain, 1, &bonds).unwrap();
        let a = v.answer(&chain, &p.request).unwrap();
        assert_eq!(p.open(&chain, &v.fingerprint().unwrap(), &a).unwrap().len(), MAX_BONDS_PER_REQUEST);
        std::fs::remove_dir_all(&dir).ok();
    }
}
