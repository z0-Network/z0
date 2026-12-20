//! Weekly keys held by a separate voter (`z0-voter`).
//!
//! The voter makes the session keys itself, from a secret that never leaves it, one per bond
//! and week. The wallet asks it for next week's public keys and proves their registrations; it
//! never learns the private keys, and the voter never sees a bond secret. A voter that goes
//! offline only loses votes.
//!
//! Pairing is a code (`z0v1:<host:port>:<fingerprint>`) or a pairing file. Each key request
//! carries a fresh ML-KEM-1024 key of the wallet; the answer is sealed to it and signed with the
//! voter's ML-DSA-87 identity, whose fingerprint the pairing names. The same request and answer
//! also travel as files when the wallet cannot reach the voter.
//!
//! The wallet can also make the voter's secret itself and hand it over once as a setup file
//! (`z0-voter import`, `z0d --voter-setup`); it keeps only the pairing.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use z0_crypto::{AuthorizationKey, Context, RecipientKey, SealedNote};
use z0_ledger::finality::{VoteLink, VoteSigner};
use z0_relation::ChainId;
use zeroize::Zeroizing;

use crate::node::NodeRpc;
use crate::vote_duty::{vote_with_seed, VoteJournal};
use crate::WalletError;

const SIGN_DOMAIN: &[u8] = b"z0.voter.identity.v1";
const SESSION_DOMAIN: &[u8] = b"z0.voter.week-session.v1";
const REF_DOMAIN: &[u8] = b"z0.voter.bond-ref.v1";
const CONTEXT_DOMAIN: &[u8] = b"z0.voter.keys.v1";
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

    pub fn session_seed(&self, chain: &ChainId, bond: &[u8; 32], week: u64) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hash(&[SESSION_DOMAIN, self.0.as_slice(), chain, bond, &week.to_be_bytes()]))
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
        let request = KeyRequest { chain_id: hex::encode(chain), week, bonds: bonds.iter().map(hex::encode).collect(), kem_public_key: hex::encode(kem.public_key()) };
        Ok(Self { request, kem })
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

/// Where a voter listens and who it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingCode {
    pub address: String,
    pub fingerprint: [u8; 16],
}

impl PairingCode {
    pub fn parse(code: &str) -> Result<Self, WalletError> {
        let code = code.trim();
        let rest = code.strip_prefix(CODE_PREFIX).and_then(|r| r.strip_prefix(':')).ok_or_else(|| bad("not a z0 voter pairing code"))?;
        let (address, fp) = rest.rsplit_once(':').ok_or_else(|| bad("pairing code: no fingerprint"))?;
        let fingerprint = hex::decode(fp).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad("pairing code: fingerprint"))?;
        if address.is_empty() {
            return Err(bad("pairing code: no address"));
        }
        Ok(Self { address: address.to_string(), fingerprint })
    }
}

impl std::fmt::Display for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{CODE_PREFIX}:{}:{}", self.address, hex::encode(self.fingerprint))
    }
}

/// The pairing file a voter writes (`z0-voter pairing-file`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingFile {
    pub format: String,
    pub address: String,
    pub signing_public_key: String,
}

impl PairingFile {
    pub const FORMAT: &'static str = "z0-voter-pairing-v1";

    pub fn code(&self) -> Result<PairingCode, WalletError> {
        if self.format != Self::FORMAT {
            return Err(bad("not a z0 voter pairing file"));
        }
        let spk = hex::decode(&self.signing_public_key).map_err(|_| bad("pairing file: key"))?;
        Ok(PairingCode { address: self.address.clone(), fingerprint: fingerprint(&spk) })
    }
}

/// A voter secret the wallet made, for one voter to import (mode 0600; the voter removes it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoterSetup {
    pub format: String,
    pub chain_id: String,
    pub address: String,
    pub secret: String,
}

impl VoterSetup {
    pub const FORMAT: &'static str = "z0-voter-setup-v1";

    /// A new voter secret for `chain`, reached at `address`, and the wallet's pairing with it.
    pub fn create(chain: &ChainId, address: &str) -> Result<(Self, Pairing), WalletError> {
        if address.trim().is_empty() || !address.contains(':') {
            return Err(bad("voter address: host:port"));
        }
        let k = VoterKey::generate()?;
        let code = PairingCode { address: address.trim().to_string(), fingerprint: k.fingerprint()? };
        let setup = Self { format: Self::FORMAT.into(), chain_id: hex::encode(chain), address: code.address.clone(), secret: hex::encode(k.0.as_slice()) };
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
        Ok(PairingCode { address: self.address.clone(), fingerprint: k.fingerprint()? })
    }
}

/// The wallet's side of a pairing (`<wallet>.voter`, mode 0600): the voter, and the public keys
/// it gave per (week, bond index).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    pub address: String,
    pub fingerprint: String,
    #[serde(default)]
    pub keys: std::collections::BTreeMap<String, String>,
    /// A request written to a file, waiting for its answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingFile>,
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
        Self { address: code.address.clone(), fingerprint: hex::encode(code.fingerprint), ..Default::default() }
    }

    pub fn load(wallet: &Path) -> Result<Option<Self>, WalletError> {
        match std::fs::read(pairing_path(wallet)) {
            Ok(b) => Ok(Some(serde_json::from_slice(&b).map_err(|e| bad(format!("voter pairing: {e}")))?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, wallet: &Path) -> Result<(), WalletError> {
        crate::store::write_private(&pairing_path(wallet), &serde_json::to_vec_pretty(self).expect("pairing serializes"))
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
        let req = PendingRequest::new(chain, week, &r)?;
        self.pending = Some(PendingFile { week, bonds: refs.iter().map(|(i, r)| (*i, hex::encode(r))).collect(), kem_seed: hex::encode(req.kem_seed().as_slice()) });
        Ok(req.request)
    }

    /// Take the voter's answer to the pending request file. Returns the keys taken.
    pub fn import(&mut self, chain: &ChainId, answer: &KeyAnswer) -> Result<usize, WalletError> {
        let p = self.pending.clone().ok_or_else(|| WalletError::Refused("no key request is waiting for an answer".into()))?;
        let refs: Vec<[u8; 32]> = p.bonds.iter().map(|(_, r)| hex::decode(r).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| bad("pending request"))).collect::<Result<_, _>>()?;
        let seed = Zeroizing::new(hex::decode(&p.kem_seed).map_err(|_| bad("pending request"))?);
        let req = PendingRequest::from_seed(chain, p.week, &refs, &seed)?;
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
    let url = if address.contains("://") { format!("{address}/keys") } else { format!("http://{address}/keys") };
    let agent = ureq::AgentBuilder::new().timeout_connect(std::time::Duration::from_secs(10)).timeout(std::time::Duration::from_secs(30)).build();
    let r = agent.post(&url).send_json(serde_json::to_value(req).expect("request serializes")).map_err(|e| WalletError::Node(format!("voter: {e}")))?;
    r.into_json().map_err(|e| WalletError::Node(format!("voter: {e}")))
}

/// Keys a voter gives out per week at most: it answers anyone who can reach it.
pub const MAX_KEYS_PER_WEEK: usize = 256;

#[derive(Default, Serialize, Deserialize)]
struct VoterState {
    chain_id: String,
    issued: Vec<(String, u64)>,
}

/// The voter in its directory: `voter.key`, `voter.json` (its chain and the keys it gave out)
/// and its vote journal `votes`.
pub struct Voter {
    dir: PathBuf,
    chain: ChainId,
    key: VoterKey,
    journal: VoteJournal,
    issued: BTreeSet<([u8; 32], u64)>,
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
        let journal = VoteJournal::open_or_create(&dir.join("votes"), chain)?;
        let v = Self { dir: dir.to_path_buf(), chain, key, journal, issued };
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
        let state = VoterState { chain_id: hex::encode(self.chain), issued: self.issued.iter().map(|(b, w)| (hex::encode(b), *w)).collect() };
        crate::store::write_private(&self.dir.join("voter.json"), &serde_json::to_vec_pretty(&state).expect("state serializes"))
    }

    /// Answer a key request; `next_week` (the week now registering), when known, bounds the
    /// weeks asked for.
    pub fn answer(&mut self, req: &KeyRequest, next_week: Option<u64>) -> Result<KeyAnswer, WalletError> {
        if let Some(n) = next_week {
            if req.week + 1 < n || req.week > n + 1 {
                return Err(WalletError::Refused(format!("week {} is not open (next: {n})", req.week)));
            }
        }
        let bonds = req.bonds()?;
        let new: Vec<([u8; 32], u64)> = bonds.iter().map(|b| (*b, req.week)).filter(|k| !self.issued.contains(k)).collect();
        if self.issued.iter().filter(|(_, w)| *w == req.week).count() + new.len() > MAX_KEYS_PER_WEEK {
            return Err(WalletError::Refused("too many keys for this week".into()));
        }
        let a = self.key.answer(&self.chain, req)?;
        if !new.is_empty() {
            self.issued.extend(new);
            self.save()?;
        }
        Ok(a)
    }

    /// Vote on the node's current target with every key given out for its week. Returns
    /// (key, status) for the keys that are registered.
    pub fn step(&mut self, rpc: &mut dyn NodeRpc) -> Result<Vec<(String, String)>, WalletError> {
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
        let before = self.issued.len();
        self.issued.retain(|(_, w)| *w + 1 >= week);
        if self.issued.len() != before {
            self.save()?;
        }
        Ok(out)
    }
}

const MAX_REQUEST_BYTES: u64 = 64 * 1024;

/// Answer `POST /keys` on `listen` from a thread of its own; `next_week` is the week the node
/// registers now (0 until known). Returns the address it listens on.
pub fn serve(listen: &str, voter: Arc<Mutex<Voter>>, next_week: Arc<AtomicU64>) -> Result<String, WalletError> {
    let server = tiny_http::Server::http(listen).map_err(|e| WalletError::Refused(format!("listen on {listen}: {e}")))?;
    let at = server.server_addr().to_ip().map(|a| a.to_string()).unwrap_or_else(|| listen.to_string());
    std::thread::Builder::new()
        .name("z0-voter-keys".into())
        .spawn(move || {
            for mut req in server.incoming_requests() {
                let r = if req.method() != &tiny_http::Method::Post || req.url() != "/keys" {
                    Err((404, "not found".to_string()))
                } else {
                    let mut body = Vec::new();
                    match req.as_reader().take(MAX_REQUEST_BYTES).read_to_end(&mut body) {
                        Err(e) => Err((400, e.to_string())),
                        Ok(_) => match serde_json::from_slice::<KeyRequest>(&body) {
                            Err(e) => Err((400, format!("request: {e}"))),
                            Ok(k) => match Some(next_week.load(Ordering::Relaxed)).filter(|w| *w > 0) {
                                None => Err((503, "the voter's node has no weekly keys open".to_string())),
                                n => voter.lock().unwrap().answer(&k, n).map_err(|e| (400, e.to_string())),
                            },
                        },
                    }
                };
                let (code, body) = match r {
                    Ok(a) => (200, serde_json::to_vec(&a).expect("answer serializes")),
                    Err((c, m)) => (c, serde_json::to_vec(&json!({"error": m})).expect("error serializes")),
                };
                let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("static header");
                let _ = req.respond(tiny_http::Response::from_data(body).with_status_code(code).with_header(header));
            }
        })
        .map_err(|e| bad(format!("key server thread: {e}")))?;
    Ok(at)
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

        let code = PairingCode { address: "10.0.0.2:39771".into(), fingerprint: fp };
        assert_eq!(PairingCode::parse(&code.to_string()).unwrap(), code);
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
