//! Encrypted, authenticated peer transport (protocol version 2).
//!
//! Every z0d connection runs this handshake before any `p2p::Msg` is exchanged; the binary
//! messages (`crate::wire`) then travel inside AEAD records. The version names the whole peer
//! protocol: version 1 carried JSON messages over the same handshake and records, so a node of
//! either version refuses the other at the first bytes. Design (docs/privacy.md, "Network"):
//!
//! Handshake (initiator I dials responder R; all integers big-endian):
//!
//! 1. I -> R `ClientHello`: `MAGIC`, version (u16), I's ephemeral X25519 public key (32), I's
//!    ephemeral ML-KEM-1024 encapsulation key (1568), 32 random bytes.
//! 2. R checks magic and version. On a version mismatch R answers `MAGIC`, its own version and
//!    status 1 and closes (I reports [`HandshakeError::Version`]); nothing else is said.
//!    Otherwise R -> I `ServerHello`: `MAGIC`, version, status 0, R's ephemeral X25519 public key
//!    (32), the ML-KEM-1024 ciphertext encapsulated to I's key (1568), 32 random bytes.
//! 3. Both compute the transcript hash `h = SHA3-512(frame(domain) || frame(ClientHello) ||
//!    frame(ServerHello))` and the hybrid secret from BOTH shared secrets: each direction key is
//!    `SHA3-256(frame(label) || frame(h) || frame(x25519_ss) || frame(mlkem_ss))` with label
//!    `i2r`/`r2i`. Breaking the session needs breaking X25519 AND ML-KEM-1024 (hybrid,
//!    post-quantum against a "harvest now, decrypt later" observer). An all-zero
//!    (non-contributory) X25519 result is refused.
//! 4. Identities, inside the encrypted channel (so a passive observer never sees them): R sends
//!    its long-term ML-DSA-87 public key and a signature over `frame(domain) || frame("responder")
//!    || frame(h)` (FIPS 204 context `SIGNATURE_CONTEXT`). I verifies it and checks the pin, if
//!    the operator pinned this peer; only then I sends its own key and signature over the same
//!    `h` with role "initiator". A man in the middle has to terminate two handshakes with two
//!    different transcripts, so it can only present its own identity on each side: pinned peers
//!    detect it; unpinned (trust on first use) connections are logged with the fingerprint.
//!
//! Records: `len (u32) || AES-256-GCM(key, nonce, aad = len, flag || data)`. `len` counts the
//! ciphertext with its 16-byte tag; a record carries at most [`MAX_RECORD_DATA`] bytes; flag 1
//! ends a message, flag 0 continues it, so a message of any size up to the caller's cap (1.5 GiB
//! blocks and payments) is split into records and each record is authenticated before the next
//! is read. Nonce = 4 zero bytes || a per-direction u64 record counter: a replayed, reordered or
//! dropped record fails authentication. Rekeying is implicit and deterministic: after
//! [`RekeyLimits::records`] records or [`RekeyLimits::bytes`] plaintext bytes in one direction
//! both sides replace that direction's key with `SHA3-256(frame("z0.p2p.rekey.v1") || frame(key))`
//! and restart the counter (forward secrecy within a long connection).
//!
//! Identity: a long-term ML-DSA-87 key (32-byte seed) in `<datadir>/p2p-identity`, created
//! with mode 0600. Its fingerprint is `SHA3-256(frame("z0.p2p.identity.fingerprint.v1") ||
//! frame(public key))`, shown as 64 hex characters. An identity is not a permission: any
//! identity may connect (z0 is permissionless); pinning is only an operator's check on their own
//! outbound peers.
//!
//! What it does not hide: that two IPs speak z0 (fixed hello sizes, timing), message sizes
//! (rounded up only to records), and the peer's IP address (use `--proxy` / Tor for that).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_dsa::{Keypair, MlDsa87, Signature, SigningKey, VerifyingKey};
use ml_kem::{Decapsulate, DecapsulationKey1024, EncapsulationKey1024, KeyExport, TryKeyInit};
use sha3::{Digest, Sha3_256, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

/// Peer protocol version (2: binary messages). A peer with another version is refused cleanly.
pub const PROTOCOL_VERSION: u16 = 2;
/// First bytes of every handshake. 0xFF makes the 4 bytes, read by a pre-transport z0d as a JSON
/// length prefix, larger than any message cap, so an old node refuses at once.
pub const MAGIC: [u8; 4] = [0xFF, b'z', b'0', b'P'];
/// Largest data per record.
pub const MAX_RECORD_DATA: usize = 1 << 20;
/// ML-DSA-87 public key and signature sizes.
pub const IDENTITY_KEY_BYTES: usize = 2592;
pub const IDENTITY_SIGNATURE_BYTES: usize = 4627;

const X25519_BYTES: usize = 32;
const KEM_KEY_BYTES: usize = 1568;
const KEM_CT_BYTES: usize = 1568;
const RANDOM_BYTES: usize = 32;
const TAG: usize = 16;
const CLIENT_HELLO_BYTES: usize = 6 + X25519_BYTES + KEM_KEY_BYTES + RANDOM_BYTES;
const SERVER_HELLO_BYTES: usize = 7 + X25519_BYTES + KEM_CT_BYTES + RANDOM_BYTES;
const IDENTITY_MESSAGE_BYTES: usize = IDENTITY_KEY_BYTES + IDENTITY_SIGNATURE_BYTES;

const TRANSCRIPT_DOMAIN: &[u8] = b"z0.p2p.handshake.transcript.v1";
const KEY_I2R: &[u8] = b"z0.p2p.key.initiator-to-responder.v1";
const KEY_R2I: &[u8] = b"z0.p2p.key.responder-to-initiator.v1";
const REKEY_DOMAIN: &[u8] = b"z0.p2p.rekey.v1";
const IDENTITY_DOMAIN: &[u8] = b"z0.p2p.identity.signature.v1";
const FINGERPRINT_DOMAIN: &[u8] = b"z0.p2p.identity.fingerprint.v1";
/// FIPS 204 context string of handshake signatures (separates them from every other ML-DSA use).
const SIGNATURE_CONTEXT: &[u8] = b"z0 p2p handshake v1";
const IDENTITY_FILE_HEADER: &str = "z0-p2p-identity-v1";

/// SHA3-256 of a node's identity public key.
pub type Fingerprint = [u8; 32];

fn frame(h: &mut impl Digest, field: &[u8]) {
    h.update((field.len() as u32).to_be_bytes());
    h.update(field);
}

/// The fingerprint of an ML-DSA-87 identity public key.
pub fn fingerprint(public_key: &[u8]) -> Fingerprint {
    let mut h = Sha3_256::new();
    frame(&mut h, FINGERPRINT_DOMAIN);
    frame(&mut h, public_key);
    h.finalize().into()
}

/// Parse a fingerprint written as 64 hex characters.
pub fn parse_fingerprint(s: &str) -> Result<Fingerprint, String> {
    hex::decode(s.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("peer fingerprint {s:?}: expected 64 hex characters"))
}

fn random<const N: usize>() -> std::io::Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut *b).map_err(|_| std::io::Error::other("operating system entropy unavailable"))?;
    Ok(b)
}

/// A node's long-term ML-DSA-87 identity.
pub struct Identity {
    key: SigningKey<MlDsa87>,
    seed: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({})", hex::encode(self.fingerprint()))
    }
}

impl Identity {
    /// A fresh identity (in memory only).
    pub fn generate() -> std::io::Result<Self> {
        Ok(Self::from_seed(random::<32>()?))
    }

    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let mut typed = Zeroizing::new(ml_dsa::Seed::default());
        typed.as_mut_slice().copy_from_slice(&*seed);
        let key = SigningKey::<MlDsa87>::from_seed(&typed);
        let public = key.verifying_key().encode().to_vec();
        Self { key, seed, public }
    }

    /// Load `path`, or create it (mode 0600, never overwriting) with a fresh identity.
    pub fn load_or_create(path: &Path) -> std::io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let text = Zeroizing::new(text);
                let mut lines = text.lines();
                if lines.next() != Some(IDENTITY_FILE_HEADER) {
                    return Err(std::io::Error::other(format!("{}: not a z0 p2p identity file", path.display())));
                }
                let mut seed = Zeroizing::new([0u8; 32]);
                hex::decode_to_slice(lines.next().unwrap_or("").trim(), &mut *seed)
                    .map_err(|_| std::io::Error::other(format!("{}: bad identity seed", path.display())))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(path)?.permissions().mode();
                    if mode & 0o077 != 0 {
                        eprintln!("z0d: WARNING {} is readable by others (mode {:o}); chmod 600 it", path.display(), mode & 0o777);
                    }
                }
                Ok(Self::from_seed(seed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let id = Self::generate()?;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts.open(path)?;
                let body = Zeroizing::new(format!("{IDENTITY_FILE_HEADER}\n{}\n", hex::encode(*id.seed)));
                f.write_all(body.as_bytes())?;
                f.sync_all()?;
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint(&self.public)
    }

    fn sign(&self, role: &[u8], transcript: &[u8]) -> std::io::Result<Vec<u8>> {
        let msg = identity_message(role, transcript);
        let sig = self
            .key
            .expanded_key()
            .sign_randomized(&msg, SIGNATURE_CONTEXT, &mut getrandom::SysRng)
            .map_err(|_| std::io::Error::other("operating system entropy unavailable"))?;
        Ok(sig.encode().to_vec())
    }
}

fn identity_message(role: &[u8], transcript: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(160);
    for field in [IDENTITY_DOMAIN, role, transcript] {
        m.extend_from_slice(&(field.len() as u32).to_be_bytes());
        m.extend_from_slice(field);
    }
    m
}

fn verify_identity(public_key: &[u8], role: &[u8], transcript: &[u8], signature: &[u8]) -> bool {
    let Ok(encoded) = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(public_key) else { return false };
    let key = VerifyingKey::<MlDsa87>::decode(&encoded);
    let Ok(sig) = Signature::<MlDsa87>::try_from(signature) else { return false };
    key.verify_with_context(&identity_message(role, transcript), SIGNATURE_CONTEXT, &sig)
}

/// Why a handshake failed.
#[derive(Debug)]
pub enum HandshakeError {
    Io(std::io::Error),
    /// Not a z0 transport peer (e.g. a node from before the encrypted transport).
    BadMagic,
    /// The peer speaks another transport version (refused cleanly).
    Version { ours: u16, theirs: u16 },
    /// Malformed key material or a non-contributory X25519 share.
    BadKey,
    /// The peer's identity signature does not verify over this session's transcript.
    BadSignature,
    /// The operator pinned this peer to another identity.
    PinMismatch { expected: Fingerprint, got: Fingerprint },
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "handshake i/o: {e}"),
            Self::BadMagic => write!(f, "not a z0 encrypted-transport peer (old z0d? the whole network must upgrade together)"),
            Self::Version { ours, theirs } => write!(f, "peer speaks p2p transport version {theirs}, this node {ours}; refused"),
            Self::BadKey => write!(f, "bad handshake key material"),
            Self::BadSignature => write!(f, "peer identity signature does not verify over this session"),
            Self::PinMismatch { expected, got } => {
                write!(f, "peer identity {} does not match the pinned {}", hex::encode(got), hex::encode(expected))
            }
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<std::io::Error> for HandshakeError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<HandshakeError> for std::io::Error {
    fn from(e: HandshakeError) -> Self {
        match e {
            HandshakeError::Io(e) => e,
            other => std::io::Error::new(std::io::ErrorKind::PermissionDenied, other.to_string()),
        }
    }
}

/// When a direction's key is replaced (both sides count identically).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RekeyLimits {
    pub records: u64,
    pub bytes: u64,
}

impl Default for RekeyLimits {
    fn default() -> Self {
        Self { records: 1 << 20, bytes: 1 << 30 }
    }
}

/// One direction's AEAD state.
pub struct CipherState {
    key: Zeroizing<[u8; 32]>,
    counter: u64,
    bytes: u64,
    limits: RekeyLimits,
    rekeys: u64,
}

impl CipherState {
    fn new(key: Zeroizing<[u8; 32]>, limits: RekeyLimits) -> Self {
        Self { key, counter: 0, bytes: 0, limits, rekeys: 0 }
    }

    /// How many times this direction rekeyed.
    pub fn rekeys(&self) -> u64 {
        self.rekeys
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        n
    }

    fn advance(&mut self, data: usize) {
        self.counter += 1;
        self.bytes += data as u64;
        if self.counter >= self.limits.records || self.bytes >= self.limits.bytes {
            let mut h = Sha3_256::new();
            frame(&mut h, REKEY_DOMAIN);
            frame(&mut h, &*self.key);
            let mut next = h.finalize();
            self.key.copy_from_slice(&next);
            next.as_mut_slice().zeroize();
            self.counter = 0;
            self.bytes = 0;
            self.rekeys += 1;
        }
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&*self.key).expect("32-byte key")
    }
}

/// The sending half: splits messages into records.
pub struct SecureWriter<W: Write> {
    inner: W,
    state: CipherState,
}

impl<W: Write> SecureWriter<W> {
    pub fn new(inner: W, state: CipherState) -> Self {
        Self { inner, state }
    }

    pub fn state(&self) -> &CipherState {
        &self.state
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Encrypt and send one message (any length; the reader enforces its cap).
    pub fn write_message(&mut self, msg: &[u8]) -> std::io::Result<()> {
        write_message(&mut self.inner, &mut self.state, msg)
    }
}

/// Encrypt `msg` as records under `state` and write them to `w`.
pub fn write_message<W: Write + ?Sized>(w: &mut W, state: &mut CipherState, msg: &[u8]) -> std::io::Result<()> {
    if msg.is_empty() {
        write_record(w, state, &[], true)?;
    }
    let mut chunks = msg.chunks(MAX_RECORD_DATA).peekable();
    while let Some(chunk) = chunks.next() {
        write_record(w, state, chunk, chunks.peek().is_none())?;
    }
    w.flush()
}

fn write_record<W: Write + ?Sized>(w: &mut W, state: &mut CipherState, data: &[u8], last: bool) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(data.len() + 1 + TAG);
    buf.push(u8::from(last));
    buf.extend_from_slice(data);
    let len = ((data.len() + 1 + TAG) as u32).to_be_bytes();
    state
        .cipher()
        .encrypt_in_place(&Nonce::from(state.nonce()), &len, &mut buf)
        .map_err(|_| std::io::Error::other("record encryption failed"))?;
    state.advance(data.len());
    w.write_all(&len)?;
    w.write_all(&buf)
}

/// Bytes of inbound messages being read, all connections together, and the most allowed.
static REASSEMBLING: AtomicUsize = AtomicUsize::new(0);
static REASSEMBLY_LIMIT: AtomicUsize = AtomicUsize::new(768 << 20);
/// The first bytes of every message are read outside that budget: a peer sending ordinary
/// messages is never refused because others hold large ones half sent.
pub const UNBUDGETED_BYTES: usize = 2 << 20;

/// Allow at least `bytes` of inbound messages in memory at once (never lowered).
pub fn raise_reassembly_limit(bytes: usize) {
    REASSEMBLY_LIMIT.fetch_max(bytes, Ordering::SeqCst);
}

/// One message being read: its bytes so far, and those counted in the budget.
struct Held {
    budgeted: bool,
    read: usize,
    counted: usize,
}

impl Held {
    fn take(&mut self, n: usize) -> std::io::Result<()> {
        let before = self.read.saturating_sub(UNBUDGETED_BYTES);
        self.read += n;
        let n = if self.budgeted { self.read.saturating_sub(UNBUDGETED_BYTES) - before } else { 0 };
        if n == 0 {
            return Ok(());
        }
        if REASSEMBLING.fetch_add(n, Ordering::SeqCst) + n > REASSEMBLY_LIMIT.load(Ordering::SeqCst) {
            REASSEMBLING.fetch_sub(n, Ordering::SeqCst);
            return Err(std::io::Error::new(std::io::ErrorKind::OutOfMemory, "inbound messages fill their memory budget"));
        }
        self.counted += n;
        Ok(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        REASSEMBLING.fetch_sub(self.counted, Ordering::SeqCst);
    }
}

/// Read and authenticate one message of at most `max` bytes from `r` under `state`. Any
/// tampered, replayed, reordered or truncated record is an error (drop the connection), and
/// so is a record that would take the messages being read past their memory budget.
pub fn read_message<R: Read + ?Sized>(r: &mut R, state: &mut CipherState, max: u32) -> std::io::Result<Vec<u8>> {
    read_message_budgeted(r, state, max, true)
}

/// [`read_message`]; with `budgeted` false the message is not counted in the budget (a peer
/// this node dialed: few, and chosen by this node).
pub fn read_message_budgeted<R: Read + ?Sized>(r: &mut R, state: &mut CipherState, max: u32, budgeted: bool) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut held = Held { budgeted, read: 0, counted: 0 };
    loop {
        let mut len = [0u8; 4];
        r.read_exact(&mut len)?;
        let n = u32::from_be_bytes(len) as usize;
        if !(1 + TAG..=MAX_RECORD_DATA + 1 + TAG).contains(&n) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad record length"));
        }
        held.take(n)?;
        let mut buf = vec![0u8; n];
        r.read_exact(&mut buf)?;
        state
            .cipher()
            .decrypt_in_place(&Nonce::from(state.nonce()), &len, &mut buf)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "record authentication failed"))?;
        let last = match buf[0] {
            0 => false,
            1 => true,
            _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad record flag")),
        };
        state.advance(buf.len() - 1);
        if out.len() + buf.len() - 1 > max as usize {
            return Err(std::io::Error::other("peer message too large"));
        }
        out.extend_from_slice(&buf[1..]);
        if last {
            return Ok(out);
        }
    }
}

/// The receiving half: authenticates and reassembles records.
pub struct SecureReader<R: Read> {
    inner: R,
    state: CipherState,
}

impl<R: Read> SecureReader<R> {
    pub fn new(inner: R, state: CipherState) -> Self {
        Self { inner, state }
    }

    pub fn state(&self) -> &CipherState {
        &self.state
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Read one message of at most `max` bytes (see [`read_message`]).
    pub fn read_message(&mut self, max: u32) -> std::io::Result<Vec<u8>> {
        read_message(&mut self.inner, &mut self.state, max)
    }
}

/// An established session: both direction states and the authenticated peer identity.
pub struct Session {
    pub send: CipherState,
    pub recv: CipherState,
    /// The peer's ML-DSA-87 public key.
    pub peer_key: Vec<u8>,
    pub peer: Fingerprint,
    /// SHA3-512 handshake transcript hash (unique per session).
    pub transcript: [u8; 64],
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Session(peer {})", hex::encode(self.peer))
    }
}

impl Session {
    /// Wrap one bidirectional stream (tests, simple tools).
    pub fn into_conn<S: Read + Write>(self, stream: S) -> SecureConn<S> {
        SecureConn { stream, send: self.send, recv: self.recv, peer: self.peer }
    }
}

/// Both halves over one stream.
pub struct SecureConn<S: Read + Write> {
    stream: S,
    send: CipherState,
    recv: CipherState,
    pub peer: Fingerprint,
}

impl<S: Read + Write> SecureConn<S> {
    pub fn send(&mut self, msg: &[u8]) -> std::io::Result<()> {
        write_message(&mut self.stream, &mut self.send, msg)
    }

    pub fn recv(&mut self, max: u32) -> std::io::Result<Vec<u8>> {
        read_message(&mut self.stream, &mut self.recv, max)
    }

    pub fn stream(&mut self) -> &mut S {
        &mut self.stream
    }
}

fn transcript(client_hello: &[u8], server_hello: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    frame(&mut h, TRANSCRIPT_DOMAIN);
    frame(&mut h, client_hello);
    frame(&mut h, server_hello);
    h.finalize().into()
}

fn direction_key(label: &[u8], transcript: &[u8], x: &[u8], k: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    for field in [label, transcript, x, k] {
        frame(&mut h, field);
    }
    let mut d = h.finalize();
    let key = Zeroizing::new(d.into());
    d.as_mut_slice().zeroize();
    key
}

fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES)
}

fn x25519_shared(secret: &[u8; 32], public: &[u8]) -> Result<Zeroizing<[u8; 32]>, HandshakeError> {
    let public: [u8; 32] = public.try_into().map_err(|_| HandshakeError::BadKey)?;
    let shared = Zeroizing::new(x25519_dalek::x25519(*secret, public));
    if shared.iter().fold(0u8, |a, b| a | b) == 0 {
        return Err(HandshakeError::BadKey);
    }
    Ok(shared)
}

fn send_identity<S: Write>(w: &mut S, state: &mut CipherState, id: &Identity, role: &[u8], h: &[u8]) -> Result<(), HandshakeError> {
    Ok(write_message(w, state, &identity_bytes(id, role, h)?)?)
}

fn recv_identity<S: Read>(r: &mut S, state: &mut CipherState, role: &[u8], h: &[u8]) -> Result<(Vec<u8>, Fingerprint), HandshakeError> {
    let m = read_message(r, state, IDENTITY_MESSAGE_BYTES as u32)?;
    if m.len() != IDENTITY_MESSAGE_BYTES {
        return Err(HandshakeError::BadKey);
    }
    let (key, sig) = m.split_at(IDENTITY_KEY_BYTES);
    if !verify_identity(key, role, h, sig) {
        return Err(HandshakeError::BadSignature);
    }
    Ok((key.to_vec(), fingerprint(key)))
}

/// Run the handshake as the dialing side. `pin`: the identity the operator expects (refused on
/// mismatch before our own identity is revealed).
pub fn handshake_initiator<S: Read + Write>(
    stream: &mut S,
    id: &Identity,
    pin: Option<&Fingerprint>,
    limits: RekeyLimits,
) -> Result<Session, HandshakeError> {
    let x_secret = random::<32>()?;
    let kem_seed = random::<64>()?;
    let mut seed = ml_kem::Seed::default();
    seed.as_mut_slice().copy_from_slice(&*kem_seed);
    let dk = DecapsulationKey1024::from_seed(seed);
    seed.as_mut_slice().zeroize();
    let mut hello = Vec::with_capacity(CLIENT_HELLO_BYTES);
    hello.extend_from_slice(&MAGIC);
    hello.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    hello.extend_from_slice(&x25519_public(&x_secret));
    hello.extend_from_slice(&dk.encapsulation_key().to_bytes());
    hello.extend_from_slice(&*random::<RANDOM_BYTES>()?);
    debug_assert_eq!(hello.len(), CLIENT_HELLO_BYTES);
    stream.write_all(&hello)?;
    stream.flush()?;

    let mut head = [0u8; 7];
    stream.read_exact(&mut head)?;
    if head[..4] != MAGIC {
        return Err(HandshakeError::BadMagic);
    }
    let theirs = u16::from_be_bytes([head[4], head[5]]);
    if theirs != PROTOCOL_VERSION || head[6] != 0 {
        return Err(HandshakeError::Version { ours: PROTOCOL_VERSION, theirs });
    }
    let mut reply = vec![0u8; SERVER_HELLO_BYTES];
    reply[..7].copy_from_slice(&head);
    stream.read_exact(&mut reply[7..])?;
    let x_peer = &reply[7..7 + X25519_BYTES];
    let ct = ml_kem::Ciphertext::<ml_kem::MlKem1024>::try_from(&reply[7 + X25519_BYTES..7 + X25519_BYTES + KEM_CT_BYTES])
        .map_err(|_| HandshakeError::BadKey)?;
    let k_shared = Zeroizing::new(dk.decapsulate(&ct));
    let x_shared = x25519_shared(&x_secret, x_peer)?;
    let h = transcript(&hello, &reply);
    let mut send = CipherState::new(direction_key(KEY_I2R, &h, &*x_shared, k_shared.as_slice()), limits);
    let mut recv = CipherState::new(direction_key(KEY_R2I, &h, &*x_shared, k_shared.as_slice()), limits);
    let (peer_key, peer) = recv_identity(stream, &mut recv, b"responder", &h)?;
    if let Some(expected) = pin {
        if *expected != peer {
            return Err(HandshakeError::PinMismatch { expected: *expected, got: peer });
        }
    }
    send_identity(stream, &mut send, id, b"initiator", &h)?;
    Ok(Session { send, recv, peer_key, peer, transcript: h })
}

/// Run the handshake as the accepting side. Any identity is accepted (the caller logs it).
pub fn handshake_responder<S: Read + Write>(stream: &mut S, id: &Identity, limits: RekeyLimits) -> Result<Session, HandshakeError> {
    responder(stream, limits, |h| identity_bytes(id, b"responder", h))
}

fn identity_bytes(id: &Identity, role: &[u8], h: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut m = Vec::with_capacity(IDENTITY_MESSAGE_BYTES);
    m.extend_from_slice(id.public_key());
    m.extend_from_slice(&id.sign(role, h)?);
    Ok(m)
}

/// The responder, with its identity message made by `identity(transcript)` (tests forge it).
fn responder<S: Read + Write>(
    stream: &mut S,
    limits: RekeyLimits,
    identity: impl FnOnce(&[u8; 64]) -> std::io::Result<Vec<u8>>,
) -> Result<Session, HandshakeError> {
    let mut head = [0u8; 6];
    stream.read_exact(&mut head)?;
    if head[..4] != MAGIC {
        return Err(HandshakeError::BadMagic);
    }
    let theirs = u16::from_be_bytes([head[4], head[5]]);
    if theirs != PROTOCOL_VERSION {
        let mut refuse = MAGIC.to_vec();
        refuse.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        refuse.push(1);
        let _ = stream.write_all(&refuse);
        let _ = stream.flush();
        return Err(HandshakeError::Version { ours: PROTOCOL_VERSION, theirs });
    }
    let mut hello = vec![0u8; CLIENT_HELLO_BYTES];
    hello[..6].copy_from_slice(&head);
    stream.read_exact(&mut hello[6..])?;
    let x_peer = &hello[6..6 + X25519_BYTES];
    let ek = EncapsulationKey1024::new_from_slice(&hello[6 + X25519_BYTES..6 + X25519_BYTES + KEM_KEY_BYTES]).map_err(|_| HandshakeError::BadKey)?;
    let m = random::<32>()?;
    let mut b32 = ml_kem::B32::default();
    b32.as_mut_slice().copy_from_slice(&*m);
    let (ct, k_shared) = ek.encapsulate_deterministic(&b32);
    b32.as_mut_slice().zeroize();
    let k_shared = Zeroizing::new(k_shared);
    let x_secret = random::<32>()?;
    let x_shared = x25519_shared(&x_secret, x_peer)?;
    let mut reply = Vec::with_capacity(SERVER_HELLO_BYTES);
    reply.extend_from_slice(&MAGIC);
    reply.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    reply.push(0);
    reply.extend_from_slice(&x25519_public(&x_secret));
    reply.extend_from_slice(ct.as_slice());
    reply.extend_from_slice(&*random::<RANDOM_BYTES>()?);
    debug_assert_eq!(reply.len(), SERVER_HELLO_BYTES);
    let h = transcript(&hello, &reply);
    let mut send = CipherState::new(direction_key(KEY_R2I, &h, &*x_shared, k_shared.as_slice()), limits);
    let mut recv = CipherState::new(direction_key(KEY_I2R, &h, &*x_shared, k_shared.as_slice()), limits);
    stream.write_all(&reply)?;
    write_message(stream, &mut send, &identity(&h)?)?;
    let (peer_key, peer) = recv_identity(stream, &mut recv, b"initiator", &h)?;
    Ok(Session { send, recv, peer_key, peer, transcript: h })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn pair(
        server_id: Identity,
        client_id: Identity,
        pin: Option<Fingerprint>,
        limits: RekeyLimits,
    ) -> (Result<Session, HandshakeError>, Result<Session, HandshakeError>, TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let r = handshake_responder(&mut s, &server_id, limits);
            (r, s)
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let rc = handshake_initiator(&mut c, &client_id, pin.as_ref(), limits);
        if rc.is_err() {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
        let (rs, s) = server.join().unwrap();
        (rc, rs, c, s)
    }

    #[test]
    fn handshake_authenticates_both_identities_and_frames_round_trip() {
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let (fa, fb) = (a.fingerprint(), b.fingerprint());
        let (rc, rs, c, s) = pair(a, b, Some(fa), RekeyLimits::default());
        let (client, server) = (rc.unwrap(), rs.unwrap());
        assert_eq!((client.peer, server.peer), (fa, fb));
        assert_eq!(client.transcript, server.transcript);
        let mut cc = client.into_conn(c);
        let mut sc = server.into_conn(s);
        for size in [0usize, 1, MAX_RECORD_DATA - 1, MAX_RECORD_DATA, MAX_RECORD_DATA + 1, 5 * MAX_RECORD_DATA + 7] {
            let msg: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let m2 = msg.clone();
            let t = std::thread::spawn(move || {
                cc.send(&m2).unwrap();
                cc
            });
            assert_eq!(sc.recv(64 << 20).unwrap(), msg);
            cc = t.join().unwrap();
            sc.send(b"ack").unwrap();
            assert_eq!(cc.recv(16).unwrap(), b"ack");
        }
    }

    #[test]
    fn wrong_pin_is_refused_before_the_initiator_reveals_itself() {
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let (rc, rs, _c, _s) = pair(a, b, Some([7; 32]), RekeyLimits::default());
        assert!(matches!(rc, Err(HandshakeError::PinMismatch { .. })), "{rc:?}");
        // The responder never received an identity.
        assert!(rs.is_err());
    }

    #[test]
    fn version_mismatch_is_refused_cleanly() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            handshake_responder(&mut s, &Identity::generate().unwrap(), RekeyLimits::default())
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let mut hello = MAGIC.to_vec();
        hello.extend_from_slice(&(PROTOCOL_VERSION + 1).to_be_bytes());
        c.write_all(&hello).unwrap();
        let mut answer = Vec::new();
        c.read_to_end(&mut answer).unwrap();
        let mut expect = MAGIC.to_vec();
        expect.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        expect.push(1);
        assert_eq!(answer, expect, "magic, our version, status refused; then close");
        assert!(matches!(server.join().unwrap(), Err(HandshakeError::Version { theirs, .. }) if theirs == PROTOCOL_VERSION + 1));
    }

    #[test]
    fn old_json_peer_is_not_a_transport_peer() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            handshake_responder(&mut s, &Identity::generate().unwrap(), RekeyLimits::default())
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let json = br#"{"Hello":{"network":"z0-dev","genesis":"00","height":0}}"#;
        c.write_all(&(json.len() as u32).to_be_bytes()).unwrap();
        c.write_all(json).unwrap();
        assert!(matches!(server.join().unwrap(), Err(HandshakeError::BadMagic)));
        // And our magic, read by an old node as a length prefix, exceeds every message cap.
        assert!(u32::from_be_bytes(MAGIC) > 1536 * 1024 * 1024);
    }

    #[test]
    fn a_full_budget_refuses_only_the_large_inbound_messages() {
        let limit = REASSEMBLY_LIMIT.load(Ordering::SeqCst);
        let mut hog = Held { budgeted: true, read: 0, counted: 0 };
        hog.take(UNBUDGETED_BYTES).unwrap();
        hog.take(limit.saturating_sub(REASSEMBLING.load(Ordering::SeqCst))).unwrap();
        // the budget is full: the first bytes of any message still read, larger inbound ones do not
        let mut small = Held { budgeted: true, read: 0, counted: 0 };
        small.take(UNBUDGETED_BYTES / 2).unwrap();
        small.take(UNBUDGETED_BYTES / 2).unwrap();
        assert_eq!(small.take(1).unwrap_err().kind(), std::io::ErrorKind::OutOfMemory);
        let mut dialed = Held { budgeted: false, read: 0, counted: 0 };
        dialed.take(48 << 20).unwrap();
        // a whole message under the uncounted size reads through the budget
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let (rc, rs, _c, _s) = pair(a, b, None, RekeyLimits::default());
        let (client, server) = (rc.unwrap(), rs.unwrap());
        let msg = vec![7u8; UNBUDGETED_BYTES - 1000];
        let mut wire = Vec::new();
        SecureWriter::new(&mut wire, client.send).write_message(&msg).unwrap();
        let mut r = SecureReader::new(std::io::Cursor::new(wire), server.recv);
        assert_eq!(r.read_message(4 << 20).unwrap(), msg);
        drop(hog);
        let mut later = Held { budgeted: true, read: 0, counted: 0 };
        later.take(4 << 20).unwrap();
    }

    #[test]
    fn tampered_and_replayed_records_fail_authentication() {
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let (rc, rs, _c, _s) = pair(a, b, None, RekeyLimits::default());
        let (client, server) = (rc.unwrap(), rs.unwrap());
        // Capture the client's records in memory.
        let mut wire = Vec::new();
        let mut w = SecureWriter::new(&mut wire, client.send);
        w.write_message(b"first").unwrap();
        w.write_message(b"second").unwrap();
        let first_len = 4 + 1 + 5 + TAG;
        // Untouched: both decrypt in order.
        let mut r = SecureReader::new(std::io::Cursor::new(wire.clone()), server.recv);
        assert_eq!(r.read_message(64).unwrap(), b"first");
        assert_eq!(r.read_message(64).unwrap(), b"second");
        // Replay of the first record after it was consumed: wrong counter, refused.
        let SecureReader { state, .. } = r;
        let mut r = SecureReader::new(std::io::Cursor::new(wire[..first_len].to_vec()), state);
        assert_eq!(r.read_message(64).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        // Tampering: a flipped bit in a fresh session's ciphertext, tag or length.
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        for at in [4usize, 8, first_len - 1, 3] {
            let (rc, rs, _c, _s) = pair(Identity::generate().unwrap(), Identity::generate().unwrap(), None, RekeyLimits::default());
            let mut wire = Vec::new();
            SecureWriter::new(&mut wire, rc.unwrap().send).write_message(b"first").unwrap();
            wire[at] ^= 1;
            let mut r = SecureReader::new(std::io::Cursor::new(wire), rs.unwrap().recv);
            assert!(r.read_message(64).is_err(), "bit flip at {at}");
        }
        drop((a, b));
    }

    #[test]
    fn records_from_another_session_are_refused() {
        let (rc1, _rs1, _c1, _s1) = pair(Identity::generate().unwrap(), Identity::generate().unwrap(), None, RekeyLimits::default());
        let (_rc2, rs2, _c2, _s2) = pair(Identity::generate().unwrap(), Identity::generate().unwrap(), None, RekeyLimits::default());
        let mut wire = Vec::new();
        SecureWriter::new(&mut wire, rc1.unwrap().send).write_message(b"hello").unwrap();
        let mut r = SecureReader::new(std::io::Cursor::new(wire), rs2.unwrap().recv);
        assert!(r.read_message(64).is_err());
    }

    #[test]
    fn rekeying_is_deterministic_on_both_sides() {
        let limits = RekeyLimits { records: 3, bytes: 1 << 40 };
        let (rc, rs, _c, _s) = pair(Identity::generate().unwrap(), Identity::generate().unwrap(), None, limits);
        let mut wire = Vec::new();
        let mut w = SecureWriter::new(&mut wire, rc.unwrap().send);
        for i in 0..10u8 {
            w.write_message(&[i; 100]).unwrap();
        }
        assert_eq!(w.state().rekeys(), 3);
        let mut r = SecureReader::new(std::io::Cursor::new(wire), rs.unwrap().recv);
        for i in 0..10u8 {
            assert_eq!(r.read_message(1000).unwrap(), vec![i; 100]);
        }
        assert_eq!(r.state().rekeys(), 3);
        // Byte-triggered rekeying too.
        let limits = RekeyLimits { records: u64::MAX, bytes: 250 };
        let (rc, rs, _c, _s) = pair(Identity::generate().unwrap(), Identity::generate().unwrap(), None, limits);
        let mut wire = Vec::new();
        let mut w = SecureWriter::new(&mut wire, rc.unwrap().send);
        for i in 0..10u8 {
            w.write_message(&[i; 100]).unwrap();
        }
        let sent_rekeys = w.state().rekeys();
        let mut r = SecureReader::new(std::io::Cursor::new(wire), rs.unwrap().recv);
        for i in 0..10u8 {
            assert_eq!(r.read_message(1000).unwrap(), vec![i; 100]);
        }
        // One rekey after the 7 KB identity message in the handshake, then one after every third
        // 100-byte message (300 >= 250).
        assert_eq!((sent_rekeys, r.state().rekeys()), (4, 4));
    }

    #[test]
    fn identity_file_is_created_private_and_reloads() {
        let d = std::env::temp_dir().join(format!("z0-p2p-identity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("p2p-identity");
        let a = Identity::load_or_create(&path).unwrap();
        let b = Identity::load_or_create(&path).unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::write(&path, "garbage").unwrap();
        assert!(Identity::load_or_create(&path).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A man in the middle runs its own handshake with the victim, so the transcript differs from
    /// the one the real node signed in its session with the attacker: replaying the real node's
    /// key and signature fails, and the attacker can only present its own identity.
    #[test]
    fn mitm_cannot_present_another_nodes_identity() {
        let real = Identity::generate().unwrap();
        let real_fp = real.fingerprint();
        // What the attacker can obtain: the real node's key and signature over the attacker's own
        // session with it (any transcript other than the victim's).
        let stolen = identity_bytes(&real, b"responder", &[0x5a; 64]).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let mitm = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            responder(&mut s, RekeyLimits::default(), |_| Ok(stolen))
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let r = handshake_initiator(&mut c, &Identity::generate().unwrap(), Some(&real_fp), RekeyLimits::default());
        assert!(matches!(r, Err(HandshakeError::BadSignature)), "{r:?}");
        drop(c);
        assert!(mitm.join().unwrap().is_err());
        // Unpinned, the attacker's own identity works but is visibly not the real node's.
        let attacker = Identity::generate().unwrap();
        let attacker_fp = attacker.fingerprint();
        let (rc, _rs, _c, _s) = pair(attacker, Identity::generate().unwrap(), None, RekeyLimits::default());
        assert_eq!(rc.unwrap().peer, attacker_fp);
        assert_ne!(attacker_fp, real_fp);
    }

    #[test]
    fn fingerprints_parse() {
        let id = Identity::generate().unwrap();
        assert_eq!(parse_fingerprint(&hex::encode(id.fingerprint())).unwrap(), id.fingerprint());
        assert!(parse_fingerprint("abcd").is_err());
    }
}
