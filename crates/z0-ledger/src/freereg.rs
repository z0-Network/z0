//! Free address registration (docs/short-addresses.md): a capability enters the registry with
//! no payment and no burn, paid for by a memory-hard proof of work bound to a recent block.
//!
//! **Transport.** Kind 9 of the stake section (`StakeKind::FreeRegistration`): statement =
//! [`FreeRegistration::to_bytes`], empty proof, reference height 0, suite 1. It needs no coins
//! and no stake verifier, so a wallet registers before it has received anything.
//!
//! **Rule.** At height h, with [`FreeRegParams`] set and active, and the address registry
//! active:
//!
//! * the statement is canonical and its capability decodes as a version 3 capability of this
//!   chain (ML-KEM key check included);
//! * `h - ANCHOR_WINDOW <= anchor < h`: the work names a block of the last day on this
//!   branch, so stored work goes stale;
//! * [`work_value`] over (chain, anchor block id, capability, nonce) is below `target`;
//! * the handle is not registered and not in an earlier free registration of the block;
//! * at most [`MAX_BLOCK_FREE_REGISTRATIONS`] in a block, besides the paid ones.
//!
//! The entries join the block's registrations after its payments: one a payment of the same
//! block registers already is skipped. Same map, tree, digest and reorg undo as a paid entry.
//!
//! **Weight.** Eight entries of about 1.7 KB a block: at most about 40 MB a day if every slot
//! is filled all day. The work only prices a slot; the cap is what bounds the chain.

use argon2::{Algorithm, Argon2, Params, Version};
use sha3::{Digest, Sha3_512};

use z0_relation::{ChainId, Digest64};

/// Encoding version of [`FreeRegistration`].
pub const FREE_REGISTRATION_VERSION: u8 = 1;
/// Most free registrations in one block.
pub const MAX_BLOCK_FREE_REGISTRATIONS: usize = 8;
/// Blocks back the anchor may be (one day).
pub const ANCHOR_WINDOW: u64 = 2_880;

const DOMAIN: &[u8] = b"z0.ledger.free-registration.v1";
const FACT_DOMAIN: &[u8] = b"z0.ledger.free-registration.fact.v1";

/// The rules of free registration on a chain (`Ledger::set_free_registration`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeRegParams {
    /// First block height that may carry free registrations.
    pub activation_height: u64,
    /// Argon2id memory per evaluation, KiB.
    pub memory_kib: u32,
    /// The work value must be below this.
    pub target: u64,
}

impl FreeRegParams {
    pub fn active_at(&self, height: u64) -> bool {
        height >= self.activation_height
    }

    /// Expected evaluations for one registration.
    pub fn expected_tries(&self) -> u64 {
        u64::MAX / self.target.max(1)
    }
}

/// Why a free registration is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FreeRegReject {
    /// No free registration on this chain or not yet at this height, or no active registry.
    NotActive,
    /// Not a canonical statement, or not a version 3 capability of this chain; or a proof,
    /// reference height or suite where none belongs.
    Decode,
    /// The anchor is not in the last `ANCHOR_WINDOW` blocks of this branch.
    AnchorOutOfWindow,
    /// The work value is not below the target.
    Work,
    AlreadyRegistered,
    RepeatedInBlock,
    TooManyInBlock,
}

/// A free registration as carried in a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeRegistration {
    pub anchor_height: u64,
    pub nonce: u64,
    /// Canonical version 3 capability bytes.
    pub capability: Vec<u8>,
}

impl FreeRegistration {
    /// `version | anchor height (u64 BE) | nonce (u64 BE) | capability`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(17 + self.capability.len());
        out.push(FREE_REGISTRATION_VERSION);
        out.extend_from_slice(&self.anchor_height.to_be_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.capability);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() <= 17 || bytes[0] != FREE_REGISTRATION_VERSION {
            return None;
        }
        let anchor_height = u64::from_be_bytes(bytes[1..9].try_into().ok()?);
        let nonce = u64::from_be_bytes(bytes[9..17].try_into().ok()?);
        Some(Self { anchor_height, nonce, capability: bytes[17..].to_vec() })
    }

    /// The stake transaction that carries it.
    pub fn to_stake_tx(&self) -> crate::StakeTx {
        crate::StakeTx::new(crate::StakeKind::FreeRegistration, self.to_bytes(), vec![], 0)
    }
}

/// Whether `tx` has the form of a free registration: no proof, reference height or suite.
pub(crate) fn well_formed(tx: &crate::StakeTx) -> bool {
    tx.proof.is_empty() && tx.reference_height == 0 && tx.proof_suite == crate::DEFAULT_STAKE_PROOF_SUITE && tx.statement.len() <= crate::stake::MAX_STAKE_STATEMENT_BYTES
}

fn salt(chain_id: &ChainId, anchor_id: &Digest64) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(DOMAIN);
    h.update(chain_id);
    h.update(anchor_id);
    h.finalize().into()
}

fn hasher(memory_kib: u32) -> Result<Argon2<'static>, String> {
    let params = Params::new(memory_kib, 1, 1, Some(32)).map_err(|e| format!("argon2 parameters: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn evaluate(a: &Argon2<'_>, salt: &[u8; 64], capability: &[u8], nonce: u64, memory: &mut [argon2::Block]) -> Result<u64, String> {
    let mut input = Vec::with_capacity(capability.len() + 8);
    input.extend_from_slice(capability);
    input.extend_from_slice(&nonce.to_be_bytes());
    let mut out = [0u8; 32];
    a.hash_password_into_with_memory(&input, salt, &mut out, memory).map_err(|e| format!("argon2: {e}"))?;
    Ok(u64::from_be_bytes(out[..8].try_into().expect("8 bytes")))
}

/// The work value of `capability` with `nonce` against the block `anchor_id`: the first eight
/// bytes (big-endian) of Argon2id(memory_kib, 1 pass, 1 lane) of `capability | nonce` salted
/// with SHA3-512(domain, chain id, anchor id).
pub fn work_value(memory_kib: u32, chain_id: &ChainId, anchor_id: &Digest64, capability: &[u8], nonce: u64) -> Result<u64, String> {
    let a = hasher(memory_kib)?;
    let mut memory = vec![argon2::Block::default(); memory_kib as usize];
    evaluate(&a, &salt(chain_id, anchor_id), capability, nonce, &mut memory)
}

/// The work of one free registration with everything its check needs.
pub struct WorkCheck {
    pub(crate) memory_kib: u32,
    pub(crate) target: u64,
    pub(crate) chain_id: ChainId,
    pub(crate) anchor_id: Digest64,
    pub(crate) capability: Vec<u8>,
    pub(crate) nonce: u64,
    pub(crate) fact: Digest64,
}

impl WorkCheck {
    /// Whether the work value is below the target (one Argon2id evaluation).
    pub fn holds(&self) -> bool {
        work_value(self.memory_kib, &self.chain_id, &self.anchor_id, &self.capability, self.nonce).is_ok_and(|v| v < self.target)
    }
}

/// Search nonces from `start` for one whose work value is below `params.target`. `tried` is
/// called after every evaluation with the count so far; `None` once `cancel` is set.
pub fn search(
    params: &FreeRegParams,
    chain_id: &ChainId,
    anchor_id: &Digest64,
    capability: &[u8],
    start: u64,
    cancel: &std::sync::atomic::AtomicBool,
    tried: &mut dyn FnMut(u64),
) -> Result<Option<u64>, String> {
    let a = hasher(params.memory_kib)?;
    let mut memory = vec![argon2::Block::default(); params.memory_kib as usize];
    let s = salt(chain_id, anchor_id);
    let mut nonce = start;
    let mut count = 0u64;
    while !cancel.load(std::sync::atomic::Ordering::Relaxed) {
        if evaluate(&a, &s, capability, nonce, &mut memory)? < params.target {
            return Ok(Some(nonce));
        }
        count += 1;
        tried(count);
        nonce = nonce.wrapping_add(1);
    }
    Ok(None)
}

/// The cache key of a checked statement against its anchor block.
pub(crate) fn fact(anchor_id: &Digest64, statement: &[u8]) -> Digest64 {
    let mut h = Sha3_512::new();
    h.update(FACT_DOMAIN);
    h.update(anchor_id);
    h.update(statement);
    h.finalize().into()
}
