//! Shared by `tests/finality_compat.rs` and the generator `tests/fixtures/gen_prefinality.rs.txt`:
//! the encoding of `tests/fixtures/pre_finality_chain.bin`, a chain with bond creations and
//! attestations without stake proof suites or finality records (see `tests/finality_compat.rs`).
//!
//! Only blocks with content are stored; every other block has the body [`empty_body`]. The ids
//! of all blocks are bound by a running digest, and the journal the generator's ledger wrote is bound by
//! its SHA3-512 and length, so the fixture stays small.
#![allow(dead_code)]

use sha3::{Digest, Sha3_512};
use z0_ledger::{BlockBody, ChainParams};

pub const CHAIN: [u8; 32] = [0x31; 32];
pub const PROTOCOL: u32 = 1;
pub const TAG: [u8; 32] = [0x42; 32];
/// The generator finalizes `tip - DEPTH` after every block above DEPTH.
pub const DEPTH: u64 = 60;

pub fn params() -> ChainParams {
    ChainParams { chain_id: CHAIN, protocol_version: PROTOCOL, validation_tag: TAG, anchor_window: 720, payment_window: 240 }
}

pub fn header(height: u64, tag: u8) -> [u8; 64] {
    let mut h = [tag; 64];
    h[..8].copy_from_slice(&height.to_be_bytes());
    h
}

/// The body of every block that the fixture does not list.
pub fn empty_body(height: u64) -> BlockBody {
    BlockBody { header_commitment: header(height, 0xAB), reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None }
}

/// Running digest over the block ids, in height order.
pub fn chain_ids(previous: &[u8; 64], id: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(b"z0.ledger.test.finality-fixture.ids.v1");
    h.update(previous);
    h.update(id);
    h.finalize().into()
}

pub struct PreFinality {
    /// `(height, encode_block_body bytes)` of every block that is not `empty_body(height)`.
    pub special: Vec<(u64, Vec<u8>)>,
    pub tip_height: u64,
    pub tip_id: [u8; 64],
    pub ids_digest: [u8; 64],
    pub state_digest: [u8; 64],
    pub finalized: u64,
    pub journal_sha3: [u8; 64],
    pub journal_len: u64,
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_be_bytes());
    out.extend_from_slice(b);
}

pub fn encode_fixture(f: &PreFinality) -> Vec<u8> {
    let mut out = b"Z0-PRE-FINALITY-FIXTURE-v1\n".to_vec();
    out.extend_from_slice(&(f.special.len() as u64).to_be_bytes());
    for (h, body) in &f.special {
        out.extend_from_slice(&h.to_be_bytes());
        put(&mut out, body);
    }
    out.extend_from_slice(&f.tip_height.to_be_bytes());
    out.extend_from_slice(&f.tip_id);
    out.extend_from_slice(&f.ids_digest);
    out.extend_from_slice(&f.state_digest);
    out.extend_from_slice(&f.finalized.to_be_bytes());
    out.extend_from_slice(&f.journal_sha3);
    out.extend_from_slice(&f.journal_len.to_be_bytes());
    out
}

pub fn decode_fixture(bytes: &[u8]) -> PreFinality {
    let magic = b"Z0-PRE-FINALITY-FIXTURE-v1\n";
    assert_eq!(&bytes[..magic.len()], magic);
    let mut at = magic.len();
    let mut take = |n: usize| {
        let s = &bytes[at..at + n];
        at += n;
        s
    };
    let u = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap());
    let n = u(take(8));
    let mut special = vec![];
    for _ in 0..n {
        let h = u(take(8));
        let len = u(take(8)) as usize;
        special.push((h, take(len).to_vec()));
    }
    let tip_height = u(take(8));
    let tip_id = take(64).try_into().unwrap();
    let ids_digest = take(64).try_into().unwrap();
    let state_digest = take(64).try_into().unwrap();
    let finalized = u(take(8));
    let journal_sha3 = take(64).try_into().unwrap();
    let journal_len = u(take(8));
    PreFinality { special, tip_height, tip_id, ids_digest, state_digest, finalized, journal_sha3, journal_len }
}
