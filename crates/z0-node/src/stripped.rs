//! Digest form of a block body: the body with its payment and stake proofs left out, each one
//! replaced by its SHA3-512.
//!
//! A block id and a header's body root bind every proof only by that digest
//! (`z0_ledger::BodyDigest`), so a block in digest form keeps its id and can still be checked
//! against its header and replayed; only its proofs can no longer be verified. Nodes keep and
//! serve blocks in this form where nobody needs to verify their proofs again: below the
//! assume-valid checkpoint or the finalized height, deep below the tip.
//!
//! Encoding: `count u32 | count x (index u32 | digest [64])` for the payments, the same for the
//! stake section, then `encode_block_body` of the body with those proofs empty. Indexes are
//! strictly increasing and name transactions whose proof is empty in the body that follows.
//! The equivocation evidence kinds keep their proofs: the ledger reads them when it applies
//! the block.

use z0_ledger::stake::StakeKind;
use crate::p2p::WireBlock;
use z0_ledger::{decode_block_body, encode_block_body, BlockBody, BodyDigest, PaymentTx, StakeTx};
use z0_relation::Digest64;

/// Whether the digest form leaves out proofs of this stake kind.
pub fn drops_stake_proof(kind: StakeKind) -> bool {
    z0_ledger::epoch::attested(kind)
}

/// Whether the digest form of this body is any different from the body.
pub fn has_droppable_proofs(body: &BlockBody, stake: &[StakeTx]) -> bool {
    body.payments.iter().any(|t| !t.proof.is_empty()) || stake.iter().any(|t| drops_stake_proof(t.kind) && !t.proof.is_empty())
}

/// The digest form of `body` and `stake`. `digest` must be the block's body digest; for a body
/// already in digest form (proofs empty) it supplies the digests of the missing proofs.
pub fn encode(body: &BlockBody, stake: &[StakeTx], digest: &BodyDigest) -> Vec<u8> {
    encode_with(body, stake, digest, true)
}

/// The digest form of `body` with only its payment proofs left out (the form a block takes
/// under an epoch root, whose stake proofs are verified as usual).
pub fn encode_payments(body: &BlockBody, stake: &[StakeTx], digest: &BodyDigest) -> Vec<u8> {
    encode_with(body, stake, digest, false)
}

fn encode_with(body: &BlockBody, stake: &[StakeTx], digest: &BodyDigest, drop_stake: bool) -> Vec<u8> {
    let empty = empty_digest();
    let mut out = Vec::new();
    let payments: Vec<(u32, Digest64)> = digest.payments.iter().enumerate().filter(|(_, d)| d.proof != empty).map(|(i, d)| (i as u32, d.proof)).collect();
    list(&mut out, &payments);
    let stake_proofs: Vec<(u32, Digest64)> = digest
        .stake
        .iter()
        .zip(stake)
        .enumerate()
        .filter(|(_, (d, t))| d.proof != empty && drops_stake_proof(t.kind) && (drop_stake || t.proof.is_empty()))
        .map(|(i, (d, _))| (i as u32, d.proof))
        .collect();
    list(&mut out, &stake_proofs);
    let (lean, mut lean_stake) = lean(body, stake);
    if !drop_stake {
        lean_stake = stake.to_vec();
    }
    out.extend_from_slice(&encode_block_body(&lean, &lean_stake));
    out
}

/// `b` in digest form when it has proofs to drop, and whether it is.
pub fn wire(b: WireBlock) -> (WireBlock, bool) {
    match decode_block_body(&b.body) {
        Some((body, stake)) if has_droppable_proofs(&body, &stake) => {
            let body = encode(&body, &stake, &BodyDigest::of(&body, &stake));
            (WireBlock { body, ..b }, true)
        }
        _ => (b, false),
    }
}

/// `b` with its payment proofs left out ([`encode_payments`]), and whether it is so.
pub fn wire_payments(b: WireBlock) -> (WireBlock, bool) {
    match decode_block_body(&b.body) {
        Some((body, stake)) if body.payments.iter().any(|t| !t.proof.is_empty()) => {
            let body = encode_payments(&body, &stake, &BodyDigest::of(&body, &stake));
            (WireBlock { body, ..b }, true)
        }
        _ => (b, false),
    }
}

/// `body` and `stake` without the proofs the digest form drops, built without copying them.
fn lean(body: &BlockBody, stake: &[StakeTx]) -> (BlockBody, Vec<StakeTx>) {
    let payments = body.payments.iter().map(|t| PaymentTx { statement: t.statement.clone(), proof: Vec::new(), ..*t }).collect();
    let lean = BlockBody {
        header_commitment: body.header_commitment,
        reward_outputs: body.reward_outputs.clone(),
        payments,
        reward_openings: body.reward_openings.clone(),
        aggregate: body.aggregate.clone(),
    };
    let stake = stake
        .iter()
        .map(|t| StakeTx { kind: t.kind, statement: t.statement.clone(), proof: if drops_stake_proof(t.kind) { Vec::new() } else { t.proof.clone() }, reference_height: t.reference_height, proof_suite: t.proof_suite })
        .collect();
    (lean, stake)
}

/// Inverse of [`encode`]: the body and stake section with the dropped proofs empty, and the
/// digest form the block id is computed from.
pub fn decode(bytes: &[u8]) -> Option<(BlockBody, Vec<StakeTx>, BodyDigest)> {
    let (payments, rest) = read_list(bytes)?;
    let (stake_proofs, rest) = read_list(rest)?;
    let (body, stake) = decode_block_body(rest)?;
    let mut digest = BodyDigest::of(&body, &stake);
    for (i, d) in payments {
        if !body.payments.get(i as usize)?.proof.is_empty() {
            return None;
        }
        digest.payments[i as usize].proof = d;
    }
    for (i, d) in stake_proofs {
        let tx = stake.get(i as usize)?;
        if !tx.proof.is_empty() || !drops_stake_proof(tx.kind) {
            return None;
        }
        digest.stake[i as usize].proof = d;
    }
    Some((body, stake, digest))
}

/// The body part of a digest form: what [`statements_body`] gives for the same block, and
/// whether any proof was dropped.
pub fn split(bytes: &[u8]) -> Option<(&[u8], bool)> {
    let skip = |b: &[u8]| -> Option<(usize, usize)> {
        let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
        Some((n, n.checked_mul(68)?.checked_add(4)?))
    };
    let (payments, a) = skip(bytes)?;
    let (stake, b) = skip(bytes.get(a..)?)?;
    Some((bytes.get(a + b..)?, payments + stake > 0))
}

/// `body` and `stake` in full encoding with every proof the digest form drops left empty:
/// what readers of statements and rewards get for a block whose proofs are gone.
pub fn statements_body(body: &BlockBody, stake: &[StakeTx]) -> Vec<u8> {
    let (lean, lean_stake) = lean(body, stake);
    encode_block_body(&lean, &lean_stake)
}

fn empty_digest() -> Digest64 {
    use sha3::{Digest, Sha3_512};
    Sha3_512::digest([]).into()
}

fn list(out: &mut Vec<u8>, items: &[(u32, Digest64)]) {
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for (i, d) in items {
        out.extend_from_slice(&i.to_be_bytes());
        out.extend_from_slice(d);
    }
}

fn read_list(bytes: &[u8]) -> Option<(Vec<(u32, Digest64)>, &[u8])> {
    let n = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    let rest = &bytes[4..];
    let size = n.checked_mul(68)?;
    let (items, rest) = (rest.get(..size)?, rest.get(size..)?);
    let mut out: Vec<(u32, Digest64)> = Vec::with_capacity(n);
    for c in items.chunks_exact(68) {
        let i = u32::from_be_bytes(c[..4].try_into().ok()?);
        if out.last().is_some_and(|(prev, _)| *prev >= i) {
            return None;
        }
        out.push((i, c[4..].try_into().ok()?));
    }
    Some((out, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(proofs: &[usize]) -> BlockBody {
        BlockBody {
            header_commitment: [3; 64],
            reward_outputs: vec![[4; 64]],
            payments: proofs.iter().enumerate().map(|(i, n)| PaymentTx::new(vec![i as u8; 40], vec![9 ^ i as u8; *n], 7)).collect(),
            reward_openings: vec![vec![1, 2, 3]],
            aggregate: None,
        }
    }

    fn stake() -> Vec<StakeTx> {
        let tx = |kind, proof: usize| StakeTx { kind, statement: vec![kind as u8; 30], proof: vec![5; proof], reference_height: 0, proof_suite: z0_ledger::stake::DEFAULT_STAKE_PROOF_SUITE };
        vec![tx(StakeKind::BondCreate, 900), tx(StakeKind::Evidence, 300), tx(StakeKind::VoteBatch, 0)]
    }

    #[test]
    fn the_digest_form_keeps_the_block_digest() {
        let (b, s) = (body(&[5000, 0, 70]), stake());
        let digest = BodyDigest::of(&b, &s);
        let lean = encode(&b, &s, &digest);
        assert!(lean.len() < encode_block_body(&b, &s).len());
        let (db, ds, dd) = decode(&lean).unwrap();
        assert_eq!(dd, digest);
        assert!(db.payments.iter().all(|t| t.proof.is_empty()));
        assert_eq!((ds[0].proof.len(), ds[1].proof.len()), (0, 300), "evidence keeps its proof");
        // A body already in digest form encodes to the same bytes.
        assert_eq!(encode(&db, &ds, &dd), lean);
        assert_eq!(decode_block_body(&statements_body(&b, &s)).unwrap(), (db, ds));
        assert_eq!(split(&lean), Some((&statements_body(&b, &s)[..], true)));
        let plain = body(&[0]);
        assert_eq!(split(&encode(&plain, &[], &BodyDigest::of(&plain, &[]))), Some((&encode_block_body(&plain, &[])[..], false)));
        assert_eq!(split(&lean[..6]), None);
        assert!(has_droppable_proofs(&b, &s));
        assert!(!has_droppable_proofs(&body(&[0]), &[]));
    }

    #[test]
    fn the_payment_digest_form_keeps_the_stake_proofs() {
        let (b, s) = (body(&[5000, 70]), stake());
        let digest = BodyDigest::of(&b, &s);
        let (db, ds, dd) = decode(&encode_payments(&b, &s, &digest)).unwrap();
        assert_eq!(dd, digest);
        assert!(db.payments.iter().all(|t| t.proof.is_empty()));
        assert_eq!(ds, s, "every stake proof stays");
        // From the full digest form only what it still carries stays.
        let full = decode(&encode(&b, &s, &digest)).unwrap();
        let (_, ds, dd) = decode(&encode_payments(&full.0, &full.1, &full.2)).unwrap();
        assert_eq!(dd, digest);
        assert_eq!(ds[0].proof.len(), 0);
    }

    #[test]
    fn a_digest_form_that_names_a_proof_it_carries_is_refused() {
        let b = body(&[100, 100]);
        let lean = encode(&b, &[], &BodyDigest::of(&b, &[]));
        assert!(decode(&lean).is_some());
        let mut swapped = lean.clone();
        swapped[4..8].copy_from_slice(&1u32.to_be_bytes());
        swapped[72..76].copy_from_slice(&0u32.to_be_bytes());
        assert!(decode(&swapped).is_none(), "indexes must increase");
        let mut listed = Vec::new();
        list(&mut listed, &[(0, [1; 64])]);
        list(&mut listed, &[]);
        listed.extend_from_slice(&encode_block_body(&b, &[]));
        assert!(decode(&listed).is_none());
        assert!(decode(&lean[..10]).is_none());
    }
}
