//! z0 fork, feature `compact-proof` (M5): a de-duplicating wire encoding of WHIR Merkle paths.
//!
//! The query paths of one Merkle tree share most of their upper nodes (a sibling near the root is
//! the same digest for every query below it), and trees over constant or repeated data repeat
//! digests at lower levels too. Per tree and per level (leaf side first) the encoder writes the
//! distinct digests in order of first appearance, then one index per query (one byte when the
//! level has at most 256 distinct digests, else two bytes, little endian).
//!
//! This is an encoding only: the decoded [`MerkleProof`]s are exactly the ones the prover built,
//! the transcript and the verifier are unchanged, and the codec version carries a flag
//! ([`crate::proof::PROOF_WIRE_VERSION`]) so the two encodings cannot be confused. The encoding
//! is canonical: the decoder refuses unused or repeated digests and indices that are not in
//! first-appearance order, so a proof has exactly one byte string.

use std::{
    collections::HashMap,
    io::{Error, ErrorKind, Read, Result, Write},
};

use crate::{
    codec::{vec_with_capped_capacity, DecodableConfig, Decode, EncodableConfig, Encode},
    proof::MerkleProof,
};

/// Largest number of query paths per tree the encoding supports (two-byte indices).
pub const MAX_PATHS: usize = 1 << 16;

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message.to_string())
}

/// Encodes the paths of one tree; every path must have length `depth`. Writes nothing for an
/// empty list (the caller encodes the query count).
pub fn encode_paths<SC: EncodableConfig, W: Write>(
    paths: &[MerkleProof<SC::Digest>],
    depth: usize,
    writer: &mut W,
) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    if paths.len() > MAX_PATHS {
        return Err(invalid("too many Merkle paths for the compact encoding"));
    }
    if paths.iter().any(|p| p.len() != depth) {
        return Err(invalid("Merkle paths of one tree differ in depth"));
    }
    let mut key = Vec::new();
    for level in 0..depth {
        let mut first_seen: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut distinct = Vec::new();
        let mut indices = Vec::with_capacity(paths.len());
        for path in paths {
            key.clear();
            SC::encode_digest(&path[level], &mut key)?;
            let next = first_seen.len();
            let idx = *first_seen.entry(key.clone()).or_insert_with(|| {
                distinct.push(&path[level]);
                next
            });
            indices.push(idx);
        }
        distinct.len().encode(writer)?;
        SC::encode_digest_iter(distinct.iter().copied(), writer)?;
        let wide = distinct.len() > 256;
        for idx in indices {
            if wide {
                writer.write_all(&(idx as u16).to_le_bytes())?;
            } else {
                writer.write_all(&[idx as u8])?;
            }
        }
    }
    Ok(())
}

/// Decodes `num_paths` paths of length `depth` written by [`encode_paths`].
pub fn decode_paths<SC: DecodableConfig, R: Read>(
    reader: &mut R,
    num_paths: usize,
    depth: usize,
) -> Result<Vec<MerkleProof<SC::Digest>>> {
    if num_paths > MAX_PATHS {
        return Err(invalid("too many Merkle paths for the compact encoding"));
    }
    crate::codec::count_vecs(num_paths)?;
    let mut paths: Vec<MerkleProof<SC::Digest>> = (0..num_paths)
        .map(|_| vec_with_capped_capacity(depth))
        .collect();
    if num_paths == 0 {
        return Ok(paths);
    }
    for _ in 0..depth {
        let count = usize::decode(reader)?;
        if count == 0 || count > num_paths {
            return Err(invalid("compact Merkle level: digest count out of range"));
        }
        let digests = SC::decode_digest_n(reader, count)?;
        for i in 1..count {
            if digests[..i].contains(&digests[i]) {
                return Err(invalid("compact Merkle level: repeated digest"));
            }
        }
        let wide = count > 256;
        let mut next_new = 0usize;
        for path in paths.iter_mut() {
            let idx = if wide {
                let mut b = [0u8; 2];
                reader.read_exact(&mut b)?;
                u16::from_le_bytes(b) as usize
            } else {
                let mut b = [0u8; 1];
                reader.read_exact(&mut b)?;
                b[0] as usize
            };
            if idx > next_new || idx >= count {
                return Err(invalid("compact Merkle level: index not in first-appearance order"));
            }
            if idx == next_new {
                next_new += 1;
            }
            path.push(digests[idx]);
        }
        if next_new != count {
            return Err(invalid("compact Merkle level: unused digest"));
        }
    }
    Ok(paths)
}
