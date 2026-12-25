//! z0 fork, feature `pq128`: packed (SIMD) leaf hashing and Merkle layers for the PQ inner hasher
//! `openvm_stark_backend::hasher_p24::P24MerkleHasher` (Poseidon2-BabyBear-24, 16-element digests).
//!
//! Same structure as the Poseidon2-16 fast paths in `merkle.rs`: `P::WIDTH` rows (or nodes) are
//! hashed at once in the lanes of `<BabyBear as Field>::Packing` (8 lanes with AVX2, 16 with
//! AVX-512, 4 with NEON, 1 without SIMD). The hash is the backend's own generic definition
//! (`P24Sponge::hash_generic` / `hash_pair`), instantiated with the packed type, so the packed and
//! scalar results are identical by construction; `check_matches_scalar` additionally compares one
//! output against the configured hasher before a tree is used.
//!
//! In a build without SIMD target features `P` has one lane; there the rows and nodes go through
//! the run-time selected AVX2 / AVX-512 sponge of `hasher_p24_simd` when the CPU has it.

use openvm_stark_backend::{
    hasher::MerkleHasher,
    hasher_p24::{P24MerkleHasher, P24Sponge, P24_DIGEST_SIZE, P24_RATE, P24_WIDTH},
};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear};
use p3_field::{Field, PackedValue, PrimeCharacteristicRing};
use p3_maybe_rayon::prelude::*;
use openvm_stark_backend::p3_symmetric::Permutation;
use p3_util::log2_strict_usize;

use openvm_stark_backend::hasher_p24_simd::{self as simd, Level};

type P = <BabyBear as Field>::Packing;
pub(crate) type D16 = [BabyBear; P24_DIGEST_SIZE];

/// True iff `H` is exactly the PQ inner hasher.
pub(crate) fn is_p24<H: 'static>() -> bool {
    std::any::TypeId::of::<H>() == std::any::TypeId::of::<P24MerkleHasher>()
}

/// True iff `F` and `D` are the field and digest of the PQ inner hasher.
pub(crate) fn is_digest_p24<F: 'static, D: 'static>() -> bool {
    std::any::TypeId::of::<F>() == std::any::TypeId::of::<BabyBear>() && std::any::TypeId::of::<D>() == std::any::TypeId::of::<D16>()
}

fn simd_level() -> Level {
    if P::WIDTH == 1 {
        simd::level()
    } else {
        Level::Off
    }
}

fn leaf_sponge() -> P24Sponge {
    P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::LEAF_TAG)
}

fn node_sponge() -> P24Sponge {
    P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::NODE_TAG)
}

/// The leaf of one query group: its rows hashed with the group's salt and joined as in
/// [`group_digests_p24`].
pub(crate) fn group_leaf_p24(rows: &[&[BabyBear]], salt: &[BabyBear]) -> D16 {
    let sponge = leaf_sponge();
    let hashes: Vec<D16> = rows.iter().map(|r| sponge.hash_generic(r.iter().chain(salt).copied())).collect();
    let n = hashes.len();
    group_digests_p24(hashes, n)[0]
}

/// A coset leaf: the rows of the query in order, then the salt, in one sponge.
pub(crate) fn coset_leaf_p24(rows: &[&[BabyBear]], salt: &[BabyBear]) -> D16 {
    leaf_sponge().hash_generic(rows.iter().flat_map(|r| r.iter()).chain(salt).copied())
}

/// The [`coset_leaf_p24`] of `n` groups, hashed in lanes: group `g` has the rows `row(g, t)` of
/// `width` elements, `t < rows`, and the salt `salt(g)` of `salt_width`.
pub(crate) fn coset_leaves_p24<'a>(
    n: usize,
    rows: usize,
    width: usize,
    salt_width: usize,
    row: impl Fn(usize, usize) -> &'a [BabyBear] + Sync,
    salt: impl Fn(usize) -> &'a [BabyBear] + Sync,
) -> Vec<D16> {
    let _span = tracing::info_span!("p24_cosets").entered();
    coset_leaves_at(simd_level(), n, rows, width, salt_width, row, salt)
}

fn coset_leaves_at<'a>(
    level: Level,
    n: usize,
    rows: usize,
    width: usize,
    salt_width: usize,
    row: impl Fn(usize, usize) -> &'a [BabyBear] + Sync,
    salt: impl Fn(usize) -> &'a [BabyBear] + Sync,
) -> Vec<D16> {
    if level != Level::Off && n > 0 {
        return simd::hash_rows(level, n, rows * width + salt_width, |g, i| match i / width {
            t if t < rows => row(g, t)[i % width],
            _ => salt(g)[i - rows * width],
        });
    }
    let sponge = leaf_sponge();
    let mut out = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; n];
    out.par_chunks_mut(P::WIDTH).enumerate().for_each(|(chunk, digests)| {
        let base = chunk * P::WIDTH;
        if digests.len() < P::WIDTH {
            for (lane, d) in digests.iter_mut().enumerate() {
                let g = base + lane;
                *d = sponge.hash_generic((0..rows).flat_map(|t| row(g, t)).chain(salt(g)).copied());
            }
            return;
        }
        let lanes = |s: [&'a [BabyBear]; P::WIDTH], len: usize| (0..len).map(move |i| P::from_fn(|lane| s[lane][i]));
        let packed: [P; P24_DIGEST_SIZE] = sponge.hash_generic(
            (0..rows)
                .flat_map(|t| lanes(core::array::from_fn(|lane| row(base + lane, t)), width))
                .chain(lanes(core::array::from_fn(|lane| salt(base + lane)), salt_width)),
        );
        for (lane, digest) in digests.iter_mut().enumerate() {
            for d in 0..P24_DIGEST_SIZE {
                digest[d] = packed[d].as_slice()[lane];
            }
        }
    });
    out
}

pub(crate) fn compress_p24(a: &D16, b: &D16) -> D16 {
    node_sponge().hash_pair(a, b)
}

/// Panics if the configured hasher is not the default-constant P24 hasher this module assumes.
pub(crate) fn check_matches_scalar(hasher: &P24MerkleHasher) {
    let probe: Vec<BabyBear> = (0..11u32).map(BabyBear::from_u32).collect();
    let d: D16 = core::array::from_fn(|i| BabyBear::from_usize(i + 7));
    assert!(
        hasher.hash_slice(&probe) == leaf_sponge().hash_generic(probe.iter().copied())
            && hasher.compress(d, d) == node_sponge().hash_pair(&d, &d),
        "P24 fast path requires the default Poseidon2-BabyBear-24 constants"
    );
}

/// Packed row hashing: leaf `r` is `H(row_r || salt_{r mod query_stride})`, zero rows for padding.
pub(crate) fn hash_rows_packed_p24(
    rm_vals: &[BabyBear],
    width: usize,
    codeword_height: usize,
    num_leaves: usize,
    salts: &[BabyBear],
    salt_width: usize,
    salt_group: impl Fn(usize) -> usize + Sync,
) -> Vec<D16> {
    let _span = tracing::info_span!("p24_rows").entered();
    hash_rows_at(simd_level(), rm_vals, width, codeword_height, num_leaves, salts, salt_width, salt_group)
}

fn hash_rows_at(
    level: Level,
    rm_vals: &[BabyBear],
    width: usize,
    codeword_height: usize,
    num_leaves: usize,
    salts: &[BabyBear],
    salt_width: usize,
    salt_group: impl Fn(usize) -> usize + Sync,
) -> Vec<D16> {
    let elem = |row: usize, col: usize| -> BabyBear {
        if col >= width {
            salts[salt_group(row) * salt_width + (col - width)]
        } else if row < codeword_height {
            rm_vals[row * width + col]
        } else {
            BabyBear::ZERO
        }
    };
    if level != Level::Off {
        return simd::hash_rows(level, num_leaves, width + salt_width, elem);
    }
    let sponge = leaf_sponge();
    let pack_width = P::WIDTH;
    let mut digests = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; num_leaves];
    digests
        .par_chunks_mut(pack_width)
        .enumerate()
        .for_each(|(chunk_idx, digest_chunk)| {
            let base_row = chunk_idx * pack_width;
            if digest_chunk.len() == pack_width {
                let packed: [P; P24_DIGEST_SIZE] = sponge.hash_generic(
                    (0..width + salt_width).map(|col| P::from_fn(|lane| elem(base_row + lane, col))),
                );
                for (lane, digest) in digest_chunk.iter_mut().enumerate() {
                    for d in 0..P24_DIGEST_SIZE {
                        digest[d] = packed[d].as_slice()[lane];
                    }
                }
            } else {
                for (lane, digest) in digest_chunk.iter_mut().enumerate() {
                    let row = base_row + lane;
                    *digest = sponge.hash_generic((0..width + salt_width).map(|col| elem(row, col)));
                }
            }
        });
    digests
}

fn compress_layer(sponge: &P24Sponge, n: usize, pair: impl Fn(usize) -> (D16, D16) + Sync) -> Vec<D16> {
    let _span = tracing::info_span!("p24_nodes").entered();
    compress_layer_at(simd_level(), sponge, n, pair)
}

fn compress_layer_at(
    level: Level,
    sponge: &P24Sponge,
    n: usize,
    pair: impl Fn(usize) -> (D16, D16) + Sync,
) -> Vec<D16> {
    if level != Level::Off && n > 0 {
        return simd::compress(level, n, pair);
    }
    let pack_width = P::WIDTH;
    let mut out = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; n];
    out.par_chunks_mut(pack_width)
        .enumerate()
        .for_each(|(chunk_idx, out_chunk)| {
            let base = chunk_idx * pack_width;
            if out_chunk.len() == pack_width {
                let pairs: Vec<(D16, D16)> = (0..pack_width).map(|lane| pair(base + lane)).collect();
                let l: [P; P24_DIGEST_SIZE] =
                    core::array::from_fn(|d| P::from_fn(|lane| pairs[lane].0[d]));
                let r: [P; P24_DIGEST_SIZE] =
                    core::array::from_fn(|d| P::from_fn(|lane| pairs[lane].1[d]));
                let res = sponge.hash_pair(&l, &r);
                for (lane, o) in out_chunk.iter_mut().enumerate() {
                    for d in 0..P24_DIGEST_SIZE {
                        o[d] = res[d].as_slice()[lane];
                    }
                }
            } else {
                for (lane, o) in out_chunk.iter_mut().enumerate() {
                    let (l, r) = pair(base + lane);
                    *o = sponge.hash_pair(&l, &r);
                }
            }
        });
    out
}

/// The leaf sponges of `rows` rows absorbed a few columns at a time: after absorbing all columns
/// and then the salts, the digests equal [`hash_rows_packed_p24`] on the whole rows.
pub(crate) struct RowSponges {
    sponge: P24Sponge,
    states: Vec<[P; P24_WIDTH]>,
    lanes: Option<simd::RowStates>,
    rows: usize,
    absorbed: usize,
}

impl RowSponges {
    pub(crate) fn new(rows: usize) -> Self {
        Self::at(simd_level(), rows)
    }

    fn at(level: Level, rows: usize) -> Self {
        assert_eq!(rows % P::WIDTH, 0);
        let sponge = leaf_sponge();
        if level != Level::Off {
            let lanes = Some(simd::RowStates::new(level, rows, P24Sponge::LEAF_TAG));
            return Self { sponge, states: Vec::new(), lanes, rows, absorbed: 0 };
        }
        let mut init = [P::ZERO; P24_WIDTH];
        init[P24_WIDTH - 1] = P::from_u32(P24Sponge::LEAF_TAG);
        Self { sponge, states: vec![init; rows / P::WIDTH], lanes: None, rows, absorbed: 0 }
    }

    /// Absorbs the `n` columns of the row-major `vals`; all but the last call need `n` a multiple
    /// of the rate.
    pub(crate) fn absorb(&mut self, vals: &[BabyBear], n: usize) {
        assert_eq!(self.absorbed % P24_RATE, 0);
        assert_eq!(vals.len(), n * self.rows);
        if let Some(lanes) = &mut self.lanes {
            lanes.absorb(n, |r, c| vals[r * n + c]);
            self.absorbed += n;
            return;
        }
        let perm = self.sponge.perm();
        self.states.par_iter_mut().zip(vals.par_chunks_exact(n * P::WIDTH)).for_each(|(state, rows)| {
            for col in 0..n {
                state[col % P24_RATE] = P::from_fn(|lane| rows[lane * n + col]);
                if col % P24_RATE == P24_RATE - 1 {
                    perm.permute_mut(state);
                }
            }
        });
        self.absorbed += n;
    }

    /// Absorbs `salts[salt_group(r)]` (`salt_width` elements) into row `r` and returns the digests.
    pub(crate) fn finish(
        mut self,
        salts: &[BabyBear],
        salt_width: usize,
        salt_group: impl Fn(usize) -> usize + Sync,
    ) -> Vec<D16> {
        if let Some(mut lanes) = self.lanes.take() {
            lanes.absorb(salt_width, |r, s| salts[salt_group(r) * salt_width + s]);
            return lanes.finish();
        }
        let start = self.absorbed % P24_RATE;
        let total = self.absorbed + salt_width;
        let perm = self.sponge.perm();
        self.states.par_iter_mut().enumerate().for_each(|(chunk, state)| {
            for s in 0..salt_width {
                let idx = (start + s) % P24_RATE;
                state[idx] = P::from_fn(|lane| salts[salt_group(chunk * P::WIDTH + lane) * salt_width + s]);
                if idx == P24_RATE - 1 {
                    perm.permute_mut(state);
                }
            }
            if total % P24_RATE != 0 {
                perm.permute_mut(state);
            }
        });
        let mut digests = vec![[BabyBear::ZERO; P24_DIGEST_SIZE]; self.states.len() * P::WIDTH];
        digests.par_chunks_exact_mut(P::WIDTH).zip(&self.states).for_each(|(out, state)| {
            for (lane, d) in out.iter_mut().enumerate() {
                for k in 0..P24_DIGEST_SIZE {
                    d[k] = state[k].as_slice()[lane];
                }
            }
        });
        digests
    }
}

/// Packed Merkle digest layers; same layout as `merkle::build_digest_layers_scalar`.
pub(crate) fn build_digest_layers_packed_p24(row_hashes: Vec<D16>, rows_per_query: usize) -> Vec<Vec<D16>> {
    let _span = tracing::info_span!("p24_packed_layers", lanes = P::WIDTH).entered();
    upper_layers_p24(group_digests_p24(row_hashes, rows_per_query))
}

/// The digest of each query group `y`: rows `y + t * qs`, `qs = row_hashes.len() / rows_per_query`.
pub(crate) fn group_digests_p24(row_hashes: Vec<D16>, rows_per_query: usize) -> Vec<D16> {
    let sponge = node_sponge();
    let qs = row_hashes.len() / rows_per_query;
    let mut prev = row_hashes;
    for _ in 0..log2_strict_usize(rows_per_query) {
        let p = &prev;
        let next = compress_layer(&sponge, p.len() / 2, |i| {
            let (x, y) = (i / qs, i % qs);
            (p[2 * x * qs + y], p[(2 * x + 1) * qs + y])
        });
        prev = next;
    }
    prev
}

/// The layers from the query-group digests up to the root.
pub(crate) fn upper_layers_p24(leaves: Vec<D16>) -> Vec<Vec<D16>> {
    let sponge = node_sponge();
    let mut layers = vec![leaves];
    while layers.last().unwrap().len() > 1 {
        let p = layers.last().unwrap();
        let next = compress_layer(&sponge, p.len() / 2, |i| (p[2 * i], p[2 * i + 1]));
        layers.push(next);
    }
    layers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(n: usize, seed: u32) -> Vec<BabyBear> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                BabyBear::from_u32(x % 0x7800_0001)
            })
            .collect()
    }

    #[test]
    fn simd_levels_hash_the_same_rows_and_nodes() {
        let (width, height, salt_width) = (13, 300, 3);
        let vals = field(width * height, 7);
        let salts = field(salt_width * 37, 11);
        let rows = |l| hash_rows_at(l, &vals, width, height, 320, &salts, salt_width, |k| k % 37);
        let want = rows(Level::Off);
        let nodes = |l| compress_layer_at(l, &node_sponge(), want.len() / 2, |i| (want[2 * i], want[2 * i + 1]));
        let want_nodes = nodes(Level::Off);
        assert_eq!(want_nodes[3], node_sponge().hash_pair(&want[6], &want[7]));
        for l in simd::available() {
            assert!(l == Level::Off || simd::self_test(l), "{l:?} self test");
            assert!(rows(l) == want, "rows differ at {l:?}");
            assert!(nodes(l) == want_nodes, "nodes differ at {l:?}");
        }
    }

    #[test]
    fn coset_leaves_match_the_scalar_leaf() {
        for (n, rows, width, salt_width) in [(37, 8, 5, 3), (16, 4, 10, 0), (3, 2, 7, 10), (1, 8, 1, 1)] {
            let vals = field(n * rows * width, 3);
            let salts = field(n * salt_width + 1, 13);
            let row = |g: usize, t: usize| &vals[(t * n + g) * width..][..width];
            let salt = |g: usize| &salts[g * salt_width..][..salt_width];
            let want: Vec<D16> =
                (0..n).map(|g| coset_leaf_p24(&(0..rows).map(|t| row(g, t)).collect::<Vec<_>>(), salt(g))).collect();
            for l in simd::available().into_iter().chain([Level::Off]) {
                assert!(coset_leaves_at(l, n, rows, width, salt_width, row, salt) == want, "{n} cosets of {rows} differ at {l:?}");
            }
        }
    }

    #[test]
    fn row_sponges_match_whole_rows_at_every_level() {
        let (width, height, salt_width) = (21, 64, 3);
        let vals = field(width * height, 5);
        let salts = field(salt_width * 16, 9);
        let want = hash_rows_at(Level::Off, &vals, width, height, height, &salts, salt_width, |k| k % 16);
        for l in simd::available() {
            let mut sp = RowSponges::at(l, height);
            for (start, n) in [(0, 8), (8, 8), (16, 5)] {
                let chunk: Vec<BabyBear> =
                    (0..height).flat_map(|r| vals[r * width + start..r * width + start + n].to_vec()).collect();
                sp.absorb(&chunk, n);
            }
            assert!(sp.finish(&salts, salt_width, |k| k % 16) == want, "row sponges differ at {l:?}");
        }
    }
}
