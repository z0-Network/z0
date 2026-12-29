//! z0 fork: a proof encoding without the Merkle siblings a verifier computes itself.
//!
//! The query paths of one tree overlap: the sibling of a node is often the ancestor of another
//! opened leaf. [`encode`] writes the proof with empty paths, then per tree only the siblings
//! that do not follow from the opened leaves. The query indices are not on the wire: the
//! verifier samples them. [`decode`] returns the proof with placeholder paths and the siblings
//! as [`Openings`]; [`crate::verifier::verify_filled`] samples the indices of each WHIR round,
//! [`Openings::fill`] rebuilds the round's paths in full, and the round is checked as before.
//! A sibling missing or left over refuses the proof, so a proof has one encoding.
//!
//! With a [`PrepTree`] (a verifier that rebuilt the shared preprocessed commitment of its key),
//! the rows and paths of that commitment are left out as well and taken from the tree. Whether
//! they are left out follows from the verifier, not from the bytes, so a proof still has one
//! encoding per verifier.
//!
//! The public values are not on the wire: the verifier rebuilds them from the statement and
//! hands them to [`decode`].

use std::{
    collections::BTreeMap,
    io::{Cursor, Error, ErrorKind, Read, Result, Write},
    mem::{align_of, size_of},
    sync::Arc,
};

use itertools::Itertools;
use p3_field::PrimeCharacteristicRing;

use crate::{
    codec::{DecodableConfig, Decode, EncodableConfig, Encode},
    hasher::MerkleHasher,
    prover::{ColMajorMatrix, MatrixDimensions},
    proof::{MerkleProof, Proof, WhirProof},
    MerkleLeaf, StarkProtocolConfig,
};

/// Version-word flag of this encoding.
pub const WIRE_FLAG_PRUNED_PATHS: u32 = 0x0400_0000;
/// Bits of the version word that carry the revision of this encoding.
pub const WIRE_REVISION_MASK: u32 = 0x0000_0f00;
/// Revision written and read by this build: 1 leaves out the preprocessed openings, 2 also the
/// public values, 3 also the query indices, 4 carries salts of the narrower width, 5 also leaves
/// out the column openings of the preprocessed traces.
pub const WIRE_REVISION: u32 = 5;

/// Query indices of every WHIR round, in sampling order.
pub type WhirQueries = Vec<Vec<u64>>;

/// Position of the shared preprocessed commitment among the commitments of a proof.
pub const PREP_COMMIT: usize = 1;

const MAX_DEPTH: usize = 24;
/// Tree levels above the query groups that [`PrepTree`] recomputes per query instead of storing.
const PREP_LOW_LEVELS: usize = 4;

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message.to_string())
}

/// The bytes a [`PrepTree`] read from its cache are taken from: the caller keeps the file
/// mapped (or in memory) for as long as the tree lives.
pub type CacheBytes = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// Field elements held by a [`PrepTree`]: its own, or a range of its cache file.
enum Words<F> {
    Owned(Vec<F>),
    Cached { bytes: CacheBytes, at: usize, len: usize },
}

impl<F: Copy> Words<F> {
    fn get(&self) -> &[F] {
        match self {
            Words::Owned(v) => v,
            Words::Cached { bytes, at, len, .. } => {
                let b = &(**bytes).as_ref()[*at..*at + *len * size_of::<F>()];
                // SAFETY: `from_cache` checked the range, the alignment and that the cache was
                // written by a build with the same in-memory layout of `F`.
                unsafe { std::slice::from_raw_parts(b.as_ptr().cast::<F>(), *len) }
            }
        }
    }
}

struct PrepTrace<F> {
    values: Words<F>,
    width: usize,
    /// which columns have a rotated opening
    rot: Vec<bool>,
}

/// The shared preprocessed commitment of a verifying key, rebuilt from the AIRs. Holds the
/// codeword (row-major, so one query reads whole rows) and the tree above its lowest levels.
pub struct PrepTree<SC: StarkProtocolConfig> {
    codeword: Words<SC::F>,
    width: usize,
    height: usize,
    rows_per_query: usize,
    leaf: MerkleLeaf,
    depth: usize,
    low: usize,
    upper: Vec<Vec<SC::Digest>>,
    /// Per AIR of the key: the preprocessed trace (column-major).
    traces: Vec<Option<PrepTrace<SC::F>>>,
}

const CACHE_MAGIC: &[u8; 8] = b"z0prep01";
const CACHE_ALIGN: usize = 64;

fn raw<T: Copy>(v: &[T]) -> &[u8] {
    // SAFETY: plain values read as bytes; used only for field elements and digests.
    unsafe { std::slice::from_raw_parts(v.as_ptr().cast::<u8>(), std::mem::size_of_val(v)) }
}

/// Writes the cache layout, padding every array to [`CACHE_ALIGN`].
struct CacheWriter<'a, W: Write> {
    out: &'a mut W,
    pos: usize,
}

impl<W: Write> CacheWriter<'_, W> {
    fn bytes(&mut self, b: &[u8]) -> Result<()> {
        self.out.write_all(b)?;
        self.pos += b.len();
        Ok(())
    }

    fn word(&mut self, v: usize) -> Result<()> {
        self.bytes(&(v as u64).to_le_bytes())
    }

    fn array<T: Copy>(&mut self, v: &[T]) -> Result<()> {
        let pad = self.pos.next_multiple_of(CACHE_ALIGN) - self.pos;
        self.bytes(&[0u8; CACHE_ALIGN][..pad])?;
        self.bytes(raw(v))
    }
}

/// Reads what [`CacheWriter`] wrote; every range is checked.
struct CacheReader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl CacheReader<'_> {
    fn bytes(&mut self, n: usize) -> std::result::Result<&[u8], String> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.b.len()).ok_or("cache too short")?;
        let out = &self.b[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn word(&mut self) -> std::result::Result<usize, String> {
        let b = self.bytes(8)?;
        usize::try_from(u64::from_le_bytes(b.try_into().expect("8 bytes"))).map_err(|_| "cache word out of range".into())
    }

    /// Offset of an array of `len` elements of `T`.
    fn array<T>(&mut self, len: usize) -> std::result::Result<usize, String> {
        self.pos = self.pos.next_multiple_of(CACHE_ALIGN);
        let at = self.pos;
        self.bytes(len.checked_mul(size_of::<T>()).ok_or("cache array too long")?)?;
        Ok(at)
    }

    fn copy<T: Copy>(&mut self, len: usize) -> std::result::Result<Vec<T>, String> {
        let at = self.array::<T>(len)?;
        let base = self.b[at..].as_ptr().cast::<T>();
        // SAFETY: the range was checked; unaligned reads of plain values.
        Ok((0..len).map(|i| unsafe { base.add(i).read_unaligned() }).collect())
    }
}

impl<SC: StarkProtocolConfig> PrepTree<SC>
where
    SC::Digest: Eq,
{
    /// Commits the preprocessed traces of `airs` as keygen does and refuses unless the root is
    /// the commitment in `vk`. `None` when no AIR of the key has a preprocessed trace.
    #[cfg(feature = "shared-preprocessed")]
    pub fn from_airs(
        config: &SC,
        vk: &crate::keygen::types::MultiStarkVerifyingKey<SC>,
        airs: &[crate::AirRef<SC>],
    ) -> std::result::Result<Option<Self>, String> {
        let per_air = &vk.inner.per_air;
        if airs.len() != per_air.len() {
            return Err(format!("{} AIRs for a key of {}", airs.len(), per_air.len()));
        }
        let order = crate::keygen::shared_preprocessed_order(per_air);
        let Some(pinned) = order.first().and_then(|&i| per_air[i].preprocessed_data.as_ref()) else {
            return Ok(None);
        };
        let mut per_trace: Vec<Option<(ColMajorMatrix<SC::F>, Vec<bool>)>> = (0..airs.len()).map(|_| None).collect();
        for &i in &order {
            let t = p3_air::BaseAir::<SC::F>::preprocessed_trace(airs[i].as_ref())
                .map(|t| ColMajorMatrix::from_row_major(&t))
                .ok_or_else(|| format!("AIR {i} has no preprocessed trace"))?;
            let rot = per_air[i].rot_columns().get(1).cloned().unwrap_or_default();
            if rot.len() != t.width() {
                return Err(format!("AIR {i}: preprocessed width differs from the key"));
            }
            per_trace[i] = Some((t, rot));
        }
        let refs = order.iter().map(|&i| &per_trace[i].as_ref().expect("set above").0).collect_vec();
        let p = config.params();
        let leaf = p.whir.leaf;
        let (root, data) = crate::prover::stacked_pcs::stacked_commit_with(
            config.hasher(),
            p.l_skip,
            p.n_stack,
            p.log_blowup,
            p.k_whir(),
            leaf,
            &refs,
        )
        .map_err(|e| format!("preprocessed commitment: {e:?}"))?;
        if root != pinned.commit {
            return Err("the rebuilt preprocessed commitment differs from the key".into());
        }
        drop(refs);
        let tree = data.tree;
        let depth = tree.proof_depth();
        let low = PREP_LOW_LEVELS.min(depth);
        let rows_per_query = tree.rows_per_query;
        let mut layers = tree.digest_layers;
        let upper = layers.split_off(low);
        let m = tree.backing_matrix;
        let (width, height) = (m.width(), m.height());
        let codeword: Vec<SC::F> = {
            use rayon::prelude::*;
            let v = &m.values;
            (0..height).into_par_iter().flat_map_iter(|r| (0..width).map(move |c| v[c * height + r])).collect()
        };
        drop(m);
        let traces = per_trace
            .into_iter()
            .map(|t| t.map(|(t, rot)| PrepTrace { width: t.width(), values: Words::Owned(t.values), rot }))
            .collect();
        Ok(Some(Self { codeword: Words::Owned(codeword), width, height, rows_per_query, leaf, depth, low, upper, traces }))
    }

    /// Bytes of the codeword, the stored tree levels and the traces.
    pub fn sizes(&self) -> (usize, usize, usize) {
        let upper = self.upper.iter().map(Vec::len).sum::<usize>() * size_of::<SC::Digest>();
        let traces = self.traces.iter().flatten().map(|t| t.values.get().len()).sum::<usize>() * size_of::<SC::F>();
        (self.codeword.get().len() * size_of::<SC::F>(), upper, traces)
    }

    /// Writes the tree for [`Self::from_cache`]: the in-memory layout of this build, so a cache
    /// is only read back by a build that lays out field elements and digests the same way.
    pub fn write_cache<W: Write>(&self, out: &mut W) -> Result<()> {
        let mut w = CacheWriter { out, pos: 0 };
        w.bytes(CACHE_MAGIC)?;
        w.word(WIRE_REVISION as usize)?;
        w.word(size_of::<SC::F>())?;
        w.word(size_of::<SC::Digest>())?;
        w.bytes(raw(&[SC::F::ONE, SC::F::TWO]))?;
        for v in [self.width, self.height, self.rows_per_query, self.depth, self.low, self.upper.len()] {
            w.word(v)?;
        }
        for layer in &self.upper {
            w.word(layer.len())?;
        }
        w.word(self.traces.len())?;
        for t in &self.traces {
            match t {
                None => w.word(0)?,
                Some(t) => {
                    w.word(1)?;
                    w.word(t.width)?;
                    w.word(t.values.get().len())?;
                    w.bytes(&t.rot.iter().map(|&r| u8::from(r)).collect_vec())?;
                }
            }
        }
        w.array(self.codeword.get())?;
        for layer in &self.upper {
            w.array(layer)?;
        }
        for t in self.traces.iter().flatten() {
            w.array(t.values.get())?;
        }
        Ok(())
    }

    /// A tree written by [`Self::write_cache`], reading the codeword and the traces in place
    /// from `bytes[..len]`. Refused unless the layout is this build's, every range fits, the
    /// stored levels hash to each other and to the commitment in `vk`, and the traces have the
    /// widths the key asks for. The codeword rows are not hashed here: a changed row makes
    /// every proof that opens it fail its Merkle check against the key's commitment, so the
    /// caller checks a digest of the whole file before this.
    #[cfg(feature = "shared-preprocessed")]
    pub fn from_cache(
        config: &SC,
        vk: &crate::keygen::types::MultiStarkVerifyingKey<SC>,
        bytes: CacheBytes,
        len: usize,
    ) -> std::result::Result<Self, String> {
        let all: &[u8] = (*bytes).as_ref();
        let b = all.get(..len).ok_or("cache shorter than its length")?;
        if b.as_ptr() as usize % align_of::<SC::F>().max(align_of::<SC::Digest>()) != 0 {
            return Err("cache bytes not aligned".into());
        }
        let r = &mut CacheReader { b, pos: 0 };
        if r.bytes(8)? != CACHE_MAGIC || r.word()? != WIRE_REVISION as usize {
            return Err("cache of another format".into());
        }
        if r.word()? != size_of::<SC::F>() || r.word()? != size_of::<SC::Digest>() {
            return Err("cache of another field layout".into());
        }
        if r.bytes(2 * size_of::<SC::F>())? != raw(&[SC::F::ONE, SC::F::TWO]) {
            return Err("cache of another field layout".into());
        }
        let (width, height, rows_per_query, depth, low, layers) = (r.word()?, r.word()?, r.word()?, r.word()?, r.word()?, r.word()?);
        let stride = height.checked_div(rows_per_query).filter(|s| s.is_power_of_two() && s * rows_per_query == height);
        let stride = stride.ok_or("cache: bad codeword shape")?;
        if depth > MAX_DEPTH || stride != 1 << depth || low != PREP_LOW_LEVELS.min(depth) || layers != depth - low + 1 {
            return Err("cache: bad tree shape".into());
        }
        let mut sizes = Vec::with_capacity(layers);
        for i in 0..layers {
            if r.word()? != stride >> (low + i) {
                return Err("cache: bad tree level".into());
            }
            sizes.push(stride >> (low + i));
        }
        let per_air = &vk.inner.per_air;
        if r.word()? != per_air.len() {
            return Err("cache: AIR count differs from the key".into());
        }
        let order = crate::keygen::shared_preprocessed_order(per_air);
        let mut shapes = Vec::with_capacity(per_air.len());
        for i in 0..per_air.len() {
            let shape = match r.word()? {
                0 => None,
                1 => {
                    let (w, n) = (r.word()?, r.word()?);
                    let rot = r.bytes(w)?.iter().map(|&x| x == 1).collect_vec();
                    if w == 0 || n % w != 0 || !(n / w).is_power_of_two() || per_air[i].rot_columns().get(1).cloned().unwrap_or_default() != rot {
                        return Err(format!("cache: trace {i} differs from the key"));
                    }
                    Some((w, n, rot))
                }
                _ => return Err("cache: bad trace flag".into()),
            };
            if shape.is_some() != order.contains(&i) {
                return Err(format!("cache: trace {i} differs from the key"));
            }
            shapes.push(shape);
        }
        let pinned = order.first().and_then(|&i| per_air[i].preprocessed_data.as_ref()).ok_or("cache for a key without preprocessed traces")?;
        let words = width.checked_mul(height).ok_or("cache: codeword too large")?;
        let at = r.array::<SC::F>(words)?;
        let codeword = Words::Cached { bytes: bytes.clone(), at, len: words };
        let mut upper: Vec<Vec<SC::Digest>> = Vec::with_capacity(layers);
        for n in sizes {
            upper.push(r.copy(n)?);
        }
        let hasher = config.hasher();
        for i in 1..upper.len() {
            let parents = upper[i - 1].chunks_exact(2).map(|p| hasher.compress(p[0], p[1])).collect_vec();
            if parents != upper[i] {
                return Err("cache: tree levels do not hash to each other".into());
            }
        }
        if upper.last().and_then(|l| l.first()) != Some(&pinned.commit) {
            return Err("cache: root differs from the key".into());
        }
        let mut traces = Vec::with_capacity(shapes.len());
        for shape in shapes {
            traces.push(match shape {
                None => None,
                Some((width, n, rot)) => {
                    let at = r.array::<SC::F>(n)?;
                    Some(PrepTrace { values: Words::Cached { bytes: bytes.clone(), at, len: n }, width, rot })
                }
            });
        }
        if r.pos != len {
            return Err("cache: trailing bytes".into());
        }
        let leaf = vk.inner.params.whir.leaf;
        Ok(Self { codeword, width, height, rows_per_query, leaf, depth, low, upper, traces })
    }

    /// Number of column openings of the preprocessed trace of `air`, rotated ones included.
    fn opening_count(&self, air: usize) -> Option<usize> {
        self.traces.get(air)?.as_ref().map(|t| t.width + t.rot.iter().filter(|&&r| r).count())
    }

    /// Writes the column openings of every present trace with a preprocessed trace (part 1) at
    /// the batch point `rs`: the trace's prismalinear extension at `(rs[0], rs[1..])`, and at the
    /// next row where the key asks for a rotated opening, as the prover computes them. The traces
    /// are folded in parallel.
    pub fn fill_openings(
        &self,
        l_skip: usize,
        rs: &[SC::EF],
        airs: &[usize],
        openings: &mut [Vec<Vec<SC::EF>>],
    ) -> std::result::Result<(), String>
    where
        SC::EF: p3_field::TwoAdicField,
    {
        use crate::prover::sumcheck::{fold_mle_evals, fold_ple_evals};
        use rayon::prelude::*;
        let eval = |t: &PrepTrace<SC::F>, is_rot: bool| -> std::result::Result<Vec<SC::EF>, String> {
            let view = crate::prover::ColMajorMatrixView::new(t.values.get(), t.width);
            let mut m = fold_ple_evals(l_skip, view.into(), is_rot, rs[0]);
            let mut j = 1;
            while m.height() > 1 {
                let r = *rs.get(j).ok_or("batch point shorter than the trace")?;
                m = fold_mle_evals(m, r);
                j += 1;
            }
            Ok(m.values)
        };
        openings.par_iter_mut().zip(airs.par_iter()).try_for_each(|(parts, &air)| {
            let Some(t) = self.traces.get(air).and_then(Option::as_ref) else {
                return Ok(());
            };
            let (plain, next) = rayon::join(
                || eval(t, false),
                || if t.rot.iter().any(|&r| r) { eval(t, true) } else { Ok(Vec::new()) },
            );
            let (plain, next) = (plain?, next?);
            let part = parts.get_mut(1).ok_or("no preprocessed part")?;
            part.clear();
            for (c, &r) in t.rot.iter().enumerate() {
                part.push(plain[c]);
                if r {
                    part.push(next[c]);
                }
            }
            Ok(())
        })
    }

    fn stride(&self) -> usize {
        self.height / self.rows_per_query
    }

    fn group(&self, index: u64) -> Result<usize> {
        usize::try_from(index)
            .ok()
            .filter(|&i| i < self.stride())
            .ok_or_else(|| invalid("pruned paths: query index out of range"))
    }

    fn group_rows(&self, group: usize) -> Vec<Vec<SC::F>> {
        let (stride, w, cw) = (self.stride(), self.width, self.codeword.get());
        (0..self.rows_per_query).map(|t| cw[(t * stride + group) * w..][..w].to_vec()).collect()
    }

    /// The opened rows of query `index`.
    pub fn rows(&self, index: u64) -> Result<Vec<Vec<SC::F>>> {
        Ok(self.group_rows(self.group(index)?))
    }

    /// The Merkle path of query `index`.
    pub fn path(&self, hasher: &SC::Hasher, index: u64) -> Result<MerkleProof<SC::Digest>> {
        let group = self.group(index)?;
        let base = group >> self.low << self.low;
        let mut level = (base..base + (1 << self.low))
            .map(|g| self.leaf.query_digest::<_, SC::F, _>(hasher, &self.group_rows(g), &[]))
            .collect_vec();
        let mut path = Vec::with_capacity(self.depth);
        let mut pos = group - base;
        while level.len() > 1 {
            path.push(level[pos ^ 1]);
            level = level.chunks_exact(2).map(|p| hasher.compress(p[0], p[1])).collect();
            pos >>= 1;
        }
        let mut pos = group >> self.low;
        for layer in &self.upper[..self.depth - self.low] {
            path.push(layer[pos ^ 1]);
            pos >>= 1;
        }
        Ok(path)
    }
}

/// AIRs of the present traces of `proof` in proof order (by height, then index).
fn trace_airs<SC: StarkProtocolConfig>(proof: &Proof<SC>) -> Vec<usize> {
    let mut order = (0..proof.trace_vdata.len()).filter(|&i| proof.trace_vdata[i].is_some()).collect_vec();
    order.sort_by_key(|&i| (std::cmp::Reverse(proof.trace_vdata[i].as_ref().map_or(0, |v| v.log_height)), i));
    order
}

/// Walks one tree from the opened leaves to the root. `next` is asked for every sibling that is
/// not an ancestor of an opened leaf, level by level, positions ascending. Returns the full path
/// of each query.
fn walk<H: MerkleHasher>(
    hasher: &H,
    depth: usize,
    indices: &[u64],
    leaves: &[H::Digest],
    mut next: impl FnMut(usize, u64) -> Result<H::Digest>,
) -> Result<Vec<MerkleProof<H::Digest>>> {
    if depth > MAX_DEPTH || indices.len() != leaves.len() {
        return Err(invalid("pruned paths: bad tree shape"));
    }
    if indices.iter().any(|&i| i >> depth != 0) {
        return Err(invalid("pruned paths: query index out of range"));
    }
    let mut paths: Vec<MerkleProof<H::Digest>> = indices.iter().map(|_| Vec::with_capacity(depth)).collect();
    // one node per position; of two queries at one position the first decides
    let mut nodes: BTreeMap<u64, H::Digest> = BTreeMap::new();
    for (&i, &leaf) in indices.iter().zip(leaves) {
        nodes.entry(i).or_insert(leaf);
    }
    for level in 0..depth {
        let mut siblings: BTreeMap<u64, H::Digest> = BTreeMap::new();
        let mut parents: BTreeMap<u64, H::Digest> = BTreeMap::new();
        for (&pos, &node) in &nodes {
            let sibling = match nodes.get(&(pos ^ 1)) {
                Some(&s) => s,
                None => next(level, pos)?,
            };
            siblings.insert(pos, sibling);
            let parent = if pos & 1 == 0 { hasher.compress(node, sibling) } else { hasher.compress(sibling, node) };
            parents.insert(pos >> 1, parent);
        }
        for (path, &i) in paths.iter_mut().zip(indices) {
            path.push(siblings[&(i >> level)]);
        }
        nodes = parents;
    }
    Ok(paths)
}

fn initial_leaves<SC: StarkProtocolConfig>(hasher: &SC::Hasher, leaf: MerkleLeaf, w: &WhirProof<SC>, commit: usize) -> Vec<SC::Digest> {
    w.initial_round_opened_rows[commit]
        .iter()
        .enumerate()
        .map(|(_query, rows)| {
            #[cfg(feature = "hiding-merkle")]
            let salt: &[SC::F] = &w.initial_round_salts[commit][_query];
            #[cfg(not(feature = "hiding-merkle"))]
            let salt: &[SC::F] = &[];
            leaf.query_digest(hasher, rows, salt)
        })
        .collect()
}

fn codeword_leaves<SC: StarkProtocolConfig>(hasher: &SC::Hasher, leaf: MerkleLeaf, w: &WhirProof<SC>, round: usize) -> Vec<SC::Digest> {
    w.codeword_opened_values[round]
        .iter()
        .enumerate()
        .map(|(_query, values)| {
            #[cfg(feature = "hiding-merkle")]
            let salt: &[SC::EF] = &w.codeword_salts[round][_query];
            #[cfg(not(feature = "hiding-merkle"))]
            let salt: &[SC::EF] = &[];
            let rows = values.iter().map(std::slice::from_ref).collect_vec();
            leaf.query_digest(hasher, &rows, salt)
        })
        .collect()
}

/// Checks the opened groups before they are hashed: `walk` and the leaf hashing index into them.
fn groups_ok<SC: StarkProtocolConfig>(w: &WhirProof<SC>) -> bool {
    let initial = w.initial_round_opened_rows.iter().all(|c| c.iter().all(|q| q.len().is_power_of_two()));
    let later = w.codeword_opened_values.iter().all(|r| r.iter().all(|q| q.len().is_power_of_two()));
    #[cfg(feature = "hiding-merkle")]
    let salts = w.initial_round_salts.len() == w.initial_round_opened_rows.len()
        && w.initial_round_salts.iter().zip(&w.initial_round_opened_rows).all(|(s, r)| s.len() == r.len())
        && w.codeword_salts.len() == w.codeword_opened_values.len()
        && w.codeword_salts.iter().zip(&w.codeword_opened_values).all(|(s, r)| s.len() == r.len());
    #[cfg(not(feature = "hiding-merkle"))]
    let salts = true;
    initial && later && salts
}

/// The siblings of `paths` that [`walk`] asks for. Refuses paths that are not the ones `walk`
/// rebuilds, so `decode(encode(proof))` is `proof` or `encode` fails.
fn prune<H: MerkleHasher>(
    hasher: &H,
    indices: &[u64],
    leaves: &[H::Digest],
    paths: &[MerkleProof<H::Digest>],
) -> Result<(usize, Vec<H::Digest>)>
where
    H::Digest: Eq,
{
    let depth = paths.first().map_or(0, Vec::len);
    if paths.len() != indices.len() || paths.iter().any(|p| p.len() != depth) {
        return Err(invalid("pruned paths: path count or depth"));
    }
    let mut sent = Vec::new();
    let rebuilt = walk(hasher, depth, indices, leaves, |level, pos| {
        let query = indices.iter().position(|&i| i >> level == pos).expect("position comes from a query");
        let sibling = paths[query][level];
        sent.push(sibling);
        Ok(sibling)
    })?;
    if rebuilt != paths {
        return Err(invalid("pruned paths: paths do not follow from the opened leaves"));
    }
    Ok((depth, sent))
}

fn write_tree<SC: EncodableConfig, W: Write>(depth: usize, sent: &[SC::Digest], writer: &mut W) -> Result<()> {
    depth.encode(writer)?;
    SC::encode_digest_slice(sent, writer)
}

fn read_tree<SC: DecodableConfig, R: Read>(reader: &mut R, queries: usize) -> Result<Tree<SC::Digest>> {
    let depth = usize::decode(reader)?;
    let count = usize::decode(reader)?;
    if depth > MAX_DEPTH || count > depth * queries {
        return Err(invalid("pruned paths: sibling count out of range"));
    }
    Ok(Tree { depth, siblings: SC::decode_digest_n(reader, count)? })
}

/// The siblings of one tree as they are on the wire.
#[derive(Clone, Debug)]
struct Tree<D> {
    depth: usize,
    siblings: Vec<D>,
}

impl<D: Copy> Tree<D> {
    fn paths<H: MerkleHasher<Digest = D>>(&self, hasher: &H, indices: &[u64], leaves: &[D]) -> Result<Vec<MerkleProof<D>>> {
        let mut sent = self.siblings.iter().copied();
        let paths = walk(hasher, self.depth, indices, leaves, |_, _| {
            sent.next().ok_or_else(|| invalid("pruned paths: sibling missing"))
        })?;
        if sent.next().is_some() {
            return Err(invalid("pruned paths: unused sibling"));
        }
        Ok(paths)
    }
}

/// Encodes `proof` without the query indices, without the siblings that follow from its opened
/// leaves, and without the preprocessed openings when `prep` is given. `queries` are the indices
/// the verifier samples for this proof ([`crate::verifier::verify_queries`]).
pub fn encode<SC: EncodableConfig>(
    proof: &Proof<SC>,
    hasher: &SC::Hasher,
    leaf: MerkleLeaf,
    queries: &WhirQueries,
    prep: Option<&PrepTree<SC>>,
) -> Result<Vec<u8>>
where
    SC::Digest: Eq,
{
    let w = &proof.whir_proof;
    if queries.len() != w.codeword_merkle_proofs.len() + 1 || !groups_ok(w) {
        return Err(invalid("pruned paths: rounds or opened groups"));
    }
    let mut stripped = proof.clone();
    if let Some(prep) = prep {
        let (rows, paths) = match (w.initial_round_opened_rows.get(PREP_COMMIT), w.initial_round_merkle_proofs.get(PREP_COMMIT)) {
            (Some(r), Some(p)) if r.len() == queries[0].len() && p.len() == queries[0].len() => (r, p),
            _ => return Err(invalid("pruned paths: no preprocessed commitment")),
        };
        for ((&i, r), p) in queries[0].iter().zip(rows).zip(paths) {
            if *r != prep.rows(i)? || *p != prep.path(hasher, i)? {
                return Err(invalid("pruned paths: preprocessed openings differ from the key's"));
            }
        }
        stripped.whir_proof.initial_round_opened_rows[PREP_COMMIT].iter_mut().flatten().for_each(Vec::clear);
        for (parts, air) in stripped.batch_constraint_proof.column_openings.iter_mut().zip(trace_airs(proof)) {
            match (prep.opening_count(air), parts.get_mut(1)) {
                (Some(n), Some(part)) if part.len() == n => part.clear(),
                (Some(_), _) => return Err(invalid("pruned paths: preprocessed column openings of the wrong shape")),
                (None, _) => {}
            }
        }
    }
    stripped.public_values.clear();
    for paths in stripped
        .whir_proof
        .initial_round_merkle_proofs
        .iter_mut()
        .chain(stripped.whir_proof.codeword_merkle_proofs.iter_mut())
        .flatten()
    {
        paths.clear();
    }
    let mut out = stripped.encode_to_vec()?;
    let version = u32::from_le_bytes(out[..4].try_into().expect("version word"));
    let version = version | WIRE_FLAG_PRUNED_PATHS | WIRE_REVISION << WIRE_REVISION_MASK.trailing_zeros();
    out[..4].copy_from_slice(&version.to_le_bytes());

    for (commit, paths) in w.initial_round_merkle_proofs.iter().enumerate() {
        if prep.is_some() && commit == PREP_COMMIT {
            continue;
        }
        let (depth, sent) = prune(hasher, &queries[0], &initial_leaves(hasher, leaf, w, commit), paths)?;
        write_tree::<SC, _>(depth, &sent, &mut out)?;
    }
    for (round, paths) in w.codeword_merkle_proofs.iter().enumerate() {
        let (depth, sent) = prune(hasher, &queries[round + 1], &codeword_leaves(hasher, leaf, w, round), paths)?;
        write_tree::<SC, _>(depth, &sent, &mut out)?;
    }
    Ok(out)
}

/// Siblings [`encode`] writes for each tree: the initial-round commitments (without the
/// preprocessed one when `prep` is set), then the codeword trees.
pub fn sent_siblings<SC: StarkProtocolConfig>(
    proof: &Proof<SC>,
    hasher: &SC::Hasher,
    leaf: MerkleLeaf,
    queries: &WhirQueries,
    prep: bool,
) -> Result<Vec<usize>>
where
    SC::Digest: Eq,
{
    let w = &proof.whir_proof;
    if queries.len() != w.codeword_merkle_proofs.len() + 1 {
        return Err(invalid("pruned paths: rounds"));
    }
    let mut out = Vec::new();
    for (commit, paths) in w.initial_round_merkle_proofs.iter().enumerate() {
        if !(prep && commit == PREP_COMMIT) {
            out.push(prune(hasher, &queries[0], &initial_leaves(hasher, leaf, w, commit), paths)?.1.len());
        }
    }
    for (round, paths) in w.codeword_merkle_proofs.iter().enumerate() {
        out.push(prune(hasher, &queries[round + 1], &codeword_leaves(hasher, leaf, w, round), paths)?.1.len());
    }
    Ok(out)
}

/// The openings [`decode`] cannot place before the query indices are known: the siblings of
/// every tree, and whether the preprocessed openings come from a [`PrepTree`]. The verifier
/// fills them in round by round ([`crate::verifier::verify_filled`] with [`Openings::fill`]).
#[derive(Clone, Debug)]
pub struct Openings<SC: StarkProtocolConfig> {
    prep: bool,
    leaf: MerkleLeaf,
    initial: Vec<Tree<SC::Digest>>,
    codeword: Vec<Tree<SC::Digest>>,
}

impl<SC: StarkProtocolConfig> Openings<SC>
where
    SC::Digest: Eq,
{
    /// Rebuilds the opened rows and paths of WHIR round `round` for the sampled `indices`. Every
    /// sibling on the wire must be used.
    pub fn fill(
        &self,
        hasher: &SC::Hasher,
        prep: Option<&PrepTree<SC>>,
        round: usize,
        indices: &[u64],
        w: &mut WhirProof<SC>,
    ) -> std::result::Result<(), String> {
        self.fill_round(hasher, prep, round, indices, w).map_err(|e| e.to_string())
    }

    fn fill_round(
        &self,
        hasher: &SC::Hasher,
        prep: Option<&PrepTree<SC>>,
        round: usize,
        indices: &[u64],
        w: &mut WhirProof<SC>,
    ) -> Result<()> {
        if round > 0 {
            let tree = self.codeword.get(round - 1).ok_or_else(|| invalid("pruned paths: round count"))?;
            let leaves = codeword_leaves(hasher, self.leaf, w, round - 1);
            w.codeword_merkle_proofs[round - 1] = tree.paths(hasher, indices, &leaves)?;
            return Ok(());
        }
        for (commit, tree) in self.initial.iter().enumerate() {
            if self.prep && commit == PREP_COMMIT {
                let prep = prep.ok_or_else(|| invalid("pruned paths: no preprocessed commitment"))?;
                w.initial_round_opened_rows[commit] = indices.iter().map(|&i| prep.rows(i)).collect::<Result<_>>()?;
                w.initial_round_merkle_proofs[commit] =
                    indices.iter().map(|&i| prep.path(hasher, i)).collect::<Result<_>>()?;
                continue;
            }
            let leaves = initial_leaves(hasher, self.leaf, w, commit);
            w.initial_round_merkle_proofs[commit] = tree.paths(hasher, indices, &leaves)?;
        }
        Ok(())
    }
}

/// Decodes bytes written by [`encode`] with the same `prep`: the proof with `public_values`,
/// placeholder rows and paths of the right shape where the bytes leave them out, and the
/// [`Openings`] that replace the placeholders during verification.
pub fn decode<SC: DecodableConfig>(
    bytes: &[u8],
    public_values: Vec<Vec<SC::F>>,
    leaf: MerkleLeaf,
    prep: Option<&PrepTree<SC>>,
) -> Result<(Proof<SC>, Openings<SC>)>
where
    SC::Digest: Eq,
{
    decode_with_links(bytes, public_values, leaf, prep, None)
}

/// [`decode`] for keys with Keccak links: the key body gives the shape of the Keccak GKR section.
pub fn decode_with_links<SC: DecodableConfig>(
    bytes: &[u8],
    public_values: Vec<Vec<SC::F>>,
    leaf: MerkleLeaf,
    prep: Option<&PrepTree<SC>>,
    mvk: Option<&crate::keygen::types::MultiStarkVerifyingKey0<SC>>,
) -> Result<(Proof<SC>, Openings<SC>)>
where
    SC::Digest: Eq,
{
    if bytes.len() < 4 {
        return Err(invalid("pruned paths: short input"));
    }
    let version = u32::from_le_bytes(bytes[..4].try_into().expect("version word"));
    if version & WIRE_FLAG_PRUNED_PATHS == 0 {
        return Err(invalid("pruned paths: version word without the flag"));
    }
    let revision = (version & WIRE_REVISION_MASK) >> WIRE_REVISION_MASK.trailing_zeros();
    if revision != WIRE_REVISION {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("pruned paths: encoding revision {revision}, this build reads {WIRE_REVISION}"),
        ));
    }
    let head = (version & !WIRE_FLAG_PRUNED_PATHS & !WIRE_REVISION_MASK).to_le_bytes();
    let mut reader = Cursor::new(&head[..]).chain(Cursor::new(&bytes[4..]));
    let _count = crate::codec::VecCount::start();
    let mut proof = Proof::<SC>::decode_with_links(&mut reader, mvk)?;
    if !proof.public_values.is_empty() {
        return Err(invalid("pruned paths: public values in the bytes"));
    }
    proof.public_values = public_values;
    if let Some(prep) = prep {
        let airs = trace_airs(&proof);
        for (parts, air) in proof.batch_constraint_proof.column_openings.iter_mut().zip(airs) {
            if let Some(n) = prep.opening_count(air) {
                match parts.get_mut(1) {
                    Some(part) if part.is_empty() => *part = vec![SC::EF::ZERO; n],
                    _ => return Err(invalid("pruned paths: preprocessed column openings in the bytes")),
                }
            }
        }
    }
    let filler = proof.common_main_commit;
    let w = &mut proof.whir_proof;
    let stripped = w.initial_round_merkle_proofs.iter().chain(&w.codeword_merkle_proofs).flatten().all(Vec::is_empty);
    if !stripped
        || !groups_ok(w)
        || w.initial_round_merkle_proofs.len() != w.initial_round_opened_rows.len()
        || w.codeword_merkle_proofs.len() != w.codeword_opened_values.len()
    {
        return Err(invalid("pruned paths: paths in the proof body or bad opened groups"));
    }
    let queries = w.initial_round_opened_rows.first().map_or(0, Vec::len);
    if let Some(prep) = prep {
        // the rows filled in below: their number is the key's, or counted when there is no key
        if w.initial_round_opened_rows.get(PREP_COMMIT).is_some_and(|c| c.iter().any(|q| q.len() != prep.rows_per_query)) {
            return Err(invalid("pruned paths: rows per query of the preprocessed commitment"));
        }
        if mvk.is_none() {
            crate::codec::count_vecs(queries.saturating_mul(prep.rows_per_query).saturating_mul(prep.width.div_ceil(8)))?;
        }
    }
    if w.initial_round_opened_rows.iter().any(|c| c.len() != queries) {
        return Err(invalid("pruned paths: query count differs between commitments"));
    }

    let mut initial = Vec::with_capacity(w.initial_round_opened_rows.len());
    for commit in 0..w.initial_round_opened_rows.len() {
        let (depth, tree) = match prep.filter(|_| commit == PREP_COMMIT) {
            Some(prep) => {
                if w.initial_round_opened_rows[commit].iter().flatten().any(|r| !r.is_empty()) {
                    return Err(invalid("pruned paths: preprocessed rows in the bytes"));
                }
                let row = vec![SC::F::ZERO; prep.width];
                for rows in w.initial_round_opened_rows[commit].iter_mut() {
                    rows.iter_mut().for_each(|r| *r = row.clone());
                }
                (prep.depth, Tree { depth: prep.depth, siblings: Vec::new() })
            }
            None => {
                let tree = read_tree::<SC, _>(&mut reader, queries)?;
                (tree.depth, tree)
            }
        };
        crate::codec::count_vecs(queries.saturating_mul(depth + 1))?;
        w.initial_round_merkle_proofs[commit] = vec![vec![filler; depth]; queries];
        initial.push(tree);
    }
    let mut codeword = Vec::with_capacity(w.codeword_opened_values.len());
    for round in 0..w.codeword_opened_values.len() {
        let n = w.codeword_opened_values[round].len();
        let tree = read_tree::<SC, _>(&mut reader, n)?;
        crate::codec::count_vecs(n.saturating_mul(tree.depth + 1))?;
        w.codeword_merkle_proofs[round] = vec![vec![filler; tree.depth]; n];
        codeword.push(tree);
    }
    let mut rest = [0u8; 1];
    if reader.read(&mut rest)? != 0 {
        return Err(invalid("pruned paths: trailing bytes"));
    }
    if prep.is_some_and(|p| p.leaf != leaf) {
        return Err(invalid("pruned paths: preprocessed tree of another leaf mode"));
    }
    Ok((proof, Openings { prep: prep.is_some(), leaf, initial, codeword }))
}
