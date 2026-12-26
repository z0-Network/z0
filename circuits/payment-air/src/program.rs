//! Fixed-shape "program": the wiring of hash instances, byte objects, Merkle levels and
//! equalities for one statement shape. It produces the preprocessed tables (pinned by the
//! verifying key), evaluates a witness natively, and builds all traces.
//!
//! Objects (`ObjId`, 0 reserved): `Blob` (private bytes), `Public` (public values), `Digest`
//! (output blocks of a hash instance), `Node` (128-byte ordered Merkle node from a level).

use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc},
};

use openvm_circuit_primitives::bitwise_op_lookup::{BitwiseOperationLookupAir, BitwiseOperationLookupChip};
use openvm_stark_backend::{p3_field::PrimeCharacteristicRing, p3_matrix::dense::RowMajorMatrix, AirRef};

use crate::{
    assembler::{AssemblerAir, ASM_HEAD, ASM_PER_BYTE},
    bytes::{BlobAir, DigestBytesAir, EqAir, Prep, PublicBytesAir},
    keccakf::{keccakf_split, keccakf_trace, KeccakfPermAir},
    narrow::{
        narrow_sponge_trace, xor_bus, NarrowBlobAir, NarrowDigestBytesAir, NarrowLayout, NarrowMerkleAir,
        NarrowPublicBytesAir, NarrowSpongeAir, XorChip, NARROW_MERKLE_PREP, NARROW_MERKLE_WIDTH,
    },
    merkle::{IndexAir, MerkleAir, DIG, INDEX_BITS, MERKLE_WIDTH, M_BIT, M_CUR, M_LEFT, M_MULT_L, M_MULT_R, M_RIGHT, M_SIB},
    sponge::{pad_message, sponge_message, sponge_trace, SpongeAir, SpongeLayout, SpongeRow},
    F, SC,
};

pub type ObjId = u32;

#[derive(Clone, Debug)]
pub enum Seg {
    Const(Vec<u8>),
    /// `(object, offset, length)`
    Obj(ObjId, usize, usize),
}

#[derive(Clone, Debug)]
pub enum ObjKind {
    Blob,
    Public,
    Digest { hash: usize },
    Node { step: usize },
    /// Bytes provided on the BYTE bus by an AIR outside the program (e.g. the Poseidon2
    /// commitment AIR); the witness supplies the value for native evaluation, and
    /// [`Built::byte_tally`] gives the lookup counts that AIR must provide.
    External,
}

#[derive(Clone, Debug)]
pub struct HashSpec {
    pub rate_lanes: usize,
    pub domain: u8,
    pub segs: Vec<Seg>,
    pub out_blocks: usize,
    pub out_obj: ObjId,
}

impl HashSpec {
    pub fn msg_len(&self) -> usize {
        self.segs.iter().map(|s| match s { Seg::Const(c) => c.len(), Seg::Obj(_, _, n) => *n }).sum()
    }
    pub fn absorb_blocks(&self) -> usize {
        self.msg_len() / (8 * self.rate_lanes) + 1
    }
}

#[derive(Clone, Debug)]
pub struct MerkleStep {
    pub cur: ObjId,
    pub sib: ObjId,
    pub out: ObjId,
    pub level: u32,
    pub send_bit: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum Step {
    Hash(usize),
    Merkle(usize),
}

#[derive(Clone, Debug, Default)]
pub struct Program {
    pub objs: Vec<(ObjKind, usize)>,
    pub hashes: Vec<HashSpec>,
    pub merkle: Vec<MerkleStep>,
    pub steps: Vec<Step>,
    /// `(a, off_a, b, off_b, len)`
    pub eqs: Vec<(ObjId, usize, ObjId, usize, usize)>,
    pub index_cmp: bool,
    /// BYTE lookups made by AIRs outside the program: `(obj, offset, len)`.
    pub extra_lookups: Vec<(ObjId, usize, usize)>,
    /// fixed bytes of objects: `(obj, offset, bytes)`
    pub consts: Vec<(ObjId, usize, Vec<u8>)>,
    /// circuit revision 2: narrow sponge and digest-bytes AIRs (see [`crate::narrow`])
    pub narrow: bool,
    /// narrow sponges whose rows are Keccak-f instances of the proof's Keccak GKR, no Keccak-f
    /// AIRs (`pqzk` builds)
    pub keccak_gkr: bool,
    /// with `keccak_gkr`: the hashes of every rate but the narrowest share one narrow sponge and
    /// one digest-bytes AIR at the widest rate (a smaller rate is the same permutation with
    /// constant zero block bytes past it)
    pub shared_sponge: bool,
}

/// `u32` big-endian length frame, as `hash_fields` / `frame` in z0-relation.
pub fn frame_len(n: usize) -> Seg {
    Seg::Const((n as u32).to_be_bytes().to_vec())
}

impl Program {
    pub fn new() -> Self {
        Self { objs: vec![(ObjKind::Blob, 0)], ..Default::default() }
    }
    fn obj(&mut self, kind: ObjKind, len: usize) -> ObjId {
        self.objs.push((kind, len));
        (self.objs.len() - 1) as ObjId
    }
    pub fn blob(&mut self, len: usize) -> ObjId {
        self.obj(ObjKind::Blob, len)
    }
    pub fn public(&mut self, len: usize) -> ObjId {
        self.obj(ObjKind::Public, len)
    }
    pub fn external(&mut self, len: usize) -> ObjId {
        self.obj(ObjKind::External, len)
    }
    pub fn len_of(&self, o: ObjId) -> usize {
        self.objs[o as usize].1
    }
    pub fn whole(&self, o: ObjId) -> Seg {
        Seg::Obj(o, 0, self.len_of(o))
    }
    pub fn hash(&mut self, rate_lanes: usize, domain: u8, segs: Vec<Seg>, out_blocks: usize) -> ObjId {
        let idx = self.hashes.len();
        let out = self.obj(ObjKind::Digest { hash: idx }, out_blocks * 8 * rate_lanes);
        self.hashes.push(HashSpec { rate_lanes, domain, segs, out_blocks, out_obj: out });
        self.steps.push(Step::Hash(idx));
        out
    }
    /// `hash_fields(domain, fields)` framing: `u32 len || bytes` for the domain and each field.
    pub fn framed(&self, domain: &[u8], fields: &[Seg]) -> Vec<Seg> {
        let mut segs = vec![frame_len(domain.len()), Seg::Const(domain.to_vec())];
        for f in fields {
            let n = match f { Seg::Const(c) => c.len(), Seg::Obj(_, _, n) => *n };
            segs.push(frame_len(n));
            segs.push(f.clone());
        }
        segs
    }
    pub fn merkle_level(&mut self, cur: ObjId, sib: ObjId, level: u32, send_bit: bool) -> ObjId {
        let idx = self.merkle.len();
        let out = self.obj(ObjKind::Node { step: idx }, 2 * DIG);
        self.merkle.push(MerkleStep { cur, sib, out, level, send_bit });
        self.steps.push(Step::Merkle(idx));
        out
    }
    /// Register BYTE lookups of `len` bytes from `obj` at `off` made by an external AIR.
    pub fn lookup(&mut self, obj: ObjId, off: usize, len: usize) {
        self.extra_lookups.push((obj, off, len));
    }
    /// The bytes of `obj` at `off` are the constant `bytes` (ConstAir).
    pub fn assert_const(&mut self, obj: ObjId, off: usize, bytes: &[u8]) {
        self.consts.push((obj, off, bytes.to_vec()));
    }
    pub fn assert_eq(&mut self, a: ObjId, off_a: usize, b: ObjId, off_b: usize, len: usize) {
        self.eqs.push((a, off_a, b, off_b, len));
    }
}

/// Witness assignment: private and public byte objects, Merkle direction bits, origin count.
#[derive(Clone, Debug, Default)]
pub struct Witness {
    pub bytes: HashMap<ObjId, Vec<u8>>,
    pub bits: Vec<bool>,
    pub count: Option<u64>,
}

/// Natively evaluated rows of every AIR. Tests mutate these to build malicious traces.
#[derive(Clone, Debug)]
pub struct Native {
    pub vals: Vec<Vec<u8>>,
    /// per rate (lanes) -> sponge rows in program order
    pub sponge: Vec<(usize, Vec<SpongeRow>)>,
    /// per rate -> assembler rows (main bytes)
    pub asm: Vec<(usize, Vec<Vec<u8>>)>,
    pub merkle_bits: Vec<bool>,
    pub index_bits: Vec<bool>,
    pub count_bits: Vec<bool>,
}

fn resolve(segs: &[Seg], vals: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in segs {
        match s {
            Seg::Const(c) => out.extend_from_slice(c),
            Seg::Obj(o, off, n) => out.extend_from_slice(&vals[*o as usize][*off..off + n]),
        }
    }
    out
}

fn rates(p: &Program) -> Vec<usize> {
    let mut r: Vec<usize> = p.hashes.iter().map(|h| h.rate_lanes).collect();
    r.sort();
    r.dedup();
    r
}

/// Evaluate the program on a witness (honest prover).
pub fn evaluate(p: &Program, w: &Witness) -> Native {
    let mut vals: Vec<Vec<u8>> = p.objs.iter().map(|(_, n)| vec![0; *n]).collect();
    for (o, (kind, n)) in p.objs.iter().enumerate() {
        if matches!(kind, ObjKind::Blob | ObjKind::Public | ObjKind::External) && o > 0 {
            let v = w.bytes.get(&(o as ObjId)).unwrap_or_else(|| panic!("missing object {o}"));
            assert_eq!(v.len(), *n, "object {o} length");
            vals[o] = v.clone();
        }
    }
    let mut sponge: HashMap<usize, Vec<SpongeRow>> = HashMap::new();
    let mut asm: HashMap<usize, Vec<Vec<u8>>> = HashMap::new();
    for step in &p.steps {
        match *step {
            Step::Hash(h) => {
                let spec = &p.hashes[h];
                let msg = resolve(&spec.segs, &vals);
                let layout = SpongeLayout { rate_lanes: spec.rate_lanes };
                let (rows, out) = sponge_message(layout, h as u32, spec.domain, &msg, spec.out_blocks);
                let padded = pad_message(&msg, layout.rate_bytes(), spec.domain);
                asm.entry(spec.rate_lanes)
                    .or_default()
                    .extend(padded.chunks(layout.rate_bytes()).map(|c| c.to_vec()));
                sponge.entry(spec.rate_lanes).or_default().extend(rows);
                vals[spec.out_obj as usize] = out;
            }
            Step::Merkle(i) => {
                let s = &p.merkle[i];
                let bit = w.bits[i];
                let (cur, sib) = (vals[s.cur as usize][..DIG].to_vec(), vals[s.sib as usize][..DIG].to_vec());
                let node = if bit { [sib, cur].concat() } else { [cur, sib].concat() };
                vals[s.out as usize] = node;
            }
        }
    }
    let index_bits: Vec<bool> = if p.index_cmp {
        p.merkle.iter().zip(&w.bits).filter(|(s, _)| s.send_bit).map(|(_, &b)| b).collect()
    } else {
        vec![]
    };
    let count_bits = match w.count {
        Some(c) if p.index_cmp => (0..=INDEX_BITS).map(|l| (c >> l) & 1 == 1).collect(),
        _ => vec![],
    };
    let rs = rates(p);
    Native {
        vals,
        sponge: rs.iter().map(|&r| (r, sponge.remove(&r).unwrap_or_default())).collect(),
        asm: rs.iter().map(|&r| (r, asm.remove(&r).unwrap_or_default())).collect(),
        merkle_bits: w.bits.clone(),
        index_bits,
        count_bits,
    }
}

/// Distinct perm-id ranges per sponge AIR (the Keccak bus is shared).
pub fn id_base(rate_lanes: usize) -> u32 {
    (rate_lanes as u32) << 24
}

pub struct Built {
    pub airs: Vec<AirRef<SC>>,
    pub traces: Vec<(RowMajorMatrix<F>, Vec<F>)>,
    pub names: Vec<String>,
    /// BYTE lookup counts per `(obj, offset)` (for external key providers).
    pub byte_tally: HashMap<(ObjId, usize), u32>,
    /// Narrow programs: the byte XOR table's counts. Its AIR is the last of the program; AIRs
    /// added later that use the table count here and refresh that trace ([`Built::xor_trace`]).
    pub xor: Option<XorChip>,
}

impl Built {
    /// The XOR table trace from the counts so far (the counts are kept).
    pub fn xor_trace(chip: &XorChip) -> RowMajorMatrix<F> {
        let copy = BitwiseOperationLookupChip::<8>::new(xor_bus());
        for (a, b) in copy.count_range.iter().zip(&chip.count_range) {
            a.store(b.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        for (a, b) in copy.count_xor.iter().zip(&chip.count_xor) {
            a.store(b.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        copy.generate_trace()
    }
}

/// Build all AIRs (with their preprocessed wiring) and traces from native rows.
pub fn build(p: &Program, n: &Native) -> Built {
    let mut airs: Vec<AirRef<SC>> = vec![];
    let mut traces = vec![];
    let mut names = vec![];

    // ---- static lookup tallies ----
    let mut byte_tally: HashMap<(ObjId, usize), u32> = HashMap::new();
    for spec in &p.hashes {
        let mut pos = 0;
        for s in &spec.segs {
            match s {
                Seg::Const(c) => pos += c.len(),
                Seg::Obj(o, off, len) => {
                    for k in 0..*len {
                        *byte_tally.entry((*o, off + k)).or_default() += 1;
                    }
                    pos += len;
                }
            }
        }
        let _ = pos;
    }
    for s in &p.merkle {
        for i in 0..DIG {
            *byte_tally.entry((s.cur, i)).or_default() += 1;
            *byte_tally.entry((s.sib, i)).or_default() += 1;
        }
    }
    for &(a, oa, b, ob, len) in &p.eqs {
        for k in 0..len {
            *byte_tally.entry((a, oa + k)).or_default() += 1;
            *byte_tally.entry((b, ob + k)).or_default() += 1;
        }
    }
    for (o, off, bytes) in &p.consts {
        for k in 0..bytes.len() {
            *byte_tally.entry((*o, off + k)).or_default() += 1;
        }
    }
    for &(o, off, len) in &p.extra_lookups {
        for k in 0..len {
            *byte_tally.entry((o, off + k)).or_default() += 1;
        }
    }
    let tally = |o: ObjId, off: usize| F::from_u32(*byte_tally.get(&(o, off)).unwrap_or(&0));

    // ---- Keccak-f + sponges ----
    let xor: Option<XorChip> = p.narrow.then(|| Arc::new(BitwiseOperationLookupChip::<8>::new(xor_bus())));
    let mut pres = vec![];
    let mut ids = vec![];
    let mut sponge_parts = vec![];
    let shared = shared_rates(p, n);
    let wide = shared.iter().copied().max();
    let mut one = wide.map(|l| (Prep::new(NarrowLayout { rate_lanes: l }.prep_width()), Vec::new(), 0));
    for (r, rows) in &n.sponge {
        let mut rows = rows.clone();
        let layout = SpongeLayout { rate_lanes: *r };
        // OUT multiplicities: one digest-bytes row per output block
        for row in rows.iter_mut() {
            row.out_mult = u32::from(row.is_pad || row.is_sq);
        }
        let base = id_base(*r);
        for (i, row) in rows.iter().enumerate() {
            pres.push(row.pre);
            ids.push(base + i as u32);
        }
        if let (true, Some(lanes), Some((prep, all, id))) = (shared.contains(r), wide, one.as_mut()) {
            *id = narrow_sponge_rows(p, *r, lanes, base, prep);
            all.extend(rows.into_iter().map(|mut row| {
                row.block.resize(8 * lanes, 0);
                row
            }));
            continue;
        }
        if let Some(x) = &xor {
            let layout = NarrowLayout { rate_lanes: *r };
            let prep = narrow_sponge_prep(p, *r, base);
            let gkr = p.keccak_gkr;
            let t = narrow_sponge_trace::<F>(layout, &rows, prep.height(), x, gkr);
            sponge_parts.push((format!("sponge_r{r}"), Arc::new(NarrowSpongeAir { layout, prep, gkr }) as AirRef<SC>, t));
            continue;
        }
        let mut t = sponge_trace::<F>(layout, &rows);
        for i in 0..t.values.len() / t.width {
            t.values[i * t.width + SpongeLayout::PERM_ID] = F::from_u32(base + i as u32);
        }
        sponge_parts.push((format!("sponge_r{r}"), Arc::new(SpongeAir { layout, id_base: base }), t));
    }
    if let (Some(lanes), Some((prep, all, id)), Some(x)) = (wide, one.take(), &xor) {
        let prep = pad_sponge_prep(prep, id);
        let layout = NarrowLayout { rate_lanes: lanes };
        let t = narrow_sponge_trace::<F>(layout, &all, prep.height(), x, true);
        sponge_parts.push(("sponge".into(), Arc::new(NarrowSpongeAir { layout, prep, gkr: true }) as AirRef<SC>, t));
    }
    // the permutations are spread over one or two Keccak-f instances (less padding); ids stay
    // unique across instances, so the KECCAK_STATE multiset is unchanged
    let mut start = 0;
    let split = if p.keccak_gkr { vec![] } else { keccakf_split(pres.len()) };
    for k in split {
        airs.push(Arc::new(KeccakfPermAir { keccakf_state_bus: openvm_stark_backend::interaction::PermutationCheckBus::new(crate::bus::KECCAK_STATE_BUS) }));
        traces.push((keccakf_trace::<F>(&pres[start..start + k], &ids[start..start + k]), vec![]));
        names.push("keccakf".into());
        start += k;
    }
    for (name, air, t) in sponge_parts {
        names.push(name);
        airs.push(air);
        traces.push((t, vec![]));
    }

    // ---- assemblers ----
    for (r, blocks) in n.asm.iter().filter(|_| !p.narrow) {
        let rb = 8 * r;
        let pw = AssemblerAir::prep_width(*r);
        let mut prep = Prep::new(pw);
        let mut main = Vec::new();
        let mut bi = 0;
        for (h, spec) in p.hashes.iter().enumerate().filter(|(_, s)| s.rate_lanes == *r) {
            // static byte sources of the padded message
            let mlen = spec.msg_len();
            let mut src: Vec<Option<(ObjId, usize)>> = Vec::with_capacity(mlen);
            for s in &spec.segs {
                match s {
                    Seg::Const(c) => src.extend(std::iter::repeat_n(None, c.len())),
                    Seg::Obj(o, off, len) => src.extend((0..*len).map(|k| Some((*o, off + k)))),
                }
            }
            let nabs = spec.absorb_blocks();
            let padded_const = pad_message(&vec![0u8; mlen], rb, spec.domain);
            for b in 0..nabs {
                let block = &blocks[bi];
                bi += 1;
                let len = if b + 1 == nabs { mlen - b * rb } else { rb };
                let mut row = vec![1, h as u32, b as u32, spec.domain as u32, len as u32];
                for i in 0..rb {
                    let pos = b * rb + i;
                    match src.get(pos).copied().flatten() {
                        Some((o, off)) => row.extend_from_slice(&[0, 0, 1, o, off as u32]),
                        None => {
                            // constant: either a message constant or padding
                            let c = if pos < mlen {
                                resolve_const(&spec.segs, pos)
                            } else {
                                padded_const[pos]
                            };
                            row.extend_from_slice(&[1, c as u32, 0, 0, 0]);
                        }
                    }
                }
                debug_assert_eq!(row.len(), pw);
                prep.push(&row);
                main.extend(block.iter().map(|&x| F::from_u8(x)));
            }
        }
        let prep = prep.padded();
        main.resize(prep.height() * rb, F::ZERO);
        let _ = (ASM_HEAD, ASM_PER_BYTE);
        names.push(format!("assembler_r{r}"));
        airs.push(Arc::new(AssemblerAir { rate_lanes: *r, prep }));
        traces.push((RowMajorMatrix::new(main, rb), vec![]));
    }

    // ---- digest bytes ----
    let mut groups: Vec<(usize, Vec<usize>)> =
        n.sponge.iter().filter(|(r, _)| !shared.contains(r)).map(|(r, _)| (*r, vec![*r])).collect();
    groups.extend(wide.map(|l| (l, shared.clone())));
    let posts: std::collections::HashMap<(u32, u32), [u64; 25]> =
        n.sponge.iter().flat_map(|(_, rows)| rows.iter().map(|row| ((row.inst, row.blk), row.post))).collect();
    for (r, rates) in &groups {
        let rb = 8 * r;
        let mut prep = Prep::new(if p.narrow { 5 + rb } else { 5 });
        let mut main = Vec::new();
        for (h, spec) in p.hashes.iter().enumerate().filter(|(_, s)| rates.contains(&s.rate_lanes)) {
            let nabs = spec.absorb_blocks();
            let hb = 8 * spec.rate_lanes;
            for k in 0..spec.out_blocks {
                let head = [1, h as u32, (nabs - 1 + k) as u32, spec.out_obj, (k * hb) as u32];
                let out = &n.vals[spec.out_obj as usize][k * hb..(k + 1) * hb];
                let state: Vec<u8>;
                let bytes = if rates.len() > 1 {
                    let post = posts[&(h as u32, (nabs - 1 + k) as u32)];
                    state = (0..rb).map(|i| (post[i / 8] >> (8 * (i % 8))) as u8).collect();
                    assert_eq!(&state[..hb], out, "squeeze block of hash {h}");
                    &state[..]
                } else {
                    out
                };
                if let Some(x) = &xor {
                    let mults = (0..rb).map(|i| if i < hb { *byte_tally.get(&(spec.out_obj, k * hb + i)).unwrap_or(&0) } else { 0 });
                    prep.push(&head.into_iter().chain(mults).collect::<Vec<u32>>());
                    main.extend(bytes.iter().map(|&b| F::from_u8(b)));
                    for pair in bytes.chunks(2) {
                        x.request_range(pair[0] as u32, pair[1] as u32);
                    }
                    continue;
                }
                prep.push(&head);
                for &b in bytes {
                    for t in 0..8 {
                        main.push(F::from_u8((b >> t) & 1));
                    }
                }
                for i in 0..rb {
                    main.push(tally(spec.out_obj, k * rb + i));
                }
            }
        }
        let prep = prep.padded();
        let w = if p.narrow { rb } else { 9 * rb };
        main.resize(prep.height() * w, F::ZERO);
        names.push(if rates.len() > 1 { "digest_bytes".into() } else { format!("digest_bytes_r{r}") });
        if p.narrow {
            airs.push(Arc::new(NarrowDigestBytesAir { rate_lanes: *r, prep }));
        } else {
            airs.push(Arc::new(DigestBytesAir { rate_lanes: *r, prep }));
        }
        traces.push((RowMajorMatrix::new(main, w), vec![]));
    }

    // ---- blob ----
    if let Some(x) = &xor {
        let mut prep = Prep::new(4);
        let mut main = Vec::new();
        for (o, (kind, len)) in p.objs.iter().enumerate().skip(1) {
            if matches!(kind, ObjKind::Blob) {
                for off in 0..*len {
                    prep.push(&[1, o as u32, off as u32, *byte_tally.get(&(o as ObjId, off)).unwrap_or(&0)]);
                    let b = n.vals[o][off];
                    x.request_range(b as u32, 0);
                    main.push(F::from_u8(b));
                }
            }
        }
        if prep.height() > 0 {
            let prep = prep.padded();
            main.resize(prep.height(), F::ZERO);
            names.push("blob".into());
            airs.push(Arc::new(NarrowBlobAir { prep }));
            traces.push((RowMajorMatrix::new(main, 1), vec![]));
        }
    } else {
        let mut prep = Prep::new(3);
        let mut main = Vec::new();
        for (o, (kind, len)) in p.objs.iter().enumerate().skip(1) {
            if matches!(kind, ObjKind::Blob) {
                for off in 0..*len {
                    prep.push(&[1, o as u32, off as u32]);
                    let b = n.vals[o][off];
                    for t in 0..8 {
                        main.push(F::from_u8((b >> t) & 1));
                    }
                    main.push(tally(o as ObjId, off));
                }
            }
        }
        if prep.height() > 0 {
            let prep = prep.padded();
            main.resize(prep.height() * 9, F::ZERO);
            names.push("blob".into());
            airs.push(Arc::new(BlobAir { prep }));
            traces.push((RowMajorMatrix::new(main, 9), vec![]));
        }
    }

    // ---- public bytes ----
    {
        let mut keys = vec![];
        let mut vals = vec![];
        for (o, (kind, len)) in p.objs.iter().enumerate().skip(1) {
            if matches!(kind, ObjKind::Public) {
                for off in 0..*len {
                    keys.push((o as u32, off as u32));
                    vals.push(F::from_u8(n.vals[o][off]));
                }
            }
        }
        if !keys.is_empty() && p.narrow {
            names.push("public".into());
            let mults = keys.iter().map(|&(o, off)| *byte_tally.get(&(o, off as usize)).unwrap_or(&0)).collect();
            let air = NarrowPublicBytesAir { keys, mults };
            let h = air.height();
            airs.push(Arc::new(air));
            traces.push((RowMajorMatrix::new(vec![F::ZERO; h], 1), vals));
        } else if !keys.is_empty() {
            names.push("public".into());
            let air = PublicBytesAir { keys };
            let main = air.trace(&vals, &|o, off| tally(o, off as usize));
            airs.push(Arc::new(air));
            traces.push((main, vals));
        }
    }

    // ---- Merkle ----
    if !p.merkle.is_empty() && p.narrow {
        let mut prep = Prep::new(NARROW_MERKLE_PREP);
        let mut main = Vec::new();
        for (i, s) in p.merkle.iter().enumerate() {
            let mut row = vec![1, s.level, s.cur, s.sib, s.out, u32::from(s.send_bit)];
            row.extend((0..2 * DIG).map(|k| *byte_tally.get(&(s.out, k)).unwrap_or(&0)));
            prep.push(&row);
            main.push(F::from_bool(n.merkle_bits[i]));
            main.extend(n.vals[s.cur as usize][..DIG].iter().map(|&b| F::from_u8(b)));
            main.extend(n.vals[s.sib as usize][..DIG].iter().map(|&b| F::from_u8(b)));
        }
        let prep = prep.padded();
        main.resize(prep.height() * NARROW_MERKLE_WIDTH, F::ZERO);
        names.push("merkle".into());
        airs.push(Arc::new(NarrowMerkleAir { prep }));
        traces.push((RowMajorMatrix::new(main, NARROW_MERKLE_WIDTH), vec![]));
    } else if !p.merkle.is_empty() {
        let mut prep = Prep::new(6);
        let mut main = Vec::new();
        for (i, s) in p.merkle.iter().enumerate() {
            prep.push(&[1, s.level, s.cur, s.sib, s.out, u32::from(s.send_bit)]);
            let bit = n.merkle_bits[i];
            let cur = &n.vals[s.cur as usize][..DIG];
            let sib = &n.vals[s.sib as usize][..DIG];
            let mut row = vec![F::ZERO; MERKLE_WIDTH];
            row[M_BIT] = F::from_bool(bit);
            for k in 0..DIG {
                row[M_CUR + k] = F::from_u8(cur[k]);
                row[M_SIB + k] = F::from_u8(sib[k]);
                let (l, r) = if bit { (sib[k], cur[k]) } else { (cur[k], sib[k]) };
                row[M_LEFT + k] = F::from_u8(l);
                row[M_RIGHT + k] = F::from_u8(r);
                row[M_MULT_L + k] = tally(s.out, k);
                row[M_MULT_R + k] = tally(s.out, DIG + k);
            }
            main.extend(row);
        }
        let prep = prep.padded();
        main.resize(prep.height() * MERKLE_WIDTH, F::ZERO);
        names.push("merkle".into());
        airs.push(Arc::new(MerkleAir { prep }));
        traces.push((RowMajorMatrix::new(main, MERKLE_WIDTH), vec![]));
    }

    // ---- index comparator ----
    if p.index_cmp {
        let c = &n.count_bits;
        let paths = n.index_bits.len() / INDEX_BITS;
        assert_eq!(paths * INDEX_BITS, n.index_bits.len());
        let mut prep = Prep::new(2);
        let mut main = vec![];
        let row = |b: &[bool]| -> Vec<F> {
            let mut r = vec![F::ZERO; 2 * INDEX_BITS];
            let mut s = false;
            for l in 0..INDEX_BITS {
                r[l] = F::from_bool(b[l]);
                s = (c[l] && !b[l]) || (c[l] == b[l] && s);
                r[INDEX_BITS + l] = F::from_bool(s);
            }
            r
        };
        for u in 0..paths {
            prep.push(&[1, (INDEX_BITS * u) as u32]);
            main.extend(row(&n.index_bits[INDEX_BITS * u..INDEX_BITS * (u + 1)]));
        }
        let prep = prep.padded();
        while main.len() < prep.height() * 2 * INDEX_BITS {
            main.extend(row(&[false; INDEX_BITS]));
        }
        names.push("index".into());
        airs.push(Arc::new(IndexAir { prep }));
        traces.push((RowMajorMatrix::new(main, 2 * INDEX_BITS), c.iter().map(|&x| F::from_bool(x)).collect()));
    }

    // ---- equalities ----
    if !p.eqs.is_empty() {
        let mut prep = Prep::new(5);
        let mut main = Vec::new();
        for &(a, oa, b, ob, len) in &p.eqs {
            for k in 0..len {
                prep.push(&[1, a, b, (oa + k) as u32, (ob + k) as u32]);
                main.push(F::from_u8(n.vals[a as usize][oa + k]));
            }
        }
        let prep = prep.padded();
        main.resize(prep.height(), F::ZERO);
        names.push("eq".into());
        airs.push(Arc::new(EqAir { prep }));
        traces.push((RowMajorMatrix::new(main, 1), vec![]));
    }

    // ---- constants ----
    if !p.consts.is_empty() {
        let mut prep = Prep::new(4);
        for (o, off, bytes) in &p.consts {
            for (k, &b) in bytes.iter().enumerate() {
                prep.push(&[1, *o, (off + k) as u32, b as u32]);
            }
        }
        let prep = prep.padded();
        let h = prep.height();
        names.push("const".into());
        airs.push(Arc::new(crate::bytes::ConstAir { prep }));
        traces.push((RowMajorMatrix::new(vec![F::ZERO; h], 1), vec![]));
    }

    if let Some(x) = &xor {
        names.push("xor".into());
        airs.push(Arc::new(BitwiseOperationLookupAir::<8>::new(xor_bus())));
        traces.push((Built::xor_trace(x), vec![]));
    }

    Built { airs, traces, names, byte_tally, xor }
}

/// The AIR names [`build`] gives `p` and `n`, in order, without building any trace.
pub fn air_names(p: &Program, n: &Native) -> Vec<String> {
    let has = |k: fn(&ObjKind) -> bool| p.objs.iter().skip(1).any(|(kind, len)| k(kind) && *len > 0);
    let perms = n.sponge.iter().map(|(_, rows)| rows.len()).sum();
    let split = if p.keccak_gkr { vec![] } else { keccakf_split(perms) };
    let mut names: Vec<String> = split.iter().map(|_| "keccakf".into()).collect();
    let shared = shared_rates(p, n);
    let own = n.sponge.iter().filter(|(r, _)| !shared.contains(r));
    names.extend(own.clone().map(|(r, _)| format!("sponge_r{r}")));
    if !shared.is_empty() {
        names.push("sponge".into());
    }
    names.extend(n.asm.iter().filter(|_| !p.narrow).map(|(r, _)| format!("assembler_r{r}")));
    names.extend(own.map(|(r, _)| format!("digest_bytes_r{r}")));
    if !shared.is_empty() {
        names.push("digest_bytes".into());
    }
    let flags = [
        (has(|k| matches!(k, ObjKind::Blob)), "blob"),
        (has(|k| matches!(k, ObjKind::Public)), "public"),
        (!p.merkle.is_empty(), "merkle"),
        (p.index_cmp, "index"),
        (!p.eqs.is_empty(), "eq"),
        (!p.consts.is_empty(), "const"),
    ];
    names.extend(flags.iter().filter(|(on, _)| *on).map(|(_, name)| name.to_string()));
    if p.narrow {
        names.push("xor".into());
    }
    names
}

/// The rates whose hashes share one sponge ([`Program::shared_sponge`]); empty when not two or more.
fn shared_rates(p: &Program, n: &Native) -> Vec<usize> {
    let rates: Vec<usize> = n.sponge.iter().map(|(r, _)| *r).collect();
    let Some(&low) = rates.iter().min().filter(|_| p.shared_sponge && p.keccak_gkr) else { return vec![] };
    let shared: Vec<usize> = rates.into_iter().filter(|&r| r != low).collect();
    if shared.len() < 2 { vec![] } else { shared }
}

/// Preprocessed rows of the narrow sponge of rate `r` (see [`NarrowSpongeAir`]), from the
/// program alone: per hash in step order its absorb blocks, then its squeeze blocks.
fn narrow_sponge_prep(p: &Program, r: usize, base: u32) -> Prep {
    let mut prep = Prep::new(NarrowLayout { rate_lanes: r }.prep_width());
    let id = narrow_sponge_rows(p, r, r, base, &mut prep);
    pad_sponge_prep(prep, id)
}

/// The rows of the hashes of rate `r` in a sponge of `lanes` lanes (block bytes past the rate are
/// constant zero); returns the next permutation id.
fn narrow_sponge_rows(p: &Program, r: usize, lanes: usize, base: u32, prep: &mut Prep) -> u32 {
    let rb = 8 * r;
    let mut id = base;
    for step in &p.steps {
        let Step::Hash(h) = *step else { continue };
        let spec = &p.hashes[h];
        if spec.rate_lanes != r {
            continue;
        }
        let mlen = spec.msg_len();
        let mut src: Vec<Option<(ObjId, usize)>> = Vec::with_capacity(mlen);
        for s in &spec.segs {
            match s {
                Seg::Const(c) => src.extend(std::iter::repeat_n(None, c.len())),
                Seg::Obj(o, off, len) => src.extend((0..*len).map(|k| Some((*o, off + k)))),
            }
        }
        let nabs = spec.absorb_blocks();
        let padded_const = pad_message(&vec![0u8; mlen], rb, spec.domain);
        for b in 0..nabs + spec.out_blocks - 1 {
            let mut row = vec![id, 1, (b == 0) as u32, h as u32, b as u32, (b + 1 >= nabs) as u32];
            for i in 0..rb {
                let pos = b * rb + i;
                match src.get(pos).copied().flatten() {
                    Some((o, off)) if b < nabs => row.extend_from_slice(&[0, 0, 1, o, off as u32]),
                    _ => {
                        let c = if b >= nabs {
                            0
                        } else if pos < mlen {
                            resolve_const(&spec.segs, pos)
                        } else {
                            padded_const[pos]
                        };
                        row.extend_from_slice(&[1, c as u32, 0, 0, 0]);
                    }
                }
            }
            for _ in rb..8 * lanes {
                row.extend_from_slice(&[1, 0, 0, 0, 0]);
            }
            prep.push(&row);
            id += 1;
        }
    }
    id
}

fn pad_sponge_prep(mut prep: Prep, mut id: u32) -> Prep {
    let w = prep.width;
    let height = prep.height().next_power_of_two().max(1);
    while prep.height() < height {
        let mut row = vec![0; w];
        row[NarrowLayout::P_PERM_ID] = id;
        prep.push(&row);
        id += 1;
    }
    prep
}

fn resolve_const(segs: &[Seg], pos: usize) -> u8 {
    let mut at = 0;
    for s in segs {
        let n = match s { Seg::Const(c) => c.len(), Seg::Obj(_, _, n) => *n };
        if pos < at + n {
            if let Seg::Const(c) = s {
                return c[pos - at];
            }
            unreachable!("not a constant position");
        }
        at += n;
    }
    unreachable!()
}
