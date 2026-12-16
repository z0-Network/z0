//! z0 fork: a denser byte form of the [`crate::pruned_paths`] encoding.
//!
//! [`compress`] rewrites pruned bytes without changing what they hold: every length word becomes a
//! LEB128 varint, and the field elements, packed or plain, move into one stream after the words.
//! In that stream each block of [`BLOCK`] elements is one integer below `p^BLOCK`, written in
//! [`BLOCK_BITS`] bits; a shorter last block takes 31 bits per element. [`expand`] gives back the
//! exact pruned bytes, which then decode and verify as before.
//!
//! Both directions accept only the one encoding of their content: minimal varints, elements and
//! blocks below the field order and its power, zero pad bits, no trailing bytes. The layout walk
//! follows the encoder of [`crate::proof`] and [`crate::pruned_paths`] for the zero-knowledge
//! format with 31-bit packing; it never reads a field element to find the layout.
//!
//! Only for BabyBear configurations with `zk`, hiding Merkle leaves and 31-bit packing: the field
//! order, the block width and the packed runs are fixed here, [`Layout`] only sets the widths.
//!
//! Resources are bounded by the input: at most [`MAX_WORDS`] length words, at most
//! `len + 2 * MAX_WORDS` layout steps, a few bytes of heap per input byte, and [`expand`] refuses
//! an output above the limit its caller passes.

use std::{
    io::{Error, ErrorKind, Result},
    ops::Range,
};

use crate::{
    codec::{decode_packed31, encode_packed31, WIRE_FLAG_PACKED31},
    pruned_paths::{PREP_COMMIT, WIRE_FLAG_PRUNED_PATHS},
};

/// Version-word flag of the dense form.
pub const WIRE_FLAG_DENSE: u32 = 0x0010_0000;
/// Every bit a launch version word can set, whatever features this build has: codec versions 3
/// and 0x7a6b0003, compact paths, packed runs, pruned paths and their revision.
const LAUNCH_BITS: u32 = 3
    | 0x7a6b_0003
    | 0x0100_0000
    | WIRE_FLAG_PACKED31
    | WIRE_FLAG_PRUNED_PATHS
    | crate::pruned_paths::WIRE_REVISION_MASK
    | crate::proof::PROOF_WIRE_VERSION;
const _: () = assert!(WIRE_FLAG_DENSE & LAUNCH_BITS == 0);

/// Elements per block of the element stream.
pub const BLOCK: usize = 11;
/// Bits of a full block: the bit length of `p^11 - 1` for the BabyBear prime.
pub const BLOCK_BITS: usize = 340;

const P: u32 = 0x7800_0001;
const LIMBS: usize = 11;
/// Largest length word the walk accepts.
const MAX_COUNT: usize = 1 << 22;
/// Most length words in one proof; real ones have under 600.
pub const MAX_WORDS: usize = 4096;
/// Absolute cap on layout steps, empty runs included; the input length caps them first.
const MAX_STEPS: usize = 1 << 24;
const MAX_SALT_WIDTH: usize = 64;

/// Field and digest widths of the encoded configuration (BabyBear configurations only).
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    /// base field elements per extension field element
    pub ext: usize,
    /// base field elements per digest
    pub digest: usize,
}

impl Layout {
    /// Poseidon2-BabyBear-24 digests over BabyBear^10, the zero-knowledge payment suites.
    pub const P24_D10: Self = Self { ext: 10, digest: 16 };
}

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, format!("dense wire: {message}"))
}

// 12 bytes each; Bytes is a range of the input
#[derive(Clone, Copy, Debug)]
enum Op {
    Word(u32),
    Bytes(u32, u32),
    Packed(u32),
    Plain(u32),
}

/// Reads one encoding and records its layout. Pruned bytes give the elements as they are read;
/// dense bytes give only the counts, the stream follows the words.
struct Reader<'a> {
    src: &'a [u8],
    pos: usize,
    dense: bool,
    ops: Vec<Op>,
    elems: Vec<u32>,
    count: usize,
    words: usize,
    steps: usize,
    max_steps: usize,
    marks: Vec<(&'static str, usize)>,
}

impl<'a> Reader<'a> {
    fn new(src: &'a [u8], pos: usize, dense: bool) -> Self {
        let max_steps = src.len().saturating_add(2 * MAX_WORDS).min(MAX_STEPS);
        Reader {
            src,
            pos,
            dense,
            ops: vec![],
            elems: vec![],
            count: 0,
            words: 0,
            steps: 0,
            max_steps,
            marks: vec![],
        }
    }

    /// Starts the part `name` of the element stream.
    fn at(&mut self, name: &'static str) {
        self.marks.push((name, self.count));
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let src = self.src;
        let end = self.pos.checked_add(n).filter(|&e| e <= src.len()).ok_or_else(|| invalid("short input"))?;
        let out = &src[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn step(&mut self) -> Result<()> {
        self.steps += 1;
        if self.steps > self.max_steps {
            return Err(invalid("too many layout steps"));
        }
        Ok(())
    }

    fn word(&mut self) -> Result<usize> {
        self.step()?;
        self.words += 1;
        if self.words > MAX_WORDS {
            return Err(invalid("too many length words"));
        }
        let v = if self.dense {
            let mut v = 0u64;
            let mut i = 0;
            loop {
                let b = self.take(1)?[0];
                v |= u64::from(b & 0x7f) << (7 * i);
                i += 1;
                if b & 0x80 == 0 {
                    if i > 1 && b == 0 {
                        return Err(invalid("varint not minimal"));
                    }
                    break;
                }
                if i == 5 {
                    return Err(invalid("varint too long"));
                }
            }
            u32::try_from(v).map_err(|_| invalid("varint above 32 bits"))?
        } else {
            u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes"))
        };
        self.ops.push(Op::Word(v));
        Ok(v as usize)
    }

    fn count(&mut self) -> Result<usize> {
        let n = self.word()?;
        if n > MAX_COUNT {
            return Err(invalid("length word out of range"));
        }
        Ok(n)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.step()?;
        let at = self.pos;
        let b = self.take(n)?;
        self.ops.push(Op::Bytes(at as u32, n as u32));
        Ok(b)
    }

    fn elements(&mut self, n: usize, packed: bool) -> Result<()> {
        self.step()?;
        if n == 0 {
            return Ok(());
        }
        self.count = self.count.checked_add(n).ok_or_else(|| invalid("element count overflow"))?;
        if self.dense {
            // every element costs more than 30 bits of the input
            if self.count.saturating_mul(30) > self.src.len().saturating_mul(8) {
                return Err(invalid("more elements than the input holds"));
            }
        } else if packed {
            let len = (31 * n).div_ceil(8);
            let mut run = self.take(len)?;
            self.elems.extend(decode_packed31(&mut run, n, P).map_err(|e| invalid(&e.to_string()))?);
        } else {
            for c in self.take(4 * n)?.chunks_exact(4) {
                let v = u32::from_le_bytes(c.try_into().expect("4 bytes"));
                if v >= P {
                    return Err(invalid("plain element not below the field order"));
                }
                self.elems.push(v);
            }
        }
        let n = n as u32;
        self.ops.push(if packed { Op::Packed(n) } else { Op::Plain(n) });
        Ok(())
    }

    fn packed(&mut self, n: usize) -> Result<()> {
        self.elements(n, true)
    }

    fn plain(&mut self, n: usize) -> Result<()> {
        self.elements(n, false)
    }
}

fn mul(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b).ok_or_else(|| invalid("size overflow"))
}

/// The layout after the version word, as `Proof::encode` and `pruned_paths::encode` write it.
fn walk(r: &mut Reader<'_>, l: Layout, prep: bool) -> Result<()> {
    let (d, h) = (l.ext, l.digest);
    r.at("main commitment");
    r.plain(h)?;
    let num_airs = r.count()?;
    let bitmap = r.bytes(num_airs.div_ceil(8))?;
    let present = (0..num_airs).filter(|&i| bitmap[i / 8] >> (i % 8) & 1 == 1).count();
    for _ in 0..present {
        r.word()?;
        let n = r.count()?;
        r.packed(mul(n, h)?)?;
    }
    for _ in 0..r.count()? {
        let n = r.count()?;
        r.packed(n)?;
    }
    r.at("plain GKR part");
    r.plain(1)?;
    r.plain(d)?;
    let layers = r.count()?;
    r.plain(mul(layers, 4 * d)?)?;
    for n in 1..layers {
        for _ in 0..n {
            r.packed(3 * d)?;
        }
    }
    r.at("batch sumcheck");
    let airs = r.count()?;
    r.packed(mul(airs, d)?)?;
    r.packed(mul(airs, d)?)?;
    let n = r.count()?;
    r.packed(mul(n, d)?)?;
    let rounds = r.count()?;
    if rounds > 0 {
        let w = r.count()?;
        for _ in 0..rounds {
            r.packed(mul(w, d)?)?;
        }
    }
    r.at("column openings");
    for _ in 0..airs {
        for _ in 0..r.count()? {
            let n = r.count()?;
            r.packed(mul(n, d)?)?;
        }
    }
    r.at("stacked reduction");
    let n = r.count()?;
    r.packed(mul(n, d)?)?;
    for _ in 0..r.count()? {
        r.packed(2 * d)?;
    }
    for _ in 0..r.count()? {
        let n = r.count()?;
        r.packed(mul(n, d)?)?;
    }
    r.at("WHIR sumcheck, commitments, OOD");
    r.plain(1)?;
    let sumcheck = r.count()?;
    for _ in 0..sumcheck {
        r.packed(2 * d)?;
    }
    let commits = r.count()?;
    r.packed(mul(commits, h)?)?;
    let whir_rounds = commits + 1;
    if sumcheck % whir_rounds != 0 || sumcheck / whir_rounds > 8 {
        return Err(invalid("WHIR folding layout"));
    }
    let group = 1usize << (sumcheck / whir_rounds);
    r.packed(mul(commits, d)?)?;
    r.packed(sumcheck)?;
    r.packed(whir_rounds)?;
    let num_commits = r.count()?;
    if num_commits == 0 {
        return Err(invalid("no WHIR commitment"));
    }
    let queries = r.count()?;
    let mut widths = vec![];
    if queries > 0 {
        if r.word()? != 0 {
            return Err(invalid("Merkle paths in the proof body"));
        }
        for _ in 0..num_commits {
            widths.push(r.count()?);
        }
    }
    r.at("round 0 rows");
    for &w in &widths {
        for _ in 0..mul(queries, group)? {
            r.packed(w)?;
        }
    }
    r.at("codeword values");
    let mut opened = vec![];
    for _ in 0..commits {
        let q = r.count()?;
        opened.push(q);
        for _ in 0..q {
            r.packed(group * d)?;
        }
    }
    if r.word()? != 0 {
        return Err(invalid("Merkle paths in the proof body"));
    }
    r.at("final polynomial");
    let n = r.count()?;
    r.packed(mul(n, d)?)?;
    r.at("salts");
    for _ in 0..num_commits {
        let w = r.count()?;
        if w > MAX_SALT_WIDTH {
            return Err(invalid("salt width"));
        }
        for _ in 0..queries {
            r.packed(w)?;
        }
    }
    for &q in &opened {
        let w = r.count()?;
        if w > MAX_SALT_WIDTH {
            return Err(invalid("salt width"));
        }
        for _ in 0..q {
            r.packed(w * d)?;
        }
    }
    r.at("zero-knowledge section");
    for _ in 0..r.count()? {
        r.plain(d)?;
        for _ in 0..r.count()? {
            let n = r.count()?;
            r.packed(mul(n, d)?)?;
        }
        let n = r.count()?;
        r.packed(mul(n, d)?)?;
        r.plain(d)?;
    }
    r.plain(3 * d)?;
    r.at("siblings");
    let trees = (0..num_commits).filter(|&c| !(prep && c == PREP_COMMIT)).count() + commits;
    for _ in 0..trees {
        r.word()?;
        let n = r.count()?;
        r.packed(mul(n, h)?)?;
    }
    Ok(())
}

fn version(bytes: &[u8]) -> Result<u32> {
    let head = bytes.get(..4).ok_or_else(|| invalid("short input"))?;
    Ok(u32::from_le_bytes(head.try_into().expect("4 bytes")))
}

/// The dense form of pruned bytes written with `prep` as given to [`crate::pruned_paths::encode`].
pub fn compress(pruned: &[u8], l: Layout, prep: bool) -> Result<Vec<u8>> {
    let v = version(pruned)?;
    if v & WIRE_FLAG_PRUNED_PATHS == 0 || v & WIRE_FLAG_PACKED31 == 0 || v & WIRE_FLAG_DENSE != 0 {
        return Err(invalid("not a packed pruned encoding"));
    }
    let mut r = Reader::new(pruned, 4, false);
    walk(&mut r, l, prep)?;
    if r.pos != pruned.len() {
        return Err(invalid("trailing bytes"));
    }
    let mut out = (v | WIRE_FLAG_DENSE).to_le_bytes().to_vec();
    for op in &r.ops {
        match op {
            Op::Word(w) => {
                let mut w = *w;
                while w >= 0x80 {
                    out.push(w as u8 | 0x80);
                    w >>= 7;
                }
                out.push(w as u8);
            }
            Op::Bytes(at, n) => out.extend_from_slice(&pruned[*at as usize..][..*n as usize]),
            Op::Packed(_) | Op::Plain(_) => {}
        }
    }
    write_stream(&r.elems, &mut out);
    Ok(out)
}

fn dense_layout(dense: &[u8], l: Layout, prep: bool) -> Result<(u32, Reader<'_>)> {
    let v = version(dense)?;
    if v & WIRE_FLAG_DENSE == 0 || v & WIRE_FLAG_PRUNED_PATHS == 0 || v & WIRE_FLAG_PACKED31 == 0 {
        return Err(invalid("version word without the dense flag"));
    }
    let mut r = Reader::new(dense, 4, true);
    walk(&mut r, l, prep)?;
    if dense.len() - r.pos != stream_len(r.count) {
        return Err(invalid("element stream length"));
    }
    Ok((v, r))
}

/// The pruned bytes of a dense form, at most `max_len` of them; refuses anything [`compress`]
/// does not write.
pub fn expand(dense: &[u8], l: Layout, prep: bool, max_len: usize) -> Result<Vec<u8>> {
    let (v, r) = dense_layout(dense, l, prep)?;
    let len = r.ops.iter().fold(4usize, |len, op| {
        len + match *op {
            Op::Word(_) => 4,
            Op::Bytes(_, n) => n as usize,
            Op::Packed(n) => (31 * n as usize).div_ceil(8),
            Op::Plain(n) => 4 * n as usize,
        }
    });
    if len > max_len {
        return Err(invalid("expanded proof above the size limit"));
    }
    let elems = read_stream(&dense[r.pos..], r.count)?;
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&(v & !WIRE_FLAG_DENSE).to_le_bytes());
    let mut at = 0;
    for op in &r.ops {
        match *op {
            Op::Word(w) => out.extend_from_slice(&w.to_le_bytes()),
            Op::Bytes(b, n) => out.extend_from_slice(&dense[b as usize..][..n as usize]),
            Op::Packed(n) => {
                let n = n as usize;
                encode_packed31(elems[at..at + n].iter().copied(), &mut out)?;
                at += n;
            }
            Op::Plain(n) => {
                let n = n as usize;
                for &e in &elems[at..at + n] {
                    out.extend_from_slice(&e.to_le_bytes());
                }
                at += n;
            }
        }
    }
    debug_assert_eq!(out.len(), len);
    Ok(out)
}

/// The parts of a dense form as byte ranges: the version word, the length words, then each part
/// of the element stream (a part may share its first and last byte with its neighbours). Takes
/// only what [`expand`] accepts.
pub fn sections(dense: &[u8], l: Layout, prep: bool) -> Result<Vec<(&'static str, Range<usize>)>> {
    let (_, r) = dense_layout(dense, l, prep)?;
    read_stream(&dense[r.pos..], r.count)?;
    let start = r.pos;
    let at = |i: usize| start + (i / BLOCK * BLOCK_BITS + i % BLOCK * 31) / 8;
    let mut out = vec![("version word", 0..4), ("length words", 4..start)];
    for (k, &(name, from)) in r.marks.iter().enumerate() {
        let to = r.marks.get(k + 1).map_or(r.count, |m| m.1);
        if to > from {
            out.push((name, at(from)..(at(to - 1) + 4).min(dense.len())));
        }
    }
    Ok(out)
}

/// Bytes of a stream of `n` elements.
pub fn stream_len(n: usize) -> usize {
    (n / BLOCK * BLOCK_BITS + n % BLOCK * 31).div_ceil(8)
}

struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    acc: u64,
    bits: u32,
}

impl BitWriter<'_> {
    fn put(&mut self, v: u32, bits: u32) {
        self.acc |= u64::from(v) << self.bits;
        self.bits += bits;
        while self.bits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }

    fn finish(self) {
        if self.bits > 0 {
            self.out.push(self.acc as u8);
        }
    }
}

struct BitReader<'a> {
    src: &'a [u8],
    pos: usize,
    acc: u64,
    bits: u32,
}

impl BitReader<'_> {
    fn get(&mut self, bits: u32) -> Result<u32> {
        while self.bits < bits {
            let b = *self.src.get(self.pos).ok_or_else(|| invalid("short element stream"))?;
            self.pos += 1;
            self.acc |= u64::from(b) << self.bits;
            self.bits += 8;
        }
        let v = (self.acc & ((1u64 << bits) - 1)) as u32;
        self.acc >>= bits;
        self.bits -= bits;
        Ok(v)
    }
}

fn write_stream(elems: &[u32], out: &mut Vec<u8>) {
    let mut w = BitWriter { out, acc: 0, bits: 0 };
    let mut blocks = elems.chunks_exact(BLOCK);
    for block in blocks.by_ref() {
        // sum of block[i] p^i, little-endian 32-bit limbs
        let mut n = [0u32; LIMBS];
        for &e in block.iter().rev() {
            let mut carry = u64::from(e);
            for limb in n.iter_mut() {
                let t = u64::from(*limb) * u64::from(P) + carry;
                *limb = t as u32;
                carry = t >> 32;
            }
            debug_assert_eq!(carry, 0);
        }
        for &limb in &n[..LIMBS - 1] {
            w.put(limb, 32);
        }
        w.put(n[LIMBS - 1], (BLOCK_BITS - 32 * (LIMBS - 1)) as u32);
    }
    for &e in blocks.remainder() {
        w.put(e, 31);
    }
    w.finish();
}

fn read_stream(src: &[u8], count: usize) -> Result<Vec<u32>> {
    if src.len() != stream_len(count) {
        return Err(invalid("element stream length"));
    }
    let mut r = BitReader { src, pos: 0, acc: 0, bits: 0 };
    let mut out = Vec::with_capacity(count);
    for _ in 0..count / BLOCK {
        let mut n = [0u32; LIMBS];
        for limb in n[..LIMBS - 1].iter_mut() {
            *limb = r.get(32)?;
        }
        n[LIMBS - 1] = r.get((BLOCK_BITS - 32 * (LIMBS - 1)) as u32)?;
        for _ in 0..BLOCK {
            let mut rem = 0u64;
            for limb in n.iter_mut().rev() {
                let cur = (rem << 32) | u64::from(*limb);
                *limb = (cur / u64::from(P)) as u32;
                rem = cur % u64::from(P);
            }
            out.push(rem as u32);
        }
        if n.iter().any(|&x| x != 0) {
            return Err(invalid("block not below p^11"));
        }
    }
    for _ in 0..count % BLOCK {
        let e = r.get(31)?;
        if e >= P {
            return Err(invalid("element not below the field order"));
        }
        out.push(e);
    }
    if r.acc != 0 || r.pos != src.len() {
        return Err(invalid("nonzero pad bits"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lcg(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *seed >> 17
    }

    #[test]
    fn block_bits_is_the_length_of_p_to_the_11() {
        // p^11 - 1 has 340 bits: the top limb of p^11 is below 2^20 and at least 2^19
        let mut n = [0u32; LIMBS];
        n[0] = 1;
        for _ in 0..BLOCK {
            let mut carry = 0u64;
            for limb in n.iter_mut() {
                let t = u64::from(*limb) * u64::from(P) + carry;
                *limb = t as u32;
                carry = t >> 32;
            }
        }
        let top = n[LIMBS - 1];
        assert!(top < 1 << 20 && top >= 1 << 19);
        assert_eq!(32 * (LIMBS - 1) + 20, BLOCK_BITS);
    }

    #[test]
    fn stream_round_trip() {
        let mut seed = 7;
        for count in [0, 1, 10, 11, 12, 21, 22, 23, 1000, 1001] {
            let mut elems: Vec<u32> = (0..count).map(|_| (lcg(&mut seed) % u64::from(P)) as u32).collect();
            if count > 3 {
                elems[0] = P - 1;
                elems[1] = 0;
                elems[2] = P - 1;
            }
            let mut out = vec![];
            write_stream(&elems, &mut out);
            assert_eq!(out.len(), stream_len(count));
            assert_eq!(read_stream(&out, count).unwrap(), elems);
            if count > 0 {
                assert!(read_stream(&out, count - 1).is_err());
                let mut longer = out.clone();
                longer.push(0);
                assert!(read_stream(&longer, count).is_err());
            }
        }
        // the largest block is all p - 1
        let elems = vec![P - 1; BLOCK];
        let mut out = vec![];
        write_stream(&elems, &mut out);
        assert_eq!(read_stream(&out, BLOCK).unwrap(), elems);
    }

    #[test]
    fn stream_refuses_non_canonical() {
        // a block of all ones in 340 bits is at least p^11
        let mut out = vec![0xffu8; 42];
        out.push(0x0f);
        assert_eq!(out.len(), stream_len(BLOCK));
        assert!(read_stream(&out, BLOCK).is_err());
        // a short block element equal to p
        assert!(read_stream(&P.to_le_bytes(), 1).is_err());
        assert_eq!(read_stream(&(P - 1).to_le_bytes(), 1).unwrap(), vec![P - 1]);
        // nonzero pad bit
        let mut out = vec![];
        write_stream(&[5], &mut out);
        out[3] |= 0x80;
        assert!(read_stream(&out, 1).is_err());
    }

    #[test]
    fn stream_saves_one_bit_per_block() {
        assert_eq!(stream_len(11 * 8), 340);
        assert_eq!((31 * 11 * 8usize).div_ceil(8), 341);
    }

    #[test]
    fn words_and_steps_are_capped() {
        let zeros = vec![0u8; MAX_WORDS + 1];
        let mut r = Reader::new(&zeros, 0, true);
        for _ in 0..MAX_WORDS {
            r.word().unwrap();
        }
        assert!(r.word().is_err());
        let short = [0u8; 16];
        let mut r = Reader::new(&short, 0, true);
        let mut n = 0;
        while r.packed(0).is_ok() {
            n += 1;
        }
        assert_eq!(n, short.len() + 2 * MAX_WORDS);
        assert_eq!(std::mem::size_of::<Op>(), 12);
    }

    #[test]
    fn varints_are_minimal() {
        let read = |b: &[u8]| {
            let mut r = Reader::new(b, 0, true);
            r.word()
        };
        assert_eq!(read(&[0]).unwrap(), 0);
        assert_eq!(read(&[0x7f]).unwrap(), 127);
        assert_eq!(read(&[0x80, 0x01]).unwrap(), 128);
        assert_eq!(read(&[0xff, 0xff, 0xff, 0xff, 0x0f]).unwrap(), u32::MAX as usize);
        assert!(read(&[0x80, 0x00]).is_err());
        assert!(read(&[0xff, 0xff, 0xff, 0xff, 0x1f]).is_err());
        assert!(read(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01]).is_err());
        assert!(read(&[0x80]).is_err());
    }
}
