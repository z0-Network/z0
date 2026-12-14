//! Differential and negative tests for the sponge (SHA3-512, SHA3-256, SHAKE128, SHAKE256) with
//! the assembler / blob / digest-bytes bus layer and the shared Keccak-f AIR.

mod common;

use common::{accepted, air_index};
use openvm_stark_backend::p3_field::{PrimeCharacteristicRing, PrimeField32};
use payment_air::{
    narrow::NarrowLayout,
    program::{evaluate, Built, Program, Witness},
    programs::hash_messages,
    sponge::{
        digests_from_trace, recompute_rows, SpongeLayout, RATE_SHA3_256, RATE_SHA3_512, RATE_SHAKE128,
        RATE_SHAKE256, SHA3_DOMAIN, SHAKE_DOMAIN,
    },
    F,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

fn random_bytes(rng: &mut StdRng, n: usize) -> Vec<u8> {
    (0..n).map(|_| rng.random()).collect()
}

fn witness(objs: &[u32], msgs: &[Vec<u8>]) -> Witness {
    let mut w = Witness::default();
    for (o, m) in objs.iter().zip(msgs) {
        w.bytes.insert(*o, m.clone());
    }
    w
}

#[test]
fn sha3_512_matches_reference() {
    let mut rng = StdRng::seed_from_u64(0x5ea3);
    let mut msgs = vec![vec![], vec![0u8; 71], vec![1u8; 72], vec![2u8; 143], vec![3u8; 144]];
    for _ in 0..30 {
        let n = rng.random_range(0..=700);
        msgs.push(random_bytes(&mut rng, n));
    }
    // relation-shaped: ML-DSA-87 key, framed opening, Merkle node, framed statement
    for n in [2592, 474, 210, 4562] {
        msgs.push(random_bytes(&mut rng, n));
    }
    let lens: Vec<usize> = msgs.iter().map(Vec::len).collect();
    let (p, ins, outs) = hash_messages(RATE_SHA3_512, SHA3_DOMAIN, &lens, 1);
    let n = evaluate(&p, &witness(&ins, &msgs));
    for (m, o) in msgs.iter().zip(&outs) {
        assert_eq!(&n.vals[*o as usize][..64], Sha3_512::digest(m).as_slice(), "len {}", m.len());
    }
    // also read straight from the sponge trace columns
    let b = payment_air::program::build(&p, &n);
    let st = &b.traces[air_index(&b, "sponge_r9")].0;
    let from_trace = digests_from_trace(SpongeLayout { rate_lanes: 9 }, st, 64);
    for (m, d) in msgs.iter().zip(&from_trace) {
        assert_eq!(d.as_slice(), Sha3_512::digest(m).as_slice());
    }
    assert!(accepted(&p, &n, |_| {}));
}

/// SHA3-256, SHAKE256 (3 output blocks) and SHAKE128 (4 output blocks) in one proof: three
/// sponge AIRs (two rates) sharing one Keccak-f AIR.
#[test]
fn mixed_rates_and_xof_match_reference() {
    let mut rng = StdRng::seed_from_u64(42);
    let mut p = Program::new();
    let mut w = Witness::default();
    let mut checks: Vec<(u32, Vec<u8>)> = vec![];
    for n in [0usize, 135, 136, 1568, 300] {
        let m = random_bytes(&mut rng, n);
        let o = p.blob(n);
        w.bytes.insert(o, m.clone());
        let seg = p.whole(o);
        let d = p.hash(RATE_SHA3_256, SHA3_DOMAIN, vec![seg.clone()], 1);
        checks.push((d, Sha3_256::digest(&m).to_vec()));
        let d = p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![seg.clone()], 3);
        let mut out = vec![0u8; 3 * 136];
        let mut h = Shake256::default();
        h.update(&m);
        h.finalize_xof().read(&mut out);
        checks.push((d, out));
        let d = p.hash(RATE_SHAKE128, SHAKE_DOMAIN, vec![seg], 4);
        let mut out = vec![0u8; 4 * 168];
        let mut h = Shake128::default();
        h.update(&m);
        h.finalize_xof().read(&mut out);
        checks.push((d, out));
    }
    let n = evaluate(&p, &w);
    for (o, expected) in &checks {
        assert_eq!(&n.vals[*o as usize][..expected.len()], expected.as_slice());
    }
    assert!(accepted(&p, &n, |_| {}));
}

/// A program binding a digest to a public value; the wrong public digest is refused.
#[test]
fn digest_bound_to_public_value() {
    let mut rng = StdRng::seed_from_u64(3);
    let m = random_bytes(&mut rng, 500);
    let mut p = Program::new();
    let o = p.blob(500);
    let expected = p.public(64);
    let seg = p.whole(o);
    let d = p.hash(RATE_SHA3_512, SHA3_DOMAIN, vec![seg], 1);
    p.assert_eq(d, 0, expected, 0, 64);
    let mut w = Witness::default();
    w.bytes.insert(o, m.clone());
    w.bytes.insert(expected, Sha3_512::digest(&m).to_vec());
    assert!(accepted(&p, &evaluate(&p, &w), |_| {}));
    let mut bad = Sha3_512::digest(&m).to_vec();
    bad[63] ^= 1;
    w.bytes.insert(expected, bad);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}));
}

fn small() -> (Program, payment_air::program::Native) {
    let mut rng = StdRng::seed_from_u64(99);
    let msgs: Vec<Vec<u8>> = [10usize, 100, 200, 71].iter().map(|&n| random_bytes(&mut rng, n)).collect();
    let lens: Vec<usize> = msgs.iter().map(Vec::len).collect();
    let (mut p, ins, outs) = hash_messages(RATE_SHA3_512, SHA3_DOMAIN, &lens, 1);
    // add a SHAKE256 instance with squeeze rows
    let seg = p.whole(ins[2]);
    p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![seg], 2);
    let _ = outs;
    let n = evaluate(&p, &witness(&ins, &msgs));
    (p, n)
}

#[test]
fn tampered_block_bit_rejected() {
    let (p, n) = small();
    let l = SpongeLayout { rate_lanes: 9 };
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "sponge_r9");
        let t = &mut b.traces[k].0;
        let c = 1 * l.width() + l.block_bits() + 5;
        t.values[c] = F::ONE - t.values[c];
    }));
}

#[test]
fn tampered_keccak_cell_rejected() {
    let (p, n) = small();
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "keccakf");
        let t = &mut b.traces[k].0;
        let c = 5 * t.width + 200;
        t.values[c] = F::ONE - t.values[c];
    }));
}

#[test]
fn tampered_blob_byte_rejected() {
    let (p, n) = small();
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "blob");
        let t = &mut b.traces[k].0;
        t.values[3 * 9] = F::ONE - t.values[3 * 9]; // flip bit 0 of byte 3
    }));
}

#[test]
fn wrong_padding_rejected_even_if_consistent() {
    // Keccak-256 padding (0x01) on a SHA3 message, with consistent sponge rows, Keccak trace and
    // assembler bytes: refused (assembler padding constants and sponge padding check).
    let (p, mut n) = small();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| r.is_pad).unwrap();
    let pos = rows[i].data_len;
    rows[i].block[pos] ^= 0x06 ^ 0x01;
    recompute_rows(rows, i, 9);
    let asm = &mut n.asm.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    asm[i][pos] ^= 0x06 ^ 0x01;
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn chain_break_rejected_even_if_consistent() {
    // Second block of the 100-byte message restarts from a zero state (valid permutation).
    let (p, mut n) = small();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| !r.is_first).unwrap();
    rows[i].in_state = [0; 25];
    recompute_rows(rows, i, 9);
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn truncated_squeeze_rejected() {
    // Drop the last SHAKE256 squeeze row and end the message one row early.
    let (p, mut n) = small();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 17).unwrap().1;
    let last = rows.len() - 1;
    assert!(rows[last].is_sq);
    rows.pop();
    rows[last - 1].is_end = true;
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn absorb_row_marked_squeeze_rejected() {
    // Claim the second absorb block of a message is a squeeze row (skip absorbing it).
    let (p, mut n) = small();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| !r.is_first && !r.is_sq).unwrap();
    rows[i].is_sq = true;
    rows[i].block = vec![0; 72];
    recompute_rows(rows, i, 9);
    assert!(!accepted(&p, &n, |_| {}));
}

// ---- circuit revision 2: narrow sponge and digest-bytes AIRs ----

fn narrow(mut p: Program) -> Program {
    p.narrow = true;
    p
}

fn small_narrow() -> (Program, payment_air::program::Native) {
    let (p, n) = small();
    (narrow(p), n)
}

/// Keep the XOR table's counts in step with a changed cell: each lookup `(xor, old, new)` moves
/// one count from `old` to `new` (dropped if `new` is not a byte pair), then the table trace is
/// rebuilt. A rejection then comes from the changed row itself, not from a stale count.
fn move_counts(b: &mut Built, moves: &[(bool, [u32; 2], [u32; 2])]) {
    use std::sync::atomic::Ordering::Relaxed;
    let chip = b.xor.clone().expect("a narrow program");
    for &(xor, old, new) in moves {
        let counts = if xor { &chip.count_xor } else { &chip.count_range };
        counts[(old[0] * 256 + old[1]) as usize].fetch_sub(1, Relaxed);
        if new[0] < 256 && new[1] < 256 {
            counts[(new[0] * 256 + new[1]) as usize].fetch_add(1, Relaxed);
        }
    }
    let k = air_index(b, "xor");
    b.traces[k].0 = Built::xor_trace(&chip);
}

fn cell(t: &openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<F>, at: usize) -> u32 {
    t.values[at].as_canonical_u32()
}

#[test]
fn narrow_sha3_512_matches_reference() {
    let mut rng = StdRng::seed_from_u64(0x5ea4);
    let mut msgs = vec![vec![], vec![0u8; 71], vec![1u8; 72], vec![2u8; 143], vec![3u8; 144]];
    for _ in 0..20 {
        let n = rng.random_range(0..=700);
        msgs.push(random_bytes(&mut rng, n));
    }
    let lens: Vec<usize> = msgs.iter().map(Vec::len).collect();
    let (p, ins, outs) = hash_messages(RATE_SHA3_512, SHA3_DOMAIN, &lens, 1);
    let p = narrow(p);
    let n = evaluate(&p, &witness(&ins, &msgs));
    for (m, o) in msgs.iter().zip(&outs) {
        assert_eq!(&n.vals[*o as usize][..64], Sha3_512::digest(m).as_slice(), "len {}", m.len());
    }
    let b = payment_air::program::build(&p, &n);
    assert_eq!(b.traces[air_index(&b, "sponge_r9")].0.width, NarrowLayout { rate_lanes: 9 }.width());
    assert!(accepted(&p, &n, |_| {}));
}

#[test]
fn narrow_mixed_rates_and_xof_match_reference() {
    let mut rng = StdRng::seed_from_u64(43);
    let mut p = narrow(Program::new());
    let mut w = Witness::default();
    for n in [0usize, 135, 136, 1568, 300] {
        let m = random_bytes(&mut rng, n);
        let o = p.blob(n);
        w.bytes.insert(o, m.clone());
        let seg = p.whole(o);
        p.hash(RATE_SHA3_256, SHA3_DOMAIN, vec![seg.clone()], 1);
        p.hash(RATE_SHAKE256, SHAKE_DOMAIN, vec![seg.clone()], 3);
        p.hash(RATE_SHAKE128, SHAKE_DOMAIN, vec![seg], 4);
    }
    let n = evaluate(&p, &w);
    assert!(accepted(&p, &n, |_| {}));
}

#[test]
fn narrow_digest_bound_to_public_value() {
    let mut rng = StdRng::seed_from_u64(4);
    let m = random_bytes(&mut rng, 300);
    let mut p = narrow(Program::new());
    let o = p.blob(300);
    let expected = p.public(64);
    let seg = p.whole(o);
    let d = p.hash(RATE_SHA3_512, SHA3_DOMAIN, vec![seg], 1);
    p.assert_eq(d, 0, expected, 0, 64);
    let mut w = Witness::default();
    w.bytes.insert(o, m.clone());
    w.bytes.insert(expected, Sha3_512::digest(&m).to_vec());
    assert!(accepted(&p, &evaluate(&p, &w), |_| {}));
    let mut bad = Sha3_512::digest(&m).to_vec();
    bad[0] ^= 0x80;
    w.bytes.insert(expected, bad);
    assert!(!accepted(&p, &evaluate(&p, &w), |_| {}));
}

#[test]
fn narrow_tampered_cells_rejected() {
    let (p, n) = small_narrow();
    let l = NarrowLayout { rate_lanes: 9 };
    // a block byte, a pre byte, an input byte
    let rb = 8 * l.rate_lanes;
    let rows = &n.sponge.iter().find(|(r, _)| *r == 9).unwrap().1;
    assert!(rows.len() > 1);
    for c in [NarrowLayout::BLOCK + 5, l.pre() + 3, l.input() + 70] {
        assert!(!accepted(&p, &n, |b| {
            let k = air_index(b, "sponge_r9");
            let t = &mut b.traces[k].0;
            let row = l.width();
            let at = row + c;
            let i = (c - NarrowLayout::BLOCK) % rb;
            let pair = |t: &openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<F>| {
                [cell(t, row + l.input() + i), cell(t, row + NarrowLayout::BLOCK + i)]
            };
            let old = pair(t);
            t.values[at] += F::ONE;
            let new = pair(t);
            if old != new {
                move_counts(b, &[(true, old, new)]);
            }
        }), "sponge cell {c}");
    }
    // a digest byte (its key and its OUT limb no longer agree)
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "digest_bytes_r9");
        let t = &mut b.traces[k].0;
        let old = [cell(t, 2), cell(t, 3)];
        t.values[2] += F::ONE;
        let new = [cell(t, 2), cell(t, 3)];
        move_counts(b, &[(false, old, new)]);
    }));
}

#[test]
fn narrow_non_byte_limb_split_rejected() {
    // Same u16 limbs everywhere, but an input limb split as (lo + 256, hi - 1): only the byte
    // range of the XOR lookup refuses it.
    let (p, n) = small_narrow();
    let l = NarrowLayout { rate_lanes: 9 };
    let row = n.sponge.iter().find(|(r, _)| *r == 9).unwrap().1.iter().position(|r| !r.is_first).unwrap();
    assert!(!accepted(&p, &n, |b| {
        let k = air_index(b, "sponge_r9");
        let t = &mut b.traces[k].0;
        let at = row * l.width() + l.input();
        let hi = (0..32).map(|j| at + 2 * j + 1).find(|&k| t.values[k] != F::ZERO).expect("a nonzero high byte");
        let off = l.input() - NarrowLayout::BLOCK;
        let old = [[cell(t, hi - 1), cell(t, hi - 1 - off)], [cell(t, hi), cell(t, hi - off)]];
        t.values[hi - 1] += F::from_u32(256);
        t.values[hi] -= F::ONE;
        let new = [[cell(t, hi - 1), cell(t, hi - 1 - off)], [cell(t, hi), cell(t, hi - off)]];
        move_counts(b, &[(true, old[0], new[0]), (true, old[1], new[1])]);
    }));
}

#[test]
fn narrow_wrong_padding_rejected_even_if_consistent() {
    let (p, mut n) = small_narrow();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| r.is_pad).unwrap();
    let pos = rows[i].data_len;
    rows[i].block[pos] ^= 0x06 ^ 0x01;
    recompute_rows(rows, i, 9);
    let asm = &mut n.asm.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    asm[i][pos] ^= 0x06 ^ 0x01;
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn narrow_chain_break_rejected_even_if_consistent() {
    let (p, mut n) = small_narrow();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| !r.is_first).unwrap();
    rows[i].in_state = [0; 25];
    recompute_rows(rows, i, 9);
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn narrow_truncated_squeeze_rejected() {
    let (p, mut n) = small_narrow();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 17).unwrap().1;
    let last = rows.len() - 1;
    assert!(rows[last].is_sq);
    rows.pop();
    rows[last - 1].is_end = true;
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn narrow_absorb_row_marked_squeeze_rejected() {
    let (p, mut n) = small_narrow();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| !r.is_first && !r.is_sq).unwrap();
    rows[i].is_sq = true;
    rows[i].block = vec![0; 72];
    recompute_rows(rows, i, 9);
    assert!(!accepted(&p, &n, |_| {}));
}

#[test]
fn narrow_early_pad_rejected() {
    // End a two-block message after its first block (pad flag on block 0, consistent rows).
    let (p, mut n) = small_narrow();
    let rows = &mut n.sponge.iter_mut().find(|(r, _)| *r == 9).unwrap().1;
    let i = rows.iter().position(|r| r.is_first && !r.is_pad).unwrap();
    rows[i].is_pad = true;
    rows[i].is_end = true;
    rows[i].out_mult = 0;
    rows.remove(i + 1);
    assert!(!accepted(&p, &n, |_| {}));
}
