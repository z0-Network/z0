//! Dense wire form under hostile input: mutations of a real D2N proof, random byte strings and
//! crafted length words. `expand` and `compress` must never panic, must be exact inverses on
//! everything they accept, and must stay bounded in time and memory.
//!
//! `DENSE_FUZZ_SECS` (default 60) is the time of the mutation phase, `DENSE_FUZZ_THREADS`
//! (default 8) its threads, `DENSE_FUZZ_SEED` the seed, `DENSE_FUZZ_SHAPE` (default 1x2) the
//! shape of the proof.
#![cfg(feature = "pqzk")]
#[path = "common/fixture.rs"]
mod fixture;

use std::{
    alloc::{GlobalAlloc, Layout as AllocLayout, System},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Mutex,
    },
    time::{Duration, Instant},
};

use fixture::{Keys, Opts};
use openvm_stark_backend::dense_wire::{compress, expand, sections, stream_len, Layout, WIRE_FLAG_DENSE};
use payment_air::wire::MAX_PROOF_BYTES as MAX;
use payment_air::{
    engine,
    payment::{build_payment, KeyMode, PaymentVerifier},
    wire::{self, Encoding},
};

struct Counting;

static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: AllocLayout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            PEAK.fetch_max(CUR.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: AllocLayout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            PEAK.fetch_max(CUR.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: AllocLayout) {
        unsafe { System.dealloc(p, l) };
        CUR.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: AllocLayout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, new) };
        if !q.is_null() {
            CUR.fetch_sub(l.size(), Relaxed);
            PEAK.fetch_max(CUR.fetch_add(new, Relaxed) + new, Relaxed);
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

const L: Layout = Layout::P24_D10;

/// Peak heap above the start and the time of `f`; meaningful with one test thread.
fn measure<T>(f: impl FnOnce() -> T) -> (T, usize, Duration) {
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let t = Instant::now();
    let out = f();
    let dt = t.elapsed();
    (out, PEAK.load(Relaxed) - base, dt)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

fn varint(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn dense_version() -> u32 {
    // the version word of a D2N proof, checked against a real one in dense_wire_fuzz
    0x7a6b_0003 | 0x0100_0000 | 0x8000_0000 | 0x0400_0000 | 5 << 8 | WIRE_FLAG_DENSE
}

/// Length words of a dense form in walk order, the element count they imply, then a stream.
struct Craft {
    words: Vec<u8>,
    elems: usize,
}

impl Craft {
    fn new() -> Self {
        Craft { words: dense_version().to_le_bytes().to_vec(), elems: 0 }
    }
    fn w(&mut self, v: u32) -> &mut Self {
        varint(&mut self.words, v);
        self
    }
    fn e(&mut self, n: usize) -> &mut Self {
        self.elems += n;
        self
    }
    /// Everything up to the WHIR commitment count with zero lengths; sumcheck rounds `s`,
    /// codeword commits `c`.
    fn head(&mut self, s: u32, c: u32) -> &mut Self {
        self.e(16).w(0).w(0).e(11).w(0).w(0).w(0).w(0).w(0).w(0).w(0).e(1).w(s);
        self.e(20 * s as usize).w(c).e(16 * c as usize + 10 * c as usize + s as usize + c as usize + 1);
        self
    }
    /// A stream of zeros for every element so far.
    fn finish(&self) -> Vec<u8> {
        let mut out = self.words.clone();
        out.resize(out.len() + stream_len(self.elems), 0);
        out
    }
    fn padded(&self, extra: usize) -> Vec<u8> {
        let mut out = self.words.clone();
        out.resize(out.len() + stream_len(self.elems) + extra, 0);
        out
    }
}

/// The smallest form the walk accepts: one commitment, no queries, no ZK steps.
fn tiny() -> Vec<u8> {
    let mut c = Craft::new();
    c.head(0, 0).w(1).w(0).w(0).w(0).w(0).w(0).e(30).w(0).w(0);
    c.finish()
}

#[test]
fn dense_wire_crafted_inputs() {
    let t = tiny();
    let back = expand(&t, L, true, MAX).expect("tiny form");
    assert_eq!(compress(&back, L, true).unwrap(), t);
    eprintln!("tiny form: {} bytes, expands to {}", t.len(), back.len());

    // a hostile input is refused for a few bytes of heap per byte and well under a millisecond
    // per kilobyte
    let report = |name: &str, input: &[u8], prep: bool| {
        let (r, peak, dt) = measure(|| expand(input, L, prep, MAX).map(|v| v.len()));
        eprintln!("{name}: input {} bytes, {:?}, peak heap {} bytes, {:.2?}", input.len(), r, peak, dt);
        assert!(r.is_err(), "{name} accepted");
        assert!(peak <= 16 * input.len() + (1 << 20), "{name}: peak heap {peak}");
        (r, peak, dt)
    };

    // a huge commitment count with no queries: no widths are read, none allocated
    let mut c = Craft::new();
    c.head(0, 0).w(1 << 22).w(0).w(0).w(0);
    let (_, peak, _) = report("2^22 commitments, no queries", &c.padded(0), true);
    eprintln!("  widths alloc per input byte: {:.0}", peak as f64 / c.padded(0).len() as f64);

    // 256-row groups and 2^22 queries of width 0: the input length caps the empty steps
    let mut c = Craft::new();
    c.head(8, 0).w(1).w(1 << 22).w(0).w(0);
    let (_, _, dt) = report("2^30 empty row runs", &c.padded(0), true);
    assert!(dt < Duration::from_millis(5), "{dt:?}");

    // 2^22 public-value runs of length 0: the word cap stops them
    let mut c = Craft::new();
    c.e(16).w(0).w(1 << 22);
    for _ in 0..1 << 22 {
        c.w(0);
    }
    let input = c.padded(0);
    let (_, peak, _) = report("2^22 empty public-value runs", &input, true);
    eprintln!("  heap per input byte: {:.1}", peak as f64 / input.len() as f64);

    // the same words, then a valid tail
    let mut c = Craft::new();
    c.e(16).w(0).w(1 << 20);
    for _ in 0..1 << 20 {
        c.w(0);
    }
    c.e(11).w(0).w(0).w(0).w(0).w(0).w(0).w(0).e(1).w(0).w(0).e(1).w(1).w(0).w(0).w(0).w(0).w(0).e(30).w(0).w(0);
    let input = c.finish();
    let (_, peak, _) = report("2^20 empty public-value runs, valid tail", &input, true);
    eprintln!("  heap per input byte: {:.1}", peak as f64 / input.len() as f64);

    // three runs of 2^22 empty length words (12.6 MB)
    let mut c = Craft::new();
    c.e(16).w(0).w(1 << 22);
    for _ in 0..1 << 22 {
        c.w(0);
    }
    c.e(11).w(0).w(1).e(20).w(0).w(0).w(1 << 22);
    for _ in 0..1 << 22 {
        c.w(0);
    }
    c.w(0).w(0).w(1 << 22);
    for _ in 0..1 << 22 {
        c.w(0);
    }
    let input = c.padded(0);
    let (_, peak, _) = report("3 x 2^22 empty runs", &input, true);
    eprintln!("  heap per input byte: {:.1}", peak as f64 / input.len() as f64);

    // layer and ZK counts at the cap with a short input stop at the element bound
    let mut c = Craft::new();
    c.e(16).w(0).w(0).e(11).w(1 << 22);
    let _ = report("2^22 GKR layers", &c.padded(0), true);
    let mut c = Craft::new();
    c.head(0, 0).w(1).w(0).w(0).w(0).w(0).w(1 << 22);
    let _ = report("2^22 ZK steps", &c.padded(64), true);

    // length words above the cap and non-minimal or long varints are refused
    for (name, tail) in [
        ("count 2^22 + 1", vec![0x81, 0x80, 0x80, 0x02]),
        ("non-minimal zero", vec![0x80, 0x00]),
        ("six-byte varint", vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
        ("varint above 32 bits", vec![0xff, 0xff, 0xff, 0xff, 0x1f]),
    ] {
        let mut v = dense_version().to_le_bytes().to_vec();
        v.extend_from_slice(&tail);
        v.resize(v.len() + 4096, 0);
        assert!(expand(&v, L, true, MAX).is_err(), "{name}");
    }

    // every prefix and every one-byte extension of the tiny form is refused
    for n in 0..t.len() {
        assert!(expand(&t[..n], L, true, MAX).is_err(), "prefix {n}");
    }
    for b in 0..=255u8 {
        let mut v = t.clone();
        v.push(b);
        assert!(expand(&v, L, true, MAX).is_err(), "extension {b}");
    }
    // the version word must carry the dense, pruned and packed flags
    for flag in [WIRE_FLAG_DENSE, 0x0400_0000, 0x8000_0000] {
        let mut v = t.clone();
        let w = u32::from_le_bytes(v[..4].try_into().unwrap()) & !flag;
        v[..4].copy_from_slice(&w.to_le_bytes());
        assert!(expand(&v, L, true, MAX).is_err());
    }
}

#[derive(Default)]
struct Tally {
    tried: usize,
    accepted: usize,
    pruned_tried: usize,
    pruned_accepted: usize,
    random: usize,
    random_accepted: usize,
    by_op: [usize; 16],
    accepted_by_op: [usize; 16],
}

fn mutate(r: &mut Rng, src: &[u8], header: usize) -> (usize, Vec<u8>) {
    let mut m = src.to_vec();
    let op = r.below(16);
    let n = m.len();
    match op {
        0 => {
            let i = r.below(n);
            m[i] ^= 1 << r.below(8);
        }
        1 => {
            let i = r.below(header);
            m[i] ^= 1 << r.below(8);
        }
        2 => {
            let i = r.below(n);
            m[i] = r.byte();
        }
        3 => {
            let i = r.below(header);
            m[i] = [0x00, 0x01, 0x7f, 0x80, 0x81, 0xff][r.below(6)];
        }
        4 => {
            let i = r.below(n + 1);
            m.insert(i, r.byte());
        }
        5 => {
            let i = r.below(header);
            m.insert(i, r.byte());
        }
        6 => {
            m.remove(r.below(n));
        }
        7 => {
            m.remove(4 + r.below(header - 4));
        }
        8 => {
            m.truncate(r.below(n));
        }
        9 => {
            let k = 1 + r.below(16);
            m.extend(r.bytes(k));
        }
        10 => {
            // a terminal varint byte b written as b | 0x80, 0x00
            let i = 4 + r.below(header - 4);
            if m[i] < 0x80 {
                m[i] |= 0x80;
                m.insert(i + 1, 0);
            } else {
                m[i] ^= 0x80;
            }
        }
        11 => {
            for _ in 0..2 + r.below(7) {
                let i = r.below(n);
                m[i] ^= 1 << r.below(8);
            }
        }
        12 => {
            let k = 1 + r.below(64);
            let (a, b) = (r.below(n - k), r.below(n - k));
            let piece = m[a..a + k].to_vec();
            m[b..b + k].copy_from_slice(&piece);
        }
        13 => {
            let k = 1 + r.below(48);
            for x in m[n - k..].iter_mut() {
                *x = 0xff;
            }
        }
        14 => {
            // a changed byte of the element stream
            let i = header + r.below(n - header);
            m[i] = m[i].wrapping_add(1 + r.byte() % 255);
        }
        _ => {
            let i = 4 + r.below(header - 4);
            let k = 1 + r.below(4);
            for _ in 0..k {
                m.insert(i, 0x80);
            }
        }
    }
    (op, m)
}

fn dump(name: &str, bytes: &[u8]) -> String {
    let dir = std::env::var("DENSE_FUZZ_DUMP").unwrap_or_else(|_| std::env::temp_dir().display().to_string());
    let path = format!("{dir}/dense-fuzz-{name}-{}.bin", std::process::id());
    let _ = std::fs::write(&path, bytes);
    path
}

/// `expand` of one input: no panic; an accepted input compresses back to itself.
fn check_dense(m: &[u8], prep: bool) -> Option<Vec<u8>> {
    match catch_unwind(AssertUnwindSafe(|| expand(m, L, prep, MAX))) {
        Err(_) => panic!("expand panicked, input in {}", dump("expand-panic", m)),
        Ok(Err(_)) => None,
        Ok(Ok(p)) => {
            let back = match catch_unwind(AssertUnwindSafe(|| compress(&p, L, prep))) {
                Err(_) => panic!("compress panicked on expand output, input in {}", dump("compress-panic", m)),
                Ok(r) => r.unwrap_or_else(|e| panic!("compress refused expand output ({e}), input in {}", dump("inverse", m))),
            };
            assert!(back == m, "compress(expand(x)) != x, input in {}", dump("inverse", m));
            Some(p)
        }
    }
}

/// `compress` of one input: no panic; an accepted input expands back to itself.
fn check_pruned(m: &[u8], prep: bool) -> Option<Vec<u8>> {
    match catch_unwind(AssertUnwindSafe(|| compress(m, L, prep))) {
        Err(_) => panic!("compress panicked, input in {}", dump("compress-panic", m)),
        Ok(Err(_)) => None,
        Ok(Ok(d)) => {
            let back = expand(&d, L, prep, MAX).unwrap_or_else(|e| panic!("expand refused compress output ({e}), input in {}", dump("inverse-p", m)));
            assert!(back == m, "expand(compress(x)) != x, input in {}", dump("inverse-p", m));
            Some(d)
        }
    }
}

#[test]
#[ignore]
fn dense_wire_fuzz() {
    let secs: u64 = std::env::var("DENSE_FUZZ_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
    let threads: usize = std::env::var("DENSE_FUZZ_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(8);
    let seed: u64 = std::env::var("DENSE_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let shape = std::env::var("DENSE_FUZZ_SHAPE").unwrap_or_else(|_| "1x2".into());
    let (n_in, n_out) = shape.split_once('x').map(|(i, o)| (i.parse().unwrap(), o.parse().unwrap())).unwrap();

    let keys = Keys::generate(n_in, n_out);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = fixture::build_v(&keys, 61, true, o, 10_080, fixture::PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2N).unwrap();
    let v = PaymentVerifier::new(engine(20), &built);
    assert_eq!(v.inner.encoding, Encoding::Dense);
    let proof = payment_air::prove_raw(&engine(20), built.airs, built.traces).unwrap();
    let (e, vk, prep) = (&v.inner.engine, &v.inner.vk, v.inner.prep.as_ref());
    let (st, ctx) = (&a.fields.statement, &a.fields.context);
    let dense = v.encode(&proof).unwrap();
    let pruned = wire::encode(e, vk, &proof, prep, Encoding::Pruned).unwrap();
    assert!(prep.is_some());
    assert_eq!(expand(&dense, L, true, MAX).unwrap(), pruned);
    assert_eq!(compress(&pruned, L, true).unwrap(), dense);
    eprintln!("version word {:#010x}, crafted {:#010x}", u32::from_le_bytes(dense[..4].try_into().unwrap()), dense_version());
    v.verify_bytes(&dense, st, ctx).expect("dense form verifies");
    let parts = sections(&dense, L, true).unwrap();
    let header = parts[1].1.end;
    let pruned_header = 600.min(pruned.len());
    let (_, peak, dt) = measure(|| expand(&dense, L, true, MAX).unwrap().len());
    eprintln!("{shape} d2n: dense {} bytes, header {header}, pruned {}; expand {dt:.2?}, peak heap {peak}", dense.len(), pruned.len());
    // the other layout flag must refuse the real proof
    assert!(expand(&dense, L, false, MAX).is_err());

    let tally = Mutex::new(Tally::default());
    let samples: Mutex<Vec<Vec<u8>>> = Mutex::new(vec![]);
    let stop = AtomicBool::new(false);
    let deadline = Instant::now() + Duration::from_secs(secs);
    std::thread::scope(|s| {
        for t in 0..threads {
            let (dense, pruned, tally, samples, stop) = (&dense, &pruned, &tally, &samples, &stop);
            s.spawn(move || {
                let mut r = Rng(seed.wrapping_mul(1_000_003).wrapping_add(t as u64));
                let mut local = Tally::default();
                let mut keep = vec![];
                let mut i = 0u64;
                while !stop.load(Relaxed) {
                    i += 1;
                    match i % 8 {
                        0 => {
                            let (_, m) = mutate(&mut r, pruned, pruned_header);
                            local.pruned_tried += 1;
                            if let Some(d) = check_pruned(&m, true) {
                                local.pruned_accepted += 1;
                                assert_eq!(m == *pruned, d == *dense);
                            }
                        }
                        1 => {
                            // random strings: plain, with the dense version word, and with a real header prefix
                            let n = r.below(4096);
                            let m = match r.below(3) {
                                0 => r.bytes(n),
                                1 => {
                                    let mut m = dense[..4].to_vec();
                                    m.extend(r.bytes(n));
                                    m
                                }
                                _ => {
                                    let mut m = dense[..4 + r.below(header - 4)].to_vec();
                                    m.extend(r.bytes(n));
                                    m
                                }
                            };
                            local.random += 1;
                            if check_dense(&m, r.below(2) == 0).is_some() {
                                local.random_accepted += 1;
                            }
                            check_pruned(&m, true);
                        }
                        _ => {
                            let (op, m) = mutate(&mut r, dense, header);
                            local.tried += 1;
                            local.by_op[op] += 1;
                            if let Some(p) = check_dense(&m, true) {
                                assert_eq!(m == *dense, p == *pruned);
                                local.accepted += 1;
                                local.accepted_by_op[op] += 1;
                                if m != *dense && keep.len() < 4 {
                                    keep.push(m);
                                }
                            }
                        }
                    }
                    if i % 64 == 0 && Instant::now() > deadline {
                        stop.store(true, Relaxed);
                    }
                }
                let mut g = tally.lock().unwrap();
                g.tried += local.tried;
                g.accepted += local.accepted;
                g.pruned_tried += local.pruned_tried;
                g.pruned_accepted += local.pruned_accepted;
                g.random += local.random;
                g.random_accepted += local.random_accepted;
                for k in 0..16 {
                    g.by_op[k] += local.by_op[k];
                    g.accepted_by_op[k] += local.accepted_by_op[k];
                }
                samples.lock().unwrap().extend(keep);
            });
        }
    });
    let g = tally.into_inner().unwrap();
    eprintln!(
        "dense mutants {} (accepted by expand {}), pruned mutants {} (accepted by compress {}), random strings {} (accepted {})",
        g.tried, g.accepted, g.pruned_tried, g.pruned_accepted, g.random, g.random_accepted
    );
    for k in 0..16 {
        eprintln!("  op {k:>2}: {:>8} tried, {:>7} accepted by expand", g.by_op[k], g.accepted_by_op[k]);
    }
    // a mutant expand accepts changes the proof, so the verifier must refuse it
    let samples = samples.into_inner().unwrap();
    for m in &samples {
        assert!(v.verify_bytes(m, st, ctx).is_err(), "changed dense form verified, input in {}", dump("verified", m));
    }
    eprintln!("{} accepted mutants refused by the verifier", samples.len());
}

/// Forms the walk accepts but no prover writes go through the pruned decoder and verifier
/// without a panic and are refused.
#[test]
#[ignore]
fn dense_wire_crafted_through_verifier() {
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = fixture::build_v(&keys, 61, true, o, 10_080, fixture::PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2N).unwrap();
    let v = PaymentVerifier::new(engine(20), &built);
    let (st, ctx) = (&a.fields.statement, &a.fields.context);
    let mut forms = vec![("tiny", tiny())];
    for (name, n) in [("4 empty public-value runs", 4u32), ("4000 empty public-value runs", 4000)] {
        let mut c = Craft::new();
        c.e(16).w(0).w(n);
        for _ in 0..n {
            c.w(0);
        }
        c.e(11).w(0).w(0).w(0).w(0).w(0).w(0).w(0).e(1).w(0).w(0).e(1).w(1).w(0).w(0).w(0).w(0).w(0).e(30).w(0).w(0);
        forms.push((name, c.finish()));
    }
    let mut c = Craft::new();
    c.head(4, 1).w(2).w(3).w(0).w(1).w(0);
    for _ in 0..3 * 4 {
        c.e(1);
    }
    c.w(2).e(2 * 4 * 10).w(0).w(1).e(10).w(1).e(3).w(0).w(1).e(20).w(0).e(30).w(0).w(0).w(0).w(0);
    forms.push(("two commitments, three queries", c.finish()));
    for (name, f) in forms {
        let walk = expand(&f, L, true, MAX);
        let r = catch_unwind(AssertUnwindSafe(|| v.verify_bytes(&f, st, ctx)));
        match r {
            Err(_) => panic!("{name}: verifier panicked"),
            Ok(r) => {
                eprintln!("{name}: {} bytes, walk {}, verifier {:?}", f.len(), walk.is_ok(), r.as_ref().err().map(|e| format!("{e:?}")));
                assert!(r.is_err());
            }
        }
    }
}
