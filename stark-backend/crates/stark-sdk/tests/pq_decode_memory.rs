//! Memory a proof may take while it is decoded: small inputs that claim many AIRs, long Merkle
//! paths or many rows are refused before anything is reserved for them.
//!   cargo test --release -p openvm-stark-sdk --features zk,shared-preprocessed,compact-proof --test pq_decode_memory
#![cfg(all(feature = "zk", feature = "shared-preprocessed", feature = "compact-proof"))]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use openvm_stark_backend::{
    codec::{Decode, Encode},
    compact_paths::decode_paths,
    keygen::types::MultiStarkVerifyingKey,
    proof::{Proof, WhirProof},
    pruned_paths::{decode_with_links, encode, PrepTree},
    test_utils::{PreprocessedFibFixture, TestFixture},
    verifier::verify_queries,
    StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{pq_app_params_fold2, Pq128InnerConfig, PqRefEngine};

type SC = Pq128InnerConfig;
type F = <SC as StarkProtocolConfig>::F;

struct Counting;

static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        PEAK.fetch_max(CUR.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        CUR.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Peak heap of `f` above what was held before it.
fn peak<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let out = f();
    (out, PEAK.load(Relaxed) - base)
}

/// The WHIR part of a proof up to its Merkle paths: one round without folding, `commits`
/// commitments of width 0 opened at `queries` rows, paths of `depth`.
fn whir_head(commits: usize, queries: usize, depth: usize) -> Vec<u8> {
    // one proof-of-work element, no sumcheck rounds, no codeword commitments, one more element
    let mut b = vec![0u8; 16];
    for n in [commits, queries, depth] {
        n.encode(&mut b).unwrap();
    }
    for _ in 0..commits {
        0usize.encode(&mut b).unwrap();
    }
    b
}

struct Setup {
    engine: PqRefEngine<SC>,
    vk: MultiStarkVerifyingKey<SC>,
    proof: Proof<SC>,
    prep: PrepTree<SC>,
}

impl Setup {
    fn new() -> Self {
        let engine = PqRefEngine::<SC>::new(pq_app_params_fold2(14).unwrap());
        let fx = PreprocessedFibFixture::new(0, 1, (0..1 << 6).map(|i| i % 3 != 0).collect());
        let airs = TestFixture::<SC>::airs(&fx);
        let (vk, proof) = fx.keygen_and_prove(&engine);
        let prep = PrepTree::from_airs(engine.config(), &vk, &airs).unwrap().expect("a preprocessed trace");
        Self { engine, vk, proof, prep }
    }

    fn pruned(&self) -> Vec<u8> {
        let queries = verify_queries(self.engine.config(), &self.vk, &self.proof, &mut self.engine.initial_transcript()).unwrap();
        encode(&self.proof, self.engine.config().hasher(), self.engine.config().params().whir.leaf, &queries, Some(&self.prep)).unwrap()
    }

    fn decode(&self, bytes: &[u8], key: bool) -> std::io::Result<Proof<SC>> {
        let pvs: Vec<Vec<F>> = self.proof.public_values.clone();
        let leaf = self.engine.config().params().whir.leaf;
        decode_with_links(bytes, pvs, leaf, Some(&self.prep), key.then_some(&self.vk.inner)).map(|r| r.0)
    }

    /// The bytes with `queries` queries of `1 << k` empty rows for both commitments.
    fn empty_rows(&self, k: usize, queries: usize) -> Vec<u8> {
        let mut p = self.proof.clone();
        p.public_values.clear();
        for parts in p.batch_constraint_proof.column_openings.iter_mut() {
            parts[1].clear();
        }
        let w = &self.proof.whir_proof;
        p.whir_proof = WhirProof {
            whir_sumcheck_polys: w.whir_sumcheck_polys[..k].to_vec(),
            codeword_commits: vec![],
            ood_values: vec![],
            folding_pow_witnesses: w.folding_pow_witnesses[..k].to_vec(),
            query_phase_pow_witnesses: w.query_phase_pow_witnesses[..1].to_vec(),
            initial_round_opened_rows: vec![vec![vec![vec![]; 1 << k]; queries]; 2],
            initial_round_merkle_proofs: vec![vec![vec![]; queries]; 2],
            codeword_opened_values: vec![],
            codeword_merkle_proofs: vec![],
            initial_round_salts: vec![vec![vec![]; queries]; 2],
            codeword_salts: vec![],
            ..w.clone()
        };
        let mut b = p.encode_to_vec().unwrap();
        b[..4].copy_from_slice(&self.pruned()[..4]);
        // the tree of the first commitment: depth 0, no siblings
        b.extend_from_slice(&[0u8; 8]);
        b
    }
}

#[test]
fn claimed_sizes_reserve_no_memory() {
    const MIB: usize = 1 << 20;
    let s = Setup::new();
    let honest = s.pruned();
    let (by_key, held) = peak(|| s.decode(&honest, true).unwrap());
    assert_eq!(by_key, s.decode(&honest, false).unwrap());
    println!("honest: {} bytes, peak {held}", honest.len());

    // 8 Mi absent AIRs in 1 MiB
    let mut airs = honest[..4 + 64].to_vec();
    (8 * MIB).encode(&mut airs).unwrap();
    airs.resize(airs.len() + MIB, 0);
    for key in [true, false] {
        let (r, held) = peak(|| s.decode(&airs, key).map(|_| ()));
        assert!(r.is_err());
        assert!(held < 2 * MIB, "bitmap, key {key}: {held}");
    }

    // 65,536 paths of depth 1,024 in a few bytes
    let (r, held) = peak(|| decode_paths::<SC, _>(&mut &[][..], 1 << 16, 1024).map(|_| ()));
    assert!(r.is_err());
    assert!(held < 2 * MIB, "paths: {held}");
    let whole = Encode::encode_to_vec(&s.proof).unwrap();
    let whir = s.proof.whir_proof.encode_to_vec().unwrap();
    let at = whole.windows(whir.len()).position(|w| w == whir).unwrap();
    let paths = [&whole[..at], &whir_head(1, 1 << 16, 1024)].concat();
    for key in [true, false] {
        let mvk = key.then_some(&s.vk.inner);
        let (r, held) = peak(|| Proof::<SC>::decode_with_links(&mut &paths[..], mvk).map(|_| ()));
        let err = r.unwrap_err().to_string();
        assert!(err.contains(if key { "WHIR" } else { "too many vectors" }), "{err}");
        assert!(held < 16 * MIB, "paths in a proof, key {key}: {held}");
    }

    // rows of the preprocessed commitment, empty on the wire and filled in by the decoder
    let k = s.vk.inner.params.whir.k;
    let rounds = s.vk.inner.params.whir.rounds[0].num_queries;
    let rows = s.empty_rows(k, 1 << 14);
    let (r, held) = peak(|| s.decode(&rows, true).map(|_| ()));
    assert!(held < 2 * MIB, "rows: {held}");
    assert!(r.unwrap_err().to_string().contains("WHIR initial query count"));
    let err = s.decode(&s.empty_rows(k - 1, rounds), true).unwrap_err().to_string();
    assert!(err.contains("rows per query"), "{err}");
    let err = s.decode(&s.empty_rows(k - 1, rounds), false).unwrap_err().to_string();
    assert!(err.contains("rows per query"), "{err}");

    assert_eq!(s.decode(&honest, true).unwrap(), by_key);
    assert_eq!(Proof::<SC>::decode_from_bytes(&whole).unwrap(), s.proof);
}
