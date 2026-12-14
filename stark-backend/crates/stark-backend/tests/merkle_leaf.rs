//! z0 fork: the Merkle leaf mode of the WHIR commitments as a proof parameter.
//!
//! Row leaves (the launch format) must encode exactly as the parameters did before the mode
//! existed, so stored keys decode and keep their pre-hashes. Coset leaves encode differently and
//! so give another key pre-hash, the value the transcript starts from.
use openvm_stark_backend::{
    interaction::LogUpSecurityParameters, MerkleLeaf, SystemParams, WhirConfig,
    WhirProximityStrategy, WhirRoundConfig,
};
use serde::Serialize;

/// The fields of `WhirConfig` as the derived encoding wrote them before `leaf`.
#[derive(Serialize)]
struct LegacyWhirConfig {
    k: usize,
    rounds: Vec<WhirRoundConfig>,
    mu_pow_bits: usize,
    query_phase_pow_bits: usize,
    folding_pow_bits: usize,
    proximity: WhirProximityStrategy,
}

#[derive(Serialize)]
struct LegacySystemParams {
    l_skip: usize,
    n_stack: usize,
    w_stack: usize,
    log_blowup: usize,
    whir: LegacyWhirConfig,
    logup: LogUpSecurityParameters,
    max_constraint_degree: usize,
}

/// The launch payment shape: rate 1/4, list decoding m = 4, folding 2, 2^20, final 2^10.
fn launch_like() -> SystemParams {
    SystemParams::new(
        2,
        4,
        16,
        2048,
        10,
        0,
        0,
        WhirProximityStrategy::ListDecoding { m: 4 },
        128,
        LogUpSecurityParameters { max_interaction_count: 1 << 30, log_max_message_length: 7, pow_bits: 0 },
        3,
        0,
        2,
    )
}

fn legacy(p: &SystemParams) -> LegacySystemParams {
    let w = &p.whir;
    LegacySystemParams {
        l_skip: p.l_skip,
        n_stack: p.n_stack,
        w_stack: p.w_stack,
        log_blowup: p.log_blowup,
        whir: LegacyWhirConfig {
            k: w.k,
            rounds: w.rounds.clone(),
            mu_pow_bits: w.mu_pow_bits,
            query_phase_pow_bits: w.query_phase_pow_bits,
            folding_pow_bits: w.folding_pow_bits,
            proximity: w.proximity,
        },
        logup: p.logup.clone(),
        max_constraint_degree: p.max_constraint_degree,
    }
}

#[test]
fn row_leaves_keep_the_launch_encoding() {
    let p = launch_like();
    assert_eq!(p.whir.leaf, MerkleLeaf::Row);
    let bytes = postcard::to_allocvec(&p).unwrap();
    assert_eq!(bytes, postcard::to_allocvec(&legacy(&p)).unwrap());
    let back: SystemParams = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(back, p);
    let json = serde_json::to_string(&p).unwrap();
    assert!(!json.contains("leaf"));
    assert_eq!(serde_json::from_str::<SystemParams>(&json).unwrap(), p);
}

#[test]
fn coset_leaves_change_the_encoding_and_round_trip() {
    let row = launch_like();
    let coset = row.clone().with_leaf(MerkleLeaf::Coset);
    let (rb, cb) = (postcard::to_allocvec(&row).unwrap(), postcard::to_allocvec(&coset).unwrap());
    assert_ne!(rb, cb);
    assert_eq!(postcard::from_bytes::<SystemParams>(&cb).unwrap(), coset);
    let json = serde_json::to_string(&coset).unwrap();
    assert_eq!(serde_json::from_str::<SystemParams>(&json).unwrap(), coset);
    // A config followed by more data keeps the data for the next field.
    let pair = postcard::to_allocvec(&(coset.whir.clone(), 7u32)).unwrap();
    assert_eq!(postcard::from_bytes::<(WhirConfig, u32)>(&pair).unwrap(), (coset.whir.clone(), 7));
    let pair = postcard::to_allocvec(&(row.whir.clone(), 7u32)).unwrap();
    assert_eq!(postcard::from_bytes::<(WhirConfig, u32)>(&pair).unwrap(), (row.whir, 7));
}

#[test]
fn a_tagged_row_config_is_refused() {
    let coset = launch_like().with_leaf(MerkleLeaf::Coset);
    let mut bytes = postcard::to_allocvec(&coset.whir).unwrap();
    // The tag is the varint of `u64::MAX` (10 bytes), then the leaf's variant index.
    assert_eq!(bytes[10], 1);
    bytes[10] = 0;
    assert!(postcard::from_bytes::<WhirConfig>(&bytes).is_err());
}

#[cfg(feature = "pq128")]
#[test]
fn query_digests_of_both_modes() {
    use openvm_stark_backend::{
        hasher::{coset_leaf_input, MerkleHasher},
        hasher_p24::p24_merkle_hasher,
        p3_field::PrimeCharacteristicRing,
    };
    use p3_baby_bear::BabyBear;
    let h = p24_merkle_hasher();
    let rows: Vec<Vec<BabyBear>> = (0..4).map(|r| (0..19).map(|c| BabyBear::from_u32(100 * r + c)).collect()).collect();
    for salt in [vec![], (0..10).map(BabyBear::from_u32).collect::<Vec<_>>()] {
        // Row leaves: each row hashed with the salt, then compressed pairwise.
        let row = h.tree_compress(rows.iter().map(|r| h.hash_slice(&[r.as_slice(), &salt].concat())).collect());
        assert_eq!(MerkleLeaf::Row.query_digest(&h, &rows, &salt), row);
        let coset = h.hash_slice(&coset_leaf_input::<BabyBear, BabyBear, _>(&rows, &salt));
        assert_eq!(MerkleLeaf::Coset.query_digest(&h, &rows, &salt), coset);
        assert_ne!(row, coset);
    }
}
