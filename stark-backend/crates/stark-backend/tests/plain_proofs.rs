//! Parameters marked `plain` in a build with feature `zk`: the proof runs without the ZK layer
//! (empty ZK section, unmasked messages, Merkle leaves still salted), the flag is part of the
//! verifying key, and parameters without it keep their encoding.
//!
//! Run: `cargo test --release -p openvm-stark-backend --features zk,openvm-stark-sdk/zk --test plain_proofs`
#![cfg(feature = "zk")]

use openvm_stark_backend::{
    codec::{DecodableConfig, Encode, EncodableConfig},
    proof::Proof,
    test_utils::{default_test_params_small, CachedFixture11, FibFixture, InteractionsFixture11, MixtureFixture, PreprocessedFibFixture, TestFixture},
    zk::protocol::ZkProofData,
    StarkEngine, SystemParams,
};
use openvm_stark_sdk::config::{
    baby_bear_poseidon2::{BabyBearPoseidon2RefEngine, DuplexSponge},
    pq::{Pq128InnerConfig, PqRefEngine},
};

fn plain_roundtrip<E: StarkEngine, Fx: TestFixture<E::SC>>(engine: &E, fx: &Fx)
where
    E::SC: EncodableConfig + DecodableConfig,
{
    let (pk, vk) = fx.keygen(engine);
    assert!(vk.inner.params.plain);
    let proof = fx.prove(engine, &pk);
    assert!(proof.zk == ZkProofData::empty_for_experimental(), "plain proofs have no ZK section");
    engine.verify(&vk, &proof).expect("plain proof verifies");
    let bytes = proof.encode_to_vec().unwrap();
    let decoded = Proof::<E::SC>::decode_from_bytes_using_vk(&vk.inner, &bytes).expect("decode");
    assert_eq!(decoded, proof);
    engine.verify(&vk, &decoded).expect("decoded plain proof verifies");
    // About 64 bytes across the proof, each flipped on its own: refused by the decoder or the
    // verifier.
    for i in (0..bytes.len()).step_by(bytes.len() / 64 + 1) {
        let mut b = bytes.clone();
        b[i] ^= 1;
        if let Ok(p) = Proof::<E::SC>::decode_from_bytes_using_vk(&vk.inner, &b) {
            assert!(engine.verify(&vk, &p).is_err(), "flipped byte {i} accepted");
        }
    }
}

fn suite<E: StarkEngine>(engine: &E)
where
    E::SC: EncodableConfig + DecodableConfig,
{
    let cfg = engine.config().clone();
    for log_h in [0usize, 3, 5] {
        plain_roundtrip(engine, &FibFixture::new(0, 1, 1 << log_h));
    }
    plain_roundtrip(engine, &InteractionsFixture11);
    plain_roundtrip(engine, &CachedFixture11::new(cfg.clone()));
    plain_roundtrip(engine, &PreprocessedFibFixture::new(0, 1, vec![true, false, true, true, false, true, false, true]));
    plain_roundtrip(engine, &MixtureFixture::standard(4, cfg));
}

#[test]
fn plain_proofs_default_config() {
    suite(&BabyBearPoseidon2RefEngine::<DuplexSponge>::new(default_test_params_small().with_plain()));
}

#[test]
fn plain_proofs_pq_inner() {
    suite(&PqRefEngine::<Pq128InnerConfig>::new(default_test_params_small().with_plain()));
}

/// A proof is checked under the mode of its key: a plain proof is refused by a key of the same
/// circuit with the ZK layer, and a ZK proof by the plain key.
#[test]
fn the_mode_is_bound_by_the_key() {
    let fx = InteractionsFixture11;
    let zk = BabyBearPoseidon2RefEngine::<DuplexSponge>::new(default_test_params_small());
    let plain = BabyBearPoseidon2RefEngine::<DuplexSponge>::new(default_test_params_small().with_plain());
    let (zk_pk, zk_vk) = fx.keygen(&zk);
    let (plain_pk, plain_vk) = fx.keygen(&plain);
    assert_ne!(zk_vk.pre_hash, plain_vk.pre_hash);
    let zk_proof = fx.prove(&zk, &zk_pk);
    let plain_proof = fx.prove(&plain, &plain_pk);
    zk.verify(&zk_vk, &zk_proof).expect("zk proof verifies");
    plain.verify(&plain_vk, &plain_proof).expect("plain proof verifies");
    assert!(zk.verify(&zk_vk, &plain_proof).is_err());
    assert!(plain.verify(&plain_vk, &zk_proof).is_err());
}

/// Parameters with the ZK layer encode as before; plain ones round trip behind the tag.
#[test]
fn plain_flag_encoding() {
    let p = default_test_params_small();
    let q = p.clone().with_plain();
    let pb = postcard::to_allocvec(&p).unwrap();
    let qb = postcard::to_allocvec(&q).unwrap();
    assert_ne!(pb, qb);
    assert_eq!(&qb[qb.len() - pb.len()..], &pb[..], "the tag is a prefix of the legacy bytes");
    assert_eq!(postcard::from_bytes::<SystemParams>(&pb).unwrap(), p);
    assert_eq!(postcard::from_bytes::<SystemParams>(&qb).unwrap(), q);
    let json = serde_json::to_string(&p).unwrap();
    assert!(!json.contains("plain"));
    assert_eq!(serde_json::from_str::<SystemParams>(&serde_json::to_string(&q).unwrap()).unwrap(), q);
}
