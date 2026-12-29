//! z0 fork: the proof encoding without computable Merkle siblings (`pruned_paths`).
//!   cargo test --release -p openvm-stark-sdk --features zk,shared-preprocessed,compact-proof --test pq_pruned_paths
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    codec::Encode,
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    proof::Proof,
    pruned_paths::{decode, decode_with_links, encode, PrepTree, WIRE_FLAG_PRUNED_PATHS},
    test_utils::{FibFixture, InteractionsFixture11, TestFixture},
    verifier::{batch_constraints::PrepFill, verify_filled, verify_filled_prep, verify_queries},
    MerkleLeaf, StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{pq_app_params, pq_app_params_fold2, Pq128InnerConfig, PqRefEngine};

type SC = Pq128InnerConfig;
type F = <SC as StarkProtocolConfig>::F;
type E = PqRefEngine<SC>;

/// What a node does with pruned bytes: decode with the public values it rebuilt, verify while
/// the openings are filled in. Returns the proof as the verifier saw it.
fn accept(
    engine: &E,
    vk: &MultiStarkVerifyingKey<SC>,
    bytes: &[u8],
    pvs: &[Vec<F>],
    prep: Option<&PrepTree<SC>>,
) -> Result<Proof<SC>, String> {
    let hasher = engine.config().hasher();
    let leaf = engine.config().params().whir.leaf;
    let (mut proof, openings) = decode_with_links::<SC>(bytes, pvs.to_vec(), leaf, prep, Some(&vk.inner)).map_err(|e| format!("decode: {e}"))?;
    assert_eq!(decode::<SC>(bytes, pvs.to_vec(), leaf, prep).expect("decodes without the key").0, proof);
    let last = engine.config().params().whir.rounds.len() - 1;
    let mut seen = None;
    let mut fill = |round: usize, indices: &[u64], w: &mut _| {
        openings.fill(hasher, prep, round, indices, w)?;
        if round == last {
            seen = Some(w.clone());
        }
        Ok(())
    };
    let mut ts = engine.initial_transcript();
    match prep {
        Some(tree) => {
            let l_skip = vk.inner.params.l_skip;
            let mut columns = |rs: &[_], airs: &[usize], _: &[isize], o: &mut [Vec<Vec<_>>]| tree.fill_openings(l_skip, rs, airs, o);
            let mut columns = PrepFill { fill: &mut columns, filled: None };
            verify_filled_prep(engine.config(), vk, &proof, &mut ts, &mut fill, &mut columns)
                .map_err(|e| format!("verify: {e:?}"))?;
            proof.batch_constraint_proof.column_openings = columns.filled.ok_or("column openings not filled")?;
        }
        None => verify_filled(engine.config(), vk, &proof, &mut ts, &mut fill).map_err(|e| format!("verify: {e:?}"))?,
    }
    proof.whir_proof = seen.ok_or("not every round filled")?;
    Ok(proof)
}

#[test]
fn pruned_proofs_restore_every_path_and_changed_bytes_fail() {
    let sets = [pq_app_params_fold2(14).unwrap(), pq_app_params(14).unwrap()];
    for params in sets.iter().flat_map(|p| [MerkleLeaf::Row, MerkleLeaf::Coset].map(|l| p.clone().with_leaf(l))) {
        let leaf = params.whir.leaf;
        let engine = E::new(params);
        for (vk, proof) in [
            FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine),
            InteractionsFixture11.keygen_and_prove(&engine),
        ] {
            let hasher = engine.config().hasher();
            let pvs = &proof.public_values;
            let queries = verify_queries(engine.config(), &vk, &proof, &mut engine.initial_transcript()).unwrap();
            let rounds = &engine.config().params().whir.rounds;
            assert_eq!(queries.iter().map(Vec::len).collect::<Vec<_>>(), rounds.iter().map(|r| r.num_queries).collect::<Vec<_>>());

            let full = proof.encode_to_vec().unwrap();
            let bytes = encode(&proof, hasher, leaf, &queries, None).unwrap();
            assert_ne!(u32::from_le_bytes(bytes[..4].try_into().unwrap()) & WIRE_FLAG_PRUNED_PATHS, 0);
            let restored = accept(&engine, &vk, &bytes, pvs, None).expect("pruned proof is accepted");
            assert_eq!(restored.encode_to_vec().unwrap(), full, "every path is restored");
            assert_eq!(encode(&restored, hasher, leaf, &queries, None).unwrap(), bytes);
            // the bytes carry no public values: other ones give a proof that fails
            let mut other = pvs.to_vec();
            if let Some(v) = other.iter_mut().find(|v| !v.is_empty()) {
                v[0] += F::ONE;
                assert!(accept(&engine, &vk, &bytes, &other, None).unwrap_err().starts_with("verify"));
            }
            let paths: usize = proof
                .whir_proof
                .initial_round_merkle_proofs
                .iter()
                .chain(&proof.whir_proof.codeword_merkle_proofs)
                .flatten()
                .map(Vec::len)
                .sum();
            eprintln!(
                "k {} {leaf:?}: {} bytes with compact paths, {} bytes pruned ({} digests on the paths)",
                engine.config().params().whir.k,
                full.len(),
                bytes.len(),
                paths
            );
            assert!(bytes.len() < full.len());

            // wrong query indices at encoding time
            let mut other = queries.clone();
            other[0][0] ^= 1;
            assert!(encode(&proof, hasher, leaf, &other, None).is_err());
            // a path that does not follow from the leaves
            let mut bad = proof.clone();
            let p = &mut bad.whir_proof.initial_round_merkle_proofs[0];
            let d = p[1][0];
            p[0][0] = d;
            assert!(encode(&bad, hasher, leaf, &queries, None).is_err() || bad.encode_to_vec().unwrap() == full);

            // the body encoding alone is not accepted as a pruned proof, and the other way round
            assert!(decode::<SC>(&full, pvs.to_vec(), leaf, None).is_err());
            assert!(<Proof<SC> as openvm_stark_backend::codec::Decode>::decode_from_bytes(&bytes).is_err());

            // flipped bits over the whole encoding, truncation, extension
            let mut by_decoder = 0;
            let total = 120;
            for i in 0..total {
                let mut b = bytes.clone();
                let at = 4 + i * (b.len() - 5) / (total - 1);
                b[at] ^= 1 << (i % 8);
                match accept(&engine, &vk, &b, pvs, None) {
                    Ok(_) => panic!("flipped bit at byte {at} of {} accepted", b.len()),
                    Err(e) if e.starts_with("decode") => by_decoder += 1,
                    Err(_) => {}
                }
            }
            eprintln!("  {by_decoder} of {total} flipped bits refused by the decoder, the rest by the verifier");
            assert!(accept(&engine, &vk, &bytes[..bytes.len() - 1], pvs, None).is_err());
            let mut longer = bytes.clone();
            longer.push(0);
            assert!(accept(&engine, &vk, &longer, pvs, None).is_err());
            // an extra sibling at the end of the last tree
            let mut extra = bytes.clone();
            extra.extend_from_slice(&bytes[bytes.len() - 64..]);
            assert!(accept(&engine, &vk, &extra, pvs, None).is_err());
            // the bytes under the other leaf mode: the restored paths do not reach the commitments
            let other = if leaf == MerkleLeaf::Row { MerkleLeaf::Coset } else { MerkleLeaf::Row };
            let mut ts = engine.initial_transcript();
            let (moved, openings) = decode::<SC>(&bytes, pvs.to_vec(), other, None).unwrap();
            let mut fill = |round: usize, indices: &[u64], w: &mut _| openings.fill(hasher, None, round, indices, w);
            assert!(verify_filled(engine.config(), &vk, &moved, &mut ts, &mut fill).is_err());
        }
    }
}

#[cfg(feature = "shared-preprocessed")]
#[test]
fn preprocessed_openings_come_from_the_key() {
    for leaf in [MerkleLeaf::Row, MerkleLeaf::Coset] {
        preprocessed_openings_with(leaf);
    }
}

#[cfg(feature = "shared-preprocessed")]
fn preprocessed_openings_with(leaf: MerkleLeaf) {
    use openvm_stark_backend::{pruned_paths::PREP_COMMIT, test_utils::PreprocessedFibFixture};
    let engine = E::new(pq_app_params_fold2(14).unwrap().with_leaf(leaf));
    let fx = PreprocessedFibFixture::new(0, 1, (0..1 << 6).map(|i| i % 3 != 0).collect());
    let airs = TestFixture::<SC>::airs(&fx);
    let (vk, proof) = fx.keygen_and_prove(&engine);
    let hasher = engine.config().hasher();
    let pvs = proof.public_values.clone();
    let prep = PrepTree::from_airs(engine.config(), &vk, &airs).unwrap().expect("a preprocessed trace");
    let queries = verify_queries(engine.config(), &vk, &proof, &mut engine.initial_transcript()).unwrap();

    let with = encode(&proof, hasher, leaf, &queries, Some(&prep)).unwrap();
    let without = encode(&proof, hasher, leaf, &queries, None).unwrap();
    assert!(with.len() < without.len());
    let restored = accept(&engine, &vk, &with, &pvs, Some(&prep)).expect("accepted with the key's tree");
    assert_eq!(restored.encode_to_vec().unwrap(), proof.encode_to_vec().unwrap());
    accept(&engine, &vk, &without, &pvs, None).expect("accepted without");

    // bytes of one verifier are not bytes of the other
    assert!(accept(&engine, &vk, &with, &pvs, None).is_err());
    assert!(accept(&engine, &vk, &without, &pvs, Some(&prep)).is_err());
    // a proof whose preprocessed openings are not the key's is not encoded
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_opened_rows[PREP_COMMIT][0][0][0] += F::ONE;
    assert!(encode(&bad, hasher, leaf, &queries, Some(&prep)).is_err());
    // the restored proof above has the prover's preprocessed column openings
    let prep_values: usize = proof.batch_constraint_proof.column_openings.iter().filter_map(|p| p.get(1)).map(Vec::len).sum();
    assert!(prep_values > 0);
    // a tree of other AIRs is refused at load
    let other = PreprocessedFibFixture::new(0, 1, (0..1 << 6).map(|i| i % 5 != 0).collect());
    assert!(PrepTree::from_airs(engine.config(), &vk, &TestFixture::<SC>::airs(&other)).is_err());
    // an encoding of an earlier revision
    let mut old = without.clone();
    old[1] = (old[1] & 0xf0) | 2;
    assert!(decode::<SC>(&old, pvs.clone(), leaf, None).unwrap_err().to_string().contains("revision"));
}
