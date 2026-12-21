//! The leaf over a payment proof with the ZK layer (suite PA2-D2-PQZK, the launch proof format):
//! the circuit accepts what the native verifier accepts and refuses the changed proofs the native
//! verifier refuses. `Z0_ZK_LEAF` is the directory with `vk.postcard` and `proof.bin` (payment-air
//! example `zk_leaf`).
//!
//!   cargo test --release -p z0-recursion --features zk-inner,shared-preprocessed,compact-proof \
//!     --test verifier_circuit zk_leaf -- --ignored --nocapture
//!
//! A refusal is checked twice: by the constraint and bus checks of the whole circuit, and by the
//! relation of the layer that the change breaks (a ZK-GKR step, the stacked final sum, the root
//! of the salted tree), so that the refusal is not only a side effect of the changed challenges.

use openvm_stark_backend::{codec::Decode, verifier::verify, FiatShamirTranscript, TranscriptHistory};
use openvm_stark_sdk::config::pq::{p24_perm, P24DuplexSpongeRecorder};
use z0_recursion::{
    batch::{BatchLayout, BatchShape},
    circuit::Change,
    ef10::{Ef10, D},
    whir::WhirLayout,
};

use super::*;

fn load() -> Option<(MultiStarkVerifyingKey<SC>, Proof<SC>)> {
    let Ok(dir) = std::env::var("Z0_ZK_LEAF") else {
        eprintln!("Z0_ZK_LEAF not set: skipped");
        return None;
    };
    let dir = std::path::PathBuf::from(dir);
    let vk = postcard::from_bytes(&std::fs::read(dir.join("vk.postcard")).unwrap()).expect("payment verifying key");
    let proof = Proof::<SC>::decode_from_bytes(&std::fs::read(dir.join("proof.bin")).unwrap()).expect("payment proof");
    Some((vk, proof))
}

/// The native transcript of a proof the verifier accepts.
fn record(params: &SystemParams, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> (Vec<bool>, Vec<BabyBear>) {
    let engine = PqRefEngine::<SC>::new(params.clone());
    let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
    verify(engine.config(), vk, proof, &mut recorder).expect("native verification");
    let log = recorder.into_log();
    (log.samples().to_vec(), log.values().to_vec())
}

/// Recomputes every sample of the transcript after observed values were changed.
fn rerecord(is_sample: &[bool], values: &mut [BabyBear]) {
    let mut ts = P24DuplexSpongeRecorder::from(p24_perm());
    for (x, &sampled) in values.iter_mut().zip(is_sample) {
        if sampled {
            *x = FiatShamirTranscript::<SC>::sample(&mut ts);
        } else {
            FiatShamirTranscript::<SC>::observe(&mut ts, *x);
        }
    }
}

fn natively_accepted(params: &SystemParams, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> bool {
    let engine = PqRefEngine::<SC>::new(params.clone());
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.verify(vk, proof).is_ok())).unwrap_or(false)
}

/// The constraints and buses of every AIR of the circuit hold on its traces.
fn circuit_accepts(fx: &VerifierCircuit<SC>, cells: usize) -> bool {
    let engine = PqRefEngine::<SC>::new(node_params(20, (cells >> 20).next_power_of_two().max(64) * 2, 3));
    let t = std::time::Instant::now();
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.debug(&fx.airs(), &fx.proving_ctx()))).is_ok();
    eprintln!("  circuit check {:.1} s", t.elapsed().as_secs_f64());
    ok
}

/// The relations of the layer on the witness: every ZK-GKR step's final check, the stacked final
/// sum (with the mask term) against the last sumcheck claim, the common main root against its
/// commitment.
fn layer_relations(fx: &VerifierCircuit<SC>) -> (bool, bool, bool) {
    let prog = &fx.stack_program;
    let values = prog.eval(&fx.values);
    let steps = prog.zeros.iter().all(|&z| values[z] == Ef10::ZERO);
    let last = prog.outputs.iter().find(|o| o.receive && o.prefix == [0, 1]).expect("final sum");
    let final_sum = values[last.node] == fx.sw.last_claim;
    let root = fx.plan.roots.first() == fx.commits.first();
    (steps, final_sum, root)
}

#[test]
#[ignore]
fn zk_leaf_differential() {
    let Some((vk, proof)) = load() else { return };
    let params = vk.inner.params.clone();
    assert!(natively_accepted(&params, &vk, &proof), "the exported proof verifies");
    let (is_sample, values) = record(&params, &vk, &proof);
    let mut again = values.clone();
    rerecord(&is_sample, &mut again);
    assert!(again == values, "the transcript is recomputed from its observations");

    let fx = leaf::<SC>(&vk, proof.clone(), false);
    let cells = fx.describe("payment leaf with the ZK layer");
    let accepted = circuit_accepts(&fx, cells);
    eprintln!("valid proof: native accepts, circuit accepts {accepted}, layer relations {:?}", layer_relations(&fx));
    assert!(accepted);
    assert_eq!(layer_relations(&fx), (true, true, true));

    // Where the changed values sit in the proof and the transcript.
    let heights: Vec<Option<usize>> = proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
    let shape = BatchShape::new(&vk.inner, &heights);
    let bl = BatchLayout::new(&shape);
    let geo = shape.zk.clone().expect("the ZK layer");
    let widths: Vec<usize> = proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).collect();
    let whir_start = values.len() - WhirLayout::new(&params).len();
    let t_openings = whir_start - widths.iter().sum::<usize>() * D;
    let mask_col = widths[0] - geo.zk_cols();
    let r_col = mask_col + geo.mask_cols();
    let last_step = bl.zk.as_ref().unwrap().gkr.steps.len() - 1;
    let t_claim = bl.zk.as_ref().unwrap().gkr.steps[last_step].t_claims;

    let flip_salt = |proof: &mut Proof<SC>, _: &mut [BabyBear]| {
        proof.whir_proof.initial_round_salts[0][0][0] += BabyBear::ONE;
    };
    let opening = |col: usize| {
        let is_sample = is_sample.clone();
        move |proof: &mut Proof<SC>, values: &mut [BabyBear]| {
            proof.stacking_proof.stacking_openings[0][col] += Ef10::ONE;
            values[t_openings + col * D] += BabyBear::ONE;
            rerecord(&is_sample, values);
        }
    };
    let (mask_opening, r_opening) = (opening(mask_col), opening(r_col));
    let gkr_claim = |proof: &mut Proof<SC>, values: &mut [BabyBear]| {
        proof.zk.gkr_steps[last_step].claims[0] += Ef10::ONE;
        values[t_claim] += BabyBear::ONE;
        rerecord(&is_sample, values);
    };
    let changes: [(&str, Change); 4] = [
        ("flipped salt of the common main", &flip_salt),
        ("opening of mask column 0", &mask_opening),
        ("opening of R_1", &r_opening),
        ("claim of the last ZK-GKR step", &gkr_claim),
    ];
    let mut refused = 0;
    for (name, change) in changes {
        let mut changed = proof.clone();
        let mut scratch = values.clone();
        change(&mut changed, &mut scratch);
        let native = natively_accepted(&params, &vk, &changed);
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            VerifierCircuit::<SC>::build(&vk, proof.clone(), Some(change), false, HashBase::default(), &opts())
        }));
        let (circuit, relations) = match &built {
            Ok(fx) => (circuit_accepts(fx, cells), Some(layer_relations(fx))),
            Err(_) => (false, None),
        };
        eprintln!("{name}: native accepts {native}, circuit accepts {circuit}, layer relations {relations:?}");
        assert!(!native, "{name}: the native verifier refuses");
        assert!(!circuit, "{name}: the circuit refuses");
        if let Some((steps, final_sum, root)) = relations {
            assert!(!(steps && final_sum && root), "{name}: a relation of the layer fails");
        }
        refused += 1;
    }
    eprintln!("refused {refused}/4 changed proofs, as the native verifier");
}

/// Every ZK message changed on its own (the later challenges recomputed) is refused by both
/// verifiers; every ZK challenge replaced by a value of the prover's choice is refused by the
/// circuit; every observed transcript element from `alpha` to WHIR is read by some AIR.
#[test]
#[ignore]
fn zk_leaf_adversarial() {
    let Some((vk, proof)) = load() else { return };
    let params = vk.inner.params.clone();
    let (is_sample, _) = record(&params, &vk, &proof);
    let fx = VerifierCircuit::<SC>::from_proof(&vk, proof.clone(), &opts());
    let cells = fx.describe("payment leaf with the ZK layer");

    let bz = fx.bl.zk.clone().expect("the ZK layer");
    let sz = fx.sl.zk.clone().expect("the ZK layer");
    let lookups = fx.lookups();
    let unread: Vec<usize> = (fx.bl.t_alpha..fx.whir_start).filter(|&t| !is_sample[t] && lookups[t] == 0).collect();
    eprintln!("observed elements nobody reads: {}", unread.len());
    assert!(unread.is_empty(), "unread transcript positions {:?}", &unread[..unread.len().min(20)]);
    let read_by_program = |t: usize| fx.stack_program.gates.iter().any(|g| matches!(g, z0_recursion::program::Gate::Ext(x) if *x == t));
    for t in bz.gkr.steps.iter().flat_map(|s| [s.t_mask_sum, s.t_eval]).chain([bz.t_mask_sum, bz.t_mask_eval, sz.t_mask_sum]) {
        assert!(read_by_program(t), "ZK message at {t} not in the program");
    }

    let n = bz.gkr.steps.len();
    let observed: Vec<(&str, usize, Box<dyn Fn(&mut Proof<SC>)>)> = vec![
        ("mask sum of ZK-GKR step 0", bz.gkr.steps[0].t_mask_sum, Box::new(|p: &mut Proof<SC>| p.zk.gkr_steps[0].mask_sum += Ef10::ONE)),
        ("round value of ZK-GKR step 2", bz.gkr.steps[2].rounds[0].0, Box::new(|p: &mut Proof<SC>| p.zk.gkr_steps[2].round_polys[0][0] += Ef10::ONE)),
        ("mask evaluation of ZK-GKR step 1", bz.gkr.steps[1].t_eval, Box::new(|p: &mut Proof<SC>| p.zk.gkr_steps[1].mask_eval += Ef10::ONE)),
        ("mask evaluation of the last ZK-GKR step", bz.gkr.steps[n - 1].t_eval, Box::new(move |p: &mut Proof<SC>| p.zk.gkr_steps[n - 1].mask_eval += Ef10::ONE)),
        ("batch mask sum", bz.t_mask_sum, Box::new(|p: &mut Proof<SC>| p.zk.batch_mask_sum += Ef10::ONE)),
        ("batch mask evaluation", bz.t_mask_eval, Box::new(|p: &mut Proof<SC>| p.zk.batch_mask_eval += Ef10::ONE)),
        ("stacked mask sum", sz.t_mask_sum, Box::new(|p: &mut Proof<SC>| p.zk.stack_mask_sum += Ef10::ONE)),
    ];
    for (name, t, edit) in &observed {
        let mut changed = proof.clone();
        edit(&mut changed);
        let native = natively_accepted(&params, &vk, &changed);
        let is_sample = is_sample.clone();
        let change = move |p: &mut Proof<SC>, v: &mut [BabyBear]| {
            edit(p);
            v[*t] += BabyBear::ONE;
            rerecord(&is_sample, v);
        };
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            VerifierCircuit::<SC>::build(&vk, proof.clone(), Some(&change), false, HashBase::default(), &opts())
        }));
        let (circuit, relations) = match &built {
            Ok(fx) => (circuit_accepts(fx, cells), Some(layer_relations(fx))),
            Err(_) => (false, None),
        };
        eprintln!("{name}: native accepts {native}, circuit accepts {circuit}, layer relations {relations:?}");
        assert!(!native && !circuit, "{name}");
    }

    let mut sampled = vec![
        ("rho of ZK-GKR step 0", bz.gkr.steps[0].t_rho),
        ("lambda of ZK-GKR step 1", bz.gkr.steps[1].t_lambda.unwrap()),
        ("beta of ZK-GKR step 2", bz.gkr.steps[2].t_beta.unwrap()),
        ("mu_x", bz.gkr.t_mu_x),
        ("rho_b", bz.t_rho),
        ("gamma", sz.t_gamma),
        ("zeta_2, coordinate 0", sz.t_zeta[1][0]),
        ("rho_s", sz.t_rho),
    ];
    sampled.push(("round challenge of the last ZK-GKR step", bz.gkr.steps[n - 1].rounds[0].1));
    for (name, t) in sampled {
        assert!(is_sample[t..t + D].iter().all(|&s| s), "{name} is sampled natively");
        let change = move |_: &mut Proof<SC>, v: &mut [BabyBear]| v[t] += BabyBear::ONE;
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            VerifierCircuit::<SC>::build(&vk, proof.clone(), Some(&change), false, HashBase::default(), &opts())
        }));
        let circuit = match &built {
            Ok(fx) => circuit_accepts(fx, cells),
            Err(_) => false,
        };
        eprintln!("{name} chosen by the prover: circuit accepts {circuit}");
        assert!(!circuit, "{name}");
    }

    // `q0_claim` is not in the transcript: the native verifier and the leaf builder refuse a
    // nonzero value, so the circuit is only built for the canonical bytes.
    let mut changed = proof.clone();
    changed.gkr_proof.q0_claim = Ef10::ONE;
    assert!(!natively_accepted(&params, &vk, &changed), "nonzero q0_claim, native");
    let q0 = |p: &mut Proof<SC>, _: &mut [BabyBear]| p.gkr_proof.q0_claim = Ef10::ONE;
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        VerifierCircuit::<SC>::build(&vk, proof.clone(), Some(&q0), false, HashBase::default(), &opts())
    }));
    assert!(built.is_err(), "nonzero q0_claim, leaf builder");
    eprintln!("nonzero q0_claim: refused natively and by the leaf builder");
}

/// Cells of the leaf and, with `Z0_LEAF_PROVE=1`, its proof as a tree node.
#[test]
#[ignore]
fn zk_leaf_measure() {
    let Some((vk, proof)) = load() else { return };
    eprintln!("payment proof: {} AIRs, {} bytes", vk.inner.per_air.len(), proof.encode_to_vec().unwrap().len());
    let fx = leaf::<SC>(&vk, proof, false);
    let cells = fx.describe("payment leaf with the ZK layer");
    if env_usize("Z0_LEAF_PROVE", 0) == 0 {
        return;
    }
    let params = node_params(20, (cells >> 20).next_power_of_two().max(64) * 2, 3);
    let (node_vk, node_proof) = prove_node(&format!("payment leaf with the ZK layer ({cells} cells)"), &params, fx);
    eprintln!("leaf proof: {} AIRs, {} bytes", node_vk.inner.per_air.len(), node_proof.encode_to_vec().unwrap().len());
}
