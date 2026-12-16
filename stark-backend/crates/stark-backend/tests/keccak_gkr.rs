//! Keccak-f GKR on the PQ inner configuration (BabyBear^10, Poseidon2-BabyBear-24):
//!
//! * the circuit against an independent Keccak-f on random states and the zero-state vector;
//! * honest proofs verify (ideal and WHIR mask openings) and their input and output claims hold
//!   on the committed bits;
//! * refused: a tampered round output, a wrong chi, a non-boolean input, swapped instances, a
//!   broken link to the input or output bits, and changed proof elements.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    interaction::LogUpSecurityParameters,
    p3_field::PrimeCharacteristicRing,
    zk::{
        keccak_gkr::*,
        mask_vector::{WhirLinearMaskOracle, WhirLinearMaskVerifier},
        masked_sumcheck::uniform_ext,
    },
    SystemParams, WhirConfig, WhirParams, WhirProximityStrategy,
};
use openvm_stark_sdk::config::pq::{p24_duplex_sponge, Ef10, Pq128InnerConfig, PqConfig, F};
use rand::{rngs::StdRng, Rng, SeedableRng};

type SC = Pq128InnerConfig;
type EF = Ef10;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const ROT: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

fn keccakf_ref(a: &mut [u64; 25]) {
    for rc in RC {
        let c: [u64; 5] = core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x][y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn random_states(n: usize, rng: &mut StdRng) -> Vec<[u64; 25]> {
    (0..n).map(|_| core::array::from_fn(|_| rng.random())).collect()
}

/// The committed bits: inputs and outputs per instance (padding instances included).
struct Io {
    input: Vec<u64>,
    output: Vec<u64>,
}

impl Io {
    fn of(w: &KeccakGkrWitness, circuit: &Circuit) -> Self {
        Self { input: w.input.clone(), output: w.output_words(circuit) }
    }
}

struct Run {
    proof: KeccakGkrTranscript<EF>,
    io: KeccakIoClaims<EF>,
    mask: Vec<EF>,
}

fn prove(circuit: &Circuit, w: &KeccakGkrWitness, masks: &KeccakGkrMasks<EF>) -> Run {
    let mut ts = p24_duplex_sponge();
    let (proof, functionals, io) = prove_keccak_gkr_steps::<SC, _>(&mut ts, circuit, masks, w);
    let mask = masks.vector();
    for f in &functionals {
        let v: EF = f.weights.iter().zip(&mask).map(|(&a, &b)| a * b).sum();
        assert_eq!(v, f.value, "mask functional");
    }
    Run { proof, io, mask }
}

/// Full acceptance: the GKR steps, every mask functional, and both link claims on the bits.
fn accepts(circuit: &Circuit, log_inst: usize, run: &Run, bits: &Io) -> Result<(), String> {
    let mut tv = p24_duplex_sponge();
    let (functionals, io) =
        verify_keccak_gkr_steps::<SC, _>(&mut tv, circuit, log_inst, &run.proof).map_err(|e| e.to_string())?;
    for (i, f) in functionals.iter().enumerate() {
        let v: EF = f.weights.iter().zip(&run.mask).map(|(&a, &b)| a * b).sum();
        if v != f.value {
            return Err(format!("mask functional {i}"));
        }
    }
    if !io.input.holds(&bits.input, &run.mask) {
        return Err("input link".into());
    }
    if !io.output.holds(&bits.output, &run.mask) {
        return Err("output link".into());
    }
    Ok(())
}

#[test]
fn constants_match_the_specification() {
    assert_eq!(round_constants(), RC);
    assert_eq!(rho_offsets(), ROT);
    let mut z = [0u64; 25];
    keccakf_ref(&mut z);
    assert_eq!(z[0], 0xf1258f7940e1dde7);
    assert_eq!(z[1], 0x84d5ccf933c0478a);
}

#[test]
fn circuit_matches_the_reference_permutation() {
    let mut rng = StdRng::seed_from_u64(1);
    let circuit = keccak_circuit();
    let states = random_states(61, &mut rng);
    let w = KeccakGkrWitness::new(&circuit, &states, 6);
    let out = words_to_states(&w.output_words(&circuit));
    for (j, s) in states.iter().enumerate() {
        let mut r = *s;
        keccakf_ref(&mut r);
        assert_eq!(out[j], r, "instance {j}");
    }
    let mut zero = [0u64; 25];
    keccakf_ref(&mut zero);
    assert!(out[61..].iter().all(|o| *o == zero), "padding instances");
    // unused lane slots stay zero in every state layer
    for (i, layer) in w.layers.iter().enumerate() {
        let lanes = 1 << circuit.layers[i].lane_vars;
        let used = if lanes == 32 { 25 } else { 5 };
        assert!(layer.chunks_exact(lanes).all(|c| c[used..].iter().all(|&v| v == 0)), "layer {i}");
    }
}

#[test]
fn sign_gates_match_bit_gates() {
    let s = |b: u64| if b == 1 { F::NEG_ONE } else { F::ONE };
    for gate in [Gate::Parity, Gate::Theta, Gate::Chi] {
        let m = gate.arity();
        for bits in 0u64..1 << m {
            let w: Vec<u64> = (0..m).map(|i| (bits >> i) & 1).collect();
            let t: Vec<F> = w.iter().map(|&b| s(b)).collect();
            assert_eq!(gate.eval(&t), s(gate.eval_words(&w) & 1), "{gate:?} {bits:b}");
        }
    }
}

#[test]
fn honest_proofs_verify_and_link_to_the_bits() {
    let mut rng = StdRng::seed_from_u64(2);
    let circuit = keccak_circuit();
    // the last case has five identical padding instances
    for (log_inst, n) in [(0, 1), (1, 1), (3, 7), (3, 3)] {
        let states = random_states(n, &mut rng);
        let w = KeccakGkrWitness::new(&circuit, &states, log_inst);
        let layout = KeccakGkrLayout::new(&circuit, log_inst);
        let masks = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng);
        let run = prove(&circuit, &w, &masks);
        assert_eq!(accepts(&circuit, log_inst, &run, &Io::of(&w, &circuit)), Ok(()));
        let mut tv = p24_duplex_sponge();
        let (_, io) = verify_keccak_gkr_steps::<SC, _>(&mut tv, &circuit, log_inst, &run.proof).unwrap();
        assert_eq!(io, run.io);
        assert_eq!(run.mask.len(), layout.len);
    }
}

#[test]
fn unmasked_claims_are_the_true_values_and_masks_change_them() {
    let mut rng = StdRng::seed_from_u64(3);
    let circuit = keccak_circuit();
    let w = KeccakGkrWitness::new(&circuit, &random_states(2, &mut rng), 1);
    let layout = KeccakGkrLayout::new(&circuit, 1);
    let zero = prove(&circuit, &w, &KeccakGkrMasks::zero(&layout));
    let io = Io::of(&w, &circuit);
    assert_eq!(zero.io.input.value, sign_mle(&io.input, &zero.io.input.point));
    assert_eq!(zero.io.output.value, sign_mle(&io.output, &zero.io.output.point));
    let masks = KeccakGkrMasks::sample::<F>(&layout, &mut rng);
    assert_eq!(KeccakGkrMasks::from_vector(&layout, &masks.vector()), masks);
    let masked = prove(&circuit, &w, &masks);
    assert_ne!(masked.io.input.value, sign_mle(&io.input, &masked.io.input.point));
    assert_eq!(accepts(&circuit, 1, &masked, &io), Ok(()));
}

#[test]
fn tampered_round_output_is_refused() {
    let mut rng = StdRng::seed_from_u64(4);
    let circuit = keccak_circuit();
    let states = random_states(4, &mut rng);
    for layer in [3 * 10 + 2, 3 * 23 + 2, 3 * 5 + 1, 3 * 7] {
        let mut w = KeccakGkrWitness::new(&circuit, &states, 2);
        let lanes = 1 << circuit.layers[layer].lane_vars;
        w.layers[layer][lanes + 3] ^= 1 << 17;
        w.recompute(&circuit, layer + 1);
        // the committed outputs follow the tampered chain, so only the layer check can catch it
        let io = Io::of(&w, &circuit);
        let layout = KeccakGkrLayout::new(&circuit, 2);
        let run = prove(&circuit, &w, &KeccakGkrMasks::sample::<F>(&layout, &mut rng));
        // steps run from the last layer down, so layer `l` is checked by step `71 - l`
        assert_eq!(accepts(&circuit, 2, &run, &io), Err(format!("mask functional {}", NUM_LAYERS - 1 - layer)));
    }
}

#[test]
fn nonboolean_input_is_refused() {
    let mut rng = StdRng::seed_from_u64(9);
    let circuit = keccak_circuit();
    let w = KeccakGkrWitness::new(&circuit, &random_states(3, &mut rng), 2);
    let layout = KeccakGkrLayout::new(&circuit, 2);
    let masks = KeccakGkrMasks::sample::<F>(&layout, &mut rng);
    let (proof, _, io) = prove_keccak_gkr_steps_nonboolean::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w);
    let run = Run { proof, io, mask: masks.vector() };
    let last = layout.num_steps() - 1;
    assert_eq!(accepts(&circuit, 2, &run, &Io::of(&w, &circuit)), Err(format!("mask functional {last}")));
}

#[test]
fn wrong_chi_is_refused() {
    let mut rng = StdRng::seed_from_u64(5);
    let circuit = keccak_circuit();
    let states = random_states(4, &mut rng);
    let mut w = KeccakGkrWitness::new(&circuit, &states, 2);
    // chi without the complement: a ^ (b & c), consistently through all rounds
    for i in 0..circuit.layers.len() {
        let layer = &circuit.layers[i];
        let reads: Vec<Vec<u64>> = layer.reads.iter().map(|r| read_words(r, w.source(r.src), 2)).collect();
        w.layers[i] = (0..reads[0].len())
            .map(|k| match layer.gate {
                Gate::Chi => reads[0][k] ^ (reads[1][k] & reads[2][k]),
                g => g.eval_words(&reads.iter().map(|r| r[k]).collect::<Vec<_>>()),
            })
            .collect();
    }
    let io = Io::of(&w, &circuit);
    let layout = KeccakGkrLayout::new(&circuit, 2);
    let run = prove(&circuit, &w, &KeccakGkrMasks::sample::<F>(&layout, &mut rng));
    assert!(accepts(&circuit, 2, &run, &io).unwrap_err().starts_with("mask functional"));
}

#[test]
fn swapped_instances_are_refused() {
    let mut rng = StdRng::seed_from_u64(6);
    let circuit = keccak_circuit();
    let states = random_states(4, &mut rng);
    let w = KeccakGkrWitness::new(&circuit, &states, 2);
    let layout = KeccakGkrLayout::new(&circuit, 2);
    let run = prove(&circuit, &w, &KeccakGkrMasks::sample::<F>(&layout, &mut rng));
    let honest = Io::of(&w, &circuit);
    let swap = |v: &[u64]| {
        let mut s = v.to_vec();
        s[..32].copy_from_slice(&v[32..64]);
        s[32..64].copy_from_slice(&v[..32]);
        s
    };
    // outputs listed in another order than the inputs
    let bad = Io { input: honest.input.clone(), output: swap(&honest.output) };
    assert_eq!(accepts(&circuit, 2, &run, &bad), Err("output link".into()));
    // both listed in another order than the GKR instances
    let bad = Io { input: swap(&honest.input), output: swap(&honest.output) };
    assert_eq!(accepts(&circuit, 2, &run, &bad), Err("input link".into()));
}

#[test]
fn broken_links_are_refused() {
    let mut rng = StdRng::seed_from_u64(7);
    let circuit = keccak_circuit();
    let states = random_states(3, &mut rng);
    let w = KeccakGkrWitness::new(&circuit, &states, 2);
    let layout = KeccakGkrLayout::new(&circuit, 2);
    let run = prove(&circuit, &w, &KeccakGkrMasks::sample::<F>(&layout, &mut rng));
    let honest = Io::of(&w, &circuit);
    let mut bad = Io { input: honest.input.clone(), output: honest.output.clone() };
    bad.input[32 + 7] ^= 1 << 40;
    assert_eq!(accepts(&circuit, 2, &run, &bad), Err("input link".into()));
    let mut bad = Io { input: honest.input.clone(), output: honest.output.clone() };
    bad.output[3 * 32 + 24] ^= 1;
    assert_eq!(accepts(&circuit, 2, &run, &bad), Err("output link".into()));
    // a one in an unused lane slot is not a state of the permutation
    let mut bad = Io { input: honest.input.clone(), output: honest.output.clone() };
    bad.input[30] = 1;
    assert_eq!(accepts(&circuit, 2, &run, &bad), Err("input link".into()));
    // a prover that runs the GKR on other inputs than the committed ones
    let mut other = states.clone();
    other[1][4] ^= 1 << 9;
    let w2 = KeccakGkrWitness::new(&circuit, &other, 2);
    let run2 = prove(&circuit, &w2, &KeccakGkrMasks::sample::<F>(&layout, &mut rng));
    assert!(accepts(&circuit, 2, &run2, &honest).is_err());
}

#[test]
fn changed_proofs_are_refused() {
    let mut rng = StdRng::seed_from_u64(8);
    let circuit = keccak_circuit();
    let w = KeccakGkrWitness::new(&circuit, &random_states(2, &mut rng), 1);
    let layout = KeccakGkrLayout::new(&circuit, 1);
    let run = prove(&circuit, &w, &KeccakGkrMasks::sample::<F>(&layout, &mut rng));
    let io = Io::of(&w, &circuit);
    let last = run.proof.steps.len() - 1;
    let edits: Vec<Box<dyn Fn(&mut KeccakGkrTranscript<EF>)>> = vec![
        Box::new(|p| p.out_claim += EF::ONE),
        Box::new(|p| p.steps[0].round_polys[0][0] += EF::ONE),
        Box::new(|p| p.steps[5].round_polys[3][2] += EF::ONE),
        Box::new(|p| p.steps[30].round_polys.last_mut().unwrap()[6] += EF::ONE),
        Box::new(|p| p.steps[10].claims[1] += EF::ONE),
        Box::new(|p| p.steps[11].round_polys[4][0] += EF::ONE),
        Box::new(|p| p.steps[12].round_polys[0][1] += EF::ONE),
        Box::new(move |p| p.steps[last].claims[0] += EF::ONE),
        Box::new(|p| p.steps[3].claims.pop().map(|_| ()).unwrap()),
        Box::new(|p| p.steps[7].round_polys[2].push(EF::ONE)),
        Box::new(|p| p.steps.truncate(70)),
    ];
    for (i, e) in edits.iter().enumerate() {
        let mut bad = Run { proof: run.proof.clone(), io: run.io.clone(), mask: run.mask.clone() };
        e(&mut bad.proof);
        assert!(accepts(&circuit, 1, &bad, &io).is_err(), "edit {i}");
    }
    // a proof for another instance count
    assert!(accepts(&circuit, 2, &run, &io).is_err());
}

fn vm_hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
        .unwrap_or(0)
}

/// CPU seconds of the process so far (user and system).
fn cpu_s() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let f: Vec<&str> = stat.rsplit_once(')').map_or("", |(_, r)| r).split_whitespace().collect();
    let ticks: u64 = f.get(11..13).map_or(0, |v| v.iter().filter_map(|x| x.parse::<u64>().ok()).sum());
    ticks as f64 / 100.0
}

/// Prover and verifier cost for `KGKR_N` permutations (default 557, a 1x2 payment) in
/// `2^KGKR_LOG` instances (default 10), the prover run `KGKR_REPS` times (default 1).
#[test]
#[ignore]
fn payment_batch_cost() {
    let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let (n, log_inst, reps) = (env("KGKR_N", 557), env("KGKR_LOG", 10), env("KGKR_REPS", 1).max(1));
    let mut rng = StdRng::seed_from_u64(10);
    let circuit = keccak_circuit();
    let states = random_states(n, &mut rng);
    let hwm0 = vm_hwm_kb();
    let t = std::time::Instant::now();
    let w = KeccakGkrWitness::new(&circuit, &states, log_inst);
    let wit_s = t.elapsed().as_secs_f64();
    let layout = KeccakGkrLayout::new(&circuit, log_inst);
    let masks = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng);
    let hwm1 = vm_hwm_kb();
    let mut times = vec![];
    let cpu0 = cpu_s();
    let mut run = None;
    for _ in 0..reps {
        let t = std::time::Instant::now();
        let mut ts = p24_duplex_sponge();
        run = Some(prove_keccak_gkr_steps::<SC, _>(&mut ts, &circuit, &masks, &w));
        times.push(t.elapsed().as_secs_f64());
    }
    let cpu = (cpu_s() - cpu0) / reps as f64;
    let (proof, functionals, io) = run.unwrap();
    times.sort_by(f64::total_cmp);
    let prove_s = times[0];
    let hwm2 = vm_hwm_kb();
    let t = std::time::Instant::now();
    let mut tv = p24_duplex_sponge();
    let (vf, vio) = verify_keccak_gkr_steps::<SC, _>(&mut tv, &circuit, log_inst, &proof).unwrap();
    let verify_s = t.elapsed().as_secs_f64();
    assert_eq!((vf.len(), &vio), (functionals.len(), &io));
    let bits = Io::of(&w, &circuit);
    assert!(io.input.holds(&bits.input, &masks.vector()) && io.output.holds(&bits.output, &masks.vector()));
    let elems: usize = 1 + proof
        .steps
        .iter()
        .map(|s| s.claims.len() + s.round_polys.iter().map(Vec::len).sum::<usize>())
        .sum::<usize>();
    let witness_bytes: usize = w.layers.iter().map(|l| 8 * l.len()).sum();
    println!(
        "keccak gkr: {n} permutations in 2^{log_inst}, {} steps, witness {wit_s:.2} s ({witness_bytes} B), prove {prove_s:.2} s (best of {reps}, median {:.2} s, {cpu:.1} CPU s), \
         verify {verify_s:.3} s, transcript {elems} EF = {} B, mask vector {} EF, VmHWM {hwm0} -> {hwm1} -> {hwm2} kB",
        proof.steps.len(),
        times[reps / 2],
        elems * 40,
        layout.len,
    );
}

fn mask_config(log_len: usize) -> SC {
    let whir = WhirConfig::new(
        2,
        log_len,
        WhirParams {
            k: 2,
            log_final_poly_len: log_len % 2,
            query_phase_pow_bits: 0,
            proximity: WhirProximityStrategy::UniqueDecoding,
            folding_pow_bits: 0,
            mu_pow_bits: 0,
        },
        260,
    );
    SC::from_params(SystemParams {
        l_skip: 0,
        n_stack: log_len,
        w_stack: 16,
        log_blowup: 2,
        whir,
        logup: LogUpSecurityParameters { max_interaction_count: 1 << 30, log_max_message_length: 7, pow_bits: 0 },
        max_constraint_degree: 3,
    })
}

#[test]
fn whir_mask_opening_verifies() {
    let mut rng = StdRng::seed_from_u64(9);
    let circuit = keccak_circuit();
    let w = KeccakGkrWitness::new(&circuit, &random_states(2, &mut rng), 1);
    let layout = KeccakGkrLayout::new(&circuit, 1);
    let log_len = layout.len.next_power_of_two().trailing_zeros() as usize;
    let config = mask_config(log_len);
    let masks = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng);
    let pad: Vec<EF> = (0..1 << log_len).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
    let mut oracle = WhirLinearMaskOracle::new(&config, pad);
    let mut ts = p24_duplex_sponge();
    let (proof, io) = prove_keccak_gkr::<SC, _, _>(&mut ts, &mut oracle, &circuit, &masks, &w);
    let verifier = WhirLinearMaskVerifier { config: &config };
    let mut tv = p24_duplex_sponge();
    assert_eq!(verify_keccak_gkr::<SC, _, _>(&mut tv, &verifier, &circuit, 1, &proof).unwrap(), io);
    let mut bad = proof.clone();
    bad.transcript.steps[7].round_polys[1][0] += EF::ONE;
    let mut tv = p24_duplex_sponge();
    assert!(verify_keccak_gkr::<SC, _, _>(&mut tv, &verifier, &circuit, 1, &bad).is_err());
}

#[test]
fn closed_form_read_weights_match_the_position_sums() {
    let mut rng = StdRng::seed_from_u64(31);
    let circuit = keccak_circuit();
    let reads = circuit.layers.iter().flat_map(|l| l.reads.iter()).chain(std::iter::once(&circuit.output));
    let mut n = 0;
    for read in reads {
        let r_out: Vec<EF> = (0..6 + read.out_lane_vars()).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
        let u: Vec<EF> = (0..6 + read.src_lane_vars).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
        assert_eq!(read.weight_at(&r_out, &u), read.weight_at_by_positions(&r_out, &u));
        n += 1;
    }
    assert!(n > 200);
}
