//! GKR for a batch of Keccak-f[1600] permutations, masked like [`super::gkr`].
//!
//! Bits are carried as signs `s = 1 - 2b`: XOR is a product, XOR with a constant is a sign flip
//! and chi is `s_a (1 - s_b + s_c + s_b s_c) / 2`. A state layer is a table over the positions
//! `k = z + 64 lane` (`lane = x + 5y`, 32 slots, unused slots hold 1) and the instances above
//! them: entry `k + (j << 11)`. Round `t` has three layers, `C_t` (column parities, 8 lane slots),
//! `E_t` (theta) and `F_t` (rho, pi and chi); iota is the sign of every read of `F_t`. A layer
//! reads earlier layers through fixed position maps ([`Read`]).
//!
//! Claims on a layer are linear, `sum_k P(k) L(k, r_inst) = v`. A step batches them and runs one
//! masked sumcheck of `W G(T_1, .., T_m)` over the layer's variables, position variables first.
//! The read values `T_i(r)` it ends with are revealed with the mask `x_last (1 - x_last) a_i` and
//! become linear claims on the source layers. The last step reduces the claims on the input to
//! one point together with the booleanity of the input signs. The claims on the committed input
//! and output bits are returned to the caller ([`KeccakIoClaims`]).

use p3_field::{Algebra, ExtensionField, Field, PackedFieldExtension, PackedValue, PrimeCharacteristicRing};
use p3_maybe_rayon::prelude::*;
use serde::{Deserialize, Serialize};

use super::{
    mask_vector::{LinearClaim, LinearMaskOracle, LinearMaskVerifier},
    masked_sumcheck::{interpolate_at, MaskPoly},
};
use crate::{
    poly_common::evals_eq_hypercube_serial, prover::poly::evals_eq_hypercube, FiatShamirTranscript,
    StarkProtocolConfig,
};

pub const ROUNDS: usize = 24;
pub const Z_VARS: usize = 6;
pub const STATE_LANE_VARS: usize = 5;
pub const COL_LANE_VARS: usize = 3;
/// Position variables of a state layer.
pub const STATE_VARS: usize = Z_VARS + STATE_LANE_VARS;
pub const NUM_LAYERS: usize = 3 * ROUNDS;

const DOMAIN_TAG: u32 = 0x4b47_4b52;
const MAX_ARITY: usize = 5;
const MAX_DEG: usize = 11;
const INPUT_DEG: usize = 3;
const INPUT_LAST_DEG: usize = 5;
/// Largest instance count (as a power of two) a layout accepts.
pub const MAX_LOG_INSTANCES: usize = 20;

fn rc_bit(t: usize) -> bool {
    let mut r: u8 = 1;
    for _ in 0..t % 255 {
        let hi = r & 0x80 != 0;
        r <<= 1;
        if hi {
            r ^= 0x71;
        }
    }
    r & 1 == 1
}

/// Round constants of iota, from the LFSR of the specification.
pub fn round_constants() -> [u64; ROUNDS] {
    core::array::from_fn(|i| {
        (0..7).filter(|&j| rc_bit(j + 7 * i)).fold(0u64, |c, j| c | 1 << ((1 << j) - 1))
    })
}

/// Rotation offsets of rho, indexed `[x][y]`.
pub fn rho_offsets() -> [[u32; 5]; 5] {
    let mut r = [[0u32; 5]; 5];
    let (mut x, mut y) = (1usize, 0usize);
    for t in 0..24 {
        r[x][y] = (((t + 1) * (t + 2) / 2) % 64) as u32;
        (x, y) = (y, (2 * x + 3 * y) % 5);
    }
    r
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    Input,
    Layer(usize),
}

/// A fixed position map: output lane slot `l` reads source lane `lane[l]` with `z` moved by
/// `shift[l]` (source `z + shift`), negated where the source is lane 0 and `rc` has a one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    pub src: Src,
    pub src_lane_vars: usize,
    pub lane: Vec<usize>,
    pub shift: Vec<u32>,
    pub rc: u64,
}

impl Read {
    pub fn out_lane_vars(&self) -> usize {
        self.lane.len().trailing_zeros() as usize
    }

    fn word(&self, src: u64, l: usize) -> u64 {
        let s = self.shift[l];
        let w = src.rotate_right(s);
        if self.lane[l] == 0 {
            w ^ self.rc.rotate_right(s)
        } else {
            w
        }
    }

    fn negated(&self, l: usize, z: usize) -> bool {
        self.lane[l] == 0 && (self.rc >> ((z + self.shift[l] as usize) & 63)) & 1 == 1
    }

    /// The position weights `P(k') = sum_{pi(k) = k'} eq(r_out, k) sign(k)` on the source.
    fn weight_table<EF: Field>(&self, r_out: &[EF], scale: EF) -> Vec<EF> {
        let eq = evals_eq_hypercube_serial(r_out);
        let mut p = EF::zero_vec(1 << (Z_VARS + self.src_lane_vars));
        for (k, &e) in eq.iter().enumerate() {
            let (l, z) = (k >> Z_VARS, k & 63);
            let src = (self.lane[l] << Z_VARS) | ((z + self.shift[l] as usize) & 63);
            let v = e * scale;
            if self.negated(l, z) {
                p[src] -= v;
            } else {
                p[src] += v;
            }
        }
        p
    }

    /// The multilinear extension of [`Self::weight_table`] at `u`, in closed form: per lane the
    /// rotation by `shift` through the carries of `z + shift`, less twice the few positions the
    /// round constant negates.
    pub fn weight_at<EF: Field>(&self, r_out: &[EF], u: &[EF]) -> EF {
        let (zo, zu) = (&r_out[..Z_VARS], &u[..Z_VARS]);
        let el_o = evals_eq_hypercube_serial(&r_out[Z_VARS..]);
        let el_u = evals_eq_hypercube_serial(&u[Z_VARS..]);
        let ones: Vec<usize> = (0..64).filter(|&q| (self.rc >> q) & 1 == 1).collect();
        let mut acc = EF::ZERO;
        for l in 0..self.lane.len() {
            let s = self.shift[l] as usize;
            let mut inner = rotation_eq(zo, zu, s);
            if self.lane[l] == 0 {
                for &q in &ones {
                    inner -= (eq_bits(zo, (q + 64 - s) & 63) * eq_bits(zu, q)).double();
                }
            }
            acc += el_o[l] * el_u[self.lane[l]] * inner;
        }
        acc
    }

    /// [`Self::weight_at`] summed position by position (the reference for tests).
    pub fn weight_at_by_positions<EF: Field>(&self, r_out: &[EF], u: &[EF]) -> EF {
        let ez_o = evals_eq_hypercube_serial(&r_out[..Z_VARS]);
        let el_o = evals_eq_hypercube_serial(&r_out[Z_VARS..]);
        let ez_u = evals_eq_hypercube_serial(&u[..Z_VARS]);
        let el_u = evals_eq_hypercube_serial(&u[Z_VARS..]);
        let mut acc = EF::ZERO;
        for l in 0..self.lane.len() {
            let s = self.shift[l] as usize;
            let mut inner = EF::ZERO;
            for z in 0..64 {
                let v = ez_o[z] * ez_u[(z + s) & 63];
                if self.negated(l, z) {
                    inner -= v;
                } else {
                    inner += v;
                }
            }
            acc += el_o[l] * el_u[self.lane[l]] * inner;
        }
        acc
    }
}

/// `eq(a, z)` for the bits of `z` (bit `i` against `a[i]`).
fn eq_bits<EF: Field>(a: &[EF], z: usize) -> EF {
    a.iter().enumerate().map(|(i, &x)| if (z >> i) & 1 == 1 { x } else { EF::ONE - x }).product()
}

/// `sum_z eq(a, z) eq(b, z + s mod 2^len)`: the addition of `s` bit by bit, the carry as state.
fn rotation_eq<EF: Field>(a: &[EF], b: &[EF], s: usize) -> EF {
    let mut carry = [EF::ONE, EF::ZERO];
    for (i, (&x, &y)) in a.iter().zip(b).enumerate() {
        let si = (s >> i) & 1;
        let mut next = [EF::ZERO; 2];
        for (c, &w) in carry.iter().enumerate() {
            for z in 0..2 {
                let t = z + si + c;
                let wz = if z == 1 { x } else { EF::ONE - x };
                let wy = if t & 1 == 1 { y } else { EF::ONE - y };
                next[t >> 1] += w * wz * wy;
            }
        }
        carry = next;
    }
    carry[0] + carry[1]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Parity,
    Theta,
    Chi,
}

impl Gate {
    pub fn arity(self) -> usize {
        match self {
            Gate::Parity => 5,
            Gate::Theta | Gate::Chi => 3,
        }
    }

    pub fn degree(self) -> usize {
        self.arity()
    }

    /// The gate on signs.
    pub fn eval<R: PrimeCharacteristicRing>(self, t: &[R]) -> R {
        match self {
            Gate::Parity => t[0].clone() * t[1].clone() * t[2].clone() * t[3].clone() * t[4].clone(),
            Gate::Theta => t[0].clone() * t[1].clone() * t[2].clone(),
            Gate::Chi => (t[0].clone() * (R::ONE - t[1].clone() + t[2].clone() + t[1].clone() * t[2].clone())).halve(),
        }
    }

    /// The gate on bits, 64 positions at a time.
    pub fn eval_words(self, w: &[u64]) -> u64 {
        match self {
            Gate::Parity => w[0] ^ w[1] ^ w[2] ^ w[3] ^ w[4],
            Gate::Theta => w[0] ^ w[1] ^ w[2],
            Gate::Chi => w[0] ^ (!w[1] & w[2]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    pub gate: Gate,
    pub lane_vars: usize,
    pub reads: Vec<Read>,
}

impl Layer {
    pub fn vars(&self) -> usize {
        Z_VARS + self.lane_vars
    }
}

/// Layers `3t` (C), `3t + 1` (E), `3t + 2` (F), and the output read of `F_23`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Circuit {
    pub layers: Vec<Layer>,
    pub output: Read,
}

fn state_read(src: Src, rc: u64) -> Read {
    Read { src, src_lane_vars: STATE_LANE_VARS, lane: (0..32).collect(), shift: vec![0; 32], rc }
}

pub fn keccak_circuit() -> Circuit {
    let rc = round_constants();
    let rho = rho_offsets();
    let mut layers = Vec::with_capacity(NUM_LAYERS);
    for t in 0..ROUNDS {
        let (a, a_rc) = if t == 0 { (Src::Input, 0) } else { (Src::Layer(3 * t - 1), rc[t - 1]) };
        let c_reads = (0..5)
            .map(|y| Read {
                src: a,
                src_lane_vars: STATE_LANE_VARS,
                lane: (0..8).map(|x| if x < 5 { x + 5 * y } else { 20 + x }).collect(),
                shift: vec![0; 8],
                rc: a_rc,
            })
            .collect();
        layers.push(Layer { gate: Gate::Parity, lane_vars: COL_LANE_VARS, reads: c_reads });

        let c_src = Src::Layer(3 * t);
        let col = |dx: usize, s: u32| Read {
            src: c_src,
            src_lane_vars: COL_LANE_VARS,
            lane: (0..32).map(|l| if l < 25 { (l % 5 + dx) % 5 } else { 5 }).collect(),
            shift: (0..32).map(|l| if l < 25 { s } else { 0 }).collect(),
            rc: 0,
        };
        layers.push(Layer {
            gate: Gate::Theta,
            lane_vars: STATE_LANE_VARS,
            reads: vec![state_read(a, a_rc), col(4, 0), col(1, 63)],
        });

        let e_src = Src::Layer(3 * t + 1);
        let chi_read = |i: usize| {
            let mut lane = Vec::with_capacity(32);
            let mut shift = Vec::with_capacity(32);
            for l in 0..32 {
                if l < 25 {
                    let (bx, by) = ((l % 5 + i) % 5, l / 5);
                    // B(bx, by) = rot(E(x, y)) with bx = y, by = 2x + 3y
                    let (x, y) = ((3 * (by + 15 - 3 * bx)) % 5, bx);
                    lane.push(x + 5 * y);
                    shift.push((64 - rho[x][y]) % 64);
                } else {
                    lane.push(l);
                    shift.push(0);
                }
            }
            Read { src: e_src, src_lane_vars: STATE_LANE_VARS, lane, shift, rc: 0 }
        };
        layers.push(Layer {
            gate: Gate::Chi,
            lane_vars: STATE_LANE_VARS,
            reads: (0..3).map(chi_read).collect(),
        });
    }
    Circuit { layers, output: state_read(Src::Layer(NUM_LAYERS - 1), rc[ROUNDS - 1]) }
}

/// Lanes of every instance as 32 words (bit `z` of word `lane` is the state bit), padded with zero
/// states up to `2^log_instances`.
pub fn state_words(states: &[[u64; 25]], log_instances: usize) -> Vec<u64> {
    assert!(states.len() <= 1 << log_instances);
    let mut w = vec![0u64; 32 << log_instances];
    for (j, s) in states.iter().enumerate() {
        w[32 * j..32 * j + 25].copy_from_slice(s);
    }
    w
}

pub fn words_to_states(words: &[u64]) -> Vec<[u64; 25]> {
    words.chunks_exact(32).map(|c| core::array::from_fn(|i| c[i])).collect()
}

/// The read table of `read` as bit words, from the source layer's words.
pub fn read_words(read: &Read, src: &[u64], log_instances: usize) -> Vec<u64> {
    let ol = read.lane.len();
    let sv = read.src_lane_vars;
    (0..ol << log_instances)
        .into_par_iter()
        .map(|i| {
            let (j, l) = (i / ol, i % ol);
            read.word(src[(j << sv) | read.lane[l]], l)
        })
        .collect()
}

/// Every layer of the circuit as bit words (`(j << lane_vars) | lane`).
#[derive(Clone, Debug)]
pub struct KeccakGkrWitness {
    pub log_instances: usize,
    /// Instances given by the caller; the others are zero states. Public: the prover's work
    /// depends on it, never on the states.
    pub real: usize,
    pub input: Vec<u64>,
    pub layers: Vec<Vec<u64>>,
}

impl KeccakGkrWitness {
    pub fn new(circuit: &Circuit, states: &[[u64; 25]], log_instances: usize) -> Self {
        let mut w = Self { log_instances, real: states.len(), input: state_words(states, log_instances), layers: vec![] };
        for layer in &circuit.layers {
            let out = w.eval_layer(layer);
            w.layers.push(out);
        }
        w
    }

    /// Recomputes the layers from `from` on, after a change of the input or of a layer.
    pub fn recompute(&mut self, circuit: &Circuit, from: usize) {
        for i in from..circuit.layers.len() {
            self.layers[i] = self.eval_layer(&circuit.layers[i]);
        }
    }

    fn eval_layer(&self, layer: &Layer) -> Vec<u64> {
        let reads: Vec<Vec<u64>> =
            layer.reads.iter().map(|r| read_words(r, self.source(r.src), self.log_instances)).collect();
        (0..reads[0].len())
            .into_par_iter()
            .map(|i| {
                let mut v = [0u64; MAX_ARITY];
                for (vi, r) in v.iter_mut().zip(&reads) {
                    *vi = r[i];
                }
                layer.gate.eval_words(&v[..reads.len()])
            })
            .collect()
    }

    pub fn source(&self, s: Src) -> &[u64] {
        match s {
            Src::Input => &self.input,
            Src::Layer(i) => &self.layers[i],
        }
    }

    /// Output lanes of every instance (32 words each).
    pub fn output_words(&self, circuit: &Circuit) -> Vec<u64> {
        read_words(&circuit.output, self.source(circuit.output.src), self.log_instances)
    }
}

/// `sum_j eq(inst, j) sum_k eq(pos, k) s(k, j)` for the sign table of state words.
pub fn sign_mle<EF: Field>(words: &[u64], point: &[EF]) -> EF {
    let eqp = evals_eq_hypercube(&point[..STATE_VARS]);
    let eqi = evals_eq_hypercube(&point[STATE_VARS..]);
    assert_eq!(words.len(), 32 * eqi.len());
    eqi.par_iter()
        .enumerate()
        .map(|(j, &e)| {
            // every bit costs the same, whatever its value
            let mut set = EF::ZERO;
            for l in 0..32 {
                let w = words[32 * j + l];
                for z in 0..64 {
                    set += eqp[(l << Z_VARS) | z] * EF::from_u64((w >> z) & 1);
                }
            }
            e * (EF::ONE - set.double())
        })
        .sum()
}

#[derive(Clone, Debug)]
struct StepShape {
    /// `None` for the input step.
    layer: Option<usize>,
    n: usize,
    degs: Vec<usize>,
    m: usize,
    g_off: usize,
    a_off: usize,
}

/// Mask vector layout: `b_out`, then per step the coefficients of degree `1..=d` of every round
/// of its Libra mask and the masks of its reads. The constants are not committed: they cancel
/// against the constant `a_0` that makes the mask sum to zero over the cube.
#[derive(Clone, Debug)]
pub struct KeccakGkrLayout {
    pub log_instances: usize,
    steps: Vec<StepShape>,
    pub len: usize,
}

impl KeccakGkrLayout {
    pub fn new(circuit: &Circuit, log_instances: usize) -> Self {
        assert!(log_instances <= MAX_LOG_INSTANCES, "Keccak GKR shape");
        let mut off = 1;
        let mut steps = Vec::with_capacity(NUM_LAYERS + 1);
        let mut push = |layer: Option<usize>, n: usize, d: usize, d_last: usize, m: usize| {
            let mut degs = vec![d; n];
            degs[n - 1] = d_last;
            let g_off = off;
            off += degs.iter().sum::<usize>();
            let a_off = off;
            off += m;
            steps.push(StepShape { layer, n, degs, m, g_off, a_off });
        };
        for (i, layer) in circuit.layers.iter().enumerate().rev() {
            let dg = layer.gate.degree();
            push(Some(i), layer.vars() + log_instances, 1 + dg, 1 + 2 * dg, layer.reads.len());
        }
        push(None, STATE_VARS + log_instances, INPUT_DEG, INPUT_LAST_DEG, 1);
        Self { log_instances, steps, len: off }
    }

    pub fn num_steps(&self) -> usize {
        self.steps.len()
    }

    /// Whether a transcript has this layout's shape (steps, rounds, values per round, reads).
    pub fn fits<EF>(&self, t: &KeccakGkrTranscript<EF>) -> bool {
        t.steps.len() == self.steps.len()
            && self.steps.iter().zip(&t.steps).all(|(s, st)| {
                st.claims.len() == s.m
                    && st.round_polys.len() == s.n
                    && st.round_polys.iter().zip(&s.degs).all(|(p, &d)| p.len() == d)
            })
    }

    /// Field elements of a transcript: the output claim, then per step its round values and
    /// read values.
    pub fn transcript_len(&self) -> usize {
        1 + self.steps.iter().map(|s| s.degs.iter().sum::<usize>() + s.m).sum::<usize>()
    }

    /// A transcript of this shape from its elements in order (as [`Self::transcript_len`]).
    pub fn transcript_from<EF: Copy>(&self, v: &[EF]) -> Option<KeccakGkrTranscript<EF>> {
        if v.len() != self.transcript_len() {
            return None;
        }
        let mut it = v.iter().copied();
        let out_claim = it.next()?;
        let steps = self
            .steps
            .iter()
            .map(|s| KeccakGkrStep {
                round_polys: s.degs.iter().map(|&d| it.by_ref().take(d).collect()).collect(),
                claims: it.by_ref().take(s.m).collect(),
            })
            .collect();
        Some(KeccakGkrTranscript { out_claim, steps })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeccakGkrMasks<EF> {
    pub b_out: EF,
    pub g: Vec<MaskPoly<EF>>,
    pub a: Vec<Vec<EF>>,
}

impl<EF: Field> KeccakGkrMasks<EF> {
    /// The masks from a segment of `layout.len` elements of the proof's mask vector. In a proof
    /// that segment is drawn from the OS CSPRNG together with the rest of the vector, in the
    /// same pass, and never reused; the masks have no generator of their own. The constant of
    /// every Libra mask is not in the segment: it is the one value that makes the mask sum to
    /// zero over the cube.
    pub fn from_vector(layout: &KeccakGkrLayout, v: &[EF]) -> Self {
        assert_eq!(v.len(), layout.len);
        let mut it = v.iter().copied();
        let mut u = || it.next().unwrap();
        let b_out = u();
        let mut g = Vec::with_capacity(layout.steps.len());
        let mut a = Vec::with_capacity(layout.steps.len());
        let half = EF::TWO.inverse();
        for s in &layout.steps {
            let gj: Vec<Vec<EF>> =
                s.degs.iter().map(|&d| (0..=d).map(|k| if k == 0 { EF::ZERO } else { u() }).collect()).collect();
            let ends: EF = gj.iter().map(|c| c[0] + c.iter().copied().sum::<EF>()).sum();
            g.push(MaskPoly { a0: -ends * half, g: gj });
            a.push((0..s.m).map(|_| u()).collect());
        }
        Self { b_out, g, a }
    }

    /// Masks from a caller's generator, for tests and benches.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn sample<F: p3_field::PrimeField64>(layout: &KeccakGkrLayout, rng: &mut impl rand::RngCore) -> Self
    where
        EF: ExtensionField<F>,
    {
        let v: Vec<EF> = (0..layout.len).map(|_| super::masked_sumcheck::uniform_ext::<F, EF>(rng)).collect();
        Self::from_vector(layout, &v)
    }

    /// All-zero masks: the unmasked control of the tests. Never for proofs.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn zero(layout: &KeccakGkrLayout) -> Self {
        Self::from_vector(layout, &EF::zero_vec(layout.len))
    }

    pub fn vector(&self) -> Vec<EF> {
        let mut v = vec![self.b_out];
        for (g, a) in self.g.iter().zip(&self.a) {
            v.extend(g.g.iter().flat_map(|c| c[1..].iter().copied()));
            v.extend_from_slice(a);
        }
        v
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeccakGkrStep<EF> {
    /// Round polynomials by their values at `1..=d`.
    pub round_polys: Vec<Vec<EF>>,
    /// Masked read values (the input step: the masked input sign at the end point).
    pub claims: Vec<EF>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeccakGkrTranscript<EF> {
    /// Blinded `sum_k eq(r_pos, k) Out(k, r_inst)` at the sampled output point.
    pub out_claim: EF,
    pub steps: Vec<KeccakGkrStep<EF>>,
}

#[derive(Clone, Debug)]
pub struct KeccakGkrProof<EF, C, O> {
    pub mask_commitment: C,
    pub transcript: KeccakGkrTranscript<EF>,
    pub mask_opening: O,
}

/// `sign_mle(bits, point) = value - coeff * mask[index]`, to be proven against the committed bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeccakIoClaim<EF> {
    pub point: Vec<EF>,
    pub value: EF,
    pub offset: (usize, EF),
}

impl<EF: Field> KeccakIoClaim<EF> {
    /// The claim against explicit state words and mask vector.
    pub fn holds(&self, words: &[u64], mask: &[EF]) -> bool {
        sign_mle(words, &self.point) == self.value - self.offset.1 * mask[self.offset.0]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeccakIoClaims<EF> {
    pub input: KeccakIoClaim<EF>,
    pub output: KeccakIoClaim<EF>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeccakGkrError {
    #[error("proof shape")]
    Shape,
    #[error("step {0}: final check failed")]
    FinalCheck(usize),
    #[error("mask opening: {0}")]
    MaskOpening(String),
}

/// A linear claim waiting for its source layer.
#[derive(Clone, Debug)]
struct Pending<'a, EF> {
    read: &'a Read,
    r_out: Vec<EF>,
    r_inst: Vec<EF>,
    value: EF,
    offset: (usize, EF),
}

fn slot(src: Src) -> usize {
    match src {
        Src::Input => NUM_LAYERS,
        Src::Layer(i) => i,
    }
}

fn powers<EF: Field>(x: EF, n: usize) -> Vec<EF> {
    let mut p = Vec::with_capacity(n);
    let mut c = EF::ONE;
    for _ in 0..n {
        p.push(c);
        c *= x;
    }
    p
}

fn eq_at<EF: Field>(a: &[EF], b: &[EF]) -> EF {
    a.iter().zip(b).map(|(&x, &y)| x * y + (EF::ONE - x) * (EF::ONE - y)).product()
}

/// Weights of `g(r)` on the committed coefficients (degree `1..=d` of every round), with the
/// constant `a_0 = -sum_t (g_t(0) + g_t(1)) / 2` folded in.
fn mask_eval_weights<EF: Field>(degs: &[usize], r: &[EF]) -> Vec<EF> {
    let half = EF::TWO.inverse();
    let mut w = vec![];
    for (&d, &x) in degs.iter().zip(r) {
        let mut p = x;
        for _ in 1..=d {
            w.push(p - half);
            p *= x;
        }
    }
    w
}

/// The functional of `g*(r) = g(r) + K / (rho 2^n)` on the mask vector.
fn step_functional<EF: Field>(shape: &StepShape, r: &[EF], rho: EF, offsets: &[(usize, EF)], value: EF) -> LinearClaim<EF> {
    let gw = mask_eval_weights(&shape.degs, r);
    let mut w = EF::zero_vec(shape.a_off);
    w[shape.g_off..shape.g_off + gw.len()].copy_from_slice(&gw);
    let scale = (rho * EF::from_u64(1u64 << shape.n)).inverse();
    for &(i, c) in offsets {
        w[i] += c * scale;
    }
    LinearClaim { weights: w, value }
}

/// Batched public claim and the hidden offsets `(index, coefficient)`.
fn batch_pending<EF: Field>(claims: &[Pending<'_, EF>], lambda: EF) -> (EF, Vec<EF>, Vec<(usize, EF)>) {
    let pows = powers(lambda, claims.len());
    let c = claims.iter().zip(&pows).map(|(p, &l)| l * p.value).sum();
    let offs = claims.iter().zip(&pows).map(|(p, &l)| (p.offset.0, l * p.offset.1)).collect();
    (c, pows, offs)
}

/// `W(r) = sum_c lambda^c eq(r_c, r_inst) P~_c(r_pos)`.
fn weight_at<EF: Field>(claims: &[Pending<'_, EF>], pows: &[EF], r: &[EF], pos_vars: usize) -> EF {
    claims
        .iter()
        .zip(pows)
        .map(|(c, &l)| l * eq_at(&c.r_inst, &r[pos_vars..]) * c.read.weight_at(&c.r_out, &r[..pos_vars]))
        .sum()
}

/// One weight of a step in factored form: `sum_c P_c(k) E_c(j)`.
struct Factored<EF> {
    p: Vec<Vec<EF>>,
    e: Vec<Vec<EF>>,
}

impl<EF: Field> Factored<EF> {
    fn of_claims(claims: &[Pending<'_, EF>], pows: &[EF]) -> Self {
        let mut p: Vec<Vec<EF>> = vec![];
        let mut pts: Vec<&[EF]> = vec![];
        for (c, &l) in claims.iter().zip(pows) {
            let t = c.read.weight_table(&c.r_out, l);
            if let Some(i) = pts.iter().position(|q| *q == c.r_inst.as_slice()) {
                p[i].iter_mut().zip(t).for_each(|(a, b)| *a += b);
            } else {
                pts.push(&c.r_inst);
                p.push(t);
            }
        }
        let e = pts.iter().map(|q| evals_eq_hypercube_serial(q)).collect();
        Self { p, e }
    }

    fn eq_point(point: &[EF], pos_vars: usize) -> Self {
        Self { p: vec![evals_eq_hypercube_serial(&point[..pos_vars])], e: vec![evals_eq_hypercube_serial(&point[pos_vars..])] }
    }

    fn pbits(&self) -> usize {
        self.p[0].len().trailing_zeros() as usize
    }

    #[inline]
    fn at(&self, idx: usize) -> EF {
        let pb = self.pbits();
        let (k, j) = (idx & ((1 << pb) - 1), idx >> pb);
        self.p.iter().zip(&self.e).map(|(p, e)| p[k] * e[j]).sum()
    }

    /// The weights at `idx0 + 2 l` and `idx0 + 2 l + 1` for the lanes `l` of a packing, when
    /// the lanes share their instance or their position (`idx0` a multiple of twice the width).
    fn at_packed<F: Field>(&self, idx0: usize) -> Option<[EF::ExtensionPacking; 2]>
    where
        EF: ExtensionField<F>,
    {
        let wd = F::Packing::WIDTH;
        let pb = self.pbits();
        let mut out = [EF::ExtensionPacking::ZERO; 2];
        if pb == 0 {
            for (p, e) in self.p.iter().zip(&self.e) {
                for (h, o) in out.iter_mut().enumerate() {
                    *o += gather2::<F, EF>(e, idx0 + h) * p[0];
                }
            }
        } else if 2 * wd <= 1 << pb {
            let (k0, j) = (idx0 & ((1 << pb) - 1), idx0 >> pb);
            for (p, e) in self.p.iter().zip(&self.e) {
                for (h, o) in out.iter_mut().enumerate() {
                    *o += gather2::<F, EF>(p, k0 + h) * e[j];
                }
            }
        } else {
            return None;
        }
        Some(out)
    }

    fn fold(&mut self, r: EF) {
        let f = |v: &Vec<EF>| {
            let mut out = Vec::with_capacity(v.len() / 2);
            fold_table(v, r, &mut out);
            out
        };
        if self.pbits() > 0 {
            self.p = self.p.iter().map(f).collect();
        } else {
            self.e = self.e.iter().map(f).collect();
        }
    }
}

/// Entries `start, start + 2, ..` of `src`, one per lane.
#[inline]
fn gather2<F: Field, EF: ExtensionField<F>>(src: &[EF], start: usize) -> EF::ExtensionPacking {
    let wd = F::Packing::WIDTH;
    let mut buf = [EF::ZERO; MAX_LANES];
    for (l, b) in buf[..wd].iter_mut().enumerate() {
        *b = src[start + 2 * l];
    }
    EF::ExtensionPacking::from_ext_slice(&buf[..wd])
}

/// Weights `w` and `w(idx + 1) - w` of the pairs `pi0..pi0 + width` (pair `pi` is entry `2 pi`).
#[inline]
fn pair_weights<F: Field, EF: ExtensionField<F>>(weights: &[Factored<EF>], pi0: usize) -> [[EF::ExtensionPacking; 2]; 2] {
    let wd = F::Packing::WIDTH;
    let idx = 2 * pi0;
    let mut out = [[EF::ExtensionPacking::ZERO; 2]; 2];
    for (g, wt) in weights.iter().enumerate() {
        let [a, b] = wt.at_packed::<F>(idx).unwrap_or_else(|| {
            let mut buf = [[EF::ZERO; MAX_LANES]; 2];
            for l in 0..wd {
                buf[0][l] = wt.at(idx + 2 * l);
                buf[1][l] = wt.at(idx + 2 * l + 1);
            }
            buf.map(|v| EF::ExtensionPacking::from_ext_slice(&v[..wd]))
        });
        out[0][g] = a;
        out[1][g] = b - a;
    }
    out
}

/// Widest packing the packed loops take (AVX-512 BabyBear).
const MAX_LANES: usize = 16;

fn packs<F: Field>() -> bool {
    (2..=MAX_LANES).contains(&F::Packing::WIDTH)
}

/// Below this many entries a loop runs on one thread: a parallel call costs more than the work.
const PAR_MIN: usize = 1 << 14;

/// The polynomial a step sums: `combine(weights, reads)`.
/// The polynomial is linear in the weights: `sum_g scale_g w_g h_g(t)`.
trait StepPoly<F, EF>: Sync {
    fn ext<R: Algebra<EF> + Copy>(&self, w: &[R], t: &[R]) -> R;
    /// `h_g(t)` for base-field reads.
    fn terms(&self, t: &[F]) -> [F; 2];
    fn scales(&self) -> [EF; 2];
}

struct LayerPoly(Gate);

impl<F: Field, EF: ExtensionField<F>> StepPoly<F, EF> for LayerPoly {
    fn terms(&self, t: &[F]) -> [F; 2] {
        [self.0.eval(t), F::ZERO]
    }
    fn scales(&self) -> [EF; 2] {
        [EF::ONE, EF::ZERO]
    }
    fn ext<R: Algebra<EF> + Copy>(&self, w: &[R], t: &[R]) -> R {
        w[0] * self.0.eval(t)
    }
}

struct InputPoly<EF>(EF);

impl<F: Field, EF: ExtensionField<F>> StepPoly<F, EF> for InputPoly<EF> {
    fn terms(&self, t: &[F]) -> [F; 2] {
        [t[0], t[0] * t[0] - F::ONE]
    }
    fn scales(&self) -> [EF; 2] {
        [EF::ONE, self.0]
    }
    fn ext<R: Algebra<EF> + Copy>(&self, w: &[R], t: &[R]) -> R {
        w[0] * t[0] + w[1] * (t[0] * t[0] - R::ONE) * self.0
    }
}

type Acc<EF> = [EF; MAX_DEG + 1];

fn add_acc<EF: Field>(mut a: Acc<EF>, b: Acc<EF>) -> Acc<EF> {
    for (x, y) in a.iter_mut().zip(b) {
        *x += y;
    }
    a
}

/// Most patterns of sign pairs a round-0 instance is grouped by (four reads).
const PATTERNS: usize = 256;

/// Round 0 from the sign words, one instance per task: entry `(word << 6) | z`, pairs differ in
/// bit 0 of `z`. Within an instance the weight is `sum_c P_c(k) e_c` with fixed `e_c`, so the
/// position part is summed against the base-field gate values and the instance factors are
/// applied once per instance. With few reads the pairs are first grouped by the signs they
/// read: a pair then costs additions only, and the gate is evaluated once per pattern.
fn round_zero<F: Field, EF: ExtensionField<F>>(
    words: &[Vec<u64>],
    weights: &[Factored<EF>],
    poly: &impl StepPoly<F, EF>,
    deg: usize,
) -> Acc<EF> {
    let m = words.len();
    let nw = weights.len();
    assert!(weights.iter().all(|w| w.p.len() <= 2));
    let per = (1usize << weights[0].pbits()) / 64;
    let xs: Vec<F> = (0..=deg).map(F::from_usize).collect();
    let scales = poly.scales();
    // the signs of read `i` at `x`, from the two bits `b0 + 2 b1` of a pair
    let sign_at = |bits: usize, x: usize| -> F {
        let (s0, s1) = (F::ONE - F::TWO * F::from_usize(bits & 1), F::ONE - F::TWO * F::from_usize(bits >> 1));
        s0 + (s1 - s0) * xs[x]
    };
    let pats = 1usize << (2 * m);
    let grouped = pats <= PATTERNS;
    let terms: Vec<[[F; 2]; MAX_DEG + 1]> = if grouped {
        (0..pats)
            .map(|pat| {
                let mut h = [[F::ZERO; 2]; MAX_DEG + 1];
                for (x, hx) in h.iter_mut().enumerate().skip(1).take(deg) {
                    let t: Vec<F> = (0..m).map(|i| sign_at((pat >> (2 * i)) & 3, x)).collect();
                    *hx = poly.terms(&t);
                }
                h
            })
            .collect()
    } else {
        vec![]
    };
    (0..words[0].len() / per)
        .into_par_iter()
        .map(|j| {
            let mut part = [[[EF::ZERO; MAX_DEG + 1]; 2]; 2];
            // grouped: per weight, claim and pattern the sums of `P(k0)` and of `P(k0 + 1) - P(k0)`
            let mut sums = if grouped { vec![[EF::ZERO; 2]; 4 * pats] } else { vec![] };
            for wl in 0..per {
                let mut wd = [0u64; MAX_ARITY];
                for (d, w) in wd.iter_mut().zip(words) {
                    *d = w[j * per + wl];
                }
                for zp in 0..32 {
                    let k0 = (wl << 6) | (2 * zp);
                    let mut pat = 0;
                    for (i, &d) in wd[..m].iter().enumerate() {
                        pat |= (((d >> (2 * zp)) & 3) as usize) << (2 * i);
                    }
                    if grouped {
                        for g in 0..nw {
                            for (c, pc) in weights[g].p.iter().enumerate() {
                                let e = &mut sums[(2 * g + c) * pats + pat];
                                e[0] += pc[k0];
                                e[1] += pc[k0 + 1] - pc[k0];
                            }
                        }
                        continue;
                    }
                    let mut p = [[EF::ZERO; 2]; 2];
                    let mut dp = [[EF::ZERO; 2]; 2];
                    for g in 0..nw {
                        for (c, pc) in weights[g].p.iter().enumerate() {
                            p[g][c] = pc[k0];
                            dp[g][c] = pc[k0 + 1] - pc[k0];
                        }
                    }
                    for x in 1..=deg {
                        let t: [F; MAX_ARITY] = core::array::from_fn(|i| if i < m { sign_at((pat >> (2 * i)) & 3, x) } else { F::ZERO });
                        let h = poly.terms(&t[..m]);
                        for g in 0..nw {
                            for c in 0..weights[g].p.len() {
                                p[g][c] += dp[g][c];
                                part[g][c][x] += p[g][c] * h[g];
                            }
                        }
                    }
                }
            }
            if grouped {
                for g in 0..nw {
                    for c in 0..weights[g].p.len() {
                        for (pat, h) in terms.iter().enumerate() {
                            let [s, d] = sums[(2 * g + c) * pats + pat];
                            let mut v = s;
                            for x in 1..=deg {
                                v += d;
                                part[g][c][x] += v * h[x][g];
                            }
                        }
                    }
                }
            }
            let mut acc = [EF::ZERO; MAX_DEG + 1];
            for g in 0..nw {
                for (c, e) in weights[g].e.iter().enumerate() {
                    let f = scales[g] * e[j];
                    for x in 1..=deg {
                        acc[x] += f * part[g][c][x];
                    }
                }
            }
            acc
        })
        .reduce(|| [EF::ZERO; MAX_DEG + 1], add_acc)
}

/// `s0 + r (s1 - s0)` for the two signs of a pair, indexed by `b0 + 2 b1`.
fn pair_values<EF: Field>(r: EF) -> [EF; 4] {
    let one = EF::ONE;
    [one, r.double() - one, one - r.double(), -one]
}

/// Entries per parallel task when tables are written or summed.
const CHUNK: usize = 1 << 12;

/// Where the entries of a table after a round come from.
enum Next<'a, EF> {
    /// The previous table, folded at `r`.
    Fold(&'a [EF], EF),
    /// Every `bits`-bit group of the sign words, through a table of values.
    Spread(&'a [u64], usize, &'a [EF]),
}

impl<EF: Field> Next<'_, EF> {
    /// Entries `base..base + out.len()`.
    fn fill<F: Field>(&self, base: usize, out: &mut [EF])
    where
        EF: ExtensionField<F>,
    {
        match *self {
            Next::Fold(t, r) => {
                let mut done = 0;
                if packs::<F>() {
                    let wd = F::Packing::WIDTH;
                    while done + wd <= out.len() {
                        let i = 2 * (base + done);
                        let (a, b) = (gather2::<F, EF>(t, i), gather2::<F, EF>(t, i + 1));
                        let v = a + (b - a) * r;
                        for (l, x) in out[done..done + wd].iter_mut().enumerate() {
                            *x = v.extract(l);
                        }
                        done += wd;
                    }
                }
                for (x, p) in out[done..].iter_mut().zip(t[2 * (base + done)..].chunks_exact(2)) {
                    *x = p[0] + (p[1] - p[0]) * r;
                }
            }
            Next::Spread(words, bits, v) => {
                let per = 64 / bits;
                let mask = (1u64 << bits) - 1;
                for (o, x) in out.iter_mut().enumerate() {
                    let e = base + o;
                    *x = v[((words[e / per] >> (bits * (e % per))) & mask) as usize];
                }
            }
        }
    }
}

/// `x (1 - x) a_i` for every `x` of the round and every read: the read masks in the last round.
fn quad_terms<EF: Field>(a: Option<&[EF]>, deg: usize) -> Option<Vec<Vec<EF>>> {
    a.map(|a| {
        (0..=deg)
            .map(|x| {
                let xe = EF::from_usize(x);
                let c = xe * (EF::ONE - xe);
                a.iter().map(|&ai| c * ai).collect()
            })
            .collect()
    })
}

/// Round sums over the pairs of `tabs`, whose first entry is entry `base` of the tables.
fn eval_pairs<F: Field, EF: ExtensionField<F>>(
    tabs: &[&[EF]],
    base: usize,
    weights: &[Factored<EF>],
    poly: &impl StepPoly<F, EF>,
    deg: usize,
    q: Option<&[Vec<EF>]>,
) -> Acc<EF> {
    let m = tabs.len();
    let nw = weights.len();
    let mut acc = [EF::ZERO; MAX_DEG + 1];
    let half = tabs[0].len() / 2;
    let mut y0 = 0;
    if packs::<F>() {
        let wd = F::Packing::WIDTH;
        let mut pacc = [EF::ExtensionPacking::ZERO; MAX_DEG + 1];
        while y0 + wd <= half {
            let [mut w, dw] = pair_weights::<F, EF>(weights, base / 2 + y0);
            let mut cur = [EF::ExtensionPacking::ZERO; MAX_ARITY];
            let mut dt = [EF::ExtensionPacking::ZERO; MAX_ARITY];
            for i in 0..m {
                cur[i] = gather2::<F, EF>(tabs[i], 2 * y0);
                dt[i] = gather2::<F, EF>(tabs[i], 2 * y0 + 1) - cur[i];
            }
            for x in 1..=deg {
                for g in 0..nw {
                    w[g] += dw[g];
                }
                for i in 0..m {
                    cur[i] += dt[i];
                }
                let mut t = cur;
                if let Some(q) = q {
                    for i in 0..m {
                        t[i] += q[x][i];
                    }
                }
                pacc[x] += poly.ext(&w[..nw], &t[..m]);
            }
            y0 += wd;
        }
        for x in 1..=deg {
            acc[x] = EF::ExtensionPacking::to_ext_iter([pacc[x]]).sum();
        }
    }
    for y in y0..half {
        let idx = base + 2 * y;
        let mut w = [EF::ZERO; 2];
        let mut dw = [EF::ZERO; 2];
        for g in 0..nw {
            w[g] = weights[g].at(idx);
            dw[g] = weights[g].at(idx + 1) - w[g];
        }
        let mut cur = [EF::ZERO; MAX_ARITY];
        let mut dt = [EF::ZERO; MAX_ARITY];
        for i in 0..m {
            cur[i] = tabs[i][2 * y];
            dt[i] = tabs[i][2 * y + 1] - cur[i];
        }
        for x in 1..=deg {
            for g in 0..nw {
                w[g] += dw[g];
            }
            for i in 0..m {
                cur[i] += dt[i];
            }
            let mut t = cur;
            if let Some(q) = q {
                for i in 0..m {
                    t[i] += q[x][i];
                }
            }
            acc[x] += poly.ext(&w[..nw], &t[..m]);
        }
    }
    acc
}

fn round_ext<F: Field, EF: ExtensionField<F>>(
    tables: &[Vec<EF>],
    weights: &[Factored<EF>],
    poly: &impl StepPoly<F, EF>,
    deg: usize,
    quad: Option<&[EF]>,
) -> Acc<EF> {
    let q = quad_terms(quad, deg);
    let len = tables[0].len();
    let run = |c: usize| {
        let (lo, hi) = (c * CHUNK, ((c + 1) * CHUNK).min(len));
        let tabs: Vec<&[EF]> = tables.iter().map(|t| &t[lo..hi]).collect();
        eval_pairs(&tabs, lo, weights, poly, deg, q.as_deref())
    };
    let chunks = len.div_ceil(CHUNK);
    if len >= PAR_MIN {
        (0..chunks).into_par_iter().map(run).reduce(|| [EF::ZERO; MAX_DEG + 1], add_acc)
    } else {
        (0..chunks).map(run).fold([EF::ZERO; MAX_DEG + 1], add_acc)
    }
}

/// Writes the tables after a round into `outs` and, when `deg > 0`, sums the next round over
/// them in the same pass, while the new entries are still in cache: one parallel pass per round
/// for all reads.
#[allow(clippy::too_many_arguments)]
fn advance<F: Field, EF: ExtensionField<F>>(
    srcs: &[Next<'_, EF>],
    outs: &mut [Vec<EF>],
    len: usize,
    weights: &[Factored<EF>],
    poly: &impl StepPoly<F, EF>,
    deg: usize,
    quad: Option<&[EF]>,
) -> Acc<EF> {
    let q = quad_terms(quad, deg);
    let mut parts: Vec<Vec<&mut [EF]>> = (0..len.div_ceil(CHUNK)).map(|_| Vec::with_capacity(srcs.len())).collect();
    for o in outs.iter_mut() {
        o.resize(len, EF::ZERO);
        for (p, c) in parts.iter_mut().zip(o.chunks_mut(CHUNK)) {
            p.push(c);
        }
    }
    let run = |(c, mut tabs): (usize, Vec<&mut [EF]>)| {
        for (src, t) in srcs.iter().zip(tabs.iter_mut()) {
            src.fill::<F>(c * CHUNK, t);
        }
        if deg == 0 {
            return [EF::ZERO; MAX_DEG + 1];
        }
        let tabs: Vec<&[EF]> = tabs.iter().map(|t| &**t).collect();
        eval_pairs(&tabs, c * CHUNK, weights, poly, deg, q.as_deref())
    };
    if len >= PAR_MIN {
        parts.into_par_iter().enumerate().map(run).reduce(|| [EF::ZERO; MAX_DEG + 1], add_acc)
    } else {
        parts.into_iter().enumerate().map(run).fold([EF::ZERO; MAX_DEG + 1], add_acc)
    }
}

fn fold_table<EF: Field>(t: &[EF], r: EF, out: &mut Vec<EF>) {
    out.clear();
    if t.len() >= PAR_MIN {
        out.par_extend(t.par_chunks_exact(2).map(|t| t[0] + (t[1] - t[0]) * r));
    } else {
        out.extend(t.chunks_exact(2).map(|t| t[0] + (t[1] - t[0]) * r));
    }
}

/// Position rounds on packed lanes. Entry `(k, j)` of a table with `2^pb` positions sits in
/// vector `K eb + j / W`, lane `j % W`, where `K` is `k` with its `pb` bits reversed and the
/// instances are padded to `W eb` with zero weight. A round then pairs the two halves of a
/// table, so tables are folded and summed without moving entries between lanes.
fn bit_rev(k: usize, bits: usize) -> usize {
    if bits == 0 {
        0
    } else {
        k.reverse_bits() >> (usize::BITS as usize - bits)
    }
}

/// Where the lane tables after a round come from.
enum LaneSrc<'a, EF: ExtensionField<F>, F: Field> {
    Lanes(&'a [Vec<EF::ExtensionPacking>], EF),
    Spread(&'a [Vec<u64>], usize, &'a [EF]),
    Flat(&'a [Vec<EF>], EF),
}

/// The instance factors of the weights on lanes, padded with zeros: `[g][c][jb]`.
fn lane_instance_factors<F: Field, EF: ExtensionField<F>>(weights: &[Factored<EF>], eb: usize) -> Vec<Vec<Vec<EF::ExtensionPacking>>> {
    let wd = F::Packing::WIDTH;
    weights
        .iter()
        .map(|w| {
            w.e.iter()
                .map(|e| {
                    (0..eb)
                        .map(|b| {
                            let mut buf = [EF::ZERO; MAX_LANES];
                            for (l, x) in buf[..wd].iter_mut().enumerate() {
                                *x = e.get(b * wd + l).copied().unwrap_or(EF::ZERO);
                            }
                            EF::ExtensionPacking::from_ext_slice(&buf[..wd])
                        })
                        .collect()
                })
                .collect()
        })
        .collect()
}

/// Writes the lane tables after a round (`pb >= 1` positions bits left) into `outs` and sums
/// the next round over them in the same pass.
#[allow(clippy::too_many_arguments)]
fn advance_lanes<F: Field, EF: ExtensionField<F>>(
    src: &LaneSrc<'_, EF, F>,
    outs: &mut [Vec<EF::ExtensionPacking>],
    pb: usize,
    eb: usize,
    ecur: usize,
    weights: &[Factored<EF>],
    ep: &[Vec<Vec<EF::ExtensionPacking>>],
    poly: &impl StepPoly<F, EF>,
    deg: usize,
) -> Acc<EF> {
    let wd = F::Packing::WIDTH;
    let nw = weights.len();
    let half = 1usize << (pb - 1);
    let q = half * eb;
    // the position factors in reversed order, for the halves of the next round
    let pr: Vec<Vec<Vec<EF>>> = weights
        .iter()
        .map(|w| w.p.iter().map(|p| (0..2 * half).map(|kk| p[bit_rev(kk, pb)]).collect()).collect())
        .collect();
    let per_task = (CHUNK / wd).max(1);
    let mut parts: Vec<Vec<(&mut [EF::ExtensionPacking], &mut [EF::ExtensionPacking])>> =
        (0..q.div_ceil(per_task)).map(|_| Vec::with_capacity(outs.len())).collect();
    for o in outs.iter_mut() {
        o.resize(2 * q, EF::ExtensionPacking::ZERO);
        let (lo, hi) = o.split_at_mut(q);
        for (p, c) in parts.iter_mut().zip(lo.chunks_mut(per_task).zip(hi.chunks_mut(per_task))) {
            p.push(c);
        }
    }
    let value = |i: usize, kk: usize, jb: usize| -> EF::ExtensionPacking {
        match *src {
            LaneSrc::Lanes(t, r) => {
                let v = kk * eb + jb;
                let (a, b) = (t[i][v], t[i][v + 2 * q]);
                a + (b - a) * r
            }
            LaneSrc::Spread(words, bits, vals) => {
                let per = 64 / bits;
                let mask = (1u64 << bits) - 1;
                let k = bit_rev(kk, pb);
                let mut buf = [EF::ZERO; MAX_LANES];
                for (l, x) in buf[..wd].iter_mut().enumerate() {
                    let j = jb * wd + l;
                    if j < ecur {
                        let e = k | (j << pb);
                        *x = vals[((words[i][e / per] >> (bits * (e % per))) & mask) as usize];
                    }
                }
                EF::ExtensionPacking::from_ext_slice(&buf[..wd])
            }
            LaneSrc::Flat(t, r) => {
                let k = bit_rev(kk, pb);
                let mut buf = [EF::ZERO; MAX_LANES];
                for (l, x) in buf[..wd].iter_mut().enumerate() {
                    let j = jb * wd + l;
                    if j < ecur {
                        let e = 2 * (k | (j << pb));
                        *x = t[i][e] + (t[i][e + 1] - t[i][e]) * r;
                    }
                }
                EF::ExtensionPacking::from_ext_slice(&buf[..wd])
            }
        }
    };
    let run = |(task, mut tabs): (usize, Vec<(&mut [EF::ExtensionPacking], &mut [EF::ExtensionPacking])>)| {
        let mut pacc = [EF::ExtensionPacking::ZERO; MAX_DEG + 1];
        let v0 = task * per_task;
        for o in 0..tabs[0].0.len() {
            let v = v0 + o;
            let (kk, jb) = (v / eb, v % eb);
            let mut cur = [EF::ExtensionPacking::ZERO; MAX_ARITY];
            let mut dt = [EF::ExtensionPacking::ZERO; MAX_ARITY];
            for (i, (lo, hi)) in tabs.iter_mut().enumerate() {
                let (a, b) = (value(i, kk, jb), value(i, kk + half, jb));
                lo[o] = a;
                hi[o] = b;
                cur[i] = a;
                dt[i] = b - a;
            }
            let mut w = [EF::ExtensionPacking::ZERO; 2];
            let mut dw = [EF::ExtensionPacking::ZERO; 2];
            for g in 0..nw {
                for (c, e) in ep[g].iter().enumerate() {
                    let (p0, p1) = (pr[g][c][kk], pr[g][c][kk + half]);
                    w[g] += e[jb] * p0;
                    dw[g] += e[jb] * (p1 - p0);
                }
            }
            for x in 1..=deg {
                for g in 0..nw {
                    w[g] += dw[g];
                }
                for i in 0..tabs.len() {
                    cur[i] += dt[i];
                }
                pacc[x] += poly.ext(&w[..nw], &cur[..tabs.len()]);
            }
        }
        let mut acc = [EF::ZERO; MAX_DEG + 1];
        for x in 1..=deg {
            acc[x] = EF::ExtensionPacking::to_ext_iter([pacc[x]]).sum();
        }
        acc
    };
    if 2 * q * wd >= PAR_MIN {
        parts.into_par_iter().enumerate().map(run).reduce(|| [EF::ZERO; MAX_DEG + 1], add_acc)
    } else {
        parts.into_iter().enumerate().map(run).fold([EF::ZERO; MAX_DEG + 1], add_acc)
    }
}

/// The flat tables of lane tables with `2^pb` positions.
fn unpack_lanes<F: Field, EF: ExtensionField<F>>(lanes: &[Vec<EF::ExtensionPacking>], pb: usize, eb: usize, ecur: usize, outs: &mut [Vec<EF>]) {
    let wd = F::Packing::WIDTH;
    for (t, o) in lanes.iter().zip(outs.iter_mut()) {
        o.clear();
        o.resize(ecur << pb, EF::ZERO);
        for kk in 0..1usize << pb {
            let k = bit_rev(kk, pb);
            for jb in 0..eb {
                let v = t[kk * eb + jb];
                for l in 0..wd {
                    let j = jb * wd + l;
                    if j < ecur {
                        o[k | (j << pb)] = v.extract(l);
                    }
                }
            }
        }
    }
}

/// Reads with at most this many tables take round 1 from the sign words.
const NIBBLE_READS: usize = 3;

/// `(T(r0, 0), T(r0, 1))` for every nibble of four signs `(z, x0, x1)` in bit order `x0 + 2 x1`.
fn nibble_pairs<EF: Field>(r0: EF) -> [(EF, EF); 16] {
    let s = |n: usize, b: usize| if (n >> b) & 1 == 1 { -EF::ONE } else { EF::ONE };
    core::array::from_fn(|n| (s(n, 0) + (s(n, 1) - s(n, 0)) * r0, s(n, 2) + (s(n, 3) - s(n, 2)) * r0))
}

/// Round 1 from the sign words: a pair of round 1 is one nibble of every read, so the round sums
/// the weights per nibble combination and evaluates the step polynomial once per combination.
fn round_one<F: Field, EF: ExtensionField<F>>(
    words: &[Vec<u64>],
    weights: &[Factored<EF>],
    poly: &impl StepPoly<F, EF>,
    deg: usize,
    r0: EF,
) -> Acc<EF> {
    let m = words.len();
    let nw = weights.len();
    let combos = 1usize << (4 * m);
    let sums = words[0]
        .par_chunks(64)
        .enumerate()
        .fold(
            || vec![EF::ZERO; 2 * nw * combos],
            |mut acc, (ci, chunk)| {
                for o in 0..chunk.len() {
                    let wi = ci * 64 + o;
                    let mut wd = [0u64; NIBBLE_READS];
                    for (d, w) in wd.iter_mut().zip(words) {
                        *d = w[wi];
                    }
                    let combo = |q: usize| {
                        let mut c = 0usize;
                        for (i, &d) in wd[..m].iter().enumerate() {
                            c |= (((d >> (4 * q)) & 15) as usize) << (4 * i);
                        }
                        c
                    };
                    let lanes = F::Packing::WIDTH;
                    if packs::<F>() && 16 % lanes == 0 {
                        for q0 in (0..16).step_by(lanes) {
                            let [w, dw] = pair_weights::<F, EF>(weights, (wi << 4) | q0);
                            for l in 0..lanes {
                                let c = combo(q0 + l);
                                for g in 0..nw {
                                    let a = w[g].extract(l);
                                    acc[2 * (g * combos + c)] += a;
                                    acc[2 * (g * combos + c) + 1] += a + dw[g].extract(l);
                                }
                            }
                        }
                        continue;
                    }
                    for q in 0..16 {
                        let c = combo(q);
                        let i0 = (wi << 5) | (2 * q);
                        for g in 0..nw {
                            acc[2 * (g * combos + c)] += weights[g].at(i0);
                            acc[2 * (g * combos + c) + 1] += weights[g].at(i0 + 1);
                        }
                    }
                }
                acc
            },
        )
        .reduce(
            || vec![EF::ZERO; 2 * nw * combos],
            |mut a, b| {
                a.iter_mut().zip(b).for_each(|(x, y)| *x += y);
                a
            },
        );
    let pairs = nibble_pairs(r0);
    (0..combos)
        .into_par_iter()
        .map(|c| {
            let mut acc = [EF::ZERO; MAX_DEG + 1];
            let s0: Vec<EF> = (0..nw).map(|g| sums[2 * (g * combos + c)]).collect();
            let ds: Vec<EF> = (0..nw).map(|g| sums[2 * (g * combos + c) + 1] - s0[g]).collect();
            let mut t0 = [EF::ZERO; MAX_ARITY];
            let mut dt = [EF::ZERO; MAX_ARITY];
            for i in 0..m {
                let (a, b) = pairs[(c >> (4 * i)) & 15];
                t0[i] = a;
                dt[i] = b - a;
            }
            for x in 1..=deg {
                let xe = EF::from_usize(x);
                let w: Vec<EF> = (0..nw).map(|g| s0[g] + ds[g] * xe).collect();
                let t: Vec<EF> = (0..m).map(|i| t0[i] + dt[i] * xe).collect();
                acc[x] += poly.ext(&w, &t);
            }
            acc
        })
        .reduce(|| [EF::ZERO; MAX_DEG + 1], add_acc)
}

/// The value of every nibble of signs after rounds 0 and 1.
fn nibble_values<EF: Field>(r0: EF, r1: EF) -> [EF; 16] {
    nibble_pairs(r0).map(|(a, b)| a + (b - a) * r1)
}

/// Round 2 from the sign words: a pair of round 2 is one byte of every read, and its two
/// values are those of its nibbles after rounds 0 and 1.
fn round_two<F: Field, EF: ExtensionField<F>>(
    words: &[Vec<u64>],
    weights: &[Factored<EF>],
    poly: &impl StepPoly<F, EF>,
    deg: usize,
    v: &[EF; 16],
) -> Acc<EF> {
    let m = words.len();
    let nw = weights.len();
    let lo: Vec<EF> = (0..256).map(|b| v[b & 15]).collect();
    let dv: Vec<EF> = (0..256).map(|b| v[b >> 4] - v[b & 15]).collect();
    let lanes = F::Packing::WIDTH;
    let pairs = 8 * words[0].len();
    if packs::<F>() && pairs % lanes == 0 {
        let per_task = (CHUNK / lanes).max(1);
        let blocks = pairs / lanes;
        return (0..blocks.div_ceil(per_task))
            .into_par_iter()
            .map(|task| {
                let mut pacc = [EF::ExtensionPacking::ZERO; MAX_DEG + 1];
                for blk in task * per_task..((task + 1) * per_task).min(blocks) {
                    let pi0 = blk * lanes;
                    let [mut w, dw] = pair_weights::<F, EF>(weights, pi0);
                    let mut cur = [EF::ExtensionPacking::ZERO; MAX_ARITY];
                    let mut dt = [EF::ExtensionPacking::ZERO; MAX_ARITY];
                    for i in 0..m {
                        let mut b = [[EF::ZERO; MAX_LANES]; 2];
                        for l in 0..lanes {
                            let pi = pi0 + l;
                            let byte = ((words[i][pi / 8] >> (8 * (pi % 8))) & 255) as usize;
                            b[0][l] = lo[byte];
                            b[1][l] = dv[byte];
                        }
                        cur[i] = EF::ExtensionPacking::from_ext_slice(&b[0][..lanes]);
                        dt[i] = EF::ExtensionPacking::from_ext_slice(&b[1][..lanes]);
                    }
                    for x in 1..=deg {
                        for g in 0..nw {
                            w[g] += dw[g];
                        }
                        for i in 0..m {
                            cur[i] += dt[i];
                        }
                        pacc[x] += poly.ext(&w[..nw], &cur[..m]);
                    }
                }
                let mut acc = [EF::ZERO; MAX_DEG + 1];
                for x in 1..=deg {
                    acc[x] = EF::ExtensionPacking::to_ext_iter([pacc[x]]).sum();
                }
                acc
            })
            .reduce(|| [EF::ZERO; MAX_DEG + 1], add_acc);
    }
    (0..words[0].len())
        .into_par_iter()
        .map(|wi| {
            let mut acc = [EF::ZERO; MAX_DEG + 1];
            for q in 0..8 {
                let i0 = (wi << 4) | (2 * q);
                let mut w = [EF::ZERO; 2];
                let mut dw = [EF::ZERO; 2];
                for g in 0..nw {
                    w[g] = weights[g].at(i0);
                    dw[g] = weights[g].at(i0 + 1) - w[g];
                }
                let mut cur = [EF::ZERO; MAX_ARITY];
                let mut dt = [EF::ZERO; MAX_ARITY];
                for i in 0..m {
                    let b = ((words[i][wi] >> (8 * q)) & 255) as usize;
                    cur[i] = lo[b];
                    dt[i] = dv[b];
                }
                for x in 1..=deg {
                    for g in 0..nw {
                        w[g] += dw[g];
                    }
                    for i in 0..m {
                        cur[i] += dt[i];
                    }
                    acc[x] += poly.ext(&w[..nw], &cur[..m]);
                }
            }
            acc
        })
        .reduce(|| [EF::ZERO; MAX_DEG + 1], add_acc)
}

/// The value of every byte of signs after rounds 0, 1 and 2, from the nibble values `v`.
fn byte_values<EF: Field>(v: &[EF; 16], r2: EF) -> Vec<EF> {
    (0..256).map(|b| v[b & 15] + (v[b >> 4] - v[b & 15]) * r2).collect()
}

/// Table buffers kept for the whole proof: the live tables and a spare for each, flat and on lanes.
struct Scratch<EF, EP> {
    tables: Vec<Vec<EF>>,
    spare: Vec<Vec<EF>>,
    lanes: Vec<Vec<EP>>,
    lane_spare: Vec<Vec<EP>>,
}

impl<EF, EP> Default for Scratch<EF, EP> {
    fn default() -> Self {
        Self { tables: vec![], spare: vec![], lanes: vec![], lane_spare: vec![] }
    }
}

impl<EF: Field, EP> Scratch<EF, EP> {
    fn ready(&mut self, m: usize) {
        self.tables.resize_with(m.max(self.tables.len()), Vec::new);
        self.spare.resize_with(m.max(self.spare.len()), Vec::new);
        self.lanes.resize_with(m.max(self.lanes.len()), Vec::new);
        self.lane_spare.resize_with(m.max(self.lane_spare.len()), Vec::new);
    }

    /// Writes the next table `i` into the spare and swaps it in.
    fn next(&mut self, i: usize, f: impl FnOnce(&[EF], &mut Vec<EF>)) {
        let mut out = std::mem::take(&mut self.spare[i]);
        f(&self.tables[i], &mut out);
        self.spare[i] = std::mem::replace(&mut self.tables[i], out);
    }
}

/// Prover side of one masked step. Returns the step, the end point, `rho` and `g*(r)`, which is
/// not sent: the verifier derives it from its final check.
#[allow(clippy::too_many_arguments)]
fn prove_step<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    ts: &mut TS,
    shape: &StepShape,
    mut words: Vec<Vec<u64>>,
    field: Option<Vec<Vec<SC::EF>>>,
    mut weights: Vec<Factored<SC::EF>>,
    poly: &impl StepPoly<SC::F, SC::EF>,
    a: &[SC::EF],
    g: &MaskPoly<SC::EF>,
    k: SC::EF,
    real: usize,
    scratch: &mut Scratch<SC::EF, <SC::EF as ExtensionField<SC::F>>::ExtensionPacking>,
) -> (KeccakGkrStep<SC::EF>, Vec<SC::EF>, SC::EF, SC::EF) {
    let n = shape.n;
    assert!(n >= 2);
    assert!(g.cube_sum().is_zero());
    let rho = ts.sample_ext();
    let mut gs = g.clone();
    gs.a0 += k * (rho * SC::EF::from_u64(1u64 << n)).inverse();
    let mut r = Vec::with_capacity(n);
    let mut round_polys = Vec::with_capacity(n);
    let signs = field.is_none();
    let m = field.as_ref().map_or(words.len(), Vec::len);
    scratch.ready(m);
    if let Some(tables) = field {
        for (i, t) in tables.into_iter().enumerate() {
            scratch.tables[i] = t;
        }
    }
    let nibbles = signs && m <= NIBBLE_READS && n >= 3;
    let packed = nibbles && n >= 4;
    // The padding instances (zero states, from `real` on, a public count) are identical: the
    // position rounds see one of them, weighted by the sum of their weights, and the tables are
    // spread out again before the instance rounds.
    let pos = weights[0].pbits();
    let per = (1usize << pos) / 64;
    let inst = 1usize << (n - pos);
    let rep = if signs { real.min(inst - 1) } else { inst - 1 };
    let mut full_e = vec![];
    if rep + 1 < inst {
        for w in words.iter_mut() {
            w.truncate((rep + 1) * per);
        }
        for w in weights.iter_mut() {
            let short = w.e.iter().map(|e| {
                let mut v = e[..=rep].to_vec();
                v[rep] = e[rep..].iter().copied().sum();
                v
            });
            let short: Vec<_> = short.collect();
            full_e.push(std::mem::replace(&mut w.e, short));
        }
    }
    // the sums of the next round, when they came out of the pass that wrote its tables
    let mut ahead = None;
    let ecur = weights[0].e[0].len();
    let eb = ecur.div_ceil(<SC::F as Field>::Packing::WIDTH);
    let mut ep = vec![];
    let mut on_lanes = false;
    for t in 0..n {
        let deg = shape.degs[t];
        let f = if let Some(f) = ahead.take() {
            f
        } else if t == 0 && signs {
            round_zero(&words, &weights, poly, deg)
        } else if t == 1 && nibbles {
            round_one(&words, &weights, poly, deg, r[0])
        } else if t == 2 && packed {
            round_two(&words, &weights, poly, deg, &nibble_values(r[0], r[1]))
        } else {
            round_ext(&scratch.tables[..m], &weights, poly, deg, (t == n - 1).then_some(a))
        };
        let s: Vec<SC::EF> =
            (1..=deg).map(|x| f[x] + rho * gs.round_value(t, &r, SC::EF::from_usize(x))).collect();
        for &v in &s {
            ts.observe_ext(v);
        }
        round_polys.push(s);
        let rt: SC::EF = ts.sample_ext();
        r.push(rt);
        for w in weights.iter_mut() {
            w.fold(rt);
        }
        // the tables after this round: from the sign words through a value table, or folded
        let values = match t {
            0 if nibbles => continue,
            0 if signs => Some((2, pair_values(rt).to_vec())),
            1 if packed => continue,
            1 if nibbles => Some((4, nibble_values(r[0], rt).to_vec())),
            2 if packed => Some((8, byte_values(&nibble_values(r[0], r[1]), rt))),
            _ => None,
        };
        let expand = t + 1 == pos && !full_e.is_empty();
        let next_deg = if t + 1 < n && !expand { shape.degs[t + 1] } else { 0 };
        let Scratch { tables, spare, lanes, lane_spare } = &mut *scratch;
        let pb = pos.saturating_sub(t + 1);
        // the lanes take the position rounds before the last round of the step
        let use_lanes = packs::<SC::F>() && pb >= 1 && t + 2 < n;
        if on_lanes && !use_lanes {
            unpack_lanes::<SC::F, SC::EF>(&lanes[..m], pb + 1, eb, ecur, &mut tables[..m]);
            on_lanes = false;
        }
        if use_lanes {
            if ep.is_empty() {
                ep = lane_instance_factors::<SC::F, SC::EF>(&weights, eb);
            }
            let src = match &values {
                _ if on_lanes => LaneSrc::Lanes(&lanes[..m], rt),
                Some((bits, v)) => LaneSrc::Spread(&words, *bits, v),
                None => LaneSrc::Flat(&tables[..m], rt),
            };
            ahead = Some(advance_lanes(&src, &mut lane_spare[..m], pb, eb, ecur, &weights, &ep, poly, next_deg));
            lanes[..m].swap_with_slice(&mut lane_spare[..m]);
            on_lanes = true;
            continue;
        }
        let (srcs, len): (Vec<Next<'_, SC::EF>>, usize) = match &values {
            Some((bits, v)) => (words.iter().map(|w| Next::Spread(w, *bits, v)).collect(), words[0].len() * (64 / bits)),
            None => (tables[..m].iter().map(|t| Next::Fold(t, rt)).collect(), tables[0].len() / 2),
        };
        let f = advance(&srcs, &mut spare[..m], len, &weights, poly, next_deg, (t + 2 == n).then_some(a));
        drop(srcs);
        tables[..m].swap_with_slice(&mut spare[..m]);
        if next_deg > 0 {
            ahead = Some(f);
        }
        if expand {
            for i in 0..m {
                scratch.next(i, |src, out| {
                    out.clear();
                    out.extend_from_slice(src);
                    out.resize(inst, src[rep]);
                });
            }
            for (w, e) in weights.iter_mut().zip(full_e.drain(..)) {
                w.e = e;
            }
        }
    }
    let last = r[n - 1] * (SC::EF::ONE - r[n - 1]);
    let claims: Vec<SC::EF> = scratch.tables[..m].iter().zip(a).map(|(c, &ai)| c[0] + last * ai).collect();
    for &v in &claims {
        ts.observe_ext(v);
    }
    let mask_eval = gs.eval(&r);
    (KeccakGkrStep { round_polys, claims }, r, rho, mask_eval)
}

/// Verifier side of one step: the round checks; returns `(r, rho, running)`.
fn verify_rounds<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    ts: &mut TS,
    shape: &StepShape,
    step: &KeccakGkrStep<SC::EF>,
    claim: SC::EF,
) -> Result<(Vec<SC::EF>, SC::EF, SC::EF), KeccakGkrError> {
    if step.round_polys.len() != shape.n
        || step.round_polys.iter().zip(&shape.degs).any(|(s, &d)| s.len() != d)
        || step.claims.len() != shape.m
    {
        return Err(KeccakGkrError::Shape);
    }
    // the Libra mask sums to zero over the cube, so the claim is unchanged by it
    let rho = ts.sample_ext();
    let mut running = claim;
    let mut r = Vec::with_capacity(shape.n);
    for s in &step.round_polys {
        let s0 = running - s[0];
        for &v in s {
            ts.observe_ext(v);
        }
        let rt = ts.sample_ext();
        running = interpolate_at(s0, s, rt);
        r.push(rt);
    }
    for &v in &step.claims {
        ts.observe_ext(v);
    }
    Ok((r, rho, running))
}

/// The value `g*(r)` must have for the final check of step `si` to hold; the mask opening then
/// checks it against the committed mask.
fn mask_value<EF: Field>(rest: EF, rho: EF, si: usize) -> Result<EF, KeccakGkrError> {
    rho.try_inverse().map(|i| rest * i).ok_or(KeccakGkrError::FinalCheck(si))
}

fn begin<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(ts: &mut TS, log_instances: usize) -> Vec<SC::EF> {
    ts.observe(SC::F::from_u32(DOMAIN_TAG));
    ts.observe(SC::F::from_usize(log_instances));
    (0..STATE_VARS + log_instances).map(|_| ts.sample_ext()).collect()
}

fn new_pending<'a, EF: Field>(circuit: &'a Circuit, out_point: &[EF], out_claim: EF) -> Vec<Vec<Pending<'a, EF>>> {
    let mut pending: Vec<Vec<Pending<'a, EF>>> = (0..=NUM_LAYERS).map(|_| vec![]).collect();
    pending[NUM_LAYERS - 1].push(Pending {
        read: &circuit.output,
        r_out: out_point[..STATE_VARS].to_vec(),
        r_inst: out_point[STATE_VARS..].to_vec(),
        value: out_claim,
        offset: (0, EF::ONE),
    });
    pending
}

fn push_reads<'a, EF: Field>(
    pending: &mut [Vec<Pending<'a, EF>>],
    layer: &'a Layer,
    shape: &StepShape,
    r: &[EF],
    claims: &[EF],
) {
    let pv = layer.vars();
    let last = r[shape.n - 1] * (EF::ONE - r[shape.n - 1]);
    for (i, (read, &v)) in layer.reads.iter().zip(claims).enumerate() {
        pending[slot(read.src)].push(Pending {
            read,
            r_out: r[..pv].to_vec(),
            r_inst: r[pv..].to_vec(),
            value: v,
            offset: (shape.a_off + i, last),
        });
    }
}

type StepsOutput<EF> = (KeccakGkrTranscript<EF>, Vec<LinearClaim<EF>>, KeccakIoClaims<EF>);

/// The steps of the prover; the caller has committed `masks.vector()` and absorbed the
/// commitment, and opens the returned functionals after. Inside the crate only: on their own the
/// steps prove nothing ([`prove_keccak_gkr`] is the public form).
pub(crate) fn prove_steps_bound<SC, TS>(
    ts: &mut TS,
    circuit: &Circuit,
    masks: &KeccakGkrMasks<SC::EF>,
    witness: &KeccakGkrWitness,
) -> StepsOutput<SC::EF>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    prove_steps::<SC, TS>(ts, circuit, masks, witness, false, false)
}

/// A cheating prover whose input table leaves `{1, -1}` at two entries without changing the
/// claims on it; only the booleanity term of the input step can refuse it.
#[cfg(any(test, feature = "test-utils"))]
pub fn prove_keccak_gkr_steps_nonboolean<SC, TS>(
    ts: &mut TS,
    circuit: &Circuit,
    masks: &KeccakGkrMasks<SC::EF>,
    witness: &KeccakGkrWitness,
) -> StepsOutput<SC::EF>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    prove_steps::<SC, TS>(ts, circuit, masks, witness, true, false)
}

/// The honest prover on field tables only: no rounds from the sign words and no shortcut for
/// the padding instances. Its transcript must equal that of [`prove_keccak_gkr_steps`].
#[cfg(any(test, feature = "test-utils"))]
pub fn prove_keccak_gkr_steps_dense<SC, TS>(
    ts: &mut TS,
    circuit: &Circuit,
    masks: &KeccakGkrMasks<SC::EF>,
    witness: &KeccakGkrWitness,
) -> StepsOutput<SC::EF>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    prove_steps::<SC, TS>(ts, circuit, masks, witness, false, true)
}

fn sign_table<EF: Field>(words: &[u64]) -> Vec<EF> {
    words.iter().flat_map(|&x| (0..64).map(move |b| if (x >> b) & 1 == 1 { -EF::ONE } else { EF::ONE })).collect()
}

/// The input signs with `W(1)` added at entry 0 and `W(0)` taken from entry 1: `sum W In` stays.
fn nonboolean_input<EF: Field>(words: &[u64], w: &Factored<EF>) -> Vec<Vec<EF>> {
    let mut t: Vec<EF> = sign_table(words);
    let (w0, w1) = (w.at(0), w.at(1));
    t[0] += w1;
    t[1] -= w0;
    vec![t]
}

fn prove_steps<SC, TS>(
    ts: &mut TS,
    circuit: &Circuit,
    masks: &KeccakGkrMasks<SC::EF>,
    witness: &KeccakGkrWitness,
    nonboolean: bool,
    dense: bool,
) -> StepsOutput<SC::EF>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    let ni = witness.log_instances;
    let layout = KeccakGkrLayout::new(circuit, ni);
    let mv = masks.vector();
    let out_point = begin::<SC, TS>(ts, ni);
    let out_claim = sign_mle(&witness.output_words(circuit), &out_point) + masks.b_out;
    ts.observe_ext(out_claim);
    let mut pending = new_pending(circuit, &out_point, out_claim);
    let mut steps = Vec::with_capacity(layout.steps.len());
    let mut scratch = Scratch::default();
    let mut functionals = Vec::with_capacity(layout.steps.len());
    for (si, shape) in layout.steps.iter().enumerate() {
        let claims = std::mem::take(&mut pending[shape.layer.unwrap_or(NUM_LAYERS)]);
        let lambda = ts.sample_ext();
        let (_, pows, offs) = batch_pending(&claims, lambda);
        let k: SC::EF = offs.iter().map(|&(i, c)| c * mv[i]).sum();
        let w = Factored::of_claims(&claims, &pows);
        let (step, r, rho, mask_eval) = match shape.layer {
            Some(li) => {
                let layer = &circuit.layers[li];
                let words: Vec<Vec<u64>> = layer.reads.iter().map(|rd| read_words(rd, witness.source(rd.src), ni)).collect();
                let field = dense.then(|| words.iter().map(|w| sign_table(w)).collect());
                prove_step::<SC, TS>(ts, shape, words, field, vec![w], &LayerPoly(layer.gate), &masks.a[si], &masks.g[si], k, witness.real, &mut scratch)
            }
            None => {
                let beta = ts.sample_ext();
                let tau: Vec<SC::EF> = (0..shape.n).map(|_| ts.sample_ext()).collect();
                let q = Factored::eq_point(&tau, STATE_VARS);
                let field = if nonboolean {
                    Some(nonboolean_input(&witness.input, &w))
                } else {
                    dense.then(|| vec![sign_table(&witness.input)])
                };
                let words = vec![witness.input.clone()];
                prove_step::<SC, TS>(ts, shape, words, field, vec![w, q], &InputPoly(beta), &masks.a[si], &masks.g[si], k, witness.real, &mut scratch)
            }
        };
        functionals.push(step_functional(shape, &r, rho, &offs, mask_eval));
        if let Some(li) = shape.layer {
            push_reads(&mut pending, &circuit.layers[li], shape, &r, &step.claims);
        } else {
            let last = r[shape.n - 1] * (SC::EF::ONE - r[shape.n - 1]);
            let io = KeccakIoClaims {
                input: KeccakIoClaim { point: r, value: step.claims[0], offset: (shape.a_off, last) },
                output: KeccakIoClaim { point: out_point.clone(), value: out_claim, offset: (0, SC::EF::ONE) },
            };
            steps.push(step);
            return (KeccakGkrTranscript { out_claim, steps }, functionals, io);
        }
        steps.push(step);
    }
    unreachable!("the layout ends with the input step")
}

/// The prover steps on their own, for tests only: a caller that does not bind the mask
/// vector before the first challenge and check every functional against it accepts anything.
#[cfg(any(test, feature = "test-utils"))]
pub fn prove_keccak_gkr_steps<SC, TS>(
    ts: &mut TS,
    circuit: &Circuit,
    masks: &KeccakGkrMasks<SC::EF>,
    witness: &KeccakGkrWitness,
) -> StepsOutput<SC::EF>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    prove_steps_bound::<SC, TS>(ts, circuit, masks, witness)
}

/// Counterpart of [`prove_keccak_gkr_steps`], for tests only: it checks the shape and returns the
/// functionals, which carry all of the soundness.
#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::type_complexity)]
pub fn verify_keccak_gkr_steps<SC, TS>(
    ts: &mut TS,
    circuit: &Circuit,
    log_instances: usize,
    proof: &KeccakGkrTranscript<SC::EF>,
) -> Result<(Vec<LinearClaim<SC::EF>>, KeccakIoClaims<SC::EF>), KeccakGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    verify_steps_bound::<SC, TS>(ts, circuit, log_instances, proof)
}

/// Verifier of the steps: checks the shape and returns the functionals on the mask vector and the
/// claims on the committed bits. Inside the crate only, for callers that bound the mask vector
/// before the first challenge and check every functional ([`verify_keccak_gkr`]).
#[allow(clippy::type_complexity)]
pub(crate) fn verify_steps_bound<SC, TS>(
    ts: &mut TS,
    circuit: &Circuit,
    log_instances: usize,
    proof: &KeccakGkrTranscript<SC::EF>,
) -> Result<(Vec<LinearClaim<SC::EF>>, KeccakIoClaims<SC::EF>), KeccakGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
{
    let layout = KeccakGkrLayout::new(circuit, log_instances);
    if proof.steps.len() != layout.steps.len() {
        return Err(KeccakGkrError::Shape);
    }
    let out_point = begin::<SC, TS>(ts, log_instances);
    ts.observe_ext(proof.out_claim);
    let mut pending = new_pending(circuit, &out_point, proof.out_claim);
    let mut functionals = Vec::with_capacity(layout.steps.len());
    for (si, (shape, step)) in layout.steps.iter().zip(&proof.steps).enumerate() {
        let claims = std::mem::take(&mut pending[shape.layer.unwrap_or(NUM_LAYERS)]);
        let lambda = ts.sample_ext();
        let (c, pows, offs) = batch_pending(&claims, lambda);
        match shape.layer {
            Some(li) => {
                let layer = &circuit.layers[li];
                let (r, rho, running) = verify_rounds::<SC, TS>(ts, shape, step, c)?;
                let w = weight_at(&claims, &pows, &r, layer.vars());
                let mask_eval = mask_value(running - w * layer.gate.eval(&step.claims), rho, si)?;
                functionals.push(step_functional(shape, &r, rho, &offs, mask_eval));
                push_reads(&mut pending, layer, shape, &r, &step.claims);
            }
            None => {
                let beta: SC::EF = ts.sample_ext();
                let tau: Vec<SC::EF> = (0..shape.n).map(|_| ts.sample_ext()).collect();
                let (r, rho, running) = verify_rounds::<SC, TS>(ts, shape, step, c)?;
                let w = weight_at(&claims, &pows, &r, STATE_VARS);
                let s = step.claims[0];
                let f = w * s + beta * eq_at(&tau, &r) * (s * s - SC::EF::ONE);
                let mask_eval = mask_value(running - f, rho, si)?;
                functionals.push(step_functional(shape, &r, rho, &offs, mask_eval));
                let last = r[shape.n - 1] * (SC::EF::ONE - r[shape.n - 1]);
                let io = KeccakIoClaims {
                    input: KeccakIoClaim { point: r, value: s, offset: (shape.a_off, last) },
                    output: KeccakIoClaim { point: out_point, value: proof.out_claim, offset: (0, SC::EF::ONE) },
                };
                return Ok((functionals, io));
            }
        }
    }
    unreachable!("the layout ends with the input step")
}

/// Prover with its own mask commitment and opening.
pub fn prove_keccak_gkr<SC, TS, O>(
    ts: &mut TS,
    oracle: &mut O,
    circuit: &Circuit,
    masks: &KeccakGkrMasks<SC::EF>,
    witness: &KeccakGkrWitness,
) -> (KeccakGkrProof<SC::EF, O::Commitment, O::Opening>, KeccakIoClaims<SC::EF>)
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
    O: LinearMaskOracle<SC>,
{
    let mask_commitment = oracle.commit(ts, &masks.vector());
    let (transcript, functionals, io) = prove_steps_bound::<SC, TS>(ts, circuit, masks, witness);
    let mask_opening = oracle.open(ts, &functionals);
    (KeccakGkrProof { mask_commitment, transcript, mask_opening }, io)
}

pub fn verify_keccak_gkr<SC, TS, V>(
    ts: &mut TS,
    oracle: &V,
    circuit: &Circuit,
    log_instances: usize,
    proof: &KeccakGkrProof<SC::EF, V::Commitment, V::Opening>,
) -> Result<KeccakIoClaims<SC::EF>, KeccakGkrError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
    V: LinearMaskVerifier<SC>,
{
    oracle.observe(ts, &proof.mask_commitment);
    let (functionals, io) = verify_steps_bound::<SC, TS>(ts, circuit, log_instances, &proof.transcript)?;
    oracle
        .verify(ts, &proof.mask_commitment, &functionals, &proof.mask_opening)
        .map_err(KeccakGkrError::MaskOpening)?;
    Ok(io)
}
