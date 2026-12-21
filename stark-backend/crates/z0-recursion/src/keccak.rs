//! The Keccak GKR of the inner proof (engine feature `keccak-gkr`): keys that link AIRs to
//! Keccak-f instances, whose permutations the proof shows by the GKR of `zk::keccak_gkr` instead
//! of Keccak-f AIRs (payment suites 3 and 4).
//!
//! The GKR runs after the stacked reduction's `lambda` ([`KeccakSection`]). In the circuit it is
//! gates of the stacked reduction's final program ([`keccak_program`]): every step's round checks,
//! its read weights in closed form and its final check, which leaves a functional on the GKR's
//! segment of the mask vector, as in ZK-GKR. Its claims on the committed bits (the input and the
//! output claim, and per linked trace the claim that its limb columns hold the same states) are
//! [`BitClaim`]s: the stacked reduction proves them on the bit columns ([`bits_term`]), and their
//! mask and blinder parts join the mask term.

use openvm_stark_backend::{
    p3_field::{PrimeCharacteristicRing, TwoAdicField},
    zk::keccak_gkr::{keccak_circuit, Gate, Read, Src, NUM_LAYERS, STATE_VARS, Z_VARS},
};
use p3_baby_bear::BabyBear;

use crate::{
    batch::TraceShape,
    ef10::D,
    program::{Node, Program},
    stack_final::eq_uni,
    zk::{eq_nodes, interpolate, powers, Functional, ZkGeometry},
};

const DOMAIN_TAG: u32 = 0x4b47_4b52;
const INPUT_DEG: usize = 3;
const INPUT_LAST_DEG: usize = 5;
const STATE_BITS: usize = 1600;
const IO_BITS: usize = 2 * STATE_BITS;
const LIMBS: usize = 100;

/// A linked trace: its index in the sorted proof order, its log height, its first instance and
/// limb `i` of its input and output states as `(column, coefficient)` terms of its common main.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedTrace {
    pub trace: usize,
    pub log_height: usize,
    pub offset: usize,
    pub pre: Vec<Vec<(u32, u32)>>,
    pub post: Vec<Vec<(u32, u32)>>,
}

/// Public shape of the Keccak part of a proof (the native `KeccakLayout`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeccakGeometry {
    pub log_instances: usize,
    pub traces: Vec<LinkedTrace>,
    /// Bit columns per stacked column.
    pub per_col: usize,
    /// Stacked columns of bits.
    pub cols: usize,
    /// Cells of the GKR's segment of the mask vector.
    pub mask_len: usize,
}

impl KeccakGeometry {
    #[cfg(feature = "zk-inner")]
    pub fn from_native(k: &openvm_stark_backend::zk::keccak_link::KeccakLayout) -> Self {
        let traces = k
            .traces
            .iter()
            .map(|t| LinkedTrace { trace: t.trace, log_height: t.log_height, offset: t.offset, pre: t.link.pre.clone(), post: t.link.post.clone() })
            .collect();
        Self { log_instances: k.log_instances, traces, per_col: k.per_col, cols: k.cols, mask_len: k.mask_len }
    }
}

/// Transcript positions and mask offsets of one GKR step.
#[derive(Clone, Debug)]
pub struct KeccakStep {
    /// The layer the step reduces, `None` for the input step.
    pub layer: Option<usize>,
    /// Round degrees.
    pub degs: Vec<usize>,
    pub reads: usize,
    /// Offsets in the GKR's mask segment: the Libra mask's coefficients, then the read masks.
    pub g_off: usize,
    pub a_off: usize,
    pub t_lambda: usize,
    /// The input step: `beta` and the booleanity point `tau`.
    pub t_beta: Option<usize>,
    pub t_tau: Vec<usize>,
    pub t_rho: usize,
    /// Per round: the value at 1 (those at `2..=d` follow) and the challenge.
    pub rounds: Vec<(usize, usize)>,
    pub t_claims: usize,
}

/// Transcript positions of the Keccak GKR, between the stacked reduction's `lambda` and `gamma`.
#[derive(Clone, Debug)]
pub struct KeccakSection {
    pub log_instances: usize,
    pub start: usize,
    /// Base elements: the domain tag and the instance count.
    pub t_tag: usize,
    pub t_log_instances: usize,
    /// The output point.
    pub t_point: Vec<usize>,
    pub t_out: usize,
    pub steps: Vec<KeccakStep>,
    /// The batching challenge of the limb claims.
    pub t_gamma: usize,
    pub mask_len: usize,
    pub end: usize,
}

impl KeccakSection {
    /// The steps of the native `KeccakGkrLayout` from `start` on: the layers from the last to the
    /// first, then the input.
    pub fn new(start: usize, log_instances: usize) -> Self {
        let circuit = keccak_circuit();
        let mut at = start + 2;
        let mut take = |n: usize| {
            at += n * D;
            at - n * D
        };
        let t_point = (0..STATE_VARS + log_instances).map(|_| take(1)).collect();
        let t_out = take(1);
        let layers = circuit.layers.iter().enumerate().rev().map(|(i, l)| (Some(i), l.vars(), 1 + l.gate.degree(), 1 + 2 * l.gate.degree(), l.reads.len()));
        let mut off = 1;
        let mut steps = Vec::with_capacity(NUM_LAYERS + 1);
        for (layer, vars, d, d_last, reads) in layers.chain([(None, STATE_VARS, INPUT_DEG, INPUT_LAST_DEG, 1)]) {
            let n = vars + log_instances;
            let mut degs = vec![d; n];
            degs[n - 1] = d_last;
            let g_off = off;
            off += degs.iter().sum::<usize>();
            let a_off = off;
            off += reads;
            let t_lambda = take(1);
            let t_beta = layer.is_none().then(|| take(1));
            let t_tau = if layer.is_none() { (0..n).map(|_| take(1)).collect() } else { Vec::new() };
            let t_rho = take(1);
            let rounds = degs.iter().map(|&d| (take(d), take(1))).collect();
            let t_claims = take(reads);
            steps.push(KeccakStep { layer, degs, reads, g_off, a_off, t_lambda, t_beta, t_tau, t_rho, rounds, t_claims });
        }
        let t_gamma = take(1);
        let end = take(0);
        Self { log_instances, start, t_tag: start, t_log_instances: start + 1, t_point, t_out, steps, t_gamma, mask_len: off, end }
    }

    /// Positions of the sampled elements.
    pub fn samples(&self) -> Vec<usize> {
        let mut out = self.t_point.clone();
        for s in &self.steps {
            out.push(s.t_lambda);
            out.extend(s.t_beta);
            out.extend(&s.t_tau);
            out.push(s.t_rho);
            out.extend(s.rounds.iter().map(|&(_, t)| t));
        }
        out.push(self.t_gamma);
        out
    }

    /// Extension elements the prover sends: the output claim, the round values and the read values.
    pub fn sent(&self) -> usize {
        1 + self.steps.iter().map(|s| s.degs.iter().sum::<usize>() + s.reads).sum::<usize>()
    }
}

/// A linear claim on the bit columns, the mask vector and the opening blinders (the native
/// `BitClaim`): `sum_{k, j} pos[k] inst[j] bit(k, j) + sum_mask w m + sum_blind w Z_D(r_0) B(r_0)`
/// equals `value`.
pub struct BitClaim {
    pub pos: Vec<Node>,
    pub inst: Vec<Node>,
    pub mask: Vec<(usize, Node)>,
    pub blind: Vec<(usize, Node)>,
    pub value: Node,
}

/// A linear claim on a layer, waiting for the step of its source.
struct Pending<'a> {
    read: &'a Read,
    r_out: Vec<Node>,
    r_inst: Vec<Node>,
    value: Node,
    offset: (usize, Node),
}

/// `eq(x, k)` for every `k` of the cube, variable `i` as bit `i` of `k`.
fn eq_table(p: &mut Program, x: &[Node]) -> Vec<Node> {
    let one = p.one();
    let mut out = vec![one];
    for &xi in x {
        let not = p.sub(one, xi);
        let lo: Vec<Node> = out.iter().map(|&e| p.mul(e, not)).collect();
        let hi: Vec<Node> = out.iter().map(|&e| p.mul(e, xi)).collect();
        out = [lo, hi].concat();
    }
    out
}

/// `eq(a, z)` for the bits of `z`.
fn eq_bits(p: &mut Program, a: &[Node], z: usize) -> Node {
    let one = p.one();
    let mut acc = one;
    for (i, &x) in a.iter().enumerate() {
        let f = if (z >> i) & 1 == 1 { x } else { p.sub(one, x) };
        acc = p.mul(acc, f);
    }
    acc
}

/// `sum_z eq(a, z) eq(b, z + s mod 2^len)`, the carry of the addition as state.
fn rotation_eq(p: &mut Program, a: &[Node], b: &[Node], s: usize) -> Node {
    let (one, zero) = (p.one(), p.zero());
    let mut carry = [one, zero];
    for (i, (&x, &y)) in a.iter().zip(b).enumerate() {
        let si = (s >> i) & 1;
        let (not_x, not_y) = (p.sub(one, x), p.sub(one, y));
        let mut next = [zero; 2];
        for (c, &w) in carry.iter().enumerate() {
            for z in 0..2 {
                let t = z + si + c;
                let wz = if z == 1 { x } else { not_x };
                let wy = if t & 1 == 1 { y } else { not_y };
                let f = p.mul(wz, wy);
                next[t >> 1] = p.muladd(w, f, next[t >> 1]);
            }
        }
        carry = next;
    }
    p.add(carry[0], carry[1])
}

/// The read weight `P~(r_out, u)` of the native `Read::weight_at`.
fn read_weight(p: &mut Program, read: &Read, r_out: &[Node], u: &[Node]) -> Node {
    let (zo, zu) = (&r_out[..Z_VARS], &u[..Z_VARS]);
    let el_o = eq_table(p, &r_out[Z_VARS..]);
    let el_u = eq_table(p, &u[Z_VARS..]);
    let ones: Vec<usize> = (0..64).filter(|&q| (read.rc >> q) & 1 == 1).collect();
    let mut acc = p.zero();
    for l in 0..read.lane.len() {
        let s = read.shift[l] as usize;
        let mut inner = rotation_eq(p, zo, zu, s);
        if read.lane[l] == 0 {
            for &q in &ones {
                let (a, b) = (eq_bits(p, zo, (q + 64 - s) & 63), eq_bits(p, zu, q));
                let e = p.mul(a, b);
                let e2 = p.scale(e, BabyBear::TWO);
                inner = p.sub(inner, e2);
            }
        }
        let t = p.mul(el_o[l], el_u[read.lane[l]]);
        acc = p.muladd(t, inner, acc);
    }
    acc
}

/// A layer's gate on signs.
fn gate(p: &mut Program, g: Gate, t: &[Node]) -> Node {
    match g {
        Gate::Parity | Gate::Theta => t.iter().skip(1).fold(t[0], |acc, &x| p.mul(acc, x)),
        Gate::Chi => {
            let one = p.one();
            let a = p.sub(one, t[1]);
            let a = p.add(a, t[2]);
            let inner = p.muladd(t[1], t[2], a);
            let prod = p.mul(t[0], inner);
            p.scale(prod, BabyBear::ONE.halve())
        }
    }
}

/// Weights of the rows of a trace of height `2^log_height` in its column openings at the batch
/// point `r` (the native `row_weights`).
fn row_weights(p: &mut Program, l_skip: usize, log_height: usize, r: &[Node]) -> Vec<Node> {
    let omega = BabyBear::two_adic_generator(l_skip);
    let mut z = BabyBear::ONE;
    let mut lz = Vec::with_capacity(1 << l_skip);
    for _ in 0..1 << l_skip {
        let c = p.constant(z);
        lz.push(eq_uni(p, l_skip, c, r[0]));
        z *= omega;
    }
    let eh = eq_table(p, &r[1..1 + log_height - l_skip]);
    let mut w = Vec::with_capacity(1 << log_height);
    for e in eh {
        for &l in &lz {
            w.push(p.mul(l, e));
        }
    }
    w
}

/// The native `verify_steps_bound` and the claims of `ZkVerifier::verify_keccak`. `r`: the batch
/// point `r_0 ..= r_n_max`; `t_openings`: the batch layout's opening positions. Returns the
/// functionals on the mask vector, in the native order, and the claims on the bits.
pub fn keccak_program(p: &mut Program, geo: &ZkGeometry, traces: &[TraceShape], ks: &KeccakSection, r: &[Node], t_openings: &[Vec<Vec<usize>>]) -> (Vec<Functional>, Vec<BitClaim>) {
    let k = geo.keccak.as_ref().expect("a geometry with the Keccak GKR");
    let circuit = keccak_circuit();
    let seg = geo.keccak_offset();
    let (one, zero) = (p.one(), p.zero());
    let half = p.constant(BabyBear::ONE.halve());
    for (t, c) in [(ks.t_tag, DOMAIN_TAG), (ks.t_log_instances, k.log_instances as u32)] {
        let v = p.base(t);
        let c = p.constant(BabyBear::from_u32(c));
        let d = p.sub(v, c);
        p.assert_zero(d);
    }
    let out_point: Vec<Node> = ks.t_point.iter().map(|&t| p.ext(t)).collect();
    let out_claim = p.ext(ks.t_out);
    let mut pending: Vec<Vec<Pending>> = (0..=NUM_LAYERS).map(|_| Vec::new()).collect();
    pending[NUM_LAYERS - 1].push(Pending {
        read: &circuit.output,
        r_out: out_point[..STATE_VARS].to_vec(),
        r_inst: out_point[STATE_VARS..].to_vec(),
        value: out_claim,
        offset: (0, one),
    });
    let mut functionals = Vec::with_capacity(ks.steps.len());
    let mut input = None;
    for step in &ks.steps {
        let claims = std::mem::take(&mut pending[step.layer.unwrap_or(NUM_LAYERS)]);
        let lambda = p.ext(step.t_lambda);
        let pows = powers(p, lambda, claims.len() - 1);
        let mut claim = zero;
        let mut offsets = Vec::with_capacity(claims.len());
        for (c, &l) in claims.iter().zip(&pows) {
            claim = p.muladd(l, c.value, claim);
            offsets.push((c.offset.0, p.mul(l, c.offset.1)));
        }
        let beta = step.t_beta.map(|t| p.ext(t));
        let tau: Vec<Node> = step.t_tau.iter().map(|&t| p.ext(t)).collect();
        let rho = p.ext(step.t_rho);
        // The Libra mask sums to zero over the cube: the claim is unchanged by it.
        let mut running = claim;
        let mut rs = Vec::with_capacity(step.rounds.len());
        for (&(t, tr), &d) in step.rounds.iter().zip(&step.degs) {
            let s: Vec<Node> = (0..d).map(|i| p.ext(t + i * D)).collect();
            let rt = p.ext(tr);
            let s0 = p.sub(running, s[0]);
            running = interpolate(p, s0, &s, rt);
            rs.push(rt);
        }
        let values: Vec<Node> = (0..step.reads).map(|i| p.ext(step.t_claims + i * D)).collect();
        let pos_vars = step.layer.map_or(STATE_VARS, |li| circuit.layers[li].vars());
        let mut w = zero;
        for (c, &l) in claims.iter().zip(&pows) {
            let e = eq_nodes(p, &c.r_inst, &rs[pos_vars..]);
            let rw = read_weight(p, c.read, &c.r_out, &rs[..pos_vars]);
            let le = p.mul(l, e);
            w = p.muladd(le, rw, w);
        }
        let f = match step.layer {
            Some(li) => {
                let g = gate(p, circuit.layers[li].gate, &values);
                p.mul(w, g)
            }
            None => {
                let s = values[0];
                let ws = p.mul(w, s);
                let e = eq_nodes(p, &tau, &rs);
                let be = p.mul(beta.expect("beta of the input step"), e);
                let sq = p.square(s);
                let sq = p.sub(sq, one);
                p.muladd(be, sq, ws)
            }
        };
        // `g*(r) = (running - f) / rho`, a functional of the mask segment with the hidden offsets
        // of the batched claims.
        let rest = p.sub(running, f);
        let inv_rho = p.inv(rho);
        let mask_eval = p.mul(rest, inv_rho);
        let mut weights = Vec::new();
        let mut at = seg + step.g_off;
        for (&x, &d) in rs.iter().zip(&step.degs) {
            let mut pw = x;
            for _ in 0..d {
                weights.push((at, p.sub(pw, half)));
                at += 1;
                pw = p.mul(pw, x);
            }
        }
        let scaled = p.scale(rho, BabyBear::from_u64(1u64 << rs.len()));
        let scale = p.inv(scaled);
        for (i, c) in offsets {
            weights.push((seg + i, p.mul(c, scale)));
        }
        functionals.push(Functional { weights, value: mask_eval });
        let last = *rs.last().unwrap();
        let not_last = p.sub(one, last);
        let last = p.mul(last, not_last);
        match step.layer {
            Some(li) => {
                let layer = &circuit.layers[li];
                let pv = layer.vars();
                for (i, (read, &v)) in layer.reads.iter().zip(&values).enumerate() {
                    let slot = match read.src {
                        Src::Input => NUM_LAYERS,
                        Src::Layer(j) => j,
                    };
                    pending[slot].push(Pending { read, r_out: rs[..pv].to_vec(), r_inst: rs[pv..].to_vec(), value: v, offset: (step.a_off + i, last) });
                }
            }
            None => input = Some((rs, values[0], step.a_off, last)),
        }
    }

    // The claims on the committed bits: sign tables are `1 - 2 bit`.
    let (r_in, s_in, a_in, last_in) = input.expect("the input step comes last");
    let mut bits = Vec::with_capacity(2 + k.traces.len());
    for (point, value, cell, coeff, at) in [(r_in, s_in, seg + a_in, last_in, 0), (out_point, out_claim, seg, one, STATE_BITS)] {
        let eqp = eq_table(p, &point[..STATE_VARS]);
        let mut pos = vec![zero; IO_BITS];
        for b in 0..STATE_BITS {
            pos[at + b] = p.add(eqp[b], eqp[b]);
        }
        let inst = eq_table(p, &point[STATE_VARS..]);
        let neg = p.neg(coeff);
        let value = p.sub(one, value);
        bits.push(BitClaim { pos, inst, mask: vec![(cell, neg)], blind: Vec::new(), value });
    }
    // Per linked trace: its limbs at the batch point against its opened columns.
    let gamma = p.ext(ks.t_gamma);
    let mut g = one;
    for lt in &k.traces {
        let pows: Vec<Node> = (0..2 * LIMBS)
            .map(|_| {
                let x = g;
                g = p.mul(g, gamma);
                x
            })
            .collect();
        let mut pos = vec![zero; IO_BITS];
        for i in 0..LIMBS {
            for bit in 0..16 {
                let c = BabyBear::from_u32(1 << bit);
                pos[16 * i + bit] = p.scale(pows[i], c);
                pos[STATE_BITS + 16 * i + bit] = p.scale(pows[LIMBS + i], c);
            }
        }
        let mut inst = vec![zero; 1 << k.log_instances];
        let w = row_weights(p, geo.l_skip, lt.log_height, r);
        inst[lt.offset..lt.offset + w.len()].copy_from_slice(&w);
        let base: usize = traces[..lt.trace].iter().map(|t| t.parts[0]).sum();
        let (mut blind, mut value) = (Vec::new(), zero);
        for (i, terms) in lt.pre.iter().chain(&lt.post).enumerate() {
            for &(c, a) in terms {
                let coef = p.scale(pows[i], BabyBear::from_u32(a));
                blind.push((geo.blinder_cell(base + c as usize, false), coef));
                let o = p.ext(t_openings[lt.trace][0][c as usize]);
                value = p.muladd(coef, o, value);
            }
        }
        bits.push(BitClaim { pos, inst, mask: Vec::new(), blind, value });
    }
    (functionals, bits)
}

/// The bit columns' part of the stacked reduction's final sum (the native `bits_eval`):
/// `sum_col open_col sum_c gamma_c (sum_p pos_c[k] eq(u_hi, p)) (sum_j inst_c[j] eq_prism(u_lo, j))`
/// with bit `k = col per_col + p`. `t_openings`: the stacking opening of the first bit column.
pub fn bits_term(p: &mut Program, geo: &ZkGeometry, u: &[Node], claims: &[(Node, &BitClaim)], t_openings: usize) -> Node {
    let k = geo.keccak.as_ref().expect("a geometry with the Keccak GKR");
    let zero = p.zero();
    let l = 1usize << geo.l_skip;
    let m = k.log_instances - geo.l_skip;
    let omega = BabyBear::two_adic_generator(geo.l_skip);
    let mut z = BabyBear::ONE;
    let mut lz = Vec::with_capacity(l);
    for _ in 0..l {
        let c = p.constant(z);
        lz.push(eq_uni(p, geo.l_skip, u[0], c));
        z *= omega;
    }
    let eqm = eq_table(p, &u[1..1 + m]);
    let eqh = eq_table(p, &u[1 + m..1 + geo.n_stack]);
    let prism: Vec<Node> = (0..1usize << k.log_instances).map(|j| p.mul(lz[j % l], eqm[j / l])).collect();
    let ie: Vec<Node> = claims
        .iter()
        .map(|&(g, c)| {
            let mut s = zero;
            for (&w, &e) in c.inst.iter().zip(&prism) {
                s = p.muladd(w, e, s);
            }
            p.mul(g, s)
        })
        .collect();
    let mut out = zero;
    for col in 0..k.cols {
        let mut w = zero;
        for (&(_, c), &e) in claims.iter().zip(&ie) {
            let mut ps = zero;
            for (b, &h) in eqh.iter().enumerate().take(k.per_col) {
                let bit = col * k.per_col + b;
                if bit >= IO_BITS {
                    break;
                }
                ps = p.muladd(c.pos[bit], h, ps);
            }
            w = p.muladd(e, ps, w);
        }
        let open = p.ext(t_openings + col * D);
        out = p.muladd(w, open, out);
    }
    out
}
