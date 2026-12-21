//! The final evaluation of batch constraints (M5 step 1, plan 13.14) as an arithmetic program:
//! the end of the native `verifier::batch_constraints::verify_source_batch_at_point`.
//!
//! After the sumcheck the verifier evaluates, at the column openings, every AIR's constraints
//! (batched with `lambda`) and interactions (messages folded with `beta`, weighted with the
//! `eq` terms of their position in the LogUp hypercube), multiplies them with the `eq` kernels of
//! `(xi, r)` and batches everything with `mu`. The result must equal the sumcheck's last claim.
//!
//! All of it is arithmetic on transcript values that depends on the verifying key only, so it is
//! generated here as a [`Program`] from the key's symbolic constraints and proved by
//! `program::ProgramAir`. The program receives the last claim from the sumcheck AIR's claim bus.

use openvm_stark_backend::{
    air_builders::symbolic::{symbolic_variable::Entry, SymbolicExpressionNode},
    keygen::types::MultiStarkVerifyingKey0,
    p3_field::{Field, PrimeCharacteristicRing, TwoAdicField},
    StarkProtocolConfig,
};
use p3_baby_bear::BabyBear;

use crate::{
    batch::{BatchLayout, BatchShape},
    ef10::D,
    program::{Node, Program},
};

/// `prod_{i < l} (1 + m^(2^i))`.
fn progression_exp_2(p: &mut Program, m: Node, l: usize) -> Node {
    let one = p.one();
    let (mut pow, mut prod) = (m, one);
    for _ in 0..l {
        let factor = p.add(pow, one);
        prod = p.mul(prod, factor);
        pow = p.square(pow);
    }
    prod
}

/// The native `eval_eq_uni(l_skip, x, y)`.
fn eq_uni(p: &mut Program, l_skip: usize, x: Node, y: Node) -> Node {
    let one = p.one();
    let (mut res, mut xp, mut yp) = (one, x, y);
    for _ in 0..l_skip {
        // (x + y) res + (x - 1)(y - 1)
        let sum = p.add(xp, yp);
        let (xm, ym) = (p.sub(xp, one), p.sub(yp, one));
        let cross = p.mul(xm, ym);
        res = p.muladd(sum, res, cross);
        xp = p.square(xp);
        yp = p.square(yp);
    }
    p.scale(res, BabyBear::ONE.halve().exp_u64(l_skip as u64))
}

/// The native `eval_eq_sharp_uni(omega_skip_pows, xi_1, z)`.
fn eq_sharp_uni(p: &mut Program, xi_1: &[Node], z: Node) -> Node {
    let l_skip = xi_1.len();
    let one = p.one();
    // `evals_eq_hypercube_serial`: coordinate `i` is bit `i` of the index.
    let mut eq = vec![one];
    for &x in xi_1 {
        let not_x = p.sub(one, x);
        let hi: Vec<Node> = eq.iter().map(|&lo| p.mul(lo, x)).collect();
        let lo: Vec<Node> = eq.iter().map(|&lo| p.mul(lo, not_x)).collect();
        eq = [lo, hi].concat();
    }
    let omega = BabyBear::two_adic_generator(l_skip);
    let mut res = p.zero();
    let mut omega_pow = BabyBear::ONE;
    for &weight in &eq {
        let w = p.constant(omega_pow);
        let term = eq_uni(p, l_skip, z, w);
        res = p.muladd(term, weight, res);
        omega_pow *= omega;
    }
    res
}

/// The program of the final evaluation. It receives `(0, tag, claim)` from the output bus, the
/// last claim of the batch sumcheck (`tag` 1, or 0 if there are no sumcheck rounds).
pub fn batch_final_program<SC>(mvk: &MultiStarkVerifyingKey0<SC>, shape: &BatchShape, layout: &BatchLayout) -> Program
where
    SC: StarkProtocolConfig<F = BabyBear>,
{
    let mut prog = Program::new();
    let p = &mut prog;
    let l_skip = shape.l_skip;
    let (n_max, n_logup) = (shape.n_max(), shape.n_logup());
    let (one, zero) = (p.one(), p.zero());
    let xi: Vec<Node> = layout.t_xi.iter().map(|&t| p.ext(t)).collect();
    let rs: Vec<Node> = layout.t_r().into_iter().map(|t| p.ext(t)).collect();
    let (lambda, beta, mu) = (p.ext(layout.t_lambda), p.ext(layout.t_beta), p.ext(layout.t_mu));

    // The kernels `eq_ns`, `eq_sharp_ns` (`native_source_eq_kernels`).
    let mut eq_ns = vec![eq_uni(p, l_skip, xi[0], rs[0])];
    let mut eq_sharp_ns = vec![eq_sharp_uni(p, &xi[..l_skip], rs[0])];
    for i in 1..=n_max {
        let f = p.eq1(xi[l_skip + i - 1], rs[i]);
        eq_ns.push(p.mul(eq_ns[i - 1], f));
        eq_sharp_ns.push(p.mul(eq_sharp_ns[i - 1], f));
    }
    let mut r_rev_prod = rs[n_max];
    for i in (0..n_max).rev() {
        eq_ns[i] = p.mul(eq_ns[i], r_rev_prod);
        eq_sharp_ns[i] = p.mul(eq_sharp_ns[i], r_rev_prod);
        r_rev_prod = p.mul(r_rev_prod, rs[i]);
    }

    let mut interactions_evals = Vec::with_capacity(2 * shape.traces.len());
    let mut constraints_evals = Vec::with_capacity(shape.traces.len());
    let mut stacked_idx = 0usize;
    for (t, trace) in shape.traces.iter().enumerate() {
        let vk = &mvk.per_air[trace.air_id];
        let n_lift = trace.n.max(0) as usize;
        // `native_logup_trace_kernel` and the evaluator's selectors.
        let (l, rs_n, norm) = if trace.n < 0 {
            let shift = trace.n.unsigned_abs();
            let mut r0 = rs[0];
            for _ in 0..shift {
                r0 = p.square(r0);
            }
            (l_skip - shift, vec![r0], BabyBear::from_usize(1 << shift).inverse())
        } else {
            (l_skip, rs[..=n_lift].to_vec(), BabyBear::ONE)
        };
        let inv = BabyBear::from_usize(1 << l).inverse();
        let mut is_first = progression_exp_2(p, rs_n[0], l);
        let shifted = p.scale(rs_n[0], BabyBear::two_adic_generator(l));
        let mut is_last = progression_exp_2(p, shifted, l);
        for &r in &rs_n[1..] {
            let not_r = p.sub(one, r);
            is_first = p.mul(is_first, not_r);
            is_last = p.mul(is_last, r);
        }
        let (is_first, is_last) = (p.scale(is_first, inv), p.scale(is_last, inv));
        let is_transition = p.sub(one, is_last);

        // The DAG at the column openings.
        let cached0 = 1 + usize::from(trace.has_preprocessed);
        let num_cached = trace.parts.len() - cached0;
        let dag = &vk.symbolic_constraints.constraints;
        let mut nodes: Vec<Node> = Vec::with_capacity(dag.nodes.len());
        for node in &dag.nodes {
            let value = match *node {
                SymbolicExpressionNode::Variable(var) => match var.entry {
                    Entry::Preprocessed { offset } => {
                        assert!(trace.has_preprocessed && offset <= 1);
                        p.ext(layout.t_openings[t][1][var.index] + offset * D)
                    }
                    Entry::Main { part_index, offset } => {
                        assert!(offset <= 1);
                        // The evaluator's order is the cached mains, then the common main.
                        let part = if part_index < num_cached { cached0 + part_index } else { 0 };
                        p.ext(layout.t_openings[t][part][var.index] + offset * D)
                    }
                    Entry::Public => p.base(trace.t_public_values[var.index]),
                    Entry::Challenge => unimplemented!("challenge variables"),
                },
                SymbolicExpressionNode::IsFirstRow => is_first,
                SymbolicExpressionNode::IsLastRow => is_last,
                SymbolicExpressionNode::IsTransition => is_transition,
                SymbolicExpressionNode::Constant(c) => p.constant(c),
                SymbolicExpressionNode::Add { left_idx, right_idx, .. } => p.add(nodes[left_idx], nodes[right_idx]),
                SymbolicExpressionNode::Sub { left_idx, right_idx, .. } => p.sub(nodes[left_idx], nodes[right_idx]),
                SymbolicExpressionNode::Neg { idx, .. } => p.neg(nodes[idx]),
                SymbolicExpressionNode::Mul { left_idx, right_idx, .. } => p.mul(nodes[left_idx], nodes[right_idx]),
            };
            nodes.push(value);
        }
        let constraints: Vec<Node> = dag.constraint_idx.iter().map(|&i| nodes[i]).collect();
        let expr = p.horner(&constraints, lambda);
        constraints_evals.push(p.mul(eq_ns[n_lift], expr));

        // Interactions, weighted by their block in the LogUp hypercube
        // (`native_logup_block_weights`).
        let (mut num, mut denom) = (zero, zero);
        for interaction in &vk.symbolic_constraints.interactions {
            let mut message: Vec<Node> = interaction.message.iter().map(|&i| nodes[i]).collect();
            message.push(p.constant(BabyBear::from_u16(interaction.bus_index) + BabyBear::ONE));
            let d = p.horner(&message, beta);
            let mut b_int = stacked_idx >> (l_skip + n_lift);
            let mut weight = one;
            for &x in &xi[l_skip + n_lift..l_skip + n_logup] {
                let factor = if b_int & 1 == 1 { x } else { p.sub(one, x) };
                weight = p.mul(weight, factor);
                b_int >>= 1;
            }
            stacked_idx += 1 << (l_skip + n_lift);
            num = p.muladd(weight, nodes[interaction.count], num);
            denom = p.muladd(weight, d, denom);
        }
        let num = p.scale(num, norm);
        interactions_evals.push(p.mul(num, eq_sharp_ns[n_lift]));
        interactions_evals.push(p.mul(denom, eq_sharp_ns[n_lift]));
    }

    let items: Vec<Node> = interactions_evals.into_iter().chain(constraints_evals).collect();
    let mut evaluated = p.horner(&items, mu);
    // The ZK layer adds `rho_b g*(r)`.
    if let Some(z) = &layout.zk {
        let (rho, eval) = (p.ext(z.t_rho), p.ext(z.t_mask_eval));
        evaluated = p.muladd(rho, eval, evaluated);
    }
    let tag = u32::from(!layout.rounds.is_empty());
    p.receive([0, tag], evaluated);
    prog
}
