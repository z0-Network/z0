//! The final sum of the stacked reduction (M5 step 1, plan 13.14) as an arithmetic program: the
//! end of the native `verifier::stacked_reduction::verify_stacked_reduction`.
//!
//! The last sumcheck claim must equal `sum_j q_j(u) coeff_j` over the stacked columns `j`, with
//! the stacking openings `q_j(u)` from the transcript and
//!
//! ```text
//!   coeff_j = sum over the slices in column j of
//!             eq(u[n+1..], b) lambda^(2 i) (eq_prism(u, r) + rot lambda rot_kernel(u, r)) ind(u_0)
//! ```
//!
//! for the slice of opening claim `i`, of height `2^(l_skip + n)`, at row block `b` of its column.
//! Where the slices lie is shape data (the native `StackedLayout`), so the sum is generated as a
//! [`Program`]; it receives the last claim from the stacked reduction's sumcheck. With the ZK
//! layer the same program also holds ZK-GKR and the mask terms ([`crate::zk`]).

use openvm_stark_backend::{
    p3_field::{PrimeCharacteristicRing, TwoAdicField},
    prover::stacked_pcs::StackedLayout,
};
use p3_baby_bear::BabyBear;

use crate::{
    batch::{BatchLayout, BatchShape},
    ef10::D,
    keccak,
    program::{Node, Program},
    stack::StackLayout,
    zk,
};

/// `prod_{i < l} (1 + x^(2^i)) / 2^l`, the native `eval_eq_uni_at_one(l, x)`.
fn eq_uni_at_one(p: &mut Program, l: usize, x: Node) -> Node {
    let one = p.one();
    let (mut pow, mut prod) = (x, one);
    for _ in 0..l {
        let factor = p.add(pow, one);
        prod = p.mul(prod, factor);
        pow = p.square(pow);
    }
    p.scale(prod, BabyBear::ONE.halve().exp_u64(l as u64))
}

/// The native `eval_eq_uni(l, x, y)`.
pub(crate) fn eq_uni(p: &mut Program, l: usize, x: Node, y: Node) -> Node {
    let one = p.one();
    let (mut res, mut xp, mut yp) = (one, x, y);
    for _ in 0..l {
        let sum = p.add(xp, yp);
        let (xm, ym) = (p.sub(xp, one), p.sub(yp, one));
        let cross = p.mul(xm, ym);
        res = p.muladd(sum, res, cross);
        xp = p.square(xp);
        yp = p.square(yp);
    }
    p.scale(res, BabyBear::ONE.halve().exp_u64(l as u64))
}

/// One commitment's stacked layout: its width, its slices in the native order and, per matrix
/// and column, whether the rotated claim is opened.
pub struct Stacked {
    pub width: usize,
    pub slices: Vec<zk::Slice>,
    pub rot: Vec<Vec<bool>>,
}

impl Stacked {
    fn native(layout: StackedLayout, rot: Vec<Vec<bool>>) -> Self {
        let slices = layout.sorted_cols.iter().map(|&(mat, col, s)| (mat, col, s.col_idx, s.row_idx, s.log_height())).collect();
        Self { width: layout.width(), slices, rot }
    }
}

/// The native layouts of the commitments: the common main of all traces, then the preprocessed
/// and cached parts. Without `shared-preprocessed` every such part is its own commitment, trace
/// by trace. With it, the preprocessed parts of all traces are the matrices of one commitment (in
/// trace order), followed by one commitment per cached part. With the ZK layer the common main
/// has reserved rows and the ZK columns ([`zk::zk_common_layout`]).
pub fn stacked_layouts(shape: &BatchShape, n_stack: usize) -> Vec<Stacked> {
    let l_skip = shape.l_skip;
    let log_height = |n: isize| (n + l_skip as isize) as usize;
    let common: Vec<(usize, usize)> = shape.traces.iter().map(|t| (t.parts[0], log_height(t.n))).collect();
    let common_rot = shape.traces.iter().map(|t| t.rot[0].clone()).collect();
    let mut out = vec![match &shape.zk {
        Some(g) => {
            let (width, slices) = zk::zk_common_layout(l_skip, n_stack + l_skip, &common, g.zk_cols(), g.reserve_rows);
            Stacked { width, slices, rot: common_rot }
        }
        None => Stacked::native(StackedLayout::new(l_skip, n_stack + l_skip, common).expect("common main layout"), common_rot),
    }];
    let shared = cfg!(feature = "shared-preprocessed");
    if shared {
        let prep: Vec<_> = shape.traces.iter().filter(|t| t.has_preprocessed).collect();
        if !prep.is_empty() {
            let mats = prep.iter().map(|t| (t.parts[1], log_height(t.n))).collect();
            out.push(Stacked::native(
                StackedLayout::new(l_skip, n_stack + l_skip, mats).expect("shared preprocessed layout"),
                prep.iter().map(|t| t.rot[1].clone()).collect(),
            ));
        }
    }
    for t in &shape.traces {
        let skip = 1 + usize::from(shared && t.has_preprocessed);
        for (part, &width) in t.parts.iter().enumerate().skip(skip) {
            let layout = StackedLayout::new(l_skip, n_stack + l_skip, vec![(width, log_height(t.n))]).expect("part layout");
            out.push(Stacked::native(layout, vec![t.rot[part].clone()]));
        }
    }
    out
}

/// Transcript positions of the column openings in the order of the stacked reduction's claims,
/// which is the order of the matrices of `stacked_layouts`: the common main of every trace, then
/// the other parts trace by trace (with `shared-preprocessed`: all preprocessed parts first).
pub fn claim_positions(shape: &BatchShape, bl: &BatchLayout) -> Vec<usize> {
    let mut out: Vec<usize> = bl.t_openings.iter().flat_map(|parts| parts[0].iter().copied()).collect();
    let shared = cfg!(feature = "shared-preprocessed");
    if shared {
        for (t, parts) in shape.traces.iter().zip(&bl.t_openings) {
            if t.has_preprocessed {
                out.extend(parts[1].iter().copied());
            }
        }
    }
    for (t, parts) in shape.traces.iter().zip(&bl.t_openings) {
        let skip = 1 + usize::from(shared && t.has_preprocessed);
        out.extend(parts[skip..].iter().flatten().copied());
    }
    out
}

/// The program of the final sum. It receives `(0, 1, claim)` from the output bus, the last claim
/// of the stacked reduction's sumcheck.
pub fn stack_final_program(shape: &BatchShape, bl: &BatchLayout, sl: &StackLayout) -> Program {
    let mut prog = Program::new();
    let p = &mut prog;
    let (l_skip, n_stack) = (shape.l_skip, sl.n_stack);
    let (one, zero) = (p.one(), p.zero());
    let lambda = p.ext(sl.t_lambda);
    let mut u = vec![p.ext(sl.t_u0)];
    u.extend(sl.rounds.iter().map(|&(_, _, t)| p.ext(t)));
    let r: Vec<Node> = bl.t_r().into_iter().map(|t| p.ext(t)).collect();
    let lambda_sqr = p.square(lambda);

    // `(eq_prism, lambda rot_kernel_prism, ind)` per `n`, computed on first use.
    let mut kernels: std::collections::HashMap<isize, (Node, Node, Node)> = Default::default();
    let mut kernel = |p: &mut Program, n: isize| -> (Node, Node, Node) {
        if let Some(&k) = kernels.get(&n) {
            return k;
        }
        let n_lift = n.max(0) as usize;
        assert!(n_lift <= n_stack && n_lift < r.len());
        let (l, r0, ind) = if n < 0 {
            let shift = n.unsigned_abs();
            let (mut r0, mut z) = (r[0], u[0]);
            for _ in 0..shift {
                r0 = p.square(r0);
            }
            for _ in 0..l_skip - shift {
                z = p.square(z);
            }
            (l_skip - shift, r0, eq_uni_at_one(p, shift, z))
        } else {
            (l_skip, r[0], one)
        };
        // `eval_eq_rot_cube(u[1..=n_lift], r[1..=n_lift])`.
        let (mut eq_cube, mut rot_cube) = (one, one);
        for i in (1..=n_lift).rev() {
            let (x, y) = (u[i], r[i]);
            let (not_x, not_y) = (p.sub(one, x), p.sub(one, y));
            let (a, b) = (p.mul(x, not_y), p.mul(not_x, y));
            let lhs = p.mul(a, eq_cube);
            rot_cube = p.muladd(b, rot_cube, lhs);
            let f = p.eq1(x, y);
            eq_cube = p.mul(eq_cube, f);
        }
        let eq_0 = eq_uni(p, l, u[0], r0);
        let eq_prism = p.mul(eq_0, eq_cube);
        let r0_shifted = p.scale(r0, BabyBear::two_adic_generator(l));
        let eq_rot_0 = eq_uni(p, l, u[0], r0_shifted);
        let (at_one_u, at_one_r) = (eq_uni_at_one(p, l, u[0]), eq_uni_at_one(p, l, r0_shifted));
        let boundary = p.mul(at_one_u, at_one_r);
        let diff = p.sub(rot_cube, eq_cube);
        let inner = p.mul(eq_rot_0, eq_cube);
        let rot = p.muladd(boundary, diff, inner);
        let k = (eq_prism, p.mul(lambda, rot), ind);
        kernels.insert(n, k);
        k
    };

    // ZK-GKR first, then the Keccak GKR: their functionals enter the mask term below.
    let mut functionals = bl.zk.as_ref().map(|_| zk::gkr_program(p, bl));
    let mut bits = Vec::new();
    if let (Some(fs), Some(ks), Some(g)) = (functionals.as_mut(), sl.zk.as_ref().and_then(|z| z.keccak.as_ref()), &shape.zk) {
        let (f, b) = keccak::keccak_program(p, g, &shape.traces, ks, &r, &bl.t_openings);
        fs.extend(f);
        bits = b;
    }

    let mut final_sum = zero;
    let mut lambda_pow = one;
    let mut t_opening = sl.t_openings;
    let layouts = stacked_layouts(shape, n_stack);
    for layout in &layouts {
        let mut q_coeffs = vec![zero; layout.width];
        for &(mat, col, col_idx, row_idx, log_height) in &layout.slices {
            let n = log_height as isize - l_skip as isize;
            let n_lift = n.max(0) as usize;
            let (eq_prism, lambda_rot, ind) = kernel(p, n);
            let mut eq_mle = one;
            for j in l_skip + n_lift..l_skip + n_stack {
                let x = u[j - l_skip + 1];
                let factor = if (row_idx >> j) & 1 == 1 { x } else { p.sub(one, x) };
                eq_mle = p.mul(eq_mle, factor);
            }
            let kernel_sum = if layout.rot[mat][col] { p.add(eq_prism, lambda_rot) } else { eq_prism };
            let batched = p.mul(lambda_pow, kernel_sum);
            let weighted = p.mul(eq_mle, batched);
            q_coeffs[col_idx] = p.muladd(weighted, ind, q_coeffs[col_idx]);
            lambda_pow = p.mul(lambda_pow, lambda_sqr);
        }
        for coeff in q_coeffs {
            let q = p.ext(t_opening);
            final_sum = p.muladd(coeff, q, final_sum);
            t_opening += D;
        }
    }
    if let (Some(functionals), Some(sz), Some(g)) = (&functionals, &sl.zk, &shape.zk) {
        let t_zk_openings = sl.t_openings + (layouts[0].width - g.zk_cols()) * D;
        let term = zk::stack_terms(p, bl, sz, functionals, &bits, lambda, &u, t_zk_openings);
        final_sum = p.add(final_sum, term);
    }
    p.receive([0, 1], final_sum);
    prog
}
