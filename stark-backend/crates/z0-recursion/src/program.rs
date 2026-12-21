//! Arithmetic programs over BabyBear^10 and the AIR that proves them (M5 step 1, plan 13.14).
//!
//! The parts of the verifier that are plain field arithmetic on transcript values (the evaluation
//! of the app AIRs' constraints and interactions at the column openings, the `eq` kernels, the
//! batching with `lambda`, `beta`, `mu`) depend on the verifying key and are not worth one
//! hand-written AIR each. They are compiled into a straight-line [`Program`] of gates
//! `c = a b + e`, whose inputs are transcript values and constants, and proved by [`ProgramAir`],
//! one row per gate. The program is shape data, so the gate list is preprocessed.
//!
//! A node's value travels on the node bus as `(node id, value[10])`, sent with the node's fan-out
//! and received once per use. An output is a message `(p0, p1, value[10])` on the output bus,
//! sent or received: receiving the claim of another AIR asserts that the program computed it.
//! A node can also be asserted to be zero, and an inverse is a node whose product with its
//! operand is one; programs that use these (or the constant `X`) get three more preprocessed
//! columns.

use std::collections::HashMap;

use openvm_stark_backend::{
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing, PrimeField32},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};
use p3_baby_bear::BabyBear;

use crate::ef10::{self, coeffs, Ef10, Ext, D};

/// A node of a [`Program`].
pub type Node = usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Gate {
    /// An extension element of the transcript (10 positions from the given one).
    Ext(usize),
    /// A base-field element of the transcript.
    Base(usize),
    Const(u32),
    /// The extension generator `X`.
    X,
    /// `a b + e`.
    MulAdd(Node, Node, Node),
    /// `a^-1`.
    Inv(Node),
}

/// An output of a program: the message `(p0, p1, value)` on the output bus.
#[derive(Clone, Copy, Debug)]
pub struct Output {
    pub node: Node,
    pub prefix: [u32; 2],
    /// `true`: the program receives the message (an assertion against another AIR's claim).
    pub receive: bool,
}

/// A straight-line program of `c = a b + e` gates over transcript values and constants. Equal
/// gates are shared and constant subexpressions are folded.
#[derive(Clone, Debug, Default)]
pub struct Program {
    pub gates: Vec<Gate>,
    pub outputs: Vec<Output>,
    /// Nodes that must be zero.
    pub zeros: Vec<Node>,
    index: HashMap<Gate, Node>,
}

impl Program {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, gate: Gate) -> Node {
        if let Some(&n) = self.index.get(&gate) {
            return n;
        }
        self.gates.push(gate);
        self.index.insert(gate, self.gates.len() - 1);
        self.gates.len() - 1
    }

    pub fn ext(&mut self, t: usize) -> Node {
        self.push(Gate::Ext(t))
    }

    pub fn base(&mut self, t: usize) -> Node {
        self.push(Gate::Base(t))
    }

    pub fn constant(&mut self, c: BabyBear) -> Node {
        self.push(Gate::Const(c.as_canonical_u32()))
    }

    pub fn x(&mut self) -> Node {
        self.push(Gate::X)
    }

    /// `a^-1`; the AIR checks `a a^-1 = 1`, so a zero `a` leaves the program unsatisfiable.
    pub fn inv(&mut self, a: Node) -> Node {
        if let Some(c) = self.as_const(a) {
            assert_ne!(c, BabyBear::ZERO, "inverse of the constant zero");
            return self.constant(c.inverse());
        }
        self.push(Gate::Inv(a))
    }

    /// Asserts that `a` is zero.
    pub fn assert_zero(&mut self, a: Node) {
        if let Some(c) = self.as_const(a) {
            assert_eq!(c, BabyBear::ZERO, "a nonzero constant asserted to be zero");
        } else if !self.zeros.contains(&a) {
            self.zeros.push(a);
        }
    }

    /// Whether the program needs the wide preprocessed layout.
    pub fn is_wide(&self) -> bool {
        !self.zeros.is_empty() || self.gates.iter().any(|g| matches!(g, Gate::X | Gate::Inv(_)))
    }

    pub fn zero(&mut self) -> Node {
        self.constant(BabyBear::ZERO)
    }

    pub fn one(&mut self) -> Node {
        self.constant(BabyBear::ONE)
    }

    fn as_const(&self, n: Node) -> Option<BabyBear> {
        match self.gates[n] {
            Gate::Const(c) => Some(BabyBear::from_u32(c)),
            _ => None,
        }
    }

    /// `a b + e`.
    pub fn muladd(&mut self, a: Node, b: Node, e: Node) -> Node {
        let (ca, cb, ce) = (self.as_const(a), self.as_const(b), self.as_const(e));
        if let (Some(x), Some(y), Some(z)) = (ca, cb, ce) {
            return self.constant(x * y + z);
        }
        let zero = Some(BabyBear::ZERO);
        if ca == zero || cb == zero {
            return e;
        }
        if ce == zero {
            if ca == Some(BabyBear::ONE) {
                return b;
            }
            if cb == Some(BabyBear::ONE) {
                return a;
            }
        }
        // Multiplication commutes: one canonical order, so equal products are shared.
        let (a, b) = (a.min(b), a.max(b));
        self.push(Gate::MulAdd(a, b, e))
    }

    pub fn mul(&mut self, a: Node, b: Node) -> Node {
        let zero = self.zero();
        self.muladd(a, b, zero)
    }

    pub fn add(&mut self, a: Node, b: Node) -> Node {
        let one = self.one();
        self.muladd(a, one, b)
    }

    pub fn sub(&mut self, a: Node, b: Node) -> Node {
        let minus_one = self.constant(-BabyBear::ONE);
        self.muladd(b, minus_one, a)
    }

    pub fn neg(&mut self, a: Node) -> Node {
        let zero = self.zero();
        self.sub(zero, a)
    }

    pub fn scale(&mut self, a: Node, c: BabyBear) -> Node {
        let c = self.constant(c);
        self.mul(a, c)
    }

    pub fn square(&mut self, a: Node) -> Node {
        self.mul(a, a)
    }

    /// `1 - x - y + 2 x y`, the multilinear `eq` in one variable.
    pub fn eq1(&mut self, x: Node, y: Node) -> Node {
        // (2x - 1) y + (1 - x)
        let one = self.one();
        let two_x = self.scale(x, BabyBear::TWO);
        let slope = self.sub(two_x, one);
        let rest = self.sub(one, x);
        self.muladd(slope, y, rest)
    }

    /// `sum_i items[i] x^i` by Horner's rule.
    pub fn horner(&mut self, items: &[Node], x: Node) -> Node {
        let mut acc = self.zero();
        for &item in items.iter().rev() {
            acc = self.muladd(acc, x, item);
        }
        acc
    }

    /// Sends `(p0, p1, value)` on the output bus.
    pub fn send(&mut self, prefix: [u32; 2], node: Node) {
        self.output(Output { node, prefix, receive: false });
    }

    /// Receives `(p0, p1, value)` from the output bus: another AIR's claim equals the node.
    pub fn receive(&mut self, prefix: [u32; 2], node: Node) {
        self.output(Output { node, prefix, receive: true });
    }

    fn output(&mut self, out: Output) {
        assert!(self.outputs.iter().all(|o| o.node != out.node), "a node is an output at most once");
        self.outputs.push(out);
    }

    /// The program with every product that is used once, by an addition, merged into that
    /// addition: `t = a b` and `c = t + e` become `c = a b + e`. Values, outputs and zero
    /// assertions are those of `self`; only the gates in between go.
    pub fn fused(&self) -> Program {
        let uses = self.fan_out();
        let mut pinned = vec![false; self.gates.len()];
        for o in &self.outputs {
            pinned[o.node] = true;
        }
        for &z in &self.zeros {
            pinned[z] = true;
        }
        let is_one = |n: Node| matches!(self.gates[n], Gate::Const(1));
        let is_zero = |n: Node| matches!(self.gates[n], Gate::Const(0));
        // A product `a b + 0` that only this addition reads.
        let product = |n: Node| match self.gates[n] {
            Gate::MulAdd(a, b, e) if is_zero(e) && uses[n] == 1 && !pinned[n] => Some((a, b)),
            _ => None,
        };
        let mut out = Program::new();
        let mut map: Vec<Node> = Vec::with_capacity(self.gates.len());
        for gate in &self.gates {
            let new = match *gate {
                Gate::MulAdd(a, b, e) if is_one(a) || is_one(b) => {
                    let x = if is_one(a) { b } else { a };
                    match (product(x), product(e)) {
                        (Some((p, q)), _) => out.push(Gate::MulAdd(map[p].min(map[q]), map[p].max(map[q]), map[e])),
                        (None, Some((p, q))) => out.push(Gate::MulAdd(map[p].min(map[q]), map[p].max(map[q]), map[x])),
                        (None, None) => {
                            let (a, b) = (map[a].min(map[b]), map[a].max(map[b]));
                            out.push(Gate::MulAdd(a, b, map[e]))
                        }
                    }
                }
                Gate::MulAdd(a, b, e) => out.push(Gate::MulAdd(map[a].min(map[b]), map[a].max(map[b]), map[e])),
                Gate::Inv(a) => out.push(Gate::Inv(map[a])),
                g => out.push(g),
            };
            map.push(new);
        }
        let mut live = vec![false; out.gates.len()];
        for o in &self.outputs {
            live[map[o.node]] = true;
        }
        for &z in &self.zeros {
            live[map[z]] = true;
        }
        for n in (0..out.gates.len()).rev() {
            if !live[n] {
                continue;
            }
            match out.gates[n] {
                Gate::MulAdd(a, b, e) => {
                    live[a] = true;
                    live[b] = true;
                    live[e] = true;
                }
                Gate::Inv(a) => live[a] = true,
                _ => {}
            }
        }
        let mut compact = Program::new();
        let mut renum = vec![usize::MAX; out.gates.len()];
        for (n, gate) in out.gates.iter().enumerate() {
            if !live[n] {
                continue;
            }
            let g = match *gate {
                Gate::MulAdd(a, b, e) => Gate::MulAdd(renum[a].min(renum[b]), renum[a].max(renum[b]), renum[e]),
                Gate::Inv(a) => Gate::Inv(renum[a]),
                g => g,
            };
            renum[n] = compact.push(g);
        }
        for o in &self.outputs {
            compact.output(Output { node: renum[map[o.node]], ..*o });
        }
        for &z in &self.zeros {
            let z = renum[map[z]];
            if !compact.zeros.contains(&z) {
                compact.zeros.push(z);
            }
        }
        compact
    }

    /// Gates by kind: transcript inputs, constants, products and sums, inverses.
    pub fn kinds(&self) -> [usize; 4] {
        let mut k = [0usize; 4];
        for gate in &self.gates {
            k[match gate {
                Gate::Ext(_) | Gate::Base(_) => 0,
                Gate::Const(_) | Gate::X => 1,
                Gate::MulAdd(..) => 2,
                Gate::Inv(_) => 3,
            }] += 1;
        }
        k
    }

    /// Adds the program's transcript lookups (per base element).
    pub fn add_lookups(&self, lookups: &mut [u32]) {
        for gate in &self.gates {
            match *gate {
                Gate::Ext(t) => lookups[t..t + D].iter_mut().for_each(|x| *x += 1),
                Gate::Base(t) => lookups[t] += 1,
                _ => {}
            }
        }
    }

    /// The value of every node on the transcript.
    pub fn eval(&self, transcript: &[BabyBear]) -> Vec<Ef10> {
        let mut values: Vec<Ef10> = Vec::with_capacity(self.gates.len());
        for gate in &self.gates {
            values.push(match *gate {
                Gate::Ext(t) => ef10::from_coeffs(&core::array::from_fn(|k| transcript[t + k])),
                Gate::Base(t) => Ef10::from(transcript[t]),
                Gate::Const(c) => Ef10::from(BabyBear::from_u32(c)),
                Gate::X => ef10::from_coeffs(&core::array::from_fn(|k| BabyBear::from_bool(k == 1))),
                Gate::MulAdd(a, b, e) => values[a] * values[b] + values[e],
                // Zero has no inverse; the row is then unsatisfied.
                Gate::Inv(a) => values[a].try_inverse().unwrap_or(Ef10::ZERO),
            });
        }
        values
    }

    /// Uses of every node as a gate operand.
    fn fan_out(&self) -> Vec<u32> {
        let mut uses = vec![0u32; self.gates.len()];
        for gate in &self.gates {
            match *gate {
                Gate::MulAdd(a, b, e) => {
                    uses[a] += 1;
                    uses[b] += 1;
                    uses[e] += 1;
                }
                Gate::Inv(a) => uses[a] += 1,
                _ => {}
            }
        }
        uses
    }
}

pub const PG_A: usize = 0;
pub const PG_B: usize = D;
pub const PG_E: usize = 2 * D;
pub const PG_C: usize = 3 * D;
/// Main width of [`ProgramAir`].
pub const PROGRAM_WIDTH: usize = 4 * D;

const P_GATE: usize = 0;
/// Transcript lookups of coefficient 0, of the other coefficients.
const P_T0: usize = 1;
const P_TK: usize = 2;
/// Base input or constant: coefficients 1.. are zero.
const P_SHORT: usize = 3;
const P_IS_CONST: usize = 4;
const P_CONST: usize = 5;
const P_A: usize = 6;
const P_B: usize = 7;
const P_E: usize = 8;
const P_ID: usize = 9;
const P_FAN_OUT: usize = 10;
const P_T: usize = 11;
/// +1 sent, -1 received.
const P_OUT: usize = 12;
const P_OUT_PREFIX: usize = 13;
/// Preprocessed width of [`ProgramAir`].
pub const PROGRAM_PREP_WIDTH: usize = 15;
/// Wide layout only: `c = a^-1`, `c = 0`, `c = X`.
const P_INV: usize = 15;
const P_ZERO: usize = 16;
const P_X: usize = 17;
pub const PROGRAM_PREP_WIDTH_WIDE: usize = 18;

/// One row per gate of a [`Program`].
///
/// Buses: node bus (`(id, value[10])`: the operands received, the result sent with its fan-out);
/// transcript bus (inputs); output bus (`(p0, p1, value[10])`).
pub struct ProgramAir {
    transcript_bus: BusIndex,
    node_bus: BusIndex,
    out_bus: BusIndex,
    wide: bool,
    prep: RowMajorMatrix<BabyBear>,
}

impl ProgramAir {
    pub fn new(transcript_bus: BusIndex, node_bus: BusIndex, out_bus: BusIndex, program: &Program) -> Self {
        let rows = program.gates.len().max(1).next_power_of_two();
        let wide = program.is_wide();
        let w = if wide { PROGRAM_PREP_WIDTH_WIDE } else { PROGRAM_PREP_WIDTH };
        let mut prep = vec![BabyBear::ZERO; rows * w];
        let fan_out = program.fan_out();
        for (i, gate) in program.gates.iter().enumerate() {
            let p = &mut prep[i * w..(i + 1) * w];
            p[P_ID] = BabyBear::from_usize(i);
            p[P_FAN_OUT] = BabyBear::from_u32(fan_out[i]);
            match *gate {
                Gate::Ext(t) => {
                    p[P_T0] = BabyBear::ONE;
                    p[P_TK] = BabyBear::ONE;
                    p[P_T] = BabyBear::from_usize(t);
                }
                Gate::Base(t) => {
                    p[P_T0] = BabyBear::ONE;
                    p[P_SHORT] = BabyBear::ONE;
                    p[P_T] = BabyBear::from_usize(t);
                }
                Gate::Const(c) => {
                    p[P_SHORT] = BabyBear::ONE;
                    p[P_IS_CONST] = BabyBear::ONE;
                    p[P_CONST] = BabyBear::from_u32(c);
                }
                Gate::MulAdd(a, b, e) => {
                    p[P_GATE] = BabyBear::ONE;
                    p[P_A] = BabyBear::from_usize(a);
                    p[P_B] = BabyBear::from_usize(b);
                    p[P_E] = BabyBear::from_usize(e);
                }
                Gate::X => p[P_X] = BabyBear::ONE,
                Gate::Inv(a) => {
                    p[P_INV] = BabyBear::ONE;
                    p[P_A] = BabyBear::from_usize(a);
                }
            }
        }
        for &z in &program.zeros {
            prep[z * w + P_ZERO] = BabyBear::ONE;
        }
        for out in &program.outputs {
            let p = &mut prep[out.node * w..(out.node + 1) * w];
            p[P_OUT] = if out.receive { -BabyBear::ONE } else { BabyBear::ONE };
            p[P_OUT_PREFIX] = BabyBear::from_u32(out.prefix[0]);
            p[P_OUT_PREFIX + 1] = BabyBear::from_u32(out.prefix[1]);
        }
        Self { transcript_bus, node_bus, out_bus, wide, prep: RowMajorMatrix::new(prep, w) }
    }

    /// The gates `gates` in an AIR of their own (see [`crate::split_point`]): a gate is one row
    /// and meets its operands on the node bus, so any part of the program is a table. Its main
    /// trace is [`crate::rows_part`] of the program's.
    pub fn part(mut self, gates: core::ops::Range<usize>) -> Self {
        self.prep = crate::rows_part(&self.prep, gates);
        self
    }
}

impl BaseAirWithPublicValues<BabyBear> for ProgramAir {}
impl PartitionedBaseAir<BabyBear> for ProgramAir {}
impl BaseAir<BabyBear> for ProgramAir {
    fn width(&self) -> usize {
        PROGRAM_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for ProgramAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let lr = main.row_slice(0).unwrap();
        let local: &[AB::Var] = &lr;
        let at = |col: usize| -> Ext<AB::Expr> { ef10::read(local, col) };
        let (a, b, e, c) = (at(PG_A), at(PG_B), at(PG_E), at(PG_C));

        ef10::assert_eq_when(builder, &p[P_GATE], &c, &ef10::add(&ef10::mul(&a, &b), &e));
        builder.assert_zero(p[P_IS_CONST].clone() * (c[0].clone() - p[P_CONST].clone()));
        for k in 1..D {
            builder.assert_zero(p[P_SHORT].clone() * c[k].clone());
        }

        let mut a_uses = p[P_GATE].clone();
        if self.wide {
            ef10::assert_eq_when(builder, &p[P_INV], &ef10::mul(&a, &c), &ef10::one());
            for k in 0..D {
                builder.assert_zero(p[P_ZERO].clone() * c[k].clone());
                let x_k = AB::Expr::from_bool(k == 1);
                builder.assert_zero(p[P_X].clone() * (c[k].clone() - x_k));
            }
            a_uses += p[P_INV].clone();
        }

        let message = |id: &AB::Expr, x: &Ext<AB::Expr>| -> Vec<AB::Expr> { core::iter::once(id.clone()).chain(x.iter().cloned()).collect() };
        builder.push_interaction(self.node_bus, message(&p[P_A], &a), -a_uses, 1);
        builder.push_interaction(self.node_bus, message(&p[P_B], &b), -p[P_GATE].clone(), 1);
        builder.push_interaction(self.node_bus, message(&p[P_E], &e), -p[P_GATE].clone(), 1);
        builder.push_interaction(self.node_bus, message(&p[P_ID], &c), p[P_FAN_OUT].clone(), 1);
        for k in 0..D {
            let count = if k == 0 { p[P_T0].clone() } else { p[P_TK].clone() };
            builder.push_interaction(self.transcript_bus, [p[P_T].clone() + AB::Expr::from_usize(k), c[k].clone()], count, 1);
        }
        let mut out = vec![p[P_OUT_PREFIX].clone(), p[P_OUT_PREFIX + 1].clone()];
        out.extend(c.iter().cloned());
        builder.push_interaction(self.out_bus, out, p[P_OUT].clone(), 1);
    }
}

/// Main trace of [`ProgramAir`] and the value of every node.
pub fn program_trace(program: &Program, transcript: &[BabyBear]) -> (RowMajorMatrix<BabyBear>, Vec<Ef10>) {
    let values = program.eval(transcript);
    let rows = program.gates.len().max(1).next_power_of_two();
    let mut trace = vec![BabyBear::ZERO; rows * PROGRAM_WIDTH];
    for (i, gate) in program.gates.iter().enumerate() {
        let row = &mut trace[i * PROGRAM_WIDTH..(i + 1) * PROGRAM_WIDTH];
        match *gate {
            Gate::MulAdd(a, b, e) => {
                row[PG_A..PG_A + D].copy_from_slice(&coeffs(values[a]));
                row[PG_B..PG_B + D].copy_from_slice(&coeffs(values[b]));
                row[PG_E..PG_E + D].copy_from_slice(&coeffs(values[e]));
            }
            Gate::Inv(a) => row[PG_A..PG_A + D].copy_from_slice(&coeffs(values[a])),
            _ => {}
        }
        row[PG_C..PG_C + D].copy_from_slice(&coeffs(values[i]));
    }
    (RowMajorMatrix::new(trace, PROGRAM_WIDTH), values)
}
