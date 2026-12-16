//! z0 fork: the Keccak GKR inside a proof (feature `keccak-gkr` puts the links in the keys).
//!
//! The rows of the linked AIRs (the vk's `keccak` list, in that order, absent AIRs skipped) are
//! the instances of one Keccak GKR: instance `j` is row `j - offset` of the linked trace that
//! covers it; the instances after the last linked row are zero states. The input and output bits
//! of every instance are linear-only columns of the common-main commitment, among the ZK columns:
//! never opened one by one, and with the same reserved random rows as the trace columns. They
//! enter the proof only through linear claims, which the stacked reduction proves with the mask
//! functionals:
//!
//! * the GKR's claims on the input and the output bits, less the offsets of their masks;
//! * per linked trace, `sum_i gamma^(200 t + i) pre_i(r) + gamma^(200 t + 100 + i) post_i(r)` at
//!   the batch point `r` against the trace's opened limbs, less their blinding offsets.
//!
//! The GKR runs at the start of the stacked reduction: after every commitment (the bits and the
//! mask vector are in the common main) and after the column openings.

use p3_field::{ExtensionField, Field, PrimeField64, TwoAdicField};
use serde::{Deserialize, Serialize};

use super::keccak_gkr::{KeccakIoClaims, MAX_LOG_INSTANCES, STATE_VARS};
use crate::{poly_common::eval_eq_uni, prover::poly::evals_eq_hypercube};

pub const STATE_BITS: usize = 1600;
/// Input bits, then output bits, of one instance.
pub const IO_BITS: usize = 2 * STATE_BITS;
/// 16-bit limbs of a state: limb `i` holds bits `16 i .. 16 i + 16`.
pub const LIMBS: usize = 100;

/// One linked AIR: limb `i` of the input and of the output state of a row, each as
/// `sum coef * column` over common-main columns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeccakLink {
    pub air: usize,
    pub pre: Vec<Vec<(u32, u32)>>,
    pub post: Vec<Vec<(u32, u32)>>,
}

impl KeccakLink {
    pub fn is_well_formed(&self, width: usize) -> bool {
        let ok = |l: &Vec<Vec<(u32, u32)>>| {
            l.len() == LIMBS && l.iter().all(|t| !t.is_empty() && t.iter().all(|&(c, _)| (c as usize) < width))
        };
        ok(&self.pre) && ok(&self.post)
    }

    fn columns(&self) -> Vec<usize> {
        let mut c: Vec<usize> = self.pre.iter().chain(&self.post).flatten().map(|&(c, _)| c as usize).collect();
        c.sort_unstable();
        c.dedup();
        c
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedTrace {
    /// Index in the sorted proof order.
    pub trace: usize,
    pub log_height: usize,
    /// First instance.
    pub offset: usize,
    pub link: KeccakLink,
}

/// Public shape of the Keccak part of a proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeccakLayout {
    pub log_instances: usize,
    pub traces: Vec<LinkedTrace>,
    /// Bit columns per stacked column (0: the shape is refused).
    pub per_col: usize,
    /// Stacked columns of bits.
    pub cols: usize,
    /// Elements of the GKR's segment of the mask vector.
    pub mask_len: usize,
}

impl KeccakLayout {
    /// `present`: `(air, log_height)` of the present traces in sorted proof order. `None` when no
    /// linked AIR is present.
    pub fn new(
        links: &[KeccakLink],
        present: &[(usize, usize)],
        l_skip: usize,
        stacked_height: usize,
        reserve_rows: usize,
    ) -> Option<Self> {
        let mut traces = Vec::new();
        let mut total = 0usize;
        let mut ok = true;
        for link in links {
            if let Some(t) = present.iter().position(|&(air, _)| air == link.air) {
                let lh = present[t].1;
                ok &= lh >= l_skip && lh <= MAX_LOG_INSTANCES;
                traces.push(LinkedTrace { trace: t, log_height: lh, offset: total, link: link.clone() });
                total += 1usize << lh.min(MAX_LOG_INSTANCES);
            }
        }
        if traces.is_empty() {
            return None;
        }
        let log_instances = (total.next_power_of_two().trailing_zeros() as usize).max(l_skip);
        ok &= log_instances <= MAX_LOG_INSTANCES;
        let room = stacked_height.saturating_sub(reserve_rows.max(1 << l_skip));
        let per_col = if ok { (room >> log_instances.min(MAX_LOG_INSTANCES)).min(IO_BITS) } else { 0 };
        let cols = if per_col == 0 { 0 } else { IO_BITS.div_ceil(per_col) };
        let mask_len = if per_col == 0 {
            0
        } else {
            super::keccak_gkr::KeccakGkrLayout::new(&super::keccak_gkr::keccak_circuit(), log_instances).len
        };
        Some(Self { log_instances, traces, per_col, cols, mask_len })
    }

    pub fn is_valid(&self) -> bool {
        self.per_col > 0
    }

    pub fn instances(&self) -> usize {
        1 << self.log_instances
    }

    /// Linked rows, in instance order; the instances after them are zero states.
    pub fn linked_rows(&self) -> usize {
        self.traces.iter().map(|t| 1usize << t.log_height).sum()
    }

    /// `(stacked bit column, row)` of bit `k` of instance `j`.
    pub fn cell(&self, k: usize, j: usize) -> (usize, usize) {
        (k / self.per_col, ((k % self.per_col) << self.log_instances) | j)
    }

    /// Input states of the linked rows from their limb columns (`read(trace, columns)` returns
    /// those columns of a trace).
    pub fn input_states<F: PrimeField64>(&self, read: impl Fn(usize, &[usize]) -> Vec<Vec<F>>) -> Vec<[u64; 25]> {
        let mut states = Vec::with_capacity(self.linked_rows());
        for t in &self.traces {
            let cols = t.link.columns();
            let vals = read(t.trace, &cols);
            let at = |c: u32| cols.binary_search(&(c as usize)).unwrap();
            for row in 0..1usize << t.log_height {
                let mut s = [0u64; 25];
                for (i, terms) in t.link.pre.iter().enumerate() {
                    let v: F = terms.iter().map(|&(c, a)| vals[at(c)][row] * F::from_u32(a)).sum();
                    let v = v.as_canonical_u64();
                    assert!(v < 1 << 16, "Keccak input limb out of range");
                    s[i / 4] |= v << (16 * (i % 4));
                }
                states.push(s);
            }
        }
        states
    }
}

/// Weights of the rows of a trace of height `2^log_height >= 2^l_skip` in its column openings at
/// the batch point `r`: `t(r) = sum_x w[x] t[x]`.
pub fn row_weights<F: TwoAdicField, EF: ExtensionField<F>>(l_skip: usize, log_height: usize, r: &[EF]) -> Vec<EF> {
    let omega = F::two_adic_generator(l_skip);
    let lz: Vec<EF> = omega.powers().take(1 << l_skip).map(|z| eval_eq_uni(l_skip, EF::from(z), r[0])).collect();
    let eh = evals_eq_hypercube(&r[1..1 + log_height - l_skip]);
    let mut w = Vec::with_capacity(1 << log_height);
    for e in eh {
        w.extend(lz.iter().map(|&l| l * e));
    }
    w
}

/// A linear claim on the bit columns and the mask vector:
/// `sum_{k, j} pos[k] inst[j] bit(k, j) + sum mask w m_i + sum blind c Z_D(r_0) B_i(r_0) = value`.
#[derive(Clone, Debug)]
pub struct BitClaim<EF> {
    pub pos: Vec<EF>,
    pub inst: Vec<EF>,
    pub mask: Vec<(usize, EF)>,
    pub blind: Vec<(usize, EF)>,
    pub value: EF,
}

/// The GKR's claims on the committed bits, with its mask segment at `seg`: the sign tables are
/// `1 - 2 bit` (and 1 on the unused lanes), so `sign_mle(point) = 1 - 2 B(point)`.
pub fn io_claims<EF: Field>(io: &KeccakIoClaims<EF>, seg: usize) -> Vec<BitClaim<EF>> {
    [(&io.input, 0usize), (&io.output, STATE_BITS)]
        .into_iter()
        .map(|(c, at)| {
            let eqp = evals_eq_hypercube(&c.point[..STATE_VARS]);
            let mut pos = EF::zero_vec(IO_BITS);
            for k in 0..STATE_BITS {
                pos[at + k] = eqp[k].double();
            }
            BitClaim {
                pos,
                inst: evals_eq_hypercube(&c.point[STATE_VARS..]),
                mask: vec![(seg + c.offset.0, -c.offset.1)],
                blind: vec![],
                value: EF::ONE - c.value,
            }
        })
        .collect()
}

/// The limb claims of the linked traces at the batch point `r`. `blinder(trace, column)` is the
/// mask cell of that column's opening blinder; `openings(trace)` the opened (blinded) common-main
/// columns of a trace, for the verifier (the prover passes `None` and the values stay zero).
pub fn link_claims<F: TwoAdicField, EF: ExtensionField<F>>(
    layout: &KeccakLayout,
    l_skip: usize,
    r: &[EF],
    gamma: EF,
    blinder: impl Fn(usize, usize) -> usize,
    openings: Option<&dyn Fn(usize) -> Vec<EF>>,
) -> Vec<BitClaim<EF>> {
    let n = layout.instances();
    let two = EF::TWO;
    layout
        .traces
        .iter()
        .enumerate()
        .map(|(t, lt)| {
            let g0 = gamma.exp_u64(2 * LIMBS as u64 * t as u64);
            let pows: Vec<EF> = gamma.powers().take(2 * LIMBS).map(|p| p * g0).collect();
            let mut pos = EF::zero_vec(IO_BITS);
            for i in 0..LIMBS {
                let (mut a, mut b) = (pows[i], pows[LIMBS + i]);
                for bit in 0..16 {
                    pos[16 * i + bit] = a;
                    pos[STATE_BITS + 16 * i + bit] = b;
                    a *= two;
                    b *= two;
                }
            }
            let mut inst = EF::zero_vec(n);
            let w = row_weights::<F, EF>(l_skip, lt.log_height, r);
            inst[lt.offset..lt.offset + w.len()].copy_from_slice(&w);
            let open = openings.map(|f| f(lt.trace));
            let mut blind = Vec::new();
            let mut value = EF::ZERO;
            for (i, terms) in lt.link.pre.iter().chain(&lt.link.post).enumerate() {
                for &(c, a) in terms {
                    let coef = pows[i] * F::from_u32(a);
                    blind.push((blinder(lt.trace, c as usize), coef));
                    if let Some(o) = &open {
                        value += coef * o[c as usize];
                    }
                }
            }
            BitClaim { pos, inst, mask: vec![], blind, value }
        })
        .collect()
}
