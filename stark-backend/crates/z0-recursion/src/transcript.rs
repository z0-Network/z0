//! The Fiat-Shamir transcript AIR (M5 step 1, plan 13.14): the in-circuit counterpart of the inner
//! configuration's `P24DuplexSponge` (duplex sponge in overwrite mode over Poseidon2-BabyBear-24,
//! rate 8).
//!
//! The verifier circuit is built for one proof shape, so the sequence of transcript operations
//! (which positions are observed, which are sampled) is fixed and lives in the preprocessed trace.
//! One row is one permutation of the sponge:
//!
//! * its input is the previous row's output with rate positions `0 .. n_abs` overwritten by the
//!   values observed since the previous permutation (the first row starts from the zero state);
//! * the values sampled after it are its output elements `7, 6, ..` (the native sponge squeezes
//!   from the top of the rate).
//!
//! Every transcript value is offered on a lookup bus as `(position, value)`, where `position` is
//! its index in the native transcript log. The AIRs that use a challenge or own an observed value
//! look it up; the number of lookups per position is part of the circuit and preprocessed.
//!
//! Main: Poseidon2 columns, then `block[8]` (the observed values of the row).
//! Preprocessed: `m[8]` (rate position absorbed), `ka[8]`, `ks[8]` (lookups of absorbed position
//! `i`, of sample `j`), `t_abs`, `t_smp` (transcript index of the row's first observed / sampled
//! value).

use std::borrow::Borrow;

use openvm_stark_backend::{
    air_builders::sub::SubAirBuilder,
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    p3_symmetric::Permutation,
    PartitionedBaseAir,
};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear, GenericPoseidon2LinearLayersBabyBear};
use p3_poseidon2_air::{generate_trace_rows, Poseidon2Air};

use crate::poseidon2_24::{constants, output, P24Cols, P24Sub, BLOCK, P24_COLS, RATE, SBOX_REGISTERS, SPONGE_WIDTH, WIDTH};

const P_MASK: usize = 0;
const P_KA: usize = RATE;
const P_KS: usize = 2 * RATE;
const P_T_ABS: usize = 3 * RATE;
const P_T_SMP: usize = 3 * RATE + 1;
/// Preprocessed width of the transcript AIR.
pub const TRANSCRIPT_PREP_WIDTH: usize = 3 * RATE + 2;
/// Main width of the transcript AIR.
pub const TRANSCRIPT_WIDTH: usize = SPONGE_WIDTH;

/// One permutation of the duplex sponge: `n_abs` values observed before it (transcript indices
/// `t_abs ..`), `n_smp` values sampled after it (indices `t_smp ..`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TranscriptRow {
    pub n_abs: usize,
    pub n_smp: usize,
    pub t_abs: usize,
    pub t_smp: usize,
}

/// The permutations the native duplex sponge performs for a sequence of operations
/// (`true` = sample), in order. Observed values still pending at the end get a final permutation,
/// so that every position of the log belongs to a row.
pub fn transcript_rows(is_sample: &[bool]) -> Vec<TranscriptRow> {
    let mut rows: Vec<TranscriptRow> = Vec::new();
    let mut pending = TranscriptRow::default();
    let (mut absorb_idx, mut sample_idx) = (0usize, 0usize);
    for (t, &sample) in is_sample.iter().enumerate() {
        if !sample {
            if pending.n_abs == 0 {
                pending.t_abs = t;
            }
            pending.n_abs += 1;
            absorb_idx += 1;
            if absorb_idx == RATE {
                rows.push(core::mem::take(&mut pending));
                absorb_idx = 0;
                sample_idx = RATE;
            }
        } else {
            if absorb_idx != 0 || sample_idx == 0 {
                rows.push(core::mem::take(&mut pending));
                absorb_idx = 0;
                sample_idx = RATE;
            }
            sample_idx -= 1;
            let last = rows.last_mut().expect("a sample follows a permutation");
            if last.n_smp == 0 {
                last.t_smp = t;
            }
            last.n_smp += 1;
        }
    }
    if pending.n_abs > 0 {
        rows.push(pending);
    }
    rows
}

/// Extra preprocessed columns of a transcript AIR cut in two: `send` (last row of the first
/// part), `recv` (first row of the second part), and on the send row the absorb mask of the
/// row after the cut.
const P_SEND: usize = TRANSCRIPT_PREP_WIDTH;
const P_RECV: usize = TRANSCRIPT_PREP_WIDTH + 1;
const P_NEXT_MASK: usize = TRANSCRIPT_PREP_WIDTH + 2;
const CHAIN_PREP_WIDTH: usize = TRANSCRIPT_PREP_WIDTH + 2 + RATE;

/// Where to cut a transcript of `perms` permutations: `(cut, rows of the second part)` when two
/// tables hold fewer rows than one (the table is at most three quarters full).
pub fn transcript_split(perms: usize) -> Option<(usize, usize)> {
    let full = perms.max(1).next_power_of_two();
    (perms >= 8 && 4 * perms <= 3 * full).then(|| (full / 2, (perms - full / 2).next_power_of_two().max(4)))
}

/// The transcript AIR for a fixed operation sequence, or one part of it.
pub struct TranscriptAir {
    perm: P24Sub,
    bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
    /// For a part: the bus that carries the sponge state across the cut, and whether this is
    /// the second part.
    chain: Option<(BusIndex, bool)>,
}

impl TranscriptAir {
    /// * `is_sample[t]`: operation `t` of the native transcript log is a sample.
    /// * `lookups[t]`: how many times other AIRs look position `t` up on `bus`.
    /// * `2^log_rows` rows, at least the number of permutations.
    pub fn new(bus: BusIndex, is_sample: &[bool], lookups: &[u32], log_rows: usize) -> Self {
        assert_eq!(is_sample.len(), lookups.len());
        let rows = 1usize << log_rows;
        let shape = transcript_rows(is_sample);
        assert!(shape.len() <= rows, "transcript AIR: more permutations than rows");
        let mut prep = vec![BabyBear::ZERO; rows * TRANSCRIPT_PREP_WIDTH];
        for (r, row) in shape.iter().enumerate() {
            let p = &mut prep[r * TRANSCRIPT_PREP_WIDTH..(r + 1) * TRANSCRIPT_PREP_WIDTH];
            for i in 0..row.n_abs {
                p[P_MASK + i] = BabyBear::ONE;
                p[P_KA + i] = BabyBear::from_u32(lookups[row.t_abs + i]);
            }
            for j in 0..row.n_smp {
                p[P_KS + j] = BabyBear::from_u32(lookups[row.t_smp + j]);
            }
            p[P_T_ABS] = BabyBear::from_usize(row.t_abs);
            p[P_T_SMP] = BabyBear::from_usize(row.t_smp);
        }
        Self {
            perm: P24Sub(Poseidon2Air::new(constants())),
            bus,
            prep: RowMajorMatrix::new(prep, TRANSCRIPT_PREP_WIDTH),
            chain: None,
        }
    }

    /// The table cut after row `cut` (the first part's height) into two AIRs, the second of
    /// `tail_rows` rows. The first part sends the sponge state after its last permutation on
    /// `chain_bus`; the second receives it as the input of its first permutation, positions it
    /// absorbs there overwritten.
    pub fn split(self, chain_bus: BusIndex, cut: usize, tail_rows: usize) -> (Self, Self) {
        let w = TRANSCRIPT_PREP_WIDTH;
        assert!(cut + tail_rows <= self.prep.height(), "transcript split past the table");
        let part = |rows: core::ops::Range<usize>, tail: bool| {
            let mut prep = vec![BabyBear::ZERO; rows.len() * CHAIN_PREP_WIDTH];
            for (i, r) in rows.clone().enumerate() {
                prep[i * CHAIN_PREP_WIDTH..i * CHAIN_PREP_WIDTH + w].copy_from_slice(&self.prep.values[r * w..(r + 1) * w]);
            }
            if tail {
                prep[P_RECV] = BabyBear::ONE;
            } else {
                let last = (rows.len() - 1) * CHAIN_PREP_WIDTH;
                prep[last + P_SEND] = BabyBear::ONE;
                for i in 0..RATE {
                    prep[last + P_NEXT_MASK + i] = self.prep.values[cut * w + P_MASK + i];
                }
            }
            Self {
                perm: P24Sub(Poseidon2Air::new(constants())),
                bus: self.bus,
                prep: RowMajorMatrix::new(prep, CHAIN_PREP_WIDTH),
                chain: Some((chain_bus, tail)),
            }
        };
        (part(0..cut, false), part(cut..cut + tail_rows, true))
    }
}

impl BaseAirWithPublicValues<BabyBear> for TranscriptAir {}
impl PartitionedBaseAir<BabyBear> for TranscriptAir {}
impl BaseAir<BabyBear> for TranscriptAir {
    fn width(&self) -> usize {
        TRANSCRIPT_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for TranscriptAir {
    fn eval(&self, builder: &mut AB) {
        {
            let mut sub = SubAirBuilder::<AB, P24Sub, AB::Var>::new(builder, 0..P24_COLS);
            self.perm.eval(&mut sub);
        }
        let prep = builder.preprocessed();
        let (pl, pn) = (prep.row_slice(0).unwrap(), prep.row_slice(1).unwrap());
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let pn: Vec<AB::Expr> = pn.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let lc: &P24Cols<AB::Var> = local[..P24_COLS].borrow();
        let nc: &P24Cols<AB::Var> = next[..P24_COLS].borrow();

        // First permutation: the observed values over the zero state.
        if !matches!(self.chain, Some((_, true))) {
            for i in 0..WIDTH {
                let expected: AB::Expr =
                    if i < RATE { p[P_MASK + i].clone() * local[BLOCK + i].into() } else { AB::Expr::ZERO };
                builder.when_first_row().assert_zero(lc.inputs[i].into() - expected);
            }
        }
        // Across a cut: the state after the first part's last permutation is the input of the
        // second part's first one, except where that absorbs.
        match self.chain {
            Some((chain_bus, false)) => {
                let msg: Vec<AB::Expr> = (0..WIDTH)
                    .map(|i| {
                        let out: AB::Expr = output(lc, i).into();
                        if i < RATE { (AB::Expr::ONE - p[P_NEXT_MASK + i].clone()) * out } else { out }
                    })
                    .collect();
                builder.push_interaction(chain_bus, msg, p[P_SEND].clone(), 1);
            }
            Some((chain_bus, true)) => {
                let recv = p[P_RECV].clone();
                let mut msg: Vec<AB::Expr> = Vec::with_capacity(WIDTH);
                for i in 0..WIDTH {
                    let input: AB::Expr = lc.inputs[i].into();
                    if i < RATE {
                        let m = p[P_MASK + i].clone();
                        builder.assert_zero(recv.clone() * m.clone() * (input.clone() - local[BLOCK + i].into()));
                        msg.push((AB::Expr::ONE - m) * input);
                    } else {
                        msg.push(input);
                    }
                }
                builder.push_interaction(chain_bus, msg, -recv, 1);
            }
            None => {}
        }
        // Every later permutation: the previous output, observed positions overwritten.
        for i in 0..WIDTH {
            let carried: AB::Expr = output(lc, i).into();
            let expected: AB::Expr = if i < RATE {
                let m = pn[P_MASK + i].clone();
                m.clone() * next[BLOCK + i].into() + (AB::Expr::ONE - m) * carried
            } else {
                carried
            };
            builder.when_transition().assert_zero(nc.inputs[i].into() - expected);
        }
        // The lookup table of transcript values.
        for i in 0..RATE {
            let t = p[P_T_ABS].clone() + AB::Expr::from_usize(i);
            let value: AB::Expr = local[BLOCK + i].into();
            builder.push_interaction(self.bus, [t, value], -p[P_KA + i].clone(), 0);
        }
        for j in 0..RATE {
            let t = p[P_T_SMP].clone() + AB::Expr::from_usize(j);
            let value: AB::Expr = output(lc, RATE - 1 - j).into();
            builder.push_interaction(self.bus, [t, value], -p[P_KS + j].clone(), 0);
        }
    }
}

/// Main trace of the transcript AIR for a native transcript log (`values[t]` observed or sampled
/// at position `t`), and the sponge state after every permutation of the log.
///
/// Panics if a sampled value of the log is not what the sponge produces.
pub fn transcript_trace(
    is_sample: &[bool],
    values: &[BabyBear],
    log_rows: usize,
) -> (RowMajorMatrix<BabyBear>, Vec<[BabyBear; WIDTH]>) {
    assert_eq!(is_sample.len(), values.len());
    let rows = 1usize << log_rows;
    let shape = transcript_rows(is_sample);
    assert!(shape.len() <= rows, "transcript trace: more permutations than rows");
    let perm = default_babybear_poseidon2_24();
    let mut state = [BabyBear::ZERO; WIDTH];
    let mut inputs: Vec<[BabyBear; WIDTH]> = Vec::with_capacity(rows);
    let mut blocks: Vec<[BabyBear; RATE]> = Vec::with_capacity(rows);
    let mut states = Vec::with_capacity(shape.len());
    for row in &shape {
        let mut block = [BabyBear::ZERO; RATE];
        for i in 0..row.n_abs {
            block[i] = values[row.t_abs + i];
            state[i] = block[i];
        }
        inputs.push(state);
        blocks.push(block);
        perm.permute_mut(&mut state);
        for j in 0..row.n_smp {
            assert_eq!(values[row.t_smp + j], state[RATE - 1 - j], "transcript log: wrong sample at {}", row.t_smp + j);
        }
        states.push(state);
    }
    // Padding: the sponge keeps permuting, nothing observed or sampled.
    while inputs.len() < rows {
        inputs.push(state);
        blocks.push([BabyBear::ZERO; RATE]);
        perm.permute_mut(&mut state);
    }
    let p24 = generate_trace_rows::<BabyBear, GenericPoseidon2LinearLayersBabyBear, WIDTH, 7, SBOX_REGISTERS, 4, 21>(
        inputs,
        &constants(),
        0,
    );
    let mut out = Vec::with_capacity(rows * TRANSCRIPT_WIDTH);
    for (r, block) in blocks.iter().enumerate() {
        out.extend_from_slice(&p24.row_slice(r).unwrap());
        out.extend_from_slice(block);
    }
    (RowMajorMatrix::new(out, TRANSCRIPT_WIDTH), states)
}
