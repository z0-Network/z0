//! AES-256-GCM AIRs (the computation of [`crate::aes::gcm_encrypt`]):
//!
//! | AIR | rows (one envelope) | role |
//! |---|---|---|
//! | [`SboxAir`] | 256 | table `(x, S(x), xtime(S(x)))` with multiplicities |
//! | OpenVM `BitwiseOperationLookupAir<8>` | 65,536 | byte XOR table |
//! | [`KeyExpAir`] | 60 | AES-256 key schedule; words on the KW lookup bus |
//! | [`AesRoundAir`] | 29 x 15 | per block: AddRoundKey, 13 full rounds, final round; AESIN/AESOUT |
//! | [`GcmCtrAir`] | 29 | AES inputs (H = E(0), J0, counter blocks) and `C = P xor E(ctr)` -> BYTE |
//! | [`GhashAir`] | 140 | `X = (X xor B)*H` in GF(2^128) (GCM bit order), tag = E(J0) xor GHASH -> BYTE |
//!
//! Bytes of the plaintext, the AAD, the nonce and the key come from the BYTE bus (program
//! objects); the ciphertext || tag is an external object the program compares with the public
//! envelope.

use std::{collections::HashMap, sync::Arc};

use openvm_circuit_primitives::{
    bitwise_op_lookup::{BitwiseOperationLookupAir, BitwiseOperationLookupBus, BitwiseOperationLookupChip},
    var_range::VariableRangeCheckerChip,
};
use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus, PermutationCheckBus},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    AirRef, PartitionedBaseAir,
};

use crate::{
    aes::{counter_block, encrypt_trace, ghash_blocks, gf_mul, key_expansion, round_key, sbox_table, shift_src, xtime, RCON},
    bus::BYTE_BUS,
    bytes::Prep,
    ntt::range_bus,
    program::{ObjId, Program, Seg},
    F, SC,
};

pub const XOR_BUS: u16 = 10;
pub const SBOX_BUS: u16 = 11;
pub const KW_BUS: u16 = 12;
pub const AESIN_BUS: u16 = 13;
pub const AESOUT_BUS: u16 = 14;

fn xor_bus() -> BitwiseOperationLookupBus {
    BitwiseOperationLookupBus::new(XOR_BUS)
}
fn rows_of<AB: AirBuilder>(m: &impl Matrix<AB::Var>, r: usize) -> Vec<AB::Expr> {
    m.row_slice(r).unwrap().iter().map(|x| x.clone().into()).collect()
}
fn xor_lookup<AB: InteractionBuilder>(b: &mut AB, x: AB::Expr, y: AB::Expr, z: AB::Expr, count: AB::Expr) {
    xor_bus().send_xor(x, y, z).eval(b, count);
}

macro_rules! base_air {
    ($t:ty, $w:expr) => {
        impl<FF: Field> BaseAirWithPublicValues<FF> for $t {}
        impl<FF: Field> PartitionedBaseAir<FF> for $t {}
        impl<FF: Field> BaseAir<FF> for $t {
            fn width(&self) -> usize {
                $w
            }
            fn preprocessed_trace(&self) -> Option<RowMajorMatrix<FF>> {
                Some(self.prep.matrix())
            }
        }
    };
}

// ------------------------------------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct SboxAir {
    pub prep: Prep,
}
base_air!(SboxAir, 1);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for SboxAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        LookupBus::new(SBOX_BUS).add_key_with_lookups(builder, [p[0].clone(), p[1].clone(), p[2].clone()], m[0].clone());
    }
}

pub fn sbox_prep() -> Prep {
    let sb = sbox_table();
    let mut prep = Prep::new(3);
    for x in 0..256 {
        prep.push(&[x as u32, sb[x] as u32, xtime(sb[x]) as u32]);
    }
    prep
}

// ------------------------------------------------------------------------------------------
// Key expansion. Preprocessed `[real, kid, i, is_key, k1, k2, k3, rcon, key_obj, key_off]`.
// Main `[w4, prev4, back4, xin4, sub4, sub2_4, t0x, temp4, mult4]`.
const KE_W: usize = 0;
const KE_PREV: usize = 4;
const KE_BACK: usize = 8;
const KE_XIN: usize = 12;
const KE_SUB: usize = 16;
const KE_SUB2: usize = 20;
const KE_T0X: usize = 24;
const KE_TEMP: usize = 25;
const KE_MULT: usize = 29;
pub const KE_WIDTH: usize = 33;

#[derive(Clone, Debug)]
pub struct KeyExpAir {
    pub prep: Prep,
}
base_air!(KeyExpAir, KE_WIDTH);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for KeyExpAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, kid, i, is_key, k1, k2, k3, rcon) =
            (p[0].clone(), p[1].clone(), p[2].clone(), p[3].clone(), p[4].clone(), p[5].clone(), p[6].clone(), p[7].clone());
        let derived = real.clone() - is_key.clone();
        let kw = LookupBus::new(KW_BUS);
        let bb = LookupBus::new(BYTE_BUS);
        for b in 0..4 {
            bb.lookup_key(builder, [p[8].clone(), p[9].clone() + c(b as u64), m[KE_W + b].clone()], is_key.clone());
            kw.lookup_key(builder, [kid.clone(), i.clone() - one.clone(), c(b as u64), m[KE_PREV + b].clone()], derived.clone());
            kw.lookup_key(builder, [kid.clone(), i.clone() - c(8), c(b as u64), m[KE_BACK + b].clone()], derived.clone());
            builder.assert_eq(
                m[KE_XIN + b].clone(),
                k1.clone() * m[KE_PREV + (b + 1) % 4].clone() + k2.clone() * m[KE_PREV + b].clone(),
            );
            LookupBus::new(SBOX_BUS).lookup_key(
                builder,
                [m[KE_XIN + b].clone(), m[KE_SUB + b].clone(), m[KE_SUB2 + b].clone()],
                k1.clone() + k2.clone(),
            );
            let expected = if b == 0 {
                k1.clone() * m[KE_T0X].clone() + k2.clone() * m[KE_SUB].clone() + k3.clone() * m[KE_PREV].clone()
            } else {
                (k1.clone() + k2.clone()) * m[KE_SUB + b].clone() + k3.clone() * m[KE_PREV + b].clone()
            };
            builder.assert_eq(m[KE_TEMP + b].clone(), expected);
            xor_lookup(builder, m[KE_BACK + b].clone(), m[KE_TEMP + b].clone(), m[KE_W + b].clone(), derived.clone());
            kw.add_key_with_lookups(builder, [kid.clone(), i.clone(), c(b as u64), m[KE_W + b].clone()], m[KE_MULT + b].clone());
        }
        xor_lookup(builder, m[KE_SUB].clone(), rcon, m[KE_T0X].clone(), k1);
    }
}

// ------------------------------------------------------------------------------------------
// AES rounds. Preprocessed `[real, kid, blk, r, is_r0, is_mid, is_last, cont, sbx]`.
// Main: in, s, s2, x1, x2, x3, mc, pre, rk, after (16 each).
const AR_IN: usize = 0;
const AR_S: usize = 16;
const AR_S2: usize = 32;
const AR_X1: usize = 48;
const AR_X2: usize = 64;
const AR_X3: usize = 80;
const AR_MC: usize = 96;
const AR_PRE: usize = 112;
const AR_RK: usize = 128;
const AR_AFTER: usize = 144;
pub const AR_WIDTH: usize = 160;

#[derive(Clone, Debug)]
pub struct AesRoundAir {
    pub prep: Prep,
}
base_air!(AesRoundAir, AR_WIDTH);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for AesRoundAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let main = builder.main();
        let m = rows_of::<AB>(&main, 0);
        let n = rows_of::<AB>(&main, 1);
        let c = |v: u64| AB::Expr::from_u64(v);
        let (real, kid, blk, r, r0, mid, last, cont, sbx) =
            (p[0].clone(), p[1].clone(), p[2].clone(), p[3].clone(), p[4].clone(), p[5].clone(), p[6].clone(), p[7].clone(), p[8].clone());
        let sb = LookupBus::new(SBOX_BUS);
        for k in 0..16 {
            sb.lookup_key(builder, [m[AR_IN + k].clone(), m[AR_S + k].clone(), m[AR_S2 + k].clone()], sbx.clone());
        }
        for col in 0..4 {
            for i in 0..4 {
                let k = 4 * col + i;
                let src = |d: usize| shift_src(4 * col + (i + d) % 4);
                xor_lookup(builder, m[AR_S2 + src(0)].clone(), m[AR_S2 + src(1)].clone(), m[AR_X1 + k].clone(), mid.clone());
                xor_lookup(builder, m[AR_X1 + k].clone(), m[AR_S + src(1)].clone(), m[AR_X2 + k].clone(), mid.clone());
                xor_lookup(builder, m[AR_X2 + k].clone(), m[AR_S + src(2)].clone(), m[AR_X3 + k].clone(), mid.clone());
                xor_lookup(builder, m[AR_X3 + k].clone(), m[AR_S + src(3)].clone(), m[AR_MC + k].clone(), mid.clone());
                builder.assert_eq(
                    m[AR_PRE + k].clone(),
                    r0.clone() * m[AR_IN + k].clone() + mid.clone() * m[AR_MC + k].clone() + last.clone() * m[AR_S + shift_src(k)].clone(),
                );
                xor_lookup(builder, m[AR_PRE + k].clone(), m[AR_RK + k].clone(), m[AR_AFTER + k].clone(), real.clone());
                LookupBus::new(KW_BUS).lookup_key(
                    builder,
                    [kid.clone(), r.clone() * c(4) + c(col as u64), c(i as u64), m[AR_RK + k].clone()],
                    real.clone(),
                );
                builder.when_transition().assert_zero(cont.clone() * (n[AR_IN + k].clone() - m[AR_AFTER + k].clone()));
            }
        }
        let inb: Vec<AB::Expr> = std::iter::once(blk.clone()).chain((0..16).map(|k| m[AR_IN + k].clone())).collect();
        PermutationCheckBus::new(AESIN_BUS).receive(builder, inb, r0);
        let outb: Vec<AB::Expr> = std::iter::once(blk).chain((0..16).map(|k| m[AR_AFTER + k].clone())).collect();
        PermutationCheckBus::new(AESOUT_BUS).send(builder, outb, last);
    }
}

// ------------------------------------------------------------------------------------------
// Block inputs and CTR. Preprocessed `[real, blk, ctr, use_nonce, nonce_obj, pt_obj, pt_off, ct_obj,
// ct_off, const[16], valid[16]]`. Main `[in16, ks16, pt16, c16, cmult16]`.
pub const GC_PREP: usize = 9 + 32;
pub const GC_WIDTH: usize = 80;

#[derive(Clone, Debug)]
pub struct GcmCtrAir {
    pub prep: Prep,
}
base_air!(GcmCtrAir, GC_WIDTH);

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for GcmCtrAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let m = rows_of::<AB>(&builder.main(), 0);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, blk, ctr, use_nonce) = (p[0].clone(), p[1].clone(), p[2].clone(), p[3].clone());
        let bb = LookupBus::new(BYTE_BUS);
        for j in 0..16 {
            let (inj, cst) = (m[j].clone(), p[9 + j].clone());
            if j < 12 {
                bb.lookup_key(builder, [p[4].clone(), c(j as u64), inj.clone() - cst.clone()], use_nonce.clone());
                builder.assert_zero((one.clone() - use_nonce.clone()) * (inj - cst));
            } else {
                builder.assert_eq(inj, cst);
            }
            let valid = p[25 + j].clone();
            let (ks, pt, cb) = (m[16 + j].clone(), m[32 + j].clone(), m[48 + j].clone());
            bb.lookup_key(builder, [p[5].clone(), p[6].clone() + c(j as u64), pt.clone()], valid.clone());
            xor_lookup(builder, pt, ks, cb.clone(), valid);
            bb.add_key_with_lookups(builder, [p[7].clone(), p[8].clone() + c(j as u64), cb], m[64 + j].clone());
        }
        let inb: Vec<AB::Expr> = std::iter::once(blk.clone()).chain((0..16).map(|k| m[k].clone())).collect();
        PermutationCheckBus::new(AESIN_BUS).send(builder, inb, real);
        let ks: Vec<AB::Expr> = std::iter::once(blk).chain((0..16).map(|k| m[16 + k].clone())).collect();
        PermutationCheckBus::new(AESOUT_BUS).receive(builder, ks, ctr);
    }
}

// ------------------------------------------------------------------------------------------
// GHASH. Preprocessed `[real, first, last, blk_h, blk_j0, tag_obj, tag_off, src[16 x 5]]`.
const GH_X: usize = 0;
const GH_B: usize = 128;
const GH_BB: usize = 144;
const GH_Y: usize = 272;
const GH_H: usize = 400;
const GH_HB: usize = 528;
const GH_T: usize = 544;
const GH_P: usize = 799;
const GH_U: usize = 1054;
const GH_OUT: usize = 1182;
const GH_E: usize = 1310;
const GH_S: usize = 1326;
const GH_TAG: usize = 1342;
const GH_TM: usize = 1358;
pub const GH_WIDTH: usize = 1374;
pub const GH_PREP: usize = 7 + 80;

/// For each output bit m, the product coefficients k (0..255) whose XOR it is (reduction modulo
/// x^128 + x^7 + x^2 + x + 1).
pub fn reduction_sets() -> Vec<Vec<usize>> {
    let mut sets: Vec<Vec<bool>> = vec![vec![false; 255]; 128];
    for k in 0..255usize {
        let mut terms = vec![false; 255];
        terms[k] = true;
        for d in (128..255).rev() {
            if terms[d] {
                terms[d] = false;
                for e in [0usize, 1, 2, 7] {
                    terms[d - 128 + e] ^= true;
                }
            }
        }
        for mm in 0..128 {
            if terms[mm] {
                sets[mm][k] ^= true;
            }
        }
    }
    sets.into_iter().map(|s| (0..255).filter(|&k| s[k]).collect()).collect()
}

#[derive(Clone, Debug)]
pub struct GhashAir {
    pub prep: Prep,
    pub sets: Vec<Vec<usize>>,
}
base_air!(GhashAir, GH_WIDTH);

fn bits_to_byte<E: PrimeCharacteristicRing + Clone>(bits: &[E]) -> E {
    // GCM order: coefficient 8j + q is byte bit 7 - q
    (0..8).fold(E::ZERO, |a, q| a + bits[q].clone() * E::from_u64(1 << (7 - q)))
}

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for GhashAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let pn = rows_of::<AB>(&builder.preprocessed(), 1);
        let main = builder.main();
        let m = rows_of::<AB>(&main, 0);
        let n = rows_of::<AB>(&main, 1);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, first, last) = (p[0].clone(), p[1].clone(), p[2].clone());
        let bb = LookupBus::new(BYTE_BUS);
        let rb = range_bus();
        for j in 0..16 {
            let q = 7 + 5 * j;
            let bj = m[GH_B + j].clone();
            builder.assert_zero(p[q].clone() * (bj.clone() - p[q + 1].clone()));
            bb.lookup_key(builder, [p[q + 3].clone(), p[q + 4].clone(), bj.clone()], p[q + 2].clone());
            builder.assert_eq(bj, bits_to_byte(&m[GH_BB + 8 * j..GH_BB + 8 * j + 8]));
            builder.assert_zero(first.clone() * (m[GH_HB + j].clone() - bits_to_byte(&m[GH_H + 8 * j..GH_H + 8 * j + 8])));
            builder.assert_eq(m[GH_S + j].clone(), bits_to_byte(&m[GH_OUT + 8 * j..GH_OUT + 8 * j + 8]));
            xor_lookup(builder, m[GH_E + j].clone(), m[GH_S + j].clone(), m[GH_TAG + j].clone(), last.clone());
            builder.assert_zero(m[GH_TM + j].clone() * (one.clone() - last.clone()));
            bb.add_key_with_lookups(builder, [p[5].clone(), p[6].clone() + c(j as u64), m[GH_TAG + j].clone()], m[GH_TM + j].clone());
        }
        for i in 0..128 {
            let (x, b, y, h, out) = (m[GH_X + i].clone(), m[GH_BB + i].clone(), m[GH_Y + i].clone(), m[GH_H + i].clone(), m[GH_OUT + i].clone());
            builder.assert_bool(b.clone());
            builder.assert_bool(h.clone());
            builder.assert_bool(out.clone());
            builder.assert_zero(first.clone() * x.clone());
            builder.assert_eq(y, x.clone() + b.clone() - x * b * c(2));
            let nf = one.clone() - pn[1].clone();
            builder.when_transition().assert_zero(nf.clone() * (n[GH_H + i].clone() - h));
            builder.when_transition().assert_zero(nf * (n[GH_X + i].clone() - out));
        }
        for k in 0..255usize {
            let lo = k.saturating_sub(127);
            let hi = k.min(127);
            let s = (lo..=hi).fold(AB::Expr::ZERO, |a, i| a + m[GH_Y + i].clone() * m[GH_H + k - i].clone());
            builder.assert_bool(m[GH_P + k].clone());
            builder.assert_eq(s, m[GH_T + k].clone() * c(2) + m[GH_P + k].clone());
            rb.range_check(m[GH_T + k].clone(), 7).eval(builder, real.clone());
        }
        for mm in 0..128 {
            let s = self.sets[mm].iter().fold(AB::Expr::ZERO, |a, &k| a + m[GH_P + k].clone());
            builder.assert_eq(s, m[GH_U + mm].clone() * c(2) + m[GH_OUT + mm].clone());
            rb.range_check(m[GH_U + mm].clone(), 7).eval(builder, real.clone());
        }
        let hb: Vec<AB::Expr> = std::iter::once(p[3].clone()).chain((0..16).map(|j| m[GH_HB + j].clone())).collect();
        PermutationCheckBus::new(AESOUT_BUS).receive(builder, hb, first);
        let eb: Vec<AB::Expr> = std::iter::once(p[4].clone()).chain((0..16).map(|j| m[GH_E + j].clone())).collect();
        PermutationCheckBus::new(AESOUT_BUS).receive(builder, eb, last);
    }
}

// ------------------------------------------------------------------------------------------
// Narrow GHASH (circuit revision 2): one multiply `(X xor B) * H` over four rows, 32 bits of
// `Y = X xor B` per row by Horner, from the high coefficients down:
// `acc' = acc * x^32 + sum_q y_(127 - 32 t - q) x^(31 - q) H` (mod the GCM polynomial), so after
// row 3 `acc = Y * H`. Each output bit is the parity of a sum of at most 165 bits, written as
// `2 Q + S` with `Q < 2^7`. `H` is held per envelope and `X` per block. The constraints that
// read the next row hold on the wrap too: row 0 starts an envelope, where `acc`, `X` and `H`
// do not depend on the row before.
//
// Preprocessed `[real, env_start, blk_start, env_last, sel[4], blk_h, blk_j0, tag_obj, tag_off,
// src[4 x 5]]`; `src` is the block byte `15 - 4 t - r` of row `t` as `(is_const, val, look, obj, off)`.
const NG_S: usize = 0;
const NG_Q: usize = 128;
const NG_H: usize = 256;
const NG_X: usize = 384;
const NG_B: usize = 512;
const NG_Y: usize = 544;
const NG_E: usize = 576;
const NG_TAG: usize = 592;
const NG_TM: usize = 608;
pub const NG_WIDTH: usize = 624;
pub const NG_PREP: usize = 32;

/// For each output bit, the input bits k whose `x^j e_k` (mod the GCM polynomial) has it.
fn shift_sets(j: usize) -> Vec<Vec<usize>> {
    let mut sets = vec![vec![]; 128];
    for k in 0..128 {
        let e = k + j;
        if e < 128 {
            sets[e].push(k);
        } else {
            for d in [0, 1, 2, 7] {
                sets[e - 128 + d].push(k);
            }
        }
    }
    sets
}

#[derive(Clone, Debug)]
pub struct NarrowGhashAir {
    pub prep: Prep,
    acc: Vec<Vec<usize>>,
    mul: Vec<Vec<Vec<usize>>>,
}
base_air!(NarrowGhashAir, NG_WIDTH);

impl NarrowGhashAir {
    pub fn new(prep: Prep) -> Self {
        Self { prep, acc: shift_sets(32), mul: (0..32).map(|q| shift_sets(31 - q)).collect() }
    }
}

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for NarrowGhashAir {
    fn eval(&self, builder: &mut AB) {
        let p = rows_of::<AB>(&builder.preprocessed(), 0);
        let pn = rows_of::<AB>(&builder.preprocessed(), 1);
        let main = builder.main();
        let m = rows_of::<AB>(&main, 0);
        let n = rows_of::<AB>(&main, 1);
        let c = |v: u64| AB::Expr::from_u64(v);
        let one = AB::Expr::ONE;
        let (real, env_start, env_last) = (p[0].clone(), p[1].clone(), p[3].clone());
        let bb = LookupBus::new(BYTE_BUS);
        let rb = range_bus();
        for r in 0..4 {
            let q = 12 + 5 * r;
            let byte = (0..8).fold(AB::Expr::ZERO, |a, s| a + m[NG_B + 8 * r + s].clone() * c(1 << s));
            builder.assert_zero(p[q].clone() * (byte.clone() - p[q + 1].clone()));
            bb.lookup_key(builder, [p[q + 3].clone(), p[q + 4].clone(), byte], p[q + 2].clone());
        }
        for q in 0..32 {
            let b = m[NG_B + q].clone();
            builder.assert_bool(b.clone());
            let x = (0..4).fold(AB::Expr::ZERO, |a, t| a + p[4 + t].clone() * m[NG_X + 127 - 32 * t - q].clone());
            builder.assert_eq(m[NG_Y + q].clone(), x.clone() + b.clone() - x * b * c(2));
        }
        let new_env = one.clone() - pn[1].clone();
        let cont = one.clone() - pn[2].clone();
        let new_blk = pn[2].clone() - pn[1].clone();
        for i in 0..128 {
            builder.assert_bool(m[NG_S + i].clone());
            builder.assert_bool(m[NG_H + i].clone());
            builder.assert_bool(m[NG_X + i].clone());
            builder.assert_zero(env_start.clone() * m[NG_X + i].clone());
            builder.assert_zero(new_env.clone() * (n[NG_H + i].clone() - m[NG_H + i].clone()));
            builder.assert_zero(cont.clone() * (n[NG_X + i].clone() - m[NG_X + i].clone()));
            builder.assert_zero(new_blk.clone() * (n[NG_X + i].clone() - m[NG_S + i].clone()));
        }
        for o in 0..128 {
            let acc = self.acc[o].iter().fold(AB::Expr::ZERO, |a, &k| a + m[NG_S + k].clone());
            let prod = (0..32).fold(AB::Expr::ZERO, |a, q| {
                let h = self.mul[q][o].iter().fold(AB::Expr::ZERO, |a, &k| a + n[NG_H + k].clone());
                a + n[NG_Y + q].clone() * h
            });
            builder.assert_eq(cont.clone() * acc + prod, n[NG_Q + o].clone() * c(2) + n[NG_S + o].clone());
            rb.range_check(m[NG_Q + o].clone(), 7).eval(builder, real.clone());
        }
        for j in 0..16 {
            let z = bits_to_byte(&m[NG_S + 8 * j..NG_S + 8 * j + 8]);
            xor_lookup(builder, m[NG_E + j].clone(), z, m[NG_TAG + j].clone(), env_last.clone());
            builder.assert_zero(m[NG_TM + j].clone() * (one.clone() - env_last.clone()));
            bb.add_key_with_lookups(builder, [p[10].clone(), p[11].clone() + c(j as u64), m[NG_TAG + j].clone()], m[NG_TM + j].clone());
        }
        let hb: Vec<AB::Expr> =
            std::iter::once(p[8].clone()).chain((0..16).map(|j| bits_to_byte(&m[NG_H + 8 * j..NG_H + 8 * j + 8]))).collect();
        PermutationCheckBus::new(AESOUT_BUS).receive(builder, hb, env_start);
        let eb: Vec<AB::Expr> = std::iter::once(p[9].clone()).chain((0..16).map(|j| m[NG_E + j].clone())).collect();
        PermutationCheckBus::new(AESOUT_BUS).receive(builder, eb, env_last);
    }
}

fn coeff_bits(v: &[u8; 16]) -> Vec<u8> {
    (0..128).map(|i| (v[i / 8] >> (7 - i % 8)) & 1).collect()
}

/// Rows of the narrow GHASH AIR, one envelope at a time.
struct NarrowGhash {
    prep: Prep,
    rows: Vec<F>,
    acc: Vec<Vec<usize>>,
    mul: Vec<Vec<Vec<usize>>>,
    state: (Vec<u8>, Vec<u8>, Vec<u8>),
}

impl NarrowGhash {
    fn new() -> Self {
        let z = vec![0u8; 128];
        Self {
            prep: Prep::new(NG_PREP),
            rows: vec![],
            acc: shift_sets(32),
            mul: (0..32).map(|q| shift_sets(31 - q)).collect(),
            state: (z.clone(), z.clone(), z),
        }
    }

    /// One row: `acc` (the previous row's S, zero at a block start), `y` the 32 bits of this
    /// row. Returns the new S and pushes the row.
    fn step(&mut self, acc: Option<&[u8]>, y: &[u8], b: &[u8], x: &[u8], h: &[u8], rc: Option<&VariableRangeCheckerChip>) -> Vec<u8> {
        let mut row = vec![F::ZERO; NG_WIDTH];
        let mut s = vec![0u8; 128];
        for o in 0..128 {
            let mut sum: u32 = acc.map_or(0, |a| self.acc[o].iter().map(|&k| a[k] as u32).sum());
            for q in 0..32 {
                if y[q] == 1 {
                    sum += self.mul[q][o].iter().map(|&k| h[k] as u32).sum::<u32>();
                }
            }
            s[o] = (sum & 1) as u8;
            row[NG_S + o] = F::from_u32(sum & 1);
            row[NG_Q + o] = F::from_u32(sum / 2);
            if let Some(rc) = rc {
                rc.add_count(sum / 2, 7);
            }
        }
        for i in 0..128 {
            row[NG_H + i] = F::from_u8(h[i]);
            row[NG_X + i] = F::from_u8(x[i]);
        }
        for q in 0..32 {
            row[NG_B + q] = F::from_u8(b[q]);
            row[NG_Y + q] = F::from_u8(y[q]);
        }
        self.rows.extend(row);
        s
    }

    #[allow(clippy::too_many_arguments)]
    fn envelope(
        &mut self,
        s: &GcmSpec,
        aad: &[u8],
        aad_src: &[Option<(ObjId, usize)>],
        ct: &[u8],
        h_blk: [u8; 16],
        e_j0: [u8; 16],
        (blk_h, blk_j0): (u32, u32),
        byte_mult: &dyn Fn(u32, usize) -> u32,
        rc: &VariableRangeCheckerChip,
        bit: &BitwiseOperationLookupChip<8>,
    ) {
        let blocks = ghash_blocks(aad, ct);
        let n_aad = aad.len().div_ceil(16);
        let n_ct = ct.len().div_ceil(16);
        let h = coeff_bits(&h_blk);
        let mut x = [0u8; 16];
        let mut last_x = vec![];
        for (bi, blk) in blocks.iter().enumerate() {
            let last_blk = bi + 1 == blocks.len();
            let xb = coeff_bits(&x);
            last_x = xb.clone();
            let y: [u8; 16] = std::array::from_fn(|k| x[k] ^ blk[k]);
            let yb = coeff_bits(&y);
            let mut acc: Option<Vec<u8>> = None;
            for t in 0..4 {
                let env_last = last_blk && t == 3;
                let mut prow = vec![1, (bi == 0 && t == 0) as u32, (t == 0) as u32, env_last as u32];
                prow.extend((0..4).map(|u| (u == t) as u32));
                prow.extend([blk_h, blk_j0, s.ct_obj, s.pt_len as u32]);
                let mut bbits = vec![0u8; 32];
                for r in 0..4 {
                    let j = 15 - 4 * t - r;
                    let src = if bi < n_aad {
                        let pos = 16 * bi + j;
                        match aad_src.get(pos) {
                            Some(Some((o, off))) => [0, 0, 1, *o, *off as u32],
                            Some(None) => [1, aad[pos] as u32, 0, 0, 0],
                            None => [1, 0, 0, 0, 0],
                        }
                    } else if bi < n_aad + n_ct {
                        let pos = 16 * (bi - n_aad) + j;
                        if pos < ct.len() { [0, 0, 1, s.ct_obj, pos as u32] } else { [1, 0, 0, 0, 0] }
                    } else {
                        [1, blk[j] as u32, 0, 0, 0]
                    };
                    prow.extend(src);
                    for v in 0..8 {
                        bbits[8 * r + v] = (blk[j] >> v) & 1;
                    }
                }
                self.prep.push(&prow);
                let ychunk: Vec<u8> = (0..32).map(|q| yb[127 - 32 * t - q]).collect();
                let next = self.step(acc.as_deref(), &ychunk, &bbits, &xb, &h, Some(rc));
                if env_last {
                    let z = gf_mul(&y, &h_blk);
                    let at = self.rows.len() - NG_WIDTH;
                    for j in 0..16 {
                        let tag = e_j0[j] ^ z[j];
                        self.rows[at + NG_E + j] = F::from_u8(e_j0[j]);
                        self.rows[at + NG_TAG + j] = F::from_u8(tag);
                        self.rows[at + NG_TM + j] = F::from_u32(byte_mult(s.ct_obj, s.pt_len + j));
                        bit.request_xor(e_j0[j] as u32, z[j] as u32);
                    }
                }
                acc = Some(next);
            }
            let z = gf_mul(&y, &h_blk);
            debug_assert_eq!(acc.as_deref(), Some(&coeff_bits(&z)[..]));
            x = z;
        }
        self.state = (coeff_bits(&x), last_x, h);
    }

    /// Padding rows keep multiplying by x^32 (no block, no lookups, no output).
    fn finish(mut self) -> (AirRef<SC>, RowMajorMatrix<F>) {
        let height = self.prep.height().next_power_of_two();
        let (mut acc, x, h) = self.state.clone();
        let zero = vec![0u8; 32];
        while self.rows.len() / NG_WIDTH < height {
            acc = self.step(Some(&acc), &zero, &zero, &x, &h, None);
        }
        let prep = self.prep.padded();
        (Arc::new(NarrowGhashAir::new(prep)), RowMajorMatrix::new(self.rows, NG_WIDTH))
    }
}

// ------------------------------------------------------------------------------------------
/// One envelope: key object (32 bytes at `key_off`), nonce object (12), plaintext object,
/// AAD segments, and the external ciphertext||tag object it produces.
#[derive(Clone, Debug)]
pub struct GcmSpec {
    pub key_obj: ObjId,
    pub key_off: usize,
    pub nonce_obj: ObjId,
    pub pt_obj: ObjId,
    pub pt_len: usize,
    pub aad: Vec<Seg>,
    pub ct_obj: ObjId,
}

/// Register the BYTE lookups the GCM AIRs make (call before `build`).
pub fn register_gcm_lookups(p: &mut Program, s: &GcmSpec) {
    p.lookup(s.key_obj, s.key_off, 32);
    // the nonce is read by J0 and every counter block
    for _ in 0..1 + s.pt_len.div_ceil(16) {
        p.lookup(s.nonce_obj, 0, 12);
    }
    p.lookup(s.pt_obj, 0, s.pt_len);
    for seg in &s.aad {
        if let Seg::Obj(o, off, len) = seg {
            p.lookup(*o, *off, *len);
        }
    }
    // GHASH reads the ciphertext
    p.lookup(s.ct_obj, 0, s.pt_len);
}

fn resolve(segs: &[Seg], vals: &[Vec<u8>]) -> (Vec<u8>, Vec<Option<(ObjId, usize)>>) {
    let mut bytes = vec![];
    let mut src = vec![];
    for s in segs {
        match s {
            Seg::Const(c) => {
                bytes.extend_from_slice(c);
                src.extend(std::iter::repeat_n(None, c.len()));
            }
            Seg::Obj(o, off, n) => {
                bytes.extend_from_slice(&vals[*o as usize][*off..off + n]);
                src.extend((0..*n).map(|k| Some((*o, off + k))));
            }
        }
    }
    (bytes, src)
}

/// Build the AES-GCM AIRs for `specs` (one AES key / envelope each). `vals` are the program's
/// object values; `byte_mult` the program's BYTE tally; GHASH range lookups go to `rc`.
pub fn build_gcm_airs(
    specs: &[GcmSpec],
    vals: &[Vec<u8>],
    byte_mult: &dyn Fn(u32, usize) -> u32,
    rc: &VariableRangeCheckerChip,
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    build_gcm_airs_with(specs, vals, byte_mult, rc, None)
}

/// [`build_gcm_airs`] with the XOR lookups counted in `xor` if given (the table is then the
/// caller's, and GHASH takes the narrow layout of circuit revision 2), else in a table of their own.
pub fn build_gcm_airs_with(
    specs: &[GcmSpec],
    vals: &[Vec<u8>],
    byte_mult: &dyn Fn(u32, usize) -> u32,
    rc: &VariableRangeCheckerChip,
    xor: Option<&BitwiseOperationLookupChip<8>>,
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let sb = sbox_table();
    let own;
    let bit = match xor {
        Some(x) => x,
        None => {
            own = BitwiseOperationLookupChip::<8>::new(xor_bus());
            &own
        }
    };
    let mut sbox_cnt = vec![0u32; 256];
    let mut kw_cnt: HashMap<(usize, usize, usize), u32> = HashMap::new();
    let sets = reduction_sets();
    let mut ng = xor.map(|_| NarrowGhash::new());

    let mut ke_prep = Prep::new(10);
    let mut ke_rows: Vec<[F; KE_WIDTH]> = vec![];
    let mut ar_prep = Prep::new(9);
    let mut ar_rows: Vec<[F; AR_WIDTH]> = vec![];
    let mut gc_prep = Prep::new(GC_PREP);
    let mut gc_rows: Vec<[F; GC_WIDTH]> = vec![];
    let mut gh_prep = Prep::new(GH_PREP);
    let mut gh_rows: Vec<Vec<F>> = vec![];
    let mut blk_id = 0u32;
    let mut gh_last: ([u8; 16], [u8; 16]) = ([0; 16], [0; 16]); // (X, H) after the last real row

    for (kid, s) in specs.iter().enumerate() {
        let key: [u8; 32] = vals[s.key_obj as usize][s.key_off..s.key_off + 32].try_into().unwrap();
        let nonce: [u8; 12] = vals[s.nonce_obj as usize][..12].try_into().unwrap();
        let pt = &vals[s.pt_obj as usize][..s.pt_len];
        let w = key_expansion(&key, &sb);
        // ---- key expansion rows ----
        for i in 0..60 {
            let (k1, k2, k3) = (i >= 8 && i % 8 == 0, i >= 8 && i % 8 == 4, i >= 8 && i % 8 != 0 && i % 8 != 4);
            let rcon = if k1 { RCON[i / 8 - 1] } else { 0 };
            ke_prep.push(&[
                1,
                kid as u32,
                i as u32,
                (i < 8) as u32,
                k1 as u32,
                k2 as u32,
                k3 as u32,
                rcon as u32,
                s.key_obj,
                (s.key_off + 4 * i.min(7)) as u32,
            ]);
            let mut r = [F::ZERO; KE_WIDTH];
            for b in 0..4 {
                r[KE_W + b] = F::from_u8(w[i][b]);
            }
            if i >= 8 {
                let prev = w[i - 1];
                let back = w[i - 8];
                for b in 0..4 {
                    r[KE_PREV + b] = F::from_u8(prev[b]);
                    r[KE_BACK + b] = F::from_u8(back[b]);
                    *kw_cnt.entry((kid, i - 1, b)).or_default() += 1;
                    *kw_cnt.entry((kid, i - 8, b)).or_default() += 1;
                }
                let mut temp = prev;
                if k1 || k2 {
                    for b in 0..4 {
                        let x = if k1 { prev[(b + 1) % 4] } else { prev[b] };
                        let sx = sb[x as usize];
                        r[KE_XIN + b] = F::from_u8(x);
                        r[KE_SUB + b] = F::from_u8(sx);
                        r[KE_SUB2 + b] = F::from_u8(xtime(sx));
                        sbox_cnt[x as usize] += 1;
                        temp[b] = sx;
                    }
                    if k1 {
                        let t0 = temp[0] ^ rcon;
                        bit.request_xor(temp[0] as u32, rcon as u32);
                        r[KE_T0X] = F::from_u8(t0);
                        temp[0] = t0;
                    }
                }
                for b in 0..4 {
                    r[KE_TEMP + b] = F::from_u8(temp[b]);
                    bit.request_xor(back[b] as u32, temp[b] as u32);
                }
            }
            ke_rows.push(r);
        }
        // ---- blocks: H (zeros), J0 (ctr 1), CTR (2..) ----
        let nblocks = s.pt_len.div_ceil(16);
        let mut inputs: Vec<([u8; 16], bool, bool)> = vec![([0; 16], false, false)]; // (block, use_nonce, is_ctr)
        inputs.push((counter_block(&nonce, 1), true, false));
        for b in 0..nblocks {
            inputs.push((counter_block(&nonce, 2 + b as u32), true, true));
        }
        let blk_h = blk_id;
        let blk_j0 = blk_id + 1;
        let mut ct = vec![];
        let mut e_j0 = [0u8; 16];
        let mut h_blk = [0u8; 16];
        for (bi, (inp, use_nonce, is_ctr)) in inputs.iter().enumerate() {
            let blk = blk_id + bi as u32;
            let states = encrypt_trace(&w, inp, &sb);
            let out = *states.last().unwrap();
            if bi == 0 {
                h_blk = out;
            }
            if bi == 1 {
                e_j0 = out;
            }
            for r in 0..15usize {
                let (r0, last, mid) = (r == 0, r == 14, r > 0 && r < 14);
                ar_prep.push(&[1, kid as u32, blk, r as u32, r0 as u32, mid as u32, last as u32, (r < 14) as u32, (!r0) as u32]);
                let st_in = states[r];
                let st_out = states[r + 1];
                let rk = round_key(&w, r);
                let mut row = [F::ZERO; AR_WIDTH];
                let s_: Vec<u8> = st_in.iter().map(|&b| sb[b as usize]).collect();
                for k in 0..16 {
                    row[AR_IN + k] = F::from_u8(st_in[k]);
                    row[AR_RK + k] = F::from_u8(rk[k]);
                    row[AR_AFTER + k] = F::from_u8(st_out[k]);
                    *kw_cnt.entry((kid, 4 * r + k / 4, k % 4)).or_default() += 1;
                    if !r0 {
                        row[AR_S + k] = F::from_u8(s_[k]);
                        row[AR_S2 + k] = F::from_u8(xtime(s_[k]));
                        sbox_cnt[st_in[k] as usize] += 1;
                    }
                }
                for col in 0..4 {
                    for i in 0..4 {
                        let k = 4 * col + i;
                        let src = |d: usize| shift_src(4 * col + (i + d) % 4);
                        let pre = if r0 {
                            st_in[k]
                        } else if last {
                            s_[shift_src(k)]
                        } else {
                            let x1 = xtime(s_[src(0)]) ^ xtime(s_[src(1)]);
                            let x2 = x1 ^ s_[src(1)];
                            let x3 = x2 ^ s_[src(2)];
                            let mc = x3 ^ s_[src(3)];
                            bit.request_xor(xtime(s_[src(0)]) as u32, xtime(s_[src(1)]) as u32);
                            bit.request_xor(x1 as u32, s_[src(1)] as u32);
                            bit.request_xor(x2 as u32, s_[src(2)] as u32);
                            bit.request_xor(x3 as u32, s_[src(3)] as u32);
                            row[AR_X1 + k] = F::from_u8(x1);
                            row[AR_X2 + k] = F::from_u8(x2);
                            row[AR_X3 + k] = F::from_u8(x3);
                            row[AR_MC + k] = F::from_u8(mc);
                            mc
                        };
                        row[AR_PRE + k] = F::from_u8(pre);
                        bit.request_xor(pre as u32, rk[k] as u32);
                        debug_assert_eq!(pre ^ rk[k], st_out[k]);
                    }
                }
                ar_rows.push(row);
            }
            let mut cst = [0u32; 16];
            for j in 0..16 {
                cst[j] = if *use_nonce && j < 12 { 0 } else { inp[j] as u32 };
            }
            let mut valid = [0u32; 16];
            let ct_off = 16 * bi.saturating_sub(2);
            if *is_ctr {
                for j in 0..16 {
                    valid[j] = (ct_off + j < s.pt_len) as u32;
                }
            }
            let mut prow = vec![1, blk, *is_ctr as u32, *use_nonce as u32, s.nonce_obj, s.pt_obj, ct_off as u32, s.ct_obj, ct_off as u32];
            prow.extend(cst);
            prow.extend(valid);
            gc_prep.push(&prow);
            let mut row = [F::ZERO; GC_WIDTH];
            for j in 0..16 {
                row[j] = F::from_u8(inp[j]);
                if *is_ctr {
                    row[16 + j] = F::from_u8(out[j]);
                    if valid[j] == 1 {
                        let pj = pt[ct_off + j];
                        let cj = pj ^ out[j];
                        row[32 + j] = F::from_u8(pj);
                        row[48 + j] = F::from_u8(cj);
                        row[64 + j] = F::from_u32(byte_mult(s.ct_obj, ct_off + j));
                        bit.request_xor(pj as u32, out[j] as u32);
                        ct.push(cj);
                    }
                }
            }
            gc_rows.push(row);
        }
        blk_id += inputs.len() as u32;
        if let Some(ng) = ng.as_mut() {
            let (aad, aad_src) = resolve(&s.aad, vals);
            ng.envelope(s, &aad, &aad_src, &ct, h_blk, e_j0, (blk_h, blk_j0), byte_mult, rc, bit);
            continue;
        }
        // ---- GHASH rows ----
        let (aad, aad_src) = resolve(&s.aad, vals);
        let blocks = ghash_blocks(&aad, &ct);
        let n_aad = aad.len().div_ceil(16);
        let n_ct = ct.len().div_ceil(16);
        let mut x = [0u8; 16];
        let bits_of = |v: &[u8; 16]| -> Vec<u8> { (0..128).map(|i| (v[i / 8] >> (7 - i % 8)) & 1).collect() };
        let hbits = bits_of(&h_blk);
        for (t, b) in blocks.iter().enumerate() {
            let (first, last) = (t == 0, t + 1 == blocks.len());
            let mut prow = vec![1, first as u32, last as u32, blk_h, blk_j0, s.ct_obj, s.pt_len as u32];
            for j in 0..16 {
                let (is_const, val, look, obj, off) = if t < n_aad {
                    let pos = 16 * t + j;
                    match aad_src.get(pos) {
                        Some(Some((o, off))) => (0, 0, 1, *o, *off as u32),
                        Some(None) => (1, aad[pos] as u32, 0, 0, 0),
                        None => (1, 0, 0, 0, 0),
                    }
                } else if t < n_aad + n_ct {
                    let pos = 16 * (t - n_aad) + j;
                    if pos < ct.len() { (0, 0, 1, s.ct_obj, pos as u32) } else { (1, 0, 0, 0, 0) }
                } else {
                    (1, b[j] as u32, 0, 0, 0)
                };
                prow.extend([is_const, val, look, obj, off]);
            }
            gh_prep.push(&prow);
            let mut row = vec![F::ZERO; GH_WIDTH];
            let xb = bits_of(&x);
            let bbits = bits_of(b);
            let mut y = [0u8; 16];
            for k in 0..16 {
                y[k] = x[k] ^ b[k];
                row[GH_B + k] = F::from_u8(b[k]);
            }
            let ybits = bits_of(&y);
            for i in 0..128 {
                row[GH_X + i] = F::from_u8(xb[i]);
                row[GH_BB + i] = F::from_u8(bbits[i]);
                row[GH_Y + i] = F::from_u8(ybits[i]);
                row[GH_H + i] = F::from_u8(hbits[i]);
            }
            if first {
                for j in 0..16 {
                    row[GH_HB + j] = F::from_u8(h_blk[j]);
                }
            }
            let mut pbits = vec![0u8; 255];
            for k in 0..255usize {
                let lo = k.saturating_sub(127);
                let hi = k.min(127);
                let sm: u32 = (lo..=hi).map(|i| (ybits[i] & hbits[k - i]) as u32).sum();
                pbits[k] = (sm & 1) as u8;
                row[GH_T + k] = F::from_u32(sm / 2);
                row[GH_P + k] = F::from_u32(sm & 1);
                rc.add_count(sm / 2, 7);
            }
            let z = gf_mul(&y, &h_blk);
            let zbits = bits_of(&z);
            for mm in 0..128 {
                let sm: u32 = sets[mm].iter().map(|&k| pbits[k] as u32).sum();
                debug_assert_eq!((sm & 1) as u8, zbits[mm]);
                row[GH_U + mm] = F::from_u32(sm / 2);
                row[GH_OUT + mm] = F::from_u8(zbits[mm]);
                rc.add_count(sm / 2, 7);
            }
            for j in 0..16 {
                row[GH_S + j] = F::from_u8(z[j]);
            }
            if last {
                for j in 0..16 {
                    let tag = e_j0[j] ^ z[j];
                    row[GH_E + j] = F::from_u8(e_j0[j]);
                    row[GH_TAG + j] = F::from_u8(tag);
                    row[GH_TM + j] = F::from_u32(byte_mult(s.ct_obj, s.pt_len + j));
                    bit.request_xor(e_j0[j] as u32, z[j] as u32);
                }
            }
            x = z;
            gh_rows.push(row);
        }
        gh_last = (x, h_blk);
    }
    // GHASH padding rows continue the chain with zero blocks (valid rows, no lookups, no output)
    if ng.is_none() {
        let h = gh_prep.height().next_power_of_two();
        let (mut x, hb) = gh_last;
        let bits_of = |v: &[u8; 16]| -> Vec<u8> { (0..128).map(|i| (v[i / 8] >> (7 - i % 8)) & 1).collect() };
        let hbits = bits_of(&hb);
        while gh_prep.height() < h {
            gh_prep.push(&vec![0u32; GH_PREP]);
            let mut row = vec![F::ZERO; GH_WIDTH];
            let xb = bits_of(&x);
            for i in 0..128 {
                row[GH_X + i] = F::from_u8(xb[i]);
                row[GH_Y + i] = F::from_u8(xb[i]);
                row[GH_H + i] = F::from_u8(hbits[i]);
            }
            let mut pbits = vec![0u8; 255];
            for k in 0..255usize {
                let lo = k.saturating_sub(127);
                let hi = k.min(127);
                let sm: u32 = (lo..=hi).map(|i| (xb[i] & hbits[k - i]) as u32).sum();
                pbits[k] = (sm & 1) as u8;
                row[GH_T + k] = F::from_u32(sm / 2);
                row[GH_P + k] = F::from_u32(sm & 1);
            }
            let z = gf_mul(&x, &hb);
            let zbits = bits_of(&z);
            for mm in 0..128 {
                let sm: u32 = sets[mm].iter().map(|&k| pbits[k] as u32).sum();
                row[GH_U + mm] = F::from_u32(sm / 2);
                row[GH_OUT + mm] = F::from_u8(zbits[mm]);
            }
            for j in 0..16 {
                row[GH_S + j] = F::from_u8(z[j]);
            }
            x = z;
            gh_rows.push(row);
        }
    }

    for (kid, _) in specs.iter().enumerate() {
        for i in 0..60 {
            for b in 0..4 {
                ke_rows[60 * kid + i][KE_MULT + b] = F::from_u32(*kw_cnt.get(&(kid, i, b)).unwrap_or(&0));
            }
        }
    }

    let mut airs: Vec<AirRef<SC>> = vec![];
    let mut traces = vec![];
    airs.push(Arc::new(SboxAir { prep: sbox_prep() }));
    traces.push((RowMajorMatrix::new(sbox_cnt.iter().map(|&c| F::from_u32(c)).collect(), 1), vec![]));
    let pad = |prep: Prep, rows: Vec<F>, w: usize| -> (Prep, RowMajorMatrix<F>) {
        let prep = prep.padded();
        let mut rows = rows;
        rows.resize(prep.height() * w, F::ZERO);
        (prep, RowMajorMatrix::new(rows, w))
    };
    let (p1, t1) = pad(ke_prep, ke_rows.iter().flat_map(|r| r.iter().copied()).collect(), KE_WIDTH);
    airs.push(Arc::new(KeyExpAir { prep: p1 }));
    traces.push((t1, vec![]));
    let (p2, t2) = pad(ar_prep, ar_rows.iter().flat_map(|r| r.iter().copied()).collect(), AR_WIDTH);
    airs.push(Arc::new(AesRoundAir { prep: p2 }));
    traces.push((t2, vec![]));
    let (p3, t3) = pad(gc_prep, gc_rows.iter().flat_map(|r| r.iter().copied()).collect(), GC_WIDTH);
    airs.push(Arc::new(GcmCtrAir { prep: p3 }));
    traces.push((t3, vec![]));
    if let Some(ng) = ng {
        let (a, t) = ng.finish();
        airs.push(a);
        traces.push((t, vec![]));
    } else {
        let (p4, t4) = pad(gh_prep, gh_rows.into_iter().flatten().collect(), GH_WIDTH);
        airs.push(Arc::new(GhashAir { prep: p4, sets }));
        traces.push((t4, vec![]));
    }
    if xor.is_none() {
        airs.push(Arc::new(BitwiseOperationLookupAir::<8>::new(xor_bus())));
        traces.push((bit.generate_trace::<F>(), vec![]));
    }
    (airs, traces)
}

/// Standalone check: `cases` = (key, nonce, aad, plaintext, expected ciphertext || tag).
pub fn build_gcm_check(
    cases: &[([u8; 32], [u8; 12], Vec<u8>, Vec<u8>, Vec<u8>)],
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    build_gcm_check_v(cases, false)
}

/// [`build_gcm_check`], with the narrow GHASH (and a shared XOR table) if `narrow`.
pub fn build_gcm_check_v(
    cases: &[([u8; 32], [u8; 12], Vec<u8>, Vec<u8>, Vec<u8>)],
    narrow: bool,
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    use crate::program::{build, evaluate, Witness};
    let mut p = Program::new();
    let mut w = Witness::default();
    let mut specs = vec![];
    for (key, nonce, aad, pt, expected) in cases {
        let o_key = p.blob(32);
        let o_nonce = p.public(12);
        let o_aad = p.blob(aad.len());
        let o_pt = p.blob(pt.len());
        let o_exp = p.public(expected.len());
        let o_ct = p.external(pt.len() + 16);
        p.assert_eq(o_ct, 0, o_exp, 0, pt.len() + 16);
        let spec = GcmSpec {
            key_obj: o_key,
            key_off: 0,
            nonce_obj: o_nonce,
            pt_obj: o_pt,
            pt_len: pt.len(),
            aad: vec![Seg::Const(b"hdr".to_vec()), p.whole(o_aad)],
            ct_obj: o_ct,
        };
        register_gcm_lookups(&mut p, &spec);
        let mut full_aad = b"hdr".to_vec();
        full_aad.extend_from_slice(aad);
        w.bytes.insert(o_key, key.to_vec());
        w.bytes.insert(o_nonce, nonce.to_vec());
        w.bytes.insert(o_aad, aad.clone());
        w.bytes.insert(o_pt, pt.clone());
        w.bytes.insert(o_exp, expected.clone());
        w.bytes.insert(o_ct, crate::aes::gcm_encrypt(key, nonce, &full_aad, pt));
        specs.push(spec);
    }
    let nat = evaluate(&p, &w);
    let built = build(&p, &nat);
    let tally = built.byte_tally.clone();
    let mult = move |o: u32, off: usize| *tally.get(&(o, off)).unwrap_or(&0);
    let rc = VariableRangeCheckerChip::new(range_bus());
    let shared = narrow.then(|| BitwiseOperationLookupChip::<8>::new(xor_bus()));
    let (a, t) = build_gcm_airs_with(&specs, &nat.vals, &mult, &rc, shared.as_ref());
    let (mut airs, mut traces) = (built.airs, built.traces);
    airs.extend(a);
    traces.extend(t);
    if let Some(x) = shared {
        airs.push(Arc::new(BitwiseOperationLookupAir::<8>::new(xor_bus())));
        traces.push((x.generate_trace::<F>(), vec![]));
    }
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    (airs, traces)
}

/// Bench workload: two envelopes of the payment shape (~1.8 KB AAD, 410-byte plaintext).
pub fn bench_gcm() -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let cases: Vec<_> = (0..2u8)
        .map(|i| {
            let key = [i + 7; 32];
            let nonce = [i + 3; 12];
            let aad: Vec<u8> = (0..1786u32).map(|k| (k * 31 + i as u32) as u8).collect();
            let pt: Vec<u8> = (0..418u32).map(|k| (k * 17 + 5) as u8).collect();
            let mut full = b"hdr".to_vec();
            full.extend_from_slice(&aad);
            let ct = crate::aes::gcm_encrypt(&key, &nonce, &full, &pt);
            (key, nonce, aad, pt, ct)
        })
        .collect();
    build_gcm_check(&cases)
}
