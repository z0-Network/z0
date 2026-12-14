//! z0 fork, feature `pq128`: a check of the arithmetic this build proves with, for builds made
//! with SIMD target features and for the run-time selected P24 sponge. Packed base field and
//! BabyBear^10 operations, a coset DFT, and P24 leaves and nodes over a fixed input are folded
//! into one digest, which every correct build computes the same way on every CPU.

use std::sync::OnceLock;

use openvm_stark_backend::hasher_p24::{P24Sponge, P24_DIGEST_SIZE};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear};
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::{
    extension::BinomialExtensionField, BasedVectorSpace, ExtensionField, Field, PackedFieldExtension, PackedValue,
    PrimeCharacteristicRing, PrimeField32, TwoAdicField,
};
use p3_matrix::{dense::RowMajorMatrix, Matrix};

use crate::p24;

type F = BabyBear;
type P = <F as Field>::Packing;
type E = BinomialExtensionField<F, 10>;
type EP = <E as ExtensionField<F>>::ExtensionPacking;

const EXPECTED: [u32; P24_DIGEST_SIZE] = [
    945405268, 678760226, 909127868, 1366507787, 1075737365, 1324886549, 1076606026, 1235289490, 1530968995, 872624473,
    1732921606, 1317772757, 1338045963, 203954244, 1333550240, 1359049139,
];

/// True when this build's packed arithmetic gives the expected digest on this CPU. Computed once.
pub fn self_check() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| digest() == EXPECTED)
}

fn input(n: usize, seed: u64) -> Vec<F> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            F::from_u64(x >> 33)
        })
        .collect()
}

pub(crate) fn digest() -> [u32; P24_DIGEST_SIZE] {
    let w = P::WIDTH;
    let n = 1 << 14;
    let (a, b) = (input(n, 1), input(n, 2));
    let mut out = Vec::new();

    for i in (0..n).step_by(w) {
        let (x, y) = (*P::from_slice(&a[i..i + w]), *P::from_slice(&b[i..i + w]));
        let r = (x * y + x - y.square()).exp_const_u64::<7>() + x.double();
        out.extend_from_slice(r.as_slice());
    }

    let ext = |v: &[F]| -> Vec<E> { v.chunks_exact(10).map(|c| <E as BasedVectorSpace<F>>::from_basis_coefficients_slice(c).unwrap()).collect() };
    let (ea, eb) = (ext(&a[..10 << 10]), ext(&b[..10 << 10]));
    for i in (0..ea.len()).step_by(w) {
        let pack = |v: &[E]| <EP as PackedFieldExtension<F, E>>::from_ext_slice(v);
        let (x, y) = (pack(&ea[i..i + w]), pack(&eb[i..i + w]));
        let r = x * y - y.square() + x * *P::from_slice(&a[i..i + w]);
        for e in <EP as PackedFieldExtension<F, E>>::to_ext_iter([r]) {
            out.extend_from_slice(<E as BasedVectorSpace<F>>::as_basis_coefficients_slice(&e));
        }
    }
    let inv = ea.iter().zip(&eb).fold(E::ONE, |acc, (x, y)| acc * (*x + *y).inverse() + *x);
    out.extend_from_slice(<E as BasedVectorSpace<F>>::as_basis_coefficients_slice(&inv));

    let width = 16;
    let coeffs = RowMajorMatrix::new(a.clone(), width);
    let shift = F::two_adic_generator(7);
    let lde = Radix2DitParallel::<F>::default().coset_dft_batch(coeffs, shift).to_row_major_matrix();
    out.extend_from_slice(&lde.values);

    let height = lde.height();
    let salts = input(8 * 4, 3);
    let rows = p24::hash_rows_packed_p24(&lde.values, width, height, height, &salts, 4, |r| r % 8);
    for layer in p24::build_digest_layers_packed_p24(rows, 2) {
        for d in layer {
            out.extend_from_slice(&d);
        }
    }

    let sponge = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::LEAF_TAG);
    sponge.hash_generic(out.into_iter()).map(|x| x.as_canonical_u32())
}

#[cfg(test)]
mod tests {
    #[test]
    fn this_build_passes_the_self_check() {
        let d = super::digest();
        eprintln!("self-check digest {d:?}");
        assert_eq!(d, super::EXPECTED);
        assert!(super::self_check());
    }
}
