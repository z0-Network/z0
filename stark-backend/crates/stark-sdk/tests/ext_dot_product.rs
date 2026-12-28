//! BabyBear dot products of 9 to 16 terms and the BabyBear^6 / BabyBear^10 products built on them,
//! against sums of single products, at random and at the largest values.
#![cfg(feature = "pq128")]

use openvm_stark_sdk::config::pq::{Ef10, Ef6};
use p3_baby_bear::BabyBear;
use p3_field::{BasedVectorSpace, ExtensionField, Field, PackedFieldExtension, PackedValue, PrimeCharacteristicRing, PrimeField32};
use rand::{rngs::StdRng, Rng, SeedableRng};

fn plain_sum<const N: usize>(a: &[BabyBear; N], b: &[BabyBear; N]) -> BabyBear {
    a.iter().zip(b).map(|(x, y)| *x * *y).sum()
}

fn check<const N: usize>(rng: &mut StdRng) {
    let max = [BabyBear::NEG_ONE; N];
    assert_eq!(BabyBear::dot_product(&max, &max), plain_sum(&max, &max));
    for _ in 0..2_000 {
        let a: [BabyBear; N] = std::array::from_fn(|_| if rng.random_bool(0.3) { BabyBear::NEG_ONE } else { rng.random() });
        let b: [BabyBear; N] = std::array::from_fn(|_| if rng.random_bool(0.3) { BabyBear::NEG_ONE } else { rng.random() });
        assert_eq!(BabyBear::dot_product(&a, &b), plain_sum(&a, &b), "{N} terms");
    }
}

#[test]
fn dot_products_up_to_sixteen_terms_equal_the_sum_of_products() {
    let mut rng = StdRng::seed_from_u64(9);
    check::<9>(&mut rng);
    check::<10>(&mut rng);
    check::<11>(&mut rng);
    check::<12>(&mut rng);
    check::<13>(&mut rng);
    check::<15>(&mut rng);
    check::<16>(&mut rng);
    check::<17>(&mut rng);
    check::<40>(&mut rng);
}

fn schoolbook<const D: usize>(a: &[BabyBear], b: &[BabyBear], w: BabyBear) -> Vec<BabyBear> {
    let mut c = vec![BabyBear::ZERO; D];
    for i in 0..D {
        for j in 0..D {
            if i + j < D {
                c[i + j] += a[i] * b[j];
            } else {
                c[i + j - D] += w * a[i] * b[j];
            }
        }
    }
    c
}

fn coeffs<E: BasedVectorSpace<BabyBear>>(e: E) -> Vec<BabyBear> {
    e.as_basis_coefficients_slice().to_vec()
}

#[test]
fn extension_products_equal_the_schoolbook_product() {
    let mut rng = StdRng::seed_from_u64(10);
    let ext10 = |c: &[BabyBear]| <Ef10 as BasedVectorSpace<BabyBear>>::from_basis_coefficients_slice(c).unwrap();
    let ext6 = |c: &[BabyBear]| <Ef6 as BasedVectorSpace<BabyBear>>::from_basis_coefficients_slice(c).unwrap();
    let max10 = ext10(&[BabyBear::NEG_ONE; 10]);
    assert_eq!(coeffs(max10 * max10), schoolbook::<10>(&[BabyBear::NEG_ONE; 10], &[BabyBear::NEG_ONE; 10], BabyBear::from_u32(11)));
    for _ in 0..1_000 {
        let (a, b): (Vec<BabyBear>, Vec<BabyBear>) = ((0..10).map(|_| rng.random()).collect(), (0..10).map(|_| rng.random()).collect());
        assert_eq!(coeffs(ext10(&a) * ext10(&b)), schoolbook::<10>(&a, &b, BabyBear::from_u32(11)));
        assert_eq!(ext10(&a).square(), ext10(&a) * ext10(&a));
        let (a, b) = (&a[..6], &b[..6]);
        assert_eq!(coeffs(ext6(a) * ext6(b)), schoolbook::<6>(a, b, BabyBear::from_u32(22)));
    }
}

/// The values at the edges of the centred form, in every position.
#[test]
fn degree_ten_products_at_the_edges() {
    let mut rng = StdRng::seed_from_u64(11);
    let w = BabyBear::from_u32(11);
    let ext10 = |c: &[BabyBear]| <Ef10 as BasedVectorSpace<BabyBear>>::from_basis_coefficients_slice(c).unwrap();
    // Monty forms 0, 1, P / 2, P / 2 + 1 and P - 1.
    let half = (BabyBear::ORDER_U32 - 1) / 2;
    let r_inv = BabyBear::from_u64(1 << 32).inverse();
    let edges = [0, 1, half, half + 1, BabyBear::ORDER_U32 - 1].map(|m| BabyBear::from_u32(m) * r_inv);
    for x in edges {
        for y in edges {
            let (a, b) = ([x; 10], [y; 10]);
            assert_eq!(coeffs(ext10(&a) * ext10(&b)), schoolbook::<10>(&a, &b, w));
        }
    }
    for _ in 0..20_000 {
        let a: [BabyBear; 10] = std::array::from_fn(|_| edges[rng.random_range(0..5)]);
        let b: [BabyBear; 10] = std::array::from_fn(|_| edges[rng.random_range(0..5)]);
        assert_eq!(coeffs(ext10(&a) * ext10(&b)), schoolbook::<10>(&a, &b, w));
        assert_eq!(coeffs(ext10(&a) * b[0]), a.iter().map(|x| *x * b[0]).collect::<Vec<_>>());
    }
}

/// Packed products give the scalar product in every lane.
#[test]
fn packed_degree_ten_products_match_the_scalar_product() {
    type Packed = <Ef10 as ExtensionField<BabyBear>>::ExtensionPacking;
    let lanes = <BabyBear as Field>::Packing::WIDTH;
    let unpack = |x: Packed| -> Vec<Ef10> { <Packed as PackedFieldExtension<BabyBear, Ef10>>::to_ext_iter([x]).collect() };
    let mut rng = StdRng::seed_from_u64(12);
    let mut draw = |edge: bool| -> Vec<Ef10> {
        let ends = [BabyBear::ZERO, BabyBear::ONE, BabyBear::NEG_ONE];
        let mut coeff = || if edge { ends[rng.random_range(0..3)] } else { rng.random() };
        (0..lanes).map(|_| <Ef10 as BasedVectorSpace<BabyBear>>::from_basis_coefficients_fn(|_| coeff())).collect()
    };
    for i in 0..2_000 {
        let (a, b) = (draw(i % 2 == 0), draw(i % 4 < 2));
        let (pa, pb): (Packed, Packed) = (PackedFieldExtension::from_ext_slice(&a), PackedFieldExtension::from_ext_slice(&b));
        let [product, scaled, square] = [pa * pb, pa * b[0], pa.square()].map(unpack);
        for l in 0..lanes {
            assert_eq!(product[l], a[l] * b[l]);
            assert_eq!(scaled[l], a[l] * b[0]);
            assert_eq!(square[l], a[l] * a[l]);
        }
    }
}
