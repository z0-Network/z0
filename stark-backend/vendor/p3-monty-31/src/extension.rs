use p3_field::extension::{
    BinomiallyExtendable, BinomiallyExtendableAlgebra, HasTwoAdicBinomialExtension,
    HasTwoAdicQuinticExtension, QuinticExtendableAlgebra, QuinticTrinomialExtendable,
};
use p3_field::{
    PrimeCharacteristicRing, TwoAdicField, field_to_array, packed_mod_add, packed_mod_sub,
};

use crate::utils::{add, sub};
use crate::{
    BinomialExtensionData, FieldParameters, MontyField31, TrinomialQuinticData, TwoAdicData,
    base_mul_packed, octic_mul_packed, quartic_mul_packed, quintic_mul_packed,
    quintic_mul_packed_trinomial,
};

// If a field implements BinomialExtensionData<WIDTH> then there is a natural
// field extension of degree WIDTH we can define.
// We perform no checks to make sure the data given in BinomialExtensionData<WIDTH> is valid and
// corresponds to an actual field extension. Ensuring that is left to the implementer.

impl<const WIDTH: usize, FP> BinomiallyExtendableAlgebra<Self, WIDTH> for MontyField31<FP>
where
    FP: BinomialExtensionData<WIDTH> + FieldParameters,
{
    #[inline(always)]
    fn binomial_mul(a: &[Self; WIDTH], b: &[Self; WIDTH], res: &mut [Self; WIDTH], _w: Self) {
        match WIDTH {
            4 => quartic_mul_packed(a, b, res),
            5 => quintic_mul_packed(a, b, res),
            8 => octic_mul_packed(a, b, res),
            #[cfg(all(feature = "z0-pq-ext", target_arch = "x86_64", target_feature = "avx2"))]
            10 => crate::decic_avx2::mul(a, b, res),
            #[cfg(all(feature = "z0-pq-ext", target_arch = "aarch64", target_feature = "neon"))]
            10 => crate::decic_neon::mul(a, b, res),
            #[cfg(feature = "z0-pq-ext")]
            _ => z0_generic_binomial_mul::<FP, WIDTH>(a, b, res),
            #[cfg(not(feature = "z0-pq-ext"))]
            _ => panic!("Unsupported binomial extension degree: {}", WIDTH),
        }
    }

    #[inline(always)]
    fn binomial_add(a: &[Self; WIDTH], b: &[Self; WIDTH]) -> [Self; WIDTH] {
        let mut res = [Self::ZERO; WIDTH];
        // z0 fork: `packed_mod_add` only supports widths up to 8.
        #[cfg(feature = "z0-pq-ext")]
        if WIDTH > 8 {
            for i in 0..WIDTH {
                res[i] = a[i] + b[i];
            }
            return res;
        }
        unsafe {
            // Safe as Self is repr(transparent) and stores a single u32.
            let a: &[u32; WIDTH] = &*(a.as_ptr() as *const [u32; WIDTH]);
            let b: &[u32; WIDTH] = &*(b.as_ptr() as *const [u32; WIDTH]);
            let res: &mut [u32; WIDTH] = &mut *(res.as_mut_ptr() as *mut [u32; WIDTH]);

            packed_mod_add(a, b, res, FP::PRIME, add::<FP>);
        }
        res
    }

    #[inline(always)]
    fn binomial_sub(a: &[Self; WIDTH], b: &[Self; WIDTH]) -> [Self; WIDTH] {
        let mut res = [Self::ZERO; WIDTH];
        // z0 fork: `packed_mod_sub` only supports widths up to 8.
        #[cfg(feature = "z0-pq-ext")]
        if WIDTH > 8 {
            for i in 0..WIDTH {
                res[i] = a[i] - b[i];
            }
            return res;
        }
        unsafe {
            // Safe as Self is repr(transparent) and stores a single u32.
            let a: &[u32; WIDTH] = &*(a.as_ptr() as *const [u32; WIDTH]);
            let b: &[u32; WIDTH] = &*(b.as_ptr() as *const [u32; WIDTH]);
            let res: &mut [u32; WIDTH] = &mut *(res.as_mut_ptr() as *mut [u32; WIDTH]);

            packed_mod_sub(a, b, res, FP::PRIME, sub::<FP>);
        }
        res
    }

    #[inline(always)]
    fn binomial_base_mul(lhs: [Self; WIDTH], rhs: Self) -> [Self; WIDTH] {
        let mut res = [Self::ZERO; WIDTH];
        #[cfg(all(feature = "z0-pq-ext", target_arch = "x86_64", target_feature = "avx2"))]
        if WIDTH == 10 {
            crate::decic_avx2::base_mul(&lhs, rhs, &mut res);
            return res;
        }
        #[cfg(all(feature = "z0-pq-ext", target_arch = "aarch64", target_feature = "neon"))]
        if WIDTH == 10 {
            crate::decic_neon::base_mul(&lhs, rhs, &mut res);
            return res;
        }
        base_mul_packed(lhs, rhs, &mut res);
        res
    }
}

impl<const WIDTH: usize, FP> BinomiallyExtendable<WIDTH> for MontyField31<FP>
where
    FP: BinomialExtensionData<WIDTH> + FieldParameters,
{
    const W: Self = FP::W;

    const DTH_ROOT: Self = FP::DTH_ROOT;

    const EXT_GENERATOR: [Self; WIDTH] = FP::EXT_GENERATOR;
}

impl<const WIDTH: usize, FP> HasTwoAdicBinomialExtension<WIDTH> for MontyField31<FP>
where
    FP: BinomialExtensionData<WIDTH> + TwoAdicData + FieldParameters,
{
    const EXT_TWO_ADICITY: usize = FP::EXT_TWO_ADICITY;

    fn ext_two_adic_generator(bits: usize) -> [Self; WIDTH] {
        assert!(bits <= Self::EXT_TWO_ADICITY);
        if bits <= FP::TWO_ADICITY {
            field_to_array(Self::two_adic_generator(bits))
        } else {
            FP::TWO_ADIC_EXTENSION_GENERATORS.as_ref()[bits - FP::TWO_ADICITY - 1]
        }
    }
}

impl<FP> QuinticExtendableAlgebra<Self> for MontyField31<FP>
where
    FP: TrinomialQuinticData + FieldParameters,
{
    #[inline(always)]
    fn quintic_mul(a: &[Self; 5], b: &[Self; 5], res: &mut [Self; 5]) {
        quintic_mul_packed_trinomial(a, b, res);
    }
}

impl<FP> QuinticTrinomialExtendable for MontyField31<FP>
where
    FP: TrinomialQuinticData + FieldParameters,
{
    const FROBENIUS_COEFFS: [[Self; 5]; 4] = FP::FROBENIUS_COEFFS;

    const EXT_GENERATOR: [Self; 5] = FP::EXT_GENERATOR;
}

impl<FP> HasTwoAdicQuinticExtension for MontyField31<FP>
where
    FP: TrinomialQuinticData + TwoAdicData + FieldParameters,
{
    const EXT_TWO_ADICITY: usize = FP::EXT_TWO_ADICITY;

    fn ext_two_adic_generator(bits: usize) -> [Self; 5] {
        assert!(bits <= Self::EXT_TWO_ADICITY);
        if bits <= FP::TWO_ADICITY {
            field_to_array(Self::two_adic_generator(bits))
        } else {
            FP::TWO_ADIC_EXTENSION_GENERATORS.as_ref()[bits - FP::TWO_ADICITY - 1]
        }
    }
}

/// z0 fork: multiplication in `F[X] / (X^WIDTH - W)` for degrees without a dedicated
/// (packed) implementation (6 and 10 for BabyBear). Coefficient `k` of the product is the
/// length-`WIDTH` dot product of `a` with `(b_k, ..., b_0, W b_{WIDTH-1}, ..., W b_{k+1})`, so
/// every output coefficient costs one delayed-reduction Montgomery dot product (`WIDTH` 64-bit
/// multiply-adds, one reduction) instead of `WIDTH` separately reduced products and additions.
/// Same field arithmetic as the schoolbook formula; checked against it in the z0 tests.
#[cfg(feature = "z0-pq-ext")]
#[inline]
fn z0_generic_binomial_mul<FP, const WIDTH: usize>(
    a: &[MontyField31<FP>; WIDTH],
    b: &[MontyField31<FP>; WIDTH],
    res: &mut [MontyField31<FP>; WIDTH],
) where
    FP: BinomialExtensionData<WIDTH> + FieldParameters,
{
    // rot = (W b_{WIDTH-1}, ..., W b_1, b_0, b_1, ..., b_{WIDTH-1}) reversed in the sense that
    // coefficient k reads the window rot[WIDTH-1-k .. 2*WIDTH-1-k] against a reversed:
    // c_k = sum_i a_i * rot'[k - i]  with rot'[m] = b_m (m >= 0), W b_{m+WIDTH} (m < 0).
    let mut ext = [MontyField31::<FP>::ZERO; 64];
    debug_assert!(2 * WIDTH <= 64);
    // ext[t] = rot'[t - (WIDTH - 1)] for t in 0..2*WIDTH-1
    for t in 0..WIDTH - 1 {
        ext[t] = FP::mul_w(b[t + 1]);
    }
    for t in 0..WIDTH {
        ext[WIDTH - 1 + t] = b[t];
    }
    let mut a_rev = [MontyField31::<FP>::ZERO; WIDTH];
    for i in 0..WIDTH {
        a_rev[i] = a[WIDTH - 1 - i];
    }
    for k in 0..WIDTH {
        // c_k = sum_i a_i ext[k - i + WIDTH - 1] = sum_j a_rev[j] ext[k + j]   (j = WIDTH-1-i)
        let window: &[MontyField31<FP>; WIDTH] = ext[k..k + WIDTH].try_into().unwrap();
        res[k] = MontyField31::<FP>::dot_product::<WIDTH>(&a_rev, window);
    }
}

/// z0 fork: the plain schoolbook product, kept as the reference for tests.
#[cfg(feature = "z0-pq-ext")]
#[doc(hidden)]
pub fn z0_schoolbook_binomial_mul<FP, const WIDTH: usize>(
    a: &[MontyField31<FP>; WIDTH],
    b: &[MontyField31<FP>; WIDTH],
) -> [MontyField31<FP>; WIDTH]
where
    FP: BinomialExtensionData<WIDTH> + FieldParameters,
{
    let mut acc = [MontyField31::<FP>::ZERO; WIDTH];
    for i in 0..WIDTH {
        for j in 0..WIDTH {
            let prod = a[i] * b[j];
            if i + j >= WIDTH {
                acc[i + j - WIDTH] += FP::mul_w(prod);
            } else {
                acc[i + j] += prod;
            }
        }
    }
    acc
}
