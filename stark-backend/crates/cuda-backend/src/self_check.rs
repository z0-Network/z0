//! z0 fork, feature `pq128`: a check of the device kernels a GPU prover depends on, run before
//! the device is given a witness. Extension-field operations, the Poseidon2-24 permutation, a
//! batch NTT and P24 Merkle trees with row and coset leaves, plain and salted, run on a fixed
//! input; the results fold into one digest that a correct build computes on every device.

use std::sync::Arc;

use openvm_cuda_common::{
    copy::{MemCopyD2H, MemCopyH2D},
    stream::GpuDeviceCtx,
};
use openvm_stark_backend::{
    hasher_p24::{P24Sponge, P24_DIGEST_SIZE},
    MerkleLeaf,
};
use p3_baby_bear::default_babybear_poseidon2_24;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};

use crate::{
    base::DeviceMatrix,
    field_test::{ext_op_gpu, poseidon2_permute_gpu, ExtOp},
    hash_scheme::Poseidon2MerkleHash,
    merkle_tree::MerkleTreeGpu,
    ntt::batch_ntt,
    prelude::{EF, F, WIDTH},
};

pub const EXPECTED: [u32; P24_DIGEST_SIZE] = [
    1832580783, 114810565, 1500137267, 379986998, 713548354, 120064943, 103563833, 1820928379, 1081557553,
    1153490635, 1265486152, 523715996, 1058891460, 1021263746, 1781399660, 1849564659,
];

pub(crate) const WIDTH_M: usize = 13;
pub(crate) const LOG_HEIGHT: usize = 10;
pub(crate) const ROWS_PER_QUERY: usize = 4;
pub(crate) const SALT_WIDTH: usize = 10;

pub(crate) fn input(n: usize, seed: u64) -> Vec<F> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            F::from_u64(x >> 33)
        })
        .collect()
}

pub(crate) fn salts() -> Vec<F> {
    input(((1 << LOG_HEIGHT) / ROWS_PER_QUERY) * SALT_WIDTH, 5)
}

fn ext(v: &[F]) -> Vec<EF> {
    v.chunks_exact(10)
        .map(|c| EF::from_basis_coefficients_slice(c).unwrap())
        .collect()
}

/// The digest of the device results, or the first device error.
pub fn digest(ctx: &GpuDeviceCtx) -> Result<[u32; P24_DIGEST_SIZE], String> {
    Ok(fold(device_parts(ctx)?))
}

fn fold(parts: Vec<Vec<F>>) -> [u32; P24_DIGEST_SIZE] {
    let sponge = P24Sponge::new(default_babybear_poseidon2_24(), P24Sponge::LEAF_TAG);
    sponge.hash_generic(parts.into_iter().flatten()).map(|x| x.as_canonical_u32())
}

/// Results of the ext ops, the permutation, the NTT and the four trees, in that order.
fn device_parts(ctx: &GpuDeviceCtx) -> Result<Vec<Vec<F>>, String> {
    let err = |e: &dyn std::fmt::Display| e.to_string();
    let mut parts = Vec::new();
    let mut out: Vec<F> = Vec::new();

    let (a, b) = (ext(&input(10 << 9, 1)), ext(&input(10 << 9, 2)));
    for op in [ExtOp::Mul, ExtOp::Add, ExtOp::Sub, ExtOp::Inv, ExtOp::Pow, ExtOp::BaseMul] {
        for e in ext_op_gpu(op, &a, &b, 7, ctx).map_err(|e| err(&e))? {
            out.extend_from_slice(e.as_basis_coefficients_slice());
        }
    }

    let states: Vec<[F; WIDTH]> = input(WIDTH * 64, 3)
        .chunks_exact(WIDTH)
        .map(|c| core::array::from_fn(|i| c[i]))
        .collect();
    parts.push(std::mem::take(&mut out));
    for s in poseidon2_permute_gpu(&states, ctx).map_err(|e| err(&e))? {
        out.extend_from_slice(&s);
    }
    parts.push(std::mem::take(&mut out));

    let height = 1 << LOG_HEIGHT;
    let cols = input(WIDTH_M * height, 4);
    let d_ntt = cols.to_device_on(ctx).map_err(|e| err(&e))?;
    batch_ntt(&d_ntt, LOG_HEIGHT as u32, 0, WIDTH_M as u32, true, false, ctx);
    parts.push(d_ntt.to_host_on(ctx).map_err(|e| err(&e))?);

    for (leaf, salted) in [
        (MerkleLeaf::Row, false),
        (MerkleLeaf::Coset, false),
        (MerkleLeaf::Row, true),
        (MerkleLeaf::Coset, true),
    ] {
        let d = cols.to_device_on(ctx).map_err(|e| err(&e))?;
        let m = DeviceMatrix::new(Arc::new(d), height, WIDTH_M);
        let (s, w) = if salted { (salts(), SALT_WIDTH) } else { (Vec::new(), 0) };
        let tree = MerkleTreeGpu::<F, _>::new_with_salts::<Poseidon2MerkleHash>(m, ROWS_PER_QUERY, false, s, w, leaf, ctx)
            .map_err(|e| err(&e))?;
        for layer in &tree.digest_layers {
            for d in layer.to_host_on(ctx).map_err(|e| err(&e))? {
                out.extend_from_slice(&d);
            }
        }
        parts.push(std::mem::take(&mut out));
    }
    Ok(parts)
}

/// Runs the kernels on the current device and compares with the pinned digest. Any device
/// error, panic included, is a failure.
pub fn self_check(ctx: &GpuDeviceCtx) -> Result<(), String> {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| digest(ctx)));
    std::panic::set_hook(hook);
    match r {
        Ok(Ok(d)) if d == EXPECTED => Ok(()),
        Ok(Ok(d)) => Err(format!("device kernels give digest {:08x}.. instead of the pinned one", d[0])),
        Ok(Err(e)) => Err(format!("device kernels failed: {e}")),
        Err(_) => Err("device kernels panicked".into()),
    }
}

#[cfg(test)]
mod tests {
    use openvm_stark_backend::hasher::MerkleHasher;
    use openvm_stark_backend::hasher_p24::p24_merkle_hasher;
    use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
    use p3_field::Field;
    use p3_matrix::Matrix;
    use p3_symmetric::Permutation;

    use super::*;

    fn cpu_parts() -> Vec<Vec<F>> {
        let mut parts = Vec::new();
        let mut out: Vec<F> = Vec::new();
        let (a, b) = (ext(&input(10 << 9, 1)), ext(&input(10 << 9, 2)));
        let ops: [&dyn Fn(EF, EF) -> EF; 6] = [
            &|x, y| x * y,
            &|x, y| x + y,
            &|x, y| x - y,
            &|x, _| x.try_inverse().unwrap_or(EF::ZERO),
            &|x, _| x.exp_u64(7),
            &|x, y| x * <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&y)[0],
        ];
        for op in ops {
            for (x, y) in a.iter().zip(&b) {
                out.extend_from_slice(op(*x, *y).as_basis_coefficients_slice());
            }
        }

        parts.push(std::mem::take(&mut out));
        let perm = default_babybear_poseidon2_24();
        for c in input(WIDTH * 64, 3).chunks_exact(WIDTH) {
            let mut s: [F; WIDTH] = core::array::from_fn(|i| c[i]);
            perm.permute_mut(&mut s);
            out.extend_from_slice(&s);
        }
        parts.push(std::mem::take(&mut out));

        let height = 1 << LOG_HEIGHT;
        let cols = input(WIDTH_M * height, 4);
        let rows = p3_matrix::dense::RowMajorMatrix::new(
            (0..height * WIDTH_M).map(|i| cols[(i % WIDTH_M) * height + i / WIDTH_M]).collect(),
            WIDTH_M,
        );
        let evals = Radix2DitParallel::<F>::default().dft_batch(rows).to_row_major_matrix();
        for c in 0..WIDTH_M {
            out.extend((0..height).map(|r| evals.values[r * WIDTH_M + c]));
        }
        parts.push(std::mem::take(&mut out));

        let h = p24_merkle_hasher();
        let stride = height / ROWS_PER_QUERY;
        let all_salts = salts();
        for (leaf, salted) in [
            (MerkleLeaf::Row, false),
            (MerkleLeaf::Coset, false),
            (MerkleLeaf::Row, true),
            (MerkleLeaf::Coset, true),
        ] {
            let mut layer: Vec<_> = (0..stride)
                .map(|g| {
                    let rows: Vec<Vec<F>> = (0..ROWS_PER_QUERY)
                        .map(|t| (0..WIDTH_M).map(|c| cols[c * height + t * stride + g]).collect())
                        .collect();
                    let salt: &[F] = if salted { &all_salts[g * SALT_WIDTH..(g + 1) * SALT_WIDTH] } else { &[] };
                    leaf.query_digest(&h, &rows, salt)
                })
                .collect();
            loop {
                for d in &layer {
                    out.extend_from_slice(d);
                }
                if layer.len() == 1 {
                    break;
                }
                layer = layer.chunks_exact(2).map(|p| h.compress(p[0], p[1])).collect();
            }
            parts.push(std::mem::take(&mut out));
        }
        parts
    }

    #[test]
    fn device_kernels_match_the_cpu_and_the_pin() {
        let ctx = GpuDeviceCtx::for_current_device().expect("a CUDA device");
        let (gpu, cpu) = (device_parts(&ctx).expect("device kernels"), cpu_parts());
        let names = ["ext ops", "permutation", "ntt", "row tree", "coset tree", "salted row tree", "salted coset tree"];
        for ((name, g), c) in names.iter().zip(&gpu).zip(&cpu) {
            assert_eq!(g.len(), c.len(), "{name}: lengths");
            assert!(g == c, "{name}: first difference at {:?}", g.iter().zip(c).position(|(a, b)| a != b));
        }
        let gpu = fold(gpu);
        eprintln!("gpu self-check digest {gpu:?}");
        assert_eq!(gpu, EXPECTED);
        assert!(self_check(&ctx).is_ok());
    }
}
