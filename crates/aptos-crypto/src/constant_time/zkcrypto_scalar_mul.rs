// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use bls12_381::{G1Projective, Scalar};
use dudect_bencher::{
    rand::{seq::SliceRandom, CryptoRng, Rng, RngCore},
    BenchRng, Class, CtRunner,
};
use num_bigint::BigUint;
use std::{hint::black_box, ops::Mul};

const BIT_SIZE: usize = 255;

/// 运行统计测试，检查 zkcrypto 在 G1 上的标量乘法是否有可检测的非常数时间行为。
/// 该测试关注依赖 secret 的分支/访存迹象；通过测试不等于完整侧信道证明。
pub fn run_bench(runner: &mut CtRunner, rng: &mut BenchRng) {
    build_and_run_bench(runner, rng, |sk, g1| g1.mul(sk));
}

fn random_scalar_with_k_bits_set<R: CryptoRng + RngCore>(rng: &mut R, k: usize) -> Scalar {
    const NUM_BYTES: usize = BIT_SIZE.div_ceil(8);
    // 注意：如果 k == 255，则所有 bit 都会被置为 1，导致无限循环
    // （即排序后的 `selected` 总是 [0, 1, ..., 254]）。
    assert!(
        k < BIT_SIZE,
        "k must be < the field's bit size {}",
        BIT_SIZE
    );

    loop {
        // 均匀选择 k 个不同的 bit 位置。
        let mut positions: Vec<u64> = (0..(BIT_SIZE as u64)).collect();
        positions.shuffle(rng);
        let selected = &positions[..k];

        // 构造只在这些位置置位的整数。
        let mut bigint = BigUint::default();
        for &bit in selected {
            bigint.set_bit(bit, true);
        }

        // 仅当该整数 < modulus 时接受，即它是有效的 canonical representative。
        let mut bytes = bigint.to_bytes_le();
        while bytes.len() < NUM_BYTES {
            bytes.push(0u8);
        }
        let opt = Scalar::from_bytes(<&[u8; NUM_BYTES]>::try_from(bytes.as_slice()).unwrap());
        if opt.is_some().unwrap_u8() == 1 {
            return opt.unwrap();
        }
        // 否则重新采样；这保持结果在有效的 k-bit 元素上均匀。
    }
}

/// WARNING: 参见 blstrs_scalar_mul.rs 中 `build_and_run_bench` 的说明。
fn build_and_run_bench<F>(runner: &mut CtRunner, rng: &mut BenchRng, scalar_mul_fn: F)
where
    F: Fn(&Scalar, &G1Projective) -> G1Projective,
{
    let g1 = G1Projective::generator();

    const N: usize = 10_000;

    let mut inputs: Vec<(Class, usize, Scalar, G1Projective)> = Vec::with_capacity(N);

    let min_num_bits_left = 0;
    let max_num_bits_left = 4;
    let num_bits_right = BIT_SIZE.div_ceil(2) + 1;
    eprintln!();
    eprintln!(
        "# of 1 bits in scalars for \"left\" class is in [{}, {})",
        min_num_bits_left, max_num_bits_left
    );
    eprintln!(
        "# of 1 bits in scalars for \"right\" class is always {}",
        num_bits_right
    );
    for _ in 0..N {
        let choice = rng.r#gen::<bool>();

        if choice {
            let num_bits_left = rng.gen_range(min_num_bits_left..max_num_bits_left);
            inputs.push((
                Class::Left,
                num_bits_left,
                random_scalar_with_k_bits_set(rng, num_bits_left),
                g1,
            ));
        } else {
            inputs.push((
                Class::Right,
                num_bits_right,
                random_scalar_with_k_bits_set(rng, num_bits_right),
                g1,
            ));
        }
    }

    for (class, _k, sk, base) in inputs {
        runner.run_one(class, || {
            black_box(scalar_mul_fn(&sk, &base));
        })
    }
}
