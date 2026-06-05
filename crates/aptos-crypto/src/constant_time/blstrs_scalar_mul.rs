// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use blstrs::{G1Projective, Scalar};
use dudect_bencher::{
    rand::{seq::SliceRandom, CryptoRng, Rng, RngCore},
    BenchRng, Class, CtRunner,
};
use group::Group;
use num_bigint::BigUint;
use std::{hint::black_box, ops::Mul};

const BIT_SIZE: usize = 255;
const N: usize = 5_000;

/// 运行统计测试，检查 blst 在 G1 上的标量乘法是否有可检测的非常数时间行为。
/// 本函数为所有标量乘法选择随机基点。
pub fn run_bench_with_random_bases(runner: &mut CtRunner, rng: &mut BenchRng) {
    build_and_run_bench(runner, rng, true, N);
}

/// 运行统计测试，检查 blst 在 G1 上的标量乘法是否有可检测的非常数时间行为。
/// 本函数固定被乘基点为 G1 generator。
pub fn run_bench_with_fixed_bases(runner: &mut CtRunner, rng: &mut BenchRng) {
    build_and_run_bench(runner, rng, false, N);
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
        let opt = Scalar::from_bytes_le(<&[u8; NUM_BYTES]>::try_from(bytes.as_slice()).unwrap());
        if opt.is_some().unwrap_u8() == 1 {
            return opt.unwrap();
        }
        // 否则重新采样；这保持结果在有效的 k-bit 元素上均匀。
    }
}

/// WARNING: 这里沿用 dudect 示例中构造 testcase 的 "pattern"。用抛硬币决定选
/// "left" 还是 "right" 看起来有些别扭；需要结合 dudect 论文理解其统计模型。
/// 这些选择本来也可以由 framework 自身完成。先把输入排队、而不是生成后立即运行
/// benchmark，也只是该框架的用法，并不构成安全证明。
///
/// 注意：这里和 `zkcrypto` 文件有重复逻辑，技术上可以用 trait 或 macro 抽象，
/// 但 trait 方案可能较重。
pub fn build_and_run_bench(
    runner: &mut CtRunner,
    rng: &mut BenchRng,
    random_bases: bool,
    num_iters: usize,
) {
    let mut inputs: Vec<(Class, usize, Scalar, G1Projective)> = Vec::with_capacity(N);

    let min_num_bits_left = 1;
    let max_num_bits_left = 4;
    let num_bits_right = 200; //BIT_SIZE.div_ceil(2) + 1;
    eprintln!();
    eprintln!(
        "# of 1 bits in scalars for \"left\" class is in [{}, {})",
        min_num_bits_left, max_num_bits_left
    );
    eprintln!(
        "# of 1 bits in scalars for \"right\" class is always {}",
        num_bits_right
    );

    for _ in 0..num_iters {
        let base = if random_bases {
            G1Projective::random(&mut *rng)
        } else {
            G1Projective::generator()
        };
        let choice = rng.r#gen::<bool>();

        if choice {
            // WARNING: 当标量恰好为 0 时，`blstrs` 更快！
            let num_bits_left = rng.gen_range(min_num_bits_left..max_num_bits_left);
            inputs.push((
                Class::Left,
                num_bits_left,
                random_scalar_with_k_bits_set(rng, num_bits_left),
                base,
            ));
        } else {
            inputs.push((
                Class::Right,
                num_bits_right,
                random_scalar_with_k_bits_set(rng, num_bits_right),
                base,
            ));
        }
    }

    for (class, _k, sk, base) in inputs {
        runner.run_one(class, || {
            let _ = black_box(base.mul(&sk));
        })
    }
}
