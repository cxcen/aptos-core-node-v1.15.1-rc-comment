// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use blst::blst_fp12;
use blstrs::{Fp12, G1Affine, G2Affine, Gt};
use group::prime::PrimeCurveAffine;
use rayon::{prelude::*, ThreadPool};

/// 使用 `pool` 中的多线程计算 multi-pairing `prod_{i=1}^n e(a_i, b_i)`。
/// 该 helper 只做 pairing 聚合；调用方仍需保证 pairing 输入顺序、public parameters
/// 和 proof transcript 已正确绑定。
pub fn parallel_multi_pairing_slice(
    terms: &[(&G1Affine, &G2Affine)],
    pool: &ThreadPool,
    min_length: usize,
) -> Gt {
    let res = pool.install(|| {
        terms
            .par_iter()
            .with_min_len(min_length)
            .map(|(p, q)| {
                if (p.is_identity() | q.is_identity()).into() {
                    // 将包含 zero 的 pairing 定义为 one，与 `pairing` 的行为保持一致。
                    blst_fp12::default()
                } else {
                    blst_fp12::miller_loop(q.as_ref(), p.as_ref())
                }
            })
            .reduce(|| blst_fp12::default(), |acc, val| acc * val)
    });

    let out = blst_fp12::final_exp(&res);
    Fp12::from(out).into()
}
