// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 有界区间上的 baby-step giant-step (BSGS) 离散对数。
//!
//! 本模块恢复满足 `H = x*G` 且 `0 <= x < range_limit` 的 `x`。baby-step 表保存
//! `j*G` 的压缩点，`j in [0, m)`；giant-step 循环计算 `H - i*m*G`，
//! `i in [0, n)`，归一化后查表，命中时得到 `x = i*m + j`。这里
//! `n = ceil(range_limit / m)`。文献中常见的 `m ≈ sqrt(range_limit)` 适合一次性计算；
//! 本实现复用固定表大小，调用方需要确认该表覆盖自己的 range proof/chunk 解密上界。

use super::table::BabyStepTable;
use ark_ec::CurveGroup;

/// batched rolling 算法默认批大小。
pub const DEFAULT_BSGS_SERIALIZATION_BATCH_SIZE: usize = 512;

/// 基础 BSGS，每次执行一个 giant-step。
/// 若找到 `H = x*G` 且 `0 <= x < range_limit` 的 `x` 则返回 `Some(x)`，否则返回 `None`。
#[allow(non_snake_case)]
pub fn dlog<C: CurveGroup>(tbl: &BabyStepTable<C::Affine>, H: C, range_limit: u64) -> Option<u64> {
    let n = range_limit.div_ceil(tbl.table_size as u64);
    let mut gamma = H;
    for i in 0..n {
        let aff = gamma.into_affine();
        if let Some(j) = tbl.get(&aff) {
            return Some(i * tbl.table_size as u64 + j as u64);
        }
        gamma += C::from(tbl.G_neg_table_size);
    }
    None
}

/// 对多个 target 求离散对数。
/// 当前委托给跨 target 的 batched rolling 实现；任意 target 未命中时整体返回 `None`。
#[allow(non_snake_case)]
pub fn dlog_vec<C: CurveGroup>(
    tbl: &BabyStepTable<C::Affine>,
    H_vec: &[C],
    range_limit: u64,
) -> Option<Vec<u64>> {
    // 朴素实现会逐个调用 `dlog`；保留这段作为对照，实际路径使用批量归一化版本。
    // let mut result = Vec::with_capacity(H_vec.len());
    // for H in H_vec {
    //     result.push(dlog(tbl, *H, range_limit)?);
    // }
    // Some(result)
    dlog_vec_batched_rolling_with_batch_size(
        tbl,
        H_vec,
        range_limit,
        DEFAULT_BSGS_SERIALIZATION_BATCH_SIZE,
    )
}

/// 单 target 的 batched rolling BSGS，不跨 target 合批。
/// 每个 giant-step chunk 最多包含 `batch_size` 个点，并用 batch normalization 降低归一化成本。
#[allow(non_snake_case)]
fn dlog_batched_rolling_single<C: CurveGroup>(
    tbl: &BabyStepTable<C::Affine>,
    H: C,
    range_limit: u64,
    batch_size: usize,
) -> Option<u64> {
    let n = range_limit.div_ceil(tbl.table_size as u64);
    let mut gamma = H;
    let mut batch = Vec::<C>::new();

    for chunk_start in (0..n).step_by(batch_size) {
        let actual_batch = (n - chunk_start).min(batch_size as u64) as usize;
        batch.clear();
        batch.reserve(actual_batch);

        for _ in 0..actual_batch {
            batch.push(gamma);
            gamma += C::from(tbl.G_neg_table_size);
        }

        let normalized = C::normalize_batch(&batch);
        for j in 0..actual_batch {
            if let Some(baby_j) = tbl.get(&normalized[j]) {
                return Some((chunk_start + j as u64) * tbl.table_size as u64 + baby_j as u64);
            }
        }
    }
    None
}

/// 只在每个 target 内部合批。
/// 对 `H_vec` 中每个 `H` 分别运行 batched rolling 算法，不跨 target 合并 batch。
#[allow(non_snake_case)]
pub fn dlog_vec_batched<C: CurveGroup>(
    tbl: &BabyStepTable<C::Affine>,
    H_vec: &[C],
    range_limit: u64,
    batch_size: usize,
) -> Option<Vec<u64>> {
    let mut result = Vec::with_capacity(H_vec.len());
    for H in H_vec {
        result.push(dlog_batched_rolling_single(
            tbl,
            *H,
            range_limit,
            batch_size,
        )?);
    }
    Some(result)
}

/// 跨所有 target 合批的 rolling BSGS，批大小可配置。
/// 对每个 giant-step chunk，先为所有尚未求解的 target 构建一个 batch，再统一归一化并查表。
/// 当 `k = 0, b, 2b, ...` 时，batch 中包含每个 target 的 `gamma` 及后续 step，
/// 每步执行 `gamma -= m*G`；若某个点命中 baby table，则返回 `(k+j)*m + baby_j`。
/// 与 `dlog_vec_batched` 相比，该函数会跨 target 合并归一化开销。
#[allow(non_snake_case)]
pub fn dlog_vec_batched_rolling_with_batch_size<C: CurveGroup>(
    tbl: &BabyStepTable<C::Affine>,
    H_vec: &[C],
    range_limit: u64,
    batch_size: usize,
) -> Option<Vec<u64>> {
    if H_vec.is_empty() {
        return Some(vec![]);
    }

    let n = range_limit.div_ceil(tbl.table_size as u64);
    let number_of_dlogs = H_vec.len();

    let mut result: Vec<Option<u64>> = vec![None; number_of_dlogs];
    let mut unsolved: Vec<usize> = (0..number_of_dlogs).collect();
    let mut gamma_vec: Vec<C> = H_vec.to_vec();
    // 预分配一次，避免热循环中重新分配。
    let mut batch = Vec::<C>::with_capacity(number_of_dlogs * batch_size);

    for chunk_start in (0..n).step_by(batch_size) {
        if unsolved.is_empty() {
            break;
        }

        let actual_batch = (n - chunk_start).min(batch_size as u64) as usize;
        batch.clear();
        debug_assert!(batch.capacity() >= unsolved.len() * actual_batch);

        for &t in &unsolved {
            let mut g = gamma_vec[t];
            for _ in 0..actual_batch {
                batch.push(g);
                g += C::from(tbl.G_neg_table_size);
            }
            gamma_vec[t] = g;
        }

        let normalized = C::normalize_batch(&batch);
        for (batch_idx, &result_idx) in unsolved.iter().enumerate() {
            if result[result_idx].is_some() {
                continue;
            }
            for j in 0..actual_batch {
                let idx = batch_idx * actual_batch + j;
                if let Some(baby_j) = tbl.get(&normalized[idx]) {
                    result[result_idx] =
                        Some((chunk_start + j as u64) * tbl.table_size as u64 + baby_j as u64);
                    break;
                }
            }
        }
        unsolved.retain(|&r| result[r].is_none());
    }

    result.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dlog;
    use ark_bn254::{G1Affine, G1Projective};
    use ark_ec::{AffineRepr, PrimeGroup};

    /// 穷举检查：用小表恢复 `[0, range_limit)` 内每个 `x` 的 dlog。
    #[allow(non_snake_case)]
    #[test]
    fn test_bsgs_bn254_exhaustive() {
        let G = G1Affine::generator();
        let range_limit = 1 << 8;

        let baby_table = dlog::table::BabyStepTable::new(G, 1 << 4);

        // 测试从 0 到 `range_limit - 1` 的所有 `x`。
        for x in 0..range_limit {
            let H = G * ark_bn254::Fr::from(x);

            let recovered = dlog::<G1Projective>(&baby_table, H, range_limit)
                .expect("Failed to recover discrete log");

            assert_eq!(recovered, x, "Discrete log mismatch for x = {}", x);
        }
    }

    /// `dlog_vec` 与 `dlog_vec_batched` 必须一致。
    #[allow(non_snake_case)]
    #[test]
    fn test_dlog_vec_batched_matches_dlog_vec() {
        let G = G1Projective::generator();
        let range_limit = 1 << 12;
        let baby_table = dlog::table::BabyStepTable::new(G.into_affine(), 1 << 6);

        for num_targets in [1, 4, 16] {
            let xs: Vec<u64> = (0..num_targets)
                .map(|i| (i as u64) * 17 % range_limit)
                .collect();
            let Hs: Vec<G1Projective> = xs.iter().map(|&x| G * ark_bn254::Fr::from(x)).collect();

            let expected = dlog_vec(&baby_table, &Hs, range_limit).expect("dlog_vec failed");
            let batched = dlog_vec_batched(
                &baby_table,
                &Hs,
                range_limit,
                DEFAULT_BSGS_SERIALIZATION_BATCH_SIZE,
            )
            .expect("dlog_vec_batched failed");
            assert_eq!(
                expected, batched,
                "dlog_vec vs dlog_vec_batched for num_targets={}",
                num_targets
            );
        }
    }

    /// `dlog_vec_batched_rolling_with_batch_size` 在不同 batch size 下必须与 `dlog_vec` 一致。
    #[allow(non_snake_case)]
    #[test]
    fn test_dlog_vec_batched_rolling_with_batch_size_matches() {
        let G = G1Projective::generator();
        let range_limit = 1 << 12;
        let baby_table = dlog::table::BabyStepTable::new(G.into_affine(), 1 << 6);

        for num_targets in [1, 4, 8] {
            let xs: Vec<u64> = (0..num_targets)
                .map(|i| (i as u64) * 17 % range_limit)
                .collect();
            let Hs: Vec<G1Projective> = xs.iter().map(|&x| G * ark_bn254::Fr::from(x)).collect();

            let expected = dlog_vec(&baby_table, &Hs, range_limit).expect("dlog_vec failed");
            for &batch_size in &[8, 64, 256, 2048] {
                let rolling = dlog_vec_batched_rolling_with_batch_size(
                    &baby_table,
                    &Hs,
                    range_limit,
                    batch_size,
                )
                .expect("dlog_vec_batched_rolling_with_batch_size failed");
                assert_eq!(
                    expected, rolling,
                    "rolling_with_batch_size({}) for num_targets={}",
                    batch_size, num_targets
                );
            }
        }
    }
}
