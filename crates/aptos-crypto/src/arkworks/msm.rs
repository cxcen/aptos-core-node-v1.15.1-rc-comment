// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 用于表示 multi-scalar multiplication (MSM) 输入的辅助工具。
//!
//! MSM 接收一组 bases 和对应 scalars，并计算它们的线性组合。本模块定义这类输入的简单容器；
//! 调用方必须保证 base/scalar 的配对语义来自同一个协议上下文。

use crate::{arkworks::random::sample_field_element, utils};
use anyhow::{bail, Result};
use ark_ec::AffineRepr;
use ark_ff::Zero;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::Rng;
use std::{collections::HashMap, fmt::Debug};

/// multi-scalar multiplication (MSM) 的输入；不要求 fixed-base。
///
/// MSM 输入包含：
/// * base elements 列表，以及
/// * scalar elements 列表，
/// 二者按位置一一配对。
///
/// 构造 `MsmInput` 的实现必须保证 `bases.len() == scalars.len()`。
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, PartialEq, Eq, Debug)]
pub struct MsmInput<
    B: CanonicalSerialize + CanonicalDeserialize,
    S: CanonicalSerialize + CanonicalDeserialize,
> {
    /// MSM 的 bases。
    pub bases: Vec<B>,
    /// MSM 的 scalars。
    pub scalars: Vec<S>,
}

impl<B, S> MsmInput<B, S>
where
    B: CanonicalSerialize + CanonicalDeserialize + Clone + Eq + Debug,
    S: CanonicalSerialize + CanonicalDeserialize + Clone + Eq + Debug,
{
    /// 返回该 MSM 输入中 base elements 的切片引用。
    #[inline]
    pub fn bases(&self) -> &[B] {
        &self.bases
    }

    /// 返回该 MSM 输入中 scalar elements 的切片引用。
    #[inline]
    pub fn scalars(&self) -> &[S] {
        &self.scalars
    }

    /// 从给定 bases 和 scalars 构造新的 MSM 输入。
    ///
    /// 如果 `bases` 和 `scalars` 长度不匹配，则返回错误。
    pub fn new(bases: Vec<B>, scalars: Vec<S>) -> Result<Self> {
        if bases.len() != scalars.len() {
            bail!(
                "MsmInput length mismatch: {} bases, {} scalars",
                bases.len(),
                scalars.len(),
            );
        }
        Ok(Self { bases, scalars })
    }
}

/// 将多个 `MsmInput` 合并为一个：第 i 个输入先乘以 `scales[i]`，再聚合。
/// 跨输入出现的相同 base 会合并（scalar 求和），scalar 为零的项会被丢弃。
///
/// 如果 `inputs.len() != scales.len()`，或合并后的 MSM 输入无效，则返回错误。
pub fn merge_msm_inputs_with_scales<A: AffineRepr>(
    inputs: &[MsmInput<A, A::ScalarField>],
    scales: &[A::ScalarField],
) -> Result<MsmInput<A, A::ScalarField>> {
    if inputs.len() != scales.len() {
        bail!(
            "inputs and scales length mismatch: {} inputs, {} scales",
            inputs.len(),
            scales.len(),
        );
    }
    let mut agg: HashMap<A, A::ScalarField> = HashMap::new();
    for (input, scale) in inputs.iter().zip(scales.iter()) {
        for (base, scalar) in input.bases().iter().zip(input.scalars().iter()) {
            let s = *scalar * scale;
            agg.entry(*base).and_modify(|s0| *s0 += s).or_insert(s);
        }
    }
    let (bases, scalars): (Vec<_>, Vec<_>) = agg.into_iter().filter(|(_, s)| !s.is_zero()).unzip();
    MsmInput::new(bases, scalars)
}

/// 采样随机 `beta`，使用 `[1, beta, beta^2, ...]` 作为 scales，并调用
/// `merge_msm_inputs_with_scales` 将多个 `MsmInput` 合并为一个。
/// 这里的 soundness 依赖调用方为批处理提供合适随机性。
pub fn merge_msm_inputs<A: AffineRepr, R: Rng>(
    inputs: &[MsmInput<A, A::ScalarField>],
    rng: &mut R,
) -> Result<MsmInput<A, A::ScalarField>> {
    let beta = sample_field_element(rng);
    let scales = utils::powers(beta, inputs.len());
    merge_msm_inputs_with_scales(inputs, &scales)
}

/// 使用 boolean scalars 的 MSM。
///
/// 将每个 `bool` 视为 0 或 1，并返回
/// `sum_i scalars[i] * bases[i]`.
///
/// # Arguments
/// * `bases` - curve points (affine)。
/// * `scalars` - 每个 base 对应一个 boolean；`true` 表示包含该 base，`false` 表示跳过。
///
/// # Panics
/// 在 debug builds 中，如果 `bases.len() != scalars.len()` 则 panic。
///
/// 未来版本的 `arkworks` 可能不再需要这个 helper。
pub fn msm_bool<A: AffineRepr>(bases: &[A], scalars: &[bool]) -> A::Group {
    // MSM 要求 bases 和 scalars 长度相同。
    debug_assert_eq!(
        bases.len(),
        scalars.len(),
        "bases and scalars must have the same length for MSM (got {} bases, {} scalars)",
        bases.len(),
        scalars.len()
    );

    let mut acc = A::Group::zero();
    for (base, &bit) in bases.iter().zip(scalars) {
        if bit {
            acc += base;
        }
    }
    acc
}
