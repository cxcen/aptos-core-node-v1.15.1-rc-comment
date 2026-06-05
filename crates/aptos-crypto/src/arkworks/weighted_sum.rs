// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 标量和椭圆曲线点的加权和辅助工具。

use ark_ec::{
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr, VariableBaseMSM as _,
};
use ark_ff::{Fp, FpConfig, PrimeField};

/// 用于计算元素 **weighted sum**（线性组合）的 trait。
pub trait WeightedSum: Copy {
    /// 线性组合中使用的 scalar 权重类型。
    type Scalar: PrimeField;

    /// 计算给定 bases 和 scalars 的加权和。
    /// 返回线性组合 `∑ s_i * b_i`；调用方必须保证两个切片长度一致且配对语义正确。
    fn weighted_sum(bases: &[Self], scalars: &[Self::Scalar]) -> Self;
}

impl<const N: usize, P: FpConfig<N>> WeightedSum for Fp<P, N> {
    type Scalar = Fp<P, N>;

    fn weighted_sum(bases: &[Self], scalars: &[Self::Scalar]) -> Self {
        assert_eq!(bases.len(), scalars.len());

        bases.iter().zip(scalars).map(|(b, s)| b * s).sum()
    }
}

impl<P: SWCurveConfig> WeightedSum for Affine<P> {
    type Scalar = P::ScalarField;

    fn weighted_sum(bases: &[Self], scalars: &[Self::Scalar]) -> Self {
        <Self as AffineRepr>::Group::msm(bases, scalars)
            .expect("MSM failed weighted_sum()")
            .into()
    }
}
