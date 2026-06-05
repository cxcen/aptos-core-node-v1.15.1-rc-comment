// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    sigma_protocol,
    sigma_protocol::{homomorphism, homomorphism::EntrywiseMap, Witness},
};
use anyhow::Result;
use aptos_crypto::arkworks::msm::MsmInput;
use ark_ec::PrimeGroup;
use ark_ff::Zero;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::{fmt::Debug, hash::Hash};

/// `FixedBaseMsms` 表示输出可写成一个或多个 fixed-base multi-scalar multiplication (MSM)
/// 的 homomorphism，且这些 MSM 共享一致的 base 与 scalar 类型。
///
/// 这类 homomorphism 用于 sigma protocol 时，验证等式可通过 Schwartz-Zippel 风格的随机线性组合
/// 高效批量化。为此必须能按一致顺序遍历 proof 与 public statement 中的所有 MSM。
///
/// 通常 MSM bases 在协议早期固定，例如 powers of tau 或其他 public parameters，输入只改变
/// scalars。调用方必须保证 bases 与 statement/proof 属于同一 public parameter 集。
///
/// 该 trait 提供：
/// - 计算 homomorphism input 对应 MSM 表示的方法。
/// - 用于收集和展平 MSM 输出的统一 shape 抽象，供 sigma protocol batch verification 使用。
pub trait Trait:
    homomorphism::Trait<
    Codomain = Self::CodomainShape<Self::MsmOutput>,
    CodomainNormalized = Self::CodomainShape<Self::Base>,
>
{
    /// MSM base point 类型，例如 curve affine element；`CodomainNormalized` 为 `CodomainShape<Base>`。
    type Base: Copy + Eq + Hash + CanonicalSerialize + CanonicalDeserialize + Clone + Debug;

    /// MSM terms 中使用的 scalar 类型。
    type Scalar: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq + Zero;

    /// 单个 MSM 求值后的输出类型。当前代码中 `Codomain` 应等于 `CodomainShape<MsmOutput>`。
    type MsmOutput: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq + Zero;

    /// 表示 homomorphism 输出的 shape，并用内部类型 `T` 参数化。
    ///
    /// ### 概览
    /// homomorphism 的 codomain 经常是 nested structure，例如 `Vec<Vec<E::G1>>`。
    /// 对 `FixedBaseMsms` 而言，homomorphism 可分解为：
    ///
    /// Domain ─▶ Vec<Vec<MsmInput>> ─▶ Vec<Vec<E::G1>> = Codomain
    ///
    /// 为了高效 batch verification，需要把所有 MSM terms 汇总，并与 sigma proof 的 commitment
    /// （prover 第一条消息）及 public statement 合并。统一 shape 让 `Vec<Vec<T>>` 这类结构能以
    /// 确定顺序遍历，避免 transcript 和 MSM 合并顺序错配。
    ///
    /// ### TODO
    /// - 使用 `IntoIterator` 会导致 clone，性能可能不理想。
    type CodomainShape<T>: IntoIterator<Item = T>
        + CanonicalSerialize
        + CanonicalDeserialize
        + Clone
        + Debug
        + Eq
    where
        T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;

    /// 返回给定 homomorphism input 对应的 MSM terms。
    /// 这些 terms 可用于计算 homomorphism；sigma protocol 后续会额外合入 A 与 P^c。
    ///
    /// 结果保持 shape 结构，逐项执行 MSM evaluation 后即可得到 homomorphism output。
    fn msm_terms(
        &self,
        input: &Self::Domain,
    ) -> Result<Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>>;

    /// 对单个 MSM instance 求值。
    /// 当前实现总是使用 `E::G1Affine` 作为 base，未来可能用 enum 抽象 base 与 output。
    fn msm_eval(input: MsmInput<Self::Base, Self::Scalar>) -> Result<Self::MsmOutput>;

    /// 对一组 MSM inputs 逐项应用 `msm_eval`。
    fn apply_msm(
        &self, // TODO: might be able to get rid of this?
        msms: Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>,
    ) -> Result<Self::CodomainShape<Self::MsmOutput>>
    where
        Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>: EntrywiseMap<
            MsmInput<Self::Base, Self::Scalar>,
            Output<Self::MsmOutput> = Self::CodomainShape<Self::MsmOutput>,
        >,
    {
        msms.try_map(Self::msm_eval)
    }

    // 不同椭圆曲线库的命名不同，例如 arkworks/blstrs 可能叫 `C::batch_normalize()` 或
    // `C::normalize_batch()`。
    fn batch_normalize(msm_output: Vec<Self::MsmOutput>) -> Vec<Self::Base>;

    // 单输入时直接走该路径，比调用 `normalize_outputs` 略快。
    fn normalize_output(projective_output: Self::Codomain) -> Self::CodomainNormalized
    where
        Self::Codomain:
            EntrywiseMap<Self::MsmOutput, Output<Self::Base> = Self::CodomainNormalized>,
    {
        // 1. 收集所有 projective 元素。
        let msm_vec: Vec<Self::MsmOutput> = projective_output.clone().into_iter().collect();
        // TODO: 希望改成 `projective_output.iter().cloned().collect()`。

        // 2. 统一 batch normalize。
        let normalized_vec: Vec<Self::Base> = Self::batch_normalize(msm_vec);

        // 3. 用 normalized value 按原 shape 重建输出。
        let mut iter = normalized_vec.into_iter();

        projective_output.map(|_t| iter.next().expect("Not enough elements, somehow"))
    }

    fn normalize_outputs(projective_outputs: Vec<Self::Codomain>) -> Vec<Self::CodomainNormalized>
    where
        Self::Codomain:
            EntrywiseMap<Self::MsmOutput, Output<Self::Base> = Self::CodomainNormalized>,
    {
        // 1. 为每个 codomain 收集其扁平 MsmOutput，后续用于按原 shape 重建。
        let outputs_with_flat_outputs: Vec<(Self::Codomain, Vec<Self::MsmOutput>)> =
            projective_outputs
                .into_iter()
                .map(|c| {
                    let flat_output_vec: Vec<Self::MsmOutput> = c.clone().into_iter().collect();
                    (c, flat_output_vec)
                })
                .collect();

        // 2. 将所有元素展平成一个 Vec，只做一次 batch normalize。
        let all_outputs: Vec<Self::MsmOutput> = outputs_with_flat_outputs
            .iter()
            .flat_map(|(_, flat_output_vec)| flat_output_vec.clone())
            .collect();
        let normalized_output_vec: Vec<Self::Base> = Self::batch_normalize(all_outputs);
        let mut iter = normalized_output_vec.into_iter();

        // 3. 从同一个 normalized slice 重建每个 CodomainNormalized。
        outputs_with_flat_outputs
            .into_iter()
            .map(|(projective_output, _)| {
                projective_output.map(|_t| iter.next().expect("Not enough elements, somehow"))
            })
            .collect()
    }
}

// 为 `LiftHomomorphism` wrapper 实现 FixedBaseMsms。
// 这让 lifted homomorphism 可继续执行 MSM，并把实际 MSM 计算委托给底层 homomorphism 类型 `H`。
impl<H, LargerDomain> Trait for homomorphism::LiftHomomorphism<H, LargerDomain>
where
    H: Trait,
{
    type Base = H::Base;
    type CodomainShape<T>
        = H::CodomainShape<T>
    where
        T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;
    type MsmOutput = H::MsmOutput;
    type Scalar = H::Scalar;

    fn msm_terms(
        &self,
        input: &Self::Domain,
    ) -> Result<Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>> {
        let projected = (self.projection)(input);
        self.hom.msm_terms(&projected)
    }

    fn msm_eval(input: MsmInput<Self::Base, Self::Scalar>) -> Result<Self::MsmOutput> {
        H::msm_eval(input)
    }

    fn batch_normalize(msm_output: Vec<Self::MsmOutput>) -> Vec<Self::Base> {
        H::batch_normalize(msm_output)
    }
}

impl<H, LargerDomain> sigma_protocol::CurveGroupTrait
    for homomorphism::LiftHomomorphism<H, LargerDomain>
where
    H: sigma_protocol::CurveGroupTrait,
    LargerDomain: Witness<<H::Group as PrimeGroup>::ScalarField>,
{
    type Group = H::Group;

    fn dst(&self) -> Vec<u8> {
        homomorphism::domain_separate_dsts(b"Lift(", &[self.hom.dst()], b")")
    }
}
