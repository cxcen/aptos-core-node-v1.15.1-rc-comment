// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::Result;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Write,
};
use std::{convert::Infallible, fmt::Debug};

pub mod fixed_base_msms;
pub mod tuple;

/// `Homomorphism` 表示代数对象之间保持结构的映射。
///
/// 形式上，它是从 `Domain` 到 `Codomain` 的函数，并保持相关代数结构，例如 group、
/// ring 或 module 操作。
///
/// 在 sigma protocol 中，homomorphism 是核心构件，用来描述 proof 需要证明的代数关系。
///
/// `Codomain` 表示 homomorphism 的输出，它可能有多个等价表示，例如 projective 与 affine
/// group element。
///
/// `CodomainNormalized` 表示 codomain element 的 canonical/normalized 形式，该形式应当：
///
/// - 由输入唯一确定；
/// - 适合确定性序列化；
/// - 可稳定写入 Fiat-Shamir transcript 并用于 challenge 派生。
///
/// `normalize` 方法把 `Codomain` 转换为该 canonical 表示。
///
/// 这里要求 `CanonicalSerialize`，是为了把 homomorphism 的 public parameters
/// （通常是 MSM bases）写入 Fiat-Shamir transcript。调用方仍需保证这些 parameters 与
/// statement 和 proof 属于同一个协议实例。
pub trait Trait: CanonicalSerialize {
    type Domain;
    type Codomain;
    type CodomainNormalized;

    fn apply(&self, element: &Self::Domain) -> Result<Self::Codomain>;
    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized;
}

/// `LiftHomomorphism` 把定义在某个 `Domain` 上的 homomorphism `H` 适配到更大的
/// `LargerDomain`：先通过自然投影 `π` 提取 `Domain`，再应用 `H`。
/// 该投影本身也应保持所需的 homomorphism 结构。
///
/// 换言之，给定：
/// - homomorphism `h: Domain -> Codomain`
/// - homomorphism `π: LargerDomain -> Domain`
///
/// `LiftHomomorphism` 表示组合映射：
/// `h ∘ π : LargerDomain -> Codomain`.
///
/// # 示例
///
/// 常见场景是 `LargerDomain` 是 `X × Y` 这样的笛卡尔积，投影为 `(x, y) ↦ x`。
/// 此时 `LiftHomomorphism` 让 `h` 作用在 pair 的第一个分量上，即 `(h ∘ π)(x,y) = h(x)`。
///
/// 该方法自然可推广到任意 homomorphism 组合，但当前不需要引入完整形式化。
/// 这里不 derive `Eq`，因为函数指针比较在此上下文中没有实际意义。
#[derive(Debug, Clone)]
pub struct LiftHomomorphism<H, LargerDomain>
where
    H: Trait,
{
    pub hom: H,
    pub projection: fn(&LargerDomain) -> H::Domain,
}

// 序列化时只关心定义 homomorphism 的 public bases，因此完全忽略 `projection`。
impl<H, LargerDomain> CanonicalSerialize for LiftHomomorphism<H, LargerDomain>
where
    H: Trait,
{
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        self.hom.serialize_with_mode(&mut writer, compress)
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        self.hom.serialized_size(compress)
    }
}

/// 通过组合原 homomorphism 与 projection，为 `LiftHomomorphism` 实现 `Homomorphism`。
///
/// 对输入 `x` 应用 `LiftHomomorphism`，等价于先计算 `projection(x)`，再把结果交给 `hom`。
impl<H, LargerDomain> Trait for LiftHomomorphism<H, LargerDomain>
where
    H: Trait,
{
    type Codomain = H::Codomain;
    type CodomainNormalized = H::CodomainNormalized;
    type Domain = LargerDomain;

    fn apply(&self, input: &Self::Domain) -> Result<Self::Codomain> {
        let projected = (self.projection)(input);
        self.hom.apply(&projected)
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        H::normalize(&self.hom, value)
    }
}

/// 支持对内部元素执行 entrywise mapping 的类型 trait。
///
/// 给定该类型的值，可以独立映射每个 entry，生成形状相同但内部类型可能不同的新值。
pub trait EntrywiseMap<T>: Sized {
    /// 将内部元素映射为 `U` 后的结果类型。
    type Output<U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq>;

    /// 用 `f` 映射每个 entry；默认实现委托给错误类型为 `Infallible` 的 `try_map`。
    fn map<U, F>(self, mut f: F) -> Self::Output<U>
    where
        F: FnMut(T) -> U,
        U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq,
    {
        self.try_map::<U, Infallible, _>(|x| Ok(f(x))).unwrap()
    }

    /// 类似 `map`，但闭包返回 `Result`，遇到第一个错误时短路。
    fn try_map<U, E, F>(self, f: F) -> Result<Self::Output<U>, E>
    where
        F: FnMut(T) -> Result<U, E>,
        U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;
}

// ===============================================================================
// ============================= BEGIN: TRIVIAL SHAPE ============================
// ===============================================================================

/// 单值的 trivial wrapper。
/// 当 homomorphism 的 codomain 类似 `E::G1` 这种单个值时，用它统一 shape 接口。
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct TrivialShape<T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq>(pub T);

/// 为 `TrivialShape` 实现 `EntrywiseMap`，只映射内部单个值。
impl<T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq> EntrywiseMap<T>
    for TrivialShape<T>
{
    type Output<U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq> =
        TrivialShape<U>;

    fn try_map<U, E, F>(self, mut f: F) -> Result<Self::Output<U>, E>
    where
        F: FnMut(T) -> Result<U, E>,
        U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq,
    {
        Ok(TrivialShape(f(self.0)?))
    }
}

/// 为 `TrivialShape` 实现 `IntoIterator`，产生单元素 iterator。
impl<T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq> IntoIterator
    for TrivialShape<T>
{
    type IntoIter = std::iter::Once<T>;
    type Item = T;

    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(self.0)
    }
}

// ===============================================================================
// ============================= END: TRIVIAL SHAPE ==============================
// ===============================================================================

/// 为 composite homomorphism 构造 domain-separation tag。
/// 每个子 DST 前都会写入 big-endian 长度，避免 `[a|b]` 与 `[ab|]` 这类拼接歧义碰撞。
#[inline]
pub fn domain_separate_dsts(prefix: &[u8], parts: &[Vec<u8>], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::from(prefix);
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out.extend_from_slice(suffix);
    out
}
