// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    sigma_protocol,
    sigma_protocol::homomorphism::{self, fixed_base_msms, EntrywiseMap},
};
use anyhow::Result;
use aptos_crypto::arkworks::msm::MsmInput;
use ark_ec::CurveGroup;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, Read, SerializationError, Valid,
};
use ark_std::io::Write;
use rand_core::{CryptoRng, RngCore};
use std::fmt::Debug;

/// `TupleHomomorphism` 将两个具有相同 domain 的 homomorphism 组合成一个输出 codomain tuple
/// 的 homomorphism。
///
/// 形式化地，给定：
/// - `h1: Domain -> Codomain1`
/// - `h2: Domain -> Codomain2`
///
/// 可得到新的 homomorphism `h: Domain -> (Codomain1, Codomain2)`，定义为
/// `h(x) = (h1(x), h2(x))`.
///
/// 从 category-theoretic 角度看，这是 diagonal map
/// `Δ: Domain -> Domain × Domain` 与 product map `h1 × h2` 的 composition。
/// 该结构只组合局部 sigma protocol 关系；调用方仍需确保同一个 Fiat-Shamir transcript、
/// domain separator、public parameters、player index/weight/threshold 上下文被外层绑定。
#[derive(CanonicalSerialize, Debug, Clone, PartialEq, Eq)]
pub struct TupleHomomorphism<H1, H2>
where
    H1: homomorphism::Trait,
    H2: homomorphism::Trait<Domain = H1::Domain>,
{
    pub hom1: H1,
    pub hom2: H2,
}

// 当两个 homomorphism 都是同一 curve group 上的 `FixedBaseMsms` 时，sigma protocol verifier
// 可利用相同 group 做优化，因此为该场景单独保留一个结构体。
#[derive(CanonicalSerialize, Debug, Clone, PartialEq, Eq)]
pub struct CurveGroupTupleHomomorphism<C, H1, H2>
where
    C: CurveGroup,
    H1: homomorphism::Trait,
    H2: homomorphism::Trait<Domain = H1::Domain>,
{
    pub hom1: H1,
    pub hom2: H2,
    pub _group: std::marker::PhantomData<C>,
}

/// 两类 tuple homomorphism 共用的逻辑：分别 apply 两个 component，然后组合结果。
fn tuple_apply<H1, H2>(
    hom1: &H1,
    hom2: &H2,
    x: &H1::Domain,
) -> Result<TupleCodomainShape<H1::Codomain, H2::Codomain>>
where
    H1: homomorphism::Trait,
    H2: homomorphism::Trait<Domain = H1::Domain>,
{
    Ok(TupleCodomainShape(hom1.apply(x)?, hom2.apply(x)?))
}

fn tuple_normalize<H1, H2>(
    hom1: &H1,
    hom2: &H2,
    value: TupleCodomainShape<H1::Codomain, H2::Codomain>,
) -> TupleCodomainShape<H1::CodomainNormalized, H2::CodomainNormalized>
where
    H1: homomorphism::Trait,
    H2: homomorphism::Trait<Domain = H1::Domain>,
{
    TupleCodomainShape(H1::normalize(hom1, value.0), H2::normalize(hom2, value.1))
}

/// 为 `TupleHomomorphism` 实现 `Homomorphism`：对同一个输入分别应用两个 component
/// homomorphism，并以 tuple 返回结果。
///
/// 换言之，输入 `x: Domain` 时，输出 `(hom1(x), hom2(x))`。
/// 由于 trait 约束需要额外 wrapper，因此返回 `TupleCodomainShape`。
impl<H1, H2> homomorphism::Trait for TupleHomomorphism<H1, H2>
where
    H1: homomorphism::Trait,
    H2: homomorphism::Trait<Domain = H1::Domain>,
    H1::Codomain: CanonicalSerialize + CanonicalDeserialize,
    H2::Codomain: CanonicalSerialize + CanonicalDeserialize,
{
    type Codomain = TupleCodomainShape<H1::Codomain, H2::Codomain>;
    type CodomainNormalized = TupleCodomainShape<H1::CodomainNormalized, H2::CodomainNormalized>;
    type Domain = H1::Domain;

    fn apply(&self, x: &Self::Domain) -> Result<Self::Codomain> {
        tuple_apply(&self.hom1, &self.hom2, x)
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        tuple_normalize(&self.hom1, &self.hom2, value)
    }
}

impl<C, H1, H2> homomorphism::Trait for CurveGroupTupleHomomorphism<C, H1, H2>
where
    C: CurveGroup,
    H1: homomorphism::Trait,
    H2: homomorphism::Trait<Domain = H1::Domain>,
    H1::Codomain: CanonicalSerialize + CanonicalDeserialize,
    H2::Codomain: CanonicalSerialize + CanonicalDeserialize,
{
    type Codomain = TupleCodomainShape<H1::Codomain, H2::Codomain>;
    type CodomainNormalized = TupleCodomainShape<H1::CodomainNormalized, H2::CodomainNormalized>;
    type Domain = H1::Domain;

    fn apply(&self, x: &Self::Domain) -> Result<Self::Codomain> {
        tuple_apply(&self.hom1, &self.hom2, x)
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        tuple_normalize(&self.hom1, &self.hom2, value)
    }
}

/// 将两个 homomorphism 的 codomain shape 合成单一类型的 wrapper。
///
/// 这是必要的，因为 Rust tuple 不会自动继承 `IntoIterator` 等 trait，
/// 而 `fixed_base_msms::CodomainShape<T>` 需要这些能力。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TupleCodomainShape<A, B>(pub A, pub B);

impl<A, B> CanonicalSerialize for TupleCodomainShape<A, B>
where
    A: CanonicalSerialize,
    B: CanonicalSerialize,
{
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        self.0.serialize_with_mode(&mut writer, compress)?;
        self.1.serialize_with_mode(&mut writer, compress)?;
        Ok(())
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        self.0.serialized_size(compress) + self.1.serialized_size(compress)
    }
}

impl<A, B> CanonicalDeserialize for TupleCodomainShape<A, B>
where
    A: CanonicalDeserialize,
    B: CanonicalDeserialize,
{
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: Compress,
        validate: ark_serialize::Validate,
    ) -> Result<Self, SerializationError> {
        let a = A::deserialize_with_mode(&mut reader, compress, validate)?;
        let b = B::deserialize_with_mode(&mut reader, compress, validate)?;
        Ok(Self(a, b))
    }
}

impl<A, B> Valid for TupleCodomainShape<A, B>
where
    A: Valid,
    B: Valid,
{
    fn check(&self) -> Result<(), SerializationError> {
        self.0.check()?;
        self.1.check()?;
        Ok(())
    }
}

impl<T, A, B> IntoIterator for TupleCodomainShape<A, B>
where
    A: IntoIterator<Item = T>,
    B: IntoIterator<Item = T>,
{
    type IntoIter = std::iter::Chain<A::IntoIter, B::IntoIter>;
    type Item = T;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter().chain(self.1.into_iter())
    }
}

impl<T, A, B> EntrywiseMap<T> for TupleCodomainShape<A, B>
where
    A: EntrywiseMap<T>,
    B: EntrywiseMap<T>,
{
    type Output<U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq> =
        TupleCodomainShape<A::Output<U>, B::Output<U>>;

    fn try_map<U, E, F>(self, mut f: F) -> Result<Self::Output<U>, E>
    where
        F: FnMut(T) -> Result<U, E>,
        U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq,
    {
        Ok(TupleCodomainShape(
            self.0.try_map(&mut f)?,
            self.1.try_map(f)?,
        ))
    }
}

/// 为同一 group 上两个 homomorphism 的 tuple 实现 `FixedBaseMsms`。
///
/// 这允许组合共享同一 `Domain` 的两个 homomorphism。由于它们共享同一个 group，
/// 这里 **隐含假设** 两个 `msm_eval` 方法等价。TODO: 之后可考虑自动推导或显式校验。
///
/// 两个 homomorphism 的 codomain shape 通过 `TupleCodomainShape` 组合。
impl<C, H1, H2> fixed_base_msms::Trait for CurveGroupTupleHomomorphism<C, H1, H2>
where
    C: CurveGroup,
    H1: fixed_base_msms::Trait<Base = C::Affine, Scalar = C::ScalarField, MsmOutput = C>,
    H2: fixed_base_msms::Trait<
        Domain = H1::Domain,
        Base = C::Affine,
        Scalar = C::ScalarField,
        MsmOutput = C,
    >,
{
    type Base = C::Affine;
    type CodomainShape<T>
        = TupleCodomainShape<H1::CodomainShape<T>, H2::CodomainShape<T>>
    where
        T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;
    type MsmOutput = C;
    type Scalar = C::ScalarField;

    /// 返回两个 homomorphism 各自的 MSM terms，并组合成 tuple。
    fn msm_terms(
        &self,
        input: &Self::Domain,
    ) -> Result<Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>> {
        let terms1 = self.hom1.msm_terms(input)?;
        let terms2 = self.hom2.msm_terms(input)?;
        Ok(TupleCodomainShape(terms1, terms2))
    }

    fn msm_eval(input: MsmInput<Self::Base, Self::Scalar>) -> Result<Self::MsmOutput> {
        H1::msm_eval(input)
    }

    fn batch_normalize(msm_output: Vec<Self::MsmOutput>) -> Vec<Self::Base> {
        H1::batch_normalize(msm_output)
    }
}

impl<C, H1, H2> sigma_protocol::CurveGroupTrait for CurveGroupTupleHomomorphism<C, H1, H2>
where
    C: CurveGroup,
    H1: sigma_protocol::CurveGroupTrait<Group = C>,
    H2: sigma_protocol::CurveGroupTrait<Group = C>,
    H2: homomorphism::Trait<Domain = H1::Domain>,
{
    type Group = C;

    /// 拼接两个 homomorphism 的 DST，并加入额外 metadata 以保持组合 DST 唯一。
    fn dst(&self) -> Vec<u8> {
        homomorphism::domain_separate_dsts(
            b"TupleHomomorphism(",
            &[self.hom1.dst(), self.hom2.dst()],
            b")",
        )
    }
}

impl<H1, H2> sigma_protocol::Trait for TupleHomomorphism<H1, H2>
where
    H1: sigma_protocol::Trait,
    H2: sigma_protocol::Trait<Scalar = H1::Scalar>,
    H2: homomorphism::Trait<Domain = H1::Domain>,
    H1::Codomain: CanonicalSerialize + CanonicalDeserialize,
    H2::Codomain: CanonicalSerialize + CanonicalDeserialize,
{
    type Scalar = H1::Scalar;

    fn dst(&self) -> Vec<u8> {
        homomorphism::domain_separate_dsts(
            b"GenericTupleHomomorphism(",
            &[self.hom1.dst(), self.hom2.dst()],
            b")",
        )
    }

    fn verify_with_challenge<R: RngCore + CryptoRng>(
        &self,
        public_statement: &Self::CodomainNormalized,
        prover_commitment: &Self::CodomainNormalized,
        challenge: Self::Scalar,
        response: &Self::Domain,
        rng: &mut R,
    ) -> anyhow::Result<()> {
        let (stmt1, stmt2) = (&public_statement.0, &public_statement.1);
        let (commit1, commit2) = (&prover_commitment.0, &prover_commitment.1);
        self.hom1
            .verify_with_challenge(stmt1, commit1, challenge, response, rng)?;
        self.hom2
            .verify_with_challenge(stmt2, commit2, challenge, response, rng)?;
        Ok(())
    }
}
