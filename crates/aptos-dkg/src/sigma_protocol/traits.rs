// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    fiat_shamir,
    sigma_protocol::{
        homomorphism::{
            self,
            fixed_base_msms::{self},
        },
        FirstProofItem, Proof,
    },
    Scalar,
};
use anyhow::{anyhow, bail, ensure, Result};
use aptos_crypto::arkworks::{
    msm::{merge_msm_inputs, MsmInput},
    random::sample_field_element,
};
use ark_ec::{CurveGroup, PrimeGroup};
use ark_ff::{AdditiveGroup, Field, Fp, FpConfig, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::{CryptoRng, RngCore};
use serde::Serialize;
use std::fmt::Debug;

/// sigma protocol 模块把 homomorphism 关系通过 Fiat-Shamir 转换成非交互式 proof。
/// 这里的 verifier 只检查 `response`、prover commitment、public statement 和 challenge
/// 满足局部线性关系；调用方仍需绑定正确的 domain separator、transcript context、
/// public parameters、player index、权重/threshold 以及上层 session。
///
/// 任何 homomorphism 都可构造 sigma protocol proof。proving 过程中需要 `Witness`
/// trait 提供同形状随机 nonce 和 scaled addition。
pub trait Trait:
    homomorphism::Trait<Domain: Witness<Self::Scalar>, CodomainNormalized: Statement> + Sized
// 这里需要 `Sized`，因为 `Proof<Self::Scalar, Self>` 依赖具体 homomorphism 类型。
{
    type Scalar: PrimeField; // Fiat-Shamir challenge 当前使用 `PrimeField`。

    /// 协议内哈希和 transcript 操作使用的 domain-separation tag。
    /// 同一 statement 在不同协议、public parameters 或安全上下文中不得复用同一个 DST。
    fn dst(&self) -> Vec<u8>;

    /// 构造 sigma protocol proof，并返回 proof 与 normalised statement。
    ///
    /// `cntxt` 会写入 Fiat-Shamir transcript，用来绑定 SoK 或上层 session。调用方必须保证
    /// 该上下文包含足够的 domain/session/public-parameter 信息；本函数只按传入内容派生 challenge。
    /// 返回 normalised statement 是为了和 prover 第一条消息 `A` 一起做归一化，减少重复开销。
    #[allow(non_snake_case)]
    fn prove<Ct: Serialize, R: RngCore + CryptoRng>(
        &self,
        witness: &Self::Domain,
        statement: Self::Codomain, // TODO: should allow to either submit H::Codomain or H::CodomainNormalized
        cntxt: &Ct,                // needed for SoK purposes
        rng: &mut R,
    ) -> Result<(Proof<Self::Scalar, Self>, Self::CodomainNormalized)> {
        let store_prover_commitment = true; // TODO: 代码稳定后应改为参数。

        // Step 1: 采样 prover nonce；`witness` 仅用于保持 `r` 与 witness 形状一致。
        let r = witness.rand(rng);

        // Step 2: 计算 prover commitment A = Ψ(r)。
        let A_proj = self.apply(&r)?;
        let A = self.normalize(A_proj);
        let normalized_statement = self.normalize(statement); // TODO: 合并这两次归一化。

        // Step 3: 从 Fiat-Shamir transcript 派生 challenge。
        let c = self.fiat_shamir_challenge_for_sigma_protocol(cntxt, &normalized_statement, &A);

        // Step 4: 计算 prover response。
        let z = r.scaled_add(&witness, c);

        // Step 5: 选择 proof 中记录的第一项。
        let first_proof_item = if store_prover_commitment {
            FirstProofItem::Commitment(A)
        } else {
            FirstProofItem::Challenge(c)
        };

        Ok((
            Proof {
                first_proof_item,
                z,
            },
            normalized_statement,
        ))
    }

    /// 为一个 sigma protocol 实例计算 Fiat-Shamir challenge。
    ///
    /// 该函数把协议专用数据写入 Merlin transcript 并派生非交互 challenge scalar。
    /// 本抽象证明 witness 是某个 homomorphism 的 preimage，因此 homomorphism 的 public data
    /// （例如 MSM bases）和待证明的 public statement 都必须进入 transcript。
    ///
    /// # 参数
    /// - `cntxt`: 需要参与 challenge 哈希的额外 context，例如 session id、dealer 或外层 statement。
    /// - `statement`: public statement，即 witness 在 homomorphism 下的 image。
    /// - `prover_first_message`: sigma protocol 第一条消息，也就是 prover commitment。
    ///
    /// # 返回
    /// 已纳入 DST、public data、statement 和 prover 第一条消息后的 Fiat-Shamir challenge scalar。
    fn fiat_shamir_challenge_for_sigma_protocol<Ct: Serialize>(
        &self,
        cntxt: &Ct,
        statement: &Self::CodomainNormalized,
        prover_first_message: &Self::CodomainNormalized,
    ) -> Self::Scalar {
        // 初始化 transcript。
        let mut fs_t = merlin::Transcript::new(&self.dst());

        // 把调用方提供的 context 写入 transcript。
        <merlin::Transcript as fiat_shamir::SigmaProtocol<Self::Scalar, Self>>::append_sigma_protocol_cntxt(
            &mut fs_t, cntxt,
        );

        // 把 homomorphism public data（例如 MSM bases）写入 transcript。
        // TODO: 同一个 homomorphism 被大量 proof 复用时，可以考虑共享 transcript 前缀并用布尔值避免重复写入。
        <merlin::Transcript as fiat_shamir::SigmaProtocol<Self::Scalar, Self>>::append_sigma_protocol_msm_bases(
            &mut fs_t, self,
        );

        // 把 public statement（witness 的 homomorphism image）写入 transcript。
        <merlin::Transcript as fiat_shamir::SigmaProtocol<Self::Scalar, Self>>::append_sigma_protocol_public_statement(
            &mut fs_t,
            &statement,
        );

        // 把 prover 第一条消息（commitment）写入 transcript。
        <merlin::Transcript as fiat_shamir::SigmaProtocol<Self::Scalar, Self>>::append_sigma_protocol_first_prover_message(
            &mut fs_t,
            prover_first_message,
        );

        // 从更新后的 transcript 派生 Fiat-Shamir challenge。
        <merlin::Transcript as fiat_shamir::SigmaProtocol<Self::Scalar, Self>>::challenge_for_sigma_protocol(
            &mut fs_t,
        )
    }

    /// 验证 sigma protocol proof。
    /// 返回 `Ok(())` 表示 proof 满足当前 homomorphism 与 transcript context 下的局部等式；
    /// 返回 `Err` 表示 challenge 绑定或 MSM 等式校验失败。
    fn verify<Ct: Serialize, R: RngCore + CryptoRng>(
        &self,
        public_statement: &Self::CodomainNormalized,
        proof: &Proof<Self::Scalar, Self>,
        cntxt: &Ct,
        rng: &mut R,
    ) -> Result<()> {
        let prover_first_message = match proof.prover_commitment() {
            Some(m) => m,
            None => bail!("proof must contain commitment for Fiat–Shamir"),
        };
        let c = self.fiat_shamir_challenge_for_sigma_protocol(
            cntxt,
            public_statement,
            prover_first_message,
        );
        self.verify_with_challenge(public_statement, prover_first_message, c, &proof.z, rng)
    }

    /// 在显式 Fiat-Shamir challenge 下验证 proof 导出的等式。
    /// 该 challenge 应来自 proof 第一条消息；单独暴露此方法是为了 tuple homomorphism，
    /// 因为 tuple 的每个 component 需要分别验证，但必须复用同一个 challenge。
    fn verify_with_challenge<R: RngCore + CryptoRng>(
        &self,
        public_statement: &Self::CodomainNormalized,
        prover_commitment: &Self::CodomainNormalized,
        challenge: Self::Scalar,
        response: &Self::Domain,
        rng: &mut R,
    ) -> Result<()>;
}

// 针对同一椭圆曲线上 fixed-base MSM homomorphism 的专门版本，也作为 tuple 等组合构造的基础。
#[allow(non_snake_case)]
pub trait CurveGroupTrait:
    fixed_base_msms::Trait<
        Domain: Witness<<Self::Group as PrimeGroup>::ScalarField>,
        Base = <Self::Group as CurveGroup>::Affine,
        MsmOutput = Self::Group,
        Scalar = <Self::Group as PrimeGroup>::ScalarField,
    > + Sized
    + CanonicalSerialize
{
    type Group: CurveGroup;

    /// 协议内哈希和 transcript 操作使用的 DST。
    fn dst(&self) -> Vec<u8>;

    /// 检查给定 MSM input 是否求值为 group identity。
    fn check_msm_eval_zero(
        &self,
        input: MsmInput<
            <Self::Group as CurveGroup>::Affine,
            <Self::Group as PrimeGroup>::ScalarField,
        >,
    ) -> Result<()> {
        let result = Self::msm_eval(input)?;
        ensure!(result == <Self::Group as AdditiveGroup>::ZERO);
        Ok(())
    }

    // 返回 `verify()` 需要的 MSM terms。
    fn msm_terms_for_verify_with_challenge(
        &self,
        public_statement: &Self::CodomainNormalized,
        prover_first_message: &Self::CodomainNormalized,
        prover_response: &Self::Domain,
        challenge: <Self::Group as PrimeGroup>::ScalarField,
    ) -> Result<
        Vec<
            MsmInput<<Self::Group as CurveGroup>::Affine, <Self::Group as PrimeGroup>::ScalarField>,
        >,
    > {
        let msm_terms_for_prover_response = self.msm_terms(&prover_response)?;

        let minus_one = -<Self::Group as PrimeGroup>::ScalarField::ONE;
        let minus_challenge = -challenge;

        let mut it_msm = msm_terms_for_prover_response.into_iter();
        let mut it_commitment = prover_first_message.clone().into_iter(); // 这里 clone 是否高效仍需评估。
        let mut it_statement = public_statement.clone().into_iter();

        let msm_terms = std::iter::from_fn(|| {
            match (it_msm.next(), it_commitment.next(), it_statement.next()) {
                (Some(term), Some(A), Some(P)) => {
                    let mut bases = term.bases().to_vec();
                    bases.push(A);
                    bases.push(P);
                    let mut scalars = term.scalars().to_vec();
                    scalars.push(minus_one);
                    scalars.push(minus_challenge);
                    Some(MsmInput::new(bases, scalars))
                }
                (None, None, None) => None,
                _ => Some(Err(anyhow!(
                    "length mismatch: msm_terms, prover_first_message, and public_statement must have the same arity"
                ))),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

        Ok(msm_terms)
    }

    /// 返回 `verify()` 需要的 MSM terms。
    /// 该方法先从 transcript（context、statement、prover commitment）计算 Fiat-Shamir
    /// challenge，再调用 `msm_terms_for_verify_with_challenge()`。
    ///
    /// 接受任意 homomorphism 类型 `H2` 生成的 proof，只要它与 `Self` 具有相同的
    /// `Domain` 和 `CodomainNormalized`。这样可用本地短生命周期的 `Homomorphism<'a, E>`
    /// 验证存储为 `Proof<..., Homomorphism<'static, E>>` 的 proof。
    ///
    /// 当前尚未使用；未来在非 tuple 的 `CurveGroup` 风格 homomorphism 中批量合并 MSM 时可能有用。
    fn msm_terms_for_verify<Ct: Serialize, H2>(
        &self,
        public_statement: &Self::CodomainNormalized,
        proof: &Proof<<Self::Group as PrimeGroup>::ScalarField, H2>,
        cntxt: &Ct,
    ) -> Result<
        Vec<
            MsmInput<<Self::Group as CurveGroup>::Affine, <Self::Group as PrimeGroup>::ScalarField>,
        >,
    >
    where
        H2: homomorphism::Trait<
            Domain = Self::Domain,
            CodomainNormalized = Self::CodomainNormalized,
        >,
    {
        let prover_first_message = match proof.prover_commitment() {
            Some(m) => m,
            None => bail!("proof must contain commitment for Fiat–Shamir"),
        };
        let c = self.fiat_shamir_challenge_for_sigma_protocol(
            cntxt,
            public_statement,
            prover_first_message,
        );
        self.msm_terms_for_verify_with_challenge(
            public_statement,
            prover_first_message,
            &proof.z,
            c,
        )
    }
}

// `leaf` 场景（单个 MSM group/codomain）的默认实现。
impl<T: CurveGroupTrait> Trait for T {
    type Scalar = T::Scalar;

    fn dst(&self) -> Vec<u8> {
        CurveGroupTrait::dst(self) // `self.dst()` 可用，但读起来过于循环。
    }

    fn verify_with_challenge<R: RngCore + CryptoRng>(
        &self,
        public_statement: &Self::CodomainNormalized,
        prover_commitment: &Self::CodomainNormalized,
        challenge: Self::Scalar,
        response: &Self::Domain,
        rng: &mut R,
    ) -> Result<()> {
        let msm_terms = self.msm_terms_for_verify_with_challenge(
            public_statement,
            prover_commitment,
            response,
            challenge,
        )?;
        let merged = merge_msm_inputs(&msm_terms, rng)?;
        self.check_msm_eval_zero(merged)?;
        Ok(())
    }
}

// 标准写法，用于表达 `trait Statement = CanonicalSerialize + ...`；Rust 目前不支持稳定 trait alias。
pub trait Statement: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq {}
impl<T> Statement for T where T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq {}

pub trait Witness<F: Field>: CanonicalSerialize + CanonicalDeserialize + Clone + Eq {
    /// 计算 scaled addition: `self + c * other`。
    /// prover 之后会丢弃随机 nonce，因此这里可以获取 `self` 所有权。
    fn scaled_add(self, other: &Self, c: F) -> Self;

    /// 在 domain 中采样随机元素。
    /// prover 持有 witness `w`，调用 `w.rand(rng)` 得到与 `w` 同形状的第一轮 nonce，
    /// 再用它计算 sigma protocol 的第一条消息，因此该方法不能是静态方法。
    fn rand<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Self;
}

impl<const N: usize, P: FpConfig<N>> Witness<Fp<P, N>> for Fp<P, N> {
    fn scaled_add(self, other: &Self, c: Fp<P, N>) -> Self {
        self + c * other
    }

    fn rand<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Self {
        sample_field_element(rng)
    }
}

impl<F: PrimeField> Witness<F> for Scalar<F> {
    fn scaled_add(self, other: &Self, c: F) -> Self {
        Scalar(self.0 + (c) * other.0)
    }

    fn rand<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Self {
        Scalar(sample_field_element(rng))
    }
}

impl<F: PrimeField, W: Witness<F>> Witness<F> for Vec<W> {
    fn scaled_add(self, other: &Self, c: F) -> Self {
        self.into_iter()
            .zip(other.iter())
            .map(|(a, b)| a.scaled_add(b, c))
            .collect()
    }

    fn rand<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Self {
        self.iter().map(|elem| elem.rand(rng)).collect()
    }
}
