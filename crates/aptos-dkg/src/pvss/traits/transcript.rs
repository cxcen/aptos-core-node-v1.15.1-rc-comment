// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! # 认证 PVSS transcript 的 trait
//!
//! ## `InputSecret`、`DealtSecretKey` 与 `DealtPublicKey`
//!
//! PVSS dealer 选择均匀的 *input secret* (`InputSecret`)，并把它交给 dealing
//! 算法。算法输出一个被 secret-shared 的 *dealt secret key* (`DealtSecretKey`)：
//! 在普通 $t$-out-of-$n$ 配置中，任意不少于 $t$ 个 player 的 share 可以重构它；
//! 在 weighted 配置中，调用方必须传入一致的权重向量和 threshold。dealing 同时暴露与该
//! secret key 对应的 *dealt public key* (`DealtPublicKey`)。
//!
//! 在部分 PVSS 协议中，*dealt secret key* 可能是 *input secret* 的单向函数，
//! 例如 $h_1^a\in G_1$。因此这些协议只支持重构 *dealt secret*，不保证能高效恢复
//! 原始 *input secret*。
//!
//! ## `EncryptPubKey` 与 `DecryptPrivKey`
//!
//! PVSS transcript 通常会为每个 player 加密该 player 的 *dealt secret key share*。
//! 因此每个 player 需要生成一对加密密钥：私有的 `DecryptPrivKey` 和公开的
//! `EncryptPubKey`。dealer 必须拿到与 player index 顺序一致的所有 encryption public key；
//! 本 trait 不替调用方校验公钥目录是否来自正确 epoch 或成员集合。
//!
//! ## `DealtSecretShare` 与 `DealtPubKeyShare`
//!
//! dealing 算法输出的 transcript 会为每个 player $i$ 保存其 *dealt secret key* 的 share，
//! 即 `DealtSecretKeyShare`。transcript 还会暴露与 secret share 对应的
//! `DealtPubKeyShare`，供 threshold VRF 或 weighted VUF 这类上层构造使用。
//!
//! ## `SigningSecretKey` 与 `SigningPubKey`
//!
//! 用 PVSS 构造 $t$-out-of-$n$ DKG 时，每个 DKG player 需要签名自己的 PVSS transcript，
//! 以认证其确实贡献到最终 DKG secret。
//!
//! 为了防止在上层协议中 replay 已签名 transcript，dealer 可以把 session id、epoch 或其他
//! auxiliary data 一并纳入签名。调用方仍需保证这些辅助数据与 Fiat-Shamir transcript 的
//! domain separator、public parameters 和网络上下文一致。
//!
//! ## 关于 `aptos-crypto` trait
//!
//! 本模块没有为 PVSS 的 `DealtSecretKey[Share]` 和 `DealtPublicKey[Share]` 实现
//! `aptos-crypto` 的 `PublicKey`/`PrivateKey` trait，因为这些 trait 假设 public key
//! 总能从 secret key 派生，而该假设对部分 PVSS 构造不成立。

use crate::pvss::{
    traits::{Convert, HasEncryptionPublicParams},
    Player,
};
use anyhow::bail;
use aptos_crypto::{
    arkworks::shamir::Reconstructable, SigningKey, TSecretSharingConfig, Uniform,
    ValidCryptoMaterial, VerifyingKey,
};
use num_traits::Zero;
use rand_core::{CryptoRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use std::{fmt::Debug, ops::AddAssign};

/// 暴露 dealt key share 和本地解密能力的核心 trait。
/// aggregatable subtranscript 与完整 `Transcript` 都实现它，因此调用方可以在聚合前后使用
/// 相同接口读取 player share。`player` 必须是 secret sharing config 中有效的 player index。
pub trait TranscriptCore: Debug + ValidCryptoMaterial + Clone + PartialEq + Eq {
    type PublicParameters: HasEncryptionPublicParams
        + WithMaxNumShares
        + Default
        + ValidCryptoMaterial
        + DeserializeOwned
        + Serialize
        + Debug
        + PartialEq
        + Eq;
    type SecretSharingConfig: TSecretSharingConfig
        + DeserializeOwned
        + Serialize
        + Debug
        + PartialEq
        + Eq;
    type DealtPubKeyShare: Debug + PartialEq + Clone;
    type DealtSecretKeyShare: PartialEq + Clone;
    type DealtPubKey: Serialize; // 需要可序列化，以便作为签名输入。
    type DealtSecretKey: PartialEq
        + Reconstructable<Self::SecretSharingConfig, ShareValue = Self::DealtSecretKeyShare>;
    type EncryptPubKey: Debug
        + Clone
        + ValidCryptoMaterial
        + DeserializeOwned
        + Serialize
        + PartialEq
        + Eq;
    type DecryptPrivKey: Uniform
        + Convert<
            Self::EncryptPubKey,
            <Self::PublicParameters as HasEncryptionPublicParams>::EncryptionPublicParameters,
        >;

    /// 返回 `player` 对应的 dealt public key share。
    /// 该方法假设 `sc` 与 transcript 创建时的 player 数、threshold 或权重配置一致。
    fn get_public_key_share(
        &self,
        sc: &Self::SecretSharingConfig,
        player: &Player,
    ) -> Self::DealtPubKeyShare;

    /// 在 transcript 已通过验证的前提下，返回该 transcript 的 `DealtPublicKey`。
    /// 这是 transcript 中 dealt secret key 的公开对应物，不代表调用方已完成 epoch/session
    /// 绑定检查。
    fn get_dealt_public_key(&self) -> Self::DealtPubKey;

    /// 在 transcript 已通过验证的前提下，解密 `player` 自己的 `DealtSecretShare`。
    /// `dk` 必须与 `eks[player]` 对应，且 `player` 的索引语义由调用方保证；返回值只说明本地
    /// 解密和 public share 派生的局部关系。
    fn decrypt_own_share(
        &self,
        sc: &Self::SecretSharingConfig,
        player: &Player,
        dk: &Self::DecryptPrivKey,
        pp: &Self::PublicParameters,
    ) -> (Self::DealtSecretKeyShare, Self::DealtPubKeyShare);
}

/// PVSS protocol transcript 的统一 trait。该 trait 同时覆盖：
///
/// 1. 普通 $t$-out-of-$n$ PVSS，其中任意不少于 $t$ 个 player 可以重构 secret。
/// 2. weighted $w$-out-of-$W$ PVSS，其中参与者的合计权重至少为 $w$ 才能重构 secret。
///
/// 调用方必须保证 `SecretSharingConfig`、player index、权重向量和 threshold 与 transcript
/// 创建时完全一致；helper 不会从 transcript 中自动推断或修正这些上下文。
///
/// TODO: 与其要求 `Transcript: TranscriptCore`，更合适的设计可能是关联类型
/// `type TranscriptCore = ...`，从而减少重新实现或委托 `TranscriptCore` 方法的样板。
pub trait Transcript: TranscriptCore {
    type SigningSecretKey: Uniform + SigningKey<VerifyingKeyMaterial = Self::SigningPubKey>;
    type SigningPubKey: VerifyingKey<SigningKeyMaterial = Self::SigningSecretKey>;

    type InputSecret: Uniform
        + Zero
        + for<'a> AddAssign<&'a Self::InputSecret>
        + Convert<Self::DealtSecretKey, Self::PublicParameters>
        + Convert<Self::DealtPubKey, Self::PublicParameters>;

    /// transcript 中 Fiat-Shamir 哈希使用的 domain-separator tag。
    /// prover 与 verifier 必须使用相同 DST；不同协议、版本或 public parameters 不应复用 DST。
    fn dst() -> Vec<u8>;

    /// 返回便于开发者识别的 PVSS scheme 名称，例如用于 criterion benchmark 名称。
    fn scheme_name() -> String;

    /// 对 *input secret* `s` 执行 dealing，生成为所有 PVSS player 加密 share 的 transcript，
    /// 并用 `ssk` 对 transcript 进行签名。
    ///
    /// `dealer` 是签名绑定的 player index，`sid` 是上层协议传入的 session/auxiliary data。
    /// 这些值应包含 replay protection 所需的 epoch、round 或 domain 信息；本函数只把它们纳入
    /// transcript/签名，不会验证它们是否与网络状态一致。
    fn deal<A: Serialize + Clone, R: RngCore + CryptoRng>(
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        ssk: &Self::SigningSecretKey,
        spk: &Self::SigningPubKey,
        eks: &[Self::EncryptPubKey],
        s: &Self::InputSecret,
        sid: &A,
        dealer: &Player,
        rng: &mut R,
    ) -> Self;

    /// 返回贡献过该 transcript 的 player id 集合。
    /// 单个 dealer 创建的 transcript 通常只包含一个 player；聚合 transcript 会包含所有被聚合
    /// dealer 的 player index，调用方仍需检查这些 index 是否属于预期委员会。
    fn get_dealers(&self) -> Vec<Player>;

    /// 生成外形随机但不保证有效的 transcript。
    /// 仅用于测试和 benchmark，不能作为生产 DKG/PVSS transcript。
    fn generate<R: RngCore + CryptoRng>(
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        rng: &mut R,
    ) -> Self;
}

/// 可聚合类型的 trait。
/// `Aggregated` 通常使用 projective 或中间表示减少归一化成本；聚合仍依赖调用方传入正确的
/// secret sharing config、dealer 集合和权重/threshold 上下文。
pub trait Aggregatable: Sized {
    /// secret-sharing 聚合使用的配置类型。
    type SecretSharingConfig;

    /// 中间或 projective 聚合类型。
    type Aggregated: Aggregated<Self>;

    /// 转为中间或 projective 表示以便继续聚合。
    fn to_aggregated(&self) -> Self::Aggregated;

    /// 将多个元素聚合为一个最终 affine/normalised 值。
    /// 空输入会返回错误；元素之间是否来自兼容 session 由调用方保证。
    fn aggregate(sc: &Self::SecretSharingConfig, items: Vec<Self>) -> anyhow::Result<Self> {
        if items.is_empty() {
            bail!("Cannot aggregate empty vector");
        }

        // 先把第一个元素转为中间表示，避免对每一步都做最终归一化。
        let mut iter = items.into_iter();
        let first = iter.next().unwrap();
        let mut acc = first.to_aggregated();

        // 逐个合并剩余元素；具体实现负责检查局部维度与配置约束。
        for item in iter {
            acc.aggregate_with(&sc, &item)?;
        }

        // 回到最终表示，供调用方序列化、验证或继续作为 public input 使用。
        Ok(acc.normalize())
    }
}

/// 中间聚合类型的 trait。
pub trait Aggregated<T: Aggregatable>: Sized {
    /// 把另一个元素合入当前中间聚合值。
    fn aggregate_with(&mut self, sc: &T::SecretSharingConfig, other: &T) -> anyhow::Result<()>;

    /// 将中间或 projective 聚合值转换回最终 affine 表示。
    fn normalize(self) -> T;
}

pub trait AggregatableTranscript:
    Transcript + Aggregatable<SecretSharingConfig = <Self as TranscriptCore>::SecretSharingConfig>
{
    /// 验证聚合 PVSS transcript 的局部有效性：transcript 是否正确加密了某个
    /// `InputSecret` 的 share，并满足 `sc` 指定的 threshold 或权重重构条件。
    ///
    /// 同时通过 `spks` 验证每个 dealer 在对应 `sids` 上的签名，确认 transcript 的
    /// dealer 集合与签名材料匹配。
    ///
    /// 该 helper 不保证 `spks`、`eks`、`sids` 的顺序或内容来自同一上层 epoch，也不替调用方
    /// 检查网络证据是否足够；这些上下文错配会使安全性失效，即使局部数学验证通过。
    fn verify<A: Serialize + Clone>(
        &self,
        sc: &<Self as TranscriptCore>::SecretSharingConfig,
        pp: &Self::PublicParameters,
        spks: &[Self::SigningPubKey],
        eks: &[Self::EncryptPubKey],
        sids: &[A],
    ) -> anyhow::Result<()>;
}

/// 带有可聚合子 transcript 的完整 transcript。
pub trait HasAggregatableSubtranscript: Transcript {
    /// 可聚合子 transcript 类型；关联类型必须与完整 transcript 保持一致，方便委托
    /// `TranscriptCore` 方法。
    type Subtranscript: Aggregatable
        + TranscriptCore<
            PublicParameters = Self::PublicParameters,
            SecretSharingConfig = Self::SecretSharingConfig,
            DealtPubKeyShare = Self::DealtPubKeyShare,
            DealtSecretKeyShare = Self::DealtSecretKeyShare,
            DealtSecretKey = Self::DealtSecretKey,
            DealtPubKey = Self::DealtPubKey,
            EncryptPubKey = Self::EncryptPubKey,
            DecryptPrivKey = Self::DecryptPrivKey,
        >;

    fn get_subtranscript(&self) -> Self::Subtranscript;

    fn verify<A: Serialize + Clone, R: RngCore + CryptoRng>(
        &self,
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        spks: &[Self::SigningPubKey],
        eks: &[Self::EncryptPubKey],
        sid: &A, // 单 transcript 只绑定一个 session id，与聚合接口的 `sids` 不同。
        rng: &mut R,
    ) -> anyhow::Result<()>;
}

/// 把 `TranscriptCore` 方法委托给某个 subtranscript 字段的宏。
#[macro_export]
macro_rules! delegate_transcript_core_to_subtrs {
    ($t:ty, $subfield:ident) => {
        impl<const N: usize, P: FpConfig<N>, E: Pairing<ScalarField = Fp<P, N>>>
            traits::TranscriptCore for $t
        {
            type DealtPubKey = keys::DealtPubKey<E>;
            type DealtPubKeyShare = Vec<keys::DealtPubKeyShare<E>>;
            type DealtSecretKey = keys::DealtSecretKey<E::ScalarField>;
            type DealtSecretKeyShare = Vec<keys::DealtSecretKeyShare<E::ScalarField>>;
            type DecryptPrivKey = keys::DecryptPrivKey<E>;
            type EncryptPubKey = keys::EncryptPubKey<E>;
            type PublicParameters = PublicParameters<E>;
            type SecretSharingConfig = SecretSharingConfig<E::ScalarField>;

            fn get_public_key_share(
                &self,
                sc: &Self::SecretSharingConfig,
                player: &Player,
            ) -> Self::DealtPubKeyShare {
                traits::TranscriptCore::get_public_key_share(&self.$subfield, sc, player)
            }

            fn get_dealt_public_key(&self) -> Self::DealtPubKey {
                traits::TranscriptCore::get_dealt_public_key(&self.$subfield)
            }

            fn decrypt_own_share(
                &self,
                sc: &Self::SecretSharingConfig,
                player: &Player,
                dk: &Self::DecryptPrivKey,
                pp: &Self::PublicParameters,
            ) -> (Self::DealtSecretKeyShare, Self::DealtPubKeyShare) {
                traits::TranscriptCore::decrypt_own_share(&self.$subfield, sc, player, dk, pp)
            }
        }
    };
}

/// 仅供测试和 benchmark 使用的可变 transcript 接口。
pub trait MalleableTranscript: Transcript {
    /// 通过重算签名，把一个 PVSS transcript 伪装成多个 dealer 的 transcript。
    /// 这只用于快速构造聚合验证 benchmark，不应进入生产 DKG/PVSS 流程。
    fn maul_signature<A: Serialize + Clone>(
        &mut self,
        ssk: &Self::SigningSecretKey,
        session_id: &A,
        dealer: &Player,
    );
}

/// 根据最大 share 数构造 public parameters 的 trait。
/// 不能简单使用 `Default`，因为 `max_n` 会影响 DeKARTv2 range proof 的 public parameters，
/// 进而影响 `chunky` PVSS 的 public parameters 和验证边界。
pub trait WithMaxNumShares {
    fn with_max_num_shares(n: usize) -> Self;

    // TODO: 重新评估这个函数及下一个函数的职责边界。
    fn with_max_num_shares_and_bit_size(n: usize, ell: usize) -> Self;

    /// 为 `generate()` 构造足够使用但可能不具备真实协议意义的 public parameters。
    /// TODO: 这里是否仍需要 `n` 需要重新确认。
    fn with_max_num_shares_for_generate(n: usize) -> Self;
}
