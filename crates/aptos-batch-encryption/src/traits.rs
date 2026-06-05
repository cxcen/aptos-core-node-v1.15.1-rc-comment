// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use crate::errors::MissingEvalProofError;
use anyhow::Result;
use aptos_crypto::player::Player;
use aptos_dkg::pvss::traits::TranscriptCore;
use ark_std::rand::{CryptoRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use std::hash::Hash;

pub trait BatchThresholdEncryption {
    type ThresholdConfig: aptos_crypto::TSecretSharingConfig;
    type SubTranscript: TranscriptCore;

    /// 方案的 encryption key，用于生成 ciphertext。
    type EncryptionKey;

    /// 方案的 digest key，用于从 ciphertext 列表生成 `Digest`。
    ///
    /// 内部是经过修改的 KZG setup；调用方必须保证它的 batch size、round 数和曲线参数与
    /// 后续 eval proof、TypeScript 兼容路径保持一致。
    type DigestKey;

    /// 方案的 ciphertext。
    ///
    /// ciphertext 绑定 plaintext、associated data 和内部 `Id`，但是否能进入某个 batch
    /// 仍由调用方先执行 `verify_ct` 并保持 batch 输入一致来决定。
    type Ciphertext: Serialize
        + DeserializeOwned
        + Eq
        + PartialEq
        + Serialize
        + Hash
        + Sized
        + Send
        + Sync;

    /// ciphertext 在对应 `Digest` 和单个 eval proof 计算完成后可转换成 prepared 形态。
    ///
    /// `PreparedCiphertext` 允许把 expensive proof/pairing 前处理放到 decryption key
    /// 重构之前，降低解密关键路径延迟。
    type PreparedCiphertext: Serialize
        + DeserializeOwned
        + Eq
        + PartialEq
        + Serialize
        + Sized
        + Send
        + Sync;

    /// 对一组 ciphertext `Id` 的 succinct commitment。
    type Digest: Sized + Send + Sync;

    /// 尚未实际计算的一组 eval proof 的承诺。
    type EvalProofsPromise;

    /// 解密准备阶段需要的 eval proof 集合。
    type EvalProofs: Sized + Send + Sync;

    /// 单个 ciphertext `Id` 对应的 eval proof。
    type EvalProof;

    /// master secret key share，用于针对某个 `Digest` 派生 decryption key share。
    type MasterSecretKeyShare;

    /// 用于验证某个 player 的 decryption key share 是否针对指定 `Digest` 正确派生。
    type VerificationKey: VerificationKey;

    /// decryption key share。
    type DecryptionKeyShare: DecryptionKeyShare;

    /// 由达到 threshold 的 decryption key share 重构得到的 decryption key。
    type DecryptionKey: Send + Sized + Sync;
    type Id: PartialEq + Eq;

    /// 从 DKG/PVSS 产物中抽取当前节点需要的 batch encryption setup。
    ///
    /// 返回的 [`EncryptionKey`]、所有 [`VerificationKey`] 和当前节点的
    /// [`MasterSecretKeyShare`] 必须与同一个 `SubTranscript`、`ThresholdConfig` 和
    /// `DigestKey` 配套使用。生产环境中这些输入由 DKG/PVSS 和单次 trusted setup 组合提供；
    /// 本函数只做局部一致性构造，不替代上层对 transcript 与 validator 集合的认证。
    fn setup(
        digest_key: &Self::DigestKey,
        pvss_public_params: &<Self::SubTranscript as TranscriptCore>::PublicParameters,
        subtranscript: &Self::SubTranscript,
        threshold_config: &Self::ThresholdConfig,
        current_player: Player,
        sk_share_decryption_key: &<Self::SubTranscript as TranscriptCore>::DecryptPrivKey,
    ) -> Result<(
        Self::EncryptionKey,
        Vec<Self::VerificationKey>,
        Self::MasterSecretKeyShare,
    )>;

    fn extract_encryption_key(
        digest_key: &Self::DigestKey,
        subtranscript: &Self::SubTranscript,
    ) -> Result<Self::EncryptionKey>;

    /// 生成仅用于测试的不安全 setup。
    ///
    /// 生产环境中除 [`DigestKey`] 外的部分应由 DKG 产生，`DigestKey` 则来自单次 trusted
    /// setup ceremony。测试路径使用 seed 生成全部材料，调用方不能把它用于真实协议。
    fn setup_for_testing(
        seed: u64,
        max_batch_size: usize,
        number_of_rounds: usize,
        threshold_config: &Self::ThresholdConfig,
    ) -> Result<(
        Self::EncryptionKey,
        Self::DigestKey,
        Vec<Self::VerificationKey>,
        Vec<Self::MasterSecretKeyShare>,
    )>;

    /// 使用任意 associated data 加密 plaintext。
    ///
    /// associated data 会绑定到输出 CT；之后只有使用完全相同的 associated data 调用
    /// `verify_ct` 才能通过。
    fn encrypt<R: CryptoRng + RngCore>(
        ek: &Self::EncryptionKey,
        rng: &mut R,
        msg: &impl Plaintext,
        associated_data: &impl AssociatedData,
    ) -> Result<Self::Ciphertext>;

    /// 从 [`DigestKey`]、ciphertext 切片和 round 派生 `Digest`。
    ///
    /// 调用方需要保证 ciphertext 切片顺序、容量和 round 与上层 batch 定义一致；`Digest`
    /// 只承诺 ciphertext `Id` 集合，不承诺业务层交易排序或外部身份真实性。
    fn digest(
        digest_key: &Self::DigestKey,
        cts: &[Self::Ciphertext],
        round: u64,
    ) -> Result<(Self::Digest, Self::EvalProofsPromise)>;

    /// 验证 ciphertext 与加密时 associated data 的绑定关系。
    ///
    /// validator 在批准解密前必须对每个 ciphertext 执行该校验，以避免 malleability attack。
    fn verify_ct(ct: &Self::Ciphertext, associated_data: &impl AssociatedData) -> Result<()>;

    /// 返回 ciphertext 的 `Id`，供 batch 去重或 digest 输入构造使用。
    fn ct_id(ct: &Self::Ciphertext) -> Self::Id;

    /// 计算所有 KZG eval proof；这是方案中最昂贵的操作之一。
    fn eval_proofs_compute_all(
        proofs: &Self::EvalProofsPromise,
        digest_key: &Self::DigestKey,
    ) -> Self::EvalProofs;

    /// 使用 von zur Gathen 和 Gerhardt 的多点求值算法计算所有 KZG eval proof。
    ///
    /// 在当前参数下该路径更慢，仅用于 benchmark 对比，不用于生产关键路径。
    fn eval_proofs_compute_all_vzgg_multi_point_eval(
        proofs: &Self::EvalProofsPromise,
        digest_key: &Self::DigestKey,
    ) -> Self::EvalProofs;

    fn eval_proof_for_ct(
        proofs: &Self::EvalProofs,
        ct: &Self::Ciphertext,
    ) -> Option<Self::EvalProof>;

    /// 根据 [`Digest`] 派生 decryption key share。
    ///
    /// 由这些 share 重构出的 decryption key 只能解开同一 round 且被该 `Digest` 承诺的
    /// ciphertext。
    fn derive_decryption_key_share(
        msk_share: &Self::MasterSecretKeyShare,
        digest: &Self::Digest,
    ) -> Result<Self::DecryptionKeyShare>;

    /// 在 verification key 和 `Digest` 下验证 decryption key share 是否诚实派生。
    fn verify_decryption_key_share(
        verification_key: &Self::VerificationKey,
        digest: &Self::Digest,
        decryption_key_share: &Self::DecryptionKeyShare,
    ) -> Result<()>;

    /// 从超过 threshold 的 [`DecryptionKeyShare`] 集合重构 decryption key。
    fn reconstruct_decryption_key(
        shares: &[Self::DecryptionKeyShare],
        config: &Self::ThresholdConfig,
    ) -> Result<Self::DecryptionKey>;

    /// 在 encryption key 和 `Digest` 下验证 reconstructed decryption key 的一致性。
    fn verify_decryption_key(
        encryption_key: &Self::EncryptionKey,
        digest: &Self::Digest,
        decryption_key: &Self::DecryptionKey,
    ) -> Result<()>;

    /// 用 ciphertext、`Digest` 和 eval proof 集合生成 prepared ciphertext。
    ///
    /// 该步骤可在 decryption key 重构前执行；调用方必须为该 ciphertext 提供对应 `Id` 的
    /// eval proof。
    fn prepare_ct(
        ct: &Self::Ciphertext,
        digest: &Self::Digest,
        eval_proofs: &Self::EvalProofs,
    ) -> std::result::Result<Self::PreparedCiphertext, MissingEvalProofError>;

    /// 使用 reconstructed decryption key 解密 prepared ciphertext。
    fn decrypt<P: Plaintext>(
        decryption_key: &Self::DecryptionKey,
        ct: &Self::PreparedCiphertext,
    ) -> Result<P>;

    /// 同时执行 prepare 和 decrypt 的便利方法。
    ///
    /// 分步执行通常能降低关键路径延迟，因为 `prepare` 可提前完成；该方法主要用于 state
    /// sync 验证历史解密正确性。
    fn decrypt_slow<P: Plaintext>(
        decryption_key: &Self::DecryptionKey,
        ct: &Self::Ciphertext,
        digest: &Self::Digest,
        eval_proof: &Self::EvalProof,
    ) -> Result<P>;
}

/// plaintext 空间中的元素。
///
/// 它不依赖具体方案；任何可序列化并可反序列化的结构通常都可作为 plaintext。
pub trait Plaintext: Serialize + DeserializeOwned + Send + Sync {}

pub trait AssociatedData:
    Clone + Serialize + DeserializeOwned + Eq + PartialEq + Serialize + Hash
{
}

impl Plaintext for String {}
impl AssociatedData for String {}

pub trait VerificationKey: Serialize + DeserializeOwned {
    fn player(&self) -> Player;
}

pub trait DecryptionKeyShare: Serialize + DeserializeOwned + Clone {
    fn player(&self) -> Player;
}
