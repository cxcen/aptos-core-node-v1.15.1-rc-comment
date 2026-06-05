// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供 asymmetric encryption 的 trait 与实例。

use aes_gcm::aead::rand_core::{CryptoRng as AeadCryptoRng, RngCore as AeadRngCore};
use rand_core::{CryptoRng, RngCore};

/// 实现该 trait 以定义 asymmetric encryption scheme。
pub trait AsymmetricEncryption {
    /// 也称为 decrypt key。
    type PrivateKey;

    /// 也称为 encrypt key。
    type PublicKey;

    /// scheme 名称。
    fn scheme_name() -> String;

    /// 生成 key pair，返回 `(private_key, public_key)`。
    fn key_gen<R: CryptoRng + RngCore>(rng: &mut R) -> (Self::PrivateKey, Self::PublicKey);

    /// 加密算法。
    /// TODO: 调整依赖，使它们能共享 RNG。
    fn enc<R1: CryptoRng + RngCore, R2: AeadCryptoRng + AeadRngCore>(
        rng: &mut R1,
        aead_rng: &mut R2,
        pk: &Self::PublicKey,
        msg: &[u8],
    ) -> anyhow::Result<Vec<u8>>;

    /// 解密算法。
    fn dec(sk: &Self::PrivateKey, ciphertext: &[u8]) -> anyhow::Result<Vec<u8>>;
}

/// 一个 asymmetric encryption 方案：
/// - 使用 AES-256-GCM 加密原始可变长度输入，其中 symmetric key 每次新采样；
/// - 使用支持 ED25519 signatures 的群上的 ElGamal 加密该 symmetric key。
pub mod elgamal_curve25519_aes256_gcm;
