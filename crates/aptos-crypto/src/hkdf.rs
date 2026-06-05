// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! HKDF 的实现，即基于 HMAC 的 Extract-and-Expand Key Derivation Function，
//! 依据 [RFC 5869](https://tools.ietf.org/html/rfc5869)。
//!
//! Key derivation function (KDF) 旨在支持广泛的应用与需求，并以保守方式使用
//! cryptographic hash functions。特别是，本实现兼容输出 256 bit 或更多的 hash 函数，
//! 例如 SHA256、SHA3-256 和 SHA512。
//!
//! HKDF 遵循 "extract-then-expand" 模式。逻辑上，KDF 由两个模块组成：第一阶段接收
//! input keying material（seed），并从中 "extract" 出固定长度的 pseudorandom key；
//! 第二阶段再将该 key "expand" 为若干额外的 pseudorandom keys（KDF 输出）。
//! 为了方便，也提供了单次调用执行两个步骤的函数。注意，除初始高熵 seed 外，
//! 用户还可以选择性提供 salt 和 app-info 字节数组，以获得额外安全保证和
//! domain separation。
//!
//! # 应用场景
//!
//! HKDF 可用于多种 KDF 应用（见 [Key derivation function](https://en.wikipedia.org/wiki/Key_derivation_function)），包括：
//! a) 从原始高熵 master seed 派生 key。这是推荐的 key 生成方法，尤其是在没有
//! True Random Generator 时。
//! b) 在 key-agreement protocol 中，从共享 Diffie-Hellman 值派生 session keys。
//! c) 合并来自多个随机源的熵，例如系统事件、用户击键、/dev/urandom 等。
//! 合并后的 seed 可用于生成 account、network、transaction signing keys 等 cryptographic keys。
//! d) 分层 private key 派生，类似 Bitcoin 的 BIP32 protocol，便于 key 管理。
//! e) 混合 key 生成，将 master seed 与 PRNG 输出结合，以在 master seed 泄露或
//! PRNG 熵不足时提供额外安全保证。
//!
//! # 建议
//!
//! **Salt**
//! HKDF 可以带随机 'salt' 运行，也可以不带。使用 salt 会增强 HKDF：确保 hash 函数的
//! 不同用途彼此独立，支持 "source-independent" extraction，并强化 HKDF 使用。
//! salt 值应是与 hash 输出长度相同的随机字符串。较短或随机性较弱的 salt 仍可能对
//! 输出 key material 的安全性有所贡献。salt 值应独立于 input keying material。
//! 特别是，应用必须确保 salt 值不能由攻击者选择或操纵。
//!
//! *Application info*
//! Key expansion 接受可选的 'info' 值，其含义由应用定义。它的目标是将派生出的
//! key material 绑定到应用和上下文特定信息。例如，'info' 可以包含 protocol number、
//! algorithm identifier、child key number（类似 [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)）等。
//! 对 'info' 的唯一技术要求是它必须独立于 seed。
//!
//! **应该使用哪个函数：extract、expand 还是两者都用？**
//! 除非应用非常确定自己的安全模型，否则应同时使用两个步骤，至少这能兼容一般场景。
//!
//! # 示例
//!
//! 运行 HKDF extract-then-expand，使用 'salt'、'seed' 和 'info' 作为输入并返回 64 字节。
//! ```
//! use aptos_crypto::hkdf::Hkdf;
//! use sha2::Sha256;
//!
//! // 此示例所需的一些字节。
//! let raw_bytes = [2u8; 10];
//! // 定义 salt。
//! let salt = Some(&raw_bytes[0..4]);
//! // 定义 seed。生产中建议使用 32 字节或更长的随机 seed。
//! let seed = [3u8; 32];
//! // 定义 application info。
//! let info = Some(&raw_bytes[4..10]);
//!
//! // HKDF extract-then-expand，输出 64 字节。
//! let derived_bytes = Hkdf::<Sha256>::extract_then_expand(salt, &seed, info, 64);
//! assert_eq!(derived_bytes.unwrap().len(), 64)
//! ```

use digest::{
    generic_array::{self, ArrayLength},
    BlockInput, FixedOutput, Reset, Update,
};
use generic_array::typenum::{IsGreaterOrEqual, True, U32};
use std::marker::PhantomData;
use thiserror::Error;

/// 如果 hash 函数输出小于 `U32` 对应的 32 字节（256 bit），则不支持。
/// 原安全意图是排除输出过短的 hash 函数（例如 SHA1）。
type DMinimumSize = U32;

/// 如果 seed（ikm = initial key material）小于 16 字节，则不接受。这是防止误用 HKDF
/// 的保护措施。在当前大多数应用中，128 bit 是避免暴力破解所接受的最低 seed 熵长度。
/// 注意，对于 Ed25519 keys，建议使用至少 32 字节的随机 seed。
const MINIMUM_SEED_LENGTH: usize = 16;

/// 表示 HKDF 的结构，支持 RFC 5869 定义的 HKDF-Extract 与 HKDF-Expand 操作。
#[derive(Clone, Debug)]
pub struct Hkdf<D>
where
    D: Update + BlockInput + FixedOutput + Reset + Default + Clone,
    D::BlockSize: ArrayLength<u8>,
    D::OutputSize: ArrayLength<u8>,
    D::OutputSize: IsGreaterOrEqual<DMinimumSize, Output = True>,
{
    _marker: PhantomData<D>,
}

impl<D> Hkdf<D>
where
    D: Update + BlockInput + FixedOutput + Reset + Default + Clone,
    D::BlockSize: ArrayLength<u8> + Clone,
    D::OutputSize: ArrayLength<u8>,
    D::OutputSize: IsGreaterOrEqual<DMinimumSize, Output = True>,
{
    /// RFC5869 HKDF-Extract 操作。
    pub fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> Result<Vec<u8>, HkdfError> {
        if ikm.len() < MINIMUM_SEED_LENGTH {
            return Err(HkdfError::InvalidSeedLengthError);
        }
        Ok(Hkdf::<D>::extract_no_ikm_check(salt, ikm))
    }

    fn extract_no_ikm_check(salt: Option<&[u8]>, ikm: &[u8]) -> Vec<u8> {
        let (arr, _hkdf) = hkdf::Hkdf::<D>::extract(salt, ikm);
        arr.to_vec()
    }

    /// RFC5869 HKDF-Expand 操作。
    pub fn expand(prk: &[u8], info: Option<&[u8]>, length: usize) -> Result<Vec<u8>, HkdfError> {
        // 根据 RFC5869，MAX_OUTPUT_LENGTH <= 255 * HashLen，下面会检查这一点。
        // 同时明确排除长度为 0 的输出。
        if length == 0 {
            return Err(HkdfError::InvalidOutputLengthError);
        }

        let hkdf =
            hkdf::Hkdf::<D>::from_prk(prk).map_err(|_| HkdfError::WrongPseudorandomKeyError)?;
        let mut okm = vec![0u8; length];
        hkdf.expand(info.unwrap_or(&[]), &mut okm)
            // length > D::OutputSize::to_usize() * 255
            .map_err(|_| HkdfError::InvalidOutputLengthError)?;
        Ok(okm)
    }

    /// 将 HKDF Extract then Expand 操作作为单一步骤执行。
    pub fn extract_then_expand(
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>, HkdfError> {
        let prk = Hkdf::<D>::extract(salt, ikm)?;
        Hkdf::<D>::expand(&prk, info, length)
    }

    /// CAUTION: 不推荐使用该函数，因为它不接收 ikm（seed）作为输入，因此不完全符合
    /// HKDF RFC（RFC 始终预期非零 ikm）。除非非常清楚安全边界，否则请使用
    /// `extract_then_expand`。
    ///
    /// 当前 Noise protocol [HKDF specs](https://noiseprotocol.org/noise.html#hash-functions)
    /// 需要此 API。
    ///
    /// 将 HKDF Extract then Expand 操作作为单一步骤执行，但不带 ikm 输入。
    pub fn extract_then_expand_no_ikm(
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>, HkdfError> {
        let prk = Hkdf::<D>::extract_no_ikm_check(salt, &[]);
        Hkdf::<D>::expand(&prk, info, length)
    }
}

/// HKDF key derivation 问题的错误类型。
///
/// 该 enum 表示 HKDF 失败的不同原因，包括：
/// a) 请求的 HKDF 输出大小超过允许上限，或为 0。
/// b) 不支持输出过短的 hash 函数；当前类型约束要求至少 32 字节（即不支持 SHA1）。
/// c) 按 RFC 5869，HKDF-Expand 中 PRK 值太小。
/// d) 其他底层 HMAC 错误。
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum HkdfError {
    /// HKDF expand 输出超过允许上限或为 0。
    #[error("HKDF expand error - requested output size exceeds the maximum allowed or is zero")]
    InvalidOutputLengthError,
    /// HKDF-Expand 的 PRK 不应小于底层 hash 输出长度。
    #[error(
        "HKDF expand error - the pseudorandom key input ('prk' in RFC 5869) \
         is less than the underlying hash output bits"
    )]
    WrongPseudorandomKeyError,
    /// HMAC key 相关错误；由于 HMAC 接受任意 key 大小，实践中不太可能发生。
    #[error("HMAC key error")]
    MACKeyError,
    /// HKDF extract 输入 seed 不应小于接受的最小长度。
    #[error("HKDF extract error - input seed is too small")]
    InvalidSeedLengthError,
}
