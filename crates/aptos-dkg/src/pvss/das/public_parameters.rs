// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! DAS PVSS scheme 的 public parameters。
//! 参数通过公开 seed 和 DST 可验证地产生；调用方必须保证所有 transcript、signing key、
//! encryption key 和 verifier 使用同一参数集。

use crate::{
    pvss::{encryption_elgamal, traits},
    traits::transcript::WithMaxNumShares,
};
use aptos_crypto::{
    blstrs::G2_PROJ_NUM_BYTES, CryptoMaterialError, ValidCryptoMaterial,
    ValidCryptoMaterialStringExt,
};
use aptos_crypto_derive::{DeserializeKey, SerializeKey};
use blstrs::{G1Projective, G2Projective};
use pairing::group::Group;

/// 序列化 `PublicParameters` struct 的字节长度。
const NUM_BYTES: usize = encryption_elgamal::g1::PUBLIC_PARAMS_NUM_BYTES + G2_PROJ_NUM_BYTES;

/// "Nothing up my sleeve" domain-separator tag (DST)，用于 hash-to-curve 操作生成
/// PVSS public parameters，即 `hash_to_curve(seed, dst, group_element_name)`。
pub const DST_PVSS_PUBLIC_PARAMS: &[u8; 32] = b"APTOS_DISTRIBUTED_RANDOMNESS_DST";
/// 用于确定性派生 public parameters 的 "Nothing up my sleeve" seed。
pub const SEED_PVSS_PUBLIC_PARAMS: &[u8; 33] = b"APTOS_DISTRIBUTED_RANDOMNESS_SEED";

/// 运行 PVSS protocol 所需的 cryptographic public parameters。
#[derive(DeserializeKey, Clone, SerializeKey, Debug, PartialEq, Eq)]
pub struct PublicParameters {
    /// encryption public parameters。
    enc: encryption_elgamal::g1::PublicParameters,
    /// polynomial evaluation commitment 的 base，同时用于 dealt public key shares。
    g_2: G2Projective,
}

impl PublicParameters {
    /// 从公开字节序列 `seed` 可验证地创建 public parameters。
    pub fn new_from_seed(seed: &[u8]) -> Self {
        let g = G1Projective::hash_to_curve(seed, DST_PVSS_PUBLIC_PARAMS.as_slice(), b"g");
        let h = G1Projective::hash_to_curve(seed, DST_PVSS_PUBLIC_PARAMS.as_slice(), b"h");
        debug_assert_ne!(g, h);
        PublicParameters {
            enc: encryption_elgamal::g1::PublicParameters::new(g, h),
            g_2: G2Projective::hash_to_curve(seed, DST_PVSS_PUBLIC_PARAMS.as_slice(), b"g_2"),
        }
    }

    /// 从 `SEED_PVSS_PUBLIC_PARAMS` 可验证地创建 public parameters，但把 encryption public key
    /// 和 randomness base $g$ 设为 BLS12-381 consensus signature 使用的 generator。
    pub fn default_with_bls_base() -> Self {
        let g = G1Projective::generator();
        let h = G1Projective::hash_to_curve(
            SEED_PVSS_PUBLIC_PARAMS,
            DST_PVSS_PUBLIC_PARAMS.as_slice(),
            b"h_with_bls_base",
        );
        debug_assert_ne!(g, h);
        PublicParameters {
            enc: encryption_elgamal::g1::PublicParameters::new(
                // BLS12-381 签名的 PK 使用该 generator；这里计划安全复用这些 BLS PK 作为 encryption PK。
                g, h,
            ),
            g_2: G2Projective::hash_to_curve(
                SEED_PVSS_PUBLIC_PARAMS,
                DST_PVSS_PUBLIC_PARAMS.as_slice(),
                b"g_2_with_bls_base",
            ),
        }
    }

    /// 返回 polynomial commitment 使用的 base $g_2$。
    pub fn get_commitment_base(&self) -> &G2Projective {
        &self.g_2
    }

    /// 序列化 public parameters。
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.enc.to_bytes().to_vec();

        bytes.append(&mut self.g_2.to_compressed().to_vec());

        bytes
    }
}

impl ValidCryptoMaterial for PublicParameters {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }
}

impl WithMaxNumShares for PublicParameters {
    fn with_max_num_shares(_n: usize) -> Self {
        Self::default()
    }

    fn with_max_num_shares_and_bit_size(_n: usize, _ell: usize) -> Self {
        panic!("This is the wrong PVSS for bit sizes")
    }

    // setup 足够快，测试生成路径直接使用默认参数。
    fn with_max_num_shares_for_generate(_n: usize) -> Self {
        Self::default()
    }
}

impl Default for PublicParameters {
    /// 可验证地创建 Aptos-specific public parameters。
    fn default() -> Self {
        Self::default_with_bls_base()
    }
}

impl traits::HasEncryptionPublicParams for PublicParameters {
    type EncryptionPublicParameters = encryption_elgamal::g1::PublicParameters;

    fn get_encryption_public_params(&self) -> &Self::EncryptionPublicParameters {
        &self.enc
    }
}

impl TryFrom<&[u8]> for PublicParameters {
    type Error = CryptoMaterialError;

    /// 反序列化 `PublicParameters` struct，并检查 group element 编码有效。
    fn try_from(bytes: &[u8]) -> std::result::Result<PublicParameters, Self::Error> {
        let slice: &[u8; NUM_BYTES] = match <&[u8; NUM_BYTES]>::try_from(bytes) {
            Ok(slice) => slice,
            Err(_) => return Err(CryptoMaterialError::WrongLengthError),
        };

        let pp_bytes: [u8; encryption_elgamal::g1::PUBLIC_PARAMS_NUM_BYTES] = slice
            [0..encryption_elgamal::g1::PUBLIC_PARAMS_NUM_BYTES]
            .try_into()
            .unwrap();
        let g2_bytes = slice[encryption_elgamal::g1::PUBLIC_PARAMS_NUM_BYTES..NUM_BYTES]
            .try_into()
            .unwrap();

        let enc_pp = encryption_elgamal::g1::PublicParameters::try_from(&pp_bytes[..])?;
        let g2_opt = G2Projective::from_compressed(g2_bytes);

        if g2_opt.is_some().unwrap_u8() == 1u8 {
            Ok(PublicParameters {
                enc: enc_pp,
                g_2: g2_opt.unwrap(),
            })
        } else {
            Err(CryptoMaterialError::DeserializationError)
        }
    }
}
