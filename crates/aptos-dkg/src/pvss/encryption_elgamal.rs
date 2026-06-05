// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 为 ElGamal encryption scheme 实现 public parameters $(h, g) \in G$。
/// 其中 `h` 是 message base，`g` 是 public key base；调用方必须保证这些 bases 与 PVSS
/// transcript、ciphertext 和 player encryption key 目录属于同一协议实例。
macro_rules! encryption_elgamal_pp_impl {
    ($GT_PROJ_NUM_BYTES:ident, $gt_proj_from_bytes:ident, $GTProjective:ident) => {
        use aptos_crypto::{
            blstrs::{$GT_PROJ_NUM_BYTES, $gt_proj_from_bytes},
            CryptoMaterialError, ValidCryptoMaterial, ValidCryptoMaterialStringExt,
        };
        use aptos_crypto_derive::{DeserializeKey, SerializeKey};
        use blstrs::$GTProjective;

        //
        // 常量。
        //

        /// public params struct 的字节长度。
        pub const PUBLIC_PARAMS_NUM_BYTES: usize = $GT_PROJ_NUM_BYTES * 2;

        //
        // 类型。
        //

        /// encryption scheme 使用的 public parameters。
        #[derive(DeserializeKey, PartialEq, Clone, SerializeKey, Eq, Debug)]
        pub struct PublicParameters {
            /// group element $g \in G$，其中 $G$ 可以是 $G_1$、$G_2$ 或 $G_T$。
            /// 它用于指数化 ciphertext randomness，也用于计算 EK 时指数化 DSK。
            g: $GTProjective,
            /// group element $h \in G$，用于承载被加密 message 的指数。
            h: $GTProjective,
        }

        impl PublicParameters {
            pub fn new(g: $GTProjective, h: $GTProjective) -> Self {
                Self { g, h }
            }

            pub fn to_bytes(&self) -> [u8; 2 * $GT_PROJ_NUM_BYTES] {
                let mut bytes = [0u8; 2 * $GT_PROJ_NUM_BYTES];

                // 将 `g.to_compressed()` 写入字节数组前半段。
                bytes[..$GT_PROJ_NUM_BYTES].copy_from_slice(&self.g.to_compressed());

                // 将 `h.to_compressed()` 写入字节数组后半段。
                bytes[$GT_PROJ_NUM_BYTES..].copy_from_slice(&self.h.to_compressed());

                bytes
            }

            pub fn pubkey_base(&self) -> &$GTProjective {
                &self.g
            }

            pub fn message_base(&self) -> &$GTProjective {
                &self.h
            }
        }

        impl ValidCryptoMaterial for PublicParameters {
            const AIP_80_PREFIX: &'static str = "";

            fn to_bytes(&self) -> Vec<u8> {
                self.to_bytes().to_vec()
            }
        }

        impl TryFrom<&[u8]> for PublicParameters {
            type Error = CryptoMaterialError;

            fn try_from(bytes: &[u8]) -> std::result::Result<PublicParameters, Self::Error> {
                let g = $gt_proj_from_bytes(&bytes[0..$GT_PROJ_NUM_BYTES])?;
                let h = $gt_proj_from_bytes(&bytes[$GT_PROJ_NUM_BYTES..])?;

                Ok(PublicParameters { g, h })
            }
        }
    };
}

pub mod g1 {
    encryption_elgamal_pp_impl!(G1_PROJ_NUM_BYTES, g1_proj_from_bytes, G1Projective);
}

pub mod g2 {
    // 当前不需要 G2 版本。
}
