// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 为简单 DLOG-based encryption scheme 实现 public parameters $h \in G$。
/// 该 scheme 只描述 share encryption 的局部代数关系；调用方必须保证 public parameters
/// 与 PVSS transcript、player encryption key 目录和 domain separator 一致。
macro_rules! encryption_dlog_pp_impl {
    ($GT_PROJ_NUM_BYTES:ident, $gt_proj_from_bytes:ident, $GTProjective:ident) => {
        pub const PUBLIC_PARAMS_NUM_BYTES: usize = $GT_PROJ_NUM_BYTES;

        /// encryption scheme 使用的 public parameters。
        #[derive(DeserializeKey, Clone, SerializeKey, PartialEq, Debug, Eq)]
        pub struct PublicParameters {
            /// group element $h \in G$，其中 $G$ 可以是 $G_1$、$G_2$ 或 $G_T$。
            h: $GTProjective,
        }

        impl PublicParameters {
            pub fn new(h: $GTProjective) -> Self {
                Self { h }
            }

            pub fn to_bytes(&self) -> [u8; $GT_PROJ_NUM_BYTES] {
                self.h.to_compressed()
            }

            pub fn as_group_element(&self) -> &$GTProjective {
                &self.h
            }
        }

        impl TryFrom<&[u8]> for PublicParameters {
            type Error = CryptoMaterialError;

            fn try_from(bytes: &[u8]) -> std::result::Result<PublicParameters, Self::Error> {
                $gt_proj_from_bytes(bytes).map(|h| PublicParameters { h })
            }
        }

        impl ValidCryptoMaterial for PublicParameters {
            const AIP_80_PREFIX: &'static str = "";

            fn to_bytes(&self) -> Vec<u8> {
                self.to_bytes().to_vec()
            }
        }
    };
}

/// 实现 encryption secret/public key 类型。
/// secret key 是 scalar，public key 可通过 `crate::pvss::traits::Convert` 实现为 secret key
/// 的任意协议指定函数，例如 $pk = h^{sk^{-1}}$。调用方必须保证每个 `EncryptPubKey`
/// 与对应 player 的 `DecryptPrivKey`、player index 和 transcript 加密位置一致。
macro_rules! encryption_dlog_keys_impl {
    ($GT_PROJ_NUM_BYTES:ident, $gt_proj_from_bytes:ident, $GTProjective:ident) => {
        use aptos_crypto::blstrs::{$GT_PROJ_NUM_BYTES, $gt_proj_from_bytes, random_scalar, scalar_from_bytes_le, SCALAR_NUM_BYTES};
        use aptos_crypto::{
            CryptoMaterialError, Length, Uniform, ValidCryptoMaterial, ValidCryptoMaterialStringExt,
        };
        use aptos_crypto_derive::{DeserializeKey, SerializeKey, SilentDebug, SilentDisplay};
        use blstrs::{$GTProjective, Scalar};
        use std::{
            fmt,
            hash::{Hash, Hasher},
        };

        //
        // 常量。
        //

        /// decryption key 的字节长度。
        pub const DECRYPT_KEY_NUM_BYTES: usize = SCALAR_NUM_BYTES;

        /// encryption key 的字节长度。
        pub const ENCRYPT_KEY_NUM_BYTES: usize = $GT_PROJ_NUM_BYTES;

        //
        // 类型。
        //

        /// 用于为每个 PVSS player 加密 dealt secret share 的 *encryption public key*。
        #[derive(DeserializeKey, SerializeKey, Clone, Eq)]
        pub struct EncryptPubKey {
            /// group element $h^{dk^{-1}} \in G_1$。
            pub(crate) ek: $GTProjective,
        }

        /// 每个 PVSS player 用来解密自己 dealt secret share 的 *decryption secret key*。
        #[derive(DeserializeKey, SerializeKey, SilentDisplay, SilentDebug)]
        pub struct DecryptPrivKey {
            /// scalar $dk \in F$。
            pub(crate) dk: Scalar,
        }

        #[cfg(feature = "assert-private-keys-not-cloneable")]
        static_assertions::assert_not_impl_any!(DecryptPrivKey: Clone);

        //
        // `DecryptPrivKey`。
        //

        impl DecryptPrivKey {
            pub fn to_bytes(&self) -> [u8; DECRYPT_KEY_NUM_BYTES] {
                self.dk.to_bytes_le()
            }

            pub fn to_bytes_be(&self) -> [u8; DECRYPT_KEY_NUM_BYTES] {
                self.dk.to_bytes_be()
            }

            pub fn from_bytes_be(bytes: &[u8; DECRYPT_KEY_NUM_BYTES]) -> Self {
                Self {
                    dk: Scalar::from_bytes_be(bytes).unwrap(),
                }
            }
        }

        // impl fmt::Debug for DecryptPrivKey {
        //     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        //         write!(f, "{}", hex::encode(self.to_bytes()))
        //     }
        // }

        impl Length for DecryptPrivKey {
            fn length(&self) -> usize {
                DECRYPT_KEY_NUM_BYTES
            }
        }

        // impl PrivateKey for DecryptPrivKey {
        //     type PublicKeyMaterial = EncryptPubKey;
        // }

        impl ValidCryptoMaterial for DecryptPrivKey {
            const AIP_80_PREFIX: &'static str = "";
            fn to_bytes(&self) -> Vec<u8> {
                self.to_bytes().to_vec()
            }
        }

        impl TryFrom<&[u8]> for DecryptPrivKey {
            type Error = CryptoMaterialError;

            fn try_from(bytes: &[u8]) -> std::result::Result<DecryptPrivKey, Self::Error> {
                scalar_from_bytes_le(bytes).map(|dk| DecryptPrivKey { dk })
            }
        }

        impl Uniform for DecryptPrivKey {
            fn generate<R>(rng: &mut R) -> Self
            where
                R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
            {
                DecryptPrivKey {
                    dk: random_scalar(rng),
                }
            }
        }

        //
        // `EncryptPubKey`。
        //

        impl EncryptPubKey {
            /// 序列化 encryption key。
            pub fn to_bytes(&self) -> [u8; ENCRYPT_KEY_NUM_BYTES] {
                self.ek.to_compressed()
            }
        }

        impl fmt::Debug for EncryptPubKey {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", hex::encode(self.to_bytes()))
            }
        }

        impl From<&EncryptPubKey> for $GTProjective {
            fn from(ek: &EncryptPubKey) -> Self {
                ek.ek
            }
        }

        impl PartialEq for EncryptPubKey {
            fn eq(&self, other: &Self) -> bool {
                self.to_bytes() == other.to_bytes()
            }
        }

        impl Hash for EncryptPubKey {
            fn hash<H: Hasher>(&self, state: &mut H) {
                state.write(self.to_bytes().as_slice())
            }
        }

        impl ValidCryptoMaterial for EncryptPubKey {
            const AIP_80_PREFIX: &'static str = "";
            fn to_bytes(&self) -> Vec<u8> {
                self.to_bytes().to_vec()
            }
        }

        impl TryFrom<&[u8]> for EncryptPubKey {
            type Error = CryptoMaterialError;

            /// 反序列化 `EncryptPubKey`，并检查 public key 是否位于 prime-order group。
            fn try_from(bytes: &[u8]) -> std::result::Result<EncryptPubKey, Self::Error> {
                $gt_proj_from_bytes(bytes).map(|ek| EncryptPubKey { ek })
            }
        }
    };
}

pub mod g1 {
    // 当前不需要 G1 public parameters。
    encryption_dlog_keys_impl!(G1_PROJ_NUM_BYTES, g1_proj_from_bytes, G1Projective);
}

pub mod g2 {
    encryption_dlog_pp_impl!(G2_PROJ_NUM_BYTES, g2_proj_from_bytes, G2Projective);
    encryption_dlog_keys_impl!(G2_PROJ_NUM_BYTES, g2_proj_from_bytes, G2Projective);
}
