// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// NOTE: 当前可能不再需要 `DealtPubKey[Share]`，因为不像 `DealtSecretKey[Share]`，
// 它没有实现额外 trait。暂时保留该类型，便于未来实现 `Reconstructable`。

macro_rules! dealt_pub_key_share_impl {
    ($GTProjective:ident, $gt:ident) => {
        use crate::pvss::dealt_pub_key::$gt::{DealtPubKey, DEALT_PK_NUM_BYTES};
        use aptos_crypto::{
            CryptoMaterialError, ValidCryptoMaterial, ValidCryptoMaterialStringExt,
        };
        use aptos_crypto_derive::{DeserializeKey, SerializeKey};
        use blstrs::$GTProjective;

        /// 序列化 *dealt public key share* 的字节长度。
        pub(crate) const DEALT_PK_SHARE_NUM_BYTES: usize = DEALT_PK_NUM_BYTES;

        /// 某个 player 的 *dealt public key* share。
        /// 这里包一层 `DealtPubKey` 只是为了保持相同群元素类型；share 所属 player index 仍由
        /// transcript 与 secret sharing config 绑定。
        #[derive(DeserializeKey, Clone, Debug, SerializeKey, PartialEq, Eq)]
        pub struct DealtPubKeyShare(DealtPubKey);

        //
        // `DealtPublicKeyShare`。
        //

        impl DealtPubKeyShare {
            pub fn new(dealt_pk: DealtPubKey) -> Self {
                DealtPubKeyShare(dealt_pk)
            }

            pub fn to_bytes(&self) -> [u8; DEALT_PK_SHARE_NUM_BYTES] {
                self.0.to_bytes()
            }

            pub fn as_group_element(&self) -> &$GTProjective {
                self.0.as_group_element()
            }
        }

        impl ValidCryptoMaterial for DealtPubKeyShare {
            const AIP_80_PREFIX: &'static str = "";

            fn to_bytes(&self) -> Vec<u8> {
                self.to_bytes().to_vec()
            }
        }

        impl TryFrom<&[u8]> for DealtPubKeyShare {
            type Error = CryptoMaterialError;

            /// 反序列化 `DealtPublicKeyShare`，并沿用底层 group element 的有效性检查。
            fn try_from(bytes: &[u8]) -> std::result::Result<DealtPubKeyShare, Self::Error> {
                DealtPubKey::try_from(bytes).map(|pk| DealtPubKeyShare(pk))
            }
        }
    };
}

pub mod g1 {
    //dealt_pub_key_share_impl!(G1Projective, g1);
}

pub mod g2 {
    dealt_pub_key_share_impl!(G2Projective, g2);
}
