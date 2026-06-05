// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

macro_rules! dealt_secret_key_impl {
    (
        $GT_PROJ_NUM_BYTES:ident,
        $gt_proj_from_bytes:ident,
        $gt_multi_exp:ident,
        $GTProjective:ident,
        $gt:ident
    ) => {
        use aptos_crypto::blstrs::{$GT_PROJ_NUM_BYTES, $gt_proj_from_bytes};
        use crate::{
            algebra::lagrange::lagrange_coefficients,
            pvss::{
                dealt_secret_key_share::$gt::DealtSecretKeyShare,
                threshold_config::ThresholdConfigBlstrs,
            },
            utils::{$gt_multi_exp},
        };
        use aptos_crypto::CryptoMaterialError;
        use aptos_crypto_derive::{SilentDebug, SilentDisplay};
        use blstrs::{$GTProjective, Scalar};
        use ff::Field;
        use more_asserts::{assert_ge, assert_le};
        use aptos_crypto::traits::{TSecretSharingConfig as _};
        use aptos_crypto::traits::{ThresholdConfig as _};
        use aptos_crypto::arkworks::shamir::Reconstructable;
        use aptos_crypto::arkworks::shamir::ShamirShare;

        /// 序列化 *dealt secret key* 的字节长度。
        pub(crate) const DEALT_SK_NUM_BYTES: usize = $GT_PROJ_NUM_BYTES;

        /// PVSS reconstruction 算法输出的 *dealt secret key*。
        /// 它的类型可能不同于 PVSS dealing 输入的 *input secret*。
        ///
        /// 在线上协议中，该 secret key 不应被明文重构。调用方通常通过简单高效的 MPC 流程，
        /// 只重构该 secret 的某个函数值，例如在该 secret 下对输入 `x` 计算 VRF/VUF 输出。
        ///
        /// 注意：这里没有为 `DealtSecretKey` 实现普通序列化，因为协议不应 materialize 完整
        /// `sk`。测试中的 reconstruction 只验证 PVSS share 的局部数学关系，不表示生产流程会导出
        /// 明文 secret。
        #[derive(SilentDebug, SilentDisplay, PartialEq, Clone)]
        pub struct DealtSecretKey {
            /// group element $\hat{h}^a \in G$，其中 $G$ 可以是 $G_1$、$G_2$ 或 $G_T$。
            h_hat: $GTProjective,
        }

        #[cfg(feature = "assert-private-keys-not-cloneable")]
        static_assertions::assert_not_impl_any!(DealtSecretKey: Clone);

        //
        // `DealtSecretKey` 的实现与 trait。
        //

        impl DealtSecretKey {
            pub fn new(h_hat: $GTProjective) -> Self {
                Self { h_hat }
            }

            pub fn to_bytes(&self) -> [u8; DEALT_SK_NUM_BYTES] {
                self.h_hat.to_compressed()
            }

            pub fn as_group_element(&self) -> &$GTProjective {
                &self.h_hat
            }
        }

        // impl fmt::Debug for DealtSecretKey {
        //     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        //         write!(f, "{}", hex::encode(self.to_bytes()))
        //     }
        // }

        impl TryFrom<&[u8]> for DealtSecretKey {
            type Error = CryptoMaterialError;

            fn try_from(bytes: &[u8]) -> std::result::Result<DealtSecretKey, Self::Error> {
                $gt_proj_from_bytes(bytes).map(|h_hat| DealtSecretKey { h_hat })
            }
        }

        impl Reconstructable<ThresholdConfigBlstrs> for DealtSecretKey {
            type ShareValue = DealtSecretKeyShare;

            /// 使用足够多 player share 重构 `DealtSecretKey`。
            /// 主要用于测试 PVSS transcript dealing 与 decryption；调用方必须保证 share 的
            /// player index、threshold config 和 evaluation domain 与原始 transcript 一致。
            fn reconstruct(sc: &ThresholdConfigBlstrs, shares: &[ShamirShare<Self::ShareValue>]) -> anyhow::Result<Self> {
                assert_ge!(shares.len(), sc.get_threshold());
                assert_le!(shares.len(), sc.get_total_num_players());

                let ids = shares.iter().map(|(p, _)| p.id).collect::<Vec<usize>>();
                let lagr = lagrange_coefficients(
                    sc.get_batch_evaluation_domain(),
                    ids.as_slice(),
                    &Scalar::ZERO,
                );
                let bases = shares
                    .iter()
                    .map(|(_, share)| *share.as_group_element())
                    .collect::<Vec<$GTProjective>>();

                // println!();
                // println!("Lagrange IDs: {:?}", ids);
                // println!("Lagrange coeffs");
                // for l in lagr.iter() {
                // println!(" + {}", hex::encode(l.to_bytes_le()));
                // }
                // println!("Bases: ");
                // for b in bases.iter() {
                // println!(" + {}", hex::encode(b.to_bytes()));
                // }

                assert_eq!(lagr.len(), bases.len());

                Ok(DealtSecretKey {
                    h_hat: $gt_multi_exp(bases.as_slice(), lagr.as_slice()),
                })
            }
        }
    };
}

pub mod g1 {
    dealt_secret_key_impl!(
        G1_PROJ_NUM_BYTES,
        g1_proj_from_bytes,
        g1_multi_exp,
        G1Projective,
        g1
    );
}

pub mod g2 {
    // dealt_secret_key_impl!(
    //     G2_PROJ_NUM_BYTES,
    //     g2_proj_from_bytes,
    //     g2_multi_exp,
    //     G2Projective,
    //     g2
    // );
}
