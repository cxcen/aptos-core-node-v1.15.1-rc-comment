// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::arkworks::{hashing, serialization::ark_se};
use ark_ec::{scalar_mul::BatchMulPreprocessing, AffineRepr, CurveGroup};
use serde::Serialize;
use std::sync::Arc;

pub const DST: &[u8; 35] = b"APTOS_CHUNKED_ELGAMAL_GENERATOR_DST"; // 用于创建 public parameters，见下方 `default()`。

// 不实现 deserialize，因为预处理表和表大小不会被序列化，roundtrip 语义不成立。
#[allow(non_snake_case)]
#[derive(Serialize, Clone)]
pub struct PublicParameters<C: CurveGroup> {
    /// group element $G$，用于承载 encrypted message 的指数。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub G: C::Affine,
    /// group element $H$，用于指数化 ciphertext randomness，也用于由 DSK 计算 EK。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub H: C::Affine,
    /// `G` 的 batch multiplication 预处理表。
    #[serde(skip)]
    pub G_table: Arc<BatchMulPreprocessing<C>>,
    /// `H` 的 batch multiplication 预处理表。
    #[serde(skip)]
    pub H_table: Arc<BatchMulPreprocessing<C>>,
}

// ------------------ PartialEq 与 Eq ------------------

impl<C: CurveGroup> PartialEq for PublicParameters<C> {
    fn eq(&self, other: &Self) -> bool {
        // equality 只由 cryptographic parameters 定义。
        self.G == other.G && self.H == other.H
        // 忽略 G_table 和 H_table。比较预处理表成本高且与参数等价性无关；使用 `Arc` 时还会引入
        // 是否要求同一 allocation 的歧义。
    }
}

impl<C: CurveGroup> Eq for PublicParameters<C> {}

// ------------------ Debug ------------------

impl<C: CurveGroup> std::fmt::Debug for PublicParameters<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicParameters")
            .field("G", &self.G)
            .field("H", &self.H)
            .field("G_table", &"<skipped>") // 有意忽略预处理表。
            .field("H_table", &"<skipped>") // 有意忽略预处理表。
            .finish()
    }
}

#[allow(non_snake_case)]
impl<C: CurveGroup> PublicParameters<C> {
    pub fn new(approximate_num_shares: usize) -> Self {
        let (G, H) = Self::default_parameters();
        Self::from_bases(G, H, approximate_num_shares)
    }

    /// 根据给定 bases 和近似 share 数构造 public parameters，例如反序列化后重建预处理表。
    pub fn from_bases(G: C::Affine, H: C::Affine, approximate_num_shares: usize) -> Self {
        let G_table = Arc::new(BatchMulPreprocessing::new(G.into(), approximate_num_shares));
        let H_table = Arc::new(BatchMulPreprocessing::new(H.into(), approximate_num_shares));
        Self {
            G,
            H,
            G_table,
            H_table,
        }
    }

    fn default_parameters() -> (C::Affine, C::Affine) {
        let G = hashing::unsafe_hash_to_affine(b"G", DST);
        // chunky 的 encryption pubkey base 必须与 blst base 一致，因为 validator 会复用
        // consensus keypair 作为 encryption keypair。
        let H = C::Affine::generator();
        debug_assert_ne!(G, H);
        (G, H)
    }

    pub fn message_base(&self) -> &C::Affine {
        &self.G
    }

    pub fn pubkey_base(&self) -> &C::Affine {
        &self.H
    }
}
