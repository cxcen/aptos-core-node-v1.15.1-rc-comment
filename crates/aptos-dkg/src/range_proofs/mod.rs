// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pcs::univariate_hiding_kzg;
use ark_ec::pairing::Pairing;
use ark_serialize::CanonicalSerialize;

//pub mod dekart_multivariate;
pub mod dekart_univariate_v2;
pub mod scalars_to_bits;
pub mod traits;

// DeKART multivariate 与 univariate 共用同一个 public statement 结构。
// 该结构只承载 range proof 的公开输入：元素数量 `n`、bit length `ell` 与 HKZG commitment。
// 调用方必须保证它与 Fiat-Shamir transcript、PCS public parameters 和上层 PVSS session 一致。
#[derive(CanonicalSerialize)]
pub struct PublicStatement<E: Pairing> {
    pub n: usize,
    pub ell: usize,
    pub comm: univariate_hiding_kzg::Commitment<E>,
}
