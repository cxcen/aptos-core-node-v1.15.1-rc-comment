// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos framework cryptography native 集合。
//!
//! 这些 native 覆盖 Ed25519/MultiEd25519、secp256k1、BLS12-381、Ristretto、
//! Bulletproofs 和通用 algebra。实现必须保留密码学安全语义：曲线点反序列化、
//! 小子群检查、hash-to-structure、pairing、多签/聚合签名和 PoP 校验失败通常返回
//! `false` 或 `(bytes, false)`，不应被描述为 VM 异常；只有不支持的 type/format、
//! feature gate 关闭、内存限制或内部常量加载失败才通过 `SafeNativeError` abort。

pub mod algebra;
pub mod bls12381;
pub mod bulletproofs;
pub mod ed25519;
mod helpers;
pub mod multi_ed25519;
pub mod ristretto255;
pub mod ristretto255_point;
pub mod ristretto255_scalar;
pub mod secp256k1;
