// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! PVSS 模块维护 transcript、share、加密公钥、签名认证和聚合接口的类型边界。
//! 它不持有全局会话状态，调用方需要为每个 DKG/PVSS session 固定 player index、
//! threshold 或权重配置、dealer 集合、session id/domain separator、public parameters
//! 和公钥目录。`verify` 只暴露局部数学关系或签名校验失败，不能替代上层协议对 epoch、
//! 网络观察和 replay 边界的一致性检查。

pub mod chunky;
mod contribution;
pub mod das;
pub(crate) mod dealt_pub_key;
pub(crate) mod dealt_pub_key_share;
pub mod dealt_secret_key;
pub(crate) mod dealt_secret_key_share;
pub mod encryption_dlog;
pub(crate) mod encryption_elgamal;
pub mod insecure_field;
mod low_degree_test;
mod schnorr;
pub mod signed;
pub mod test_utils;
pub mod traits;
pub mod weighted;

pub use aptos_crypto::{
    blstrs::{scalar_secret_key, threshold_config, threshold_config::ThresholdConfigBlstrs},
    input_secret,
    player::Player,
};
pub use low_degree_test::LowDegreeTest;
pub use weighted::{GenericWeighting, WeightedConfigBlstrs};
