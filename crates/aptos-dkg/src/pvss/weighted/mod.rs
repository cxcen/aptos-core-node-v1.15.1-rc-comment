// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! weighted PVSS wrapper。
//! 该模块把普通 threshold PVSS 的 virtual player share 映射到带权 player；调用方必须保证
//! 权重向量、threshold、真实 player index 与 virtual player 展开顺序在 dealing、verify、
//! decrypt 和 aggregation 中完全一致。

pub mod generic_weighting;

pub use aptos_crypto::weighted_config::WeightedConfigBlstrs;
pub use generic_weighting::GenericWeighting;
