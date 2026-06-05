// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! weighted VUF 实现模块。
//! `bls` 与 `pinkas` 使用 PVSS 产出的 weighted key shares 生成 proof share、聚合 proof
//! 并导出 evaluation。模块本身不维护线上状态；调用方必须保证 `WeightedConfigBlstrs`
//! 中的 player index、权重、threshold、APK 集合、message 和 public parameters 来自同一轮配置。

pub mod bls;
pub mod pinkas;
pub mod traits;
