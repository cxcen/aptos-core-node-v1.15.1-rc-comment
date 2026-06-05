// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! batch encryption 的 FPTX 方案族。
//!
//! `fptx` 是当前标准路径，`fptx_succinct` 保留论文中的 succinct 变体接口，
//! `fptx_weighted` 把 weighted validator 配置映射为 virtual Shamir player 后再执行同一套
//! digest 和 key derivation 流程。
pub mod fptx;
pub mod fptx_succinct;
pub mod fptx_weighted;
