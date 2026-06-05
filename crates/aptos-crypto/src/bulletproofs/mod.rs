// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 目前该模块保存与 Bulletproofs 的 Move API 实现相关的一些常量。
//! 这里的内容只支撑证明构造与验证，不改变上层交易执行或共识规则。

/// 当前 Bulletproofs 使用的最大范围是 [0, 2^64)。后续可能需要重新评估这个边界。
pub const MAX_RANGE_BITS: usize = 64;
