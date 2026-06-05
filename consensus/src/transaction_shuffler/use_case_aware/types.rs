// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! use-case-aware shuffler 内部索引类型。
//!
//! `InputIdx` 指向原始输入列表，`OutputIdx` 指向已生成输出序列。显式区分两类索引
//! 可以避免在延迟队列和 iterator 状态机中把“输入位置”和“输出位置”混用。

pub(crate) type InputIdx = usize;
pub(crate) type OutputIdx = usize;
