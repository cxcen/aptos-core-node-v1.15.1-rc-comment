// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 共识执行流水线使用的提交阶段消息类型。
//! `commit_vote` 表示单个验证者基于本地执行结果给出的提交投票；
//! `commit_decision` 表示这些投票聚合后的提交证明，必须携带非 ordered-only 的执行结果。

pub mod commit_decision;
pub mod commit_vote;
