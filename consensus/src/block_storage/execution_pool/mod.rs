// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 共识 block storage 中 execution pool 相关测试支撑模块。
//!
//! 这里本身不承载生产路径逻辑，只在测试中打开，用来验证 block window、
//! 目标 block 拉取和 common fixture。生产路径中的 execution pool 边界由
//! block storage、pipeline 和 consensus observer 各自维护，测试模块不得把
//! fixture 语义反向泄漏到共识安全逻辑。

#[cfg(test)]
pub(crate) mod common_test;

#[cfg(test)]
mod block_window_test;

#[cfg(test)]
mod target_block_retrieval_test;
