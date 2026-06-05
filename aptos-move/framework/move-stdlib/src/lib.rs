// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// Copyright (c) The Diem Core Contributors
// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Aptos 打包的 Move stdlib native crate。
//!
//! 这里仅导出 native 注册模块；具体 native 的参数弹出、gas 和错误语义在
//! `natives/*` 中说明。

pub mod natives;
