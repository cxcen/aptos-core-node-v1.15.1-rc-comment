// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 用户交易执行期间拆分出的 Move session 阶段。
//!
//! prologue、user body、abort hook 和 epilogue 使用不同 session，是为了明确每个阶段能继承
//! 哪些 change set、何时需要刷新 data/resource group cache，以及哪些写入要计入用户模块发布
//! 或系统费用逻辑。各子模块只组织 session 生命周期，不直接提交状态。

pub mod abort_hook;
pub mod epilogue;
pub mod prologue;
pub mod session_change_sets;
pub mod user;
