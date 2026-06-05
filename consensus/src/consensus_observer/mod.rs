// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! consensus observer 子系统。
//!
//! observer 路径让 fullnode/VFN 订阅 validator publisher 的共识输出，并把 verified
//! ordered blocks、payload 和 commit decision 推入执行或 state sync。它不是投票路径：
//! 网络来源、payload proof、ordered proof 和 commit proof 都必须重新验证，进度异常
//! 时通过 fallback 交给 state sync 追赶。

pub mod common;
pub mod network;
pub mod observer;
pub mod publisher;
