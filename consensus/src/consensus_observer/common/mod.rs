// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! consensus observer 的通用错误、日志和指标定义。
//!
//! common 模块不保存 observer 状态，只提供跨 network、observer 和 publisher 路径
//! 共用的可观测性与错误分类，避免各子模块各自发明标签。

pub mod error;
pub mod logging;
pub mod metrics;
