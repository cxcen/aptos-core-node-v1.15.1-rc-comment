// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::context::Context;
#[allow(unused_imports)]
use anyhow::{format_err, Result};
#[cfg(feature = "failpoints")]
use aptos_logger::prelude::*;
use poem::{
    handler,
    web::{Data, Query},
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
pub struct FailpointConf {
    /// failpoint 名称，对应 `api::...` 或其他已注册 failpoint。
    name: String,
    /// failpoint action 字符串，语义由 fail crate 解析。
    actions: String,
}

/// 在启用 `failpoints` feature 且节点配置允许时，动态设置 failpoint。
///
/// 这是测试/故障注入入口，不属于 OpenAPI spec。它只改变本进程 failpoint 配置，
/// 用于验证 REST 错误路径、panic/内部错误映射和请求生命周期。
#[cfg(feature = "failpoints")]
#[handler]
pub fn set_failpoint_poem(
    context: Data<&std::sync::Arc<Context>>,
    Query(failpoint_conf): Query<FailpointConf>,
) -> poem::Result<String> {
    if context.failpoints_enabled() {
        fail::cfg(&failpoint_conf.name, &failpoint_conf.actions)
            .map_err(|e| poem::Error::from(anyhow::anyhow!(e)))?;
        info!(
            "Configured failpoint {} to {}",
            failpoint_conf.name, failpoint_conf.actions
        );
        Ok(format!("Set failpoint {}", failpoint_conf.name))
    } else {
        Err(poem::Error::from(anyhow::anyhow!(
            "Failpoints are not enabled at a config level"
        )))
    }
}

#[allow(unused_variables)]
#[cfg(not(feature = "failpoints"))]
#[handler]
/// 未编译 `failpoints` feature 时的占位 handler。
///
/// 路由仍存在，但始终返回错误，避免运行时误以为可以进行故障注入。
pub fn set_failpoint_poem(
    context: Data<&std::sync::Arc<Context>>,
    Query(failpoint_conf): Query<FailpointConf>,
) -> poem::Result<String> {
    Err(poem::Error::from(anyhow::anyhow!(
        "Failpoints are not enabled at a feature level"
    )))
}
