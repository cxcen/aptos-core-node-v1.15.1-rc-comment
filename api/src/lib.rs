// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use poem_openapi::Tags;

mod accept_type;
mod accounts;
mod basic;
mod bcs_payload;
mod blocks;
mod check_size;
pub mod context;
mod error_converter;
mod events;
mod failpoint;
mod index;
mod log;
pub mod metrics;
mod page;
mod response;
mod runtime;
mod set_failpoints;
pub mod spec;
mod state;
#[cfg(test)]
pub mod tests;
mod transactions;
mod view_function;

/// OpenAPI spec 中使用的 API 分类。
///
/// 这些 tag 只影响文档分组，不改变路由行为。交易相关接口仍只负责接入、解析、
/// 校验和异步桥接到 mempool/VM，不在 REST 层承诺最终执行或上链。
#[derive(Tags)]
pub enum ApiTags {
    /// 访问账户、资源和模块。
    Accounts,
    /// 访问区块。
    Blocks,

    /// 访问事件。
    Events,

    /// 实验性 API，不提供稳定性保证。
    Experimental,

    /// 通用节点信息。
    General,

    /// 访问 table 项。
    Tables,

    /// 访问交易接入和交易查询。
    Transactions,

    /// 执行只读 view function。
    View,
}

// 这些导出中有不少是给 test-context crate 使用的，外部测试/工具需要复用 API
// 启动与 Context 构造逻辑，例如 fh-stream。
pub use context::Context;
pub use response::BasicError;
pub use runtime::{attach_poem_to_runtime, bootstrap, get_api_service};
