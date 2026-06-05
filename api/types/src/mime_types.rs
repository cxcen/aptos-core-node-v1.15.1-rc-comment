// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 提交 BCS view function 请求使用的 MIME type。
pub const BCS_VIEW_FUNCTION: &str = "application/x.aptos.view_function+bcs";

pub const BCS_SIGNED_TRANSACTION: &str = "application/x.aptos.signed_transaction+bcs";

/// 提交 JSON 请求并获取 JSON 输出使用的 MIME type。
pub const JSON: &str = "application/json";

/// 获取 BCS 输出使用的 MIME type。
pub const BCS: &str = "application/x-bcs";
