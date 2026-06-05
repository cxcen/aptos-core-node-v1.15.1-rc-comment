// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{service, utils};
use aptos_logger::debug;
use aptos_telemetry_service::types::telemetry::TelemetryEvent;
use std::{collections::BTreeMap, time::Duration};

/// CLI metrics event name。
const APTOS_CLI_METRICS: &str = "APTOS_CLI_METRICS";

/// CLI metrics 使用的核心字段 key。
const COMMAND: &str = "command";
const LATENCY: &str = "latency";
const SUCCESS: &str = "success";
const ERROR: &str = "error";

/// 收集并发送 CLI telemetry event。
///
/// CLI 没有节点侧 TelemetrySender，因此仍使用 GA 兼容路径；函数会等待发送任务结束，
/// 避免 CLI 进程退出前丢弃该事件。
pub async fn send_cli_telemetry_event(
    mut build_information: BTreeMap<String, String>,
    command: String,
    latency: Duration,
    success: bool,
    error: Option<&str>,
) {
    // 收集 CLI command 的执行信息。
    collect_cli_info(command, latency, success, error, &mut build_information);

    // 创建 telemetry event。
    let telemetry_event = TelemetryEvent {
        name: APTOS_CLI_METRICS.into(),
        params: build_information,
    };

    // TODO(joshlind): 评估是否有更稳定且隐私边界清晰的 CLI user 识别方式。
    let user_id = uuid::Uuid::new_v4().to_string();

    // 发送事件，并等待 JoinHandle，确保 CLI 命令结束前已处理该发送任务。
    let join_handle = service::prepare_and_send_telemetry_event(
        user_id,
        "NO_CHAIN".into(),
        None,
        telemetry_event,
    )
    .await;
    if let Err(error) = join_handle.await {
        debug!(
            "Failed to send telemetry event with join error: {:?}",
            error
        );
    }
}

/// 将 CLI 执行信息追加到给定 map。
pub(crate) fn collect_cli_info(
    command: String,
    latency: Duration,
    success: bool,
    error: Option<&str>,
    build_information: &mut BTreeMap<String, String>,
) {
    build_information.insert(COMMAND.into(), command);
    build_information.insert(LATENCY.into(), latency.as_millis().to_string());
    build_information.insert(SUCCESS.into(), success.to_string());
    utils::insert_optional_value(
        build_information,
        ERROR,
        error.map(|inner| inner.to_string()),
    );
}
