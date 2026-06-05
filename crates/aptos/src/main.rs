// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos CLI 是面向开发、链上交互、节点运维和排障的统一命令入口。

#![forbid(unsafe_code)]

#[cfg(unix)]
#[global_allocator]
static ALLOC: jemallocator::Jemalloc = jemallocator::Jemalloc;

use aptos::Tool;
use clap::Parser;
use std::{process::exit, time::Duration};

/// 把 `aptos-cli-common` 的可插拔 telemetry 接到 full Aptos CLI telemetry 子系统。
struct CliTelemetry;

impl aptos_cli_common::TelemetryCallback for CliTelemetry {
    fn send_event(&self, command_name: &str, latency_secs: f64, success: bool) {
        let build_info = aptos::common::utils::cli_build_information();
        let command = command_name.to_string();
        let latency = Duration::from_secs_f64(latency_secs);
        let error: Option<&'static str> = if success { None } else { Some("Error") };

        // 异步发送 telemetry，不阻塞命令主流程。
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                aptos_telemetry::cli_metrics::send_cli_telemetry_event(
                    build_info, command, latency, success, error,
                )
                .await;
            });
        }
    }

    fn is_disabled(&self) -> bool {
        aptos_telemetry::service::telemetry_is_disabled()
    }
}

fn main() {
    // 注册 Move package hook，让 Move 子命令能复用 Aptos CLI 的包处理逻辑。
    aptos_move_cli::register_package_hooks();

    // 注册 telemetry callback，让 `aptos-cli-common::to_common_result`
    // 通过 full CLI telemetry 子系统上报命令指标。
    aptos_cli_common::register_telemetry(Box::new(CliTelemetry));

    // 创建多线程 Tokio runtime；CLI 子命令、REST 请求和 localnet 服务都会在其中运行。
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // 解析命令行并分发到对应工具。
    let result = runtime.block_on(Tool::parse().execute());

    // 带超时关闭 runtime，避免 telemetry 或 localnet 派生的容器/后台任务阻塞 CLI 退出。
    runtime.shutdown_timeout(Duration::from_millis(50));

    match result {
        Ok(inner) => println!("{}", inner),
        Err(inner) => {
            println!("{}", inner);
            exit(1);
        },
    }
}
