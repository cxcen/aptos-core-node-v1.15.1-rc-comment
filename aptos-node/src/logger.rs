// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::mpsc::Receiver;
use aptos_build_info::build_information;
use aptos_config::config::NodeConfig;
use aptos_logger::{
    aptos_logger::FileWriter, info, telemetry_log_writer::TelemetryLog, LoggerFilterUpdater,
};
use futures::channel::mpsc;
use std::path::PathBuf;

const TELEMETRY_LOG_INGEST_BUFFER_SIZE: usize = 128;

// 记录编译期 feature 开关状态的小工具宏。这里保留日志字符串本身不变，便于外部日志
// 解析和既有运维脚本继续匹配原有英文文本。
macro_rules! log_feature_info {
    ($($feature:literal),*) => {
        $(
        if cfg!(feature = $feature) {
            info!("Running with {} feature enabled", $feature);
        } else {
            info!("Running with {} feature disabled", $feature);
        }
        )*
    }
}

/// 创建全局 logger，并返回遥测远端日志接收端和动态过滤器更新句柄。
///
/// logger 本身会在 `LoggerFilterUpdater` 中保活；如果开启 remote log，这里额外创建
/// 有界通道，把 telemetry log 从日志写入路径桥接到后续启动的 telemetry runtime。
/// 返回的 receiver 只负责传递日志事件，不负责启动遥测服务。
pub fn create_logger(
    node_config: &NodeConfig,
    log_file: Option<PathBuf>,
) -> (Option<Receiver<TelemetryLog>>, LoggerFilterUpdater) {
    // 先从节点配置填充 builder，保持异步日志、channel 大小、telemetry 等运行时策略
    // 完全由配置决定。
    let mut logger_builder = aptos_logger::Logger::builder();
    let mut remote_log_receiver = None;
    logger_builder
        .channel_size(node_config.logger.chan_size)
        .is_async(node_config.logger.is_async)
        .level(node_config.logger.level)
        .telemetry_level(node_config.logger.telemetry_level)
        .enable_telemetry_flush(node_config.logger.enable_telemetry_flush)
        .tokio_console_port(node_config.logger.tokio_console_port);
    if node_config.logger.enable_backtrace {
        logger_builder.enable_backtrace();
    }
    if let Some(log_file) = log_file {
        logger_builder.printer(Box::new(FileWriter::new(log_file)));
    }
    if node_config.logger.enable_telemetry_remote_log {
        let (tx, rx) = mpsc::channel(TELEMETRY_LOG_INGEST_BUFFER_SIZE);
        logger_builder.remote_log_tx(tx);
        remote_log_receiver = Some(rx);
    }

    // `LoggerFilterUpdater` 同时持有已构建 logger 和 builder 快照，用于后续通过管理
    // 接口调整日志过滤级别。
    let logger = logger_builder.build();
    let logger_filter_updater = LoggerFilterUpdater::new(logger, logger_builder);

    // logger 全局安装完成后再输出启动基线信息，确保这些记录也遵循上面的 sink 配置。
    log_config_and_build_information(node_config);

    (remote_log_receiver, logger_filter_updater)
}

/// 输出构建信息、feature 状态和节点配置。
///
/// 这些日志是启动诊断基线：构建信息用于确认二进制来源，feature 状态用于解释编译期开关
/// 差异，节点配置用于复盘实际加载的运行参数。
fn log_config_and_build_information(node_config: &NodeConfig) {
    // 构建信息由宏在编译期嵌入，启动时逐项写入日志。
    info!("Build information:");
    let build_info = build_information!();
    for (key, value) in build_info {
        info!("{}: {}", key, value);
    }

    // feature 清单需要与 aptos-node 的 Cargo.toml 保持同步，否则日志会漏报或误导
    // 对编译产物的判断。
    info!("Feature information:");
    log_feature_info!(
        "assert-private-keys-not-cloneable",
        "check-vm-features",
        "consensus-only-perf-test",
        "default",
        "failpoints",
        "tokio-console"
    );

    // 记录最终加载的节点配置，便于确认文件配置、默认值和测试模式覆盖后的结果。
    info!("Loaded node config: {:?}", node_config);
}
