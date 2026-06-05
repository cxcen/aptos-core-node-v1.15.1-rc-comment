// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 全局 logger 的定义和访问函数。

use crate::{counters::STRUCT_LOG_COUNT, error, Event, Metadata};
use once_cell::sync::OnceCell;
use std::sync::Arc;
use tracing_subscriber::prelude::*;

/// 全局 `Logger` 实例。
static LOGGER: OnceCell<Arc<dyn Logger>> = OnceCell::new();

/// 封装 logger 必须提供的操作。
pub trait Logger: Sync + Send + 'static {
    /// 判断带有指定元数据的事件是否会被记录。
    fn enabled(&self, metadata: &Metadata) -> bool;

    /// 记录一个事件。
    fn record(&self, event: &Event);

    /// 刷新已缓冲的事件。
    fn flush(&self);
}

/// 将日志事件派发给全局 `Logger`。
pub(crate) fn dispatch(event: &Event) {
    if let Some(logger) = LOGGER.get() {
        STRUCT_LOG_COUNT.inc();
        logger.record(event)
    }
}

/// 检查全局 `Logger` 是否会接收指定元数据的事件。
pub(crate) fn enabled(metadata: &Metadata) -> bool {
    LOGGER
        .get()
        .map(|logger| logger.enabled(metadata))
        .unwrap_or(false)
}

/// 只设置一次全局 `Logger`。
pub fn set_global_logger(logger: Arc<dyn Logger>, tokio_console_port: Option<u16>) {
    if LOGGER.set(logger).is_err() {
        eprintln!("Global logger has already been set");
        error!("Global logger has already been set");
        return;
    }

    // 启用 tokio-console 时，所有 tracing::log 事件由 tokio-tracing 基础设施捕获。
    // 否则由 aptos-logger 拦截 tracing::log 事件。两种情况下，
    // 所有 aptos-logger::log 事件仍然照常由 aptos-logger 捕获。
    #[cfg(feature = "tokio-console")]
    {
        if let Some(tokio_console_port) = tokio_console_port {
            let console_layer = console_subscriber::ConsoleLayer::builder()
                .server_addr(([0, 0, 0, 0], tokio_console_port))
                .spawn();

            tracing_subscriber::registry().with(console_layer).init();
            return;
        }
    }
    if tokio_console_port.is_none() {
        let _ = tracing::subscriber::set_global_default(
            crate::tracing_adapter::TracingToAptosDataLayer
                .with_subscriber(tracing_subscriber::Registry::default()),
        );
    } else {
        error!("tokio_console_port was set but has no effect! Build the crate with the 'tokio-console' feature enabled!");
    }
}

/// 刷新全局 `Logger`。这是昂贵操作，只应在关键路径之外使用。
pub fn flush() {
    if let Some(logger) = LOGGER.get() {
        logger.flush();
    }
}
