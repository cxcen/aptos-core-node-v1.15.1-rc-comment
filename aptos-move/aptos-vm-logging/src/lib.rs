// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub mod counters;
pub mod log_schema;

pub mod prelude {
    pub use crate::{
        alert, counters::CRITICAL_ERRORS, disable_speculative_logging, speculative_debug,
        speculative_error, speculative_info, speculative_log, speculative_trace, speculative_warn,
    };
}

use crate::{
    counters::{CRITICAL_ERRORS, SPECULATIVE_LOGGING_ERRORS},
    log_schema::AdapterLogSchema,
};
use aptos_logger::{prelude::*, Level};
use aptos_speculative_state_helper::{SpeculativeEvent, SpeculativeEvents};
use arc_swap::ArcSwapOption;
use once_cell::sync::Lazy;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

struct VMLogEntry {
    level: Level,
    context: AdapterLogSchema,
    message: String,
}

impl VMLogEntry {
    fn new(level: Level, context: AdapterLogSchema, message: String) -> Self {
        Self {
            level,
            context,
            message,
        }
    }
}

// 为已记录的 VM 日志实现派发逻辑，使它可以先作为 speculative logging event
// 缓存，等对应交易确定需要输出时再派发。
impl SpeculativeEvent for VMLogEntry {
    fn dispatch(self) {
        match self.level {
            Level::Error => {
                // Error 级日志在真正派发时走 alert，从而递增 CRITICAL_ERRORS。
                // TODO: 考虑使用 SpeculativeCounter 在 critical path 上递增
                // CRITICAL_ERRORS，而不是等异步派发阶段再处理。
                alert!(self.context, "{}", self.message);
            },
            Level::Warn => warn!(self.context, "{}", self.message),
            Level::Info => info!(self.context, "{}", self.message),
            Level::Debug => debug!(self.context, "{}", self.message),
            Level::Trace => trace!(self.context, "{}", self.message),
        }
    }
}

static BUFFERED_LOG_EVENTS: Lazy<ArcSwapOption<SpeculativeEvents<VMLogEntry>>> =
    Lazy::new(|| ArcSwapOption::from(None));

static DISABLE_SPECULATION: AtomicBool = AtomicBool::new(false);

/// 禁用 speculative logging，使后续日志绕过 `BUFFERED_LOG_EVENTS` 并直接派发。
///
/// 这个开关是 sharded block-stm 原型的临时绕行方案：不同 shard 会互相干扰全局
/// speculative log 缓冲，因此原型可以选择直接输出日志，避免访问未初始化或尺寸不匹配
/// 的 speculative storage。除该原型场景外不应使用。
///
/// TODO: 提供更完整的 sharded logging 方案。
pub fn disable_speculative_logging() {
    DISABLE_SPECULATION.store(true, Ordering::Relaxed);
}

fn speculation_disabled() -> bool {
    DISABLE_SPECULATION.load(Ordering::Relaxed)
}

/// 为 `num_txns` 个交易初始化 speculative log 存储。
pub fn init_speculative_logs(num_txns: usize) {
    if !speculation_disabled() {
        // 额外预留一个槽位给可能存在的 BlockEpilogue transaction。
        BUFFERED_LOG_EVENTS.swap(Some(Arc::new(SpeculativeEvents::new(num_txns + 1))));
    }
}

/// 将指定级别、指定上下文的日志写入 speculative buffer。
///
/// `context` 中包含交易索引，用来在重执行或丢弃交易时清理对应日志。如果当前执行模式
/// 不支持 speculative logging，或者全局禁用了该机制，则日志会直接派发。若缓冲未初始化
/// 或尺寸不匹配，会额外记录 speculative logging 错误。
pub fn speculative_log(level: Level, context: &AdapterLogSchema, message: String) {
    let txn_idx = context.get_txn_idx();

    if !context.speculation_supported() || speculation_disabled() {
        // 当前模式不支持 speculation，或已全局禁用；直接输出该日志项。
        let log_event = VMLogEntry::new(level, context.clone(), message);
        log_event.dispatch();
    } else {
        // 先存入 speculative log events，等区块执行结果确定后再按需 flush。
        match &*BUFFERED_LOG_EVENTS.load() {
            Some(log_events) => {
                let log_event = VMLogEntry::new(level, context.clone(), message);
                if let Err(e) = log_events.record(txn_idx, log_event) {
                    speculative_alert!("{:?}", e);
                };
            },
            None => {
                speculative_alert!(
                    "Speculative state not initialized to log message = {}",
                    message
                );
            },
        };
    }
}

/// 派发当前存储中前 `num_to_flush` 个交易的日志，并把 speculative log 存储置空。
///
/// 该函数必须在区块执行完成后调用，因为它会从全局 `Arc` 中移除这批事件存储，并要求
/// flush 时已经没有其他持有者。
pub fn flush_speculative_logs(num_to_flush: usize) {
    match BUFFERED_LOG_EVENTS.swap(None) {
        Some(log_events_ptr) => {
            match Arc::try_unwrap(log_events_ptr) {
                Ok(log_events) => log_events.flush(num_to_flush),
                Err(_) => {
                    speculative_alert!("Speculative log storage must be uniquely owned to flush");
                },
            };
        },
        None => {
            if !speculation_disabled() {
                // 仅在 speculation 未禁用时报警；禁用场景本来就不会初始化缓冲。
                speculative_alert!(
                    "Clear all logs called on uninitialized speculative log storage"
                );
            }
        },
    }
}

/// 清除特定交易已经记录的 speculative logs。
///
/// 当交易执行未通过校验并需要重新执行时，先清理旧日志，避免重执行后的日志和已废弃的
/// 观测事件混在一起。
pub fn clear_speculative_txn_logs(txn_idx: usize) {
    if speculation_disabled() {
        return;
    }
    match &*BUFFERED_LOG_EVENTS.load() {
        Some(log_events) => {
            if let Err(e) = log_events.clear_txn_events(txn_idx) {
                speculative_alert!("{:?}", e);
            };
        },
        None => {
            speculative_alert!("Clear all logs called on uninitialized speculative log storage");
        },
    }
}

/// VM critical error 的报警入口；输出 error 日志并递增 `CRITICAL_ERRORS` 计数器。
#[macro_export]
macro_rules! alert {
    ($($args:tt)+) => {
	error!($($args)+);
	CRITICAL_ERRORS.inc();
    };
}

#[macro_export]
macro_rules! speculative_alert {
    ($($args:tt)+) => {
	warn!($($args)+);
	SPECULATIVE_LOGGING_ERRORS.inc();
    };
}

#[macro_export]
macro_rules! speculative_error {
    ($($args:tt)+) => {
        if enabled!(Level::Error) {
            speculative_log(Level::Error, $($args)+);
        }
    };
}

#[macro_export]
macro_rules! speculative_warn {
    ($($args:tt)+) => {
        if enabled!(Level::Warn) {
            speculative_log(Level::Warn, $($args)+);
        }
    };
}

#[macro_export]
macro_rules! speculative_info {
    ($($args:tt)+) => {
        if enabled!(Level::Info) {
            speculative_log(Level::Info, $($args)+);
        }
    };
}

#[macro_export]
macro_rules! speculative_debug {
    ($($args:tt)+) => {
        if enabled!(Level::Debug) {
            speculative_log(Level::Debug, $($args)+);
        }
    };
}

#[macro_export]
macro_rules! speculative_trace {
    ($($args:tt)+) => {
        if enabled!(Level::Trace) {
            speculative_log(Level::Trace, $($args)+);
        }
    };
}
