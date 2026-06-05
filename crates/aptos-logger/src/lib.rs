// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 该 crate 提供日志 API。
//! # 使用日志做插桩
//! ## 基础日志插桩
//!
//! 这里提供一组日志宏（`info!`、`error!`、`warn!`、`debug!` 和 `trace!`），
//! 用于按不同级别输出日志。所有这些宏都支持在格式化文本消息之外附带结构化数据。
//! 关于使用哪个级别的指南，请参见 [coding guidelines](https://aptos.dev/docs/core/coding-guidelines#logging)。
//!
//! 下面的示例不会对结构化日志字段做类型检查，只会序列化传入的内容。
//! ```
//! use aptos_logger::info;
//!
//! let world = "world!";
//!
//! // 格式化 message，类似 `printf!`。
//! info!("hello {}", world);
//! // => '{"level":"info", "message": "hello world!"}'
//!
//! // 结构化数据可以用 'key = value' 格式记录。
//! // 其中 value 实现 Serialize，之后可用于索引和搜索。
//! let value1 = 5;
//! info!(key1 = value1);
//! // => '{"level":"info", "data": {"key1": 5}}'
//!
//! // 也可以同时设置多个 key/value 对和一个格式化 message。
//! let value2 = false;
//! info!(key1 = value1, key2 = value2, "hello {}", world);
//! // => '{"level":"info", "data": {"key1": 5, "key2": false}, "message": "hello world!"}'
//!
//! // 结构化数据也可以改用 `Display` 或 `Debug` 输出。
//! // 使用标记 `?` 表示 debug，使用 `%` 表示 display。
//! let value1 = 5;
//! info!(debug_key = ?value1, display_key = %value1);
//! // => '{"level":"info", "data": {"display_key": 5, "debug_key": 5}}'
//! ```
//!
//! ### 注意
//!
//! 格式化 message 使用的参数**不会**被捕获为结构化数据。
//! 格式字符串字面量之后的所有参数，例如 `"hello {}"` 之后的参数，只用于格式化字符串。
//!
//! ## 推荐的日志插桩方式（类型化 Schemas）
//!
//! `Schema` trait 可用于实现类型化 logging schema。它既可以手写实现，也可以通过
//! `Schema` derive proc-macro 派生；派生会为结构体实现 `Schema` trait，
//! 并为所有字段提供 setter。
//!
//! ```
//! use aptos_logger::{info, Schema};
//!
//! #[derive(Schema)]
//! struct LogSchema<'a> {
//!     // 使用该类型的 Serialize 实现记录。
//!     a: usize,
//!     // 使用该类型的 Debug 实现记录。
//!     #[schema(debug)]
//!     b: Option<Vec<bool>>,
//!     // 使用该类型的 Display 实现记录。
//!     #[schema(display)]
//!     c: Option<&'a str>,
//! }
//!
//! let log = LogSchema { a: 5, b: None, c: None };
//!
//! // 自动 setter 根据字段名命名，并处理 `Option`。
//! // None 字段会被忽略。
//! info!(log.c("radiant"));
//! // => '{"level":"info", "data": { "a": 5, "c": "radiant"}}'
//!
//!
//! #[derive(Schema)]
//! struct OtherSchema<'a> {
//!   val: Option<&'a str>
//! }
//!
//! let log = LogSchema { a: 5, b: None, c: None };
//! let other = OtherSchema { val: None };
//!
//! // 可以组合多个 schema。
//! info!(
//!   other.val("awesome"), // 第一个 schema。
//!   log // 第二个 schema，其所有字段都会加入。
//! );
//! // => '{"level":"info", "data": { "a": 5, "val":"awesome"}}'
//!
//! let log = LogSchema { a: 5, b: None, c: None };
//! let other = OtherSchema { val: None };
//!
//! // schema 也可以像上面一样与一次性字段和 message 组合。
//! info!(
//!    other.val("awesome"), // 第一个 schema。
//!    log, // 第二个 schema，其所有字段都会加入。
//!    new_field = "new", // 基础结构化字段。
//!    "Message: {}", // 格式化 message。
//!    "Some message" // 格式化 message 的参数，不加入索引字段。
//! );
//! // => {"level":"info", "message": "Message: Some message",
//! //     "data": { "a": 5, "val":"awesome", "new_field": "new"}}'
//! ```
//!
//! ## 日志采样
//!
//! 有时记录大量数据的成本很高。为了只在部分调用中记录信息，
//! 这里提供 `sample!` 宏，可配置一段代码的执行频率。
//!
//! `SampleRate` 决定被采样语句多久执行一次；未命中采样时，该语句不会执行。
//!
//! ```
//! use aptos_logger::{info, sample, sample::{SampleRate, Sampling}};
//! use std::time::Duration;
//!
//! // 按事件频率采样，每 2 次日志调用只记录 1 次。
//! sample!(SampleRate::Frequency(2), info!("Long log"));
//!
//! // 按经过时间采样，最多每分钟记录 1 次。
//! sample!(SampleRate::Duration(Duration::from_secs(60)), info!("Long log"));
//! ```
//! # 配置
//!
//! 为了捕获并输出日志，需要实例化一个 Logger。可以使用 `Logger` 类型完成：
//!
//! ```
//! use aptos_logger::{Level, Logger};
//!
//! Logger::builder().level(Level::Info).build();
//! ```

#![deny(unsafe_code)]

pub mod prelude {
    pub use crate::{
        aptos_logger::FileWriter,
        debug, error, info, sample,
        sample::{SampleRate, Sampling},
        security::SecurityEvent,
        spawn_named, trace, warn,
    };
}

pub mod aptos_logger;
mod event;
mod filter;
mod kv;
mod logger;
mod macros;
mod metadata;
pub mod sample;
pub mod telemetry_log_writer;
pub mod tracing_adapter;

mod security;

pub use crate::aptos_logger::{
    AptosData as Logger, AptosDataBuilder, LoggerFilterUpdater, Writer, CHANNEL_SIZE,
};
pub use aptos_log_derive::Schema;
pub use event::Event;
pub use filter::{Filter, LevelFilter};
pub use kv::{Key, KeyValue, Schema, Value, Visitor};
pub use logger::flush;
pub use metadata::{Level, Metadata};
pub use security::SecurityEvent;

mod counters;
pub use counters::{ERROR_LOG_COUNT, INFO_LOG_COUNT, WARN_LOG_COUNT};
