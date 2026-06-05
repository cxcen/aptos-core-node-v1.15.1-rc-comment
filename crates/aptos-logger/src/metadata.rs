// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use serde::{Deserialize, Serialize};
use strum_macros::{Display, EnumString, FromRepr};

/// 每条日志关联的元数据，用于标识日志类型和来源位置。
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Metadata {
    /// 事件的详细程度级别。
    #[serde(skip_serializing)]
    level: Level,

    /// 事件发生的系统组件或包。
    package: &'static str,

    /// 事件发生的 Rust 模块名。
    // 不把该字段写入 JSON 日志，因为 source.location 已经提供了更有用的位置。
    #[serde(skip)]
    module_path: &'static str,

    /// 源码文件路径和行号，格式为 'file_path:line'。
    file: &'static str,
}

impl Metadata {
    pub const fn new(
        level: Level,
        target: &'static str,
        module_path: &'static str,
        source_path: &'static str,
    ) -> Self {
        Self {
            level,
            package: target,
            module_path,
            file: source_path,
        }
    }

    pub fn enabled(&self) -> bool {
        crate::logger::enabled(self)
    }

    pub fn level(&self) -> Level {
        self.level
    }

    pub fn target(&self) -> &'static str {
        self.package
    }

    pub fn module_path(&self) -> &'static str {
        self.module_path
    }

    pub fn source_path(&self) -> &'static str {
        self.file
    }
}

/// 日志级别，用于对日志分层，并可出于性能考虑关闭低优先级日志。
#[repr(usize)]
#[derive(
    Copy,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Debug,
    Hash,
    Serialize,
    Deserialize,
    FromRepr,
    EnumString,
    Display,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum Level {
    /// "error" 级别。
    ///
    /// 表示非常严重的错误。
    #[strum(ascii_case_insensitive)]
    #[strum(to_string = "ERROR")]
    Error = 0,
    /// "warn" 级别。
    ///
    /// 表示有风险的情况。
    #[strum(ascii_case_insensitive)]
    #[strum(to_string = "WARN")]
    Warn = 1,
    /// "info" 级别。
    ///
    /// 表示有用信息。
    #[strum(ascii_case_insensitive)]
    #[strum(to_string = "INFO")]
    Info = 2,
    /// "debug" 级别。
    ///
    /// 表示较低优先级的信息。
    #[strum(ascii_case_insensitive)]
    #[strum(to_string = "DEBUG")]
    Debug = 3,
    /// "trace" 级别。
    ///
    /// 表示很低优先级、通常非常详细的信息。
    #[strum(ascii_case_insensitive)]
    #[strum(to_string = "TRACE")]
    Trace = 4,
}

#[cfg(test)]
mod test {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_log_level_from_string() {
        assert_eq!(Level::Error, Level::from_str("ERROR").unwrap());
        assert_eq!(Level::Error, Level::from_str("Error").unwrap());
        assert_eq!(Level::Error, Level::from_str("error").unwrap());

        assert_eq!(Level::Warn, Level::from_str("WARN").unwrap());
        assert_eq!(Level::Warn, Level::from_str("wArN").unwrap());
        assert_eq!(Level::Warn, Level::from_str("warn").unwrap());

        assert_eq!(Level::Info, Level::from_str("INFO").unwrap());
        assert_eq!(Level::Info, Level::from_str("infO").unwrap());
        assert_eq!(Level::Info, Level::from_str("info").unwrap());

        assert_eq!(Level::Debug, Level::from_str("DEBUG").unwrap());
        assert_eq!(Level::Debug, Level::from_str("Debug").unwrap());
        assert_eq!(Level::Debug, Level::from_str("debug").unwrap());

        assert_eq!(Level::Trace, Level::from_str("TRACE").unwrap());
        assert_eq!(Level::Trace, Level::from_str("trAce").unwrap());
        assert_eq!(Level::Trace, Level::from_str("trace").unwrap());

        assert!(Level::from_str("ERR").is_err());
        assert!(Level::from_str("err_or").is_err());
        assert!(Level::from_str("INF").is_err());
        assert!(Level::from_str("tracey").is_err());
    }

    #[test]
    fn test_log_level_to_string() {
        assert_eq!(String::from("ERROR"), Level::Error.to_string());
        assert_eq!(String::from("WARN"), Level::Warn.to_string());
        assert_eq!(String::from("INFO"), Level::Info.to_string());
        assert_eq!(String::from("DEBUG"), Level::Debug.to_string());
        assert_eq!(String::from("TRACE"), Level::Trace.to_string());
    }
}
