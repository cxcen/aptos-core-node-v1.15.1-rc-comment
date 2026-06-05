// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! full Aptos CLI 与 standalone Move CLI 共享的公共类型、配置和工具函数。

mod config;
mod options;
mod types;
mod utils;

// 统一 re-export，减少上层命令对内部模块路径的耦合。
pub use config::*;
pub use options::*;
pub use types::*;
pub use utils::*;

// ── CLI styling and shell completions ──

/// 接近 Clap v3 配色的 CLI 样式。
pub fn aptos_cli_style() -> clap::builder::Styles {
    use anstyle::{AnsiColor, Color::Ansi, Style};
    use clap::builder::Styles;

    Styles::styled()
        // help header；可用 `aptos help` 检查。
        .header(Style::new().bold().fg_color(Some(Ansi(AnsiColor::Yellow))))
        // Usage 文本，与 help header 保持一致；可用 `aptos help` 和 `aptos account create` 检查。
        .usage(Style::new().bold().fg_color(Some(Ansi(AnsiColor::Yellow))))
        // 命令名等 literal 文本；可用 `aptos help` 和 `aptos account create` 检查。
        .literal(Style::new().fg_color(Some(Ansi(AnsiColor::Green))))
        // error 文本；使用 bright red 以兼顾红绿色弱用户，可用 `aptos account create` 检查。
        .error(Style::new().fg_color(Some(Ansi(AnsiColor::BrightRed))))
        // `<ACCOUNT>` 这类 placeholder；可用 `aptos account create --help` 检查。
        .placeholder(Style::new().fg_color(Some(Ansi(AnsiColor::Green))))
        // 缺少参数时提示中的 valid 值；可用 `aptos account create` 检查。
        .valid(Style::new().fg_color(Some(Ansi(AnsiColor::Green))))
        // 参数解析失败时的 invalid 值；可用 `aptos account create --account not-a-number` 检查。
        .invalid(Style::new().fg_color(Some(Ansi(AnsiColor::Yellow))))
}

/// 为指定 shell 生成 CLI completion 文件。
pub fn generate_cli_completions<Tool: clap::CommandFactory>(
    tool_name: &str,
    shell: clap_complete::shells::Shell,
    output_file: &std::path::Path,
) -> std::io::Result<()> {
    let mut command = Tool::command();
    let mut file = std::fs::File::create(output_file)?;
    clap_complete::generate(shell, &mut command, tool_name, &mut file);
    Ok(())
}

// ── Pluggable telemetry ──

use std::sync::OnceLock;

/// 上报 CLI 命令指标的 telemetry callback。
pub trait TelemetryCallback: Send + Sync + 'static {
    fn send_event(&self, command_name: &str, latency_secs: f64, success: bool);
    fn is_disabled(&self) -> bool;
}

static TELEMETRY_CALLBACK: OnceLock<Box<dyn TelemetryCallback>> = OnceLock::new();

/// 注册 telemetry callback；full Aptos CLI 启动时调用一次。
pub fn register_telemetry(callback: Box<dyn TelemetryCallback>) {
    let _ = TELEMETRY_CALLBACK.set(callback);
}

/// 获取已注册的 telemetry callback。
pub fn telemetry_callback() -> Option<&'static dyn TelemetryCallback> {
    TELEMETRY_CALLBACK.get().map(|c| c.as_ref())
}
