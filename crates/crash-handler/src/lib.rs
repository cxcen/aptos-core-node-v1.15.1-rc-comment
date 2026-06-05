// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_logger::prelude::*;
use backtrace::Backtrace;
use move_core_types::state::{self, VMState};
use serde::Serialize;
use std::{
    panic::{self, PanicHookInfo},
    process,
};

#[derive(Debug, Serialize)]
/// panic hook 写出的崩溃诊断信息。
///
/// 该结构只用于日志/TOML 输出，字段来自当前 panic payload 和采集到的 backtrace。
pub struct CrashInfo {
    details: String,
    backtrace: String,
}

/// 安装进程级 panic hook，确保线程 panic 会记录诊断信息并终止进程。
///
/// Tokio 任务可能捕获 panic 并让 runtime 继续运行；节点进程通常需要 fail-fast，避免在未知不变量
/// 被破坏后继续服务。调用该函数后，后续 panic 会记录 payload、位置和 backtrace，刷新日志，
/// 然后以固定退出码结束进程。Move bytecode verifier/deserializer 的线程本地状态是例外：
/// 这些路径允许 unwind 返回给调用方处理验证错误。
pub fn setup_panic_handler() {
    panic::set_hook(Box::new(move |pi: &PanicHookInfo<'_>| {
        handle_panic(pi);
    }));
}

// 格式化并输出 panic 信息；除 verifier/deserializer 例外外最终会退出进程。
fn handle_panic(panic_info: &PanicHookInfo<'_>) {
    // PanicHookInfo 的 Display 输出包含消息、payload 和源码位置。
    let details = format!("{}", panic_info);
    let backtrace = format!("{:#?}", Backtrace::new());

    let info = CrashInfo { details, backtrace };
    let crash_info = toml::to_string_pretty(&info).unwrap();
    error!("{}", crash_info);
    // TODO / HACK：同步写 stderr，确保进程退出前 crash info 已经落地；error! 本身不保证这一点。
    // 这是 https://github.com/aptos-labs/aptos-core/issues/2038 解决前的兜底路径。
    eprintln!("{}", crash_info);

    // 等待 logger flush，减少崩溃信息丢失概率。
    aptos_logger::flush();

    // 如果 panic 发生在 move-bytecode-verifier/deserializer 中，不直接杀进程。
    // 这里依赖 `state::get_state()` 的 thread_local 状态：只有正在运行 verifier 的线程能把自身状态
    // 切到 VERIFIER，因此不会误判其他线程的全局进程状态。
    //
    // TODO：`can_unwind` 稳定后应显式断言，见 https://github.com/rust-lang/rust/issues/92988。
    if state::get_state() == VMState::VERIFIER || state::get_state() == VMState::DESERIALIZER {
        return;
    }

    // 非可恢复验证路径的 panic 直接终止进程。
    process::exit(12);
}
