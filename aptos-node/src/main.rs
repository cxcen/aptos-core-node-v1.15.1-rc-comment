// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![deny(unsafe_code)]

use aptos_node::{utils::ERROR_MSG_BAD_FEATURE_FLAGS, AptosNodeArgs};
use clap::Parser;

#[cfg(unix)]
aptos_jemalloc::setup_jemalloc!();

fn main() {
    // 节点进程启动前先检查 Move VM 中没有链接测试 native。
    //
    // 这是生产二进制的 feature gate 防线：一旦 cargo feature 统一把测试能力带入
    // `aptos-node`，节点必须在读取配置、打开存储和启动网络前失败，避免带着非生产
    // VM 语义参与共识或执行交易。错误字符串由 `ERROR_MSG_BAD_FEATURE_FLAGS` 保持原文，
    // 便于构建和发布流程直接匹配。
    aptos_vm::natives::assert_no_test_natives(ERROR_MSG_BAD_FEATURE_FLAGS);

    // CLI 解析完成后把控制权交给 `AptosNodeArgs::run()`。后续 runtime、服务 handle
    // 和后台任务的所有权都由 `aptos-node` 库层维护，入口函数本身不持有可关闭状态。
    AptosNodeArgs::parse().run()
}
