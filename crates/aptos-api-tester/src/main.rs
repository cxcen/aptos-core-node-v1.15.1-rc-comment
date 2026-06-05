// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

mod consts;
mod counters;
mod persistent_check;
mod strings;
mod tests;
mod tokenv1_client;
mod utils;
#[macro_use]
mod macros;

use crate::utils::{NetworkName, TestName};
use anyhow::Result;
use aptos_logger::{info, Level, Logger};
use aptos_push_metrics::MetricsPusher;
use consts::{NETWORK_NAME, NUM_THREADS, STACK_SIZE};
use futures::future::join_all;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::runtime::{Builder, Runtime};

async fn test_flows(runtime: &Runtime, network_name: NetworkName) -> Result<()> {
    let run_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .to_string();
    info!(
        "----- STARTING TESTS FOR {} WITH RUN ID {} -----",
        network_name.to_string(),
        run_id
    );

    // 流程 1：创建新账户。
    let test_time = run_id.clone();
    let handle_newaccount = runtime.spawn(async move {
        TestName::NewAccount.run(network_name, &test_time).await;
    });

    // 流程 2：coin 转账。
    let test_time = run_id.clone();
    let handle_cointransfer = runtime.spawn(async move {
        TestName::CoinTransfer.run(network_name, &test_time).await;
    });

    // 流程 3：NFT 转移。
    let test_time = run_id.clone();
    let handle_nfttransfer = runtime.spawn(async move {
        TestName::TokenV1Transfer
            .run(network_name, &test_time)
            .await;
    });

    // 流程 4：发布 module。
    let test_time = run_id.clone();
    let handle_publishmodule = runtime.spawn(async move {
        TestName::PublishModule.run(network_name, &test_time).await;
    });

    // 流程 5：view function。
    let test_time = run_id.clone();
    let handle_viewfunction = runtime.spawn(async move {
        TestName::ViewFunction.run(network_name, &test_time).await;
    });

    join_all(vec![
        handle_newaccount,
        handle_cointransfer,
        handle_nfttransfer,
        handle_publishmodule,
        handle_viewfunction,
    ])
    .await;
    Ok(())
}

fn main() -> Result<()> {
    // 创建运行测试流程的 runtime。
    let runtime = Builder::new_multi_thread()
        .worker_threads(*NUM_THREADS)
        .enable_all()
        .thread_stack_size(*STACK_SIZE)
        .build()?;

    // 初始化日志和本地 metrics 推送。
    Logger::builder().level(Level::Info).build();
    let _mp = MetricsPusher::start_for_local_run("api-tester");

    // 运行测试流程。
    runtime.block_on(async {
        let _ = test_flows(&runtime, *NETWORK_NAME).await;
    });

    Ok(())
}
