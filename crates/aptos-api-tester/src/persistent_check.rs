// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// 持久检查用于提高测试工具对最终一致性问题的容忍度。早期测试观察到，并行运行流程
// 比串行运行更容易失败，额外失败通常符合以下模式：1) 流程向 API 提交交易（如创建账户），
// 2) 流程随后从 API 读取状态，但读到的结果还不包含该交易。我们将其归因于第二次调用落到
// 尚未同步到最新状态的不同节点。因此，对状态检查会在一段时间内重复执行，直到成功；只有
// 一直未成功时才报告失败。注意，每次检查失败仍会产生失败日志。

// TODO: 每种函数签名都需要一个不同的持久检查 wrapper，是因为 Rust 没有重载；
// 可考虑使用 macros 减少重复代码。

use crate::{
    consts::{PERSISTENCY_TIMEOUT, SLEEP_PER_CYCLE},
    strings::ERROR_COULD_NOT_CHECK,
    tokenv1_client::TokenClient,
    utils::TestFailure,
};
use anyhow::anyhow;
use aptos_api_types::HexEncodedBytes;
use aptos_rest_client::Client;
use aptos_sdk::types::LocalAccount;
use aptos_types::account_address::AccountAddress;
use futures::Future;
use tokio::time::{sleep, Instant};

pub async fn account<'a, 'b, F, Fut>(
    step: &str,
    f: F,
    client: &'a Client,
    account: &'b LocalAccount,
) -> Result<(), TestFailure>
where
    F: Fn(&'a Client, &'b LocalAccount) -> Fut,
    Fut: Future<Output = Result<(), TestFailure>>,
{
    // 设置默认错误，防止检查从未开始。
    let mut result: Result<(), TestFailure> = Err(could_not_check(step));
    let timer = Instant::now();

    // 在超时前重复尝试，直到得到成功结果。
    while Instant::now().duration_since(timer) < *PERSISTENCY_TIMEOUT {
        result = f(client, account).await;
        if result.is_ok() {
            break;
        }
        sleep(*SLEEP_PER_CYCLE).await;
    }

    // 如果没有成功结果，则返回最后一次失败。
    result
}

pub async fn address<'a, F, Fut>(
    step: &str,
    f: F,
    client: &'a Client,
    address: AccountAddress,
) -> Result<(), TestFailure>
where
    F: Fn(&'a Client, AccountAddress) -> Fut,
    Fut: Future<Output = Result<(), TestFailure>>,
{
    // 设置默认错误，防止检查从未开始。
    let mut result: Result<(), TestFailure> = Err(could_not_check(step));
    let timer = Instant::now();

    // 在超时前重复尝试，直到得到成功结果。
    while Instant::now().duration_since(timer) < *PERSISTENCY_TIMEOUT {
        result = f(client, address).await;
        if result.is_ok() {
            break;
        }
        sleep(*SLEEP_PER_CYCLE).await;
    }

    // 如果没有成功结果，则返回最后一次失败。
    result
}

pub async fn address_address<'a, F, Fut>(
    step: &str,
    f: F,
    client: &'a Client,
    address: AccountAddress,
    address2: AccountAddress,
) -> Result<(), TestFailure>
where
    F: Fn(&'a Client, AccountAddress, AccountAddress) -> Fut,
    Fut: Future<Output = Result<(), TestFailure>>,
{
    // 设置默认错误，防止检查从未开始。
    let mut result: Result<(), TestFailure> = Err(could_not_check(step));
    let timer = Instant::now();

    // 在超时前重复尝试，直到得到成功结果。
    while Instant::now().duration_since(timer) < *PERSISTENCY_TIMEOUT {
        result = f(client, address, address2).await;
        if result.is_ok() {
            break;
        }
        sleep(*SLEEP_PER_CYCLE).await;
    }

    // 如果没有成功结果，则返回最后一次失败。
    result
}

pub async fn address_bytes<'a, 'b, F, Fut>(
    step: &str,
    f: F,
    client: &'a Client,
    address: AccountAddress,
    bytes: &'b HexEncodedBytes,
) -> Result<(), TestFailure>
where
    F: Fn(&'a Client, AccountAddress, &'b HexEncodedBytes) -> Fut,
    Fut: Future<Output = Result<(), TestFailure>>,
{
    // 设置默认错误，防止检查从未开始。
    let mut result: Result<(), TestFailure> = Err(could_not_check(step));
    let timer = Instant::now();

    // 在超时前重复尝试，直到得到成功结果。
    while Instant::now().duration_since(timer) < *PERSISTENCY_TIMEOUT {
        result = f(client, address, bytes).await;
        if result.is_ok() {
            break;
        }
        sleep(*SLEEP_PER_CYCLE).await;
    }

    // 如果没有成功结果，则返回最后一次失败。
    result
}

pub async fn address_version<'a, F, Fut>(
    step: &str,
    f: F,
    client: &'a Client,
    address: AccountAddress,
    version: u64,
) -> Result<(), TestFailure>
where
    F: Fn(&'a Client, AccountAddress, u64) -> Fut,
    Fut: Future<Output = Result<(), TestFailure>>,
{
    // 设置默认错误，防止检查从未开始。
    let mut result: Result<(), TestFailure> = Err(could_not_check(step));
    let timer = Instant::now();

    // 在超时前重复尝试，直到得到成功结果。
    while Instant::now().duration_since(timer) < *PERSISTENCY_TIMEOUT {
        result = f(client, address, version).await;
        if result.is_ok() {
            break;
        }
        sleep(*SLEEP_PER_CYCLE).await;
    }

    // 如果没有成功结果，则返回最后一次失败。
    result
}

pub async fn token_address<'a, F, Fut>(
    step: &str,
    f: F,
    token_client: &'a TokenClient<'a>,
    address: AccountAddress,
) -> Result<(), TestFailure>
where
    F: Fn(&'a TokenClient<'a>, AccountAddress) -> Fut,
    Fut: Future<Output = Result<(), TestFailure>>,
{
    // 设置默认错误，防止检查从未开始。
    let mut result: Result<(), TestFailure> = Err(could_not_check(step));
    let timer = Instant::now();

    // 在超时前重复尝试，直到得到成功结果。
    while Instant::now().duration_since(timer) < *PERSISTENCY_TIMEOUT {
        result = f(token_client, address).await;
        if result.is_ok() {
            break;
        }
        sleep(*SLEEP_PER_CYCLE).await;
    }

    // 如果没有成功结果，则返回最后一次失败。
    result
}

pub async fn token_address_address<'a, F, Fut>(
    step: &str,
    f: F,
    token_client: &'a TokenClient<'a>,
    address: AccountAddress,
    address2: AccountAddress,
) -> Result<(), TestFailure>
where
    F: Fn(&'a TokenClient<'a>, AccountAddress, AccountAddress) -> Fut,
    Fut: Future<Output = Result<(), TestFailure>>,
{
    // 设置默认错误，防止检查从未开始。
    let mut result: Result<(), TestFailure> = Err(could_not_check(step));
    let timer = Instant::now();

    // 在超时前重复尝试，直到得到成功结果。
    while Instant::now().duration_since(timer) < *PERSISTENCY_TIMEOUT {
        result = f(token_client, address, address2).await;
        if result.is_ok() {
            break;
        }
        sleep(*SLEEP_PER_CYCLE).await;
    }

    // 如果没有成功结果，则返回最后一次失败。
    result
}

// 工具函数。

fn could_not_check(step: &str) -> TestFailure {
    anyhow!(format!("{} in step: {}", ERROR_COULD_NOT_CHECK, step)).into()
}
