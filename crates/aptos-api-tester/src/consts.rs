// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::utils::NetworkName;
use once_cell::sync::Lazy;
use std::{env, time::Duration};
use url::Url;

// node 与 faucet 常量。

// TODO: 考虑改成 CLI 参数。
pub static NETWORK_NAME: Lazy<NetworkName> = Lazy::new(|| {
    env::var("NETWORK_NAME")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(NetworkName::Devnet)
});

pub static DEVNET_NODE_URL: Lazy<Url> =
    Lazy::new(|| Url::parse("https://fullnode.devnet.aptoslabs.com").unwrap());

pub static DEVNET_FAUCET_URL: Lazy<Url> =
    Lazy::new(|| Url::parse("https://faucet.devnet.aptoslabs.com").unwrap());

pub static TESTNET_NODE_URL: Lazy<Url> =
    Lazy::new(|| Url::parse("https://fullnode.testnet.aptoslabs.com").unwrap());

pub static TESTNET_FAUCET_URL: Lazy<Url> =
    Lazy::new(|| Url::parse("https://faucet.testnet.aptoslabs.com").unwrap());

pub const FUND_AMOUNT: u64 = 100_000_000;

// 持久检查常量。

// 单次持久检查运行多长时间。
pub static PERSISTENCY_TIMEOUT: Lazy<Duration> = Lazy::new(|| {
    env::var("PERSISTENCY_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(30))
});

// 持久检查中两次尝试之间的等待时间。
pub static SLEEP_PER_CYCLE: Lazy<Duration> = Lazy::new(|| {
    env::var("SLEEP_PER_CYCLE")
        .ok()
        .and_then(|s| s.parse().ok())
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_millis(100))
});

// runtime 常量。

// 运行测试使用的线程数。
pub static NUM_THREADS: Lazy<usize> = Lazy::new(|| {
    env::var("NUM_THREADS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4)
});

// 每个线程的 stack 大小。
pub static STACK_SIZE: Lazy<usize> = Lazy::new(|| {
    env::var("STACK_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4 * 1024 * 1024)
});
