// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos Rosetta CLI。
//!
//! 为什么需要 Aptos 版本的 Rosetta CLI？
//!
//! 这个工具提供一个轻量客户端，用于直接测试 Rosetta POST 请求。
//!
//! 为什么单独拆成一个 CLI？
//!
//! 常规用户应优先使用 Aptos CLI；Rosetta 需要额外 proxy server，单独拆出可避免混淆。
//!
//! TODO: 在多个 CLI 之间复用 Aptos CLI framework。

#![forbid(unsafe_code)]

mod account;
mod block;
mod common;
mod construction;
mod network;

use crate::common::{ErrorWrapper, RosettaCliArgs};
use aptos_logger::Level;
use clap::Parser;
use std::process::exit;

#[tokio::main]
async fn main() {
    let mut logger = aptos_logger::Logger::new();
    logger.channel_size(1000).is_async(false).level(Level::Warn);
    logger.build();

    let args: RosettaCliArgs = RosettaCliArgs::parse();

    let result = args.execute().await;

    match result {
        Ok(value) => println!("{}", value),
        Err(error) => {
            let error = ErrorWrapper {
                error: error.to_string(),
            };
            println!("{}", serde_json::to_string_pretty(&error).unwrap());
            exit(-1)
        },
    }
}
