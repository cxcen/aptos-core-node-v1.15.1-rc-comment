// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{account, block, construction, network};
use aptos_rosetta::{
    client::RosettaClient,
    types::{NetworkIdentifier, NetworkRequest, PartialBlockIdentifier},
};
use aptos_types::chain_id::ChainId;
use clap::Parser;
use serde::Serialize;

/// Aptos Rosetta CLI。
///
/// 面向 Aptos Rosetta API 的客户端/诊断命令入口。
#[derive(Debug, Parser)]
#[clap(name = "aptos-rosetta-cli", author, version, propagate_version = true)]
pub enum RosettaCliArgs {
    #[clap(subcommand)]
    Account(account::AccountCommand),
    #[clap(subcommand)]
    Block(block::BlockCommand),
    #[clap(subcommand)]
    Construction(construction::ConstructionCommand),
    #[clap(subcommand)]
    Network(network::NetworkCommand),
}

impl RosettaCliArgs {
    pub async fn execute(self) -> anyhow::Result<String> {
        use RosettaCliArgs::*;
        match self {
            Account(inner) => inner.execute().await,
            Block(inner) => inner.execute().await,
            Construction(inner) => inner.execute().await,
            Network(inner) => inner.execute().await,
        }
    }
}

/// 将输出格式化为便于人工阅读的形式。
pub fn format_output<T: Serialize>(input: anyhow::Result<T>) -> anyhow::Result<String> {
    input.map(|value| serde_json::to_string_pretty(&value).unwrap())
}

#[derive(Debug, Parser)]
pub struct UrlArgs {
    /// Aptos Rosetta API 的 URL，例如 http://localhost:8082。
    #[clap(long, default_value = "http://localhost:8082")]
    rosetta_api_url: url::Url,
}

impl UrlArgs {
    /// 创建 [`RosettaClient`]。
    pub fn client(self) -> RosettaClient {
        RosettaClient::new(self.rosetta_api_url)
    }
}

#[derive(Debug, Parser)]
pub struct NetworkArgs {
    /// server 使用的 ChainId，例如 TESTNET。
    #[clap(long, default_value_t = ChainId::test())]
    pub chain_id: ChainId,
}

impl NetworkArgs {
    pub fn network_identifier(self) -> NetworkIdentifier {
        self.chain_id.into()
    }

    pub fn network_request(self) -> NetworkRequest {
        NetworkRequest {
            network_identifier: self.network_identifier(),
        }
    }
}

/// 用于让 CLI 输出显式标记为错误的包装对象。
#[derive(Serialize)]
pub struct ErrorWrapper {
    pub error: String,
}

/// 请求 block 时使用的参数。
#[derive(Debug, Parser)]
pub struct BlockArgs {
    /// 要请求的 block height。
    #[clap(long)]
    block_index: Option<u64>,
    /// 要请求的 block hash。
    #[clap(long)]
    block_hash: Option<String>,

    #[clap(long)]
    pub keep_all_transactions: Option<bool>,
}

impl From<BlockArgs> for Option<PartialBlockIdentifier> {
    fn from(args: BlockArgs) -> Self {
        if args.block_index.is_none() && args.block_hash.is_none() {
            None
        } else {
            Some(PartialBlockIdentifier {
                index: args.block_index,
                hash: args.block_hash,
            })
        }
    }
}

#[test]
fn verify_tool() {
    use clap::CommandFactory;
    RosettaCliArgs::command().debug_assert()
}
