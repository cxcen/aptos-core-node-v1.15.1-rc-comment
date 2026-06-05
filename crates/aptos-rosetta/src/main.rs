// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 直接运行 Aptos Rosetta server。该进程提供 Rosetta 外部 API 表示层，
//! online 模式会连接 fullnode，offline 模式只提供不依赖链上读取的接口。

#![forbid(unsafe_code)]

use aptos_config::config::{ApiConfig, DEFAULT_MAX_PAGE_SIZE};
use aptos_logger::prelude::*;
use aptos_node::AptosNodeArgs;
use aptos_rosetta::{bootstrap, common::native_coin, types::Currency};
use aptos_sdk::move_types::language_storage::StructTag;
use aptos_types::chain_id::ChainId;
use clap::Parser;
use std::{
    collections::HashSet,
    fs::File,
    net::SocketAddr,
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};
use tokio::time::Instant;

/// 每 100ms 轮询一次本地 fullnode REST API。
const DEFAULT_REST_API_WAIT_INTERVAL_MS: u64 = 100;
/// fullnode 尚未就绪时每 10 秒采样记录一次失败。
const LOG_INTERVAL_MS: u64 = 10_000;

#[tokio::main]
async fn main() {
    let args: CommandArgs = CommandArgs::parse();

    match args {
        CommandArgs::OnlineRemote(_) => {
            println!("aptos-rosetta: Starting Rosetta in Online remote (no local full node) mode")
        },
        CommandArgs::Online(_) => {
            println!("aptos-rosetta: Starting Rosetta in Online (with local full node) mode")
        },
        CommandArgs::Offline(_) => println!("aptos-rosetta: Starting Rosetta in Offline mode"),
    }

    // online local 模式会并排启动 fullnode；此时 fullnode 负责初始化 logger。
    let _maybe_node = if let CommandArgs::Online(OnlineLocalArgs {
        ref node_args,
        ref online_args,
    }) = args
    {
        println!("aptos-rosetta: Starting local full node");
        let node_args = node_args.clone();
        let runtime = thread::spawn(move || node_args.run());

        // 等待本地 fullnode 的 REST API 可响应，再启动 Rosetta 代理层。
        let client = aptos_rest_client::Client::new(online_args.rest_api_url.clone());
        let start = Instant::now();
        loop {
            match client.get_index_bcs().await {
                Ok(_) => {
                    break;
                },
                Err(err) => {
                    sample!(
                        SampleRate::Duration(Duration::from_millis(LOG_INTERVAL_MS)),
                        println!(
                            "aptos-rosetta: Full node REST API isn't responding yet.  You should check the node logs.  It's been waiting {} seconds.  Error: {:?}",
                            start.elapsed().as_secs(),
                            err
                        )
                    );
                    tokio::time::sleep(Duration::from_millis(DEFAULT_REST_API_WAIT_INTERVAL_MS))
                        .await;
                },
            }
        }

        println!("aptos-rosetta: Local full node started successfully");
        Some(runtime)
    } else {
        // 没有本地 fullnode 时，由 Rosetta 进程自行初始化 logger。
        aptos_logger::Logger::new().init();
        None
    };

    println!("aptos-rosetta: Starting rosetta");
    // 启动 Rosetta HTTP runtime；失败说明 server 未能完成 bootstrap。
    let _rosetta = bootstrap(
        args.chain_id(),
        args.api_config(),
        args.rest_client(),
        args.supported_currencies(),
    )
    .expect("aptos-rosetta: Should bootstrap rosetta server");

    println!("aptos-rosetta: Rosetta started");
    // 保持进程运行，直到外部中断。
    let term = Arc::new(AtomicBool::new(false));
    while !term.load(Ordering::Acquire) {
        std::thread::park();
    }
}

/// online/offline 参数的公共接口，用于把 CLI 模式转换成 Rosetta server 配置。
trait ServerArgs {
    /// 获取本地 Rosetta HTTP server 的 API 配置。
    fn api_config(&self) -> ApiConfig;

    /// 获取可选 fullnode REST client；offline 模式返回 None。
    fn rest_client(&self) -> Option<aptos_rest_client::Client>;

    /// 获取 Rosetta 请求需要匹配的 chain id。
    fn chain_id(&self) -> ChainId;

    /// 获取该 Rosetta 实例对外声明支持的 currency 集合。
    fn supported_currencies(&self) -> HashSet<Currency>;
}

/// Aptos Rosetta API Server。
///
/// 在 Aptos 上实现 [Rosetta](https://www.rosetta-api.org/docs/Reference.html)。
/// 对外类型是 Rosetta JSON 表示，不等同于 Aptos VM 或 storage 内部类型。
#[derive(Debug, Parser)]
#[clap(name = "aptos-rosetta", author, version, propagate_version = true)]
pub enum CommandArgs {
    /// 运行连接远端 fullnode endpoint 的 online server。
    OnlineRemote(OnlineRemoteArgs),
    /// 同时运行本地 fullnode 和 Rosetta server。
    Online(OnlineLocalArgs),
    /// 运行不连接 fullnode 的 offline server。
    Offline(OfflineArgs),
}

impl ServerArgs for CommandArgs {
    fn api_config(&self) -> ApiConfig {
        match self {
            CommandArgs::OnlineRemote(args) => args.api_config(),
            CommandArgs::Offline(args) => args.api_config(),
            CommandArgs::Online(args) => args.api_config(),
        }
    }

    fn rest_client(&self) -> Option<aptos_rest_client::Client> {
        match self {
            CommandArgs::OnlineRemote(args) => args.rest_client(),
            CommandArgs::Offline(args) => args.rest_client(),
            CommandArgs::Online(args) => args.rest_client(),
        }
    }

    fn chain_id(&self) -> ChainId {
        match self {
            CommandArgs::OnlineRemote(args) => args.chain_id(),
            CommandArgs::Offline(args) => args.chain_id(),
            CommandArgs::Online(args) => args.chain_id(),
        }
    }

    fn supported_currencies(&self) -> HashSet<Currency> {
        match self {
            CommandArgs::OnlineRemote(args) => args.supported_currencies(),
            CommandArgs::Offline(args) => args.supported_currencies(),
            CommandArgs::Online(args) => args.supported_currencies(),
        }
    }
}

#[derive(Debug, Parser)]
pub struct OfflineArgs {
    /// Rosetta server 监听地址，例如 `0.0.0.0:8082`。
    #[clap(long, default_value = "0.0.0.0:8082")]
    listen_address: SocketAddr,
    /// HTTPS 使用的 TLS cert 路径。
    #[clap(long)]
    tls_cert_path: Option<String>,
    /// HTTPS 使用的 TLS key 路径。
    #[clap(long)]
    tls_key_path: Option<String>,
    /// 所有请求的 content length 上限。
    #[clap(long)]
    content_length_limit: Option<u64>,
    /// server 使用的 chain id，例如 `TESTNET`。
    #[clap(long, default_value_t = ChainId::test())]
    chain_id: ChainId,
    /// transactions API 的分页大小，必须和下游节点能力匹配；可用于调节性能。
    #[clap(long, default_value_t = DEFAULT_MAX_PAGE_SIZE)]
    transactions_page_size: u16,

    /// APT 之外额外支持的 currency 配置文件。
    ///
    /// testnet 示例文件：
    /// ```json
    /// [
    ///   {
    ///     "symbol": "TC",
    ///     "decimals": 4,
    ///     "metadata": {
    ///       "fa_address": "0xb528ad40e472f8fcf0f21aa78aecd09fe68f6208036a5845e6d16b7d561c83b8",
    ///       "move_type": "0xf5a9b6ccc95f8ad3c671ddf1e227416e71f7bcd3c971efe83c0ae8e5e028350f::test_faucet::TestFaucetCoin"
    ///     }
    ///   },
    ///   {
    ///     "symbol": "TFA",
    ///     "decimals": 4,
    ///     "metadata": {
    ///       "fa_address": "0x7e51ad6e79cd113f5abe08f53ed6a3c2bfbf88561a24ae10b9e1e822e0623dfd"
    ///     }
    ///   }
    /// ]
    /// ```
    #[clap(long)]
    currency_config_file: Option<PathBuf>,
}

impl ServerArgs for OfflineArgs {
    fn api_config(&self) -> ApiConfig {
        ApiConfig {
            enabled: true,
            address: self.listen_address,
            tls_cert_path: self.tls_cert_path.clone(),
            tls_key_path: self.tls_key_path.clone(),
            content_length_limit: self.content_length_limit,
            max_transactions_page_size: self.transactions_page_size,
            ..Default::default()
        }
    }

    fn rest_client(&self) -> Option<aptos_rest_client::Client> {
        None
    }

    fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    fn supported_currencies(&self) -> HashSet<Currency> {
        let mut supported_currencies = HashSet::new();
        supported_currencies.insert(native_coin());

        if let Some(ref filepath) = self.currency_config_file {
            let file = File::open(filepath).unwrap();
            let currencies: Vec<Currency> = serde_json::from_reader(file).unwrap();
            for item in currencies.into_iter() {
                // 启动时对额外 currency 做基本校验，避免暴露不可解析配置。
                if item.symbol.as_str() == "" {
                    warn!(
                        "Currency {:?} has an empty symbol, and is being skipped",
                        item
                    );
                } else if let Some(metadata) = item.metadata.as_ref() {
                    if let Some(move_type) = metadata.move_type.as_ref() {
                        if StructTag::from_str(move_type).is_ok() {
                            supported_currencies.insert(item);
                            continue;
                        }
                    }
                    warn!(
                        "Currency {:?} has an invalid metadata coin type, and is being skipped",
                        item
                    );
                } else {
                    supported_currencies.insert(item);
                }
            }
        }

        supported_currencies
    }
}

#[derive(Debug, Parser)]
pub struct OnlineRemoteArgs {
    #[clap(flatten)]
    offline_args: OfflineArgs,
    /// Aptos REST API URL，例如 `https://fullnode.devnet.aptoslabs.com`。
    #[clap(long, default_value = "http://localhost:8080")]
    rest_api_url: url::Url,
    /// 已废弃：owner address YAML 列表文件。
    #[clap(long, value_parser)]
    owner_address_file: Option<PathBuf>,
}

impl ServerArgs for OnlineRemoteArgs {
    fn api_config(&self) -> ApiConfig {
        self.offline_args.api_config()
    }

    fn rest_client(&self) -> Option<aptos_rest_client::Client> {
        Some(aptos_rest_client::Client::new(self.rest_api_url.clone()))
    }

    fn chain_id(&self) -> ChainId {
        self.offline_args.chain_id
    }

    fn supported_currencies(&self) -> HashSet<Currency> {
        self.offline_args.supported_currencies()
    }
}

#[derive(Debug, Parser)]
pub struct OnlineLocalArgs {
    #[clap(flatten)]
    online_args: OnlineRemoteArgs,
    #[clap(flatten)]
    node_args: AptosNodeArgs,
}

impl ServerArgs for OnlineLocalArgs {
    fn api_config(&self) -> ApiConfig {
        self.online_args.offline_args.api_config()
    }

    fn rest_client(&self) -> Option<aptos_rest_client::Client> {
        Some(aptos_rest_client::Client::new(
            self.online_args.rest_api_url.clone(),
        ))
    }

    fn chain_id(&self) -> ChainId {
        self.online_args.offline_args.chain_id
    }

    fn supported_currencies(&self) -> HashSet<Currency> {
        self.online_args.offline_args.supported_currencies()
    }
}

#[test]
fn verify_tool() {
    use clap::CommandFactory;
    CommandArgs::command().debug_assert()
}
