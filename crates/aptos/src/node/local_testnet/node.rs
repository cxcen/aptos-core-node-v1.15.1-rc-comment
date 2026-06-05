// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{health_checker::HealthChecker, traits::ServiceManager, RunLocalnet};
use crate::node::local_testnet::utils::socket_addr_to_url;
use anyhow::{anyhow, Context, Result};
use aptos_config::config::{NodeConfig, DEFAULT_GRPC_STREAM_PORT};
use aptos_node::{load_node_config, start_test_environment_node};
use async_trait::async_trait;
use clap::Parser;
use maplit::hashset;
use rand::{rngs::StdRng, SeedableRng};
use reqwest::Url;
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    thread,
    time::Duration,
};

/// localnet 中运行节点及其组件（例如 txn stream）的参数。
#[derive(Debug, Parser)]
pub struct NodeArgs {
    /// 测试节点可覆盖的 config 模板。
    ///
    /// 提供后会以该配置为模板，并由 localnet 所需的配置覆盖其中相关字段。
    #[clap(long, value_parser)]
    pub config_path: Option<PathBuf>,

    /// local test mode 下的节点配置覆盖文件路径。
    ///
    /// 提供后默认节点配置会被该文件覆盖；不能与 `--config-path` 同时使用。
    #[clap(long, value_parser, conflicts_with("config_path"))]
    pub test_config_override: Option<PathBuf>,

    /// 为更高性能优化节点。
    ///
    /// 注意：该选项只适合 e2e performance testing，不应在生产环境使用。
    #[clap(long)]
    pub performance: bool,

    /// test mode 下用于生成密钥的随机 seed。
    ///
    /// 设置后测试密钥可确定性复现。
    #[clap(long, value_parser = aptos_node::load_seed)]
    pub seed: Option<[u8; 32]>,

    /// 不随节点运行 transaction stream service。
    ///
    /// 注意：这并不等同于独立运行 Transaction Stream Service，而是直接使用节点上的 stream；
    /// 实际 localnet 使用中该区别通常不重要。
    #[clap(long)]
    no_txn_stream: bool,

    /// 暴露 grpc transaction stream 的端口。
    #[clap(long, default_value_t = DEFAULT_GRPC_STREAM_PORT)]
    txn_stream_port: u16,

    /// transaction stream 使用内部 FullnodeData gRPC interface，而不是 RawData(data service) interface。
    /// 例如 indexer-grpc-manager stack 期望 FullnodeData interface 时需要启用。
    /// 如果不确定是否需要，通常不应启用。
    #[clap(long)]
    use_internal_fullnode_data_interface: bool,

    /// 设置后完全不运行节点。
    //
    // 多个 partial localnet 只服务少数 core dev 兼容性测试场景，不值得把代码复杂化成一等功能。
    // 该 flag 会完成运行节点以外的设置，但不会实际启动节点。常见用法是先运行 node + txn stream，
    // 再单独运行 processors + indexer API。若预期端口上没有现成节点，processors 会连不上
    // txn stream，localnet 会崩溃。
    //
    // 若未来要正式支持，应让用户显式传入已有节点位置，分离 service config 与 manager，
    // 并返回配置而不是 manager。
    //
    // 该 flag 容易误用，因此对普通用户隐藏。
    #[clap(long, hide = true)]
    pub no_node: bool,
}

#[derive(Clone, Debug)]
pub struct NodeManager {
    config: NodeConfig,
    test_dir: PathBuf,
    no_node: bool,
    use_internal_fullnode_data_interface: bool,
}

pub fn build_node_config(
    rng: StdRng,
    config_path: &Option<PathBuf>,
    test_config_override: &Option<PathBuf>,
    performance: bool,
    test_dir: PathBuf,
) -> Result<NodeConfig> {
    // 磁盘已有配置时复用它；否则根据 config_path 和 test_config_override 创建新配置。
    load_node_config(
        config_path,
        test_config_override,
        &test_dir,
        false,
        false,
        performance,
        aptos_cached_packages::head_release_bundle(),
        rng,
    )
    .context("Failed to load / create config for node")
}

impl NodeManager {
    pub fn new(args: &RunLocalnet, bind_to: Ipv4Addr, test_dir: PathBuf) -> Result<Self> {
        let rng = args
            .node_args
            .seed
            .map(StdRng::from_seed)
            .unwrap_or_else(StdRng::from_entropy);

        let node_config = build_node_config(
            rng,
            &args.node_args.config_path,
            &args.node_args.test_config_override,
            args.node_args.performance,
            test_dir.clone(),
        )?;
        Self::new_with_config(
            node_config,
            bind_to,
            test_dir,
            !args.node_args.no_txn_stream,
            args.node_args.txn_stream_port,
            args.node_args.no_node,
            args.node_args.use_internal_fullnode_data_interface,
        )
    }

    pub fn new_with_config(
        mut node_config: NodeConfig,
        bind_to: Ipv4Addr,
        test_dir: PathBuf,
        run_txn_stream: bool,
        txn_stream_port: u16,
        no_node: bool,
        use_internal_fullnode_data_interface: bool,
    ) -> Result<Self> {
        eprintln!();

        // 需要 transaction stream service 时，在节点上启用 grpc stream。
        node_config.indexer_grpc.enabled = run_txn_stream;
        // 设置 use_internal_fullnode_data_interface 时，暴露内部 FullnodeData gRPC interface，
        // 而不是 RawData interface；indexer-grpc-manager 期望 FullnodeData/GetTransactionsFromNode。
        node_config.indexer_grpc.use_data_service_interface =
            run_txn_stream && !use_internal_fullnode_data_interface;
        node_config.indexer_grpc.address.set_port(txn_stream_port);

        node_config.indexer_table_info.table_info_service_mode = match run_txn_stream {
            // localnet 负责 table info tables 的 backup / restore。
            true => aptos_config::config::TableInfoServiceMode::IndexingOnly,
            false => aptos_config::config::TableInfoServiceMode::Disabled,
        };

        // 将 Node API、indexer gRPC、admin 和 inspection 服务绑定到请求地址。
        node_config.api.address.set_ip(IpAddr::V4(bind_to));
        node_config.indexer_grpc.address.set_ip(IpAddr::V4(bind_to));
        node_config.admin_service.address = bind_to.to_string();
        node_config.inspection_service.address = bind_to.to_string();
        node_config.indexer_db_config.enable_event = true;
        node_config.indexer_db_config.enable_statekeys = true;
        node_config.indexer_db_config.enable_transaction = true;

        Ok(NodeManager {
            config: node_config,
            test_dir,
            no_node,
            use_internal_fullnode_data_interface,
        })
    }

    pub fn get_node_api_url(&self) -> Url {
        let mut addr = self.config.api.address;
        // 绑定到 0.0.0.0 时，客户端应改连 127.0.0.1。
        if addr.ip().is_unspecified() {
            addr.set_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        }
        socket_addr_to_url(&addr, "http").unwrap()
    }

    pub fn get_data_service_url(&self) -> Url {
        let mut addr = self.config.indexer_grpc.address;
        // 绑定到 0.0.0.0 时，客户端应改连 127.0.0.1。
        if addr.ip().is_unspecified() {
            addr.set_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        }
        socket_addr_to_url(&addr, "http").unwrap()
    }
}

#[async_trait]
impl ServiceManager for NodeManager {
    fn get_name(&self) -> String {
        "Node API".to_string()
    }

    /// 返回 Node API 和启用时的 txn stream health checker。
    /// 当前让下游服务同时等待两者是合理的；后续需要时可拆分。
    fn get_health_checkers(&self) -> HashSet<HealthChecker> {
        let node_api_url = self.get_node_api_url();
        let mut checkers = HashSet::new();
        checkers.insert(HealthChecker::NodeApi(node_api_url));
        // DataServiceGrpc health check 使用 RawData interface；暴露 FullnodeData interface 时不可用。
        if self.config.indexer_grpc.enabled && !self.use_internal_fullnode_data_interface {
            let data_service_url = self.get_data_service_url();
            checkers.insert(HealthChecker::DataServiceGrpc(data_service_url));
        }
        checkers
    }

    fn get_prerequisite_health_checkers(&self) -> HashSet<&HealthChecker> {
        // 节点不依赖其它服务，因此最先启动。
        hashset! {}
    }

    /// 在线程中启动节点，并用 future 持续等待它是否退出。
    ///
    /// 节点运行接口不是 async，因此这里用线程桥接；正常情况下节点线程不应退出。
    async fn run_service(self: Box<Self>) -> Result<()> {
        // `--no-node` 时不实际运行节点，只保持 manager 存活。
        if self.no_node {
            loop {
                tokio::time::sleep(Duration::from_millis(10000)).await;
            }
        }

        let node_thread_handle = thread::spawn(move || {
            let result = start_test_environment_node(self.config, self.test_dir, false);
            eprintln!("Node stopped unexpectedly {:#?}", result);
        });

        // 持续等待节点线程；线程结束表示节点异常退出。
        loop {
            if node_thread_handle.is_finished() {
                return Err(anyhow!("Node thread finished unexpectedly"));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}
