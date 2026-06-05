// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! aptos-node 的启动装配入口。
//!
//! 这个 crate 负责把配置文件或本地测试配置转换成一组长期运行的 service runtime：
//! storage、network、state sync、API、mempool、consensus、telemetry 和各类后台服务都在
//! 这里按依赖顺序创建。源码中的启动函数只装配和保活组件，不改变各子系统内部的共识、
//! 执行或存储语义。

#![allow(unexpected_cfgs)]
#![forbid(unsafe_code)]

#[cfg(any(feature = "testing", feature = "fuzzing"))]
compile_error!("Testing features shouldn't be compiled for production aptos-node");

mod consensus;
mod logger;
mod network;
mod services;
mod state_sync;
mod storage;
pub mod utils;

#[cfg(test)]
mod tests;

use crate::utils::ensure_max_open_files_limit;
use anyhow::{anyhow, Context};
use aptos_admin_service::AdminService;
use aptos_api::bootstrap as bootstrap_api;
use aptos_build_info::build_information;
use aptos_config::config::{merge_node_config, NodeConfig, PersistableConfig};
use aptos_framework::ReleaseBundle;
use aptos_genesis::builder::GenesisConfiguration;
use aptos_inspection_service::server::InspectionServiceComponents;
use aptos_logger::{prelude::*, telemetry_log_writer::TelemetryLog, Level, LoggerFilterUpdater};
use aptos_state_sync_driver::driver_factory::StateSyncRuntime;
use aptos_types::{
    chain_id::ChainId, keyless::Groth16VerificationKey, on_chain_config::OnChainJWKConsensusConfig,
};
use clap::Parser;
use futures::channel::{mpsc, oneshot};
use hex::{FromHex, FromHexError};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::Value;
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
};
use tokio::runtime::Runtime;

const EPOCH_LENGTH_SECS: u64 = 60;

/// Aptos validator 或 fullnode 的命令行入口参数。
///
/// 普通模式必须提供配置文件；`--test` 会在本地生成单 validator 测试网络；`--info`
/// 只打印构建信息；Linux 下的 `--stacktrace` 会进入 rstack-self 子进程路径并立即返回。
#[derive(Clone, Debug, Parser)]
#[clap(name = "Aptos Node", author, version)]
pub struct AptosNodeArgs {
    /// 节点配置文件路径；在本地测试模式下也可作为配置模板使用。
    #[clap(
        short = 'f',
        long,
        value_parser,
        required_unless_present_any = ["test", "info"],
    )]
    #[cfg_attr(target_os = "linux", clap(required_unless_present_any = ["stacktrace"]))]
    config: Option<PathBuf>,

    /// 本地测试模式的数据目录。
    ///
    /// 重复使用同一目录会从目录中已有的配置和状态继续启动。
    #[clap(long, value_parser, requires("test"))]
    test_dir: Option<PathBuf>,

    /// 本地测试模式的配置覆盖文件路径；不能与 `--config` 同时使用。
    #[clap(long, value_parser, requires("test"), conflicts_with("config"))]
    test_config_override: Option<PathBuf>,

    /// 只启动单 validator 的本地测试网络。
    #[clap(long)]
    test: bool,

    /// 为单 validator 本地测试网络启用更高吞吐的配置覆盖。
    #[clap(long, requires("test"))]
    performance: bool,

    /// 启动单 validator 测试网络时使用的随机数种子。
    #[clap(long, value_parser = load_seed, requires("test"))]
    seed: Option<[u8; 32]>,

    /// 使用随机端口，而不是配置模板中的端口。
    #[clap(long, requires("test"))]
    random_ports: bool,

    /// genesis 使用的 Aptos framework release package 路径。
    #[clap(long, requires("test"))]
    genesis_framework: Option<PathBuf>,

    /// 启用 lazy mode。
    ///
    /// 该模式会把共识轮询 mempool 的间隔调大，使单节点测试网只在 mempool 中存在用户交易
    /// 时才更积极地产生区块，适合降低空块噪声。
    #[clap(long, requires("test"))]
    lazy: bool,

    /// 打印当前节点二进制的构建信息后退出。
    #[clap(long)]
    info: bool,

    #[cfg(target_os = "linux")]
    /// 作为用于采集线程 dump 的子进程启动。
    ///
    /// 具体 fork/attach 行为由 rstack-self crate 实现。
    #[clap(long)]
    stacktrace: bool,
}

impl AptosNodeArgs {
    /// 根据命令行参数选择并启动对应节点模式。
    ///
    /// 分支顺序很重要：Linux 的 stacktrace 模式只启动辅助子进程；`--info` 只读取编译期
    /// 构建信息；`--test` 会生成或复用本地测试目录；普通模式则要求配置文件存在并加载
    /// 完整 `NodeConfig` 后进入正式启动流程。
    pub fn run(self) {
        #[cfg(target_os = "linux")]
        // https://sfackler.github.io/rstack/doc/rstack_self/index.html
        //
        // TODO(grao): 当前通过 rstack-self 包装子进程采集线程栈；如果未来改为直接调用
        // libc，需要保持 `--stacktrace` 不继续启动完整节点的语义。
        if self.stacktrace {
            let _ = rstack_self::child();
            return;
        }

        if self.info {
            let build_information = build_information!();
            println!(
                "{}",
                serde_json::to_string_pretty(&build_information)
                    .expect("Failed to print build information")
            );
            return;
        }

        if self.test {
            println!("WARNING: Entering test mode! This should never be used in production!");
            if self.performance {
                println!("WARNING: Entering performance mode! System utilization may be high!");
            }

            // 本地测试网络的 genesis framework 可由命令行指定，否则使用当前源码缓存的
            // head release bundle。
            let genesis_framework = if let Some(path) = self.genesis_framework {
                ReleaseBundle::read(path).unwrap()
            } else {
                aptos_cached_packages::head_release_bundle().clone()
            };

            // 种子存在时生成可复现的 validator 配置；未指定时使用熵源生成一次性本地网络。
            let rng = self
                .seed
                .map(StdRng::from_seed)
                .unwrap_or_else(StdRng::from_entropy);
            setup_test_environment_and_start_node(
                &self.config,
                &self.test_config_override,
                None,
                self.test_dir,
                self.random_ports,
                self.lazy,
                self.performance,
                &genesis_framework,
                rng,
            )
            .expect("Test node should start correctly!");
        } else {
            // 普通节点必须显式给出配置文件路径；这里在解析配置前先做存在性检查，使错误更
            // 直接地指向启动参数。
            let config_path = self.config.expect("Config is required to launch node");
            if !config_path.exists() {
                panic!(
                    "The node config file could not be found! Ensure the given path is correct: {:?}",
                    config_path.display()
                )
            }

            // 配置加载完成后才进入服务装配，后续启动过程只消费这个 `NodeConfig`。
            let config = NodeConfig::load_from_path(config_path.clone()).unwrap_or_else(|error| {
                panic!(
                    "Failed to load the node config file! Given file path: {:?}. Error: {:?}",
                    config_path.display(),
                    error
                )
            });

            // 普通模式不会返回给调用方控制权；`start` 会保活所有 runtime 并 park 主线程。
            start(config, None, true).expect("Node should start correctly");
        };
    }
}

pub fn load_seed(input: &str) -> Result<[u8; 32], FromHexError> {
    let trimmed_input = input.trim();
    FromHex::from_hex(trimmed_input)
}

/// 持有节点内各 service runtime 和 service handle 的保活句柄。
///
/// 多数组件通过 Tokio runtime、channel sender/receiver、后台任务或服务对象的所有权来表达
/// “持有即存活”。`AptosHandle` 不主动提供 shutdown 协议；当它被 drop 时，对应 runtime
/// 和 sender 会随所有权释放而关闭任务或断开通道。因此启动路径必须把所有返回的 runtime
/// 放入这个结构体，避免局部变量离开作用域后后台服务提前停止。
pub struct AptosHandle {
    _admin_service: AdminService,
    _api_runtime: Option<Runtime>,
    _backup_runtime: Option<Runtime>,
    _consensus_observer_runtime: Option<Runtime>,
    _consensus_publisher_runtime: Option<Runtime>,
    _consensus_runtime: Option<Runtime>,
    _dkg_runtime: Option<Runtime>,
    _indexer_grpc_runtime: Option<Runtime>,
    _indexer_table_info_runtime: Option<Runtime>,
    _inspection_service_runtime: Runtime,
    _jwk_consensus_runtime: Option<Runtime>,
    _mempool_runtime: Runtime,
    _network_runtimes: Vec<Runtime>,
    _peer_monitoring_service_runtime: Runtime,
    _state_sync_runtime: StateSyncRuntime,
    _telemetry_runtime: Option<Runtime>,
    _indexer_db_runtime: Option<Runtime>,
}

pub fn start(
    config: NodeConfig,
    log_file: Option<PathBuf>,
    create_global_rayon_pool: bool,
) -> anyhow::Result<()> {
    start_and_report_ports(config, log_file, create_global_rayon_pool, None, None)
}

/// 启动 Aptos 节点，并可把动态分配的 API/indexer gRPC 端口通过 oneshot 回传给测试方。
///
/// 该函数完成全局 panic handler、rayon、节点身份、logger、failpoint 等进程级初始化，
/// 然后进入完整服务装配。返回前会 park 主线程，保证 `_node_handle` 一直在作用域内，
/// 从而保活所有后台 runtime。
pub fn start_and_report_ports(
    config: NodeConfig,
    log_file: Option<PathBuf>,
    create_global_rayon_pool: bool,
    api_port_tx: Option<oneshot::Sender<u16>>,
    indexer_grpc_port_tx: Option<oneshot::Sender<u16>>,
) -> anyhow::Result<()> {
    // panic handler 需要尽早安装，覆盖后续所有 runtime 中的 panic 诊断。
    aptos_crash_handler::setup_panic_handler();

    // rayon 全局线程池只能初始化一次，测试场景可通过参数跳过创建。
    utils::create_global_rayon_pool(create_global_rayon_pool);

    // 初始化进程级节点身份；chain id 要等 DB 打开后再补充。
    aptos_node_identity::init(config.get_peer_id())?;

    // logger 必须在大部分服务启动前安装，remote log receiver 稍后交给 telemetry runtime。
    let (remote_log_receiver, logger_filter_update) = logger::create_logger(&config, log_file);

    // 根据 storage 配置检查或提升 `ulimit -n`，避免 RocksDB 和网络连接在运行中耗尽 fd。
    ensure_max_open_files_limit(
        config.storage.ensure_rlimit_nofile,
        config.storage.assert_rlimit_nofile,
    );

    // failpoint 只有在二进制启用对应 feature 时才生效；配置存在但 feature 未启用时只记录
    // 警告，避免测试配置误以为已经注入故障。
    if fail::has_failpoints() {
        warn!("Failpoints are enabled!");

        // 启动阶段一次性写入所有 failpoint action，后续子系统只按 fail crate 的全局状态
        // 判断是否触发。
        if let Some(failpoints) = &config.failpoints {
            for (point, actions) in failpoints {
                fail::cfg(point, actions).unwrap_or_else(|_| {
                    panic!(
                        "Failed to set actions for failpoint! Failpoint: {:?}, Actions: {:?}",
                        point, actions
                    )
                });
            }
        }
    } else if config.failpoints.is_some() {
        warn!("Failpoints is set in the node config, but the binary didn't compile with this feature!");
    }

    // 完成服务装配并取得保活句柄；此后主线程只负责保持进程存活。
    let _node_handle = setup_environment_and_start_node(
        config,
        remote_log_receiver,
        Some(logger_filter_update),
        api_port_tx,
        indexer_grpc_port_tx,
    )?;
    let term = Arc::new(AtomicBool::new(false));
    while !term.load(Ordering::Acquire) {
        // `term` 当前没有被本函数外部修改，`Acquire` 只是为未来接入终止信号保留正确的
        // 同步读取；线程 park 的实际唤醒依赖外部 unpark/进程信号。
        thread::park();
    }

    Ok(())
}

/// 按本地测试模式的优先级加载或生成 `NodeConfig`。
///
/// 如果 `test_dir/0/node.yaml` 已存在，说明此前已经生成过本地 validator 配置，本次直接
/// 复用该配置和目录状态；否则根据模板、覆盖文件、随机端口和测试模式开关生成新配置。
pub fn load_node_config<R>(
    config_path: &Option<PathBuf>,
    test_config_override_path: &Option<PathBuf>,
    test_dir: &Path,
    random_ports: bool,
    enable_lazy_mode: bool,
    enable_performance_mode: bool,
    framework: &ReleaseBundle,
    rng: R,
) -> anyhow::Result<NodeConfig>
where
    R: rand::RngCore + rand::CryptoRng,
{
    // genesis builder 会把第一个 validator 的配置写到 `0/node.yaml`。
    let validator_config_path = test_dir.join("0").join("node.yaml");

    let config = if validator_config_path.exists() {
        NodeConfig::load_from_path(&validator_config_path)
            .map_err(|error| anyhow!("Unable to load config: {:?}", error))?
    } else {
        // 首次启动测试目录时生成单 validator 配置，并把 genesis/mint/waypoint 等文件落盘。
        let config = create_single_node_test_config(
            config_path,
            test_config_override_path,
            test_dir,
            random_ports,
            enable_lazy_mode,
            enable_performance_mode,
            framework,
            rng,
        )?;
        if let Some(test_config_override_path) = test_config_override_path {
            println!(
                "\tMerged default config with override from path: {:?}",
                test_config_override_path
            );
        }
        if let Some(config_path) = config_path {
            println!("\tUsed user-provided config from path: {:?}", config_path);
        }
        config
    };

    Ok(config)
}

/// 打印本地测试节点的关键端点和文件路径，然后启动节点。
///
/// 测试模式无法自动把日志路由到 stderr，因此会把节点日志写入测试目录下的
/// `validator.log`。函数最终仍调用普通 `start` 路径，服务生命周期与正式节点一致。
pub fn start_test_environment_node(
    config: NodeConfig,
    test_dir: PathBuf,
    enable_lazy_mode: bool,
) -> anyhow::Result<()> {
    let aptos_root_key_path = test_dir.join("mint.key");

    // 本地测试模式固定把日志写入目录文件，方便重复启动后排查同一目录的历史状态。
    let log_file = test_dir.join("validator.log");

    // 这些输出面向手动本地测试，展示客户端、metrics、网络和 admin service 的访问地址。
    println!("Completed generating configuration:");
    println!("\tLog file: {:?}", log_file);
    println!("\tTest dir: {:?}", test_dir);
    println!("\tAptos root key path: {:?}", aptos_root_key_path);
    println!("\tWaypoint: {}", config.base.waypoint.genesis_waypoint());
    println!("\tChainId: {}", ChainId::test().id());
    println!("\tREST API endpoint: http://{}", &config.api.address);
    println!(
        "\tMetrics endpoint: http://{}:{}/metrics",
        &config.inspection_service.address, &config.inspection_service.port
    );
    println!(
        "\tAptosnet fullnode network endpoint: {}",
        &config.full_node_networks[0].listen_address
    );
    if config.indexer_grpc.enabled {
        println!(
            "\tIndexer gRPC node stream endpoint: {}",
            config.indexer_grpc.address
        );
    }
    if config.admin_service.enabled.unwrap_or(false) {
        println!(
            "\tAdmin service: http://{}:{}/",
            config.admin_service.address, config.admin_service.port
        );
    }
    if enable_lazy_mode {
        println!("\tLazy mode is enabled");
    }
    println!("\nAptos is running, press ctrl-c to exit\n");

    start(config, Some(log_file), false)
}

/// 创建或复用单节点测试环境，并启动节点。
///
/// 配置来源的优先级如下：
/// - `config` 已经是完整 `NodeConfig`，传入后不再叠加本地测试覆盖；
/// - `test_dir` 中已有 `0/node.yaml` 时直接复用目录中的配置；
/// - `config_path` 会作为完整配置模板加载，跳过部分默认测试覆盖；
/// - `test_config_override_path` 会与默认 validator 配置合并，再叠加本地测试覆盖。
pub fn setup_test_environment_and_start_node<R>(
    config_path: &Option<PathBuf>,
    test_config_override_path: &Option<PathBuf>,
    config: Option<NodeConfig>,
    test_dir: Option<PathBuf>,
    random_ports: bool,
    enable_lazy_mode: bool,
    enable_performance_mode: bool,
    framework: &ReleaseBundle,
    rng: R,
) -> anyhow::Result<()>
where
    R: rand::RngCore + rand::CryptoRng,
{
    // 未指定目录时创建临时目录；指定目录时允许重复启动以复用已有链状态。
    let test_dir =
        test_dir.unwrap_or_else(|| aptos_temppath::TempPath::new().as_ref().to_path_buf());

    // 先确保目录存在并规范化路径，后续 genesis builder 和日志文件都使用同一个绝对目录。
    fs::DirBuilder::new().recursive(true).create(&test_dir)?;
    let test_dir = test_dir.canonicalize()?;

    let config = match config {
        Some(config) => config,
        None => load_node_config(
            config_path,
            test_config_override_path,
            &test_dir,
            random_ports,
            enable_lazy_mode,
            enable_performance_mode,
            framework,
            rng,
        )?,
    };

    start_test_environment_node(config, test_dir, enable_lazy_mode)
}

/// 生成单 validator 本地测试配置，并把必要的配置产物写入磁盘。
///
/// 这里会降低本地运行成本：减少执行并发、网络 runtime 线程和监控并发，并根据
/// `enable_performance_mode` 恢复部分吞吐配置。函数还会构造 genesis、mint key 和
/// waypoint，使同一测试目录可以被 CLI、Docker 或客户端复用。
pub fn create_single_node_test_config<R>(
    config_path: &Option<PathBuf>,
    test_config_override_path: &Option<PathBuf>,
    test_dir: &Path,
    random_ports: bool,
    enable_lazy_mode: bool,
    enable_performance_mode: bool,
    framework: &ReleaseBundle,
    rng: R,
) -> anyhow::Result<NodeConfig>
where
    R: rand::RngCore + rand::CryptoRng,
{
    let mut node_config = match test_config_override_path {
        // 覆盖文件只覆盖默认 validator 配置的一部分，随后仍会叠加本地测试专用调整。
        Some(test_config_override_path) => {
            let reader = fs::File::open(test_config_override_path).map_err(|e| {
                anyhow!(
                    "Unable to open config override file {:?}. Error: {}",
                    test_config_override_path,
                    e
                )
            })?;
            let values: serde_yaml::Value = serde_yaml::from_reader(&reader).map_err(|e| {
                anyhow!(
                    "Unable to read config override file as YAML {:?}. Error: {}",
                    test_config_override_path,
                    e
                )
            })?;
            merge_node_config(NodeConfig::get_default_validator_config(), values)?
        },
        None => NodeConfig::get_default_validator_config(),
    };

    // 默认单节点测试更偏向低资源占用；performance mode 会把部分参数调回更高吞吐配置。
    node_config
        .consensus
        .quorum_store
        .num_workers_for_remote_batches = 1;

    if enable_performance_mode {
        // 本地性能模式仍使用相对保守的执行并发，避免单机测试把机器资源完全占满。
        node_config.execution.concurrency_level = 4;
        // 单节点测试不需要用 Quorum Store 背压限制本地 TPS。
        node_config
            .consensus
            .quorum_store
            .back_pressure
            .dynamic_max_txn_per_s = 10_000;
    } else {
        node_config.execution.concurrency_level = 1;
        node_config.execution.num_proof_reading_threads = 1;
        node_config.consensus.quorum_store_poll_time_ms = 1000;
    }

    node_config.execution.paranoid_hot_potato_verification = false;
    node_config.execution.paranoid_type_verification = false;
    node_config
        .execution
        .processed_transactions_detailed_counters = false;

    node_config.peer_monitoring_service.max_concurrent_requests = 1;
    node_config
        .peer_monitoring_service
        .enable_peer_monitoring_client = false;

    if enable_performance_mode {
        node_config
            .mempool
            .shared_mempool_max_concurrent_inbound_syncs = 16;
        node_config.mempool.shared_mempool_tick_interval_ms = 10;
        node_config.mempool.default_failovers = 0;
    } else {
        node_config
            .mempool
            .shared_mempool_max_concurrent_inbound_syncs = 1;
        node_config.mempool.default_failovers = 1;
        node_config.mempool.max_broadcasts_per_peer = 1;
    }

    node_config
        .state_sync
        .state_sync_driver
        .enable_auto_bootstrapping = true;
    node_config
        .state_sync
        .state_sync_driver
        .max_connection_deadline_secs = 1;
    node_config
        .state_sync
        .state_sync_driver
        .progress_check_interval_ms = 10_000;
    node_config
        .state_sync
        .data_streaming_service
        .progress_check_interval_ms = 10_000;

    // validator network 在本地只需要低频连接检查和单线程 runtime。
    let validator_network = node_config.validator_network.as_mut().unwrap();
    validator_network.connectivity_check_interval_ms = 10000;
    validator_network.max_connection_delay_ms = 10000;
    validator_network.ping_interval_ms = 10000;
    validator_network.runtime_threads = Some(1);

    // fullnode network 也按本地单节点场景降频，避免空闲测试网产生过多后台工作。
    let fullnode_network = node_config.full_node_networks.get_mut(0).unwrap();
    fullnode_network.connectivity_check_interval_ms = 10000;
    fullnode_network.max_connection_delay_ms = 10000;
    fullnode_network.ping_interval_ms = 10000;
    fullnode_network.runtime_threads = Some(1);

    // `config_path` 表示调用方提供完整模板，因此它会覆盖前面基于默认配置做出的调整。
    if let Some(config_path) = config_path {
        node_config = NodeConfig::load_config(config_path).map_err(|e| {
            anyhow!(
                "Unable to load config from path: {:?}. Error: {:?}",
                config_path,
                e
            )
        })?;
    }

    // 本地测试默认使用 debug 日志，方便直接观察启动和交易路径。
    node_config.logger.level = Level::Debug;

    // REST API 绑定到所有网卡，使本机容器或外部客户端可以访问测试节点。
    node_config.api.address = format!("0.0.0.0:{}", node_config.api.address.port())
        .parse()
        .expect("Unable to set the REST API address!");

    // lazy mode 通过拉长 Quorum Store 轮询间隔减少空块生成；已有交易仍可触发后续路径。
    if enable_lazy_mode {
        node_config.consensus.quorum_store_poll_time_ms = 3_600_000;
    }

    // mint key 与 validator 配置一起写入测试目录，供本地 faucet/CLI 使用。
    let aptos_root_key_path = test_dir.join("mint.key");

    // genesis builder 会根据最终节点配置创建单 validator 网络，并允许环境变量安装
    // keyless Groth16 verification key 以便本地测试 keyless/JWK 流程。
    let builder = aptos_genesis::builder::Builder::new(test_dir, framework.clone())?
        .with_init_config(Some(Arc::new(move |_, config, _| {
            *config = node_config.clone();
        })))
        .with_init_genesis_config(Some(Arc::new(|genesis_config| {
            genesis_config.allow_new_validators = true;
            genesis_config.epoch_duration_secs = EPOCH_LENGTH_SECS;
            genesis_config.recurring_lockup_duration_secs = 7200;

            match env::var("ENABLE_KEYLESS_DEFAULT") {
                Ok(val) if val.as_str() == "1" => {
                    let response = ureq::get("https://api.devnet.aptoslabs.com/v1/accounts/0x1/resource/0x1::keyless_account::Groth16VerificationKey").call();
                    let json: Value = response.into_json().expect("Failed to parse JSON");
                    configure_keyless_with_vk(genesis_config, json).unwrap();
                },
                _ => {},
            };

            if let Ok(url) = env::var("INSTALL_KEYLESS_GROTH16_VK_FROM_URL") {
                let response = ureq::get(&url).call();
                let json: Value = response.into_json().expect("Failed to parse JSON");
                configure_keyless_with_vk(genesis_config, json).unwrap();
            };

            if let Ok(path) = env::var("INSTALL_KEYLESS_GROTH16_VK_FROM_PATH") {
                let file_content = fs::read_to_string(&path).unwrap_or_else(|_| panic!("Failed to read verification key file: {}", path));
                let json: Value = serde_json::from_str(&file_content).expect("Failed to parse JSON");
                configure_keyless_with_vk(genesis_config, json).unwrap();
            };
        })))
        .with_randomize_first_validator_ports(random_ports);
    let (root_key, _genesis, genesis_waypoint, mut validators) = builder.build(rng)?;

    // mint key 使用 BCS 写入，保持与现有本地工具读取格式一致。
    let serialized_keys = bcs::to_bytes(&root_key)?;
    let mut key_file = fs::File::create(aptos_root_key_path)?;
    key_file.write_all(&serialized_keys)?;

    // waypoint 文件让客户端和容器无需解析 node.yaml 就能完成信任锚配置。
    let waypoint_file_path = test_dir.join("waypoint.txt");
    Write::write_all(
        &mut fs::File::create(waypoint_file_path)?,
        genesis_waypoint.to_string().as_bytes(),
    )?;

    aptos_config::config::sanitize_node_config(validators[0].config.override_config_mut())?;

    let mut node_config = validators[0].config.override_config().clone();

    // 本地测试默认开启 AdminService，便于调试 mempool、network 等运行时状态。
    node_config.admin_service.enabled = Some(true);

    Ok(node_config)
}

fn configure_keyless_with_vk(
    genesis_config: &mut GenesisConfiguration,
    json: Value,
) -> anyhow::Result<()> {
    let vk = parse_groth16_vk_from_json(&json)?;
    genesis_config.keyless_groth16_vk = Some(vk);
    genesis_config.jwk_consensus_config_override =
        Some(OnChainJWKConsensusConfig::default_enabled());
    Ok(())
}

fn parse_groth16_vk_from_json(json: &Value) -> Result<Groth16VerificationKey, anyhow::Error> {
    println!(
        "Loading verification key from JSON:\n{}",
        serde_json::to_string_pretty(&json).unwrap()
    );
    let vk_data = json["data"].clone();
    let gamma_abc_g1 = vk_data["gamma_abc_g1"]
        .as_array()
        .unwrap()
        .iter()
        .map(|val| {
            let hex_str = val.as_str().unwrap();
            let cleaned_hex = hex_str.strip_prefix("0x").unwrap_or(hex_str);
            hex::decode(cleaned_hex).expect("Failed to decode gamma_abc_g1 hex")
        })
        .collect::<Vec<Vec<u8>>>();

    Ok(Groth16VerificationKey {
        alpha_g1: decode_hex_field(&vk_data, "alpha_g1").unwrap(),
        beta_g2: decode_hex_field(&vk_data, "beta_g2").unwrap(),
        gamma_g2: decode_hex_field(&vk_data, "gamma_g2").unwrap(),
        delta_g2: decode_hex_field(&vk_data, "delta_g2").unwrap(),
        gamma_abc_g1,
    })
}

fn decode_hex_field(json: &Value, field: &str) -> Result<Vec<u8>, anyhow::Error> {
    let hex_str = json[field]
        .as_str()
        .ok_or_else(|| anyhow!("Missing or invalid {} in verification key file", field))?;

    // 环境变量或链上资源中的十六进制字段可能带 `0x` 前缀，解码前统一剥离。
    let cleaned_hex = hex_str.strip_prefix("0x").unwrap_or(hex_str);

    // 字段名进入错误上下文，便于定位 verification key 中损坏的具体字段。
    hex::decode(cleaned_hex).with_context(|| format!("Failed to decode hex for field {}", field))
}

/// 初始化节点运行环境并启动所有服务。
///
/// 启动顺序体现组件依赖：先打开 storage 和 checkpoint，再设置 VM/chain id/DKG 参数；
/// 随后启动 telemetry、事件订阅、网络和 state sync；state sync 初始化完成后再启动
/// observer/publisher 与 consensus。返回的 `AptosHandle` 持有所有 runtime 和 service
/// handle，调用方必须保留它来维持后台任务存活。
pub fn setup_environment_and_start_node(
    mut node_config: NodeConfig,
    remote_log_rx: Option<mpsc::Receiver<TelemetryLog>>,
    logger_filter_update_job: Option<LoggerFilterUpdater>,
    api_port_tx: Option<oneshot::Sender<u16>>,
    indexer_grpc_port_tx: Option<oneshot::Sender<u16>>,
) -> anyhow::Result<AptosHandle> {
    // 记录最终配置快照；此时已经过 CLI/test mode 合并和 sanitize。
    node_config.log_all_configs();

    // jemalloc 指标线程独立于 Tokio runtime，用于持续暴露 allocator 运行状态。
    #[cfg(unix)]
    aptos_jemalloc::start_jemalloc_metrics_thread();

    // AdminService 先创建空壳，后续随着 DB、mempool sender 和 consensus DB 可用再注入。
    let mut admin_service = services::start_admin_service(&node_config);

    // inspection service 在 RocksDB 打开前启动，使 Prometheus 能从最早启动阶段抓取指标。
    // 依赖完整节点状态的端点会在 `inspection_components.set(...)` 前返回 503。
    let inspection_components = Arc::new(InspectionServiceComponents::new());
    let inspection_service_runtime =
        services::start_node_inspection_service(&node_config, inspection_components.clone());

    // 交易 tracing 是进程级全局过滤器；只有启用且 allowlist 非空时才更新全局 store。
    {
        let tracing_cfg = &node_config.transaction_tracing;
        if tracing_cfg.enabled && !tracing_cfg.filter.sender_allowlist.is_empty() {
            let filter = aptos_transaction_tracing::filter::TransactionFilter::new(
                true,
                tracing_cfg
                    .filter
                    .sender_allowlist
                    .iter()
                    .copied()
                    .collect(),
                tracing_cfg.batch_sample_rate,
                tracing_cfg.txn_sample_rate,
            );
            aptos_transaction_tracing::store::TransactionTraceStore::global().update_filter(filter);
            aptos_logger::info!(
                "Transaction tracing enabled for {} sender(s), batch_sample_rate={}, txn_sample_rate={}",
                tracing_cfg.filter.sender_allowlist.len(),
                tracing_cfg.batch_sample_rate,
                tracing_cfg.txn_sample_rate,
            );
        }
    }

    // storage 初始化会打开 AptosDB、处理 RocksDB checkpoint/backup service，并返回
    // state sync 与 indexer 需要的更新通知端。
    let (db_rw, backup_service, genesis_waypoint, indexer_db_opt, update_receiver) =
        storage::initialize_database_and_checkpoints(&mut node_config)?;

    admin_service.set_aptos_db(db_rw.clone().into());

    // VM 配置来自节点配置和 feature gate，必须在执行器或 API 模拟路径使用 VM 前设置。
    utils::set_aptos_vm_configurations(&node_config);

    // chain id 从已初始化 DB 读取，保证重启节点使用链上真实身份而不是配置猜测。
    let chain_id = utils::fetch_chain_id(&db_rw)?;

    // 全局节点身份需要 peer id 和 chain id 都可用后才完整。
    aptos_node_identity::set_chain_id(chain_id)?;

    // DKG 相关参数按 chain id 和 validator 角色初始化；fullnode 只完成可观测计数路径。
    aptos_dkg_runtime::initialize_digest_key_with_counters(
        node_config.consensus.digest_key_blob_path.as_ref(),
        chain_id,
        node_config.base.role.is_validator(),
    );
    aptos_dkg_runtime::initialize_public_parameters_with_counters(
        node_config.consensus.public_parameters_blob_path.as_ref(),
        chain_id,
    );

    // telemetry 尽早启动，接管 logger 创建时返回的 remote log receiver 和动态过滤器更新任务。
    let telemetry_runtime = services::start_telemetry_service(
        &node_config,
        remote_log_rx,
        logger_filter_update_job,
        chain_id,
    );

    // 事件订阅服务负责把 state sync 提交后的 reconfiguration 和链上事件分发给各组件。
    let (
        mut event_subscription_service,
        mempool_reconfig_subscription,
        consensus_observer_reconfig_subscription,
        consensus_reconfig_subscription,
        dkg_subscriptions,
        jwk_consensus_subscriptions,
    ) = state_sync::create_event_subscription_service(&node_config, &db_rw);

    // network builder 先创建底层网络 runtime，再为 consensus、mempool、state sync 等应用
    // 拆出各自的 client/events handle。
    let peers_and_metadata = network::create_peers_and_metadata(&node_config);
    let (
        network_runtimes,
        consensus_network_interfaces,
        consensus_observer_network_interfaces,
        dkg_network_interfaces,
        jwk_consensus_network_interfaces,
        mempool_network_interfaces,
        peer_monitoring_service_network_interfaces,
        storage_service_network_interfaces,
    ) = network::setup_networks_and_get_interfaces(
        &node_config,
        chain_id,
        peers_and_metadata.clone(),
        &mut event_subscription_service,
    );

    // peer monitoring 依赖网络接口和 DB reader，用于向远端响应健康/状态类 RPC。
    let peer_monitoring_service_runtime = services::start_peer_monitoring_service(
        &node_config,
        peer_monitoring_service_network_interfaces,
        db_rw.reader.clone(),
    );

    // state sync 同时启动 data client、streaming service、storage service server 和 driver。
    // 返回的 mempool listener 与 consensus notifier 是提交进度跨组件交接的通道。
    let (aptos_data_client, state_sync_runtime, mempool_listener, consensus_notifier) =
        state_sync::start_state_sync_and_get_notification_handles(
            &node_config,
            storage_service_network_interfaces,
            genesis_waypoint,
            event_subscription_service,
            db_rw.clone(),
        )?;

    // 网络元数据和 data client 可用后再注入 inspection service，解锁依赖这些组件的端点。
    inspection_components.set(aptos_data_client, peers_and_metadata.clone());

    // API/indexer 在 mempool runtime 前启动 sender 端；receiver 稍后交给 mempool 消费。
    let (
        mempool_client_receiver,
        api_runtime,
        indexer_table_info_runtime,
        indexer_grpc_runtime,
        internal_indexer_db_runtime,
        mempool_client_sender,
    ) = services::bootstrap_api_and_streaming(
        &node_config,
        db_rw.clone(),
        chain_id,
        indexer_db_opt,
        update_receiver,
        api_port_tx,
        indexer_grpc_port_tx,
    )?;

    // AdminService 拿到 sender 后才能把管理接口中的 mempool 请求转发给 mempool runtime。
    admin_service.set_mempool_client_sender(mempool_client_sender);

    // mempool 消费 API sender、网络事件和 state sync 通知，并暴露 consensus/Quorum Store
    // 拉取 batch 的 sender。
    let (mempool_runtime, consensus_to_mempool_sender) =
        services::start_mempool_runtime_and_get_consensus_sender(
            &mut node_config,
            &db_rw,
            mempool_reconfig_subscription,
            mempool_network_interfaces,
            mempool_listener,
            mempool_client_receiver,
            peers_and_metadata,
        );

    // DKG runtime 可能产生 validator transaction，结果写入与 consensus 共享的 VTxn pool。
    let (vtxn_pool, dkg_runtime) =
        consensus::create_dkg_runtime(&mut node_config, dkg_subscriptions, dkg_network_interfaces);

    // JWK consensus 与 DKG 共享 VTxn pool，把 keyless/JWK 相关 validator transaction 交给
    // 后续 consensus payload 路径。
    let jwk_consensus_runtime = consensus::create_jwk_consensus_runtime(
        &mut node_config,
        jwk_consensus_subscriptions,
        jwk_consensus_network_interfaces,
        &vtxn_pool,
    );

    // consensus 启动前等待 state sync 完成初始化，避免共识路径在同步服务未准备好时发送
    // commit notification 或读取同步状态。
    debug!("Waiting until state sync is initialized!");
    state_sync_runtime.block_until_initialized();
    debug!("State sync initialization complete.");

    // observer/publisher 在 consensus 前启动，使 validator consensus 可复用 publisher，
    // observer fullnode 也能接收 consensus observer 网络消息。
    let (consensus_observer_runtime, consensus_publisher_runtime, consensus_publisher) =
        consensus::create_consensus_observer_and_publisher(
            &node_config,
            consensus_observer_network_interfaces,
            consensus_notifier.clone(),
            consensus_to_mempool_sender.clone(),
            db_rw.clone(),
            consensus_observer_reconfig_subscription,
        );

    // 只有 validator 会拥有 consensus 网络接口并启动 consensus runtime；fullnode 路径返回
    // `None`，但仍可运行 state sync、API、storage service 等组件。
    let consensus_runtime = consensus::create_consensus_runtime(
        &node_config,
        db_rw.clone(),
        consensus_reconfig_subscription,
        consensus_network_interfaces,
        consensus_notifier.clone(),
        consensus_to_mempool_sender.clone(),
        vtxn_pool,
        consensus_publisher.clone(),
        &mut admin_service,
    );

    Ok(AptosHandle {
        _admin_service: admin_service,
        _api_runtime: api_runtime,
        _backup_runtime: backup_service,
        _consensus_observer_runtime: consensus_observer_runtime,
        _consensus_publisher_runtime: consensus_publisher_runtime,
        _consensus_runtime: consensus_runtime,
        _dkg_runtime: dkg_runtime,
        _indexer_grpc_runtime: indexer_grpc_runtime,
        _indexer_table_info_runtime: indexer_table_info_runtime,
        _inspection_service_runtime: inspection_service_runtime,
        _jwk_consensus_runtime: jwk_consensus_runtime,
        _mempool_runtime: mempool_runtime,
        _network_runtimes: network_runtimes,
        _peer_monitoring_service_runtime: peer_monitoring_service_runtime,
        _state_sync_runtime: state_sync_runtime,
        _telemetry_runtime: telemetry_runtime,
        _indexer_db_runtime: internal_indexer_db_runtime,
    })
}

#[test]
fn verify_tool() {
    use clap::CommandFactory;
    AptosNodeArgs::command().debug_assert()
}
