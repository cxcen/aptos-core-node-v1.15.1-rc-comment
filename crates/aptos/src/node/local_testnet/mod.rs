// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod logging;
mod postgres;
mod ready_server;
mod utils;

// 允许外部 crate 复用 localnode 相关组件。
pub mod docker;
pub mod faucet;
pub mod health_checker;
pub mod indexer_api;
pub mod node;
pub mod processors;
pub mod traits;

use self::{
    faucet::FaucetArgs,
    indexer_api::IndexerApiArgs,
    logging::ThreadNameMakeWriter,
    node::NodeArgs,
    postgres::PostgresArgs,
    processors::ProcessorArgs,
    ready_server::ReadyServerArgs,
    traits::{PostHealthyStep, ServiceManager},
};
use crate::{
    common::{
        types::{CliCommand, CliError, CliTypedResult, ConfigSearchMode, PromptOptions},
        utils::prompt_yes_with_override,
    },
    config::GlobalConfig,
    node::local_testnet::{
        faucet::FaucetManager, indexer_api::IndexerApiManager, node::NodeManager,
        processors::ProcessorManager, ready_server::ReadyServerManager, traits::ShutdownStep,
    },
};
use anyhow::{Context, Result};
use aptos_indexer_grpc_server_framework::setup_logging;
use async_trait::async_trait;
use clap::Parser;
pub use health_checker::HealthChecker;
use std::{
    collections::HashSet,
    fs::{create_dir_all, remove_dir_all},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    pin::Pin,
};
use tokio::task::JoinSet;
use tracing::{info, warn};
use tracing_subscriber::fmt::MakeWriter;

const TESTNET_FOLDER: &str = "testnet";

/// 运行本地 localnet。
///
/// 该 localnet 会在本地生成自己的 genesis，并作为单节点网络运行。默认会随节点启动
/// faucet 和 grpc transaction stream；可分别用 `--no-faucet` 与 `--no-txn-stream` 关闭。
/// indexer API、Postgres 和 processors 只有在 `--with-indexer-api` 时加入生命周期。
#[derive(Parser)]
pub struct RunLocalnet {
    /// 保存节点全部文件的目录。
    ///
    /// 默认是 .aptos/testnet。
    #[clap(long, value_parser)]
    test_dir: Option<PathBuf>,

    /// 清理状态并从新的 genesis 启动链。
    ///
    /// 这会删除 `--test-dir` 下的 aptosdb，以移除不兼容状态并重新启动链。
    /// 之后需要重新发布 Move module，并按需从 faucet 重新发放资金。
    #[clap(short = 'f', long)]
    force_restart: bool,

    #[clap(flatten)]
    node_args: NodeArgs,

    #[clap(flatten)]
    faucet_args: FaucetArgs,

    #[clap(flatten)]
    postgres_args: PostgresArgs,

    #[clap(flatten)]
    processor_args: ProcessorArgs,

    #[clap(flatten)]
    indexer_api_args: IndexerApiArgs,

    #[clap(flatten)]
    ready_server_args: ReadyServerArgs,

    #[clap(flatten)]
    prompt_options: PromptOptions,

    /// 默认情况下，host 上运行的服务绑定到 127.0.0.1；如果 CLI 自身在容器中运行，
    /// 则绑定到 0.0.0.0。该 flag 可覆盖这两种默认行为。
    #[clap(long)]
    bind_to: Option<Ipv4Addr>,

    /// 默认 tracing 输出到文件；设置后输出到 stdout。
    #[clap(long, hide = true)]
    log_to_stdout: bool,

    /// 设置后使用已有 Docker network，而不是创建新 network。
    ///
    /// 指定时 CLI 会先验证该 network 存在，并让 localnet 中所有 Docker 容器使用它。
    /// 未指定时会自动创建名为 "aptos-local-testnet-network" 的 network。
    #[clap(long)]
    docker_network: Option<String>,
}

impl RunLocalnet {
    /// 返回容器使用的 Docker network 名称，以及该 network 是否已由用户提前创建。
    /// 用户显式提供 network 名称时认为它应已存在。
    pub fn get_docker_network(&self) -> (&str, bool) {
        match self.docker_network {
            Some(ref network_name) => (network_name, true),
            None => (docker::CONTAINER_NETWORK_NAME, false),
        }
    }

    /// 等待多个服务启动，并为非静默服务打印启动与 ready 信息。
    async fn wait_for_startup(
        &self,
        health_checkers: &HashSet<HealthChecker>,
        test_dir: &Path,
    ) -> CliTypedResult<()> {
        let mut futures: Vec<Pin<Box<dyn futures::Future<Output = anyhow::Result<()>> + Send>>> =
            Vec::new();

        for health_checker in health_checkers {
            let silent = match health_checker {
                HealthChecker::NodeApi(_) => false,
                HealthChecker::Http(_, _) => false,
                HealthChecker::DataServiceGrpc(_) => false,
                HealthChecker::Postgres(_) => false,
                // processors 数量可能较多，逐个打印会过于嘈杂。
                HealthChecker::Processor(_, _) => true,
                // metadata 在 post healthy step 才会应用，而该步骤发生在本函数之后。
                // 因此这里不能等待 IndexerApiMetadata，否则永远不会 ready；后续可用更多
                // lifecycle hook 消除这个抽象泄漏。
                HealthChecker::IndexerApiMetadata(_) => continue,
            };
            if !silent {
                println!("{} is starting, please wait...", health_checker);
            } else {
                info!("[silent] {} is starting, please wait...", health_checker);
            }
            let fut = async move {
                health_checker.wait(None).await?;
                if !silent {
                    println!(
                        "{} is ready. Endpoint: {}",
                        health_checker,
                        health_checker.address_str()
                    );
                } else {
                    info!(
                        "[silent] {} is ready. Endpoint: {}",
                        health_checker,
                        health_checker.address_str()
                    );
                }
                Ok(())
            };
            futures.push(Box::pin(fut));
        }

        eprintln!();

        // 这些 health check 预期都会完成，因此用 join_all 等待全部结果。
        for f in futures::future::join_all(futures).await {
            f.map_err(|err| {
                CliError::UnexpectedError(format!(
                    "One of the services failed to start up: {:?}. \
                    Please check the logs at {} for more information.",
                    err,
                    test_dir.display(),
                ))
            })?;
        }

        Ok(())
    }
}

#[async_trait]
impl CliCommand<()> for RunLocalnet {
    fn command_name(&self) -> &'static str {
        "RunLocalnet"
    }

    fn jsonify_error_output(&self) -> bool {
        false
    }

    async fn execute(mut self) -> CliTypedResult<()> {
        if self.log_to_stdout {
            setup_logging(None);
        }

        if !self.indexer_api_args.with_indexer_api && self.docker_network.is_some() {
            return Err(CliError::UnexpectedError(
                "You cannot specify --docker-network without --with-indexer-api, Docker is only used when --with-indexer-api is set.".to_string(),
            ));
        }

        // 自定义 Docker network 只在 indexer API 启用时需要；否则 localnet 不使用 Docker。
        if let Some(ref network_name) = self.docker_network {
            if !docker::network_exists(network_name).await.map_err(|e| {
                CliError::UnexpectedError(format!(
                    "Failed to check if Docker network exists: {}",
                    e
                ))
            })? {
                return Err(CliError::UnexpectedError(format!(
                "Docker network '{}' does not exist. Please create it first or omit --docker-network to use the default network.",
                network_name
            )));
            }
            info!("Using existing Docker network: {}", network_name);
        }

        // 根据命令行输入和 global config 推导 test directory。
        let test_dir = get_derived_test_dir(&self.test_dir)?;

        // 用户要求 force restart 时删除现有 test directory，从新链开始。
        if self.force_restart && test_dir.exists() {
            prompt_yes_with_override(
                "Are you sure you want to delete the existing localnet data?",
                self.prompt_options,
            )?;
            remove_dir_all(test_dir.as_path()).map_err(|err| {
                CliError::IO(format!("Failed to delete {}", test_dir.display()), err)
            })?;
            info!("Deleted test directory at: {:?}", test_dir);
        }

        if !test_dir.exists() {
            info!("Test directory does not exist, creating it: {:?}", test_dir);
            create_dir_all(test_dir.as_path()).map_err(|err| {
                CliError::IO(format!("Failed to create {}", test_dir.display()), err)
            })?;
            info!("Created test directory: {:?}", test_dir);
        }

        // 创建 test_dir 后再设置按目录划分的 tracing 日志。
        if !self.log_to_stdout {
            // 所有使用 tracing 的组件会按 runtime 名称写入不同目录。
            let td = test_dir.clone();
            let make_writer = move || {
                ThreadNameMakeWriter::new(td.clone()).make_writer() as Box<dyn std::io::Write>
            };
            setup_logging(Some(Box::new(make_writer)));
        }

        // CLI 在容器内运行时，host 服务绑定到 0.0.0.0 以便容器外访问；
        // 否则绑定到 127.0.0.1，避免 Windows 对 0.0.0.0 绑定的兼容问题。
        let running_inside_container = Path::new(".dockerenv").exists();
        let bind_to = match self.bind_to {
            Some(bind_to) => bind_to,
            None => {
                if running_inside_container {
                    Ipv4Addr::new(0, 0, 0, 0)
                } else {
                    Ipv4Addr::new(127, 0, 0, 1)
                }
            },
        };
        info!("Binding host services to {}", bind_to);

        let mut managers: Vec<Box<dyn ServiceManager>> = Vec::new();

        // NodeManager 总是构建，因为其它服务需要它提供 Node API 和 data service URL。
        let node_manager = NodeManager::new(&self, bind_to, test_dir.clone())
            .context("Failed to build node service manager")?;
        let node_health_checkers = node_manager.get_health_checkers();

        // 根据 `--no-faucet` 决定是否构建 faucet manager。
        if !self.faucet_args.no_faucet {
            let faucet_manager = FaucetManager::new(
                &self,
                node_health_checkers.clone(),
                bind_to,
                test_dir.clone(),
                node_manager.get_node_api_url(),
            )
            .context("Failed to build faucet service manager")?;
            managers.push(Box::new(faucet_manager));
        }

        if self.indexer_api_args.with_indexer_api {
            let postgres_manager = postgres::PostgresManager::new(&self, test_dir.clone())
                .context("Failed to build postgres service manager")?;
            let postgres_health_checkers = postgres_manager.get_health_checkers();
            managers.push(Box::new(postgres_manager));

            let processor_preqrequisite_healthcheckers =
                [node_health_checkers, postgres_health_checkers]
                    .into_iter()
                    .flatten()
                    .collect();
            let processor_managers = ProcessorManager::many_new(
                &self,
                processor_preqrequisite_healthcheckers,
                node_manager.get_data_service_url(),
                self.postgres_args.get_connection_string(None, true),
            )
            .context("Failed to build processor service managers")?;

            let processor_health_checkers = processor_managers
                .iter()
                .flat_map(|m| m.get_health_checkers())
                .collect();

            let mut processor_managers = processor_managers
                .into_iter()
                .map(|m| Box::new(m) as Box<dyn ServiceManager>)
                .collect();
            managers.append(&mut processor_managers);

            let indexer_api_manager = IndexerApiManager::new(
                &self,
                processor_health_checkers,
                test_dir.clone(),
                self.postgres_args.get_connection_string(None, false),
            )
            .context("Failed to build indexer API service manager")?;
            managers.push(Box::new(indexer_api_manager));
        }

        // 最后把 node manager 放入 managers，前面仍可读取 Node API / data service URL。
        managers.push(Box::new(node_manager));

        // 汇总所有 manager 暴露的 health checker，供启动等待和 ready server 使用。
        let health_checkers: HashSet<HealthChecker> = managers
            .iter()
            .flat_map(|m| m.get_health_checkers())
            .collect();

        // Ready server 必须最后加入，因为它要聚合其它全部服务的 health checker。
        managers.push(Box::new(ReadyServerManager::new(
            &self,
            bind_to,
            health_checkers.clone(),
        )?));

        // 收集 shutdown step，并按 manager 反向顺序运行。每个 step 都应能独立安全执行。
        let shutdown_steps: Vec<Box<dyn ShutdownStep>> = managers
            .iter()
            .flat_map(|m| m.get_shutdown_steps())
            .rev()
            .collect();

        // 运行 pre-run step，例如拉取镜像、清理旧容器、准备 Docker network。
        for manager in &managers {
            manager.pre_run().await.with_context(|| {
                format!("Failed to apply pre run steps for {}", manager.get_name())
            })?;
        }

        println!(
            "\nReadiness endpoint: http://{}:{}/\n",
            bind_to, self.ready_server_args.ready_server_listen_port,
        );

        // 收集服务 ready 后才需要运行的步骤，例如应用 Hasura metadata。
        let post_healthy_steps: Vec<Box<dyn PostHealthyStep>> = managers
            .iter()
            .flat_map(|m| m.get_post_healthy_steps())
            .collect();

        let mut join_set = JoinSet::new();

        // 启动所有服务；各服务会在自己的 run 中等待 prerequisite health checker。
        for manager in managers.into_iter() {
            join_set.spawn(manager.run());
        }

        // 等待所有服务启动，同时监听是否有服务提前退出。正常情况下服务不应在启动阶段结束；
        // 若提前结束，说明某个服务启动失败，需要先运行 shutdown step 再报错。
        tokio::select! {
            res = self.wait_for_startup(&health_checkers, &test_dir) => {
                res?
            },
            res = join_set.join_next() => {
                eprintln!("\nOne of the services failed to start up, running shutdown steps...");
                run_shutdown_steps(shutdown_steps).await?;
                eprintln!("Ran shutdown steps");
                return Err(CliError::UnexpectedError(format!(
                    "\nOne of the services crashed on startup:\n{:#?}\nPlease check the logs in {}",
                    // JoinSet 此时一定非空，因此可以 unwrap。
                    res.unwrap(),
                    test_dir.display(),
                )));
            }
        }

        eprintln!("\nApplying post startup steps...");

        // 所有服务 ready 后运行 post healthy step。
        for post_healthy_step in post_healthy_steps {
            post_healthy_step
                .run()
                .await
                .context("Failed to run post startup step")?;
        }

        eprintln!("\nSetup is complete, you can now use the localnet!");

        // 注册 ctrl-c 监听任务，以便退出前尽量运行 shutdown step。
        // 这是 best effort：只有服务全部启动后才注册，确保用户按 ctrl-c 时能尽快响应。
        let abort_handle = join_set.spawn(async move {
            tokio::signal::ctrl_c()
                .await
                .expect("Failed to register ctrl-c hook");
            Ok(())
        });
        let ctrl_c_task_id = abort_handle.id();

        // 等待任一任务结束；正常只应由 ctrl-c 触发，否则表示服务异常退出。
        // JoinSet 非空，因此 `join_next_with_id` 不会返回 None。
        let result = join_set.join_next_with_id().await.unwrap();

        // 根据结束任务 ID 区分用户 ctrl-c 和服务异常退出，打印不同提示。
        let finished_task_id = match &result {
            Ok((id, _)) => *id,
            Err(err) => err.id(),
        };

        let was_ctrl_c = finished_task_id == ctrl_c_task_id;
        if was_ctrl_c {
            eprintln!("\nReceived ctrl-c, running shutdown steps...");
        } else {
            eprintln!("\nOne of the services exited unexpectedly, running shutdown steps...");
        }

        // shutdown 期间再注册一个 ctrl-c handler，用户第二次发送信号时立即退出。
        tokio::spawn(async move {
            tokio::signal::ctrl_c()
                .await
                .expect("Failed to register ctrl-c hook");
            warn!("Received ctrl-c twice and exited immediately");
            eprintln!();
            std::process::exit(1);
        });

        // 运行 shutdown step，例如停止容器；这些步骤只保证 best effort。
        run_shutdown_steps(shutdown_steps).await?;

        eprintln!("Done, goodbye!");

        match was_ctrl_c {
            true => Ok(()),
            false => Err(CliError::UnexpectedError(format!(
                "One of the services stopped unexpectedly.\nPlease check the logs in {}",
                test_dir.display()
            ))),
        }
    }
}

async fn run_shutdown_steps(shutdown_steps: Vec<Box<dyn ShutdownStep>>) -> Result<()> {
    for shutdown_step in shutdown_steps {
        shutdown_step
            .run()
            .await
            .context("Failed to run shutdown step")?;
    }
    Ok(())
}

pub fn get_derived_test_dir(input_test_dir: &Option<PathBuf>) -> Result<PathBuf> {
    let global_config = GlobalConfig::load().context("Failed to load global config")?;
    match input_test_dir {
        Some(test_dir) => Ok(test_dir.clone()),
        None => Ok(global_config
            .get_config_location(ConfigSearchMode::CurrentDirAndParents)?
            .join(TESTNET_FOLDER)),
    }
}
