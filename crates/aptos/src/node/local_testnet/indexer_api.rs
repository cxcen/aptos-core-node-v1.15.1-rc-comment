// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{
    docker::{
        delete_container, get_docker, pull_docker_image, setup_docker_logging,
        StopContainerShutdownStep,
    },
    health_checker::HealthChecker,
    traits::{PostHealthyStep, ServiceManager, ShutdownStep},
    RunLocalnet,
};
use anyhow::{anyhow, Context, Result};
pub use aptos_localnet::indexer_api::{
    make_hasura_metadata_request, post_metadata, HASURA_IMAGE, HASURA_METADATA,
};
use async_trait::async_trait;
use bollard::{
    container::{Config, CreateContainerOptions, StartContainerOptions, WaitContainerOptions},
    models::{HostConfig, PortBinding},
};
use clap::Parser;
use futures::TryStreamExt;
use maplit::{hashmap, hashset};
use reqwest::Url;
use std::{collections::HashSet, path::PathBuf, time::Duration};
use tracing::{info, warn};

const INDEXER_API_CONTAINER_NAME: &str = "local-testnet-indexer-api";

/// localnet 中运行 indexer API 的参数。
#[derive(Debug, Parser)]
pub struct IndexerApiArgs {
    /// 设置后运行 indexer API stack。
    ///
    /// 默认会通过 Docker 运行 Postgres（除非设置 `--use-host-postgres`）、运行 `--processors`
    /// 指定的标准 processors、让 processors 写入该 DB，并启动可查询这些数据的 API。
    /// 该能力需要 host 系统安装 Docker，因此默认 opt in。
    #[clap(long, conflicts_with = "no_txn_stream")]
    pub with_indexer_api: bool,

    /// indexer API 监听端口。
    #[clap(long, default_value_t = 8090)]
    pub indexer_api_port: u16,

    /// 设置后假设给定 URL 已有 Hasura 实例运行，而不是由 localnet 启动容器。
    ///
    /// localnet 会等待 `/` 返回 200 后应用 Hasura metadata。URL 类似
    /// `http://127.0.0.1:8090`。localnet shutdown 时不会停止该外部 Hasura，需要用户自行处理。
    /// 通常应与 `--use-host-postgres` 一起使用，否则外部 Hasura 启动时可能找不到 localnet 创建的 DB。
    #[clap(long)]
    pub existing_hasura_url: Option<Url>,

    /// 设置后不尝试应用 Hasura metadata。
    #[clap(long)]
    pub skip_metadata_apply: bool,
}

#[derive(Clone, Debug)]
pub struct IndexerApiManager {
    indexer_api_port: u16,
    existing_hasura_url: Option<Url>,
    skip_metadata_apply: bool,
    prerequisite_health_checkers: HashSet<HealthChecker>,
    test_dir: PathBuf,
    postgres_connection_string: String,
    docker_network: String,
}

impl IndexerApiManager {
    pub fn new(
        args: &RunLocalnet,
        prerequisite_health_checkers: HashSet<HealthChecker>,
        test_dir: PathBuf,
        postgres_connection_string: String,
    ) -> Result<Self> {
        let (docker_network, _) = args.get_docker_network();
        Ok(Self {
            indexer_api_port: args.indexer_api_args.indexer_api_port,
            existing_hasura_url: args.indexer_api_args.existing_hasura_url.clone(),
            skip_metadata_apply: args.indexer_api_args.skip_metadata_apply,
            prerequisite_health_checkers,
            test_dir,
            postgres_connection_string,
            docker_network: docker_network.to_string(),
        })
    }

    pub fn get_url(&self) -> Url {
        match &self.existing_hasura_url {
            Some(url) => url.clone(),
            None => Url::parse(&format!("http://127.0.0.1:{}", self.indexer_api_port)).unwrap(),
        }
    }
}

#[async_trait]
impl ServiceManager for IndexerApiManager {
    fn get_name(&self) -> String {
        "Indexer API".to_string()
    }

    async fn pre_run(&self) -> Result<()> {
        if self.existing_hasura_url.is_some() {
            return Ok(());
        }

        // 确认 Docker 可用。
        get_docker().await?;

        // 清理旧 indexer API 容器，避免端口或名称冲突。
        delete_container(INDEXER_API_CONTAINER_NAME).await?;

        // 提前拉取镜像，避免受 30 秒启动超时影响。
        pull_docker_image(HASURA_IMAGE).await?;

        // 提醒用户 DOCKER_DEFAULT_PLATFORM 可能导致镜像平台不匹配。
        if let Ok(var) = std::env::var("DOCKER_DEFAULT_PLATFORM") {
            eprintln!(
                "WARNING: DOCKER_DEFAULT_PLATFORM is set to {}. This may cause problems \
                with running the indexer API. If it fails to start up, try unsetting \
                this env var.\n",
                var
            );
        }

        Ok(())
    }

    /// 返回 Hasura API 本身 ready 与 metadata 已应用两个 health checker。
    fn get_health_checkers(&self) -> HashSet<HealthChecker> {
        let mut checkers = hashset! {
            // 第一个只检查 API 是否可访问。
            HealthChecker::Http(self.get_url(), "Indexer API".to_string()),
        };
        if !self.skip_metadata_apply {
            // 第二个检查 metadata 是否已应用。
            checkers.insert(HealthChecker::IndexerApiMetadata(self.get_url()));
        }
        checkers
    }

    fn get_prerequisite_health_checkers(&self) -> HashSet<&HealthChecker> {
        self.prerequisite_health_checkers.iter().collect()
    }

    async fn run_service(self: Box<Self>) -> Result<()> {
        // 使用已有 Hasura 时不启动容器，只周期性检查该实例健康状态。
        if let Some(url) = self.existing_hasura_url {
            info!("Using existing Hasura instance at {}", url);
            // 周期性检查外部 Hasura 是否仍然健康。
            let checker = HealthChecker::Http(url.clone(), "Indexer API".to_string());
            loop {
                if let Err(e) = checker.wait(None).await {
                    eprintln!(
                        "Existing Hasura instance at {} became unhealthy: {}",
                        url, e
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            return Ok(());
        }

        setup_docker_logging(&self.test_dir, "indexer-api", INDEXER_API_CONTAINER_NAME)?;

        // host Postgres 支持维护成本较高；若继续变复杂，应考虑移除该模式。
        let (postgres_connection_string, network_mode) =
            // 容器内通过 IP 访问 host Postgres 时，需要改连 host.docker.internal。
            // 这种情况下无需绑定 localnet Docker network。
            if self.postgres_connection_string.contains("127.0.0.1") {
                (
                    self.postgres_connection_string
                        .replace("127.0.0.1", "host.docker.internal"),
                    None,
                )
            } else {
                // 否则使用包含容器名的标准连接串，并绑定 Postgres pre_run 阶段创建的 Docker network。
                (
                    self.postgres_connection_string,
                    Some(self.docker_network.clone()),
                )
            };

        let exposed_ports = Some(hashmap! {self.indexer_api_port.to_string() => hashmap!{}});
        let host_config = HostConfig {
            // 连接到 Postgres pre_run 创建的 network，让 indexer API 直接访问 Postgres 容器。
            network_mode,
            // Linux 上访问 host Postgres 需要该 host-gateway 映射。
            extra_hosts: Some(vec!["host.docker.internal:host-gateway".to_string()]),
            port_bindings: Some(hashmap! {
                self.indexer_api_port.to_string() => Some(vec![PortBinding {
                    host_ip: Some("127.0.0.1".to_string()),
                    host_port: Some(self.indexer_api_port.to_string()),
                }]),
            }),
            ..Default::default()
        };

        let docker = get_docker().await?;

        info!(
            "Using postgres connection string: {}",
            postgres_connection_string
        );

        let config = Config {
            image: Some(HASURA_IMAGE.to_string()),
            tty: Some(true),
            exposed_ports,
            host_config: Some(host_config),
            env: Some(vec![
                format!("PG_DATABASE_URL={}", postgres_connection_string),
                format!(
                    "HASURA_GRAPHQL_METADATA_DATABASE_URL={}",
                    postgres_connection_string
                ),
                format!("INDEXER_V2_POSTGRES_URL={}", postgres_connection_string),
                "HASURA_GRAPHQL_DEV_MODE=true".to_string(),
                "HASURA_GRAPHQL_ENABLE_CONSOLE=true".to_string(),
                // 这是镜像内已打包 UI assets 的固定路径，见镜像文档。
                "HASURA_GRAPHQL_CONSOLE_ASSETS_DIR=/srv/console-assets".to_string(),
                format!("HASURA_GRAPHQL_SERVER_PORT={}", self.indexer_api_port),
            ]),
            ..Default::default()
        };

        let options = Some(CreateContainerOptions {
            name: INDEXER_API_CONTAINER_NAME,
            ..Default::default()
        });

        info!("Starting indexer API with this config: {:?}", config);

        let id = docker.create_container(options, config).await?.id;

        info!("Created container for indexer API with this ID: {}", id);

        docker
            .start_container(&id, None::<StartContainerOptions<&str>>)
            .await
            .context("Failed to start indexer API container")?;

        info!("Started indexer API container {}", id);

        // 等待容器停止；正常情况下它不应停止。
        let wait = docker
            .wait_container(
                &id,
                Some(WaitContainerOptions {
                    condition: "not-running",
                }),
            )
            .try_collect::<Vec<_>>()
            .await
            .context("Failed to wait on indexer API container")?;

        warn!("Indexer API stopped: {:?}", wait.last());

        Ok(())
    }

    fn get_post_healthy_steps(&self) -> Vec<Box<dyn PostHealthyStep>> {
        if self.skip_metadata_apply {
            return vec![];
        }

        /// 启动容器时没有可靠方式直接把 JSON 格式 Hasura metadata 注入 Hasura：
        ///
        /// https://github.com/hasura/graphql-engine/issues/8423
        ///
        /// 因此只能在启动后通过 API 应用；这个 post healthy step 就负责该操作。
        #[derive(Debug)]
        struct PostMetdataPostHealthyStep {
            pub indexer_api_url: Url,
        }

        #[async_trait]
        impl PostHealthyStep for PostMetdataPostHealthyStep {
            async fn run(self: Box<Self>) -> Result<()> {
                post_metadata(self.indexer_api_url, HASURA_METADATA)
                    .await
                    .context("Failed to apply Hasura metadata for Indexer API")?;
                Ok(())
            }
        }

        vec![Box::new(PostMetdataPostHealthyStep {
            indexer_api_url: self.get_url(),
        })]
    }

    fn get_shutdown_steps(&self) -> Vec<Box<dyn ShutdownStep>> {
        if self.existing_hasura_url.is_some() {
            return vec![];
        }

        // Hasura 容器不会随 CLI 自动退出，也没有可靠配置能让它做到这一点。
        // 因此注册 shutdown step 手动停止容器。参考：https://stackoverflow.com/q/77171786/3846032。
        vec![Box::new(StopContainerShutdownStep::new(
            INDEXER_API_CONTAINER_NAME,
        ))]
    }
}

/// 确认 Hasura metadata 已应用；供 health checker 使用。
pub async fn confirm_metadata_applied(url: Url) -> Result<()> {
    // 向 Hasura metadata API 发起查询。
    info!("Confirming Hasura metadata applied...");
    let response = make_hasura_metadata_request(url, "export_metadata", None).await?;
    info!(
        "Received response for confirming Hasura metadata applied: {:?}",
        response
    );

    // sources 字段非空表示 metadata 已成功应用。
    if let Some(obj) = response.as_object() {
        if let Some(sources) = obj.get("sources") {
            if let Some(sources) = sources.as_array() {
                if !sources.is_empty() {
                    return Ok(());
                }
            }
        }
    }

    Err(anyhow!(
        "The Hasura metadata has not been applied yet. Response: {:#?}",
        response
    ))
}
