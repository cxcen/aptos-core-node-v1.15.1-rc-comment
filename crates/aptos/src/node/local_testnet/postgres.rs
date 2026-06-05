// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{
    docker::{
        create_network, create_volume, delete_container, delete_volume, get_docker,
        pull_docker_image, setup_docker_logging, StopContainerShutdownStep,
    },
    health_checker::HealthChecker,
    traits::{ServiceManager, ShutdownStep},
    RunLocalnet,
};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bollard::{
    container::{Config, CreateContainerOptions, StartContainerOptions, WaitContainerOptions},
    models::{HostConfig, PortBinding},
};
use clap::Parser;
use diesel_async::{pg::AsyncPgConnection, AsyncConnection, RunQueryDsl};
use futures::TryStreamExt;
use maplit::{hashmap, hashset};
use std::{collections::HashSet, path::PathBuf};
use tracing::{info, warn};

pub const POSTGRES_CONTAINER_NAME: &str = "local-testnet-postgres";
const POSTGRES_VOLUME_NAME: &str = "local-testnet-postgres-data";
const POSTGRES_IMAGE: &str = "postgres:14.11";
const DATA_PATH_IN_CONTAINER: &str = "/var/lib/mydata";
const POSTGRES_DEFAULT_PORT: u16 = 5432;

/// localnet 中运行 Postgres 的参数。
#[derive(Clone, Debug, Parser)]
pub struct PostgresArgs {
    /// 要连接的数据库名；无论使用 `--use-host-postgres` 还是容器 Postgres 都适用。
    #[clap(long, default_value = "local_testnet")]
    pub postgres_database: String,

    /// 连接 Postgres 使用的用户。启用 `--use-host-postgres` 时，该用户必须已存在。
    #[clap(long, default_value = "postgres")]
    pub postgres_user: String,

    /// 未设置 `--use-host-postgres` 时，容器 Postgres 映射到 host 的端口。
    #[clap(long, default_value_t = 5433)]
    pub postgres_port: u16,

    /// 设置后连接由其它 `postgres_args` 指定的 host Postgres，而不是用 Docker 启动新实例。
    /// 可用于复用 host 系统上已有的 Postgres。
    ///
    /// WARNING: 根据 `--postgres-database` 找到的同名数据库会被 drop 并 recreate。
    #[clap(long, requires = "with_indexer_api")]
    pub use_host_postgres: bool,

    /// 设置 `--use-host-postgres` 时，指定要连接的 Postgres host。
    #[clap(long, default_value = "127.0.0.1")]
    pub host_postgres_host: String,

    /// 设置 `--use-host-postgres` 时，指定要连接的 Postgres port。
    #[clap(long, default_value_t = 5432)]
    pub host_postgres_port: u16,

    /// 设置 `--use-host-postgres` 时，指定连接密码。
    #[clap(long)]
    pub host_postgres_password: Option<String>,
}

impl PostgresArgs {
    pub fn get_postgres_port(&self, external: bool) -> u16 {
        match external {
            true => match self.use_host_postgres {
                true => self.host_postgres_port,
                false => self.postgres_port,
            },
            // 容器网络内部连接时使用默认 Postgres 端口，因为容器内固定监听 5432。
            false => POSTGRES_DEFAULT_PORT,
        }
    }

    /// 生成 Postgres 数据库连接串。
    ///
    /// `database` 指定时覆盖 `self.postgres_database`。`external` 为 true 时返回 host
    /// 侧连接串；为 false 时返回 localnet Docker network 中其它容器使用的连接串。
    pub fn get_connection_string(&self, database: Option<&str>, external: bool) -> String {
        let password = match self.use_host_postgres {
            true => match &self.host_postgres_password {
                Some(password) => format!(":{}", password),
                None => "".to_string(),
            },
            false => "".to_string(),
        };
        let port = self.get_postgres_port(external);
        let database = match database {
            Some(database) => database,
            None => &self.postgres_database,
        };
        let host = match self.use_host_postgres {
            true => &self.host_postgres_host,
            false => match external {
                true => "127.0.0.1",
                false => POSTGRES_CONTAINER_NAME,
            },
        };
        format!(
            "postgres://{}{}@{}:{}/{}",
            self.postgres_user, password, host, port, database,
        )
    }
}

#[derive(Clone, Debug)]
pub struct PostgresManager {
    args: PostgresArgs,
    test_dir: PathBuf,
    force_restart: bool,
    docker_network: String,
    docker_network_already_exists: bool,
}

impl PostgresManager {
    pub fn new(args: &RunLocalnet, test_dir: PathBuf) -> Result<Self> {
        if args.postgres_args.use_host_postgres
            && args.postgres_args.postgres_database == "postgres"
        {
            bail!("The postgres database cannot be named postgres if --use-host-postgres is set");
        }
        let (docker_network, docker_network_already_exists) = args.get_docker_network();
        Ok(Self {
            args: args.postgres_args.clone(),
            test_dir,
            force_restart: args.force_restart,
            docker_network: docker_network.to_string(),
            docker_network_already_exists,
        })
    }

    /// drop 并 recreate `self.args.postgres_database` 指定的数据库。
    ///
    /// 只有同时设置 `--force-restart` 和 `--use-host-postgres` 时才需要。为了能 drop
    /// 目标数据库，这里先连接到 `postgres` 数据库。
    async fn recreate_host_database(&self) -> Result<()> {
        info!("Dropping database {}", self.args.postgres_database);
        let connection_string = self.args.get_connection_string(Some("postgres"), true);

        // 连接到管理数据库。
        let mut connection = AsyncPgConnection::establish(&connection_string)
            .await
            .with_context(|| format!("Failed to connect to postgres at {}", connection_string))?;

        // 删除 localnet 将使用的数据库。
        diesel::sql_query(format!(
            "DROP DATABASE IF EXISTS {}",
            self.args.postgres_database
        ))
        .execute(&mut connection)
        .await?;
        info!("Dropped database {}", self.args.postgres_database);

        // 重新创建 localnet 将使用的数据库。
        diesel::sql_query(format!("CREATE DATABASE {}", self.args.postgres_database))
            .execute(&mut connection)
            .await?;
        info!("Created database {}", self.args.postgres_database);

        Ok(())
    }
}

#[async_trait]
impl ServiceManager for PostgresManager {
    fn get_name(&self) -> String {
        "Postgres".to_string()
    }

    async fn pre_run(&self) -> Result<()> {
        if self.args.use_host_postgres {
            if self.force_restart {
                // 使用 host Postgres 且 force restart 时，会 drop/recreate 目标数据库。
                self.recreate_host_database().await?;
            }
        } else {
            // 确认 Docker 可用。
            get_docker().await?;

            // 清理旧的 Postgres 容器，避免端口或名称冲突。
            delete_container(POSTGRES_CONTAINER_NAME).await?;

            // 提前拉取镜像，避免 `run_service` 阶段受启动超时影响。
            pull_docker_image(POSTGRES_IMAGE).await?;

            // 未指定已有 network 时，创建供容器互通的 Docker network。
            if !self.docker_network_already_exists {
                create_network(&self.docker_network).await?;
            }
        }

        Ok(())
    }

    fn get_health_checkers(&self) -> HashSet<HealthChecker> {
        hashset! {HealthChecker::Postgres(
            self.args.get_connection_string(None, true),
        )}
    }

    fn get_prerequisite_health_checkers(&self) -> HashSet<&HealthChecker> {
        hashset! {}
    }

    async fn run_service(self: Box<Self>) -> Result<()> {
        // 使用 host Postgres 时无需启动服务，只保持该 manager 存活。
        if self.args.use_host_postgres {
            return std::future::pending().await;
        }

        // 写入 README，告诉用户如何查看 Postgres 容器日志。
        setup_docker_logging(&self.test_dir, "postgres", POSTGRES_CONTAINER_NAME)?;

        let docker = get_docker().await?;

        // 从新链启动时删除旧 volume，清理已有 DB 数据。
        if self.force_restart {
            delete_volume(POSTGRES_VOLUME_NAME)
                .await
                .context("Failed to delete volume for postgres")?;
        }

        // 创建 Postgres 容器使用的 Docker volume。
        create_volume(POSTGRES_VOLUME_NAME)
            .await
            .context("Failed to create volume for postgres")?;

        let options = Some(CreateContainerOptions {
            name: POSTGRES_CONTAINER_NAME,
            ..Default::default()
        });

        let port = self.args.get_postgres_port(true).to_string();
        let exposed_ports = Some(hashmap! {POSTGRES_DEFAULT_PORT.to_string() => hashmap!{}});
        let host_config = Some(HostConfig {
            // 绑定到 pre_run 阶段创建的 network；这不影响容器通过 127.0.0.1 暴露到 host。
            // 参考：https://stackoverflow.com/a/77432636/3846032。
            network_mode: Some(self.docker_network.clone()),
            port_bindings: Some(hashmap! {
                POSTGRES_DEFAULT_PORT.to_string() => Some(vec![PortBinding {
                    host_ip: Some("127.0.0.1".to_string()),
                    host_port: Some(port),
                }]),
            }),
            // 将 Docker volume 挂载进容器；volume 性能更好，也更易通过 Docker API 管理。
            binds: Some(vec![format!(
                "{}:{}",
                POSTGRES_VOLUME_NAME, DATA_PATH_IN_CONTAINER,
            )]),
            ..Default::default()
        });

        let config = Config {
            image: Some(POSTGRES_IMAGE.to_string()),
            // 设为 false，避免 CLI 退出时容器因 tty 自动退出；需要时由 shutdown step 手动停止。
            tty: Some(false),
            exposed_ports,
            host_config,
            env: Some(vec![
                // localnet Postgres 使用 trust 模式，不要求密码。
                "POSTGRES_HOST_AUTH_METHOD=trust".to_string(),
                format!("POSTGRES_USER={}", self.args.postgres_user),
                format!("POSTGRES_DB={}", self.args.postgres_database),
                // 指定 Postgres 数据目录；该目录位于挂载的 Docker volume 内。
                format!("PGDATA={}", DATA_PATH_IN_CONTAINER),
            ]),
            cmd: Some(
                vec![
                    "postgres",
                    "-c",
                    // Postgres 14.11 默认值为 100；localnet 多个 processor 各有连接池，100 不够。
                    "max_connections=200",
                    "-c",
                    // Postgres 14.11 默认值为 128MB；这里随 max_connections 一起翻倍。
                    "shared_buffers=256MB",
                ]
                .into_iter()
                .map(|s| s.to_string())
                .collect(),
            ),
            ..Default::default()
        };

        info!("Starting postgres with this config: {:?}", config);

        let id = docker
            .create_container(options, config)
            .await
            .context("Failed to create postgres container")?
            .id;

        info!("Created container for postgres with this ID: {}", id);

        docker
            .start_container(&id, None::<StartContainerOptions<&str>>)
            .await
            .context("Failed to start postgres container")?;

        info!("Started postgres container {}", id);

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
            .context("Failed to wait on postgres container")?;

        warn!("Postgres container stopped: {:?}", wait.last());

        Ok(())
    }

    fn get_shutdown_steps(&self) -> Vec<Box<dyn ShutdownStep>> {
        if self.args.use_host_postgres {
            vec![]
        } else {
            // shutdown 只停止容器；数据在 Docker volume 中，后续 localnet 启动仍可复用。
            vec![Box::new(StopContainerShutdownStep::new(
                POSTGRES_CONTAINER_NAME,
            ))]
        }
    }
}
