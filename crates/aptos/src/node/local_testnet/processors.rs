// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{health_checker::HealthChecker, traits::ServiceManager, RunLocalnet};
use anyhow::{bail, Context, Result};
use aptos_indexer_processor_sdk::{
    aptos_indexer_transaction_stream::TransactionStreamConfig,
    postgres::utils::database::run_pending_migrations, server_framework::RunnableConfig,
};
pub use aptos_localnet::processors::get_processor_config;
use async_trait::async_trait;
use clap::Parser;
use diesel::Connection;
use diesel_async::{async_connection_wrapper::AsyncConnectionWrapper, pg::AsyncPgConnection};
use maplit::hashset;
use processor::{
    config::{
        db_config::{DbConfig, PostgresConfig},
        indexer_processor_config::IndexerProcessorConfig,
        processor_config::ProcessorName,
        processor_mode::{BootStrapConfig, ProcessorMode},
    },
    MIGRATIONS,
};
use reqwest::Url;
use std::collections::HashSet;
use tokio::sync::OnceCell;
use tracing::info;

static RUN_MIGRATIONS_ONCE: OnceCell<bool> = OnceCell::const_new();

/// 解析 localnet processors 相关命令行参数。
#[derive(Debug, Parser)]
pub struct ProcessorArgs {
    /// 设置 `--with-indexer-api` 时要运行的 processors 列表。
    ///
    /// 部分 processors（例如 ANS）不支持 localnet；若指定这些 processors，会立即报错。
    #[clap(
        long,
        value_enum,
        default_values_t = vec![
            ProcessorName::AccountRestorationProcessor,
            ProcessorName::AccountTransactionsProcessor,
            ProcessorName::DefaultProcessor,
            ProcessorName::FungibleAssetProcessor,
            ProcessorName::ObjectsProcessor,
            ProcessorName::StakeProcessor,
            ProcessorName::TokenV2Processor,
            ProcessorName::UserTransactionProcessor,
        ],
        requires = "with_indexer_api"
    )]
    processors: Vec<ProcessorName>,
}

#[derive(Debug)]
pub struct ProcessorManager {
    config: IndexerProcessorConfig,
    prerequisite_health_checkers: HashSet<HealthChecker>,
}

impl ProcessorManager {
    fn new(
        processor_name: &ProcessorName,
        prerequisite_health_checkers: HashSet<HealthChecker>,
        data_service_url: Url,
        postgres_connection_string: String,
    ) -> Result<Self> {
        let processor_config = get_processor_config(processor_name)?;
        let config = IndexerProcessorConfig {
            processor_config,
            transaction_stream_config: TransactionStreamConfig {
                indexer_grpc_data_service_address: data_service_url,
                auth_token: Some("notused".to_string()),
                starting_version: Some(0),
                request_ending_version: None,
                request_name_header: "notused".to_string(),
                additional_headers: Default::default(),
                indexer_grpc_http2_ping_interval_secs: Default::default(),
                indexer_grpc_http2_ping_timeout_secs: 60,
                indexer_grpc_response_item_timeout_secs: 60,
                reconnection_config: Default::default(),
                transaction_filter: Default::default(),
                backup_endpoints: Default::default(),
            },
            db_config: DbConfig::PostgresConfig(PostgresConfig {
                connection_string: postgres_connection_string,
                db_pool_size: 8,
            }),
            processor_mode: ProcessorMode::Default(BootStrapConfig {
                initial_starting_version: 0,
            }),
        };
        let manager = Self {
            config,
            prerequisite_health_checkers,
        };
        Ok(manager)
    }

    /// 为每个 processor 创建一个 ProcessorManager。
    pub fn many_new(
        args: &RunLocalnet,
        prerequisite_health_checkers: HashSet<HealthChecker>,
        data_service_url: Url,
        postgres_connection_string: String,
    ) -> Result<Vec<Self>> {
        if args.processor_args.processors.is_empty() {
            bail!("Must specify at least one processor to run");
        }
        let mut managers = Vec::new();
        for processor_name in &args.processor_args.processors {
            managers.push(Self::new(
                processor_name,
                prerequisite_health_checkers.clone(),
                data_service_url.clone(),
                postgres_connection_string.clone(),
            )?);
        }
        Ok(managers)
    }

    /// 为 processors 创建运行所需的数据库表。
    async fn run_migrations(&self) -> Result<()> {
        let connection_string = match &self.config.db_config {
            DbConfig::PostgresConfig(postgres_config) => postgres_config.connection_string.clone(),
            DbConfig::ParquetConfig(_) => {
                bail!("Parquet is not supported in the localnet");
            },
        };

        tokio::task::spawn_blocking(move || {
            // 该 wrapper 允许把 async connection 当作普通 diesel connection 使用。
            // 参考：https://docs.rs/diesel-async/latest/diesel_async/async_connection_wrapper/type.AsyncConnectionWrapper.html
            let mut conn: AsyncConnectionWrapper<AsyncPgConnection> =
                AsyncConnectionWrapper::establish(&connection_string).with_context(|| {
                    format!("Failed to connect to postgres at {}", connection_string)
                })?;
            run_pending_migrations(&mut conn, MIGRATIONS);
            anyhow::Ok(())
        })
        .await??;
        Ok(())
    }
}

#[async_trait]
impl ServiceManager for ProcessorManager {
    fn get_name(&self) -> String {
        format!("processor_{}", self.config.processor_config.name())
    }

    fn get_health_checkers(&self) -> HashSet<HealthChecker> {
        let connection_string = match &self.config.db_config {
            DbConfig::PostgresConfig(postgres_config) => postgres_config.connection_string.clone(),
            DbConfig::ParquetConfig(_) => {
                panic!("Parquet is not supported in the localnet");
            },
        };
        hashset! {HealthChecker::Processor(
            connection_string,
            self.config.processor_config.name().to_string(),
        ) }
    }

    fn get_prerequisite_health_checkers(&self) -> HashSet<&HealthChecker> {
        self.prerequisite_health_checkers.iter().collect()
    }

    async fn run_service(self: Box<Self>) -> Result<()> {
        // 默认情况下，processor 启动时（具体在 Worker.run 中）会运行 pending migrations。
        // 多个 processors 同时启动时可能发生迁移冲突，例如：
        //
        // https://stackoverflow.com/q/54351783/3846032
        //
        // 为避免冲突，CLI 在此处先自行运行 migrations。OnceCell 确保迁移只运行一次；
        // 所有 ProcessorManager 到达这里时，只有一个会执行，其余等待。这样比依赖外部协调更可靠。
        RUN_MIGRATIONS_ONCE
            .get_or_init(|| async {
                info!("Running DB migrations for the indexer processors");
                self.run_migrations()
                    .await
                    .expect("Failed to run DB migrations");
                info!("Ran DB migrations for the indexer processors");
                true
            })
            .await;

        // 运行 processor；它会从节点 data service 读取交易并写入 Postgres。
        self.config.run().await
    }
}
