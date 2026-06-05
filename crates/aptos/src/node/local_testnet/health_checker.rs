// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::indexer_api::confirm_metadata_applied;
use anyhow::{anyhow, Context, Result};
use aptos_indexer_processor_sdk::{
    aptos_indexer_transaction_stream::{transaction_stream::get_chain_id, TransactionStreamConfig},
    postgres::processor_metadata_schema::processor_metadata::processor_status,
};
use diesel::{ExpressionMethods, OptionalExtension, QueryDsl};
use diesel_async::{pg::AsyncPgConnection, AsyncConnection, RunQueryDsl};
use reqwest::Url;
use serde::Serialize;
use std::time::Duration;
use tokio::time::Instant;
use tracing::info;

const MAX_WAIT_S: u64 = 120;
const WAIT_INTERVAL_MS: u64 = 200;

/// localnet 各类 health check 的统一定义。
///
/// 当被检查服务的名称无法从 URL 或连接串看出时，枚举会额外携带服务名称。
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
pub enum HealthChecker {
    /// 检查 HTTP API 是否可访问；第二个参数是 HTTP 服务名称。
    Http(Url, String),
    /// 检查 Node API 是否 ready；这是带额外活性语义的 HTTP 检查。
    NodeApi(Url),
    /// 检查 data service GRPC stream 是否 ready。
    DataServiceGrpc(Url),
    /// 检查 Postgres 实例是否可连接。
    Postgres(String),
    /// 检查 processor 是否已成功处理交易。
    ///
    /// 第一个值是 Postgres 连接串，第二个值是 processor 名称。检查逻辑会读取
    /// processor_status 表，确认 last_success_version 存在且大于 0。
    Processor(String, String),
    /// 检查 indexer API metadata 是否已应用；该检查只用于 ready server。
    IndexerApiMetadata(Url),
}

impl HealthChecker {
    pub async fn check(&self) -> Result<()> {
        match self {
            HealthChecker::Http(url, _) => {
                reqwest::get(Url::clone(url))
                    .await
                    .with_context(|| format!("Failed to GET {}", url))?;
                Ok(())
            },
            HealthChecker::NodeApi(url) => {
                aptos_rest_client::Client::new(Url::clone(url))
                    .get_index()
                    .await?;
                Ok(())
            },
            HealthChecker::DataServiceGrpc(url) => {
                let backoff = backoff::ExponentialBackoff {
                    max_elapsed_time: Some(Duration::from_secs(5)),
                    ..Default::default()
                };
                backoff::future::retry(backoff, || async {
                    let transaction_stream_config = TransactionStreamConfig {
                        indexer_grpc_data_service_address: url.clone(),
                        auth_token: Some("notused".to_string()),
                        starting_version: Some(0),
                        request_ending_version: None,
                        request_name_header: "notused".to_string(),
                        additional_headers: Default::default(),
                        indexer_grpc_http2_ping_interval_secs: Default::default(),
                        indexer_grpc_http2_ping_timeout_secs: 60,
                        indexer_grpc_response_item_timeout_secs: 60,
                        reconnection_config: Default::default(),
                        transaction_filter: None,
                        backup_endpoints: Default::default(),
                    };
                    get_chain_id(transaction_stream_config)
                        .await
                        .context("Failed to get chain id")?;
                    Ok(())
                })
                .await
                .context("Failed to get a response from gRPC")?;
                Ok(())
            },
            HealthChecker::Postgres(connection_string) => {
                AsyncPgConnection::establish(connection_string)
                    .await
                    .context("Failed to connect to postgres to check DB liveness")?;
                Ok(())
            },
            HealthChecker::Processor(connection_string, processor_name) => {
                let mut connection = AsyncPgConnection::establish(connection_string)
                    .await
                    .context("Failed to connect to postgres to check processor status")?;
                let result = processor_status::table
                    .select((processor_status::last_success_version,))
                    .filter(processor_status::processor.eq(processor_name))
                    .first::<(i64,)>(&mut connection)
                    .await
                    .optional()
                    .context("Failed to look up processor status")?;
                match result {
                    Some(result) => {
                        // result.0 是 last_success_version。
                        if result.0 > 0 {
                            info!(
                                "Processor {} started processing successfully (currently at version {})",
                                processor_name, result.0
                            );
                            Ok(())
                        } else {
                            Err(anyhow!(
                                "Processor {} found in DB but last_success_version is zero",
                                processor_name
                            ))
                        }
                    },
                    None => Err(anyhow!(
                        "Processor {} has not processed any transactions",
                        processor_name
                    )),
                }
            },
            HealthChecker::IndexerApiMetadata(url) => {
                confirm_metadata_applied(url.clone()).await?;
                Ok(())
            },
        }
    }

    /// 最多等待 MAX_WAIT_S 秒，直到服务启动完成。
    pub async fn wait(
        &self,
        // 正在等待当前服务启动的下游服务名称（如果有）。
        waiting_service: Option<&str>,
    ) -> Result<()> {
        let prefix = self.to_string();
        wait_for_startup(|| self.check(), match waiting_service {
            Some(waiting_service) => {
                format!(
                    "{} at {} did not start up before {}",
                    prefix,
                    self.address_str(),
                    waiting_service,
                )
            },
            None => format!("{} at {} did not start up", prefix, self.address_str()),
        })
        .await
    }

    /// 返回用于展示的地址；可能时应是该 HealthChecker 正在检查的服务 endpoint。
    pub fn address_str(&self) -> &str {
        match self {
            HealthChecker::Http(url, _) => url.as_str(),
            HealthChecker::NodeApi(url) => url.as_str(),
            HealthChecker::DataServiceGrpc(url) => url.as_str(),
            HealthChecker::Postgres(url) => url.as_str(),
            HealthChecker::Processor(_, processor_name) => processor_name.as_str(),
            HealthChecker::IndexerApiMetadata(url) => url.as_str(),
        }
    }

    /// 根据端口创建指向 127.0.0.1 的 HealthChecker::Http。
    pub fn http_checker_from_port(port: u16, name: String) -> Self {
        Self::Http(
            Url::parse(&format!("http://127.0.0.1:{}", port,)).unwrap(),
            name,
        )
    }
}

impl std::fmt::Display for HealthChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HealthChecker::Http(_, name) => write!(f, "{}", name),
            HealthChecker::NodeApi(_) => write!(f, "Node API"),
            HealthChecker::DataServiceGrpc(_) => write!(f, "Transaction stream"),
            HealthChecker::Postgres(_) => write!(f, "Postgres"),
            HealthChecker::Processor(_, processor_name) => write!(f, "{}", processor_name),
            HealthChecker::IndexerApiMetadata(_) => write!(f, "Indexer API with metadata applied"),
        }
    }
}

async fn wait_for_startup<F, Fut>(check_fn: F, error_message: String) -> Result<()>
where
    F: Fn() -> Fut,
    Fut: futures::Future<Output = Result<()>>,
{
    let max_wait = Duration::from_secs(MAX_WAIT_S);
    let wait_interval = Duration::from_millis(WAIT_INTERVAL_MS);

    let start = Instant::now();
    let mut started_successfully = false;

    let mut last_error_message = None;
    while start.elapsed() < max_wait {
        match check_fn().await {
            Ok(_) => {
                started_successfully = true;
                break;
            },
            Err(err) => {
                last_error_message = Some(format!("{:#}", err));
            },
        }
        tokio::time::sleep(wait_interval).await
    }

    if !started_successfully {
        let error_message = match last_error_message {
            Some(last_error_message) => format!("{}: {}", error_message, last_error_message),
            None => error_message,
        };
        return Err(anyhow!(error_message));
    }

    Ok(())
}
