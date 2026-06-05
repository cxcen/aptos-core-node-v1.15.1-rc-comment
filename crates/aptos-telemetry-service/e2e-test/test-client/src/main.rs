// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Telemetry Service 测试客户端
//!
//! 这个 CLI 用于端到端验证 telemetry service 的 custom contract endpoint。
//! 它会向指定服务实例发送日志、指标和自定义事件；所有请求只服务测试/排障，
//! 不参与生产采集管线的正确性决策。

use anyhow::{anyhow, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature},
    traits::{SigningKey, Uniform},
};
use aptos_telemetry_service::types::telemetry::{TelemetryDump, TelemetryEvent};
use aptos_types::{account_address::AccountAddress, chain_id::ChainId};
use clap::{Parser, Subcommand};
use flate2::{write::GzEncoder, Compression};
use reqwest::{header::CONTENT_ENCODING, Client};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use tracing::{debug, info, warn};

/// Telemetry Service 的端到端测试客户端入口参数。
#[derive(Parser, Debug)]
#[clap(name = "telemetry-test-client", version, about)]
struct Args {
    /// telemetry service 的基础 URL。
    #[clap(
        short,
        long,
        env = "TELEMETRY_SERVICE_URL",
        default_value = "http://localhost:8082"
    )]
    url: String,

    /// custom contract endpoint 使用的合约名。
    #[clap(
        short,
        long,
        env = "CONTRACT_NAME",
        default_value = "e2e_test_contract"
    )]
    contract_name: String,

    /// 用于签名认证请求的私钥十六进制串，不包含 `0x` 前缀。
    /// 未提供时生成随机测试密钥。
    #[clap(short, long, env = "PRIVATE_KEY_HEX")]
    private_key: Option<String>,

    /// 请求声明的链 ID。
    #[clap(long, env = "CHAIN_ID", default_value = "4")]
    chain_id: u8,

    #[clap(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 执行 challenge-response 认证并获取 JWT token。
    Auth,

    /// 向 telemetry service 发送 Prometheus 格式指标。
    Metrics {
        /// 包含 Prometheus 格式指标的文件路径。
        /// 未提供时发送内置样例指标。
        #[clap(short, long)]
        file: Option<PathBuf>,

        /// 未提供文件时使用的样例指标名。
        #[clap(long, default_value = "telemetry_e2e_test_metric")]
        metric_name: String,

        /// 未提供文件时使用的样例指标值。
        #[clap(long, default_value = "42")]
        metric_value: f64,
    },

    /// 向 telemetry service 发送 JSON 日志。
    Logs {
        /// 包含 JSON 日志的文件路径，内容为字符串数组。
        /// 未提供时发送内置样例日志。
        #[clap(short, long)]
        file: Option<PathBuf>,

        /// 未提供文件时使用的样例日志消息。
        #[clap(
            long,
            default_value = "E2E test log message from telemetry-test-client"
        )]
        message: String,

        /// 未提供文件时发送的样例日志数量。
        #[clap(long, default_value = "3")]
        count: usize,
    },

    /// 向 telemetry service 发送自定义事件。
    Events {
        /// 包含 JSON 事件的文件路径，格式为 `TelemetryDump`。
        /// 未提供时发送内置样例事件。
        #[clap(short, long)]
        file: Option<PathBuf>,

        /// 未提供文件时使用的样例事件名。
        #[clap(long, default_value = "TELEMETRY_E2E_TEST_EVENT")]
        event_name: String,
    },

    /// 执行完整测试流程：认证、指标、日志和自定义事件。
    All {
        /// 完整流程的执行轮数。
        #[clap(short, long, default_value = "1")]
        iterations: usize,

        /// 每轮之间的等待秒数。
        #[clap(short, long, default_value = "1")]
        delay: u64,
    },
}

/// custom contract 认证的 challenge 请求体。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChallengeRequest {
    pub address: AccountAddress,
    pub chain_id: ChainId,
}

/// 服务端返回的 challenge 与过期时间。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChallengeResponse {
    pub challenge: String,
    pub expires_at: u64,
}

/// custom contract 认证请求体，携带签名后的 challenge 和公钥。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CustomAuthRequest {
    pub address: AccountAddress,
    pub chain_id: ChainId,
    pub challenge: String,
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
}

/// 认证成功后返回的 JWT token。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CustomAuthResponse {
    pub token: String,
}

/// 封装 telemetry service 测试请求的客户端状态。
struct TelemetryTestClient {
    client: Client,
    base_url: String,
    contract_name: String,
    private_key: Ed25519PrivateKey,
    address: AccountAddress,
    chain_id: ChainId,
    token: Option<String>,
}

impl TelemetryTestClient {
    fn new(
        base_url: String,
        contract_name: String,
        private_key_hex: Option<String>,
        chain_id: u8,
    ) -> Result<Self> {
        // 使用 aptos-crypto 解析调用方传入的私钥，或生成随机测试私钥。
        let private_key = match private_key_hex {
            Some(hex_str) => {
                let hex_str = hex_str.strip_prefix("0x").unwrap_or(&hex_str);
                let bytes = hex::decode(hex_str)?;
                Ed25519PrivateKey::try_from(&bytes[..])
                    .map_err(|e| anyhow!("Invalid private key: {:?}", e))?
            },
            None => {
                info!("No private key provided, generating random key");
                let mut rng = rand::rngs::OsRng;
                Ed25519PrivateKey::generate(&mut rng)
            },
        };

        // 由公钥派生测试账户地址，服务端会用该地址校验签名归属。
        let public_key: Ed25519PublicKey = (&private_key).into();
        let address = aptos_types::account_address::from_public_key(&public_key);

        info!("Using address: {}", address);
        info!("Public key: {}", hex::encode(public_key.to_bytes()));

        Ok(Self {
            client: Client::new(),
            base_url,
            contract_name,
            private_key,
            address,
            chain_id: ChainId::new(chain_id),
            token: None,
        })
    }

    /// 构造 telemetry service 的 v1 API 路径。
    fn build_path(&self, path: &str) -> String {
        format!("{}/api/v1/{}", self.base_url, path)
    }

    /// 使用两步 challenge-response 流程认证，并获取 JWT token。
    async fn authenticate(&mut self) -> Result<String> {
        info!("Authenticating with telemetry service...");

        // 第一步：向服务端请求一次性 challenge。
        info!("Requesting challenge from server...");
        let challenge_request = ChallengeRequest {
            address: self.address,
            chain_id: self.chain_id,
        };

        let challenge_url = self.build_path(&format!(
            "custom-contract/{}/auth-challenge",
            self.contract_name
        ));
        let challenge_response = self
            .client
            .post(&challenge_url)
            .json(&challenge_request)
            .send()
            .await?;

        if !challenge_response.status().is_success() {
            let status = challenge_response.status();
            let body = challenge_response.text().await.unwrap_or_default();
            return Err(anyhow!(
                "Challenge request failed with status {}: {}",
                status,
                body
            ));
        }

        let challenge_resp: ChallengeResponse = challenge_response.json().await?;
        debug!(
            "Received challenge: {} (expires at {})",
            challenge_resp.challenge, challenge_resp.expires_at
        );

        // 第二步：用 aptos-crypto 对服务端签发的 challenge 签名。
        let signature: Ed25519Signature = self
            .private_key
            .sign_arbitrary_message(challenge_resp.challenge.as_bytes());

        // 第三步：携带签名后的 challenge 发起认证请求。
        let public_key: Ed25519PublicKey = (&self.private_key).into();
        let auth_request = CustomAuthRequest {
            address: self.address,
            chain_id: self.chain_id,
            challenge: challenge_resp.challenge,
            signature: signature.to_bytes().to_vec(),
            public_key: public_key.to_bytes().to_vec(),
        };

        debug!("Auth request: {:?}", auth_request);

        let auth_url = self.build_path(&format!("custom-contract/{}/auth", self.contract_name));
        let response = self
            .client
            .post(&auth_url)
            .json(&auth_request)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!("Auth failed with status {}: {}", status, body));
        }

        let auth_response: CustomAuthResponse = response.json().await?;
        self.token = Some(auth_response.token.clone());

        info!("Authentication successful!");
        debug!("JWT token: {}", auth_response.token);

        Ok(auth_response.token)
    }

    /// 确保后续请求拥有可用 token；首次调用会触发认证。
    async fn ensure_authenticated(&mut self) -> Result<String> {
        match &self.token {
            Some(token) => Ok(token.clone()),
            None => self.authenticate().await,
        }
    }

    /// 压缩并发送指标数据到 telemetry service。
    async fn send_metrics(&mut self, metrics: &str) -> Result<()> {
        let token = self.ensure_authenticated().await?;

        info!("Sending metrics ({} bytes)...", metrics.len());
        debug!("Metrics content:\n{}", metrics);

        // 指标入口要求 gzip payload，这里只压缩测试数据，不改变指标语义。
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(metrics.as_bytes())?;
        let compressed = encoder.finish()?;

        let url = self.build_path(&format!(
            "custom-contract/{}/ingest/metrics",
            self.contract_name
        ));
        let response = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .header(CONTENT_ENCODING, "gzip")
            .body(compressed)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!(
                "Metrics send failed with status {}: {}",
                status,
                body
            ));
        }

        info!("Metrics sent successfully!");
        Ok(())
    }

    /// 压缩并发送日志数据到 telemetry service。
    async fn send_logs(&mut self, logs: Vec<String>) -> Result<()> {
        let token = self.ensure_authenticated().await?;

        info!("Sending {} logs...", logs.len());
        debug!("Logs: {:?}", logs);

        // 日志入口接收 JSON 数组并使用 gzip 压缩传输。
        let json = serde_json::to_string(&logs)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(json.as_bytes())?;
        let compressed = encoder.finish()?;

        let url = self.build_path(&format!(
            "custom-contract/{}/ingest/logs",
            self.contract_name
        ));
        let response = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .header(CONTENT_ENCODING, "gzip")
            .body(compressed)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!("Logs send failed with status {}: {}", status, body));
        }

        info!("Logs sent successfully!");
        Ok(())
    }

    /// 发送自定义事件到 telemetry service。
    async fn send_events(&mut self, events: Vec<TelemetryEvent>) -> Result<()> {
        let token = self.ensure_authenticated().await?;

        info!("Sending {} custom events...", events.len());
        debug!("Events: {:?}", events);

        let telemetry_dump = TelemetryDump {
            client_id: format!("test-client-{}", self.address),
            user_id: self.address.to_string(),
            timestamp_micros: SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_micros()
                .to_string(),
            events,
        };

        let url = self.build_path(&format!(
            "custom-contract/{}/ingest/custom-event",
            self.contract_name
        ));
        let response = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .json(&telemetry_dump)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!(
                "Events send failed with status {}: {}",
                status,
                body
            ));
        }

        info!("Custom events sent successfully!");
        Ok(())
    }
}

/// 生成内置样例 Prometheus 指标。
fn generate_sample_metrics(name: &str, value: f64) -> String {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();

    format!(
        r#"# HELP {name} A test metric from telemetry-test-client
# TYPE {name} gauge
{name}{{source="test_client",environment="e2e_test"}} {value} {timestamp}
"#,
        name = name,
        value = value,
        timestamp = timestamp
    )
}

/// 生成内置样例日志。
fn generate_sample_logs(message: &str, count: usize) -> Vec<String> {
    (0..count)
        .map(|i| {
            serde_json::json!({
                "level": "INFO",
                "message": format!("{} [{}]", message, i),
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "source": "telemetry-test-client",
                "iteration": i
            })
            .to_string()
        })
        .collect()
}

/// 生成内置样例事件。
fn generate_sample_events(event_name: &str) -> Vec<TelemetryEvent> {
    let mut params = BTreeMap::new();
    params.insert("source".to_string(), "telemetry-test-client".to_string());
    params.insert("timestamp".to_string(), chrono::Utc::now().to_rfc3339());
    params.insert("test_key".to_string(), "test_value".to_string());

    vec![TelemetryEvent {
        name: event_name.to_string(),
        params,
    }]
}

#[tokio::main]
async fn main() -> Result<()> {
    // 初始化本测试客户端自身的日志输出。
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("telemetry_test_client=info".parse()?),
        )
        .init();

    let args = Args::parse();

    info!("Telemetry Test Client");
    info!("URL: {}", args.url);
    info!("Contract: {}", args.contract_name);
    info!("Chain ID: {}", args.chain_id);

    let mut client = TelemetryTestClient::new(
        args.url,
        args.contract_name,
        args.private_key,
        args.chain_id,
    )?;

    match args.command {
        Commands::Auth => {
            let token = client.authenticate().await?;
            println!("JWT Token: {}", token);
        },

        Commands::Metrics {
            file,
            metric_name,
            metric_value,
        } => {
            let metrics = match file {
                Some(path) => {
                    info!("Reading metrics from file: {:?}", path);
                    fs::read_to_string(path)?
                },
                None => {
                    info!("Generating sample metrics");
                    generate_sample_metrics(&metric_name, metric_value)
                },
            };
            client.send_metrics(&metrics).await?;
        },

        Commands::Logs {
            file,
            message,
            count,
        } => {
            let logs = match file {
                Some(path) => {
                    info!("Reading logs from file: {:?}", path);
                    serde_json::from_str(&fs::read_to_string(path)?)?
                },
                None => {
                    info!("Generating sample logs");
                    generate_sample_logs(&message, count)
                },
            };
            client.send_logs(logs).await?;
        },

        Commands::Events { file, event_name } => {
            let events = match file {
                Some(path) => {
                    info!("Reading events from file: {:?}", path);
                    let dump: TelemetryDump = serde_json::from_str(&fs::read_to_string(path)?)?;
                    dump.events
                },
                None => {
                    info!("Generating sample events");
                    generate_sample_events(&event_name)
                },
            };
            client.send_events(events).await?;
        },

        Commands::All { iterations, delay } => {
            for i in 0..iterations {
                info!("=== Iteration {}/{} ===", i + 1, iterations);

                // 首轮执行认证；后续轮次复用已有 token。
                if i == 0 {
                    client.authenticate().await?;
                }

                // 发送带 telemetry_e2e_test_ 前缀的测试指标。
                let metrics =
                    generate_sample_metrics("telemetry_e2e_test_iteration_metric", i as f64);
                if let Err(e) = client.send_metrics(&metrics).await {
                    warn!("Failed to send metrics: {}", e);
                }

                // 发送样例日志。
                let logs =
                    generate_sample_logs(&format!("telemetry_e2e_test iteration {} log", i), 2);
                if let Err(e) = client.send_logs(logs).await {
                    warn!("Failed to send logs: {}", e);
                }

                // 发送带 TELEMETRY_E2E_TEST_ 前缀的测试事件。
                let events =
                    generate_sample_events(&format!("TELEMETRY_E2E_TEST_EVENT_ITER_{}", i));
                if let Err(e) = client.send_events(events).await {
                    warn!("Failed to send events: {}", e);
                }

                if i < iterations - 1 {
                    info!("Waiting {} seconds before next iteration...", delay);
                    tokio::time::sleep(tokio::time::Duration::from_secs(delay)).await;
                }
            }
        },
    }

    info!("Done!");
    Ok(())
}
