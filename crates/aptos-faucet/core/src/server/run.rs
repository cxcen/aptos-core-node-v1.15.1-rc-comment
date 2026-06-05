// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::server_args::ServerConfig;
use crate::{
    bypasser::{Bypasser, BypasserConfig},
    checkers::{CaptchaManager, Checker, CheckerConfig, CheckerTrait},
    endpoints::{
        build_openapi_service, convert_error, mint, BasicApi, CaptchaApi, FundApi,
        FundApiComponents,
    },
    funder::{
        ApiConnectionConfig, AssetConfig, FunderConfig, MintAssetConfig, MintFunderConfig,
        TransactionSubmissionConfig, DEFAULT_ASSET_NAME,
    },
    middleware::middleware_log,
};
use anyhow::{anyhow, Context, Result};
use aptos_config::keys::ConfigKey;
use aptos_faucet_metrics_server::{run_metrics_server, MetricsServerConfig};
use aptos_logger::info;
use aptos_sdk::{
    crypto::ed25519::Ed25519PrivateKey,
    types::{
        account_address::AccountAddress, account_config::aptos_test_root_address, chain_id::ChainId,
    },
};
use clap::Parser;
use futures::{channel::oneshot::Sender as OneShotSender, lock::Mutex};
use poem::{http::Method, listener::TcpAcceptor, middleware::Cors, EndpointExt, Route, Server};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap, fs::File, io::BufReader, path::PathBuf, pin::Pin, str::FromStr, sync::Arc,
};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HandlerConfig {
    /// 是否返回对调用方有帮助的错误细节。
    pub use_helpful_errors: bool,

    /// Checker 返回拒绝原因后是否立即返回。设为 true 可减少后续 checker
    /// 工作量；设为 false 会继续执行所有 checker，以便一次性返回更多拒绝原因。
    pub return_rejections_early: bool,

    /// 当前 tap 实例允许同时处理的最大请求数，用于保护 Funder，并通过 `/`
    /// 健康检查向负载均衡暴露过载状态。
    pub max_concurrent_requests: Option<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunConfig {
    /// API server 配置。
    pub server_config: ServerConfig,

    /// metrics server 配置。
    metrics_server_config: MetricsServerConfig,

    /// 启用的 Bypasser 配置，启动期按顺序构造。
    bypasser_configs: Vec<BypasserConfig>,

    /// 启用的 Checker 配置，启动期构造后按 `cost()` 排序。
    checker_configs: Vec<CheckerConfig>,

    /// Funder 配置，决定 Fake/Mint/Transfer 注资路径。
    funder_config: FunderConfig,

    /// handler 级别通用配置。
    handler_config: HandlerConfig,
}

impl RunConfig {
    pub async fn run(self) -> Result<()> {
        self.run_impl(None).await
    }

    pub async fn run_and_report_port(self, port_tx: OneShotSender<u16>) -> Result<()> {
        self.run_impl(Some(port_tx)).await
    }

    async fn run_impl(self, port_tx: Option<OneShotSender<u16>>) -> Result<()> {
        info!("Running with config: {:#?}", self);

        // 设置是否返回有用错误；若测试或其他路径已设置，则沿用已有值。
        #[cfg(not(test))]
        let _ = crate::endpoints::USE_HELPFUL_ERRORS.set(self.handler_config.use_helpful_errors);

        let concurrent_requests_semaphore = self
            .handler_config
            .max_concurrent_requests
            .map(|v| Arc::new(Semaphore::new(v)));

        // 构造 Funder；这是之后真实注资或健康检查会调用的组件。
        let funder = self
            .funder_config
            .build()
            .await
            .context("Failed to build Funder")?;

        // 构造通用 API，包括 OpenAPI 页面和 `/` 健康检查。
        let basic_api = BasicApi {
            concurrent_requests_semaphore: concurrent_requests_semaphore.clone(),
            funder: funder.clone(),
        };

        // 创建 TapCaptchaChecker 与 captcha endpoint 共享的内存状态。
        let captcha_manager = Arc::new(Mutex::new(CaptchaManager::new()));

        // 构造 Bypasser。请求期会先尝试这些短路规则。
        let mut bypassers: Vec<Bypasser> = Vec::new();
        for bypasser_config in &self.bypasser_configs {
            let bypasser = bypasser_config.clone().build().with_context(|| {
                format!("Failed to build Bypasser with args: {:?}", bypasser_config)
            })?;
            bypassers.push(bypasser);
        }

        // 创建 Checker 周期任务管理器。
        let mut join_set = JoinSet::new();

        // 构造 Checker，并允许它们注册启动后的周期任务。
        let mut checkers: Vec<Checker> = Vec::new();
        for checker_config in &self.checker_configs {
            let checker = checker_config
                .clone()
                .build(captcha_manager.clone())
                .await
                .with_context(|| {
                    format!("Failed to build Checker with args: {:?}", checker_config)
                })?;
            checker.spawn_periodic_tasks(&mut join_set);
            checkers.push(checker);
        }

        // 按成本从低到高排序 Checker，轻量拒绝条件优先执行。
        checkers.sort_by_key(|a| a.cost());

        // 将 Bypasser、Checker 和 Funder 组合成 `/fund` 请求处理组件。
        let fund_api_components = Arc::new(FundApiComponents {
            bypassers,
            checkers,
            funder,
            return_rejections_early: self.handler_config.return_rejections_early,
            concurrent_requests_semaphore,
        });

        let fund_api = FundApi {
            components: fund_api_components.clone(),
        };

        // 仅当配置包含 TapCaptchaChecker 时启用 captcha API。
        let mut tap_captcha_api_enabled = false;
        for checker in &self.checker_configs {
            if let CheckerConfig::TapCaptcha(_) = checker {
                tap_captcha_api_enabled = true;
                break;
            }
        }
        let captcha_api = CaptchaApi {
            enabled: tap_captcha_api_enabled,
            captcha_manager,
        };

        let api_service = build_openapi_service(basic_api, captcha_api, fund_api);
        let spec_json = api_service.spec_endpoint();
        let spec_yaml = api_service.spec_endpoint_yaml();

        let cors = Cors::new()
            // 为了让浏览器发送 cookie（负载均衡 sticky routing 依赖它），需要允许 credentials：
            // https://stackoverflow.com/a/24689738/3846032
            .allow_credentials(true)
            .allow_methods(vec![Method::GET, Method::POST]);

        // 收集不应自行结束的后台任务。
        let mut main_futures: Vec<Pin<Box<dyn futures::Future<Output = Result<()>> + Send>>> =
            Vec::new();

        // metrics server 独立运行，异常退出应终止整体服务。
        if !self.metrics_server_config.disable {
            main_futures.push(Box::pin(async move {
                run_metrics_server(self.metrics_server_config.clone())
                    .await
                    .context("Metrics server ended unexpectedly")
            }));
        }

        let listener = TcpListener::bind((
            self.server_config.listen_address.clone(),
            self.server_config.listen_port,
        ))
        .await?;
        let port = listener.local_addr()?.port();

        if let Some(tx) = port_tx {
            tx.send(port).map_err(|_| anyhow!("failed to send port"))?;
        }

        // API server 挂载 OpenAPI 服务、legacy `/mint`、spec 输出和中间件。
        let api_server_future = Server::new_with_acceptor(TcpAcceptor::from_tokio(listener)?).run(
            Route::new()
                .nest(
                    &self.server_config.api_path_base,
                    Route::new()
                        .nest("", api_service)
                        .catch_all_error(convert_error),
                )
                .at("/spec.json", spec_json)
                .at("/spec.yaml", spec_yaml)
                .at("/mint", poem::post(mint.data(fund_api_components)))
                .with(cors)
                .around(middleware_log),
        );

        main_futures.push(Box::pin(async move {
            api_server_future
                .await
                .context("API server ended unexpectedly")
        }));

        // 监听 Checker 周期任务；任一任务返回都视为服务异常。
        if !join_set.is_empty() {
            main_futures.push(Box::pin(async move {
                join_set.join_next().await.unwrap().unwrap()
            }));
        }

        // 等待任一长期任务结束；正常服务运行时这些 future 都不应结束。
        futures::future::select_all(main_futures)
            .await
            .0
            .context("One of the futures that were not meant to end ended unexpectedly")
    }

    /// 类似 `run`，但为集成测试覆盖监听端口并关闭 metrics server。
    #[cfg(feature = "integration-tests")]
    pub async fn run_test(mut self, port: u16) -> Result<()> {
        self.server_config.listen_port = port;
        self.metrics_server_config.disable = true;
        self.run().await
    }

    /// 为 Aptos CLI 启动的本地节点构造 faucet 配置。该路径默认使用
    /// MintFunder，不配置 Bypasser/Checker，适合 local testnet。
    pub fn build_for_cli(
        api_url: Url,
        listen_address: String,
        listen_port: u16,
        funder_key: FunderKeyEnum,
        do_not_delegate: bool,
        chain_id: Option<ChainId>,
    ) -> Self {
        let (key_file_path, _key) = match funder_key {
            FunderKeyEnum::KeyFile(key_file_path) => (key_file_path, None),
            FunderKeyEnum::Key(key) => (PathBuf::from_str("/dummy").unwrap(), Some(key)),
        };
        Self {
            server_config: ServerConfig {
                listen_address,
                listen_port,
                api_path_base: "".to_string(),
            },
            metrics_server_config: MetricsServerConfig {
                disable: true,
                listen_address: "0.0.0.0".to_string(),
                listen_port: 1,
            },
            bypasser_configs: vec![],
            checker_configs: vec![],
            funder_config: FunderConfig::MintFunder(MintFunderConfig {
                api_connection_config: ApiConnectionConfig::new(
                    api_url,
                    None,
                    None,
                    chain_id.unwrap_or_else(ChainId::test),
                ),
                transaction_submission_config: TransactionSubmissionConfig::new(
                    30,      // gas_unit_price_ttl_secs
                    None,    // gas_unit_price_override
                    500_000, // max_gas_amount
                    30,      // transaction_expiration_secs
                    35,      // wait_for_outstanding_txns_secs
                    false,   // wait_for_transactions
                ),
                assets: HashMap::from([(
                    DEFAULT_ASSET_NAME.to_string(),
                    MintAssetConfig::new(
                        AssetConfig::new(_key, key_file_path),
                        Some(aptos_test_root_address()),
                        do_not_delegate,
                    ),
                )]),
                default_asset: MintFunderConfig::get_default_asset_name(),
                amount_to_fund: 100_000_000_000,
            }),
            handler_config: HandlerConfig {
                use_helpful_errors: true,
                return_rejections_early: false,
                max_concurrent_requests: None,
            },
        }
    }
}

// 用枚举区分 funder key 的来源，避免调用方把 key 文件路径和内存 key 混用。
pub enum FunderKeyEnum {
    KeyFile(PathBuf),
    Key(ConfigKey<Ed25519PrivateKey>),
}

#[derive(Clone, Debug, Parser)]
pub struct Run {
    #[clap(short, long, value_parser)]
    config_path: PathBuf,
}

impl Run {
    pub async fn run(&self) -> Result<()> {
        let run_config = self.get_run_config()?;
        run_config.run().await
    }

    pub fn get_run_config(&self) -> Result<RunConfig> {
        let file = File::open(&self.config_path).with_context(|| {
            format!(
                "Failed to load config at {}",
                self.config_path.to_string_lossy()
            )
        })?;
        let reader = BufReader::new(file);
        let run_config: RunConfig = serde_yaml::from_reader(reader).with_context(|| {
            format!(
                "Failed to parse config at {}",
                self.config_path.to_string_lossy()
            )
        })?;
        Ok(run_config)
    }
}

/// `run-simple` 命令的参数集合，用 CLI 参数快速启动简化版 faucet；可配置项
/// 少于完整 YAML。
#[derive(Clone, Debug, Parser)]
pub struct RunSimple {
    #[clap(flatten)]
    api_connection_config: ApiConnectionConfig,

    /// API server 监听地址。
    #[clap(long, default_value = "0.0.0.0")]
    pub listen_address: String,

    /// API server 监听端口。
    #[clap(long, default_value_t = 8081)]
    pub listen_port: u16,

    /// APT asset 私钥文件路径。
    #[clap(long, default_value = "/tmp/mint.key")]
    pub key_file_path: PathBuf,

    /// mint 账户地址（可选）。
    #[clap(long)]
    pub mint_account_address: Option<AccountAddress>,

    /// 是否跳过 mint capability 委托。
    #[clap(long)]
    pub do_not_delegate: bool,
}

impl RunSimple {
    pub async fn run_simple(&self) -> Result<()> {
        // 根据 CLI 参数构造 AssetConfig，用于读取私钥。
        let asset_config = AssetConfig::new(None, self.key_file_path.clone());

        let key = asset_config
            .get_key()
            .context("Failed to load private key")?;

        let run_config = RunConfig::build_for_cli(
            self.api_connection_config.node_url.clone(),
            self.listen_address.clone(),
            self.listen_port,
            FunderKeyEnum::Key(ConfigKey::new(key)),
            self.do_not_delegate,
            Some(self.api_connection_config.chain_id),
        );
        run_config.run().await
    }
}

// 这些不是普通单元测试，而是依赖 local testnet、Redis 等外部组件的集成测试，
// 因此通过 feature gate 隐藏。
#[cfg(feature = "integration-tests")]
mod test {
    use super::*;
    use crate::{
        endpoints::{
            AptosTapError, AptosTapErrorCode, FundRequest, FundResponse, RejectionReasonCode,
        },
        helpers::get_current_time_secs,
    };
    use anyhow::{bail, Result};
    use aptos_sdk::{
        crypto::{ed25519::Ed25519PrivateKey, HashValue, PrivateKey, Uniform},
        types::{account_address::AccountAddress, transaction::authenticator::AuthenticationKey},
    };
    use once_cell::sync::OnceCell;
    use poem_openapi::types::{ParseFromJSON, ToJSON};
    use rand::{
        rngs::{OsRng, StdRng},
        Rng, SeedableRng,
    };
    use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, REFERER};
    use std::{collections::HashSet, io::Write, str::FromStr, time::Duration};
    use tokio::task::JoinHandle;

    // 确保测试初始化逻辑只运行一次。
    static INIT: std::sync::Once = std::sync::Once::new();

    // 避免部分测试在关键区间并发运行，例如同时启动 server。
    static MUTEX: OnceCell<Mutex<()>> = OnceCell::new();

    fn init() {
        INIT.call_once(|| {
            crate::endpoints::USE_HELPFUL_ERRORS
                .set(true)
                .expect("OnceCell somehow already set");
            MUTEX
                .set(Mutex::new(()))
                .expect("OnceCell somehow already set");
        });
    }

    fn get_root_endpoint(port: u16) -> String {
        format!("http://127.0.0.1:{}", port)
    }

    fn get_fund_endpoint(port: u16) -> String {
        format!("{}/fund", get_root_endpoint(port))
    }

    async fn start_server(config_content: &'static str) -> Result<(u16, JoinHandle<Result<()>>)> {
        // 加载测试配置。
        let run_config: RunConfig =
            serde_yaml::from_str(config_content).context("Failed to parse config content")?;

        // 启动测试 server。
        let runtime_handle = tokio::runtime::Handle::current();
        let port = aptos_config::utils::get_available_port();
        let join_handle = runtime_handle.spawn(async move { run_config.run_test(port).await });

        // 等待 server 完成启动。
        let startup_timeout_secs = 30;
        for i in 0..startup_timeout_secs {
            match reqwest::get(get_root_endpoint(port)).await {
                Ok(_) => break,
                Err(e) => {
                    if i == startup_timeout_secs - 1 {
                        let msg = if join_handle.is_finished() {
                            format!("Server failed on startup: {:#?}", join_handle.await)
                        } else {
                            "Server was still starting up".to_string()
                        };
                        bail!(
                            "Server didn't come up within given timeout: {:#?} {}",
                            e,
                            msg
                        );
                    }
                },
            }
            if join_handle.is_finished() {
                bail!(
                    "Server returned error while starting up: {:#?}",
                    join_handle.await
                );
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        Ok((port, join_handle))
    }

    fn make_list_file(filename: &str, items: &[&str]) -> Result<()> {
        let mut file = File::create(filename)?;
        for item in items {
            writeln!(file, "{}", item)?;
        }
        Ok(())
    }

    fn make_auth_tokens_file(auth_tokens: &[&str]) -> Result<()> {
        make_list_file("/tmp/auth_tokens.txt", auth_tokens)
    }

    fn make_ip_allowlist(ip_ranges: &[&str]) -> Result<()> {
        make_list_file("/tmp/ip_allowlist.txt", ip_ranges)
    }

    fn make_ip_blocklist(ip_ranges: &[&str]) -> Result<()> {
        make_list_file("/tmp/ip_blocklist.txt", ip_ranges)
    }

    fn make_referer_blocklist_file(referers: &[&str]) -> Result<()> {
        make_list_file("/tmp/referer_blocklist.txt", referers)
    }

    fn get_fund_request(amount: Option<u64>) -> FundRequest {
        FundRequest {
            amount,
            address: Some(AccountAddress::random().to_string()),
            ..Default::default()
        }
    }

    async fn unwrap_reqwest_result(
        result: Result<reqwest::Response, reqwest::Error>,
    ) -> Result<reqwest::Response> {
        let result = result?;
        if result.status() != reqwest::StatusCode::OK {
            bail!(
                "Request failed with status code: {} {}",
                result.status(),
                result.text().await?
            );
        }
        Ok(result)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_bypassers() -> Result<()> {
        init();
        make_auth_tokens_file(&["test_token"])?;
        make_ip_allowlist(&[])?;
        let config_content = include_str!("../../../configs/testing_bypassers.yaml");
        let (port, _handle) = start_server(config_content).await?;

        // 缺少 magic header 的请求本应失败；这里因为携带 bypass list 中的
        // auth token，应当短路成功。
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(get_fund_request(Some(10)).to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer test_token")
                .send()
                .await,
        )
        .await?;

        // 不携带 auth token 时，请求应按 checker 规则失败。
        assert!(unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(get_fund_request(Some(10)).to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .send()
                .await
        )
        .await
        .is_err());

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_checkers() -> Result<()> {
        init();
        make_ip_blocklist(&[])?;
        make_auth_tokens_file(&["test_token"])?;
        make_referer_blocklist_file(&["https://mysite.com"])?;
        let config_content = include_str!("../../../configs/testing_checkers.yaml");
        let (port, _handle) = start_server(config_content).await?;

        // 普通请求应因 checker 拒绝而失败。
        let response = reqwest::Client::new()
            .post(get_fund_endpoint(port))
            .body(get_fund_request(Some(10)).to_json_string())
            .header(CONTENT_TYPE, "application/json")
            .send()
            .await?;
        let aptos_error = AptosTapError::parse_from_json_string(&response.text().await?)
            .expect("Failed to read response as AptosError");
        assert!(!aptos_error.rejection_reasons.is_empty());

        // 满足所有 checker 条件的请求应成功。
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(get_fund_request(Some(10)).to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer test_token")
                .header("what_wallet_my_guy", "the_wallet_that_rocks")
                .send()
                .await,
        )
        .await?;

        // magic header 和 auth token checker 应同时生效。
        let response = reqwest::Client::new()
            .post(get_fund_endpoint(port))
            .body(get_fund_request(Some(10)).to_json_string())
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, "Bearer wrong_token")
            .header("what_wallet_my_guy", "some_other_wallet")
            .send()
            .await?;
        let aptos_error = AptosTapError::parse_from_json_string(&response.text().await?)
            .expect("Failed to read response as AptosError");
        let rejection_reason_codes: HashSet<RejectionReasonCode> = aptos_error
            .rejection_reasons
            .into_iter()
            .map(|r| r.get_code())
            .collect();
        assert!(rejection_reason_codes.contains(&RejectionReasonCode::MagicHeaderIncorrect));
        assert!(rejection_reason_codes.contains(&RejectionReasonCode::AuthTokenInvalid));

        // Referer blocklist checker 应生效。
        let response = reqwest::Client::new()
            .post(get_fund_endpoint(port))
            .body(get_fund_request(Some(10)).to_json_string())
            .header(CONTENT_TYPE, "application/json")
            .header(REFERER, "https://mysite.com")
            .send()
            .await?;
        let aptos_error = AptosTapError::parse_from_json_string(&response.text().await?)
            .expect("Failed to read response as AptosError");
        let rejection_reason_codes: HashSet<RejectionReasonCode> = aptos_error
            .rejection_reasons
            .into_iter()
            .map(|r| r.get_code())
            .collect();
        assert!(rejection_reason_codes.contains(&RejectionReasonCode::RefererBlocklisted));

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_redis_ratelimiter() -> Result<()> {
        // 确认 localnet 可用。
        let aptos_node_api_client = aptos_sdk::rest_client::Client::new(
            reqwest::Url::from_str("http://127.0.0.1:8080").unwrap(),
        );
        aptos_node_api_client
            .get_index_bcs()
            .await
            .context("Localnet API couldn't be reached at port 8080, have you started one?")?;

        init();
        let config_content = include_str!("../../../configs/testing_redis.yaml");
        let (port, _handle) = start_server(config_content).await?;

        // 前 3 个请求应在限流额度内成功。
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(get_fund_request(Some(10)).to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer test_token")
                .header("what_wallet_my_guy", "the_wallet_that_rocks")
                .send()
                .await,
        )
        .await?;
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(get_fund_request(Some(10)).to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer test_token")
                .header("what_wallet_my_guy", "the_wallet_that_rocks")
                .send()
                .await,
        )
        .await?;
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(get_fund_request(Some(10)).to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer test_token")
                .header("what_wallet_my_guy", "the_wallet_that_rocks")
                .send()
                .await,
        )
        .await?;

        // 第 4 个请求应超过限流额度，返回 429，并在响应体中包含正确拒绝原因。
        let response = reqwest::Client::new()
            .post(get_fund_endpoint(port))
            .body(get_fund_request(Some(10)).to_json_string())
            .header(CONTENT_TYPE, "application/json")
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        let aptos_error = AptosTapError::parse_from_json_string(&response.text().await?)
            .expect("Failed to read response as AptosError");
        let rejection_reason_codes: HashSet<RejectionReasonCode> = aptos_error
            .rejection_reasons
            .into_iter()
            .map(|r| r.get_code())
            .collect();
        assert!(rejection_reason_codes.contains(&RejectionReasonCode::UsageLimitExhausted));

        Ok(())
    }

    // 当前没有使用 TransferFunder 的需求，因此暂时跳过该集成测试。
    #[ignore]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_transfer_health() -> Result<()> {
        // 创建本地账户，并把私钥写入该测试配置期望的路径。
        let private_key = Ed25519PrivateKey::generate(&mut StdRng::from_seed(OsRng.r#gen()));
        let serialized_keys = aptos_sdk::bcs::to_bytes(&private_key)?;
        let mut key_file = std::fs::File::create("/tmp/transfer_funder_devnet.key")?;
        key_file.write_all(&serialized_keys)?;

        // 使用 devnet 生产 faucet 在链上创建该账户，并按配置的最低余额精确注资。
        let account_address =
            AuthenticationKey::ed25519(&private_key.public_key()).account_address();
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post("https://faucet.devnet.aptoslabs.com/fund")
                .body(
                    FundRequest {
                        amount: Some(10_000_000),
                        address: Some(account_address.to_string()),
                        ..Default::default()
                    }
                    .to_json_string(),
                )
                .header(CONTENT_TYPE, "application/json")
                .send()
                .await,
        )
        .await?;

        // 等待几秒，给 fullnode 同步状态的时间。
        tokio::time::sleep(Duration::from_secs(5)).await;

        // 使用刚创建的账户启动测试 server。
        init();
        let config_content = include_str!("../../../configs/testing_transfer_funder.yaml");
        let (port, _handle) = start_server(config_content).await?;

        // `/` 健康检查应返回 healthy。
        unwrap_reqwest_result(
            reqwest::Client::new()
                .get(get_root_endpoint(port))
                .send()
                .await,
        )
        .await?;

        // 向本测试启动的 tap 发请求（不是生产 faucet），并确认成功。
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(get_fund_request(None).to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .send()
                .await,
        )
        .await?;

        // 等待几秒，给 fullnode 同步状态的时间。
        tokio::time::sleep(Duration::from_secs(5)).await;

        // 此时再次检查健康端点；账户余额低于最低值，应返回 unhealthy。
        let response = reqwest::Client::new()
            .get(get_root_endpoint(port))
            .send()
            .await;
        assert_eq!(
            response.unwrap().status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        );

        // 余额不足后额外注资请求应失败。
        let response = reqwest::Client::new()
            .post(get_fund_endpoint(port))
            .body(get_fund_request(Some(10)).to_json_string())
            .header(CONTENT_TYPE, "application/json")
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let aptos_error = AptosTapError::parse_from_json_string(&response.text().await?)
            .expect("Failed to read response as AptosError");
        assert_eq!(
            aptos_error.error_code,
            AptosTapErrorCode::FunderAccountProblem
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_mint_funder() -> Result<()> {
        // 确认 localnet 可用。
        let aptos_node_api_client = aptos_sdk::rest_client::Client::new(
            reqwest::Url::from_str("http://127.0.0.1:8080").unwrap(),
        );
        aptos_node_api_client
            .get_index_bcs()
            .await
            .context("Localnet API couldn't be reached at port 8080, have you started one?")?;

        init();
        let (port, _handle) = {
            // 该测试和 test_mint_funder_wait_for_txns 使用同一 mint key，避免
            // 两个 server 同时启动。
            let _guard = MUTEX.get().unwrap().lock().await;
            let config_content = include_str!("../../../configs/testing_mint_funder_local.yaml");
            start_server(config_content).await?
        };

        // 请求给新账户注资。
        let fund_request = get_fund_request(Some(10));
        let response = unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(fund_request.to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .send()
                .await,
        )
        .await?;
        let fund_response = FundResponse::parse_from_json_string(&response.text().await?)
            .expect("Failed to read response as FundResponse");

        // 等待交易执行。
        let response = aptos_node_api_client
            .wait_for_transaction_by_hash(
                HashValue::from_str(&fund_response.txn_hashes[0])?,
                get_current_time_secs() + 30,
                None,
                None,
            )
            .await
            .context("Failed to wait for transaction")?;

        // 确认交易成功。
        assert!(
            response.inner().success(),
            "Transaction failed: {:#?}",
            response
        );

        // 账户应已存在，并具有预期余额。
        let response = aptos_node_api_client
            .view_apt_account_balance(
                AccountAddress::from_str(&fund_request.address.unwrap()).unwrap(),
            )
            .await?;

        assert_eq!(response.into_inner(), 10);

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_mint_funder_wait_for_txns() -> Result<()> {
        // 确认 localnet 可用。
        let aptos_node_api_client = aptos_sdk::rest_client::Client::new(
            reqwest::Url::from_str("http://127.0.0.1:8080").unwrap(),
        );
        aptos_node_api_client
            .get_index_bcs()
            .await
            .context("Localnet API couldn't be reached at port 8080, have you started one?")?;

        init();
        let (port, _handle) = {
            // 该测试和 test_mint_funder 使用同一 mint key，避免两个 server 同时启动。
            let _guard = MUTEX.get().unwrap().lock().await;
            let config_content =
                include_str!("../../../configs/testing_mint_funder_local_wait_for_txns.yaml");
            start_server(config_content).await?
        };

        // 请求给新账户注资。
        let fund_request = get_fund_request(Some(10));
        let response = unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(fund_request.to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .send()
                .await,
        )
        .await?;
        let fund_response = FundResponse::parse_from_json_string(&response.text().await?)
            .expect("Failed to read response as FundResponse");

        // tap 请求结束后，交易应已经执行完成。
        let response = aptos_node_api_client
            .get_transaction_by_hash(HashValue::from_str(&fund_response.txn_hashes[0])?)
            .await
            .context("Failed to get transaction, it should be on-chain now")?;

        // 确认交易成功。
        assert!(
            response.inner().success(),
            "Transaction failed: {:#?}",
            response
        );

        // 账户应已存在，并具有预期余额。
        let response = aptos_node_api_client
            .view_apt_account_balance(
                AccountAddress::from_str(&fund_request.address.unwrap()).unwrap(),
            )
            .await?;

        assert_eq!(response.into_inner(), 10);

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_maximum_amount_with_bypass() -> Result<()> {
        make_auth_tokens_file(&["test_token"])?;

        // 确认 localnet 可用。
        let aptos_node_api_client = aptos_sdk::rest_client::Client::new(
            reqwest::Url::from_str("http://127.0.0.1:8080").unwrap(),
        );
        aptos_node_api_client
            .get_index_bcs()
            .await
            .context("Localnet API couldn't be reached at port 8080, have you started one?")?;

        init();
        let (port, _handle) = {
            // 该测试和 test_mint_funder_* 使用同一 mint key，避免多个 server 同时启动。
            let _guard = MUTEX.get().unwrap().lock().await;
            let config_content =
                include_str!("../../../configs/testing_mint_funder_local_wait_for_txns.yaml");
            start_server(config_content).await?
        };

        // 请求数量超过 maximum_amount。由于携带 auth token 命中 bypasser，
        // 请求会跳过 checker，并改受 maximum_amount_with_bypass 约束。
        let fund_request = get_fund_request(Some(1000));
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(fund_request.to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer test_token")
                .send()
                .await,
        )
        .await?;

        // 确认账户收到请求的完整 1000 OCTA。
        let response = aptos_node_api_client
            .view_apt_account_balance(
                AccountAddress::from_str(&fund_request.address.unwrap()).unwrap(),
            )
            .await?;

        assert_eq!(response.into_inner(), 1000);

        // 这次不携带 auth token。请求数量仍超过 maximum_amount，faucet 应只
        // 给出 maximum_amount，而不是请求的完整数量。
        let fund_request = get_fund_request(Some(1000));
        reqwest::Client::new()
            .post(get_fund_endpoint(port))
            .body(fund_request.to_json_string())
            .header(CONTENT_TYPE, "application/json")
            .send()
            .await?;

        // 确认账户只收到 100 OCTA（maximum_amount），而不是 1000。
        let response = aptos_node_api_client
            .view_apt_account_balance(
                AccountAddress::from_str(&fund_request.address.unwrap()).unwrap(),
            )
            .await?;

        assert_eq!(response.into_inner(), 100);

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_asset_disabled() -> Result<()> {
        make_auth_tokens_file(&["test_token"])?;

        let aptos_node_api_client = aptos_sdk::rest_client::Client::new(
            reqwest::Url::from_str("http://127.0.0.1:8080").unwrap(),
        );
        aptos_node_api_client
            .get_index_bcs()
            .await
            .context("Localnet API couldn't be reached at port 8080, have you started one?")?;

        init();
        let (port, _handle) = {
            let _guard = MUTEX.get().unwrap().lock().await;
            let config_content =
                include_str!("../../../configs/testing_mint_funder_local_asset_disabled.yaml");
            start_server(config_content).await?
        };

        // 普通请求没有 bypass，且 maximum_amount 为 0，应以 AssetDisabled 拒绝。
        let fund_request = get_fund_request(Some(10));
        let response = reqwest::Client::new()
            .post(get_fund_endpoint(port))
            .body(fund_request.to_json_string())
            .header(CONTENT_TYPE, "application/json")
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::GONE);
        let aptos_error = AptosTapError::parse_from_json_string(&response.text().await?)
            .expect("Failed to read response as AptosError");
        assert_eq!(aptos_error.error_code, AptosTapErrorCode::AssetDisabled);
        assert!(
            aptos_error.message.contains("disabled"),
            "Expected 'disabled' in error message, got: {}",
            aptos_error.message
        );

        // bypass 请求使用非零 maximum_amount_with_bypass（10000），应成功。
        let fund_request = get_fund_request(Some(10));
        unwrap_reqwest_result(
            reqwest::Client::new()
                .post(get_fund_endpoint(port))
                .body(fund_request.to_json_string())
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer test_token")
                .send()
                .await,
        )
        .await?;

        // 确认 bypass 请求的账户实际收到资金。
        let response = aptos_node_api_client
            .view_apt_account_balance(
                AccountAddress::from_str(&fund_request.address.unwrap()).unwrap(),
            )
            .await?;
        assert_eq!(response.into_inner(), 10);

        Ok(())
    }
}
