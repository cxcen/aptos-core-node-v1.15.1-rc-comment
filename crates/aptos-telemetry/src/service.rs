// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    constants::*, core_metrics::create_core_metric_telemetry_event, metrics,
    network_metrics::create_network_metric_telemetry_event, sender::TelemetrySender,
    system_information::create_system_info_telemetry_event,
    telemetry_log_sender::TelemetryLogSender, utils::create_build_info_telemetry_event,
};
use aptos_config::config::NodeConfig;
use aptos_logger::{
    aptos_logger::RUST_LOG_TELEMETRY, prelude::*, telemetry_log_writer::TelemetryLog,
    LoggerFilterUpdater,
};
use aptos_telemetry_service::types::telemetry::{TelemetryDump, TelemetryEvent};
use aptos_types::chain_id::ChainId;
use futures::channel::mpsc::{self, Receiver};
use once_cell::sync::Lazy;
use rand::Rng;
use rand_core::OsRng;
use reqwest::Url;
use std::{
    collections::BTreeMap,
    env,
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{runtime::Runtime, task::JoinHandle, time};
use uuid::Uuid;

// telemetry event 中记录 Chain ID 的 key。
const CHAIN_ID_KEY: &str = "CHAIN_ID";
// telemetry event 中记录随机关联 token 的 key。
const TELEMETRY_TOKEN_KEY: &str = "TELEMETRY_TOKEN";
// 未知 metric 值的默认占位符。
const UNKNOWN_METRIC_VALUE: &str = "UNKNOWN";

const APTOS_NODE_CONFIG_EVENT_NAME: &str = "APTOS_NODE_CONFIG";

/// 节点本进程内用于关联 telemetry events 的随机 token。
///
/// 该 token 只做观测关联，不作为认证凭据。
/// TODO(joshlind): 后续应移除对 GA4 兼容路径的临时 token 依赖。
static TELEMETRY_TOKEN: Lazy<String> = Lazy::new(|| {
    let mut rng = OsRng;
    let token = rng.r#gen::<u32>();
    format!("TOKEN_{:?}", token)
});

/// 判断指定环境变量是否显式设置为 true。
///
/// true 值包括 "true"、"t"、"1"、"yes" 或 "y"，大小写不敏感；
/// 其他值和未设置都视为 false。
#[inline]
fn is_env_variable_true(env_variable: &str) -> bool {
    match env::var(env_variable) {
        Ok(value) => {
            matches!(
                value.to_lowercase().as_str(),
                "true" | "t" | "1" | "yes" | "y"
            )
        },
        Err(_) => false,
    }
}

/// 判断 telemetry 是否被环境变量禁用。
#[inline]
pub fn telemetry_is_disabled() -> bool {
    is_env_variable_true(ENV_APTOS_DISABLE_TELEMETRY)
}

/// 判断是否通过环境变量强制启用 telemetry。
#[inline]
fn force_enable_telemetry() -> bool {
    is_env_variable_true(ENV_APTOS_FORCE_ENABLE_TELEMETRY)
}

/// 判断是否启用 Prometheus push metrics。
#[inline]
fn enable_prometheus_push_metrics() -> bool {
    force_enable_telemetry()
        || !(telemetry_is_disabled()
            || is_env_variable_true(ENV_APTOS_DISABLE_TELEMETRY_PUSH_METRICS))
}

#[inline]
fn enable_prometheus_node_metrics() -> bool {
    !is_env_variable_true(ENV_APTOS_DISABLE_PROMETHEUS_NODE_METRICS)
}

/// 判断是否启用 telemetry push logs。
#[inline]
fn enable_push_logs() -> bool {
    force_enable_telemetry()
        || !(telemetry_is_disabled() || is_env_variable_true(ENV_APTOS_DISABLE_TELEMETRY_PUSH_LOGS))
}

/// 判断是否启用 telemetry push events。
#[inline]
fn enable_push_custom_events() -> bool {
    force_enable_telemetry()
        || !(telemetry_is_disabled()
            || is_env_variable_true(ENV_APTOS_DISABLE_TELEMETRY_PUSH_EVENTS))
}

#[inline]
fn enable_log_env_polling() -> bool {
    force_enable_telemetry()
        || !(telemetry_is_disabled() || is_env_variable_true(ENV_APTOS_DISABLE_LOG_ENV_POLLING))
}

/// 启动节点侧 telemetry service，并返回专用 runtime。
///
/// telemetry 被禁用时不会创建 runtime；已注册的 node resource metrics 只提供观测能力，
/// 不参与共识、执行或存储正确性。
pub fn start_telemetry_service(
    node_config: NodeConfig,
    chain_id: ChainId,
    build_info: BTreeMap<String, String>,
    remote_log_rx: Option<mpsc::Receiver<TelemetryLog>>,
    logger_filter_update_job: Option<LoggerFilterUpdater>,
) -> Option<Runtime> {
    if enable_prometheus_node_metrics() {
        aptos_node_resource_metrics::register_node_metrics_collector(Some(&build_info));
    }

    // telemetry 禁用时不启动后台发送任务。
    if telemetry_is_disabled() {
        warn!("Aptos telemetry is disabled!");
        return None;
    }

    // 创建专用 telemetry runtime，避免遥测发送阻塞节点主要 runtime。
    let telemetry_runtime = aptos_runtimes::spawn_named_runtime(
        "telemetry".into(),
        node_config.telemetry_service.num_threads,
    );
    telemetry_runtime.handle().spawn(spawn_telemetry_service(
        node_config,
        chain_id,
        build_info,
        remote_log_rx,
        logger_filter_update_job,
    ));

    Some(telemetry_runtime)
}

async fn spawn_telemetry_service(
    node_config: NodeConfig,
    chain_id: ChainId,
    build_info: BTreeMap<String, String>,
    remote_log_rx: Option<mpsc::Receiver<TelemetryLog>>,
    logger_filter_update_job: Option<LoggerFilterUpdater>,
) {
    let telemetry_svc_url = env::var(ENV_TELEMETRY_SERVICE_URL).unwrap_or_else(|_| {
        if chain_id == ChainId::mainnet() {
            MAINNET_TELEMETRY_SERVICE_URL.into()
        } else {
            TELEMETRY_SERVICE_URL.into()
        }
    });

    let base_url = Url::parse(&telemetry_svc_url).unwrap_or_else(|err| {
        warn!(
            "Unable to parse telemetry service URL {}. Make sure {} is unset or is set properly: {}. Defaulting to {}.",
            telemetry_svc_url,
            ENV_TELEMETRY_SERVICE_URL, err, TELEMETRY_SERVICE_URL
        );
            Url::parse(TELEMETRY_SERVICE_URL)
                .expect("unable to parse telemetry service default URL")
    });

    let telemetry_sender = TelemetrySender::new(base_url, chain_id, &node_config);

    if !force_enable_telemetry() && !telemetry_sender.check_chain_access(chain_id).await {
        warn!(
                "Aptos telemetry is not sent to the telemetry service because the service is not configured for chain ID {}",
                chain_id
            );
        // chain 尚未被 telemetry service 接受时，仅保留 GA4 custom event 兼容发送。
        // 这是逐步废弃 GA4 前的临时路径。
        let peer_id = fetch_peer_id(&node_config);
        let handle = tokio::spawn(custom_event_sender(
            None,
            peer_id,
            chain_id,
            node_config.clone(),
            build_info.clone(),
        ));
        info!("Telemetry service for GA4 started!");

        // 周期性检查 chain access，以便服务端稍后配置该 chain 后切换到 telemetry service。
        let mut interval = time::interval(Duration::from_secs(CHAIN_ACCESS_CHECK_FREQ_SECS));
        loop {
            interval.tick().await;
            if telemetry_sender.check_chain_access(chain_id).await {
                handle.abort();
                info!("Aptos telemetry service is now configured for Chain ID {}. Starting telemetry service...", chain_id);
                break;
            }
        }
    }

    try_spawn_log_sender(telemetry_sender.clone(), remote_log_rx);
    try_spawn_metrics_sender(telemetry_sender.clone());
    try_spawn_custom_event_sender(node_config, telemetry_sender.clone(), chain_id, build_info);
    try_spawn_log_env_poll_task(telemetry_sender);

    // logger filter update job 放在 telemetry runtime 内运行，避免占用节点主路径。
    if let Some(job) = logger_filter_update_job {
        tokio::spawn(job.run());
    }

    info!("Telemetry service started!");
}

fn try_spawn_log_env_poll_task(sender: TelemetrySender) {
    if enable_log_env_polling() {
        tokio::spawn(async move {
            // 记录启动时的 RUST_LOG_TELEMETRY，远端没有配置时恢复该值。
            let original_value = env::var(RUST_LOG_TELEMETRY).ok();
            let mut interval = time::interval(Duration::from_secs(LOG_ENV_POLL_FREQ_SECS));
            loop {
                interval.tick().await;
                if let Some(env) = sender.get_telemetry_log_env().await {
                    info!(
                        "Updating {} env variable: previous value: {:?}, new value: {}",
                        RUST_LOG_TELEMETRY,
                        env::var(RUST_LOG_TELEMETRY).ok(),
                        env
                    );
                    // TODO: 审计环境变量访问是否只发生在单线程安全上下文。
                    unsafe { env::set_var(RUST_LOG_TELEMETRY, env) }
                } else if let Some(ref value) = original_value {
                    // TODO: 审计环境变量访问是否只发生在单线程安全上下文。
                    unsafe { env::set_var(RUST_LOG_TELEMETRY, value) }
                } else {
                    // TODO: 审计环境变量访问是否只发生在单线程安全上下文。
                    unsafe { env::remove_var(RUST_LOG_TELEMETRY) }
                }
            }
        });
    }
}

fn try_spawn_custom_event_sender(
    node_config: NodeConfig,
    telemetry_sender: TelemetrySender,
    chain_id: ChainId,
    build_info: BTreeMap<String, String>,
) {
    if enable_push_custom_events() {
        // 启动 custom event 周期发送任务。
        let peer_id = fetch_peer_id(&node_config);
        tokio::spawn(custom_event_sender(
            Some(telemetry_sender),
            peer_id,
            chain_id,
            node_config,
            build_info,
        ));
    }
}

fn try_spawn_metrics_sender(telemetry_sender: TelemetrySender) {
    if enable_prometheus_push_metrics() {
        tokio::spawn(async move {
            // 周期性发送所有 Prometheus metrics，替代旧的 core/network metrics 单独采集路径。
            let mut interval =
                time::interval(Duration::from_secs(PROMETHEUS_PUSH_METRICS_FREQ_SECS));
            loop {
                interval.tick().await;
                telemetry_sender.try_push_prometheus_metrics().await;
            }
        });
    }
}

fn try_spawn_log_sender(
    telemetry_sender: TelemetrySender,
    remote_log_rx: Option<Receiver<TelemetryLog>>,
) {
    if enable_push_logs() {
        if let Some(rx) = remote_log_rx {
            let telemetry_log_sender = TelemetryLogSender::new(telemetry_sender);
            tokio::spawn(telemetry_log_sender.start(rx));
        }
    }
}

/// 从 node config 读取 peer id；缺失时返回 UNKNOWN。
fn fetch_peer_id(node_config: &NodeConfig) -> String {
    match node_config.get_peer_id() {
        Some(peer_id) => peer_id.to_string(),
        None => UNKNOWN_METRIC_VALUE.into(),
    }
}

async fn run_function_periodically<Fut>(interval_seconds: u64, function_to_run: impl Fn() -> Fut)
where
    Fut: Future<Output = ()>,
{
    let mut interval = time::interval(Duration::from_secs(interval_seconds));
    loop {
        interval.tick().await;
        function_to_run().await;
    }
}

/// 启动周期性 custom event 发送集合。
async fn custom_event_sender(
    telemetry_sender: Option<TelemetrySender>,
    peer_id: String,
    chain_id: ChainId,
    node_config: NodeConfig,
    build_info: BTreeMap<String, String>,
) {
    futures::future::join5(
        // 周期性发送 build information。
        run_function_periodically(NODE_BUILD_INFO_FREQ_SECS, || {
            send_build_information(
                peer_id.clone(),
                chain_id.to_string(),
                build_info.clone(),
                telemetry_sender.clone(),
            )
        }),
        // 周期性发送 system information。
        run_function_periodically(NODE_SYS_INFO_FREQ_SECS, || {
            send_system_information(
                peer_id.clone(),
                chain_id.to_string(),
                telemetry_sender.clone(),
            )
        }),
        // 周期性发送 node core metrics。
        run_function_periodically(NODE_CORE_METRICS_FREQ_SECS, || {
            send_node_core_metrics(
                peer_id.clone(),
                chain_id.to_string(),
                &node_config,
                telemetry_sender.clone(),
            )
        }),
        // 周期性发送 node network metrics。
        run_function_periodically(NODE_NETWORK_METRICS_FREQ_SECS, || {
            send_node_network_metrics(
                peer_id.clone(),
                chain_id.to_string(),
                telemetry_sender.clone(),
            )
        }),
        run_function_periodically(NODE_CONFIG_FREQ_SECS, || {
            send_node_config(
                peer_id.clone(),
                chain_id.to_string(),
                &node_config,
                telemetry_sender.clone(),
            )
        }),
    )
    .await;
}

/// 采集并发送 build information telemetry event。
async fn send_build_information(
    peer_id: String,
    chain_id: String,
    build_info: BTreeMap<String, String>,
    telemetry_sender: Option<TelemetrySender>,
) {
    let telemetry_event = create_build_info_telemetry_event(build_info).await;
    prepare_and_send_telemetry_event(peer_id, chain_id, telemetry_sender, telemetry_event).await;
}

/// 序列化并发送 node config telemetry event。
async fn send_node_config(
    peer_id: String,
    chain_id: String,
    node_config: &NodeConfig,
    telemetry_sender: Option<TelemetrySender>,
) {
    let node_config: BTreeMap<String, String> = serde_json::to_value(node_config)
        .map(|value| {
            value
                .as_object()
                .map(|obj| {
                    obj.into_iter()
                        .map(|(k, v)| (k.clone(), v.to_string()))
                        .collect::<BTreeMap<String, String>>()
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();

    let telemetry_event = TelemetryEvent {
        name: APTOS_NODE_CONFIG_EVENT_NAME.into(),
        params: node_config,
    };
    prepare_and_send_telemetry_event(peer_id, chain_id, telemetry_sender, telemetry_event).await;
}

/// 采集并发送 core node metrics telemetry event。
async fn send_node_core_metrics(
    peer_id: String,
    chain_id: String,
    node_config: &NodeConfig,
    telemetry_sender: Option<TelemetrySender>,
) {
    let telemetry_event = create_core_metric_telemetry_event(node_config).await;
    prepare_and_send_telemetry_event(peer_id, chain_id, telemetry_sender, telemetry_event).await;
}

/// 采集并发送 node network metrics telemetry event。
async fn send_node_network_metrics(
    peer_id: String,
    chain_id: String,
    telemetry_sender: Option<TelemetrySender>,
) {
    let telemetry_event = create_network_metric_telemetry_event().await;
    prepare_and_send_telemetry_event(peer_id, chain_id, telemetry_sender, telemetry_event).await;
}

/// 采集并发送 system information telemetry event。
async fn send_system_information(
    peer_id: String,
    chain_id: String,
    telemetry_sender: Option<TelemetrySender>,
) {
    let telemetry_event = create_system_info_telemetry_event().await;
    prepare_and_send_telemetry_event(peer_id, chain_id, telemetry_sender, telemetry_event).await;
}

/// 准备 telemetry event，并附加 chain id 与进程随机 token 后异步发送。
///
/// 返回 JoinHandle，调用方可选择等待；节点后台路径通常不等待单次发送完成。
pub(crate) async fn prepare_and_send_telemetry_event(
    peer_id: String,
    chain_id: String,
    telemetry_sender: Option<TelemetrySender>,
    telemetry_event: TelemetryEvent,
) -> JoinHandle<()> {
    // 添加 chain id 和随机 token，便于下游把同一节点进程的事件关联起来。
    let TelemetryEvent { name, mut params } = telemetry_event;
    params.insert(TELEMETRY_TOKEN_KEY.to_string(), TELEMETRY_TOKEN.clone());
    params.insert(CHAIN_ID_KEY.into(), chain_id);
    let telemetry_event = TelemetryEvent { name, params };

    // 根据是否有 TelemetrySender 选择发送目标。
    send_telemetry_event(peer_id, telemetry_sender, telemetry_event).await
}

/// 将 telemetry event 发往 telemetry service 或 GA4 兼容 endpoint。
async fn send_telemetry_event(
    peer_id: String,
    telemetry_sender: Option<TelemetrySender>,
    telemetry_event: TelemetryEvent,
) -> JoinHandle<()> {
    // 解析 Google Analytics 环境变量；仅 CLI/兼容路径使用。
    let api_secret =
        env::var(ENV_GA_API_SECRET).unwrap_or_else(|_| APTOS_GA_API_SECRET.to_string());
    let measurement_id =
        env::var(ENV_GA_MEASUREMENT_ID).unwrap_or_else(|_| APTOS_GA_MEASUREMENT_ID.to_string());

    // 创建 telemetry dump 并发出。
    let event_name = telemetry_event.name.clone();
    let timestamp_micros = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_micros().to_string(),
        Err(_) => UNKNOWN_METRIC_VALUE.into(),
    };
    let telemetry_dump = TelemetryDump {
        client_id: Uuid::new_v4().to_string(), // 每个请求生成一个随机 client id。
        user_id: peer_id,
        timestamp_micros,
        events: vec![telemetry_event],
    };
    if telemetry_sender.is_none() {
        // Aptos CLI 没有 telemetry_sender，仍走 GA4 兼容路径。
        spawn_event_sender_to_google_analytics(
            api_secret,
            measurement_id,
            event_name,
            telemetry_dump,
        )
    } else {
        // Aptos 节点通过 aptos-telemetry-service 接收端发送。
        spawn_event_sender_to_telemetry_service(event_name, telemetry_sender, telemetry_dump)
    }
}

/// spawn telemetry service 发送任务，避免阻塞调用方。
fn spawn_event_sender_to_telemetry_service(
    event_name: String,
    telemetry_sender: Option<TelemetrySender>,
    telemetry_dump: TelemetryDump,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        telemetry_sender
            .unwrap()
            .try_send_custom_metrics(event_name, telemetry_dump)
            .await;
    })
}

/// spawn GA4 兼容发送任务，避免阻塞 CLI 或后台采集调用方。
fn spawn_event_sender_to_google_analytics(
    api_secret: String,
    measurement_id: String,
    event_name: String,
    telemetry_dump: TelemetryDump,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // 创建一次性 request client。
        let client = reqwest::Client::new();

        // 发送请求并等待 GA4 响应。
        let send_result = client
            .post(format!(
                "{}?&measurement_id={}&api_secret={}",
                GA4_URL, measurement_id, api_secret
            ))
            .json::<TelemetryDump>(&telemetry_dump)
            .send()
            .await;

        // 非成功状态只记录失败指标，不影响调用方主流程。
        match send_result {
            Ok(response) => {
                let status_code = response.status();
                if status_code.is_success() {
                    debug!(
                        "Sent telemetry event {}, data: {:?}",
                        event_name, &telemetry_dump
                    );
                    metrics::increment_telemetry_successes(&event_name);
                } else {
                    debug!(
                        "Failed to send telemetry event! Status: {}, event: {}.",
                        response.status(),
                        event_name
                    );
                    debug!("Failed telemetry response: {:?}", response.text().await);
                    metrics::increment_telemetry_failures(&event_name);
                }
            },
            Err(error) => {
                debug!(
                    "Failed to send telemetry event: {}. Error: {:?}",
                    event_name, error
                );
                metrics::increment_telemetry_failures(&event_name);
            },
        }
    })
}
