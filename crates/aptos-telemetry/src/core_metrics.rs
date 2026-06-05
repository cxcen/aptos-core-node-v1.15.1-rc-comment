// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{utils, utils::sum_all_histogram_counts};
use aptos_config::config::NodeConfig;
use aptos_state_sync_driver::metrics::StorageSynchronizerOperations;
use aptos_telemetry_service::types::telemetry::TelemetryEvent;
use prometheus::core::Collector;
use std::collections::BTreeMap;

/// core metrics telemetry event name。
const APTOS_NODE_CORE_METRICS: &str = "APTOS_NODE_CORE_METRICS";

/// core metrics 字段 key。
const CONSENSUS_LAST_COMMITTED_ROUND: &str = "consensus_last_committed_round";
const CONSENSUS_PROPOSALS_COUNT: &str = "consensus_proposals_count";
const CONSENSUS_TIMEOUT_COUNT: &str = "consensus_timeout_count";
const MEMPOOL_CORE_MEMPOOL_INDEX_SIZE: &str = "mempool_core_mempool_index_size";
const REST_RESPONSE_COUNT: &str = "rest_response_count";
const ROLE_TYPE: &str = "role_type";
const STATE_SYNC_BOOTSTRAP_MODE: &str = "state_sync_bootstrap_mode";
const STATE_SYNC_CODE_VERSION: &str = "state_sync_code_version";
const STATE_SYNC_CONTINUOUS_SYNC_MODE: &str = "state_sync_continuous_sync_mode";
const STATE_SYNC_SYNCED_VERSION: &str = "state_sync_synced_version";
const STATE_SYNC_SYNCED_EPOCH: &str = "state_sync_synced_epoch";
const STORAGE_LEDGER_VERSION: &str = "storage_ledger_version";
const STORAGE_MIN_READABLE_LEDGER_VERSION: &str = "storage_min_readable_ledger_version";
const STORAGE_MIN_READABLE_STATE_MERKLE_VERSION: &str = "storage_min_readable_state_merkle_version";
const STORAGE_MIN_READABLE_STATE_KV_VERSION: &str = "storage_min_readable_state_kv_version";
const TELEMETRY_FAILURE_COUNT: &str = "telemetry_failure_count";
const TELEMETRY_SUCCESS_COUNT: &str = "telemetry_success_count";

/// 创建 core metrics telemetry event。
pub(crate) async fn create_core_metric_telemetry_event(node_config: &NodeConfig) -> TelemetryEvent {
    // 收集 core metrics；这里只读取 Prometheus counters/gauges，不改变节点状态。
    let core_metrics = get_core_metrics(node_config);

    // 创建并返回 telemetry event。
    TelemetryEvent {
        name: APTOS_NODE_CORE_METRICS.into(),
        params: core_metrics,
    }
}

/// 暴露节点 core metrics 的快照。
pub fn get_core_metrics(node_config: &NodeConfig) -> BTreeMap<String, String> {
    let mut core_metrics: BTreeMap<String, String> = BTreeMap::new();
    collect_core_metrics(&mut core_metrics, node_config);
    core_metrics
}

/// 收集各组件 core metrics 并追加到给定 map。
fn collect_core_metrics(core_metrics: &mut BTreeMap<String, String>, node_config: &NodeConfig) {
    // 按组件读取当前 metrics 快照。
    collect_consensus_metrics(core_metrics);
    collect_mempool_metrics(core_metrics);
    collect_rest_metrics(core_metrics);
    collect_state_sync_metrics(core_metrics, node_config);
    collect_storage_metrics(core_metrics);
    collect_telemetry_metrics(core_metrics);

    // 记录节点 role，用于下游聚合区分 validator/fullnode。
    let node_role_type = node_config.base.role;
    core_metrics.insert(ROLE_TYPE.into(), node_role_type.as_str().into());
}

/// 收集 consensus 观测指标并追加到 map。
fn collect_consensus_metrics(core_metrics: &mut BTreeMap<String, String>) {
    core_metrics.insert(
        CONSENSUS_PROPOSALS_COUNT.into(),
        aptos_consensus::counters::PROPOSALS_COUNT.get().to_string(),
    );
    core_metrics.insert(
        CONSENSUS_LAST_COMMITTED_ROUND.into(),
        aptos_consensus::counters::LAST_COMMITTED_ROUND
            .get()
            .to_string(),
    );
    core_metrics.insert(
        CONSENSUS_TIMEOUT_COUNT.into(),
        aptos_consensus::counters::TIMEOUT_COUNT.get().to_string(),
    );
    // TODO(joshlind): 增加 block tracing 和 back pressure 观测项。
}

/// 收集 mempool 观测指标并追加到 map。
fn collect_mempool_metrics(core_metrics: &mut BTreeMap<String, String>) {
    core_metrics.insert(
        MEMPOOL_CORE_MEMPOOL_INDEX_SIZE.into(),
        aptos_mempool::counters::CORE_MEMPOOL_INDEX_SIZE
            .with_label_values(&["system_ttl"])
            .get()
            .to_string(),
    );
}

/// 收集 REST API 观测指标并追加到 map。
fn collect_rest_metrics(core_metrics: &mut BTreeMap<String, String>) {
    let rest_response_metrics = aptos_api::metrics::RESPONSE_STATUS.collect();
    let rest_response_count = sum_all_histogram_counts(&rest_response_metrics);
    core_metrics.insert(REST_RESPONSE_COUNT.into(), rest_response_count.to_string());
}

/// 收集 state sync 观测指标并追加到 map。
fn collect_state_sync_metrics(
    core_metrics: &mut BTreeMap<String, String>,
    node_config: &NodeConfig,
) {
    let state_sync_driver_config = node_config.state_sync.state_sync_driver;

    // 记录 state sync code version；该值用于下游区分旧/新同步实现。
    core_metrics.insert(STATE_SYNC_CODE_VERSION.into(), "2".into());

    core_metrics.insert(
        STATE_SYNC_SYNCED_EPOCH.into(),
        aptos_state_sync_driver::metrics::STORAGE_SYNCHRONIZER_OPERATIONS
            .with_label_values(&[StorageSynchronizerOperations::SyncedEpoch.get_label()])
            .get()
            .to_string(),
    );
    core_metrics.insert(
        STATE_SYNC_SYNCED_VERSION.into(),
        aptos_state_sync_driver::metrics::STORAGE_SYNCHRONIZER_OPERATIONS
            .with_label_values(&[StorageSynchronizerOperations::Synced.get_label()])
            .get()
            .to_string(),
    );
    core_metrics.insert(
        STATE_SYNC_BOOTSTRAP_MODE.into(),
        state_sync_driver_config
            .bootstrapping_mode
            .to_label()
            .into(),
    );
    core_metrics.insert(
        STATE_SYNC_CONTINUOUS_SYNC_MODE.into(),
        state_sync_driver_config
            .continuous_syncing_mode
            .to_label()
            .into(),
    );
}

/// 收集 storage 观测指标并追加到 map。
fn collect_storage_metrics(core_metrics: &mut BTreeMap<String, String>) {
    core_metrics.insert(
        STORAGE_LEDGER_VERSION.into(),
        aptos_db::metrics::LEDGER_VERSION.get().to_string(),
    );
    core_metrics.insert(
        STORAGE_MIN_READABLE_LEDGER_VERSION.into(),
        aptos_db::metrics::PRUNER_VERSIONS
            .with_label_values(&["ledger_pruner", "min_readable"])
            .get()
            .to_string(),
    );
    core_metrics.insert(
        STORAGE_MIN_READABLE_STATE_MERKLE_VERSION.into(),
        aptos_db::metrics::PRUNER_VERSIONS
            .with_label_values(&["state_merkle_pruner", "min_readable"])
            .get()
            .to_string(),
    );
    core_metrics.insert(
        STORAGE_MIN_READABLE_STATE_KV_VERSION.into(),
        aptos_db::metrics::PRUNER_VERSIONS
            .with_label_values(&["state_kv_pruner", "min_readable"])
            .get()
            .to_string(),
    );
    // TODO(joshlind): 增加 storage latency 观测项。
}

/// 收集 telemetry 自身发送成功/失败指标并追加到 map。
fn collect_telemetry_metrics(core_metrics: &mut BTreeMap<String, String>) {
    let telemetry_failure_metrics = crate::metrics::APTOS_TELEMETRY_FAILURE.collect();
    let telemetry_failure_count = utils::sum_all_gauges(&telemetry_failure_metrics);
    core_metrics.insert(
        TELEMETRY_FAILURE_COUNT.into(),
        telemetry_failure_count.to_string(),
    );

    let telemetry_success_metrics = crate::metrics::APTOS_TELEMETRY_SUCCESS.collect();
    let telemetry_success_count = utils::sum_all_gauges(&telemetry_success_metrics);
    core_metrics.insert(
        TELEMETRY_SUCCESS_COUNT.into(),
        telemetry_success_count.to_string(),
    );
}
