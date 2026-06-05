// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! custom contract 鉴权使用的 allowlist cache。
//!
//! 模块采用类似 validator_cache 的后台刷新模式：单个 Tokio 任务周期性为所有已配置
//! contract 拉取链上 allowlist，前台鉴权只做本地读锁查询。刷新失败不会清空旧数据，
//! 调用方需要通过 staleness metric 监控缓存是否过旧。

use crate::{
    custom_contract_auth::{fetch_addresses_via_resource, fetch_addresses_via_view_function},
    debug, error,
    metrics::{
        AllowlistCacheOp, ALLOWLIST_CACHE_ENTRIES, ALLOWLIST_CACHE_LAST_UPDATE_TIMESTAMP,
        ALLOWLIST_CACHE_OPERATIONS, ALLOWLIST_CACHE_SIZE, ALLOWLIST_CACHE_UPDATE_FAILED_COUNT,
        ALLOWLIST_CACHE_UPDATE_SUCCESS_COUNT,
    },
    CustomContractConfig, OnChainAuthMethod,
};
use aptos_infallible::RwLock;
use aptos_types::{account_address::AccountAddress, chain_id::ChainId};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time;

/// 缓存在内存中的单个 allowlist 快照。
#[derive(Clone, Debug)]
struct CachedAllowlist {
    addresses: HashSet<AccountAddress>,
}

impl CachedAllowlist {
    fn new(addresses: HashSet<AccountAddress>) -> Self {
        Self { addresses }
    }

    fn contains(&self, address: &AccountAddress) -> bool {
        self.addresses.contains(address)
    }
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
struct CacheKey {
    contract_name: String,
    chain_id: ChainId,
}

/// AllowlistCacheUpdater 后台维护的本地 allowlist cache。
#[derive(Clone, Default)]
pub struct AllowlistCache {
    cache: Arc<RwLock<HashMap<CacheKey, CachedAllowlist>>>,
}

impl AllowlistCache {
    pub fn new() -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// 查询 address 是否存在于缓存 allowlist 中。
    ///
    /// `Some(true)` 表示命中 allowlist，`Some(false)` 表示该 contract/chain 已有缓存但
    /// address 不在其中，`None` 表示没有缓存条目，通常应由鉴权层按不可验证处理。
    pub fn check_address(
        &self,
        contract_name: &str,
        chain_id: &ChainId,
        address: &AccountAddress,
    ) -> Option<bool> {
        let key = CacheKey {
            contract_name: contract_name.to_string(),
            chain_id: *chain_id,
        };

        let chain_id_str = chain_id.to_string();
        let cache = self.cache.read();
        if let Some(cached) = cache.get(&key) {
            let is_allowed = cached.contains(address);
            ALLOWLIST_CACHE_OPERATIONS
                .with_label_values(&[contract_name, &chain_id_str, AllowlistCacheOp::Hit.as_str()])
                .inc();
            Some(is_allowed)
        } else {
            ALLOWLIST_CACHE_OPERATIONS
                .with_label_values(&[
                    contract_name,
                    &chain_id_str,
                    AllowlistCacheOp::Miss.as_str(),
                ])
                .inc();
            None
        }
    }

    /// 用新的 allowlist 快照覆盖缓存；只应由 AllowlistCacheUpdater 调用。
    pub fn update(&self, contract_name: &str, chain_id: &ChainId, addresses: Vec<AccountAddress>) {
        let key = CacheKey {
            contract_name: contract_name.to_string(),
            chain_id: *chain_id,
        };

        let address_count = addresses.len();
        let cached = CachedAllowlist::new(addresses.into_iter().collect());

        let chain_id_str = chain_id.to_string();
        let mut cache = self.cache.write();
        cache.insert(key, cached);

        // 记录 cache update 操作并同步观测指标。
        ALLOWLIST_CACHE_OPERATIONS
            .with_label_values(&[
                contract_name,
                &chain_id_str,
                AllowlistCacheOp::Update.as_str(),
            ])
            .inc();

        // 为该 contract/chain 记录 Unix 秒级更新时间，便于告警缓存陈旧。
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        ALLOWLIST_CACHE_LAST_UPDATE_TIMESTAMP
            .with_label_values(&[contract_name, &chain_id_str])
            .set(now_unix as i64);

        // 更新 cache size 指标；这些指标只反映观测状态，不参与鉴权判定。
        ALLOWLIST_CACHE_SIZE
            .with_label_values(&[contract_name, &chain_id_str])
            .set(address_count as i64);
        ALLOWLIST_CACHE_ENTRIES.set(cache.len() as i64);
    }

    /// 返回 cache 统计，仅用于测试或诊断。
    #[allow(dead_code)]
    pub fn stats(&self) -> CacheStats {
        let cache = self.cache.read();
        CacheStats {
            total_entries: cache.len(),
        }
    }
}

/// cache 统计信息。
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CacheStats {
    pub total_entries: usize,
}

/// allowlist cache 的后台刷新器。
///
/// 每轮遍历所有 custom contract 配置，从链上 REST 或 view function 拉取 allowlist。
/// 单个 contract 刷新失败只记录错误并保留旧缓存，不影响其他 contract。
#[derive(Clone)]
pub struct AllowlistCacheUpdater {
    cache: AllowlistCache,
    contracts: Arc<Vec<CustomContractConfig>>,
    update_interval: Duration,
}

impl AllowlistCacheUpdater {
    pub fn new(
        cache: AllowlistCache,
        contracts: Vec<CustomContractConfig>,
        update_interval: Duration,
    ) -> Self {
        Self {
            cache,
            contracts: Arc::new(contracts),
            update_interval,
        }
    }

    /// 启动后台刷新循环。
    ///
    /// 该方法 spawn 一个 Tokio task，任务通常存活到进程退出；丢弃 updater 本身不会取消
    /// 已经 spawn 的任务。
    pub fn run(self) {
        let mut interval = time::interval(self.update_interval);
        tokio::spawn(async move {
            // 启动后立即刷新一次，减少首次 auth 请求遇到 cache miss 的窗口。
            self.update().await;
            loop {
                interval.tick().await;
                self.update().await;
            }
        });
    }

    /// 为所有配置的 contract 刷新 allowlist。
    async fn update(&self) {
        for contract in self.contracts.iter() {
            match self.update_contract(contract).await {
                Ok(Some(count)) => {
                    ALLOWLIST_CACHE_UPDATE_SUCCESS_COUNT
                        .with_label_values(&[&contract.name])
                        .inc();
                    debug!(
                        "allowlist cache update successful for contract '{}': {} addresses",
                        contract.name, count
                    );
                },
                Ok(None) => {
                    // 该 contract 没有 on_chain_auth，属于 open telemetry 模式，无需刷新 allowlist。
                },
                Err(err) => {
                    // 刷新失败只记录错误，不清空旧 cache。旧数据比无数据更适合作为保守边界，
                    // 运维侧应通过 ALLOWLIST_CACHE_LAST_UPDATE_TIMESTAMP 判断是否过旧。
                    ALLOWLIST_CACHE_UPDATE_FAILED_COUNT
                        .with_label_values(&[&contract.name, err.error_type()])
                        .inc();
                    error!(
                        "allowlist cache update failed for contract '{}': {:?} (using stale cache)",
                        contract.name, err
                    );
                },
            }
        }
    }

    /// 刷新单个 contract 的 allowlist。
    ///
    /// contract 没有 on_chain_auth 时返回 `Ok(None)`，表示 open telemetry 模式无需链上读取。
    async fn update_contract(
        &self,
        contract: &CustomContractConfig,
    ) -> Result<Option<usize>, AllowlistUpdateError> {
        // open telemetry 模式跳过链上 allowlist 查询。
        let config = match &contract.on_chain_auth {
            Some(config) => config,
            None => {
                debug!(
                    "skipping allowlist update for contract '{}' (no on_chain_auth configured)",
                    contract.name
                );
                return Ok(None);
            },
        };
        let chain_id = ChainId::new(config.chain_id);

        // 解析 resource/function path，并执行环境变量替换。
        let path = config
            .resolve_resource_path()
            .map_err(AllowlistUpdateError::ConfigError)?;

        // 解析 view function 参数，并执行环境变量替换。
        let view_args = config
            .resolve_view_function_args()
            .map_err(AllowlistUpdateError::ConfigError)?;

        // REST URL 必须来自配置；缺失时本轮刷新失败但旧 cache 保留。
        let rest_url = config.rest_api_url.clone().ok_or_else(|| {
            AllowlistUpdateError::ConfigError("No REST URL configured".to_string())
        })?;

        // 根据配置方法选择 view function 或 resource 读取。
        let addresses = match config.method {
            OnChainAuthMethod::ViewFunction => fetch_addresses_via_view_function(
                &rest_url,
                &path,
                &view_args,
                &config.address_list_field,
            )
            .await
            .map_err(|e| AllowlistUpdateError::FetchError(e.to_string()))?,
            OnChainAuthMethod::Resource => {
                fetch_addresses_via_resource(&rest_url, &path, &config.address_list_field)
                    .await
                    .map_err(|e| AllowlistUpdateError::FetchError(e.to_string()))?
            },
        };

        let count = addresses.len();
        self.cache.update(&contract.name, &chain_id, addresses);
        Ok(Some(count))
    }
}

/// allowlist 刷新阶段可能出现的错误。
#[derive(Debug)]
pub enum AllowlistUpdateError {
    ConfigError(String),
    FetchError(String),
}

impl AllowlistUpdateError {
    /// 返回用于 metrics label 的错误类型字符串。
    pub fn error_type(&self) -> &'static str {
        match self {
            AllowlistUpdateError::ConfigError(_) => "config_error",
            AllowlistUpdateError::FetchError(_) => "fetch_error",
        }
    }
}

impl std::fmt::Display for AllowlistUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AllowlistUpdateError::ConfigError(s) => write!(f, "config error: {}", s),
            AllowlistUpdateError::FetchError(s) => write!(f, "fetch error: {}", s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_basic_operations() {
        let cache = AllowlistCache::new();
        let contract_name = "test_contract";
        let chain_id = ChainId::new(1);
        let addr1 = AccountAddress::from_hex_literal("0x1").unwrap();
        let addr2 = AccountAddress::from_hex_literal("0x2").unwrap();

        // 初始状态没有缓存。
        assert_eq!(cache.check_address(contract_name, &chain_id, &addr1), None);

        // 写入缓存快照。
        cache.update(contract_name, &chain_id, vec![addr1]);

        // 写入后应命中并返回 true。
        assert_eq!(
            cache.check_address(contract_name, &chain_id, &addr1),
            Some(true)
        );

        // 同一缓存条目中不存在的 address 应返回 false。
        assert_eq!(
            cache.check_address(contract_name, &chain_id, &addr2),
            Some(false)
        );
    }

    #[test]
    fn test_cache_per_contract_and_chain() {
        let cache = AllowlistCache::new();
        let addr = AccountAddress::from_hex_literal("0x1").unwrap();

        // contract 维度隔离。
        cache.update("contract1", &ChainId::new(1), vec![addr]);
        cache.update("contract2", &ChainId::new(1), vec![]);

        assert_eq!(
            cache.check_address("contract1", &ChainId::new(1), &addr),
            Some(true)
        );
        assert_eq!(
            cache.check_address("contract2", &ChainId::new(1), &addr),
            Some(false)
        );

        // chain 维度隔离。
        cache.update("contract1", &ChainId::new(2), vec![]);

        assert_eq!(
            cache.check_address("contract1", &ChainId::new(1), &addr),
            Some(true)
        );
        assert_eq!(
            cache.check_address("contract1", &ChainId::new(2), &addr),
            Some(false)
        );
    }
}
