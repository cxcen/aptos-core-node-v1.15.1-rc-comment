// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::anyhow;
use aptos_config::config::{
    NodeConfig, DEFAULT_EXECUTION_CONCURRENCY_LEVEL, DEFAULT_NATIVE_RAYON_THREAD_PER_EXEC_THREAD,
};
#[cfg(unix)]
use aptos_logger::prelude::*;
use aptos_storage_interface::{
    state_store::state_view::db_state_view::LatestDbStateCheckpointView, DbReaderWriter,
};
use aptos_types::{
    account_config::ChainIdResource, chain_id::ChainId, on_chain_config::OnChainConfig,
};
use aptos_vm::AptosVM;
use aptos_vm_environment::prod_configs::{
    set_async_runtime_checks, set_layout_caches, set_paranoid_type_checks,
};

/// 非生产 feature 被链接进 `aptos-node` 时展示的错误说明。
///
/// 这段文本属于启动前置条件失败的诊断信息，而不是可恢复运行时错误。调用方会在
/// 打开数据库和启动网络前使用它中止进程，避免带测试 native 或其他非生产 VM 行为
/// 参与交易执行。
pub const ERROR_MSG_BAD_FEATURE_FLAGS: &str = r#"
aptos-node was compiled with feature flags that shouldn't be enabled.

This is caused by cargo's feature unification.
When you compile two crates with a shared dependency, if one enables a feature flag for the dependency, then it is also enabled for the other crate.

To resolve this issue, try the following methods:
- Recompile `aptos-node` SEPARATELY
- Check if a disallowed feature flag is enabled by a dependency in the build tree
"#;

/// 按配置初始化进程级 rayon 全局线程池。
///
/// rayon 的全局线程池只能成功初始化一次，因此这里必须在节点启动早期调用，并由
/// `create_global_rayon_pool` 控制是否实际创建。创建后线程池会被执行器、VM native
/// 或其他 CPU 密集路径共享；本函数不返回 handle，也不提供关闭路径，生命周期等同于
/// 当前进程。
pub fn create_global_rayon_pool(create_global_rayon_pool: bool) {
    if create_global_rayon_pool {
        rayon::ThreadPoolBuilder::new()
            .thread_name(|index| format!("rayon-global-{}", index))
            .build_global()
            .expect("Failed to build rayon global thread pool.");
    }
}

/// 从最新状态 checkpoint 读取链上 `ChainIdResource`。
///
/// 这里依赖存储层已经完成 genesis 或快照恢复，且最新 state view 可读。缺失 chain id
/// 表示数据库不满足节点启动不变量，因此函数选择保留 panic 语义，而不是把节点带入
/// 身份和网络配置不明确的状态。
pub fn fetch_chain_id(db: &DbReaderWriter) -> anyhow::Result<ChainId> {
    let db_state_view = db
        .reader
        .latest_state_checkpoint_view()
        .map_err(|err| anyhow!("[aptos-node] failed to create db state view {}", err))?;
    Ok(ChainIdResource::fetch_config(&db_state_view)
        .expect("[aptos-node] missing chain ID resource")
        .chain_id())
}

/// 根据 `NodeConfig` 写入 Aptos VM 的进程级执行配置。
///
/// 这些 setter 多数通过 VM 内部的一次性全局状态生效，必须在执行器开始处理区块或
/// 状态同步 chunk 前完成。这里设置的并发度、native rayon 池、Block-STM 版本、预写
/// 开关和 proof 读取线程会影响后续所有 VM 实例；调用方不能期望在运行中按请求动态
/// 改写这些值。
pub fn set_aptos_vm_configurations(node_config: &NodeConfig) {
    set_layout_caches(node_config.execution.layout_caches_enabled);
    set_paranoid_type_checks(node_config.execution.paranoid_type_verification);
    set_async_runtime_checks(node_config.execution.async_runtime_checks);
    let effective_concurrency_level = if node_config.execution.concurrency_level == 0 {
        ((num_cpus::get() / 2) as u16).clamp(1, DEFAULT_EXECUTION_CONCURRENCY_LEVEL)
    } else {
        node_config.execution.concurrency_level
    };
    AptosVM::set_concurrency_level_once(effective_concurrency_level as usize);

    let native_rayon_threads = if node_config.execution.native_rayon_thread_per_exec_thread == 0 {
        DEFAULT_NATIVE_RAYON_THREAD_PER_EXEC_THREAD
    } else {
        node_config.execution.native_rayon_thread_per_exec_thread
    };
    AptosVM::init_native_rayon_pool_once(native_rayon_threads as usize);

    AptosVM::set_discard_failed_blocks(node_config.execution.discard_failed_blocks);
    AptosVM::set_num_proof_reading_threads_once(
        node_config.execution.num_proof_reading_threads as usize,
    );
    AptosVM::set_blockstm_v2_enabled_once(node_config.execution.blockstm_v2_enabled);
    AptosVM::set_enable_pre_write_once(node_config.execution.enable_pre_write);

    if node_config
        .execution
        .processed_transactions_detailed_counters
    {
        AptosVM::set_processed_transactions_detailed_counters();
    }
}

#[cfg(not(unix))]
pub fn ensure_max_open_files_limit(_required: u64, _assert_success: bool) {}

#[cfg(unix)]
pub fn ensure_max_open_files_limit(required: u64, assert_success: bool) {
    if required == 0 {
        return;
    }

    // `RLIMIT_NOFILE` 是 Unix 平台能力；非 Unix 构建走上方空实现。
    // 这个检查在网络、存储和 API 服务启动前执行，目的是尽早发现文件句柄上限不足，
    // 避免节点运行一段时间后才在连接或 RocksDB 文件打开路径上失败。
    #[cfg(unix)]
    {
        if !rlimit::Resource::NOFILE.is_supported() {
            warn!(
                required = required,
                "rlimit setting not supported on this platform. Won't ensure."
            );
            return;
        }

        let (soft, mut hard) = match rlimit::Resource::NOFILE.get() {
            Ok((soft, hard)) => (soft, hard),
            Err(err) => {
                warn!(
                    error = ?err,
                    required = required,
                    "Failed getting RLIMIT_NOFILE. Won't ensure."
                );
                return;
            },
        };

        if soft >= required {
            return;
        }

        if required > hard {
            warn!(
                hard_limit = hard,
                required = required,
                "System RLIMIT_NOFILE hard limit too small."
            );
            // 先尝试抬高 hard limit：root 或具备能力的进程可能可以突破当前硬上限。
            // 只有真正设置失败时才根据 `assert_success` 决定 panic 或仅记录错误。
            hard = required;
        }

        rlimit::Resource::NOFILE
            .set(required, hard)
            .unwrap_or_else(|err| {
                let msg = format!("RLIMIT_NOFILE soft limit is {soft}, configured requirement is {required}, and \
                    failed to raise to it. Please make sure that `limit -n` shows a number larger than \
                    {required} before starting the node. Error: {err}.");
                if assert_success {
                    panic!("{}", msg)
                } else {
                    error!("{}", msg)
                }
            });
    }
}
