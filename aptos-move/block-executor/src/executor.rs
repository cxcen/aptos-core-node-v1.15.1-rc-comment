// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    captured_reads::{CapturedReads, SnapshotModuleView},
    code_cache_global::{add_module_write_to_module_cache, GlobalModuleCache},
    code_cache_global_manager::AptosModuleCacheManagerGuard,
    counters::{
        self, BLOCKSTM_VERSION_NUMBER, BLOCK_EXECUTOR_INNER_EXECUTE_BLOCK,
        PARALLEL_EXECUTION_SECONDS, PARALLEL_FINALIZE_SECONDS, RAYON_EXECUTION_SECONDS,
        TASK_EXECUTE_SECONDS, TASK_VALIDATE_SECONDS, TRACE_REPLAY_SECONDS, VM_INIT_SECONDS,
        WORK_WITH_TASK_SECONDS,
    },
    errors::*,
    executor_utilities::*,
    explicit_sync_wrapper::ExplicitSyncWrapper,
    limit_processor::BlockGasLimitProcessor,
    scheduler::{DependencyStatus, ExecutionTaskType, Scheduler, SchedulerTask, Wave},
    scheduler_v2::{AbortManager, CommitResult, SchedulerV2, TaskKind},
    scheduler_wrapper::SchedulerWrapper,
    task::{
        AfterMaterializationOutput, BeforeMaterializationOutput, ExecutionStatus, ExecutorTask,
        TransactionOutput,
    },
    txn_commit_hook::TransactionCommitHook,
    txn_last_input_output::TxnLastInputOutput,
    txn_provider::TxnProvider,
    types::ReadWriteSummary,
    view::{LatestView, ParallelState, SequentialState, ViewState},
    worker_pool::WorkerPool,
};
use aptos_aggregator::{
    delayed_change::{ApplyBase, DelayedChange},
    delta_change_set::serialize,
};
use aptos_crypto::HashValue;
use aptos_drop_helper::DEFAULT_DROPPER;
use aptos_logger::{error, info};
use aptos_mvhashmap::{
    types::{Incarnation, MVDelayedFieldsError, TxnIndex, ValueWithLayout},
    unsync_map::UnsyncMap,
    versioned_delayed_fields::CommitError,
    MVHashMap,
};
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata,
    },
    error::{code_invariant_error, expect_ok, PanicError, PanicOr},
    on_chain_config::Features,
    state_store::{state_value::StateValue, TStateView},
    transaction::{
        block_epilogue::TBlockEndInfoExt, AuxiliaryInfoTrait, BlockExecutableTransaction,
        BlockOutput, FeeDistribution,
    },
    vm::modules::AptosModuleExtension,
    write_set::{TransactionWrite, WriteOp},
};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_logging::{alert, init_speculative_logs, prelude::*};
use aptos_vm_types::{change_set::randomly_check_layout_matches, resolver::ResourceGroupSize};
use bytes::Bytes;
use claims::assert_none;
use core::panic;
use fail::fail_point;
use move_binary_format::CompiledModule;
use move_core_types::{language_storage::ModuleId, value::MoveTypeLayout, vm_status::StatusCode};
use move_vm_runtime::{Module, RuntimeEnvironment, TypeChecker, WithRuntimeEnvironment};
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use num_cpus;
use once_cell::sync::Lazy;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    marker::{PhantomData, Sync},
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};
use triomphe::Arc as TriompheArc;

struct SharedSyncParams<'a, T, E, S>
where
    T: BlockExecutableTransaction,
    E: ExecutorTask<Txn = T>,
    S: TStateView<Key = T::Key> + Sync,
{
    // TODO：base view 后续应由共享状态封装获取，避免在多个 helper 之间显式传递。
    base_view: &'a S,
    versioned_cache: &'a MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
    global_module_cache:
        &'a GlobalModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension>,
    last_input_output: &'a TxnLastInputOutput<T, E::Output>,
    start_shared_counter: u32,
    delayed_field_id_counter: &'a AtomicU32,
    block_limit_processor: &'a ExplicitSyncWrapper<BlockGasLimitProcessor<T>>,
    final_results: &'a ExplicitSyncWrapper<Vec<E::Output>>,
    maybe_block_epilogue_txn_idx: &'a ExplicitSyncWrapper<Option<TxnIndex>>,
}

/// Block-STM 使用的全局 worker pool。
///
/// pool 本身不保存区块状态；每次执行通过闭包捕获本区块的 scheduler、MVHashMap 和输出缓存。
/// 这让线程可复用，同时把状态生命周期限制在当前 `execute_block` 调用内。
static WORKER_POOL: Lazy<WorkerPool> = Lazy::new(WorkerPool::new);

pub struct BlockExecutor<T, E, S, L, TP, A> {
    config: BlockExecutorConfig,
    transaction_commit_hook: Option<L>,
    phantom: PhantomData<fn() -> (T, E, S, L, TP, A)>,
}

impl<T, E, S, L, TP, A> BlockExecutor<T, E, S, L, TP, A>
where
    T: BlockExecutableTransaction,
    E: ExecutorTask<Txn = T, AuxiliaryInfo = A>,
    S: TStateView<Key = T::Key> + Sync,
    L: TransactionCommitHook,
    TP: TxnProvider<T, A> + Sync,
    A: AuxiliaryInfoTrait,
{
    /// 创建 Block-STM executor。
    ///
    /// 调用方应保证并发度来自经过校验的配置：0 非法，1 应走顺序执行路径，值也不能超过 CPU 数。
    /// 这里仍保留断言，避免错误配置进入并行调度器后形成没有 worker 的 coordinator。
    pub fn new(config: BlockExecutorConfig, transaction_commit_hook: Option<L>) -> Self {
        let num_cpus = num_cpus::get();
        assert!(
            config.local.concurrency_level > 0 && config.local.concurrency_level <= num_cpus,
            "Parallel execution concurrency level {} should be between 1 and number of CPUs ({})",
            config.local.concurrency_level,
            num_cpus,
        );
        Self {
            config,
            transaction_commit_hook,
            phantom: PhantomData,
        }
    }

    // 返回值中的 bool 表示本次执行结果是否为推测 abort。V2 早停和 delayed field 应用失败都需要
    // 通过该信号告诉调度器后续必须重执行。
    fn process_execution_result<'a>(
        execution_result: &'a ExecutionStatus<E::Output, E::Error>,
        read_set: &mut CapturedReads<T, ModuleId, CompiledModule, Module, AptosModuleExtension>,
        txn_idx: TxnIndex,
    ) -> Result<(Option<&'a E::Output>, bool), PanicError> {
        match execution_result {
            ExecutionStatus::Success(output) | ExecutionStatus::SkipRest(output) => {
                Ok((Some(output), false))
            },
            ExecutionStatus::SpeculativeExecutionAbortError(_msg) => {
                // TODO(BlockSTMv2)：应更清楚地区分 V2 early abort 与
                // `DeltaApplicationFailure`。目前额外返回 bool，而不是只依赖 read set 中的错误。
                read_set.capture_delayed_field_read_error(&PanicOr::Or(
                    MVDelayedFieldsError::DeltaApplicationFailure,
                ));
                Ok((None, true))
            },
            ExecutionStatus::Abort(_err) => Ok((None, false)),
            ExecutionStatus::DelayedFieldsCodeInvariantError(msg) => {
                Err(code_invariant_error(format!(
                    "[Execution] At txn {}, failed with DelayedFieldsCodeInvariantError: {:?}",
                    txn_idx, msg
                )))
            },
        }
    }

    /// 校验所有 pre-write key 都出现在真实写集中。
    ///
    /// pre-write 优化会在交易执行前把预期写入放入 MVHashMap。如果交易实际没有写这些 key（例如
    /// 过早 abort），后续推测读取可能看到并不存在的值。该检查在不匹配时触发顺序 fallback，
    /// 以避免错误 pre-write 污染多版本状态。
    fn verify_pre_writes(txn: &T, maybe_output: Option<&E::Output>) -> Result<(), PanicError> {
        let pre_write_entries = T::pre_write_values(txn);
        if pre_write_entries.is_empty() {
            return Ok(()); // 没有 pre-write，无需校验。
        }

        // 存在 pre-write 时，交易必须产生输出，并且输出写集必须覆盖这些 key。
        let output = maybe_output.ok_or_else(|| {
            code_invariant_error(
                "Pre-write verification failed: transaction with pre-writes produced no output",
            )
        })?;

        let output_before_guard = output.before_materialization()?;
        let resource_write_set = output_before_guard.resource_write_set();

        for (key, _) in pre_write_entries {
            if !resource_write_set.contains_key(&key) {
                return Err(code_invariant_error(
                    "Pre-write verification failed: transaction did not write expected key",
                ));
            }
        }
        Ok(())
    }

    fn process_resource_output_v2(
        maybe_output: Option<&E::Output>,
        idx_to_execute: TxnIndex,
        incarnation: Incarnation,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        abort_manager: &mut AbortManager,
    ) -> Result<(), PanicError> {
        // BlockSTMv2 与 V1 的处理顺序相反：先遍历上一 incarnation 的 key，再消费本次写集。这样
        // 可以避免克隆旧 key 集合，同时在删除旧写入时立即失效依赖。

        let mut resource_write_set = maybe_output.map_or(Ok(HashMap::new()), |output| {
            output
                .before_materialization()
                .map(|inner| inner.resource_write_set())
        })?;

        last_input_output.for_each_resource_key_no_aggregator_v1(
            idx_to_execute,
            |prev_key_ref| {
                match resource_write_set.remove_entry(prev_key_ref) {
                    Some((key, (value, maybe_layout))) => {
                        abort_manager.invalidate_dependencies(
                            versioned_cache.data().write_v2::<false>(
                                key,
                                idx_to_execute,
                                incarnation,
                                value,
                                maybe_layout,
                            )?,
                        )?;
                    },
                    None => {
                        // 清理上一 incarnation 的写入，并唤醒/失效依赖该版本的后续交易。
                        abort_manager.invalidate_dependencies(
                            versioned_cache
                                .data()
                                .remove_v2::<_, false>(prev_key_ref, idx_to_execute)?,
                        )?;
                    },
                }
                Ok(())
            },
        )?;

        // 剩余项是本次 incarnation 新增的写入。
        for (key, (value, maybe_layout)) in resource_write_set {
            abort_manager.invalidate_dependencies(versioned_cache.data().write_v2::<false>(
                key,
                idx_to_execute,
                incarnation,
                value,
                maybe_layout,
            )?)?;
        }

        Ok(())
    }

    // V1 资源组处理嵌在 `execute` 内；V2 通过该 helper 处理推测资源组输出，方便把失效逻辑集中到
    // `AbortManager`。
    fn process_resource_group_output_v2(
        maybe_output: Option<&E::Output>,
        idx_to_execute: TxnIndex,
        incarnation: Incarnation,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        abort_manager: &mut AbortManager,
    ) -> Result<(), PanicError> {
        // BlockSTMv2 同样先处理上一 incarnation 的资源组 key/tag，再应用本次写入，避免克隆旧的
        // group key 和 tag 集合。

        let mut resource_group_write_set = maybe_output.map_or(Ok(HashMap::new()), |output| {
            output
                .before_materialization()
                .map(|inner| inner.resource_group_write_set())
        })?;

        last_input_output.for_each_resource_group_key_and_tags(
            idx_to_execute,
            |group_key_ref, prev_tags| {
                match resource_group_write_set.remove_entry(group_key_ref) {
                    Some((group_key, (group_metadata_op, group_size, group_ops))) => {
                        // 当前 incarnation 覆盖上一 incarnation 对同一资源组的写入。
                        // TODO(BlockSTMv2)：MVHashMap 重构后应暴露单一 group API，同时处理内部资源、
                        // metadata 和 size。
                        abort_manager.invalidate_dependencies(
                            // 失效读取 group metadata 的后续交易。
                            versioned_cache.data().write_v2::<true>(
                                group_key.clone(),
                                idx_to_execute,
                                incarnation,
                                TriompheArc::new(group_metadata_op),
                                None,
                            )?,
                        )?;
                        abort_manager.invalidate_dependencies(
                            versioned_cache.group_data().write_v2(
                                group_key,
                                idx_to_execute,
                                incarnation,
                                group_ops.into_iter(),
                                group_size,
                                prev_tags,
                            )?,
                        )?;
                    },
                    None => {
                        // 清理上一 incarnation 的资源组写入。
                        abort_manager.invalidate_dependencies(
                            // 失效读取 group metadata 的后续交易。
                            versioned_cache
                                .data()
                                .remove_v2::<_, true>(group_key_ref, idx_to_execute)?,
                        )?;
                        abort_manager.invalidate_dependencies(
                            versioned_cache.group_data().remove_v2(
                                group_key_ref,
                                idx_to_execute,
                                prev_tags,
                            )?,
                        )?;
                    },
                }
                Ok(())
            },
        )?;

        // 剩余项是本次 incarnation 新增的资源组写入。
        for (group_key, (group_metadata_op, group_size, group_ops)) in resource_group_write_set {
            // 上一 incarnation 没有该 group 写入，需要同时写 metadata 和内部资源。
            abort_manager.invalidate_dependencies(
                // 失效读取 group metadata 的后续交易。
                versioned_cache.data().write_v2::<true>(
                    group_key.clone(),
                    idx_to_execute,
                    incarnation,
                    TriompheArc::new(group_metadata_op),
                    None,
                )?,
            )?;
            abort_manager.invalidate_dependencies(versioned_cache.group_data().write_v2(
                group_key,
                idx_to_execute,
                incarnation,
                group_ops.into_iter(),
                group_size,
                HashSet::new(), // 新 group 写入没有上一 incarnation 的 tag 集合。
            )?)?;
        }

        Ok(())
    }

    fn process_delayed_field_output(
        maybe_output: Option<&E::Output>,
        idx_to_execute: TxnIndex,
        read_set: &mut CapturedReads<T, ModuleId, CompiledModule, Module, AptosModuleExtension>,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        is_v2: bool,
    ) -> Result<(), PanicError> {
        let mut prev_modified_delayed_fields = last_input_output
            .delayed_field_keys(idx_to_execute)
            .map_or_else(HashSet::new, |keys| keys.collect());

        // TODO[agg_v2]：评估是否把 read set 中的 `DeltaHistory` 纳入
        // `versioned_delayed_fields`。当前缺少 history，物化读取无法提前检测历史冲突。
        //
        // 可以用类似下面的逻辑提取 history，再把它纳入 `change.into_entry_no_additional_history()`。
        //
        // for id in read_set.get_delayed_field_keys() {
        //     if !delayed_field_change_set.contains_key(id) {
        //         let read_value = read_set.get_delayed_field_by_kind(id, DelayedFieldReadKind::Bounded).unwrap();
        //     }
        // }

        if let Some(output) = maybe_output {
            let output_before_guard = output.before_materialization()?;
            for (id, change) in output_before_guard.delayed_field_change_set().into_iter() {
                prev_modified_delayed_fields.remove(&id);

                let entry = change.into_entry_no_additional_history();

                // TODO[agg_v2]：确认 delayed field change 是否应更新 `needs_suffix_validation`。
                if let Err(e) =
                    versioned_cache
                        .delayed_fields()
                        .record_change(id, idx_to_execute, entry)
                {
                    match e {
                        PanicOr::CodeInvariantError(m) => {
                            return Err(code_invariant_error(format!(
                                "Record change failed with CodeInvariantError: {:?}",
                                m
                            )));
                        },
                        PanicOr::Or(_) => {
                            read_set.capture_delayed_field_read_error(&PanicOr::Or(
                                MVDelayedFieldsError::DeltaApplicationFailure,
                            ));
                        },
                    };
                }
            }
        }

        for id in prev_modified_delayed_fields {
            versioned_cache
                .delayed_fields()
                .remove(&id, idx_to_execute, is_v2)?;
        }

        Ok(())
    }

    fn execute_v2(
        worker_id: u32,
        idx_to_execute: TxnIndex,
        incarnation: Incarnation,
        txn: &T,
        auxiliary_info: &A,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        executor: &E,
        base_view: &S,
        global_module_cache: &GlobalModuleCache<
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        runtime_environment: &RuntimeEnvironment,
        parallel_state: ParallelState<T>,
        scheduler: &SchedulerV2,
        config: &BlockExecutorConfig,
    ) -> Result<(), PanicError> {
        let _timer = TASK_EXECUTE_SECONDS.start_timer();

        let mut abort_manager = AbortManager::new(idx_to_execute, incarnation, scheduler);
        let sync_view = LatestView::new(
            base_view,
            global_module_cache,
            runtime_environment,
            ViewState::Sync(parallel_state),
            idx_to_execute,
        );
        let execution_result =
            executor.execute_transaction(&sync_view, txn, auxiliary_info, idx_to_execute);

        let mut read_set = sync_view.take_parallel_reads();
        if read_set.is_incorrect_use() {
            return Err(code_invariant_error(format!(
                "Incorrect use detected in CapturedReads after executing txn = {idx_to_execute} incarnation = {incarnation}"
            )));
        }

        let (maybe_output, is_speculative_failure) =
            Self::process_execution_result(&execution_result, &mut read_set, idx_to_execute)?;

        if is_speculative_failure {
            // 记录推测失败，用于最终提交时检查“每笔交易的最终 incarnation 不能是 speculative
            // failure”这一不变量。
            last_input_output.record_speculative_failure(idx_to_execute);
            // speculative failure 一定会触发重执行，因此这里不处理 module validation requirement。
            let _ = scheduler.finish_execution(abort_manager)?;
            return Ok(());
        }

        // 启用 pre-write 时，确认交易真实写集覆盖所有预写 key；否则回退顺序执行，避免其它交易读到
        // MVHashMap 中残留的错误 pre-write 值。
        if config.local.enable_pre_write {
            Self::verify_pre_writes(txn, maybe_output)?;
        }

        // TODO(BlockSTMv2)：评估 delayed field 读取是否使用 estimate，参考 V1 abort 更新路径。
        Self::process_delayed_field_output(
            maybe_output,
            idx_to_execute,
            &mut read_set,
            last_input_output,
            versioned_cache,
            true,
        )?;
        Self::process_resource_group_output_v2(
            maybe_output,
            idx_to_execute,
            incarnation,
            last_input_output,
            versioned_cache,
            &mut abort_manager,
        )?;
        Self::process_resource_output_v2(
            maybe_output,
            idx_to_execute,
            incarnation,
            last_input_output,
            versioned_cache,
            &mut abort_manager,
        )?;

        // legacy aggregator v1 处理。
        let mut prev_modified_aggregator_v1_keys = last_input_output
            .modified_aggregator_v1_keys(idx_to_execute)
            .map_or_else(HashSet::new, |keys| keys.collect());
        if let Some(output) = maybe_output {
            let output_before_guard = output.before_materialization()?;

            // 使用 versioned data 的 V1 API（`write`/`add_delta`）应用 aggregator v1 写入和 delta。
            // AggregatorV1 不做 push validation，而是与 delayed fields 一样在 BlockSTMv2 commit
            // 时校验。
            for (key, value) in output_before_guard.aggregator_v1_write_set().into_iter() {
                prev_modified_aggregator_v1_keys.remove(&key);

                versioned_cache.data().write(
                    key,
                    idx_to_execute,
                    incarnation,
                    TriompheArc::new(value),
                    None,
                )?;
            }
            for (key, delta) in output_before_guard.aggregator_v1_delta_set().into_iter() {
                prev_modified_aggregator_v1_keys.remove(&key);
                versioned_cache.data().add_delta(key, idx_to_execute, delta);
            }
        }
        for key in prev_modified_aggregator_v1_keys {
            versioned_cache.data().remove(&key, idx_to_execute);
        }

        last_input_output.record(
            idx_to_execute,
            read_set,
            execution_result,
            &config.onchain.block_gas_limit_type,
            txn.user_txn_bytes_len() as u64,
        )?;

        // 必须在记录 input/output 后调用 `finish_execution`。
        //
        // 注意：一旦已经更新共享数据结构，就不能在 `record` 成功并通知 scheduler 前短路返回。
        // 这样下一次 incarnation（也可能是 block epilogue 交易）应用更新前，才能先清理旧共享状态。
        if let Some(module_validation_requirements) = scheduler.finish_execution(abort_manager)? {
            Self::module_validation_v2(
                idx_to_execute,
                incarnation,
                scheduler,
                &module_validation_requirements,
                last_input_output,
                global_module_cache,
                versioned_cache,
            )?;
            scheduler.finish_cold_validation_requirement(
                worker_id,
                idx_to_execute,
                incarnation,
                true,
            )?;
        }
        Ok(())
    }

    fn execute(
        idx_to_execute: TxnIndex,
        incarnation: Incarnation,
        txn: &T,
        auxiliary_info: &A,
        // BlockSTMv1 推测执行时传入，用于记录交易何时开始处理输出以及何时执行完成。
        maybe_scheduler: Option<&Scheduler>,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        executor: &E,
        base_view: &S,
        global_module_cache: &GlobalModuleCache<
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        runtime_environment: &RuntimeEnvironment,
        parallel_state: ParallelState<T>,
        config: &BlockExecutorConfig,
    ) -> Result<SchedulerTask, PanicError> {
        let _timer = TASK_EXECUTE_SECONDS.start_timer();

        // 调用 VM 执行交易；所有状态读取会被 `LatestView` 捕获到 read set 中。
        let sync_view = LatestView::new(
            base_view,
            global_module_cache,
            runtime_environment,
            ViewState::Sync(parallel_state),
            idx_to_execute,
        );
        let execution_result =
            executor.execute_transaction(&sync_view, txn, auxiliary_info, idx_to_execute);

        let mut read_set = sync_view.take_parallel_reads();
        if read_set.is_incorrect_use() {
            return Err(code_invariant_error(format!(
                "Incorrect use detected in CapturedReads after executing txn = {} incarnation = {}",
                idx_to_execute, incarnation
            )));
        }
        let (processed_output, _) =
            Self::process_execution_result(&execution_result, &mut read_set, idx_to_execute)?;

        // 启用 pre-write 时，确认交易真实写集覆盖所有预写 key；否则回退顺序执行，避免其它交易读到
        // MVHashMap 中残留的错误 pre-write 值。
        if config.local.enable_pre_write {
            Self::verify_pre_writes(txn, processed_output)?;
        }

        let mut prev_modified_resource_keys = last_input_output
            .modified_resource_keys(idx_to_execute)
            .map_or_else(HashSet::new, |keys| keys.map(|(k, _)| k).collect());
        let mut prev_modified_group_keys: HashMap<T::Key, HashSet<T::Tag>> = last_input_output
            .modified_group_key_and_tags_cloned(idx_to_execute)
            .into_iter()
            .collect();

        // 注意：共享输出临界区从这里开始。
        //
        // 一旦下面开始修改 MVHashMap 等共享结构，控制流就必须完整走到 input/output 记录以及
        // `finish_execution`。例如观察到 scheduler 已 halt 后直接返回 `Ok` 会留下半更新状态；若
        // block cutting 后 block prologue 在同一索引重新执行，就可能触发 panic。
        // TODO(BlockSTMv2)：尽量用编译期检查或自定义 clippy lint 约束该规则。
        Self::process_delayed_field_output(
            processed_output,
            idx_to_execute,
            &mut read_set,
            last_input_output,
            versioned_cache,
            false,
        )?;

        // 跟踪是否需要重新验证当前交易之后的 suffix。触发条件包括：本次执行写出了上一
        // incarnation 未写过的 key/delta，或资源组 size/metadata 从 estimate 变为新值，因为这些
        // 读依赖估计值的后续交易可能已经推测执行。
        let mut needs_suffix_validation = false;
        let mut apply_updates = |output: &E::Output| -> Result<(), PanicError> {
            let output_before_guard = output.before_materialization()?;
            for (group_key, (group_metadata_op, group_size, group_ops)) in
                output_before_guard.resource_group_write_set().into_iter()
            {
                let prev_tags = prev_modified_group_keys
                    .remove(&group_key)
                    .unwrap_or_else(|| {
                        // 上一 incarnation 完全没有写过该资源组，后续 suffix 需要重校验。
                        needs_suffix_validation = true;
                        HashSet::new()
                    });

                if versioned_cache.data().write_metadata(
                    group_key.clone(),
                    idx_to_execute,
                    incarnation,
                    group_metadata_op,
                ) {
                    needs_suffix_validation = true;
                }

                if versioned_cache.group_data().write(
                    group_key,
                    idx_to_execute,
                    incarnation,
                    group_ops.into_iter(),
                    group_size,
                    prev_tags,
                )? {
                    needs_suffix_validation = true;
                }
            }

            let resource_write_set = output_before_guard.resource_write_set();

            // 接着处理普通资源写和 aggregator v1 写。
            for (k, v, maybe_layout) in resource_write_set
                .into_iter()
                .map(|(k, (v, maybe_layout))| (k, v, maybe_layout))
                .chain(
                    output_before_guard
                        .aggregator_v1_write_set()
                        .into_iter()
                        .map(|(state_key, write_op)| (state_key, TriompheArc::new(write_op), None)),
                )
            {
                if !prev_modified_resource_keys.remove(&k) {
                    needs_suffix_validation = true;
                }
                versioned_cache
                    .data()
                    .write(k, idx_to_execute, incarnation, v, maybe_layout)?;
            }

            // 最后应用 aggregator v1 delta。
            for (k, d) in output_before_guard.aggregator_v1_delta_set().into_iter() {
                if !prev_modified_resource_keys.remove(&k) {
                    needs_suffix_validation = true;
                }
                versioned_cache.data().add_delta(k, idx_to_execute, d);
            }

            Ok(())
        };

        if let Some(output) = processed_output {
            apply_updates(output)?;
        }

        // 移除上一 incarnation 写过但本次没有覆盖的普通资源或 delta。
        for k in prev_modified_resource_keys {
            versioned_cache.data().remove(&k, idx_to_execute);
        }
        for (k, tags) in prev_modified_group_keys {
            // 资源组 metadata/size 属于推测执行可观察状态；如果上一 incarnation 的资源组写入被本次
            // 移除，后续交易可能已经读到该错误推测信息。普通资源读等待 estimate 时，缺失旧写入
            // 只会增加等待，不会导致错误结果；资源组 metadata/size 则必须触发 suffix 重校验。
            needs_suffix_validation = true;

            versioned_cache.data().remove(&k, idx_to_execute);
            versioned_cache
                .group_data()
                .remove(&k, idx_to_execute, tags);
        }

        last_input_output.record(
            idx_to_execute,
            read_set,
            execution_result,
            &config.onchain.block_gas_limit_type,
            txn.user_txn_bytes_len() as u64,
        )?;
        if let Some(scheduler) = maybe_scheduler {
            scheduler.finish_execution(idx_to_execute, incarnation, needs_suffix_validation)
        } else {
            // 最终重执行不需要 scheduler，也不需要返回真实后续任务。
            Ok(SchedulerTask::Retry)
        }
    }

    fn module_validation_v2(
        idx_to_validate: TxnIndex,
        incarnation_to_validate: Incarnation,
        scheduler: &SchedulerV2,
        updated_module_keys: &BTreeSet<ModuleId>,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        global_module_cache: &GlobalModuleCache<
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
    ) -> Result<bool, PanicError> {
        // 必须已经记录上一 read set，原因如下：
        // 1. 交易至少完成过一次执行，才可能需要 module validation。
        // 2. `prepare_and_queue_commit_ready_txn` 应用模块发布输出时，是唯一能从
        //    `txn_last_input_output` 取出 read set 的时机。
        // 但真正需要的 module validation 必须发生在 commit 前。
        let (read_set, is_speculative_failure) =
            last_input_output.read_set(idx_to_validate).ok_or_else(|| {
                code_invariant_error(format!(
                    "Prior read-set of txn {} incarnation {} not recorded for module verification",
                    idx_to_validate, incarnation_to_validate
                ))
            })?;
        // 根据 read set 中记录的 incarnation 做不变量检查，或在更新 incarnation 已存在时提前返回。
        let blockstm_v2_incarnation = read_set.blockstm_v2_incarnation().ok_or_else(|| {
            code_invariant_error(
                "BlockSTMv2 must be enabled in CapturedReads when validating module reads",
            )
        })?;
        if blockstm_v2_incarnation > incarnation_to_validate || is_speculative_failure {
            // 更新的 incarnation 已经执行并记录输出，或当前 incarnation 是 speculative failure 并会
            // 继续重执行，因此无需校验旧 read set。
            return Ok(true);
        }
        if blockstm_v2_incarnation < incarnation_to_validate {
            return Err(code_invariant_error(format!(
                "For txn_idx {}, read set incarnation {} < incarnation to validate {}",
                idx_to_validate, blockstm_v2_incarnation, incarnation_to_validate
            )));
        }

        if !read_set.validate_module_reads(
            global_module_cache,
            versioned_cache.module_cache(),
            Some(updated_module_keys),
        ) {
            scheduler.direct_abort(idx_to_validate, incarnation_to_validate, false)?;
            return Ok(false);
        }

        Ok(true)
    }

    fn validate(
        idx_to_validate: TxnIndex,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        global_module_cache: &GlobalModuleCache<
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        skip_module_reads_validation: bool,
    ) -> bool {
        let _timer = TASK_VALIDATE_SECONDS.start_timer();
        let (read_set, is_speculative_failure) = last_input_output
            .read_set(idx_to_validate)
            .expect("[BlockSTM]: Prior read-set must be recorded");

        if is_speculative_failure {
            return false;
        }

        assert!(
            !read_set.is_incorrect_use(),
            "Incorrect use must be handled after execution"
        );

        // delayed field reads 只在 `try_commit` 阶段校验。
        // TODO[agg_v2]：可考虑增加基础校验。
        // TODO[agg_v2]：更复杂校验失败时应标记为 soft failure，需要 scheduler 新增状态表示“除非
        // 其它校验失败或进入 commit，否则不立即重执行，但将读取标记为 estimate”。

        read_set.validate_data_reads(versioned_cache.data(), idx_to_validate)
            && read_set.validate_group_reads(versioned_cache.group_data(), idx_to_validate)
            && (skip_module_reads_validation
                || read_set.validate_module_reads(
                    global_module_cache,
                    versioned_cache.module_cache(),
                    None,
                ))
    }

    fn update_on_validation(
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        valid: bool,
        validation_wave: Wave,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        scheduler: &Scheduler,
    ) -> Result<SchedulerTask, PanicError> {
        let aborted = !valid && scheduler.try_abort(txn_idx, incarnation);

        if aborted {
            update_transaction_on_abort::<T, E>(txn_idx, last_input_output, versioned_cache);
            scheduler.finish_abort(txn_idx, incarnation)
        } else {
            scheduler.finish_validation(txn_idx, validation_wave);

            if valid {
                scheduler.queueing_commits_arm();
            }

            Ok(SchedulerTask::Retry)
        }
    }

    /// 校验 delayed field read set，并在成功后把 delayed field 变更提交到多版本结构。
    ///
    /// 返回 true 表示校验和提交都成功；返回 false 表示交易需要重执行。代码不变量错误仍以
    /// `PanicError` 返回。
    fn validate_and_commit_delayed_fields(
        txn_idx: TxnIndex,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        is_v2: bool,
    ) -> Result<bool, PanicError> {
        let (read_set, is_speculative_failure) = last_input_output
            .read_set(txn_idx)
            .ok_or_else(|| code_invariant_error("Read set must be recorded"))?;

        if is_speculative_failure {
            return Ok(false);
        }

        if !read_set.validate_delayed_field_reads(versioned_cache.delayed_fields(), txn_idx)?
            || (is_v2
                && !read_set.validate_aggregator_v1_reads(
                    versioned_cache.data(),
                    last_input_output
                        .modified_aggregator_v1_keys(txn_idx)
                        .ok_or_else(|| {
                            code_invariant_error("Modified aggregator v1 keys must be recorded")
                        })?,
                    txn_idx,
                )?)
        {
            return Ok(false);
        }

        let delayed_field_ids = last_input_output
            .delayed_field_keys(txn_idx)
            .ok_or_else(|| code_invariant_error("Delayed field keys must be recorded"))?;
        if let Err(e) = versioned_cache
            .delayed_fields()
            .try_commit(txn_idx, delayed_field_ids)
        {
            return match e {
                CommitError::ReExecutionNeeded(_) => Ok(false),
                CommitError::CodeInvariantError(msg) => Err(code_invariant_error(msg)),
            };
        }

        Ok(true)
    }

    // 某些交易需要在常规 worker loop 之外重执行。目前调用方包括
    // `prepare_and_queue_commit_ready_txn` 和 `finalize_parallel_execution`（block epilogue）。
    // 两种情况下，索引之前的交易都已经提交，多版本数据结构必须反映这些最终 committed 输出。
    fn execute_txn_after_commit(
        txn: &T,
        auxiliary_info: &A,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        scheduler: SchedulerWrapper,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        start_shared_counter: u32,
        shared_counter: &AtomicU32,
        executor: &E,
        base_view: &S,
        global_module_cache: &GlobalModuleCache<
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        runtime_environment: &RuntimeEnvironment,
        config: &BlockExecutorConfig,
    ) -> Result<(), PanicError> {
        let parallel_state = ParallelState::new(
            versioned_cache,
            scheduler,
            start_shared_counter,
            shared_counter,
            incarnation,
        );

        match scheduler.as_v2() {
            None => {
                // 忽略 `_needs_suffix_validation`：调用方会在 `execute_txn_after_commit` 返回后
                // 无条件降低 validation index，因此这里不需要重复读取该返回值。
                Self::execute(
                    txn_idx,
                    incarnation,
                    txn,
                    auxiliary_info,
                    None,
                    last_input_output,
                    versioned_cache,
                    executor,
                    base_view,
                    global_module_cache,
                    runtime_environment,
                    parallel_state,
                    config,
                )?;
            },
            Some((scheduler, worker_id)) => {
                Self::execute_v2(
                    worker_id,
                    txn_idx,
                    incarnation,
                    txn,
                    auxiliary_info,
                    last_input_output,
                    versioned_cache,
                    executor,
                    base_view,
                    global_module_cache,
                    runtime_environment,
                    parallel_state,
                    scheduler,
                    config,
                )?;
            },
        }

        if !Self::validate_and_commit_delayed_fields(
            txn_idx,
            versioned_cache,
            last_input_output,
            scheduler.is_v2(),
        )? {
            return Err(code_invariant_error(format!(
                "Delayed field validation after re-execution failed for txn {}",
                txn_idx
            )));
        }

        Ok(())
    }

    /// 准备顺序提交已就绪交易，并把后续可并行物化的工作排队。
    ///
    /// 该方法可能由不同 worker 调用，但 scheduler 保证同一时间只有一个调用在处理 commit hook。
    /// 因此这里可以用较轻的逻辑推进顺序提交，而无需在每个字段上加重同步。方法之后的物化阶段会
    /// 并发执行 delayed field/resource group patch、序列化和复制等较重工作；由于本方法用
    /// flat-combining 完成同步，物化阶段几乎可以完全并行。
    ///
    /// 返回成功表示该交易的提交准备完成；是否整块完成和是否创建 block epilogue 由
    /// `last_input_output.commit()` 通过共享状态推进。
    fn prepare_and_queue_commit_ready_txn(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        num_txns: TxnIndex,
        executor: &E,
        block: &TP,
        num_workers: usize,
        runtime_environment: &RuntimeEnvironment,
        scheduler: SchedulerWrapper,
        shared_sync_params: &SharedSyncParams<T, E, S>,
    ) -> Result<(), PanicOr<ParallelBlockExecutionError>> {
        let versioned_cache = shared_sync_params.versioned_cache;
        let last_input_output = shared_sync_params.last_input_output;
        let global_module_cache = shared_sync_params.global_module_cache;

        let block_limit_processor = &mut shared_sync_params.block_limit_processor.acquire();
        let mut side_effect_at_commit = false;

        if !Self::validate_and_commit_delayed_fields(
            txn_idx,
            versioned_cache,
            last_input_output,
            scheduler.is_v2(),
        )? {
            // delayed field/aggregator 校验失败，交易需要在已提交前缀之上最终重执行一次。
            side_effect_at_commit = true;

            scheduler.abort_pre_final_reexecution::<T, E>(
                txn_idx,
                incarnation,
                last_input_output,
                versioned_cache,
            )?;

            Self::execute_txn_after_commit(
                block.get_txn(txn_idx),
                &block.get_auxiliary_info(txn_idx),
                txn_idx,
                incarnation + 1,
                scheduler,
                versioned_cache,
                last_input_output,
                shared_sync_params.start_shared_counter,
                shared_sync_params.delayed_field_id_counter,
                executor,
                shared_sync_params.base_view,
                global_module_cache,
                runtime_environment,
                &self.config,
            )?;
        }

        // 在 V1 中，必须先发布模块再降低 validation index，保证后续 validation 能观察到新的模块
        // 写入。
        if last_input_output.publish_module_write_set(
            txn_idx,
            global_module_cache,
            versioned_cache,
            runtime_environment,
            &scheduler,
        )? {
            side_effect_at_commit = true;
        }

        if side_effect_at_commit {
            scheduler.wake_dependencies_and_decrease_validation_idx(txn_idx)?;
        }

        last_input_output.commit(
            txn_idx,
            num_txns,
            num_workers,
            block_limit_processor,
            shared_sync_params.maybe_block_epilogue_txn_idx,
            &scheduler,
        )
    }

    fn materialize_aggregator_v1_delta_writes(
        txn_idx: TxnIndex,
        last_input_output: &TxnLastInputOutput<T, E::Output>,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        base_view: &S,
    ) -> Vec<(T::Key, WriteOp)> {
        // 物化所有 aggregator v1 delta，生成最终写入。
        let mut aggregator_v1_delta_writes = Vec::with_capacity(4);
        if let Some(aggregator_v1_delta_keys_iter) =
            last_input_output.aggregator_v1_delta_keys(txn_idx)
        {
            for k in aggregator_v1_delta_keys_iter {
                // delta 物化可能并发发生；如果 coordinator 分发多个 commit hook，线程可能争用同一
                // aggregator 的物化。但物化基于已物化值，不应引入长临界区。随着 aggregator 数量
                // 增加，以及各线程前置任务完成时间错开，该争用通常不会立刻成为瓶颈；32 核单
                // aggregator 实验也验证了这一点。必要时可通过批量处理连续 commit hook 继续缓解。
                let committed_delta = versioned_cache
                    .data()
                    .materialize_delta(&k, txn_idx)
                    .unwrap_or_else(|op| {
                        // TODO[agg_v1]：新的 AGGR 数据结构应改进这里的回退逻辑，并移除丑陋的
                        // `base_view` 参数。
                        let storage_value = base_view
                            .get_state_value(&k)
                            .expect("Error reading the base value for committed delta in storage");

                        let w: T::Value = TransactionWrite::from_state_value(storage_value);
                        let value_u128 = w
                            .as_u128()
                            .expect("Aggregator base value deserialization error")
                            .expect("Aggregator base value must exist");

                        versioned_cache.data().set_base_value(
                            k.clone(),
                            ValueWithLayout::RawFromStorage(TriompheArc::new(w)),
                        );
                        op.apply_to(value_u128)
                            .expect("Materializing delta w. base value set must succeed")
                    });

                // 上面已经设置 base value，因此这里必须能得到 committed value。
                aggregator_v1_delta_writes.push((
                    k,
                    WriteOp::legacy_modification(serialize(&committed_delta).into()),
                ));
            }
        }
        aggregator_v1_delta_writes
    }

    // 如果设置了 `output_idx`，最终输出会记录到该索引，可能不同于 `txn_idx`。block epilogue
    // 可能因为 block cutting 被虚拟执行在 cut point 之后；此时中间数据仍存放在 `txn_idx`，但
    // 最终输出要出现在 block 末尾。
    fn materialize_txn_commit(
        &self,
        txn_idx: TxnIndex,
        scheduler: SchedulerWrapper,
        environment: &AptosEnvironment,
        shared_sync_params: &SharedSyncParams<T, E, S>,
    ) -> Result<(), PanicError> {
        let last_input_output = shared_sync_params.last_input_output;

        // 作为并行后处理的安全网，再做一次最终校验。delayed fields 已在顺序 commit hook 中校验。
        if !Self::validate(
            txn_idx,
            last_input_output,
            shared_sync_params.global_module_cache,
            shared_sync_params.versioned_cache,
            // module cache 不带版本（commit 时发布），commit 后 validation 可能观察到更高 txn index
            // 的模块发布，导致错误判断。因此这里跳过 paranoid module validation。
            // TODO(BlockSTMv2)：在模块发布后的顺序 commit hook 中补充检查；V2 跳过的原因还涉及
            // 不同 code cache 实现，需要同步更新说明。
            true,
        ) {
            return Err(code_invariant_error(format!(
                "Final Validation in post-processing failed for txn {}",
                txn_idx
            )));
        }

        let parallel_state = ParallelState::<T>::new(
            shared_sync_params.versioned_cache,
            scheduler,
            shared_sync_params.start_shared_counter,
            shared_sync_params.delayed_field_id_counter,
            0,
            // 这里不会发生重执行或 interrupt，incarnation 不参与正确性。
            // TODO(BlockSTMv2)：仍可考虑传入最新 incarnation，便于调试。
        );
        let latest_view = LatestView::new(
            shared_sync_params.base_view,
            shared_sync_params.global_module_cache,
            environment.runtime_environment(),
            ViewState::Sync(parallel_state),
            txn_idx,
        );

        let finalized_groups = groups_to_finalize!(last_input_output, txn_idx)
            .map(|((group_key, metadata_op), is_read_needing_exchange)| {
                let (finalized_group, group_size) = shared_sync_params
                    .versioned_cache
                    .group_data()
                    .finalize_group(&group_key, txn_idx)?;

                map_finalized_group::<T>(
                    group_key,
                    finalized_group,
                    group_size,
                    metadata_op,
                    is_read_needing_exchange,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let materialized_finalized_groups =
            map_id_to_values_in_group_writes(finalized_groups, &latest_view)?;

        let serialized_groups =
            serialize_groups::<T>(materialized_finalized_groups).map_err(|e| {
                code_invariant_error(format!("Panic error in serializing groups {e:?}"))
            })?;

        let resource_write_set = last_input_output.resource_write_set(txn_idx)?;
        let resource_writes_to_materialize = resource_writes_to_materialize!(
            resource_write_set,
            last_input_output,
            last_input_output,
            txn_idx
        )?;
        let materialized_resource_write_set =
            map_id_to_values_in_write_set(resource_writes_to_materialize, &latest_view)?;

        let events = last_input_output.events(txn_idx);
        let materialized_events = map_id_to_values_events(events, &latest_view)?;
        let aggregator_v1_delta_writes = Self::materialize_aggregator_v1_delta_writes(
            txn_idx,
            last_input_output,
            shared_sync_params.versioned_cache,
            shared_sync_params.base_view,
        );

        // 该调用会最终消费输出，不能与其它读取输出的访问并发，例如查询写集或事件。这些读取本身
        // 没有额外同步，必须已经全部结束。
        let trace = last_input_output.record_materialized_txn_output(
            txn_idx,
            aggregator_v1_delta_writes,
            materialized_resource_write_set
                .into_iter()
                .chain(serialized_groups)
                .collect(),
            materialized_events,
        )?;

        if environment.async_runtime_checks_enabled() && !trace.is_empty() {
            // trace 可能为空：例如 block 太小、executor 不收集 replay trace，或 VM 判定该交易做
            // 异步检查不划算。因此先检查是否为空。

            // 取出执行时捕获的 read set。它包含当时访问过的模块快照；replay 必须使用该视图，避免
            // 看到后续发布的更新模块。
            let (read_set, _) = last_input_output.read_set(txn_idx).ok_or_else(|| {
                code_invariant_error("Read set must be recorded for trace replay")
            })?;

            // 创建基于 read-set 快照解析模块的视图，确保 replay 看到与执行时相同的模块版本，避免
            // 执行和 post-commit 之间发布模块造成竞态。
            let snapshot_view =
                SnapshotModuleView::new(&read_set, environment.runtime_environment());

            let result = {
                counters::update_txn_trace_counters(&trace);
                let _timer = TRACE_REPLAY_SECONDS.start_timer();
                // 使用 `snapshot_view` 而不是 `latest_view`，避免 module cache 竞态。
                TypeChecker::new(&snapshot_view).replay(&trace)
            };

            // 运行时类型检查失败时回退顺序执行。这类错误应很少见；回退主要是为了保证失败后仍按
            // 正常交易流程运行 epilogue。
            if let Err(err) = result {
                alert!(
                    "Runtime type check failed during replay of transaction {}: {:?}",
                    txn_idx,
                    err
                );
                return Err(PanicError::CodeInvariantError(format!(
                    "Sequential fallback on type check failure for transaction {}: {:?}",
                    txn_idx, err
                )));
            }
        }

        Ok(())
    }

    fn record_finalized_output(
        &self,
        txn_idx: TxnIndex,
        output_idx: TxnIndex,
        shared_sync_params: &SharedSyncParams<T, E, S>,
    ) -> Result<(), PanicError> {
        if output_idx < txn_idx {
            return Err(code_invariant_error(format!(
                "Index to record finalized output {} is less than txn index {}",
                output_idx, txn_idx
            )));
        }

        let last_input_output = shared_sync_params.last_input_output;
        if let Some(txn_commit_listener) = &self.transaction_commit_hook {
            last_input_output.notify_listener(txn_idx, txn_commit_listener)?;
        }

        let mut final_results = shared_sync_params.final_results.acquire();

        final_results[output_idx as usize] = last_input_output.take_output(txn_idx)?;
        Ok(())
    }

    fn worker_loop(
        &self,
        executor: &E,
        environment: &AptosEnvironment,
        block: &TP,
        scheduler: &Scheduler,
        skip_module_reads_validation: &AtomicBool,
        shared_sync_params: &SharedSyncParams<T, E, S>,
        num_workers: usize,
    ) -> Result<(), PanicOr<ParallelBlockExecutionError>> {
        let num_txns = block.num_txns();

        // 每个 executor task 共享的运行时环境快照。
        let runtime_environment = environment.runtime_environment();

        let versioned_cache = shared_sync_params.versioned_cache;
        let last_input_output = shared_sync_params.last_input_output;
        let base_view = shared_sync_params.base_view;
        let global_module_cache = shared_sync_params.global_module_cache;
        let scheduler_wrapper = SchedulerWrapper::V1(scheduler, skip_module_reads_validation);

        let _timer = WORK_WITH_TASK_SECONDS.start_timer();
        let mut scheduler_task = SchedulerTask::Retry;

        let drain_commit_queue = || -> Result<(), PanicError> {
            while let Ok(txn_idx) = scheduler.pop_from_commit_queue() {
                self.materialize_txn_commit(
                    txn_idx,
                    scheduler_wrapper,
                    environment,
                    shared_sync_params,
                )?;
                self.record_finalized_output(txn_idx, txn_idx, shared_sync_params)?;
            }
            Ok(())
        };

        loop {
            if let SchedulerTask::ValidationTask(txn_idx, incarnation, _) = &scheduler_task {
                if *incarnation as usize > num_workers.pow(2) + num_txns + 30 {
                    // incarnation 过高通常表示执行/失效循环等 bug，退出并回退顺序执行。
                    error!("Observed incarnation {} of txn {txn_idx}", *incarnation);
                    return Err(PanicOr::Or(ParallelBlockExecutionError::IncarnationTooHigh));
                }
            }

            while scheduler.should_coordinate_commits() {
                while let Some((txn_idx, incarnation)) = scheduler.try_commit() {
                    if txn_idx + 1 == num_txns as u32
                        && matches!(
                            scheduler_task,
                            SchedulerTask::ExecutionTask(_, _, ExecutionTaskType::Execution)
                        )
                    {
                        return Err(PanicOr::from(code_invariant_error(
                            "All transactions can be committed, can't have execution task",
                        )));
                    }

                    self.prepare_and_queue_commit_ready_txn(
                        txn_idx,
                        incarnation,
                        num_txns as u32,
                        executor,
                        block,
                        num_workers,
                        runtime_environment,
                        scheduler_wrapper,
                        shared_sync_params,
                    )?;
                }
                scheduler.queueing_commits_mark_done();
            }

            drain_commit_queue()?;

            scheduler_task = match scheduler_task {
                SchedulerTask::ValidationTask(txn_idx, incarnation, wave) => {
                    let valid = Self::validate(
                        txn_idx,
                        last_input_output,
                        global_module_cache,
                        versioned_cache,
                        // 该标志只是模块读校验的优化开关；`Relaxed` 不发布模块缓存或写集数据，
                        // 真正的调度同步由 validation index 回退和交易状态锁完成。
                        skip_module_reads_validation.load(Ordering::Relaxed),
                    );
                    Self::update_on_validation(
                        txn_idx,
                        incarnation,
                        valid,
                        wave,
                        last_input_output,
                        versioned_cache,
                        scheduler,
                    )?
                },
                SchedulerTask::ExecutionTask(
                    txn_idx,
                    incarnation,
                    ExecutionTaskType::Execution,
                ) => Self::execute(
                    txn_idx,
                    incarnation,
                    block.get_txn(txn_idx),
                    &block.get_auxiliary_info(txn_idx),
                    Some(scheduler),
                    last_input_output,
                    versioned_cache,
                    executor,
                    base_view,
                    global_module_cache,
                    runtime_environment,
                    ParallelState::new(
                        versioned_cache,
                        scheduler_wrapper,
                        shared_sync_params.start_shared_counter,
                        shared_sync_params.delayed_field_id_counter,
                        incarnation,
                    ),
                    &self.config,
                )?,
                SchedulerTask::ExecutionTask(_, _, ExecutionTaskType::Wakeup(condvar)) => {
                    {
                        let (lock, cvar) = &*condvar;

                        // 标记依赖已经解除。
                        let mut lock = lock.lock();
                        *lock = DependencyStatus::Resolved;
                        // 唤醒正在等待该依赖的执行任务。
                        cvar.notify_one();
                    }

                    scheduler.next_task()
                },
                SchedulerTask::Retry => scheduler.next_task(),
                SchedulerTask::Done => {
                    drain_commit_queue()?;
                    break Ok(());
                },
            }
        }
    }

    fn worker_loop_v2(
        &self,
        executor: &E,
        block: &TP,
        environment: &AptosEnvironment,
        worker_id: u32,
        num_workers: u32,
        scheduler: &SchedulerV2,
        shared_sync_params: &SharedSyncParams<'_, T, E, S>,
    ) -> Result<(), PanicOr<ParallelBlockExecutionError>> {
        let num_txns = block.num_txns() as u32;

        let _work_with_task_timer = WORK_WITH_TASK_SECONDS.start_timer();

        // 每个 executor task 共享的运行时环境快照。
        let runtime_environment = environment.runtime_environment();

        let scheduler_wrapper = SchedulerWrapper::V2(scheduler, worker_id);
        let base_view = shared_sync_params.base_view;
        let versioned_cache = shared_sync_params.versioned_cache;
        let last_input_output = shared_sync_params.last_input_output;
        let global_module_cache = shared_sync_params.global_module_cache;

        loop {
            while scheduler.commit_hooks_try_lock() {
                // 顺序执行 commit hooks。V2 中 commit hook 负责 delayed field/模块发布等最终边界。
                let blocked_by_validation = loop {
                    match scheduler.start_commit()? {
                        CommitResult::Ready(txn_idx, incarnation) => {
                            self.prepare_and_queue_commit_ready_txn(
                                txn_idx,
                                incarnation,
                                num_txns,
                                executor,
                                block,
                                num_workers as usize,
                                runtime_environment,
                                scheduler_wrapper,
                                shared_sync_params,
                            )?;
                        },
                        CommitResult::BlockedByValidation => break true,
                        CommitResult::None => break false,
                    }
                };

                scheduler.commit_hooks_unlock();

                // 如果被 cold validation 阻塞，需要跳出 try_lock 循环。否则 `commit_hooks_unlock`
                // 会重新 armed 已执行交易，导致 try_lock 成功、`start_commit` 返回
                // `BlockedByValidation`、unlock 再次 armed 的自旋。
                if blocked_by_validation {
                    break;
                }
            }

            match scheduler.next_task(worker_id)? {
                TaskKind::Execute(txn_idx, incarnation) => {
                    if incarnation > num_workers.pow(2) + num_txns + 30 {
                        // incarnation 过高通常表示执行/失效循环等 bug，退出并回退顺序执行。
                        error!("Observed incarnation {} of txn {txn_idx}", incarnation);
                        return Err(PanicOr::Or(ParallelBlockExecutionError::IncarnationTooHigh));
                    }

                    Self::execute_v2(
                        worker_id,
                        txn_idx,
                        incarnation,
                        block.get_txn(txn_idx),
                        &block.get_auxiliary_info(txn_idx),
                        last_input_output,
                        versioned_cache,
                        executor,
                        base_view,
                        shared_sync_params.global_module_cache,
                        runtime_environment,
                        ParallelState::new(
                            versioned_cache,
                            scheduler_wrapper,
                            shared_sync_params.start_shared_counter,
                            shared_sync_params.delayed_field_id_counter,
                            incarnation,
                        ),
                        scheduler,
                        &self.config,
                    )?;
                },
                TaskKind::PostCommitProcessing(txn_idx) => {
                    self.materialize_txn_commit(
                        txn_idx,
                        scheduler_wrapper,
                        environment,
                        shared_sync_params,
                    )?;
                    self.record_finalized_output(txn_idx, txn_idx, shared_sync_params)?;
                },
                TaskKind::NextTask => {
                    // TODO：这里目前只继续轮询；后续可考虑自适应让出或统计空转。
                },
                TaskKind::ModuleValidation(txn_idx, incarnation, modules_to_validate) => {
                    Self::module_validation_v2(
                        txn_idx,
                        incarnation,
                        scheduler,
                        modules_to_validate,
                        last_input_output,
                        global_module_cache,
                        versioned_cache,
                    )?;
                    scheduler.finish_cold_validation_requirement(
                        worker_id,
                        txn_idx,
                        incarnation,
                        false, // 这是直接取得的任务，不是 deferred cold validation。
                    )?;
                },
                TaskKind::Done => {
                    break;
                },
            }
        }

        Ok(())
    }

    /// BlockSTM 和 BlockSTMv2 并行执行后的公共收尾逻辑。
    ///
    /// 这里检查 commit task 是否清空、输出长度是否一致、补 block epilogue、执行最终物化和清理。
    /// 如果并行执行阶段没有错误，`maybe_executor` 必须为 `Some`，因为 block epilogue 最终重执行
    /// 需要使用同一个 executor task。
    fn finalize_parallel_execution(
        &self,
        maybe_executor: Option<E>,
        signature_verified_block: &TP,
        has_remaining_commit_tasks: bool,
        transaction_slice_metadata: &TransactionSliceMetadata,
        scheduler: SchedulerWrapper,
        environment: &AptosEnvironment,
        shared_sync_params: &SharedSyncParams<T, E, S>,
    ) -> Result<Option<T>, PanicError> {
        let _timer = PARALLEL_FINALIZE_SECONDS.start_timer();
        let mut maybe_block_epilogue_txn = None;

        let versioned_cache = shared_sync_params.versioned_cache;
        let num_txns = signature_verified_block.num_txns();
        let final_results = shared_sync_params.final_results;
        let last_input_output = shared_sync_params.last_input_output;
        let start_shared_counter = 0;
        let shared_counter = shared_sync_params.delayed_field_id_counter;
        let base_view = shared_sync_params.base_view;
        let block_limit_processor = shared_sync_params.block_limit_processor;

        if has_remaining_commit_tasks {
            return Err(code_invariant_error(
                "BlockSTMv2: Commit tasks not drained after parallel execution",
            ));
        }

        if final_results.dereference().len() != num_txns + 1 {
            // final results 长度不匹配只能是 executor 内部 bug。
            return Err(code_invariant_error(format!(
                "Final results length mismatch: {} != {} + 1",
                final_results.dereference().len(),
                num_txns
            )));
        }

        // TODO：当 block epilogue 生成逻辑抽成 `T` 上的 trait 方法并容易 mock 后，补测试覆盖
        // append 逻辑。
        if let Some(epilogue_txn_idx) = *shared_sync_params
            .maybe_block_epilogue_txn_idx
            .dereference()
        {
            if epilogue_txn_idx == 0
                || epilogue_txn_idx as usize > num_txns
                || !final_results.dereference()[epilogue_txn_idx as usize - 1]
                    .check_materialization()?
                || final_results.dereference()[epilogue_txn_idx as usize - 1]
                    .after_materialization()?
                    .has_new_epoch_event()
            {
                // 如果触发该错误，且 `epilogue_txn_idx` 不是 0 或超过 `num_txns`，说明
                // `is_retry_check_after_commit` 本应已经创建 panic error 并记录原因。
                return Err(code_invariant_error(format!(
                            "Output preceding epilogue txn {} must neither be retry nor have new epoch event",
                            epilogue_txn_idx
                        )));
            }
            if final_results.dereference()[epilogue_txn_idx as usize].check_materialization()? {
                return Err(code_invariant_error(format!(
                    "Output at epilogue txn index {} must be placeholder (is_retry set)",
                    epilogue_txn_idx
                )));
            }

            if let Some(epilogue_txn) = self.generate_block_epilogue_if_needed(
                signature_verified_block,
                transaction_slice_metadata,
                final_results.dereference().iter(),
                epilogue_txn_idx,
                block_limit_processor,
                environment,
            )? {
                let block_epilogue_aux_info = if num_txns > 0 {
                    // 采样前几笔交易判断 auxiliary info 使用旧格式还是新格式。
                    let sample_aux_infos: Vec<_> = (0..std::cmp::min(num_txns, 3))
                        .map(|i| signature_verified_block.get_auxiliary_info(i as TxnIndex))
                        .collect();

                    let all_auxiliary_infos_are_none = sample_aux_infos
                        .iter()
                        .all(|info| info.transaction_index().is_none());

                    if all_auxiliary_infos_are_none {
                        // version 0 行为：已有 auxiliary info 都是 `None`，epilogue 也保持 `None`。
                        A::new_empty()
                    } else {
                        // version 1 行为：按最终输出位置生成标准 auxiliary info。
                        A::auxiliary_info_at_txn_index(num_txns as u32)
                    }
                } else {
                    // 空块没有可采样交易，退回空 auxiliary info。
                    A::new_empty()
                };

                let executor = maybe_executor.as_ref().ok_or_else(|| {
                    code_invariant_error("Block epilogue txn requires executor to be initialized")
                })?;

                let module_cache = shared_sync_params.global_module_cache;
                let runtime_environment = environment.runtime_environment();

                let incarnation = scheduler.prepare_for_block_epilogue::<T, E>(
                    epilogue_txn_idx,
                    last_input_output,
                    versioned_cache,
                )?;

                Self::execute_txn_after_commit(
                    &epilogue_txn,
                    &block_epilogue_aux_info,
                    epilogue_txn_idx,
                    incarnation,
                    scheduler,
                    versioned_cache,
                    last_input_output,
                    start_shared_counter,
                    shared_counter,
                    executor,
                    base_view,
                    module_cache,
                    runtime_environment,
                    &self.config,
                )?;
                self.materialize_txn_commit(
                    epilogue_txn_idx,
                    scheduler,
                    environment,
                    shared_sync_params,
                )?;
                self.record_finalized_output(
                    epilogue_txn_idx,
                    num_txns as TxnIndex,
                    shared_sync_params,
                )?;

                maybe_block_epilogue_txn = Some(epilogue_txn);
            }
        }
        if maybe_block_epilogue_txn.is_none() {
            // 没有执行 block epilogue 时移除预留占位输出。
            final_results.acquire().dereference_mut().pop();
        }

        Ok(maybe_block_epilogue_txn)
    }

    pub(crate) fn execute_transactions_parallel_v2(
        &self,
        signature_verified_block: &TP,
        base_view: &S,
        transaction_slice_metadata: &TransactionSliceMetadata,
        module_cache_manager_guard: &mut AptosModuleCacheManagerGuard,
    ) -> Result<BlockOutput<T, E::Output>, ()> {
        let _timer = PARALLEL_EXECUTION_SECONDS.start_timer();
        // BlockSTMv2 对 worker 数限制更少，但并发度为 1 时顺序执行更合理，因此仍做 sanity check。
        assert!(
            self.config.local.concurrency_level > 1,
            "Must use sequential execution"
        );

        let num_txns = signature_verified_block.num_txns();
        if num_txns == 0 {
            return Ok(BlockOutput::new(vec![], None));
        }

        let num_workers = self.config.local.concurrency_level.min(num_txns / 2).max(2) as u32;
        // 为可能生成的 BlockEpilogue 交易额外预留一个输出槽。
        let final_results = ExplicitSyncWrapper::new(
            (0..num_txns + 1)
                .map(|_| E::Output::skip_output())
                .collect::<Vec<_>>(),
        );

        let block_limit_processor = ExplicitSyncWrapper::new(BlockGasLimitProcessor::new(
            self.config.onchain.block_gas_limit_type,
            self.config.onchain.block_gas_limit_override(),
            num_txns,
        ));
        let block_epilogue_txn_idx = ExplicitSyncWrapper::new(None);
        let num_txns = num_txns as u32;

        let start_delayed_field_id_counter = gen_id_start_value(false);
        let delayed_field_id_counter = AtomicU32::new(start_delayed_field_id_counter);

        // 跨 worker 汇总是否出现错误。它不保护任何共享输出；`SeqCst` 只是让错误标记、
        // scheduler halt 和 scope 结束后的读取有清晰的全序观察。
        let shared_maybe_error = AtomicBool::new(false);

        // 为可能生成的 BlockEpilogue 交易额外预留一个 input/output 槽。
        let last_input_output = TxnLastInputOutput::new(num_txns + 1);
        let mut versioned_cache = MVHashMap::new();
        if self.config.local.enable_pre_write {
            for txn_idx in 0..num_txns {
                let values = T::pre_write_values(signature_verified_block.get_txn(txn_idx));
                for (k, v) in values {
                    // pre-write 尚未有依赖者，不需要使用会返回依赖失效集合的 `write_v2`。
                    versioned_cache
                        .data()
                        .write(k, txn_idx, 0, triomphe::Arc::new(v), None)
                        .map_err(|e| {
                            error!("Pre-write failed for txn {}: {:?}", txn_idx, e);
                        })?;
                }
            }
        }
        let scheduler = SchedulerV2::new(num_txns, num_workers);

        let shared_sync_params: SharedSyncParams<'_, T, E, S> = SharedSyncParams {
            base_view,
            versioned_cache: &versioned_cache,
            global_module_cache: module_cache_manager_guard.module_cache(),
            last_input_output: &last_input_output,
            delayed_field_id_counter: &delayed_field_id_counter,
            start_shared_counter: start_delayed_field_id_counter,
            block_limit_processor: &block_limit_processor,
            final_results: &final_results,
            maybe_block_epilogue_txn_idx: &block_epilogue_txn_idx,
        };

        let async_runtime_checks_enabled = should_perform_async_runtime_checks_for_block(
            module_cache_manager_guard.environment(),
            num_txns,
            num_workers,
        );

        let timer = RAYON_EXECUTION_SECONDS.start_timer();
        let maybe_executor = ExplicitSyncWrapper::new(None);
        WORKER_POOL.scope(num_workers as usize, |worker_id| {
            let worker_id = worker_id as u32;
            let environment = module_cache_manager_guard.environment();
            let executor = {
                let _init_timer = VM_INIT_SECONDS.start_timer();
                E::init(
                    &environment.clone(),
                    shared_sync_params.base_view,
                    async_runtime_checks_enabled,
                )
            };

            if let Err(err) = self.worker_loop_v2(
                &executor,
                signature_verified_block,
                environment,
                worker_id,
                num_workers,
                &scheduler,
                &shared_sync_params,
            ) {
                // 多个错误会分别记录：`FatalVMError` 在构造时记录，下面额外记录
                // `CodeInvariantError`。
                if let PanicOr::CodeInvariantError(err_msg) = err {
                    alert!(
                        "[BlockSTMv2] worker loop: CodeInvariantError({:?})",
                        err_msg
                    );
                }
                // 只发布“已有 worker 出错”这个控制标志；共享状态清理由 scheduler halt 和
                // worker pool scope 的汇合保证。
                shared_maybe_error.store(true, Ordering::SeqCst);

                // 确保 scheduler 停止，即使其它 worker 尚未观察到错误。
                scheduler.halt();
            }

            if worker_id == 0 {
                maybe_executor.acquire().replace(executor);
            }
        });
        drop(timer);

        let (has_error, maybe_block_epilogue_txn) = if shared_maybe_error.load(Ordering::SeqCst) {
            (true, None)
        } else {
            match self.finalize_parallel_execution(
                maybe_executor.into_inner(),
                signature_verified_block,
                !scheduler.post_commit_processing_queue_is_empty(),
                transaction_slice_metadata,
                SchedulerWrapper::V2(&scheduler, 0),
                module_cache_manager_guard.environment(),
                &shared_sync_params,
            ) {
                Ok(maybe_block_epilogue_txn) => {
                    // 错误检查完成后，再更新状态指标并把已验证模块插入缓存。
                    counters::update_state_counters(versioned_cache.stats(), true);
                    (
                        module_cache_manager_guard
                            .module_cache_mut()
                            .insert_verified(versioned_cache.take_modules_iter())
                            .is_err(),
                        maybe_block_epilogue_txn,
                    )
                },
                Err(_) => (true, None),
            }
        };

        // 即使出错也显式异步 drop 大对象，避免错误路径阻塞执行线程。
        DEFAULT_DROPPER.schedule_drop((last_input_output, scheduler, versioned_cache));

        if has_error {
            return Err(());
        }

        // 返回最终输出和可选 block epilogue 交易。
        Ok(BlockOutput::new(
            final_results.into_inner(),
            maybe_block_epilogue_txn,
        ))
    }

    pub(crate) fn execute_transactions_parallel(
        &self,
        signature_verified_block: &TP,
        base_view: &S,
        transaction_slice_metadata: &TransactionSliceMetadata,
        module_cache_manager_guard: &mut AptosModuleCacheManagerGuard,
    ) -> Result<BlockOutput<T, E::Output>, ()> {
        let _timer = PARALLEL_EXECUTION_SECONDS.start_timer();
        // V1 并行执行在 1 线程下无法工作：该线程只会承担 coordinator 角色，没有 worker 推进
        // rolling commit。并发度为 1 的场景应走顺序执行。
        assert!(
            self.config.local.concurrency_level > 1,
            "Must use sequential execution"
        );

        let mut versioned_cache = MVHashMap::new();
        if self.config.local.enable_pre_write {
            for txn_idx in 0..signature_verified_block.num_txns() as u32 {
                let values = T::pre_write_values(signature_verified_block.get_txn(txn_idx));
                for (k, v) in values {
                    versioned_cache
                        .data()
                        .write(k, txn_idx, 0, triomphe::Arc::new(v), None)
                        .map_err(|e| {
                            error!("Pre-write failed for txn {}: {:?}", txn_idx, e);
                        })?;
                }
            }
        }
        let start_shared_counter = gen_id_start_value(false);
        let shared_counter = AtomicU32::new(start_shared_counter);

        let num_txns = signature_verified_block.num_txns();
        if num_txns == 0 {
            return Ok(BlockOutput::new(vec![], None));
        }

        let num_workers = self.config.local.concurrency_level.min(num_txns / 2).max(2);
        let block_limit_processor = ExplicitSyncWrapper::new(BlockGasLimitProcessor::new(
            self.config.onchain.block_gas_limit_type,
            self.config.onchain.block_gas_limit_override(),
            num_txns + 1,
        ));
        // 跨 worker 汇总是否出现错误。它不保护任何共享输出；`SeqCst` 只是让错误标记、
        // scheduler halt 和 scope 结束后的读取有清晰的全序观察。
        let shared_maybe_error = AtomicBool::new(false);

        let final_results = ExplicitSyncWrapper::new(
            // 为可能生成的 BlockEpilogue 交易额外预留一个输出槽。
            (0..(num_txns + 1))
                .map(|_| E::Output::skip_output())
                .collect::<Vec<_>>(),
        );

        let block_epilogue_txn_idx = ExplicitSyncWrapper::new(None);

        let num_txns = num_txns as u32;

        let skip_module_reads_validation = AtomicBool::new(true);
        // 为可能生成的 BlockEpilogue 交易额外预留一个 input/output 槽。
        let last_input_output = TxnLastInputOutput::new(num_txns + 1);
        let scheduler = Scheduler::new(num_txns);

        let timer = RAYON_EXECUTION_SECONDS.start_timer();
        let maybe_executor = ExplicitSyncWrapper::new(None);

        let shared_sync_params: SharedSyncParams<'_, T, E, S> = SharedSyncParams {
            base_view,
            versioned_cache: &versioned_cache,
            global_module_cache: module_cache_manager_guard.module_cache(),
            last_input_output: &last_input_output,
            delayed_field_id_counter: &shared_counter,
            start_shared_counter,
            block_limit_processor: &block_limit_processor,
            final_results: &final_results,
            maybe_block_epilogue_txn_idx: &block_epilogue_txn_idx,
        };

        let async_runtime_checks_enabled = should_perform_async_runtime_checks_for_block(
            module_cache_manager_guard.environment(),
            num_txns,
            num_workers as u32,
        );

        WORKER_POOL.scope(num_workers, |worker_id| {
            let worker_id = worker_id as u32;
            let environment = module_cache_manager_guard.environment();
            let executor = {
                let _init_timer = VM_INIT_SECONDS.start_timer();
                E::init(
                    &environment.clone(),
                    base_view,
                    async_runtime_checks_enabled,
                )
            };

            if let Err(err) = self.worker_loop(
                &executor,
                environment,
                signature_verified_block,
                &scheduler,
                &skip_module_reads_validation,
                &shared_sync_params,
                num_workers,
            ) {
                // 多个错误会分别记录：`ModulePathReadWriteError` 和 `FatalVMError` 在构造时记录，
                // 下面额外记录 `CodeInvariantError`。
                if let PanicOr::CodeInvariantError(err_msg) = err {
                    alert!("[BlockSTM] worker loop: CodeInvariantError({:?})", err_msg);
                }
                // 只发布“已有 worker 出错”这个控制标志；共享状态清理由 scheduler halt 和
                // worker pool scope 的汇合保证。
                shared_maybe_error.store(true, Ordering::SeqCst);

                // 确保 scheduler 停止，即使其它 worker 尚未观察到错误。
                scheduler.halt();
            }

            if worker_id == 0 {
                maybe_executor.acquire().replace(executor);
            }
        });
        drop(timer);

        let (has_error, maybe_block_epilogue_txn) = if shared_maybe_error.load(Ordering::SeqCst) {
            (true, None)
        } else {
            match self.finalize_parallel_execution(
                maybe_executor.into_inner(),
                signature_verified_block,
                scheduler.pop_from_commit_queue().is_ok(),
                transaction_slice_metadata,
                SchedulerWrapper::V1(&scheduler, &skip_module_reads_validation),
                module_cache_manager_guard.environment(),
                &shared_sync_params,
            ) {
                Ok(maybe_block_epilogue_txn) => {
                    // 错误检查完成后，再更新状态指标并把已验证模块插入缓存。
                    counters::update_state_counters(versioned_cache.stats(), true);
                    (
                        module_cache_manager_guard
                            .module_cache_mut()
                            .insert_verified(versioned_cache.take_modules_iter())
                            .is_err(),
                        maybe_block_epilogue_txn,
                    )
                },
                Err(_) => (true, None),
            }
        };

        // 即使出错也显式异步 drop 大对象，避免错误路径阻塞执行线程。
        DEFAULT_DROPPER.schedule_drop((last_input_output, scheduler, versioned_cache));

        if has_error {
            return Err(());
        }

        // 返回最终输出和可选 block epilogue 交易。
        Ok(BlockOutput::new(
            final_results.into_inner(),
            maybe_block_epilogue_txn,
        ))
    }

    fn gen_block_epilogue<'a>(
        &self,
        block_id: HashValue,
        signature_verified_block: &TP,
        outputs: impl Iterator<Item = &'a E::Output>,
        epilogue_txn_idx: TxnIndex,
        block_end_info: TBlockEndInfoExt<T::Key>,
        features: &Features,
    ) -> Result<T, PanicError> {
        // TODO(grao)：AIP-88 完全启用后移除该兼容检查。
        if !self
            .config
            .onchain
            .block_gas_limit_type
            .add_block_limit_outcome_onchain()
        {
            return Ok(T::state_checkpoint(block_id));
        }
        if !features.is_calculate_transaction_fee_for_distribution_enabled() {
            return Ok(T::block_epilogue_v0(
                block_id,
                block_end_info.to_persistent(),
            ));
        }

        let mut amount = BTreeMap::new();

        // TODO(HotState)：block epilogue output 进入 DB 有三种路径：
        // 1. 共识执行 block：VM 输出 block end info，本函数生成 block epilogue 交易和输出。
        // 2. chunk 重新执行：VM 会看到 block epilogue 交易，应根据交易内嵌的 block end info
        //    （可能还需要 state view）生成输出。
        // 3. 按 transaction output replay chunk：直接使用已下载的 transaction output。

        for (i, output) in outputs.enumerate().take(epilogue_txn_idx as usize) {
            // TODO(grao)：当能确认所有 corner case 都已按 `FeeStatement` 成功收取足够 gas 后，
            // 可把其它 `Keep` 交易也纳入分配。
            if !output.is_materialized_and_success() {
                continue;
            }
            let output_after_guard = output.after_materialization()?;
            let fee_statement = output_after_guard.fee_statement();

            let txn = signature_verified_block.get_txn(i as TxnIndex);
            if let Some(user_txn) = txn.try_as_signed_user_txn() {
                let auxiliary_info = signature_verified_block.get_auxiliary_info(i as TxnIndex);
                if let Some(proposer_index) = auxiliary_info.proposer_index() {
                    let gas_price = user_txn.gas_unit_price();
                    let total_gas_unit = fee_statement.gas_used();
                    // `total_gas_unit` 包含 storage deposit，这部分不能分配；可分配的只有 execution
                    // gas 和 IO gas。这里刻意不用 fee statement 中的 execution/IO gas 值，因为它们
                    // 可能在计算中向上取整，二者之和大于实际 burn。改用总 burn 量减去向上取整的
                    // storage deposit，避免过度分配。每个 gas unit 会 burn 固定 gas price。
                    let gas_price_to_burn = self.config.onchain.gas_price_to_burn();
                    if gas_price > gas_price_to_burn {
                        let gas_unit_available_to_distribute = total_gas_unit
                            .saturating_sub(fee_statement.storage_fee_used().div_ceil(gas_price));
                        if gas_unit_available_to_distribute > 0 {
                            let fee_to_distribute =
                                gas_unit_available_to_distribute * (gas_price - gas_price_to_burn);
                            *amount.entry(proposer_index).or_insert(0) += fee_to_distribute;
                        }
                    }
                }
            }
        }
        Ok(T::block_epilogue_v1(
            block_id,
            block_end_info,
            FeeDistribution::new(amount),
        ))
    }

    fn apply_output_sequential(
        txn_idx: TxnIndex,
        runtime_environment: &RuntimeEnvironment,
        global_module_cache: &GlobalModuleCache<
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        unsync_map: &UnsyncMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        output_before_guard: &<E::Output as TransactionOutput>::BeforeMaterializationGuard<'_>,
        resource_write_set: HashMap<
            T::Key,
            (TriompheArc<T::Value>, Option<TriompheArc<MoveTypeLayout>>),
        >,
    ) -> Result<(), SequentialBlockExecutionError<E::Error>> {
        for (key, (write_op, layout)) in resource_write_set.into_iter() {
            unsync_map.write(key, write_op, layout);
        }

        for (group_key, (metadata_op, group_size, group_ops)) in
            output_before_guard.resource_group_write_set().into_iter()
        {
            unsync_map.insert_group_ops(&group_key, group_ops, group_size)?;
            unsync_map.write(group_key, TriompheArc::new(metadata_op), None);
        }

        for (key, write_op) in output_before_guard.aggregator_v1_write_set().into_iter() {
            unsync_map.write(key, TriompheArc::new(write_op), None);
        }

        for write in output_before_guard.module_write_set().values() {
            add_module_write_to_module_cache::<T>(
                write,
                txn_idx,
                runtime_environment,
                global_module_cache,
                unsync_map.module_cache(),
            )?;
        }

        let mut second_phase = Vec::new();
        let mut updates = HashMap::new();
        for (id, change) in output_before_guard.delayed_field_change_set().into_iter() {
            match change {
                DelayedChange::Create(value) => {
                    assert_none!(
                        unsync_map.fetch_delayed_field(&id),
                        "Sequential execution must not create duplicate aggregators"
                    );
                    updates.insert(id, value);
                },
                DelayedChange::Apply(apply) => {
                    match apply.get_apply_base_id(&id) {
                        ApplyBase::Previous(base_id) => {
                            updates.insert(
                                id,
                                expect_ok(apply.apply_to_base(
                                    unsync_map.fetch_delayed_field(&base_id).unwrap(),
                                ))
                                .unwrap(),
                            );
                        },
                        ApplyBase::Current(base_id) => {
                            second_phase.push((id, base_id, apply));
                        },
                    };
                },
            }
        }
        for (id, base_id, apply) in second_phase.into_iter() {
            updates.insert(
                id,
                expect_ok(
                    apply.apply_to_base(
                        updates
                            .get(&base_id)
                            .cloned()
                            .unwrap_or_else(|| unsync_map.fetch_delayed_field(&base_id).unwrap()),
                    ),
                )
                .unwrap(),
            );
        }
        for (id, value) in updates.into_iter() {
            unsync_map.write_delayed_field(id, value);
        }

        Ok(())
    }

    pub(crate) fn execute_transactions_sequential(
        &self,
        signature_verified_block: &TP,
        base_view: &S,
        transaction_slice_metadata: &TransactionSliceMetadata,
        module_cache_manager_guard: &mut AptosModuleCacheManagerGuard,
        resource_group_bcs_fallback: bool,
    ) -> Result<BlockOutput<T, E::Output>, SequentialBlockExecutionError<E::Error>> {
        let num_txns = signature_verified_block.num_txns();

        if num_txns == 0 {
            return Ok(BlockOutput::new(vec![], None));
        }

        let init_timer = VM_INIT_SECONDS.start_timer();
        let environment = module_cache_manager_guard.environment();
        let executor = E::init(environment, base_view, false);
        drop(init_timer);

        let runtime_environment = environment.runtime_environment();
        let start_counter = gen_id_start_value(true);
        let counter = RefCell::new(start_counter);
        let unsync_map = UnsyncMap::new();

        let mut ret = Vec::with_capacity(num_txns + 1);

        let mut block_limit_processor = BlockGasLimitProcessor::<T>::new(
            self.config.onchain.block_gas_limit_type,
            self.config.onchain.block_gas_limit_override(),
            num_txns + 1,
        );

        let mut block_epilogue_txn = None;
        let mut idx = 0;
        while idx <= num_txns {
            let txn = if idx != num_txns {
                signature_verified_block.get_txn(idx as TxnIndex)
            } else if block_epilogue_txn.is_some() {
                block_epilogue_txn.as_ref().unwrap()
            } else {
                break;
            };
            let auxiliary_info = signature_verified_block.get_auxiliary_info(idx as TxnIndex);
            let latest_view = LatestView::<T, S>::new(
                base_view,
                module_cache_manager_guard.module_cache(),
                runtime_environment,
                ViewState::Unsync(SequentialState::new(&unsync_map, start_counter, &counter)),
                idx as TxnIndex,
            );
            let res =
                executor.execute_transaction(&latest_view, txn, &auxiliary_info, idx as TxnIndex);
            let must_skip = matches!(res, ExecutionStatus::SkipRest(_));
            match res {
                ExecutionStatus::Abort(err) => {
                    if let Some(commit_hook) = &self.transaction_commit_hook {
                        commit_hook.on_execution_aborted(idx as TxnIndex);
                    }
                    error!(
                        "Sequential execution FatalVMError by transaction {}",
                        idx as TxnIndex
                    );
                    // 记录不可恢复 VM 失败状态，并中止整个顺序执行。
                    return Err(SequentialBlockExecutionError::ErrorToReturn(
                        BlockExecutionError::FatalVMError(err),
                    ));
                },
                ExecutionStatus::DelayedFieldsCodeInvariantError(msg) => {
                    if let Some(commit_hook) = &self.transaction_commit_hook {
                        commit_hook.on_execution_aborted(idx as TxnIndex);
                    }
                    alert!("Sequential execution DelayedFieldsCodeInvariantError error by transaction {}: {}", idx as TxnIndex, msg);
                    return Err(SequentialBlockExecutionError::ErrorToReturn(
                        BlockExecutionError::FatalBlockExecutorError(code_invariant_error(msg)),
                    ));
                },
                ExecutionStatus::SpeculativeExecutionAbortError(msg) => {
                    if let Some(commit_hook) = &self.transaction_commit_hook {
                        commit_hook.on_execution_aborted(idx as TxnIndex);
                    }
                    alert!("Sequential execution SpeculativeExecutionAbortError error by transaction {}: {}", idx as TxnIndex, msg);
                    return Err(SequentialBlockExecutionError::ErrorToReturn(
                        BlockExecutionError::FatalBlockExecutorError(code_invariant_error(msg)),
                    ));
                },
                ExecutionStatus::Success(mut output) | ExecutionStatus::SkipRest(mut output) => {
                    let output_before_guard = output.before_materialization()?;
                    // 累计已提交交易的 gas 和 block limit 相关成本。

                    let approx_output_size = self
                        .config
                        .onchain
                        .block_gas_limit_type
                        .block_output_limit()
                        .map(|_| {
                            output_before_guard.output_approx_size()
                                + if self
                                    .config
                                    .onchain
                                    .block_gas_limit_type
                                    .include_user_txn_size_in_block_output()
                                {
                                    txn.user_txn_bytes_len()
                                } else {
                                    0
                                } as u64
                        });

                    let sequential_reads = latest_view.take_sequential_reads();
                    let read_write_summary = self
                        .config
                        .onchain
                        .block_gas_limit_type
                        .conflict_penalty_window()
                        .map(|_| {
                            ReadWriteSummary::new(
                                sequential_reads.get_read_summary(),
                                output_before_guard.get_write_summary(),
                            )
                        });

                    block_limit_processor.accumulate_fee_statement(
                        output_before_guard.fee_statement(),
                        read_write_summary,
                        approx_output_size,
                    );

                    // 先 drop 读 guard，释放后才能重新获取写锁并物化 aggregator v1 delta。
                    drop(output_before_guard);
                    output.legacy_sequential_materialize_agg_v1(&latest_view);
                    let output_before_guard = output.before_materialization()?;

                    assert_eq!(
                        output_before_guard.aggregator_v1_delta_set().len(),
                        0,
                        "Sequential execution must materialize deltas"
                    );

                    if resource_group_bcs_fallback {
                        // 动态 change set 优化已启用，且之前为最终交易输出准备资源组 BCS 序列化时失败。
                        // TODO：当 block executor 能直接构造交易错误后，移除该 fallback。

                        let finalize = |group_key| -> (BTreeMap<_, _>, ResourceGroupSize) {
                            let (group, size) = unsync_map.finalize_group(&group_key);

                            (
                                group
                                    .map(|(resource_tag, value_with_layout)| {
                                        let value = match value_with_layout {
                                            ValueWithLayout::RawFromStorage(value)
                                            | ValueWithLayout::Exchanged(value, _) => value,
                                        };
                                        (
                                            resource_tag,
                                            value
                                                .extract_raw_bytes()
                                                .expect("Deletions should already be applied"),
                                        )
                                    })
                                    .collect(),
                                size,
                            )
                        };

                        // 这里 ID 尚未替换为真实值，但不改变类型（Bytes）或大小。
                        let serialization_error = output_before_guard
                            .group_reads_needing_delayed_field_exchange()
                            .iter()
                            .any(|(group_key, _)| {
                                fail_point!("fail-point-resource-group-serialization", |_| {
                                    true
                                });

                                let (finalized_group, group_size) = finalize(group_key.clone());
                                match bcs::to_bytes(&finalized_group) {
                                    Ok(group) => {
                                        (!finalized_group.is_empty() || group_size.get() != 0)
                                            && group.len() as u64 != group_size.get()
                                    },
                                    Err(_) => true,
                                }
                            })
                            || output_before_guard
                                .resource_group_write_set()
                                .into_iter()
                                .any(|(group_key, (_, output_group_size, group_ops))| {
                                    fail_point!("fail-point-resource-group-serialization", |_| {
                                        true
                                    });

                                    let (mut finalized_group, group_size) = finalize(group_key);
                                    if output_group_size.get() != group_size.get() {
                                        return false;
                                    }
                                    for (value_tag, (group_op, _)) in group_ops {
                                        if group_op.is_deletion() {
                                            finalized_group.remove(&value_tag);
                                        } else {
                                            finalized_group.insert(
                                                value_tag,
                                                group_op
                                                    .extract_raw_bytes()
                                                    .expect("Not a deletion"),
                                            );
                                        }
                                    }
                                    match bcs::to_bytes(&finalized_group) {
                                        Ok(group) => {
                                            (!finalized_group.is_empty() || group_size.get() != 0)
                                                && group.len() as u64 != group_size.get()
                                        },
                                        Err(_) => true,
                                    }
                                });

                        if serialization_error {
                            // 对应错误/告警应已在并行路径触发；顺序 fallback 的目标只是跳过会导致该
                            // 序列化错误的交易。
                            alert!("Discarding transaction because serialization failed in bcs fallback");
                            ret.push(E::Output::discard_output(
                                StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR,
                            ));
                            idx += 1;
                            continue;
                        }
                    };

                    // 应用本交易写入到顺序 map，供后续交易读取。
                    let resource_write_set = output_before_guard.resource_write_set();
                    Self::apply_output_sequential(
                        idx as TxnIndex,
                        runtime_environment,
                        module_cache_manager_guard.module_cache(),
                        &unsync_map,
                        &output_before_guard,
                        resource_write_set.clone(),
                    )?;

                    // 动态 change set 物化阶段：用单独作用域限制临时变量和 guard 生命周期。
                    {
                        let finalized_groups = groups_to_finalize!(output_before_guard,)
                            .map(|((group_key, metadata_op), is_read_needing_exchange)| {
                                let (group_ops_iter, group_size) =
                                    unsync_map.finalize_group(&group_key);
                                map_finalized_group::<T>(
                                    group_key,
                                    group_ops_iter.collect(),
                                    group_size,
                                    metadata_op,
                                    is_read_needing_exchange,
                                )
                            })
                            .collect::<Result<Vec<_>, _>>()?;
                        let materialized_finalized_groups =
                            map_id_to_values_in_group_writes(finalized_groups, &latest_view)?;
                        let serialized_groups =
                            serialize_groups::<T>(materialized_finalized_groups).map_err(|_| {
                                SequentialBlockExecutionError::ResourceGroupSerializationError
                            })?;

                        let resource_writes_to_materialize = resource_writes_to_materialize!(
                            resource_write_set,
                            output_before_guard,
                            unsync_map,
                        )?;
                        // 将资源写集和读集中的 delayed field id 替换为最终值。
                        let materialized_resource_write_set = map_id_to_values_in_write_set(
                            resource_writes_to_materialize,
                            &latest_view,
                        )?;

                        // 将事件中的 delayed field id 替换为最终值。
                        let materialized_events = map_id_to_values_events(
                            Box::new(output_before_guard.get_events().into_iter()),
                            &latest_view,
                        )?;
                        // `output_before_guard` 持有读锁；合并物化输出需要写锁，因此必须先 drop。
                        drop(output_before_guard);

                        let trace = output.incorporate_materialized_txn_output(
                            // 顺序执行不需要额外 aggregator v1 delta 写入；调用
                            // `execute_transaction` 时已经通过 `materialize_deltas=true` 处理。
                            vec![],
                            materialized_resource_write_set
                                .into_iter()
                                .chain(serialized_groups.into_iter())
                                .collect(),
                            materialized_events,
                        )?;

                        // 顺序执行不应收集 trace。
                        if !trace.is_empty() {
                            let err = code_invariant_error(
                                "Sequential execution should not record any traces",
                            );
                            return Err(err.into());
                        }
                    }
                    // 如果动态 change set 被关闭，可用下面的调用断言没有需要 patch 的内容：
                    //   output.set_txn_output_for_non_dynamic_change_set();

                    if sequential_reads.incorrect_use {
                        return Err(
                            code_invariant_error("Incorrect use in sequential execution").into(),
                        );
                    }

                    if let Some(commit_hook) = &self.transaction_commit_hook {
                        commit_hook
                            .on_transaction_committed(idx as TxnIndex, output.committed_output());
                    }
                    ret.push(output);
                },
            };

            if idx == num_txns {
                break;
            }

            idx += 1;

            if must_skip || block_limit_processor.should_end_block_sequential() || idx == num_txns {
                let mut has_reconfig = false;
                if let Some(last_output) = ret.last() {
                    if last_output.after_materialization()?.has_new_epoch_event() {
                        has_reconfig = true;
                    }
                }
                ret.resize_with(num_txns, E::Output::skip_output);
                if let Some(block_id) =
                    transaction_slice_metadata.append_state_checkpoint_to_block()
                {
                    if !has_reconfig {
                        block_epilogue_txn = Some(self.gen_block_epilogue(
                            block_id,
                            signature_verified_block,
                            ret.iter(),
                            idx as TxnIndex,
                            block_limit_processor.get_block_end_info(),
                            module_cache_manager_guard.environment().features(),
                        )?);
                    } else {
                        info!("Reach epoch ending, do not append BlockEpilogue txn, block_id: {block_id:?}.");
                    }
                }
                idx = num_txns;
            }
        }

        block_limit_processor.finish_sequential_update_counters_and_log_info(
            ret.len() as u32,
            num_txns as u32 + block_epilogue_txn.as_ref().map_or(0, |_| 1),
        );

        counters::update_state_counters(unsync_map.stats(), false);
        module_cache_manager_guard
            .module_cache_mut()
            .insert_verified(unsync_map.into_modules_iter())?;

        Ok(BlockOutput::new(ret, block_epilogue_txn))
    }

    pub fn execute_block(
        &self,
        signature_verified_block: &TP,
        base_view: &S,
        transaction_slice_metadata: &TransactionSliceMetadata,
        module_cache_manager_guard: &mut AptosModuleCacheManagerGuard,
    ) -> BlockExecutionResult<BlockOutput<T, E::Output>, E::Error> {
        let _timer = BLOCK_EXECUTOR_INNER_EXECUTE_BLOCK.start_timer();

        if self.config.local.concurrency_level > 1 {
            let parallel_result = if self.config.local.blockstm_v2 {
                BLOCKSTM_VERSION_NUMBER.set(2);
                self.execute_transactions_parallel_v2(
                    signature_verified_block,
                    base_view,
                    transaction_slice_metadata,
                    module_cache_manager_guard,
                )
            } else {
                BLOCKSTM_VERSION_NUMBER.set(1);
                self.execute_transactions_parallel(
                    signature_verified_block,
                    base_view,
                    transaction_slice_metadata,
                    module_cache_manager_guard,
                )
            };

            // 并行执行成功时直接返回。
            if let Ok(output) = parallel_result {
                return Ok(output);
            }

            if !self.config.local.allow_fallback {
                panic!("Parallel execution failed and fallback is not allowed");
            }

            // 并行执行产生的 speculative logs 不应上报；通过重新初始化清空。
            init_speculative_logs(signature_verified_block.num_txns() + 1);

            // 清空所有缓存，从干净状态重新顺序执行。
            module_cache_manager_guard
                .environment()
                .runtime_environment()
                .flush_all_caches();
            module_cache_manager_guard
                .module_cache_mut()
                .flush_all_caches();

            info!("parallel execution requiring fallback");
        }

        // 未运行并行或并行失败时，改走顺序执行。
        let sequential_result = self.execute_transactions_sequential(
            signature_verified_block,
            base_view,
            transaction_slice_metadata,
            module_cache_manager_guard,
            false,
        );

        // 顺序执行成功时直接返回。
        let sequential_error = match sequential_result {
            Ok(output) => {
                return Ok(output);
            },
            Err(SequentialBlockExecutionError::ResourceGroupSerializationError) => {
                if !self.config.local.allow_fallback {
                    panic!("Parallel execution failed and fallback is not allowed");
                }

                // TODO[agg_v2]：确认顺序执行是否会写 speculative logs，以及这里是否仍需要清理。
                // 第一轮顺序执行的日志不应上报，重新初始化以清空。
                init_speculative_logs(signature_verified_block.num_txns());

                let sequential_result = self.execute_transactions_sequential(
                    signature_verified_block,
                    base_view,
                    transaction_slice_metadata,
                    module_cache_manager_guard,
                    true,
                );

                // 第二轮顺序执行成功时直接返回。
                match sequential_result {
                    Ok(output) => {
                        return Ok(output);
                    },
                    Err(SequentialBlockExecutionError::ResourceGroupSerializationError) => {
                        BlockExecutionError::FatalBlockExecutorError(code_invariant_error(
                            "resource group serialization during bcs fallback should not happen",
                        ))
                    },
                    Err(SequentialBlockExecutionError::ErrorToReturn(err)) => err,
                }
            },
            Err(SequentialBlockExecutionError::ErrorToReturn(err)) => err,
        };

        if self.config.local.discard_failed_blocks {
            // block 已无法执行，丢弃全部交易（包括 block metadata 和 validator transaction）。
            // TODO：可考虑先尝试仅执行 `BlockMetadataTransaction` 的 fallback。
            let error_code = match sequential_error {
                BlockExecutionError::FatalBlockExecutorError(_) => {
                    StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR
                },
                BlockExecutionError::FatalVMError(_) => {
                    StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR
                },
            };
            let ret = (0..signature_verified_block.num_txns())
                .map(|_| E::Output::discard_output(error_code))
                .collect();
            return Ok(BlockOutput::new(ret, None));
        }

        Err(sequential_error)
    }

    /// 生成并准备 block epilogue 交易。
    ///
    /// 需要创建 epilogue 时返回 `Some(Transaction)`，否则返回 `None`。返回 `Some` 时，所有并发
    /// 推测变更要么已经完整应用到共享状态，要么保证永远不会再被应用，避免 epilogue 基于半更新
    /// 状态生成。
    fn generate_block_epilogue_if_needed<'a>(
        &self,
        block: &TP,
        transaction_slice_metadata: &TransactionSliceMetadata,
        outputs: impl Iterator<Item = &'a E::Output>,
        epilogue_txn_idx: TxnIndex,
        block_limit_processor: &ExplicitSyncWrapper<BlockGasLimitProcessor<T>>,
        environment: &AptosEnvironment,
    ) -> Result<Option<T>, PanicError> {
        // 仅在 block 执行路径追加 epilogue（能拿到 block_id 时）。state sync 或 replay 场景中，
        // `BlockEpilogue` 交易应已在输入里，不需要这里补充。
        if let Some(block_id) = transaction_slice_metadata.append_state_checkpoint_to_block() {
            let epilogue_txn = self.gen_block_epilogue(
                block_id,
                block,
                outputs,
                epilogue_txn_idx,
                block_limit_processor.acquire().get_block_end_info(),
                environment.features(),
            )?;

            Ok(Some(epilogue_txn))
        } else {
            Ok(None)
        }
    }
}

/// 判断该 block 内交易的运行时检查是否可异步执行。
///
/// 这是性能启发式：必须全局允许 post-commit runtime checks，且 block 足够大，至少能容纳一对用户
/// 交易以及 block prologue/epilogue。小块记录 trace 和 replay 的开销通常大于收益。
fn should_perform_async_runtime_checks_for_block(
    environment: &AptosEnvironment,
    num_txns: u32,
    _num_workers: u32,
) -> bool {
    environment.async_runtime_checks_enabled() && num_txns > 3
}
