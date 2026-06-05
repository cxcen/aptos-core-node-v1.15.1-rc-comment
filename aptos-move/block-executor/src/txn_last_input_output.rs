// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    captured_reads::{CapturedReads, DataRead, ReadKind},
    code_cache_global::{add_module_write_to_module_cache, GlobalModuleCache},
    errors::ParallelBlockExecutionError,
    explicit_sync_wrapper::ExplicitSyncWrapper,
    limit_processor::BlockGasLimitProcessor,
    scheduler_wrapper::SchedulerWrapper,
    task::{BeforeMaterializationOutput, ExecutionStatus, TransactionOutput},
    txn_commit_hook::TransactionCommitHook,
    types::ReadWriteSummary,
};
use aptos_logger::error;
use aptos_mvhashmap::{types::TxnIndex, MVHashMap};
use aptos_types::{
    error::{code_invariant_error, PanicError, PanicOr},
    on_chain_config::BlockGasLimitType,
    state_store::state_value::StateValueMetadata,
    transaction::BlockExecutableTransaction as Transaction,
    vm::modules::AptosModuleExtension,
    write_set::WriteOp,
};
use crossbeam::utils::CachePadded;
use fail::fail_point;
use move_binary_format::CompiledModule;
use move_core_types::{language_storage::ModuleId, value::MoveTypeLayout};
use move_vm_runtime::{execution_tracing::Trace, Module, RuntimeEnvironment};
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use parking_lot::Mutex;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Debug,
    iter::{empty, Iterator},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use triomphe::Arc as TriompheArc;

type TxnInput<T> = CapturedReads<T, ModuleId, CompiledModule, Module, AptosModuleExtension>;

macro_rules! with_success_or_skip_rest {
    // 单个方法调用的简化形式。
    ($self:ident, $txn_idx:ident, $f:ident, $fallback:expr) => {
        with_success_or_skip_rest!(
            $self,
            $txn_idx,
            |t| t.before_materialization().map(|inner| inner.$f()),
            Ok($fallback)
        )
    };
    // 任意表达式的灵活形式。
    ($self:ident, $txn_idx:ident, | $t:ident | $body:expr, $fallback:expr) => {{
        let wrapper = $self.output_wrappers[$txn_idx as usize].lock();
        let status_kind = wrapper.output_status_kind.clone();
        match (&status_kind, &wrapper.output) {
            (OutputStatusKind::Success, Some($t)) | (OutputStatusKind::SkipRest, Some($t)) => $body,
            (OutputStatusKind::Abort(_), None)
            | (OutputStatusKind::SpeculativeExecutionAbortError, None)
            | (OutputStatusKind::DelayedFieldsCodeInvariantError, None)
            | (OutputStatusKind::None, None) => $fallback,
            // 剩余分支都表示状态和 output 是否存在不一致，理论上不可达。
            (OutputStatusKind::Success, None)
            | (OutputStatusKind::SkipRest, None)
            | (OutputStatusKind::Abort(_), Some(_))
            | (OutputStatusKind::SpeculativeExecutionAbortError, Some(_))
            | (OutputStatusKind::DelayedFieldsCodeInvariantError, Some(_))
            | (OutputStatusKind::None, Some(_)) => {
                unreachable!(
                    "Inconsistent wrapper status kind {:?} and output {:?}",
                    status_kind, wrapper.output
                )
            },
        }
    }};
    // output 需要可变访问时使用的灵活形式。
    ($self:ident, $txn_idx:ident, | mut $t:ident | $body:expr, $fallback:expr) => {{
        let mut wrapper = $self.output_wrappers[$txn_idx as usize].lock();
        let status_kind = wrapper.output_status_kind.clone();
        match (&status_kind, &mut wrapper.output) {
            (OutputStatusKind::Success, Some($t)) | (OutputStatusKind::SkipRest, Some($t)) => $body,
            (OutputStatusKind::Abort(_), None)
            | (OutputStatusKind::SpeculativeExecutionAbortError, None)
            | (OutputStatusKind::DelayedFieldsCodeInvariantError, None)
            | (OutputStatusKind::None, None) => $fallback,
            // 剩余分支都表示状态和 output 是否存在不一致，理论上不可达。
            (OutputStatusKind::Success, None)
            | (OutputStatusKind::SkipRest, None)
            | (OutputStatusKind::Abort(_), Some(_))
            | (OutputStatusKind::SpeculativeExecutionAbortError, Some(_))
            | (OutputStatusKind::DelayedFieldsCodeInvariantError, Some(_))
            | (OutputStatusKind::None, Some(_)) => {
                unreachable!(
                    "Inconsistent wrapper status kind {:?} and output {:?}",
                    status_kind, wrapper.output
                )
            },
        }
    }};
}

#[derive(Debug, PartialEq, Clone)]
enum OutputStatusKind {
    Success,
    SkipRest,
    Abort(String),
    SpeculativeExecutionAbortError,
    DelayedFieldsCodeInvariantError,
    None,
}

struct OutputWrapper<T: Transaction, O: TransactionOutput<Txn = T>> {
    output: Option<O>,
    maybe_read_write_summary: Option<ReadWriteSummary<T>>,
    maybe_approx_output_size: Option<u64>,
    output_status_kind: OutputStatusKind,
}

impl<T: Transaction, O: TransactionOutput<Txn = T>> OutputWrapper<T, O> {
    fn empty_with_status(output_status_kind: OutputStatusKind) -> Self {
        Self {
            output: None,
            maybe_read_write_summary: None,
            maybe_approx_output_size: None,
            output_status_kind,
        }
    }

    fn from_execution_status<E: Debug>(
        output: ExecutionStatus<O, E>,
        read_set: &TxnInput<T>,
        block_gas_limit_type: &BlockGasLimitType,
        user_txn_bytes_len: u64,
    ) -> Result<Self, PanicError> {
        let is_skip_rest = matches!(output, ExecutionStatus::SkipRest(_));

        Ok(match output {
            ExecutionStatus::Success(output) | ExecutionStatus::SkipRest(output) => {
                let output_before_guard = output.before_materialization()?;

                let maybe_approx_output_size =
                    block_gas_limit_type.block_output_limit().map(|_| {
                        output_before_guard.output_approx_size()
                            + if block_gas_limit_type.include_user_txn_size_in_block_output() {
                                user_txn_bytes_len
                            } else {
                                0
                            }
                    });

                let maybe_read_write_summary =
                    block_gas_limit_type.conflict_penalty_window().map(|_| {
                        ReadWriteSummary::new(
                            read_set.get_read_summary(),
                            output_before_guard.get_write_summary(),
                        )
                    });
                drop(output_before_guard);

                Self {
                    output: Some(output),
                    maybe_approx_output_size,
                    maybe_read_write_summary,
                    output_status_kind: if is_skip_rest {
                        OutputStatusKind::SkipRest
                    } else {
                        OutputStatusKind::Success
                    },
                }
            },
            ExecutionStatus::Abort(err) => {
                Self::empty_with_status(OutputStatusKind::Abort(format!("{:?}", err)))
            },
            ExecutionStatus::SpeculativeExecutionAbortError(_) => {
                Self::empty_with_status(OutputStatusKind::SpeculativeExecutionAbortError)
            },
            ExecutionStatus::DelayedFieldsCodeInvariantError(_) => {
                Self::empty_with_status(OutputStatusKind::DelayedFieldsCodeInvariantError)
            },
        })
    }

    fn take_output(&mut self) -> Result<O, PanicError> {
        self.check_success_or_skip_status()?;

        self.output.take().ok_or_else(|| {
            code_invariant_error("[BlockSTM]: Output must be recorded after execution")
        })
    }

    fn check_success_or_skip_status(&self) -> Result<&O, PanicError> {
        if self.output_status_kind != OutputStatusKind::Success
            && self.output_status_kind != OutputStatusKind::SkipRest
        {
            return Err(code_invariant_error(format!(
                "Output status {:?}!= success or skip rest",
                self.output_status_kind
            )));
        }

        Ok(self
            .output
            .as_ref()
            .expect("Output must be set when status is success or skip rest"))
    }
}

pub struct TxnLastInputOutput<T: Transaction, O: TransactionOutput<Txn = T>> {
    inputs: Vec<CachePadded<Mutex<Option<Arc<TxnInput<T>>>>>>, // txn_idx -> input (read set).

    output_wrappers: Vec<CachePadded<Mutex<OutputWrapper<T, O>>>>,
    // 记录交易最新 incarnation 是否因并行执行的推测性而失败。`Relaxed` 足够，因为该标志只随
    // 对应交易索引的读集一起读取，不用于跨线程发布 output 内容。
    speculative_failures: Vec<CachePadded<AtomicBool>>,
}

impl<T: Transaction, O: TransactionOutput<Txn = T>> TxnLastInputOutput<T, O> {
    /// 这里传入的 `num_txns` 通常大于 block 中的普通交易数；当前会额外多 1 个槽位，用于
    /// block epilogue 交易。
    pub fn new(num_txns: TxnIndex) -> Self {
        Self {
            inputs: (0..num_txns)
                .map(|_| CachePadded::new(Mutex::new(None)))
                .collect(),
            output_wrappers: (0..num_txns)
                .map(|_| {
                    CachePadded::new(Mutex::new(OutputWrapper::empty_with_status(
                        OutputStatusKind::None,
                    )))
                })
                .collect(),
            speculative_failures: (0..num_txns)
                .map(|_| CachePadded::new(AtomicBool::new(false)))
                .collect(),
        }
    }

    pub(crate) fn record<E: Debug>(
        &self,
        txn_idx: TxnIndex,
        input: TxnInput<T>,
        output: ExecutionStatus<O, E>,
        block_gas_limit_type: &BlockGasLimitType,
        user_txn_bytes_len: u64,
    ) -> Result<(), PanicError> {
        self.speculative_failures[txn_idx as usize].store(false, Ordering::Relaxed);
        *self.output_wrappers[txn_idx as usize].lock() = OutputWrapper::from_execution_status(
            output,
            &input,
            block_gas_limit_type,
            user_txn_bytes_len,
        )?;
        *self.inputs[txn_idx as usize].lock() = Some(Arc::new(input));

        Ok(())
    }

    pub(crate) fn record_speculative_failure(&self, txn_idx: TxnIndex) {
        self.speculative_failures[txn_idx as usize].store(true, Ordering::Relaxed);
    }

    pub fn fetch_exchanged_data(
        &self,
        key: &T::Key,
        txn_idx: TxnIndex,
    ) -> Result<(TriompheArc<T::Value>, TriompheArc<MoveTypeLayout>), PanicError> {
        let guard = self.inputs[txn_idx as usize].lock();
        let input = guard.as_ref().ok_or_else(|| {
            code_invariant_error("Read must be recorded before fetching exchanged data".to_string())
        })?;
        let data_read = input.get_by_kind(key, None, ReadKind::Value);
        if let Some(DataRead::Versioned(_, value, Some(layout))) = data_read {
            Ok((value, layout))
        } else {
            Err(code_invariant_error(format!(
                "Read value needing exchange {:?} not in Exchanged format",
                data_read
            )))
        }
    }

    // 返回最新读集，同时返回该交易最新 incarnation 是否发生过推测失败。
    pub(crate) fn read_set(&self, txn_idx: TxnIndex) -> Option<(Arc<TxnInput<T>>, bool)> {
        let input = Arc::clone(self.inputs[txn_idx as usize].lock().as_ref()?);
        let speculative_failure =
            self.speculative_failures[txn_idx as usize].load(Ordering::Relaxed);
        Some((input, speculative_failure))
    }

    // 应在持有 commit lock 且 txn_idx 正在提交时调用。
    //
    // block epilogue 交易需要单独记录 fee statement，因为已记录 output 可能被 materialization
    // 取走，而 materialization 可与 block epilogue 交易并发。
    //
    // 该流程会判断是否需要创建 block epilogue 交易。只有同时满足以下条件才会创建：
    // (1) block 中最后一笔交易已经提交；如果后面还有交易，它们必须全部被 skip。
    // (2) 最后一笔交易没有产生 new epoch event。
    // 为避免不必要地检查事件，只有满足 (1) 时才检查 (2)。
    pub(crate) fn commit(
        &self,
        txn_idx: TxnIndex,
        num_txns: TxnIndex,
        num_workers: usize,
        block_limit_processor: &mut BlockGasLimitProcessor<T>,
        maybe_block_epilogue_txn_idx: &ExplicitSyncWrapper<Option<TxnIndex>>,
        scheduler: &SchedulerWrapper,
    ) -> Result<(), PanicOr<ParallelBlockExecutionError>> {
        let mut output_wrapper = self.output_wrappers[txn_idx as usize].lock();
        let maybe_read_write_summary = output_wrapper.maybe_read_write_summary.take();

        // 以下状态不能提交交易：
        // - 推测错误必须已经导致 validation 失败。
        // - delayed field code error 会直接传播错误，不会完成执行；FatalVMError/abort 同理。
        // - None 表示没有可提交 output。
        // check_success_or_skip_status 会为这些情况返回不变量错误，但 Abort 需要先单独处理。
        if let OutputStatusKind::Abort(msg) = &output_wrapper.output_status_kind {
            // VM 返回不可恢复错误。
            error!(
                "FatalVMError from parallel execution {:?} at txn {}",
                msg, txn_idx
            );
            return Err(PanicOr::Or(ParallelBlockExecutionError::FatalVMError));
        }
        let output_before_guard = output_wrapper
            .check_success_or_skip_status()?
            .before_materialization()?;

        let (mut skips_rest, mut must_create_epilogue_txn) =
            if output_wrapper.output_status_kind == OutputStatusKind::SkipRest {
                (true, !output_before_guard.has_new_epoch_event())
            } else {
                assert!(output_wrapper.output_status_kind == OutputStatusKind::Success);
                (
                    false,
                    txn_idx == num_txns - 1 && !output_before_guard.has_new_epoch_event(),
                )
            };
        let fee_statement = output_before_guard.fee_statement();

        // 对已提交交易累计 gas/输出大小/冲突惩罚相关成本。
        block_limit_processor.accumulate_fee_statement(
            fee_statement,
            maybe_read_write_summary,
            output_wrapper.maybe_approx_output_size,
        );

        if txn_idx < num_txns - 1
            && block_limit_processor.should_end_block_parallel()
            && !skips_rest
        {
            if output_wrapper.output_status_kind == OutputStatusKind::Success {
                must_create_epilogue_txn |= !output_before_guard.has_new_epoch_event();
                drop(output_before_guard);
                output_wrapper.output_status_kind = OutputStatusKind::SkipRest;
            }
            skips_rest = true;
        }

        // 先加入 post-commit 队列再 halt，让 SchedulerV2 即使进入 halted 状态也能自然观察并处理
        // post-commit 任务。
        scheduler.add_to_post_commit(txn_idx)?;

        // 注意：txn_idx 加入 post-commit 队列后，就不能再假设该索引仍保存 output。出于效率考虑，
        // post-commit materialization 会取走 output，而不是 clone 一份用于并行后处理。

        // panic error 会让并行执行 halt 并可能 fallback；下面则是无错误的设计性 halt：
        // a) 所有交易都已进入提交调度；或
        // b) 某笔交易之后触发 skip_rest。
        // 也就是，要么全部交易已提交，要么某个已提交交易导致提前结束。
        if (txn_idx + 1 == num_txns || skips_rest) && scheduler.halt() {
            block_limit_processor.finish_parallel_update_counters_and_log_info(
                txn_idx + 1,
                num_txns,
                num_workers,
            );

            // failpoint 在最后一笔已提交交易处触发错误，用于测试下一笔交易是否被正确处理。
            fail_point!("commit-all-halt-err", |_| Err(code_invariant_error(
                "fail points: Last committed transaction halted"
            )
            .into()));
        }

        if must_create_epilogue_txn {
            *maybe_block_epilogue_txn_idx.acquire().dereference_mut() = Some(txn_idx + 1);
        }

        Ok(())
    }

    pub(crate) fn notify_listener<L: TransactionCommitHook>(
        &self,
        txn_idx: TxnIndex,
        txn_listener: &L,
    ) -> Result<(), PanicError> {
        let output_wrapper = self.output_wrappers[txn_idx as usize].lock();
        match output_wrapper.output_status_kind {
            OutputStatusKind::Success | OutputStatusKind::SkipRest => {
                txn_listener.on_transaction_committed(
                    txn_idx,
                    output_wrapper
                        .output
                        .as_ref()
                        .expect("Output must be set when status is success or skip rest")
                        .committed_output(),
                );
            },
            OutputStatusKind::Abort(_) => {
                txn_listener.on_execution_aborted(txn_idx);
            },
            OutputStatusKind::SpeculativeExecutionAbortError
            | OutputStatusKind::DelayedFieldsCodeInvariantError
            | OutputStatusKind::None => {
                return Err(code_invariant_error(format!(
                    "Unexpected output status kind {:?}",
                    output_wrapper.output_status_kind
                )));
            },
        }

        Ok(())
    }

    pub(crate) fn for_each_resource_key_no_aggregator_v1(
        &self,
        txn_idx: TxnIndex,
        mut callback: impl FnMut(&T::Key) -> Result<(), PanicError>,
    ) -> Result<(), PanicError> {
        let output_wrapper = self.output_wrappers[txn_idx as usize].lock();
        if let Some(output) = output_wrapper.output.as_ref() {
            output
                .before_materialization()?
                .for_each_resource_key_no_aggregator_v1(&mut callback)?;
        }

        Ok(())
    }

    /// 如果 callback 返回错误，则把该错误向上传播。
    pub(crate) fn for_each_resource_group_key_and_tags(
        &self,
        txn_idx: TxnIndex,
        mut callback: impl FnMut(&T::Key, HashSet<&T::Tag>) -> Result<(), PanicError>,
    ) -> Result<(), PanicError> {
        let output_wrapper = self.output_wrappers[txn_idx as usize].lock();
        if let Some(output) = output_wrapper.output.as_ref() {
            output
                .before_materialization()?
                .for_each_resource_group_key_and_tags(&mut callback)?;
        }

        Ok(())
    }

    pub(crate) fn modified_group_key_and_tags_cloned(
        &self,
        txn_idx: TxnIndex,
    ) -> Vec<(T::Key, HashSet<T::Tag>)> {
        with_success_or_skip_rest!(self, txn_idx, legacy_v1_resource_group_tags, vec![])
            .expect("Output must be set")
    }

    // 从交易输出中提取执行期间写入或更新过的 resource path（key）。这里不包含 group key；
    // bool 表示该 resource 是否作为 AggregatorV1 使用。仅 BlockSTMv1 使用；BlockSTMv2 使用
    // 下面的 modified_resource_keys_no_aggregator_v1 和 modified_aggregator_v1_keys。
    pub(crate) fn modified_resource_keys(
        &self,
        txn_idx: TxnIndex,
    ) -> Option<impl Iterator<Item = (T::Key, bool)>> {
        with_success_or_skip_rest!(
            self,
            txn_idx,
            |t| {
                let inner = t.before_materialization().expect("Output must be set");
                Some(
                    inner
                        .resource_write_set()
                        .into_iter()
                        .map(|(k, (_, _))| (k, false))
                        .chain(
                            inner
                                .aggregator_v1_write_set()
                                .into_keys()
                                .map(|k| (k, true)),
                        )
                        .chain(
                            inner
                                .aggregator_v1_delta_set()
                                .into_keys()
                                .map(|k| (k, true)),
                        ),
                )
            },
            None
        )
    }

    pub(crate) fn modified_aggregator_v1_keys(
        &self,
        txn_idx: TxnIndex,
    ) -> Option<impl Iterator<Item = T::Key>> {
        with_success_or_skip_rest!(
            self,
            txn_idx,
            |t| {
                let inner = t.before_materialization().expect("Output must be set");
                Some(
                    inner
                        .aggregator_v1_write_set()
                        .into_keys()
                        .chain(inner.aggregator_v1_delta_set().into_keys()),
                )
            },
            None
        )
    }

    // output 必须是 Success 或 SkipRest，否则返回不变量错误。
    pub(crate) fn publish_module_write_set(
        &self,
        txn_idx: TxnIndex,
        global_module_cache: &GlobalModuleCache<
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        runtime_environment: &RuntimeEnvironment,
        scheduler: &SchedulerWrapper<'_>,
    ) -> Result<bool, PanicError> {
        let output_wrapper = self.output_wrappers[txn_idx as usize].lock();
        let output_before_guard = output_wrapper
            .check_success_or_skip_status()?
            .before_materialization()?;

        let mut published = false;
        let mut module_ids_for_v2 = BTreeSet::new();
        for write in output_before_guard.module_write_set().values() {
            published = true;
            if scheduler.is_v2() {
                module_ids_for_v2.insert(write.module_id().clone());
            }
            add_module_write_to_module_cache::<T>(
                write,
                txn_idx,
                runtime_environment,
                global_module_cache,
                versioned_cache.module_cache(),
            )?;
        }
        if published {
            // 模块发布后再记录 validation requirements，确保后续交易按新模块版本校验。
            scheduler.record_validation_requirements(txn_idx, module_ids_for_v2)?;
        }
        Ok(published)
    }

    pub(crate) fn delayed_field_keys(
        &self,
        txn_idx: TxnIndex,
    ) -> Option<impl Iterator<Item = DelayedFieldID>> {
        with_success_or_skip_rest!(
            self,
            txn_idx,
            |t| Some(
                t.before_materialization()
                    .expect("Output must be set")
                    .delayed_field_change_set()
                    .into_keys()
            ),
            None
        )
    }

    pub(crate) fn reads_needing_delayed_field_exchange(
        &self,
        txn_idx: TxnIndex,
    ) -> Vec<(T::Key, StateValueMetadata, TriompheArc<MoveTypeLayout>)> {
        with_success_or_skip_rest!(self, txn_idx, reads_needing_delayed_field_exchange, vec![])
            .expect("Output must be set")
    }

    pub(crate) fn group_reads_needing_delayed_field_exchange(
        &self,
        txn_idx: TxnIndex,
    ) -> Vec<(T::Key, StateValueMetadata)> {
        with_success_or_skip_rest!(
            self,
            txn_idx,
            group_reads_needing_delayed_field_exchange,
            vec![]
        )
        .expect("Output must be set")
    }

    pub(crate) fn aggregator_v1_delta_keys(
        &self,
        txn_idx: TxnIndex,
    ) -> Option<impl Iterator<Item = T::Key>> {
        with_success_or_skip_rest!(
            self,
            txn_idx,
            |t| Some(
                t.before_materialization()
                    .expect("Output must be set")
                    .aggregator_v1_delta_set()
                    .into_keys()
            ),
            None
        )
    }

    pub(crate) fn resource_group_metadata_ops(&self, txn_idx: TxnIndex) -> Vec<(T::Key, T::Value)> {
        with_success_or_skip_rest!(self, txn_idx, resource_group_metadata_ops, vec![])
            .expect("Output must be set")
    }

    pub(crate) fn events(
        &self,
        txn_idx: TxnIndex,
    ) -> Box<dyn Iterator<Item = (T::Event, Option<MoveTypeLayout>)>> {
        with_success_or_skip_rest!(
            self,
            txn_idx,
            |t| Box::new(
                t.before_materialization()
                    .expect("Output must be set")
                    .get_events()
                    .into_iter()
            ),
            Box::new(empty())
        )
    }

    pub(crate) fn resource_write_set(
        &self,
        txn_idx: TxnIndex,
    ) -> Result<
        HashMap<T::Key, (TriompheArc<T::Value>, Option<TriompheArc<MoveTypeLayout>>)>,
        PanicError,
    > {
        with_success_or_skip_rest!(self, txn_idx, resource_write_set, HashMap::new())
    }

    // 交易提交时调用，用于把已 materialized aggregator value 对应的 WriteOps（来自记录在最终输出中
    // 的 deltas）以及 finalized group updates 写回 output。
    pub(crate) fn record_materialized_txn_output(
        &self,
        txn_idx: TxnIndex,
        delta_writes: Vec<(T::Key, WriteOp)>,
        patched_resource_write_set: Vec<(T::Key, T::Value)>,
        patched_events: Vec<T::Event>,
    ) -> Result<Trace, PanicError> {
        with_success_or_skip_rest!(
            self,
            txn_idx,
            |mut t| t.incorporate_materialized_txn_output(
                delta_writes,
                patched_resource_write_set,
                patched_events
            ),
            Ok(Trace::empty())
        )
    }

    // 必须在并行执行完成后调用；该方法会取走 output 的所有权。
    pub(crate) fn take_output(&self, txn_idx: TxnIndex) -> Result<O, PanicError> {
        self.output_wrappers[txn_idx as usize].lock().take_output()
    }
}
