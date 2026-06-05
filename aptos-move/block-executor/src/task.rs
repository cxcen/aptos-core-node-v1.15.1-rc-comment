// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::types::InputOutputKey;
use aptos_aggregator::{
    delayed_change::DelayedChange, delta_change_set::DeltaOp, resolver::TAggregatorV1View,
};
use aptos_mvhashmap::types::TxnIndex;
use aptos_types::{
    error::PanicError,
    fee_statement::FeeStatement,
    state_store::{state_value::StateValueMetadata, TStateView},
    transaction::{
        AuxiliaryInfoTrait, BlockExecutableTransaction as Transaction,
        TransactionOutput as TypesTransactionOutput,
    },
    write_set::WriteOp,
};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_types::{
    module_and_script_storage::code_storage::AptosCodeStorage,
    module_write_set::ModuleWrite,
    resolver::{
        BlockSynchronizationKillSwitch, ResourceGroupSize, TExecutorView, TResourceGroupView,
    },
};
use move_core_types::{value::MoveTypeLayout, vm_status::StatusCode};
use move_vm_runtime::execution_tracing::Trace;
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use once_cell::sync::OnceCell;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Debug,
};
use triomphe::Arc as TriompheArc;

/// 单笔交易执行后的状态。
#[derive(Debug)]
pub enum ExecutionStatus<O, E> {
    /// 交易执行成功，并产生可进入后续校验/提交路径的输出。
    Success(O),
    /// 交易执行期间遇到不可恢复错误；Block-STM 应停止执行并把错误返回给调用方。
    Abort(E),
    /// 交易执行成功，但会跳过列表中后续交易的执行。
    SkipRest(O),
    /// 交易检测到自身基于推测读取进入不一致状态，需要重新执行。
    SpeculativeExecutionAbortError(String),
    /// 交易执行期间发现 delayed fields 相关代码不变量错误；这只能由实现 bug 触发。
    DelayedFieldsCodeInvariantError(String),
}

/// 对交易读写集合的推断结果，用于冲突/热状态等不需要完整输出的路径。
pub struct Accesses<K> {
    pub keys_read: Vec<K>,
    pub keys_written: Vec<K>,
}

/// 单线程交易 executor 的抽象。
///
/// Block-STM worker 会为每个线程初始化一个实现，并把当前推测 view、交易和辅助信息传入执行。
/// 实现必须把可重试的推测冲突转成 `SpeculativeExecutionAbortError`，把不可恢复错误转成
/// `Abort`。
pub trait ExecutorTask {
    /// 交易类型及其关联 key/value/tag/event 类型。
    type Txn: Transaction;

    /// 交易辅助信息类型。
    type AuxiliaryInfo: AuxiliaryInfoTrait;

    /// 交易输出类型，包含该交易的状态写入、事件、gas/fee 等副作用。
    type Output: TransactionOutput<Txn = Self::Txn> + 'static;

    /// executor 无法继续处理当前 block、需要中止时返回的错误类型。
    type Error: Debug + Clone + Send + Sync + Eq + 'static;

    /// 创建交易 executor 实例。
    fn init(
        environment: &AptosEnvironment,
        state_view: &impl TStateView<Key = <Self::Txn as Transaction>::Key>,
        // 为 true 时，user payload 的部分 runtime checks 可能不会在执行时完成；执行 trace 会被
        // 收集起来，之后在 Block-STM post-commit 并行处理中异步 replay 并补充检查。
        //
        // 注意：VM 会按每笔交易的 entrypoint 决定是否真的延后这些检查。
        async_runtime_checks_enabled: bool,
    ) -> Self;

    /// 在给定当前状态 view 的情况下执行单笔交易。
    ///
    /// 该 view 可能是推测的：读取会先看 MVHashMap 的前序版本，再落到底层 storage。实现需要
    /// 尊重 `BlockSynchronizationKillSwitch`，在调度器要求中断或交易被 abort 时尽快返回。
    fn execute_transaction(
        &self,
        view: &(impl TExecutorView<
            <Self::Txn as Transaction>::Key,
            <Self::Txn as Transaction>::Tag,
            MoveTypeLayout,
            <Self::Txn as Transaction>::Value,
        > + TResourceGroupView<
            GroupKey = <Self::Txn as Transaction>::Key,
            ResourceTag = <Self::Txn as Transaction>::Tag,
            Layout = MoveTypeLayout,
        > + AptosCodeStorage
              + BlockSynchronizationKillSwitch),
        txn: &Self::Txn,
        auxiliary_info: &Self::AuxiliaryInfo,
        txn_idx: TxnIndex,
    ) -> ExecutionStatus<Self::Output, Self::Error>;

    fn is_transaction_dynamic_change_set_capable(txn: &Self::Txn) -> bool;
}

/// 单笔交易在 materialization 之前可读取的输出视图。
pub trait BeforeMaterializationOutput<Txn: Transaction> {
    /// 从输出中取得普通资源写入；模块写入和 aggregator_v1 写入通过独立接口获取。
    fn resource_write_set(
        &self,
    ) -> HashMap<Txn::Key, (TriompheArc<Txn::Value>, Option<TriompheArc<MoveTypeLayout>>)>;

    fn module_write_set(&self) -> &BTreeMap<Txn::Key, ModuleWrite<Txn::Value>>;

    fn aggregator_v1_write_set(&self) -> BTreeMap<Txn::Key, Txn::Value>;

    /// 从输出中取得 aggregator V1 delta 集合。
    fn aggregator_v1_delta_set(&self) -> BTreeMap<Txn::Key, DeltaOp>;

    /// 从输出中取得 delayed field 变更集合。
    fn delayed_field_change_set(&self) -> BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>>;

    fn reads_needing_delayed_field_exchange(
        &self,
    ) -> Vec<(Txn::Key, StateValueMetadata, TriompheArc<MoveTypeLayout>)>;

    fn group_reads_needing_delayed_field_exchange(&self) -> Vec<(Txn::Key, StateValueMetadata)>;

    /// 从输出中取得交易事件。
    fn get_events(&self) -> Vec<(Txn::Event, Option<MoveTypeLayout>)>;

    fn resource_group_write_set(
        &self,
    ) -> HashMap<
        Txn::Key,
        (
            Txn::Value,
            ResourceGroupSize,
            BTreeMap<Txn::Tag, (Txn::Value, Option<TriompheArc<MoveTypeLayout>>)>,
        ),
    >;

    fn for_each_resource_key_no_aggregator_v1(
        &self,
        callback: &mut dyn FnMut(&Txn::Key) -> Result<(), PanicError>,
    ) -> Result<(), PanicError>;

    fn for_each_resource_group_key_and_tags(
        &self,
        // 这里使用 &mut dyn 而不是 impl Trait，是为了绕过一个 rustc 内部编译器错误：
        // https://github.com/rust-lang/rust/issues/145188.
        callback: &mut dyn FnMut(&Txn::Key, HashSet<&Txn::Tag>) -> Result<(), PanicError>,
    ) -> Result<(), PanicError>;

    // 当前先提供 key/metadata 和 key/tag 专用接口，避免为了读取少量信息而克隆整个 resource
    // group write set。TODO: 输出可零拷贝访问后移除这些接口。
    fn resource_group_metadata_ops(&self) -> Vec<(Txn::Key, Txn::Value)> {
        self.resource_group_write_set()
            .into_iter()
            .map(|(key, (op, _, _))| (key, op))
            .collect()
    }

    fn legacy_v1_resource_group_tags(&self) -> Vec<(Txn::Key, HashSet<Txn::Tag>)> {
        self.resource_group_write_set()
            .into_iter()
            .map(|(key, (_, _, group_ops))| (key, group_ops.keys().cloned().collect()))
            .collect()
    }

    /// 返回交易的 fee statement。
    fn fee_statement(&self) -> FeeStatement;

    fn has_new_epoch_event(&self) -> bool;

    /// 返回确定性但近似的输出大小；在创建真实 TransactionOutput 前无法知道精确大小。
    ///
    /// 该值为所有写入（key + write_op）和事件大小之和。
    fn output_approx_size(&self) -> u64;

    fn get_write_summary(&self) -> HashSet<InputOutputKey<Txn::Key, Txn::Tag>>;
}

pub trait AfterMaterializationOutput<Txn: Transaction> {
    /// 返回交易的 fee statement。
    fn fee_statement(&self) -> FeeStatement;

    /// 当且仅当输出包含 new epoch event 时返回 true。
    fn has_new_epoch_event(&self) -> bool;
}

pub trait TransactionOutput: Send + Debug {
    /// 交易类型及其关联 key/value 类型。
    type Txn: Transaction;
    type BeforeMaterializationGuard<'a>: BeforeMaterializationOutput<Self::Txn> + 'a
    where
        Self: 'a;
    type AfterMaterializationGuard<'a>: AfterMaterializationOutput<Self::Txn> + 'a
    where
        Self: 'a;

    // 供交易提交监听器使用，主要服务 sharded executor。
    fn committed_output(&self) -> &OnceCell<TypesTransactionOutput>;

    /// `SkipRest` 信号之后的交易使用的占位输出。
    fn skip_output() -> Self;

    /// 应被丢弃的交易使用的输出。
    fn discard_output(discard_code: StatusCode) -> Self;

    // Materialization 会转换内部保存的交易输出；TransactionOutput 实现可能需要用不同逻辑读取
    // materialization 前后的数据。因此接口通过 guard 类型和链式调用约束调用方，确保使用正确
    // 阶段的方法。
    fn before_materialization<'a>(
        &'a self,
    ) -> Result<Self::BeforeMaterializationGuard<'a>, PanicError>;
    fn after_materialization<'a>(
        &'a self,
    ) -> Result<Self::AfterMaterializationGuard<'a>, PanicError>;

    /// 当且仅当交易状态为 `Keep(Success)` 时返回 true。
    fn is_materialized_and_success(&self) -> bool;
    /// 如果输出已经 materialized（即调用过 `incorporate_materialized_txn_output`）则返回 true，
    /// 否则返回 false。实现也可以在这里检查 trait 实现与调用方约定的不变量。例如当前 block
    /// executor 中最终输出占位符由 `skip_output` 初始化，materialization 前不会被修改；因此
    /// 未 materialized 的输出必须仍是占位符。
    ///
    /// 必须在并发 block 执行完成、且所有需要 materialize 的输出都已完成后调用。目前用于检查
    /// block epilogue 交易的不变量。
    fn check_materialization(&self) -> Result<bool, PanicError>;

    // 下面的方法执行不同类型的 materialization，可能修改内部输出表示。实现时必须保证它们不与
    // accessor 方法并发发生数据竞争。

    /// 当输出准备提交时，每笔交易调用一次。
    ///
    /// 该方法会把 materialized deltas 和 group updates 对应的写入合并进交易输出；这些写入在
    /// materialization 前单独记录在输出中。
    ///
    /// 注意：该方法必须在静默期调用，也就是不能与任何其他访问该输出的方法并发执行。
    fn incorporate_materialized_txn_output(
        &mut self,
        aggregator_v1_writes: Vec<(<Self::Txn as Transaction>::Key, WriteOp)>,
        patched_resource_write_set: Vec<(
            <Self::Txn as Transaction>::Key,
            <Self::Txn as Transaction>::Value,
        )>,
        patched_events: Vec<<Self::Txn as Transaction>::Event>,
    ) -> Result<Trace, PanicError>;

    fn set_txn_output_for_non_dynamic_change_set(&mut self);

    // 注意：这些方法绝不能在并行执行路径中使用。
    fn legacy_sequential_materialize_agg_v1(
        &mut self,
        view: &impl TAggregatorV1View<Identifier = <Self::Txn as Transaction>::Key>,
    );
}
