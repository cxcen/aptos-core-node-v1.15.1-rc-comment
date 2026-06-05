// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::render::Render;
use aptos_gas_algebra::{AbstractValueSize, Fee, GasScalingFactor, InternalGas, NumBytes};
use aptos_types::state_store::state_key::StateKey;
use move_binary_format::{file_format::CodeOffset, file_format_common::Opcodes};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use move_vm_types::gas::DependencyKind;
use smallvec::{smallvec, SmallVec};

/// 函数执行期间 profiler 观察到的事件，以及该事件在底层 gas meter 中实际扣到的成本。
///
/// 这些事件构成诊断日志：它们描述扣费发生在哪里，但不会重新定义 gas 规则，也不会在
/// 回放时再次扣费。
#[derive(Debug, Clone)]
pub enum ExecutionGasEvent {
    /// 表示 program counter 移动到某个 offset 的特殊事件。
    ///
    /// branch 指令会发出该事件；重建控制流和渲染 profile 栈时需要它。
    Loc(CodeOffset),
    Bytecode {
        op: Opcodes,
        cost: InternalGas,
    },
    Call(CallFrame),
    CallNative {
        module_id: ModuleId,
        fn_name: Identifier,
        ty_args: Vec<TypeTag>,
        cost: InternalGas,
    },
    LoadResource {
        addr: AccountAddress,
        ty: TypeTag,
        cost: InternalGas,
    },
    CreateTy {
        cost: InternalGas,
    },
}

/// 调用帧的名称，可以是脚本、函数或批量交易根节点。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum FrameName {
    Script,
    Function {
        module_id: ModuleId,
        name: Identifier,
        ty_args: Vec<TypeTag>,
    },
    TransactionBatch,
}

/// 一次调用的 profile 帧，包含帧名以及该调用期间发生的所有 gas 观测事件。
#[derive(Debug, Clone)]
pub struct CallFrame {
    pub name: FrameName,
    pub events: Vec<ExecutionGasEvent>,
    /// 累计 native 函数通过直接 meter 路径扣到的 gas；非 native 帧保持为 0。
    pub native_gas: InternalGas,
}

/// 对 storage item 执行的写操作类型。
///
/// 可能值包括创建、修改和删除。
#[derive(Debug, Clone)]
pub enum WriteOpType {
    Creation,
    Modification,
    Deletion,
}

/// 写操作的 transient IO 成本，单位是 internal gas。
#[derive(Debug, Clone)]
pub struct WriteTransient {
    pub key: StateKey,
    pub op_type: WriteOpType,
    pub cost: InternalGas,
}

/// 写操作的 storage fee 成本和 refund，单位是 `Fee`。
#[derive(Debug, Clone)]
pub struct WriteStorage {
    pub key: StateKey,
    pub op_type: WriteOpType,
    pub cost: Fee,
    pub refund: Fee,
}

/// event 的 transient IO 成本，单位是 internal gas。
#[derive(Debug, Clone)]
pub struct EventTransient {
    pub ty: TypeTag,
    pub cost: InternalGas,
}

#[derive(Debug, Clone)]
/// event 的 storage fee 成本，单位是 `Fee`。
pub struct EventStorage {
    pub ty: TypeTag,
    pub cost: Fee,
}

#[derive(Debug, Clone)]
/// 依赖模块加载的成本记录。
pub struct Dependency {
    pub kind: DependencyKind,
    pub id: ModuleId,
    pub size: NumBytes,
    pub cost: InternalGas,
}

impl Dependency {
    pub(crate) fn render(&self) -> String {
        let kind = match self.kind {
            DependencyKind::New => " (new)",
            DependencyKind::Existing => "",
        };
        format!("{}{}", Render(&self.id), kind,)
    }
}

/// 一笔交易的 execution 和 IO gas 明细。
///
/// `execution_gas` 和 `io_gas` 对应 gas meter/fee statement 中的总量；其他字段是
/// profiler 记录的分项观测，用于聚合、flamegraph 和一致性检查。storage fee 不属于这个
/// 结构，而是单独放在 [`StorageFees`] 中。
#[derive(Debug, Clone)]
pub struct ExecutionAndIOCosts {
    pub gas_scaling_factor: GasScalingFactor,
    /// Execution gas，对应 FeeStatement::execution_gas_units。
    pub execution_gas: InternalGas,
    /// IO gas，对应 FeeStatement::io_gas_units。
    pub io_gas: InternalGas,

    pub intrinsic_cost: InternalGas,
    pub keyless_cost: InternalGas,
    pub slh_dsa_sha2_128s_cost: InternalGas,
    pub encrypted_txn_decryption_cost: InternalGas,
    pub dependencies: Vec<Dependency>,
    pub call_graph: CallFrame,
    pub transaction_transient: Option<InternalGas>,
    pub events_transient: Vec<EventTransient>,
    pub write_set_transient: Vec<WriteTransient>,
}

#[derive(Debug, Clone)]
/// storage fee 和 refund 的完整明细。
///
/// 这些费用使用 `Fee`/Octa 维度，和 execution/IO internal gas 分开展示。`total` 和
/// `total_refund` 来自 gas meter，分项列表用于解释以及一致性校验。
pub struct StorageFees {
    pub total: Fee,
    pub total_refund: Fee,

    pub write_set_storage: Vec<WriteStorage>,
    pub events: Vec<EventStorage>,
    pub event_discount: Fee,
    pub txn_storage: Fee,
}

/// 一笔交易完整的 gas profile 日志。
///
/// 它包含 execution/IO 明细、storage fee 明细、交易数和峰值内存占用。该结构是观测输出，
/// 供 CLI、测试和可视化工具消费，不改变交易执行结果。
#[derive(Debug, Clone)]
pub struct TransactionGasLog {
    pub exec_io: ExecutionAndIOCosts,
    pub storage: StorageFees,
    pub num_txns: usize,
    pub peak_memory_usage: AbstractValueSize,
}
pub struct GasEventIter<'a> {
    stack: SmallVec<[(&'a CallFrame, usize); 16]>,
}

impl<'a> Iterator for GasEventIter<'a> {
    type Item = &'a ExecutionGasEvent;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.stack.last_mut() {
                None => return None,
                Some((frame, pc)) => {
                    if *pc >= frame.events.len() {
                        self.stack.pop();
                        continue;
                    }

                    let event = &frame.events[*pc];
                    *pc += 1;
                    if let ExecutionGasEvent::Call(child_frame) = event {
                        self.stack.push((child_frame, 0))
                    }
                    return Some(event);
                },
            }
        }
    }
}

impl CallFrame {
    pub fn new_function(module_id: ModuleId, name: Identifier, ty_args: Vec<TypeTag>) -> Self {
        Self {
            name: FrameName::Function {
                module_id,
                name,
                ty_args,
            },
            events: vec![],
            native_gas: 0.into(),
        }
    }

    pub fn new_script() -> Self {
        Self {
            name: FrameName::Script,
            events: vec![],
            native_gas: 0.into(),
        }
    }

    pub fn new_transaction_batch() -> Self {
        Self {
            name: FrameName::TransactionBatch,
            events: vec![],
            native_gas: 0.into(),
        }
    }
}

/// 返回追加到 `check_consistency` 错误中的通用提示。
///
/// 提示文本故意保持通用；CLI 等用户侧工具会在外层追加自己的修复或绕过说明。
const LIKELY_BUG_NOTE: &str = "This very likely indicates a bug in the gas profiler. \
    Please report at https://github.com/aptos-labs/aptos-core/issues.";

impl StorageFees {
    /// 如果记录的 storage fee/refund 分项能加总到 gas meter 报告的总量，则返回 `Ok(())`。
    ///
    /// 否则返回第一个检测到的不一致。这个检查只验证 profiler 日志内部是否和 meter
    /// 结果一致，不重新定价 storage，也不修改实际扣费。
    pub fn check_consistency(&self) -> anyhow::Result<()> {
        let mut total = Fee::zero();
        let mut total_refund = Fee::zero();

        for write in &self.write_set_storage {
            total += write.cost;
            total_refund += write.refund;
        }

        for event in &self.events {
            total += event.cost;
        }

        total += self.txn_storage;

        if total != self.total {
            return Err(anyhow::anyhow!(
                "Storage fees do not add up (gas meter: {}, calculated: {}). {LIKELY_BUG_NOTE}",
                self.total,
                total,
            ));
        }
        if total_refund != self.total_refund {
            return Err(anyhow::anyhow!(
                "Storage refunds do not add up (gas meter: {}, calculated: {}). {LIKELY_BUG_NOTE}",
                self.total_refund,
                total_refund,
            ));
        }
        Ok(())
    }

    /// 如果 [`Self::check_consistency`] 失败则 panic。
    ///
    /// 供测试和内部工具等需要严格行为的调用者使用。
    pub(crate) fn assert_consistency(&self) {
        if let Err(err) = self.check_consistency() {
            panic!("{}", err);
        }
    }
}

impl ExecutionAndIOCosts {
    /// 返回 execution gas 与 IO gas 的总和。
    pub fn total(&self) -> InternalGas {
        self.execution_gas + self.io_gas
    }

    #[allow(clippy::needless_lifetimes)]
    pub fn gas_events<'a>(&'a self) -> GasEventIter<'a> {
        GasEventIter {
            stack: smallvec![(&self.call_graph, 0)],
        }
    }

    /// 如果 profiler 记录的 execution/IO 分项能加总到 gas meter 报告的总量，则返回 `Ok(())`。
    ///
    /// 否则返回描述差异的错误。该检查用于发现 profiler 漏记或重复记录事件，不会重新执行
    /// 交易，也不会重新扣 gas。
    pub fn check_consistency(&self) -> anyhow::Result<()> {
        use ExecutionGasEvent::{Bytecode, Call, CallNative, CreateTy, LoadResource, Loc};

        let mut total = InternalGas::zero();

        total += self.intrinsic_cost;
        total += self.keyless_cost;
        total += self.slh_dsa_sha2_128s_cost;
        total += self.encrypted_txn_decryption_cost;

        for dep in &self.dependencies {
            total += dep.cost;
        }

        for op in self.gas_events() {
            match op {
                Loc(..) | Call(..) => (),
                Bytecode { cost, .. }
                | CallNative { cost, .. }
                | LoadResource { cost, .. }
                | CreateTy { cost, .. } => total += *cost,
            }
        }

        if let Some(cost) = self.transaction_transient {
            total += cost;
        }

        for event in &self.events_transient {
            total += event.cost;
        }

        for write in &self.write_set_transient {
            total += write.cost;
        }

        if total != self.total() {
            return Err(anyhow::anyhow!(
                "Execution & IO costs do not add up (gas meter: {}, calculated: {}). {LIKELY_BUG_NOTE}",
                self.total(),
                total,
            ));
        }
        Ok(())
    }

    /// 如果 [`Self::check_consistency`] 失败则 panic。
    ///
    /// 供测试和内部工具等需要严格行为的调用者使用。
    pub(crate) fn assert_consistency(&self) {
        if let Err(err) = self.check_consistency() {
            panic!("{}", err);
        }
    }
}

impl TransactionGasLog {
    pub fn entry_point(&self) -> &FrameName {
        &self.exec_io.call_graph.name
    }
}
