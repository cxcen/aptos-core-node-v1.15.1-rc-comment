// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::change_set::WriteOpInfo;
use aptos_types::{
    state_store::state_key::StateKey,
    write_set::{TransactionWrite, WriteOp, WriteOpSize},
};
use move_binary_format::errors::{PartialVMError, PartialVMResult};
use move_core_types::{
    account_address::AccountAddress, identifier::IdentStr, language_storage::ModuleId,
    vm_status::StatusCode,
};
use move_vm_runtime::ModuleStorage;
use std::collections::BTreeMap;

/// 单个已发布 module 的写入。
///
/// `StateKey` 决定 storage 写入位置，而 `ModuleId` 保留 Move loader/module storage 需要的
/// address 和 module name。VM output 在转换为 storage `ChangeSet` 前单独保存 module writes，
/// 以便执行 backward-compatibility checks、计算旧 module size 并在 reconfiguration 后处理缓存失效。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ModuleWrite<V> {
    id: ModuleId,
    write_op: V,
}

impl<V: TransactionWrite> ModuleWrite<V> {
    /// 创建 module write，并把 `ModuleId` 与底层 write op 绑定在一起。
    pub fn new(id: ModuleId, write_op: V) -> Self {
        Self { id, write_op }
    }

    /// 返回被写入 module 的发布地址。
    pub fn module_address(&self) -> &AccountAddress {
        self.id.address()
    }

    pub fn module_id(&self) -> &ModuleId {
        &self.id
    }

    /// 返回被写入 module 的名称。
    pub fn module_name(&self) -> &IdentStr {
        self.id.name()
    }

    /// 返回 published module 对应 write 的可变引用，用于 storage pricing 填充 metadata。
    pub fn write_op_mut(&mut self) -> &mut V {
        &mut self.write_op
    }

    /// 返回 published module 对应 write 的只读引用。
    pub fn write_op(&self) -> &V {
        &self.write_op
    }

    /// 消费 `ModuleWrite` 并返回底层 write op。
    pub fn into_write_op(self) -> V {
        self.write_op
    }

    /// 拆出 module identifier 和对应操作。
    pub fn unpack(self) -> (ModuleId, V) {
        (self.id, self.write_op)
    }
}

/// 单笔交易发布或更新的 modules 集合。
///
/// 该集合与 resource writes 分开保存，直到 `VMChangeSet` 转换成 storage `ChangeSet` 时再合并。
/// 这样 module publishing 的 read-before-write、loader 缓存和旧 module size 计费逻辑不会混入普通资源路径。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ModuleWriteSet {
    writes: BTreeMap<StateKey, ModuleWrite<WriteOp>>,
}

impl ModuleWriteSet {
    pub fn empty() -> Self {
        Self {
            writes: BTreeMap::new(),
        }
    }

    pub fn new(writes: BTreeMap<StateKey, ModuleWrite<WriteOp>>) -> Self {
        Self { writes }
    }

    pub fn into_write_ops(self) -> impl IntoIterator<Item = (StateKey, WriteOp)> {
        self.writes.into_iter().map(|(k, w)| (k, w.into_write_op()))
    }

    pub fn writes(&self) -> &BTreeMap<StateKey, ModuleWrite<WriteOp>> {
        &self.writes
    }

    pub fn num_write_ops(&self) -> usize {
        self.writes.len()
    }

    pub fn write_set_size_iter(&self) -> impl Iterator<Item = (&StateKey, WriteOpSize)> {
        self.writes
            .iter()
            .map(|(k, v)| (k, v.write_op().write_op_size()))
    }

    pub fn write_op_info_iter_mut<'a>(
        &'a mut self,
        module_storage: &'a impl ModuleStorage,
    ) -> impl Iterator<Item = PartialVMResult<WriteOpInfo<'a>>> {
        self.writes.iter_mut().map(move |(key, write)| {
            // 这里可以不计量读取旧 module size，前提如下：
            //
            // INVARIANT:
            //   若 key K 有 module write，则该 module 在存在时已经为了 backward-compatibility checks
            //   被读取过；如果此前不存在，旧大小读取会返回 None。由于 key K 已经走过 loader/module
            //   storage 的读取路径，对应读取成本已被计量，这里只是为 storage pricing 取历史大小。
            let prev_size = module_storage
                .unmetered_get_module_size(write.module_address(), write.module_name())
                .map_err(|e| e.to_partial())?
                .unwrap_or(0) as u64;
            Ok(WriteOpInfo {
                key,
                op_size: write.write_op().write_op_size(),
                prev_size,
                metadata_mut: write.write_op_mut().metadata_mut(),
            })
        })
    }

    pub fn is_empty(&self) -> bool {
        self.writes().is_empty()
    }

    pub fn is_empty_or_invariant_violation(&self) -> PartialVMResult<()> {
        if !self.is_empty() {
            return Err(PartialVMError::new(
                StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
            ));
        }
        Ok(())
    }
}
