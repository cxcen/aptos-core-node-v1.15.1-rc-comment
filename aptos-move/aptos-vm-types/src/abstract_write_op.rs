// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::resolver::{ExecutorView, ResourceGroupSize};
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValueMetadata},
    write_set::{TransactionWrite, WriteOp, WriteOpSize},
};
use move_binary_format::errors::PartialVMResult;
use move_core_types::{language_storage::StructTag, value::MoveTypeLayout};
use std::collections::BTreeMap;
use triomphe::Arc as TriompheArc;

/// VM 内部的资源写入表示。
///
/// `WriteOp` 是 storage 层可以直接消费的 concrete 写入；其他变体保留了 delayed field、
/// resource group 拆分写入或仅更新 metadata/size 的中间状态。它们只能在 VM/executor 内部存在，
/// 必须在构造 storage `ChangeSet` 前物化或组合成 concrete `WriteOp`。
#[derive(PartialEq, Eq, Clone, Debug)]
pub enum AbstractResourceWriteOp {
    /// 已经完全物化的资源写入，可直接进入 storage write set。
    Write(WriteOp),
    /// 资源字节存在 delayed field，需要 layout 和 materialized size 才能在执行末端补齐。
    WriteWithDelayedFields(WriteWithDelayedFieldsOp),
    // 在拥有专用 resource group write set 之前，所有 group 更新都会合并成
    // resource_write_set 中的单个 `WriteOp`。新路径保留成员级写入，等 executor/storage
    // 边界再组合成最终 group blob。
    WriteResourceGroup(GroupWrite),
    // 资源本身没有普通写入，只有 delayed field 变化需要在原值上就地物化。
    InPlaceDelayedFieldChange(InPlaceDelayedFieldChangeOp),
    // resource group 本身没有普通写入，只有 group 内 delayed field 变化需要就地物化。
    ResourceGroupInPlaceDelayedFieldChange(ResourceGroupInPlaceDelayedFieldChangeOp),
}

impl AbstractResourceWriteOp {
    pub fn try_as_concrete_write(&self) -> Option<&WriteOp> {
        if let AbstractResourceWriteOp::Write(write_op) = self {
            Some(write_op)
        } else {
            None
        }
    }

    pub fn try_into_concrete_write(self) -> Option<WriteOp> {
        if let AbstractResourceWriteOp::Write(write_op) = self {
            Some(write_op)
        } else {
            None
        }
    }

    pub fn materialized_size(&self) -> WriteOpSize {
        use AbstractResourceWriteOp::*;
        match self {
            Write(write) => write.write_op_size(),
            WriteWithDelayedFields(WriteWithDelayedFieldsOp {
                write_op,
                materialized_size,
                ..
            }) => write_op.project_write_op_size(|| *materialized_size),
            WriteResourceGroup(GroupWrite {
                metadata_op: write_op,
                maybe_group_op_size,
                ..
            }) => write_op.project_write_op_size(|| maybe_group_op_size.map(|x| x.get())),
            InPlaceDelayedFieldChange(InPlaceDelayedFieldChangeOp {
                materialized_size, ..
            })
            | ResourceGroupInPlaceDelayedFieldChange(ResourceGroupInPlaceDelayedFieldChangeOp {
                materialized_size,
                ..
            }) => WriteOpSize::Modification {
                write_len: *materialized_size,
            },
        }
    }

    pub fn prev_materialized_size(
        &self,
        state_key: &StateKey,
        executor_view: &dyn ExecutorView,
        fix_prev_materialized_size: bool,
    ) -> PartialVMResult<u64> {
        use AbstractResourceWriteOp::*;
        let size = if fix_prev_materialized_size {
            match self {
                Write(_) | WriteWithDelayedFields(_) => {
                    executor_view.get_resource_state_value_size(state_key)?
                },
                InPlaceDelayedFieldChange(InPlaceDelayedFieldChangeOp {
                    materialized_size,
                    ..
                }) => *materialized_size,
                ResourceGroupInPlaceDelayedFieldChange(
                    ResourceGroupInPlaceDelayedFieldChangeOp {
                        materialized_size, ..
                    },
                ) => *materialized_size,
                WriteResourceGroup(GroupWrite {
                    prev_group_size, ..
                }) => *prev_group_size,
            }
        } else {
            match self {
                Write(_)
                | WriteWithDelayedFields(WriteWithDelayedFieldsOp { .. })
                | InPlaceDelayedFieldChange(_)
                | ResourceGroupInPlaceDelayedFieldChange(_) => {
                    executor_view.get_resource_state_value_size(state_key)?
                },
                WriteResourceGroup(GroupWrite {
                    prev_group_size, ..
                }) => *prev_group_size,
            }
        };
        Ok(size)
    }

    /// 返回可写 metadata，用于在 storage pricing 阶段填充 deposit。
    ///
    /// `WriteOp` 创建时间早于 storage fee/deposit 计算时间；不同变体可能把 metadata 放在
    /// concrete `WriteOp`、group metadata op 或单独字段中，因此需要通过统一入口更新。
    pub fn metadata_mut(&mut self) -> &mut StateValueMetadata {
        use AbstractResourceWriteOp::*;
        match self {
            Write(write_op)
            | WriteWithDelayedFields(WriteWithDelayedFieldsOp { write_op, .. })
            | WriteResourceGroup(GroupWrite {
                metadata_op: write_op,
                ..
            }) => write_op.metadata_mut(),
            InPlaceDelayedFieldChange(InPlaceDelayedFieldChangeOp { metadata, .. })
            | ResourceGroupInPlaceDelayedFieldChange(ResourceGroupInPlaceDelayedFieldChangeOp {
                metadata,
                ..
            }) => metadata,
        }
    }

    pub fn from_resource_write_with_maybe_layout(
        write_op: WriteOp,
        maybe_layout: Option<TriompheArc<MoveTypeLayout>>,
    ) -> Self {
        match maybe_layout {
            Some(layout) => {
                let materialized_size = write_op.write_op_size().write_len();
                Self::WriteWithDelayedFields(WriteWithDelayedFieldsOp {
                    write_op,
                    layout,
                    materialized_size,
                })
            },
            None => Self::Write(write_op),
        }
    }
}

/// 以成员粒度描述 resource group 更新。
///
/// Move VM 执行期间按 group 内的 `StructTag` 记录被影响的成员资源，同时用单独的
/// `metadata_op` 保存 group 级别的创建/修改/删除种类、metadata 和更新后的大小。这样并行执行
/// 可以验证细粒度读写，最后再由 executor/storage 分层把成员写入组合成一个 storage `WriteOp`。
#[derive(PartialEq, Eq, Clone, Debug)]
pub struct GroupWrite {
    /// group 级别的 op kind（creation / modification / deletion）、metadata 和更新后 size。
    ///
    /// 非删除 op 的 bytes 编码的是 group size，删除 op 没有 bytes。并行 block execution 会验证
    /// 推导该 metadata op 时读取到的信息；交易提交前，bytes 会被替换为正确序列化后的 group blob，
    /// 从而得到 storage 层最终的 `WriteOp`。
    pub metadata_op: WriteOp,
    /// group 成员资源的逐项更新。
    ///
    /// 成员 `WriteOp` 使用 legacy 形式，不携带 metadata。若 `metadata_op` 是删除，正确的
    /// `inner_ops` 都应是删除；若 `metadata_op` 是创建，则成员 op 不应再是 creation。反过来不成立：
    /// 某个成员被删除时，group 中可能仍有其他未触碰资源。并行执行期间这些约束可能因 speculative
    /// reads 暂时被破坏；一旦被观察到会走 speculation error，并且最终验证必然失败并触发重执行。
    pub(crate) inner_ops: BTreeMap<StructTag, (WriteOp, Option<TriompheArc<MoveTypeLayout>>)>,
    /// gas charging 使用的更新后 group size；若 `metadata_op` 是 Deletion，则为 `None`。
    pub(crate) maybe_group_op_size: Option<ResourceGroupSize>,
    // TODO: 如后续确有需要，可考虑改成 `Option<u64>` 以表示此前不存在的 group。
    pub(crate) prev_group_size: u64,
}

impl GroupWrite {
    /// 创建 `GroupWrite` 并保证格式正确。
    ///
    /// 非删除 `metadata_op` 的 bytes 会由提供的 `group_size` 序列化得到；成员级 `inner_ops`
    /// 不能携带 metadata，因为 group 的 deposit/size 只在 group metadata op 上维护。
    pub fn new(
        metadata_op: WriteOp,
        inner_ops: BTreeMap<StructTag, (WriteOp, Option<TriompheArc<MoveTypeLayout>>)>,
        group_size: ResourceGroupSize,
        prev_group_size: u64,
    ) -> Self {
        assert!(
            metadata_op.bytes().is_none() || metadata_op.bytes().unwrap().is_empty(),
            "Metadata op should have empty bytes. metadata_op: {:?}",
            metadata_op
        );
        for (v, _layout) in inner_ops.values() {
            assert!(
                v.metadata().is_none(),
                "Group inner ops must have no metadata",
            );
        }

        let maybe_group_op_size = (!metadata_op.is_deletion()).then_some(group_size);

        Self {
            metadata_op,
            inner_ops,
            maybe_group_op_size,
            prev_group_size,
        }
    }

    /// 返回 metadata op 对应的 group size；删除 group 时返回 `None`。
    pub fn maybe_group_op_size(&self) -> Option<ResourceGroupSize> {
        self.maybe_group_op_size
    }

    pub fn prev_group_size(&self) -> u64 {
        self.prev_group_size
    }

    pub fn metadata_op(&self) -> &WriteOp {
        &self.metadata_op
    }

    pub fn inner_ops(
        &self,
    ) -> &BTreeMap<StructTag, (WriteOp, Option<TriompheArc<MoveTypeLayout>>)> {
        &self.inner_ops
    }
}

#[derive(PartialEq, Eq, Clone, Debug)]
/// 带 delayed field layout 的资源写入。
///
/// 只要 Move type layout 中包含 delayed field，`write_op` 可以是 Deletion；这样 session output
/// squashing 不需要为删除和延迟字段交换维护额外分支。
pub struct WriteWithDelayedFieldsOp {
    pub write_op: WriteOp,
    pub layout: TriompheArc<MoveTypeLayout>,
    pub materialized_size: Option<u64>,
}

/// 表示资源没有普通写入，但 delayed fields 被读取/交换过。
///
/// 当前实现最终需要物化整个 value，因此不记录具体哪些 delayed fields 被读。未来若能局部物化，
/// 可以在不改变 storage 层表示的前提下补充这些信息。
#[derive(PartialEq, Eq, Clone, Debug)]
pub struct InPlaceDelayedFieldChangeOp {
    pub layout: TriompheArc<MoveTypeLayout>,
    pub materialized_size: u64,
    pub metadata: StateValueMetadata,
}

/// 表示 resource group 没有普通成员写入，但 group 内 delayed fields 被读取/交换过。
///
/// 当前实现需要遍历并物化所有 tag，因此不记录具体哪个 tag 或哪个字段发生了 delayed field 读取。
/// 未来若支持更细粒度物化，可以在该 VM 内部类型中扩展，而不影响 storage `WriteOp` 格式。
#[derive(PartialEq, Eq, Clone, Debug)]
pub struct ResourceGroupInPlaceDelayedFieldChangeOp {
    pub materialized_size: u64,
    pub metadata: StateValueMetadata,
}
