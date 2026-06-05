// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// Copyright (c) The Diem Core Contributors
// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! 为 Move 扩展 table 能力的 crate。
//!
//! Move 侧用法见 [`Table.move`](../sources/Table.move)。
//! adapter 集成方式见 [`README.md`](../README.md)。

use aptos_gas_schedule::gas_params::natives::table::*;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use aptos_types::on_chain_config::TimedFeatureFlag;
use better_any::{Tid, TidAble};
use bytes::Bytes;
use move_binary_format::errors::{PartialVMError, PartialVMResult};
use move_core_types::{
    account_address::AccountAddress, effects::Op, gas_algebra::NumBytes, identifier::Identifier,
    value::MoveTypeLayout, vm_status::StatusCode,
};
pub use move_table_extension::{TableHandle, TableInfo, TableResolver};
use move_vm_runtime::{
    native_extensions::{NativeRuntimeRefCheckModelsCompleted, SessionListener},
    native_functions::{LoaderContext, NativeFunctionTable},
};
use move_vm_types::{
    loaded_data::runtime_types::Type,
    value_serde::{FunctionValueExtension, ValueSerDeContext},
    values::{GlobalValue, Reference, StructRef, Value},
};
use sha3::{Digest, Sha3_256};
use smallvec::{smallvec, SmallVec};
use std::{
    cell::RefCell,
    collections::{btree_map::Entry, BTreeMap, BTreeSet, VecDeque},
    mem::drop,
};
use triomphe::Arc as TriompheArc;

// ===========================================================================================
// 公开数据结构与常量

/// native table context extension。VM session 函数需要把它挂到 NativeContextExtensions，
/// 这样本扩展里的 table natives 才能从 SafeNativeContext 取到 resolver、session hash
/// 和本 session 的 table 缓存。
#[derive(Tid)]
pub struct NativeTableContext<'a> {
    /// 外部 adapter 提供的 table 读接口；native 首次访问某个 key 时通过它懒加载 bytes。
    resolver: &'a dyn TableResolver,
    /// 当前 session 的 hash，用于和本 session 内已创建 table 数量一起派生新 table handle。
    session_hash: [u8; 32],
    /// 可变 table 状态放在 RefCell 中，native 执行时可在持有整体 context 引用的同时更新缓存。
    table_data: RefCell<TableData>,
}

// 参见 stdlib/Error.move。
const _ECATEGORY_INVALID_STATE: u8 = 0;
const ECATEGORY_INVALID_ARGUMENT: u8 = 7;

const ALREADY_EXISTS: u64 = (100 << 8) + ECATEGORY_INVALID_ARGUMENT as u64;
const NOT_FOUND: u64 = (101 << 8) + ECATEGORY_INVALID_ARGUMENT as u64;
// Move 侧负责抛出该错误。
const _NOT_EMPTY: u64 = (102 << 8) + _ECATEGORY_INVALID_STATE as u64;

// ===========================================================================================
// 私有数据结构与常量

/// NativeTableContext 中的可变数据。它被包在整体 context 的 RefCell 中，因此 native
/// 访问 resolver/session hash 的同时仍能更新 table 缓存。
#[derive(Default)]
struct TableData {
    /// 本 session 新建的 table handle 及其 key/value TypeTag，最终进入 TableChangeSet。
    new_tables: BTreeMap<TableHandle, TableInfo>,
    /// 本 session 已销毁的空 table；destroy_empty_box 只记录 handle，空表检查在 Move 侧完成。
    removed_tables: BTreeSet<TableHandle>,
    /// 已触达 table 的 per-handle 缓存，包含 layout 与被访问 entry 的 GlobalValue。
    tables: BTreeMap<TableHandle, Table>,
}

/// table value 的 layout 信息。包含 delayed fields 时，序列化/反序列化以及 identifier
/// mapping 记录都需要携带 layout。
struct LayoutInfo {
    layout: TriompheArc<MoveTypeLayout>,
    contains_delayed_fields: bool,
}

/// 单个 table 的 session 内缓存。
struct Table {
    /// table 的全局 handle，即 Move `Table` 结构体中 handle 字段保存的地址。
    handle: TableHandle,
    /// key 的序列化 layout；所有 native 都先按它把 Move key 序列化成 bytes。
    key_layout: TriompheArc<MoveTypeLayout>,
    /// value 的 layout 与 delayed-field 标记；加载、写回和 identifier mapping 都依赖它。
    value_layout_info: LayoutInfo,
    /// 以序列化后的 key bytes 为索引的 entry 缓存，值用 GlobalValue 跟踪 New/Modify/Delete。
    content: BTreeMap<Vec<u8>, GlobalValue>,
}

/// Move `Table` 结构体中 `handle` 字段的下标。get_table_handle 只读取该字段，不解析其他字段。
const HANDLE_FIELD_INDEX: usize = 0;

/// table change set。session 结束后 adapter 从 NativeTableContext 消耗得到它。
#[derive(Default)]
pub struct TableChangeSet {
    pub new_tables: BTreeMap<TableHandle, TableInfo>,
    pub removed_tables: BTreeSet<TableHandle>,
    pub changes: BTreeMap<TableHandle, TableChange>,
}

/// 单个 table 的 entry 变更。
pub struct TableChange {
    pub entries: BTreeMap<Vec<u8>, Op<(Bytes, Option<TriompheArc<MoveTypeLayout>>)>>,
}

// =========================================================================================
// Native Table Context 实现

impl<'a> SessionListener for NativeTableContext<'a> {
    fn start(&mut self, session_hash: &[u8; 32], _script_hash: &[u8], _session_counter: u8) {
        // session start 会刷新 hash，后续 new_table_handle 使用新 hash 派生确定性 handle。
        // TODO(sessions): script_hash/session_counter 尚未参与 table session 隔离。
        self.session_hash = *session_hash;
        // TODO(sessions): 实现完整 session start 语义。
    }

    fn finish(&mut self) {
        // TODO(sessions): 实现 session finish 语义；当前不额外 flush，变更仍由 into_change_set 汇总。
    }

    fn abort(&mut self) {
        // TODO(sessions): 实现 session abort 语义；当前不在回调中清理 table_data，
        // 依赖上层 session 生命周期处理丢弃/回滚。
    }
}

impl<'a> NativeRuntimeRefCheckModelsCompleted for NativeTableContext<'a> {
    // 返回引用的 table natives 已补齐 runtime ref check models。
}

impl<'a> NativeTableContext<'a> {
    /// 创建 native table context。adapter 必须把它作为 extension 传入 VM session 函数。
    pub fn new(session_hash: [u8; 32], resolver: &'a dyn TableResolver) -> Self {
        Self {
            resolver,
            session_hash,
            table_data: Default::default(),
        }
    }

    /// 消耗 NativeTableContext 并计算 TableChangeSet。
    ///
    /// 只写出产生 effect 的 GlobalValue；未被访问或只被读取且无 effect 的 entry 不会出现在
    /// changes 中。value 序列化时会按 LayoutInfo 决定是否携带 delayed-field layout。
    pub fn into_change_set(
        self,
        function_value_extension: &impl FunctionValueExtension,
    ) -> PartialVMResult<TableChangeSet> {
        let NativeTableContext { table_data, .. } = self;
        let TableData {
            new_tables,
            removed_tables,
            tables,
        } = table_data.into_inner();
        let mut changes = BTreeMap::new();
        for (handle, table) in tables {
            let Table {
                value_layout_info,
                content,
                ..
            } = table;
            let mut entries = BTreeMap::new();
            for (key, gv) in content {
                let op = match gv.into_effect() {
                    Some(op) => op,
                    None => continue,
                };

                match op {
                    Op::New(val) => {
                        entries.insert(
                            key,
                            Op::New(serialize_value(
                                function_value_extension,
                                &value_layout_info,
                                &val,
                            )?),
                        );
                    },
                    Op::Modify(val) => {
                        entries.insert(
                            key,
                            Op::Modify(serialize_value(
                                function_value_extension,
                                &value_layout_info,
                                &val,
                            )?),
                        );
                    },
                    Op::Delete => {
                        entries.insert(key, Op::Delete);
                    },
                }
            }
            if !entries.is_empty() {
                changes.insert(handle, TableChange { entries });
            }
        }
        Ok(TableChangeSet {
            new_tables,
            removed_tables,
            changes,
        })
    }
}

impl TableData {
    /// 在 TableData 中获取或创建 table 缓存。
    ///
    /// 首次访问某个 handle 时，会通过 LoaderContext 计算 key layout 和 value LayoutInfo；
    /// 后续 add/borrow/contains/remove 复用同一个缓存。destroy_empty_box 的 remove 语义只记录
    /// removed_tables，不会从 tables map 中删除缓存。
    fn get_or_create_table(
        &mut self,
        loader_context: &mut LoaderContext,
        handle: TableHandle,
        key_ty: &Type,
        value_ty: &Type,
    ) -> PartialVMResult<&mut Table> {
        Ok(match self.tables.entry(handle) {
            Entry::Vacant(e) => {
                let key_layout = loader_context
                    .type_to_type_layout_with_delayed_fields(key_ty)?
                    .unpack()
                    .0;
                let value_layout_info = LayoutInfo::from_value_ty(loader_context, value_ty)?;
                let table = Table {
                    handle,
                    key_layout,
                    value_layout_info,
                    content: Default::default(),
                };
                e.insert(table)
            },
            Entry::Occupied(e) => e.into_mut(),
        })
    }
}

impl LayoutInfo {
    // 从 value type 取得 layout，同时保留是否包含 delayed fields 的标记，供 resolver
    // layout 传递和 value serde 分支使用。
    fn from_value_ty(loader_context: &mut LoaderContext, value_ty: &Type) -> PartialVMResult<Self> {
        let (layout, contains_delayed_fields) = loader_context
            .type_to_type_layout_with_delayed_fields(value_ty)?
            .unpack();
        Ok(Self {
            layout,
            contains_delayed_fields,
        })
    }
}

impl Table {
    // 获取或创建某个 key 对应的 GlobalValue。返回值中的 loaded 表示本次是否触发 resolver：
    // Some(Some(bytes)) 表示加载到已有 entry 且记录字节数，Some(None) 表示链上不存在该 key，
    // None 表示命中 session 缓存，不需要再次收取 load gas。
    fn get_or_create_global_value(
        &mut self,
        function_value_extension: &dyn FunctionValueExtension,
        table_context: &NativeTableContext,
        key: Vec<u8>,
    ) -> PartialVMResult<(&mut GlobalValue, Option<Option<NumBytes>>)> {
        Ok(match self.content.entry(key) {
            Entry::Vacant(entry) => {
                // 若 value 含 delayed fields，resolver 需要拿到 layout，才能在 identifier
                // mapping 中记录可恢复的信息；普通 value 不传 layout，避免不必要的存储。
                let data = table_context
                    .resolver
                    .resolve_table_entry_bytes_with_layout(
                        &self.handle,
                        entry.key(),
                        if self.value_layout_info.contains_delayed_fields {
                            Some(&self.value_layout_info.layout)
                        } else {
                            None
                        },
                    )?;

                let (gv, loaded) = match data {
                    Some(val_bytes) => {
                        let val = deserialize_value(
                            function_value_extension,
                            &val_bytes,
                            &self.value_layout_info,
                        )?;
                        (
                            GlobalValue::cached(val)?,
                            Some(NumBytes::new(val_bytes.len() as u64)),
                        )
                    },
                    None => (GlobalValue::none(), None),
                };
                (entry.insert(gv), Some(loaded))
            },
            Entry::Occupied(entry) => (entry.into_mut(), None),
        })
    }
}

// =========================================================================================
// Native 函数实现

/// 返回 table 模块的所有 natives。
pub fn table_natives(
    table_addr: AccountAddress,
    builder: &mut SafeNativeBuilder,
) -> NativeFunctionTable {
    builder.with_incremental_gas_charging(false, |builder| {
        builder
            .make_named_natives([
                ("new_table_handle", native_new_table_handle as RawSafeNative),
                ("add_box", native_add_box),
                ("borrow_box", native_borrow_box),
                ("borrow_box_mut", native_borrow_box),
                ("remove_box", native_remove_box),
                ("contains_box", native_contains_box),
                ("destroy_empty_box", native_destroy_empty_box),
                ("drop_unchecked_box", native_drop_unchecked_box),
            ])
            .map(|(func_name, func)| {
                (
                    table_addr,
                    Identifier::new("table").unwrap(),
                    Identifier::new(func_name).unwrap(),
                    func,
                )
            })
            .collect()
    })
}

fn charge_load_cost(
    context: &mut SafeNativeContext,
    loaded: Option<Option<NumBytes>>,
) -> SafeNativeResult<()> {
    // 每次 table 访问都先收 legacy load base。只有本次触发 resolver 时，才按是否命中链上
    // entry 追加 COMMON_LOAD_BASE_NEW + per-byte 或 failure 费用；session 缓存命中不重复收费。
    context.charge(COMMON_LOAD_BASE_LEGACY)?;

    match loaded {
        Some(Some(num_bytes)) => {
            let num_bytes = if context.gas_feature_version() >= 12 {
                // 字节数向上取整到整页。
                // TODO(gas): 让 PAGE_SIZE 可配置。
                const PAGE_SIZE: u64 = 4096;

                let loaded_u64: u64 = num_bytes.into();
                let r = loaded_u64 % PAGE_SIZE;
                let rounded_up = loaded_u64 + if r == 0 { 0 } else { PAGE_SIZE - r };

                NumBytes::new(rounded_up)
            } else {
                num_bytes
            };
            context.charge(COMMON_LOAD_BASE_NEW + COMMON_LOAD_PER_BYTE * num_bytes)
        },
        Some(None) => context.charge(COMMON_LOAD_BASE_NEW + COMMON_LOAD_FAILURE),
        None => Ok(()),
    }
}

fn native_new_table_handle(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(ty_args.len(), 2);
    assert!(args.is_empty());

    context.charge(NEW_TABLE_HANDLE_BASE)?;

    // 无 Move 实参；只使用 key/value 类型参数登记 TableInfo。handle 派生或 TypeTag
    // 转换失败按 VM extension/type 错误传播，不映射成 Move abort。
    let table_context = context.extensions().get::<NativeTableContext>();
    let mut table_data = table_context.table_data.borrow_mut();

    // 取环境提供的 transaction/session hash，与当前已创建 table 数量组合后做 sha3，
    // 生成唯一 handle。只要 txn hash 唯一，这个全局 id 就唯一且确定。
    let mut digest = Sha3_256::new();
    let table_len = table_data.new_tables.len() as u32; // 转成 u32，保证跨平台编码长度一致。
    Digest::update(&mut digest, table_context.session_hash);
    Digest::update(&mut digest, table_len.to_be_bytes());
    let bytes = digest.finalize().to_vec();
    let handle = AccountAddress::from_bytes(&bytes[0..AccountAddress::LENGTH])
        .map_err(|_| partial_extension_error("Unable to create table handle"))?;
    let key_type = context.type_to_type_tag(&ty_args[0])?;
    let value_type = context.type_to_type_tag(&ty_args[1])?;
    assert!(table_data
        .new_tables
        .insert(TableHandle(handle), TableInfo::new(key_type, value_type))
        .is_none());

    Ok(smallvec![Value::address(handle)])
}

fn native_add_box(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(ty_args.len(), 3);
    assert_eq!(args.len(), 3);

    context.charge(ADD_BOX_BASE)?;
    let fix_memory_double_counting =
        context.timed_feature_enabled(TimedFeatureFlag::FixTableNativesMemoryDoubleCounting);

    let (extensions, mut loader_context, abs_val_gas_params, gas_feature_version) =
        context.extensions_with_loader_context_and_gas_params();
    let table_context = extensions.get::<NativeTableContext>();
    let mut table_data = table_context.table_data.borrow_mut();

    // 参数弹栈顺序为 value、key、table；key 序列化后才知道 per-byte gas。
    // move_to 发现 entry 已存在时返回 Move abort ALREADY_EXISTS。
    let val = args.pop_back().unwrap();
    let key = args.pop_back().unwrap();
    let handle = get_table_handle(&safely_pop_arg!(args, StructRef))?;

    let table =
        table_data.get_or_create_table(&mut loader_context, handle, &ty_args[0], &ty_args[2])?;

    let function_value_extension = loader_context.function_value_extension();
    let key_bytes = serialize_key(&function_value_extension, &table.key_layout, &key)?;
    let key_cost = ADD_BOX_PER_BYTE_SERIALIZED * NumBytes::new(key_bytes.len() as u64);

    let (gv, loaded) =
        table.get_or_create_global_value(&function_value_extension, table_context, key_bytes)?;
    let mem_usage = if !fix_memory_double_counting || loaded.is_some() {
        gv.view()
            .map(|val| {
                abs_val_gas_params
                    .abstract_heap_size(&val, gas_feature_version)
                    .map(u64::from)
            })
            .transpose()?
    } else {
        None
    };

    let res = match gv.move_to(val) {
        Ok(_) => Ok(smallvec![]),
        Err(_) => Err(SafeNativeError::abort(ALREADY_EXISTS)),
    };

    drop(table_data);

    // TODO(Gas): 找到更早扣除序列化 key、内存和 load 费用的方法。
    context.charge(key_cost)?;
    if let Some(amount) = mem_usage {
        context.use_heap_memory(amount)?;
    }
    charge_load_cost(context, loaded)?;

    res
}

fn native_borrow_box(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(ty_args.len(), 3);
    assert_eq!(args.len(), 2);

    context.charge(BORROW_BOX_BASE)?;
    let fix_memory_double_counting =
        context.timed_feature_enabled(TimedFeatureFlag::FixTableNativesMemoryDoubleCounting);

    let (extensions, mut loader_context, abs_val_gas_params, gas_feature_version) =
        context.extensions_with_loader_context_and_gas_params();
    let table_context = extensions.get::<NativeTableContext>();
    let mut table_data = table_context.table_data.borrow_mut();

    // 参数弹栈顺序为 key、table。borrow_global 未命中时返回 Move abort NOT_FOUND；
    // 成功时返回引用，runtime ref check model 覆盖该 native。
    let key = args.pop_back().unwrap();
    let handle = get_table_handle(&safely_pop_arg!(args, StructRef))?;

    let table =
        table_data.get_or_create_table(&mut loader_context, handle, &ty_args[0], &ty_args[2])?;

    let function_value_extension = loader_context.function_value_extension();
    let key_bytes = serialize_key(&function_value_extension, &table.key_layout, &key)?;
    let key_cost = BORROW_BOX_PER_BYTE_SERIALIZED * NumBytes::new(key_bytes.len() as u64);

    let (gv, loaded) =
        table.get_or_create_global_value(&function_value_extension, table_context, key_bytes)?;
    let mem_usage = if !fix_memory_double_counting || loaded.is_some() {
        gv.view()
            .map(|val| {
                abs_val_gas_params
                    .abstract_heap_size(&val, gas_feature_version)
                    .map(u64::from)
            })
            .transpose()?
    } else {
        None
    };

    let res = match gv.borrow_global() {
        Ok(ref_val) => Ok(smallvec![ref_val]),
        Err(_) => Err(SafeNativeError::abort(NOT_FOUND)),
    };

    drop(table_data);

    // TODO(Gas): 找到更早扣除序列化 key、内存和 load 费用的方法。
    context.charge(key_cost)?;
    if let Some(amount) = mem_usage {
        context.use_heap_memory(amount)?;
    }
    charge_load_cost(context, loaded)?;

    res
}

fn native_contains_box(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(ty_args.len(), 3);
    assert_eq!(args.len(), 2);

    context.charge(CONTAINS_BOX_BASE)?;
    let fix_memory_double_counting =
        context.timed_feature_enabled(TimedFeatureFlag::FixTableNativesMemoryDoubleCounting);

    let (extensions, mut loader_context, abs_val_gas_params, gas_feature_version) =
        context.extensions_with_loader_context_and_gas_params();
    let table_context = extensions.get::<NativeTableContext>();
    let mut table_data = table_context.table_data.borrow_mut();

    // 参数弹栈顺序为 key、table。不存在不是 abort，而是返回 false。
    let key = args.pop_back().unwrap();
    let handle = get_table_handle(&safely_pop_arg!(args, StructRef))?;

    let table =
        table_data.get_or_create_table(&mut loader_context, handle, &ty_args[0], &ty_args[2])?;

    let function_value_extension = loader_context.function_value_extension();
    let key_bytes = serialize_key(&function_value_extension, &table.key_layout, &key)?;
    let key_cost = CONTAINS_BOX_PER_BYTE_SERIALIZED * NumBytes::new(key_bytes.len() as u64);

    let (gv, loaded) =
        table.get_or_create_global_value(&function_value_extension, table_context, key_bytes)?;
    let mem_usage = if !fix_memory_double_counting || loaded.is_some() {
        gv.view()
            .map(|val| {
                abs_val_gas_params
                    .abstract_heap_size(&val, gas_feature_version)
                    .map(u64::from)
            })
            .transpose()?
    } else {
        None
    };
    let exists = Value::bool(gv.exists());

    drop(table_data);

    // TODO(Gas): 找到更早扣除序列化 key、内存和 load 费用的方法。
    context.charge(key_cost)?;
    if let Some(amount) = mem_usage {
        context.use_heap_memory(amount)?;
    }
    charge_load_cost(context, loaded)?;

    Ok(smallvec![exists])
}

fn native_remove_box(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(ty_args.len(), 3);
    assert_eq!(args.len(), 2);

    context.charge(REMOVE_BOX_BASE)?;
    let fix_memory_double_counting =
        context.timed_feature_enabled(TimedFeatureFlag::FixTableNativesMemoryDoubleCounting);

    let (extensions, mut loader_context, abs_val_gas_params, gas_feature_version) =
        context.extensions_with_loader_context_and_gas_params();
    let table_context = extensions.get::<NativeTableContext>();
    let mut table_data = table_context.table_data.borrow_mut();

    // 参数弹栈顺序为 key、table。move_from 未命中时返回 Move abort NOT_FOUND；
    // 命中时 GlobalValue 记录 Delete/Modify effect，最终进入 change set。
    let key = args.pop_back().unwrap();
    let handle = get_table_handle(&safely_pop_arg!(args, StructRef))?;

    let table =
        table_data.get_or_create_table(&mut loader_context, handle, &ty_args[0], &ty_args[2])?;

    let function_value_extension = loader_context.function_value_extension();
    let key_bytes = serialize_key(&function_value_extension, &table.key_layout, &key)?;
    let key_cost = REMOVE_BOX_PER_BYTE_SERIALIZED * NumBytes::new(key_bytes.len() as u64);

    let (gv, loaded) =
        table.get_or_create_global_value(&function_value_extension, table_context, key_bytes)?;
    let mem_usage = if !fix_memory_double_counting || loaded.is_some() {
        gv.view()
            .map(|val| {
                abs_val_gas_params
                    .abstract_heap_size(&val, gas_feature_version)
                    .map(u64::from)
            })
            .transpose()?
    } else {
        None
    };

    let res = match gv.move_from() {
        Ok(val) => Ok(smallvec![val]),
        Err(_) => Err(SafeNativeError::abort(NOT_FOUND)),
    };

    drop(table_data);

    // TODO(Gas): 找到更早扣除序列化 key、内存和 load 费用的方法。
    context.charge(key_cost)?;
    if let Some(amount) = mem_usage {
        context.use_heap_memory(amount)?;
    }
    charge_load_cost(context, loaded)?;

    res
}

fn native_destroy_empty_box(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(ty_args.len(), 3);
    assert_eq!(args.len(), 1);

    context.charge(DESTROY_EMPTY_BOX_BASE)?;

    let (extensions, mut loader_context) = context.extensions_with_loader_context();
    let table_context = extensions.get::<NativeTableContext>();
    let mut table_data = table_context.table_data.borrow_mut();

    // 只弹出 table 并记录 removed_tables；非空校验和 NOT_EMPTY abort 由 Move 侧负责。
    let handle = get_table_handle(&safely_pop_arg!(args, StructRef))?;
    // TODO: 确认是否仍需要通过该调用初始化/校验 layout 缓存。
    table_data.get_or_create_table(&mut loader_context, handle, &ty_args[0], &ty_args[2])?;

    assert!(table_data.removed_tables.insert(handle));

    Ok(smallvec![])
}

fn native_drop_unchecked_box(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(ty_args.len(), 3);
    assert_eq!(args.len(), 1);

    context.charge(DROP_UNCHECKED_BOX_BASE)?;

    // 该 native 只消费 Move 侧对象语义，不读取实参、不触碰 TableData，也不产生 change set。
    Ok(smallvec![])
}

// =========================================================================================
// 辅助函数

// 从 Move `Table` 结构体的 handle 字段读取 TableHandle。字段布局错误或引用读取失败都是
// VM invariant violation，由调用链按 PartialVMError 传播，而不是 Move abort。
fn get_table_handle(table: &StructRef) -> PartialVMResult<TableHandle> {
    let handle = table
        .borrow_field(HANDLE_FIELD_INDEX)?
        .value_as::<Reference>()?
        .read_ref()?
        .value_as::<AccountAddress>()?;
    Ok(TableHandle(handle))
}

fn serialize_key(
    function_value_extension: &dyn FunctionValueExtension,
    layout: &MoveTypeLayout,
    key: &Value,
) -> PartialVMResult<Vec<u8>> {
    // key 永远按 key_layout 序列化；失败表示 native/table 扩展无法处理该 key。
    ValueSerDeContext::new(function_value_extension.max_value_nest_depth())
        .with_func_args_deserialization(function_value_extension)
        .serialize(key, layout)?
        .ok_or_else(|| partial_extension_error("cannot serialize table key"))
}

fn serialize_value(
    function_value_extension: &dyn FunctionValueExtension,
    layout_info: &LayoutInfo,
    val: &Value,
) -> PartialVMResult<(Bytes, Option<TriompheArc<MoveTypeLayout>>)> {
    let max_value_nest_depth = function_value_extension.max_value_nest_depth();
    let serialization_result = if layout_info.contains_delayed_fields {
        // value 含 delayed fields，需要开启 delayed-fields serde，并把 layout 随 bytes 返回。
        ValueSerDeContext::new(max_value_nest_depth)
            .with_delayed_fields_serde()
            .with_func_args_deserialization(function_value_extension)
            .serialize(val, layout_info.layout.as_ref())?
            .map(|bytes| (bytes.into(), Some(layout_info.layout.clone())))
    } else {
        // value 不含 delayed fields：不启用 delayed-fields serde，确保遇到 native values 时失败。
        ValueSerDeContext::new(max_value_nest_depth)
            .with_func_args_deserialization(function_value_extension)
            .serialize(val, layout_info.layout.as_ref())?
            .map(|bytes| (bytes.into(), None))
    };
    serialization_result.ok_or_else(|| partial_extension_error("cannot serialize table value"))
}

fn deserialize_value(
    function_value_extension: &dyn FunctionValueExtension,
    bytes: &[u8],
    layout_info: &LayoutInfo,
) -> PartialVMResult<Value> {
    let layout = layout_info.layout.as_ref();
    let deserialization_result = if layout_info.contains_delayed_fields {
        // 含 delayed fields 的 value 必须使用带 delayed-fields 支持的反序列化路径。
        ValueSerDeContext::new(function_value_extension.max_value_nest_depth())
            .with_func_args_deserialization(function_value_extension)
            .with_delayed_fields_serde()
            .deserialize(bytes, layout)
    } else {
        // 普通 value 走标准反序列化路径。
        ValueSerDeContext::new(function_value_extension.max_value_nest_depth())
            .with_func_args_deserialization(function_value_extension)
            .deserialize(bytes, layout)
    };
    deserialization_result.ok_or_else(|| partial_extension_error("cannot deserialize table value"))
}

fn partial_extension_error(msg: impl ToString) -> PartialVMError {
    PartialVMError::new(StatusCode::VM_EXTENSION_ERROR).with_message(msg.to_string())
}
