// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    data_cache::get_resource_group_member_from_metadata,
    move_vm_ext::{
        resource_state_key, write_op_converter::WriteOpConverter, AptosMoveResolver, SessionId,
    },
};
use aptos_framework_natives::{
    aggregator_natives::{AggregatorChangeSet, AggregatorChangeV1, NativeAggregatorContext},
    code::{NativeCodeContext, PublishRequest},
    cryptography::{algebra::AlgebraContext, ristretto255_point::NativeRistrettoPointContext},
    event::NativeEventContext,
    object::NativeObjectContext,
    randomness::RandomnessContext,
    state_storage::NativeStateStorageContext,
    transaction_context::NativeTransactionContext,
};
use aptos_table_natives::{NativeTableContext, TableChangeSet};
use aptos_types::{
    chain_id::ChainId, contract_event::ContractEvent, on_chain_config::Features,
    state_store::state_key::StateKey,
    transaction::user_transaction_context::UserTransactionContext, write_set::WriteOp,
};
use aptos_vm_types::{
    change_set::VMChangeSet, module_and_script_storage::module_storage::AptosModuleStorage,
    module_write_set::ModuleWrite, storage::change_set_configs::ChangeSetConfigs,
};
use bytes::Bytes;
use move_binary_format::errors::{Location, PartialVMError, PartialVMResult, VMResult};
use move_core_types::{
    effects::{AccountChanges, Changes, Op as MoveStorageOp},
    identifier::IdentStr,
    language_storage::{ModuleId, StructTag, TypeTag},
    value::MoveTypeLayout,
    vm_status::StatusCode,
};
use move_vm_runtime::{
    config::VMConfig,
    data_cache::{MoveVmDataCacheAdapter, TransactionDataCache},
    dispatch_loader,
    execution_tracing::TraceRecorder,
    module_traversal::TraversalContext,
    move_vm::{MoveVM, SerializedReturnValues},
    native_extensions::NativeContextExtensions,
    AsFunctionValueExtension, InstantiatedFunctionLoader, LegacyLoaderConfig, LoadedFunction,
    Loader, ModuleStorage, VerifiedModuleBundle,
};
use move_vm_types::{
    gas::GasMeter,
    value_serde::{FunctionValueExtension, ValueSerDeContext},
    values::Value,
};
use std::{borrow::Borrow, collections::BTreeMap};
use triomphe::Arc as TriompheArc;

pub mod respawned_session;
pub mod session_id;
pub(crate) mod user_transaction_sessions;
pub mod view_with_change_set;

pub(crate) enum ResourceGroupChangeSet {
    // V0：把资源组成员合并成整组 blob 的单个写操作。
    V0(BTreeMap<StateKey, MoveStorageOp<BytesWithResourceLayout>>),
    // V1：保留资源组内单个资源粒度的写操作。
    V1(BTreeMap<StateKey, BTreeMap<StructTag, MoveStorageOp<BytesWithResourceLayout>>>),
}
type AccountChangeSet = AccountChanges<BytesWithResourceLayout>;
type ChangeSet = Changes<BytesWithResourceLayout>;
pub type BytesWithResourceLayout = (Bytes, Option<TriompheArc<MoveTypeLayout>>);

pub struct SessionExt<'r, R> {
    data_cache: TransactionDataCache,
    extensions: NativeContextExtensions<'r>,
    pub(crate) resolver: &'r R,
    is_storage_slot_metadata_enabled: bool,
}

impl<'r, R> SessionExt<'r, R>
where
    R: AptosMoveResolver,
{
    pub(crate) fn new(
        session_id: SessionId,
        chain_id: ChainId,
        features: &Features,
        vm_config: &VMConfig,
        maybe_user_transaction_context: Option<UserTransactionContext>,
        resolver: &'r R,
    ) -> Self {
        let extensions = make_aptos_extensions(
            resolver,
            chain_id,
            vm_config,
            session_id,
            maybe_user_transaction_context,
        );

        let is_storage_slot_metadata_enabled = features.is_storage_slot_metadata_enabled();
        Self {
            data_cache: TransactionDataCache::empty(),
            extensions,
            resolver,
            is_storage_slot_metadata_enabled,
        }
    }

    pub fn execute_function_bypass_visibility(
        &mut self,
        module_id: &ModuleId,
        function_name: &IdentStr,
        ty_args: Vec<TypeTag>,
        args: Vec<impl Borrow<[u8]>>,
        gas_meter: &mut impl GasMeter,
        traversal_context: &mut TraversalContext,
        module_storage: &impl ModuleStorage,
    ) -> VMResult<SerializedReturnValues> {
        dispatch_loader!(module_storage, loader, {
            let func = loader.load_instantiated_function(
                &LegacyLoaderConfig::unmetered(),
                gas_meter,
                traversal_context,
                module_id,
                function_name,
                &ty_args,
            )?;
            MoveVM::execute_loaded_function(
                func,
                args,
                &mut MoveVmDataCacheAdapter::new(&mut self.data_cache, self.resolver, &loader),
                gas_meter,
                traversal_context,
                &mut self.extensions,
                &loader,
            )
        })
    }

    pub fn execute_loaded_function(
        &mut self,
        func: LoadedFunction,
        args: Vec<impl Borrow<[u8]>>,
        gas_meter: &mut impl GasMeter,
        traversal_context: &mut TraversalContext,
        loader: &impl Loader,
        trace_recorder: &mut impl TraceRecorder,
    ) -> VMResult<SerializedReturnValues> {
        MoveVM::execute_loaded_function_with_tracing(
            func,
            args,
            &mut MoveVmDataCacheAdapter::new(&mut self.data_cache, self.resolver, loader),
            gas_meter,
            traversal_context,
            &mut self.extensions,
            loader,
            trace_recorder,
        )
    }

    pub fn finish(
        self,
        configs: &ChangeSetConfigs,
        module_storage: &impl ModuleStorage,
    ) -> VMResult<VMChangeSet> {
        // 注意：该错误码传播行为由 1.38 gas feature version 启用。
        let is_1_38_release = module_storage
            .runtime_environment()
            .vm_config()
            .propagate_dependency_limit_error;
        let function_extension = module_storage.as_function_value_extension();

        let resource_converter = |value: Value,
                                  layout: TriompheArc<MoveTypeLayout>,
                                  has_aggregator_lifting: bool|
         -> PartialVMResult<BytesWithResourceLayout> {
            let serialization_result = if has_aggregator_lifting {
                // 允许序列化 native value，因为 aggregator lifting 会把 native value 临时编码到
                // block storage，以保证推测执行中的 gas 收费可确定。
                ValueSerDeContext::new(function_extension.max_value_nest_depth())
                    .with_delayed_fields_serde()
                    .with_func_args_deserialization(&function_extension)
                    .serialize(&value, &layout)?
                    .map(|bytes| (bytes.into(), Some(layout)))
            } else {
                // 非 aggregator lifting 路径不应出现 native value；若出现，序列化必须失败，
                // 防止不可提交的运行时值越过 session/change set 边界。
                ValueSerDeContext::new(function_extension.max_value_nest_depth())
                    .with_func_args_deserialization(&function_extension)
                    .serialize(&value, &layout)?
                    .map(|bytes| (bytes.into(), None))
            };
            serialization_result.ok_or_else(|| {
                let status_code = if is_1_38_release {
                    StatusCode::VALUE_SERIALIZATION_ERROR
                } else {
                    StatusCode::INTERNAL_TYPE_ERROR
                };
                PartialVMError::new(status_code).with_message("Error when serializing resource.")
            })
        };

        let Self {
            data_cache,
            mut extensions,
            resolver,
            is_storage_slot_metadata_enabled,
        } = self;

        let change_set = data_cache
            .into_custom_effects(&resource_converter)
            .map_err(|e| e.finish(Location::Undefined))?;

        let (change_set, resource_group_change_set) =
            Self::split_and_merge_resource_groups(resolver, module_storage, change_set)
                .map_err(|e| e.finish(Location::Undefined))?;

        let table_context: NativeTableContext = extensions.remove();
        let table_change_set = table_context
            .into_change_set(&function_extension)
            .map_err(|e| e.finish(Location::Undefined))?;

        let aggregator_context: NativeAggregatorContext = extensions.remove();
        let aggregator_change_set = aggregator_context
            .into_change_set()
            .map_err(|e| e.finish(Location::Undefined))?;

        let event_context: NativeEventContext = extensions.remove();
        let events = event_context.legacy_into_events();

        let woc = WriteOpConverter::new(resolver, is_storage_slot_metadata_enabled);

        let change_set = Self::convert_change_set(
            &woc,
            change_set,
            resource_group_change_set,
            events,
            table_change_set,
            aggregator_change_set,
            configs.legacy_resource_creation_as_modification(),
        )
        .map_err(|e| e.finish(Location::Undefined))?;

        Ok(change_set)
    }

    /// 取出当前 session 中的 module publish request。
    ///
    /// 取出后 native code context 会阻止后续 publish request 复用同一请求，避免一个 session
    /// 在 finish 前重复消费模块发布意图。
    pub(crate) fn extract_publish_request(&mut self) -> Option<PublishRequest> {
        let ctx = self.extensions.get_mut::<NativeCodeContext>();
        ctx.extract_publish_request()
    }

    pub(crate) fn mark_unbiasable(&mut self) {
        let txn_context = self.extensions.get_mut::<RandomnessContext>();
        txn_context.mark_unbiasable();
    }

    fn populate_v0_resource_group_change_set(
        change_set: &mut BTreeMap<StateKey, MoveStorageOp<BytesWithResourceLayout>>,
        state_key: StateKey,
        mut source_data: BTreeMap<StructTag, Bytes>,
        resources: BTreeMap<StructTag, MoveStorageOp<BytesWithResourceLayout>>,
    ) -> PartialVMResult<()> {
        let common_error = || {
            PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                .with_message("populate v0 resource group change set error".to_string())
        };

        let create = source_data.is_empty();

        for (struct_tag, current_op) in resources {
            match current_op {
                MoveStorageOp::Delete => {
                    source_data.remove(&struct_tag).ok_or_else(common_error)?;
                },
                MoveStorageOp::Modify((new_data, _)) => {
                    let data = source_data.get_mut(&struct_tag).ok_or_else(common_error)?;
                    *data = new_data;
                },
                MoveStorageOp::New((data, _)) => {
                    let data = source_data.insert(struct_tag, data);
                    if data.is_some() {
                        return Err(common_error());
                    }
                },
            }
        }

        let op = if source_data.is_empty() {
            MoveStorageOp::Delete
        } else if create {
            MoveStorageOp::New((
                bcs::to_bytes(&source_data)
                    .map_err(|_| common_error())?
                    .into(),
                None,
            ))
        } else {
            MoveStorageOp::Modify((
                bcs::to_bytes(&source_data)
                    .map_err(|_| common_error())?
                    .into(),
                None,
            ))
        };
        change_set.insert(state_key, op);
        Ok(())
    }

    /// 拆分普通资源和资源组写入，并把资源组写入整理成执行器期望的格式。
    ///
    /// 普通资源保持原样；资源组成员从普通 delta 中移出，并根据当前资源组模式处理：
    /// V0 会读取已有整组数据或创建空容器，再把成员 delta 应用到整组 blob；
    /// V1 保留每个 tagged resource 的独立写操作。
    ///
    /// 资源组成员 delta 的语义为：
    /// Add 插入容器元素，元素已存在是不可达不变量；组存在时对应 Modify，组不存在时对应 Add。
    /// Modify 更新已有元素，组或元素不存在是不可达不变量。
    /// Delete 移除已有元素，组或元素不存在是不可达不变量；删除后仍有成员则 Modify，否则 Delete。
    ///
    /// 该函数只构造 session 的写集表示，不把资源组写入提交到存储。
    fn split_and_merge_resource_groups(
        resolver: &impl AptosMoveResolver,
        module_storage: &impl ModuleStorage,
        change_set: ChangeSet,
    ) -> PartialVMResult<(ChangeSet, ResourceGroupChangeSet)> {
        // 按当前不变量这里理论上可以 unwrap；显式返回 VM 错误可以避免未来出现攻击输入时触发 panic。
        let common_error = || {
            PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                .with_message("split_and_merge_resource_groups error".to_string())
        };
        let mut change_set_filtered = ChangeSet::new();

        let mut maybe_resource_group_cache = resolver.release_resource_group_cache().map(|v| {
            v.into_iter()
                .map(|(k, v)| (k, v.into_iter().collect::<BTreeMap<_, _>>()))
                .collect::<BTreeMap<_, _>>()
        });
        let mut resource_group_change_set = if maybe_resource_group_cache.is_some() {
            ResourceGroupChangeSet::V0(BTreeMap::new())
        } else {
            ResourceGroupChangeSet::V1(BTreeMap::new())
        };
        for (addr, account_changeset) in change_set.into_inner() {
            let mut resource_groups: BTreeMap<
                StructTag,
                BTreeMap<StructTag, MoveStorageOp<BytesWithResourceLayout>>,
            > = BTreeMap::new();
            let mut resources_filtered = BTreeMap::new();
            let resources = account_changeset.into_resources();

            for (struct_tag, blob_op) in resources {
                let resource_group_tag = {
                    // 不变量：这里无需为 metadata 访问计费。资源若已经进入 data cache，
                    // 说明此前已经按 tag 获取过 metadata。
                    let module = module_storage
                        .unmetered_get_existing_deserialized_module(
                            &struct_tag.address,
                            &struct_tag.module,
                        )
                        .map_err(|e| e.to_partial())?;

                    get_resource_group_member_from_metadata(&struct_tag, &module.metadata)
                };

                if let Some(resource_group_tag) = resource_group_tag {
                    if resource_groups
                        .entry(resource_group_tag)
                        .or_default()
                        .insert(struct_tag, blob_op)
                        .is_some()
                    {
                        return Err(common_error());
                    }
                } else {
                    resources_filtered.insert(struct_tag, blob_op);
                }
            }

            change_set_filtered
                .add_account_changeset(addr, AccountChangeSet::from_resources(resources_filtered))
                .map_err(|_| common_error())?;

            for (resource_group_tag, resources) in resource_groups {
                let state_key = StateKey::resource_group(&addr, &resource_group_tag);
                match &mut resource_group_change_set {
                    ResourceGroupChangeSet::V0(v0_changes) => {
                        let source_data = maybe_resource_group_cache
                            .as_mut()
                            .expect("V0 cache must be set")
                            .remove(&state_key)
                            .unwrap_or_default();
                        Self::populate_v0_resource_group_change_set(
                            v0_changes,
                            state_key,
                            source_data,
                            resources,
                        )?;
                    },
                    ResourceGroupChangeSet::V1(v1_changes) => {
                        // 保持历史行为：资源组成员存在性不变量被破坏时，本交易失败。
                        for (struct_tag, current_op) in resources.iter() {
                            let exists =
                                resolver.resource_exists_in_group(&state_key, struct_tag)?;
                            if matches!(current_op, MoveStorageOp::New(_)) == exists {
                                // Delete/Modify 要求资源已存在；New 要求资源不存在。
                                return Err(common_error());
                            }
                        }
                        v1_changes.insert(state_key, resources);
                    },
                }
            }
        }

        Ok((change_set_filtered, resource_group_change_set))
    }

    fn convert_change_set(
        woc: &WriteOpConverter,
        change_set: ChangeSet,
        resource_group_change_set: ResourceGroupChangeSet,
        events: Vec<(ContractEvent, Option<MoveTypeLayout>)>,
        table_change_set: TableChangeSet,
        aggregator_change_set: AggregatorChangeSet,
        legacy_resource_creation_as_modification: bool,
    ) -> PartialVMResult<VMChangeSet> {
        let mut resource_write_set = BTreeMap::new();
        let mut resource_group_write_set = BTreeMap::new();

        let mut aggregator_v1_write_set = BTreeMap::new();
        let mut aggregator_v1_delta_set = BTreeMap::new();

        for (addr, account_changeset) in change_set.into_inner() {
            let resources = account_changeset.into_resources();
            for (struct_tag, blob_and_layout_op) in resources {
                let state_key = resource_state_key(&addr, &struct_tag)?;
                let op = woc.convert_resource(
                    &state_key,
                    blob_and_layout_op,
                    legacy_resource_creation_as_modification,
                )?;

                resource_write_set.insert(state_key, op);
            }
        }

        match resource_group_change_set {
            ResourceGroupChangeSet::V0(v0_changes) => {
                for (state_key, blob_op) in v0_changes {
                    let op = woc.convert_resource(&state_key, blob_op, false)?;
                    resource_write_set.insert(state_key, op);
                }
            },
            ResourceGroupChangeSet::V1(v1_changes) => {
                for (state_key, resources) in v1_changes {
                    let group_write = woc.convert_resource_group_v1(&state_key, resources)?;
                    resource_group_write_set.insert(state_key, group_write);
                }
            },
        }

        for (handle, change) in table_change_set.changes {
            for (key, value_op) in change.entries {
                let state_key = StateKey::table_item(&handle.into(), &key);
                let op = woc.convert_resource(&state_key, value_op, false)?;
                resource_write_set.insert(state_key, op);
            }
        }

        for (state_key, change) in aggregator_change_set.aggregator_v1_changes {
            match change {
                AggregatorChangeV1::Write(value) => {
                    let write_op = woc.convert_aggregator_modification(&state_key, value)?;
                    aggregator_v1_write_set.insert(state_key, write_op);
                },
                AggregatorChangeV1::Merge(delta_op) => {
                    aggregator_v1_delta_set.insert(state_key, delta_op);
                },
                AggregatorChangeV1::Delete => {
                    let write_op =
                        woc.convert_aggregator(&state_key, MoveStorageOp::Delete, false)?;
                    aggregator_v1_write_set.insert(state_key, write_op);
                },
            }
        }

        // 已经被资源写集覆盖的读无需再 exchange，避免同一状态键同时作为写和 delayed-field read。
        let reads_needing_exchange = aggregator_change_set
            .reads_needing_exchange
            .into_iter()
            .filter(|(state_key, _)| !resource_write_set.contains_key(state_key))
            .collect();

        let group_reads_needing_change = aggregator_change_set
            .group_reads_needing_exchange
            .into_iter()
            .filter(|(state_key, _)| !resource_group_write_set.contains_key(state_key))
            .collect();

        let change_set = VMChangeSet::new_expanded(
            resource_write_set,
            resource_group_write_set,
            aggregator_v1_write_set,
            aggregator_v1_delta_set,
            aggregator_change_set.delayed_field_changes,
            reads_needing_exchange,
            group_reads_needing_change,
            events,
        )?;

        Ok(change_set)
    }
}

/// 将 publish request 中提取出的模块字节和已验证模块表示转换成 module write op。
///
/// 该函数只服务 V2 loader 路径；它登记模块读写关系并产生写集，不直接发布模块到存储。
pub fn convert_modules_into_write_ops(
    resolver: &impl AptosMoveResolver,
    features: &Features,
    module_storage: &impl AptosModuleStorage,
    verified_module_bundle: VerifiedModuleBundle<ModuleId, Bytes>,
) -> PartialVMResult<BTreeMap<StateKey, ModuleWrite<WriteOp>>> {
    let woc = WriteOpConverter::new(resolver, features.is_storage_slot_metadata_enabled());
    woc.convert_modules_into_write_ops(module_storage, verified_module_bundle.into_iter())
}

/// 初始化并返回 Aptos native extension 集合。
///
/// 每个 session 都有独立的 table、aggregator、event、randomness、transaction context 等 native
/// 状态。`finish` 会消费这些 extension 并把它们转成 VM 输出，因此 native 状态不能跨 session
/// 复用。
pub(crate) fn make_aptos_extensions<'a, DataView>(
    data_view: &'a DataView,
    chain_id: ChainId,
    vm_config: &VMConfig,
    session_id: SessionId,
    user_transaction_context: Option<UserTransactionContext>,
) -> NativeContextExtensions<'a>
where
    DataView: AptosMoveResolver,
{
    let mut extensions = NativeContextExtensions::default();
    let session_counter = session_id.session_counter();
    let txn_hash = session_id.txn_hash();

    // 注意：如果新增返回引用的 native function，必须同时通过
    // `extensions.add_native_runtime_ref_checks_model` 添加运行时引用检查模型。
    // 细节见 `NativeRuntimeRefChecksModel` 文档。
    extensions.add(NativeTableContext::new(txn_hash, data_view));
    extensions.add(NativeRistrettoPointContext::new());
    extensions.add(AlgebraContext::new());
    extensions.add(NativeAggregatorContext::new(
        txn_hash,
        data_view,
        vm_config.delayed_field_optimization_enabled,
        data_view,
    ));
    extensions.add(RandomnessContext::new());
    extensions.add(NativeTransactionContext::new(
        txn_hash.to_vec(),
        session_id.into_script_hash(),
        chain_id.id(),
        user_transaction_context,
        session_counter,
    ));
    extensions.add(NativeCodeContext::new());
    extensions.add(NativeStateStorageContext::new(data_view));
    extensions.add(NativeEventContext::default());
    extensions.add(NativeObjectContext::default());
    extensions
}
