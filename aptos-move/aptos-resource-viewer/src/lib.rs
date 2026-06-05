// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 提供从链上模块和资源字节中查看详细 Move 信息的工具层能力。
//! 这个 crate 面向 indexer、DB 读取、诊断等“静态”上下文；它不属于 VM
//! runtime 执行路径，也不应被事务执行逻辑依赖。这里会通过 `StateView`
//! 读取模块字节并做反序列化/注解展示，但不会承担运行时校验或执行语义。

pub mod module_view;

use crate::module_view::ModuleView;
use aptos_types::state_store::StateView;
use aptos_vm::data_cache::get_resource_group_member_from_metadata;
use move_binary_format::CompiledModule;
use move_core_types::{
    identifier::{IdentStr, Identifier},
    language_storage::{ModuleId, StructTag, TypeTag},
    transaction_argument::TransactionArgument,
    value::{MoveTypeLayout, MoveValue},
};
use move_resource_viewer::MoveValueAnnotator;
pub use move_resource_viewer::{
    AnnotatedMoveClosure, AnnotatedMoveStruct, AnnotatedMoveValue, MoveTableInfo, RawMoveStruct,
};
use std::sync::Arc;

pub struct AptosValueAnnotator<'a, S>(MoveValueAnnotator<ModuleView<'a, S>>);

impl<'a, S: StateView> AptosValueAnnotator<'a, S> {
    pub fn new(state_view: &'a S) -> Self {
        let view = ModuleView::new(state_view);
        Self(MoveValueAnnotator::new(view))
    }

    /// 收集 `blob` 表示的值中包含的 table 信息，用于资源查看和离线展示。
    pub fn collect_table_info(
        &self,
        ty_tag: &TypeTag,
        blob: &[u8],
        infos: &mut Vec<MoveTableInfo>,
    ) -> anyhow::Result<()> {
        self.0.collect_table_info(ty_tag, blob, infos)
    }

    pub fn view_value(&self, ty_tag: &TypeTag, blob: &[u8]) -> anyhow::Result<AnnotatedMoveValue> {
        self.0.view_value(ty_tag, blob)
    }

    pub fn view_module(&self, module_id: &ModuleId) -> anyhow::Result<Option<Arc<CompiledModule>>> {
        self.0.view_module(module_id)
    }

    pub fn view_existing_module(
        &self,
        module_id: &ModuleId,
    ) -> anyhow::Result<Arc<CompiledModule>> {
        self.0.view_existing_module(module_id)
    }

    pub fn view_resource_group_member(&self, tag: &StructTag) -> Option<StructTag> {
        match self.view_module(&tag.module_id()) {
            Ok(Some(module)) => get_resource_group_member_from_metadata(tag, &module.metadata),
            // 即使模块不存在，也不把它提升为错误；静态查看场景只回答该
            // resource group tag 目前无法解析为成员。
            _ => None,
        }
    }

    pub fn view_resource(
        &self,
        tag: &StructTag,
        blob: &[u8],
    ) -> anyhow::Result<AnnotatedMoveStruct> {
        self.0.view_resource(tag, blob)
    }

    pub fn view_struct_fields(
        &self,
        tag: &StructTag,
        blob: &[u8],
    ) -> anyhow::Result<(Option<Identifier>, Vec<(Identifier, MoveValue)>)> {
        self.0.move_struct_fields(tag, blob)
    }

    pub fn view_function_arguments(
        &self,
        module: &ModuleId,
        function: &IdentStr,
        ty_args: &[TypeTag],
        args: &[Vec<u8>],
    ) -> anyhow::Result<Vec<AnnotatedMoveValue>> {
        self.0
            .view_function_arguments(module, function, ty_args, args)
    }

    pub fn view_function_returns(
        &self,
        module: &ModuleId,
        function: &IdentStr,
        ty_args: &[TypeTag],
        returns: &[Vec<u8>],
    ) -> anyhow::Result<Vec<AnnotatedMoveValue>> {
        self.0
            .view_function_returns(module, function, ty_args, returns)
    }

    pub fn view_script_arguments(
        &self,
        script_bytes: &[u8],
        args: &[TransactionArgument],
        ty_args: &[TypeTag],
    ) -> anyhow::Result<Vec<AnnotatedMoveValue>> {
        self.0.view_script_arguments(script_bytes, args, ty_args)
    }

    pub fn view_fully_decorated_ty_layout(
        &self,
        type_tag: &TypeTag,
    ) -> anyhow::Result<MoveTypeLayout> {
        self.0.get_type_layout_with_types(type_tag)
    }
}
