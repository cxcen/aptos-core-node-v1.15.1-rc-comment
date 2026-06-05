// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    move_vm_ext::{
        session::{
            respawned_session::RespawnedSession,
            user_transaction_sessions::{
                session_change_sets::SystemSessionChangeSet, user::UserSession,
            },
        },
        AptosMoveResolver, SessionId,
    },
    transaction_metadata::TransactionMetadata,
    AptosVM,
};
use aptos_vm_types::{
    change_set::VMChangeSet, module_and_script_storage::module_storage::AptosModuleStorage,
    storage::change_set_configs::ChangeSetConfigs,
};
use derive_more::{Deref, DerefMut};
use move_core_types::vm_status::VMStatus;

/// 用户交易 prologue 阶段的 session。
///
/// prologue 从基础状态开始运行，产出的系统 change set 会成为用户主体 session 的可见基础。
/// gas feature version 较新时会显式结束 prologue session 并重新创建 user session，从而刷新
/// data cache 和 resource group cache，保证用户主体的读成本按真实加载计费。
#[derive(Deref, DerefMut)]
pub struct PrologueSession<'r> {
    #[deref]
    #[deref_mut]
    session: RespawnedSession<'r>,
}

impl<'r> PrologueSession<'r> {
    pub fn new(
        vm: &AptosVM,
        txn_meta: &TransactionMetadata,
        resolver: &'r impl AptosMoveResolver,
    ) -> Self {
        let session_id = SessionId::prologue_meta(txn_meta);
        let session = RespawnedSession::spawn(
            vm,
            session_id,
            resolver,
            VMChangeSet::empty(),
            Some(txn_meta.as_user_transaction_context()),
        );

        Self { session }
    }

    pub fn into_user_session(
        self,
        vm: &AptosVM,
        txn_meta: &TransactionMetadata,
        resolver: &'r impl AptosMoveResolver,
        change_set_configs: &ChangeSetConfigs,
        module_storage: &impl AptosModuleStorage,
    ) -> Result<(SystemSessionChangeSet, UserSession<'r>), VMStatus> {
        let Self { session } = self;

        if vm.gas_feature_version() >= 1 {
            // 创建新 session 以刷新 data cache，确保用户主体重新加载 prologue 已读资源时仍按
            // 真实成本计费。
            //
            // TODO(Gas)：未来应寻找更精细的计费方式，避免为了成本边界强制刷新整个 data cache。
            // 同时释放 resource group cache，让资源组成本统计从用户主体阶段重新开始。

            let change_set = session.finish_with_squashed_change_set(
                change_set_configs,
                module_storage,
                false,
            )?;
            let prologue_session_change_set =
                SystemSessionChangeSet::new(change_set.clone(), change_set_configs)?;

            resolver.release_resource_group_cache();
            Ok((
                prologue_session_change_set,
                UserSession::new(vm, txn_meta, resolver, change_set),
            ))
        } else {
            Ok((
                SystemSessionChangeSet::empty(),
                UserSession::legacy_inherit_prologue_session(session),
            ))
        }
    }
}
