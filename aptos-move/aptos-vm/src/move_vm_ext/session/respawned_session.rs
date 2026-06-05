// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    data_cache::StorageAdapter,
    move_vm_ext::{
        session::view_with_change_set::ExecutorViewWithChangeSet, AptosMoveResolver, SessionExt,
        SessionId,
    },
    AptosVM,
};
use aptos_types::transaction::user_transaction_context::UserTransactionContext;
use aptos_vm_types::{change_set::VMChangeSet, storage::change_set_configs::ChangeSetConfigs};
use move_core_types::vm_status::{err_msg, StatusCode, VMStatus};
use move_vm_runtime::ModuleStorage;

fn unwrap_or_invariant_violation<T>(value: Option<T>, msg: &str) -> Result<T, VMStatus> {
    value
        .ok_or_else(|| VMStatus::error(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR, err_msg(msg)))
}

/// 在既有 change set 之上重新创建的 Move session。
///
/// 用户交易主体执行完后，需要先 finish 原 session 得到 change set，才能据此计算 gas、存储费和
/// refund。随后 abort hook 或 epilogue 又必须在“基础状态 + 上一个 session change set”的视图
/// 上运行。`RespawnedSession` 用自引用结构同时持有叠加视图、resolver 和新 session，保证新
/// session 的生命周期不超过它依赖的叠加视图。
///
/// 这不是整笔交易回滚：旧 session 已经产出的 change set 会作为新 session 的可见基础继续
/// 存在，最终通过 `finish_with_squashed_change_set()` 合并。
#[ouroboros::self_referencing]
pub struct RespawnedSession<'r> {
    executor_view: ExecutorViewWithChangeSet<'r>,
    #[borrows(executor_view)]
    #[covariant]
    resolver: StorageAdapter<'this, ExecutorViewWithChangeSet<'r>>,
    #[borrows(resolver)]
    #[not_covariant]
    session: Option<SessionExt<'this, StorageAdapter<'this, ExecutorViewWithChangeSet<'r>>>>,
}

impl<'r> RespawnedSession<'r> {
    pub fn spawn(
        vm: &AptosVM,
        session_id: SessionId,
        base: &'r impl AptosMoveResolver,
        previous_session_change_set: VMChangeSet,
        user_transaction_context_opt: Option<UserTransactionContext>,
    ) -> RespawnedSession<'r> {
        let executor_view = ExecutorViewWithChangeSet::new(
            base.as_executor_view(),
            base.as_resource_group_view(),
            previous_session_change_set,
        );

        RespawnedSessionBuilder {
            executor_view,
            resolver_builder: |executor_view| vm.as_move_resolver_with_group_view(executor_view),
            session_builder: |resolver| {
                Some(vm.new_session(resolver, session_id, user_transaction_context_opt))
            },
        }
        .build()
    }

    pub fn execute<T>(
        &mut self,
        fun: impl FnOnce(&mut SessionExt<StorageAdapter<'_, ExecutorViewWithChangeSet<'_>>>) -> T,
    ) -> T {
        self.with_session_mut(|session| {
            fun(session
                .as_mut()
                .expect("session is set on construction and live until destruction."))
        })
    }

    pub fn finish_with_squashed_change_set(
        mut self,
        change_set_configs: &ChangeSetConfigs,
        module_storage: &impl ModuleStorage,
        assert_no_additional_creation: bool,
    ) -> Result<VMChangeSet, VMStatus> {
        let additional_change_set = self.with_session_mut(|session| {
            unwrap_or_invariant_violation(
                session.take(),
                "VM session cannot be finished more than once.",
            )?
            .finish(change_set_configs, module_storage)
            .map_err(|e| e.into_vm_status())
        })?;
        if assert_no_additional_creation && additional_change_set.has_creation() {
            // epilogue respawn 后不允许再创建新的存储 slot，否则会出现 refund 绕过风险：
            // 1. 用户主体创建 slot。
            // 2. 另一笔用户交易删除同一 slot 并领取 refund。
            // 3. epilogue 又重建该 slot，最终写集携带原 metadata 的 `ModifyWithMetadata`。
            // 4. 用户可以重复该模式，从同一 slot 反复领取 refund。
            return Err(VMStatus::error(
                StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                err_msg("Unexpected storage allocation after respawning session."),
            ));
        }
        let mut change_set = self.into_heads().executor_view.change_set;
        change_set
            .squash_additional_change_set(additional_change_set)
            .map_err(|_err| {
                VMStatus::error(
                    StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                    err_msg("Failed to squash VMChangeSet"),
                )
            })?;
        Ok(change_set)
    }
}
