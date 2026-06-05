// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// 曾用于引入 crate::task::TransactionOutput；当前直接使用 aptos_types 的输出类型。
use aptos_mvhashmap::types::TxnIndex;
use aptos_types::transaction::TransactionOutput;
use once_cell::sync::OnceCell;

/// 监听交易提交事件的接口。
///
/// Block-STM 在交易完成最终校验并进入提交路径后调用 hook；同一笔交易的成功提交只会触发
/// 一次。失败边界在于：推测执行期间的中间 incarnation 不算提交，只有被放弃的执行会走
/// `on_execution_aborted`，调用方不能依赖 hook 观察所有重试细节。
pub trait TransactionCommitHook: Send + Sync {
    fn on_transaction_committed(&self, txn_idx: TxnIndex, output: &OnceCell<TransactionOutput>);

    fn on_execution_aborted(&self, txn_idx: TxnIndex);
}

pub struct NoOpTransactionCommitHook<E> {
    phantom: std::marker::PhantomData<E>,
}

impl<E: Sync + Send> Default for NoOpTransactionCommitHook<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: Sync + Send> NoOpTransactionCommitHook<E> {
    pub fn new() -> Self {
        Self {
            phantom: std::marker::PhantomData,
        }
    }
}

impl<E: Sync + Send> TransactionCommitHook for NoOpTransactionCommitHook<E> {
    fn on_transaction_committed(&self, _txn_idx: TxnIndex, _output: &OnceCell<TransactionOutput>) {
        // 默认实现不保留任何提交状态，适合不需要跨交易副作用的执行路径。
    }

    fn on_execution_aborted(&self, _txn_idx: TxnIndex) {
        // 默认实现忽略被丢弃的推测执行结果。
    }
}
