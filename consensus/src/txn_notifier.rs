// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 执行阶段向 mempool 回报失败交易的通知通道。
//!
//! 已提交交易由 state sync 通过提交通知清理；这里专门处理执行阶段 discard 的交易，让 mempool 能尽快移除
//! 无法上链的条目并释放容量。通知通过 channel/oneshot 完成，超时会返回给 consensus 调用方。

use crate::{error::MempoolError, monitor};
use anyhow::{format_err, Result};
use aptos_consensus_types::common::RejectedTransactionSummary;
use aptos_mempool::QuorumStoreRequest;
use aptos_types::transaction::{SignedTransaction, TransactionStatus};
use futures::channel::{mpsc, oneshot};
use itertools::Itertools;
use std::time::Duration;
use tokio::time::timeout;

/// 失败交易通知接口。
///
/// 实现方接收执行输出中的交易状态，只需要处理 `Discard` 等不可继续保留在 mempool 的交易。
#[async_trait::async_trait]
pub trait TxnNotifier: Send + Sync {
    /// 通知执行失败的交易。
    ///
    /// 已提交交易由 state sync 提交通知处理；本回调用于把执行 discard 的交易摘要发送给 mempool。
    async fn notify_failed_txn(
        &self,
        txns: &[SignedTransaction],
        statuses: &[TransactionStatus],
    ) -> Result<(), MempoolError>;
}

/// execution 到 mempool 的失败交易通知器。
///
/// 持有 consensus 到 mempool 的发送端；drop 后无法再发送 reject notification，但不会改变已经提交到存储的交易。
pub struct MempoolNotifier {
    consensus_to_mempool_sender: mpsc::Sender<QuorumStoreRequest>,
    /// consensus 等待 mempool ACK 的超时时间，单位毫秒。
    mempool_executed_txn_timeout_ms: u64,
}

impl MempoolNotifier {
    /// 创建失败交易通知器。
    pub fn new(
        consensus_to_mempool_sender: mpsc::Sender<QuorumStoreRequest>,
        mempool_executed_txn_timeout_ms: u64,
    ) -> Self {
        Self {
            consensus_to_mempool_sender,
            mempool_executed_txn_timeout_ms,
        }
    }
}

#[async_trait::async_trait]
impl TxnNotifier for MempoolNotifier {
    async fn notify_failed_txn(
        &self,
        user_txns: &[SignedTransaction],
        user_txn_statuses: &[TransactionStatus],
    ) -> Result<(), MempoolError> {
        if user_txns.len() != user_txn_statuses.len() {
            return Err(format_err!(
                "[MempoolNotifier] {} != {}",
                user_txns.len(),
                user_txn_statuses.len()
            )
            .into());
        }

        let mut rejected_txns = vec![];
        for (txn, status) in user_txns.iter().zip_eq(user_txn_statuses) {
            if let TransactionStatus::Discard(reason) = status {
                rejected_txns.push(RejectedTransactionSummary {
                    sender: txn.sender(),
                    replay_protector: txn.replay_protector(),
                    hash: txn.committed_hash(),
                    reason: *reason,
                });
            }
        }

        if rejected_txns.is_empty() {
            return Ok(());
        }

        let (callback, callback_rcv) = oneshot::channel();
        let req = QuorumStoreRequest::RejectNotification(rejected_txns, callback);

        // 发送给 shared mempool。发送成功只表示请求进入 channel；后续仍要等待 oneshot ACK。
        self.consensus_to_mempool_sender
            .clone()
            .try_send(req)
            .map_err(anyhow::Error::from)?;

        if let Err(e) = monitor!(
            "notify_mempool",
            timeout(
                Duration::from_millis(self.mempool_executed_txn_timeout_ms),
                callback_rcv
            )
            .await
        ) {
            Err(format_err!("[consensus] txn notifier did not receive ACK for commit notification sent to mempool on time: {:?}", e).into())
        } else {
            Ok(())
        }
    }
}
