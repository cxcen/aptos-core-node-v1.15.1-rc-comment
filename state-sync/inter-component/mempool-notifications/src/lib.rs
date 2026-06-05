// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_types::{
    account_address::AccountAddress,
    transaction::{
        use_case::{UseCaseAwareTransaction, UseCaseKey},
        ReplayProtector, Transaction,
    },
};
use async_trait::async_trait;
use futures::{channel::mpsc, stream::FusedStream, SinkExt, Stream};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};
use thiserror::Error;

#[derive(Clone, Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
pub enum Error {
    #[error("Commit notification failed: {0}")]
    CommitNotificationError(String),
    #[error("Hit the timeout waiting for mempool to respond to the notification!")]
    TimeoutWaitingForMempool,
    #[error("Unexpected error encountered: {0}")]
    UnexpectedErrorEncountered(String),
}

/// state sync 通知 mempool 的接口。
///
/// 该通道只把已提交交易摘要交给 mempool，用于清理本地池、更新账户序列号和 use case
/// 状态；它不决定交易是否已经提交，提交事实来自 state sync/executor/storage 的上游结果。
#[async_trait]
pub trait MempoolNotificationSender: Send + Clone + Sync + 'static {
    /// 通知 mempool 指定区块时间戳下的新提交交易。
    async fn notify_new_commit(
        &self,
        committed_transactions: Vec<Transaction>,
        block_timestamp_usecs: u64,
    ) -> Result<(), Error>;
}

/// 创建 state sync 和 mempool 之间的通知端点对。
///
/// state sync 持有 notifier，mempool 持有 listener。通道是有界 mpsc；如果 mempool listener
/// 被 drop，后续发送会返回通知错误。
pub fn new_mempool_notifier_listener_pair(
    max_pending_mempool_notifications: u64,
) -> (MempoolNotifier, MempoolNotificationListener) {
    let (notification_sender, notification_receiver) =
        mpsc::channel(max_pending_mempool_notifications as usize);

    let mempool_notifier = MempoolNotifier::new(notification_sender);
    let mempool_listener = MempoolNotificationListener::new(notification_receiver);

    (mempool_notifier, mempool_listener)
}

/// state sync 侧负责通知 mempool 的句柄。
#[derive(Clone, Debug)]
pub struct MempoolNotifier {
    notification_sender: mpsc::Sender<MempoolCommitNotification>,
}

impl MempoolNotifier {
    fn new(notification_sender: mpsc::Sender<MempoolCommitNotification>) -> Self {
        Self {
            notification_sender,
        }
    }
}

#[async_trait]
impl MempoolNotificationSender for MempoolNotifier {
    async fn notify_new_commit(
        &self,
        transactions: Vec<Transaction>,
        block_timestamp_usecs: u64,
    ) -> Result<(), Error> {
        // mempool 只需要用户交易摘要来清理本地池；系统交易和 block metadata 不进入池。
        let user_transactions: Vec<CommittedTransaction> = transactions
            .iter()
            .filter_map(|transaction| match transaction {
                Transaction::UserTransaction(signed_txn) => Some(CommittedTransaction {
                    sender: signed_txn.sender(),
                    replay_protector: signed_txn.replay_protector(),
                    use_case: signed_txn.parse_use_case(),
                }),
                _ => None,
            })
            .collect();

        // 通知按 commit 边界发送，即使最终摘要里只保留用户交易，区块时间戳仍来自完整
        // committed transaction 列表。
        let commit_notification = MempoolCommitNotification {
            transactions: user_transactions,
            block_timestamp_usecs,
        };

        // 发送失败表示 mempool 消费端已关闭，state sync 需要把它作为跨组件通知失败处理。
        if let Err(error) = self
            .notification_sender
            .clone()
            .send(commit_notification)
            .await
        {
            return Err(Error::CommitNotificationError(format!(
                "Failed to notify mempool of committed transactions! Error: {:?}",
                error
            )));
        }

        Ok(())
    }
}

/// mempool 侧消费 state sync commit 通知的 listener。
///
/// listener 实现 `Stream`，mempool 事件循环通过 `poll_next` 拉取通知；所有 notifier drop
/// 后底层 mpsc 终止，`FusedStream` 暴露关闭状态。
#[derive(Debug)]
pub struct MempoolNotificationListener {
    notification_receiver: mpsc::Receiver<MempoolCommitNotification>,
}

impl MempoolNotificationListener {
    fn new(notification_receiver: mpsc::Receiver<MempoolCommitNotification>) -> Self {
        MempoolNotificationListener {
            notification_receiver,
        }
    }
}

impl Stream for MempoolNotificationListener {
    type Item = MempoolCommitNotification;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // mpsc receiver 负责 wake 注册和关闭检测；listener 本身不缓存通知，也不改变 commit 顺序。
        Pin::new(&mut self.get_mut().notification_receiver).poll_next(cx)
    }
}

impl FusedStream for MempoolNotificationListener {
    fn is_terminated(&self) -> bool {
        self.notification_receiver.is_terminated()
    }
}

/// state sync 发送给 mempool 的新提交交易通知。
#[derive(Debug)]
pub struct MempoolCommitNotification {
    pub transactions: Vec<CommittedTransaction>,
    pub block_timestamp_usecs: u64, // 已提交区块的时间戳。
}

impl fmt::Display for MempoolCommitNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MempoolCommitNotification [block_timestamp_usecs: {}, txns: {:?}]",
            self.block_timestamp_usecs, self.transactions
        )
    }
}

/// 已成功执行并提交的用户交易摘要。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedTransaction {
    pub sender: AccountAddress,
    pub replay_protector: ReplayProtector,
    pub use_case: UseCaseKey,
}

impl fmt::Display for CommittedTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{:?}",
            self.sender, self.replay_protector, self.use_case
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::{CommittedTransaction, Error, MempoolNotificationSender};
    use aptos_crypto::{ed25519::Ed25519PrivateKey, HashValue, PrivateKey, SigningKey, Uniform};
    use aptos_types::{
        account_address::AccountAddress,
        block_metadata::BlockMetadata,
        chain_id::ChainId,
        transaction::{
            use_case::UseCaseAwareTransaction, ChangeSet, RawTransaction, Script,
            SignedTransaction, Transaction, TransactionPayload, WriteSetPayload,
        },
        write_set::WriteSetMut,
    };
    use claims::{assert_matches, assert_ok};
    use futures::{FutureExt, StreamExt};
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn test_mempool_not_listening() {
        // Create runtime and mempool notifier
        let (mempool_notifier, mut mempool_listener) =
            crate::new_mempool_notifier_listener_pair(100);

        // Send a notification and expect no failures
        let notify_result = mempool_notifier
            .notify_new_commit(vec![create_user_transaction()], 0)
            .await;
        assert_ok!(notify_result);

        // Drop the receiver and try again (this time we expect a failure)
        mempool_listener.notification_receiver.close();
        let notify_result = mempool_notifier
            .notify_new_commit(vec![create_user_transaction()], 0)
            .await;
        assert_matches!(notify_result, Err(Error::CommitNotificationError(_)));
    }

    #[tokio::test]
    async fn test_mempool_channel_blocked() {
        // Create runtime and mempool notifier (with a max of 1 pending notifications)
        let (mempool_notifier, _mempool_listener) = crate::new_mempool_notifier_listener_pair(1);

        // Send a notification and expect no failures
        let notify_result = mempool_notifier
            .notify_new_commit(vec![create_user_transaction()], 0)
            .await;
        assert_ok!(notify_result);

        // Send another notification (which should block!)
        let result = timeout(
            Duration::from_secs(5),
            mempool_notifier.notify_new_commit(vec![create_user_transaction()], 0),
        )
        .await;

        // Verify the channel is blocked
        if let Ok(result) = result {
            panic!(
                "We expected the channel to be blocked, but it's not? Result: {:?}",
                result
            );
        }
    }

    #[tokio::test]
    async fn test_no_transaction_filtering() {
        // Create runtime and mempool notifier
        let (mempool_notifier, _mempool_listener) = crate::new_mempool_notifier_listener_pair(100);

        // Create several non-user transactions
        let mut transactions = vec![];
        for _ in 0..5 {
            transactions.push(create_block_metadata_transaction());
            transactions.push(create_genesis_transaction());
        }

        // Send a notification and verify no failures
        let notify_result = mempool_notifier
            .notify_new_commit(transactions.clone(), 0)
            .await;
        assert_ok!(notify_result);

        // Send another notification with a single user transaction now included
        transactions.push(create_user_transaction());
        let notify_result = mempool_notifier.notify_new_commit(transactions, 0).await;
        assert_ok!(notify_result);
    }

    #[tokio::test]
    async fn test_commit_notification_arrives() {
        // Create runtime and mempool notifier
        let (mempool_notifier, mut mempool_listener) =
            crate::new_mempool_notifier_listener_pair(100);

        // Send a notification
        let user_transaction = create_user_transaction();
        let transactions = vec![user_transaction.clone()];
        let block_timestamp_usecs = 101;
        let _ = mempool_notifier
            .notify_new_commit(transactions, block_timestamp_usecs)
            .await;

        // Verify the notification arrives at the receiver
        match mempool_listener.select_next_some().now_or_never() {
            Some(mempool_commit_notification) => match user_transaction {
                Transaction::UserTransaction(signed_transaction) => {
                    assert_eq!(mempool_commit_notification.transactions, vec![
                        CommittedTransaction {
                            sender: signed_transaction.sender(),
                            replay_protector: signed_transaction.replay_protector(),
                            use_case: signed_transaction.parse_use_case(),
                        }
                    ]);
                    assert_eq!(
                        mempool_commit_notification.block_timestamp_usecs,
                        block_timestamp_usecs
                    );
                },
                result => panic!("Expected user transaction but got: {:?}", result),
            },
            result => panic!("Expected mempool commit notification but got: {:?}", result),
        };
    }

    fn create_user_transaction() -> Transaction {
        let private_key = Ed25519PrivateKey::generate_for_testing();
        let public_key = private_key.public_key();

        let transaction_payload = TransactionPayload::Script(Script::new(vec![], vec![], vec![]));
        let raw_transaction = RawTransaction::new(
            AccountAddress::random(),
            0,
            transaction_payload,
            0,
            0,
            0,
            ChainId::new(10),
        );
        let signed_transaction = SignedTransaction::new(
            raw_transaction.clone(),
            public_key,
            private_key.sign(&raw_transaction).unwrap(),
        );

        Transaction::UserTransaction(signed_transaction)
    }

    fn create_block_metadata_transaction() -> Transaction {
        Transaction::BlockMetadata(BlockMetadata::new(
            HashValue::new([0; HashValue::LENGTH]),
            0,
            300000001,
            AccountAddress::random(),
            vec![0],
            vec![],
            1,
        ))
    }

    fn create_genesis_transaction() -> Transaction {
        Transaction::GenesisTransaction(WriteSetPayload::Direct(ChangeSet::new(
            WriteSetMut::new(vec![])
                .freeze()
                .expect("freeze cannot fail"),
            vec![],
        )))
    }
}
