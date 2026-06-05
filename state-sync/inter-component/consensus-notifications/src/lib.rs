// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_types::{
    contract_event::ContractEvent, ledger_info::LedgerInfoWithSignatures, transaction::Transaction,
};
use async_trait::async_trait;
use futures::{
    channel::{mpsc, oneshot},
    stream::FusedStream,
    SinkExt, Stream,
};
use serde::{Deserialize, Serialize};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use thiserror::Error;
use tokio::time::timeout;

#[derive(Clone, Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
pub enum Error {
    #[error("Notification failed: {0}")]
    NotificationError(String),
    #[error("Hit the timeout waiting for state sync to respond to the notification!")]
    TimeoutWaitingForStateSync,
    #[error("Unexpected error encountered: {0}")]
    UnexpectedErrorEncountered(String),
}

/// consensus 或 consensus observer 向 state sync 发送通知的接口。
///
/// 这些调用只表达“上游需要 state sync 处理某个同步边界”：commit 通知需要 state sync
/// 交付事件和推进内部状态；duration/target 同步请求要求 state sync 至少尝试同步到指定
/// 时间或 ledger info。最终是否提交仍由 state sync driver 与 storage/executor 决定。
#[async_trait]
pub trait ConsensusNotificationSender: Send + Sync {
    /// 通知 state sync 有新提交交易和可订阅事件。
    async fn notify_new_commit(
        &self,
        transactions: Vec<Transaction>,
        subscribable_events: Vec<ContractEvent>,
    ) -> Result<(), Error>;

    /// 请求 state sync 至少同步指定时长，并返回最新已同步 ledger info。
    ///
    /// 如果节点落后很多，state sync 可以运行超过该时长；duration 是最小努力窗口，不是硬停止
    /// 边界。
    async fn sync_for_duration(
        &self,
        duration: Duration,
    ) -> Result<LedgerInfoWithSignatures, Error>;

    /// 请求 state sync 同步到指定目标 ledger info。
    async fn sync_to_target(&self, target: LedgerInfoWithSignatures) -> Result<(), Error>;
}

/// 创建 consensus/observer 与 state sync 之间的通知端点对。
///
/// notifier 交给 consensus 或 observer；listener 交给 state sync driver。commit 通知使用
/// oneshot 回包，使 consensus 可以等待 state sync 明确 ack 或超时。
pub fn new_consensus_notifier_listener_pair(
    timeout_ms: u64,
) -> (ConsensusNotifier, ConsensusNotificationListener) {
    let (notification_sender, notification_receiver) = mpsc::unbounded();

    let consensus_notifier = ConsensusNotifier::new(notification_sender, timeout_ms);
    let consensus_listener = ConsensusNotificationListener::new(notification_receiver);

    (consensus_notifier, consensus_listener)
}

/// 向 state sync 发送通知和同步请求的句柄。
#[derive(Clone, Debug)]
pub struct ConsensusNotifier {
    notification_sender: mpsc::UnboundedSender<ConsensusNotification>,

    /// state sync 处理 commit notification 时的回包超时。
    commit_timeout_ms: u64,
}

impl ConsensusNotifier {
    fn new(
        notification_sender: mpsc::UnboundedSender<ConsensusNotification>,
        commit_timeout_ms: u64,
    ) -> Self {
        ConsensusNotifier {
            notification_sender,
            commit_timeout_ms,
        }
    }
}

#[async_trait]
impl ConsensusNotificationSender for ConsensusNotifier {
    async fn notify_new_commit(
        &self,
        transactions: Vec<Transaction>,
        subscribable_events: Vec<ContractEvent>,
    ) -> Result<(), Error> {
        // 空 commit 不需要唤醒 state sync；没有交易就没有事件和版本边界需要确认。
        if transactions.is_empty() {
            return Ok(());
        }

        // commit notification 携带 oneshot callback，consensus 需要等待 state sync ack。
        let (notification, callback_receiver) =
            ConsensusCommitNotification::new(transactions, subscribable_events);
        let commit_notification = ConsensusNotification::NotifyCommit(notification);

        // 发送失败表示 state sync listener 已关闭或未启动，上游必须把它视为通知失败。
        if let Err(error) = self
            .notification_sender
            .clone()
            .send(commit_notification)
            .await
        {
            return Err(Error::NotificationError(format!(
                "Failed to notify state sync of committed transactions! Error: {:?}",
                error
            )));
        }

        // commit 路径有显式超时，避免 consensus 永久等待 state sync 回包。
        if let Ok(response) = timeout(
            Duration::from_millis(self.commit_timeout_ms),
            callback_receiver,
        )
        .await
        {
            match response {
                Ok(consensus_notification_response) => consensus_notification_response.get_result(),
                Err(error) => Err(Error::UnexpectedErrorEncountered(format!(
                    "Consensus commit notification failure: {:?}",
                    error
                ))),
            }
        } else {
            Err(Error::TimeoutWaitingForStateSync)
        }
    }

    async fn sync_for_duration(
        &self,
        duration: Duration,
    ) -> Result<LedgerInfoWithSignatures, Error> {
        // duration 请求同样通过 oneshot 回包返回最新同步到的 ledger info。
        let (notification, callback_receiver) = ConsensusSyncDurationNotification::new(duration);
        let sync_duration_notification = ConsensusNotification::SyncForDuration(notification);

        // 发送失败说明 state sync 端点已断开。
        if let Err(error) = self
            .notification_sender
            .clone()
            .send(sync_duration_notification)
            .await
        {
            return Err(Error::NotificationError(format!(
                "Failed to notify state sync of sync duration! Error: {:?}",
                error
            )));
        }

        // duration 请求成功时必须带回最新 ledger info，否则调用方无法判断同步进度。
        match callback_receiver.await {
            Ok(response) => match response.get_result() {
                Ok(_) => response.get_latest_synced_ledger_info().ok_or_else(|| {
                    Error::UnexpectedErrorEncountered(
                        "Sync for duration returned an empty latest synced ledger info!".into(),
                    )
                }),
                Err(error) => Err(Error::UnexpectedErrorEncountered(format!(
                    "Sync for duration returned an error: {:?}",
                    error
                ))),
            },
            Err(error) => Err(Error::UnexpectedErrorEncountered(format!(
                "Sync for duration failure: {:?}",
                error
            ))),
        }
    }

    async fn sync_to_target(&self, target: LedgerInfoWithSignatures) -> Result<(), Error> {
        // target 请求只需要确认 state sync 是否处理成功。
        let (notification, callback_receiver) = ConsensusSyncTargetNotification::new(target);
        let sync_target_notification = ConsensusNotification::SyncToTarget(notification);

        // 发送失败说明 state sync 端点已断开。
        if let Err(error) = self
            .notification_sender
            .clone()
            .send(sync_target_notification)
            .await
        {
            return Err(Error::NotificationError(format!(
                "Failed to notify state sync of sync target! Error: {:?}",
                error
            )));
        }

        // 等待 state sync 对目标同步请求的最终处理结果。
        match callback_receiver.await {
            Ok(response) => response.get_result(),
            Err(error) => Err(Error::UnexpectedErrorEncountered(format!(
                "Sync to target failure: {:?}",
                error
            ))),
        }
    }
}

/// state sync 侧消费 consensus 或 consensus observer 通知的 listener。
///
/// listener 实现 `Stream`，driver 通过 `poll_next` 获取通知；当所有 notifier 被 drop 后，
/// 底层 mpsc 会终止，`FusedStream::is_terminated()` 反映关闭状态。
#[derive(Debug)]
pub struct ConsensusNotificationListener {
    notification_receiver: mpsc::UnboundedReceiver<ConsensusNotification>,
}

impl ConsensusNotificationListener {
    fn new(notification_receiver: mpsc::UnboundedReceiver<ConsensusNotification>) -> Self {
        ConsensusNotificationListener {
            notification_receiver,
        }
    }

    /// 把处理结果写回通知携带的 oneshot callback。
    fn send_result_to_callback(
        &self,
        callback: oneshot::Sender<ConsensusNotificationResponse>,
        result: Result<(), Error>,
    ) -> Result<(), Error> {
        callback
            .send(ConsensusNotificationResponse::new(result))
            .map_err(|error| Error::UnexpectedErrorEncountered(format!("{:?}", error)))
    }

    /// 回复 commit notification。
    pub fn respond_to_commit_notification(
        &self,
        consensus_commit_notification: ConsensusCommitNotification,
        result: Result<(), Error>,
    ) -> Result<(), Error> {
        self.send_result_to_callback(consensus_commit_notification.callback, result)
    }

    /// 回复 duration 同步请求。
    pub fn respond_to_sync_duration_notification(
        &self,
        sync_duration_notification: ConsensusSyncDurationNotification,
        result: Result<(), Error>,
        latest_synced_ledger_info: Option<LedgerInfoWithSignatures>,
    ) -> Result<(), Error> {
        // duration 请求需要在成功时附带最新同步 ledger info。
        let response =
            ConsensusNotificationResponse::new_with_ledger_info(result, latest_synced_ledger_info);

        // oneshot 发送失败通常表示请求方已经超时或 drop。
        sync_duration_notification
            .callback
            .send(response)
            .map_err(|error| Error::UnexpectedErrorEncountered(format!("{:?}", error)))
    }

    /// 回复 target 同步请求。
    pub fn respond_to_sync_target_notification(
        &self,
        sync_target_notification: ConsensusSyncTargetNotification,
        result: Result<(), Error>,
    ) -> Result<(), Error> {
        self.send_result_to_callback(sync_target_notification.callback, result)
    }
}

impl Stream for ConsensusNotificationListener {
    type Item = ConsensusNotification;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // listener 没有自引用字段，pin 可直接投影到底层 mpsc receiver。receiver 负责注册 wake，
        // 并在所有 notifier drop 后返回 `None`。
        Pin::new(&mut self.get_mut().notification_receiver).poll_next(cx)
    }
}

impl FusedStream for ConsensusNotificationListener {
    fn is_terminated(&self) -> bool {
        self.notification_receiver.is_terminated()
    }
}

#[derive(Debug)]
pub enum ConsensusNotification {
    NotifyCommit(ConsensusCommitNotification),
    SyncForDuration(ConsensusSyncDurationNotification),
    SyncToTarget(ConsensusSyncTargetNotification),
}

/// 通知 state sync 有新 commit 的消息。
///
/// `transactions` 和 `subscribable_events` 由 consensus 已提交结果派生；state sync 处理后
/// 必须通过 callback 回包，解除上游等待。
#[derive(Debug)]
pub struct ConsensusCommitNotification {
    transactions: Vec<Transaction>,
    subscribable_events: Vec<ContractEvent>,
    callback: oneshot::Sender<ConsensusNotificationResponse>,
}

impl ConsensusCommitNotification {
    pub fn new(
        transactions: Vec<Transaction>,
        subscribable_events: Vec<ContractEvent>,
    ) -> (Self, oneshot::Receiver<ConsensusNotificationResponse>) {
        let (callback, callback_receiver) = oneshot::channel();
        let commit_notification = ConsensusCommitNotification {
            transactions,
            subscribable_events,
            callback,
        };

        (commit_notification, callback_receiver)
    }

    /// 返回提交交易列表引用。
    pub fn get_transactions(&self) -> &Vec<Transaction> {
        &self.transactions
    }

    /// 返回可订阅事件列表引用。
    pub fn get_subscribable_events(&self) -> &Vec<ContractEvent> {
        &self.subscribable_events
    }
}

/// state sync 对 consensus/observer 通知的回包。
#[derive(Debug)]
pub struct ConsensusNotificationResponse {
    result: Result<(), Error>,
    latest_synced_ledger_info: Option<LedgerInfoWithSignatures>,
}

impl ConsensusNotificationResponse {
    pub fn new(result: Result<(), Error>) -> Self {
        Self::new_with_ledger_info(result, None)
    }

    /// 构造带处理结果和可选最新同步 ledger info 的回包。
    pub fn new_with_ledger_info(
        result: Result<(), Error>,
        latest_synced_ledger_info: Option<LedgerInfoWithSignatures>,
    ) -> Self {
        Self {
            result,
            latest_synced_ledger_info,
        }
    }

    /// 返回处理结果副本。
    pub fn get_result(&self) -> Result<(), Error> {
        self.result.clone()
    }

    /// 返回最新同步 ledger info 副本。
    pub fn get_latest_synced_ledger_info(&self) -> Option<LedgerInfoWithSignatures> {
        self.latest_synced_ledger_info.clone()
    }
}

/// 请求 state sync 至少同步指定时长的通知。
#[derive(Debug)]
pub struct ConsensusSyncDurationNotification {
    duration: Duration,
    callback: oneshot::Sender<ConsensusNotificationResponse>,
}

impl ConsensusSyncDurationNotification {
    pub fn new(duration: Duration) -> (Self, oneshot::Receiver<ConsensusNotificationResponse>) {
        let (callback, callback_receiver) = oneshot::channel();
        let notification = ConsensusSyncDurationNotification { duration, callback };

        (notification, callback_receiver)
    }

    /// 返回请求的同步时长。
    pub fn get_duration(&self) -> Duration {
        self.duration
    }
}

/// 请求 state sync 同步到指定目标 ledger info 的通知。
#[derive(Debug)]
pub struct ConsensusSyncTargetNotification {
    target: LedgerInfoWithSignatures,
    callback: oneshot::Sender<ConsensusNotificationResponse>,
}

impl ConsensusSyncTargetNotification {
    pub fn new(
        target: LedgerInfoWithSignatures,
    ) -> (Self, oneshot::Receiver<ConsensusNotificationResponse>) {
        let (callback, callback_receiver) = oneshot::channel();
        let notification = ConsensusSyncTargetNotification { target, callback };

        (notification, callback_receiver)
    }

    /// 返回同步目标 ledger info 引用。
    pub fn get_target(&self) -> &LedgerInfoWithSignatures {
        &self.target
    }
}

#[cfg(test)]
mod tests {
    use crate::{ConsensusNotification, ConsensusNotificationSender, Error};
    use aptos_crypto::{ed25519::Ed25519PrivateKey, HashValue, PrivateKey, SigningKey, Uniform};
    use aptos_types::{
        account_address::AccountAddress,
        aggregate_signature::AggregateSignature,
        block_info::BlockInfo,
        chain_id::ChainId,
        contract_event::ContractEvent,
        event::EventKey,
        ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
        transaction::{RawTransaction, Script, SignedTransaction, Transaction, TransactionPayload},
    };
    use claims::{assert_err, assert_matches, assert_ok};
    use futures::{executor::block_on, FutureExt, StreamExt};
    use move_core_types::language_storage::TypeTag;
    use std::time::Duration;
    use tokio::runtime::Runtime;

    const CONSENSUS_NOTIFICATION_TIMEOUT: u64 = 1000;

    #[test]
    fn test_commit_state_sync_not_listening() {
        // Create a runtime and consensus notifier
        let runtime = create_runtime();
        let _enter = runtime.enter();
        let (consensus_notifier, mut consensus_listener) =
            crate::new_consensus_notifier_listener_pair(CONSENSUS_NOTIFICATION_TIMEOUT);

        // Send a commit notification and expect a timeout (no listener)
        let notify_result =
            block_on(consensus_notifier.notify_new_commit(vec![create_user_transaction()], vec![]));
        assert_matches!(notify_result, Err(Error::TimeoutWaitingForStateSync));

        // Drop the receiver and try again
        consensus_listener.notification_receiver.close();
        let notify_result =
            block_on(consensus_notifier.notify_new_commit(vec![create_user_transaction()], vec![]));
        assert_matches!(notify_result, Err(Error::NotificationError(_)));
    }

    #[test]
    fn test_commit_no_transactions() {
        // Create a runtime and consensus notifier
        let runtime = create_runtime();
        let _enter = runtime.enter();
        let (consensus_notifier, _consensus_listener) =
            crate::new_consensus_notifier_listener_pair(CONSENSUS_NOTIFICATION_TIMEOUT);

        // Send an empty commit notification
        let notify_result = block_on(consensus_notifier.notify_new_commit(vec![], vec![]));
        assert_ok!(notify_result);
    }

    #[test]
    fn test_consensus_notification_arrives() {
        // Create a runtime and consensus notifier
        let runtime = create_runtime();
        let _enter = runtime.enter();
        let (consensus_notifier, mut consensus_listener) =
            crate::new_consensus_notifier_listener_pair(CONSENSUS_NOTIFICATION_TIMEOUT);

        // Send a commit notification
        let transactions = vec![create_user_transaction()];
        let subscribable_events = vec![create_contract_event()];
        let _ = block_on(
            consensus_notifier.notify_new_commit(transactions.clone(), subscribable_events.clone()),
        );

        // Verify the notification arrives at the receiver
        match consensus_listener.select_next_some().now_or_never() {
            Some(consensus_notification) => match consensus_notification {
                ConsensusNotification::NotifyCommit(commit_notification) => {
                    assert_eq!(transactions, commit_notification.get_transactions().clone());
                    assert_eq!(
                        subscribable_events,
                        commit_notification.get_subscribable_events().clone()
                    );
                },
                result => panic!(
                    "Expected consensus commit notification but got: {:?}",
                    result
                ),
            },
            result => panic!("Expected consensus notification but got: {:?}", result),
        };

        // Send a sync target notification
        let notifier = consensus_notifier.clone();
        let _thread = std::thread::spawn(move || {
            let _result = block_on(notifier.sync_to_target(create_ledger_info()));
        });

        // Give the thread enough time to spawn and send the notification
        std::thread::sleep(Duration::from_millis(1000));

        // Verify the notification arrives at the receiver
        match consensus_listener.select_next_some().now_or_never() {
            Some(consensus_notification) => match consensus_notification {
                ConsensusNotification::SyncToTarget(sync_notification) => {
                    assert_eq!(create_ledger_info(), sync_notification.get_target().clone());
                },
                result => panic!(
                    "Expected consensus sync target notification but got: {:?}",
                    result
                ),
            },
            result => panic!("Expected consensus notification but got: {:?}", result),
        };

        // Send a sync duration notification
        let _thread = std::thread::spawn(move || {
            let _result = block_on(consensus_notifier.sync_for_duration(Duration::from_secs(10)));
        });

        // Give the thread enough time to spawn and send the notification
        std::thread::sleep(Duration::from_millis(1000));

        // Verify the notification arrives at the receiver
        match consensus_listener.select_next_some().now_or_never() {
            Some(consensus_notification) => match consensus_notification {
                ConsensusNotification::SyncForDuration(sync_notification) => {
                    assert_eq!(Duration::from_secs(10), sync_notification.duration);
                },
                result => panic!(
                    "Expected consensus sync duration notification but got: {:?}",
                    result
                ),
            },
            result => panic!("Expected consensus notification but got: {:?}", result),
        };
    }

    #[test]
    fn test_consensus_notification_responses() {
        // Create a runtime and consensus notifier
        let runtime = create_runtime();
        let _enter = runtime.enter();
        let (consensus_notifier, mut consensus_listener) =
            crate::new_consensus_notifier_listener_pair(CONSENSUS_NOTIFICATION_TIMEOUT);

        // Spawn a new thread to handle any messages on the receiver
        let _handler = std::thread::spawn(move || loop {
            match consensus_listener.select_next_some().now_or_never() {
                Some(ConsensusNotification::NotifyCommit(commit_notification)) => {
                    let _result = consensus_listener
                        .respond_to_commit_notification(commit_notification, Ok(()));
                },
                Some(ConsensusNotification::SyncToTarget(sync_notification)) => {
                    let _result = consensus_listener.respond_to_sync_target_notification(
                        sync_notification,
                        Err(Error::UnexpectedErrorEncountered(
                            "Oops! Sync to target failed!".into(),
                        )),
                    );
                },
                Some(ConsensusNotification::SyncForDuration(sync_notification)) => {
                    let _result = consensus_listener.respond_to_sync_duration_notification(
                        sync_notification,
                        Err(Error::UnexpectedErrorEncountered(
                            "Oops! Sync for duration failed!".into(),
                        )),
                        None,
                    );
                },
                _ => { /* Do nothing */ },
            }
        });

        // Send a commit notification and verify a successful response
        let notify_result =
            block_on(consensus_notifier.notify_new_commit(vec![create_user_transaction()], vec![]));
        assert_ok!(notify_result);

        // Send a sync target notification and verify an error response
        let notify_result = block_on(consensus_notifier.sync_to_target(create_ledger_info()));
        assert_err!(notify_result);

        // Send a sync duration notification and verify an error response
        let notify_result = block_on(consensus_notifier.sync_for_duration(Duration::from_secs(10)));
        assert_err!(notify_result);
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

    fn create_contract_event() -> ContractEvent {
        ContractEvent::new_v1(
            EventKey::new(0, AccountAddress::random()),
            0,
            TypeTag::Bool,
            b"some event bytes".to_vec(),
        )
        .unwrap()
    }

    fn create_ledger_info() -> LedgerInfoWithSignatures {
        LedgerInfoWithSignatures::new(
            LedgerInfo::new(BlockInfo::empty(), HashValue::zero()),
            AggregateSignature::empty(),
        )
    }

    fn create_runtime() -> Runtime {
        aptos_runtimes::spawn_named_runtime("test".into(), None)
    }
}
