// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_channels::{self, aptos_channel, message_queues::QueueStyle};
use async_trait::async_trait;
use futures::{stream::FusedStream, Stream};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};
use thiserror::Error;

// storage service 每次刷新都会读取 DB 最新版本，因此只保留一个待处理通知即可。若堆积多个
// 通知，第一条已经能刷新到最新 DB，后续通知通常会变成无状态变化的重复工作。
const STORAGE_SERVICE_NOTIFICATION_CHANNEL_SIZE: usize = 1;

#[derive(Clone, Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
pub enum Error {
    #[error("Commit notification failed: {0}")]
    CommitNotificationError(String),
}

/// state sync driver 通知 storage service 的接口。
///
/// 该通知用于提醒 storage service 刷新本地 summary、optimistic fetch 或 subscription
/// 进度；真实数据仍从 DB 读取，通知本身不携带交易内容。
#[async_trait]
pub trait StorageServiceNotificationSender: Send + Clone + Sync + 'static {
    /// 通知 storage service 最高已同步版本发生变化。
    async fn notify_new_commit(&self, highest_synced_version: u64) -> Result<(), Error>;
}

/// 创建 state sync driver 和 storage service 之间的通知端点对。
///
/// driver 持有 notifier，storage service 持有 listener。通道使用 LIFO 且深度为 1，保证
/// 旧刷新请求被新版本覆盖。
pub fn new_storage_service_notifier_listener_pair(
) -> (StorageServiceNotifier, StorageServiceNotificationListener) {
    // 使用专用通道隔离 storage service 刷新通知。
    let (notification_sender, notification_receiver) = aptos_channel::new(
        QueueStyle::LIFO,
        STORAGE_SERVICE_NOTIFICATION_CHANNEL_SIZE,
        None,
    );

    // notifier/listener 分别交给 state sync driver 和 storage service。
    let storage_service_notifier = StorageServiceNotifier::new(notification_sender);
    let storage_service_listener = StorageServiceNotificationListener::new(notification_receiver);

    (storage_service_notifier, storage_service_listener)
}

/// state sync driver 侧负责通知 storage service 的句柄。
#[derive(Clone, Debug)]
pub struct StorageServiceNotifier {
    notification_sender: aptos_channel::Sender<(), StorageServiceCommitNotification>,
}

impl StorageServiceNotifier {
    fn new(
        notification_sender: aptos_channel::Sender<(), StorageServiceCommitNotification>,
    ) -> Self {
        Self {
            notification_sender,
        }
    }
}

#[async_trait]
impl StorageServiceNotificationSender for StorageServiceNotifier {
    async fn notify_new_commit(&self, highest_synced_version: u64) -> Result<(), Error> {
        // commit notification 只携带最高同步版本，storage service 会自行从 DB 读取最新数据。
        let commit_notification = StorageServiceCommitNotification {
            highest_synced_version,
        };

        // 发送失败表示 storage service listener 已关闭。
        if let Err(error) = self
            .notification_sender
            .clone()
            .push((), commit_notification)
        {
            return Err(Error::CommitNotificationError(format!(
                "Failed to notify the storage service of committed transactions! Error: {:?}",
                error
            )));
        }

        Ok(())
    }
}

/// storage service 侧消费 state sync 通知的 listener。
///
/// listener 实现 `Stream`；当 notifier 全部 drop 后，底层 aptos channel 终止并通过
/// `FusedStream` 暴露关闭状态。
#[derive(Debug)]
pub struct StorageServiceNotificationListener {
    notification_receiver: aptos_channel::Receiver<(), StorageServiceCommitNotification>,
}

impl StorageServiceNotificationListener {
    fn new(
        notification_receiver: aptos_channel::Receiver<(), StorageServiceCommitNotification>,
    ) -> Self {
        StorageServiceNotificationListener {
            notification_receiver,
        }
    }
}

impl Stream for StorageServiceNotificationListener {
    type Item = StorageServiceCommitNotification;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // 底层 LIFO channel 负责 coalesce 刷新通知和注册 wake；listener 仅转发 poll 语义。
        Pin::new(&mut self.get_mut().notification_receiver).poll_next(cx)
    }
}

impl FusedStream for StorageServiceNotificationListener {
    fn is_terminated(&self) -> bool {
        self.notification_receiver.is_terminated()
    }
}

/// state sync driver 发送给 storage service 的提交进度通知。
#[derive(Debug)]
pub struct StorageServiceCommitNotification {
    pub highest_synced_version: u64, // 新的最高同步版本。
}

impl fmt::Display for StorageServiceCommitNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "StorageServiceCommitNotification [highest_synced_version: {}]",
            self.highest_synced_version,
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        new_storage_service_notifier_listener_pair, Error, StorageServiceNotificationSender,
    };
    use claims::assert_matches;
    use futures::StreamExt;

    #[tokio::test]
    async fn test_storage_service_notification() {
        // Create a storage service notifier and listener pair
        let (storage_service_notifier, mut storage_service_listener) =
            new_storage_service_notifier_listener_pair();

        // Notify the storage service of a new commit
        let highest_synced_version = 500;
        storage_service_notifier
            .notify_new_commit(highest_synced_version)
            .await
            .unwrap();

        // Verify the storage service received the notification
        let commit_notification = storage_service_listener.next().await.unwrap();
        assert_eq!(
            commit_notification.highest_synced_version,
            highest_synced_version
        );

        // Drop the receiver, send a notification and verify an error is returned
        drop(storage_service_listener);
        let error = storage_service_notifier
            .notify_new_commit(highest_synced_version)
            .await
            .unwrap_err();
        assert_matches!(error, Error::CommitNotificationError(_));
    }
}
