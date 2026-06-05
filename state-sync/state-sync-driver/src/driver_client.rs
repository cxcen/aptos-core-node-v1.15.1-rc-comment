// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::error::Error;
use futures::{
    channel::{mpsc, oneshot},
    future::Future,
    stream::FusedStream,
    SinkExt, Stream,
};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

/// 可发送给 state sync driver 的客户端通知。
pub enum DriverNotification {
    NotifyOnceBootstrapped(oneshot::Sender<Result<(), Error>>),
}

/// 向 state sync driver 发送通知的轻量 client。
///
/// client 只持有 mpsc sender clone；driver 端关闭后，发送会失败并通过返回的 future 暴露。
pub struct DriverClient {
    notification_sender: mpsc::UnboundedSender<DriverNotification>,
}

impl DriverClient {
    pub fn new(notification_sender: mpsc::UnboundedSender<DriverNotification>) -> Self {
        Self {
            notification_sender,
        }
    }

    /// 返回一个 future，在 driver 成功完成 bootstrap 后通知调用方。
    ///
    /// 每次调用都会创建独立 oneshot callback；如果 driver 已关闭或 callback sender 被丢弃，
    /// future 返回对应错误。
    pub fn notify_once_bootstrapped(&self) -> impl Future<Output = Result<(), Error>> + use<> {
        let mut notification_sender = self.notification_sender.clone();
        let (callback_sender, callback_receiver) = oneshot::channel();

        async move {
            notification_sender
                .send(DriverNotification::NotifyOnceBootstrapped(callback_sender))
                .await?;
            callback_receiver.await?
        }
    }
}

/// driver 侧消费客户端通知的 listener。
///
/// listener 实现 `Stream`，driver 主循环通过 `poll_next` 获取通知；所有 client drop 后，
/// `FusedStream` 会暴露通道终止状态。
pub struct ClientNotificationListener {
    // 来自客户端的通知接收端。
    client_notifications: mpsc::UnboundedReceiver<DriverNotification>,
}

impl ClientNotificationListener {
    pub fn new(client_notifications: mpsc::UnboundedReceiver<DriverNotification>) -> Self {
        Self {
            client_notifications,
        }
    }
}

impl Stream for ClientNotificationListener {
    type Item = DriverNotification;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // listener 不含自引用字段，可以安全地把 pin 委托给底层 mpsc receiver。wake、关闭和
        // `None` 语义均由 receiver 维护。
        Pin::new(&mut self.get_mut().client_notifications).poll_next(cx)
    }
}

impl FusedStream for ClientNotificationListener {
    fn is_terminated(&self) -> bool {
        self.client_notifications.is_terminated()
    }
}
