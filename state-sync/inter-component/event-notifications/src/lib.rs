// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]
use anyhow::{anyhow, Result};
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_id_generator::{IdGenerator, U64IdGenerator};
use aptos_infallible::RwLock;
use aptos_storage_interface::{
    state_store::state_view::db_state_view::DbStateViewAtVersion, DbReader, DbReaderWriter,
};
use aptos_types::{
    contract_event::ContractEvent,
    event::EventKey,
    on_chain_config::{
        ConfigurationResource, OnChainConfig, OnChainConfigPayload, OnChainConfigProvider,
    },
    state_store::state_key::StateKey,
    transaction::Version,
};
use futures::{channel::mpsc::SendError, stream::FusedStream, Stream};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    iter::FromIterator,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use thiserror::Error;

#[cfg(test)]
mod tests;

// 每个事件订阅者的最大通知队列长度。使用 KLAST 时，消费者落后会丢弃旧消息，保留较新的
// 通知；剩余消息仍按 FIFO 交付。
const EVENT_NOTIFICATION_CHANNEL_SIZE: usize = 100;
const RECONFIG_NOTIFICATION_CHANNEL_SIZE: usize = 1; // 只保留最新 reconfig，避免组件处理过期 epoch。

#[derive(Clone, Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
pub enum Error {
    #[error("Cannot subscribe to zero event keys!")]
    CannotSubscribeToZeroEventKeys,
    #[error("Missing event subscription! Subscription ID: {0}")]
    MissingEventSubscription(u64),
    #[error("Unable to send event notification! Error: {0}")]
    UnableToSendEventNotification(String),
    #[error("Unexpected error encountered: {0}")]
    UnexpectedErrorEncountered(String),
}

impl From<SendError> for Error {
    fn from(error: SendError) -> Self {
        Error::UnableToSendEventNotification(error.to_string())
    }
}

/// state sync 通知事件订阅服务的接口。
///
/// state sync 在提交版本推进后调用该接口，事件订阅服务根据 EventKey、v2 tag 和
/// reconfiguration 事件把通知分发给各组件。通知失败只说明订阅端通道异常，不回滚已提交版本。
pub trait EventNotificationSender: Send {
    /// 通知指定版本产生的事件。
    fn notify_events(&mut self, version: Version, events: Vec<ContractEvent>) -> Result<(), Error>;

    /// 强制向 reconfiguration 订阅者发送指定版本的当前链上配置。
    ///
    /// 启动阶段可能没有实际处理到 new epoch event，但组件仍需要收到一次初始配置快照。
    fn notify_initial_configs(&mut self, version: Version) -> Result<(), Error>;
}

/// state sync 提供的链上事件订阅服务。
///
/// 该服务维护订阅索引和 listener channel。它不持久化事件，只在 state sync 提交版本后按
/// 当前订阅关系分发通知；订阅者消费太慢时，KLAST 队列会丢弃旧通知。
pub struct EventSubscriptionService {
    // 普通事件订阅索引。
    event_key_subscriptions: HashMap<EventKey, HashSet<SubscriptionId>>,
    event_v2_tag_subscriptions: HashMap<String, HashSet<SubscriptionId>>,
    subscription_id_to_event_subscription: HashMap<SubscriptionId, EventSubscription>,

    // reconfiguration 订阅索引。
    reconfig_subscriptions: HashMap<SubscriptionId, ReconfigSubscription>,

    // 读取指定版本链上配置所需的 DB 句柄。
    storage: Arc<RwLock<DbReaderWriter>>,

    // 本地订阅 ID 生成器，只在当前进程内唯一。
    subscription_id_generator: U64IdGenerator,
}

impl EventSubscriptionService {
    pub fn new(storage: Arc<RwLock<DbReaderWriter>>) -> Self {
        Self {
            event_key_subscriptions: HashMap::new(),
            event_v2_tag_subscriptions: HashMap::new(),
            subscription_id_to_event_subscription: HashMap::new(),
            reconfig_subscriptions: HashMap::new(),
            storage,
            subscription_id_generator: U64IdGenerator::new(),
        }
    }

    /// 创建普通事件订阅 listener。
    ///
    /// 订阅可以按 v1 `EventKey` 或 v2 type tag 匹配。listener 的 channel 是有界 KLAST；
    /// 如果订阅者消费太慢，旧通知会被丢弃，因此订阅者需要自行保证处理及时性。
    pub fn subscribe_to_events(
        &mut self,
        event_keys: Vec<EventKey>,
        event_v2_tags: Vec<String>,
    ) -> Result<EventNotificationListener, Error> {
        if event_keys.is_empty() && event_v2_tags.is_empty() {
            return Err(Error::CannotSubscribeToZeroEventKeys);
        }

        let (notification_sender, notification_receiver) =
            aptos_channel::new(QueueStyle::KLAST, EVENT_NOTIFICATION_CHANNEL_SIZE, None);

        // 创建订阅记录和独立通知通道。
        let subscription_id = self.get_new_subscription_id();
        let event_subscription = EventSubscription {
            notification_sender,
            event_buffer: vec![],
        };

        // subscription id 理论上由生成器保证唯一；若冲突说明本地状态已损坏。
        if let Some(old_subscription) = self
            .subscription_id_to_event_subscription
            .insert(subscription_id, event_subscription)
        {
            return Err(Error::UnexpectedErrorEncountered(format!(
                "Duplicate event subscription found! This should not occur! ID: {}, subscription: {:?}",
                subscription_id, old_subscription
            )));
        }

        // 建立 EventKey 到 subscription id 的反向索引。
        for event_key in event_keys {
            self.event_key_subscriptions
                .entry(event_key)
                .and_modify(|subscriptions| {
                    subscriptions.insert(subscription_id);
                })
                .or_insert_with(|| HashSet::from_iter([subscription_id].iter().cloned()));
        }

        // 建立 v2 tag 到 subscription id 的反向索引。
        for event_tag in event_v2_tags {
            self.event_v2_tag_subscriptions
                .entry(event_tag)
                .and_modify(|subscriptions| {
                    subscriptions.insert(subscription_id);
                })
                .or_insert_with(|| HashSet::from_iter([subscription_id].iter().cloned()));
        }

        Ok(EventNotificationListener {
            notification_receiver,
        })
    }

    /// 创建 reconfiguration 订阅 listener。
    ///
    /// 每当新 epoch 事件出现，订阅者会收到该版本的链上配置 payload。队列深度为 1，只保留
    /// 最新 reconfig，避免组件处理过期配置。
    pub fn subscribe_to_reconfigurations(
        &mut self,
    ) -> Result<ReconfigNotificationListener<DbBackedOnChainConfig>, Error> {
        let (notification_sender, notification_receiver) =
            aptos_channel::new(QueueStyle::KLAST, RECONFIG_NOTIFICATION_CHANNEL_SIZE, None);

        // 创建 reconfiguration 订阅记录。
        let subscription_id = self.get_new_subscription_id();
        let reconfig_subscription = ReconfigSubscription {
            notification_sender,
        };

        // subscription id 冲突表示本地生成器或 map 状态异常。
        if self
            .reconfig_subscriptions
            .insert(subscription_id, reconfig_subscription)
            .is_some()
        {
            return Err(Error::UnexpectedErrorEncountered(format!(
                "Duplicate reconfiguration subscription found! This should not occur! ID: {}",
                subscription_id,
            )));
        }

        Ok(ReconfigNotificationListener {
            notification_receiver,
        })
    }

    fn get_new_subscription_id(&mut self) -> u64 {
        self.subscription_id_generator.next()
    }

    /// 向所有匹配订阅者发送指定版本的新事件。
    ///
    /// 返回值表示本批事件中是否包含 new epoch 事件；调用方据此决定是否继续发送
    /// reconfiguration 通知。
    fn notify_event_subscribers(
        &mut self,
        version: Version,
        events: Vec<ContractEvent>,
    ) -> Result<bool, Error> {
        let mut reconfig_event_found = false;
        let mut event_subscription_ids_to_notify = HashSet::new();

        for event in events.iter() {
            // 处理当前 event 对应的全部订阅。
            let maybe_subscription_ids = match event {
                ContractEvent::V1(evt) => self.event_key_subscriptions.get(evt.key()),
                ContractEvent::V2(evt) => {
                    let tag = evt.type_tag().to_canonical_string();
                    self.event_v2_tag_subscriptions.get(&tag)
                },
            };
            if let Some(subscription_ids) = maybe_subscription_ids {
                // 先把事件加入订阅者的临时 buffer，等本版本所有事件扫描完后再一次性发送，
                // 保证同一版本的多个匹配事件出现在同一条通知中。
                for subscription_id in subscription_ids.iter() {
                    if let Some(event_subscription) = self
                        .subscription_id_to_event_subscription
                        .get_mut(subscription_id)
                    {
                        event_subscription.buffer_event(event.clone());
                        event_subscription_ids_to_notify.insert(*subscription_id);
                    } else {
                        return Err(Error::MissingEventSubscription(*subscription_id));
                    }
                }
            }

            // new epoch 事件会触发后续链上配置通知。
            if event.is_new_epoch_event() {
                reconfig_event_found = true;
            }
        }

        // 扫描完成后再通知订阅者，避免同一版本被拆成多条通知。
        for event_subscription_id in event_subscription_ids_to_notify {
            if let Some(event_subscription) = self
                .subscription_id_to_event_subscription
                .get_mut(&event_subscription_id)
            {
                event_subscription.notify_subscriber_of_events(version)?;
            } else {
                return Err(Error::MissingEventSubscription(event_subscription_id));
            }
        }

        Ok(reconfig_event_found)
    }

    /// 向所有 reconfiguration 订阅者发送指定版本的链上配置 payload。
    fn notify_reconfiguration_subscribers(&mut self, version: Version) -> Result<(), Error> {
        if self.reconfig_subscriptions.is_empty() {
            return Ok(()); // 没有 reconfiguration 订阅者。
        }

        let new_configs = self.read_on_chain_configs(version)?;
        for (_, reconfig_subscription) in self.reconfig_subscriptions.iter_mut() {
            reconfig_subscription.notify_subscriber_of_configs(version, new_configs.clone())?;
        }

        Ok(())
    }

    /// 读取指定版本的链上配置 payload。
    ///
    /// 不能假设所有配置资源都存在；payload 会按需逐项从 DB 读取。订阅者必须能处理某些
    /// on-chain config 在通知版本不存在的情况。
    fn read_on_chain_configs(
        &self,
        version: Version,
    ) -> Result<OnChainConfigPayload<DbBackedOnChainConfig>, Error> {
        let db_state_view = &self
            .storage
            .read()
            .reader
            .state_view_at_version(Some(version))
            .map_err(|error| {
                Error::UnexpectedErrorEncountered(format!(
                    "Failed to create account state view {:?}",
                    error
                ))
            })?;
        let epoch = ConfigurationResource::fetch_config(&db_state_view)
            .ok_or_else(|| {
                Error::UnexpectedErrorEncountered("Configuration resource does not exist!".into())
            })?
            .epoch();

        // payload 内部保留 DB reader 和 version，具体配置由订阅者按类型延迟读取。
        Ok(OnChainConfigPayload::new(
            epoch,
            DbBackedOnChainConfig::new(self.storage.read().reader.clone(), version),
        ))
    }
}

impl EventNotificationSender for EventSubscriptionService {
    fn notify_events(&mut self, version: Version, events: Vec<ContractEvent>) -> Result<(), Error> {
        if events.is_empty() {
            return Ok(()); // 没有事件需要分发。
        }

        // 先分发普通事件，并记录是否处理到 reconfiguration 事件。
        let reconfig_event_processed = self.notify_event_subscribers(version, events)?;

        // 只有出现 new epoch 事件时才发送新配置。
        if reconfig_event_processed {
            self.notify_reconfiguration_subscribers(version)
        } else {
            Ok(())
        }
    }

    fn notify_initial_configs(&mut self, version: Version) -> Result<(), Error> {
        self.notify_reconfiguration_subscribers(version)
    }
}

/// 当前进程内用于标识订阅的唯一 ID。
type SubscriptionId = u64;

/// 单个事件订阅。
///
/// `event_buffer` 临时收集同一版本内的所有匹配事件，`notification_sender` 是该订阅者的
/// 专属有界 channel。
#[derive(Debug)]
struct EventSubscription {
    pub event_buffer: Vec<ContractEvent>,
    pub notification_sender: aptos_channels::aptos_channel::Sender<(), EventNotification>,
}

impl EventSubscription {
    fn buffer_event(&mut self, event: ContractEvent) {
        self.event_buffer.push(event)
    }

    fn notify_subscriber_of_events(&mut self, version: Version) -> Result<(), Error> {
        let event_notification = EventNotification {
            subscribed_events: self.event_buffer.drain(..).collect(),
            version,
        };

        self.notification_sender
            .push((), event_notification)
            .map_err(|error| Error::UnexpectedErrorEncountered(format!("{:?}", error)))
    }
}

/// 单个 reconfiguration 订阅。
struct ReconfigSubscription {
    pub notification_sender:
        aptos_channels::aptos_channel::Sender<(), ReconfigNotification<DbBackedOnChainConfig>>,
}

impl ReconfigSubscription {
    fn notify_subscriber_of_configs(
        &mut self,
        version: Version,
        on_chain_configs: OnChainConfigPayload<DbBackedOnChainConfig>,
    ) -> Result<(), Error> {
        let reconfig_notification = ReconfigNotification {
            version,
            on_chain_configs,
        };

        self.notification_sender
            .push((), reconfig_notification)
            .map_err(|error| Error::UnexpectedErrorEncountered(format!("{:?}", error)))
    }
}

/// 基于 DB 的链上配置 provider。
///
/// provider 只保存 reader 和 version；每次 `get<T>()` 都从指定版本读取对应配置资源，
/// 因此通知创建时不需要预先加载所有配置。
#[derive(Clone)]
pub struct DbBackedOnChainConfig {
    pub reader: Arc<dyn DbReader>,
    pub version: Version,
}

impl DbBackedOnChainConfig {
    pub fn new(reader: Arc<dyn DbReader>, version: Version) -> Self {
        Self { reader, version }
    }
}

impl OnChainConfigProvider for DbBackedOnChainConfig {
    fn get<T: OnChainConfig>(&self) -> Result<T> {
        let bytes = self
            .reader
            .get_state_value_by_version(&StateKey::on_chain_config::<T>()?, self.version)?
            .ok_or_else(|| {
                anyhow!(
                    "no config {} found in aptos root account state",
                    T::CONFIG_ID
                )
            })?
            .bytes()
            .clone();

        T::deserialize_into_config(&bytes)
    }
}

impl fmt::Debug for DbBackedOnChainConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DbBackedOnChainConfig {{ version: {:?} }}", self.version)
    }
}

/// 普通事件通知。
#[derive(Debug)]
pub struct EventNotification {
    pub version: Version,
    pub subscribed_events: Vec<ContractEvent>,
}

/// reconfiguration 通知。
#[derive(Debug)]
pub struct ReconfigNotification<P: OnChainConfigProvider> {
    pub version: Version,
    pub on_chain_configs: OnChainConfigPayload<P>,
}

/// 链上事件订阅 listener。
pub type EventNotificationListener = NotificationListener<EventNotification>;

/// reconfiguration 订阅 listener。
pub type ReconfigNotificationListener<P> = NotificationListener<ReconfigNotification<P>>;

/// 订阅者侧消费通知的 listener。
///
/// listener 实现 `Stream`，上层组件通过 `poll_next` 消费事件；所有 sender 被 drop 后，
/// `FusedStream::is_terminated()` 会反映通道终止状态。
#[derive(Debug)]
pub struct NotificationListener<T> {
    pub notification_receiver: aptos_channels::aptos_channel::Receiver<(), T>,
}

impl<T> Stream for NotificationListener<T> {
    type Item = T;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // aptos channel receiver 负责 wake 和终止状态；listener 只是把 Stream 语义暴露给订阅者。
        Pin::new(&mut self.get_mut().notification_receiver).poll_next(cx)
    }
}

impl<T> FusedStream for NotificationListener<T> {
    fn is_terminated(&self) -> bool {
        self.notification_receiver.is_terminated()
    }
}
