// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    data_notification,
    data_notification::{
        DataClientRequest, DataNotification, DataPayload, EpochEndingLedgerInfosRequest,
        NewTransactionOutputsWithProofRequest, NewTransactionsOrOutputsWithProofRequest,
        NewTransactionsWithProofRequest, NotificationId, NumberOfStatesRequest,
        StateValuesWithProofRequest, SubscribeTransactionOutputsWithProofRequest,
        SubscribeTransactionsOrOutputsWithProofRequest, SubscribeTransactionsWithProofRequest,
        TransactionOutputsWithProofRequest, TransactionsOrOutputsWithProofRequest,
        TransactionsWithProofRequest,
    },
    dynamic_prefetching::DynamicPrefetchingState,
    error::Error,
    logging::{LogEntry, LogEvent, LogSchema},
    metrics,
    metrics::{increment_counter, increment_counter_multiple_labels, start_timer},
    stream_engine::{DataStreamEngine, StreamEngine},
    streaming_client::{NotificationFeedback, StreamRequest},
    streaming_service::StreamUpdateNotification,
};
use aptos_channels::aptos_channel;
use aptos_config::config::{AptosDataClientConfig, DataStreamingServiceConfig};
use aptos_data_client::{
    global_summary::{AdvertisedData, GlobalDataSummary},
    interface::{
        AptosDataClientInterface, Response, ResponseContext, ResponseError, ResponsePayload,
        SubscriptionRequestMetadata,
    },
};
use aptos_id_generator::{IdGenerator, U64IdGenerator};
use aptos_infallible::Mutex;
use aptos_logger::prelude::*;
use aptos_time_service::{TimeService, TimeServiceTrait};
use futures::{channel::mpsc, stream::FusedStream, SinkExt, Stream};
use std::{
    cmp::min,
    collections::{BTreeMap, VecDeque},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::task::JoinHandle;

// 发送 data request 日志的采样间隔，避免高吞吐 stream 在每个 progress tick 都输出日志。
const SENT_REQUESTS_LOG_FREQ_SECS: u64 = 1;

/// 标识单个 data stream 的唯一 id。
///
/// id 由 streaming service 分配，用于日志、终止请求和 stream update notification 的路由。
pub type DataStreamId = u64;

/// 指向线程安全 `PendingClientResponse` 的共享句柄。
///
/// 请求任务在 Tokio task 中写入响应，stream progress loop 在 service task 中读取响应。
/// `Arc` 负责跨 task 共享所有权，`Mutex` 保护 `client_response` 的一次性写入和取出。
pub type PendingClientResponse = Arc<Mutex<Box<data_notification::PendingClientResponse>>>;

/// 单个客户端 stream 的运行时状态机。
///
/// `DataStream` 持有原始 stream request 派生出的 `StreamEngine`、已经发送给 Aptos data client 的请求队列、
/// 以及向客户端 listener 发送 notification 的 channel。它负责把网络响应按 FIFO 顺序转换为
/// `DataNotification`，即使外层允许多个请求并发，交付给 listener 的 transaction/version/state index
/// 也必须单调递增。
///
/// 生命周期上，stream 被 streaming service map 持有；客户端 drop listener 或 service 显式终止时，
/// `Drop` 会 abort 仍在运行的请求 task，避免后台继续持有 data client 和 pending response。
#[derive(Debug)]
pub struct DataStream<T> {
    /// data client 配置。
    ///
    /// 主要用于请求 timeout、重试 timeout 上限，以及 optimistic/subscription 专用等待时间。
    data_client_config: AptosDataClientConfig,

    /// streaming service 配置。
    ///
    /// 控制 pending queue 大小、notification channel 背压、最大重试次数和 notification id 映射保留数量。
    streaming_service_config: DataStreamingServiceConfig,

    /// 当前 data stream 的唯一 id。
    ///
    /// id 会写入日志和 update notification，service 也用它处理终止请求。
    data_stream_id: DataStreamId,

    /// 用于从 Aptos 网络拉取数据的 data client。
    ///
    /// 每个请求 task 会 clone 一份 client，因此 `T` 需要满足 `Clone + Send + 'static`。
    aptos_data_client: T,

    /// 当前 stream 的具体 engine。
    ///
    /// engine 维护请求游标和交付游标；`DataStream` 只负责发送请求、收集响应和处理 channel 背压。
    stream_engine: StreamEngine,

    /// 唤醒 streaming service 的通知发送端。
    ///
    /// 请求 task 写入响应后会通过该 channel 发出轻量通知，促使 service 立即 progress check，
    /// 而不用等待下一次定时 tick。
    stream_update_notifier: aptos_channel::Sender<(), StreamUpdateNotification>,

    /// 已发送 data client 请求及其 pending response 的 FIFO 队列。
    ///
    /// `None` 表示尚未初始化；初始化后队头响应就绪才会被处理。即使后续请求先完成，也必须等队头推进，
    /// 以保证 listener 收到的 notification 顺序和 stream engine 游标一致。
    sent_data_requests: Option<VecDeque<PendingClientResponse>>,

    /// 当前 stream 创建的所有请求 task 句柄。
    ///
    /// stream 终止、清空队列或 drop 时会 abort 这些 task，避免旧请求在状态机重置后写回响应。
    spawned_tasks: Vec<JoinHandle<()>>,

    /// notification id 到 response context 的映射。
    ///
    /// 客户端 feedback 只携带 notification id，stream 通过该映射找到原始 data client response context，
    /// 再把坏响应反馈给对应 peer 的质量统计回调。
    notifications_to_responses: BTreeMap<NotificationId, ResponseContext>,

    /// 向客户端 listener 发送 data notification 的 channel。
    ///
    /// 如果 receiver 被 drop，send 会失败并把 `send_failure` 置 true，service 后续会终止该 stream。
    notification_sender: mpsc::Sender<DataNotification>,

    /// notification id 生成器。
    ///
    /// 与 service 共享，保证不同 stream 的 notification id 不冲突。
    notification_id_generator: Arc<U64IdGenerator>,

    /// 已发送 end-of-stream notification 的 id。
    ///
    /// 设置后可识别客户端对 end-of-stream 的反馈，避免把它当成普通 data payload feedback。
    stream_end_notification_id: Option<NotificationId>,

    /// 队头请求的连续失败次数。
    ///
    /// FIFO 队头无法成功时，后续响应即使完成也不能交付。达到最大重试次数后，stream 会发送 end-of-stream
    /// 并停止继续请求，避免无限阻塞。
    request_failure_count: u64,

    /// 向 listener 发送 notification 是否已经失败。
    ///
    /// 失败通常表示客户端 drop 了 `DataStreamListener`。此时 stream 已无法交付数据，后续 progress check
    /// 会停止发送并让 service 清理它。
    send_failure: bool,

    /// 当前 subscription stream 的滞后状态。
    ///
    /// 只有 subscription 响应落后 advertised 最高版本时才设置，用于判断是否需要放弃当前订阅流。
    subscription_stream_lag: Option<SubscriptionStreamLag>,

    /// 时间源。
    ///
    /// 生产环境使用真实时间，测试可注入 mock time，用于 timeout、滞后恢复窗口和动态预取计算。
    time_service: TimeService,

    /// 动态预取状态。
    ///
    /// 根据近期成功/失败响应调整最大并发请求数，避免固定窗口在不同网络条件下过小或过大。
    dynamic_prefetching_state: DynamicPrefetchingState,
}

impl<T: AptosDataClientInterface + Send + Clone + 'static> DataStream<T> {
    pub fn new(
        data_client_config: AptosDataClientConfig,
        data_stream_config: DataStreamingServiceConfig,
        data_stream_id: DataStreamId,
        stream_request: &StreamRequest,
        stream_update_notifier: aptos_channel::Sender<(), StreamUpdateNotification>,
        aptos_data_client: T,
        notification_id_generator: Arc<U64IdGenerator>,
        advertised_data: &AdvertisedData,
        time_service: TimeService,
    ) -> Result<(Self, DataStreamListener), Error> {
        // 创建 notification channel；sender 留在 stream 内，receiver 交给客户端作为 listener。
        let (notification_sender, notification_receiver) =
            mpsc::channel(data_stream_config.max_data_stream_channel_sizes as usize);
        let data_stream_listener = DataStreamListener::new(data_stream_id, notification_receiver);

        // 根据 stream request 选择具体 engine，并用 advertised data 做创建期边界检查。
        let stream_engine = StreamEngine::new(data_stream_config, stream_request, advertised_data)?;

        // 动态预取状态与 stream 绑定，使用相同时间源便于测试。
        let dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_stream_config, time_service.clone());

        // 新 stream 尚未发送任何请求，`sent_data_requests` 会在初始化阶段置为队列。
        let data_stream = Self {
            data_client_config,
            streaming_service_config: data_stream_config,
            data_stream_id,
            aptos_data_client,
            stream_engine,
            stream_update_notifier,
            sent_data_requests: None,
            spawned_tasks: vec![],
            notifications_to_responses: BTreeMap::new(),
            notification_sender,
            notification_id_generator,
            stream_end_notification_id: None,
            request_failure_count: 0,
            send_failure: false,
            subscription_stream_lag: None,
            time_service,
            dynamic_prefetching_state,
        };

        Ok((data_stream, data_stream_listener))
    }

    /// 清空已发送请求队列并 abort 所有关联请求 task。
    ///
    /// 该操作用于 new-data 请求错误或 stream 终止场景。清空队列会丢弃所有 pending response 句柄；
    /// abort task 则防止旧响应在状态机已经重置后继续写入。
    pub fn clear_sent_data_requests_queue(&mut self) {
        // 丢弃队列中等待处理的请求/响应状态。
        if let Some(sent_data_requests) = self.sent_data_requests.as_mut() {
            sent_data_requests.clear();
        }

        // 终止仍在等待网络响应的 task。
        self.abort_spawned_tasks();
    }

    /// 判断首批 data client 请求是否已经初始化发送。
    ///
    /// `None` 和空队列语义不同：`None` 表示尚未初始化，空队列表示初始化后暂时没有在途请求。
    pub fn data_requests_initialized(&self) -> bool {
        self.sent_data_requests.is_some()
    }

    /// 清除 subscription stream lag 状态。
    ///
    /// 当最新 subscription 响应已经追上 advertised 最高版本时调用，同时把外部指标归零。
    fn reset_subscription_stream_lag(&mut self) {
        // 指标归零表示当前没有观测到订阅滞后。
        metrics::set_subscription_stream_lag(0);

        // 丢弃本地滞后窗口，下一次滞后会重新记录起始时间。
        self.subscription_stream_lag = None;
    }

    /// 设置 subscription stream lag 状态。
    ///
    /// 调用方会在发现响应落后广告数据时更新该值，用于后续判断是否超过恢复窗口。
    fn set_subscription_stream_lag(&mut self, subscription_stream_lag: SubscriptionStreamLag) {
        // 将当前版本差暴露给指标，便于观察订阅流是否长期落后。
        metrics::set_subscription_stream_lag(subscription_stream_lag.version_lag);

        // 保存滞后窗口状态，后续检查会比较是否继续恶化。
        self.subscription_stream_lag = Some(subscription_stream_lag)
    }

    /// 初始化 data client 请求队列并发送首批请求。
    ///
    /// 必须在首次 progress check 时调用一次。初始化后即使 engine 当前没有可请求数据，也会保留空队列，
    /// 后续 progress check 可以继续尝试补发。
    pub fn initialize_data_requests(
        &mut self,
        global_data_summary: GlobalDataSummary,
    ) -> Result<(), Error> {
        // 初始化 FIFO 队列，表示 stream 已进入请求处理阶段。
        self.sent_data_requests = Some(VecDeque::new());

        // 根据 engine 状态创建并发送首批请求。
        self.create_and_send_client_requests(&global_data_summary)
    }

    /// 判断给定 `notification_id` 是否由本 stream 发出。
    ///
    /// 普通 data notification 通过 `notifications_to_responses` 查找；end-of-stream notification
    /// 单独记录，因为它没有对应的 data client response context。
    pub fn sent_notification(&self, notification_id: &NotificationId) -> bool {
        if let Some(stream_end_notification_id) = self.stream_end_notification_id {
            if stream_end_notification_id == *notification_id {
                return true;
            }
        }

        self.notifications_to_responses
            .contains_key(notification_id)
    }

    /// 根据客户端 feedback 通知 Aptos data client 某个响应存在问题。
    ///
    /// feedback 必须引用本 stream 已发送的 notification。普通 payload feedback 会映射回原响应的
    /// `ResponseContext`，并通过 callback 影响对应 peer 的质量统计；end-of-stream 只接受
    /// `NotificationFeedback::EndOfStream`。
    pub fn handle_notification_feedback(
        &self,
        notification_id: &NotificationId,
        notification_feedback: &NotificationFeedback,
    ) -> Result<(), Error> {
        if self.stream_end_notification_id == Some(*notification_id) {
            return if matches!(notification_feedback, NotificationFeedback::EndOfStream) {
                Ok(())
            } else {
                Err(Error::UnexpectedErrorEncountered(format!(
                    "Invalid feedback given for stream end: {:?}",
                    notification_feedback
                )))
            };
        }

        let response_context = self
            .notifications_to_responses
            .get(notification_id)
            .ok_or_else(|| {
                Error::UnexpectedErrorEncountered(format!(
                    "Response context missing for notification ID: {:?}",
                    notification_id
                ))
            })?;
        let response_error = extract_response_error(notification_feedback)?;
        self.notify_bad_response(response_context, response_error);

        Ok(())
    }

    /// 创建并发送一批 data client 请求。
    ///
    /// 该函数先计算当前 pending 队列和已完成响应数量，再让 stream engine 只填充可用并发窗口。
    /// 请求创建后会立即 spawn task 并把 pending response 按顺序压入 FIFO 队列。
    fn create_and_send_client_requests(
        &mut self,
        global_data_summary: &GlobalDataSummary,
    ) -> Result<(), Error> {
        // 计算尚未完成的 in-flight 请求数；已成功返回但仍排队的响应不占用网络并发窗口。
        let num_pending_requests = self.get_num_pending_data_requests()?;
        let num_complete_pending_requests = self.get_num_complete_pending_requests()?;
        let num_in_flight_requests =
            num_pending_requests.saturating_sub(num_complete_pending_requests);

        // pending 队列仍受硬上限约束，避免响应堆积导致内存持续增长。
        let max_pending_requests = self.streaming_service_config.max_pending_requests;
        let max_num_requests_to_send = max_pending_requests.saturating_sub(num_pending_requests);

        // 只有队列还有容量时才创建新请求。
        if max_num_requests_to_send > 0 {
            // 动态预取状态决定当前 stream 实际允许的并发上限。
            let max_in_flight_requests = self
                .dynamic_prefetching_state
                .get_max_concurrent_requests(&self.stream_engine);

            // engine 会基于自身游标推进“已请求”边界。
            let client_requests = self.stream_engine.create_data_client_requests(
                max_num_requests_to_send,
                max_in_flight_requests,
                num_in_flight_requests,
                global_data_summary,
                self.notification_id_generator.clone(),
            )?;

            // 请求按创建顺序进入 FIFO 队列，后续即使乱序完成也按队头处理。
            for client_request in &client_requests {
                // spawn 后台 task 拉取网络响应。
                let pending_client_response =
                    self.send_client_request(false, client_request.clone());

                // 将 pending response 追加到队尾，保持交付顺序。
                self.get_sent_data_requests()?
                    .push_back(pending_client_response);
            }

            // 请求发送日志按时间采样，避免高频 progress check 产生过多日志。
            sample!(
                SampleRate::Duration(Duration::from_secs(SENT_REQUESTS_LOG_FREQ_SECS)),
                debug!(
                    (LogSchema::new(LogEntry::SendDataRequests)
                        .stream_id(self.data_stream_id)
                        .event(LogEvent::Success)
                        .message(&format!(
                            "Sent {:?} data requests to the network",
                            client_requests.len()
                        )))
                )
            );
        }

        // 更新队列状态指标：complete 表示已收到成功响应但尚未交付，pending 表示队列总长度。
        metrics::set_complete_pending_data_responses(num_complete_pending_requests);
        metrics::set_pending_data_responses(self.get_num_pending_data_requests()?);

        Ok(())
    }

    /// 发送单个 data client request，并返回共享的 pending response。
    ///
    /// 函数会创建 `Arc<Mutex<PendingClientResponse>>` 交给后台 task 写入结果，调用方把同一句柄放入
    /// FIFO 队列。`request_retry` 为 true 时使用指数退避拉长 timeout，但仍受配置的最大 timeout 限制。
    fn send_client_request(
        &mut self,
        request_retry: bool,
        data_client_request: DataClientRequest,
    ) -> PendingClientResponse {
        // pending response 初始只保存请求本身；后台 task 完成后填入 `client_response`。
        let pending_client_response = Arc::new(Mutex::new(Box::new(
            data_notification::PendingClientResponse::new(data_client_request.clone()),
        )));

        // 根据请求类型和失败次数选择 timeout：等待新数据请求有专用超时，普通重试使用指数退避。
        let request_timeout_ms = if data_client_request.is_optimistic_fetch_request() {
            self.data_client_config.optimistic_fetch_timeout_ms
        } else if data_client_request.is_subscription_request() {
            self.data_client_config.subscription_response_timeout_ms
        } else if !request_retry {
            self.data_client_config.response_timeout_ms
        } else {
            let response_timeout_ms = self.data_client_config.response_timeout_ms;
            let max_response_timeout_ms = self.data_client_config.max_response_timeout_ms;

            // 按连续失败次数指数增加 timeout，并用最大 timeout 截断。
            let request_timeout_ms = min(
                max_response_timeout_ms,
                response_timeout_ms * (u32::pow(2, self.request_failure_count as u32) as u64),
            );

            // 记录重试 timeout，便于观察队头阻塞是否正在恶化。
            increment_counter_multiple_labels(
                &metrics::RETRIED_DATA_REQUESTS,
                data_client_request.get_label(),
                &request_timeout_ms.to_string(),
            );
            info!(
                (LogSchema::new(LogEntry::RetryDataRequest)
                    .stream_id(self.data_stream_id)
                    .message(&format!(
                        "Retrying data request type: {:?}, with new timeout: {:?} (ms)",
                        data_client_request.get_label(),
                        request_timeout_ms.to_string()
                    )))
            );

            request_timeout_ms
        };

        // 后台 task 拥有 data client clone 和 pending response clone，完成后通过 notifier 唤醒 service。
        let join_handle = spawn_request_task(
            self.data_stream_id,
            data_client_request,
            self.aptos_data_client.clone(),
            pending_client_response.clone(),
            request_timeout_ms,
            self.stream_update_notifier.clone(),
        );
        self.spawned_tasks.push(join_handle);

        pending_client_response
    }

    // TODO(joshlind): 该函数向 listener 发送 notification 时不应阻塞。若未来同时运行多个 stream，
    // 单个 receiver 背压可能阻塞 service 处理其它 stream。当前 driver 实际只使用一个 stream，
    // 所以风险可接受；一旦泛化为多 stream，需要把发送路径改成不会拖住全局 progress loop。
    async fn send_data_notification(
        &mut self,
        data_notification: DataNotification,
    ) -> Result<(), Error> {
        if let Err(error) = self.notification_sender.send(data_notification).await {
            let error = Error::UnexpectedErrorEncountered(error.to_string());
            warn!(
                (LogSchema::new(LogEntry::StreamNotification)
                    .stream_id(self.data_stream_id)
                    .event(LogEvent::Error)
                    .error(&error)
                    .message("Failed to send data notification to listener!"))
            );
            self.send_failure = true;
            Err(error)
        } else {
            Ok(())
        }
    }

    /// 返回是否已经发生 listener 发送失败。
    ///
    /// 一旦为 true，stream 不再尝试发送数据；service 会在 progress check 中终止并移除该 stream。
    pub fn send_failure(&self) -> bool {
        self.send_failure
    }

    async fn send_end_of_stream_notification(&mut self) -> Result<(), Error> {
        // end-of-stream 使用普通 notification id，便于客户端反馈终止已收到。
        let notification_id = self.notification_id_generator.next();
        let data_notification = DataNotification::new(notification_id, DataPayload::EndOfStream);

        // 发送前记录 id；如果发送失败，`send_data_notification()` 会设置 `send_failure`。
        info!(
            (LogSchema::new(LogEntry::EndOfStreamNotification)
                .stream_id(self.data_stream_id)
                .event(LogEvent::Pending)
                .message("Sent the end of stream notification"))
        );
        self.stream_end_notification_id = Some(notification_id);
        self.send_data_notification(data_notification).await
    }

    /// 处理已经收到的 data client responses。
    ///
    /// 请求 task 可能乱序完成，但这里必须按 `sent_data_requests` FIFO 队头处理：如果队头失败、缺数据、
    /// 或 subscription 需要重建，后续响应都不能越过它交付给 listener。
    pub async fn process_data_responses(
        &mut self,
        global_data_summary: GlobalDataSummary,
    ) -> Result<(), Error> {
        if self.stream_engine.is_stream_complete()
            || self.request_failure_count >= self.streaming_service_config.max_request_retry
            || self.send_failure
        {
            if !self.send_failure && self.stream_end_notification_id.is_none() {
                self.send_end_of_stream_notification().await?;
            }
            // stream 已完成、超过重试上限或 listener 已关闭，本轮无需继续推进。
            return Ok(());
        }

        // 持续消费队头已完成响应；遇到队头阻塞或队列为空即停止。
        while let Some(pending_response) = self.pop_pending_response_queue()? {
            // 取出响应所有权，避免同一 pending response 被重复处理。
            let maybe_client_response = pending_response.lock().client_response.take();
            let client_response = maybe_client_response.ok_or_else(|| {
                Error::UnexpectedErrorEncountered("The client response should be ready!".into())
            })?;
            let client_request = &pending_response.lock().client_request.clone();

            // 根据 data client 结果处理成功响应或错误。
            match client_response {
                Ok(client_response) => {
                    // 先检查响应 payload 类型是否和请求匹配，再交给 engine 做范围校验。
                    if sanity_check_client_response_type(client_request, &client_response) {
                        // 如果 peer 返回了截断 chunk，先补请求缺失尾部，保持原请求范围完整。
                        let mut head_of_line_blocked = false;
                        match self.request_missing_data(client_request, &client_response.payload) {
                            Ok(missing_data_requested) => {
                                if missing_data_requested {
                                    // 缺失请求被插入队头，必须等待它完成后才能处理后续响应。
                                    head_of_line_blocked = true;
                                }
                            },
                            Err(error) => {
                                warn!(LogSchema::new(LogEntry::ReceivedDataResponse)
                                    .stream_id(self.data_stream_id)
                                    .event(LogEvent::Error)
                                    .error(&error)
                                    .message("Failed to determine if missing data was requested!"));
                            },
                        }

                        // subscription 响应如果持续落后 advertised 数据，需要通知 engine 重建等待新数据路径。
                        if client_request.is_subscription_request() {
                            if let Err(error) = self.check_subscription_stream_lag(
                                &global_data_summary,
                                &client_response.payload,
                            ) {
                                self.notify_new_data_request_error(client_request, error)?;
                                // 已清空请求队列并重置 engine 等待新数据状态，本轮停止处理旧响应。
                                head_of_line_blocked = true;
                            }
                        }

                        // 响应通过基本校验后，交给 engine 转换为 notification 并发送给 listener。
                        self.send_data_notification_to_client(client_request, client_response)
                            .await?;

                        // 固定范围请求成功说明当前并发可承受，动态预取窗口可以上调。
                        // 等待新数据请求不参与预取调整，因为此时 stream 已经追到链头附近。
                        if !client_request.is_new_data_request() {
                            self.dynamic_prefetching_state
                                .increase_max_concurrent_requests();
                        }

                        // 队头被补请求或重建订阅阻塞时，后续响应不能越过它。
                        if head_of_line_blocked {
                            break;
                        }
                    } else {
                        // payload 类型和请求不匹配，反馈坏响应并重试队头请求。
                        self.handle_sanity_check_failure(client_request, &client_response.context)?;
                        // 当前队头请求失败，后续响应必须等待它重试完成。
                        break;
                    }
                },
                Err(error) => {
                    // 等待新数据请求和固定范围请求采用不同恢复方式。
                    if client_request.is_new_data_request() {
                        // 新数据请求失败会使 optimistic/subscription 状态失效，需要通知 engine 并清队列。
                        self.notify_new_data_request_error(client_request, error)?;
                    } else {
                        // 固定范围请求失败说明当前并发可能过高，先降低动态预取上限。
                        self.dynamic_prefetching_state
                            .decrease_max_concurrent_requests();

                        // 重试队头请求，并保持 FIFO 阻塞。
                        self.handle_data_client_error(client_request, &error)?;
                    }
                    // 队头请求失败或状态重置后，本轮停止处理。
                    break;
                },
            }
        }

        // 消费完成后再补充请求，尽量填满当前并发窗口。
        self.create_and_send_client_requests(&global_data_summary)
    }

    /// 检查 subscription stream 是否相对 advertised 数据落后过多。
    ///
    /// subscription 响应可能短暂落后最高广告版本；只有在滞后持续超过配置窗口且继续恶化时，
    /// 才认为当前订阅不可恢复，并返回错误让 engine 放弃该订阅流。
    fn check_subscription_stream_lag(
        &mut self,
        global_data_summary: &GlobalDataSummary,
        response_payload: &ResponsePayload,
    ) -> Result<(), aptos_data_client::error::Error> {
        // 从 subscription 响应中计算本次返回的最高版本。
        let highest_response_version = match response_payload {
            ResponsePayload::NewTransactionsWithProof((transactions_with_proof, _)) => {
                if let Some(first_version) = transactions_with_proof.get_first_transaction_version()
                {
                    let num_transactions = transactions_with_proof.get_num_transactions();
                    first_version
                        .saturating_add(num_transactions as u64)
                        .saturating_sub(1) // first_version + num_txns - 1
                } else {
                    return Err(aptos_data_client::error::Error::UnexpectedErrorEncountered(
                        "The first transaction version is missing from the stream response!".into(),
                    ));
                }
            },
            ResponsePayload::NewTransactionOutputsWithProof((outputs_with_proof, _)) => {
                if let Some(first_version) = outputs_with_proof.get_first_output_version() {
                    let num_outputs = outputs_with_proof.get_num_outputs();
                    first_version
                        .saturating_add(num_outputs as u64)
                        .saturating_sub(1) // first_version + num_outputs - 1
                } else {
                    return Err(aptos_data_client::error::Error::UnexpectedErrorEncountered(
                        "The first output version is missing from the stream response!".into(),
                    ));
                }
            },
            _ => {
                // 非 subscription 新数据响应不参与滞后判断。
                return Ok(());
            },
        };

        // advertised 最高 synced ledger info 代表当前网络认为可同步到的最高版本。
        let highest_advertised_version = global_data_summary
            .advertised_data
            .highest_synced_ledger_info()
            .map(|ledger_info| ledger_info.ledger_info().version())
            .ok_or_else(|| {
                aptos_data_client::error::Error::UnexpectedErrorEncountered(
                    "The highest synced ledger info is missing from the global data summary!"
                        .into(),
                )
            })?;

        // 响应已经追上广告版本时，清除之前的滞后窗口。
        if highest_response_version >= highest_advertised_version {
            self.reset_subscription_stream_lag();
            return Ok(());
        }

        // 响应仍落后广告版本，继续检查是否已经超过可恢复窗口。
        let current_stream_lag =
            highest_advertised_version.saturating_sub(highest_response_version);
        if let Some(mut subscription_stream_lag) = self.subscription_stream_lag.take() {
            // 已经处于滞后窗口内；若滞后继续扩大且持续时间足够长，则判定订阅失效。
            if subscription_stream_lag
                .is_beyond_recovery(self.streaming_service_config, current_stream_lag)
            {
                return Err(
                    aptos_data_client::error::Error::SubscriptionStreamIsLagging(format!(
                        "The subscription stream is beyond recovery! Current lag: {:?}, last lag: {:?},",
                        current_stream_lag, subscription_stream_lag.version_lag
                    )),
                );
            }

            // 仍可恢复，保存更新后的滞后状态。
            self.set_subscription_stream_lag(subscription_stream_lag);
        } else {
            // 第一次观察到滞后，记录起始时间和当前版本差。
            let subscription_stream_lag =
                SubscriptionStreamLag::new(current_stream_lag, self.time_service.clone());
            self.set_subscription_stream_lag(subscription_stream_lag);
        }

        Ok(())
    }

    /// 通知 stream engine：等待新数据请求遇到错误。
    ///
    /// optimistic fetch 或 subscription 错误会使当前等待新数据状态失效。处理后清空已发送请求队列，
    /// 让下一轮 progress check 从 engine 的恢复状态重新创建请求。
    fn notify_new_data_request_error(
        &mut self,
        client_request: &DataClientRequest,
        error: aptos_data_client::error::Error,
    ) -> Result<(), Error> {
        // 先让 engine 重置自身状态，再清理所有旧请求 task 和 pending response。
        self.stream_engine
            .notify_new_data_request_error(client_request, error)?;
        self.clear_sent_data_requests_queue();

        Ok(())
    }

    /// 针对截断响应请求缺失数据。
    ///
    /// 如果 peer 返回的 chunk 少于原请求范围，会创建一个覆盖剩余尾部的新请求并插到队头。
    /// 返回 true 表示当前 FIFO 队头被缺失请求阻塞，后续响应不能继续处理。
    fn request_missing_data(
        &mut self,
        data_client_request: &DataClientRequest,
        response_payload: &ResponsePayload,
    ) -> Result<bool, Error> {
        // 根据请求类型和响应实际条目数判断是否需要补尾部数据。
        if let Some(missing_data_request) =
            create_missing_data_request(data_client_request, response_payload)?
        {
            // 记录 peer 返回短响应导致额外请求的次数。
            increment_counter(
                &metrics::SENT_DATA_REQUESTS_FOR_MISSING_DATA,
                data_client_request.get_label(),
            );

            // 缺失请求仍走普通发送路径，以便复用 timeout 和 task 唤醒逻辑。
            let pending_client_response =
                self.send_client_request(false, missing_data_request.clone());

            // 插入队头保证原请求范围补齐前，后续响应不会越序交付。
            self.get_sent_data_requests()?
                .push_front(pending_client_response);

            // 已请求缺失数据。
            return Ok(true);
        }

        // 原响应已满足请求范围。
        Ok(false)
    }

    /// 如果 FIFO 队头响应已经到达，则弹出并返回它。
    ///
    /// 即使队列后方有响应已经完成，只要队头仍 pending，就返回 `None`，从而保持 stream 顺序。
    fn pop_pending_response_queue(&mut self) -> Result<Option<PendingClientResponse>, Error> {
        let sent_data_requests = self.get_sent_data_requests()?;
        let pending_client_response = if let Some(data_request) = sent_data_requests.front() {
            if data_request.lock().client_response.is_some() {
                // 只有队头 ready 时才能出队。
                sent_data_requests.pop_front()
            } else {
                None
            }
        } else {
            None
        };
        Ok(pending_client_response)
    }

    /// 处理未通过基础类型检查的 client response。
    ///
    /// 此类响应会反馈给 data client 的 peer 质量逻辑，并重试原请求。由于原请求仍是 FIFO 队头，
    /// 后续响应必须等待它成功。
    fn handle_sanity_check_failure(
        &mut self,
        data_client_request: &DataClientRequest,
        response_context: &ResponseContext,
    ) -> Result<(), Error> {
        error!(LogSchema::new(LogEntry::ReceivedDataResponse)
            .stream_id(self.data_stream_id)
            .event(LogEvent::Error)
            .message("Encountered a client response that failed the sanity checks!"));

        self.notify_bad_response(response_context, ResponseError::InvalidPayloadDataType);
        self.resend_data_client_request(data_client_request)
    }

    /// 处理 data client 针对某个请求返回的错误。
    ///
    /// 当前策略是记录错误并重试队头请求。错误不会立即通知 listener；只有连续失败次数超过上限时，
    /// `process_data_responses()` 才发送 end-of-stream。
    fn handle_data_client_error(
        &mut self,
        data_client_request: &DataClientRequest,
        data_client_error: &aptos_data_client::error::Error,
    ) -> Result<(), Error> {
        // 记录请求错误，保留原错误字符串用于排查 peer 或网络问题。
        warn!(LogSchema::new(LogEntry::ReceivedDataResponse)
            .stream_id(self.data_stream_id)
            .event(LogEvent::Error)
            .error(&data_client_error.clone().into())
            .message("Encountered a data client error!"));

        // TODO(joshlind): 后续应评估不同 data client 错误是否需要不同恢复策略。
        self.resend_data_client_request(data_client_request)
    }

    /// 重发失败的 data client request，并把 pending response 插回队头。
    ///
    /// 队头失败会阻塞整个 stream，因此重试必须保持在队头；后续完成的响应不能越过它。
    fn resend_data_client_request(
        &mut self,
        data_client_request: &DataClientRequest,
    ) -> Result<(), Error> {
        // 连续失败计数用于指数退避和最大重试终止判断。
        self.request_failure_count += 1;

        // 使用 retry 模式发送，timeout 会根据失败次数增长。
        let pending_client_response = self.send_client_request(true, data_client_request.clone());

        // 重试请求仍是 FIFO 队头。
        self.get_sent_data_requests()?
            .push_front(pending_client_response);

        Ok(())
    }

    /// 通知 Aptos data client 某个 response 被客户端判定为坏响应。
    ///
    /// `ResponseContext` 内部持有 response callback；调用后 data client 可以把错误归因到原 peer，
    /// 用于 peer 评分或后续选择。
    fn notify_bad_response(
        &self,
        response_context: &ResponseContext,
        response_error: ResponseError,
    ) {
        let response_id = response_context.id;
        info!(LogSchema::new(LogEntry::ReceivedDataResponse)
            .stream_id(self.data_stream_id)
            .event(LogEvent::Error)
            .message(&format!(
                "Notifying the data client of a bad response. Response id: {:?}, error: {:?}",
                response_id, response_error
            )));

        response_context
            .response_callback
            .notify_bad_response(response_error);
    }

    /// 将 data client response 转换为 data notification 并发送给客户端。
    ///
    /// 只有 stream engine 认为响应可交付时才会生成 notification。生成后保存 notification id 到
    /// response context 的映射，以便未来客户端 feedback 能回指原 peer。
    async fn send_data_notification_to_client(
        &mut self,
        data_client_request: &DataClientRequest,
        data_client_response: Response<ResponsePayload>,
    ) -> Result<(), Error> {
        let (response_context, response_payload) = data_client_response.into_parts();

        // engine 会校验范围并推进内部交付游标；返回 None 表示响应只更新内部状态。
        if let Some(data_notification) = self
            .stream_engine
            .transform_client_response_into_notification(
                data_client_request,
                response_payload,
                self.notification_id_generator.clone(),
            )?
        {
            // 记录从 data client response 创建到 notification 发送的延迟。
            metrics::observe_duration(
                &metrics::DATA_NOTIFICATION_SEND_LATENCY,
                data_client_request.get_label(),
                response_context.creation_time,
            );

            // 保存 response context 所有权，等待客户端可能返回的 feedback。
            let notification_id = data_notification.notification_id;
            self.insert_notification_response_mapping(notification_id, response_context)?;

            // 发送到 listener channel；若 receiver 已关闭，`send_failure` 会在底层设置。
            trace!(
                (LogSchema::new(LogEntry::StreamNotification)
                    .stream_id(self.data_stream_id)
                    .event(LogEvent::Success)
                    .message(&format!(
                        "Sent a single stream notification! Notification ID: {:?}",
                        notification_id
                    )))
            );
            self.send_data_notification(data_notification).await?;

            // 队头请求已成功交付，可以重置连续失败计数。
            self.request_failure_count = 0;
        }

        Ok(())
    }

    fn insert_notification_response_mapping(
        &mut self,
        notification_id: NotificationId,
        response_context: ResponseContext,
    ) -> Result<(), Error> {
        if let Some(response_context) = self
            .notifications_to_responses
            .insert(notification_id, response_context)
        {
            Err(Error::UnexpectedErrorEncountered(format!(
                "Duplicate sent notification ID found! \
                 Notification ID: {:?}, \
                 previous Response context: {:?}",
                notification_id, response_context
            )))
        } else {
            self.garbage_collect_notification_response_map()
        }
    }

    fn garbage_collect_notification_response_map(&mut self) -> Result<(), Error> {
        let max_notification_id_mappings =
            self.streaming_service_config.max_notification_id_mappings;
        let map_length = self.notifications_to_responses.len() as u64;
        if map_length > max_notification_id_mappings {
            let num_entries_to_remove = map_length
                .checked_sub(max_notification_id_mappings)
                .ok_or_else(|| {
                    Error::IntegerOverflow("Number of entries to remove has overflown!".into())
                })?;

            // `BTreeMap` 按 notification id 排序；移除最小 id 等价于回收最旧的 response context。
            let mut all_keys = self.notifications_to_responses.keys();
            let mut keys_to_remove = vec![];
            for _ in 0..num_entries_to_remove {
                if let Some(key_to_remove) = all_keys.next() {
                    keys_to_remove.push(*key_to_remove);
                }
            }

            // 批量删除过期映射，限制 feedback 追溯窗口的内存占用。
            for key_to_remove in &keys_to_remove {
                self.notifications_to_responses.remove(key_to_remove);
            }
        }

        Ok(())
    }

    /// 验证当前网络 advertised data 是否仍能满足 stream 剩余范围。
    ///
    /// 该检查不发送请求，只让 engine 用当前游标和 advertised 范围做可用性判断。失败通常说明 peer 集合
    /// 暂时没有覆盖目标数据，service 应拒绝或终止该 stream。
    pub fn ensure_data_is_available(&self, advertised_data: &AdvertisedData) -> Result<(), Error> {
        if !self
            .stream_engine
            .is_remaining_data_available(advertised_data)?
        {
            return Err(Error::DataIsUnavailable(format!(
                "Unable to satisfy stream engine: {:?}, with advertised data: {:?}",
                self.stream_engine, advertised_data
            )));
        }
        Ok(())
    }

    /// 返回 pending 队列中已经成功完成、但尚未处理的响应数量。
    ///
    /// 失败响应不会计为 complete，因为它会被重试并继续占用队头语义。
    fn get_num_complete_pending_requests(&mut self) -> Result<u64, Error> {
        let mut num_complete_pending_requests = 0;
        for sent_data_request in self.get_sent_data_requests()? {
            if let Some(client_response) = sent_data_request.lock().client_response.as_ref() {
                if client_response.is_ok() {
                    // 只统计成功响应；失败响应会重试，仍应视为阻塞队头。
                    num_complete_pending_requests += 1;
                }
            }
        }
        Ok(num_complete_pending_requests)
    }

    /// 返回 sent data requests 队列中的 pending response 数量。
    fn get_num_pending_data_requests(&mut self) -> Result<u64, Error> {
        let pending_data_requests = self.get_sent_data_requests()?;
        let num_pending_data_requests = pending_data_requests.len() as u64;
        Ok(num_pending_data_requests)
    }

    /// 返回已初始化的 sent data requests 队列。
    ///
    /// 调用方必须先确保 `initialize_data_requests()` 已执行；若队列仍为 `None`，表示状态机使用顺序错误。
    fn get_sent_data_requests(&mut self) -> Result<&mut VecDeque<PendingClientResponse>, Error> {
        self.sent_data_requests.as_mut().ok_or_else(|| {
            Error::UnexpectedErrorEncountered("Sent data requests should be initialized!".into())
        })
    }

    #[cfg(test)]
    /// 仅供测试读取和修改内部请求队列及 notification 映射。
    ///
    /// 生产路径不暴露这些内部可变引用，避免外部破坏 FIFO 和 feedback 映射不变量。
    pub fn get_sent_requests_and_notifications(
        &mut self,
    ) -> (
        &mut Option<VecDeque<PendingClientResponse>>,
        &mut BTreeMap<NotificationId, ResponseContext>,
    ) {
        let sent_requests = &mut self.sent_data_requests;
        let sent_notifications = &mut self.notifications_to_responses;

        (sent_requests, sent_notifications)
    }

    #[cfg(test)]
    /// 返回当前 subscription stream lag，供测试断言滞后恢复逻辑。
    pub fn get_subscription_stream_lag(&self) -> Option<SubscriptionStreamLag> {
        self.subscription_stream_lag.clone()
    }
}

impl<T> Drop for DataStream<T> {
    /// drop stream 时 abort 所有关联请求 task。
    ///
    /// `JoinHandle::abort()` 会取消尚未完成的异步请求，防止 task 在 stream 已被 service 移除后继续写入
    /// pending response 或发送 update notification。
    fn drop(&mut self) {
        self.abort_spawned_tasks();
    }
}

impl<T> DataStream<T> {
    /// abort 当前 stream 记录的所有请求 task。
    ///
    /// 该函数不会等待 task 结束；Tokio 会在下一个调度点取消它们。旧 `JoinHandle` 保留在 vector 中，
    /// 但被 abort 的 task 不会再正常写入 response。
    fn abort_spawned_tasks(&mut self) {
        for spawned_task in &self.spawned_tasks {
            spawned_task.abort();
        }
    }
}

/// 跟踪 subscription stream 滞后的起始时间和版本差。
///
/// 滞后判断不是一次性阈值：stream 必须持续落后超过配置时间，并且滞后版本差继续扩大，
/// 才会被认为不可恢复。这样可以容忍短暂的 peer 延迟或广告数据先行。
#[derive(Clone, Debug)]
pub struct SubscriptionStreamLag {
    /// 第一次观察到滞后的时间。
    pub start_time: Instant,

    /// 时间源，允许测试中手动推进时间。
    pub time_service: TimeService,

    /// 最近一次记录的版本滞后量。
    pub version_lag: u64,
}

impl SubscriptionStreamLag {
    fn new(version_lag: u64, time_service: TimeService) -> Self {
        Self {
            start_time: time_service.now(),
            time_service,
            version_lag,
        }
    }

    /// 判断 subscription stream 是否已经不可恢复。
    ///
    /// 只有两个条件同时满足才返回 true：滞后持续时间超过配置上限，并且当前版本差比上次记录更大。
    /// 如果 stream 有所追赶，则更新 `version_lag`，让后续判断以更好的状态为基准。
    fn is_beyond_recovery(
        &mut self,
        streaming_service_config: DataStreamingServiceConfig,
        current_stream_lag: u64,
    ) -> bool {
        // 计算从首次观察到滞后以来经过的时间。
        let current_time = self.time_service.now();
        let stream_lag_duration = current_time.duration_since(self.start_time);
        let max_stream_lag_duration =
            Duration::from_secs(streaming_service_config.max_subscription_stream_lag_secs);

        // 滞后继续扩大且持续时间超限时，认为当前 subscription stream 无法追上。
        let lag_has_increased = current_stream_lag > self.version_lag;
        let lag_duration_exceeded = stream_lag_duration >= max_stream_lag_duration;
        if lag_has_increased && lag_duration_exceeded {
            // 滞后已经不可恢复。
            return true;
        }

        // 如果有所追赶，则降低记录的滞后量；滞后窗口只允许向“更好”方向更新。
        if current_stream_lag < self.version_lag {
            self.version_lag = current_stream_lag;
        }

        // 仍在可恢复窗口内。
        false
    }
}

/// 客户端侧 data stream listener。
///
/// listener 包装 mpsc receiver，并实现 `Stream<Item = DataNotification>`。drop listener 会关闭 receiver，
/// 之后 `DataStream` 向 sender 发送 notification 会失败，从而触发 service 清理对应 stream。
#[derive(Debug)]
pub struct DataStreamListener {
    /// 对应的 data stream id，用于终止请求和反馈定位。
    pub data_stream_id: DataStreamId,

    /// 接收 data notifications 的 channel receiver。
    ///
    /// 该字段被 `poll_next()` 以 pin 方式委托给底层 mpsc receiver。
    notification_receiver: mpsc::Receiver<DataNotification>,

    /// listener 连续等待 notification 超时次数。
    ///
    /// 该计数由调用方维护，用于检测上层消费端是否长时间没有收到数据；底层 poll 不会自动修改它。
    pub num_consecutive_timeouts: u64,
}

impl DataStreamListener {
    pub fn new(
        data_stream_id: DataStreamId,
        notification_receiver: mpsc::Receiver<DataNotification>,
    ) -> Self {
        Self {
            data_stream_id,
            notification_receiver,
            num_consecutive_timeouts: 0,
        }
    }
}

impl Stream for DataStreamListener {
    type Item = DataNotification;

    /// 轮询下一个 data notification。
    ///
    /// `DataStreamListener` 本身不自引用，因此可以安全地把 pin 投影到内部 mpsc receiver。
    /// wake 注册和关闭语义完全由 receiver 负责：没有数据时返回 `Pending` 并记录 waker；
    /// sender 全部 drop 或 stream 终止后，receiver 最终返回 `None`。
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().notification_receiver).poll_next(cx)
    }
}

impl FusedStream for DataStreamListener {
    fn is_terminated(&self) -> bool {
        self.notification_receiver.is_terminated()
    }
}

/// 如果响应未覆盖原请求的完整范围，则创建缺失数据请求。
///
/// 该函数只根据请求范围和响应条目数判断“尾部缺失”。返回的请求会覆盖原请求剩余闭区间，
/// 并被插入 FIFO 队头以保持交付顺序。
pub(crate) fn create_missing_data_request(
    data_client_request: &DataClientRequest,
    response_payload: &ResponsePayload,
) -> Result<Option<DataClientRequest>, Error> {
    // 按请求类型分派到对应缺失范围计算逻辑；等待新数据类请求天然不做补尾部。
    match data_client_request {
        DataClientRequest::EpochEndingLedgerInfos(request) => {
            create_missing_epoch_ending_ledger_infos_request(request, response_payload)
        },
        DataClientRequest::StateValuesWithProof(request) => {
            create_missing_state_values_request(request, response_payload)
        },
        DataClientRequest::TransactionsWithProof(request) => {
            create_missing_transactions_request(request, response_payload)
        },
        DataClientRequest::TransactionOutputsWithProof(request) => {
            create_missing_transaction_outputs_request(request, response_payload)
        },
        DataClientRequest::TransactionsOrOutputsWithProof(request) => {
            create_missing_transactions_or_outputs_request(request, response_payload)
        },
        // 其它请求类型无需补缺失范围。
        _ => Ok(None),
    }
}

/// 为未满足的 epoch ending ledger info 响应创建缺失请求。
///
/// 原请求使用 epoch 闭区间；如果返回 ledger info 数量少于请求数量，缺失请求从已返回数量之后的
/// epoch 开始，终点保持原请求的 `end_epoch`。
fn create_missing_epoch_ending_ledger_infos_request(
    request: &EpochEndingLedgerInfosRequest,
    response_payload: &ResponsePayload,
) -> Result<Option<DataClientRequest>, Error> {
    // 计算请求闭区间内应返回的 ledger info 数量。
    let num_requested_ledger_infos = request
        .end_epoch
        .checked_sub(request.start_epoch)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            Error::IntegerOverflow("Number of requested ledger infos has overflown!".into())
        })?;

    // 如果响应条目数不足，则补请求剩余 epoch 范围。
    match response_payload {
        ResponsePayload::EpochEndingLedgerInfos(ledger_infos) => {
            // 对比实际返回数量和请求数量。
            let num_received_ledger_infos = ledger_infos.len() as u64;
            if num_received_ledger_infos < num_requested_ledger_infos {
                let start_epoch = request
                    .start_epoch
                    .checked_add(num_received_ledger_infos)
                    .ok_or_else(|| Error::IntegerOverflow("Start epoch has overflown!".into()))?;
                Ok(Some(DataClientRequest::EpochEndingLedgerInfos(
                    EpochEndingLedgerInfosRequest {
                        start_epoch,
                        end_epoch: request.end_epoch,
                    },
                )))
            } else {
                // 原请求已经满足。
                Ok(None)
            }
        },
        payload => Err(Error::AptosDataClientResponseIsInvalid(format!(
            "Invalid response payload found for epoch ending ledger info request: {:?}",
            payload
        ))),
    }
}

/// 为未满足的 state values 响应创建缺失请求。
///
/// 缺失范围使用原 version，start index 跳过已收到的 raw values，end index 保持原请求上界。
fn create_missing_state_values_request(
    request: &StateValuesWithProofRequest,
    response_payload: &ResponsePayload,
) -> Result<Option<DataClientRequest>, Error> {
    // 计算原请求期望的 state value 数量。
    let num_requested_state_values = request
        .end_index
        .checked_sub(request.start_index)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            Error::IntegerOverflow("Number of requested state values has overflown!".into())
        })?;

    // 如果 raw values 少于期望数量，则补齐剩余 state index。
    match response_payload {
        ResponsePayload::StateValuesWithProof(state_values_with_proof) => {
            // 对比实际 raw value 数量和请求数量。
            let num_received_state_values = state_values_with_proof.raw_values.len() as u64;
            if num_received_state_values < num_requested_state_values {
                let start_index = request
                    .start_index
                    .checked_add(num_received_state_values)
                    .ok_or_else(|| Error::IntegerOverflow("Start index has overflown!".into()))?;
                Ok(Some(DataClientRequest::StateValuesWithProof(
                    StateValuesWithProofRequest {
                        version: request.version,
                        start_index,
                        end_index: request.end_index,
                    },
                )))
            } else {
                // 原请求已经满足。
                Ok(None)
            }
        },
        payload => Err(Error::AptosDataClientResponseIsInvalid(format!(
            "Invalid response payload found for state values request: {:?}",
            payload
        ))),
    }
}

/// 为未满足的 transactions 响应创建缺失请求。
///
/// 缺失请求保留原 proof version 和 include_events 设置，只把 start version 前移到已收到范围之后。
fn create_missing_transactions_request(
    request: &TransactionsWithProofRequest,
    response_payload: &ResponsePayload,
) -> Result<Option<DataClientRequest>, Error> {
    // 计算原请求期望的 transaction 数量。
    let num_requested_transactions = request
        .end_version
        .checked_sub(request.start_version)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            Error::IntegerOverflow("Number of requested transactions has overflown!".into())
        })?;

    // 如果实际交易数不足，则补请求剩余 version 范围。
    match response_payload {
        ResponsePayload::TransactionsWithProof(transactions_with_proof) => {
            // 对比实际交易数和请求数量。
            let num_received_transactions = transactions_with_proof.get_num_transactions() as u64;
            if num_received_transactions < num_requested_transactions {
                let start_version = request
                    .start_version
                    .checked_add(num_received_transactions)
                    .ok_or_else(|| Error::IntegerOverflow("Start version has overflown!".into()))?;
                Ok(Some(DataClientRequest::TransactionsWithProof(
                    TransactionsWithProofRequest {
                        start_version,
                        end_version: request.end_version,
                        proof_version: request.proof_version,
                        include_events: request.include_events,
                    },
                )))
            } else {
                // 原请求已经满足。
                Ok(None)
            }
        },
        payload => Err(Error::AptosDataClientResponseIsInvalid(format!(
            "Invalid response payload found for transactions request: {:?}",
            payload
        ))),
    }
}

/// 为未满足的 transaction outputs 响应创建缺失请求。
///
/// 缺失请求保留原 proof version，只补齐未返回的 version 后缀。
fn create_missing_transaction_outputs_request(
    request: &TransactionOutputsWithProofRequest,
    response_payload: &ResponsePayload,
) -> Result<Option<DataClientRequest>, Error> {
    // 计算原请求期望的 output 数量。
    let num_requested_outputs = request
        .end_version
        .checked_sub(request.start_version)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            Error::IntegerOverflow("Number of requested transaction outputs has overflown!".into())
        })?;

    // 如果实际 output 数量不足，则补请求剩余 version 范围。
    match response_payload {
        ResponsePayload::TransactionOutputsWithProof(transaction_outputs_with_proof) => {
            // 对比实际 output 数量和请求数量。
            let num_received_outputs = transaction_outputs_with_proof.get_num_outputs() as u64;
            if num_received_outputs < num_requested_outputs {
                let start_version = request
                    .start_version
                    .checked_add(num_received_outputs)
                    .ok_or_else(|| Error::IntegerOverflow("Start version has overflown!".into()))?;
                Ok(Some(DataClientRequest::TransactionOutputsWithProof(
                    TransactionOutputsWithProofRequest {
                        start_version,
                        end_version: request.end_version,
                        proof_version: request.proof_version,
                    },
                )))
            } else {
                // 原请求已经满足。
                Ok(None)
            }
        },
        payload => Err(Error::AptosDataClientResponseIsInvalid(format!(
            "Invalid response payload found for transaction outputs request: {:?}",
            payload
        ))),
    }
}

/// 为未满足的 transactions-or-outputs 响应创建缺失请求。
///
/// 响应可以是 transactions 或 outputs；两者都按 version 数量判断是否覆盖原请求闭区间。
fn create_missing_transactions_or_outputs_request(
    request: &TransactionsOrOutputsWithProofRequest,
    response_payload: &ResponsePayload,
) -> Result<Option<DataClientRequest>, Error> {
    // 计算原请求期望的数据项数量。
    let num_request_data_items = request
        .end_version
        .checked_sub(request.start_version)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            Error::IntegerOverflow(
                "Number of requested transactions or outputs has overflown!".into(),
            )
        })?;

    // 按实际 payload 类型计算已收到的数据项数量。
    let num_received_data_items = match response_payload {
        ResponsePayload::TransactionsWithProof(transactions_with_proof) => {
            transactions_with_proof.get_num_transactions() as u64
        },
        ResponsePayload::TransactionOutputsWithProof(transaction_outputs_with_proof) => {
            transaction_outputs_with_proof.get_num_outputs() as u64
        },
        payload => {
            return Err(Error::AptosDataClientResponseIsInvalid(format!(
                "Invalid response payload found for transactions or outputs request: {:?}",
                payload
            )))
        },
    };

    // 如果返回数量不足，则补请求剩余 version 范围。
    if num_received_data_items < num_request_data_items {
        let start_version = request
            .start_version
            .checked_add(num_received_data_items)
            .ok_or_else(|| Error::IntegerOverflow("Start version has overflown!".into()))?;
        Ok(Some(DataClientRequest::TransactionsOrOutputsWithProof(
            TransactionsOrOutputsWithProofRequest {
                start_version,
                end_version: request.end_version,
                proof_version: request.proof_version,
                include_events: request.include_events,
            },
        )))
    } else {
        // 原请求已经满足。
        Ok(None)
    }
}

/// 检查 data client response payload 类型是否匹配原请求类型。
///
/// 这里只做类型级别 sanity check，不检查版本范围、proof 或是否为空；这些语义校验由 stream engine
/// 和执行/验证路径完成。
fn sanity_check_client_response_type(
    data_client_request: &DataClientRequest,
    data_client_response: &Response<ResponsePayload>,
) -> bool {
    match data_client_request {
        DataClientRequest::EpochEndingLedgerInfos(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::EpochEndingLedgerInfos(_)
            )
        },
        DataClientRequest::NewTransactionOutputsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::NewTransactionOutputsWithProof(_)
            )
        },
        DataClientRequest::NewTransactionsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::NewTransactionsWithProof(_)
            )
        },
        DataClientRequest::NewTransactionsOrOutputsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::NewTransactionsWithProof(_)
            ) || matches!(
                data_client_response.payload,
                ResponsePayload::NewTransactionOutputsWithProof(_)
            )
        },
        DataClientRequest::NumberOfStates(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::NumberOfStates(_)
            )
        },
        DataClientRequest::StateValuesWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::StateValuesWithProof(_)
            )
        },
        DataClientRequest::SubscribeTransactionsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::NewTransactionsWithProof(_)
            )
        },
        DataClientRequest::SubscribeTransactionOutputsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::NewTransactionOutputsWithProof(_)
            )
        },
        DataClientRequest::SubscribeTransactionsOrOutputsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::NewTransactionsWithProof(_)
            ) || matches!(
                data_client_response.payload,
                ResponsePayload::NewTransactionOutputsWithProof(_)
            )
        },
        DataClientRequest::TransactionsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::TransactionsWithProof(_)
            )
        },
        DataClientRequest::TransactionOutputsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::TransactionOutputsWithProof(_)
            )
        },
        DataClientRequest::TransactionsOrOutputsWithProof(_) => {
            matches!(
                data_client_response.payload,
                ResponsePayload::TransactionsWithProof(_)
            ) || matches!(
                data_client_response.payload,
                ResponsePayload::TransactionOutputsWithProof(_)
            )
        },
    }
}

/// 将客户端 notification feedback 转换为 data client 可理解的 response error。
///
/// 只有 payload 数据、payload 类型和 proof 校验失败会反馈给 data client；其它 feedback 类型不对应坏响应。
fn extract_response_error(
    notification_feedback: &NotificationFeedback,
) -> Result<ResponseError, Error> {
    match notification_feedback {
        NotificationFeedback::InvalidPayloadData => Ok(ResponseError::InvalidData),
        NotificationFeedback::PayloadTypeIsIncorrect => Ok(ResponseError::InvalidPayloadDataType),
        NotificationFeedback::PayloadProofFailed => Ok(ResponseError::ProofVerificationError),
        _ => Err(Error::UnexpectedErrorEncountered(format!(
            "Invalid notification feedback given: {:?}",
            notification_feedback
        ))),
    }
}

fn spawn_request_task<T: AptosDataClientInterface + Send + Clone + 'static>(
    data_stream_id: DataStreamId,
    data_client_request: DataClientRequest,
    aptos_data_client: T,
    pending_response: PendingClientResponse,
    request_timeout_ms: u64,
    stream_update_notifier: aptos_channel::Sender<(), StreamUpdateNotification>,
) -> JoinHandle<()> {
    // 按请求类型记录已发送请求数。
    increment_counter(
        &metrics::SENT_DATA_REQUESTS,
        data_client_request.get_label(),
    );

    // 每个请求独立 task 执行，避免网络等待阻塞 streaming service progress loop。
    tokio::spawn(async move {
        // 计时器随 task 作用域结束 drop，用于记录 data request 处理延迟。
        let _timer = start_timer(
            &metrics::DATA_REQUEST_PROCESSING_LATENCY,
            data_client_request.get_label().into(),
        );

        // 根据请求枚举调用 data client 对应接口，并统一包装为 `ResponsePayload`。
        let client_response = match data_client_request {
            DataClientRequest::EpochEndingLedgerInfos(request) => {
                get_epoch_ending_ledger_infos(aptos_data_client, request, request_timeout_ms).await
            },
            DataClientRequest::NewTransactionsWithProof(request) => {
                get_new_transactions_with_proof(aptos_data_client, request, request_timeout_ms)
                    .await
            },
            DataClientRequest::NewTransactionOutputsWithProof(request) => {
                get_new_transaction_outputs_with_proof(
                    aptos_data_client,
                    request,
                    request_timeout_ms,
                )
                .await
            },
            DataClientRequest::NewTransactionsOrOutputsWithProof(request) => {
                get_new_transactions_or_outputs_with_proof(
                    aptos_data_client,
                    request,
                    request_timeout_ms,
                )
                .await
            },
            DataClientRequest::NumberOfStates(request) => {
                get_number_of_states(aptos_data_client, request, request_timeout_ms).await
            },
            DataClientRequest::StateValuesWithProof(request) => {
                get_states_values_with_proof(aptos_data_client, request, request_timeout_ms).await
            },
            DataClientRequest::SubscribeTransactionsWithProof(request) => {
                subscribe_to_transactions_with_proof(aptos_data_client, request, request_timeout_ms)
                    .await
            },
            DataClientRequest::SubscribeTransactionOutputsWithProof(request) => {
                subscribe_to_transaction_outputs_with_proof(
                    aptos_data_client,
                    request,
                    request_timeout_ms,
                )
                .await
            },
            DataClientRequest::SubscribeTransactionsOrOutputsWithProof(request) => {
                subscribe_to_transactions_or_outputs_with_proof(
                    aptos_data_client,
                    request,
                    request_timeout_ms,
                )
                .await
            },
            DataClientRequest::TransactionOutputsWithProof(request) => {
                get_transaction_outputs_with_proof(aptos_data_client, request, request_timeout_ms)
                    .await
            },
            DataClientRequest::TransactionsWithProof(request) => {
                get_transactions_with_proof(aptos_data_client, request, request_timeout_ms).await
            },
            DataClientRequest::TransactionsOrOutputsWithProof(request) => {
                get_transactions_or_outputs_with_proof(
                    aptos_data_client,
                    request,
                    request_timeout_ms,
                )
                .await
            },
        };

        // 根据响应成功或错误类型打点。
        match &client_response {
            Ok(response) => {
                increment_counter(
                    &metrics::RECEIVED_DATA_RESPONSE,
                    response.payload.get_label(),
                );
            },
            Err(error) => {
                increment_counter(&metrics::RECEIVED_RESPONSE_ERROR, error.get_label());
            },
        }

        // 写入共享 pending response；service 端会在 FIFO 队头 ready 时取走该值。
        pending_response.lock().client_response = Some(client_response);

        // 发送轻量唤醒通知；channel 深度为 1 且使用 LIFO，只需要保留“有更新”这一事实。
        // 如果 service 已关闭或 stream 已被 drop，忽略发送错误即可，请求结果不会再被交付。
        let stream_update_notification = StreamUpdateNotification::new(data_stream_id);
        let _ = stream_update_notifier.push((), stream_update_notification);
    })
}

async fn get_states_values_with_proof<T: AptosDataClientInterface + Send + Clone + 'static>(
    aptos_data_client: T,
    request: StateValuesWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response = aptos_data_client.get_state_values_with_proof(
        request.version,
        request.start_index,
        request.end_index,
        request_timeout_ms,
    );
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn get_epoch_ending_ledger_infos<T: AptosDataClientInterface + Send + Clone + 'static>(
    aptos_data_client: T,
    request: EpochEndingLedgerInfosRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response = aptos_data_client.get_epoch_ending_ledger_infos(
        request.start_epoch,
        request.end_epoch,
        request_timeout_ms,
    );
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn get_new_transaction_outputs_with_proof<
    T: AptosDataClientInterface + Send + Clone + 'static,
>(
    aptos_data_client: T,
    request: NewTransactionOutputsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response = aptos_data_client.get_new_transaction_outputs_with_proof(
        request.known_version,
        request.known_epoch,
        request_timeout_ms,
    );
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn get_new_transactions_with_proof<T: AptosDataClientInterface + Send + Clone + 'static>(
    aptos_data_client: T,
    request: NewTransactionsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response = aptos_data_client.get_new_transactions_with_proof(
        request.known_version,
        request.known_epoch,
        request.include_events,
        request_timeout_ms,
    );
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn get_new_transactions_or_outputs_with_proof<
    T: AptosDataClientInterface + Send + Clone + 'static,
>(
    aptos_data_client: T,
    request: NewTransactionsOrOutputsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response = aptos_data_client.get_new_transactions_or_outputs_with_proof(
        request.known_version,
        request.known_epoch,
        request.include_events,
        request_timeout_ms,
    );
    let (context, payload) = client_response.await?.into_parts();
    Ok(Response::new(context, ResponsePayload::try_from(payload)?))
}

async fn get_number_of_states<T: AptosDataClientInterface + Send + Clone + 'static>(
    aptos_data_client: T,
    request: NumberOfStatesRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response =
        aptos_data_client.get_number_of_states(request.version, request_timeout_ms);
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn get_transaction_outputs_with_proof<
    T: AptosDataClientInterface + Send + Clone + 'static,
>(
    aptos_data_client: T,
    request: TransactionOutputsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response = aptos_data_client.get_transaction_outputs_with_proof(
        request.proof_version,
        request.start_version,
        request.end_version,
        request_timeout_ms,
    );
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn get_transactions_with_proof<T: AptosDataClientInterface + Send + Clone + 'static>(
    aptos_data_client: T,
    request: TransactionsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response = aptos_data_client.get_transactions_with_proof(
        request.proof_version,
        request.start_version,
        request.end_version,
        request.include_events,
        request_timeout_ms,
    );
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn get_transactions_or_outputs_with_proof<
    T: AptosDataClientInterface + Send + Clone + 'static,
>(
    aptos_data_client: T,
    request: TransactionsOrOutputsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let client_response = aptos_data_client.get_transactions_or_outputs_with_proof(
        request.proof_version,
        request.start_version,
        request.end_version,
        request.include_events,
        request_timeout_ms,
    );
    let (context, payload) = client_response.await?.into_parts();
    Ok(Response::new(context, ResponsePayload::try_from(payload)?))
}

async fn subscribe_to_transactions_with_proof<
    T: AptosDataClientInterface + Send + Clone + 'static,
>(
    aptos_data_client: T,
    request: SubscribeTransactionsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let subscription_request_metadata = SubscriptionRequestMetadata {
        known_version_at_stream_start: request.known_version,
        known_epoch_at_stream_start: request.known_epoch,
        subscription_stream_id: request.subscription_stream_id,
        subscription_stream_index: request.subscription_stream_index,
    };
    let client_response = aptos_data_client.subscribe_to_transactions_with_proof(
        subscription_request_metadata,
        request.include_events,
        request_timeout_ms,
    );
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn subscribe_to_transaction_outputs_with_proof<
    T: AptosDataClientInterface + Send + Clone + 'static,
>(
    aptos_data_client: T,
    request: SubscribeTransactionOutputsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let subscription_request_metadata = SubscriptionRequestMetadata {
        known_version_at_stream_start: request.known_version,
        known_epoch_at_stream_start: request.known_epoch,
        subscription_stream_id: request.subscription_stream_id,
        subscription_stream_index: request.subscription_stream_index,
    };
    let client_response = aptos_data_client.subscribe_to_transaction_outputs_with_proof(
        subscription_request_metadata,
        request_timeout_ms,
    );
    client_response
        .await
        .map(|response| response.map(ResponsePayload::from))
}

async fn subscribe_to_transactions_or_outputs_with_proof<
    T: AptosDataClientInterface + Send + Clone + 'static,
>(
    aptos_data_client: T,
    request: SubscribeTransactionsOrOutputsWithProofRequest,
    request_timeout_ms: u64,
) -> Result<Response<ResponsePayload>, aptos_data_client::error::Error> {
    let subscription_request_metadata = SubscriptionRequestMetadata {
        known_version_at_stream_start: request.known_version,
        known_epoch_at_stream_start: request.known_epoch,
        subscription_stream_id: request.subscription_stream_id,
        subscription_stream_index: request.subscription_stream_index,
    };
    let client_response = aptos_data_client.subscribe_to_transactions_or_outputs_with_proof(
        subscription_request_metadata,
        request.include_events,
        request_timeout_ms,
    );
    let (context, payload) = client_response.await?.into_parts();
    Ok(Response::new(context, ResponsePayload::try_from(payload)?))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::tests::utils::MockAptosDataClient;
    use aptos_channels::message_queues::QueueStyle;
    use futures::StreamExt;
    use tokio::time::timeout;

    #[tokio::test]
    async fn completed_request_notifies_streaming_service() {
        // 创建一个 data client 请求。
        let data_client_request =
            DataClientRequest::NumberOfStates(NumberOfStatesRequest { version: 0 });

        // 创建 mock data client，使请求可以在测试内完成。
        let data_client_config = AptosDataClientConfig::default();
        let aptos_data_client =
            MockAptosDataClient::new(data_client_config, true, false, true, true);

        // 创建 pending response，模拟 stream 队列中等待 task 写入的共享状态。
        let pending_client_response = Arc::new(Mutex::new(Box::new(
            data_notification::PendingClientResponse::new(data_client_request.clone()),
        )));

        // 创建 stream update notifier 和 listener，用于验证 task 完成后会唤醒 service。
        let (stream_update_notifier, mut stream_update_listener) =
            aptos_channel::new(QueueStyle::LIFO, 1, None);

        // 请求尚未发送前，pending response 不应包含结果。
        assert!(pending_client_response.lock().client_response.is_none());

        // spawn 请求 task，task 会写入 pending response 并发送 update notification。
        let data_stream_id = 10101;
        let join_handle = spawn_request_task(
            data_stream_id,
            data_client_request,
            aptos_data_client,
            pending_client_response.clone(),
            1000,
            stream_update_notifier.clone(),
        );

        // 等待请求 task 完成。
        join_handle.await.unwrap();

        // 验证 pending response 已经写入结果。
        assert!(pending_client_response.lock().client_response.is_some());

        // 验证 streaming service 能收到对应 stream id 的唤醒通知。
        match timeout(Duration::from_secs(5), stream_update_listener.next()).await {
            Ok(Some(stream_update_notification)) => {
                assert_eq!(stream_update_notification.data_stream_id, data_stream_id);
            },
            result => panic!(
                "Stream update notification was not received! Result: {:?}",
                result
            ),
        }
    }
}
