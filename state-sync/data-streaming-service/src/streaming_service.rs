// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    data_stream::{DataStream, DataStreamId, DataStreamListener},
    error::Error,
    logging::{LogEntry, LogEvent, LogSchema},
    metrics,
    streaming_client::{
        StreamRequest, StreamRequestMessage, StreamingServiceListener, TerminateStreamRequest,
    },
};
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_config::config::{AptosDataClientConfig, DataStreamingServiceConfig};
use aptos_data_client::{
    global_summary::{GlobalDataSummary, OptimalChunkSizes},
    interface::AptosDataClientInterface,
};
use aptos_id_generator::{IdGenerator, U64IdGenerator};
use aptos_logger::prelude::*;
use aptos_time_service::TimeService;
use arc_swap::ArcSwap;
use futures::StreamExt;
use std::{collections::HashMap, ops::Deref, sync::Arc, time::Duration};
use tokio::time::interval;
use tokio_stream::wrappers::IntervalStream;

// 进度更新队列深度限制为 1：progress checker 每次执行都会处理所有 pending stream 更新，
// 因此没有必要为每个 notification 都排队一次。若有 X 个 pending notifications，第一个会处理全部更新，
// 后续 X-1 个只会空转；深度 1 可以减少无意义唤醒和 CPU 消耗。
const STREAM_PROGRESS_UPDATE_CHANNEL_SIZE: usize = 1;

// Data Streaming Service 使用的日志采样和 label 常量。
const GLOBAL_DATA_REFRESH_LOG_FREQ_SECS: u64 = 3;
const NO_DATA_TO_FETCH_LOG_FREQ_SECS: u64 = 3;
const STREAM_REQUEST_ERROR_LOG_FREQ_SECS: u64 = 3;
const TERMINATE_NO_FEEDBACK: &str = "no_feedback";

/// stream 更新后发送给 streaming service 的轻量通知。
///
/// data stream 在后台请求完成或有新 notification 可处理时发送该通知，促使 service 立即检查进度，
/// 而不是等待下一次定时 tick。
#[derive(Clone, Copy, Debug)]
pub struct StreamUpdateNotification {
    pub data_stream_id: DataStreamId,
}

impl StreamUpdateNotification {
    pub fn new(data_stream_id: DataStreamId) -> Self {
        Self { data_stream_id }
    }
}

/// 响应客户端 stream 请求并驱动所有 data streams 的服务。
///
/// 该服务维护 stream id 到 `DataStream` 的映射，周期性刷新全局 data summary，并在定时 tick 或
/// stream update notification 到达时推进各 stream 的请求队列和通知发送。
pub struct DataStreamingService<T> {
    /// data client 配置，传给每个 data stream 用于请求 timeout 和重试策略。
    data_client_config: AptosDataClientConfig,

    /// streaming service 配置，决定并发、channel 大小、progress check 间隔等。
    streaming_service_config: DataStreamingServiceConfig,

    /// 从 Aptos 网络拉取数据的 data client。
    aptos_data_client: T,

    /// 缓存的全局 data summary。
    ///
    /// 使用 `ArcSwap` 发布快照，stream 创建和进度推进可以无锁读取一致视图。
    global_data_summary: Arc<ArcSwap<GlobalDataSummary>>,

    /// 当前所有客户端请求的 data streams。
    data_streams: HashMap<DataStreamId, DataStream<T>>,

    /// 接收客户端 stream request 的 listener。
    stream_requests: StreamingServiceListener,

    /// stream 更新通知发送端。
    ///
    /// `DataStream` 持有 clone，用于在后台响应到达时唤醒 service 检查所有 stream 进度。
    stream_update_notifier: aptos_channel::Sender<(), StreamUpdateNotification>,

    /// stream 更新通知接收端，由 service 主循环轮询。
    stream_update_listener: aptos_channel::Receiver<(), StreamUpdateNotification>,

    /// stream id 生成器，保证 service 内唯一。
    stream_id_generator: U64IdGenerator,
    /// notification id 生成器，在所有 stream 间共享以便反馈定位。
    notification_id_generator: Arc<U64IdGenerator>,

    /// 时间源，用于 stream lag、重试和测试中的时间推进。
    time_service: TimeService,
}

impl<T: AptosDataClientInterface + Send + Clone + 'static> DataStreamingService<T> {
    pub fn new(
        data_client_config: AptosDataClientConfig,
        streaming_service_config: DataStreamingServiceConfig,
        aptos_data_client: T,
        stream_requests: StreamingServiceListener,
        time_service: TimeService,
    ) -> Self {
        // 创建 stream update 通知 channel，采用 LIFO 保留最新唤醒信号。该通知只表示“至少一个
        // stream 有进度可检查”，不携带数据所有权，因此覆盖旧通知不会丢失响应。
        let (stream_update_notifier, stream_update_listener) =
            aptos_channel::new(QueueStyle::LIFO, STREAM_PROGRESS_UPDATE_CHANNEL_SIZE, None);

        // 创建 streaming service 本体；后台任务在 `start_service()` 中启动。
        Self {
            data_client_config,
            streaming_service_config,
            aptos_data_client,
            global_data_summary: Arc::new(ArcSwap::new(Arc::new(GlobalDataSummary::empty()))),
            data_streams: HashMap::new(),
            stream_requests,
            stream_update_notifier,
            stream_update_listener,
            stream_id_generator: U64IdGenerator::new(),
            notification_id_generator: Arc::new(U64IdGenerator::new()),
            time_service,
        }
    }

    /// 启动 dedicated streaming service 主循环。
    ///
    /// 主循环同时处理三类事件：新的客户端 stream request、周期性 progress check、以及 data stream
    /// 主动发送的 update notification。函数不会主动返回，生命周期由 runtime 控制。
    pub async fn start_service(mut self) {
        // 启动后台任务，周期性刷新全局 data summary 缓存。
        spawn_global_data_summary_refresher(
            self.streaming_service_config,
            self.aptos_data_client.clone(),
            self.global_data_summary.clone(),
        );

        // 创建周期性 progress check ticker。
        let mut progress_check_interval = IntervalStream::new(interval(Duration::from_millis(
            self.streaming_service_config.progress_check_interval_ms,
        )))
        .fuse();

        // 启动 service event loop。
        loop {
            ::futures::select! {
                stream_request = self.stream_requests.select_next_some() => {
                    self.handle_stream_request_message(stream_request, self.stream_update_notifier.clone());
                }
                _ = progress_check_interval.select_next_some() => {
                    // 定时检查所有 data streams 的进度。
                    self.check_progress_of_all_data_streams().await;
                }
                notification = self.stream_update_listener.select_next_some() => {
                    // 收到 data stream 主动通知时立即检查所有 stream。
                    trace!(LogSchema::new(LogEntry::CheckStreamProgress)
                            .message(&format!(
                                "Received update notification from: {:?}.",
                                notification.data_stream_id
                            ))
                        );
                    self.check_progress_of_all_data_streams().await;
                }
            }
        }
    }

    /// 返回当前缓存的全局 data summary 快照。
    fn get_global_data_summary(&self) -> GlobalDataSummary {
        self.global_data_summary.load().clone().deref().clone()
    }

    /// 处理客户端发送的新 stream request message。
    ///
    /// terminate 请求只影响已有 stream；其它请求会创建新 stream 并通过 oneshot 返回 listener 或错误。
    fn handle_stream_request_message(
        &mut self,
        request_message: StreamRequestMessage,
        stream_update_notifier: aptos_channel::Sender<(), StreamUpdateNotification>,
    ) {
        if let StreamRequest::TerminateStream(request) = request_message.stream_request {
            // 处理 stream 终止和可能的 notification feedback。
            if let Err(error) = self.process_terminate_stream_request(&request) {
                warn!(LogSchema::new(LogEntry::HandleTerminateRequest)
                    .event(LogEvent::Error)
                    .error(&error));
            }
            return;
        }

        // 处理新 stream 创建请求。
        let response = self.process_new_stream_request(&request_message, stream_update_notifier);
        if let Err(error) = &response {
            sample!(
                SampleRate::Duration(Duration::from_secs(STREAM_REQUEST_ERROR_LOG_FREQ_SECS)),
                warn!(LogSchema::new(LogEntry::HandleStreamRequest)
                    .event(LogEvent::Error)
                    .error(error));
            );
        }

        // 通过 oneshot 把创建结果发回客户端。
        if let Err(error) = request_message.response_sender.send(response) {
            warn!(LogSchema::new(LogEntry::RespondToStreamRequest)
                .event(LogEvent::Error)
                .message(&format!(
                    "Failed to send response for stream request: {:?}",
                    error
                )));
        }
    }

    /// 处理终止 data stream 的请求。
    ///
    /// TODO(joshlind): 如果该接口暴露给不可信客户端，需要为不正确终止或遗忘终止的客户端增加自动 GC。
    fn process_terminate_stream_request(
        &mut self,
        terminate_request: &TerminateStreamRequest,
    ) -> Result<(), Error> {
        // 读取 stream id 和可选反馈。
        let data_stream_id = &terminate_request.data_stream_id;
        let notification_and_feedback = &terminate_request.notification_and_feedback;

        // 按 feedback 类型更新 stream 终止指标。
        let feedback_label = match notification_and_feedback {
            Some(notification_and_feedback) => {
                notification_and_feedback.notification_feedback.get_label()
            },
            None => TERMINATE_NO_FEEDBACK,
        };
        metrics::increment_counter(&metrics::TERMINATE_DATA_STREAM, feedback_label);

        // 从 service 中移除 stream；drop `DataStream` 会 abort 其持有的后台任务。
        if let Some(data_stream) = self.data_streams.remove(data_stream_id) {
            info!(LogSchema::new(LogEntry::HandleTerminateRequest)
                .stream_id(*data_stream_id)
                .event(LogEvent::Success)
                .message(&format!(
                    "Terminating the data stream with ID: {:?}. Notification and feedback: {:?}",
                    data_stream_id, notification_and_feedback,
                )));

            // 如果客户端带有 notification feedback，则反馈给原 data client response。
            if let Some(notification_and_feedback) = notification_and_feedback {
                let notification_id = &notification_and_feedback.notification_id;
                let feedback = &notification_and_feedback.notification_feedback;
                if data_stream.sent_notification(notification_id) {
                    data_stream.handle_notification_feedback(notification_id, feedback)?;
                    Ok(())
                } else {
                    Err(Error::UnexpectedErrorEncountered(format!(
                        "Data stream ID: {:?} did not appear to send notification ID: {:?}",
                        data_stream_id, notification_id,
                    )))
                }
            } else {
                Ok(())
            }
        } else {
            Err(Error::UnexpectedErrorEncountered(format!(
                "Unable to find data stream with ID: {:?}. Notification and feedback: {:?}",
                data_stream_id, notification_and_feedback,
            )))
        }
    }

    /// 创建新 stream，并确认当前网络广告数据能够满足该 stream。
    fn process_new_stream_request(
        &mut self,
        request_message: &StreamRequestMessage,
        stream_update_notifier: aptos_channel::Sender<(), StreamUpdateNotification>,
    ) -> Result<DataStreamListener, Error> {
        // 更新 stream 创建指标。
        metrics::increment_counter(
            &metrics::CREATE_DATA_STREAM,
            request_message.stream_request.get_label(),
        );

        // 创建前同步刷新一次 summary，减少用陈旧广告拒绝请求的概率。
        refresh_global_data_summary(
            self.aptos_data_client.clone(),
            self.global_data_summary.clone(),
        );

        // 基于当前 advertised data 创建 data stream 和 listener。
        let stream_id = self.stream_id_generator.next();
        let advertised_data = self.get_global_data_summary().advertised_data.clone();
        let (data_stream, stream_listener) = DataStream::new(
            self.data_client_config,
            self.streaming_service_config,
            stream_id,
            &request_message.stream_request,
            stream_update_notifier,
            self.aptos_data_client.clone(),
            self.notification_id_generator.clone(),
            &advertised_data,
            self.time_service.clone(),
        )?;

        // 创建后立即检查当前 advertised data 是否覆盖 stream 所需范围。
        data_stream.ensure_data_is_available(&advertised_data)?;

        // 将 stream 存入内部映射，后续 progress check 按 id 推进。
        if self.data_streams.insert(stream_id, data_stream).is_some() {
            return Err(Error::UnexpectedErrorEncountered(format!(
                "Duplicate data stream found! This should not occur! ID: {:?}",
                stream_id,
            )));
        }
        info!(LogSchema::new(LogEntry::HandleStreamRequest)
            .stream_id(stream_id)
            .event(LogEvent::Success)
            .message(&format!(
                "Stream created for request: {:?}",
                request_message
            )));

        // 返回 listener 给客户端接收 data notifications。
        Ok(stream_listener)
    }

    /// 推进所有现存 data streams，并记录进度检查错误。
    async fn check_progress_of_all_data_streams(&mut self) {
        // 使用 id 快照避免遍历期间借用 `data_streams`，每个 stream 单独推进。
        let data_stream_ids = self.get_all_data_stream_ids();
        for data_stream_id in &data_stream_ids {
            if let Err(error) = self.update_progress_of_data_stream(data_stream_id).await {
                if matches!(error, Error::NoDataToFetch(_)) {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(NO_DATA_TO_FETCH_LOG_FREQ_SECS)),
                        info!(LogSchema::new(LogEntry::CheckStreamProgress)
                            .stream_id(*data_stream_id)
                            .event(LogEvent::Pending)
                            .error(&error))
                    );
                } else {
                    metrics::increment_counter(
                        &metrics::CHECK_STREAM_PROGRESS_ERROR,
                        error.get_label(),
                    );
                    warn!(LogSchema::new(LogEntry::CheckStreamProgress)
                        .stream_id(*data_stream_id)
                        .event(LogEvent::Error)
                        .error(&error));
                }
            }
        }

        // 更新当前活跃 stream 数。
        metrics::set_active_data_streams(data_stream_ids.len());
    }

    /// 推进单个 data stream 的请求和响应处理。
    ///
    /// 尚未初始化的 stream 会发送第一批 data client 请求；已经初始化的 stream 会处理已返回响应并补发请求。
    /// 如果 listener 已经被 drop 导致发送失败，stream 会被终止。
    async fn update_progress_of_data_stream(
        &mut self,
        data_stream_id: &DataStreamId,
    ) -> Result<(), Error> {
        let global_data_summary = self.get_global_data_summary();

        // listener drop 或 channel 关闭后，stream 已无法继续发送 notification，直接终止。
        let data_stream = self.get_data_stream(data_stream_id)?;
        if data_stream.send_failure() {
            info!(
                (LogSchema::new(LogEntry::TerminateStream)
                    .stream_id(*data_stream_id)
                    .event(LogEvent::Success)
                    .message("There was a send failure, terminating the stream."))
            );
            metrics::DATA_STREAM_SEND_FAILURE.inc();
            if self.data_streams.remove(data_stream_id).is_none() {
                return Err(Error::UnexpectedErrorEncountered(format!(
                    "Failed to terminate stream id {:?} for send failure! Stream not found.",
                    data_stream_id
                )));
            }
            return Ok(());
        }

        // 推进 stream：首次执行初始化请求队列，后续处理响应。
        if !data_stream.data_requests_initialized() {
            // 发送第一批 data client 请求。
            data_stream.initialize_data_requests(global_data_summary)?;
            info!(
                (LogSchema::new(LogEntry::InitializeStream)
                    .stream_id(*data_stream_id)
                    .event(LogEvent::Success)
                    .message("Data stream initialized."))
            );
        } else {
            // 处理已经返回的 data client responses，并按需继续 prefetch。
            data_stream
                .process_data_responses(global_data_summary)
                .await?;
        }

        Ok(())
    }

    fn get_all_data_stream_ids(&self) -> Vec<DataStreamId> {
        self.data_streams
            .keys()
            .cloned()
            .collect::<Vec<DataStreamId>>()
    }

    /// 返回指定 `data_stream_id` 对应的 data stream。
    ///
    /// 调用方通常已经基于 id 快照确认 stream 存在；若期间被终止，则返回错误。
    fn get_data_stream(
        &mut self,
        data_stream_id: &DataStreamId,
    ) -> Result<&mut DataStream<T>, Error> {
        self.data_streams.get_mut(data_stream_id).ok_or_else(|| {
            Error::UnexpectedErrorEncountered(format!(
                "Expected a data stream with ID: {:?}, but found None!",
                data_stream_id
            ))
        })
    }
}

/// spawn 周期性刷新全局 data summary 的后台任务。
fn spawn_global_data_summary_refresher<T: AptosDataClientInterface + Send + Clone + 'static>(
    data_streaming_service_config: DataStreamingServiceConfig,
    aptos_data_client: T,
    cached_global_data_summary: Arc<ArcSwap<GlobalDataSummary>>,
) {
    tokio::spawn(async move {
        loop {
            // 刷新缓存 summary。
            refresh_global_data_summary(
                aptos_data_client.clone(),
                cached_global_data_summary.clone(),
            );

            // 等待下一次刷新周期。
            let sleep_duration_ms =
                data_streaming_service_config.global_summary_refresh_interval_ms;
            tokio::time::sleep(Duration::from_millis(sleep_duration_ms)).await;
        }
    });
}

/// 刷新全局 data summary 并更新缓存。
fn refresh_global_data_summary<T: AptosDataClientInterface + Send + Clone + 'static>(
    aptos_data_client: T,
    cached_global_data_summary: Arc<ArcSwap<GlobalDataSummary>>,
) {
    // 从 data client 获取 summary；成功后原子替换缓存。
    match fetch_global_data_summary(aptos_data_client) {
        Ok(global_data_summary) => {
            // 发布新的 summary 快照。
            cached_global_data_summary.store(Arc::new(global_data_summary));
        },
        Err(error) => {
            // 获取失败时采样记录并更新错误指标，保留旧缓存供现有 stream 使用。
            sample!(
                SampleRate::Duration(Duration::from_secs(GLOBAL_DATA_REFRESH_LOG_FREQ_SECS)),
                warn!(LogSchema::new(LogEntry::RefreshGlobalData)
                    .event(LogEvent::Error)
                    .error(&error))
            );
            metrics::increment_counter(&metrics::GLOBAL_DATA_SUMMARY_ERROR, error.get_label());
        },
    }
}

/// 从 data client 读取并验证全局 data summary。
fn fetch_global_data_summary<T: AptosDataClientInterface + Send + Clone + 'static>(
    aptos_data_client: T,
) -> Result<GlobalDataSummary, Error> {
    // 读取 data client 当前缓存的 summary。
    let global_data_summary = aptos_data_client.get_global_data_summary();

    // 空 summary 只采样记录；非空 summary 必须包含非零 chunk sizes。
    if global_data_summary.is_empty() {
        sample!(
            SampleRate::Duration(Duration::from_secs(GLOBAL_DATA_REFRESH_LOG_FREQ_SECS)),
            info!(LogSchema::new(LogEntry::RefreshGlobalData)
                .message("Latest global data summary is empty."))
        );
    } else {
        verify_optimal_chunk_sizes(&global_data_summary.optimal_chunk_sizes)?;
    }

    Ok(global_data_summary)
}

/// 验证所有 optimal chunk size 均非 0。
///
/// 非空 summary 里出现 0 chunk size 会让 stream engine 无法前进，因此作为 data client 响应无效处理。
fn verify_optimal_chunk_sizes(optimal_chunk_sizes: &OptimalChunkSizes) -> Result<(), Error> {
    if optimal_chunk_sizes.state_chunk_size == 0
        || optimal_chunk_sizes.epoch_chunk_size == 0
        || optimal_chunk_sizes.transaction_chunk_size == 0
        || optimal_chunk_sizes.transaction_output_chunk_size == 0
    {
        Err(Error::AptosDataClientResponseIsInvalid(format!(
            "Found at least one optimal chunk size of zero: {:?}",
            optimal_chunk_sizes
        )))
    } else {
        Ok(())
    }
}

/// streaming service 单元测试。
///
/// 测试放在本文件内，以便检查 service 的内部 stream map 和 notifier 状态。
#[cfg(test)]
mod streaming_service_tests {
    use crate::{
        data_stream::{DataStreamId, DataStreamListener},
        error::Error,
        streaming_client::{
            DataStreamingClient, GetAllStatesRequest, NotificationAndFeedback,
            NotificationFeedback, StreamRequest, StreamRequestMessage, TerminateStreamRequest,
        },
        streaming_service::StreamUpdateNotification,
        tests,
        tests::{
            streaming_service,
            utils::{
                get_data_notification, MIN_ADVERTISED_EPOCH_END, MIN_ADVERTISED_STATES,
                MIN_ADVERTISED_TRANSACTION_OUTPUT,
            },
        },
    };
    use aptos_channels::{aptos_channel, message_queues::QueueStyle};
    use aptos_config::config::DataStreamingServiceConfig;
    use futures::{
        channel::{oneshot, oneshot::Receiver},
        FutureExt, StreamExt,
    };
    use std::{
        ops::Add,
        time::{Duration, Instant},
    };
    use tokio::time::timeout;

    const MAX_STREAM_WAIT_SECS: u64 = 60;

    #[tokio::test(flavor = "multi_thread")]
    async fn test_check_stream_progress_update() {
        // 创建 progress check 间隔较长的 streaming service 配置。
        let streaming_service_config = DataStreamingServiceConfig {
            progress_check_interval_ms: 1_000_000,
            ..Default::default()
        };

        // 创建 streaming client 和 service。
        let (streaming_client, streaming_service) =
            streaming_service::create_streaming_client_and_server(
                Some(streaming_service_config),
                false,
                false,
                true,
                false,
            );

        // 获取 stream update notifier。
        let stream_update_notifier = streaming_service.stream_update_notifier.clone();

        // 启动 streaming service。
        tokio::spawn(streaming_service.start_service());

        // 请求 continuous output stream，并取得 listener。
        let mut stream_listener = streaming_client
            .continuously_stream_transaction_outputs(
                MIN_ADVERTISED_TRANSACTION_OUTPUT - 1,
                MIN_ADVERTISED_EPOCH_END,
                None,
            )
            .await
            .unwrap();

        // 从 stream 中读取第一个 data notification。
        let _ = get_data_notification(&mut stream_listener).await.unwrap();

        // 持续向 streaming service 发送 update notification，直到收到下一个 data notification。
        let wait_for_notification = async move {
            loop {
                // 向 streaming service 发送 update notification。
                stream_update_notifier
                    .push((), StreamUpdateNotification::new(0))
                    .unwrap();

                // 短暂等待，让 service 有机会处理通知。
                tokio::time::sleep(Duration::from_millis(100)).await;

                // 检查是否已收到 data notification。
                if get_data_notification(&mut stream_listener).await.is_ok() {
                    return; // 已收到 data notification，测试可以结束等待。
                }
            }
        };
        if let Err(error) = timeout(
            Duration::from_secs(MAX_STREAM_WAIT_SECS),
            wait_for_notification,
        )
        .await
        {
            panic!(
                "Failed to send update notification to streaming service: {:?}",
                error
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_drop_data_streams() {
        for enable_subscription_stream in [false, true] {
            // 创建新的 streaming service。
            let (_, mut streaming_service) =
                tests::streaming_service::create_streaming_client_and_server(
                    None,
                    false,
                    false,
                    true,
                    enable_subscription_stream,
                );

            // 创建多个 data streams。
            let num_data_streams = 10;
            let mut stream_ids = vec![];
            for _ in 0..num_data_streams {
                // 创建一个新的 data stream。
                let (new_stream_request, response_receiver) = create_new_stream_request();
                streaming_service.handle_stream_request_message(
                    new_stream_request,
                    create_stream_update_notifier(),
                );
                let data_stream_listener =
                    response_receiver.now_or_never().unwrap().unwrap().unwrap();
                let data_stream_id = data_stream_listener.data_stream_id;

                // 记录 data stream id，并 drop listener 模拟客户端断开。
                stream_ids.push(data_stream_id);
            }

            // 验证当前活跃 data stream 数量。
            assert_eq!(
                streaming_service.get_all_data_stream_ids().len(),
                num_data_streams
            );

            // 推进 streaming service，service 应检测到 listener 已 drop 并移除 streams。
            let timeout_deadline = Instant::now().add(Duration::from_secs(MAX_STREAM_WAIT_SECS));
            while Instant::now() < timeout_deadline {
                streaming_service.check_progress_of_all_data_streams().await;
                if streaming_service.get_all_data_stream_ids().is_empty() {
                    break; // 所有 streams 都已因 listener drop 被 service 清理。
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            // 验证 streams 已终止。
            if !streaming_service.get_all_data_stream_ids().is_empty() {
                panic!("The streaming service failed to drop the data streams!");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_terminate_data_streams() {
        for enable_subscription_stream in [false, true] {
            // 创建新的 streaming service。
            let (_, mut streaming_service) =
                tests::streaming_service::create_streaming_client_and_server(
                    None,
                    false,
                    false,
                    true,
                    enable_subscription_stream,
                );

            // 初始状态不应有 data streams。
            assert!(streaming_service.get_all_data_stream_ids().is_empty());

            // 创建多个 data streams。
            let num_data_streams = 10;
            let mut stream_ids_and_listeners = vec![];
            for _ in 0..num_data_streams {
                // 创建一个新的 data stream。
                let (new_stream_request, response_receiver) = create_new_stream_request();
                streaming_service.handle_stream_request_message(
                    new_stream_request,
                    create_stream_update_notifier(),
                );
                let data_stream_listener =
                    response_receiver.now_or_never().unwrap().unwrap().unwrap();
                let data_stream_id = data_stream_listener.data_stream_id;

                // 验证 streaming service 已持有该 data stream。
                let all_data_stream_ids = streaming_service.get_all_data_stream_ids();
                assert!(all_data_stream_ids.contains(&data_stream_id));

                // 记录 data stream id 和 listener。
                stream_ids_and_listeners.push((data_stream_id, data_stream_listener));
            }

            // 验证当前活跃 data stream 数量。
            assert_eq!(
                streaming_service.get_all_data_stream_ids().len(),
                num_data_streams
            );

            // 使用错误 id 尝试终止 stream，应返回错误。
            let terminate_stream_request = TerminateStreamRequest {
                data_stream_id: 1919123,
                notification_and_feedback: None,
            };
            streaming_service
                .process_terminate_stream_request(&terminate_stream_request)
                .unwrap_err();

            // 终止所有 streams，并验证 service 不再持有它们。
            for (data_stream_id, _) in stream_ids_and_listeners {
                // 不带 feedback 终止 data stream。
                let (terminate_stream_request, _) =
                    create_terminate_stream_request(data_stream_id, None);
                streaming_service.handle_stream_request_message(
                    terminate_stream_request,
                    create_stream_update_notifier(),
                );

                // 验证 stream 已移除。
                let all_data_stream_ids = streaming_service.get_all_data_stream_ids();
                assert!(!all_data_stream_ids.contains(&data_stream_id));
            }

            // 验证没有剩余 data streams。
            assert!(streaming_service.get_all_data_stream_ids().is_empty());
        }
    }

    #[tokio::test]
    async fn test_terminate_data_streams_feedback() {
        // 即使 feedback 无效也应终止 stream，例如 notification id 不匹配。
        for enable_subscription_stream in [false, true] {
            for invalid_feedback in [false, true] {
                // 创建新的 streaming service。
                let (_, mut streaming_service) =
                    tests::streaming_service::create_streaming_client_and_server(
                        None,
                        false,
                        false,
                        true,
                        enable_subscription_stream,
                    );

                // 创建多个 data streams。
                let num_data_streams = 10;
                let mut stream_ids_and_listeners = vec![];
                for _ in 0..num_data_streams {
                    // 创建一个新的 data stream。
                    let (new_stream_request, response_receiver) = create_new_stream_request();
                    streaming_service.handle_stream_request_message(
                        new_stream_request,
                        create_stream_update_notifier(),
                    );
                    let data_stream_listener =
                        response_receiver.now_or_never().unwrap().unwrap().unwrap();
                    let data_stream_id = data_stream_listener.data_stream_id;

                    // 记录 data stream id 和 listener。
                    stream_ids_and_listeners.push((data_stream_id, data_stream_listener));
                }

                // 从每个 stream 读取一个 notification，然后终止 stream。
                for (data_stream_id, data_stream_listener) in &mut stream_ids_and_listeners {
                    let timeout_deadline =
                        Instant::now().add(Duration::from_secs(MAX_STREAM_WAIT_SECS));
                    while Instant::now() < timeout_deadline {
                        streaming_service.check_progress_of_all_data_streams().await;
                        if let Ok(data_notification) = timeout(
                            Duration::from_secs(1),
                            data_stream_listener.select_next_some(),
                        )
                        .await
                        {
                            // 终止 data stream。
                            let notification_id = if invalid_feedback {
                                10101010 // 故意使用无效 notification id，覆盖 feedback 不匹配路径。
                            } else {
                                data_notification.notification_id
                            };
                            let notification_and_feedback = Some(NotificationAndFeedback {
                                notification_id,
                                notification_feedback: NotificationFeedback::InvalidPayloadData,
                            });
                            let (terminate_stream_request, _) = create_terminate_stream_request(
                                *data_stream_id,
                                notification_and_feedback,
                            );
                            streaming_service.handle_stream_request_message(
                                terminate_stream_request,
                                create_stream_update_notifier(),
                            );

                            // 验证 stream 已移除。
                            let all_data_stream_ids = streaming_service.get_all_data_stream_ids();
                            assert!(!all_data_stream_ids.contains(data_stream_id));
                            break;
                        }
                    }
                }

                // 验证没有剩余 data streams。
                assert!(streaming_service.get_all_data_stream_ids().is_empty());
            }
        }
    }

    /// 创建请求全部 state values 的 stream request message。
    ///
    /// helper 同时返回 oneshot receiver，让测试可以同步观察 service 是否成功把请求转换为
    /// `DataStreamListener`。请求范围选择最小 advertised state，避免测试依赖额外存储数据。
    fn create_new_stream_request() -> (
        StreamRequestMessage,
        Receiver<Result<DataStreamListener, Error>>,
    ) {
        let stream_request = StreamRequest::GetAllStates(GetAllStatesRequest {
            version: MIN_ADVERTISED_STATES,
            start_index: 0,
        });
        create_request_message_and_receiver(stream_request)
    }

    /// 创建 terminate stream request message。
    ///
    /// `notification_and_feedback` 会原样带入终止请求，用来覆盖正常 feedback、无 feedback 和
    /// notification id 不匹配三类路径；service 无论 feedback 是否可用都必须释放对应 stream。
    fn create_terminate_stream_request(
        data_stream_id: DataStreamId,
        notification_and_feedback: Option<NotificationAndFeedback>,
    ) -> (
        StreamRequestMessage,
        Receiver<Result<DataStreamListener, Error>>,
    ) {
        let stream_request = StreamRequest::TerminateStream(TerminateStreamRequest {
            data_stream_id,
            notification_and_feedback,
        });
        create_request_message_and_receiver(stream_request)
    }

    /// 创建 stream request message 和 response receiver。
    ///
    /// `StreamRequestMessage` 通过 oneshot 把 listener 或错误回传给调用方。这里不启动异步任务，
    /// 测试直接调用 service handler 后轮询 receiver，从而避免调度时序影响断言。
    fn create_request_message_and_receiver(
        stream_request: StreamRequest,
    ) -> (
        StreamRequestMessage,
        Receiver<Result<DataStreamListener, Error>>,
    ) {
        let (response_sender, response_receiver) = oneshot::channel();
        let request_message = StreamRequestMessage {
            stream_request,
            response_sender,
        };
        (request_message, response_receiver)
    }

    /// 创建新的 stream update notifier，并立即 drop listener。
    ///
    /// 测试只需要 sender 满足 `DataStream` 构造参数；drop receiver 会使后续通知发送失败，
    /// 从而覆盖 service 在 listener 或 notifier 关闭时的清理行为。
    fn create_stream_update_notifier() -> aptos_channel::Sender<(), StreamUpdateNotification> {
        let (stream_update_notifier, _) = aptos_channel::new(QueueStyle::LIFO, 1, None);
        stream_update_notifier
    }
}
