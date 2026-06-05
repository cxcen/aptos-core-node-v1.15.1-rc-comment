// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    interface::AptosDataClientInterface,
    logging::{LogEntry, LogEvent, LogSchema},
    metrics,
};
use aptos_config::config::AptosDataClientConfig;
use aptos_logger::{info, sample, sample::SampleRate, warn};
use aptos_storage_interface::DbReader;
use aptos_time_service::{TimeService, TimeServiceTrait};
use futures::StreamExt;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

// 常量：latency monitor 的日志采样、追踪窗口和启动阈值。
const LATENCY_MONITOR_LOG_FREQ_SECS: u64 = 10;
const MAX_NUM_TRACKED_VERSION_ENTRIES: usize = 10_000;
const MAX_VERSION_LAG_TO_TOLERATE: u64 = 10_000;

/// 追踪新链上数据被网络看到和被本地同步所需时间的监控器。
///
/// monitor 周期性读取本地最高 synced version、block timestamp 和 data client 的最高 advertised
/// version。它只记录观测延迟，不影响同步进度；如果本地 synced version 长时间没有前进，则通过
/// `ProgressChecker` panic，促使节点重启或暴露同步停滞问题。
pub struct LatencyMonitor {
    /// 已广告 version 到首次看到该 version 的元数据映射。
    ///
    /// `BTreeMap` 按 version 排序，便于在本地同步推进后用 `split_off()` 保留未同步部分。
    advertised_versions: BTreeMap<u64, AdvertisedVersionMetadata>,
    /// 本节点是否曾经追上过网络最新 advertised version。
    ///
    /// 追上之前不记录 seen-to-sync latency，避免启动追赶阶段的大 backlog 污染正常同步延迟指标。
    caught_up_to_latest: bool,
    /// 用于读取全局 advertised data summary 的 data client。
    data_client: Arc<dyn AptosDataClientInterface + Send + Sync>,
    /// monitor loop 两次执行之间的间隔。
    monitor_loop_interval: Duration,
    /// 没有同步进展达到该时长后触发 panic 的阈值。
    progress_check_max_stall_duration: Duration,
    /// 本地 storage 读接口，用于读取 synced version 和 block timestamp。
    storage: Arc<dyn DbReader>,
    /// 时间源，支持生产时间和测试 mock 时间。
    time_service: TimeService,
}

impl LatencyMonitor {
    pub fn new(
        data_client_config: Arc<AptosDataClientConfig>,
        data_client: Arc<dyn AptosDataClientInterface + Send + Sync>,
        storage: Arc<dyn DbReader>,
        time_service: TimeService,
    ) -> Self {
        let monitor_loop_interval =
            Duration::from_millis(data_client_config.latency_monitor_loop_interval_ms);
        let progress_check_max_stall_duration =
            Duration::from_secs(data_client_config.progress_check_max_stall_time_secs);

        Self {
            advertised_versions: BTreeMap::new(),
            caught_up_to_latest: false,
            data_client,
            monitor_loop_interval,
            progress_check_max_stall_duration,
            storage,
            time_service,
        }
    }

    /// 启动 latency monitor，并周期性更新同步延迟指标。
    ///
    /// 该函数是无限循环，依赖 runtime shutdown 结束。每轮读取本地同步高度、检查是否停滞、
    /// 更新已同步 version 的延迟指标，再记录最新 advertised version 的首次看到时间。
    pub async fn start_latency_monitor(mut self) {
        info!(
            (LogSchema::new(LogEntry::LatencyMonitor)
                .message("Starting the Aptos data client latency monitor!"))
        );

        // 创建 monitor loop ticker。
        let loop_ticker = self.time_service.interval(self.monitor_loop_interval);
        futures::pin_mut!(loop_ticker);

        // 创建 progress checker，用于发现本地同步长期不前进。
        let mut progress_checker = ProgressChecker::new(
            self.time_service.clone(),
            self.progress_check_max_stall_duration,
        );

        // 启动无限 monitor loop。
        loop {
            // 等待下一次采样。
            loop_ticker.next().await;

            // 从 storage 读取本地最高 synced version。
            let highest_synced_version = match self.storage.ensure_synced_version() {
                Ok(version) => version,
                Err(error) => {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(LATENCY_MONITOR_LOG_FREQ_SECS)),
                        warn!(
                            (LogSchema::new(LogEntry::LatencyMonitor)
                                .event(LogEvent::StorageReadFailed)
                                .message(&format!("Unable to read the highest synced version: {:?}", error)))
                        );
                    );
                    continue; // 读取失败时跳过本轮。
                },
            };

            // 检查本地同步是否持续推进，长期停滞会 panic。
            progress_checker.check_syncing_progress(highest_synced_version);

            // 读取最高 synced version 对应的 block timestamp。
            let latest_block_timestamp_usecs = match self
                .storage
                .get_block_timestamp(highest_synced_version)
            {
                Ok(block_timestamp_usecs) => block_timestamp_usecs,
                Err(error) => {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(LATENCY_MONITOR_LOG_FREQ_SECS)),
                        warn!(
                            (LogSchema::new(LogEntry::LatencyMonitor)
                                .event(LogEvent::StorageReadFailed)
                                .message(&format!("Unable to read the latest block timestamp: {:?}", error)))
                        );
                    );
                    continue; // 读取失败时跳过本轮。
                },
            };

            // 更新当前 wall-clock 与最新 block timestamp 的差值。
            self.update_block_timestamp_lag(latest_block_timestamp_usecs);

            // 对已经同步完成的 advertised versions 更新 seen/propose 到 sync 的延迟指标。
            self.update_latency_metrics(highest_synced_version);

            // 从 data client 全局 summary 中读取网络最高 advertised version。
            let advertised_data = &self.data_client.get_global_data_summary().advertised_data;
            let highest_advertised_version = match advertised_data.highest_synced_ledger_info() {
                Some(ledger_info) => ledger_info.ledger_info().version(),
                None => {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(LATENCY_MONITOR_LOG_FREQ_SECS)),
                        warn!(
                            (LogSchema::new(LogEntry::LatencyMonitor)
                                .event(LogEvent::AggregateSummary)
                                .message("Unable to get the highest advertised version!"))
                        );
                    );
                    continue; // 没有 advertised version 时跳过本轮。
                },
            };

            // 记录本轮看到的最高 advertised version。
            self.update_advertised_version_timestamps(
                highest_synced_version,
                highest_advertised_version,
            );
        }
    }

    /// 更新 block timestamp lag 指标。
    ///
    /// lag 是当前时间与最高 synced block timestamp 的差值，使用 saturating subtraction 防止测试时间或
    /// 远端时间异常导致负数。
    fn update_block_timestamp_lag(&self, latest_block_timestamp_usecs: u64) {
        // 获取当前 Unix 时间，单位为微秒。
        let timestamp_now_usecs = self.get_timestamp_now_usecs();

        // 计算 timestamp lag，若 block timestamp 在未来则饱和为 0。
        let timestamp_lag_usecs = timestamp_now_usecs.saturating_sub(latest_block_timestamp_usecs);
        let timestamp_lag_duration = Duration::from_micros(timestamp_lag_usecs);

        // 写入同步延迟 histogram。
        metrics::observe_value_with_label(
            &metrics::SYNC_LATENCIES,
            metrics::BLOCK_TIMESTAMP_LAG_LABEL,
            timestamp_lag_duration.as_secs_f64(),
        );
    }

    /// 为所有已经本地同步完成的 advertised versions 更新延迟指标。
    ///
    /// `advertised_versions` 会被拆分：`<= highest_synced_version` 的部分用于上报指标，
    /// `> highest_synced_version` 的部分保留下来等待未来同步完成。
    fn update_latency_metrics(&mut self, highest_synced_version: u64) {
        // 按最高 synced version 拆出尚未同步的 advertised versions。
        let unsynced_advertised_versions = self
            .advertised_versions
            .split_off(&(highest_synced_version + 1));

        // 对已经同步完成的 advertised versions 写入延迟指标。
        for (synced_version, advertised_version_metadata) in self.advertised_versions.iter() {
            // 记录从首次看到 advertised version 到本地同步完成的耗时。
            let duration_from_seen_to_synced = calculate_duration_from_seen_to_synced(
                advertised_version_metadata,
                self.time_service.clone(),
            );
            metrics::observe_value_with_label(
                &metrics::SYNC_LATENCIES,
                metrics::SEEN_TO_SYNC_LATENCY_LABEL,
                duration_from_seen_to_synced.as_secs_f64(),
            );

            // 读取该 version 的 block timestamp，计算提案时间到看到/同步的耗时。
            match self.storage.get_block_timestamp(*synced_version) {
                Ok(block_timestamp_usecs) => {
                    // 记录从 block timestamp 到首次看到 advertised version 的耗时。
                    let seen_timestamp_usecs = advertised_version_metadata.seen_timestamp_usecs;
                    if let Some(duration_from_propose_to_seen) = calculate_duration_from_proposal(
                        block_timestamp_usecs,
                        seen_timestamp_usecs,
                    ) {
                        metrics::observe_value_with_label(
                            &metrics::SYNC_LATENCIES,
                            metrics::PROPOSE_TO_SEEN_LATENCY_LABEL,
                            duration_from_propose_to_seen.as_secs_f64(),
                        );
                    }

                    // 记录从 block timestamp 到当前同步完成观测时间的耗时。
                    let timestamp_now_usecs = self.get_timestamp_now_usecs();
                    if let Some(duration_from_propose_to_sync) =
                        calculate_duration_from_proposal(block_timestamp_usecs, timestamp_now_usecs)
                    {
                        metrics::observe_value_with_label(
                            &metrics::SYNC_LATENCIES,
                            metrics::PROPOSE_TO_SYNC_LATENCY_LABEL,
                            duration_from_propose_to_sync.as_secs_f64(),
                        );
                    }
                },
                Err(error) => {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(LATENCY_MONITOR_LOG_FREQ_SECS)),
                        warn!(
                            (LogSchema::new(LogEntry::LatencyMonitor)
                                .event(LogEvent::StorageReadFailed)
                                .message(&format!("Unable to read the block timestamp for version {}: {:?}", synced_version, error)))
                        );
                    );
                },
            }
        }

        // 只保留仍未同步完成的 advertised versions。
        self.advertised_versions = unsynced_advertised_versions;
    }

    /// 插入最新看到的 advertised version timestamp，并清理过旧条目。
    ///
    /// 在节点第一次追上网络最新高度之前不记录 latency，避免启动追赶阶段的延迟被当作稳态同步延迟。
    /// 插入后如果追踪窗口超过上限，会删除最低 version 的条目。
    fn update_advertised_version_timestamps(
        &mut self,
        highest_synced_version: u64,
        highest_advertised_version: u64,
    ) {
        // 追赶阶段：只有本地最高 synced version 接近 advertised version 后才开始记录。
        if !self.caught_up_to_latest {
            if highest_synced_version + MAX_VERSION_LAG_TO_TOLERATE >= highest_advertised_version {
                info!(
                    (LogSchema::new(LogEntry::LatencyMonitor)
                        .event(LogEvent::CaughtUpToLatest)
                        .message(
                            "We've caught up to the latest version! Starting the latency monitor."
                        ))
                );
                self.caught_up_to_latest = true; // 已追上网络最新高度附近。
            } else {
                sample!(
                    SampleRate::Duration(Duration::from_secs(LATENCY_MONITOR_LOG_FREQ_SECS)),
                    info!(
                        (LogSchema::new(LogEntry::LatencyMonitor)
                            .event(LogEvent::WaitingForCatchup)
                            .message("Waiting for the node to catch up to the latest version before starting the latency monitor."))
                    );
                );

                return; // 仍在追赶阶段，本轮不记录 advertised version timestamp。
            }
        }

        // 同时记录 monotonic instant 和 Unix timestamp，满足不同延迟计算需求。
        let time_now_instant = self.time_service.now();
        let timestamp_now_usecs = self.get_timestamp_now_usecs();

        // 如果本地已经同步到该 version，则后续 seen-to-sync 延迟应记为 0。
        let seen_after_sync = highest_synced_version >= highest_advertised_version;
        let advertised_version_metadata =
            AdvertisedVersionMetadata::new(time_now_instant, timestamp_now_usecs, seen_after_sync);

        // 插入或覆盖该 advertised version 的首次看到元数据。
        self.advertised_versions
            .insert(highest_advertised_version, advertised_version_metadata);

        // 超过窗口大小时删除最低 version，保持内存有界。
        while self.advertised_versions.len() > MAX_NUM_TRACKED_VERSION_ENTRIES {
            // `BTreeMap` 按 version 排序，`pop_first()` 删除最旧 version。
            self.advertised_versions.pop_first();
        }
    }

    /// 返回当前 Unix timestamp，单位为微秒。
    fn get_timestamp_now_usecs(&self) -> u64 {
        self.time_service.now_unix_time().as_micros() as u64
    }
}

/// 跟踪本地同步进度并在长期停滞时 panic 的检查器。
///
/// 该检查器只观察 `highest_synced_version` 是否前进，不判断具体数据内容。panic 代表节点同步循环
/// 可能卡死，需要进程级处理。
struct ProgressChecker {
    /// 最近一次观察到同步进展的时间。
    last_sync_progress_time: Instant,
    /// 已观察到的最高 synced version。
    highest_synced_version: u64,
    /// 没有任何 version 进展达到该时长后触发 panic。
    progress_check_max_stall_duration: Duration,
    /// 用于计算停滞时长的时间源。
    time_service: TimeService,
}

impl ProgressChecker {
    fn new(time_service: TimeService, progress_check_max_stall_duration: Duration) -> Self {
        Self {
            last_sync_progress_time: time_service.now(),
            highest_synced_version: 0,
            progress_check_max_stall_duration,
            time_service,
        }
    }

    /// 确认自上次检查以来同步有进展，或尚未超过最大停滞时间。
    ///
    /// 若 `highest_synced_version` 增加，会重置停滞计时；否则比较当前时间与最近进展时间，
    /// 超过阈值时 panic。
    fn check_syncing_progress(&mut self, highest_synced_version: u64) {
        // 首先检查最高 synced version 是否前进。
        let time_now = self.time_service.now();
        if highest_synced_version > self.highest_synced_version {
            // 已有进展，重置停滞计时和最高版本。
            self.last_sync_progress_time = time_now;
            self.highest_synced_version = highest_synced_version;
            return;
        }

        // 没有进展时检查停滞时间是否超过阈值。
        let elapsed_time = time_now.duration_since(self.last_sync_progress_time);
        if elapsed_time >= self.progress_check_max_stall_duration {
            panic!(
                "No syncing progress has been made for {:?}! Highest synced version: {}. \
                We recommend restarting the node and checking if the issue persists.",
                elapsed_time, highest_synced_version
            );
        }
    }
}

/// 单个 advertised version 的首次看到元数据。
///
/// 同时保存 `Instant` 和 Unix 微秒 timestamp：前者用于 monotonic duration，后者用于与 block
/// timestamp 对齐。`TimeService` 没有可靠的双向转换接口，因此两个时间表示都必须保留。
#[derive(Clone, Debug, Eq, PartialEq)]
struct AdvertisedVersionMetadata {
    /// 首次看到该 version 时的 monotonic instant。
    pub seen_time_instant: Instant,
    /// 首次看到该 version 时的 Unix timestamp，单位为微秒。
    pub seen_timestamp_usecs: u64,
    /// 该 version 是否是在本地已经同步后才被 advertised summary 看到。
    pub seen_after_sync: bool,
}

impl AdvertisedVersionMetadata {
    pub fn new(
        seen_time_instant: Instant,
        seen_timestamp_usecs: u64,
        seen_after_sync: bool,
    ) -> Self {
        Self {
            seen_time_instant,
            seen_timestamp_usecs,
            seen_after_sync,
        }
    }
}

/// 计算从首次看到 advertised version 到本地同步完成的耗时。
///
/// 如果该 version 被看到时本地已经同步完成，返回 0，避免把 summary 滞后误记为同步耗时。
fn calculate_duration_from_seen_to_synced(
    advertised_version_metadata: &AdvertisedVersionMetadata,
    time_service: TimeService,
) -> Duration {
    if advertised_version_metadata.seen_after_sync {
        Duration::from_secs(0)
    } else {
        time_service
            .now()
            .duration_since(advertised_version_metadata.seen_time_instant)
    }
}

/// 计算从 proposal/block timestamp 到给定 timestamp 的耗时。
///
/// 两个 timestamp 都必须是 Unix epoch 以来的微秒数。如果 proposal timestamp 晚于给定时间，
/// 说明时钟或数据异常，函数采样记录警告并返回 `None`。
fn calculate_duration_from_proposal(
    propose_timestamp_usecs: u64,
    given_timestamp_usecs: u64,
) -> Option<Duration> {
    if given_timestamp_usecs >= propose_timestamp_usecs {
        Some(Duration::from_micros(
            given_timestamp_usecs - propose_timestamp_usecs,
        ))
    } else {
        // proposal timestamp 在未来，采样记录后返回 `None`。
        sample!(
            SampleRate::Duration(Duration::from_secs(LATENCY_MONITOR_LOG_FREQ_SECS)),
            warn!(
                (LogSchema::new(LogEntry::LatencyMonitor)
                    .event(LogEvent::UnexpectedError)
                    .message("The propose timestamp is ahead of the given timestamp!"))
            );
        );
        None
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        latency_monitor,
        latency_monitor::{
            calculate_duration_from_proposal, calculate_duration_from_seen_to_synced,
            AdvertisedVersionMetadata, LatencyMonitor, MAX_NUM_TRACKED_VERSION_ENTRIES,
            MAX_VERSION_LAG_TO_TOLERATE,
        },
        tests::mock::{create_mock_data_client, create_mock_db_reader},
    };
    use aptos_config::config::AptosDataClientConfig;
    use aptos_time_service::{TimeService, TimeServiceTrait};
    use std::{sync::Arc, time::Duration};

    #[test]
    fn test_calculate_duration_from_proposal() {
        // proposal time 早于给定时间时，应返回正 duration。
        let propose_timestamp_usecs = 100;
        let given_timestamp_usecs = 200;
        let calculated_duration =
            calculate_duration_from_proposal(propose_timestamp_usecs, given_timestamp_usecs);
        assert_eq!(
            calculated_duration,
            Some(Duration::from_micros(
                given_timestamp_usecs - propose_timestamp_usecs
            ))
        );

        // proposal time 等于给定时间时，应返回 0。
        let timestamp_usecs = 100_000;
        let calculated_duration =
            calculate_duration_from_proposal(timestamp_usecs, timestamp_usecs);
        assert_eq!(calculated_duration, Some(Duration::from_micros(0)));

        // proposal time 晚于给定时间时，应返回 `None`。
        let propose_timestamp_usecs = 100_000_001;
        let given_timestamp_usecs = 100_000_000;
        let calculated_duration =
            calculate_duration_from_proposal(propose_timestamp_usecs, given_timestamp_usecs);
        assert_eq!(calculated_duration, None);
    }

    #[test]
    fn test_calculate_duration_from_seen_to_synced() {
        // 构造“本地已同步后才看到广告”的 metadata。
        let time_service = TimeService::mock();
        let advertised_version_metadata = AdvertisedVersionMetadata::new(
            time_service.now(),
            time_service.now_unix_time().as_micros() as u64,
            true,
        );

        // 推进 mock 时间。
        elapse_time_ms(time_service.clone(), 1000);

        // 已同步后才看到广告时，seen-to-sync duration 应为 0。
        let duration_from_seen_to_synced = calculate_duration_from_seen_to_synced(
            &advertised_version_metadata,
            time_service.clone(),
        );
        assert_eq!(duration_from_seen_to_synced, Duration::from_secs(0));

        // 构造“看到广告时尚未同步”的 metadata。
        let advertised_version_metadata = AdvertisedVersionMetadata::new(
            time_service.now(),
            time_service.now_unix_time().as_micros() as u64,
            false,
        );

        // 推进 mock 时间。
        let elapsed_time_ms = 1000;
        elapse_time_ms(time_service.clone(), elapsed_time_ms);

        // seen-to-sync duration 应等于推进的时间。
        let duration_from_seen_to_synced =
            calculate_duration_from_seen_to_synced(&advertised_version_metadata, time_service);
        assert_eq!(
            duration_from_seen_to_synced,
            Duration::from_millis(elapsed_time_ms)
        );
    }

    #[tokio::test]
    async fn test_advertised_version_timestamps() {
        // 创建 latency monitor。
        let (time_service, mut latency_monitor) = create_latency_monitor();

        // 初始状态尚未追上网络，也没有 tracked version。
        assert!(!latency_monitor.caught_up_to_latest);
        verify_advertised_version_timestamps_length(&mut latency_monitor, 0);

        // advertised version 领先过多时更新 timestamp。
        let highest_advertised_version = MAX_VERSION_LAG_TO_TOLERATE + 100;
        let highest_synced_version = 0;
        latency_monitor.update_advertised_version_timestamps(
            highest_synced_version,
            highest_advertised_version,
        );

        // sync lag 过大，仍不应开始追踪 latency。
        assert!(!latency_monitor.caught_up_to_latest);
        verify_advertised_version_timestamps_length(&mut latency_monitor, 0);

        // 将 synced version 推近 advertised version，再次更新 timestamp。
        let mut highest_advertised_version = MAX_VERSION_LAG_TO_TOLERATE + 100;
        let highest_synced_version = 100;
        latency_monitor.update_advertised_version_timestamps(
            highest_synced_version,
            highest_advertised_version,
        );

        // 达到容忍 lag 后应进入已追上状态并开始追踪。
        assert!(latency_monitor.caught_up_to_latest);
        verify_advertised_version_timestamps_length(&mut latency_monitor, 1);

        // 验证最高 advertised version 的 metadata。
        let advertised_version_metadata =
            get_advertised_version_metadata(&mut latency_monitor, &highest_advertised_version);
        assert_eq!(advertised_version_metadata, AdvertisedVersionMetadata {
            seen_time_instant: time_service.now(),
            seen_timestamp_usecs: time_service.now_unix_time().as_micros() as u64,
            seen_after_sync: false,
        });

        // 推进时间，制造下一次看到 version 的 timestamp 差异。
        elapse_time_ms(time_service.clone(), 1000);

        // 再次更新 advertised version timestamps。
        highest_advertised_version += 100;
        latency_monitor.update_advertised_version_timestamps(
            highest_synced_version,
            highest_advertised_version,
        );

        // 验证追踪的 version 数量。
        verify_advertised_version_timestamps_length(&mut latency_monitor, 2);

        // 验证新的最高 advertised version metadata。
        let advertised_version_metadata =
            get_advertised_version_metadata(&mut latency_monitor, &highest_advertised_version);
        assert_eq!(advertised_version_metadata, AdvertisedVersionMetadata {
            seen_time_instant: time_service.now(),
            seen_timestamp_usecs: time_service.now_unix_time().as_micros() as u64,
            seen_after_sync: false,
        });
    }

    #[tokio::test]
    async fn test_advertised_version_timestamps_garbage_collection() {
        // 创建 latency monitor，并手动标记为已追上网络。
        let (time_service, mut latency_monitor) = create_latency_monitor();
        latency_monitor.caught_up_to_latest = true;

        // 插入远超上限数量的 advertised versions。
        let num_advertised_versions = MAX_NUM_TRACKED_VERSION_ENTRIES as u64 * 5;
        for advertised_version in 0..num_advertised_versions {
            latency_monitor.update_advertised_version_timestamps(0, advertised_version);
        }

        // 只应保留窗口上限数量的 version，说明 GC 已生效。
        verify_advertised_version_timestamps_length(
            &mut latency_monitor,
            MAX_NUM_TRACKED_VERSION_ENTRIES as u64,
        );

        // 同步到所有 tracked versions 后，latency 更新应清空追踪表。
        latency_monitor.update_latency_metrics(num_advertised_versions);
        verify_advertised_version_timestamps_length(&mut latency_monitor, 0);

        // 再次插入远超窗口上限的 advertised versions。
        let start_time_usecs = time_service.now_unix_time().as_micros() as u64;
        for advertised_version in 0..num_advertised_versions {
            // 每个 version 间推进 1 ms。
            elapse_time_ms(time_service.clone(), 1);

            // 插入新的 advertised version timestamp。
            latency_monitor.update_advertised_version_timestamps(0, advertised_version);
        }

        // 验证保留窗口内的 timestamp 按预期填充。
        let lowest_tracked_version =
            num_advertised_versions - (MAX_NUM_TRACKED_VERSION_ENTRIES as u64);
        for advertised_version in lowest_tracked_version..num_advertised_versions {
            let advertised_version_metadata =
                get_advertised_version_metadata(&mut latency_monitor, &advertised_version);
            assert_eq!(
                advertised_version_metadata.seen_timestamp_usecs,
                start_time_usecs + ((advertised_version + 1) * 1000)
            );
        }
    }

    #[tokio::test]
    async fn test_advertised_version_timestamps_seen_after_synced() {
        // 创建 latency monitor。
        let (time_service, mut latency_monitor) = create_latency_monitor();

        // 第一次更新 advertised version timestamp，使 monitor 进入追踪状态。
        let highest_advertised_version = MAX_VERSION_LAG_TO_TOLERATE + 100;
        let highest_synced_version = 100;
        latency_monitor.update_advertised_version_timestamps(
            highest_synced_version,
            highest_advertised_version,
        );

        // 验证当前最高 advertised version metadata。
        verify_advertised_version_timestamps_length(&mut latency_monitor, 1);
        let advertised_version_metadata =
            get_advertised_version_metadata(&mut latency_monitor, &highest_advertised_version);
        assert_eq!(advertised_version_metadata, AdvertisedVersionMetadata {
            seen_time_instant: time_service.now(),
            seen_timestamp_usecs: time_service.now_unix_time().as_micros() as u64,
            seen_after_sync: false,
        });

        // 推进 mock 时间。
        elapse_time_ms(time_service.clone(), 1000);

        // 再次更新 advertised version timestamps，此时 highest synced version 等于 advertised version。
        let highest_advertised_version = MAX_VERSION_LAG_TO_TOLERATE + 200;
        let highest_synced_version = highest_advertised_version;
        latency_monitor.update_advertised_version_timestamps(
            highest_synced_version,
            highest_advertised_version,
        );

        // 验证追踪数量增长。
        verify_advertised_version_timestamps_length(&mut latency_monitor, 2);

        // 验证该 version 被标记为 seen-after-sync。
        let advertised_version_metadata =
            get_advertised_version_metadata(&mut latency_monitor, &highest_advertised_version);
        assert_eq!(advertised_version_metadata, AdvertisedVersionMetadata {
            seen_time_instant: time_service.now(),
            seen_timestamp_usecs: time_service.now_unix_time().as_micros() as u64,
            seen_after_sync: true,
        });

        // 再次更新 advertised version timestamps，此时 synced version 超过 advertised version。
        let highest_advertised_version = MAX_VERSION_LAG_TO_TOLERATE + 300;
        let highest_synced_version = highest_advertised_version + 100;
        latency_monitor.update_advertised_version_timestamps(
            highest_synced_version,
            highest_advertised_version,
        );

        // 验证追踪数量继续增长。
        verify_advertised_version_timestamps_length(&mut latency_monitor, 3);

        // 验证该 version 仍被标记为 seen-after-sync。
        let advertised_version_metadata =
            get_advertised_version_metadata(&mut latency_monitor, &highest_advertised_version);
        assert_eq!(advertised_version_metadata, AdvertisedVersionMetadata {
            seen_time_instant: time_service.now(),
            seen_timestamp_usecs: time_service.now_unix_time().as_micros() as u64,
            seen_after_sync: true,
        });
    }

    #[tokio::test]
    async fn test_advertised_version_timestamps_split() {
        // 创建 latency monitor，并标记为已追上网络。
        let (time_service, mut latency_monitor) = create_latency_monitor();
        latency_monitor.caught_up_to_latest = true;

        // 连续插入多个 advertised versions。
        let time_service = time_service.into_mock();
        let num_advertised_versions = 100;
        for advertised_version in 0..num_advertised_versions {
            // 每次插入前推进 1 ms。
            time_service.advance_ms(1);

            // 插入新的 advertised version timestamp。
            latency_monitor.update_advertised_version_timestamps(0, advertised_version + 1);
        }

        // 验证追踪数量等于插入数量。
        verify_advertised_version_timestamps_length(&mut latency_monitor, num_advertised_versions);

        // 只同步前半部分 advertised versions，更新 latency metrics。
        let highest_synced_version = 50;
        latency_monitor.update_latency_metrics(highest_synced_version);

        // 验证只保留尚未同步的后半部分。
        let expected_num_tracked_versions = 50;
        verify_advertised_version_timestamps_length(
            &mut latency_monitor,
            expected_num_tracked_versions,
        );

        // 同步到接近末尾，更新 latency metrics。
        let highest_synced_version = 98;
        latency_monitor.update_latency_metrics(highest_synced_version);

        // 验证只剩最后少量未同步版本。
        let expected_num_tracked_versions = 2;
        verify_advertised_version_timestamps_length(
            &mut latency_monitor,
            expected_num_tracked_versions,
        );

        // 同步所有 advertised versions 后更新 latency metrics。
        let highest_synced_version = 100;
        latency_monitor.update_latency_metrics(highest_synced_version);

        // 所有 tracked versions 都应被清空。
        verify_advertised_version_timestamps_length(&mut latency_monitor, 0);

        // 插入一个已经同步到 advertised version 的条目。
        latency_monitor.update_advertised_version_timestamps(200, 200);

        // 验证新条目被追踪。
        verify_advertised_version_timestamps_length(&mut latency_monitor, 1);
    }

    #[tokio::test]
    async fn test_progress_check_healthy() {
        // 创建 progress checker。
        let time_service = TimeService::mock();
        let progress_check_max_stall_duration = Duration::from_secs(1); // 1 秒。
        let mut progress_checker = latency_monitor::ProgressChecker::new(
            time_service.clone(),
            progress_check_max_stall_duration,
        );

        // 版本持续增长时应持续重置停滞计时。
        let max_synced_version = 10;
        for highest_synced_version in 1..=max_synced_version {
            // 每轮推进 2 秒。
            elapse_time_ms(time_service.clone(), 2000);

            // 因为 version 前进，应通过检查。
            progress_checker.check_syncing_progress(highest_synced_version);
        }

        // 无进展 0.5 秒，未超过阈值，不应 panic。
        elapse_time_ms(time_service.clone(), 500);
        progress_checker.check_syncing_progress(max_synced_version);

        // 再无进展 0.4 秒，累计仍低于阈值，不应 panic。
        elapse_time_ms(time_service.clone(), 400);
        progress_checker.check_syncing_progress(max_synced_version);

        // 再无进展 0.09 秒，仍未达到阈值，不应 panic。
        elapse_time_ms(time_service.clone(), 90);
        progress_checker.check_syncing_progress(max_synced_version);

        // 超过阈值前如果 version 前进，应重置状态并避免 panic。
        elapse_time_ms(time_service.clone(), 1000);
        progress_checker.check_syncing_progress(max_synced_version + 1);
    }

    #[tokio::test]
    #[should_panic(expected = "No syncing progress has been made for 1.1s!")]
    async fn test_progress_check_panic() {
        // 创建 progress checker。
        let time_service = TimeService::mock();
        let progress_check_max_stall_duration = Duration::from_secs(1); // 1 秒。
        let mut progress_checker = latency_monitor::ProgressChecker::new(
            time_service.clone(),
            progress_check_max_stall_duration,
        );

        // 首次报告进展后推进 0.5 秒，不应 panic。
        let max_synced_version = 10;
        elapse_time_ms(time_service.clone(), 500);
        progress_checker.check_syncing_progress(max_synced_version);

        // 累计无进展 0.5 秒，未超过阈值，不应 panic。
        elapse_time_ms(time_service.clone(), 500);
        progress_checker.check_syncing_progress(max_synced_version);

        // 累计无进展 0.9 秒，仍不应 panic。
        elapse_time_ms(time_service.clone(), 400);
        progress_checker.check_syncing_progress(max_synced_version);

        // 累计无进展超过阈值，应触发 panic。
        elapse_time_ms(time_service.clone(), 200);
        progress_checker.check_syncing_progress(max_synced_version);
    }

    /// 创建测试用 latency monitor。
    fn create_latency_monitor() -> (TimeService, LatencyMonitor) {
        let data_client_config = Arc::new(AptosDataClientConfig::default());
        let data_client = create_mock_data_client();
        let storage = create_mock_db_reader();
        let time_service = TimeService::mock();
        let latency_monitor = latency_monitor::LatencyMonitor::new(
            data_client_config,
            data_client.clone(),
            storage.clone(),
            time_service.clone(),
        );

        (time_service, latency_monitor)
    }

    /// 在指定 time service 上推进给定毫秒数。
    fn elapse_time_ms(time_service: TimeService, time_ms: u64) {
        time_service.into_mock().advance_ms(time_ms);
    }

    /// 返回指定 version 的 advertised metadata。
    fn get_advertised_version_metadata(
        latency_monitor: &mut LatencyMonitor,
        highest_advertised_version: &u64,
    ) -> AdvertisedVersionMetadata {
        latency_monitor
            .advertised_versions
            .get(highest_advertised_version)
            .unwrap()
            .clone()
    }

    /// 验证 advertised version timestamp 表长度。
    fn verify_advertised_version_timestamps_length(
        latency_monitor: &mut LatencyMonitor,
        expected_length: u64,
    ) {
        assert_eq!(
            latency_monitor.advertised_versions.len(),
            expected_length as usize
        );
    }
}
