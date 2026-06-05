// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::consensus_observer::common::{
    error::Error,
    logging::{LogEntry, LogSchema},
};
use aptos_config::config::ConsensusObserverConfig;
use aptos_logger::warn;
use aptos_storage_interface::DbReader;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{ledger_info::LedgerInfoWithSignatures, transaction::Version};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// consensus observer fallback 模式的触发判定器。
///
/// observer 正常依赖 publisher 推送共识数据；当本地 DB 提交版本停滞或落后网络过多
/// 时，该 manager 返回错误，让上层切换到 state sync fallback。它只观察存储进度，
/// 不直接执行同步。
pub struct ObserverFallbackManager {
    // observer 配置，包含启动宽限期、进度阈值和落后阈值。
    consensus_observer_config: ConsensusObserverConfig,

    // storage 读句柄，用于读取最新提交版本和 block timestamp。
    db_reader: Arc<dyn DbReader>,

    // 已观察到的最高同步版本，以及首次/最近看到该最高版本的时间。
    highest_synced_version_and_time: (u64, Instant),

    // fallback manager 启动时间，用于启动宽限期。
    start_time: Instant,

    // 时间服务，用于进度和 timestamp lag 判断。
    time_service: TimeService,
}

impl ObserverFallbackManager {
    pub fn new(
        consensus_observer_config: ConsensusObserverConfig,
        db_reader: Arc<dyn DbReader>,
        time_service: TimeService,
    ) -> Self {
        // 记录当前时间作为启动和初始进度时间。
        let time_now = time_service.now();

        // 创建新的 fallback manager。
        Self {
            consensus_observer_config,
            db_reader,
            highest_synced_version_and_time: (0, time_now),
            start_time: time_now,
            time_service,
        }
    }

    /// 校验 DB 是否仍在提交新数据且没有明显落后。
    ///
    /// 返回错误表示 observer 路径已经无法可靠追赶，应进入 state sync fallback。
    pub fn check_syncing_progress(&mut self) -> Result<(), Error> {
        // 启动宽限期内不检查进度，避免节点刚启动时误触发 fallback。
        let time_now = self.time_service.now();
        let startup_period = Duration::from_millis(
            self.consensus_observer_config
                .observer_fallback_startup_period_ms,
        );
        if time_now.duration_since(self.start_time) < startup_period {
            return Ok(()); // 仍处于启动宽限期。
        }

        // 从存储读取最新 synced ledger info version。
        let latest_ledger_info_version =
            self.db_reader
                .get_latest_ledger_info_version()
                .map_err(|error| {
                    Error::UnexpectedError(format!(
                        "Failed to read highest synced version: {:?}",
                        error
                    ))
                })?;

        // 校验 synced version 是否持续增长。
        self.verify_increasing_sync_versions(latest_ledger_info_version, time_now)?;

        // 校验 block timestamp lag 是否在可接受范围内。
        self.verify_sync_lag_health(latest_ledger_info_version)
    }

    /// 校验 synced version 是否按预期增长。
    ///
    /// 如果版本长时间没有增加，返回错误触发 fallback。
    fn verify_increasing_sync_versions(
        &mut self,
        latest_ledger_info_version: Version,
        time_now: Instant,
    ) -> Result<(), Error> {
        // 比较当前存储版本和历史最高版本。
        let (highest_synced_version, highest_version_timestamp) =
            self.highest_synced_version_and_time;
        if latest_ledger_info_version <= highest_synced_version {
            // synced version 未增长，检查是否超过 fallback 进度阈值。
            let duration_since_highest_seen = time_now.duration_since(highest_version_timestamp);
            let fallback_threshold = Duration::from_millis(
                self.consensus_observer_config
                    .observer_fallback_progress_threshold_ms,
            );
            if duration_since_highest_seen > fallback_threshold {
                Err(Error::ObserverProgressStopped(format!(
                    "Consensus observer is not making progress! Highest synced version: {}, elapsed: {:?}",
                    highest_synced_version, duration_since_highest_seen
                )))
            } else {
                Ok(()) // 尚未超过 fallback 阈值。
            }
        } else {
            // synced version 增长，更新最高版本和观察时间。
            self.highest_synced_version_and_time = (latest_ledger_info_version, time_now);
            Ok(())
        }
    }

    /// 校验当前同步结果的 timestamp lag 是否在可接受范围内。
    fn verify_sync_lag_health(&self, latest_ledger_info_version: Version) -> Result<(), Error> {
        // 从存储读取最新 committed block timestamp。
        let latest_block_timestamp_usecs = match self
            .db_reader
            .get_block_timestamp(latest_ledger_info_version)
        {
            Ok(block_timestamp_usecs) => block_timestamp_usecs,
            Err(error) => {
                // 读取 timestamp 失败时仅记录告警，不直接触发 fallback。
                warn!(LogSchema::new(LogEntry::ConsensusObserver)
                    .message(&format!("Failed to read block timestamp: {:?}", error)));
                return Ok(());
            },
        };

        // 获取当前 Unix 时间（微秒）。
        let timestamp_now_usecs = self.time_service.now_unix_time().as_micros() as u64;

        // 计算 block timestamp lag，使用 saturating_sub 避免时钟偏移导致 underflow。
        let timestamp_lag_usecs = timestamp_now_usecs.saturating_sub(latest_block_timestamp_usecs);
        let timestamp_lag_duration = Duration::from_micros(timestamp_lag_usecs);

        // 超过 lag 阈值表示 observer 已明显落后，需要 fallback。
        let sync_lag_threshold_ms = self
            .consensus_observer_config
            .observer_fallback_sync_lag_threshold_ms;
        if timestamp_lag_duration > Duration::from_millis(sync_lag_threshold_ms) {
            return Err(Error::ObserverFallingBehind(format!(
                "Consensus observer is falling behind! Highest synced version: {}, sync lag: {:?}",
                latest_ledger_info_version, timestamp_lag_duration
            )));
        }

        Ok(())
    }

    /// 用最新 synced ledger info 和当前时间重置进度观察点。
    pub fn reset_syncing_progress(&mut self, latest_synced_ledger_info: &LedgerInfoWithSignatures) {
        // 取当前时间和最新 synced version。
        let time_now = self.time_service.now();
        let highest_synced_version = latest_synced_ledger_info.ledger_info().version();

        // 更新最高 synced version 和时间。
        self.highest_synced_version_and_time = (highest_synced_version, time_now);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_crypto::HashValue;
    use aptos_storage_interface::Result;
    use aptos_types::{
        aggregate_signature::AggregateSignature, block_info::BlockInfo, ledger_info::LedgerInfo,
        transaction::Version,
    };
    use claims::assert_matches;
    use mockall::mock;

    // This is a simple mock of the DbReader (it generates a MockDatabaseReader)
    mock! {
        pub DatabaseReader {}
        impl DbReader for DatabaseReader {
            fn get_block_timestamp(&self, version: Version) -> Result<u64>;

            fn get_latest_ledger_info_version(&self) -> Result<Version>;
        }
    }

    #[test]
    fn test_verify_increasing_sync_versions() {
        // Create a consensus observer config
        let observer_fallback_progress_threshold_ms = 10_000;
        let consensus_observer_config = ConsensusObserverConfig {
            observer_fallback_startup_period_ms: 0, // Disable the startup period
            observer_fallback_progress_threshold_ms,
            ..ConsensusObserverConfig::default()
        };

        // Create a mock DB reader with expectations
        let first_synced_version = 1;
        let second_synced_version = 2;
        let mut mock_db_reader = MockDatabaseReader::new();
        mock_db_reader
            .expect_get_latest_ledger_info_version()
            .returning(move || Ok(first_synced_version))
            .times(1); // Only allow one call for the first version
        mock_db_reader
            .expect_get_latest_ledger_info_version()
            .returning(move || Ok(second_synced_version)); // Allow multiple calls for the second version
        mock_db_reader
            .expect_get_block_timestamp()
            .returning(move |_| Ok(u64::MAX)); // Return a dummy block timestamp

        // Create a new fallback manager
        let time_service = TimeService::mock();
        let mut fallback_manager = ObserverFallbackManager::new(
            consensus_observer_config,
            Arc::new(mock_db_reader),
            time_service.clone(),
        );

        // Verify that the DB is making sync progress and that the highest synced version is updated
        let mock_time_service = time_service.into_mock();
        assert!(fallback_manager.check_syncing_progress().is_ok());
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (first_synced_version, mock_time_service.now())
        );

        // Elapse enough time to bypass the fallback threshold
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_progress_threshold_ms + 1,
        ));

        // Verify that the DB is still making sync progress (the next DB version is higher)
        let time_now = mock_time_service.now();
        assert!(fallback_manager.check_syncing_progress().is_ok());
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (second_synced_version, time_now)
        );

        // Elapse some amount of time (but not enough to bypass the fallback threshold)
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_progress_threshold_ms - 1,
        ));

        // Verify that the DB is still making sync progress (the threshold hasn't been reached)
        assert!(fallback_manager.check_syncing_progress().is_ok());
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (second_synced_version, time_now)
        );

        // Elapse enough time to bypass the fallback threshold
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_progress_threshold_ms + 1,
        ));

        // Verify that the DB is not making sync progress and that fallback mode should be entered
        assert_matches!(
            fallback_manager.check_syncing_progress(),
            Err(Error::ObserverProgressStopped(_))
        );
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (second_synced_version, time_now)
        );
    }

    #[test]
    fn test_verify_increasing_sync_versions_startup_period() {
        // Create a consensus observer config
        let observer_fallback_progress_threshold_ms = 10_000;
        let observer_fallback_startup_period_ms = 90_0000;
        let consensus_observer_config = ConsensusObserverConfig {
            observer_fallback_startup_period_ms,
            observer_fallback_progress_threshold_ms,
            ..ConsensusObserverConfig::default()
        };

        // Create a mock DB reader with expectations
        let initial_version = 0;
        let first_synced_version = 1;
        let second_synced_version = 2;
        let mut mock_db_reader = MockDatabaseReader::new();
        mock_db_reader
            .expect_get_latest_ledger_info_version()
            .returning(move || Ok(first_synced_version))
            .times(1); // Only allow one call for the first version
        mock_db_reader
            .expect_get_latest_ledger_info_version()
            .returning(move || Ok(second_synced_version)); // Allow multiple calls for the second version
        mock_db_reader
            .expect_get_block_timestamp()
            .returning(move |_| Ok(u64::MAX)); // Return a dummy block timestamp

        // Create a new fallback manager
        let time_service = TimeService::mock();
        let mut fallback_manager = ObserverFallbackManager::new(
            consensus_observer_config,
            Arc::new(mock_db_reader),
            time_service.clone(),
        );

        // Verify that syncing progress is not checked during the startup period
        let mock_time_service = time_service.into_mock();
        let time_now = mock_time_service.now();
        for _ in 0..5 {
            // Elapse enough time to bypass the fallback threshold
            mock_time_service.advance(Duration::from_millis(
                observer_fallback_progress_threshold_ms + 1,
            ));

            // Verify that the DB is still making sync progress (we're still in the startup period)
            assert!(fallback_manager.check_syncing_progress().is_ok());
            assert_eq!(
                fallback_manager.highest_synced_version_and_time,
                (initial_version, time_now)
            );
        }

        // Elapse enough time to bypass the startup period
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_startup_period_ms + 1,
        ));

        // Verify that the DB is making sync progress and that the highest synced version is updated
        assert!(fallback_manager.check_syncing_progress().is_ok());
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (first_synced_version, mock_time_service.now())
        );

        // Elapse enough time to bypass the fallback threshold
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_progress_threshold_ms + 1,
        ));

        // Verify that the DB is still making sync progress (the next DB version is higher)
        let time_now = mock_time_service.now();
        assert!(fallback_manager.check_syncing_progress().is_ok());
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (second_synced_version, time_now)
        );

        // Elapse enough time to bypass the fallback threshold
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_progress_threshold_ms + 1,
        ));

        // Verify that the DB is not making sync progress and that fallback mode should be entered
        assert_matches!(
            fallback_manager.check_syncing_progress(),
            Err(Error::ObserverProgressStopped(_))
        );
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (second_synced_version, time_now)
        );
    }

    #[test]
    fn test_verify_sync_lag_health() {
        // Create a consensus observer config
        let observer_fallback_sync_lag_threshold_ms = 10_000;
        let consensus_observer_config = ConsensusObserverConfig {
            observer_fallback_startup_period_ms: 0, // Disable the startup period
            observer_fallback_progress_threshold_ms: 999_999_999, // Disable the progress check
            observer_fallback_sync_lag_threshold_ms,
            ..ConsensusObserverConfig::default()
        };

        // Create a mock DB reader with expectations
        let time_service = TimeService::mock();
        let latest_block_timestamp = time_service.now_unix_time().as_micros() as u64;
        let mut mock_db_reader = MockDatabaseReader::new();
        mock_db_reader
            .expect_get_latest_ledger_info_version()
            .returning(move || Ok(1));
        mock_db_reader
            .expect_get_block_timestamp()
            .returning(move |_| Ok(latest_block_timestamp));

        // Create a new fallback manager
        let mut fallback_manager = ObserverFallbackManager::new(
            consensus_observer_config,
            Arc::new(mock_db_reader),
            time_service.clone(),
        );

        // Verify that the DB is making sync progress and that the sync lag is acceptable
        assert!(fallback_manager.check_syncing_progress().is_ok());

        // Elapse some amount of time (but not enough to bypass the sync lag threshold)
        let mock_time_service = time_service.into_mock();
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_sync_lag_threshold_ms - 1,
        ));

        // Verify that the DB is making sync progress and that the sync lag is acceptable
        assert!(fallback_manager.check_syncing_progress().is_ok());

        // Elapse enough time to bypass the sync lag threshold
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_sync_lag_threshold_ms + 1,
        ));

        // Verify that the sync lag is too high and that fallback mode should be entered
        assert_matches!(
            fallback_manager.check_syncing_progress(),
            Err(Error::ObserverFallingBehind(_))
        );
    }

    #[test]
    fn test_verify_sync_lag_health_startup_period() {
        // Create a consensus observer config
        let observer_fallback_sync_lag_threshold_ms = 10_000;
        let observer_fallback_startup_period_ms = 90_0000;
        let consensus_observer_config = ConsensusObserverConfig {
            observer_fallback_startup_period_ms,
            observer_fallback_progress_threshold_ms: 999_999_999, // Disable the progress check
            observer_fallback_sync_lag_threshold_ms,
            ..ConsensusObserverConfig::default()
        };

        // Create a mock DB reader with expectations
        let time_service = TimeService::mock();
        let latest_block_timestamp = time_service.now_unix_time().as_micros() as u64;
        let mut mock_db_reader = MockDatabaseReader::new();
        mock_db_reader
            .expect_get_latest_ledger_info_version()
            .returning(move || Ok(1));
        mock_db_reader
            .expect_get_block_timestamp()
            .returning(move |_| Ok(latest_block_timestamp));

        // Create a new fallback manager
        let mut fallback_manager = ObserverFallbackManager::new(
            consensus_observer_config,
            Arc::new(mock_db_reader),
            time_service.clone(),
        );

        // Verify that the DB is making sync progress and that we're still in the startup period
        let mock_time_service = time_service.into_mock();
        for _ in 0..5 {
            // Elapse enough time to bypass the sync lag threshold
            mock_time_service.advance(Duration::from_millis(
                observer_fallback_sync_lag_threshold_ms + 1,
            ));

            // Verify that the DB is still making sync progress (we're still in the startup period)
            assert!(fallback_manager.check_syncing_progress().is_ok());
        }

        // Elapse enough time to bypass the startup period
        mock_time_service.advance(Duration::from_millis(
            observer_fallback_startup_period_ms + 1,
        ));

        // Verify that the sync lag is too high and that fallback mode should be entered
        assert_matches!(
            fallback_manager.check_syncing_progress(),
            Err(Error::ObserverFallingBehind(_))
        );
    }

    #[test]
    fn test_reset_syncing_progress() {
        // Create a new fallback manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let mock_db_reader = MockDatabaseReader::new();
        let time_service = TimeService::mock();
        let mut fallback_manager = ObserverFallbackManager::new(
            consensus_observer_config,
            Arc::new(mock_db_reader),
            time_service.clone(),
        );

        // Verify the initial state of the highest synced version and time
        let mock_time_service = time_service.into_mock();
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (0, mock_time_service.now())
        );

        // Elapse some amount of time
        mock_time_service.advance(Duration::from_secs(10));

        // Reset the syncing progress to a new synced ledger info
        let block_version = 100;
        let block_info = BlockInfo::new(
            0,
            0,
            HashValue::zero(),
            HashValue::zero(),
            block_version,
            0,
            None,
        );
        let latest_synced_ledger_info = LedgerInfoWithSignatures::new(
            LedgerInfo::new(block_info, HashValue::zero()),
            AggregateSignature::empty(),
        );
        fallback_manager.reset_syncing_progress(&latest_synced_ledger_info);

        // Verify that the highest synced version and time have been updated
        assert_eq!(
            fallback_manager.highest_synced_version_and_time,
            (block_version, mock_time_service.now())
        );
    }
}
