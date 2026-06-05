// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{metrics, stream_engine::StreamEngine};
use aptos_config::config::{DataStreamingServiceConfig, DynamicPrefetchingConfig};
use aptos_time_service::{TimeService, TimeServiceTrait};
use std::{
    cmp::{max, min},
    time::{Duration, Instant},
};

/// 动态 prefetch 状态容器。
///
/// 该结构根据成功响应和 timeout 动态调整同一 stream 可并发发送的 data client 请求数量。
/// 成功会逐步增大窗口，timeout 会降低窗口并冻结一段时间，避免在接近饱和时快速反弹。
#[derive(Debug)]
pub struct DynamicPrefetchingState {
    // data streaming service 配置，包含静态并发上限和动态 prefetch 参数。
    streaming_service_config: DataStreamingServiceConfig,

    // 最近一次 timeout 发生的时间；用于冻结 prefetch 值。
    last_timeout_instant: Option<Instant>,

    // 当前允许同时执行的最大请求数量。
    max_dynamic_concurrent_requests: u64,

    // 时间源，用于计算 timeout 后的冻结窗口。
    time_service: TimeService,
}

impl DynamicPrefetchingState {
    pub fn new(
        data_streaming_service_config: DataStreamingServiceConfig,
        time_service: TimeService,
    ) -> Self {
        // 从配置读取初始 prefetch 窗口。
        let max_dynamic_concurrent_requests = data_streaming_service_config
            .dynamic_prefetching
            .initial_prefetching_value;

        // 创建新的动态 prefetch 状态。
        Self {
            streaming_service_config: data_streaming_service_config,
            last_timeout_instant: None,
            max_dynamic_concurrent_requests,
            time_service,
        }
    }

    /// 返回动态 prefetch 配置。
    fn get_dynamic_prefetching_config(&self) -> &DynamicPrefetchingConfig {
        &self.streaming_service_config.dynamic_prefetching
    }

    /// 判断是否启用动态 prefetch。
    fn is_dynamic_prefetching_enabled(&self) -> bool {
        self.get_dynamic_prefetching_config()
            .enable_dynamic_prefetching
    }

    /// 判断当前 prefetch 值是否处于冻结期。
    ///
    /// timeout 后会冻结一段配置时长，期间成功响应不会增大窗口，避免系统刚出现拥塞就立即恢复到高并发。
    fn is_prefetching_value_frozen(&self) -> bool {
        match self.last_timeout_instant {
            Some(last_failure_time) => {
                // 计算距离最近 timeout 的时间和最大冻结时长。
                let time_since_last_failure =
                    self.time_service.now().duration_since(last_failure_time);
                let max_freeze_duration = Duration::from_secs(
                    self.get_dynamic_prefetching_config()
                        .timeout_freeze_duration_secs,
                );

                // 未超过冻结时长时保持冻结。
                time_since_last_failure < max_freeze_duration
            },
            None => false, // 尚未发生 timeout。
        }
    }

    /// 返回当前 stream 允许的最大并发请求数。
    ///
    /// 未启用动态 prefetch 时返回配置中的静态值；state stream 使用独立的 state 请求上限，其它 stream
    /// 使用通用上限。启用动态 prefetch 时返回当前动态窗口。
    pub fn get_max_concurrent_requests(&self, stream_engine: &StreamEngine) -> u64 {
        // 动态 prefetch 关闭时使用静态配置；开启时使用当前动态窗口。
        let max_concurrent_requests = if !self.is_dynamic_prefetching_enabled() {
            match stream_engine {
                StreamEngine::StateStreamEngine(_) => {
                    // state value 请求使用独立上限。
                    self.streaming_service_config.max_concurrent_state_requests
                },
                _ => {
                    // 其它请求使用通用并发上限。
                    self.streaming_service_config.max_concurrent_requests
                },
            }
        } else {
            // 返回当前动态窗口。
            self.max_dynamic_concurrent_requests
        };

        // 同步更新并发窗口指标。
        metrics::set_max_concurrent_requests(max_concurrent_requests);

        max_concurrent_requests
    }

    /// 增大最大并发请求数。
    ///
    /// 通常在收到成功响应后调用。若动态 prefetch 未启用，或 timeout 后仍处于冻结期，则不改变窗口。
    pub fn increase_max_concurrent_requests(&mut self) {
        // 未启用或处于冻结期时保持当前值。
        if !self.is_dynamic_prefetching_enabled() || self.is_prefetching_value_frozen() {
            return;
        }

        // 按配置步长增加当前动态窗口。
        let dynamic_prefetching_config = self.get_dynamic_prefetching_config();
        let amount_to_increase = dynamic_prefetching_config.prefetching_value_increase;
        let max_dynamic_concurrent_requests = self
            .max_dynamic_concurrent_requests
            .saturating_add(amount_to_increase);

        // 增长后不得超过配置最大值。
        let max_prefetching_value = dynamic_prefetching_config.max_prefetching_value;
        self.max_dynamic_concurrent_requests =
            min(max_dynamic_concurrent_requests, max_prefetching_value);
    }

    /// 减小最大并发请求数。
    ///
    /// 通常在请求 timeout 后调用。该函数会记录 timeout 时间，使后续成功响应在冻结窗口内不能增大并发。
    pub fn decrease_max_concurrent_requests(&mut self) {
        // 未启用动态 prefetch 时不调整静态配置。
        if !self.is_dynamic_prefetching_enabled() {
            return;
        }

        // 记录 timeout 时间，启动冻结窗口。
        self.last_timeout_instant = Some(self.time_service.now());

        // 按配置步长降低当前动态窗口。
        let dynamic_prefetching_config = self.get_dynamic_prefetching_config();
        let amount_to_decrease = dynamic_prefetching_config.prefetching_value_decrease;
        let max_dynamic_concurrent_requests = self
            .max_dynamic_concurrent_requests
            .saturating_sub(amount_to_decrease);

        // 降低后不得低于配置最小值。
        let min_prefetching_value = dynamic_prefetching_config.min_prefetching_value;
        self.max_dynamic_concurrent_requests =
            max(max_dynamic_concurrent_requests, min_prefetching_value);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::streaming_client::{
        GetAllStatesRequest, GetAllTransactionsOrOutputsRequest, StreamRequest,
    };
    use aptos_data_client::global_summary::AdvertisedData;

    #[test]
    fn test_initialize_prefetching_state() {
        // 创建启用 dynamic prefetching 的 data streaming service 配置。
        let initial_prefetching_value = 5;
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: true,
            initial_prefetching_value,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, TimeService::mock());

        // 验证状态按配置正确初始化。
        assert_eq!(
            dynamic_prefetching_state.streaming_service_config,
            data_streaming_service_config
        );
        assert_eq!(dynamic_prefetching_state.last_timeout_instant, None);
        assert_eq!(
            dynamic_prefetching_state.max_dynamic_concurrent_requests,
            initial_prefetching_value
        );
    }

    #[test]
    fn test_is_dynamic_prefetching_enabled() {
        // 创建启用 dynamic prefetching 的配置。
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: true,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, TimeService::mock());

        // 验证 dynamic prefetching 已启用。
        assert!(dynamic_prefetching_state.is_dynamic_prefetching_enabled());

        // 创建关闭 dynamic prefetching 的配置。
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: false,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, TimeService::mock());

        // 验证 dynamic prefetching 已关闭。
        assert!(!dynamic_prefetching_state.is_dynamic_prefetching_enabled());
    }

    #[test]
    fn test_is_prefetching_value_frozen() {
        // 创建启用 dynamic prefetching 的配置。
        let timeout_freeze_duration_secs = 10;
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: true,
            timeout_freeze_duration_secs,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let time_service = TimeService::mock();
        let mut dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, time_service.clone());

        // 初始状态不应处于冻结期。
        assert!(!dynamic_prefetching_state.is_prefetching_value_frozen());

        // 通过降低并发模拟一次 timeout。
        dynamic_prefetching_state.decrease_max_concurrent_requests();

        // timeout 后 prefetching 值应进入冻结期。
        assert!(dynamic_prefetching_state.is_prefetching_value_frozen());

        // 推进少于冻结窗口的时间。
        let time_service = time_service.into_mock();
        time_service.advance_secs(timeout_freeze_duration_secs - 1);

        // 冻结窗口未过期时仍应冻结。
        assert!(dynamic_prefetching_state.is_prefetching_value_frozen());

        // 推进超过冻结窗口的时间。
        time_service.advance_secs(timeout_freeze_duration_secs + 1);

        // 冻结窗口过期后应解除冻结。
        assert!(!dynamic_prefetching_state.is_prefetching_value_frozen());
    }

    #[test]
    fn test_get_max_concurrent_requests_disabled() {
        // 创建关闭 dynamic prefetching 的配置。
        let max_concurrent_requests = 10;
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: false,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            max_concurrent_requests,
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let mut dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, TimeService::mock());

        // 验证 dynamic prefetching 已关闭。
        assert!(!dynamic_prefetching_state.is_dynamic_prefetching_enabled());

        // 创建 transactions-or-outputs stream engine。
        let stream_engine =
            create_transactions_or_outputs_stream_engine(data_streaming_service_config);

        // 动态 prefetching 关闭时，并发数应等于静态配置。
        verify_max_concurrent_requests(
            &mut dynamic_prefetching_state,
            &stream_engine,
            max_concurrent_requests,
        );

        // 多次尝试增加并发，并验证值不变。
        for _ in 0..10 {
            // 尝试增加最大并发请求数。
            dynamic_prefetching_state.increase_max_concurrent_requests();

            // 最大并发请求数仍应等于静态配置。
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                max_concurrent_requests,
            );
        }

        // 多次尝试降低并发，并验证值不变。
        for _ in 0..10 {
            // 尝试降低最大并发请求数。
            dynamic_prefetching_state.decrease_max_concurrent_requests();

            // 最大并发请求数仍应等于静态配置。
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                max_concurrent_requests,
            );
        }
    }

    #[test]
    fn test_get_max_concurrent_state_requests_disabled() {
        // 创建关闭 dynamic prefetching 的配置。
        let max_concurrent_state_requests = 5;
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: false,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            max_concurrent_state_requests,
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let mut dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, TimeService::mock());

        // 验证 dynamic prefetching 已关闭。
        assert!(!dynamic_prefetching_state.is_dynamic_prefetching_enabled());

        // 创建 state stream engine。
        let stream_engine = create_state_stream_engine(data_streaming_service_config);

        // state stream 应使用静态 state 并发配置。
        verify_max_concurrent_requests(
            &mut dynamic_prefetching_state,
            &stream_engine,
            max_concurrent_state_requests,
        );

        // 多次尝试增加并发，并验证值不变。
        for _ in 0..10 {
            // 尝试增加最大并发请求数。
            dynamic_prefetching_state.increase_max_concurrent_requests();

            // 最大并发请求数仍应等于静态配置。
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                max_concurrent_state_requests,
            );
        }

        // 多次尝试降低并发。
        for _ in 0..10 {
            // 尝试降低最大并发请求数。
            dynamic_prefetching_state.decrease_max_concurrent_requests();

            // 最大并发请求数仍应等于静态配置。
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                max_concurrent_state_requests,
            );
        }
    }

    #[test]
    fn test_get_max_concurrent_requests() {
        // 创建启用 dynamic prefetching 的配置。
        let initial_prefetching_value = 5;
        let prefetching_value_increase = 1;
        let prefetching_value_decrease = 2;
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: true,
            initial_prefetching_value,
            prefetching_value_increase,
            prefetching_value_decrease,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let mut dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, TimeService::mock());

        // 创建 transactions-or-outputs stream engine。
        let stream_engine =
            create_transactions_or_outputs_stream_engine(data_streaming_service_config);

        // 初始最大并发请求数应等于 initial prefetching value。
        verify_max_concurrent_requests(
            &mut dynamic_prefetching_state,
            &stream_engine,
            initial_prefetching_value,
        );

        // 多次增加并发，并验证按步长增长。
        let mut expected_max_requests = initial_prefetching_value;
        for _ in 0..10 {
            // 增加最大并发请求数。
            dynamic_prefetching_state.increase_max_concurrent_requests();

            // 验证最大并发请求数按预期增加。
            expected_max_requests += prefetching_value_increase;
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                expected_max_requests,
            );
        }

        // 多次降低并发，并验证按步长下降。
        for _ in 0..3 {
            // 降低最大并发请求数。
            dynamic_prefetching_state.decrease_max_concurrent_requests();

            // 验证最大并发请求数按预期降低。
            expected_max_requests -= prefetching_value_decrease;
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                expected_max_requests,
            );
        }
    }

    #[test]
    fn test_get_max_concurrent_requests_max_value() {
        // 创建启用 dynamic prefetching 的配置。
        let initial_prefetching_value = 10;
        let prefetching_value_increase = 2;
        let max_prefetching_value = 30;
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: true,
            initial_prefetching_value,
            prefetching_value_increase,
            max_prefetching_value,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let mut dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, TimeService::mock());

        // 创建 state stream engine。
        let stream_engine = create_state_stream_engine(data_streaming_service_config);

        // 启用 dynamic prefetching 后，state stream 也使用初始动态值。
        verify_max_concurrent_requests(
            &mut dynamic_prefetching_state,
            &stream_engine,
            initial_prefetching_value,
        );

        // 多次增加并发，并验证按步长增长。
        let mut expected_max_requests = initial_prefetching_value;
        for _ in 0..10 {
            // 增加最大并发请求数。
            dynamic_prefetching_state.increase_max_concurrent_requests();

            // 验证最大并发请求数按预期增加。
            expected_max_requests += prefetching_value_increase;
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                expected_max_requests,
            );
        }

        // 继续多次增加并发，验证不会超过最大值。
        for _ in 0..100 {
            // 增加最大并发请求数。
            dynamic_prefetching_state.increase_max_concurrent_requests();

            // 最大并发请求数应被限制在配置最大值。
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                max_prefetching_value,
            );
        }
    }

    #[test]
    fn test_get_max_concurrent_requests_min_value() {
        // 创建启用 dynamic prefetching 的配置。
        let initial_prefetching_value = 20;
        let prefetching_value_decrease = 1;
        let min_prefetching_value = 2;
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: true,
            initial_prefetching_value,
            prefetching_value_decrease,
            min_prefetching_value,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let mut dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, TimeService::mock());

        // 创建 transactions-or-outputs stream engine。
        let stream_engine =
            create_transactions_or_outputs_stream_engine(data_streaming_service_config);

        // 初始最大并发请求数应等于 initial prefetching value。
        verify_max_concurrent_requests(
            &mut dynamic_prefetching_state,
            &stream_engine,
            initial_prefetching_value,
        );

        // 多次降低并发，并验证按步长下降。
        let mut expected_max_requests = initial_prefetching_value;
        for _ in 0..18 {
            // 降低最大并发请求数。
            dynamic_prefetching_state.decrease_max_concurrent_requests();

            // 验证最大并发请求数按预期降低。
            expected_max_requests -= prefetching_value_decrease;
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                expected_max_requests,
            );
        }

        // 继续多次降低并发，验证不会低于最小值。
        for _ in 0..100 {
            // 降低最大并发请求数。
            dynamic_prefetching_state.decrease_max_concurrent_requests();

            // 最大并发请求数应被限制在配置最小值。
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                min_prefetching_value,
            );
        }
    }

    #[test]
    fn test_prefetching_value_frozen() {
        // 创建启用 dynamic prefetching 的配置。
        let initial_prefetching_value = 5;
        let prefetching_value_increase = 1;
        let prefetching_value_decrease = 2;
        let timeout_freeze_duration_secs = 10;
        let dynamic_prefetching_config = DynamicPrefetchingConfig {
            enable_dynamic_prefetching: true,
            initial_prefetching_value,
            prefetching_value_increase,
            prefetching_value_decrease,
            timeout_freeze_duration_secs,
            ..Default::default()
        };
        let data_streaming_service_config = DataStreamingServiceConfig {
            dynamic_prefetching: dynamic_prefetching_config,
            ..Default::default()
        };

        // 创建新的 dynamic prefetching state。
        let time_service = TimeService::mock();
        let mut dynamic_prefetching_state =
            DynamicPrefetchingState::new(data_streaming_service_config, time_service.clone());

        // 创建 transactions-or-outputs stream engine。
        let stream_engine =
            create_transactions_or_outputs_stream_engine(data_streaming_service_config);

        // 多次增加并发，并验证按步长增长。
        let mut expected_max_requests = initial_prefetching_value;
        for _ in 0..10 {
            // 增加最大并发请求数。
            dynamic_prefetching_state.increase_max_concurrent_requests();

            // 验证最大并发请求数按预期增加。
            expected_max_requests += prefetching_value_increase;
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                expected_max_requests,
            );
        }

        // 通过 timeout 降低并发，并验证值进入冻结期。
        dynamic_prefetching_state.decrease_max_concurrent_requests();
        assert!(dynamic_prefetching_state.is_prefetching_value_frozen());

        // 验证最大并发请求数按预期降低。
        let mut expected_max_requests = expected_max_requests - prefetching_value_decrease;
        verify_max_concurrent_requests(
            &mut dynamic_prefetching_state,
            &stream_engine,
            expected_max_requests,
        );

        // 冻结期内继续尝试增加并发。
        for _ in 0..100 {
            // 尝试增加最大并发请求数。
            dynamic_prefetching_state.increase_max_concurrent_requests();

            // 冻结期内最大并发请求数不应变化。
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                expected_max_requests,
            );
        }

        // 推进少于冻结窗口的时间。
        let time_service = time_service.into_mock();
        time_service.advance_secs(timeout_freeze_duration_secs - 1);

        // 冻结窗口未过期时，增加并发仍不应生效。
        dynamic_prefetching_state.increase_max_concurrent_requests();
        assert!(dynamic_prefetching_state.is_prefetching_value_frozen());
        verify_max_concurrent_requests(
            &mut dynamic_prefetching_state,
            &stream_engine,
            expected_max_requests,
        );

        // 冻结期内降低并发仍应生效。
        for _ in 0..3 {
            // 降低最大并发请求数。
            dynamic_prefetching_state.decrease_max_concurrent_requests();

            // 验证最大并发请求数按预期降低。
            expected_max_requests -= prefetching_value_decrease;
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                expected_max_requests,
            );
        }

        // 推进超过冻结窗口，并验证解除冻结。
        time_service.advance_secs(timeout_freeze_duration_secs + 1);
        assert!(!dynamic_prefetching_state.is_prefetching_value_frozen());

        // 解除冻结后增加并发应重新生效。
        for _ in 0..10 {
            // 增加最大并发请求数。
            dynamic_prefetching_state.increase_max_concurrent_requests();

            // 验证最大并发请求数按预期增加。
            expected_max_requests += prefetching_value_increase;
            verify_max_concurrent_requests(
                &mut dynamic_prefetching_state,
                &stream_engine,
                expected_max_requests,
            );
        }
    }

    /// 创建 state stream engine。
    fn create_state_stream_engine(
        data_streaming_service_config: DataStreamingServiceConfig,
    ) -> StreamEngine {
        // 创建 state stream request。
        let stream_request = StreamRequest::GetAllStates(GetAllStatesRequest {
            version: 0,
            start_index: 0,
        });

        // 创建并返回 stream engine。
        StreamEngine::new(
            data_streaming_service_config,
            &stream_request,
            &AdvertisedData::empty(),
        )
        .unwrap()
    }

    /// 创建 transactions-or-outputs stream engine。
    fn create_transactions_or_outputs_stream_engine(
        data_streaming_service_config: DataStreamingServiceConfig,
    ) -> StreamEngine {
        // 创建 transactions-or-outputs stream request。
        let stream_request =
            StreamRequest::GetAllTransactionsOrOutputs(GetAllTransactionsOrOutputsRequest {
                start_version: 0,
                end_version: 100_000,
                proof_version: 100_000,
                include_events: true,
            });

        // 创建并返回 stream engine。
        StreamEngine::new(
            data_streaming_service_config,
            &stream_request,
            &AdvertisedData::empty(),
        )
        .unwrap()
    }

    /// 验证最大并发请求数等于期望值。
    fn verify_max_concurrent_requests(
        dynamic_prefetching_state: &mut DynamicPrefetchingState,
        stream_engine: &StreamEngine,
        expected_max_requests: u64,
    ) {
        assert_eq!(
            dynamic_prefetching_state.get_max_concurrent_requests(stream_engine),
            expected_max_requests
        );
    }
}
