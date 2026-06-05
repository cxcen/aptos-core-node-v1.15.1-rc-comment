// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{error::Error, logging::LogEntry, metrics, utils, LogSchema};
use aptos_config::{
    config::{AptosDataClientConfig, StorageServiceConfig},
    network_id::{NetworkId, PeerNetworkId},
};
use aptos_logger::warn;
use aptos_network::application::storage::PeersAndMetadata;
use aptos_storage_service_types::{
    requests::StorageServiceRequest, responses::StorageServerSummary,
};
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_token_bucket::TokenBucket;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// 跟踪单个不健康 peer 的请求审核状态。
///
/// 状态只在 peer 发送无法服务的 storage request 时更新。公共网络 peer 超过阈值后会被临时忽略；
/// validator/VFN 仍记录 invalid request 数，但不会被本地限流逻辑屏蔽。
#[derive(Clone, Debug)]
pub struct UnhealthyPeerState {
    /// 开始忽略该 peer 的时间。
    ///
    /// 为 `None` 表示当前未被忽略；设置后 refresh 逻辑会用它计算是否已达到解封时间。
    ignore_start_time: Option<Instant>,

    /// 该 peer 累计发送的 invalid request 数。
    invalid_request_count: u64,

    /// 进入 ignored 状态前允许的最大 invalid request 数。
    max_invalid_requests: u64,

    /// 当前轮次最短忽略时间，单位为秒。
    ///
    /// 每次解封后翻倍，为重复发送坏请求的公共网络 peer 提供指数退避。
    min_time_to_ignore_secs: u64,

    /// 时间源，测试可注入 mock time。
    time_service: TimeService,
}

impl UnhealthyPeerState {
    pub fn new(
        max_invalid_requests: u64,
        min_time_to_ignore_secs: u64,
        time_service: TimeService,
    ) -> Self {
        Self {
            ignore_start_time: None,
            invalid_request_count: 0,
            max_invalid_requests,
            min_time_to_ignore_secs,
            time_service,
        }
    }

    /// 增加 peer 的 invalid request 计数，并在公共网络 peer 超过阈值时开始忽略它。
    ///
    /// 只屏蔽 public network peer，避免 validator/VFN 因短期摘要不一致被本地 storage service 拒绝。
    pub fn increment_invalid_request_count(&mut self, peer_network_id: &PeerNetworkId) {
        // 所有网络都会累计 invalid request 计数，便于测试和观察。
        self.invalid_request_count += 1;

        // 只有 public network peer 超过阈值后才进入 ignored 状态。
        if self.ignore_start_time.is_none()
            && peer_network_id.network_id().is_public_network()
            && self.invalid_request_count >= self.max_invalid_requests
        {
            // TODO: 后续可以考虑直接关闭连接，而不只是忽略请求。

            // 记录忽略开始时间，refresh 时用它判断是否可以解封。
            self.ignore_start_time = Some(self.time_service.now());

            // 记录状态变化，便于排查被拒绝的 public peer。
            warn!(LogSchema::new(LogEntry::RequestModeratorIgnoredPeer)
                .peer_network_id(peer_network_id)
                .message("Ignoring peer due to too many invalid requests!"));
        }
    }

    /// 返回当前 peer 是否应被忽略。
    pub fn is_ignored(&self) -> bool {
        self.ignore_start_time.is_some()
    }

    /// 刷新 peer 状态，并在忽略时间到期后解封。
    ///
    /// 每次解封都会清零 invalid request 计数并翻倍下一轮最短忽略时间，从而对反复发送坏请求的
    /// peer 形成指数退避。
    pub fn refresh_peer_state(&mut self, peer_network_id: &PeerNetworkId) {
        if let Some(ignore_start_time) = self.ignore_start_time {
            let ignored_duration = self.time_service.now().duration_since(ignore_start_time);
            if ignored_duration >= Duration::from_secs(self.min_time_to_ignore_secs) {
                // 解封后从新的 invalid request 计数窗口开始。
                self.invalid_request_count = 0;

                // 清除 ignored 状态。
                self.ignore_start_time = None;

                // 下一次再触发 ignored 时使用更长的退避时间。
                self.min_time_to_ignore_secs *= 2;

                // 记录解封事件，便于和后续请求处理关联。
                warn!(LogSchema::new(LogEntry::RequestModeratorIgnoredPeer)
                    .peer_network_id(peer_network_id)
                    .message("No longer ignoring peer! Enough time has elapsed."));
            }
        }
    }
}

/// storage service 入站请求审核器。
///
/// moderator 在 handler 读取本地存储前执行两类保护：按 peer 的速率限制，以及基于当前
/// `StorageServerSummary` 的可服务性检查。peer 多次发送无效请求时会进入不健康状态，
/// 公共网络 peer 会被临时忽略，以保护 storage service 不被不可满足请求拖垮。
pub struct RequestModerator {
    /// data client 配置，用于请求可服务性检查中的 chunk/timeout 边界。
    aptos_data_client_config: AptosDataClientConfig,

    /// 最新 storage server summary 缓存。
    ///
    /// 通过 `ArcSwap` 发布，审核请求时可以无锁读取一致快照。
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,

    /// 网络层维护的已连接 peer 元数据。
    peers_and_metadata: Arc<PeersAndMetadata>,

    /// public peer 的 token bucket 限流状态。
    ///
    /// `DashMap` 允许不同 peer 并发访问各自 bucket；断连 peer 会在 refresh 时被回收。
    peer_rate_limit_states: Arc<DashMap<PeerNetworkId, TokenBucket>>,

    /// storage service 配置，包含限流、invalid request 阈值和忽略时间。
    storage_service_config: StorageServiceConfig,

    /// 时间源，用于 token bucket 和 ignored peer 退避窗口。
    time_service: TimeService,

    /// peer 到不健康状态的映射。
    unhealthy_peer_states: Arc<DashMap<PeerNetworkId, UnhealthyPeerState>>,
}

impl RequestModerator {
    pub fn new(
        aptos_data_client_config: AptosDataClientConfig,
        cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
        peers_and_metadata: Arc<PeersAndMetadata>,
        storage_service_config: StorageServiceConfig,
        time_service: TimeService,
    ) -> Self {
        Self {
            aptos_data_client_config,
            cached_storage_server_summary,
            peer_rate_limit_states: Arc::new(DashMap::new()),
            unhealthy_peer_states: Arc::new(DashMap::new()),
            peers_and_metadata,
            storage_service_config,
            time_service,
        }
    }

    /// 验证请求是否允许处理。
    ///
    /// 校验顺序是：public peer 速率限制、ignored 状态、当前 storage summary 可服务性。
    /// 可服务性失败会累计 invalid request 计数；限流失败不会增加 invalid 计数，因为它不代表请求范围错误。
    pub fn validate_request(
        &self,
        peer_network_id: &PeerNetworkId,
        request: &StorageServiceRequest,
    ) -> Result<(), Error> {
        // 把完整校验包在计时器中，指标按 peer 和请求类型打点。
        let validate_request = || {
            // 先做速率限制，避免高频请求继续消耗 summary 校验和存储读取资源。
            if !self.check_request_rate_limit_allowed(peer_network_id) {
                // 记录被限流请求，label 保留网络和请求类型。
                metrics::increment_counter(
                    &metrics::STORAGE_REQUESTS_RATE_LIMITED,
                    peer_network_id.network_id(),
                    request.get_label(),
                );

                // 返回给客户端的错误保持明确的限流语义。
                return Err(Error::TooManyRequests(format!(
                    "Peer has exceeded the request rate limit ({:?} req/s). Request: {}",
                    self.storage_service_config.max_requests_per_second_per_peer,
                    request.get_label()
                )));
            }

            // ignored peer 在退避窗口内不允许继续请求。
            if let Some(peer_state) = self.unhealthy_peer_states.get(peer_network_id) {
                if peer_state.is_ignored() {
                    return Err(Error::TooManyInvalidRequests(format!(
                        "Peer is temporarily ignored. Unable to handle request: {:?}",
                        request
                    )));
                }
            }

            // 读取最新 storage summary 快照，用于判断请求范围是否本节点可服务。
            let storage_server_summary = self.cached_storage_server_summary.load();

            // 请求范围、chunk size、pruner 边界等都由 summary 的 `can_service()` 统一判断。
            if !storage_server_summary.can_service(
                &self.aptos_data_client_config,
                self.time_service.clone(),
                request,
            ) {
                // 请求不可服务时，更新 peer 的 invalid request 状态。
                let mut unhealthy_peer_state = self
                    .unhealthy_peer_states
                    .entry(*peer_network_id)
                    .or_insert_with(|| {
                        // 首次 invalid request 时初始化不健康状态。
                        let max_invalid_requests =
                            self.storage_service_config.max_invalid_requests_per_peer;
                        let min_time_to_ignore_peers_secs =
                            self.storage_service_config.min_time_to_ignore_peers_secs;
                        let time_service = self.time_service.clone();

                        UnhealthyPeerState::new(
                            max_invalid_requests,
                            min_time_to_ignore_peers_secs,
                            time_service,
                        )
                    });
                unhealthy_peer_state.increment_invalid_request_count(peer_network_id);

                // 返回 validation error，handler 会把它转换为 storage service error response。
                return Err(Error::InvalidRequest(format!(
                    "The given request cannot be satisfied. Request: {:?}, storage summary: {:?}",
                    request, storage_server_summary
                )));
            }

            // 请求通过所有校验，可以进入 storage 读取路径。
            Ok(())
        };
        utils::execute_and_time_duration(
            &metrics::STORAGE_REQUEST_VALIDATION_LATENCY,
            Some((peer_network_id, request)),
            None,
            validate_request,
            None,
        )
    }

    /// 检查给定 peer 的请求是否通过速率限制。
    ///
    /// 只对 public network peer 生效。token bucket 容量等于每秒请求上限，因此允许最多一秒的突发流量。
    fn check_request_rate_limit_allowed(&self, peer_network_id: &PeerNetworkId) -> bool {
        // validator/VFN 不走 public peer 限流。
        if !peer_network_id.network_id().is_public_network() {
            return true;
        }

        // 未配置上限时视为关闭限流。
        let max_requests_per_second =
            match self.storage_service_config.max_requests_per_second_per_peer {
                Some(max_requests_per_second) => max_requests_per_second,
                None => {
                    return true;
                },
            };

        // 获取或创建该 peer 的 token bucket。
        let mut peer_rate_limit_state = self
            .peer_rate_limit_states
            .entry(*peer_network_id)
            .or_insert_with(|| {
                // 容量和 refill rate 都设为每秒上限，允许最多一秒窗口的突发请求。
                TokenBucket::new(
                    max_requests_per_second,
                    max_requests_per_second,
                    self.time_service.clone(),
                )
            });

        // 每个 storage request 消耗一个 token。
        peer_rate_limit_state.try_acquire_all(1).is_ok()
    }

    /// 刷新不健康 peer 状态，并回收已断连 peer 的审核状态。
    ///
    /// 该函数周期性运行：仍连接的 ignored peer 会检查是否可解封；断连 peer 的 unhealthy/rate-limit
    /// 状态会被删除，防止长期占用内存。
    pub fn refresh_unhealthy_peer_states(&self) -> Result<(), Error> {
        // 从网络元数据读取当前连接 peer 集合。
        let connected_peers_and_metadata = self
            .peers_and_metadata
            .get_connected_peers_and_metadata()
            .map_err(|error| {
                Error::UnexpectedErrorEncountered(format!(
                    "Unable to get connected peers and metadata: {}",
                    error
                ))
            })?;

        // 刷新仍连接 peer，删除已断连 peer。
        let mut num_ignored_peers = 0;
        self.unhealthy_peer_states
            .retain(|peer_network_id, unhealthy_peer_state| {
                if connected_peers_and_metadata.contains_key(peer_network_id) {
                    // 如果 ignored 时间已满，refresh 会解封 peer。
                    unhealthy_peer_state.refresh_peer_state(peer_network_id);

                    // 统计当前仍处于 ignored 状态的 peer 数。
                    if unhealthy_peer_state.is_ignored() {
                        num_ignored_peers += 1;
                    }

                    // 仍连接，保留状态。
                    true
                } else {
                    // 已断连，删除状态。
                    false
                }
            });

        // 同步回收断连 peer 的 token bucket。
        self.peer_rate_limit_states.retain(|peer_network_id, _| {
            connected_peers_and_metadata.contains_key(peer_network_id)
        });

        // 更新 public network 被忽略 peer 数指标。
        metrics::set_gauge(
            &metrics::IGNORED_PEER_COUNT,
            NetworkId::Public.as_str(),
            num_ignored_peers,
        );

        Ok(())
    }

    #[cfg(test)]
    /// 返回 rate limit 状态映射，供测试断言 token bucket 生命周期。
    pub(crate) fn get_peer_rate_limit_states(&self) -> Arc<DashMap<PeerNetworkId, TokenBucket>> {
        self.peer_rate_limit_states.clone()
    }

    #[cfg(test)]
    /// 返回 unhealthy peer 状态映射，供测试断言 ignore/backoff 逻辑。
    pub(crate) fn get_unhealthy_peer_states(
        &self,
    ) -> Arc<DashMap<PeerNetworkId, UnhealthyPeerState>> {
        self.unhealthy_peer_states.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::PeerId;

    #[test]
    fn test_unhealthy_peer_ignored() {
        // 创建新的 unhealthy peer 状态。
        let max_invalid_requests = 5;
        let min_time_to_ignore_peers_secs = 1;
        let time_service = TimeService::mock();
        let mut unhealthy_peer_state = UnhealthyPeerState::new(
            max_invalid_requests,
            min_time_to_ignore_peers_secs,
            time_service.clone(),
        );

        // 验证初始状态未忽略 peer，invalid request 计数为 0。
        assert_eq!(unhealthy_peer_state.invalid_request_count, 0);
        assert_eq!(unhealthy_peer_state.ignore_start_time, None);
        assert_eq!(
            unhealthy_peer_state.max_invalid_requests,
            max_invalid_requests
        );
        assert!(!unhealthy_peer_state.is_ignored());

        // 发送达到阈值的 invalid requests。
        let peer_network_id = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        for _ in 0..max_invalid_requests {
            unhealthy_peer_state.increment_invalid_request_count(&peer_network_id);
        }

        // public peer 达到阈值后应进入 ignored 状态。
        assert_eq!(unhealthy_peer_state.invalid_request_count, 5);
        assert!(unhealthy_peer_state.is_ignored());
        assert_eq!(
            unhealthy_peer_state.ignore_start_time,
            Some(time_service.now())
        );

        // 推进 mock 时间，达到解封所需的最短忽略时间。
        let time_service = time_service.into_mock();
        time_service.advance(Duration::from_secs(min_time_to_ignore_peers_secs));

        // refresh 后 peer 应被解封。
        unhealthy_peer_state.refresh_peer_state(&peer_network_id);
        assert!(!unhealthy_peer_state.is_ignored());

        // 解封会重置 invalid request 计数和 ignored 起始时间。
        assert_eq!(unhealthy_peer_state.invalid_request_count, 0);
        assert_eq!(unhealthy_peer_state.ignore_start_time, None);
    }

    #[test]
    fn test_unhealthy_peer_exponential_backoff() {
        // 创建新的 unhealthy peer 状态。
        let max_invalid_requests = 10;
        let min_time_to_ignore_peers_secs = 1;
        let time_service = TimeService::mock();
        let mut unhealthy_peer_state = UnhealthyPeerState::new(
            max_invalid_requests,
            min_time_to_ignore_peers_secs,
            time_service.clone(),
        );

        // 验证初始忽略时间等于配置值。
        assert_eq!(
            unhealthy_peer_state.min_time_to_ignore_secs,
            min_time_to_ignore_peers_secs
        );

        // 多轮触发 ignored 和解封，验证退避时间每轮翻倍。
        let time_service = time_service.into_mock();
        for i in 0..10 {
            // 当前轮次的忽略时间应等于初始值乘以 2 的轮次数。
            let expected_min_time_to_ignore_secs =
                min_time_to_ignore_peers_secs * 2_i32.pow(i) as u64;
            assert_eq!(
                unhealthy_peer_state.min_time_to_ignore_secs,
                expected_min_time_to_ignore_secs
            );

            // 再次发送达到阈值的 invalid requests。
            let peer_network_id = PeerNetworkId::new(NetworkId::Public, PeerId::random());
            for _ in 0..max_invalid_requests {
                unhealthy_peer_state.increment_invalid_request_count(&peer_network_id);
            }

            // peer 应进入 ignored 状态，并记录当前 mock 时间。
            assert!(unhealthy_peer_state.is_ignored());
            assert_eq!(
                unhealthy_peer_state.ignore_start_time,
                Some(time_service.now())
            );

            // 推进到当前轮次的解封时间。
            time_service.advance(Duration::from_secs(expected_min_time_to_ignore_secs));

            // refresh 后应解封。
            unhealthy_peer_state.refresh_peer_state(&peer_network_id);
            assert!(!unhealthy_peer_state.is_ignored());

            // ignored 起始时间被清空，下一轮会使用翻倍后的退避时间。
            assert_eq!(unhealthy_peer_state.ignore_start_time, None);
        }
    }

    #[test]
    fn test_unhealthy_peer_networks() {
        // 创建新的 unhealthy peer 状态。
        let max_invalid_requests = 10;
        let time_service = TimeService::mock();
        let mut unhealthy_peer_state =
            UnhealthyPeerState::new(max_invalid_requests, 1, time_service.clone());

        // validator 即使发送大量 invalid requests 也不会被 moderator 忽略。
        let peer_network_id = PeerNetworkId::new(NetworkId::Validator, PeerId::random());
        for _ in 0..max_invalid_requests * 10 {
            unhealthy_peer_state.increment_invalid_request_count(&peer_network_id);
        }

        // 验证 validator 未被忽略，但计数仍会累计。
        assert!(!unhealthy_peer_state.is_ignored());
        assert_eq!(
            unhealthy_peer_state.invalid_request_count,
            max_invalid_requests * 10
        );

        // 为 VFN 创建新的 unhealthy peer 状态。
        let mut unhealthy_peer_state =
            UnhealthyPeerState::new(max_invalid_requests, 1, time_service.clone());

        // VFN 同样不会被 public peer 忽略策略屏蔽。
        let peer_network_id = PeerNetworkId::new(NetworkId::Vfn, PeerId::random());
        for _ in 0..max_invalid_requests * 20 {
            unhealthy_peer_state.increment_invalid_request_count(&peer_network_id);
        }

        // 验证 VFN 未被忽略，但计数仍会累计。
        assert!(!unhealthy_peer_state.is_ignored());
        assert_eq!(
            unhealthy_peer_state.invalid_request_count,
            max_invalid_requests * 20
        );

        // 为 public peer 创建新的 unhealthy peer 状态。
        let mut unhealthy_peer_state =
            UnhealthyPeerState::new(max_invalid_requests, 1, time_service);

        // public peer 超过阈值后应被忽略。
        let peer_network_id = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        for _ in 0..max_invalid_requests * 5 {
            unhealthy_peer_state.increment_invalid_request_count(&peer_network_id);
        }

        // 验证 public peer 被忽略，且 invalid request 计数保留。
        assert!(unhealthy_peer_state.is_ignored());
        assert_eq!(
            unhealthy_peer_state.invalid_request_count,
            max_invalid_requests * 5
        );
    }
}
