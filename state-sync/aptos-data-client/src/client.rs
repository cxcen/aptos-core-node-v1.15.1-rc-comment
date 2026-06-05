// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error,
    global_summary::GlobalDataSummary,
    interface::{
        AptosDataClientInterface, Response, ResponseCallback, ResponseContext, ResponseError,
        ResponseId, SubscriptionRequestMetadata,
    },
    logging::{LogEntry, LogEvent, LogSchema},
    metrics,
    metrics::{
        increment_request_counter, set_gauge, start_request_timer, PRIORITIZED_PEER, REGULAR_PEER,
    },
    peer_states::{ErrorType, PeerStates},
    poller::DataSummaryPoller,
    priority,
    priority::PeerPriority,
    utils,
};
use aptos_config::{
    config::{AptosDataClientConfig, BaseConfig},
    network_id::PeerNetworkId,
};
use aptos_id_generator::{IdGenerator, U64IdGenerator};
use aptos_infallible::Mutex;
use aptos_logger::{info, sample, sample::SampleRate, trace, warn};
use aptos_network::{
    application::{interface::NetworkClient, storage::PeersAndMetadata},
    protocols::network::RpcError,
};
use aptos_storage_interface::DbReader;
use aptos_storage_service_client::StorageServiceClient;
use aptos_storage_service_types::{
    requests::{
        DataRequest, EpochEndingLedgerInfoRequest, NewTransactionOutputsWithProofRequest,
        NewTransactionsOrOutputsWithProofRequest, NewTransactionsWithProofRequest,
        StateValuesWithProofRequest, StorageServiceRequest,
        SubscribeTransactionOutputsWithProofRequest,
        SubscribeTransactionsOrOutputsWithProofRequest, SubscribeTransactionsWithProofRequest,
        SubscriptionStreamMetadata, TransactionOutputsWithProofRequest,
        TransactionsOrOutputsWithProofRequest, TransactionsWithProofRequest,
    },
    responses::{StorageServerSummary, StorageServiceResponse, TransactionOrOutputListWithProofV2},
    Epoch, StorageServiceMessage,
};
use aptos_time_service::TimeService;
use aptos_types::{
    epoch_change::EpochChangeProof,
    ledger_info::LedgerInfoWithSignatures,
    state_store::state_value::StateValueChunkWithProof,
    transaction::{TransactionListWithProofV2, TransactionOutputListWithProofV2, Version},
};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use futures::{stream::FuturesUnordered, StreamExt};
use maplit::hashset;
use std::{
    cmp::min,
    collections::{BTreeMap, HashSet},
    fmt,
    ops::Deref,
    sync::Arc,
    time::Duration,
};
use tokio::runtime::Handle;

// 常量：peer 指标采样频率和请求调度策略共享这些值。
const PEER_METRICS_FREQ_SECS: u64 = 5; // 更新 peer 指标和日志的最小采样间隔，避免高频请求路径持续打日志。

/// 通过 AptosNet 向远端 peer 的 Storage Service 发起请求的
/// [`AptosDataClientInterface`] 实现。
///
/// `AptosDataClient` 位于 state sync/data streaming 与网络 storage service
/// 之间，负责把上层的精确数据需求转换成网络请求，并在返回后做轻量校验、类型转换和 peer 评分更新。
///
/// 主要职责：
///
/// 1. 向已连接的 Aptos peer 发送 storage service 请求。
/// 2. 将 `StorageServiceResponse` 转换为调用方期望的具体响应类型，并把网络错误归一化为 data client 错误。
/// 3. 根据 peer 宣告的可服务数据范围选择可满足请求的 peer。
/// 4. 根据观测到的服务质量，以及上层通过 response callback 报告的无效或恶意数据，维护 peer 评分。
/// 5. 在同一优先级内按延迟、validator 距离或随机回退选择较可靠 peer。
/// 6. 汇总未被禁用 peer 的 data summary，供 streaming service 规划 stream。
///
/// 当前层只建模 `1 request -> 1 response` 的 RPC。订阅式或连续 stream 的生命周期由上层维护，
/// 本层只保证同一订阅 stream 尽量粘到同一个 peer，并在 peer 不再可服务时让上层终止 stream。
///
/// 结构体可克隆，并被多个 async 任务并发使用。内部共享状态通过 `Arc`、`ArcSwap` 和
/// `Mutex` 管理；调用方不获得这些状态的独占所有权。
#[derive(Clone, Debug)]
pub struct AptosDataClient {
    /// 节点基础配置。
    ///
    /// 通过 `Arc` 共享给 peer priority 计算逻辑，clone 不复制配置内容。
    base_config: Arc<BaseConfig>,
    /// AptosNet data client 配置。
    ///
    /// 请求大小、multi-fetch、压缩、transaction v2 等策略均从这里读取；运行期间按不可变快照使用。
    data_client_config: Arc<AptosDataClientConfig>,
    /// 底层 AptosNet storage service client。
    ///
    /// 真正的 RPC 发送、timeout 和可用 peer 列表读取都委托给它。
    storage_service_client: StorageServiceClient<NetworkClient<StorageServiceMessage>>,
    /// 当前活跃订阅 stream 的状态。
    ///
    /// 该锁只保护 stream id 到 peer 的粘性选择，不跨网络 await 持有。每个订阅请求会短暂取锁，
    /// 如果请求属于同一 stream 且旧 peer 仍可服务，则继续复用旧 peer；否则清理状态并让上层重建 stream。
    active_subscription_state: Arc<Mutex<Option<SubscriptionState>>>,
    /// 每个网络 peer 在 data client 层的摘要、分数和请求计数。
    ///
    /// `PeerStates` 内部负责自己的同步；这里通过 `Arc` 共享给 poller、请求路径和 response callback。
    peer_states: Arc<PeerStates>,
    /// 未被禁用 peer 的聚合 data summary 缓存。
    ///
    /// 使用 `ArcSwap` 实现无锁读路径：请求规划可以读取一致快照，poller 周期性构造新快照后原子替换。
    global_summary_cache: Arc<ArcSwap<GlobalDataSummary>>,
    /// 请求/响应 id 生成器。
    ///
    /// id 用于日志、指标和 response callback 关联一次 RPC；它不承载共识或存储顺序语义。
    response_id_generator: Arc<U64IdGenerator>,
    /// 用于计算 peer lag、评分冷却和测试中虚拟时间推进的时间源。
    time_service: TimeService,
}

impl AptosDataClient {
    pub fn new(
        data_client_config: AptosDataClientConfig,
        base_config: BaseConfig,
        time_service: TimeService,
        storage: Arc<dyn DbReader>,
        storage_service_client: StorageServiceClient<NetworkClient<StorageServiceMessage>>,
        runtime: Option<Handle>,
    ) -> (Self, DataSummaryPoller) {
        // 配置在 data client、poller 和请求选择逻辑之间共享；`Arc` clone 只复制句柄。
        let base_config = Arc::new(base_config);
        let data_client_config = Arc::new(data_client_config);

        // 创建 data client 本体。此处只初始化共享状态，不启动后台任务。
        let data_client = Self {
            base_config,
            data_client_config: data_client_config.clone(),
            storage_service_client: storage_service_client.clone(),
            active_subscription_state: Arc::new(Mutex::new(None)),
            peer_states: Arc::new(PeerStates::new(data_client_config.clone())),
            global_summary_cache: Arc::new(ArcSwap::from(Arc::new(GlobalDataSummary::empty()))),
            response_id_generator: Arc::new(U64IdGenerator::new()),
            time_service: time_service.clone(),
        };

        // 创建 data summary poller；调用方负责启动 poller，使 peer 摘要持续刷新。
        let data_summary_poller = DataSummaryPoller::new(
            data_client_config,
            data_client.clone(),
            storage_service_client.get_peers_and_metadata(),
            runtime,
            storage,
            time_service,
        );

        (data_client, data_summary_poller)
    }

    /// 返回配置允许的一次响应中最大 output reduction 数。
    ///
    /// legacy transaction-or-output 请求使用该上限约束 server 端降级成本。
    fn get_max_num_output_reductions(&self) -> u64 {
        self.data_client_config.max_num_output_reductions
    }

    /// 返回单个 storage response 允许携带的最大字节数。
    ///
    /// transaction v2 请求会把该值发送给 server，使大批量数据按响应大小切片。
    fn get_max_response_bytes(&self) -> u64 {
        self.data_client_config.max_response_bytes
    }

    /// 返回网络层维护的 peer metadata 共享句柄。
    ///
    /// 调用方只读取连接状态、network id、distance 等元数据；实际同步由网络层对象内部保证。
    pub fn get_peers_and_metadata(&self) -> Arc<PeersAndMetadata> {
        self.storage_service_client.get_peers_and_metadata()
    }

    /// 判断 data client 是否应使用 transaction v2 请求类型。
    ///
    /// 该开关影响请求 enum 变体和响应字节上限的传递，不改变上层接口返回的语义类型。
    fn is_transaction_v2_enabled(&self) -> bool {
        self.data_client_config.enable_transaction_data_v2
    }

    /// 更新 peer 状态相关指标和日志。
    ///
    /// 高频请求计数直接从 `PeerStates` 读取；peer priority 分类使用采样宏限频，避免在请求密集时
    /// 每次都遍历所有连接 peer。该函数只观测当前状态，不修改请求路由策略。
    pub fn update_peer_metrics_and_logs(&self) {
        // 刷新按 peer 和请求类型聚合的请求分布日志/指标。
        self.peer_states.update_peer_request_logs_and_metrics();

        // 低频刷新 peer priority 指标，防止周期性全量扫描影响请求路径。
        sample!(
            SampleRate::Duration(Duration::from_secs(PEER_METRICS_FREQ_SECS)),
            {
                // 更新高优先级 peer 与普通 peer 的粗粒度指标。
                match self.get_priority_and_regular_peers() {
                    Ok((priority_peers, regular_peers)) => {
                        update_priority_and_regular_peer_metrics(&priority_peers, &regular_peers);
                    },
                    Err(error) => {
                        warn!(
                            (LogSchema::new(LogEntry::PeerStates)
                                .event(LogEvent::PriorityAndRegularPeers)
                                .message("Unable to update priority and regular peer metrics!")
                                .error(&error))
                        );
                    },
                };

                // 更新每个 `PeerPriority` 桶的细粒度指标。
                match self.get_peers_by_priorities() {
                    Ok(peers_by_priorities) => {
                        update_peer_priority_metrics(&peers_by_priorities);
                    },
                    Err(error) => {
                        warn!(
                            (LogSchema::new(LogEntry::PeerStates)
                                .event(LogEvent::PriorityPeerCategories)
                                .message("Unable to update peer priority metrics!")
                                .error(&error))
                        );
                    },
                };
            }
        );
    }

    /// 更新指定 peer 宣告的 storage summary。
    ///
    /// poller 在收到 peer 的 storage service summary 后调用该函数；后续全局 summary 重算时才会把它
    /// 纳入聚合缓存。
    pub fn update_peer_storage_summary(&self, peer: PeerNetworkId, summary: StorageServerSummary) {
        self.peer_states.update_summary(peer, summary)
    }

    /// 重新计算并替换全局 data summary 缓存。
    ///
    /// 重算前会先清理已断开的 peer，避免上层 streaming service 根据陈旧 summary 创建无法服务的 stream。
    /// `ArcSwap::store` 以原子替换方式发布新快照，读者要么看到旧 summary，要么看到新 summary。
    pub fn update_global_summary_cache(&self) -> crate::error::Result<(), Error> {
        // 先清理断开的 peer，否则它们的旧广告会污染聚合可用范围。
        self.garbage_collect_peer_states()?;

        // 基于剩余 peer 的最新广告计算聚合 summary。
        let global_data_summary = self.peer_states.calculate_global_data_summary();

        // 原子发布新 summary，正在读取旧 `Arc` 的任务可继续完成。
        self.global_summary_cache
            .store(Arc::new(global_data_summary));

        Ok(())
    }

    /// 清理已断开 peer 在 data client 层的状态。
    ///
    /// 只删除当前网络层不可见的 peer；仍连接但评分较低或 summary 为空的 peer 会保留，
    /// 由后续请求选择逻辑决定是否使用。
    fn garbage_collect_peer_states(&self) -> crate::error::Result<(), Error> {
        // 从底层 storage service client 读取当前仍可用的 peer 集合。
        let all_connected_peers = self.get_all_connected_peers()?;

        // 交给 `PeerStates` 删除不在集合中的 peer 记录。
        self.peer_states
            .garbage_collect_peer_states(all_connected_peers);

        Ok(())
    }

    /// 从可服务 peer 集合中按 validator 距离和延迟加权随机选择若干 peer。
    ///
    /// optimistic fetch 关心“越接近最新链头越好”，因此先考虑 validator 网络距离，再结合延迟。
    /// 如果加权选择返回数量不足，会用随机 peer 补齐，保证调用方得到尽可能多的候选。
    fn choose_random_peers_by_distance_and_latency(
        &self,
        serviceable_peers: HashSet<PeerNetworkId>,
        num_peers_to_choose: usize,
    ) -> HashSet<PeerNetworkId> {
        // 按距离和延迟进行加权选择；输入集合会被 clone 用于不足时回退补齐。
        let selected_peers = utils::choose_random_peers_by_distance_and_latency(
            serviceable_peers.clone(),
            self.get_peers_and_metadata(),
            num_peers_to_choose,
        );

        // 如果指标缺失或加权结果不足，从原可服务集合中随机补齐。
        utils::extend_with_random_peers(selected_peers, serviceable_peers, num_peers_to_choose)
    }

    /// 为给定 storage request 选择一个或多个已连接且可服务的 peer。
    ///
    /// 选择流程先按 `PeerPriority` 分桶，再按请求类型使用不同策略：
    ///
    /// - subscription 请求只能选择一个 peer，并维护 stream 粘性。
    /// - optimistic fetch 在优先级内按 validator 距离和延迟选择。
    /// - 精确区间请求在优先级内按延迟选择。
    ///
    /// 如果没有任何 peer 宣告能够服务该请求，返回 `DataIsUnavailable`，上层会重试、换 stream
    /// 或等待新的全局 summary。
    pub(crate) fn choose_peers_for_request(
        &self,
        request: &StorageServiceRequest,
    ) -> crate::error::Result<HashSet<PeerNetworkId>, Error> {
        // 读取当前连接 peer，并按节点配置和网络 metadata 计算优先级。
        let peers_by_priorities = self.get_peers_by_priorities()?;

        // 按优先级顺序筛出真正能服务该请求的数据 peer。
        let mut serviceable_peers_by_priorities = vec![];
        for priority in PeerPriority::get_all_ordered_priorities() {
            // 当前优先级中，只有 summary 覆盖请求范围且未被冷却/禁用的 peer 会留下。
            let peers = self.identify_serviceable(&peers_by_priorities, priority, request);

            // 保留分桶顺序，后续选择会从高优先级向低优先级消耗。
            serviceable_peers_by_priorities.push(peers);
        }

        // subscription 请求一次只能绑定一个 peer，否则 stream index 和连续性无法由单一服务端保证。
        if request.data_request.is_subscription_request() {
            return self
                .choose_peer_for_subscription_request(request, serviceable_peers_by_priorities);
        }

        // 非订阅请求根据 multi-fetch 配置决定并发 fan-out 数量。
        let multi_fetch_config = self.data_client_config.data_multi_fetch_config;
        let num_peers_for_request = if multi_fetch_config.enable_multi_fetch {
            // 统计可服务 peer 数量。最低优先级 peer 通常可靠性差，只有没有其它候选时才纳入。
            let mut num_serviceable_peers = 0;
            for (index, peers) in serviceable_peers_by_priorities.iter().enumerate() {
                // 若已经有更高优先级候选，则跳过最后一个最低优先级桶。
                if (num_serviceable_peers == 0)
                    || (index < serviceable_peers_by_priorities.len() - 1)
                {
                    num_serviceable_peers += peers.len();
                }
            }

            // 根据 bucket 大小把可服务 peer 数映射为 fan-out；peer 越多，并发请求越多。
            let peer_ratio_for_request =
                num_serviceable_peers / multi_fetch_config.multi_fetch_peer_bucket_size;
            let mut num_peers_for_request = multi_fetch_config.min_peers_for_multi_fetch
                + (peer_ratio_for_request * multi_fetch_config.additional_requests_per_peer_bucket);

            // fan-out 不应超过当前可服务 peer 总数。
            num_peers_for_request = min(num_peers_for_request, num_serviceable_peers);

            // 同时受配置上限约束，避免单个请求产生过多网络任务。
            min(
                num_peers_for_request,
                multi_fetch_config.max_peers_for_multi_fetch,
            )
        } else {
            1 // multi-fetch 关闭时只选择一个 peer。
        };

        // 没有可用 peer 时提前返回，避免后续选择逻辑给出空集合但无法解释原因。
        if num_peers_for_request == 0 {
            return Err(Error::DataIsUnavailable(format!(
                "No peers are available to service the given request: {:?}",
                request
            )));
        }

        // 按请求类型选择 peer：optimistic fetch 和精确数据请求使用不同权重。
        if request.data_request.is_optimistic_fetch() {
            self.choose_peers_for_optimistic_fetch(
                request,
                serviceable_peers_by_priorities,
                num_peers_for_request,
            )
        } else {
            self.choose_peers_for_specific_data_request(
                request,
                serviceable_peers_by_priorities,
                num_peers_for_request,
            )
        }
    }

    /// 为 optimistic fetch 请求选择多个 peer。
    ///
    /// optimistic fetch 请求的是“从已知版本之后继续给我最新数据”，对 peer 是否接近最新链头更敏感。
    /// 因此这里先按优先级消耗候选，再在每个桶内按 validator 距离和延迟加权。
    fn choose_peers_for_optimistic_fetch(
        &self,
        request: &StorageServiceRequest,
        serviceable_peers_by_priorities: Vec<HashSet<PeerNetworkId>>,
        num_peers_for_request: usize,
    ) -> crate::error::Result<HashSet<PeerNetworkId>, Error> {
        // 从最高优先级桶开始选择，只有数量不足时才进入下一个优先级桶。
        let mut selected_peers = HashSet::new();
        for serviceable_peers in serviceable_peers_by_priorities {
            // 当前桶只选择仍需补足的数量，避免低优先级 peer 挤掉高优先级候选。
            let num_peers_remaining = num_peers_for_request.saturating_sub(selected_peers.len());
            let peers = self.choose_random_peers_by_distance_and_latency(
                serviceable_peers,
                num_peers_remaining,
            );

            // 合并到最终集合；`HashSet` 自然去重。
            selected_peers.extend(peers);

            // 达到 fan-out 目标后提前返回，避免扫描低优先级 peer。
            if selected_peers.len() >= num_peers_for_request {
                return Ok(selected_peers);
            }
        }

        // 至少选到一个 peer 即可继续；完全为空表示所有候选桶都不可用。
        if !selected_peers.is_empty() {
            Ok(selected_peers)
        } else {
            Err(Error::DataIsUnavailable(format!(
                "Unable to select peers for optimistic fetch request: {:?}",
                request
            )))
        }
    }

    /// 为精确数据请求选择多个 peer。
    ///
    /// 这类请求已经指定版本/epoch 范围，候选 peer 的 summary 已证明可服务，因此同一优先级内主要按
    /// 历史延迟加权，降低 tail latency。
    fn choose_peers_for_specific_data_request(
        &self,
        request: &StorageServiceRequest,
        serviceable_peers_by_priorities: Vec<HashSet<PeerNetworkId>>,
        num_peers_for_request: usize,
    ) -> crate::error::Result<HashSet<PeerNetworkId>, Error> {
        // 从高优先级到低优先级依次选择。
        let mut selected_peers = HashSet::new();
        for serviceable_peers in serviceable_peers_by_priorities {
            // 精确请求不需要 validator distance 权重，只按延迟倾向选择响应更快的 peer。
            let num_peers_remaining = num_peers_for_request.saturating_sub(selected_peers.len());
            let peers = self.choose_random_peers_by_latency(serviceable_peers, num_peers_remaining);

            // 合并本优先级桶中选出的 peer。
            selected_peers.extend(peers);

            // 达到 fan-out 目标后不再触碰更低优先级 peer。
            if selected_peers.len() >= num_peers_for_request {
                return Ok(selected_peers);
            }
        }

        // 完全为空时把请求内容带入错误，便于定位 summary 或连接状态问题。
        if !selected_peers.is_empty() {
            Ok(selected_peers)
        } else {
            Err(Error::DataIsUnavailable(format!(
                "Unable to select peers for specific data request: {:?}",
                request
            )))
        }
    }

    /// 为 subscription 请求选择单个 peer。
    ///
    /// 订阅请求依赖单调递增的 `subscription_stream_index`。同一 stream 必须尽量由同一个 peer 服务；
    /// 如果该 peer 不再可服务，函数返回错误让上层显式终止旧 stream 并重建。
    fn choose_peer_for_subscription_request(
        &self,
        request: &StorageServiceRequest,
        serviceable_peers_by_priorities: Vec<HashSet<PeerNetworkId>>,
    ) -> crate::error::Result<HashSet<PeerNetworkId>, Error> {
        // 按优先级顺序尝试选择；一旦某个桶选到 peer，即停止扫描更低优先级。
        for serviceable_peers in serviceable_peers_by_priorities {
            if let Some(selected_peer) =
                self.choose_serviceable_peer_for_subscription_request(request, serviceable_peers)?
            {
                return Ok(hashset![selected_peer]); // 找到唯一订阅 peer。
            }
        }

        // 没有任何 peer 能继续服务该订阅，请求方需要等待或重新规划 stream。
        Err(Error::DataIsUnavailable(format!(
            "Unable to select peers for subscription request: {:?}",
            request
        )))
    }

    /// 在一个优先级桶内选择可服务 subscription 请求的 peer。
    ///
    /// 若当前请求属于已存在的 stream，必须先检查旧 peer 是否仍在本桶可服务集合中。为了避免锁跨
    /// await，本函数只在同步代码段内读取和更新 `active_subscription_state`，实际网络请求在锁释放后发生。
    /// 如果该桶没有候选 peer，返回 `Ok(None)`，调用方会继续尝试下一个优先级桶。
    fn choose_serviceable_peer_for_subscription_request(
        &self,
        request: &StorageServiceRequest,
        serviceable_peers: HashSet<PeerNetworkId>,
    ) -> crate::error::Result<Option<PeerNetworkId>, Error> {
        // 当前优先级桶没有候选 peer，交给调用方尝试下一个桶。
        if serviceable_peers.is_empty() {
            return Ok(None);
        }

        // 从订阅请求中提取 stream id；非订阅变体到达这里表示调用方违反前置条件。
        let request_stream_id = match &request.data_request {
            DataRequest::SubscribeTransactionsWithProof(request) => {
                request.subscription_stream_metadata.subscription_stream_id
            },
            DataRequest::SubscribeTransactionOutputsWithProof(request) => {
                request.subscription_stream_metadata.subscription_stream_id
            },
            DataRequest::SubscribeTransactionsOrOutputsWithProof(request) => {
                request.subscription_stream_metadata.subscription_stream_id
            },
            DataRequest::SubscribeTransactionDataWithProof(request) => {
                request.subscription_stream_metadata.subscription_stream_id
            },
            data_request => {
                return Err(Error::UnexpectedErrorEncountered(format!(
                    "Invalid subscription request type found: {:?}",
                    data_request
                )))
            },
        };

        // 只在更新订阅粘性状态时短暂持锁，不在锁内执行网络或异步等待。
        let mut active_subscription_state = self.active_subscription_state.lock();

        // 如果当前请求属于同一 stream，优先复用旧 peer，保证 stream index 由同一服务端推进。
        if let Some(subscription_state) = active_subscription_state.take() {
            if subscription_state.subscription_stream_id == request_stream_id {
                // stream id 匹配后，需要确认旧 peer 仍然在当前可服务集合中。
                let peer_network_id = subscription_state.peer_network_id;
                return if serviceable_peers.contains(&peer_network_id) {
                    // 旧 peer 仍可服务，把状态放回锁内并继续使用它。
                    *active_subscription_state = Some(subscription_state);
                    Ok(Some(peer_network_id))
                } else {
                    // 旧 peer 已不能服务，或不再处于当前最高可用优先级；返回错误让上层终止该 stream。
                    Err(Error::DataIsUnavailable(format!(
                        "The peer that we were previously subscribing to should no \
                        longer service the subscriptions! Peer: {:?}, request: {:?}",
                        peer_network_id, request
                    )))
                };
            }
        }

        // 新 stream 或旧状态不匹配时，在当前桶内按距离/延迟选择一个 peer。
        let selected_peer = self
            .choose_random_peers_by_distance_and_latency(serviceable_peers, 1)
            .into_iter()
            .next();

        // 成功选择后记录 stream id 与 peer 的绑定，下一次订阅请求会优先复用。
        if let Some(selected_peer) = selected_peer {
            let subscription_state = SubscriptionState::new(selected_peer, request_stream_id);
            *active_subscription_state = Some(subscription_state);
        }

        Ok(selected_peer)
    }

    /// 从可服务 peer 集合中按延迟加权随机选择若干 peer。
    ///
    /// 延迟指标不足时会回退到随机补齐，因此调用方不需要因为新 peer 缺少历史样本而特殊处理。
    fn choose_random_peers_by_latency(
        &self,
        serviceable_peers: HashSet<PeerNetworkId>,
        num_peers_to_choose: usize,
    ) -> HashSet<PeerNetworkId> {
        // 优先选择历史延迟较低的 peer。
        let selected_peers = utils::choose_peers_by_latency(
            self.data_client_config.clone(),
            num_peers_to_choose as u64,
            serviceable_peers.clone(),
            self.get_peers_and_metadata(),
            true,
        );

        // 如果延迟加权无法选满，从剩余可服务 peer 随机补齐。
        utils::extend_with_random_peers(selected_peers, serviceable_peers, num_peers_to_choose)
    }

    /// 在指定优先级桶内识别能服务给定请求的 peer。
    ///
    /// 可服务性由 `PeerStates` 根据 peer 的 advertised summary、评分冷却状态和请求范围判断。
    /// 该函数不改变 peer 状态，只返回当前快照下的候选集合。
    fn identify_serviceable(
        &self,
        peers_by_priorities: &BTreeMap<PeerPriority, HashSet<PeerNetworkId>>,
        priority: PeerPriority,
        request: &StorageServiceRequest,
    ) -> HashSet<PeerNetworkId> {
        // 读取指定优先级桶；没有该桶时使用空集合。
        let prospective_peers = peers_by_priorities
            .get(&priority)
            .unwrap_or(&hashset![])
            .clone();

        // 逐个询问 `PeerStates`，过滤掉 summary 不覆盖、被冷却或不可用的 peer。
        prospective_peers
            .into_iter()
            .filter(|peer| {
                self.peer_states
                    .can_service_request(peer, self.time_service.clone(), request)
            })
            .collect()
    }

    /// 返回当前与本节点连接的所有 storage service peer。
    ///
    /// 空集合被视为错误，因为 data client 无法在没有 peer 的情况下满足任何网络数据请求。
    fn get_all_connected_peers(&self) -> crate::error::Result<HashSet<PeerNetworkId>, Error> {
        let connected_peers = self.storage_service_client.get_available_peers()?;
        if connected_peers.is_empty() {
            return Err(Error::NoConnectedPeers(
                "No available peers found!".to_owned(),
            ));
        }

        Ok(connected_peers)
    }

    /// 返回按 `PeerPriority` 分组的已连接 peer。
    ///
    /// priority 依赖节点配置、网络身份和 peer metadata。调用方会按 `BTreeMap` 中的优先级顺序选择，
    /// 因此这里保留结构化分桶而不是直接返回扁平集合。
    fn get_peers_by_priorities(
        &self,
    ) -> crate::error::Result<BTreeMap<PeerPriority, HashSet<PeerNetworkId>>, Error> {
        // 先获取当前连接 peer；没有连接时直接向上传播错误。
        let all_connected_peers = self.get_all_connected_peers()?;

        // 逐个 peer 计算优先级并写入对应桶。
        let mut peers_by_priorities = BTreeMap::new();
        for peer in all_connected_peers {
            // 根据 base config、network metadata 和 peer id 计算该 peer 的优先级。
            let priority = priority::get_peer_priority(
                self.base_config.clone(),
                self.get_peers_and_metadata(),
                &peer,
            );

            // 同一优先级下使用集合存放，避免重复 peer。
            peers_by_priorities
                .entry(priority)
                .or_insert_with(HashSet::new)
                .insert(peer);
        }

        Ok(peers_by_priorities)
    }

    /// 返回高优先级 peer 与普通 peer 两个集合。
    ///
    /// 这里的 “priority peer” 只表示 `is_high_priority_peer()` 为 true 的 peer；
    /// 其它 priority 分类统一归入 regular，用于粗粒度连接指标和日志。
    pub fn get_priority_and_regular_peers(
        &self,
    ) -> crate::error::Result<(HashSet<PeerNetworkId>, HashSet<PeerNetworkId>), Error> {
        // 指标只统计当前连接中的 peer。
        let all_connected_peers = self.get_all_connected_peers()?;

        // 根据配置和 metadata 把 peer 分入高优先级或普通集合。
        let mut priority_peers = hashset![];
        let mut regular_peers = hashset![];
        for peer in all_connected_peers {
            if priority::is_high_priority_peer(
                self.base_config.clone(),
                self.get_peers_and_metadata(),
                &peer,
            ) {
                priority_peers.insert(peer);
            } else {
                regular_peers.insert(peer);
            }
        }

        Ok((priority_peers, regular_peers))
    }

    /// 将 storage request 并发发送给若干 peer，并解码第一个成功响应。
    ///
    /// peer 集合由请求类型和 peer summary 决定。multi-fetch 会为同一逻辑请求启动多个 Tokio task；
    /// 任意 task 返回合法响应后，其它未完成 task 会通过 abort handle 取消。取消只停止本地等待，
    /// 已经发出的网络 RPC 可能仍在远端执行，但其结果不会再影响调用方。
    ///
    /// 如果所有 peer 都失败，会收集各失败原因并返回 `DataIsUnavailable`，上层据此选择重试或重建 stream。
    async fn send_request_and_decode<T, E>(
        &self,
        request: StorageServiceRequest,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<T>>
    where
        T: TryFrom<StorageServiceResponse, Error = E> + Send + Sync + 'static,
        E: Into<Error>,
    {
        // 根据 request 的数据范围、订阅属性和 multi-fetch 配置选择 peer。
        let peers = self.choose_peers_for_request(&request)?;

        // 理论上选择函数应保证非空；这里保留防御性检查，避免空 fan-out 静默挂起。
        if peers.is_empty() {
            return Err(Error::DataIsUnavailable(format!(
                "No peers were chosen to service the given request: {:?}",
                request
            )));
        }

        // 记录该请求实际 fan-out 的 peer 数。
        metrics::observe_value_with_label(
            &metrics::MULTI_FETCHES_PER_REQUEST,
            &request.get_label(),
            peers.len() as f64,
        );

        // 为每个 peer 启动独立 task，并保存 abort handle 以便首个成功后取消其它等待。
        let mut sent_requests = FuturesUnordered::new();
        let mut abort_handles = vec![];
        for peer in peers {
            // 克隆 data client 和 request 进入 task；共享状态通过 `Arc` 持有。
            let aptos_data_client = self.clone();
            let request = request.clone();
            let sent_request = tokio::spawn(async move {
                aptos_data_client
                    .send_request_to_peer_and_decode(peer, request, request_timeout_ms)
                    .await
            });
            let abort_handle = sent_request.abort_handle();

            // `FuturesUnordered` 让最快完成的 task 先被处理；abort handle 用于关闭剩余 task。
            sent_requests.push(sent_request);
            abort_handles.push(abort_handle);
        }

        // 等待第一个成功响应。所有失败都会被记录，直到没有剩余 task。
        let num_sent_requests = sent_requests.len();
        let mut sent_request_errors = vec![];
        for _ in 0..num_sent_requests {
            if let Ok(response_result) = sent_requests.select_next_some().await {
                match response_result {
                    Ok(response) => {
                        // 已拿到可解码响应，取消其它未完成 task，避免重复唤醒调用方。
                        for abort_handle in abort_handles {
                            abort_handle.abort();
                        }
                        return Ok(response); // 返回首个成功响应。
                    },
                    Err(error) => {
                        // 当前 peer 失败，继续等待其它 peer 可能成功的响应。
                        sent_request_errors.push(error)
                    },
                }
            }
        }

        // 所有 fan-out 请求都失败，把错误集合带回给上层日志和重试逻辑。
        Err(Error::DataIsUnavailable(format!(
            "All {} attempts failed for the given request: {:?}. Errors: {:?}",
            num_sent_requests, request, sent_request_errors
        )))
    }

    /// 向指定 peer 发送请求并解码为调用方期望的 payload 类型。
    ///
    /// 该函数处理请求延迟指标、压缩契约校验和 enum 变体转换。反序列化/解压相关转换放入
    /// `spawn_blocking`，避免大响应在 async worker 上占用过久。
    pub async fn send_request_to_peer_and_decode<T, E>(
        &self,
        peer: PeerNetworkId,
        request: StorageServiceRequest,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<T>>
    where
        T: TryFrom<StorageServiceResponse, Error = E> + Send + 'static,
        E: Into<Error>,
    {
        // 请求计时器只有在收到有效 storage response 时才记录成功延迟。
        let timer = start_request_timer(&metrics::REQUEST_LATENCIES, &request.get_label(), peer);

        // 发送 RPC 并等待底层 storage service client 返回原始 response。
        let response = self
            .send_request_to_peer(peer, request.clone(), request_timeout_ms)
            .await;

        // 失败请求不写入成功延迟直方图；成功响应才停止并记录 timer。
        let storage_response = match response {
            Ok(storage_response) => {
                timer.stop_and_record(); // 记录成功响应延迟。
                storage_response
            },
            Err(error) => {
                timer.stop_and_discard(); // 丢弃 timer，避免错误请求污染成功延迟指标。
                return Err(error);
            },
        };

        // 校验压缩契约：请求是否启用压缩必须与响应实际编码一致。
        let (context, storage_response) = storage_response.into_parts();
        if request.use_compression && !storage_response.is_compressed() {
            return Err(Error::InvalidResponse(format!(
                "Requested compressed data, but the response was uncompressed! Response: {:?}",
                storage_response.get_label()
            )));
        } else if !request.use_compression && storage_response.is_compressed() {
            return Err(Error::InvalidResponse(format!(
                "Requested uncompressed data, but the response was compressed! Response: {:?}",
                storage_response.get_label()
            )));
        }

        // 将 storage service 的 enum 响应转换成调用方期望的具体类型。该过程可能触发 serde 和解压，
        // 因此放到 blocking pool 中执行。
        tokio::task::spawn_blocking(move || {
            match T::try_from(storage_response) {
                Ok(new_payload) => Ok(Response::new(context, new_payload)),
                // enum 变体不匹配表示远端响应类型错误，需要通过 callback 影响该 peer 评分。
                Err(err) => {
                    context
                        .response_callback
                        .notify_bad_response(ResponseError::InvalidPayloadDataType);
                    Err(err.into())
                },
            }
        })
        .await
        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?
    }

    /// 向指定 peer 发送原始 storage service 请求。
    ///
    /// 该层只负责网络发送、错误归类和 peer score 初步更新；响应 payload 是否可信由上层验证，
    /// 若之后发现 proof 或数据无效，会通过 `ResponseCallback` 再次扣分。
    async fn send_request_to_peer(
        &self,
        peer: PeerNetworkId,
        request: StorageServiceRequest,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<StorageServiceResponse>, Error> {
        // 生成本地唯一请求 id，用于日志和 response callback 关联。
        let id = self.response_id_generator.next();

        // 发送前记录 trace 和请求计数，便于诊断 peer 选择与 fan-out 行为。
        trace!(
            (LogSchema::new(LogEntry::StorageServiceRequest)
                .event(LogEvent::SendRequest)
                .request_type(&request.get_label())
                .request_id(id)
                .peer(&peer)
                .request_data(&request))
        );
        self.update_sent_request_metrics(peer, &request);

        // 委托底层 storage service client 执行 RPC，并设置单请求 timeout。
        let result = self
            .storage_service_client
            .send_request(
                peer,
                Duration::from_millis(request_timeout_ms),
                request.clone(),
            )
            .await;
        match result {
            Ok(response) => {
                trace!(
                    (LogSchema::new(LogEntry::StorageServiceResponse)
                        .event(LogEvent::ResponseSuccess)
                        .request_type(&request.get_label())
                        .request_id(id)
                        .peer(&peer))
                );

                // 原始 storage response 成功返回，先更新接收计数。
                self.update_received_response_metrics(peer, &request);

                // 只要响应通过 data client 层的网络和类型边界，先记为一次成功服务。
                // 若后续 consumer 发现 proof、版本或 payload 无效，会通过 callback 再报告坏响应。
                // 这样每次 RPC 在 data client 层有明确的网络成功/失败记录，同时保留上层语义校验反馈。
                self.peer_states.update_score_success(peer);

                // 打包后续错误回调需要的上下文；payload 被消费后仍能定位原 peer 和请求。
                let response_callback = AptosNetResponseCallback {
                    data_client: self.clone(),
                    id,
                    peer,
                    request,
                };
                let context = ResponseContext::new(id, Box::new(response_callback));
                Ok(Response::new(context, response))
            },
            Err(error) => {
                // 将网络层和 storage service client 错误归一化为 data client 错误，同时决定评分维度。
                let client_error = match error {
                    aptos_storage_service_client::Error::RpcError(rpc_error) => match rpc_error {
                        RpcError::NotConnected(_) => {
                            Error::DataIsUnavailable(rpc_error.to_string())
                        },
                        RpcError::TimedOut => {
                            Error::TimeoutWaitingForResponse(rpc_error.to_string())
                        },
                        _ => Error::UnexpectedErrorEncountered(rpc_error.to_string()),
                    },
                    aptos_storage_service_client::Error::StorageServiceError(err) => {
                        Error::UnexpectedErrorEncountered(err.to_string())
                    },
                    _ => Error::UnexpectedErrorEncountered(error.to_string()),
                };

                warn!(
                    (LogSchema::new(LogEntry::StorageServiceResponse)
                        .event(LogEvent::ResponseError)
                        .request_type(&request.get_label())
                        .request_id(id)
                        .peer(&peer)
                        .error(&client_error))
                );

                increment_request_counter(
                    &metrics::ERROR_RESPONSES,
                    client_error.get_label(),
                    peer,
                );

                self.notify_bad_response(id, peer, &request, ErrorType::NotUseful);
                Err(client_error)
            },
        }
    }

    /// 根据 response callback 报告更新指定 peer 的错误评分。
    ///
    /// `_id` 和 `_request` 当前只保留给未来更细粒度的日志/审计使用；评分实际按 peer 和错误类型聚合。
    fn notify_bad_response(
        &self,
        _id: ResponseId,
        peer: PeerNetworkId,
        _request: &StorageServiceRequest,
        error_type: ErrorType,
    ) {
        self.peer_states.update_score_error(peer, error_type);
    }

    /// 根据 `DataRequest` 构造 storage service 请求并发送到网络。
    ///
    /// 压缩开关在这里统一写入 `StorageServiceRequest`，保证所有接口方法遵守同一配置。
    async fn create_and_send_storage_request<T, E>(
        &self,
        request_timeout_ms: u64,
        data_request: DataRequest,
    ) -> crate::error::Result<Response<T>>
    where
        T: TryFrom<StorageServiceResponse, Error = E> + Send + Sync + 'static,
        E: Into<Error>,
    {
        let storage_request =
            StorageServiceRequest::new(data_request, self.data_client_config.use_compression);
        self.send_request_and_decode(storage_request, request_timeout_ms)
            .await
    }

    /// 更新 data client 成功收到响应后的全局和 peer 级指标。
    ///
    /// 这里表示 RPC 层成功返回，不等价于上层 proof 验证通过。
    fn update_received_response_metrics(
        &self,
        peer: PeerNetworkId,
        request: &StorageServiceRequest,
    ) {
        // 更新按请求类型和 peer 维度聚合的成功响应计数。
        increment_request_counter(&metrics::SUCCESS_RESPONSES, &request.get_label(), peer);

        // 更新 `PeerStates` 内部的 peer 级响应计数，供周期性日志和评分观察使用。
        self.peer_states
            .increment_received_response_counter(peer, request);
    }

    /// 更新 data client 发出请求后的全局和 peer 级指标。
    fn update_sent_request_metrics(&self, peer: PeerNetworkId, request: &StorageServiceRequest) {
        // 更新全局请求计数。
        increment_request_counter(&metrics::SENT_REQUESTS, &request.get_label(), peer);

        // 更新 peer 级请求计数，用于观察某个 peer 是否被过度选择。
        self.peer_states
            .increment_sent_request_counter(peer, request);
    }

    /// 返回 peer states 的共享句柄。
    ///
    /// 测试和上层组件可通过该句柄读取或注入 peer 状态；所有权仍由 `Arc` 共享管理。
    pub fn get_peer_states(&self) -> Arc<PeerStates> {
        self.peer_states.clone()
    }
}

#[async_trait]
impl AptosDataClientInterface for AptosDataClient {
    fn get_global_data_summary(&self) -> GlobalDataSummary {
        self.global_summary_cache.load().clone().deref().clone()
    }

    async fn get_epoch_ending_ledger_infos(
        &self,
        start_epoch: Epoch,
        expected_end_epoch: Epoch,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<Vec<LedgerInfoWithSignatures>>> {
        let data_request = DataRequest::GetEpochEndingLedgerInfos(EpochEndingLedgerInfoRequest {
            start_epoch,
            expected_end_epoch,
        });
        let response: Response<EpochChangeProof> = self
            .create_and_send_storage_request(request_timeout_ms, data_request)
            .await?;
        Ok(response.map(|epoch_change| epoch_change.ledger_info_with_sigs))
    }

    async fn get_new_transaction_outputs_with_proof(
        &self,
        known_version: Version,
        known_epoch: Epoch,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<(TransactionOutputListWithProofV2, LedgerInfoWithSignatures)>>
    {
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::get_new_transaction_output_data_with_proof(
                known_version,
                known_epoch,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::GetNewTransactionOutputsWithProof(NewTransactionOutputsWithProofRequest {
                known_version,
                known_epoch,
            })
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn get_new_transactions_with_proof(
        &self,
        known_version: Version,
        known_epoch: Epoch,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<(TransactionListWithProofV2, LedgerInfoWithSignatures)>>
    {
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::get_new_transaction_data_with_proof(
                known_version,
                known_epoch,
                include_events,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::GetNewTransactionsWithProof(NewTransactionsWithProofRequest {
                known_version,
                known_epoch,
                include_events,
            })
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn get_new_transactions_or_outputs_with_proof(
        &self,
        known_version: Version,
        known_epoch: Epoch,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> crate::error::Result<
        Response<(TransactionOrOutputListWithProofV2, LedgerInfoWithSignatures)>,
    > {
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::get_new_transaction_or_output_data_with_proof(
                known_version,
                known_epoch,
                include_events,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::GetNewTransactionsOrOutputsWithProof(
                NewTransactionsOrOutputsWithProofRequest {
                    known_version,
                    known_epoch,
                    include_events,
                    max_num_output_reductions: self.get_max_num_output_reductions(),
                },
            )
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn get_number_of_states(
        &self,
        version: Version,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<u64>> {
        let data_request = DataRequest::GetNumberOfStatesAtVersion(version);
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn get_state_values_with_proof(
        &self,
        version: u64,
        start_index: u64,
        end_index: u64,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<StateValueChunkWithProof>> {
        let data_request = DataRequest::GetStateValuesWithProof(StateValuesWithProofRequest {
            version,
            start_index,
            end_index,
        });
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn get_transaction_outputs_with_proof(
        &self,
        proof_version: Version,
        start_version: Version,
        end_version: Version,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<TransactionOutputListWithProofV2>> {
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::get_transaction_output_data_with_proof(
                proof_version,
                start_version,
                end_version,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::GetTransactionOutputsWithProof(TransactionOutputsWithProofRequest {
                proof_version,
                start_version,
                end_version,
            })
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn get_transactions_with_proof(
        &self,
        proof_version: Version,
        start_version: Version,
        end_version: Version,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<TransactionListWithProofV2>> {
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::get_transaction_data_with_proof(
                proof_version,
                start_version,
                end_version,
                include_events,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::GetTransactionsWithProof(TransactionsWithProofRequest {
                proof_version,
                start_version,
                end_version,
                include_events,
            })
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn get_transactions_or_outputs_with_proof(
        &self,
        proof_version: Version,
        start_version: Version,
        end_version: Version,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<TransactionOrOutputListWithProofV2>> {
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::get_transaction_or_output_data_with_proof(
                proof_version,
                start_version,
                end_version,
                include_events,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::GetTransactionsOrOutputsWithProof(TransactionsOrOutputsWithProofRequest {
                proof_version,
                start_version,
                end_version,
                include_events,
                max_num_output_reductions: self.get_max_num_output_reductions(),
            })
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn subscribe_to_transaction_outputs_with_proof(
        &self,
        request_metadata: SubscriptionRequestMetadata,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<(TransactionOutputListWithProofV2, LedgerInfoWithSignatures)>>
    {
        let subscription_stream_metadata = SubscriptionStreamMetadata {
            known_version_at_stream_start: request_metadata.known_version_at_stream_start,
            known_epoch_at_stream_start: request_metadata.known_epoch_at_stream_start,
            subscription_stream_id: request_metadata.subscription_stream_id,
        };
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::subscribe_transaction_output_data_with_proof(
                subscription_stream_metadata,
                request_metadata.subscription_stream_index,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::SubscribeTransactionOutputsWithProof(
                SubscribeTransactionOutputsWithProofRequest {
                    subscription_stream_metadata,
                    subscription_stream_index: request_metadata.subscription_stream_index,
                },
            )
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn subscribe_to_transactions_with_proof(
        &self,
        request_metadata: SubscriptionRequestMetadata,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> crate::error::Result<Response<(TransactionListWithProofV2, LedgerInfoWithSignatures)>>
    {
        let subscription_stream_metadata = SubscriptionStreamMetadata {
            known_version_at_stream_start: request_metadata.known_version_at_stream_start,
            known_epoch_at_stream_start: request_metadata.known_epoch_at_stream_start,
            subscription_stream_id: request_metadata.subscription_stream_id,
        };
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::subscribe_transaction_data_with_proof(
                subscription_stream_metadata,
                request_metadata.subscription_stream_index,
                include_events,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::SubscribeTransactionsWithProof(SubscribeTransactionsWithProofRequest {
                subscription_stream_metadata,
                include_events,
                subscription_stream_index: request_metadata.subscription_stream_index,
            })
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }

    async fn subscribe_to_transactions_or_outputs_with_proof(
        &self,
        request_metadata: SubscriptionRequestMetadata,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> crate::error::Result<
        Response<(TransactionOrOutputListWithProofV2, LedgerInfoWithSignatures)>,
    > {
        let subscription_stream_metadata = SubscriptionStreamMetadata {
            known_version_at_stream_start: request_metadata.known_version_at_stream_start,
            known_epoch_at_stream_start: request_metadata.known_epoch_at_stream_start,
            subscription_stream_id: request_metadata.subscription_stream_id,
        };
        let data_request = if self.is_transaction_v2_enabled() {
            DataRequest::subscribe_transaction_or_output_data_with_proof(
                subscription_stream_metadata,
                request_metadata.subscription_stream_index,
                include_events,
                self.get_max_response_bytes(),
            )
        } else {
            DataRequest::SubscribeTransactionsOrOutputsWithProof(
                SubscribeTransactionsOrOutputsWithProofRequest {
                    subscription_stream_metadata,
                    include_events,
                    max_num_output_reductions: self.get_max_num_output_reductions(),
                    subscription_stream_index: request_metadata.subscription_stream_index,
                },
            )
        };
        self.create_and_send_storage_request(request_timeout_ms, data_request)
            .await
    }
}

/// AptosNet 请求的回调上下文，用于在响应被消费后更新 peer 评分。
///
/// data client 在返回 `Response<T>` 时把该对象放进 `ResponseContext`。如果上层验证发现 payload
/// 类型、proof 或数据内容无效，会调用 `notify_bad_response()`，从而把语义错误反馈给最初提供数据的 peer。
struct AptosNetResponseCallback {
    data_client: AptosDataClient,
    id: ResponseId,
    peer: PeerNetworkId,
    request: StorageServiceRequest,
}

impl ResponseCallback for AptosNetResponseCallback {
    fn notify_bad_response(&self, error: ResponseError) {
        let error_type = ErrorType::from(error);
        self.data_client
            .notify_bad_response(self.id, self.peer, &self.request, error_type);
    }
}

impl fmt::Debug for AptosNetResponseCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AptosNetResponseCallback")
            .field("data_client", &"..")
            .field("id", &self.id)
            .field("peer", &self.peer)
            .field("request", &self.request)
            .finish()
    }
}

/// 当前 subscription stream 的本地粘性状态。
///
/// `subscription_stream_id` 标识上层创建的连续订阅；`peer_network_id` 是当前负责该 stream 的 peer。
/// 该结构只在 `active_subscription_state` 锁内读写，不跨 await 移动到异步临界区。
#[derive(Clone, Debug)]
struct SubscriptionState {
    peer_network_id: PeerNetworkId,
    subscription_stream_id: u64,
}

impl SubscriptionState {
    fn new(peer_network_id: PeerNetworkId, subscription_stream_id: u64) -> Self {
        Self {
            peer_network_id,
            subscription_stream_id,
        }
    }
}

/// 更新高优先级和普通 peer 的连接数量指标。
///
/// 该函数只用于观测，不影响 peer 选择。日志和 gauge 使用同一快照，便于对齐排查。
fn update_priority_and_regular_peer_metrics(
    priority_peers: &HashSet<PeerNetworkId>,
    regular_peers: &HashSet<PeerNetworkId>,
) {
    // 先记录日志，保留本次采样的两个集合大小。
    let num_priority_peers = priority_peers.len();
    let num_regular_peers = regular_peers.len();
    info!(
        (LogSchema::new(LogEntry::PeerStates)
            .event(LogEvent::PriorityAndRegularPeers)
            .message(&format!(
                "Number of priority peers: {:?}. Number of regular peers: {:?}",
                num_priority_peers, num_regular_peers,
            )))
    );

    // 再更新指标 gauge；下一次采样会覆盖旧值。
    set_gauge(
        &metrics::CONNECTED_PEERS,
        PRIORITIZED_PEER,
        num_priority_peers as u64,
    );
    set_gauge(
        &metrics::CONNECTED_PEERS,
        REGULAR_PEER,
        num_regular_peers as u64,
    );
}

/// 按 `PeerPriority` 更新连接 peer 数指标。
///
/// 输入来自一次 peer 分桶快照；函数内部不再访问网络 metadata，避免日志和指标看到不同集合。
fn update_peer_priority_metrics(
    peers_by_priority: &BTreeMap<PeerPriority, HashSet<PeerNetworkId>>,
) {
    // 把 peer 集合转换为每个优先级的数量，方便日志和 gauge 共用。
    let mut num_peers_by_priority = BTreeMap::new();
    for (priority, peers) in peers_by_priority {
        num_peers_by_priority.insert(priority, peers.len());
    }

    // 记录细粒度优先级分布。
    info!(
        (LogSchema::new(LogEntry::PeerStates)
            .event(LogEvent::PriorityPeerCategories)
            .message(&format!(
                "Number of connected peers by priority: {:?}",
                num_peers_by_priority,
            )))
    );

    // 更新每个优先级桶的 gauge。
    for (priority, num_peers) in num_peers_by_priority {
        set_gauge(
            &metrics::CONNECTED_PEERS_AND_PRIORITIES,
            &priority.get_label(),
            num_peers as u64,
        );
    }
}
