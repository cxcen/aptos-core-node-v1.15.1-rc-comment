// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{
    adapter::TLedgerInfoProvider,
    dag_fetcher::TDagFetcher,
    dag_store::DagStore,
    storage::DAGStorage,
    types::{CertifiedNodeMessage, RemoteFetchRequest},
    ProofNotifier,
};
use crate::{
    dag::DAGMessage, network::IncomingDAGRequest, payload_manager::TPayloadManager,
    pipeline::execution_client::TExecutionClient,
};
use anyhow::{bail, ensure};
use aptos_channels::aptos_channel;
use aptos_consensus_types::common::{Author, Round};
use aptos_logger::{debug, error};
use aptos_time_service::TimeService;
use aptos_types::{
    epoch_change::EpochChangeProof, epoch_state::EpochState, ledger_info::LedgerInfoWithSignatures,
};
use core::fmt;
use futures::StreamExt;
use std::sync::Arc;

#[derive(Debug)]
pub enum SyncOutcome {
    NeedsSync(CertifiedNodeMessage),
    Synced(Option<CertifiedNodeMessage>),
    EpochEnds,
}

impl fmt::Display for SyncOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncOutcome::NeedsSync(_) => write!(f, "NeedsSync"),
            SyncOutcome::Synced(_) => write!(f, "Synced"),
            SyncOutcome::EpochEnds => write!(f, "EpochEnds"),
        }
    }
}

/// 根据随 certified node 携带的 LedgerInfo 判断是否切换到 state sync。
///
/// 这里的安全边界很窄：只有当 LedgerInfo 超出本地 DAG/执行窗口时才验证其签名并触发同步；
/// 未触发同步时，certified node 仍会回到常规 DAG 处理路径，由节点证书和 DAG 规则继续校验。
pub(super) struct StateSyncTrigger {
    epoch_state: Arc<EpochState>,
    ledger_info_provider: Arc<dyn TLedgerInfoProvider>,
    dag_store: Arc<DagStore>,
    proof_notifier: Arc<dyn ProofNotifier>,
    dag_window_size_config: Round,
}

impl StateSyncTrigger {
    pub(super) fn new(
        epoch_state: Arc<EpochState>,
        ledger_info_provider: Arc<dyn TLedgerInfoProvider>,
        dag_store: Arc<DagStore>,
        proof_notifier: Arc<dyn ProofNotifier>,
        dag_window_size_config: Round,
    ) -> Self {
        Self {
            epoch_state,
            ledger_info_provider,
            dag_store,
            proof_notifier,
            dag_window_size_config,
        }
    }

    fn verify_ledger_info(&self, ledger_info: &LedgerInfoWithSignatures) -> anyhow::Result<()> {
        ensure!(ledger_info.commit_info().epoch() == self.epoch_state.epoch);

        if ledger_info.commit_info().round() > 0 {
            ledger_info
                .verify_signatures(&self.epoch_state.verifier)
                .map_err(|e| anyhow::anyhow!("unable to verify ledger info: {}", e))?;
        }

        Ok(())
    }

    /// 检查收到的 certified node 是否携带了需要 state sync 的 commit proof。
    pub(super) async fn check(&self, node: CertifiedNodeMessage) -> anyhow::Result<SyncOutcome> {
        let ledger_info_with_sigs = node.ledger_info();

        self.notify_commit_proof(ledger_info_with_sigs).await;

        if !self.need_sync_for_ledger_info(ledger_info_with_sigs) {
            return Ok(SyncOutcome::Synced(Some(node)));
        }

        // 只有真正需要同步时才验证 LedgerInfo 签名；否则避免在普通 DAG 快路径上重复开销。
        self.verify_ledger_info(ledger_info_with_sigs)?;

        if ledger_info_with_sigs.ledger_info().ends_epoch() {
            self.proof_notifier
                .send_epoch_change(EpochChangeProof::new(
                    vec![ledger_info_with_sigs.clone()],
                    /* more = */ false,
                ))
                .await;
            return Ok(SyncOutcome::EpochEnds);
        }

        Ok(SyncOutcome::NeedsSync(node))
    }

    /// 如果 commit proof 指向的 anchor 已经在解耦执行流水线中排序，则直接通知 proof 推进。
    async fn notify_commit_proof(&self, ledger_info: &LedgerInfoWithSignatures) {
        // 条件要求 LedgerInfo round 已超过本地 committed anchor，且该 anchor 已在 DAG 中 ordered。
        if self
            .ledger_info_provider
            .get_highest_committed_anchor_round()
            < ledger_info.commit_info().round()
            && self
                .dag_store
                .read()
                .highest_ordered_anchor_round()
                .unwrap_or_default()
                >= ledger_info.commit_info().round()
        {
            self.proof_notifier
                .send_commit_proof(ledger_info.clone())
                .await
        }
    }

    /// 判断本地是否已落后到无法通过 DAG fetch 补齐。
    ///
    /// 返回 true 表示 LedgerInfo 指向的 block 很可能已经不在本地 buffer/window 中，需要走
    /// execution state sync；返回 false 则继续让常规 DAG 路径处理该 certified node。
    fn need_sync_for_ledger_info(&self, li: &LedgerInfoWithSignatures) -> bool {
        if li.commit_info().round()
            <= self
                .ledger_info_provider
                .get_highest_committed_anchor_round()
        {
            return false;
        }

        let dag_reader = self.dag_store.read();
        // 检查两类落后：DAG 最高 round 已明显落后于 LedgerInfo committed round，或本地执行
        // committed anchor 落后超过 2*DAG_WINDOW。

        // 此时依赖 fetch 已不可靠，因为缺失节点可能已经被对端垃圾回收。
        dag_reader.is_empty()
            || dag_reader.highest_round() + 1 + self.dag_window_size_config
                < li.commit_info().round()
            || self
                .ledger_info_provider
                .get_highest_committed_anchor_round()
                + 2 * self.dag_window_size_config
                < li.commit_info().round()
    }
}

/// 执行 DAG state sync 的适配器。
///
/// 它创建一个临时 `DagStore` 承接远端 fetch 结果，随后让 execution client 同步到目标
/// LedgerInfo。同步成功后返回临时 store 的内部值，调用方再决定如何替换当前 DAG 状态。
pub(super) struct DagStateSynchronizer {
    epoch_state: Arc<EpochState>,
    time_service: TimeService,
    execution_client: Arc<dyn TExecutionClient>,
    storage: Arc<dyn DAGStorage>,
    payload_manager: Arc<dyn TPayloadManager>,
    dag_window_size_config: Round,
}

impl DagStateSynchronizer {
    pub fn new(
        epoch_state: Arc<EpochState>,
        time_service: TimeService,
        execution_client: Arc<dyn TExecutionClient>,
        storage: Arc<dyn DAGStorage>,
        payload_manager: Arc<dyn TPayloadManager>,
        dag_window_size_config: Round,
    ) -> Self {
        Self {
            epoch_state,
            time_service,
            execution_client,
            storage,
            payload_manager,
            dag_window_size_config,
        }
    }

    pub(crate) fn build_request(
        &self,
        node: &CertifiedNodeMessage,
        current_dag_store: Arc<DagStore>,
        highest_committed_anchor_round: Round,
    ) -> (RemoteFetchRequest, Vec<Author>, Arc<DagStore>) {
        let commit_li = node.ledger_info();

        {
            let dag_reader = current_dag_store.read();
            assert!(
                dag_reader
                    .highest_ordered_anchor_round()
                    .unwrap_or_default()
                    < commit_li.commit_info().round()
                    || highest_committed_anchor_round + self.dag_window_size_config
                        < commit_li.commit_info().round()
            );
        }

        // TODO: 如果 fetch 缺失窗口内节点后 crash，重启可能留下 DAG gap；后续需要在 gap 前清理。

        // 创建临时 DAG store，并从目标 certified node 往回 fetch 窗口内节点。
        let target_round = node.round();
        let start_round = commit_li
            .commit_info()
            .round()
            .saturating_sub(self.dag_window_size_config);
        let sync_dag_store = Arc::new(DagStore::new_empty(
            self.epoch_state.clone(),
            self.storage.clone(),
            self.payload_manager.clone(),
            start_round,
            self.dag_window_size_config,
        ));
        let bitmask = { sync_dag_store.read().bitmask(target_round) };
        let request = RemoteFetchRequest::new(
            self.epoch_state.epoch,
            vec![node.metadata().clone()],
            bitmask,
        );

        let responders = node
            .certificate()
            .signatures()
            .get_signers_addresses(&self.epoch_state.verifier.get_ordered_account_addresses());

        (request, responders, sync_dag_store)
    }

    /// 执行 fetch 和 execution sync。
    ///
    /// 前置条件：调用方已经通过 `StateSyncTrigger` 判定需要同步并验证目标 LedgerInfo。
    pub async fn sync_dag_to(
        &self,
        dag_fetcher: impl TDagFetcher,
        request: RemoteFetchRequest,
        responders: Vec<Author>,
        sync_dag_store: Arc<DagStore>,
        commit_li: LedgerInfoWithSignatures,
    ) -> anyhow::Result<DagStore> {
        match dag_fetcher
            .fetch(request, responders, sync_dag_store.clone())
            .await
        {
            Ok(_) => {},
            Err(err) => {
                error!("error fetching nodes {}", err);
                bail!(err)
            },
        }

        self.execution_client.sync_to_target(commit_li).await?;

        let inner =
            Arc::into_inner(sync_dag_store).expect("Only one strong reference should exists");
        Ok(inner)
    }
}

/// state sync 期间的 DAG RPC 过滤器。
///
/// 同步模式只缓存当前目标窗口内的 certified node；过旧消息被丢弃，远超目标窗口的新
/// certified node 会返回给调用方以取消当前同步并重新评估更高目标。
pub(crate) struct SyncModeMessageHandler {
    epoch_state: Arc<EpochState>,
    start_round: Round,
    target_round: Round,
    window: u64,
}

impl SyncModeMessageHandler {
    pub(crate) fn new(
        epoch_state: Arc<EpochState>,
        start_round: Round,
        target_round: Round,
        window: u64,
    ) -> Self {
        Self {
            epoch_state,
            start_round,
            target_round,
            window,
        }
    }

    pub(crate) async fn run(
        mut self,
        dag_rpc_rx: &mut aptos_channel::Receiver<Author, IncomingDAGRequest>,
        buffer: &mut Vec<DAGMessage>,
    ) -> Option<CertifiedNodeMessage> {
        while let Some(msg) = dag_rpc_rx.next().await {
            match self.process_rpc(msg, buffer) {
                Ok(may_be_cert_node) => {
                    if let Some(next_sync_msg) = may_be_cert_node {
                        return Some(next_sync_msg);
                    }
                },
                Err(err) => {
                    error!("error processing {}", err);
                },
            }
        }
        None
    }

    fn process_rpc(
        &mut self,
        rpc_request: IncomingDAGRequest,
        buffer: &mut Vec<DAGMessage>,
    ) -> anyhow::Result<Option<CertifiedNodeMessage>> {
        let dag_message: DAGMessage = rpc_request.req.try_into()?;

        debug!(
            "processing rpc message {} from {}",
            dag_message.name(),
            rpc_request.sender
        );

        match dag_message.verify(rpc_request.sender, &self.epoch_state.verifier) {
            Ok(_) => match dag_message {
                DAGMessage::NodeMsg(_) => {
                    debug!("ignoring node msg");
                },
                DAGMessage::CertifiedNodeMsg(ref cert_node_msg) => {
                    if cert_node_msg.round() < self.start_round {
                        debug!("ignoring stale certified node msg");
                    } else if cert_node_msg.round() > self.target_round + (2 * self.window) {
                        debug!("cancelling current sync");
                        return Ok(Some(cert_node_msg.clone()));
                    } else {
                        buffer.push(dag_message);
                    }
                },
                DAGMessage::FetchRequest(_) => {
                    debug!("ignoring fetch msg");
                },
                _ => unreachable!("verification must catch this error"),
            },
            Err(err) => {
                error!(error = ?err, "error verifying message");
                return Err(err);
            },
        };
        Ok(None)
    }
}
