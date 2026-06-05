// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    counters::{PULL_LOOP_DURATION, PULL_LOOP_EMPTY_RETRIES, WAIT_FOR_FULL_BLOCKS_TRIGGERED},
    error::QuorumStoreError,
    monitor,
    payload_client::user::UserPayloadClient,
};
use aptos_consensus_types::{
    common::{Payload, PayloadFilter},
    payload_pull_params::{OptQSPayloadPullParams, PayloadPullParameters},
    request_response::{GetPayloadCommand, GetPayloadRequest, GetPayloadResponse},
    utils::PayloadTxnsSize,
};
use aptos_logger::debug;
use fail::fail_point;
use futures_channel::{mpsc, oneshot};
use std::time::{Duration, Instant};
use tokio::time::{sleep, timeout};

const NO_TXN_DELAY: u64 = 30;

/// 从 Quorum Store 拉取用户 payload 的 client。
///
/// consensus 通过 channel 发送拉取请求，Quorum Store 负责批处理、可用性证明和本地缓存。
/// 超时或返回空 payload 只影响本轮 proposal 构造，不直接改变已排序 block 的执行义务。
#[derive(Clone)]
pub struct QuorumStoreClient {
    consensus_to_quorum_store_sender: mpsc::Sender<GetPayloadCommand>,
    /// consensus 等待 Quorum Store 响应 payload 拉取请求的超时时长（毫秒）。
    pull_timeout_ms: u64,
    wait_for_full_blocks_above_recent_fill_threshold: f32,
    wait_for_full_blocks_above_pending_blocks: usize,
}

impl QuorumStoreClient {
    pub fn new(
        consensus_to_quorum_store_sender: mpsc::Sender<GetPayloadCommand>,
        pull_timeout_ms: u64,
        wait_for_full_blocks_above_recent_fill_threshold: f32,
        wait_for_full_blocks_above_pending_blocks: usize,
    ) -> Self {
        Self {
            consensus_to_quorum_store_sender,
            pull_timeout_ms,
            wait_for_full_blocks_above_recent_fill_threshold,
            wait_for_full_blocks_above_pending_blocks,
        }
    }

    async fn pull_internal(
        &self,
        max_txns: PayloadTxnsSize,
        max_txns_after_filtering: u64,
        soft_max_txns_after_filtering: u64,
        max_inline_txns: PayloadTxnsSize,
        maybe_optqs_payload_pull_params: Option<OptQSPayloadPullParams>,
        return_non_full: bool,
        exclude_payloads: PayloadFilter,
        block_timestamp: Duration,
    ) -> anyhow::Result<Payload, QuorumStoreError> {
        let (callback, callback_rcv) = oneshot::channel();
        let req = GetPayloadCommand::GetPayloadRequest(GetPayloadRequest {
            max_txns,
            max_txns_after_filtering,
            soft_max_txns_after_filtering,
            maybe_optqs_payload_pull_params,
            max_inline_txns,
            filter: exclude_payloads,
            return_non_full,
            callback,
            block_timestamp,
        });
        // 发送给 Quorum Store 后台任务。
        self.consensus_to_quorum_store_sender
            .clone()
            .try_send(req)
            .map_err(anyhow::Error::from)?;
        // 等待 Quorum Store 返回 payload；超时由调用方视为本轮拉取失败。
        match monitor!(
            "pull_payload",
            timeout(Duration::from_millis(self.pull_timeout_ms), callback_rcv).await
        ) {
            Err(_) => {
                Err(anyhow::anyhow!("[consensus] did not receive GetBlockResponse on time").into())
            },
            Ok(resp) => match resp.map_err(anyhow::Error::from)?? {
                GetPayloadResponse::GetPayloadResponse(payload) => Ok(payload),
            },
        }
    }
}

#[async_trait::async_trait]
impl UserPayloadClient for QuorumStoreClient {
    async fn pull(
        &self,
        params: PayloadPullParameters,
    ) -> anyhow::Result<Payload, QuorumStoreError> {
        let return_non_full = params.recent_max_fill_fraction
            < self.wait_for_full_blocks_above_recent_fill_threshold
            && params.pending_uncommitted_blocks < self.wait_for_full_blocks_above_pending_blocks;
        let return_empty = params.pending_ordering && return_non_full;

        WAIT_FOR_FULL_BLOCKS_TRIGGERED.observe(if !return_non_full { 1.0 } else { 0.0 });

        fail_point!("consensus::pull_payload", |_| {
            Err(anyhow::anyhow!("Injected error in pull_payload").into())
        });
        // 持续轮询 Quorum Store，直到拿到 payload，或仍有 pending payload 可等待。
        let start_time = Instant::now();
        let mut empty_retries: u64 = 0;

        let payload = loop {
            // 扣除调度和处理已消耗的时间，避免实际等待超过配置超时。
            let done = start_time.elapsed() >= params.max_poll_time;
            let payload = self
                .pull_internal(
                    params.max_txns,
                    params.max_txns_after_filtering,
                    params.soft_max_txns_after_filtering,
                    params.max_inline_txns,
                    params.maybe_optqs_payload_pull_params.clone(),
                    return_non_full || return_empty || done,
                    params.user_txn_filter.clone(),
                    params.block_timestamp,
                )
                .await?;
            if payload.is_empty() && !return_empty && !done {
                empty_retries += 1;
                sleep(Duration::from_millis(NO_TXN_DELAY)).await;
                continue;
            }
            break payload;
        };
        let pull_duration = start_time.elapsed();
        PULL_LOOP_DURATION.observe(pull_duration.as_secs_f64());
        PULL_LOOP_EMPTY_RETRIES.observe(empty_retries as f64);
        debug!(
            pull_params = ?params,
            duration_ms = pull_duration.as_millis() as u64,
            payload_len = payload.len(),
            empty_retries = empty_retries,
            return_empty = return_empty,
            return_non_full = return_non_full,
            "Pull payloads from QuorumStore: proposal"
        );

        Ok(payload)
    }
}
