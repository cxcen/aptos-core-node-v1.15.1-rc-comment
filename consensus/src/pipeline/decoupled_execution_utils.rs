// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    consensus_observer::publisher::consensus_publisher::ConsensusPublisher,
    network::{IncomingCommitRequest, NetworkSender},
    pipeline::{
        buffer_manager::{create_channel, BufferManager, OrderedBlocks, ResetRequest},
        execution_schedule_phase::{ExecutionRequest, ExecutionSchedulePhase},
        execution_wait_phase::{ExecutionResponse, ExecutionWaitPhase, ExecutionWaitRequest},
        persisting_phase::{PersistingPhase, PersistingRequest},
        pipeline_phase::{CountedRequest, PipelinePhase},
        signing_phase::{CommitSignerProvider, SigningPhase, SigningRequest, SigningResponse},
    },
};
use aptos_bounded_executor::BoundedExecutor;
use aptos_channels::aptos_channel::Receiver;
use aptos_config::config::ConsensusObserverConfig;
use aptos_consensus_types::common::Author;
use aptos_types::{account_address::AccountAddress, epoch_state::EpochState};
use futures::channel::mpsc::UnboundedReceiver;
use std::sync::{
    atomic::{AtomicBool, AtomicU64},
    Arc,
};

/// 构建 channel，并返回各个 phase 与 buffer manager。
///
/// 这里把 execution schedule/wait、signing、persisting 四个 phase 串到同一个 buffer manager。
/// `reset_flag` 由所有 phase 共享，reset 时用于让 in-flight 请求尽快停止向旧 epoch 回写。
#[allow(clippy::too_many_arguments)]
pub fn prepare_phases_and_buffer_manager(
    author: Author,
    safety_rules: Arc<dyn CommitSignerProvider>,
    commit_msg_tx: Arc<NetworkSender>,
    commit_msg_rx: Receiver<AccountAddress, (AccountAddress, IncomingCommitRequest)>,
    block_rx: UnboundedReceiver<OrderedBlocks>,
    sync_rx: UnboundedReceiver<ResetRequest>,
    epoch_state: Arc<EpochState>,
    bounded_executor: BoundedExecutor,
    order_vote_enabled: bool,
    back_pressure_enabled: bool,
    highest_committed_round: u64,
    consensus_observer_config: ConsensusObserverConfig,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
    max_pending_rounds_in_commit_vote_cache: u64,
) -> (
    PipelinePhase<ExecutionSchedulePhase>,
    PipelinePhase<ExecutionWaitPhase>,
    PipelinePhase<SigningPhase>,
    PipelinePhase<PersistingPhase>,
    BufferManager,
) {
    let reset_flag = Arc::new(AtomicBool::new(false));
    let ongoing_tasks = Arc::new(AtomicU64::new(0));

    // Execution schedule phase：只启动/接通 block 内部执行 future，不等待结果。
    let (execution_schedule_phase_request_tx, execution_schedule_phase_request_rx) =
        create_channel::<CountedRequest<ExecutionRequest>>();
    let (execution_schedule_phase_response_tx, execution_schedule_phase_response_rx) =
        create_channel::<ExecutionWaitRequest>();
    let execution_schedule_phase_processor = ExecutionSchedulePhase::new();
    let execution_schedule_phase = PipelinePhase::new(
        execution_schedule_phase_request_rx,
        Some(execution_schedule_phase_response_tx),
        Box::new(execution_schedule_phase_processor),
        reset_flag.clone(),
    );

    let (execution_wait_phase_request_tx, execution_wait_phase_request_rx) =
        create_channel::<CountedRequest<ExecutionWaitRequest>>();
    let (execution_wait_phase_response_tx, execution_wait_phase_response_rx) =
        create_channel::<ExecutionResponse>();
    let execution_wait_phase_processor = ExecutionWaitPhase;
    let execution_wait_phase = PipelinePhase::new(
        execution_wait_phase_request_rx,
        Some(execution_wait_phase_response_tx),
        Box::new(execution_wait_phase_processor),
        reset_flag.clone(),
    );

    // Signing phase：对 execution result 生成 commit vote，本阶段不负责聚合 quorum。
    let (signing_phase_request_tx, signing_phase_request_rx) =
        create_channel::<CountedRequest<SigningRequest>>();
    let (signing_phase_response_tx, signing_phase_response_rx) =
        create_channel::<SigningResponse>();

    let signing_phase_processor = SigningPhase::new(safety_rules);
    let signing_phase = PipelinePhase::new(
        signing_phase_request_rx,
        Some(signing_phase_response_tx),
        Box::new(signing_phase_processor),
        reset_flag.clone(),
    );

    // Persisting phase：只接收已聚合 commit decision/proof 的 block。
    let (persisting_phase_request_tx, persisting_phase_request_rx) =
        create_channel::<CountedRequest<PersistingRequest>>();
    let (persisting_phase_response_tx, persisting_phase_response_rx) = create_channel();
    let commit_msg_tx = commit_msg_tx;

    let persisting_phase_processor = PersistingPhase::new(commit_msg_tx.clone());
    let persisting_phase = PipelinePhase::new(
        persisting_phase_request_rx,
        Some(persisting_phase_response_tx),
        Box::new(persisting_phase_processor),
        reset_flag.clone(),
    );

    (
        execution_schedule_phase,
        execution_wait_phase,
        signing_phase,
        persisting_phase,
        BufferManager::new(
            author,
            execution_schedule_phase_request_tx,
            execution_schedule_phase_response_rx,
            execution_wait_phase_request_tx,
            execution_wait_phase_response_rx,
            signing_phase_request_tx,
            signing_phase_response_rx,
            commit_msg_tx,
            commit_msg_rx,
            persisting_phase_request_tx,
            persisting_phase_response_rx,
            block_rx,
            sync_rx,
            epoch_state,
            ongoing_tasks,
            reset_flag.clone(),
            bounded_executor,
            order_vote_enabled,
            back_pressure_enabled,
            highest_committed_round,
            consensus_observer_config,
            consensus_publisher,
            max_pending_rounds_in_commit_vote_cache,
        ),
    )
}
