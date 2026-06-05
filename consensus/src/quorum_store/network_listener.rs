// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    monitor,
    quorum_store::{
        batch_coordinator::{BatchCoordinatorCommand, BatchCoordinatorQueueKey},
        counters,
        proof_coordinator::ProofCoordinatorCommand,
        proof_manager::ProofManagerCommand,
    },
    round_manager::VerifiedEvent,
};
use aptos_channels::aptos_channel;
use aptos_logger::prelude::*;
use aptos_types::PeerId;
use futures::StreamExt;
use tokio::sync::mpsc::Sender;

pub(crate) struct NetworkListener {
    /// 已由 round manager 验证基础消息格式后的 QS 网络事件入口；这里负责按消息类型分发到内部 worker。
    network_msg_rx: aptos_channel::Receiver<PeerId, (PeerId, VerifiedEvent)>,
    proof_coordinator_tx: Sender<ProofCoordinatorCommand>,
    remote_batch_coordinator_tx:
        Vec<aptos_channel::Sender<BatchCoordinatorQueueKey, BatchCoordinatorCommand>>,
    proof_manager_tx: Sender<ProofManagerCommand>,
}

impl NetworkListener {
    pub(crate) fn new(
        network_msg_rx: aptos_channel::Receiver<PeerId, (PeerId, VerifiedEvent)>,
        proof_coordinator_tx: Sender<ProofCoordinatorCommand>,
        remote_batch_coordinator_tx: Vec<
            aptos_channel::Sender<BatchCoordinatorQueueKey, BatchCoordinatorCommand>,
        >,
        proof_manager_tx: Sender<ProofManagerCommand>,
    ) -> Self {
        Self {
            network_msg_rx,
            proof_coordinator_tx,
            remote_batch_coordinator_tx,
            proof_manager_tx,
        }
    }

    pub async fn start(mut self) {
        info!("QS: starting networking");
        let mut next_batch_coordinator_idx = 0;
        while let Some((sender, msg)) = self.network_msg_rx.next().await {
            monitor!("qs_network_listener_main_loop", {
                match msg {
                    // TODO: 是否必须假设 network listener 总是最先关闭？
                    VerifiedEvent::Shutdown(ack_tx) => {
                        counters::QUORUM_STORE_MSG_COUNT
                            .with_label_values(&["NetworkListener::shutdown"])
                            .inc();
                        info!("QS: shutdown network listener received");
                        ack_tx
                            .send(())
                            .expect("Failed to send shutdown ack to QuorumStore");
                        break;
                    },
                    VerifiedEvent::SignedBatchInfo(signed_batch_infos) => {
                        counters::QUORUM_STORE_MSG_COUNT
                            .with_label_values(&["NetworkListener::signedbatchinfo"])
                            .inc();
                        // 签名回到 proof coordinator 后才可能形成 ProofOfStore；此处仍只是单个 peer 的签收。
                        let cmd =
                            ProofCoordinatorCommand::AppendSignature(sender, *signed_batch_infos);
                        self.proof_coordinator_tx
                            .send(cmd)
                            .await
                            .expect("Could not send signed_batch_info to proof_coordinator");
                    },
                    VerifiedEvent::BatchMsg(batch_msg) => {
                        counters::QUORUM_STORE_MSG_COUNT
                            .with_label_values(&["NetworkListener::batchmsg"])
                            .inc();
                        // batch 消息验证函数已经保证 batch_msg 非空。
                        // 收到 batch 后先交给 batch coordinator 写入/校验本地 batch_store，
                        // 后续 proof 或 payload request 才能引用该 digest。
                        let author = batch_msg.author().expect("Empty batch message");
                        let batches = batch_msg.take();
                        counters::RECEIVED_BATCH_MSG_COUNT.inc();

                        // 按 round-robin 分配给 batch coordinator。
                        let idx = next_batch_coordinator_idx;
                        next_batch_coordinator_idx = (next_batch_coordinator_idx + 1)
                            % self.remote_batch_coordinator_tx.len();
                        trace!(
                            "QS: peer_id {:?},  # network_worker {}, hashed to idx {}",
                            author,
                            self.remote_batch_coordinator_tx.len(),
                            idx
                        );
                        counters::BATCH_COORDINATOR_NUM_BATCH_REQS
                            .with_label_values(&[&idx.to_string()])
                            .inc();
                        if let Err(err) = self.remote_batch_coordinator_tx[idx]
                            .push_expect_enqueued(
                                BatchCoordinatorQueueKey::Author(author),
                                BatchCoordinatorCommand::NewBatches(author, batches),
                            )
                        {
                            counters::REMOTE_BATCH_COORDINATOR_DROPPED_MSGS.inc();
                            counters::QUORUM_STORE_MSG_COUNT
                                .with_label_values(&["NetworkListener::batchmsg_queue_full"])
                                .inc();
                            warn!(
                                remote_peer = author,
                                idx = idx,
                                error = ?err,
                                "QS: dropping remote batch because batch coordinator queue is full"
                            );
                        }
                    },
                    VerifiedEvent::ProofOfStoreMsg(proofs) => {
                        counters::QUORUM_STORE_MSG_COUNT
                            .with_label_values(&["NetworkListener::proofofstore"])
                            .inc();
                        // ProofOfStore 进入 proof manager 后只影响 proposal 可用性候选，
                        // 不会直接触发执行或提交。
                        let cmd = ProofManagerCommand::ReceiveProofs(*proofs);
                        self.proof_manager_tx
                            .send(cmd)
                            .await
                            .expect("could not push Proof proof_of_store");
                    },
                    _ => {
                        unreachable!()
                    },
                };
            });
        }
    }
}
