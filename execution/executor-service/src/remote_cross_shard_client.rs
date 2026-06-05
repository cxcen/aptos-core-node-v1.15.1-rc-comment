// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use aptos_secure_net::network_controller::{Message, NetworkController};
use aptos_types::block_executor::partitioner::{RoundId, ShardId, MAX_ALLOWED_PARTITIONING_ROUNDS};
use aptos_vm::sharded_block_executor::{
    cross_shard_client::CrossShardClient, messages::CrossShardMsg,
};
use crossbeam_channel::{Receiver, Sender};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

/// 远程执行模式下的跨 shard 消息客户端。
///
/// 每个 shard/round 都映射到独立网络通道，执行器通过这些通道交换
/// `CrossShardMsg`。该客户端不单独拥有关闭开关，生命周期由外层
/// `NetworkController` 统一管理。
pub struct RemoteCrossShardClient {
    // 按目标 shard 和 partitioning round 保存的跨 shard 消息发送端。
    message_txs: Arc<Vec<Vec<Mutex<Sender<Message>>>>>,
    // 按 partitioning round 保存的跨 shard 消息接收端。
    message_rxs: Arc<Vec<Mutex<Receiver<Message>>>>,
}

impl RemoteCrossShardClient {
    pub fn new(controller: &mut NetworkController, shard_addresses: Vec<SocketAddr>) -> Self {
        let mut message_txs = vec![];
        let mut message_rxs = vec![];
        // 为每个目标 shard、每个 round 建立 outbound channel。
        for remote_address in shard_addresses.iter() {
            let mut txs = vec![];
            for round in 0..MAX_ALLOWED_PARTITIONING_ROUNDS {
                let message_type = format!("cross_shard_{}", round);
                let tx = controller.create_outbound_channel(*remote_address, message_type);
                txs.push(Mutex::new(tx));
            }
            message_txs.push(txs);
        }

        // 本 shard 按 round 接收其它 shard 发来的消息；round 顺序由执行器协议保证。
        for round in 0..MAX_ALLOWED_PARTITIONING_ROUNDS {
            let message_type = format!("cross_shard_{}", round);
            let rx = controller.create_inbound_channel(message_type);
            message_rxs.push(Mutex::new(rx));
        }

        Self {
            message_txs: Arc::new(message_txs),
            message_rxs: Arc::new(message_rxs),
        }
    }
}

impl CrossShardClient for RemoteCrossShardClient {
    fn send_global_msg(&self, _msg: CrossShardMsg) {
        todo!("Global cross shard message is not supported yet in remote execution mode")
    }

    fn send_cross_shard_msg(&self, shard_id: ShardId, round: RoundId, msg: CrossShardMsg) {
        // 发送端按 round 分离，避免不同 partitioning round 的消息互相串扰。
        let input_message = bcs::to_bytes(&msg).unwrap();
        let tx = self.message_txs[shard_id][round].lock().unwrap();
        tx.send(Message::new(input_message)).unwrap();
    }

    fn receive_cross_shard_msg(&self, current_round: RoundId) -> CrossShardMsg {
        // 接收会阻塞直到对应 round 的消息到达；controller 关闭时通道断开并沿现有 unwrap 路径报错。
        let rx = self.message_rxs[current_round].lock().unwrap();
        let message = rx.recv().unwrap();
        let msg: CrossShardMsg = bcs::from_bytes(&message.to_bytes()).unwrap();
        msg
    }
}
