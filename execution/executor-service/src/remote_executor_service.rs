// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    remote_cordinator_client::RemoteCoordinatorClient,
    remote_cross_shard_client::RemoteCrossShardClient, remote_state_view::RemoteStateViewClient,
};
use aptos_secure_net::network_controller::NetworkController;
use aptos_types::block_executor::partitioner::ShardId;
use aptos_vm::sharded_block_executor::sharded_executor_service::ShardedExecutorService;
use std::{net::SocketAddr, sync::Arc, thread};

/// 单个远程 shard 上的执行服务。
///
/// 服务通过 `NetworkController` 接收 coordinator 的执行命令，使用本地
/// `ShardedExecutorService` 执行该 shard 的 sub-block，并把结果发回 coordinator。
/// 该结构拥有 controller；关闭 controller 是远程执行、state view RPC 和跨 shard
/// channel 的共同停止信号。
pub struct ExecutorService {
    shard_id: ShardId,
    controller: NetworkController,
    executor_service: Arc<ShardedExecutorService<RemoteStateViewClient>>,
}

impl ExecutorService {
    pub fn new(
        shard_id: ShardId,
        num_shards: usize,
        num_threads: usize,
        self_address: SocketAddr,
        coordinator_address: SocketAddr,
        remote_shard_addresses: Vec<SocketAddr>,
    ) -> Self {
        let service_name = format!("executor_service-{}", shard_id);
        let mut controller = NetworkController::new(service_name, self_address, 5000);
        let coordinator_client = Arc::new(RemoteCoordinatorClient::new(
            shard_id,
            &mut controller,
            coordinator_address,
        ));
        let cross_shard_client = Arc::new(RemoteCrossShardClient::new(
            &mut controller,
            remote_shard_addresses,
        ));

        let executor_service = Arc::new(ShardedExecutorService::new(
            shard_id,
            num_shards,
            num_threads,
            coordinator_client,
            cross_shard_client,
        ));

        Self {
            shard_id,
            controller,
            executor_service,
        }
    }

    pub fn start(&mut self) {
        // 先启动网络层，再启动执行服务线程；执行线程会阻塞等待 coordinator 命令。
        self.controller.start();
        let thread_name = format!("ExecutorService-{}", self.shard_id);
        let builder = thread::Builder::new().name(thread_name);
        let executor_service_clone = self.executor_service.clone();
        builder
            .spawn(move || {
                executor_service_clone.start();
            })
            .expect("Failed to spawn thread");
    }

    pub fn shutdown(&mut self) {
        // 关闭 controller 会断开 inbound/outbound channel，后台 receive 循环随后退出。
        self.controller.shutdown();
    }
}
