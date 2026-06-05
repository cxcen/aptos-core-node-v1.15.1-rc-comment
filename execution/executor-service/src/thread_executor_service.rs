// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use crate::remote_executor_service::ExecutorService;
use aptos_types::block_executor::partitioner::ShardId;
use std::net::SocketAddr;

/// 在线程中运行远程执行服务的测试封装。
///
/// 它与进程版使用同一个 `ExecutorService`，但不负责进程信号和 metrics pusher。
/// 测试持有该对象即可保持网络 controller 和执行线程存活，调用 `shutdown()`
/// 会关闭 controller，让后台接收循环停止。
pub struct ThreadExecutorService {
    _self_address: SocketAddr,
    executor_service: ExecutorService,
}

impl ThreadExecutorService {
    pub fn new(
        shard_id: ShardId,
        num_shards: usize,
        num_threads: usize,
        coordinator_address: SocketAddr,
        remote_shard_addresses: Vec<SocketAddr>,
    ) -> Self {
        let self_address = remote_shard_addresses[shard_id];
        let mut executor_service = ExecutorService::new(
            shard_id,
            num_shards,
            num_threads,
            self_address,
            coordinator_address,
            remote_shard_addresses,
        );
        executor_service.start();
        Self {
            _self_address: self_address,
            executor_service,
        }
    }

    pub fn shutdown(&mut self) {
        self.executor_service.shutdown()
    }
}
