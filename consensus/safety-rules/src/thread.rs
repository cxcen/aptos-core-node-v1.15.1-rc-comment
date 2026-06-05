// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 在线程内提供 SafetyRules 与 Consensus 的执行分离，而不要求额外进程。
//!
//! Rust 没有直接支持 fork；如果要让 Consensus 启动独立 SafetyRules 进程，需要额外二进制和启动命令。
//! 这里用本地线程加网络接口覆盖同样的 client/server 通信路径，主要用于测试通信层正确性。

use crate::{
    persistent_safety_storage::PersistentSafetyStorage,
    remote_service::{self, RemoteService},
};
use aptos_config::utils;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    thread::{self, JoinHandle},
};

/// ThreadService 持有后台线程句柄。
/// 从 Consensus/SafetyRules 的交互视角看，它仍是 client 侧对象：负责创建请求并发给线程内的服务端。
pub struct ThreadService {
    _child: JoinHandle<()>,
    server_addr: SocketAddr,
    network_timeout: u64,
}

impl ThreadService {
    pub fn new(storage: PersistentSafetyStorage, timeout: u64) -> Self {
        let listen_port = utils::get_available_port();
        let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port);
        let server_addr = listen_addr;

        let child = thread::Builder::new()
            .name("safety-rules".into())
            .spawn(move || remote_service::execute(storage, listen_addr, timeout))
            .expect("failed to spawn safety-rules thread");

        Self {
            _child: child,
            server_addr,
            network_timeout: timeout,
        }
    }
}

impl RemoteService for ThreadService {
    fn server_address(&self) -> SocketAddr {
        self.server_addr
    }

    fn network_timeout_ms(&self) -> u64 {
        self.network_timeout
    }
}
