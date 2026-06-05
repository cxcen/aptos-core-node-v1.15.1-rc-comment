// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::DiscoveryError;
use aptos_config::config::PeerSet;
#[cfg(test)]
use aptos_logger::spawn_named;
use aptos_time_service::{Interval, TimeService, TimeServiceTrait};
use futures::Stream;
use std::{
    path::{Path, PathBuf},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

pub struct FileStream {
    file_path: PathBuf,
    interval: Pin<Box<Interval>>,
}

impl FileStream {
    pub(crate) fn new(
        file_path: &Path,
        interval_duration: Duration,
        time_service: TimeService,
    ) -> Self {
        FileStream {
            file_path: file_path.to_path_buf(),
            interval: Box::pin(time_service.interval(interval_duration)),
        }
    }
}

impl Stream for FileStream {
    type Item = Result<PeerSet, DiscoveryError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // 等待本轮间隔，同时为下一轮轮询注册 wake。
        futures::ready!(self.interval.as_mut().poll_next(cx));

        Poll::Ready(Some(match load_file(self.file_path.as_path()) {
            Ok(peers) => Ok(peers),
            Err(error) => Err(error),
        }))
    }
}

/// 加载 YAML 格式的静态 peer 配置文件。
///
/// 文件 discovery 的边界很窄：它只解析 `PeerSet` 并把结果作为发现更新发出；
/// 地址是否可连、key 是否匹配以及连接重试策略都由后续网络组件处理。
fn load_file(path: &Path) -> Result<PeerSet, DiscoveryError> {
    let contents = std::fs::read_to_string(path).map_err(DiscoveryError::IO)?;
    serde_yaml::from_str(&contents).map_err(|err| DiscoveryError::Parsing(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DiscoveryChangeListener;
    use aptos_channels::Receiver;
    use aptos_config::{
        config::{Peer, PeerRole},
        network_id::NetworkContext,
    };
    use aptos_event_notifications::DbBackedOnChainConfig;
    use aptos_network::connectivity_manager::{ConnectivityRequest, DiscoverySource};
    use aptos_temppath::TempPath;
    use aptos_types::{network_address::NetworkAddress, PeerId};
    use futures::StreamExt;
    use std::{collections::HashSet, str::FromStr, sync::Arc};
    use tokio::time::sleep;

    fn create_listener(path: Arc<TempPath>) -> Receiver<ConnectivityRequest> {
        let check_interval = Duration::from_millis(5);
        // TODO: 找出 mock time 在这里行为异常的原因。
        let time_service = TimeService::real();
        let (conn_mgr_reqs_tx, conn_mgr_reqs_rx) = aptos_channels::new(
            1,
            &aptos_network::counters::PENDING_CONNECTIVITY_MANAGER_REQUESTS,
        );
        let listener_task = async move {
            let listener = DiscoveryChangeListener::<DbBackedOnChainConfig>::file(
                NetworkContext::mock(),
                conn_mgr_reqs_tx,
                path.as_ref().as_ref(),
                check_interval,
                time_service,
            );
            Box::pin(listener).run().await
        };

        spawn_named!("[Network] Listener Task", listener_task);
        conn_mgr_reqs_rx
    }

    fn write_peer_set(peers: &PeerSet, path: &Path) {
        let file_contents = serde_yaml::to_vec(peers).unwrap();
        std::fs::write(path, file_contents).unwrap();
    }

    #[tokio::test]
    async fn test_file_listener() {
        let path = TempPath::new();
        path.create_as_file().unwrap();
        let path = Arc::new(path);

        let peers: PeerSet = PeerSet::new();
        write_peer_set(&peers, path.as_ref().as_ref());

        let mut conn_mgr_reqs_rx = create_listener(path.clone());

        // 尝试空 peer 集合。
        if let Some(ConnectivityRequest::UpdateDiscoveredPeers(
            DiscoverySource::File,
            actual_peers,
        )) = conn_mgr_reqs_rx.next().await
        {
            assert_eq!(peers, actual_peers)
        } else {
            panic!("No message sent by discovery")
        }

        // 尝试包含一个 peer 的集合。
        let mut peers = PeerSet::new();
        let addr = NetworkAddress::from_str("/ip4/1.2.3.4/tcp/6180/noise-ik/080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120/handshake/0").unwrap();
        let key = addr.find_noise_proto().unwrap();
        let addrs = vec![addr];
        let mut keys = HashSet::new();
        keys.insert(key);
        peers.insert(
            PeerId::random(),
            Peer::new(addrs, keys, PeerRole::Downstream),
        );
        let file_contents = serde_yaml::to_vec(&peers).unwrap();
        std::fs::write(path.as_ref(), file_contents).unwrap();
        // 清空旧消息，确保后续断言观察到新写入内容。
        while conn_mgr_reqs_rx.next().await.is_none() {}

        if let Some(ConnectivityRequest::UpdateDiscoveredPeers(
            DiscoverySource::File,
            actual_peers,
        )) = conn_mgr_reqs_rx.next().await
        {
            assert_eq!(peers, actual_peers)
        } else {
            panic!("No message sent by discovery")
        }
    }

    #[tokio::test]
    async fn test_no_file() {
        let path = TempPath::new();
        path.create_as_file().unwrap();
        let path = Arc::new(path);

        let mut conn_mgr_reqs_rx = create_listener(path.clone());
        let writer_task = async move {
            sleep(Duration::from_secs(1)).await;

            let peers: PeerSet = PeerSet::new();
            write_peer_set(&peers, path.as_ref().as_ref());
        };
        spawn_named!("[Network] Writer Task", writer_task);

        if let Some(ConnectivityRequest::UpdateDiscoveredPeers(
            DiscoverySource::File,
            actual_peers,
        )) = conn_mgr_reqs_rx.next().await
        {
            assert_eq!(PeerSet::new(), actual_peers)
        } else {
            panic!("No message sent by discovery")
        }
    }

    /// 验证清空 discovery 文件（写入空 `PeerSet`）会传播为空 peer 更新。
    ///
    /// 这是 smoke test `test_file_discovery` 的单元测试等价覆盖，用来确认清空文件会
    /// 移除先前发现的 peer。
    #[tokio::test]
    async fn test_file_cleared_after_peers_added() {
        let path = TempPath::new();
        path.create_as_file().unwrap();
        let path = Arc::new(path);

        // 写入初始 peer。
        let mut peers = PeerSet::new();
        let addr = NetworkAddress::from_str("/ip4/1.2.3.4/tcp/6180/noise-ik/080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120/handshake/0").unwrap();
        let key = addr.find_noise_proto().unwrap();
        let mut keys = HashSet::new();
        keys.insert(key);
        peers.insert(
            PeerId::random(),
            Peer::new(vec![addr], keys, PeerRole::Downstream),
        );
        write_peer_set(&peers, path.as_ref().as_ref());

        let mut conn_mgr_reqs_rx = create_listener(path.clone());

        // 第一次更新应包含该 peer。
        if let Some(ConnectivityRequest::UpdateDiscoveredPeers(
            DiscoverySource::File,
            actual_peers,
        )) = conn_mgr_reqs_rx.next().await
        {
            assert_eq!(peers.len(), actual_peers.len());
        } else {
            panic!("Expected initial peer set update")
        }

        // 清空文件（写入空 peer set）。
        write_peer_set(&PeerSet::new(), path.as_ref().as_ref());

        // 后续更新应传播空 peer set；期间可能需要跳过旧状态的陈旧读取。
        let mut found_empty = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        for _ in 0..20 {
            match tokio::time::timeout_at(deadline, conn_mgr_reqs_rx.next()).await {
                Ok(Some(ConnectivityRequest::UpdateDiscoveredPeers(
                    DiscoverySource::File,
                    actual_peers,
                ))) => {
                    if actual_peers.is_empty() {
                        found_empty = true;
                        break;
                    }
                },
                Ok(_) => {},
                Err(_) => break, // 超时。
            }
        }
        assert!(
            found_empty,
            "Clearing the discovery file should produce an empty peer set update"
        );
    }
}
