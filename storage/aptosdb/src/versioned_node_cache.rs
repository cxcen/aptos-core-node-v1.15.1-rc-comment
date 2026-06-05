// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{lru_node_cache::LruNodeCache, metrics::OTHER_TIMERS_SECONDS, state_merkle_db::Node};
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_infallible::RwLock;
use aptos_jellyfish_merkle::node_type::NodeKey;
use aptos_metrics_core::TimerHelper;
use aptos_types::transaction::Version;
use rayon::prelude::*;
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::Arc,
};

type NodeCache = HashMap<NodeKey, Node>;

pub(crate) struct VersionedNodeCache {
    /// 最近若干版本的 JMT node 批次。
    ///
    /// 新版本先进入这里，以便相邻批次 merklize 时可以直接复用刚生成但尚未落盘的节点；当版本
    /// 数超过窗口后，最旧版本会被转入跨版本的 `LruNodeCache`。
    inner: RwLock<VecDeque<(Version, Arc<NodeCache>)>>,
}

impl fmt::Debug for VersionedNodeCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries = self.inner.read();
        writeln!(f, "Total versions: {}.", entries.len())?;
        for entry in entries.iter() {
            writeln!(f, "Version {} has {} elements.", entry.0, entry.1.len())?;
        }
        Ok(())
    }
}

impl VersionedNodeCache {
    pub(crate) const NUM_VERSIONS_TO_CACHE: usize = 2;

    pub fn new() -> Self {
        Self {
            inner: RwLock::new(Default::default()),
        }
    }

    pub fn add_version(&self, version: Version, nodes: NodeCache) {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["version_cache_add"]);

        let mut locked = self.inner.write();
        if !locked.is_empty() {
            let (last_version, _) = locked.back().unwrap();
            assert!(
                *last_version < version,
                "Updating older version. {} vs latest:{} ",
                version,
                *last_version,
            );
        }
        locked.push_back((version, Arc::new(nodes)));
    }

    pub fn maybe_evict_version(&self, lru_cache: &LruNodeCache) {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["version_cache_evict"]);

        // 先在读锁下决定待驱逐版本，并 clone `Arc` 保证并行搬运期间节点批次仍然存活；
        // 真正 pop 时再用写锁确认队首没有被其他线程改变。
        let to_evict = {
            let locked = self.inner.read();
            if locked.len() > Self::NUM_VERSIONS_TO_CACHE {
                locked
                    .front()
                    .map(|(version, cache)| (*version, cache.clone()))
            } else {
                None
            }
        };

        if let Some((version, cache)) = to_evict {
            // 驱逐不是丢弃节点，而是把旧版本节点转入分片 LRU。这样恢复/读取较旧 JMT 路径时仍有
            // 命中机会，同时不会让每个版本的完整 node map 无限增长。
            THREAD_MANAGER.get_non_exe_cpu_pool().install(|| {
                cache
                    .iter()
                    .collect::<Vec<_>>()
                    .into_par_iter()
                    .with_min_len(100)
                    .for_each(|(node_key, node)| {
                        lru_cache.put(node_key.clone(), node.clone());
                    });
            });

            let evicted = self.inner.write().pop_front();
            assert_eq!(evicted, Some((version, cache)));
        }
    }

    pub fn get_version(&self, version: Version) -> Option<Arc<NodeCache>> {
        self.inner
            .read()
            .iter()
            .rev()
            .find(|(ver, _nodes)| *ver == version)
            .map(|(_ver, nodes)| nodes.clone())
    }
}
