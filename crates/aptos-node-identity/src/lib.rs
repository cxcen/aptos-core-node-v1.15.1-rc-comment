// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{format_err, Result};
use aptos_types::{chain_id::ChainId, PeerId};
use once_cell::sync::OnceCell;
use std::sync::Arc;

/// 全局 [AptosNodeIdentity]
static APTOS_NODE_IDENTITY: OnceCell<Arc<AptosNodeIdentity>> = OnceCell::new();

/// 保存 node identity 相关信息的结构
pub struct AptosNodeIdentity {
    pub chain_id: OnceCell<ChainId>,
    pub peer_id: Option<PeerId>,
    // 以 String 保存 Peer ID，降低频繁查询的开销。
    pub peer_id_str: Option<String>,
}

/// 使用提供的 [PeerId] 初始化 [AptosNodeIdentity]，
/// 并只全局设置一次。
pub fn init(peer_id: Option<PeerId>) -> Result<()> {
    let identity = AptosNodeIdentity {
        chain_id: OnceCell::new(),
        peer_id,
        peer_id_str: peer_id.map(|id| id.to_string()),
    };

    APTOS_NODE_IDENTITY
        .set(Arc::new(identity))
        .map_err(|_| format_err!("APTOS_NODE_IDENTITY was already set"))
}

/// 在全局 [AptosNodeIdentity] 中设置 [ChainId]；
/// 如果尚未调用 [init]，则返回错误。
pub fn set_chain_id(chain_id: ChainId) -> Result<()> {
    match APTOS_NODE_IDENTITY.get() {
        Some(identity) => identity
            .chain_id
            .set(chain_id)
            .map_err(|_| format_err!("chain_id was already set.")),
        None => Err(format_err!("APTOS_NODE_IDENTITY has not been set yet")),
    }
}

/// 从全局 `APTOS_NODE_IDENTITY` 返回 [PeerId]
pub fn peer_id() -> Option<PeerId> {
    APTOS_NODE_IDENTITY
        .get()
        .and_then(|identity| identity.peer_id)
}

/// 从全局 `APTOS_NODE_IDENTITY` 以 [str] 形式返回 [PeerId]
pub fn peer_id_as_str() -> Option<&'static str> {
    APTOS_NODE_IDENTITY
        .get()
        .and_then(|identity| identity.peer_id_str.as_deref())
}

/// 从全局 `APTOS_NODE_IDENTITY` 返回 [ChainId]
pub fn chain_id() -> Option<ChainId> {
    APTOS_NODE_IDENTITY
        .get()
        .and_then(|identity| identity.chain_id.get().cloned())
}

#[cfg(test)]
mod tests {
    use aptos_types::{chain_id::ChainId, PeerId};
    use claims::{assert_err, assert_ok};

    #[test]
    fn test_aptos_node_identity() {
        // 调用 init 前应返回 None
        assert_eq!(super::peer_id(), None);
        assert_eq!(super::chain_id(), None);

        // 使用 peer_id 初始化
        let peer_id = PeerId::random();
        assert_ok!(super::init(Some(peer_id)));

        assert_eq!(super::peer_id(), Some(peer_id));
        assert_eq!(
            super::peer_id_as_str(),
            Some(peer_id.to_string()).as_deref()
        );

        // 再次调用 init 应返回错误
        assert_err!(super::init(None));

        // 初始化 chain_id
        let chain_id = ChainId::test();
        assert_ok!(super::set_chain_id(chain_id));
        assert_eq!(super::chain_id(), Some(chain_id));

        // 再次设置 chain ID 应返回错误
        assert_err!(super::set_chain_id(chain_id));
    }
}
