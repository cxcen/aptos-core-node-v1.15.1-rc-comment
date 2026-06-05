// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub mod auth;
pub mod telemetry;

pub mod common {

    use crate::types::auth::Claims;
    use aptos_config::config::PeerSet;
    use aptos_types::{chain_id::ChainId, PeerId};
    use serde::{Deserialize, Serialize};
    use std::{collections::HashMap, fmt};
    use uuid::Uuid;

    pub type EpochNum = u64;
    pub type EpochedPeerStore = HashMap<ChainId, (EpochNum, PeerSet)>;
    pub type PeerStore = HashMap<ChainId, PeerSet>;
    pub type ChainCommonName = String;

    #[derive(Debug, Serialize, Deserialize, Clone)]
    pub struct EventIdentity {
        /// telemetry 事件归属的 peer identity。
        pub peer_id: PeerId,
        /// 事件来源 Chain ID。
        pub chain_id: ChainId,
        /// telemetry service 识别出的节点类型或 custom contract 类型。
        pub role_type: NodeType,
        /// 标准节点鉴权时的 epoch；custom contract 客户端通常为 0。
        pub epoch: u64,
        /// 单次进程运行或鉴权会话的 UUID，用于串联同一来源的事件。
        pub uuid: Uuid,
    }

    impl From<Claims> for EventIdentity {
        fn from(claims: Claims) -> Self {
            Self {
                peer_id: claims.peer_id,
                chain_id: claims.chain_id,
                role_type: claims.node_type,
                epoch: claims.epoch,
                uuid: claims.run_uuid,
            }
        }
    }

    #[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
    pub enum NodeType {
        Validator,
        ValidatorFullNode,
        PublicFullNode,
        Unknown,
        UnknownValidator,
        UnknownFullNode,
        /// 带用户自定义名称的 custom node type，例如 "ShelbyStorageProvider"。
        /// 这类节点已通过 static allowlist 或链上 allowlist 归类为 trusted。
        Custom(String),
        /// unknown/untrusted custom node type。
        /// 节点通过 custom contract endpoint 完成签名鉴权，但未命中 allowlist；
        /// 需要配置 `allow_unknown_nodes: true`，并路由到 untrusted sinks。
        CustomUnknown(String),
    }

    impl NodeType {
        /// 获取 node type 的字符串表示。
        ///
        /// Custom 类型返回 "custom({name})"，避免与内置类型混淆。
        pub fn as_str(&self) -> String {
            match self {
                NodeType::Validator => "validator".to_string(),
                NodeType::ValidatorFullNode => "validator_fullnode".to_string(),
                NodeType::PublicFullNode => "public_fullnode".to_string(),
                NodeType::Unknown => "unknown_peer".to_string(),
                NodeType::UnknownValidator => "unknown_validator".to_string(),
                NodeType::UnknownFullNode => "unknown_fullnode".to_string(),
                NodeType::Custom(name) => format!("custom({})", name),
                NodeType::CustomUnknown(name) => format!("custom_unknown({})", name),
            }
        }

        /// 检查该类型是否属于 unknown/untrusted。
        pub fn is_unknown(&self) -> bool {
            matches!(
                self,
                NodeType::Unknown
                    | NodeType::UnknownValidator
                    | NodeType::UnknownFullNode
                    | NodeType::CustomUnknown(_)
            )
        }

        /// 检查该类型是否为 custom contract 节点类型，无论 trusted 或 unknown。
        pub fn is_custom(&self) -> bool {
            matches!(self, NodeType::Custom(_) | NodeType::CustomUnknown(_))
        }

        /// custom node type 返回 contract name，其他类型返回 None。
        pub fn custom_contract_name(&self) -> Option<&str> {
            match self {
                NodeType::Custom(name) | NodeType::CustomUnknown(name) => Some(name),
                _ => None,
            }
        }
    }

    impl fmt::Debug for NodeType {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "{}", self)
        }
    }

    impl fmt::Display for NodeType {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "{}", self.as_str())
        }
    }
}

pub mod response {
    use crate::errors::ServiceError;
    use aptos_crypto::x25519;
    use reqwest::StatusCode;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    pub struct IndexResponse {
        pub public_key: x25519::PublicKey,
    }

    /// liveness/readiness probe 使用的 health check 响应。
    #[derive(Serialize, Deserialize)]
    pub struct HealthResponse {
        pub status: String,
    }

    #[derive(Serialize, Deserialize)]
    pub struct ErrorResponse {
        code: u16,
        message: String,
    }

    impl ErrorResponse {
        pub fn new(code: StatusCode, message: String) -> Self {
            Self {
                code: code.as_u16(),
                message,
            }
        }
    }

    impl From<&ServiceError> for ErrorResponse {
        fn from(err: &ServiceError) -> Self {
            Self::new(err.http_status_code(), err.to_string())
        }
    }
}

pub mod humio {
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;

    #[derive(Deserialize, Serialize, Clone, Debug)]
    pub struct UnstructuredLog {
        /// Humio fields 或 Loki labels 中的结构化字段。
        pub fields: HashMap<String, String>,
        /// Humio tags 或 Loki labels 中用于路由/归类的标签。
        pub tags: HashMap<String, String>,
        /// 同一批发送的日志文本。
        pub messages: Vec<String>,
    }
}
