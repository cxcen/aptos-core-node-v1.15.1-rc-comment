// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    types::{
        AccountIdentifier, Allow, Amount, Block, BlockIdentifier, Currency, InternalOperation,
        NetworkIdentifier, Operation, PartialBlockIdentifier, Peer, PublicKey, Signature,
        SigningPayload, SyncStatus, Transaction, TransactionIdentifier, Version,
    },
    AccountAddress, ApiError,
};
use aptos_rest_client::aptos_api_types::U64;
use aptos_types::{
    chain_id::ChainId,
    transaction::{RawTransaction, SignedTransaction},
};
use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};
use std::{
    fmt::{Display, Formatter},
    str::FromStr,
};

/// Rosetta 账户余额请求，可查询当前或历史 block 结束时的余额。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/AccountBalanceRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AccountBalanceRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// 描述账户地址与可选 sub-account 的 AccountIdentifier。
    pub account_identifier: AccountIdentifier,
    /// 历史余额查询使用的 block hash 或 index。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_identifier: Option<PartialBlockIdentifier>,
    /// 可选 currency 过滤条件。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currencies: Option<Vec<Currency>>,
}

/// 账户余额响应，包含对应 block 和账户余额外部表示。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/AccountBalanceResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AccountBalanceResponse {
    /// 余额所属的 Rosetta block。
    pub block_identifier: BlockIdentifier,
    /// 已知 currency 的余额列表。
    pub balances: Vec<Amount>,
    /// 账户 metadata，必须包含 sequence number。
    pub metadata: AccountBalanceMetadata,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AccountBalanceMetadata {
    /// 账户 sequence number。
    pub sequence_number: U64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operators: Option<Vec<AccountAddress>>,
    pub lockup_expiration_time_utc: U64,
}

/// Rosetta block 请求。
///
/// PartialBlockIdentifier 两个字段都缺失时读取最新 block。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/BlockRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// block 搜索参数：最新、按 hash 或按 index。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_identifier: Option<PartialBlockIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BlockRequestMetadata>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockRequestMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_empty_transactions: Option<bool>,
}

impl BlockRequest {
    fn new(chain_id: ChainId, block_identifier: Option<PartialBlockIdentifier>) -> Self {
        Self {
            network_identifier: chain_id.into(),
            block_identifier,
            metadata: None,
        }
    }

    pub fn latest(chain_id: ChainId) -> Self {
        Self::new(chain_id, None)
    }

    pub fn by_hash(chain_id: ChainId, hash: String) -> Self {
        Self::new(chain_id, Some(PartialBlockIdentifier::by_hash(hash)))
    }

    pub fn by_index(chain_id: ChainId, index: u64) -> Self {
        Self::new(chain_id, Some(PartialBlockIdentifier::block_index(index)))
    }

    pub fn with_empty_transactions(mut self) -> Self {
        self.metadata = Some(BlockRequestMetadata {
            keep_empty_transactions: Some(true),
        });
        self
    }
}

/// block 响应；有效请求下总会填充 block。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/BlockResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockResponse {
    /// 请求的 Rosetta Block 表示。
    pub block: Block,
}

/// 组合签名和 unsigned transaction 的请求，输出可提交的
/// `aptos_types::transaction::SignedTransaction`。
///
/// 该步骤不需要 fullnode 连接。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionCombineRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionCombineRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// BCS 编码后再十六进制编码的 RawTransaction。
    pub unsigned_transaction: String,
    /// 要与 unsigned transaction 组合的签名集合。
    pub signatures: Vec<Signature>,
}

/// 可提交 signed transaction 的响应。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionCombineResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionCombineResponse {
    /// BCS 编码后再十六进制编码的 SignedTransaction。
    pub signed_transaction: String,
}

/// 从 public key 推导账户的请求。
///
/// 该步骤不需要 fullnode 连接，但不适用于已轮换 public key 的账户；应仅在
/// 创建账户前使用。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionDeriveRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionDeriveRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// 用于推导 AccountAddress 的 Rosetta PublicKey。
    pub public_key: PublicKey,
}

/// public key 推导账户的响应。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionDeriveResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionDeriveResponse {
    /// 如果可推导出 AccountAddress，则返回对应 AccountIdentifier。
    ///
    /// 该值总会返回，但不保证与已轮换 key 的链上账户信息一致。
    pub account_identifier: AccountIdentifier,
}

/// 计算 signed transaction 哈希的请求。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionHashRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionHashRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// BCS 编码后再十六进制编码的 SignedTransaction。
    pub signed_transaction: String,
}

/// 从链上读取构造交易所需 metadata 的请求。
///
/// 该 API 需要 fullnode 连接。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionMetadataRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionMetadataRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// 指明需要查询哪些链上 metadata 的 options。
    ///
    /// 该字段原样来自 preprocess 响应。
    pub options: MetadataOptions,
}

/// metadata 查询选项，由 preprocess 根据 operations 构造。
///
/// Rosetta 客户端应将其原样传给 metadata 请求。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MetadataOptions {
    /// 高层操作类型，例如 CreateAccount 或 Transfer。
    pub internal_operation: InternalOperation,
    /// 该交易愿意支付的最大 gas unit。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_gas_amount: Option<U64>,
    /// gas 单价，表示每个 gas unit 支付多少 native coin。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_price_per_unit: Option<U64>,
    /// 交易过期时间的 Unix timestamp。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry_time_secs: Option<U64>,
    /// 本次交易使用的 sequence number。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<U64>,
    /// 用于模拟交易的 public key；未提供 max_gas_amount 时必须存在。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_keys: Option<Vec<PublicKey>>,
    /// 对估算 gas price 应用百分比 multiplier，例如 120 表示估算值的 120%。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_price_multiplier: Option<u32>,
    /// gas price 优先级：low 使用 deprioritized 价格，normal 使用普通估算，
    /// high 使用 prioritized 价格。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_price_priority: Option<GasPricePriority>,
}

/// metadata 响应，包含构造交易所需的网络特定数据。
///
/// sequence number 通常需要从链上读取。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionMetadataResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionMetadataResponse {
    /// 传给 payloads、用于创建交易的 metadata。
    pub metadata: ConstructionMetadata,
    /// 基于当前网络状态计算的建议 gas fee。
    pub suggested_fee: Vec<Amount>,
}

/// 构造 RawTransaction 所需 metadata。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionMetadata {
    /// 发送账户 sequence number。
    pub sequence_number: U64,
    /// 该交易愿意支付的最大 gas unit。
    pub max_gas_amount: U64,
    /// gas 单价，即每个 gas unit 对应多少 native coin。
    pub gas_price_per_unit: U64,
    /// 交易过期时间；payloads 请求未提供时默认当前时间后 30 秒。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry_time_secs: Option<U64>,
    /// metadata 阶段已经提取真实 InternalOperation，因此 payloads 阶段无需
    /// 再解析所有 operation 字段。
    pub internal_operation: InternalOperation,
}

/// 把 signed 或 unsigned transaction 解析为 Rosetta operations 的请求。
///
/// 该步骤不需要 fullnode 连接。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionParseRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionParseRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// 交易是否为 SignedTransaction；false 表示 RawTransaction。
    pub signed: bool,
    /// BCS 编码后再十六进制编码的 SignedTransaction 或 RawTransaction。
    pub transaction: String,
}

/// transaction blob 中解析出的 Rosetta operations。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionParseResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionParseResponse {
    /// 交易中推导出的 Operation 集合。
    pub operations: Vec<Operation>,
    /// 如果输入是 SignedTransaction，则包含交易 signer。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_identifier_signers: Option<Vec<AccountIdentifier>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<ConstructionParseMetadata>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionParseMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsigned_transaction: Option<RawTransaction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_transaction: Option<SignedTransaction>,
}

/// 根据 operations 构造待签名 payload 的请求。
///
/// 该步骤不需要 fullnode 连接。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionPayloadsRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionPayloadsRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// 描述要执行 InternalOperation 的 Operation 集合。
    pub operations: Vec<Operation>,
    /// 构造 RawTransaction 所需 metadata。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<ConstructionMetadata>,
    /// 最终 SignedTransaction 的 signer public keys。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_keys: Option<Vec<PublicKey>>,
}

/// 生成待签名 payload 的响应。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionPayloadsResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionPayloadsResponse {
    /// BCS 编码后再十六进制编码的 RawTransaction，包含这些 operations。
    pub unsigned_transaction: String,
    /// 描述谁需要签、签什么的 payload 列表。
    pub payloads: Vec<SigningPayload>,
}

/// 获取 ConstructionMetadataRequest options 的请求。
///
/// 该步骤不需要 fullnode 连接。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionPreprocessRequest.html)
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConstructionPreprocessRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// 组成 InternalOperation 的 Rosetta operations。
    pub operations: Vec<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<PreprocessMetadata>,
}

/// preprocess 阶段可对 payload 构造产生影响的可选输入。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct PreprocessMetadata {
    /// 交易过期时间，单位为 Unix epoch seconds。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry_time_secs: Option<U64>,
    /// 该交易使用的 sequence number。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<U64>,
    /// 该交易的 max gas amount。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_gas_amount: Option<U64>,
    /// 该交易的 gas unit price。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_price: Option<U64>,
    /// 该交易使用的 public keys。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_keys: Option<Vec<PublicKey>>,
    /// 对估算 gas price 应用百分比 multiplier，例如 120 表示估算值的 120%。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_price_multiplier: Option<u32>,
    /// gas price 优先级：low 使用 deprioritized 价格，normal 使用普通估算，
    /// high 使用 prioritized 价格。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_price_priority: Option<GasPricePriority>,
}

/// gas price 优先级，用于选择节点返回的不同估算值。
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq)]
pub enum GasPricePriority {
    Low,
    #[default]
    Normal,
    High,
}

impl GasPricePriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            GasPricePriority::Low => "low",
            GasPricePriority::Normal => "normal",
            GasPricePriority::High => "high",
        }
    }
}

impl Display for GasPricePriority {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GasPricePriority {
    type Err = ApiError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().trim() {
            "low" => Ok(Self::Low),
            "normal" => Ok(Self::Normal),
            "high" => Ok(Self::High),
            _ => Err(ApiError::InvalidInput(Some(format!(
                "{} is an invalid gas price priority",
                s
            )))),
        }
    }
}

impl Serialize for GasPricePriority {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.as_str().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GasPricePriority {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let str = <String>::deserialize(deserializer)?;
        Self::from_str(&str).map_err(|err| D::Error::custom(err.to_string()))
    }
}

/// preprocess 响应，可直接作为 ConstructionMetadataRequest 输入。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionPreprocessResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionPreprocessResponse {
    /// 需要原样传给 Metadata API 的 options。
    pub options: MetadataOptions,
    /// 需要为该交易提供 public key/signature 的账户列表。
    pub required_public_keys: Vec<AccountIdentifier>,
}

/// 提交 signed transaction 的请求。
///
/// 该 API 需要 fullnode 连接。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionSubmitRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionSubmitRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// BCS 编码后再十六进制编码的 SignedTransaction。
    pub signed_transaction: String,
}

/// 提交交易后的响应，包含 Rosetta TransactionIdentifier。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/ConstructionSubmitResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConstructionSubmitResponse {
    /// 已提交 SignedTransaction 的哈希。
    pub transaction_identifier: TransactionIdentifier,
}

/// 请求 mempool 中所有交易。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/MempoolRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MempoolRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
}

/// mempool 交易列表响应。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/MempoolResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MempoolResponse {
    /// mempool 中交易的哈希列表。
    pub transaction_identifiers: Vec<TransactionIdentifier>,
}

/// 按交易哈希查询 mempool 交易的请求。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/MempoolTransactionRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MempoolTransactionRequest {
    /// 描述 blockchain 和 chain id 的 NetworkIdentifier。
    pub network_identifier: NetworkIdentifier,
    /// 要在 mempool 中查询的交易哈希。
    pub transaction_identifier: TransactionIdentifier,
}

/// mempool 交易查询响应。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/MempoolTransactionResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MempoolTransactionResponse {
    /// mempool 中的 Rosetta Transaction 表示。
    pub transaction: Transaction,
}

/// 无请求体 API 使用的占位 metadata 请求。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/MetadataRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MetadataRequest {}

/// 当前 endpoint 支持的所有 network 响应。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/NetworkListResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkListResponse {
    /// 该 Rosetta 实例支持的 NetworkIdentifier 列表。
    pub network_identifiers: Vec<NetworkIdentifier>,
}

/// network options 响应，包含版本和实现能力声明。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/NetworkOptionsResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkOptionsResponse {
    /// 软件版本信息。
    pub version: Version,
    /// 当前 server 支持的 operation、错误和能力。
    pub allow: Allow,
}

/// network API 通用请求。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/NetworkRequest.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkRequest {
    pub network_identifier: NetworkIdentifier,
}

/// 当前 network 状态响应。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/NetworkStatusResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkStatusResponse {
    /// 当前最新 block identifier。
    pub current_block_identifier: BlockIdentifier,
    /// 当前最新 block 毫秒时间戳。
    pub current_block_timestamp: u64,
    /// genesis block identifier。
    pub genesis_block_identifier: BlockIdentifier,
    /// 剪枝后仍可访问的最早 block identifier；未提供时可视为 genesis block。
    pub oldest_block_identifier: BlockIdentifier,
    /// 节点需要追赶时的同步状态。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_status: Option<SyncStatus>,
    /// 已连接 peers。
    pub peers: Vec<Peer>,
}

/// hash 或 submit API 返回的 transaction identifier 响应。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/TransactionIdentifierResponse.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransactionIdentifierResponse {
    /// 交易哈希。
    pub transaction_identifier: TransactionIdentifier,
}
