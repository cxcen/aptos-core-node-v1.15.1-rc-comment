// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    Address, AptosError, EntryFunctionId, EventGuid, HashValue, HexEncodedBytes, IdentifierWrapper,
    MoveModuleBytecode, MoveModuleId, MoveResource, MoveScriptBytecode, MoveStructTag, MoveType,
    MoveValue, VerifyInput, VerifyInputWithRecursion, U64,
};
use anyhow::{bail, Context as AnyhowContext, Result};
use aptos_crypto::{
    ed25519::{self, Ed25519PublicKey, ED25519_PUBLIC_KEY_LENGTH, ED25519_SIGNATURE_LENGTH},
    multi_ed25519::{self, MultiEd25519PublicKey, BITMAP_NUM_OF_BYTES, MAX_NUM_OF_KEYS},
    secp256k1_ecdsa, secp256r1_ecdsa,
    secp256r1_ecdsa::PUBLIC_KEY_LENGTH,
    slh_dsa_sha2_128s, ValidCryptoMaterial,
};
use aptos_types::{
    account_address::AccountAddress,
    aggregate_signature::AggregateSignature,
    block_metadata::BlockMetadata,
    block_metadata_ext::BlockMetadataExt,
    contract_event::{ContractEvent, EventWithVersion},
    dkg::{
        chunky_dkg::CertifiedAggregatedChunkySubtranscript, DKGTranscript, DKGTranscriptMetadata,
    },
    function_info::FunctionInfo,
    jwks::{jwk::JWK, ProviderJWKs, QuorumCertifiedUpdate},
    keyless,
    transaction::{
        authenticator::{
            AbstractAuthenticator, AccountAuthenticator, AnyPublicKey, AnySignature, MultiKey,
            MultiKeyAuthenticator, SingleKeyAuthenticator, TransactionAuthenticator,
            MAX_NUM_OF_SIGS,
        },
        webauthn::{PartialAuthenticatorAssertionResponse, MAX_WEBAUTHN_SIGNATURE_BYTES},
        Script, SignedTransaction, TransactionOutput, TransactionWithProof,
    },
};
use bcs::to_bytes;
use once_cell::sync::Lazy;
use poem_openapi::{Object, Union};
use serde::{Deserialize, Serialize};
use std::{
    boxed::Box,
    convert::{From, Into, TryFrom, TryInto},
    fmt,
    str::FromStr,
};

static DUMMY_GUID: Lazy<EventGuid> = Lazy::new(|| EventGuid {
    creation_number: U64::from(0u64),
    account_address: Address::from(AccountAddress::ZERO),
});
static DUMMY_SEQUENCE_NUMBER: Lazy<U64> = Lazy::new(|| U64::from(0));

// 警告：不要给使用 `derives.rs` 中类型的字段新增 docstring，否则会改变类型表示。
// 详情见：https://github.com/poem-web/poem/issues/385.

// TODO: 在合适的位置加入 read_only / write_only 及其所有变体。
// TODO: 调研 discriminator_name 的使用，见 https://github.com/poem-web/poem/issues/329.

/// 交易数据的内部 API 边界表示。
///
/// 该枚举合并了已提交的 on-chain transaction 和仍在 mempool 中的 pending transaction。
/// pending 交易尚未进入 ledger，因此没有 ledger version、事件或写集；已提交交易会以
/// `OnChain` 形式出现。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TransactionData {
    /// 已提交交易。
    OnChain(TransactionOnChainData),
    /// 当前仍在 mempool 中的交易。
    Pending(Box<SignedTransaction>),
}

impl TransactionData {
    pub fn from_transaction_onchain_data(
        txn: TransactionOnChainData,
        latest_ledger_version: u64,
    ) -> Result<Self> {
        if txn.version > latest_ledger_version {
            match txn.transaction {
                aptos_types::transaction::Transaction::UserTransaction(txn) => {
                    Ok(Self::Pending(Box::new(txn)))
                },
                _ => bail!("convert non-user onchain transaction to pending shouldn't exist"),
            }
        } else {
            Ok(Self::OnChain(txn))
        }
    }
}

impl From<SignedTransaction> for TransactionData {
    fn from(txn: SignedTransaction) -> Self {
        Self::Pending(Box::new(txn))
    }
}

/// 已提交交易的链上数据。
///
/// 这是交易 payload、输出、事件和证明的链上表示，用于后续转换为 REST/BCS 响应；
/// 它不同于待执行的内部 transaction 请求。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransactionOnChainData {
    /// 交易所在的 ledger version。
    pub version: u64,
    /// 已提交的交易。
    pub transaction: aptos_types::transaction::Transaction,
    /// 交易执行信息。
    pub info: aptos_types::transaction::TransactionInfo,
    /// 交易产生的事件。
    pub events: Vec<ContractEvent>,
    /// 此 version 上的 accumulator root hash。
    pub accumulator_root_hash: aptos_crypto::HashValue,
    /// 交易修改资源后的最终状态变更。
    pub changes: aptos_types::write_set::WriteSet,
}

impl From<(TransactionWithProof, aptos_crypto::HashValue)> for TransactionOnChainData {
    fn from((txn, accumulator_root_hash): (TransactionWithProof, aptos_crypto::HashValue)) -> Self {
        Self {
            version: txn.version,
            transaction: txn.transaction,
            info: txn.proof.transaction_info,
            events: txn.events.unwrap_or_default(),
            accumulator_root_hash,
            changes: Default::default(),
        }
    }
}

impl
    From<(
        TransactionWithProof,
        aptos_crypto::HashValue,
        &TransactionOutput,
    )> for TransactionOnChainData
{
    fn from(
        (txn, accumulator_root_hash, txn_output): (
            TransactionWithProof,
            aptos_crypto::HashValue,
            &TransactionOutput,
        ),
    ) -> Self {
        Self {
            version: txn.version,
            transaction: txn.transaction,
            info: txn.proof.transaction_info,
            events: txn.events.unwrap_or_default(),
            accumulator_root_hash,
            changes: txn_output.write_set().clone(),
        }
    }
}

impl
    From<(
        u64,
        aptos_types::transaction::Transaction,
        aptos_types::transaction::TransactionInfo,
        Vec<ContractEvent>,
        aptos_crypto::HashValue,
        aptos_types::write_set::WriteSet,
    )> for TransactionOnChainData
{
    fn from(
        (version, transaction, info, events, accumulator_root_hash, write_set): (
            u64,
            aptos_types::transaction::Transaction,
            aptos_types::transaction::TransactionInfo,
            Vec<ContractEvent>,
            aptos_crypto::HashValue,
            aptos_types::write_set::WriteSet,
        ),
    ) -> Self {
        Self {
            version,
            transaction,
            info,
            events,
            accumulator_root_hash,
            changes: write_set,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
#[serde(tag = "type")]
pub struct TransactionSummary {
    pub sender: Address,
    pub version: U64,
    pub transaction_hash: HashValue,
    pub replay_protector: ReplayProtector,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum ReplayProtector {
    Nonce(U64),
    SequenceNumber(U64),
}

/// Aptos 中不同交易类型的 REST API 枚举。
///
/// 这些变体是客户端可见的响应 schema，不保证与内部 `aptos_types::transaction::Transaction`
/// 枚举一一对应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum Transaction {
    PendingTransaction(PendingTransaction),
    UserTransaction(UserTransaction),
    GenesisTransaction(GenesisTransaction),
    BlockMetadataTransaction(BlockMetadataTransaction),
    StateCheckpointTransaction(StateCheckpointTransaction),
    BlockEpilogueTransaction(BlockEpilogueTransaction),
    ValidatorTransaction(ValidatorTransaction),
}

impl Transaction {
    pub fn timestamp(&self) -> u64 {
        match self {
            Transaction::UserTransaction(txn) => txn.timestamp.0,
            Transaction::BlockMetadataTransaction(txn) => txn.timestamp.0,
            Transaction::PendingTransaction(_) => 0,
            Transaction::GenesisTransaction(_) => 0,
            Transaction::StateCheckpointTransaction(txn) => txn.timestamp.0,
            Transaction::BlockEpilogueTransaction(txn) => txn.timestamp.0,
            Transaction::ValidatorTransaction(txn) => txn.timestamp().0,
        }
    }

    pub fn version(&self) -> Option<u64> {
        match self {
            Transaction::UserTransaction(txn) => Some(txn.info.version.into()),
            Transaction::BlockMetadataTransaction(txn) => Some(txn.info.version.into()),
            Transaction::PendingTransaction(_) => None,
            Transaction::GenesisTransaction(txn) => Some(txn.info.version.into()),
            Transaction::StateCheckpointTransaction(txn) => Some(txn.info.version.into()),
            Transaction::BlockEpilogueTransaction(txn) => Some(txn.info.version.into()),
            Transaction::ValidatorTransaction(txn) => Some(txn.transaction_info().version.into()),
        }
    }

    pub fn success(&self) -> bool {
        match self {
            Transaction::UserTransaction(txn) => txn.info.success,
            Transaction::BlockMetadataTransaction(txn) => txn.info.success,
            Transaction::PendingTransaction(_txn) => false,
            Transaction::GenesisTransaction(txn) => txn.info.success,
            Transaction::StateCheckpointTransaction(txn) => txn.info.success,
            Transaction::BlockEpilogueTransaction(txn) => txn.info.success,
            Transaction::ValidatorTransaction(txn) => txn.transaction_info().success,
        }
    }

    pub fn is_pending(&self) -> bool {
        matches!(self, Transaction::PendingTransaction(_))
    }

    pub fn vm_status(&self) -> String {
        match self {
            Transaction::UserTransaction(txn) => txn.info.vm_status.clone(),
            Transaction::BlockMetadataTransaction(txn) => txn.info.vm_status.clone(),
            Transaction::PendingTransaction(_txn) => "pending".to_owned(),
            Transaction::GenesisTransaction(txn) => txn.info.vm_status.clone(),
            Transaction::StateCheckpointTransaction(txn) => txn.info.vm_status.clone(),
            Transaction::BlockEpilogueTransaction(txn) => txn.info.vm_status.clone(),
            Transaction::ValidatorTransaction(txn) => txn.transaction_info().vm_status.clone(),
        }
    }

    pub fn type_str(&self) -> &'static str {
        match self {
            Transaction::PendingTransaction(_) => "pending_transaction",
            Transaction::UserTransaction(_) => "user_transaction",
            Transaction::GenesisTransaction(_) => "genesis_transaction",
            Transaction::BlockMetadataTransaction(_) => "block_metadata_transaction",
            Transaction::StateCheckpointTransaction(_) => "state_checkpoint_transaction",
            Transaction::BlockEpilogueTransaction(_) => "block_epilogue_transaction",
            Transaction::ValidatorTransaction(vt) => vt.type_str(),
        }
    }

    pub fn transaction_info(&self) -> anyhow::Result<&TransactionInfo> {
        Ok(match self {
            Transaction::UserTransaction(txn) => &txn.info,
            Transaction::BlockMetadataTransaction(txn) => &txn.info,
            Transaction::PendingTransaction(_txn) => {
                bail!("pending transaction does not have TransactionInfo")
            },
            Transaction::GenesisTransaction(txn) => &txn.info,
            Transaction::StateCheckpointTransaction(txn) => &txn.info,
            Transaction::BlockEpilogueTransaction(txn) => &txn.info,
            Transaction::ValidatorTransaction(txn) => txn.transaction_info(),
        })
    }
}

// TODO: 完全切换到新 API 后移除。
impl From<(SignedTransaction, TransactionPayload)> for Transaction {
    fn from((txn, payload): (SignedTransaction, TransactionPayload)) -> Self {
        Transaction::PendingTransaction(PendingTransaction {
            request: (&txn, payload).into(),
            hash: txn.committed_hash().into(),
        })
    }
}

impl
    From<(
        &SignedTransaction,
        TransactionInfo,
        TransactionPayload,
        Vec<Event>,
        u64,
    )> for Transaction
{
    fn from(
        (txn, info, payload, events, timestamp): (
            &SignedTransaction,
            TransactionInfo,
            TransactionPayload,
            Vec<Event>,
            u64,
        ),
    ) -> Self {
        Transaction::UserTransaction(UserTransaction {
            info,
            request: (txn, payload).into(),
            events,
            timestamp: timestamp.into(),
        })
    }
}

impl From<(TransactionInfo, WriteSetPayload, Vec<Event>)> for Transaction {
    fn from((info, payload, events): (TransactionInfo, WriteSetPayload, Vec<Event>)) -> Self {
        Transaction::GenesisTransaction(GenesisTransaction {
            info,
            payload: GenesisPayload::WriteSetPayload(payload),
            events,
        })
    }
}

impl From<(&SignedTransaction, TransactionPayload)> for UserTransactionRequest {
    fn from((txn, payload): (&SignedTransaction, TransactionPayload)) -> Self {
        Self {
            sender: txn.sender().into(),
            sequence_number: txn.sequence_number().into(),
            max_gas_amount: txn.max_gas_amount().into(),
            gas_unit_price: txn.gas_unit_price().into(),
            expiration_timestamp_secs: txn.expiration_timestamp_secs().into(),
            signature: Some(txn.authenticator().into()),
            payload,
            replay_protection_nonce: txn.replay_protector().get_nonce().map(|nonce| nonce.into()),
        }
    }
}

/// 描述交易如何影响区块链状态的信息。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct TransactionInfo {
    pub version: U64,
    pub hash: HashValue,
    pub state_change_hash: HashValue,
    pub event_root_hash: HashValue,
    pub state_checkpoint_hash: Option<HashValue>,
    pub gas_used: U64,
    /// 交易是否成功执行。
    pub success: bool,
    /// 交易 VM status；失败时可提供有用信息。
    pub vm_status: String,
    pub accumulator_root_hash: HashValue,
    /// 交易修改资源后的最终状态变更。
    pub changes: Vec<WriteSetChange>,
    /// 交易所属 block height；该字段不会通过 API 暴露。
    #[oai(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<U64>,
    /// 交易所属 epoch；该字段不会通过 API 暴露。
    #[oai(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<U64>,
}

/// 仍在 mempool 中等待提交的交易。
///
/// pending transaction 只包含请求内容和 hash，没有已提交交易才具备的版本、事件、VM 结果和写集。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct PendingTransaction {
    pub hash: HashValue,
    #[serde(flatten)]
    #[oai(flatten)]
    pub request: UserTransactionRequest,
}

impl From<(SignedTransaction, TransactionPayload)> for PendingTransaction {
    fn from((txn, payload): (SignedTransaction, TransactionPayload)) -> Self {
        PendingTransaction {
            request: (&txn, payload).into(),
            hash: txn.committed_hash().into(),
        }
    }
}
/// 用户提交以修改区块链状态的交易。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct UserTransaction {
    #[serde(flatten)]
    #[oai(flatten)]
    pub info: TransactionInfo,
    #[serde(flatten)]
    #[oai(flatten)]
    pub request: UserTransactionRequest,
    /// 交易生成的事件。
    pub events: Vec<Event>,
    pub timestamp: U64,
}

/// state checkpoint transaction。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct StateCheckpointTransaction {
    #[serde(flatten)]
    #[oai(flatten)]
    pub info: TransactionInfo,
    pub timestamp: U64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct BlockEndInfo {
    pub block_gas_limit_reached: bool,
    pub block_output_limit_reached: bool,
    pub block_effective_block_gas_units: u64,
    pub block_approx_output_size: u64,
}

/// block epilogue transaction。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct BlockEpilogueTransaction {
    #[serde(flatten)]
    #[oai(flatten)]
    pub info: TransactionInfo,
    pub timestamp: U64,
    pub block_end_info: Option<BlockEndInfo>,
}

/// 提交交易的请求。
///
/// 请求体包含 user transaction request 及其 signature；signature/authenticator 只在 API
/// schema 中表示签名材料，转换后才进入内部 `SignedTransaction`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct SubmitTransactionRequest {
    #[serde(flatten)]
    #[oai(flatten)]
    pub user_transaction_request: UserTransactionRequestInner,
    pub signature: TransactionSignature,
}

impl VerifyInput for SubmitTransactionRequest {
    fn verify(&self) -> anyhow::Result<()> {
        self.user_transaction_request.verify()?;
        self.signature.verify()
    }
}

/// 批量交易提交结果。
///
/// 指出哪些交易提交失败。
#[derive(Debug, Serialize, Deserialize, Object)]
pub struct TransactionsBatchSubmissionResult {
    /// 失败交易摘要。
    pub transaction_failures: Vec<TransactionsBatchSingleSubmissionFailure>,
}

/// 描述批量提交中哪笔交易失败的信息。
#[derive(Debug, Serialize, Deserialize, Object)]
pub struct TransactionsBatchSingleSubmissionFailure {
    pub error: AptosError,
    /// 失败交易的索引，与提交顺序一致。
    pub transaction_index: usize,
}

// TODO: 切换完成后重命名，移除 Inner。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct UserTransactionRequestInner {
    pub sender: Address,
    pub sequence_number: U64,
    pub max_gas_amount: U64,
    pub gas_unit_price: U64,
    pub expiration_timestamp_secs: U64,
    pub payload: TransactionPayload,
    pub replay_protection_nonce: Option<U64>,
}

impl VerifyInput for UserTransactionRequestInner {
    fn verify(&self) -> anyhow::Result<()> {
        self.payload.verify()?;
        // encrypted payload 的 ciphertext 校验在 `validate_signed_transaction_payload`
        // 中完成，因为那里能访问完整 SignedTransaction，并提取 authenticator 的 auth_key。
        Ok(())
    }
}

// TODO: 切换完成后移除。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct UserTransactionRequest {
    pub sender: Address,
    pub sequence_number: U64,
    pub max_gas_amount: U64,
    pub gas_unit_price: U64,
    pub expiration_timestamp_secs: U64,
    pub payload: TransactionPayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<TransactionSignature>,
    pub replay_protection_nonce: Option<U64>,
}

impl UserTransactionRequest {
    pub fn replay_protector(&self) -> aptos_types::transaction::ReplayProtector {
        if let Some(nonce) = self.replay_protection_nonce {
            aptos_types::transaction::ReplayProtector::Nonce(nonce.0)
        } else {
            aptos_types::transaction::ReplayProtector::SequenceNumber(self.sequence_number.0)
        }
    }
}

/// 创建 signing message 的请求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct UserCreateSigningMessageRequest {
    #[serde(flatten)]
    #[oai(flatten)]
    pub transaction: UserTransactionRequest,
    /// Multi-agent 请求中的 secondary signer 账户。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_signers: Option<Vec<Address>>,
}

/// 编码交易提交内容的请求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct EncodeSubmissionRequest {
    #[serde(flatten)]
    #[oai(flatten)]
    pub transaction: UserTransactionRequestInner,
    /// Multi-agent 请求中的 secondary signer 账户。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_signers: Option<Vec<Address>>,
}

impl VerifyInput for EncodeSubmissionRequest {
    fn verify(&self) -> anyhow::Result<()> {
        self.transaction.verify()
    }
}

/// genesis transaction。
///
/// 仅出现在 genesis transaction，即 version 0。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct GenesisTransaction {
    #[serde(flatten)]
    #[oai(flatten)]
    pub info: TransactionInfo,
    pub payload: GenesisPayload,
    /// genesis 期间产生的事件。
    pub events: Vec<Event>,
}

/// block metadata transaction。
///
/// 表示一个区块的开始，并携带该区块的元数据。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct BlockMetadataTransaction {
    #[serde(flatten)]
    #[oai(flatten)]
    pub info: TransactionInfo,
    pub id: HashValue,
    pub epoch: U64,
    pub round: U64,
    /// 区块创建时产生的事件。
    pub events: Vec<Event>,
    /// previous block votes。
    pub previous_block_votes_bitvec: Vec<u8>,
    pub proposer: Address,
    /// 未成功 propose 的 proposer 索引。
    pub failed_proposer_indices: Vec<u32>,
    pub timestamp: U64,

    /// 如果为 Some，表示内部 txn type 是 `aptos_types::transaction::Transaction::BlockMetadataExt`。
    /// 否则内部类型是 `aptos_types::transaction::Transaction::BlockMetadata`。
    ///
    /// NOTE: 本可引入新的 APT txn type 表示对应内部类型，但这会对生态造成破坏性变更。
    ///
    /// NOTE: `oai` 不支持同时使用 `flatten` 与 `skip_serializing_if`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[oai(default, skip_serializing_if = "Option::is_none")]
    pub block_metadata_extension: Option<BlockMetadataExtension>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct BlockMetadataExtensionEmpty {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct BlockMetadataExtensionRandomness {
    randomness: Option<HexEncodedBytes>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct BlockMetadataExtensionRandomnessAndDecKey {
    randomness: Option<HexEncodedBytes>,
    decryption_key: Option<HexEncodedBytes>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum BlockMetadataExtension {
    V0(BlockMetadataExtensionEmpty),
    V1(BlockMetadataExtensionRandomness),
    V2(BlockMetadataExtensionRandomnessAndDecKey),
}

impl BlockMetadataExtension {
    pub fn from_internal_txn(txn: &BlockMetadataExt) -> Self {
        match txn {
            BlockMetadataExt::V0(_) => Self::V0(BlockMetadataExtensionEmpty {}),
            BlockMetadataExt::V1(payload) => Self::V1(BlockMetadataExtensionRandomness {
                randomness: payload
                    .randomness
                    .as_ref()
                    .map(|pr| HexEncodedBytes::from(pr.randomness_cloned())),
            }),
            BlockMetadataExt::V2(payload) => Self::V2(BlockMetadataExtensionRandomnessAndDecKey {
                randomness: payload
                    .randomness
                    .as_ref()
                    .map(|pr| HexEncodedBytes::from(pr.randomness_cloned())),
                decryption_key: payload
                    .decryption_key
                    .as_ref()
                    .map(|dk| HexEncodedBytes::from(dk.decryption_key_cloned())),
            }),
        }
    }
}

impl BlockMetadataTransaction {
    pub fn from_internal(
        internal: BlockMetadata,
        info: TransactionInfo,
        events: Vec<Event>,
    ) -> Self {
        Self {
            info,
            id: internal.id().into(),
            epoch: internal.epoch().into(),
            round: internal.round().into(),
            events,
            previous_block_votes_bitvec: internal.previous_block_votes_bitvec().clone(),
            proposer: internal.proposer().into(),
            failed_proposer_indices: internal.failed_proposer_indices().clone(),
            timestamp: internal.timestamp_usecs().into(),
            block_metadata_extension: None,
        }
    }

    pub fn from_internal_ext(
        internal: BlockMetadataExt,
        info: TransactionInfo,
        events: Vec<Event>,
    ) -> Self {
        Self {
            info,
            id: internal.id().into(),
            epoch: internal.epoch().into(),
            round: internal.round().into(),
            events,
            previous_block_votes_bitvec: internal.previous_block_votes_bitvec().clone(),
            proposer: internal.proposer().into(),
            failed_proposer_indices: internal.failed_proposer_indices().clone(),
            timestamp: internal.timestamp_usecs().into(),
            block_metadata_extension: Some(BlockMetadataExtension::from_internal_txn(&internal)),
        }
    }

    pub fn type_str(&self) -> &'static str {
        match self.block_metadata_extension {
            None => "block_metadata_transaction",
            Some(BlockMetadataExtension::V0(_)) => "block_metadata_ext_transaction__v0",
            Some(BlockMetadataExtension::V1(_)) => "block_metadata_ext_transaction__v1",
            Some(BlockMetadataExtension::V2(_)) => "block_metadata_ext_transaction__v2",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "validator_transaction_type", rename_all = "snake_case")]
#[oai(
    one_of,
    discriminator_name = "validator_transaction_type",
    rename_all = "snake_case"
)]
pub enum ValidatorTransaction {
    ObservedJwkUpdate(JWKUpdateTransaction),
    DkgResult(DKGResultTransaction),
    ChunkyDKGResult(ChunkyDKGResultTransaction),
}

impl ValidatorTransaction {
    pub fn type_str(&self) -> &'static str {
        match self {
            ValidatorTransaction::ObservedJwkUpdate(_) => {
                "validator_transaction__observed_jwk_update"
            },
            ValidatorTransaction::DkgResult(_) => "validator_transaction__dkg_result",
            ValidatorTransaction::ChunkyDKGResult(_) => "validator_transaction__chunky_dkg_result",
        }
    }

    pub fn transaction_info(&self) -> &TransactionInfo {
        match self {
            ValidatorTransaction::ObservedJwkUpdate(t) => &t.info,
            ValidatorTransaction::DkgResult(t) => &t.info,
            ValidatorTransaction::ChunkyDKGResult(t) => &t.info,
        }
    }

    pub fn transaction_info_mut(&mut self) -> &mut TransactionInfo {
        match self {
            ValidatorTransaction::ObservedJwkUpdate(t) => &mut t.info,
            ValidatorTransaction::DkgResult(t) => &mut t.info,
            ValidatorTransaction::ChunkyDKGResult(t) => &mut t.info,
        }
    }

    pub fn timestamp(&self) -> U64 {
        match self {
            ValidatorTransaction::ObservedJwkUpdate(t) => t.timestamp,
            ValidatorTransaction::DkgResult(t) => t.timestamp,
            ValidatorTransaction::ChunkyDKGResult(t) => t.timestamp,
        }
    }

    pub fn events(&self) -> &[Event] {
        match self {
            ValidatorTransaction::ObservedJwkUpdate(t) => &t.events,
            ValidatorTransaction::DkgResult(t) => &t.events,
            ValidatorTransaction::ChunkyDKGResult(t) => &t.events,
        }
    }
}

impl
    From<(
        aptos_types::validator_txn::ValidatorTransaction,
        TransactionInfo,
        Vec<Event>,
        u64,
    )> for ValidatorTransaction
{
    fn from(
        (txn, info, events, timestamp): (
            aptos_types::validator_txn::ValidatorTransaction,
            TransactionInfo,
            Vec<Event>,
            u64,
        ),
    ) -> Self {
        match txn {
            aptos_types::validator_txn::ValidatorTransaction::DKGResult(dkg_transcript) => {
                Self::DkgResult(DKGResultTransaction {
                    info,
                    events,
                    timestamp: U64::from(timestamp),
                    dkg_transcript: dkg_transcript.into(),
                })
            },
            aptos_types::validator_txn::ValidatorTransaction::ObservedJWKUpdate(
                quorum_certified_update,
            ) => Self::ObservedJwkUpdate(JWKUpdateTransaction {
                info,
                events,
                timestamp: U64::from(timestamp),
                quorum_certified_update: quorum_certified_update.into(),
            }),
            aptos_types::validator_txn::ValidatorTransaction::ChunkyDKGResult(dkg_output) => {
                Self::ChunkyDKGResult(ChunkyDKGResultTransaction {
                    info,
                    events,
                    timestamp: U64::from(timestamp),
                    certified_subtrx: dkg_output.certified_transcript.into(),
                    encryption_key: HexEncodedBytes::from(dkg_output.encryption_key),
                })
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct JWKUpdateTransaction {
    #[serde(flatten)]
    #[oai(flatten)]
    pub info: TransactionInfo,
    pub events: Vec<Event>,
    pub timestamp: U64,
    pub quorum_certified_update: ExportedQuorumCertifiedUpdate,
}

/// 链上 `aptos_types::jwks::QuorumCertifiedUpdate` 更适合 API 输出的表示。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ExportedQuorumCertifiedUpdate {
    pub update: ExportedProviderJWKs,
    pub multi_sig: ExportedAggregateSignature,
}

impl From<QuorumCertifiedUpdate> for ExportedQuorumCertifiedUpdate {
    fn from(value: QuorumCertifiedUpdate) -> Self {
        let QuorumCertifiedUpdate { update, multi_sig } = value;
        Self {
            update: update.into(),
            multi_sig: multi_sig.into(),
        }
    }
}

/// 链上 `aptos_types::aggregate_signature::AggregateSignature` 更适合 API 输出的表示。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ExportedAggregateSignature {
    pub signer_indices: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig: Option<HexEncodedBytes>,
}

impl From<AggregateSignature> for ExportedAggregateSignature {
    fn from(value: AggregateSignature) -> Self {
        Self {
            signer_indices: value.get_signers_bitvec().iter_ones().collect(),
            sig: value
                .sig()
                .as_ref()
                .map(|s| HexEncodedBytes::from(s.to_bytes().to_vec())),
        }
    }
}

/// 链上 `aptos_types::jwks::ProviderJWKs` 更适合 API 输出的表示。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ExportedProviderJWKs {
    pub issuer: String,
    pub version: u64,
    pub jwks: Vec<JWK>,
}

impl From<ProviderJWKs> for ExportedProviderJWKs {
    fn from(value: ProviderJWKs) -> Self {
        let ProviderJWKs {
            issuer,
            version,
            jwks,
        } = value;
        Self {
            issuer: String::from_utf8(issuer).unwrap_or("non_utf8_issuer".to_string()),
            version,
            jwks: jwks.iter().map(|on_chain_jwk|{
                JWK::try_from(on_chain_jwk).expect("conversion from on-chain representation to human-friendly representation should work")
            }).collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DKGResultTransaction {
    #[serde(flatten)]
    #[oai(flatten)]
    pub info: TransactionInfo,
    pub events: Vec<Event>,
    pub timestamp: U64,
    pub dkg_transcript: ExportedDKGTranscript,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ExportedDKGTranscript {
    pub epoch: U64,
    pub author: Address,
    pub payload: HexEncodedBytes,
}

impl From<DKGTranscript> for ExportedDKGTranscript {
    fn from(value: DKGTranscript) -> Self {
        let DKGTranscript {
            metadata,
            transcript_bytes,
        } = value;
        let DKGTranscriptMetadata { epoch, author } = metadata;
        Self {
            epoch: epoch.into(),
            author: author.into(),
            payload: HexEncodedBytes::from(transcript_bytes),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ChunkyDKGResultTransaction {
    #[serde(flatten)]
    #[oai(flatten)]
    pub info: TransactionInfo,
    pub events: Vec<Event>,
    pub timestamp: U64,
    pub certified_subtrx: ExportedCertifiedAggregatedChunkySubtranscript,
    pub encryption_key: HexEncodedBytes,
}

/// 链上 `aptos_types::dkg::chunky_dkg::CertifiedAggregatedChunkySubtranscript`
/// 更适合 API 输出的表示。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ExportedCertifiedAggregatedChunkySubtranscript {
    pub epoch: U64,
    pub author: Address,
    pub subtrx: HexEncodedBytes,
    pub signature: ExportedAggregateSignature,
}

impl From<CertifiedAggregatedChunkySubtranscript>
    for ExportedCertifiedAggregatedChunkySubtranscript
{
    fn from(value: CertifiedAggregatedChunkySubtranscript) -> Self {
        let CertifiedAggregatedChunkySubtranscript {
            metadata,
            transcript_bytes,
            signature,
        } = value;
        let DKGTranscriptMetadata { epoch, author } = metadata;
        Self {
            epoch: epoch.into(),
            author: author.into(),
            subtrx: HexEncodedBytes::from(transcript_bytes),
            signature: signature.into(),
        }
    }
}

/// 交易产生的事件。
///
/// `data` 是按事件 type 解码后的 REST JSON 表示，不是事件内部 BCS bytes。
#[derive(Clone, Debug, Deserialize, Eq, Object, PartialEq, Serialize)]
pub struct Event {
    // 此事件流的全局唯一标识。
    pub guid: EventGuid,
    // 事件的 sequence number。
    pub sequence_number: U64,
    #[serde(rename = "type")]
    #[oai(rename = "type")]
    pub typ: MoveType,
    /// 事件的 JSON 表示。
    pub data: serde_json::Value,
}

impl From<(&ContractEvent, serde_json::Value)> for Event {
    fn from((event, data): (&ContractEvent, serde_json::Value)) -> Self {
        match event {
            ContractEvent::V1(v1) => Self {
                guid: (*v1.key()).into(),
                sequence_number: v1.sequence_number().into(),
                typ: v1.type_tag().into(),
                data,
            },
            ContractEvent::V2(v2) => Self {
                guid: *DUMMY_GUID,
                sequence_number: *DUMMY_SEQUENCE_NUMBER,
                typ: v2.type_tag().into(),
                data,
            },
        }
    }
}

/// 带交易 version 的事件。
#[derive(Clone, Debug, Deserialize, Eq, Object, PartialEq, Serialize)]
pub struct VersionedEvent {
    pub version: U64,
    // 此事件流的全局唯一标识。
    pub guid: EventGuid,
    // 事件的 sequence number。
    pub sequence_number: U64,
    #[serde(rename = "type")]
    #[oai(rename = "type")]
    pub typ: MoveType,
    /// 事件的 JSON 表示。
    pub data: serde_json::Value,
}

impl From<(&EventWithVersion, serde_json::Value)> for VersionedEvent {
    fn from((event, data): (&EventWithVersion, serde_json::Value)) -> Self {
        match &event.event {
            ContractEvent::V1(v1) => Self {
                version: event.transaction_version.into(),
                guid: (*v1.key()).into(),
                sequence_number: v1.sequence_number().into(),
                typ: v1.type_tag().into(),
                data,
            },
            ContractEvent::V2(v2) => Self {
                version: event.transaction_version.into(),
                guid: *DUMMY_GUID,
                sequence_number: *DUMMY_SEQUENCE_NUMBER,
                typ: v2.type_tag().into(),
                data,
            },
        }
    }
}

/// Genesis transaction 的 writeset payload。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum GenesisPayload {
    WriteSetPayload(WriteSetPayload),
}

/// 交易 payload 的 REST API 枚举。
///
/// 这些 payload 是客户端可提交或可观察的 schema；其中 deprecated / encrypted / multisig
/// 变体的可提交性由 `VerifyInput` 和转换层进一步限制。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum TransactionPayload {
    EntryFunctionPayload(EntryFunctionPayload),
    ScriptPayload(ScriptPayload),
    // 已弃用。遗憾的是不能移除该 enum variant，因为会破坏排序兼容性。
    ModuleBundlePayload(DeprecatedModuleBundlePayload),
    MultisigPayload(MultisigPayload),
    EncryptedTransactionPayload(EncryptedTransactionPayload),
}

impl VerifyInput for TransactionPayload {
    fn verify(&self) -> anyhow::Result<()> {
        match self {
            TransactionPayload::EntryFunctionPayload(inner) => inner.verify(),
            TransactionPayload::ScriptPayload(inner) => inner.verify(),
            TransactionPayload::MultisigPayload(inner) => inner.verify(),

            TransactionPayload::EncryptedTransactionPayload(inner) => inner.verify(),

            // 已弃用。
            TransactionPayload::ModuleBundlePayload(_) => {
                bail!("Module bundle payload has been removed")
            },
        }
    }
}

// 不能移除 enum variant，但至少可以移除逻辑并保留弃用名称，避免继续使用。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DeprecatedModuleBundlePayload;

/// 执行单个 entry function 的 payload。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct EntryFunctionPayload {
    pub function: EntryFunctionId,
    /// 函数的 type arguments。
    pub type_arguments: Vec<MoveType>,
    /// 函数的 JSON arguments。
    pub arguments: Vec<serde_json::Value>,
}

impl VerifyInput for EntryFunctionPayload {
    fn verify(&self) -> anyhow::Result<()> {
        self.function.verify()?;
        for type_arg in self.type_arguments.iter() {
            type_arg.verify(0)?;
        }
        Ok(())
    }
}

/// 执行 script 的 payload；script 可运行多个函数。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ScriptPayload {
    pub code: MoveScriptBytecode,
    /// 函数的 type arguments。
    pub type_arguments: Vec<MoveType>,
    /// 函数的 JSON arguments。
    pub arguments: Vec<serde_json::Value>,
}

impl VerifyInput for ScriptPayload {
    fn verify(&self) -> anyhow::Result<()> {
        for type_arg in self.type_arguments.iter() {
            type_arg.verify(0)?;
        }
        Ok(())
    }
}

impl TryFrom<Script> for ScriptPayload {
    type Error = anyhow::Error;

    fn try_from(script: Script) -> anyhow::Result<Self> {
        let (code, ty_args, args) = script.into_inner();
        Ok(Self {
            code: MoveScriptBytecode::new(code).try_parse_abi(),
            type_arguments: ty_args.iter().map(|arg| arg.into()).collect(),
            arguments: args
                .into_iter()
                .map(|arg| MoveValue::from(arg).json())
                .collect::<anyhow::Result<_>>()?,
        })
    }
}

/// multisig transaction payload 枚举，支持 entry function 和 script。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum MultisigTransactionPayload {
    EntryFunctionPayload(EntryFunctionPayload),
    ScriptPayload(ScriptPayload),
}

/// 允许 multisig account 的 owner 以该 multisig account 身份执行预批准交易的 payload。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct MultisigPayload {
    pub multisig_address: Address,

    // 如果 transaction payload 已存储在链上，则该字段可为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub transaction_payload: Option<MultisigTransactionPayload>,
}

impl VerifyInput for MultisigPayload {
    fn verify(&self) -> anyhow::Result<()> {
        if let Some(payload) = &self.transaction_payload {
            match payload {
                MultisigTransactionPayload::EntryFunctionPayload(entry_function) => {
                    entry_function.function.verify()?;
                    for type_arg in entry_function.type_arguments.iter() {
                        type_arg.verify(0)?;
                    }
                },
                MultisigTransactionPayload::ScriptPayload(script_payload) => {
                    script_payload.verify()?;
                },
            }
        }

        Ok(())
    }
}

/// encrypted transaction 的内部 payload，仅在已解密状态下出现。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum EncryptedTransactionInnerPayload {
    EntryFunctionPayload(EntryFunctionPayload),
    ScriptPayload(ScriptPayload),
    MultisigPayload(MultisigPayload),
}

/// encrypted transaction payload，使用 `encrypted_state` 作为 discriminator。
///
/// NOTE: `multisig_address` 和 `replay_protection_nonce` 不在这里暴露。它们属于
/// `extra_config`，并已通过 `UserTransactionRequest` 暴露。对于 Decrypted 状态，
/// `multisig_address` 嵌入在 `decrypted_payload` 的 `MultisigPayload` 变体中。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "encrypted_state", rename_all = "snake_case")]
#[oai(
    one_of,
    discriminator_name = "encrypted_state",
    rename_all = "snake_case"
)]
pub enum EncryptedTransactionPayload {
    Encrypted(EncryptedPayload),
    FailedDecryption(FailedDecryptionPayload),
    Decrypted(DecryptedPayload),
}

/// encrypted payload 对 entry function 的声明。
///
/// 至少指定 module address，可选指定具体 entry function。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ClaimedEntryFunction {
    pub module: MoveModuleId,
    pub name: Option<IdentifierWrapper>,
}

/// payload 仍处于加密状态，不能读取明文。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct EncryptedPayload {
    pub payload_hash: HashValue,
    /// BCS-serialized ciphertext bytes，hex-encoded。
    pub ciphertext: HexEncodedBytes,
    pub encryption_epoch: U64,
    pub claimed_entry_fun: Option<ClaimedEntryFunction>,
}

/// 已尝试解密但失败。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct FailedDecryptionPayload {
    pub payload_hash: HashValue,
    /// BCS-serialized ciphertext bytes，hex-encoded。
    pub ciphertext: HexEncodedBytes,
    pub encryption_epoch: U64,
    pub claimed_entry_fun: Option<ClaimedEntryFunction>,
}

/// payload 已成功解密。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DecryptedPayload {
    pub payload_hash: HashValue,
    /// BCS-serialized ciphertext bytes，hex-encoded。
    pub ciphertext: HexEncodedBytes,
    pub encryption_epoch: U64,
    pub claimed_entry_fun: Option<ClaimedEntryFunction>,
    pub decrypted_payload: EncryptedTransactionInnerPayload,
    pub decryption_nonce: HexEncodedBytes,
}

impl VerifyInput for EncryptedTransactionPayload {
    /// 基础结构检查。完整 ciphertext 校验发生在 `validate_signed_transaction_payload` 中，
    /// 即 JSON 或 BCS 请求转换为 `SignedTransaction` 之后。
    fn verify(&self) -> anyhow::Result<()> {
        match self {
            EncryptedTransactionPayload::Encrypted(_) => Ok(()),
            EncryptedTransactionPayload::FailedDecryption(_) => {
                bail!("Cannot submit a failed decryption payload")
            },
            EncryptedTransactionPayload::Decrypted(_) => {
                bail!("Cannot submit a decrypted payload")
            },
        }
    }
}

/// writeset payload，仅用于 genesis。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct WriteSetPayload {
    pub write_set: WriteSet,
}

/// payload 携带的 writeset。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum WriteSet {
    ScriptWriteSet(ScriptWriteSet),
    DirectWriteSet(DirectWriteSet),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ScriptWriteSet {
    pub execute_as: Address,
    pub script: ScriptPayload,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DirectWriteSet {
    pub changes: Vec<WriteSetChange>,
    pub events: Vec<Event>,
}

/// 交易对 resource、module 或 table item 产生的最终状态变更。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum WriteSetChange {
    DeleteModule(DeleteModule),
    DeleteResource(DeleteResource),
    DeleteTableItem(DeleteTableItem),
    WriteModule(WriteModule),
    WriteResource(WriteResource),
    WriteTableItem(WriteTableItem),
}

/// 删除 module。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DeleteModule {
    pub address: Address,
    /// State key hash。
    pub state_key_hash: String,
    pub module: MoveModuleId,
}

/// 删除 resource。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DeleteResource {
    pub address: Address,
    /// State key hash。
    pub state_key_hash: String,
    pub resource: MoveStructTag,
}

/// 删除 table item。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DeleteTableItem {
    pub state_key_hash: String,
    pub handle: HexEncodedBytes,
    pub key: HexEncodedBytes,
    // 该字段可选，且只有当此节点启用 table indexer 时才可能填充。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub data: Option<DeletedTableData>,
}

/// 写入新 module 或更新已有 module。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct WriteModule {
    pub address: Address,
    /// State key hash。
    pub state_key_hash: String,
    pub data: MoveModuleBytecode,
}

/// 写入 resource 或更新已有 resource。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct WriteResource {
    pub address: Address,
    /// State key hash。
    pub state_key_hash: String,
    pub data: MoveResource,
}

/// 已解码的 table data。
///
/// `key` 和 `value` 是按 table indexer 记录的类型转换出的 JSON 视图，不是原始 table key/value
/// bytes。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DecodedTableData {
    /// JSON 中的 table key。
    pub key: serde_json::Value,
    /// key 的类型。
    pub key_type: String,
    /// JSON 中的 table value。
    pub value: serde_json::Value,
    /// value 的类型。
    pub value_type: String,
}

/// 已删除 table data 的解码信息。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct DeletedTableData {
    /// 已删除的 key。
    pub key: serde_json::Value,
    /// 已删除 key 的类型。
    pub key_type: String,
}

/// 写入 table item 的 change set。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct WriteTableItem {
    pub state_key_hash: String,
    pub handle: HexEncodedBytes,
    pub key: HexEncodedBytes,
    pub value: HexEncodedBytes,
    // 该字段可选，且只有当此节点启用 table indexer 时才可能填充。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub data: Option<DecodedTableData>,
}

impl WriteSetChange {
    pub fn type_str(&self) -> &'static str {
        match self {
            WriteSetChange::DeleteModule { .. } => "delete_module",
            WriteSetChange::DeleteResource { .. } => "delete_resource",
            WriteSetChange::DeleteTableItem { .. } => "delete_table_item",
            WriteSetChange::WriteModule { .. } => "write_module",
            WriteSetChange::WriteResource { .. } => "write_resource",
            WriteSetChange::WriteTableItem { .. } => "write_table_item",
        }
    }
}

/// API 支持的 transaction signature 枚举。
///
/// 这些结构描述 REST/BCS 请求中的签名材料，转换后才成为内部 `TransactionAuthenticator`
/// 或 `AccountAuthenticator`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum TransactionSignature {
    Ed25519Signature(Ed25519Signature),
    MultiEd25519Signature(MultiEd25519Signature),
    MultiAgentSignature(MultiAgentSignature),
    FeePayerSignature(FeePayerSignature),
    SingleSender(AccountSignature),
    NoAccountSignature(NoAccountSignature),
}

impl VerifyInput for TransactionSignature {
    fn verify(&self) -> anyhow::Result<()> {
        match self {
            TransactionSignature::Ed25519Signature(inner) => inner.verify(),
            TransactionSignature::MultiEd25519Signature(inner) => inner.verify(),
            TransactionSignature::MultiAgentSignature(inner) => inner.verify(),
            TransactionSignature::FeePayerSignature(inner) => inner.verify(),
            TransactionSignature::SingleSender(inner) => inner.verify(),
            TransactionSignature::NoAccountSignature(inner) => inner.verify(),
        }
    }
}

impl TryFrom<&TransactionSignature> for TransactionAuthenticator {
    type Error = anyhow::Error;

    fn try_from(ts: &TransactionSignature) -> anyhow::Result<Self> {
        Ok(match ts {
            TransactionSignature::Ed25519Signature(sig) => sig.try_into()?,
            TransactionSignature::MultiEd25519Signature(sig) => sig.try_into()?,
            TransactionSignature::MultiAgentSignature(sig) => sig.try_into()?,
            TransactionSignature::FeePayerSignature(sig) => sig.try_into()?,
            TransactionSignature::SingleSender(sig) => {
                TransactionAuthenticator::single_sender(sig.try_into()?)
            },
            TransactionSignature::NoAccountSignature(sig) => sig.try_into()?,
        })
    }
}

/// 单个 Ed25519 signature。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct Ed25519Signature {
    pub public_key: HexEncodedBytes,
    pub signature: HexEncodedBytes,
}

impl VerifyInput for Ed25519Signature {
    fn verify(&self) -> anyhow::Result<()> {
        let public_key_len = self.public_key.inner().len();
        let signature_len = self.signature.inner().len();
        if public_key_len != ED25519_PUBLIC_KEY_LENGTH {
            bail!(
                "Ed25519 signature's public key is an invalid number of bytes, should be {} bytes but found {}",
                ED25519_PUBLIC_KEY_LENGTH, public_key_len
            )
        } else if signature_len != ED25519_SIGNATURE_LENGTH {
            bail!(
                "Ed25519 signature length is an invalid number of bytes, should be {} bytes but found {}",
                ED25519_SIGNATURE_LENGTH, signature_len
            )
        } else {
            // TODO: 检查 public key 和 signature 是否匹配 / 可正确解析？
            Ok(())
        }
    }
}

impl TryFrom<&Ed25519Signature> for TransactionAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &Ed25519Signature) -> Result<Self, Self::Error> {
        Ok(TransactionAuthenticator::ed25519(
            value
                .public_key
                .inner()
                .try_into()
                .context("Failed to parse given public_key bytes as a Ed25519PublicKey")?,
            value
                .signature
                .inner()
                .try_into()
                .context("Failed to parse given signature as a Ed25519Signature")?,
        ))
    }
}

impl TryFrom<&Ed25519Signature> for AccountAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &Ed25519Signature) -> Result<Self, Self::Error> {
        Ok(AccountAuthenticator::ed25519(
            value
                .public_key
                .inner()
                .try_into()
                .context("Failed to parse given public_key bytes as a Ed25519PublicKey")?,
            value
                .signature
                .inner()
                .try_into()
                .context("Failed to parse given signature as a Ed25519Signature")?,
        ))
    }
}

/// Ed25519 multi-sig signature。
///
/// 允许交易使用 k-of-n 签名。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct MultiEd25519Signature {
    /// Ed25519 signature 使用的 public keys。
    pub public_keys: Vec<HexEncodedBytes>,
    /// 与 public keys 顺序一致的 signatures。
    pub signatures: Vec<HexEncodedBytes>,
    /// 交易成功所需的 signatures 数量。
    pub threshold: u8,
    pub bitmap: HexEncodedBytes,
}

impl VerifyInput for MultiEd25519Signature {
    fn verify(&self) -> anyhow::Result<()> {
        if self.public_keys.is_empty() {
            bail!("MultiEd25519 signature has no public keys")
        } else if self.signatures.is_empty() {
            bail!("MultiEd25519 signature has no signatures")
        } else if self.public_keys.len() > MAX_NUM_OF_KEYS {
            bail!(
                "MultiEd25519 signature has over the maximum number of public keys {}",
                MAX_NUM_OF_KEYS
            )
        } else if self.signatures.len() > MAX_NUM_OF_SIGS {
            bail!(
                "MultiEd25519 signature has over the maximum number of signatures {}",
                MAX_NUM_OF_SIGS
            )
        } else if self.public_keys.len() != self.signatures.len() {
            bail!(
                "MultiEd25519 signature does not have the same number of signatures as public keys"
            )
        } else if self.signatures.len() < self.threshold as usize {
            bail!("MultiEd25519 signature does not have enough signatures to pass the threshold")
        } else if self.threshold == 0 {
            bail!("MultiEd25519 signature threshold must be greater than 0")
        }
        for signature in self.signatures.iter() {
            if signature.inner().len() != ED25519_SIGNATURE_LENGTH {
                bail!("MultiEd25519 signature has a signature with the wrong signature length")
            }
        }
        for public_key in self.public_keys.iter() {
            if public_key.inner().len() != ED25519_PUBLIC_KEY_LENGTH {
                bail!("MultiEd25519 signature has a public key with the wrong public key length")
            }
        }

        if self.bitmap.inner().len() != BITMAP_NUM_OF_BYTES {
            bail!(
                "MultiEd25519 signature has an invalid number of bitmap bytes {} expected {}",
                self.bitmap.inner().len(),
                BITMAP_NUM_OF_BYTES
            );
        }

        Ok(())
    }
}

impl TryFrom<&MultiEd25519Signature> for TransactionAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &MultiEd25519Signature) -> Result<Self, Self::Error> {
        let ed25519_public_keys = value
            .public_keys
            .iter()
            .map(|s| Ok(s.inner().try_into()?))
            .collect::<anyhow::Result<_>>()?;
        let ed25519_signatures = value
            .signatures
            .iter()
            .map(|s| Ok(s.inner().try_into()?))
            .collect::<anyhow::Result<_>>()?;

        Ok(TransactionAuthenticator::multi_ed25519(
            MultiEd25519PublicKey::new(ed25519_public_keys, value.threshold)?,
            aptos_crypto::multi_ed25519::MultiEd25519Signature::new_with_signatures_and_bitmap(
                ed25519_signatures,
                value.bitmap.inner().try_into()?,
            ),
        ))
    }
}

impl TryFrom<&MultiEd25519Signature> for AccountAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &MultiEd25519Signature) -> Result<Self, Self::Error> {
        let ed25519_public_keys = value
            .public_keys
            .iter()
            .map(|s| Ok(s.inner().try_into()?))
            .collect::<anyhow::Result<_>>()?;
        let ed25519_signatures = value
            .signatures
            .iter()
            .map(|s| Ok(s.inner().try_into()?))
            .collect::<anyhow::Result<_>>()?;

        Ok(AccountAuthenticator::multi_ed25519(
            MultiEd25519PublicKey::new(ed25519_public_keys, value.threshold)?,
            aptos_crypto::multi_ed25519::MultiEd25519Signature::new_with_signatures_and_bitmap(
                ed25519_signatures,
                value.bitmap.inner().try_into()?,
            ),
        ))
    }
}

/// 单个 Secp256k1Ecdsa signature。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct Secp256k1EcdsaSignature {
    pub public_key: HexEncodedBytes,
    pub signature: HexEncodedBytes,
}

impl VerifyInput for Secp256k1EcdsaSignature {
    fn verify(&self) -> anyhow::Result<()> {
        let public_key_len = self.public_key.inner().len();
        let signature_len = self.signature.inner().len();
        if public_key_len != secp256k1_ecdsa::PUBLIC_KEY_LENGTH {
            bail!(
                "Secp256k1Ecdsa signature's public key is an invalid number of bytes, should be {} bytes but found {}",
                secp256k1_ecdsa::PUBLIC_KEY_LENGTH, public_key_len
            )
        } else if signature_len != secp256k1_ecdsa::SIGNATURE_LENGTH {
            bail!(
                "Secp256k1Ecdsa signature length is an invalid number of bytes, should be {} bytes but found {}",
                secp256k1_ecdsa::SIGNATURE_LENGTH, signature_len
            )
        } else {
            // TODO: 检查 public key 和 signature 是否匹配 / 可正确解析？
            Ok(())
        }
    }
}

/// 单个 SlhDsa_Sha2_128s signature。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
#[allow(non_camel_case_types)]
pub struct SlhDsa_Sha2_128sSignature {
    pub public_key: HexEncodedBytes,
    pub signature: HexEncodedBytes,
}

impl VerifyInput for SlhDsa_Sha2_128sSignature {
    fn verify(&self) -> anyhow::Result<()> {
        let public_key_len = self.public_key.inner().len();
        let signature_len = self.signature.inner().len();
        if public_key_len != slh_dsa_sha2_128s::PUBLIC_KEY_LENGTH {
            bail!(
                "SlhDsa_Sha2_128s signature's public key is an invalid number of bytes, should be {} bytes but found {}",
                slh_dsa_sha2_128s::PUBLIC_KEY_LENGTH, public_key_len
            )
        } else if signature_len != slh_dsa_sha2_128s::SIGNATURE_LENGTH {
            bail!(
                "SlhDsa_Sha2_128s signature length is an invalid number of bytes, should be {} bytes but found {}",
                slh_dsa_sha2_128s::SIGNATURE_LENGTH, signature_len
            )
        } else {
            // TODO: 检查 public key 和 signature 是否匹配 / 可正确解析？
            Ok(())
        }
    }
}

/// 单个 WebAuthn signature。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct WebAuthnSignature {
    pub public_key: HexEncodedBytes,
    pub signature: HexEncodedBytes,
}

impl VerifyInput for WebAuthnSignature {
    fn verify(&self) -> anyhow::Result<()> {
        let public_key_len = self.public_key.inner().len();
        let signature_len = self.signature.inner().len();

        // 当前只接受 Secp256r1Ecdsa。如果引入其它 signature schemes，需要修改这里以支持。
        if public_key_len != PUBLIC_KEY_LENGTH {
            bail!(
                "The public key provided is an invalid number of bytes, should be {} bytes but found {}. Note WebAuthn signatures only support Secp256r1Ecdsa at this time.",
                secp256r1_ecdsa::PUBLIC_KEY_LENGTH, public_key_len
            )
        } else if signature_len > MAX_WEBAUTHN_SIGNATURE_BYTES {
            bail!(
                "The WebAuthn signature length is greater than the maximum number of {} bytes: found {} bytes.",
                MAX_WEBAUTHN_SIGNATURE_BYTES, signature_len
            )
        } else {
            // TODO: 检查 public key 和 signature 是否匹配 / 可正确解析？
            Ok(())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct KeylessSignature {
    pub public_key: HexEncodedBytes,
    pub signature: HexEncodedBytes,
}

impl VerifyInput for KeylessSignature {
    fn verify(&self) -> anyhow::Result<()> {
        let public_key_len = self.public_key.inner().len();
        let signature_len = self.signature.inner().len();
        if public_key_len
            > std::cmp::max(
                keyless::KeylessPublicKey::MAX_LEN,
                keyless::FederatedKeylessPublicKey::MAX_LEN,
            )
        {
            bail!(
                "Keyless public key length is greater than the maximum number of {} bytes: found {} bytes",
                keyless::KeylessPublicKey::MAX_LEN, public_key_len
            )
        } else if signature_len > keyless::KeylessSignature::MAX_LEN {
            bail!(
                "Keyless signature length is greater than the maximum number of {} bytes: found {} bytes",
                keyless::KeylessSignature::MAX_LEN, signature_len
            )
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
#[allow(non_camel_case_types)]
pub enum Signature {
    Ed25519(Ed25519),
    Secp256k1Ecdsa(Secp256k1Ecdsa),
    WebAuthn(WebAuthn),
    Keyless(Keyless),
    SlhDsa_Sha2_128s(SlhDsa_Sha2_128s),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct Ed25519 {
    pub value: HexEncodedBytes,
}

impl Ed25519 {
    pub fn new(value: HexEncodedBytes) -> Self {
        Self { value }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct Secp256k1Ecdsa {
    pub value: HexEncodedBytes,
}

impl Secp256k1Ecdsa {
    pub fn new(value: HexEncodedBytes) -> Self {
        Self { value }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct Secp256r1Ecdsa {
    pub value: HexEncodedBytes,
}

impl Secp256r1Ecdsa {
    pub fn new(value: HexEncodedBytes) -> Self {
        Self { value }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
#[allow(non_camel_case_types)]
pub struct SlhDsa_Sha2_128s {
    pub value: HexEncodedBytes,
}

impl SlhDsa_Sha2_128s {
    pub fn new(value: HexEncodedBytes) -> Self {
        Self { value }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct WebAuthn {
    pub value: HexEncodedBytes,
}

impl WebAuthn {
    pub fn new(value: HexEncodedBytes) -> Self {
        Self { value }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct Keyless {
    pub value: HexEncodedBytes,
}

impl Keyless {
    pub fn new(value: HexEncodedBytes) -> Self {
        Self { value }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct FederatedKeyless {
    pub value: HexEncodedBytes,
}

impl FederatedKeyless {
    pub fn new(value: HexEncodedBytes) -> Self {
        Self { value }
    }
}

impl TryFrom<&Signature> for AnySignature {
    type Error = anyhow::Error;

    fn try_from(signature: &Signature) -> Result<Self, Self::Error> {
        Ok(match signature {
            Signature::Ed25519(s) => AnySignature::ed25519(s.value.inner().try_into()?),
            Signature::Secp256k1Ecdsa(s) => {
                AnySignature::secp256k1_ecdsa(s.value.inner().try_into()?)
            },
            Signature::SlhDsa_Sha2_128s(s) => {
                AnySignature::slh_dsa_sha2_128s(s.value.inner().try_into()?)
            },
            Signature::WebAuthn(s) => AnySignature::webauthn(s.value.inner().try_into()?),
            Signature::Keyless(s) => AnySignature::keyless(s.value.inner().try_into()?),
        })
    }
}

impl From<&AnySignature> for Signature {
    fn from(signature: &AnySignature) -> Self {
        match signature {
            AnySignature::Ed25519 { signature } => {
                Signature::Ed25519(Ed25519::new(signature.to_bytes().to_vec().into()))
            },
            AnySignature::Secp256k1Ecdsa { signature } => {
                Signature::Secp256k1Ecdsa(Secp256k1Ecdsa::new(signature.to_bytes().to_vec().into()))
            },
            AnySignature::SlhDsa_Sha2_128s { signature } => Signature::SlhDsa_Sha2_128s(
                SlhDsa_Sha2_128s::new(signature.to_bytes().to_vec().into()),
            ),
            AnySignature::WebAuthn { signature } => {
                Signature::WebAuthn(WebAuthn::new(signature.to_bytes().to_vec().into()))
            },
            AnySignature::Keyless { signature } => {
                Signature::Keyless(Keyless::new(signature.to_bytes().into()))
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
#[allow(non_camel_case_types)]
pub enum PublicKey {
    Ed25519(Ed25519),
    Secp256k1Ecdsa(Secp256k1Ecdsa),
    Secp256r1Ecdsa(Secp256r1Ecdsa),
    Keyless(Keyless),
    FederatedKeyless(FederatedKeyless),
    SlhDsa_Sha2_128s(SlhDsa_Sha2_128s),
}

impl TryFrom<&PublicKey> for AnyPublicKey {
    type Error = anyhow::Error;

    fn try_from(public_key: &PublicKey) -> Result<Self, Self::Error> {
        Ok(match public_key {
            PublicKey::Ed25519(p) => AnyPublicKey::ed25519(p.value.inner().try_into()?),
            PublicKey::Secp256k1Ecdsa(p) => {
                AnyPublicKey::secp256k1_ecdsa(p.value.inner().try_into()?)
            },
            PublicKey::Secp256r1Ecdsa(p) => {
                AnyPublicKey::secp256r1_ecdsa(p.value.inner().try_into()?)
            },
            PublicKey::SlhDsa_Sha2_128s(p) => {
                AnyPublicKey::slh_dsa_sha2_128s(p.value.inner().try_into()?)
            },
            PublicKey::Keyless(p) => AnyPublicKey::keyless(p.value.inner().try_into()?),
            PublicKey::FederatedKeyless(p) => {
                AnyPublicKey::federated_keyless(p.value.inner().try_into()?)
            },
        })
    }
}

impl From<&AnyPublicKey> for PublicKey {
    fn from(key: &AnyPublicKey) -> Self {
        match key {
            AnyPublicKey::Ed25519 { public_key } => {
                PublicKey::Ed25519(Ed25519::new(public_key.to_bytes().to_vec().into()))
            },
            AnyPublicKey::Secp256k1Ecdsa { public_key } => PublicKey::Secp256k1Ecdsa(
                Secp256k1Ecdsa::new(public_key.to_bytes().to_vec().into()),
            ),
            AnyPublicKey::Secp256r1Ecdsa { public_key } => PublicKey::Secp256r1Ecdsa(
                Secp256r1Ecdsa::new(public_key.to_bytes().to_vec().into()),
            ),
            AnyPublicKey::SlhDsa_Sha2_128s { public_key } => PublicKey::SlhDsa_Sha2_128s(
                SlhDsa_Sha2_128s::new(public_key.to_bytes().to_vec().into()),
            ),
            AnyPublicKey::Keyless { public_key } => {
                PublicKey::Keyless(Keyless::new(public_key.to_bytes().into()))
            },
            AnyPublicKey::FederatedKeyless { public_key } => {
                PublicKey::FederatedKeyless(FederatedKeyless::new(public_key.to_bytes().into()))
            },
        }
    }
}

/// single key signature。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct SingleKeySignature {
    pub public_key: PublicKey,
    pub signature: Signature,
}

impl VerifyInput for SingleKeySignature {
    fn verify(&self) -> anyhow::Result<()> {
        match (&self.public_key, &self.signature) {
            (PublicKey::Ed25519(p), Signature::Ed25519(s)) => Ed25519Signature {
                public_key: p.value.clone(),
                signature: s.value.clone(),
            }
            .verify(),
            (PublicKey::Secp256k1Ecdsa(p), Signature::Secp256k1Ecdsa(s)) => {
                Secp256k1EcdsaSignature {
                    public_key: p.value.clone(),
                    signature: s.value.clone(),
                }
                .verify()
            },
            (PublicKey::SlhDsa_Sha2_128s(p), Signature::SlhDsa_Sha2_128s(s)) => {
                SlhDsa_Sha2_128sSignature {
                    public_key: p.value.clone(),
                    signature: s.value.clone(),
                }
                .verify()
            },
            (PublicKey::Secp256r1Ecdsa(p), Signature::WebAuthn(s)) => WebAuthnSignature {
                public_key: p.value.clone(),
                signature: s.value.clone(),
            }
            .verify(),
            (PublicKey::Keyless(p), Signature::Keyless(s)) => KeylessSignature {
                public_key: p.value.clone(),
                signature: s.value.clone(),
            }
            .verify(),
            (PublicKey::FederatedKeyless(p), Signature::Keyless(s)) => KeylessSignature {
                public_key: p.value.clone(),
                signature: s.value.clone(),
            }
            .verify(),
            _ => bail!("Invalid public key, signature match."),
        }
    }
}

impl TryFrom<&SingleKeySignature> for TransactionAuthenticator {
    type Error = anyhow::Error;

    fn try_from(signature: &SingleKeySignature) -> Result<Self, Self::Error> {
        let account_auth = signature.try_into()?;
        Ok(TransactionAuthenticator::single_sender(account_auth))
    }
}

impl TryFrom<&SingleKeySignature> for AccountAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &SingleKeySignature) -> Result<Self, Self::Error> {
        let key =
            match value.public_key {
                PublicKey::Ed25519(ref p) => {
                    let key =
                        p.value.inner().try_into().context(
                            "Failed to parse given public_key bytes as Ed25519PublicKey",
                        )?;
                    AnyPublicKey::ed25519(key)
                },
                PublicKey::Secp256k1Ecdsa(ref p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as Secp256k1EcdsaPublicKey",
                    )?;
                    AnyPublicKey::secp256k1_ecdsa(key)
                },
                PublicKey::Secp256r1Ecdsa(ref p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as Secp256r1EcdsaPublicKey",
                    )?;
                    AnyPublicKey::secp256r1_ecdsa(key)
                },
                PublicKey::SlhDsa_Sha2_128s(ref p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as SlhDsa_Sha2_128sPublicKey",
                    )?;
                    AnyPublicKey::slh_dsa_sha2_128s(key)
                },
                PublicKey::Keyless(ref p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as AnyPublicKey::Keyless",
                    )?;
                    AnyPublicKey::keyless(key)
                },
                PublicKey::FederatedKeyless(ref p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as AnyPublicKey::FederatedKeyless",
                    )?;
                    AnyPublicKey::keyless(key)
                },
            };

        let signature = match value.signature {
            Signature::Ed25519(ref s) => {
                let signature = s
                    .value
                    .inner()
                    .try_into()
                    .context("Failed to parse given signature bytes as Ed25519Signature")?;
                AnySignature::ed25519(signature)
            },
            Signature::Secp256k1Ecdsa(ref s) => {
                let signature =
                    s.value.inner().try_into().context(
                        "Failed to parse given signature bytes as Secp256k1EcdsaSignature",
                    )?;
                AnySignature::secp256k1_ecdsa(signature)
            },
            Signature::SlhDsa_Sha2_128s(ref s) => {
                let signature = s.value.inner().try_into().context(
                    "Failed to parse given signature bytes as SlhDsa_Sha2_128sSignature",
                )?;
                AnySignature::slh_dsa_sha2_128s(signature)
            },
            Signature::WebAuthn(ref s) => {
                let signature = s
                    .value
                    .inner()
                    .try_into()
                    .context( "Failed to parse given signature bytes as PartialAuthenticatorAssertionResponse")?;
                AnySignature::webauthn(signature)
            },
            Signature::Keyless(ref s) => {
                let signature =
                    s.value.inner().try_into().context(
                        "Failed to parse given signature bytes as AnySignature::Keyless",
                    )?;
                AnySignature::keyless(signature)
            },
        };

        let auth = SingleKeyAuthenticator::new(key, signature);
        Ok(AccountAuthenticator::single_key(auth))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct IndexedSignature {
    pub index: u8,
    pub signature: Signature,
}

/// multi key signature。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct MultiKeySignature {
    pub public_keys: Vec<PublicKey>,
    pub signatures: Vec<IndexedSignature>,
    pub signatures_required: u8,
}

impl VerifyInput for MultiKeySignature {
    fn verify(&self) -> anyhow::Result<()> {
        if self.public_keys.is_empty() {
            bail!("MultiKey signature has no public keys")
        } else if self.signatures.is_empty() {
            bail!("MultiKey signature has no signatures")
        } else if self.public_keys.len() > MAX_NUM_OF_KEYS {
            bail!(
                "MultiKey signature has over the maximum number of public keys {}",
                MAX_NUM_OF_KEYS
            )
        } else if self.signatures.len() > MAX_NUM_OF_SIGS {
            bail!(
                "MultiKey signature has over the maximum number of signatures {}",
                MAX_NUM_OF_SIGS
            )
        } else if self.signatures.len() != self.signatures_required as usize {
            bail!("MultiKey signature does not the number of signatures required")
        } else if self.signatures_required == 0 {
            bail!("MultiKey signature threshold must be greater than 0")
        } else if self.signatures_required > MAX_NUM_OF_SIGS as u8 {
            bail!("MultiKey signature threshold is greater than the maximum number of signatures")
        }
        let _: AccountAuthenticator = self.try_into()?;
        Ok(())
    }
}

impl TryFrom<&MultiKeySignature> for TransactionAuthenticator {
    type Error = anyhow::Error;

    fn try_from(signature: &MultiKeySignature) -> Result<Self, Self::Error> {
        let account_auth = signature.try_into()?;
        Ok(TransactionAuthenticator::single_sender(account_auth))
    }
}

impl TryFrom<&MultiKeySignature> for AccountAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &MultiKeySignature) -> Result<Self, Self::Error> {
        let mut public_keys = vec![];
        for public_key in value.public_keys.iter() {
            let key = match public_key {
                PublicKey::Ed25519(p) => {
                    let key =
                        p.value.inner().try_into().context(
                            "Failed to parse given public_key bytes as Ed25519PublicKey",
                        )?;
                    AnyPublicKey::ed25519(key)
                },
                PublicKey::Secp256k1Ecdsa(p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as Secp256k1EcdsaPublicKey",
                    )?;
                    AnyPublicKey::secp256k1_ecdsa(key)
                },
                PublicKey::Secp256r1Ecdsa(p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as Secp256r1EcdsaPublicKey",
                    )?;
                    AnyPublicKey::secp256r1_ecdsa(key)
                },
                PublicKey::SlhDsa_Sha2_128s(p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as SlhDsa_Sha2_128sPublicKey",
                    )?;
                    AnyPublicKey::slh_dsa_sha2_128s(key)
                },
                PublicKey::Keyless(p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as AnyPublicKey::Keyless",
                    )?;
                    AnyPublicKey::keyless(key)
                },
                PublicKey::FederatedKeyless(p) => {
                    let key = p.value.inner().try_into().context(
                        "Failed to parse given public_key bytes as AnyPublicKey::FederatedKeyless",
                    )?;
                    AnyPublicKey::federated_keyless(key)
                },
            };
            public_keys.push(key);
        }

        let mut signatures = vec![];
        for indexed_signature in value.signatures.iter() {
            let signature =
                match &indexed_signature.signature {
                    Signature::Ed25519(s) => {
                        let signature = s.value.inner().try_into().context(
                            "Failed to parse given public_key bytes as Ed25519Signature",
                        )?;
                        AnySignature::ed25519(signature)
                    },
                    Signature::Secp256k1Ecdsa(s) => {
                        let signature = s.value.inner().try_into().context(
                            "Failed to parse given signature as Secp256k1EcdsaSignature",
                        )?;
                        AnySignature::secp256k1_ecdsa(signature)
                    },
                    Signature::SlhDsa_Sha2_128s(s) => {
                        let signature = s.value.inner().try_into().context(
                            "Failed to parse given signature as SlhDsa_Sha2_128sSignature",
                        )?;
                        AnySignature::slh_dsa_sha2_128s(signature)
                    },
                    Signature::WebAuthn(s) => {
                        let paar = s.value.inner().try_into().context(
                        "Failed to parse given signature as PartialAuthenticatorAssertionResponse",
                    )?;
                        AnySignature::webauthn(paar)
                    },
                    Signature::Keyless(s) => {
                        let signature =
                            s.value.inner().try_into().context(
                                "Failed to parse given signature as AnySignature::Keyless",
                            )?;
                        AnySignature::keyless(signature)
                    },
                };
            signatures.push((indexed_signature.index, signature));
        }

        let multi_key = MultiKey::new(public_keys, value.signatures_required)?;
        let auth = MultiKeyAuthenticator::new(multi_key, signatures)?;
        Ok(AccountAuthenticator::multi_key(auth))
    }
}

/// 表示没有 account signature 的占位类型。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct NoAccountSignature;

impl VerifyInput for NoAccountSignature {
    fn verify(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct AbstractSignature {
    pub function_info: String,
    pub auth_data: HexEncodedBytes,
}

impl VerifyInput for AbstractSignature {
    fn verify(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

impl TryFrom<&NoAccountSignature> for TransactionAuthenticator {
    type Error = anyhow::Error;

    fn try_from(signature: &NoAccountSignature) -> Result<Self, Self::Error> {
        let account_auth = signature.try_into()?;
        Ok(TransactionAuthenticator::single_sender(account_auth))
    }
}

impl TryFrom<&NoAccountSignature> for AccountAuthenticator {
    type Error = anyhow::Error;

    fn try_from(_value: &NoAccountSignature) -> Result<Self, Self::Error> {
        Ok(AccountAuthenticator::NoAccountAuthenticator)
    }
}

impl TryFrom<&AbstractSignature> for AccountAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &AbstractSignature) -> Result<Self, Self::Error> {
        Ok(AccountAuthenticator::Abstract {
            authenticator: AbstractAuthenticator::new(
                FunctionInfo::from_str(&value.function_info)?,
                bcs::from_bytes(value.auth_data.inner())?,
            ),
        })
    }
}

/// account signature scheme 的 API 枚举。
///
/// account signature scheme 支持多种账户签名形态：
///
///   1. 单个 Ed25519 key account，一个 private key。
///   2. k-of-n multi-Ed25519 key account，多个 private keys，交易必须由 k-of-n 签名。
///   3. 单个 Secp256k1Ecdsa key account，一个 private key。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "type", rename_all = "snake_case")]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum AccountSignature {
    Ed25519Signature(Ed25519Signature),
    MultiEd25519Signature(MultiEd25519Signature),
    SingleKeySignature(SingleKeySignature),
    MultiKeySignature(MultiKeySignature),
    NoAccountSignature(NoAccountSignature),
    AbstractSignature(AbstractSignature),
}

impl VerifyInput for AccountSignature {
    fn verify(&self) -> anyhow::Result<()> {
        match self {
            AccountSignature::Ed25519Signature(inner) => inner.verify(),
            AccountSignature::MultiEd25519Signature(inner) => inner.verify(),
            AccountSignature::SingleKeySignature(inner) => inner.verify(),
            AccountSignature::MultiKeySignature(inner) => inner.verify(),
            AccountSignature::NoAccountSignature(inner) => inner.verify(),
            AccountSignature::AbstractSignature(inner) => inner.verify(),
        }
    }
}

impl TryFrom<&AccountSignature> for AccountAuthenticator {
    type Error = anyhow::Error;

    fn try_from(sig: &AccountSignature) -> anyhow::Result<Self> {
        Ok(match sig {
            AccountSignature::Ed25519Signature(s) => s.try_into()?,
            AccountSignature::MultiEd25519Signature(s) => s.try_into()?,
            AccountSignature::SingleKeySignature(s) => s.try_into()?,
            AccountSignature::MultiKeySignature(s) => s.try_into()?,
            AccountSignature::NoAccountSignature(s) => s.try_into()?,
            AccountSignature::AbstractSignature(s) => s.try_into()?,
        })
    }
}

/// multi agent transaction 使用的 multi agent signature。
///
/// 用于跨多个账户参与的交易。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct MultiAgentSignature {
    pub sender: AccountSignature,
    /// 其它参与方的地址。
    pub secondary_signer_addresses: Vec<Address>,
    /// 与 secondary addresses 顺序一致的关联 signatures。
    pub secondary_signers: Vec<AccountSignature>,
}

impl VerifyInput for MultiAgentSignature {
    fn verify(&self) -> anyhow::Result<()> {
        self.sender.verify()?;

        if self.secondary_signer_addresses.is_empty() {
            bail!("MultiAgent signature has no secondary signer addresses")
        } else if self.secondary_signers.is_empty() {
            bail!("MultiAgent signature has no secondary signatures")
        } else if self.secondary_signers.len() != self.secondary_signer_addresses.len() {
            bail!("MultiAgent signatures don't match addresses length")
        }

        for signer in self.secondary_signers.iter() {
            signer.verify()?;
        }
        Ok(())
    }
}

impl TryFrom<&MultiAgentSignature> for TransactionAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &MultiAgentSignature) -> Result<Self, Self::Error> {
        Ok(TransactionAuthenticator::multi_agent(
            (&value.sender).try_into()?,
            value
                .secondary_signer_addresses
                .iter()
                .map(|a| a.into())
                .collect(),
            value
                .secondary_signers
                .iter()
                .map(|s| s.try_into())
                .collect::<anyhow::Result<_>>()?,
        ))
    }
}

impl From<(&Ed25519PublicKey, &ed25519::Ed25519Signature)> for Ed25519Signature {
    fn from((pk, sig): (&Ed25519PublicKey, &ed25519::Ed25519Signature)) -> Self {
        Self {
            public_key: pk.to_bytes().to_vec().into(),
            signature: sig.to_bytes().to_vec().into(),
        }
    }
}

impl
    From<(
        &MultiEd25519PublicKey,
        &multi_ed25519::MultiEd25519Signature,
    )> for MultiEd25519Signature
{
    fn from(
        (pk, sig): (
            &MultiEd25519PublicKey,
            &multi_ed25519::MultiEd25519Signature,
        ),
    ) -> Self {
        Self {
            public_keys: pk
                .public_keys()
                .iter()
                .map(|k| k.to_bytes().to_vec().into())
                .collect(),
            signatures: sig
                .signatures()
                .iter()
                .map(|s| s.to_bytes().to_vec().into())
                .collect(),
            threshold: *pk.threshold(),
            bitmap: sig.bitmap().to_vec().into(),
        }
    }
}

impl From<(&secp256k1_ecdsa::PublicKey, &secp256k1_ecdsa::Signature)> for Secp256k1EcdsaSignature {
    fn from((pk, sig): (&secp256k1_ecdsa::PublicKey, &secp256k1_ecdsa::Signature)) -> Self {
        Self {
            public_key: pk.to_bytes().to_vec().into(),
            signature: sig.to_bytes().to_vec().into(),
        }
    }
}

impl From<(&slh_dsa_sha2_128s::PublicKey, &slh_dsa_sha2_128s::Signature)>
    for SlhDsa_Sha2_128sSignature
{
    fn from((pk, sig): (&slh_dsa_sha2_128s::PublicKey, &slh_dsa_sha2_128s::Signature)) -> Self {
        Self {
            public_key: pk.to_bytes().to_vec().into(),
            signature: sig.to_bytes().to_vec().into(),
        }
    }
}

impl
    From<(
        &secp256r1_ecdsa::PublicKey,
        &PartialAuthenticatorAssertionResponse,
    )> for Secp256k1EcdsaSignature
{
    fn from(
        (pk, sig): (
            &secp256r1_ecdsa::PublicKey,
            &PartialAuthenticatorAssertionResponse,
        ),
    ) -> Self {
        Self {
            public_key: pk.to_bytes().to_vec().into(),
            signature: sig.to_bytes().to_vec().into(),
        }
    }
}

impl From<&AccountAuthenticator> for AccountSignature {
    fn from(auth: &AccountAuthenticator) -> Self {
        use AccountAuthenticator::*;
        match auth {
            Ed25519 {
                public_key,
                signature,
            } => Self::Ed25519Signature((public_key, signature).into()),
            MultiEd25519 {
                public_key,
                signature,
            } => Self::MultiEd25519Signature((public_key, signature).into()),
            SingleKey { authenticator } => Self::SingleKeySignature(SingleKeySignature {
                public_key: authenticator.public_key().into(),
                signature: authenticator.signature().into(),
            }),
            MultiKey { authenticator } => {
                let public_keys = authenticator.public_keys();
                let signatures = authenticator.signatures();

                Self::MultiKeySignature(MultiKeySignature {
                    public_keys: public_keys
                        .public_keys()
                        .iter()
                        .map(|pk| pk.into())
                        .collect(),
                    signatures: signatures
                        .into_iter()
                        .map(|(index, signature)| IndexedSignature {
                            index,
                            signature: signature.into(),
                        })
                        .collect(),
                    signatures_required: public_keys.signatures_required(),
                })
            },
            NoAccountAuthenticator => AccountSignature::NoAccountSignature(NoAccountSignature),
            Abstract { authenticator } => Self::AbstractSignature(AbstractSignature {
                function_info: authenticator.function_info().to_string(),
                auth_data: to_bytes(authenticator.auth_data())
                    .expect("bcs serialization cannot fail")
                    .into(),
            }),
        }
    }
}

impl
    From<(
        &AccountAuthenticator,
        &Vec<AccountAddress>,
        &Vec<AccountAuthenticator>,
    )> for MultiAgentSignature
{
    fn from(
        (sender, addresses, signers): (
            &AccountAuthenticator,
            &Vec<AccountAddress>,
            &Vec<AccountAuthenticator>,
        ),
    ) -> Self {
        Self {
            sender: sender.into(),
            secondary_signer_addresses: addresses.iter().map(|address| (*address).into()).collect(),
            secondary_signers: signers.iter().map(|s| s.into()).collect(),
        }
    }
}

/// fee payer transaction 使用的 fee payer signature。
///
/// 用于跨多个账户参与且包含 fee payer 的交易。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct FeePayerSignature {
    pub sender: AccountSignature,
    /// 其它参与方的地址。
    pub secondary_signer_addresses: Vec<Address>,
    /// 与 secondary addresses 顺序一致的关联 signatures。
    pub secondary_signers: Vec<AccountSignature>,
    /// 支付方地址。
    pub fee_payer_address: Address,
    /// fee payer 的 signature。
    pub fee_payer_signer: AccountSignature,
}

impl VerifyInput for FeePayerSignature {
    fn verify(&self) -> anyhow::Result<()> {
        self.sender.verify()?;

        for signer in self.secondary_signers.iter() {
            signer.verify()?;
        }
        self.fee_payer_signer.verify()?;
        Ok(())
    }
}

impl TryFrom<&FeePayerSignature> for TransactionAuthenticator {
    type Error = anyhow::Error;

    fn try_from(value: &FeePayerSignature) -> Result<Self, Self::Error> {
        Ok(TransactionAuthenticator::fee_payer(
            (&value.sender).try_into()?,
            value
                .secondary_signer_addresses
                .iter()
                .map(|a| a.into())
                .collect(),
            value
                .secondary_signers
                .iter()
                .map(|s| s.try_into())
                .collect::<anyhow::Result<_>>()?,
            value.fee_payer_address.into(),
            (&value.fee_payer_signer).try_into()?,
        ))
    }
}

impl
    From<(
        &AccountAuthenticator,
        &Vec<AccountAddress>,
        &Vec<AccountAuthenticator>,
        &AccountAddress,
        &AccountAuthenticator,
    )> for FeePayerSignature
{
    fn from(
        (sender, addresses, signers, fee_payer_address, fee_payer_signer): (
            &AccountAuthenticator,
            &Vec<AccountAddress>,
            &Vec<AccountAuthenticator>,
            &AccountAddress,
            &AccountAuthenticator,
        ),
    ) -> Self {
        Self {
            sender: sender.into(),
            secondary_signer_addresses: addresses.iter().map(|address| (*address).into()).collect(),
            secondary_signers: signers.iter().map(|s| s.into()).collect(),
            fee_payer_address: (*fee_payer_address).into(),
            fee_payer_signer: fee_payer_signer.into(),
        }
    }
}

impl From<TransactionAuthenticator> for TransactionSignature {
    fn from(auth: TransactionAuthenticator) -> Self {
        use TransactionAuthenticator::*;
        match &auth {
            Ed25519 {
                public_key,
                signature,
            } => Self::Ed25519Signature((public_key, signature).into()),
            MultiEd25519 {
                public_key,
                signature,
            } => Self::MultiEd25519Signature((public_key, signature).into()),
            MultiAgent {
                sender,
                secondary_signer_addresses,
                secondary_signers,
            } => Self::MultiAgentSignature(
                (sender, secondary_signer_addresses, secondary_signers).into(),
            ),
            FeePayer {
                sender,
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_address,
                fee_payer_signer,
            } => Self::FeePayerSignature(
                (
                    sender,
                    secondary_signer_addresses,
                    secondary_signers,
                    fee_payer_address,
                    fee_payer_signer,
                )
                    .into(),
            ),
            SingleSender { sender } => Self::SingleSender(sender.into()),
        }
    }
}

/// 交易标识符。
///
/// HTTP 请求输入中支持两类 transaction id：
/// 1. Transaction hash：hex-encoded string，例如 "0x374eda71dce727c6cd2dd4a4fd47bfb85c16be2e3e95ab0df4948f39e1af9981"
/// 2. Transaction version：u64 number string，因为 JSON 中 u64 编码为 string，例如 "122"
#[derive(Clone, Debug, Union)]
#[oai(one_of, discriminator_name = "type", rename_all = "snake_case")]
pub enum TransactionId {
    Hash(HashValue),
    Version(U64),
}

impl FromStr for TransactionId {
    type Err = anyhow::Error;

    fn from_str(hash_or_version: &str) -> Result<Self, anyhow::Error> {
        let id = match hash_or_version.parse::<u64>() {
            Ok(version) => TransactionId::Version(U64::from(version)),
            Err(_) => TransactionId::Hash(hash_or_version.parse()?),
        };
        Ok(id)
    }
}

impl fmt::Display for TransactionId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Hash(h) => write!(f, "hash({})", h),
            Self::Version(v) => write!(f, "version({})", v),
        }
    }
}

/// `EncodeSubmission` API 返回的 hex encoded BCS encoded transaction。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct TransactionSigningMessage {
    pub message: HexEncodedBytes,
}

impl TransactionSigningMessage {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            message: bytes.into(),
        }
    }
}

/// estimate gas API 的 BCS 输出结构。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct GasEstimationBcs {
    /// 当前 gas unit price 估算值。
    pub gas_estimate: u64,
}

/// estimate gas API 的 JSON 输出结构。
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct GasEstimation {
    /// deprioritized gas unit price 估算值。
    pub deprioritized_gas_estimate: Option<u64>,
    /// 当前 gas unit price 估算值。
    pub gas_estimate: u64,
    /// prioritized gas unit price 估算值。
    pub prioritized_gas_estimate: Option<u64>,
}

/// persisted auxiliary transaction information 的 API 表示。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct PersistedAuxiliaryInfo {
    /// 区块内可选 transaction index；None 表示没有可用 auxiliary info。
    pub transaction_index: Option<u32>,
}

impl From<aptos_types::transaction::PersistedAuxiliaryInfo> for PersistedAuxiliaryInfo {
    fn from(info: aptos_types::transaction::PersistedAuxiliaryInfo) -> Self {
        match info {
            aptos_types::transaction::PersistedAuxiliaryInfo::None => Self {
                transaction_index: None,
            },
            aptos_types::transaction::PersistedAuxiliaryInfo::V1 { transaction_index } => Self {
                transaction_index: Some(transaction_index),
            },
            aptos_types::transaction::PersistedAuxiliaryInfo::TimestampNotYetAssignedV1 {
                transaction_index,
            } => Self {
                transaction_index: Some(transaction_index),
            },
        }
    }
}
