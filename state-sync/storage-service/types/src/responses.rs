// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    requests::{
        DataRequest::{
            GetEpochEndingLedgerInfos, GetNewTransactionDataWithProof,
            GetNewTransactionOutputsWithProof, GetNewTransactionsOrOutputsWithProof,
            GetNewTransactionsWithProof, GetNumberOfStatesAtVersion, GetServerProtocolVersion,
            GetStateValuesWithProof, GetStorageServerSummary, GetTransactionDataWithProof,
            GetTransactionOutputsWithProof, GetTransactionsOrOutputsWithProof,
            GetTransactionsWithProof, SubscribeTransactionDataWithProof,
            SubscribeTransactionOutputsWithProof, SubscribeTransactionsOrOutputsWithProof,
            SubscribeTransactionsWithProof,
        },
        TransactionDataRequestType,
    },
    responses::Error::DegenerateRangeError,
    Epoch, StorageServiceRequest, COMPRESSION_SUFFIX_LABEL,
};
use aptos_compression::{client::CompressionClient, CompressedData};
use aptos_config::config::{
    AptosDataClientConfig, StorageServiceConfig, MAX_APPLICATION_MESSAGE_SIZE,
};
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{
    epoch_change::EpochChangeProof,
    ledger_info::LedgerInfoWithSignatures,
    state_store::state_value::StateValueChunkWithProof,
    transaction::{
        TransactionListWithProof, TransactionListWithProofV2, TransactionOutputListWithProof,
        TransactionOutputListWithProofV2, Version,
    },
};
use num_traits::{PrimInt, Zero};
#[cfg(test)]
use proptest::prelude::{any, Arbitrary, BoxedStrategy, Strategy};
use serde::{Deserialize, Serialize};
use std::{
    convert::TryFrom,
    fmt::{Display, Formatter},
};
use thiserror::Error;

// 文件内使用的常量。
pub const NUM_MICROSECONDS_IN_SECOND: u64 = 1_000_000;

#[derive(Clone, Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
pub enum Error {
    #[error("Data range cannot be degenerate!")]
    DegenerateRangeError,
    #[error("Unexpected error encountered: {0}")]
    UnexpectedErrorEncountered(String),
    #[error("Unexpected response error: {0}")]
    UnexpectedResponseError(String),
}

impl From<aptos_compression::Error> for Error {
    fn from(error: aptos_compression::Error) -> Self {
        Error::UnexpectedErrorEncountered(error.to_string())
    }
}

/// storage service 响应。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::large_enum_variant)]
pub enum StorageServiceResponse {
    CompressedResponse(String, CompressedData), // 保存标签和数据，供日志/指标使用。
    RawResponse(DataResponse),
}

impl StorageServiceResponse {
    /// 创建新响应，并在需要时执行压缩。
    pub fn new(data_response: DataResponse, perform_compression: bool) -> Result<Self, Error> {
        if perform_compression {
            // 序列化并压缩原始数据。
            let raw_data = bcs::to_bytes(&data_response)
                .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
            let compressed_data = aptos_compression::compress(
                raw_data,
                CompressionClient::StateSync,
                MAX_APPLICATION_MESSAGE_SIZE,
            )?;

            // 使用带压缩后缀的标签创建压缩响应。
            let label = data_response.get_label().to_string() + COMPRESSION_SUFFIX_LABEL;
            Ok(StorageServiceResponse::CompressedResponse(
                label,
                compressed_data,
            ))
        } else {
            Ok(StorageServiceResponse::RawResponse(data_response))
        }
    }

    /// 无论内部格式是否压缩，都返回解包后的 data response。
    pub fn get_data_response(&self) -> Result<DataResponse, Error> {
        match self {
            StorageServiceResponse::CompressedResponse(_, compressed_data) => {
                let raw_data = aptos_compression::decompress(
                    compressed_data,
                    CompressionClient::StateSync,
                    MAX_APPLICATION_MESSAGE_SIZE,
                )?;
                let data_response = bcs::from_bytes::<DataResponse>(&raw_data)
                    .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
                Ok(data_response)
            },
            StorageServiceResponse::RawResponse(data_response) => Ok(data_response.clone()),
        }
    }

    /// 返回响应的摘要标签。
    pub fn get_label(&self) -> String {
        match self {
            StorageServiceResponse::CompressedResponse(label, _) => label.clone(),
            StorageServiceResponse::RawResponse(data_response) => {
                data_response.get_label().to_string()
            },
        }
    }

    /// 返回 data response 是否已压缩。
    pub fn is_compressed(&self) -> bool {
        matches!(self, Self::CompressedResponse(_, _))
    }
}

/// 保存可选 transaction data 的辅助类型。
pub type TransactionOrOutputListWithProof = (
    Option<TransactionListWithProof>,
    Option<TransactionOutputListWithProof>,
);

/// 保存可选 transaction data v2 的辅助类型。
pub type TransactionOrOutputListWithProofV2 = (
    Option<TransactionListWithProofV2>,
    Option<TransactionOutputListWithProofV2>,
);

/// 单个数据响应。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::large_enum_variant)]
pub enum DataResponse {
    EpochEndingLedgerInfos(EpochChangeProof),
    NewTransactionOutputsWithProof((TransactionOutputListWithProof, LedgerInfoWithSignatures)),
    NewTransactionsWithProof((TransactionListWithProof, LedgerInfoWithSignatures)),
    NumberOfStatesAtVersion(u64),
    ServerProtocolVersion(ServerProtocolVersion),
    StateValueChunkWithProof(StateValueChunkWithProof),
    StorageServerSummary(StorageServerSummary),
    TransactionOutputsWithProof(TransactionOutputListWithProof),
    TransactionsWithProof(TransactionListWithProof),
    NewTransactionsOrOutputsWithProof((TransactionOrOutputListWithProof, LedgerInfoWithSignatures)),
    TransactionsOrOutputsWithProof(TransactionOrOutputListWithProof),

    // 以下响应用于 transaction data v2，即带 auxiliary information 的交易数据。
    // TODO: 后续逐步废弃旧 response 类型。
    TransactionDataWithProof(TransactionDataWithProofResponse),
    NewTransactionDataWithProof(NewTransactionDataWithProofResponse),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransactionDataWithProofResponse {
    pub transaction_data_response_type: TransactionDataResponseType,
    pub transaction_list_with_proof: Option<TransactionListWithProofV2>,
    pub transaction_output_list_with_proof: Option<TransactionOutputListWithProofV2>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NewTransactionDataWithProofResponse {
    pub transaction_data_response_type: TransactionDataResponseType,
    pub transaction_list_with_proof: Option<TransactionListWithProofV2>,
    pub transaction_output_list_with_proof: Option<TransactionOutputListWithProofV2>,
    pub ledger_info_with_signatures: LedgerInfoWithSignatures,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum TransactionDataResponseType {
    TransactionData,
    TransactionOutputData,
}

impl DataResponse {
    /// 返回响应的指标/日志摘要标签。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::EpochEndingLedgerInfos(_) => Self::get_epoch_ending_ledger_info_label(),
            Self::NewTransactionOutputsWithProof(_) => {
                Self::get_new_transaction_outputs_with_proof_label()
            },
            Self::NewTransactionsWithProof(_) => Self::get_new_transactions_with_proof_label(),
            Self::NumberOfStatesAtVersion(_) => Self::get_number_of_states_at_version_label(),
            Self::ServerProtocolVersion(_) => Self::get_server_protocol_version_label(),
            Self::StateValueChunkWithProof(_) => Self::get_state_value_chunk_with_proof_label(),
            Self::StorageServerSummary(_) => Self::get_storage_server_summary_label(),
            Self::TransactionOutputsWithProof(_) => {
                Self::get_transaction_outputs_with_proof_label()
            },
            Self::TransactionsWithProof(_) => Self::get_transactions_with_proof_label(),
            Self::NewTransactionsOrOutputsWithProof(_) => {
                Self::get_new_transactions_or_outputs_with_proof_label()
            },
            Self::TransactionsOrOutputsWithProof(_) => {
                Self::get_transactions_or_outputs_with_proof_label()
            },

            // transaction data v2 响应包含 auxiliary data。
            Self::TransactionDataWithProof(response) => {
                match response.transaction_data_response_type {
                    TransactionDataResponseType::TransactionData => {
                        Self::get_transactions_with_proof_v2_label()
                    },
                    TransactionDataResponseType::TransactionOutputData => {
                        Self::get_transaction_outputs_with_proof_v2_label()
                    },
                }
            },
            Self::NewTransactionDataWithProof(response) => {
                match response.transaction_data_response_type {
                    TransactionDataResponseType::TransactionData => {
                        Self::new_transactions_with_proof_v2_label()
                    },
                    TransactionDataResponseType::TransactionOutputData => {
                        Self::get_transaction_outputs_with_proof_v2_label()
                    },
                }
            },
        }
    }

    /// 返回 epoch ending ledger info 响应标签。
    pub fn get_epoch_ending_ledger_info_label() -> &'static str {
        "epoch_ending_ledger_infos"
    }

    /// 返回带 proof 的新 transaction outputs 响应标签。
    pub fn get_new_transaction_outputs_with_proof_label() -> &'static str {
        "new_transaction_outputs_with_proof"
    }

    /// 返回带 proof 的新 transactions 响应标签。
    pub fn get_new_transactions_with_proof_label() -> &'static str {
        "new_transactions_with_proof"
    }

    /// 返回指定 version 上 state 数量响应标签。
    pub fn get_number_of_states_at_version_label() -> &'static str {
        "number_of_states_at_version"
    }

    /// 返回 server protocol version 响应标签。
    pub fn get_server_protocol_version_label() -> &'static str {
        "server_protocol_version"
    }

    /// 返回带 proof 的 state value chunk 响应标签。
    pub fn get_state_value_chunk_with_proof_label() -> &'static str {
        "state_value_chunk_with_proof"
    }

    /// 返回 storage server summary 响应标签。
    pub fn get_storage_server_summary_label() -> &'static str {
        "storage_server_summary"
    }

    /// 返回带 proof 的 transaction outputs 响应标签。
    pub fn get_transaction_outputs_with_proof_label() -> &'static str {
        "transaction_outputs_with_proof"
    }

    /// 返回带 proof 的 transactions 响应标签。
    pub fn get_transactions_with_proof_label() -> &'static str {
        "transactions_with_proof"
    }

    /// 返回带 proof 的新 transactions 或 outputs 响应标签。
    pub fn get_new_transactions_or_outputs_with_proof_label() -> &'static str {
        "new_transactions_or_outputs_with_proof"
    }

    /// 返回带 proof 的 transactions 或 outputs 响应标签。
    pub fn get_transactions_or_outputs_with_proof_label() -> &'static str {
        "transactions_or_outputs_with_proof"
    }

    /// 返回带 proof 的 transactions v2 响应标签。
    pub fn get_transactions_with_proof_v2_label() -> &'static str {
        "transactions_with_proof_v2"
    }

    /// 返回带 proof 的 transaction outputs v2 响应标签。
    pub fn get_transaction_outputs_with_proof_v2_label() -> &'static str {
        "transaction_outputs_with_proof_v2"
    }

    /// 返回带 proof 的新 transactions v2 响应标签。
    pub fn new_transactions_with_proof_v2_label() -> &'static str {
        "new_transactions_with_proof_v2"
    }

    /// 返回带 proof 的新 transaction outputs v2 响应标签。
    pub fn new_transaction_outputs_with_proof_v2_label() -> &'static str {
        "new_transaction_outputs_with_proof_v2"
    }
}

impl Display for DataResponse {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        // 为避免日志刷屏，只在 summary 响应中展示 storage response 数据。
        let data = match self {
            DataResponse::StorageServerSummary(storage_summary) => {
                format!("{:?}", storage_summary)
            },
            _ => "...".into(),
        };
        write!(
            f,
            "Storage service response: {}, data: {}",
            self.get_label(),
            data
        )
    }
}

impl TryFrom<StorageServiceResponse> for StateValueChunkWithProof {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::StateValueChunkWithProof(inner) => Ok(inner),
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected state_value_chunk_with_proof, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse> for EpochChangeProof {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::EpochEndingLedgerInfos(inner) => Ok(inner),
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected epoch_ending_ledger_infos, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse>
    for (TransactionOutputListWithProofV2, LedgerInfoWithSignatures)
{
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::NewTransactionOutputsWithProof((
                output_list_with_proof,
                ledger_info_with_signatures,
            )) => Ok((
                TransactionOutputListWithProofV2::new_from_v1(output_list_with_proof),
                ledger_info_with_signatures,
            )),
            DataResponse::NewTransactionDataWithProof(response) => {
                if let TransactionDataResponseType::TransactionOutputData =
                    response.transaction_data_response_type
                {
                    if let Some(output_list_with_proof_v2) =
                        response.transaction_output_list_with_proof
                    {
                        return Ok((
                            output_list_with_proof_v2,
                            response.ledger_info_with_signatures,
                        ));
                    }
                }
                Err(Error::UnexpectedResponseError(
                    "new_transaction_output_list_with_proof is empty".into(),
                ))
            },
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected new_transaction_outputs_with_proof, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse> for (TransactionListWithProofV2, LedgerInfoWithSignatures) {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::NewTransactionsWithProof((
                transaction_list_with_proof,
                ledger_info_with_signatures,
            )) => Ok((
                TransactionListWithProofV2::new_from_v1(transaction_list_with_proof),
                ledger_info_with_signatures,
            )),
            DataResponse::NewTransactionDataWithProof(response) => {
                if let TransactionDataResponseType::TransactionData =
                    response.transaction_data_response_type
                {
                    if let Some(transaction_list_with_proof_v2) =
                        response.transaction_list_with_proof
                    {
                        return Ok((
                            transaction_list_with_proof_v2,
                            response.ledger_info_with_signatures,
                        ));
                    }
                }
                Err(Error::UnexpectedResponseError(
                    "new_transaction_list_with_proof is empty".into(),
                ))
            },
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected new_transactions_with_proof, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse> for u64 {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::NumberOfStatesAtVersion(inner) => Ok(inner),
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected number_of_states_at_version, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse> for ServerProtocolVersion {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::ServerProtocolVersion(inner) => Ok(inner),
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected server_protocol_version, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse> for StorageServerSummary {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::StorageServerSummary(inner) => Ok(inner),
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected storage_server_summary, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse> for TransactionOutputListWithProofV2 {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::TransactionOutputsWithProof(output_list_with_proof) => Ok(
                TransactionOutputListWithProofV2::new_from_v1(output_list_with_proof),
            ),
            DataResponse::TransactionDataWithProof(response) => {
                if let TransactionDataResponseType::TransactionOutputData =
                    response.transaction_data_response_type
                {
                    if let Some(output_list_with_proof_v2) =
                        response.transaction_output_list_with_proof
                    {
                        return Ok(output_list_with_proof_v2);
                    }
                }
                Err(Error::UnexpectedResponseError(
                    "transaction_output_list_with_proof is empty".into(),
                ))
            },
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected transaction_outputs_with_proof, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse> for TransactionListWithProofV2 {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::TransactionsWithProof(transaction_list_with_proof) => Ok(
                TransactionListWithProofV2::new_from_v1(transaction_list_with_proof),
            ),
            DataResponse::TransactionDataWithProof(response) => {
                if let TransactionDataResponseType::TransactionData =
                    response.transaction_data_response_type
                {
                    if let Some(transaction_list_with_proof_v2) =
                        response.transaction_list_with_proof
                    {
                        return Ok(transaction_list_with_proof_v2);
                    }
                }
                Err(Error::UnexpectedResponseError(
                    "transaction_list_with_proof is empty".into(),
                ))
            },
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected transactions_with_proof, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse>
    for (TransactionOrOutputListWithProofV2, LedgerInfoWithSignatures)
{
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::NewTransactionsOrOutputsWithProof((
                (transaction_list_with_proof, output_list_with_proof),
                ledger_info_with_signatures,
            )) => Ok((
                (
                    transaction_list_with_proof.map(TransactionListWithProofV2::new_from_v1),
                    output_list_with_proof.map(TransactionOutputListWithProofV2::new_from_v1),
                ),
                ledger_info_with_signatures,
            )),
            DataResponse::NewTransactionDataWithProof(response) => {
                let transaction_or_output_list_with_proof = (
                    response.transaction_list_with_proof,
                    response.transaction_output_list_with_proof,
                );
                Ok((
                    transaction_or_output_list_with_proof,
                    response.ledger_info_with_signatures,
                ))
            },
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected new_transactions_or_outputs_with_proof, found {}",
                data_response.get_label()
            ))),
        }
    }
}

impl TryFrom<StorageServiceResponse> for TransactionOrOutputListWithProofV2 {
    type Error = crate::responses::Error;

    fn try_from(response: StorageServiceResponse) -> crate::Result<Self, Self::Error> {
        let data_response = response.get_data_response()?;
        match data_response {
            DataResponse::TransactionsOrOutputsWithProof((
                transaction_list_with_proof,
                output_list_with_proof,
            )) => Ok((
                transaction_list_with_proof.map(TransactionListWithProofV2::new_from_v1),
                output_list_with_proof.map(TransactionOutputListWithProofV2::new_from_v1),
            )),
            DataResponse::TransactionDataWithProof(response) => Ok((
                response.transaction_list_with_proof,
                response.transaction_output_list_with_proof,
            )),
            _ => Err(Error::UnexpectedResponseError(format!(
                "expected transactions_or_outputs_with_proof, found {}",
                data_response.get_label()
            ))),
        }
    }
}

/// 当前 server 运行的 protocol version。
/// client 会先请求它，用来识别 server 支持的 API 调用和数据请求。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ServerProtocolVersion {
    pub protocol_version: u64, // 当前实例运行的 storage server version。
}

/// storage server summary，汇总对应 server 实例持有的信息。
/// 该 summary 用于识别实例可提供的数据以及相关 metadata。
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct StorageServerSummary {
    pub protocol_metadata: ProtocolMetadata,
    pub data_summary: DataSummary,
}

// TODO: 这段逻辑更适合移动到 data client，而不是挂在 storage server summary 上。
impl StorageServerSummary {
    pub fn can_service(
        &self,
        aptos_data_client_config: &AptosDataClientConfig,
        time_service: TimeService,
        request: &StorageServiceRequest,
    ) -> bool {
        self.protocol_metadata.can_service(request)
            && self
                .data_summary
                .can_service(aptos_data_client_config, time_service, request)
    }
}

/// storage service 实例的 protocol metadata 摘要，例如不同请求支持的最大 chunk size。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProtocolMetadata {
    pub max_epoch_chunk_size: u64, // server 单个 chunk 可返回的最大 epoch 数。
    pub max_state_chunk_size: u64, // server 单个 chunk 可返回的最大 state 数。
    pub max_transaction_chunk_size: u64, // server 单个 chunk 可返回的最大 transaction 数。
    pub max_transaction_output_chunk_size: u64, // server 单个 chunk 可返回的最大 transaction output 数。
}

impl ProtocolMetadata {
    /// 所有请求都视为可服务，即使请求的 chunk size 超过可服务上限；
    /// server 会在响应侧截断数据。
    pub fn can_service(&self, _request: &StorageServiceRequest) -> bool {
        true // TODO: 确认最终是否应移除这段逻辑。
    }
}

impl Default for ProtocolMetadata {
    fn default() -> Self {
        let config = StorageServiceConfig::default();
        Self {
            max_epoch_chunk_size: config.max_epoch_chunk_size,
            max_transaction_chunk_size: config.max_transaction_chunk_size,
            max_transaction_output_chunk_size: config.max_transaction_output_chunk_size,
            max_state_chunk_size: config.max_state_chunk_size,
        }
    }
}

/// storage service 实例实际持有的数据摘要。
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DataSummary {
    /// storage 中最高已同步 version 对应的 ledger info。
    /// 它表示 storage 能证明的最高 version 和 epoch。
    pub synced_ledger_info: Option<LedgerInfoWithSignatures>,
    /// storage 中 epoch ending ledger info 的范围。
    /// 例如范围为 [(X,Y)] 时，表示持有 epoch X 到 Y 的全部 epoch ending ledger info，包含边界。
    pub epoch_ending_ledger_infos: Option<CompleteDataRange<Epoch>>,
    /// storage 中 state 的范围。
    /// 例如范围为 [(X,Y)] 时，表示持有 version X 到 Y 每个 version 的全部 state，包含边界。
    pub states: Option<CompleteDataRange<Version>>,
    /// storage 中 transaction 的范围。
    /// 例如范围为 [(X,Y)] 时，表示持有 version X 到 Y 的全部 transaction，包含边界。
    pub transactions: Option<CompleteDataRange<Version>>,
    /// storage 中 transaction output 的范围。
    /// 例如范围为 [(X,Y)] 时，表示持有 version X 到 Y 的全部 transaction output，包含边界。
    pub transaction_outputs: Option<CompleteDataRange<Version>>,
}

impl DataSummary {
    /// 返回当前 data summary 是否能服务该请求。
    pub fn can_service(
        &self,
        aptos_data_client_config: &AptosDataClientConfig,
        time_service: TimeService,
        request: &StorageServiceRequest,
    ) -> bool {
        match &request.data_request {
            GetServerProtocolVersion | GetStorageServerSummary => true,
            GetEpochEndingLedgerInfos(request) => {
                let desired_range =
                    match CompleteDataRange::new(request.start_epoch, request.expected_end_epoch) {
                        Ok(desired_range) => desired_range,
                        Err(_) => return false,
                    };
                self.epoch_ending_ledger_infos
                    .map(|range| range.superset_of(&desired_range))
                    .unwrap_or(false)
            },
            GetNewTransactionOutputsWithProof(_) => can_service_optimistic_request(
                aptos_data_client_config,
                time_service,
                self.synced_ledger_info.as_ref(),
            ),
            GetNewTransactionsWithProof(_) => can_service_optimistic_request(
                aptos_data_client_config,
                time_service,
                self.synced_ledger_info.as_ref(),
            ),
            GetNewTransactionsOrOutputsWithProof(_) => can_service_optimistic_request(
                aptos_data_client_config,
                time_service,
                self.synced_ledger_info.as_ref(),
            ),
            GetNumberOfStatesAtVersion(version) => self
                .states
                .map(|range| range.contains(*version))
                .unwrap_or(false),
            GetStateValuesWithProof(request) => {
                let proof_version = request.version;

                let can_serve_states = self
                    .states
                    .map(|range| range.contains(request.version))
                    .unwrap_or(false);

                let can_create_proof = self
                    .synced_ledger_info
                    .as_ref()
                    .map(|li| li.ledger_info().version() >= proof_version)
                    .unwrap_or(false);

                can_serve_states && can_create_proof
            },
            GetTransactionOutputsWithProof(request) => self
                .can_service_transaction_outputs_with_proof(
                    request.start_version,
                    request.end_version,
                    request.proof_version,
                ),
            GetTransactionsWithProof(request) => self.can_service_transactions_with_proof(
                request.start_version,
                request.end_version,
                request.proof_version,
            ),
            GetTransactionsOrOutputsWithProof(request) => self
                .can_service_transactions_or_outputs_with_proof(
                    request.start_version,
                    request.end_version,
                    request.proof_version,
                ),
            SubscribeTransactionOutputsWithProof(_) => can_service_subscription_request(
                aptos_data_client_config,
                time_service,
                self.synced_ledger_info.as_ref(),
            ),
            SubscribeTransactionsOrOutputsWithProof(_) => can_service_subscription_request(
                aptos_data_client_config,
                time_service,
                self.synced_ledger_info.as_ref(),
            ),
            SubscribeTransactionsWithProof(_) => can_service_subscription_request(
                aptos_data_client_config,
                time_service,
                self.synced_ledger_info.as_ref(),
            ),

            // transaction data v2 请求包含 auxiliary data。
            GetTransactionDataWithProof(request) => match request.transaction_data_request_type {
                TransactionDataRequestType::TransactionData(_) => self
                    .can_service_transactions_with_proof(
                        request.start_version,
                        request.end_version,
                        request.proof_version,
                    ),
                TransactionDataRequestType::TransactionOutputData => self
                    .can_service_transaction_outputs_with_proof(
                        request.start_version,
                        request.end_version,
                        request.proof_version,
                    ),
                TransactionDataRequestType::TransactionOrOutputData(_) => self
                    .can_service_transactions_or_outputs_with_proof(
                        request.start_version,
                        request.end_version,
                        request.proof_version,
                    ),
            },
            GetNewTransactionDataWithProof(_) => can_service_optimistic_request(
                aptos_data_client_config,
                time_service,
                self.synced_ledger_info.as_ref(),
            ),
            SubscribeTransactionDataWithProof(_) => can_service_subscription_request(
                aptos_data_client_config,
                time_service,
                self.synced_ledger_info.as_ref(),
            ),
        }
    }

    /// 返回 peer 是否能为给定 version 创建 proof。
    fn can_create_proof(&self, proof_version: u64) -> bool {
        self.synced_ledger_info
            .as_ref()
            .map(|li| li.ledger_info().version() >= proof_version)
            .unwrap_or(false)
    }

    /// 返回 peer 是否能服务给定范围内的 transaction outputs。
    fn can_service_transaction_outputs(&self, desired_range: &CompleteDataRange<u64>) -> bool {
        self.transaction_outputs
            .map(|range| range.superset_of(desired_range))
            .unwrap_or(false)
    }

    /// 返回 peer 是否能服务给定范围内的 transactions。
    fn can_service_transactions(&self, desired_range: &CompleteDataRange<u64>) -> bool {
        self.transactions
            .map(|range| range.superset_of(desired_range))
            .unwrap_or(false)
    }

    /// 返回 peer 是否能同时服务 transaction outputs 和 proof。
    fn can_service_transaction_outputs_with_proof(
        &self,
        start_version: u64,
        end_version: u64,
        proof_version: u64,
    ) -> bool {
        let desired_range = match CompleteDataRange::new(start_version, end_version) {
            Ok(desired_range) => desired_range,
            Err(_) => return false,
        };

        let can_service_outputs = self.can_service_transaction_outputs(&desired_range);
        let can_create_proof = self.can_create_proof(proof_version);
        can_service_outputs && can_create_proof
    }

    /// 返回 peer 是否能同时服务 transactions、outputs 和 proof。
    fn can_service_transactions_or_outputs_with_proof(
        &self,
        start_version: u64,
        end_version: u64,
        proof_version: u64,
    ) -> bool {
        let desired_range = match CompleteDataRange::new(start_version, end_version) {
            Ok(desired_range) => desired_range,
            Err(_) => return false,
        };

        let can_service_transactions = self.can_service_transactions(&desired_range);
        let can_service_outputs = self.can_service_transaction_outputs(&desired_range);
        let can_create_proof = self.can_create_proof(proof_version);
        can_service_transactions && can_service_outputs && can_create_proof
    }

    /// 返回 peer 是否能同时服务 transactions 和 proof。
    fn can_service_transactions_with_proof(
        &self,
        start_version: u64,
        end_version: u64,
        proof_version: u64,
    ) -> bool {
        let desired_range = match CompleteDataRange::new(start_version, end_version) {
            Ok(desired_range) => desired_range,
            Err(_) => return false,
        };

        let can_service_transactions = self.can_service_transactions(&desired_range);
        let can_create_proof = self.can_create_proof(proof_version);
        can_service_transactions && can_create_proof
    }

    /// 返回 synced ledger info 的 version，如果存在。
    pub fn get_synced_ledger_info_version(&self) -> Option<u64> {
        self.synced_ledger_info
            .as_ref()
            .map(|ledger_info| ledger_info.ledger_info().version())
    }
}

/// 返回给定 synced ledger info 的 peer 是否能服务 optimistic data request。
fn can_service_optimistic_request(
    aptos_data_client_config: &AptosDataClientConfig,
    time_service: TimeService,
    synced_ledger_info: Option<&LedgerInfoWithSignatures>,
) -> bool {
    let max_lag_secs = aptos_data_client_config.max_optimistic_fetch_lag_secs;
    check_synced_ledger_lag(synced_ledger_info, time_service, max_lag_secs)
}

/// 返回给定 synced ledger info 的 peer 是否能服务 subscription data request。
fn can_service_subscription_request(
    aptos_data_client_config: &AptosDataClientConfig,
    time_service: TimeService,
    synced_ledger_info: Option<&LedgerInfoWithSignatures>,
) -> bool {
    let max_lag_secs = aptos_data_client_config.max_subscription_lag_secs;
    check_synced_ledger_lag(synced_ledger_info, time_service, max_lag_secs)
}

/// 返回 synced ledger info timestamp 是否落在给定 lag 秒数内。
fn check_synced_ledger_lag(
    synced_ledger_info: Option<&LedgerInfoWithSignatures>,
    time_service: TimeService,
    max_lag_secs: u64,
) -> bool {
    if let Some(synced_ledger_info) = synced_ledger_info {
        // 读取 ledger info timestamp，单位为微秒。
        let ledger_info_timestamp_usecs = synced_ledger_info.ledger_info().timestamp_usecs();

        // 读取当前 timestamp 和最大 version lag，单位为微秒。
        let current_timestamp_usecs = time_service.now_unix_time().as_micros() as u64;
        let max_version_lag_usecs = max_lag_secs * NUM_MICROSECONDS_IN_SECOND;

        // synced ledger info timestamp 落在最大 version lag 内时返回 true。
        ledger_info_timestamp_usecs + max_version_lag_usecs > current_timestamp_usecs
    } else {
        false // 未找到 synced ledger info。
    }
}

/// 表示连续、非空且完整的数据范围，范围从 lowest 到 highest，包含边界。
///
/// 它用于汇总 storage 当前持有的数据。例如 `CompleteDataRange<Version>` 为 (A,B)
/// 时，表示持有 version A 到 B 的全部数据，包含边界。
///
/// 注意：`CompleteDataRange` 不允许退化范围（lowest > highest），且范围长度必须能在
/// 对应整数类型中表示而不溢出。通过 `new` 构造退化范围会返回 `Err`。
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CompleteDataRange<T> {
    lowest: T,
    highest: T,
}

fn range_length_checked<T: PrimInt>(lowest: T, highest: T) -> crate::Result<T, Error> {
    // len = highest - lowest + 1。
    // 这里的运算顺序很重要：必须先做减法再加 1，避免 highest == lowest 时下溢。
    highest
        .checked_sub(&lowest)
        .and_then(|value| value.checked_add(&T::one()))
        .ok_or(DegenerateRangeError)
}

impl<T: PrimInt> CompleteDataRange<T> {
    pub fn new(lowest: T, highest: T) -> crate::Result<Self, Error> {
        if lowest > highest || range_length_checked(lowest, highest).is_err() {
            Err(DegenerateRangeError)
        } else {
            Ok(Self { lowest, highest })
        }
    }

    /// 根据下界和范围长度创建 data range。
    pub fn from_len(lowest: T, len: T) -> crate::Result<Self, Error> {
        // highest = lowest + len - 1。
        // 这里的运算顺序很重要。
        let highest = len
            .checked_sub(&T::one())
            .and_then(|addend| lowest.checked_add(&addend))
            .ok_or(DegenerateRangeError)?;
        Self::new(lowest, highest)
    }

    #[inline]
    pub fn lowest(&self) -> T {
        self.lowest
    }

    #[inline]
    pub fn highest(&self) -> T {
        self.highest
    }

    /// 返回 data range 的长度。
    #[inline]
    pub fn len(&self) -> crate::Result<T, Error> {
        self.highest
            .checked_sub(&self.lowest)
            .and_then(|value| value.checked_add(&T::one()))
            .ok_or(DegenerateRangeError)
    }

    /// 返回给定 item 是否落在该范围内。
    pub fn contains(&self, item: T) -> bool {
        self.lowest <= item && item <= self.highest
    }

    /// 返回该范围是否覆盖另一个 data range。
    pub fn superset_of(&self, other: &Self) -> bool {
        self.lowest <= other.lowest && other.highest <= self.highest
    }
}

impl<T: Zero> CompleteDataRange<T> {
    pub fn from_genesis(highest: T) -> Self {
        Self {
            lowest: T::zero(),
            highest,
        }
    }
}

impl<'de, T> serde::Deserialize<'de> for CompleteDataRange<T>
where
    T: PrimInt + serde::Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> crate::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        #[derive(Deserialize)]
        #[serde(rename = "CompleteDataRange")]
        struct Value<U> {
            lowest: U,
            highest: U,
        }

        let value = Value::<T>::deserialize(deserializer)?;
        Self::new(value.lowest, value.highest).map_err(D::Error::custom)
    }
}

#[cfg(test)]
impl<T> Arbitrary for CompleteDataRange<T>
where
    T: PrimInt + Arbitrary + 'static,
{
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        (any::<T>(), any::<T>())
            .prop_filter_map("degenerate range", |(lowest, highest)| {
                CompleteDataRange::new(lowest, highest).ok()
            })
            .boxed()
    }
}
