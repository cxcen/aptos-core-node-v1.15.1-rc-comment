// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::COMPRESSION_SUFFIX_LABEL;
use aptos_types::transaction::Version;
use serde::{Deserialize, Serialize};

/// storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct StorageServiceRequest {
    pub data_request: DataRequest, // 要从 storage service 获取的数据。
    pub use_compression: bool,     // client 是否希望响应数据被压缩。
}

impl StorageServiceRequest {
    pub fn new(data_request: DataRequest, use_compression: bool) -> Self {
        Self {
            data_request,
            use_compression,
        }
    }

    /// 返回请求的指标/日志摘要标签。
    pub fn get_label(&self) -> String {
        let mut label = self.data_request.get_label().to_string();
        if self.use_compression {
            label += COMPRESSION_SUFFIX_LABEL;
        }
        label
    }
}

/// 单个数据读取请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum DataRequest {
    GetEpochEndingLedgerInfos(EpochEndingLedgerInfoRequest), // 获取 epoch ending ledger info 列表。
    GetNewTransactionOutputsWithProof(NewTransactionOutputsWithProofRequest), // 乐观获取新 transaction output。
    GetNewTransactionsWithProof(NewTransactionsWithProofRequest), // 乐观获取新 transaction。
    GetNumberOfStatesAtVersion(Version),                          // 获取指定版本的 state 数量。
    GetServerProtocolVersion,                                     // 获取 server 协议版本。
    GetStateValuesWithProof(StateValuesWithProofRequest), // 获取带 proof 的 state value 列表。
    GetStorageServerSummary, // 获取 storage server 当前可服务数据摘要。
    GetTransactionOutputsWithProof(TransactionOutputsWithProofRequest), // 获取带 proof 的 transaction output 列表。
    GetTransactionsWithProof(TransactionsWithProofRequest), // 获取带 proof 的 transaction 列表。
    GetNewTransactionsOrOutputsWithProof(NewTransactionsOrOutputsWithProofRequest), // 乐观获取 transaction 或 output。
    GetTransactionsOrOutputsWithProof(TransactionsOrOutputsWithProofRequest), // 获取带 proof 的 transaction 或 output。
    SubscribeTransactionOutputsWithProof(SubscribeTransactionOutputsWithProofRequest), // 订阅带 proof 的 transaction output。
    SubscribeTransactionsOrOutputsWithProof(SubscribeTransactionsOrOutputsWithProofRequest), // 订阅 transaction 或 output。
    SubscribeTransactionsWithProof(SubscribeTransactionsWithProofRequest), // 订阅带 proof 的 transaction。

    // 以下请求用于 transaction data v2，即带 auxiliary information 的交易数据。
    // TODO: 后续逐步废弃旧 request 类型。
    GetTransactionDataWithProof(GetTransactionDataWithProofRequest), // 获取带 proof 的 transaction data。
    GetNewTransactionDataWithProof(GetNewTransactionDataWithProofRequest), // 乐观获取带 proof 的新 transaction data。
    SubscribeTransactionDataWithProof(SubscribeTransactionDataWithProofRequest), // 订阅带 proof 的 transaction data。
}

impl DataRequest {
    /// 返回请求的指标/日志摘要标签。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::GetEpochEndingLedgerInfos(_) => "get_epoch_ending_ledger_infos",
            Self::GetNewTransactionOutputsWithProof(_) => "get_new_transaction_outputs_with_proof",
            Self::GetNewTransactionsWithProof(_) => "get_new_transactions_with_proof",
            Self::GetNumberOfStatesAtVersion(_) => "get_number_of_states_at_version",
            Self::GetServerProtocolVersion => "get_server_protocol_version",
            Self::GetStateValuesWithProof(_) => "get_state_values_with_proof",
            Self::GetStorageServerSummary => "get_storage_server_summary",
            Self::GetTransactionOutputsWithProof(_) => "get_transaction_outputs_with_proof",
            Self::GetTransactionsWithProof(_) => "get_transactions_with_proof",
            Self::GetNewTransactionsOrOutputsWithProof(_) => {
                "get_new_transactions_or_outputs_with_proof"
            },
            Self::GetTransactionsOrOutputsWithProof(_) => "get_transactions_or_outputs_with_proof",
            Self::SubscribeTransactionOutputsWithProof(_) => {
                "subscribe_transaction_outputs_with_proof"
            },
            Self::SubscribeTransactionsOrOutputsWithProof(_) => {
                "subscribe_transactions_or_outputs_with_proof"
            },
            Self::SubscribeTransactionsWithProof(_) => "subscribe_transactions_with_proof",

            // transaction data v2 请求包含 auxiliary data。
            Self::GetTransactionDataWithProof(request) => match request
                .transaction_data_request_type
            {
                TransactionDataRequestType::TransactionData(_) => "get_transactions_with_proof_v2",
                TransactionDataRequestType::TransactionOutputData => {
                    "get_transaction_outputs_with_proof_v2"
                },
                TransactionDataRequestType::TransactionOrOutputData(_) => {
                    "get_transactions_or_outputs_with_proof_v2"
                },
            },
            Self::GetNewTransactionDataWithProof(request) => {
                match request.transaction_data_request_type {
                    TransactionDataRequestType::TransactionData(_) => {
                        "get_new_transactions_with_proof_v2"
                    },
                    TransactionDataRequestType::TransactionOutputData => {
                        "get_new_transaction_outputs_with_proof_v2"
                    },
                    TransactionDataRequestType::TransactionOrOutputData(_) => {
                        "get_new_transactions_or_outputs_with_proof_v2"
                    },
                }
            },
            Self::SubscribeTransactionDataWithProof(request) => {
                match request.transaction_data_request_type {
                    TransactionDataRequestType::TransactionData(_) => {
                        "subscribe_transactions_with_proof_v2"
                    },
                    TransactionDataRequestType::TransactionOutputData => {
                        "subscribe_transaction_outputs_with_proof_v2"
                    },
                    TransactionDataRequestType::TransactionOrOutputData(_) => {
                        "subscribe_transactions_or_outputs_with_proof_v2"
                    },
                }
            },
        }
    }

    /// 返回该请求是否为 optimistic fetch。
    pub fn is_optimistic_fetch(&self) -> bool {
        matches!(self, &Self::GetNewTransactionOutputsWithProof(_))
            || matches!(self, &Self::GetNewTransactionsWithProof(_))
            || matches!(self, Self::GetNewTransactionsOrOutputsWithProof(_))
            || matches!(self, &Self::GetNewTransactionDataWithProof(_))
    }

    /// 返回该请求是否只读取协议版本。
    pub fn is_protocol_version_request(&self) -> bool {
        matches!(self, &Self::GetServerProtocolVersion)
    }

    /// 返回该请求是否读取 storage summary。
    pub fn is_storage_summary_request(&self) -> bool {
        matches!(self, &Self::GetStorageServerSummary)
    }

    /// 返回该请求是否为 subscription 请求。
    pub fn is_subscription_request(&self) -> bool {
        matches!(self, &Self::SubscribeTransactionOutputsWithProof(_))
            || matches!(self, &Self::SubscribeTransactionsWithProof(_))
            || matches!(self, Self::SubscribeTransactionsOrOutputsWithProof(_))
            || matches!(self, Self::SubscribeTransactionDataWithProof(_))
    }

    /// 返回该请求是否为 transaction data v2 请求。
    pub fn is_transaction_data_v2_request(&self) -> bool {
        matches!(self, &Self::GetTransactionDataWithProof(_))
            || matches!(self, &Self::GetNewTransactionDataWithProof(_))
            || matches!(self, &Self::SubscribeTransactionDataWithProof(_))
    }

    /// 创建读取带 proof 的 transaction data 请求。
    pub fn get_transaction_data_with_proof(
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        include_events: bool,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type =
            TransactionDataRequestType::TransactionData(TransactionData { include_events });
        Self::GetTransactionDataWithProof(GetTransactionDataWithProofRequest {
            transaction_data_request_type,
            proof_version,
            start_version,
            end_version,
            max_response_bytes,
        })
    }

    /// 创建读取带 proof 的 transaction output data 请求。
    pub fn get_transaction_output_data_with_proof(
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type = TransactionDataRequestType::TransactionOutputData;
        Self::GetTransactionDataWithProof(GetTransactionDataWithProofRequest {
            transaction_data_request_type,
            proof_version,
            start_version,
            end_version,
            max_response_bytes,
        })
    }

    /// 创建读取带 proof 的 transaction 或 output data 请求。
    pub fn get_transaction_or_output_data_with_proof(
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        include_events: bool,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type =
            TransactionDataRequestType::TransactionOrOutputData(TransactionOrOutputData {
                include_events,
            });
        Self::GetTransactionDataWithProof(GetTransactionDataWithProofRequest {
            transaction_data_request_type,
            proof_version,
            start_version,
            end_version,
            max_response_bytes,
        })
    }

    /// 创建乐观读取带 proof 的新 transaction data 请求。
    pub fn get_new_transaction_data_with_proof(
        known_version: u64,
        known_epoch: u64,
        include_events: bool,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type =
            TransactionDataRequestType::TransactionData(TransactionData { include_events });
        Self::GetNewTransactionDataWithProof(GetNewTransactionDataWithProofRequest {
            transaction_data_request_type,
            known_version,
            known_epoch,
            max_response_bytes,
        })
    }

    /// 创建乐观读取带 proof 的新 transaction output data 请求。
    pub fn get_new_transaction_output_data_with_proof(
        known_version: u64,
        known_epoch: u64,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type = TransactionDataRequestType::TransactionOutputData;
        Self::GetNewTransactionDataWithProof(GetNewTransactionDataWithProofRequest {
            transaction_data_request_type,
            known_version,
            known_epoch,
            max_response_bytes,
        })
    }

    /// 创建乐观读取带 proof 的新 transaction 或 output data 请求。
    pub fn get_new_transaction_or_output_data_with_proof(
        known_version: u64,
        known_epoch: u64,
        include_events: bool,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type =
            TransactionDataRequestType::TransactionOrOutputData(TransactionOrOutputData {
                include_events,
            });
        Self::GetNewTransactionDataWithProof(GetNewTransactionDataWithProofRequest {
            transaction_data_request_type,
            known_version,
            known_epoch,
            max_response_bytes,
        })
    }

    /// 创建订阅带 proof 的 transaction data 请求。
    pub fn subscribe_transaction_data_with_proof(
        subscription_stream_metadata: SubscriptionStreamMetadata,
        subscription_stream_index: u64,
        include_events: bool,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type =
            TransactionDataRequestType::TransactionData(TransactionData { include_events });
        Self::SubscribeTransactionDataWithProof(SubscribeTransactionDataWithProofRequest {
            transaction_data_request_type,
            subscription_stream_metadata,
            subscription_stream_index,
            max_response_bytes,
        })
    }

    /// 创建订阅带 proof 的 transaction output data 请求。
    pub fn subscribe_transaction_output_data_with_proof(
        subscription_stream_metadata: SubscriptionStreamMetadata,
        subscription_stream_index: u64,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type = TransactionDataRequestType::TransactionOutputData;
        Self::SubscribeTransactionDataWithProof(SubscribeTransactionDataWithProofRequest {
            transaction_data_request_type,
            subscription_stream_metadata,
            subscription_stream_index,
            max_response_bytes,
        })
    }

    /// 创建订阅带 proof 的 transaction 或 output data 请求。
    pub fn subscribe_transaction_or_output_data_with_proof(
        subscription_stream_metadata: SubscriptionStreamMetadata,
        subscription_stream_index: u64,
        include_events: bool,
        max_response_bytes: u64,
    ) -> Self {
        let transaction_data_request_type =
            TransactionDataRequestType::TransactionOrOutputData(TransactionOrOutputData {
                include_events,
            });
        Self::SubscribeTransactionDataWithProof(SubscribeTransactionDataWithProofRequest {
            transaction_data_request_type,
            subscription_stream_metadata,
            subscription_stream_index,
            max_response_bytes,
        })
    }
}

/// 读取一组 epoch ending ledger info 的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct EpochEndingLedgerInfoRequest {
    pub start_epoch: u64,        // 起始 epoch。
    pub expected_end_epoch: u64, // 结束 epoch。
}

/// 读取已知 version/epoch 之后的新 transaction output 列表的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct NewTransactionOutputsWithProofRequest {
    pub known_version: u64, // 已知最高 output version。
    pub known_epoch: u64,   // 已知最高 epoch。
}

/// 读取已知 version/epoch 之后的新 transaction 列表的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct NewTransactionsWithProofRequest {
    pub known_version: u64,   // 已知最高 transaction version。
    pub known_epoch: u64,     // 已知最高 epoch。
    pub include_events: bool, // 响应中是否包含 event。
}

/// 读取指定 version 上一组 state value 的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct StateValuesWithProofRequest {
    pub version: u64,     // 读取 state value 的目标 version。
    pub start_index: u64, // state value 起始索引，包含边界。
    pub end_index: u64,   // state value 结束索引，包含边界。
}

/// 读取 transaction output 列表及对应 proof 的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct TransactionOutputsWithProofRequest {
    pub proof_version: u64, // proof 对齐的目标 version。
    pub start_version: u64, // transaction output 列表起始 version。
    pub end_version: u64,   // transaction output 列表结束 version，包含边界。
}

/// 读取 transaction 列表及对应 proof 的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct TransactionsWithProofRequest {
    pub proof_version: u64,   // proof 对齐的目标 version。
    pub start_version: u64,   // transaction 列表起始 version。
    pub end_version: u64,     // transaction 列表结束 version，包含边界。
    pub include_events: bool, // 响应中是否包含 event。
}

/// 读取已知 version/epoch 之后的新 transaction 或 output 列表的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct NewTransactionsOrOutputsWithProofRequest {
    pub known_version: u64,             // 已知最高 version。
    pub known_epoch: u64,               // 已知最高 epoch。
    pub include_events: bool,           // 响应中是否包含 event。
    pub max_num_output_reductions: u64, // 返回 transactions 前允许的最大 output 降级次数。
}

/// 读取 transaction 列表或 output 列表及对应 proof 的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct TransactionsOrOutputsWithProofRequest {
    pub proof_version: u64,             // proof 对齐的目标 version。
    pub start_version: u64,             // transaction/output 列表起始 version。
    pub end_version: u64,               // transaction/output 列表结束 version，包含边界。
    pub include_events: bool,           // 返回 transactions 时是否包含 event。
    pub max_num_output_reductions: u64, // 返回 transactions 前允许的最大 output 降级次数。
}

/// 订阅 transaction output 及对应 proof 的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct SubscribeTransactionOutputsWithProofRequest {
    pub subscription_stream_metadata: SubscriptionStreamMetadata, // subscription stream 请求元数据。
    pub subscription_stream_index: u64, // subscription stream 内的请求索引。
}

/// 订阅 transactions 或 outputs 及对应 proof 的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct SubscribeTransactionsOrOutputsWithProofRequest {
    pub subscription_stream_metadata: SubscriptionStreamMetadata, // subscription stream 请求元数据。
    pub subscription_stream_index: u64, // subscription stream 内的请求索引。
    pub include_events: bool,           // 响应中是否包含 event。
    pub max_num_output_reductions: u64, // 返回 transactions 前允许的最大 output 降级次数。
}

/// 订阅 transactions 及对应 proof 的 storage service 请求。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct SubscribeTransactionsWithProofRequest {
    pub subscription_stream_metadata: SubscriptionStreamMetadata, // subscription stream 请求元数据。
    pub subscription_stream_index: u64, // subscription stream 内的请求索引。
    pub include_events: bool,           // 响应中是否包含 event。
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct SubscriptionStreamMetadata {
    pub known_version_at_stream_start: u64, // stream 开始时已知的最高 transaction version。
    pub known_epoch_at_stream_start: u64,   // stream 开始时已知的最高 epoch。
    pub subscription_stream_id: u64,        // subscription stream 的唯一 ID。
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct GetTransactionDataWithProofRequest {
    pub transaction_data_request_type: TransactionDataRequestType, // 请求的 transaction data 类型。
    pub proof_version: u64,                                        // proof 对齐的目标 version。
    pub start_version: u64,                                        // 数据起始 version。
    pub end_version: u64,                                          // 数据结束 version，包含边界。
    pub max_response_bytes: u64,                                   // 响应最多返回的字节数。
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct GetNewTransactionDataWithProofRequest {
    pub transaction_data_request_type: TransactionDataRequestType, // 请求的 transaction data 类型。
    pub known_version: u64,                                        // 已知最高 version。
    pub known_epoch: u64,                                          // 已知最高 epoch。
    pub max_response_bytes: u64,                                   // 响应最多返回的字节数。
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct SubscribeTransactionDataWithProofRequest {
    pub transaction_data_request_type: TransactionDataRequestType, // 请求的 transaction data 类型。
    pub subscription_stream_metadata: SubscriptionStreamMetadata, // subscription stream 请求元数据。
    pub subscription_stream_index: u64, // subscription stream 内的请求索引。
    pub max_response_bytes: u64,        // 响应最多返回的字节数。
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum TransactionDataRequestType {
    TransactionData(TransactionData),
    TransactionOutputData,
    TransactionOrOutputData(TransactionOrOutputData),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct TransactionData {
    pub include_events: bool, // 是否随 transactions 返回 events。
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct TransactionOrOutputData {
    pub include_events: bool, // 返回 transactions 时是否包含 events。
}
