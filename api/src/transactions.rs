// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    accept_type::AcceptType,
    accounts::Account,
    bcs_payload::Bcs,
    context::{api_spawn_blocking, Context, FunctionStats},
    failpoint::fail_point_poem,
    generate_error_response, generate_success_response, metrics,
    metrics::WAIT_TRANSACTION_GAUGE,
    page::Page,
    response::{
        api_disabled, api_forbidden, transaction_not_found_by_hash,
        transaction_not_found_by_version, version_pruned, BadRequestError, BasicError,
        BasicErrorWith404, BasicResponse, BasicResponseStatus, BasicResult, BasicResultWith404,
        ForbiddenError, InsufficientStorageError, InternalError,
    },
    view_function::convert_view_function_error,
    ApiTags,
};
use anyhow::Context as AnyhowContext;
use aptos_api_types::{
    transaction::{PersistedAuxiliaryInfo, TransactionSummary},
    verify_function_identifier, verify_module_identifier, Address, AptosError, AptosErrorCode,
    AsConverter, EncodeSubmissionRequest, GasEstimation, GasEstimationBcs, HashValue,
    HexEncodedBytes, LedgerInfo, MoveType, PendingTransaction, SubmitTransactionRequest,
    Transaction, TransactionData, TransactionOnChainData, TransactionsBatchSingleSubmissionFailure,
    TransactionsBatchSubmissionResult, UserTransaction, VerifyInput, VerifyInputWithRecursion, U64,
};
use aptos_crypto::signing_message;
use aptos_logger::error;
use aptos_types::{
    account_address::AccountAddress,
    mempool_status::MempoolStatusCode,
    transaction::{
        EntryFunction, ExecutionStatus, MultisigTransactionPayload, RawTransaction,
        RawTransactionWithData, Script, SignedTransaction, TransactionExecutable,
        TransactionPayload, TransactionPayloadInner,
    },
    vm_status::StatusCode,
    AptosCoinType, CoinType,
};
use aptos_vm::{AptosSimulationVM, AptosVM};
use move_core_types::{ident_str, language_storage::ModuleId, vm_status::VMStatus};
use poem_openapi::{
    param::{Path, Query},
    payload::Json,
    ApiRequest, OpenApi,
};
use std::{cmp::min, sync::Arc, time::Duration};

generate_success_response!(SubmitTransactionResponse, (202, Accepted));

generate_error_response!(
    SubmitTransactionError,
    (400, BadRequest),
    (403, Forbidden),
    (404, NotFound),
    (413, PayloadTooLarge),
    (500, Internal),
    (503, ServiceUnavailable),
    (507, InsufficientStorage)
);

type SubmitTransactionResult<T> =
    poem::Result<SubmitTransactionResponse<T>, SubmitTransactionError>;

generate_success_response!(
    SubmitTransactionsBatchResponse,
    (202, Accepted),
    (206, AcceptedPartial)
);

type SubmitTransactionsBatchResult<T> =
    poem::Result<SubmitTransactionsBatchResponse<T>, SubmitTransactionError>;

type SimulateTransactionResult<T> = poem::Result<BasicResponse<T>, SubmitTransactionError>;

// TODO: 评估是否让两种 `Content-Type` 都接受 `SubmitTransactionRequest` 或
// `SignedTransaction`。当前 JSON/BCS 载荷类型不对称，客户端容易误以为两条路径语义完全相同。

// 这里需要自定义请求枚举，因为同一个 POST 端点根据 `Content-Type` 解析成不同 Rust 类型。
// JSON 路径先进入 API 类型校验和转换，BCS 路径直接反序列化为核心 `SignedTransaction`。
#[derive(ApiRequest, Debug)]
pub enum SubmitTransactionPost {
    #[oai(content_type = "application/json")]
    Json(Json<SubmitTransactionRequest>),

    // TODO: 当前没有给 `SignedTransaction` 实现 Poem 所需的所有派生；至少应在 OpenAPI spec
    // 中明确标注该 BCS 载荷实际期望的是 `SignedTransaction`。
    // TODO: https://github.com/aptos-labs/aptos-core/issues/2275
    #[oai(content_type = "application/x.aptos.signed_transaction+bcs")]
    Bcs(Bcs),
}

impl VerifyInput for SubmitTransactionPost {
    fn verify(&self) -> anyhow::Result<()> {
        match self {
            SubmitTransactionPost::Json(inner) => inner.0.verify(),
            SubmitTransactionPost::Bcs(_) => Ok(()),
        }
    }
}

// batch 提交同样按 `Content-Type` 选择不同载荷类型。外层枚举只负责 API 解析，
// 每笔交易的签名、payload 和链 ID 校验在后续转换函数中完成。
#[derive(ApiRequest, Debug)]
pub enum SubmitTransactionsBatchPost {
    #[oai(content_type = "application/json")]
    Json(Json<Vec<SubmitTransactionRequest>>),

    // TODO: 当前没有给 `SignedTransaction` 实现 Poem 所需的所有派生；至少应在 OpenAPI spec
    // 中明确标注该 BCS 载荷实际期望的是 `Vec<SignedTransaction>`。
    // TODO: https://github.com/aptos-labs/aptos-core/issues/2275
    #[oai(content_type = "application/x.aptos.signed_transaction+bcs")]
    Bcs(Bcs),
}

impl VerifyInput for SubmitTransactionsBatchPost {
    fn verify(&self) -> anyhow::Result<()> {
        match self {
            SubmitTransactionsBatchPost::Json(inner) => {
                for request in inner.0.iter() {
                    request.verify()?;
                }
            },
            SubmitTransactionsBatchPost::Bcs(_) => {},
        }
        Ok(())
    }
}

/// 交易相关 REST API 的入口集合。
///
/// 该类型持有共享 `Context`，负责把 HTTP 请求转换为存储查询、mempool 提交、模拟执行或签名消息编码。
/// API 层只做接入、格式校验、错误映射和响应渲染，不保证提交的交易最终被共识排序或上链。
#[derive(Clone)]
pub struct TransactionsApi {
    pub context: Arc<Context>,
}

#[OpenApi]
impl TransactionsApi {
    /// 获取交易列表。
    ///
    /// 返回链上已经提交的交易。调用方可以指定起始 ledger version 和页大小，从账本历史中读取一段连续交易。
    ///
    /// 如果请求的起始版本已经被裁剪，端点返回 410。
    ///
    /// 未提交的 pending 交易不在该列表中；需要按 hash 查询时使用 `/transactions/by_hash`。
    #[oai(
        path = "/transactions",
        method = "get",
        operation_id = "get_transactions",
        tag = "ApiTags::Transactions"
    )]
    async fn get_transactions(
        &self,
        accept_type: AcceptType,
        /// 交易列表的起始 ledger version。
        ///
        /// 未提供时默认从最新交易附近开始分页。
        start: Query<Option<U64>>,
        /// 最多返回的交易数量。
        ///
        /// 未提供时使用 API 默认页大小，并受节点配置上限约束。
        limit: Query<Option<u16>>,
    ) -> BasicResultWith404<Vec<Transaction>> {
        fail_point_poem("endpoint_get_transactions")?;
        self.context
            .check_api_output_enabled("Get transactions", &accept_type)?;
        let page = Page::new(
            start.0.map(|v| v.0),
            limit.0,
            self.context.max_transactions_page_size(),
        );

        let api = self.clone();
        api_spawn_blocking(move || api.list(&accept_type, page)).await
    }

    /// 按交易 hash 查询交易。
    ///
    /// 查询时使用提交端点返回的同一个交易 hash，JSON 提交成功时该 hash 位于 `PendingTransaction`。
    ///
    /// 服务器先查存储中的链上已提交交易；如果找不到，再查本地 mempool 中尚未提交的 pending 交易。
    /// 因此返回结果可能来自两个不同生命周期阶段，客户端不能把 pending 结果视为最终上链证明。
    ///
    /// 自行计算交易 hash 的步骤：
    ///   1. 构造 hash message bytes：`"RawTransaction"` bytes + [Transaction](https://aptos-labs.github.io/aptos-core/aptos_types/transaction/enum.Transaction.html) 的 BCS bytes。
    ///   2. 对 hash message bytes 应用 `SHA3-256`。
    ///   3. 将 hash bytes 编码为带 `0x` 前缀的十六进制字符串。
    // TODO: 补充一个跨语言示例链接，说明上述 hash 计算流程。
    #[oai(
        path = "/transactions/by_hash/:txn_hash",
        method = "get",
        operation_id = "get_transaction_by_hash",
        tag = "ApiTags::Transactions"
    )]
    async fn get_transaction_by_hash(
        &self,
        accept_type: AcceptType,
        /// 要查询的交易 hash。
        txn_hash: Path<HashValue>,
        // TODO: 使用不会暴露 507 的专用响应类型，同时保留其他必要错误。
    ) -> BasicResultWith404<Transaction> {
        fail_point_poem("endpoint_transaction_by_hash")?;
        self.context
            .check_api_output_enabled("Get transactions by hash", &accept_type)?;
        self.get_transaction_by_hash_inner(&accept_type, txn_hash.0)
            .await
    }

    /// 按交易 hash 等待交易提交。
    ///
    /// 语义与 `/transactions/by_hash` 相同，但如果交易仍处于 pending，会在服务端等待一小段时间后再返回。
    /// 这是给客户端减少频繁轮询延迟的 long poll 优化；具体等待时间由服务器配置决定，通常不超过一秒。
    /// 客户端仍必须像普通 hash 查询一样处理结果，例如看到 pending 后继续重试。
    #[oai(
        path = "/transactions/wait_by_hash/:txn_hash",
        method = "get",
        operation_id = "wait_transaction_by_hash",
        tag = "ApiTags::Transactions"
    )]
    async fn wait_transaction_by_hash(
        &self,
        accept_type: AcceptType,
        /// 要等待的交易 hash。
        txn_hash: Path<HashValue>,
        // TODO: 使用不会暴露 507 的专用响应类型，同时保留其他必要错误。
    ) -> BasicResultWith404<Transaction> {
        fail_point_poem("endpoint_wait_transaction_by_hash")?;
        self.context
            .check_api_output_enabled("Get transactions by hash", &accept_type)?;

        // 活跃 long poll 连接过多时退化为短查询，避免等待连接耗尽 API worker。
        // `Relaxed` 计数只用于限流启发式，不同步交易可见性；交易状态仍由存储/mempool 查询决定。
        if self
            .context
            .wait_for_hash_active_connections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            >= self
                .context
                .node_config
                .api
                .wait_by_hash_max_active_connections
        {
            self.context
                .wait_for_hash_active_connections
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            metrics::WAIT_TRANSACTION_POLL_TIME
                .with_label_values(&["short"])
                .observe(0.0);
            return self
                .get_transaction_by_hash_inner(&accept_type, txn_hash.0)
                .await;
        }

        let start_time = std::time::Instant::now();
        WAIT_TRANSACTION_GAUGE.inc();

        let result = self
            .wait_transaction_by_hash_inner(
                &accept_type,
                txn_hash.0,
                self.context.node_config.api.wait_by_hash_timeout_ms,
                self.context.node_config.api.wait_by_hash_poll_interval_ms,
            )
            .await;

        WAIT_TRANSACTION_GAUGE.dec();
        self.context
            .wait_for_hash_active_connections
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        metrics::WAIT_TRANSACTION_POLL_TIME
            .with_label_values(&["long"])
            .observe(start_time.elapsed().as_secs_f64());
        result
    }

    /// 按 ledger version 查询交易。
    ///
    /// version 是账本提交后的全局交易序号。请求版本过新时返回未找到；请求版本已被裁剪时返回 410。
    #[oai(
        path = "/transactions/by_version/:txn_version",
        method = "get",
        operation_id = "get_transaction_by_version",
        tag = "ApiTags::Transactions"
    )]
    async fn get_transaction_by_version(
        &self,
        accept_type: AcceptType,
        /// 要查询的交易 ledger version。
        txn_version: Path<U64>,
    ) -> BasicResultWith404<Transaction> {
        fail_point_poem("endpoint_transaction_by_version")?;
        self.context
            .check_api_output_enabled("Get transactions by version", &accept_type)?;
        let api = self.clone();
        api_spawn_blocking(move || {
            api.get_transaction_by_version_inner(&accept_type, txn_version.0)
        })
        .await
    }

    /// 获取交易辅助信息。
    ///
    /// 返回指定 version 范围内已持久化的辅助信息，例如交易在 block 内的索引。
    /// 这些信息来自存储，不包含 pending mempool 交易。
    ///
    /// 如果请求范围已被裁剪，端点返回 410。
    #[oai(
        path = "/transactions/auxiliary_info",
        method = "get",
        operation_id = "get_transactions_auxiliary_info",
        tag = "ApiTags::Transactions"
    )]
    async fn get_transactions_auxiliary_info(
        &self,
        accept_type: AcceptType,
        /// 辅助信息查询的起始 ledger version。
        start_version: Query<U64>,
        /// 最多返回多少笔交易的辅助信息。
        ///
        /// 未提供时使用 API 默认页大小，并受节点配置上限约束。
        limit: Query<Option<u16>>,
    ) -> BasicResultWith404<Vec<PersistedAuxiliaryInfo>> {
        fail_point_poem("endpoint_get_transactions_auxiliary_info")?;
        self.context
            .check_api_output_enabled("Get transactions auxiliary info", &accept_type)?;

        let page = Page::new(
            Some(start_version.0 .0),
            limit.0,
            self.context.max_transactions_page_size(),
        );

        let api = self.clone();
        api_spawn_blocking(move || api.list_auxiliary_infos(&accept_type, page)).await
    }

    /// 获取账户按 sequence number 排序的交易。
    ///
    /// 返回某账户已经上链、基于 sequence number 的交易。该端点不返回同一账户发送的 orderless 交易。
    /// 如果起始 sequence/version 对应的数据已经被裁剪，端点返回 410。
    ///
    /// 未提供起始 sequence 时，从 sequence number 0 开始。
    ///
    /// pending 交易需要通过 `/transactions/by_hash` 查询。

    // Question[Orderless]: 是否可以把 operation id 和函数名改成 `get_account_ordered_transactions`，
    // 以明确它不返回 orderless 交易。
    #[oai(
        path = "/accounts/:address/transactions",
        method = "get",
        operation_id = "get_account_transactions",
        tag = "ApiTags::Transactions"
    )]
    async fn get_accounts_transactions(
        &self,
        accept_type: AcceptType,
        /// 账户地址，可带或不带 `0x` 前缀。
        address: Path<Address>,
        /// 交易列表起始的账户 sequence number。
        ///
        /// 未提供时默认返回最新交易附近的分页。
        start: Query<Option<U64>>,
        /// 最多返回的交易数量。
        ///
        /// 未提供时使用 API 默认页大小，并受节点配置上限约束。
        limit: Query<Option<u16>>,
    ) -> BasicResultWith404<Vec<Transaction>> {
        fail_point_poem("endpoint_get_accounts_transactions")?;
        self.context
            .check_api_output_enabled("Get account transactions", &accept_type)?;
        let page = Page::new(
            start.0.map(|v| v.0),
            limit.0,
            self.context.max_transactions_page_size(),
        );
        let api = self.clone();
        api_spawn_blocking(move || api.list_ordered_txns_by_account(&accept_type, page, address.0))
            .await
    }

    /// 获取账户交易摘要。
    ///
    /// 返回某账户已经上链的交易摘要，包含 sequence number 交易和 orderless 交易。
    /// 每条摘要包含 sender 地址、交易 hash、version 和 replay protector。
    ///
    /// 如果提供 `start_version`，输出从该 version 开始。
    ///
    /// 如果未提供 `start_version` 但提供 `end_version`，输出以 `end_version` 为结束边界。
    ///
    /// 如果两个边界都未提供，输出该账户最近提交交易的摘要。
    ///
    /// 输出始终按 version 升序排列。
    ///
    /// pending 交易需要通过 `/transactions/by_hash` 查询。
    #[oai(
        path = "/accounts/:address/transaction_summaries",
        method = "get",
        operation_id = "get_account_transaction_summaries",
        tag = "ApiTags::Transactions"
    )]
    async fn get_accounts_transaction_summaries(
        &self,
        accept_type: AcceptType,
        /// 账户地址，可带或不带 `0x` 前缀。
        address: Path<Address>,
        /// 摘要列表的起始交易 version。
        ///
        /// 未提供时由 `end_version` 或最新提交版本决定窗口。
        start_version: Query<Option<U64>>,
        /// 摘要列表的结束交易 version。
        ///
        /// 未提供时默认以最新提交版本作为结束边界。
        end_version: Query<Option<U64>>,
        /// 最多返回的交易摘要数量。
        ///
        /// 未提供时使用 API 默认页大小，并受节点配置上限约束。
        limit: Query<Option<u16>>,
    ) -> BasicResultWith404<Vec<TransactionSummary>> {
        fail_point_poem("endpoint_get_accounts_transaction_summaries")?;
        self.context
            .check_api_output_enabled("Get account transaction summaries", &accept_type)?;
        let limit = if let Some(limit) = limit.0 {
            min(limit, self.context.max_transactions_page_size())
        } else {
            self.context.max_transactions_page_size()
        };
        let api = self.clone();
        api_spawn_blocking(move || {
            api.list_txn_summaries_by_account(
                &accept_type,
                address.0,
                start_version.0,
                end_version.0,
                limit,
            )
        })
        .await
    }

    /// 提交单笔交易。
    ///
    /// 该端点支持两种提交格式。API 成功返回只表示交易通过初步检查并进入本地 mempool，
    /// 不代表交易已经被共识排序、执行或提交。
    ///
    /// 以 JSON 提交时，必须提交 `SubmitTransactionRequest`。构造请求步骤：
    ///
    ///   1. 将交易编码为 BCS。如果所用语言有原生 BCS 支持，应优先使用该库；否则可使用
    ///      `/transactions/encode_submission`。使用该端点时必须信任目标节点，因为节点可能篡改待签名请求。
    ///   2. 对编码后的交易签名，并用签名构造 `TransactionSignature`。
    ///   3. 提交请求，并使用 `"application/json"` `Content-Type`。
    ///
    /// 以 BCS 提交时，必须提交 BCS 编码的 `SignedTransaction`。参见
    /// `types/src/transaction/mod.rs` 中的 `SignedTransaction`，并使用
    /// `application/x.aptos.signed_transaction+bcs` `Content-Type`。
    // TODO: 增加 JSON 和 BCS 两条提交路径的多语言示例链接。
    #[oai(
        path = "/transactions",
        method = "post",
        operation_id = "submit_transaction",
        tag = "ApiTags::Transactions"
    )]
    async fn submit_transaction(
        &self,
        accept_type: AcceptType,
        data: SubmitTransactionPost,
    ) -> SubmitTransactionResult<PendingTransaction> {
        data.verify()
            .context("Submitted transaction invalid'")
            .map_err(|err| {
                SubmitTransactionError::bad_request_with_code_no_info(
                    err,
                    AptosErrorCode::InvalidInput,
                )
            })?;
        fail_point_poem("endpoint_submit_transaction")?;
        if !self.context.node_config.api.transaction_submission_enabled {
            return Err(api_disabled("Submit transaction"));
        }
        self.context
            .check_api_output_enabled("Submit transaction", &accept_type)?;
        let ledger_info = self.context.get_latest_ledger_info()?;
        let signed_transaction = self.get_signed_transaction(&ledger_info, data)?;
        self.create(&accept_type, &ledger_info, signed_transaction)
            .await
    }

    /// 批量提交交易。
    ///
    /// 该端点允许一次提交多笔交易。每笔交易仍独立通过初步 mempool 校验，返回结果有三类：
    ///
    ///   1. 全部交易成功进入 mempool，返回 202。
    ///   2. 部分交易成功，返回失败交易列表和 206。
    ///   3. 没有交易成功，返回失败交易列表和 206。
    ///
    /// 以 JSON 提交时，必须提交 `SubmitTransactionRequest` 列表。构造单笔请求步骤：
    ///
    ///   1. 将交易编码为 BCS。如果所用语言有原生 BCS 支持，应优先使用该库；否则可使用
    ///      `/transactions/encode_submission`。使用该端点时必须信任目标节点，因为节点可能篡改待签名请求。
    ///   2. 对编码后的交易签名，并用签名构造 `TransactionSignature`。
    ///   3. 提交请求，并使用 `"application/json"` `Content-Type`。
    ///
    /// 以 BCS 提交时，必须提交 BCS 编码的 `SignedTransaction` 列表。参见
    /// `types/src/transaction/mod.rs` 中的 `SignedTransaction`，并使用
    /// `application/x.aptos.signed_transaction+bcs` `Content-Type`。
    #[oai(
        path = "/transactions/batch",
        method = "post",
        operation_id = "submit_batch_transactions",
        tag = "ApiTags::Transactions"
    )]
    async fn submit_transactions_batch(
        &self,
        accept_type: AcceptType,
        data: SubmitTransactionsBatchPost,
    ) -> SubmitTransactionsBatchResult<TransactionsBatchSubmissionResult> {
        data.verify()
            .context("Submitted transactions invalid")
            .map_err(|err| {
                SubmitTransactionError::bad_request_with_code_no_info(
                    err,
                    AptosErrorCode::InvalidInput,
                )
            })?;
        fail_point_poem("endpoint_submit_batch_transactions")?;
        if !self.context.node_config.api.transaction_submission_enabled {
            return Err(api_disabled("Submit batch transaction"));
        }
        self.context
            .check_api_output_enabled("Submit batch transactions", &accept_type)?;
        let ledger_info = self.context.get_latest_ledger_info()?;
        let signed_transactions_batch = self.get_signed_transactions_batch(&ledger_info, data)?;
        if self.context.max_submit_transaction_batch_size() < signed_transactions_batch.len() {
            return Err(SubmitTransactionError::bad_request_with_code(
                format!(
                    "Submitted too many transactions: {}, while limit is {}",
                    signed_transactions_batch.len(),
                    self.context.max_submit_transaction_batch_size(),
                ),
                AptosErrorCode::InvalidInput,
                &ledger_info,
            ));
        }
        self.create_batch(&accept_type, &ledger_info, signed_transactions_batch)
            .await
    }

    /// 模拟执行交易。
    ///
    /// 输出包含与真实签名交易执行相同形态的交易输出和事件，但不会更新存储，也不会生成有效状态 hash。
    /// 该端点常用于估算提交交易所需的最大 gas。
    ///
    /// 使用要求：
    /// - 构造带零填充签名的 `SignedTransaction`。
    /// - 提交包含该签名的 `UserTransactionRequest`，外层为 `SubmitTransactionRequest`。
    ///
    /// 使用 BCS 路径时，必须提交 BCS 编码的 `SignedTransaction`。参见
    /// `types/src/transaction/mod.rs`。
    #[oai(
        path = "/transactions/simulate",
        method = "post",
        operation_id = "simulate_transaction",
        tag = "ApiTags::Transactions"
    )]
    async fn simulate_transaction(
        &self,
        accept_type: AcceptType,
        /// 如果为 true，忽略交易内的 max gas 值，并使用账户和链上配置允许的最大可用 gas。
        estimate_max_gas_amount: Query<Option<bool>>,
        /// 如果为 true，忽略交易内的 gas unit price，并使用普通 gas 估算值。
        estimate_gas_unit_price: Query<Option<bool>>,
        /// 如果为 true，使用比普通估算更激进的 prioritized gas unit price。
        estimate_prioritized_gas_unit_price: Query<Option<bool>>,
        data: SubmitTransactionPost,
    ) -> SimulateTransactionResult<Vec<UserTransaction>> {
        data.verify()
            .context("Simulated transaction invalid")
            .map_err(|err| {
                SubmitTransactionError::bad_request_with_code_no_info(
                    err,
                    AptosErrorCode::InvalidInput,
                )
            })?;
        fail_point_poem("endpoint_simulate_transaction")?;
        if !self.context.node_config.api.transaction_simulation_enabled {
            return Err(api_disabled("Simulate transaction"));
        }
        self.context
            .check_api_output_enabled("Simulate transaction", &accept_type)?;

        let api = self.clone();
        let context = self.context.clone();
        api_spawn_blocking(move || {
            let ledger_info = context.get_latest_ledger_info()?;
            let mut signed_transaction = api.get_signed_transaction(&ledger_info, data)?;

            // 先执行 API simulation filter，避免把被节点策略禁止的交易送入 VM 模拟路径。
            let api_filter = &context.node_config.transaction_filters.api_filter;
            if api_filter.is_enabled()
                && !api_filter
                    .transaction_filter()
                    .allows_transaction(&signed_transaction)
            {
                return Err(SubmitTransactionError::forbidden_with_code(
                    "Transaction not allowed by simulation filter",
                    AptosErrorCode::InvalidInput,
                    &ledger_info,
                ));
            }

            let estimated_gas_unit_price = match (
                estimate_gas_unit_price.0.unwrap_or_default(),
                estimate_prioritized_gas_unit_price.0.unwrap_or_default(),
            ) {
                (_, true) => {
                    let gas_estimation = context.estimate_gas_price(&ledger_info)?;
                    // prioritized gas 估算理论上总是存在；缺失时回退到普通估算，保证模拟请求仍可继续。
                    Some(
                        gas_estimation
                            .prioritized_gas_estimate
                            .unwrap_or(gas_estimation.gas_estimate),
                    )
                },
                (true, false) => Some(context.estimate_gas_price(&ledger_info)?.gas_estimate),
                (false, false) => None,
            };

            // 请求估算 max gas 时，直接把交易 max gas 调整为当前账户和链上 gas 参数允许的上限。
            let estimated_max_gas_amount = if estimate_max_gas_amount.0.unwrap_or_default() {
                // 读取链上 gas schedule，得到交易最小 gas 和协议允许的最大 gas。
                let (_, gas_params) = context.get_gas_schedule(&ledger_info)?;
                let min_number_of_gas_units =
                    u64::from(gas_params.vm.txn.min_transaction_gas_units)
                        / u64::from(gas_params.vm.txn.gas_unit_scaling_factor);
                let max_number_of_gas_units =
                    u64::from(gas_params.vm.txn.maximum_number_of_gas_units);

                // 通过 view function 读取账户余额，以估算账户实际可支付的 gas 上限。
                // 这条路径会执行一次只读 VM 调用；后续可根据性能重新评估是否换成更轻量的余额读取方式。
                let (_, _, state_view) = context
                    .state_view::<BasicErrorWith404>(Option::None)
                    .map_err(|err| {
                        SubmitTransactionError::bad_request_with_code_no_info(
                            err,
                            AptosErrorCode::InvalidInput,
                        )
                    })?;
                let output = AptosVM::execute_view_function(
                    &state_view,
                    ModuleId::new(AccountAddress::ONE, ident_str!("coin").into()),
                    ident_str!("balance").into(),
                    vec![AptosCoinType::type_tag()],
                    vec![signed_transaction.sender().to_vec()],
                    context.node_config.api.max_gas_view_function,
                );
                let values = output.values.map_err(|status| {
                    let (err_string, vm_error_code) =
                        convert_view_function_error(&status, &state_view, &context);
                    SubmitTransactionError::bad_request_with_optional_vm_status_and_ledger_info(
                        anyhow::anyhow!(err_string),
                        AptosErrorCode::InvalidInput,
                        vm_error_code,
                        Some(&ledger_info),
                    )
                })?;
                let balance: u64 = bcs::from_bytes(&values[0]).map_err(|err| {
                    SubmitTransactionError::bad_request_with_code_no_info(
                        err,
                        AptosErrorCode::InvalidInput,
                    )
                })?;

                let gas_unit_price =
                    estimated_gas_unit_price.unwrap_or_else(|| signed_transaction.gas_unit_price());

                // gas price 为 0 时不能做除法；这里把余额值当作可用 gas 上限，仅用于模拟参数填充。
                let max_account_gas_units = if gas_unit_price == 0 {
                    balance
                } else {
                    balance / gas_unit_price
                };

                // 不低于协议最小 gas，避免后续错误信息被“低于最小 gas”掩盖。
                let max_account_gas_units =
                    std::cmp::max(min_number_of_gas_units, max_account_gas_units);

                // 估算值必须同时满足账户余额上限和协议最大 gas 上限。
                Some(std::cmp::min(
                    max_account_gas_units,
                    max_number_of_gas_units,
                ))
            } else {
                None
            };

            // 只要任一 gas 参数被估算，就重建 raw transaction 并保留原 authenticator。
            // 模拟路径要求签名无效，因此此处不会制造可被真实提交的有效交易。
            if estimated_max_gas_amount.is_some() || estimated_gas_unit_price.is_some() {
                signed_transaction = override_gas_parameters(
                    &signed_transaction,
                    estimated_max_gas_amount,
                    estimated_gas_unit_price,
                );
            }

            api.simulate(&accept_type, ledger_info, signed_transaction)
        })
        .await
    }

    /// 编码提交请求。
    ///
    /// 该端点接受 JSON 形式的 `EncodeSubmissionRequest`，其内部包含
    /// `UserTransactionRequestInner` 以及可选 secondary signers。服务器校验格式后返回 BCS 编码后的
    /// 待签名 bytes，客户端用这些 bytes 生成签名，再构造 `SubmitTransactionRequest` 并提交到
    /// `/transactions` POST 端点。
    ///
    /// 该端点主要服务没有 BCS 库支持的语言。如果使用的 SDK 已支持 BCS，例如官方 Rust、TypeScript 或
    /// Python SDK，通常不需要调用该端点。调用方必须信任节点返回的待签名内容。
    ///
    /// 使用该端点响应签名的步骤：
    /// - 将响应中的十六进制字符串解码为 bytes。
    /// - 对 bytes 签名生成 signature。
    /// - 将 signature 填入类似 `Ed25519Signature` 的字段，再构造 `TransactionSignature`。
    //
    #[oai(
        path = "/transactions/encode_submission",
        method = "post",
        operation_id = "encode_submission",
        tag = "ApiTags::Transactions"
    )]
    async fn encode_submission(
        &self,
        accept_type: AcceptType,
        data: Json<EncodeSubmissionRequest>,
        // TODO: 使用不会暴露 507 的专用响应类型，同时保留其他必要错误。
    ) -> BasicResult<HexEncodedBytes> {
        data.0
            .verify()
            .context("'UserTransactionRequest' invalid")
            .map_err(|err| {
                BasicError::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;
        fail_point_poem("endpoint_encode_submission")?;
        if !self.context.node_config.api.encode_submission_enabled {
            return Err(api_forbidden(
                "Encode submission",
                "Only JSON is supported as an AcceptType.",
            ));
        }
        self.context
            .check_api_output_enabled("Encode submission", &accept_type)?;
        let api = self.clone();
        api_spawn_blocking(move || api.get_signing_message(&accept_type, data.0)).await
    }

    pub fn log_gas_estimation(gas_estimation: &GasEstimation) {
        metrics::GAS_ESTIMATE
            .with_label_values(&[metrics::GAS_ESTIMATE_CURRENT])
            .observe(gas_estimation.gas_estimate as f64);
        if let Some(deprioritized) = gas_estimation.deprioritized_gas_estimate {
            metrics::GAS_ESTIMATE
                .with_label_values(&[metrics::GAS_ESTIMATE_DEPRIORITIZED])
                .observe(deprioritized as f64);
        }
        if let Some(prioritized) = gas_estimation.prioritized_gas_estimate {
            metrics::GAS_ESTIMATE
                .with_label_values(&[metrics::GAS_ESTIMATE_PRIORITIZED])
                .observe(prioritized as f64);
        }
    }

    /// 估算 gas 价格。
    ///
    /// 返回交易在合理时间内上链所需的 gas unit price 估算。gas unit price 表示交易承诺为每单位执行 gas
    /// 支付的金额。估算基于近期历史：对于已满 block，返回进入这些 block 所需的最低 gas；若近期 block
    /// 未满，估算会接近最小 gas unit price。
    ///
    /// JSON 响应提供三档：de-prioritized（低）、regular 和 prioritized（激进）。使用更激进的值会提高交易
    /// 进入下一个 block 的概率；激进值基于更长历史窗口和更高百分位统计。更多背景参见 AIP-34。
    #[oai(
        path = "/estimate_gas_price",
        method = "get",
        operation_id = "estimate_gas_price",
        tag = "ApiTags::Transactions"
    )]
    async fn estimate_gas_price(&self, accept_type: AcceptType) -> BasicResult<GasEstimation> {
        fail_point_poem("endpoint_encode_submission")?;
        self.context
            .check_api_output_enabled("Estimate gas price", &accept_type)?;

        let context = self.context.clone();
        api_spawn_blocking(move || {
            let latest_ledger_info = context.get_latest_ledger_info()?;
            let gas_estimation = context.estimate_gas_price(&latest_ledger_info)?;
            Self::log_gas_estimation(&gas_estimation);

            match accept_type {
                AcceptType::Json => BasicResponse::try_from_json((
                    gas_estimation,
                    &latest_ledger_info,
                    BasicResponseStatus::Ok,
                )),
                AcceptType::Bcs => {
                    let gas_estimation_bcs = GasEstimationBcs {
                        gas_estimate: gas_estimation.gas_estimate,
                    };
                    BasicResponse::try_from_bcs((
                        gas_estimation_bcs,
                        &latest_ledger_info,
                        BasicResponseStatus::Ok,
                    ))
                },
            }
        })
        .await
    }
}

impl TransactionsApi {
    const MAX_SIGNED_TRANSACTION_DEPTH: usize = 16;

    /// 按 ledger version 分页列出交易。
    ///
    /// JSON 响应会把核心交易类型转换为 API 友好结构，并补齐 block timestamp；BCS 响应直接返回核心类型，
    /// 以保持二进制兼容性和较低转换成本。
    fn list(&self, accept_type: &AcceptType, page: Page) -> BasicResultWith404<Vec<Transaction>> {
        let latest_ledger_info = self.context.get_latest_ledger_info()?;
        let ledger_version = latest_ledger_info.version();

        let limit = page.limit(&latest_ledger_info)?;
        let start_version = page.compute_start(limit, ledger_version, &latest_ledger_info)?;
        let data = self
            .context
            .get_transactions(start_version, limit, ledger_version)
            .context("Failed to read raw transactions from storage")
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &latest_ledger_info,
                )
            })?;

        match accept_type {
            AcceptType::Json => {
                let timestamp = self
                    .context
                    .get_block_timestamp(&latest_ledger_info, start_version)?;
                BasicResponse::try_from_json((
                    self.context.render_transactions_sequential(
                        &latest_ledger_info,
                        data,
                        timestamp,
                    )?,
                    &latest_ledger_info,
                    BasicResponseStatus::Ok,
                ))
            },
            AcceptType::Bcs => {
                BasicResponse::try_from_bcs((data, &latest_ledger_info, BasicResponseStatus::Ok))
            },
        }
    }

    async fn wait_transaction_by_hash_inner(
        &self,
        accept_type: &AcceptType,
        hash: HashValue,
        wait_by_hash_timeout_ms: u64,
        wait_by_hash_poll_interval_ms: u64,
    ) -> BasicResultWith404<Transaction> {
        let start_time = std::time::Instant::now();
        loop {
            let context = self.context.clone();
            let accept_type = accept_type.clone();

            let (internal_ledger_info_opt, storage_ledger_info) =
                api_spawn_blocking(move || context.get_latest_internal_and_storage_ledger_info())
                    .await?;
            let storage_version = storage_ledger_info.ledger_version.into();
            let internal_ledger_version = internal_ledger_info_opt
                .as_ref()
                .map(|info| info.ledger_version.into());
            let latest_ledger_info = internal_ledger_info_opt.unwrap_or(storage_ledger_info);
            let txn_data = self
                .get_by_hash(hash.into(), storage_version, internal_ledger_version)
                .await
                .context(format!("Failed to get transaction by hash {}", hash))
                .map_err(|err| {
                    BasicErrorWith404::internal_with_code(
                        err,
                        AptosErrorCode::InternalError,
                        &latest_ledger_info,
                    )
                })?
                .context(format!("Failed to find transaction with hash: {}", hash))
                .map_err(|_| transaction_not_found_by_hash(hash, &latest_ledger_info))?;

            if matches!(txn_data, TransactionData::Pending(_))
                && (start_time.elapsed().as_millis() as u64) < wait_by_hash_timeout_ms
            {
                tokio::time::sleep(Duration::from_millis(wait_by_hash_poll_interval_ms)).await;
                continue;
            }

            let api = self.clone();
            return api_spawn_blocking(move || {
                api.get_transaction_inner(&accept_type, txn_data, &latest_ledger_info)
            })
            .await;
        }
    }

    async fn get_transaction_by_hash_inner(
        &self,
        accept_type: &AcceptType,
        hash: HashValue,
    ) -> BasicResultWith404<Transaction> {
        let context = self.context.clone();
        let accept_type = accept_type.clone();

        let (internal_ledger_info_opt, storage_ledger_info) =
            api_spawn_blocking(move || context.get_latest_internal_and_storage_ledger_info())
                .await?;
        let storage_version = storage_ledger_info.ledger_version.into();
        let internal_indexer_version = internal_ledger_info_opt
            .as_ref()
            .map(|info| info.ledger_version.into());
        let latest_ledger_info = internal_ledger_info_opt.unwrap_or(storage_ledger_info);

        let txn_data = self
            .get_by_hash(hash.into(), storage_version, internal_indexer_version)
            .await
            .context(format!("Failed to get transaction by hash {}", hash))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &latest_ledger_info,
                )
            })?
            .context(format!("Failed to find transaction with hash: {}", hash))
            .map_err(|_| transaction_not_found_by_hash(hash, &latest_ledger_info))?;

        let api = self.clone();
        api_spawn_blocking(move || {
            api.get_transaction_inner(&accept_type, txn_data, &latest_ledger_info)
        })
        .await
    }

    fn get_transaction_by_version_inner(
        &self,
        accept_type: &AcceptType,
        version: U64,
    ) -> BasicResultWith404<Transaction> {
        let ledger_info = self.context.get_latest_ledger_info()?;
        let txn_data = self
            .get_by_version(version.0, &ledger_info)
            .context(format!("Failed to get transaction by version {}", version))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?;

        match txn_data {
            GetByVersionResponse::Found(txn_data) => {
                self.get_transaction_inner(accept_type, txn_data, &ledger_info)
            },
            GetByVersionResponse::VersionTooNew => {
                Err(transaction_not_found_by_version(version.0, &ledger_info))
            },
            GetByVersionResponse::VersionTooOld => Err(version_pruned(version.0, &ledger_info)),
        }
    }

    /// 将内部交易数据转换为当前 `AcceptType` 对应的响应类型。
    ///
    /// pending 交易只存在于 mempool，没有链上事件和状态变更；on-chain 交易需要结合状态视图和 indexer reader
    /// 渲染为完整 API 类型。BCS 路径保留内部枚举，避免 JSON 渲染时的额外状态读取。
    fn get_transaction_inner(
        &self,
        accept_type: &AcceptType,
        transaction_data: TransactionData,
        ledger_info: &LedgerInfo,
    ) -> BasicResultWith404<Transaction> {
        match accept_type {
            AcceptType::Json => {
                let state_view = self.context.latest_state_view_poem(ledger_info)?;
                let transaction = match transaction_data {
                    TransactionData::OnChain(txn) => {
                        let timestamp =
                            self.context.get_block_timestamp(ledger_info, txn.version)?;
                        state_view
                            .as_converter(
                                self.context.db.clone(),
                                self.context.indexer_reader.clone(),
                            )
                            .try_into_onchain_transaction(timestamp, txn)
                            .context("Failed to convert on chain transaction to Transaction")
                            .map_err(|err| {
                                BasicErrorWith404::internal_with_code(
                                    err,
                                    AptosErrorCode::InternalError,
                                    ledger_info,
                                )
                            })?
                    },
                    TransactionData::Pending(txn) => state_view
                        .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
                        .try_into_pending_transaction(*txn)
                        .context("Failed to convert on pending transaction to Transaction")
                        .map_err(|err| {
                            BasicErrorWith404::internal_with_code(
                                err,
                                AptosErrorCode::InternalError,
                                ledger_info,
                            )
                        })?,
                };

                BasicResponse::try_from_json((transaction, ledger_info, BasicResponseStatus::Ok))
            },
            AcceptType::Bcs => BasicResponse::try_from_bcs((
                transaction_data,
                ledger_info,
                BasicResponseStatus::Ok,
            )),
        }
    }

    /// 按 ledger version 从存储中读取交易。
    ///
    /// 返回值区分三种边界：版本过新、版本已裁剪、版本可读取。调用方据此映射为 404 或 410，
    /// 避免把历史裁剪误报成普通未找到。
    fn get_by_version(
        &self,
        version: u64,
        ledger_info: &LedgerInfo,
    ) -> anyhow::Result<GetByVersionResponse> {
        if version > ledger_info.version() {
            return Ok(GetByVersionResponse::VersionTooNew);
        }
        if version < ledger_info.oldest_version() {
            return Ok(GetByVersionResponse::VersionTooOld);
        }
        Ok(GetByVersionResponse::Found(
            TransactionData::from_transaction_onchain_data(
                self.context
                    .get_transaction_by_version(version, ledger_info.version())?,
                ledger_info.version(),
            )?,
        ))
    }

    /// 按 hash 查询交易，先查 mempool，再查存储。
    ///
    /// pending 交易可能尚未写入 DB，因此必须查询 mempool。存储查询被放到阻塞线程中执行，避免同步 DB I/O
    /// 占用 async worker。返回的 `TransactionData` 明确标出 pending/on-chain 生命周期阶段。
    async fn get_by_hash(
        &self,
        hash: aptos_crypto::HashValue,
        storage_ledger_version: u64,
        internal_ledger_version: Option<u64>,
    ) -> anyhow::Result<Option<TransactionData>> {
        Ok(
            match self.context.get_pending_transaction_by_hash(hash).await? {
                None => {
                    let context_clone = self.context.clone();
                    tokio::task::spawn_blocking(move || {
                        context_clone.get_transaction_by_hash(hash, storage_ledger_version)
                    })
                    .await
                    .context("Failed to join task to read transaction by hash")?
                    .context("Failed to read transaction by hash from DB")?
                    .map(|t| {
                        TransactionData::from_transaction_onchain_data(
                            t,
                            internal_ledger_version.unwrap_or(storage_ledger_version),
                        )
                    })
                    .transpose()?
                },
                Some(t) => Some(t.into()),
            },
        )
    }

    /// 列出账户基于 sequence number 的已提交交易。
    ///
    /// 该路径先构造 `Account` 以校验账户存在并获取最新 ledger 边界，再按账户 sequence 范围读取存储。
    /// orderless 交易不通过该索引返回。
    fn list_ordered_txns_by_account(
        &self,
        accept_type: &AcceptType,
        page: Page,
        address: Address,
    ) -> BasicResultWith404<Vec<Transaction>> {
        // 构造 `Account` 会校验账户存在，同时捕获本次查询使用的 ledger 边界。
        let account = Account::new(self.context.clone(), address, None, None, None)?;

        let latest_ledger_info = account.latest_ledger_info;
        // TODO: 在内部存储函数中返回更细粒度错误，避免这里统一映射后丢失失败原因。
        let data = self.context.get_account_ordered_transactions(
            address.into(),
            page.start_option(),
            page.limit(&latest_ledger_info)?,
            account.ledger_version,
            &latest_ledger_info,
        )?;
        match accept_type {
            AcceptType::Json => BasicResponse::try_from_json((
                self.context
                    .render_transactions_non_sequential(&latest_ledger_info, data)?,
                &latest_ledger_info,
                BasicResponseStatus::Ok,
            )),
            AcceptType::Bcs => {
                BasicResponse::try_from_bcs((data, &latest_ledger_info, BasicResponseStatus::Ok))
            },
        }
    }

    /// 列出账户已提交交易的摘要。
    ///
    /// 摘要查询覆盖 sequence number 和 orderless 交易，并以 version 范围作为边界。JSON 路径转换为 API
    /// 类型；BCS 路径保留核心摘要类型。
    fn list_txn_summaries_by_account(
        &self,
        accept_type: &AcceptType,
        address: Address,
        start_version: Option<U64>,
        end_version: Option<U64>,
        limit: u16,
    ) -> BasicResultWith404<Vec<TransactionSummary>> {
        let (latest_ledger_info, ledger_version) = self
            .context
            .get_latest_ledger_info_and_verify_lookup_version(None)?;

        // TODO: 在内部存储函数中返回更细粒度错误，避免这里统一映射后丢失失败原因。
        match self.context.get_account_transaction_summaries(
            address.into(),
            start_version.map(|v| v.into()),
            end_version.map(|v| v.into()),
            limit,
            ledger_version,
            &latest_ledger_info,
        ) {
            Ok(data) => match accept_type {
                AcceptType::Json => BasicResponse::try_from_json((
                    self.context
                        .render_transaction_summaries(&latest_ledger_info, data)?,
                    &latest_ledger_info,
                    BasicResponseStatus::Ok,
                )),
                AcceptType::Bcs => BasicResponse::try_from_bcs((
                    data,
                    &latest_ledger_info,
                    BasicResponseStatus::Ok,
                )),
            },
            Err(e) => {
                error!("list_all_txn_summaries_by_account error: {:?}", e);
                Err(e)
            },
        }
    }

    fn validate_script(
        ledger_info: &LedgerInfo,
        script: &Script,
    ) -> Result<(), SubmitTransactionError> {
        if script.code().is_empty() {
            return Err(SubmitTransactionError::bad_request_with_code(
                "Script payload bytecode must not be empty",
                AptosErrorCode::InvalidInput,
                ledger_info,
            ));
        }

        for arg in script.ty_args() {
            let arg = MoveType::from(arg);
            arg.verify(0)
                .context("Transaction script function type arg invalid")
                .map_err(|err| {
                    SubmitTransactionError::bad_request_with_code(
                        err,
                        AptosErrorCode::InvalidInput,
                        ledger_info,
                    )
                })?;
        }
        Ok(())
    }

    /// 从请求载荷解析单笔 `SignedTransaction`。
    ///
    /// BCS 路径直接反序列化核心类型，并使用深度限制防止恶意嵌套输入导致过量递归。
    /// JSON 路径先通过最新状态视图转换 API 类型，以便补齐链 ID、账户上下文和 Move 类型校验。
    fn get_signed_transaction(
        &self,
        ledger_info: &LedgerInfo,
        data: SubmitTransactionPost,
    ) -> Result<SignedTransaction, SubmitTransactionError> {
        match data {
            SubmitTransactionPost::Bcs(data) => {
                let signed_transaction: SignedTransaction =
                    bcs::from_bytes_with_limit(&data.0, Self::MAX_SIGNED_TRANSACTION_DEPTH)
                        .context("Failed to deserialize input into SignedTransaction")
                        .map_err(|err| {
                            SubmitTransactionError::bad_request_with_code(
                                err,
                                AptosErrorCode::InvalidInput,
                                ledger_info,
                            )
                        })?;
                // 反序列化后仍需要校验 payload 结构，避免无效模块名、函数名或已废弃 payload 进入 mempool。
                self.validate_signed_transaction_payload(ledger_info, &signed_transaction)?;
                // TODO: 进一步校验 script args 的格式和边界。

                Ok(signed_transaction)
            },
            SubmitTransactionPost::Json(data) => self
                .context
                .latest_state_view_poem(ledger_info)?
                .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
                .try_into_signed_transaction_poem(data.0, self.context.chain_id())
                .context("Failed to create SignedTransaction from SubmitTransactionRequest")
                .map_err(|err| {
                    SubmitTransactionError::bad_request_with_code(
                        err,
                        AptosErrorCode::InvalidInput,
                        ledger_info,
                    )
                })
                .and_then(|signed_transaction| {
                    self.validate_signed_transaction_payload(ledger_info, &signed_transaction)?;
                    Ok(signed_transaction)
                }),
        }
    }

    /// 校验已签名交易的 payload 形态。
    ///
    /// 这里做的是 API 层可以在提交 mempool 前完成的结构性校验：模块/函数标识符、脚本参数类型、
    /// 已废弃 payload、encrypted payload 开关和 authenticator 兼容性。VM 语义校验仍在 mempool/VM validator
    /// 中执行。
    fn validate_signed_transaction_payload(
        &self,
        ledger_info: &LedgerInfo,
        signed_transaction: &SignedTransaction,
    ) -> Result<(), SubmitTransactionError> {
        match signed_transaction.payload() {
            TransactionPayload::EntryFunction(entry_function) => {
                TransactionsApi::validate_entry_function_payload_format(
                    ledger_info,
                    entry_function,
                )?;
            },
            TransactionPayload::Script(script) => {
                TransactionsApi::validate_script(ledger_info, script)?;
            },
            TransactionPayload::Multisig(multisig) => {
                if let Some(payload) = &multisig.transaction_payload {
                    match payload {
                        MultisigTransactionPayload::EntryFunction(entry_function) => {
                            TransactionsApi::validate_entry_function_payload_format(
                                ledger_info,
                                entry_function,
                            )?;
                        },
                        MultisigTransactionPayload::Script(script) => {
                            TransactionsApi::validate_script(ledger_info, script)?;
                        },
                    }
                }
            },

            // `ModuleBundle` 已废弃。为了避免恶意用户提交该 payload 触发下游 panic，这里直接返回输入错误。
            TransactionPayload::ModuleBundle(_) => {
                return Err(SubmitTransactionError::bad_request_with_code(
                    "Module bundle payload has been removed",
                    AptosErrorCode::InvalidInput,
                    ledger_info,
                ))
            },
            TransactionPayload::Payload(TransactionPayloadInner::V1 {
                executable,
                extra_config,
            }) => match executable {
                TransactionExecutable::Script(script) => {
                    TransactionsApi::validate_script(ledger_info, script)?;
                },
                TransactionExecutable::EntryFunction(entry_function) => {
                    TransactionsApi::validate_entry_function_payload_format(
                        ledger_info,
                        entry_function,
                    )?;
                },
                TransactionExecutable::Empty => {
                    if !extra_config.is_multisig() {
                        return Err(SubmitTransactionError::bad_request_with_code(
                            "Empty transaction payload must be a multisig transaction",
                            AptosErrorCode::InvalidInput,
                            ledger_info,
                        ));
                    }
                },
                TransactionExecutable::Encrypted => {
                    return Err(SubmitTransactionError::bad_request_with_code(
                        "Encrypted executable is not supported in PayloadV1",
                        AptosErrorCode::InvalidInput,
                        ledger_info,
                    ));
                },
            },
            TransactionPayload::EncryptedPayload(payload) => {
                if !self.context.node_config.api.allow_encrypted_txns_submission {
                    return Err(SubmitTransactionError::bad_request_with_code(
                        "Encrypted Transaction submission is not allowed yet",
                        AptosErrorCode::InvalidInput,
                        ledger_info,
                    ));
                }

                if !payload.is_encrypted() {
                    return Err(SubmitTransactionError::bad_request_with_code(
                        "Encrypted transaction must be in encrypted state",
                        AptosErrorCode::InvalidInput,
                        ledger_info,
                    ));
                }

                if payload.extra_config().is_multisig() {
                    return Err(SubmitTransactionError::bad_request_with_code(
                        "Encrypted transactions do not support multisig",
                        AptosErrorCode::InvalidInput,
                        ledger_info,
                    ));
                }

                let signer_auth_keys = signed_transaction
                    .authenticator()
                    .all_signer_auth_keys(signed_transaction.sender())
                    .ok_or_else(|| {
                        SubmitTransactionError::bad_request_with_code(
                            "Encrypted transactions are not supported with this authenticator type",
                            AptosErrorCode::InvalidInput,
                            ledger_info,
                        )
                    })?;

                if let Err(e) = payload.verify(signed_transaction.sender(), signer_auth_keys) {
                    return Err(SubmitTransactionError::bad_request_with_code(
                        e.context("Encrypted transaction payload could not be verified"),
                        AptosErrorCode::InvalidInput,
                        ledger_info,
                    ));
                }
            },
        }
        Ok(())
    }

    // 校验 `EntryFunction` payload 中的模块名、函数名和类型参数格式。
    // 这不是 Move VM 执行前的完整语义检查，只防止明显格式错误的输入继续进入后续提交路径。
    fn validate_entry_function_payload_format(
        ledger_info: &LedgerInfo,
        payload: &EntryFunction,
    ) -> Result<(), SubmitTransactionError> {
        verify_module_identifier(payload.module().name().as_str())
            .context("Transaction entry function module invalid")
            .map_err(|err| {
                SubmitTransactionError::bad_request_with_code(
                    err,
                    AptosErrorCode::InvalidInput,
                    ledger_info,
                )
            })?;

        verify_function_identifier(payload.function().as_str())
            .context("Transaction entry function name invalid")
            .map_err(|err| {
                SubmitTransactionError::bad_request_with_code(
                    err,
                    AptosErrorCode::InvalidInput,
                    ledger_info,
                )
            })?;
        for arg in payload.ty_args() {
            let arg: MoveType = arg.into();
            arg.verify(0)
                .context("Transaction entry function type arg invalid")
                .map_err(|err| {
                    SubmitTransactionError::bad_request_with_code(
                        err,
                        AptosErrorCode::InvalidInput,
                        ledger_info,
                    )
                })?;
        }
        Ok(())
    }

    /// 从请求载荷解析一批 `SignedTransaction`。
    ///
    /// batch 中每笔交易独立转换和校验；JSON 路径把错误位置带入上下文，方便客户端定位第几个元素失败。
    /// 该函数不负责 batch 大小限制，调用方会在解析后按配置上限拒绝过大的请求。
    fn get_signed_transactions_batch(
        &self,
        ledger_info: &LedgerInfo,
        data: SubmitTransactionsBatchPost,
    ) -> Result<Vec<SignedTransaction>, SubmitTransactionError> {
        match data {
            SubmitTransactionsBatchPost::Bcs(data) => {
                let signed_transactions: Vec<SignedTransaction> =
                    bcs::from_bytes_with_limit(&data.0, Self::MAX_SIGNED_TRANSACTION_DEPTH)
                        .context("Failed to deserialize input into SignedTransaction")
                        .map_err(|err| {
                            SubmitTransactionError::bad_request_with_code(
                                err,
                                AptosErrorCode::InvalidInput,
                                ledger_info,
                            )
                        })?;
                // BCS 反序列化后逐笔校验 payload，防止 batch 中夹带已废弃或格式非法的交易。
                for signed_transaction in signed_transactions.iter() {
                    self.validate_signed_transaction_payload(ledger_info, signed_transaction)?;
                }
                Ok(signed_transactions)
            }
            SubmitTransactionsBatchPost::Json(data) => data
                .0
                .into_iter()
                .enumerate()
                .map(|(index, txn)| {
                    self.context.latest_state_view_poem(ledger_info)?
                        .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
                        .try_into_signed_transaction_poem(txn, self.context.chain_id())
                        .context(format!("Failed to create SignedTransaction from SubmitTransactionRequest at position {}", index))
                        .map_err(|err| {
                            SubmitTransactionError::bad_request_with_code(
                                err,
                                AptosErrorCode::InvalidInput,
                                ledger_info,
                            )
                        })
                        .and_then(|signed_transaction| {
                            self.validate_signed_transaction_payload(ledger_info, &signed_transaction)?;
                            Ok(signed_transaction)
                        })
                })
                .collect(),
        }
    }

    /// 提交单笔交易到 mempool，并把 mempool 状态码转换为 API 错误模型。
    ///
    /// `Context::submit_transaction()` 通过 channel/oneshot 与 mempool 主任务交互；API 层不持有交易的最终状态。
    /// `Accepted` 只表示交易被本地 mempool 接收，其他状态会映射为客户端可理解的错误码。
    async fn create_internal(&self, txn: SignedTransaction) -> Result<(), AptosError> {
        let (mempool_status, vm_status_opt) = self
            .context
            .submit_transaction(txn)
            .await
            .context("Mempool failed to initially evaluate submitted transaction")
            .map_err(|err| {
                aptos_api_types::AptosError::new_with_error_code(err, AptosErrorCode::InternalError)
            })?;
        match mempool_status.code {
            MempoolStatusCode::Accepted => Ok(()),
            MempoolStatusCode::MempoolIsFull | MempoolStatusCode::TooManyTransactions => {
                Err(AptosError::new_with_error_code(
                    &mempool_status.message,
                    AptosErrorCode::MempoolIsFull,
                ))
            },
            MempoolStatusCode::VmError => {
                if let Some(status) = vm_status_opt {
                    Err(AptosError::new_with_vm_status(
                        format!(
                            "Invalid transaction: Type: {:?} Code: {:?}",
                            status.status_type(),
                            status
                        ),
                        AptosErrorCode::VmError,
                        status,
                    ))
                } else {
                    Err(AptosError::new_with_vm_status(
                        "Invalid transaction: unknown",
                        AptosErrorCode::VmError,
                        StatusCode::UNKNOWN_STATUS,
                    ))
                }
            },
            MempoolStatusCode::InvalidSeqNumber => Err(AptosError::new_with_error_code(
                mempool_status.message,
                AptosErrorCode::SequenceNumberTooOld,
            )),
            MempoolStatusCode::InvalidUpdate => Err(AptosError::new_with_error_code(
                mempool_status.message,
                AptosErrorCode::InvalidTransactionUpdate,
            )),
            MempoolStatusCode::UnknownStatus => Err(AptosError::new_with_error_code(
                format!("Transaction was rejected with status {}", mempool_status,),
                AptosErrorCode::InternalError,
            )),
            MempoolStatusCode::RejectedByFilter => Err(AptosError::new_with_error_code(
                mempool_status.message,
                AptosErrorCode::RejectedByFilter,
            )),
            MempoolStatusCode::RateLimited => Err(AptosError::new_with_error_code(
                mempool_status.message,
                AptosErrorCode::RateLimited,
            )),
        }
    }

    /// 提交单笔交易并根据响应格式生成 HTTP 响应。
    ///
    /// JSON 路径额外渲染 `PendingTransaction`，让客户端直接获得 hash；BCS 路径为了效率只返回空成功载荷，
    /// 客户端可自行对原始交易求 hash。
    async fn create(
        &self,
        accept_type: &AcceptType,
        ledger_info: &LedgerInfo,
        txn: SignedTransaction,
    ) -> SubmitTransactionResult<PendingTransaction> {
        match self.create_internal(txn.clone()).await {
            Ok(()) => match accept_type {
                AcceptType::Json => {
                    let state_view = self
                        .context
                        .latest_state_view()
                        .context("Failed to read latest state checkpoint from DB")
                        .map_err(|e| {
                            SubmitTransactionError::internal_with_code(
                                e,
                                AptosErrorCode::InternalError,
                                ledger_info,
                            )
                        })?;

                    // JSON 响应返回 pending transaction，方便用户立即拿到与本次提交关联的 hash。
                    let pending_txn = state_view
                            .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
                            .try_into_pending_transaction_poem(txn)
                            .context("Failed to build PendingTransaction from mempool response, even though it said the request was accepted")
                            .map_err(|err| SubmitTransactionError::internal_with_code(
                                err,
                                AptosErrorCode::InternalError,
                                ledger_info,
                            ))?;
                    SubmitTransactionResponse::try_from_json((
                        pending_txn,
                        ledger_info,
                        SubmitTransactionResponseStatus::Accepted,
                    ))
                },
                // BCS 响应不返回 pending transaction：二进制请求方已经拥有原交易，重新返回不会增加信息量。
                // 需要 hash 时，客户端可以直接对原交易求 hash。
                AcceptType::Bcs => SubmitTransactionResponse::try_from_bcs((
                    (),
                    ledger_info,
                    SubmitTransactionResponseStatus::Accepted,
                )),
            },
            Err(error) => match error.error_code {
                AptosErrorCode::InternalError => Err(
                    SubmitTransactionError::internal_from_aptos_error(error, ledger_info),
                ),
                AptosErrorCode::VmError
                | AptosErrorCode::SequenceNumberTooOld
                | AptosErrorCode::InvalidTransactionUpdate => Err(
                    SubmitTransactionError::bad_request_from_aptos_error(error, ledger_info),
                ),
                AptosErrorCode::MempoolIsFull => Err(
                    SubmitTransactionError::insufficient_storage_from_aptos_error(
                        error,
                        ledger_info,
                    ),
                ),
                _ => Err(SubmitTransactionError::internal_from_aptos_error(
                    error,
                    ledger_info,
                )),
            },
        }
    }

    /// 批量提交交易并聚合每笔失败信息。
    ///
    /// batch 不具备事务性：某笔失败不会回滚已经进入 mempool 的其他交易。全部失败时返回输入错误；
    /// 部分失败时用 `AcceptedPartial` 表示客户端需要检查失败列表。
    async fn create_batch(
        &self,
        accept_type: &AcceptType,
        ledger_info: &LedgerInfo,
        txns: Vec<SignedTransaction>,
    ) -> SubmitTransactionsBatchResult<TransactionsBatchSubmissionResult> {
        // 逐笔提交并记录失败位置；成功交易已经交给 mempool，后续不会因同批其他交易失败而回滚。
        let mut txn_failures = Vec::new();
        for (idx, txn) in txns.iter().enumerate() {
            if let Err(error) = self.create_internal(txn.clone()).await {
                txn_failures.push(TransactionsBatchSingleSubmissionFailure {
                    error,
                    transaction_index: idx,
                })
            }
        }

        // 根据失败数量选择响应状态：全部成功、部分成功或全部失败。
        let response_status = if txn_failures.is_empty() {
            SubmitTransactionsBatchResponseStatus::Accepted
        } else if txn_failures.len() == txns.len() {
            return Err(SubmitTransactionError::bad_request_with_code(
                "All transactions submitted were invalid.",
                AptosErrorCode::InvalidInput,
                ledger_info,
            ));
        } else {
            SubmitTransactionsBatchResponseStatus::AcceptedPartial
        };

        SubmitTransactionsBatchResponse::try_from_rust_value((
            TransactionsBatchSubmissionResult {
                transaction_failures: txn_failures,
            },
            ledger_info,
            response_status,
            accept_type,
        ))
    }

    // TODO: 该函数仍大量依赖 `aptos_types`，后续可直接构造本地 API 类型，减少在
    // `render_transactions` 中来回转换核心类型的成本。
    /// 在 VM 中模拟执行交易。
    ///
    /// 注意：为保持向后兼容，虽然模拟请求只可能产生一笔用户交易，这里仍返回 `Vec<UserTransaction>`。
    /// 模拟不会写入存储，返回的状态 hash 会被填为零值。
    pub fn simulate(
        &self,
        accept_type: &AcceptType,
        ledger_info: LedgerInfo,
        txn: SignedTransaction,
    ) -> SimulateTransactionResult<Vec<UserTransaction>> {
        // 调用方必须提交无效签名。若允许有效签名进入模拟路径，恶意中间方可能把同一交易重新提交到真实执行路径。
        if txn.verify_signature().is_ok() {
            return Err(SubmitTransactionError::bad_request_with_code(
                "Simulated transactions must not have a valid signature",
                AptosErrorCode::InvalidInput,
                &ledger_info,
            ));
        }

        if txn
            .raw_transaction_ref()
            .payload_ref()
            .is_encrypted_variant()
        {
            return Err(SubmitTransactionError::bad_request_with_code(
                "Encrypted transactions cannot be simulated",
                AptosErrorCode::InvalidInput,
                &ledger_info,
            ));
        }

        // 使用最新状态视图创建 simulation VM 并执行交易；该执行不会提交 write set。
        let state_view = self.context.latest_state_view_poem(&ledger_info)?;
        let (vm_status, output) =
            AptosSimulationVM::create_vm_and_simulate_signed_transaction(&txn, &state_view);
        let version = ledger_info.version();

        // 为模拟输出合并所有已知状态，即使某些状态在真实链上输出中通常不会暴露，也要保留给客户端诊断。
        let exe_status = ExecutionStatus::conmbine_vm_status_for_simulation(
            output.auxiliary_data(),
            output.status().clone(),
        );

        let stats_key = match txn.payload() {
            TransactionPayload::Script(_) => {
                format!("Script::{}", txn.committed_hash()).to_string()
            },
            TransactionPayload::ModuleBundle(_) => "ModuleBundle::unknown".to_string(),
            TransactionPayload::EntryFunction(entry_function) => FunctionStats::function_to_key(
                entry_function.module(),
                &entry_function.function().into(),
            ),
            TransactionPayload::Multisig(multisig) => {
                if let Some(payload) = &multisig.transaction_payload {
                    match payload {
                        MultisigTransactionPayload::EntryFunction(entry_function) => {
                            FunctionStats::function_to_key(
                                entry_function.module(),
                                &entry_function.function().into(),
                            )
                        },
                        MultisigTransactionPayload::Script(_) => {
                            format!("Multisig::Script::{}", txn.committed_hash()).to_string()
                        },
                    }
                } else {
                    "Multisig::unknown".to_string()
                }
            },
            TransactionPayload::Payload(TransactionPayloadInner::V1 {
                executable,
                extra_config,
            }) => {
                let mut stats_key: String = "V2::".to_string();
                if extra_config.is_multisig() {
                    stats_key += "Multisig::";
                };
                if extra_config.is_orderless() {
                    stats_key += "Orderless::";
                }
                if let TransactionExecutable::Script(_) = executable {
                    stats_key += format!("Script::{}", txn.committed_hash()).as_str();
                } else if let TransactionExecutable::EntryFunction(entry_function) = executable {
                    stats_key += FunctionStats::function_to_key(
                        entry_function.module(),
                        &entry_function.function().into(),
                    )
                    .as_str();
                } else if let TransactionExecutable::Empty = executable {
                    stats_key += "unknown";
                };
                stats_key
            },
            TransactionPayload::EncryptedPayload(_) => {
                unreachable!("Encrypted transactions must not be simulated")
            },
        };
        self.context
            .simulate_txn_stats()
            .increment(stats_key, output.gas_used());

        // 根据模拟输出组装一笔伪 on-chain transaction。
        // 因为没有真实提交，所有状态 hash 和 accumulator root 都填零，客户端不能把它们用于证明。
        let txn = aptos_types::transaction::Transaction::UserTransaction(txn);
        let zero_hash = aptos_crypto::HashValue::zero();
        let info = aptos_types::transaction::TransactionInfo::new(
            txn.committed_hash(),
            zero_hash,
            zero_hash,
            None,
            output.gas_used(),
            exe_status,
            None,
        );
        let mut events = output.events().to_vec();
        let _ = self
            .context
            .translate_v2_to_v1_events_for_simulation(&mut events);

        let simulated_txn = TransactionOnChainData {
            version,
            transaction: txn,
            info,
            events,
            accumulator_root_hash: zero_hash,
            changes: output.write_set().clone(),
        };

        let result = match accept_type {
            AcceptType::Json => {
                let transactions = self
                    .context
                    .render_transactions_non_sequential(&ledger_info, vec![simulated_txn])?;

                // 模拟端点只接受用户交易，因此这里把渲染后的 `Vec<Transaction>` 解包为 `Vec<UserTransaction>`。
                let mut user_transactions = Vec::new();
                for transaction in transactions.into_iter() {
                    match transaction {
                        Transaction::UserTransaction(mut user_txn) => {
                            match &vm_status {
                                VMStatus::Error {
                                    message: Some(msg), ..
                                }
                                | VMStatus::ExecutionFailure {
                                    message: Some(msg), ..
                                } => {
                                    user_txn.info.vm_status +=
                                        format!("\nExecution failed with message: {}", msg)
                                            .as_str();
                                },
                                _ => (),
                            }
                            user_transactions.push(user_txn);
                        },
                        _ => {
                            return Err(SubmitTransactionError::internal_with_code(
                                "Simulation transaction resulted in a non-UserTransaction",
                                AptosErrorCode::InternalError,
                                &ledger_info,
                            ))
                        },
                    }
                }
                BasicResponse::try_from_json((
                    user_transactions,
                    &ledger_info,
                    BasicResponseStatus::Ok,
                ))
            },
            AcceptType::Bcs => {
                BasicResponse::try_from_bcs((simulated_txn, &ledger_info, BasicResponseStatus::Ok))
            },
        };

        result.map(|r| r.with_gas_used(Some(output.gas_used())))
    }

    /// 把提交请求编码为待签名的 BCS message bytes。
    ///
    /// 该函数只支持 JSON 响应，因为端点本身用于帮助缺少 BCS 支持的客户端获取待签名 bytes。
    pub fn get_signing_message(
        &self,
        accept_type: &AcceptType,
        request: EncodeSubmissionRequest,
    ) -> BasicResult<HexEncodedBytes> {
        // 如果客户端已经请求 BCS，就说明它大概率具备本地 BCS 能力；这里拒绝以避免鼓励绕远路签名。
        if accept_type == &AcceptType::Bcs {
            return Err(BasicError::bad_request_with_code_no_info(
                "BCS is not supported for encode submission",
                AptosErrorCode::BcsNotSupported,
            ));
        }

        let ledger_info = self.context.get_latest_ledger_info()?;
        let state_view = self.context.latest_state_view_poem(&ledger_info)?;
        let raw_txn: RawTransaction = state_view
            .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
            .try_into_raw_transaction_poem(request.transaction, self.context.chain_id())
            .context("The given transaction is invalid")
            .map_err(|err| {
                BasicError::bad_request_with_code(err, AptosErrorCode::InvalidInput, &ledger_info)
            })?;

        let raw_message = match request.secondary_signers {
            Some(secondary_signer_addresses) => signing_message(
                &RawTransactionWithData::new_multi_agent(
                    raw_txn,
                    secondary_signer_addresses
                        .into_iter()
                        .map(|v| v.into())
                        .collect(),
                ),
            )
            .context("Invalid transaction to generate signing message")
            .map_err(|err| {
                BasicError::bad_request_with_code(err, AptosErrorCode::InvalidInput, &ledger_info)
            })?,
            None => raw_txn
                .signing_message()
                .context("Invalid transaction to generate signing message")
                .map_err(|err| {
                    BasicError::bad_request_with_code(
                        err,
                        AptosErrorCode::InvalidInput,
                        &ledger_info,
                    )
                })?,
        };

        BasicResponse::try_from_json((
            HexEncodedBytes::from(raw_message),
            &ledger_info,
            BasicResponseStatus::Ok,
        ))
    }

    fn list_auxiliary_infos(
        &self,
        accept_type: &AcceptType,
        page: Page,
    ) -> BasicResultWith404<Vec<PersistedAuxiliaryInfo>> {
        let latest_ledger_info = self.context.get_latest_ledger_info()?;
        let ledger_version = latest_ledger_info.ledger_version;

        let limit = page.limit(&latest_ledger_info)?;
        let start_version = page.compute_start(limit, ledger_version.0, &latest_ledger_info)?;

        // 使用存储迭代器批量读取，避免为连续 version 范围发起多次独立 DB 查询。
        let iterator = self
            .context
            .db
            .get_persisted_auxiliary_info_iterator(start_version, limit as usize)
            .context("Failed to get auxiliary info iterator from storage")
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &latest_ledger_info,
                )
            })?;

        let mut raw_auxiliary_infos = Vec::new();
        for result in iterator {
            let raw_aux_info = result
                .context("Failed to read auxiliary info from iterator")
                .map_err(|err| {
                    BasicErrorWith404::internal_with_code(
                        err,
                        AptosErrorCode::InternalError,
                        &latest_ledger_info,
                    )
                })?;
            raw_auxiliary_infos.push(raw_aux_info);
        }

        match accept_type {
            AcceptType::Json => {
                // JSON 路径转换成 API 类型，便于后续扩展字段并保持用户友好。
                let api_auxiliary_infos: Vec<PersistedAuxiliaryInfo> = raw_auxiliary_infos
                    .into_iter()
                    .map(PersistedAuxiliaryInfo::from)
                    .collect();
                BasicResponse::try_from_json((
                    api_auxiliary_infos,
                    &latest_ledger_info,
                    BasicResponseStatus::Ok,
                ))
            },
            AcceptType::Bcs => {
                // BCS 路径保留原始核心类型，保持向后兼容和 versioned enum 语义。
                BasicResponse::try_from_bcs((
                    raw_auxiliary_infos,
                    &latest_ledger_info,
                    BasicResponseStatus::Ok,
                ))
            },
        }
    }
}

fn override_gas_parameters(
    signed_txn: &SignedTransaction,
    max_gas_amount: Option<u64>,
    gas_unit_price: Option<u64>,
) -> SignedTransaction {
    let payload = signed_txn.payload();

    let raw_txn = RawTransaction::new(
        signed_txn.sender(),
        signed_txn.sequence_number(),
        payload.clone(),
        max_gas_amount.unwrap_or_else(|| signed_txn.max_gas_amount()),
        gas_unit_price.unwrap_or_else(|| signed_txn.gas_unit_price()),
        signed_txn.expiration_timestamp_secs(),
        signed_txn.chain_id(),
    );

    // TODO: 检查签名是否为空签名；这能帮助下游更早发现误把真实可执行交易送入模拟参数重写路径。
    SignedTransaction::new_signed_transaction(raw_txn, signed_txn.authenticator())
}

enum GetByVersionResponse {
    VersionTooNew,
    VersionTooOld,
    Found(TransactionData),
}
