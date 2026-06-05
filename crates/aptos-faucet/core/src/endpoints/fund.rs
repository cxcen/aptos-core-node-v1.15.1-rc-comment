// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{
    errors::{AptosTapError, AptosTapErrorResponse},
    ApiTags,
};
use crate::{
    bypasser::{Bypasser, BypasserTrait},
    checkers::{Checker, CheckerData, CheckerTrait, CompleteData},
    endpoints::AptosTapErrorCode,
    firebase_jwt::jwt_sub,
    funder::{Funder, FunderTrait},
    helpers::{get_current_time_secs, transaction_hashes},
};
use aptos_logger::info;
use aptos_sdk::{
    crypto::{ed25519::Ed25519PublicKey, ValidCryptoMaterialStringExt},
    types::{
        account_address::AccountAddress,
        transaction::{authenticator::AuthenticationKey, SignedTransaction},
    },
};
use poem::{http::HeaderMap, web::RealIp};
use poem_openapi::{
    payload::{Json, PlainText},
    ApiResponse, Object, OpenApi,
};
use std::sync::Arc;
use tokio::sync::{Semaphore, SemaphorePermit};

#[derive(Clone, Debug, Default, Object)]
pub struct FundRequest {
    /// 请求注资数量。未设置时使用 Funder/asset 的默认数量；设置后会与配置的
    /// 最大值取较小者。
    pub amount: Option<u64>,

    /// 与 `address` / `pub_key` 三选一，用于推导接收账户。
    pub auth_key: Option<String>,

    /// 与 `auth_key` / `pub_key` 三选一，用于指定接收账户地址。
    pub address: Option<String>,

    /// 与 `auth_key` / `address` 三选一，用于通过公钥推导接收账户。
    pub pub_key: Option<String>,
}

#[derive(Clone, Debug, Object)]
pub struct FundResponse {
    pub txn_hashes: Vec<String>,
}

impl FundRequest {
    pub fn receiver(&self) -> Option<AccountAddress> {
        if let Some(auth_key) = self.auth_key.as_ref() {
            return match AccountAddress::from_hex_literal(auth_key) {
                Ok(auth_key) => Some(auth_key),
                Err(_) => AccountAddress::from_hex(auth_key).ok(),
            };
        }
        if let Some(address) = self.address.as_ref() {
            return match AccountAddress::from_hex_literal(address) {
                Ok(address) => Some(address),
                Err(_) => AccountAddress::from_hex(address).ok(),
            };
        }
        if let Some(pub_key) = self.pub_key.as_ref() {
            return match Ed25519PublicKey::from_encoded_string(pub_key) {
                Ok(pub_key) => Some(AuthenticationKey::ed25519(&pub_key).account_address()),
                Err(_) => None,
            };
        }
        None
    }
}

impl std::fmt::Display for FundRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "<Fund {:?} to {:?}>", self.amount, self.receiver())
    }
}

pub struct FundApi {
    pub components: Arc<FundApiComponents>,
}

#[OpenApi]
impl FundApi {
    /// 给账户注资。
    ///
    /// 该端点先解析源 IP、header 和接收账户，再运行 Bypasser/Checker，最后
    /// 调用配置的 Funder。Funder 类型决定真实行为：FakeFunder 不提交交易，
    /// MintFunder 提交 mint 交易，TransferFunder 提交转账交易。
    #[oai(
        path = "/fund",
        method = "post",
        operation_id = "fund",
        tag = "ApiTags::Fund"
    )]
    async fn fund(
        &self,
        fund_request: Json<FundRequest>,
        asset: poem_openapi::param::Query<Option<String>>,
        // Poem 通过 FromRequest 自动解析真实源 IP，会考虑 X-Forwarded-IP
        // 和 X-Real-IP。
        source_ip: RealIp,
        // 同样通过 FromRequest 取得请求 header。
        header_map: &HeaderMap,
    ) -> poem::Result<Json<FundResponse>, AptosTapErrorResponse> {
        let txns = self
            .components
            .fund_inner(fund_request.0, source_ip, header_map, false, asset.0)
            .await?;
        Ok(Json(FundResponse {
            txn_hashes: get_hashes(&txns),
        }))
    }

    /// 检查请求是否具备注资资格。
    ///
    /// 该端点复用 `/fund` 的预处理和 checker 流程，但以 `dry_run`/`check_only`
    /// 执行，不写入限流/存储状态，也不会提交真实交易。请求有效时返回空 200，
    /// 无效时返回带原因的 400/403。
    #[oai(
        path = "/is_eligible",
        method = "post",
        operation_id = "is_eligible",
        tag = "ApiTags::Fund"
    )]
    async fn is_eligible(
        &self,
        fund_request: Json<FundRequest>,
        asset: poem_openapi::param::Query<Option<String>>,
        // Poem 通过 FromRequest 自动解析真实源 IP，会考虑 X-Forwarded-IP
        // 和 X-Real-IP。
        source_ip: RealIp,
        // 同样通过 FromRequest 取得请求 header。
        header_map: &HeaderMap,
    ) -> poem::Result<(), AptosTapErrorResponse> {
        let (checker_data, bypass, _semaphore_permit) = self
            .components
            .preprocess_request(&fund_request.0, source_ip, header_map, true)
            .await?;

        if bypass {
            return Ok(());
        }

        // 以 `check_only` 调用 Funder，只执行 Funder 自身前置检查，不提交交易；
        // asset 直接透传，未设置时由 Funder 使用默认 asset。
        self.components
            .funder
            .fund(
                fund_request.amount,
                checker_data.receiver,
                asset.0,
                true,
                bypass,
            )
            .await?;

        Ok(())
    }
}

pub struct FundApiComponents {
    /// Bypasser 列表先于 Checker 运行；任意一个返回 true，请求就无条件跳过
    /// Checker 和 checker 存储写入。
    pub bypassers: Vec<Bypasser>,

    /// Checker 列表按 `cost()` 排序运行；任意 Checker 返回拒绝原因，请求会
    /// 根据配置立即返回或继续收集更多拒绝原因。
    pub checkers: Vec<Checker>,

    /// 真正执行 Fake/Mint/Transfer 注资语义的组件。
    pub funder: Arc<Funder>,

    /// 是否在首个 Checker 返回拒绝原因后立即停止后续 Checker。
    pub return_rejections_early: bool,

    /// 并发请求上限；拿不到 permit 时直接返回 `ServerOverloaded`。
    pub concurrent_requests_semaphore: Option<Arc<Semaphore>>,
}

impl FundApiComponents {
    /// `/fund` 和 `/is_eligible` 共用的预处理：获取并校验源 IP、解析接收账户、
    /// 获取并发 permit，随后先运行 Bypasser，再运行 Checker。返回值中的
    /// bool 表示是否被 Bypasser 短路；短路后不会再执行 Checker 或写 checker
    /// 状态。
    async fn preprocess_request(
        &self,
        fund_request: &FundRequest,
        source_ip: RealIp,
        header_map: &HeaderMap,
        dry_run: bool,
    ) -> poem::Result<(CheckerData, bool, Option<SemaphorePermit<'_>>), AptosTapError> {
        let permit = match &self.concurrent_requests_semaphore {
            Some(semaphore) => match semaphore.try_acquire() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    return Err(AptosTapError::new(
                        "Server overloaded, please try again later".to_string(),
                        AptosTapErrorCode::ServerOverloaded,
                    ))
                },
            },
            None => None,
        };

        let source_ip = match source_ip.0 {
            Some(ip) => ip,
            None => {
                return Err(AptosTapError::new(
                    "No source IP found in the request".to_string(),
                    AptosTapErrorCode::SourceIpMissing,
                ))
            },
        };

        let receiver = match fund_request.receiver() {
            Some(receiver) => receiver,
            None => {
                return Err(AptosTapError::new(
                    "Account address, auth key, or pub key must be provided and valid".to_string(),
                    AptosTapErrorCode::InvalidRequest,
                ))
            },
        };

        let checker_data = CheckerData {
            receiver,
            source_ip,
            headers: Arc::new(header_map.clone()),
            time_request_received_secs: get_current_time_secs(),
        };

        // 先判断是否满足绕过条件；一旦命中，后续 checker 和存储写入全部跳过。
        for bypasser in &self.bypassers {
            if bypasser
                .request_can_bypass(checker_data.clone())
                .await
                .map_err(|e| {
                    AptosTapError::new_with_error_code(e, AptosTapErrorCode::BypasserError)
                })?
            {
                info!(
                    "Allowing request from {} to bypass checks / storage",
                    source_ip
                );
                return Ok((checker_data, true, permit));
            }
        }

        // 未绕过时按启动期排序后的顺序执行 checker，收集业务拒绝原因。
        let mut rejection_reasons = Vec::new();
        for checker in &self.checkers {
            rejection_reasons.extend(checker.check(checker_data.clone(), dry_run).await.map_err(
                |e| AptosTapError::new_with_error_code(e, AptosTapErrorCode::CheckerError),
            )?);
            if !rejection_reasons.is_empty() && self.return_rejections_early {
                break;
            }
        }

        if !rejection_reasons.is_empty() {
            return Err(AptosTapError::new(
                format!("Request rejected by {} checkers", rejection_reasons.len()),
                AptosTapErrorCode::Rejected,
            )
            .rejection_reasons(rejection_reasons));
        }

        Ok((checker_data, false, permit))
    }

    async fn fund_inner(
        &self,
        fund_request: FundRequest,
        // Poem 通过 FromRequest 自动解析真实源 IP，会考虑 X-Forwarded-IP
        // 和 X-Real-IP。
        source_ip: RealIp,
        // 同样通过 FromRequest 取得请求 header。
        header_map: &HeaderMap,
        dry_run: bool,
        asset: Option<String>,
    ) -> poem::Result<Vec<SignedTransaction>, AptosTapError> {
        let (checker_data, bypass, _semaphore_permit) = self
            .preprocess_request(&fund_request, source_ip, header_map, dry_run)
            .await?;

        // 进入真实注资路径；asset 未设置时由 Funder 使用配置的默认 asset。
        let asset_for_logging = asset.clone();
        let fund_result = self
            .funder
            .fund(
                fund_request.amount,
                checker_data.receiver,
                asset,
                false,
                bypass,
            )
            .await;

        // 如果错误发生在构造/提交交易之前，交易哈希列表可能为空。
        let txn_hashes = match &fund_result {
            Ok(txns) => transaction_hashes(&txns.iter().collect::<Vec<&SignedTransaction>>()),
            Err(e) => e.txn_hashes.to_vec(),
        };

        // 记录 middleware 拿不到的业务字段，例如 JWT sub、接收账户和交易哈希。
        info!(
            source_ip = checker_data.source_ip,
            jwt_sub = jwt_sub(checker_data.headers.clone()).ok(),
            address = checker_data.receiver,
            requested_amount = fund_request.amount,
            asset = asset_for_logging,
            txn_hashes = txn_hashes,
            success = fund_result.is_ok(),
        );

        // 未 bypass 的请求才执行 checker complete。complete 失败可能导致限流
        // 或存储状态不一致，因此作为 CheckerError 返回。
        if !bypass {
            let response_is_500 = match &fund_result {
                Ok(_) => false,
                Err(e) => e.error_code.status().is_server_error(),
            };
            let complete_data = CompleteData {
                checker_data,
                txn_hashes: txn_hashes.clone(),
                response_is_500,
            };
            for checker in &self.checkers {
                checker.complete(complete_data.clone()).await.map_err(|e| {
                    AptosTapError::new_with_error_code(e, AptosTapErrorCode::CheckerError)
                })?;
            }
        }

        fund_result
    }
}

/////////////////////////////////////////////////////////////////
/// legacy `/mint` 端点相关类型。
/////////////////////////////////////////////////////////////////

#[derive(serde::Deserialize)]
pub struct MintRequest {
    amount: Option<u64>,
    auth_key: Option<String>,
    address: Option<String>,
    pub_key: Option<String>,
    return_txns: Option<bool>,
}

// 仅供 legacy `/mint` 端点使用。
#[derive(Debug, ApiResponse)]
pub enum MintResponse {
    #[oai(status = "200")]
    SubmittedTxnHashes(Json<Vec<String>>),

    // `Vec<SignedTransaction>` BCS 序列化后的十六进制字符串。
    #[oai(status = "200")]
    SubmittedTxns(PlainText<String>),
}

/// 为兼容旧 faucet 保留的 `/mint` 端点；它不进入 OpenAPI spec，而是在路由中
/// 单独挂载。
#[poem::handler]
pub async fn mint(
    fund_api_components: poem::web::Data<&Arc<FundApiComponents>>,
    poem::web::Query(MintRequest {
        amount,
        auth_key,
        address,
        pub_key,
        return_txns,
    }): poem::web::Query<MintRequest>,
    // Poem 通过 FromRequest 自动解析真实源 IP，会考虑 X-Forwarded-IP
    // 和 X-Real-IP。
    source_ip: RealIp,
    // 同样通过 FromRequest 取得请求 header。
    header_map: &HeaderMap,
) -> poem::Result<MintResponse> {
    // legacy `/mint` 期望 plaintext 错误，因此只保留 AptosTapError message
    // 转成 anyhow；HTTP 状态码仍保留，但不会带 `/fund` 的 Retry-After 等 header。
    let fund_request = FundRequest {
        amount,
        auth_key,
        address,
        pub_key,
    };
    let txns = fund_api_components
        .0
        .fund_inner(fund_request, source_ip, header_map, false, None)
        .await
        .map_err(|e| {
            poem::Error::from((e.status_and_retry_after().0, anyhow::anyhow!(e.message)))
        })?;
    if return_txns.unwrap_or(false) {
        let txn_bcs =
            aptos_sdk::bcs::to_bytes(&txns).map_err(|e| poem::Error::from(anyhow::anyhow!(e)))?;
        let txn_bcs_hex = hex::encode(txn_bcs);
        Ok(MintResponse::SubmittedTxns(PlainText(txn_bcs_hex)))
    } else {
        Ok(MintResponse::SubmittedTxnHashes(Json(get_hashes(&txns))))
    }
}

/// 返回不带 `0x` 前缀的长交易哈希，兼容旧 faucet 响应格式。
fn get_hashes(txns: &[SignedTransaction]) -> Vec<String> {
    txns.iter().map(|t| t.committed_hash().to_hex()).collect()
}
