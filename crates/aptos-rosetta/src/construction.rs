// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Construction APIs。
//!
//! Rosetta construction API 把交易拆成跨链通用的多个步骤。它面向外部
//! Rosetta 客户端，不是 Aptos VM 的内部交易执行接口。完整流程见
//! [specifications](https://www.rosetta-api.org/docs/construction_api_introduction.html)。
//!
//! 本实现遵循以下流程：
//!
//! * Preprocess 基于 operations 生成 metadata 查询需求。
//! * Metadata 读取链上信息，例如 sequence number 和 gas 估算。
//! * Payloads 生成未签名交易和待签名 payload。
//! * 外部应用使用自己的私钥签名 payload。
//! * Combine 把签名和未签名交易组合成 signed transaction。
//! * Submit 把 signed transaction 提交到 Aptos REST API。
//!
//! 另外还有两个辅助 API：
//! * Derive：从 public key 推导账户地址。
//! * Hash：计算交易哈希，用于 mempool 或提交结果查询。
//!
//! 注意：offline API 不需要 fullnode 连接；metadata 和 submit 等 online API
//! 需要连接 fullnode。
//!

use crate::{
    common::{
        check_network, decode_bcs, decode_key, encode_bcs, find_fa_currency, get_account,
        handle_request, native_coin, parse_coin_currency, with_context,
    },
    error::{ApiError, ApiResult},
    types::{InternalOperation, *},
    RosettaContext,
};
use aptos_crypto::{
    ed25519::{Ed25519PublicKey, Ed25519Signature},
    signing_message, ValidCryptoMaterialStringExt,
};
use aptos_global_constants::adjust_gas_headroom;
use aptos_logger::debug;
use aptos_sdk::{move_types::language_storage::TypeTag, transaction_builder::TransactionFactory};
use aptos_types::{
    account_address::AccountAddress,
    chain_id::ChainId,
    transaction::{
        authenticator::AuthenticationKey, RawTransaction, SignedTransaction, TransactionPayload,
    },
};
use serde::de::DeserializeOwned;
use std::{
    convert::TryFrom,
    time::{SystemTime, UNIX_EPOCH},
};
use warp::Filter;

pub fn combine_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("construction" / "combine")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(construction_combine))
}

pub fn derive_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("construction" / "derive")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(construction_derive))
}

pub fn hash_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("construction" / "hash")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(construction_hash))
}

pub fn metadata_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("construction" / "metadata")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(construction_metadata))
}

pub fn parse_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("construction" / "parse")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(construction_parse))
}

pub fn payloads_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("construction" / "payloads")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(construction_payloads))
}

pub fn preprocess_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("construction" / "preprocess")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(construction_preprocess))
}

pub fn submit_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("construction" / "submit")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(construction_submit))
}

/// `/construction/combine` 命令（OFFLINE）。
///
/// 把签名与 raw transaction 组合成 signed transaction。
///
/// 当前仅支持原始 Ed25519 单签名账户。
///
/// [API Spec](https://www.rosetta-api.org/docs/ConstructionApi.html#constructioncombine)
async fn construction_combine(
    request: ConstructionCombineRequest,
    server_context: RosettaContext,
) -> ApiResult<ConstructionCombineResponse> {
    debug!("/construction/combine {:?}", request);
    check_network(request.network_identifier, &server_context)?;

    // 从请求中的 BCS 十六进制字符串解码未签名交易。
    let unsigned_txn: RawTransaction =
        decode_bcs(&request.unsigned_transaction, "UnsignedTransaction")?;

    // 当前只支持单签名者。
    // TODO: 支持 multi-agent / multi-signer。
    if request.signatures.len() != 1 {
        return Err(ApiError::UnsupportedSignatureCount(Some(
            request.signatures.len(),
        )));
    }

    let signature = &request.signatures[0];

    // 当前只接受 Ed25519 签名与 Edwards25519 public key。
    if signature.signature_type != SignatureType::Ed25519
        || signature.public_key.curve_type != CurveType::Edwards25519
    {
        return Err(ApiError::InvalidSignatureType);
    }

    // 解码 public key 和签名字节。
    let public_key: Ed25519PublicKey =
        decode_key(&signature.public_key.hex_bytes, "Ed25519PublicKey")?;
    let signature: Ed25519Signature = decode_key(&signature.hex_bytes, "Ed25519Signature")?;

    // 组合成 SignedTransaction，并以 BCS 十六进制字符串返回。
    let signed_txn = SignedTransaction::new(unsigned_txn, public_key, signature);

    Ok(ConstructionCombineResponse {
        signed_transaction: encode_bcs(&signed_txn)?,
    })
}

/// `/construction/derive` 命令（OFFLINE）。
///
/// 从 public key 推导账户地址。注意该推导只适合新账户；账户创建后，如果链上
/// 已发生 key rotation，调用方应同时提供账户地址和 key。
///
/// 如果账户完全由 Rosetta 管理，该推导通常有效；若账户使用其他 key 类型或
/// 已轮换 key，则可能与链上实际认证 key 不一致。
///
/// [API Spec](https://www.rosetta-api.org/docs/ConstructionApi.html#constructionderive)
async fn construction_derive(
    request: ConstructionDeriveRequest,
    server_context: RosettaContext,
) -> ApiResult<ConstructionDeriveResponse> {
    debug!("/construction/derive {:?}", request);
    check_network(request.network_identifier, &server_context)?;

    // 输入必须是 Ed25519 public key，只按 Aptos 原始 Ed25519 认证方案推导地址。
    let public_key: Ed25519PublicKey =
        decode_key(&request.public_key.hex_bytes, "Ed25519PublicKey")?;
    let address = AuthenticationKey::ed25519(&public_key).account_address();

    Ok(ConstructionDeriveResponse {
        account_identifier: AccountIdentifier::base_account(address),
    })
}

/// `/construction/hash` 命令（OFFLINE）。
///
/// 对 signed transaction 取哈希，得到 Rosetta TransactionIdentifier。
///
/// [API Spec](https://www.rosetta-api.org/docs/ConstructionApi.html#constructionhash)
async fn construction_hash(
    request: ConstructionHashRequest,
    server_context: RosettaContext,
) -> ApiResult<TransactionIdentifierResponse> {
    debug!("/construction/hash {:?}", request);
    check_network(request.network_identifier, &server_context)?;

    // 解码 SignedTransaction 并计算 committed hash；理论上可处理任意交易，
    // 但 Rosetta construction 期望的是 UserTransaction。
    let signed_transaction: SignedTransaction =
        decode_bcs(&request.signed_transaction, "SignedTransaction")?;

    Ok(TransactionIdentifierResponse {
        transaction_identifier: signed_transaction.committed_hash().into(),
    })
}

/// 对需要 operator 但请求未提供的 InternalOperation，从链上 staking store 中
/// 补齐 operator。
/// TODO: 移到 InternalOperation 上，不放在本文件。
async fn fill_in_operator(
    rest_client: &aptos_rest_client::Client,
    mut internal_operation: InternalOperation,
) -> ApiResult<InternalOperation> {
    // TODO: 重构下面重复的 staking store 查询逻辑。
    match &mut internal_operation {
        InternalOperation::SetOperator(op) => {
            // 未指定 old operator 且链上只有一个 staking contract 时，可自动使用它。
            if op.old_operator.is_none() {
                let store = rest_client
                    .get_account_resource_bcs::<Store>(op.owner, "0x1::staking_contract::Store")
                    .await?
                    .into_inner();
                let staking_contracts = store.staking_contracts;
                if staking_contracts.len() != 1 {
                    let operators: Vec<_> = staking_contracts
                        .iter()
                        .map(|(address, _)| *address)
                        .collect();
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Account has more than one operator, operator must be specified from: {:?}",
                        operators
                    ))));
                } else {
                    // 取唯一 staking contract 的 operator。
                    op.old_operator = Some(
                        staking_contracts
                            .first()
                            .map(|(address, _)| *address)
                            .unwrap(),
                    );
                }
            }
        },
        InternalOperation::SetVoter(op) => {
            // 未指定 operator 且链上只有一个 staking contract 时，可自动使用它。
            if op.operator.is_none() {
                let store = rest_client
                    .get_account_resource_bcs::<Store>(op.owner, "0x1::staking_contract::Store")
                    .await?
                    .into_inner();
                let staking_contracts = store.staking_contracts;
                if staking_contracts.len() != 1 {
                    let operators: Vec<_> = staking_contracts
                        .iter()
                        .map(|(address, _)| address)
                        .collect();
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Account has more than one operator, operator must be specified from: {:?}",
                        operators
                    ))));
                } else {
                    // 取唯一 staking contract 的 operator。
                    op.operator = Some(
                        staking_contracts
                            .first()
                            .map(|(address, _)| *address)
                            .unwrap(),
                    );
                }
            }
        },
        _ => {},
    }

    Ok(internal_operation)
}

/// 为 gas 估算模拟交易。
///
/// 仅支持 Aptos 原始 Ed25519 账户。
///
/// 未提供 max gas amount 时才需要模拟。
///
/// gas price 可由节点估算，也可由请求显式指定。
async fn simulate_transaction(
    rest_client: &aptos_rest_client::Client,
    chain_id: ChainId,
    options: &MetadataOptions,
    internal_operation: &InternalOperation,
    sequence_number: u64,
) -> ApiResult<(Amount, u64, u64)> {
    // 有缺失字段时通过模拟补全 metadata。
    let mut transaction_factory = TransactionFactory::new(chain_id);

    // 已提供 gas unit price 时不再估算。
    // TODO: 拆成独立函数。
    if let Some(gas_unit_price) = options.gas_price_per_unit.as_ref() {
        transaction_factory = transaction_factory.with_gas_unit_price(gas_unit_price.0);
    } else {
        let gas_estimation = rest_client.estimate_gas_price().await?.into_inner();

        // 根据优先级选择 gas 估算；旧节点没有 prioritized 字段时回退到普通估算。
        let mut gas_price = match options.gas_price_priority.unwrap_or_default() {
            GasPricePriority::Low => gas_estimation
                .deprioritized_gas_estimate
                .unwrap_or(gas_estimation.gas_estimate),
            GasPricePriority::Normal => gas_estimation.gas_estimate,
            GasPricePriority::High => gas_estimation
                .prioritized_gas_estimate
                .unwrap_or(gas_estimation.gas_estimate),
        };

        // 可在估算价格上应用百分比 multiplier。
        if let Some(gas_multiplier) = options.gas_price_multiplier {
            let gas_multiplier = gas_multiplier as u64;
            if let Some(multiplied_price) = gas_price.checked_mul(gas_multiplier) {
                gas_price = multiplied_price.saturating_div(100)
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Gas price multiplier {} causes overflow on the price",
                    gas_multiplier
                ))));
            }
        }

        transaction_factory = transaction_factory.with_gas_unit_price(gas_price);
    }

    // 构造用于模拟的 raw transaction。
    let (txn_payload, sender) = internal_operation.payload()?;
    let unsigned_transaction = transaction_factory
        .payload(txn_payload)
        .sender(sender)
        .sequence_number(sequence_number)
        .build();

    // 模拟需要 public key；请求必须在 metadata options 中提供。
    let public_key =
        if let Some(public_key) = options.public_keys.as_ref().and_then(|inner| inner.first()) {
            Ed25519PublicKey::from_encoded_string(&public_key.hex_bytes).map_err(|err| {
                ApiError::InvalidInput(Some(format!(
                    "Public key provided is not parsable {:?}",
                    err
                )))
            })?
        } else {
            return Err(ApiError::InvalidInput(Some(
                "Must provide public_keys for simulation otherwise it can't simulate!".to_string(),
            )));
        };

    // 使用全 0 dummy signature 签名，满足模拟 API 对 signed transaction 的要求。
    let signed_transaction = SignedTransaction::new(
        unsigned_transaction,
        public_key,
        Ed25519Signature::try_from([0u8; 64].as_ref()).expect("Zero signature should always work"),
    );

    // 通过模拟补齐当前缺失的字段。模拟通常会成功，除非：
    // 1. 交易本身无效，例如 signer 错误、余额不足等；
    // 2. 使用的 gas price（显式或估算）乘以最大 gas 后，账户无论如何都付不起。
    let response = rest_client
        .simulate_bcs_with_gas_estimation(&signed_transaction, true, false)
        .await?;

    let simulated_txn = response.inner();

    // 确认模拟消耗没有超过 API 返回的 max gas。
    if let Some(max_gas_amount) = options.max_gas_amount.as_ref() {
        if max_gas_amount.0 < simulated_txn.info.gas_used() {
            return Err(ApiError::MaxGasFeeTooLow(Some(format!(
                "Max gas amount {} is less than number of actual gas units used {}",
                max_gas_amount.0,
                simulated_txn.info.gas_used()
            ))));
        }
    }

    // 处理其他模拟失败消息，包括 out of gas；这通常意味着账户余额不足以按该
    // gas price 完成交易。
    let simulation_status = simulated_txn.info.status();
    if !simulation_status.is_success() {
        // TODO: 为 gas 不足场景提供更精确的错误消息。
        return Err(ApiError::InvalidInput(Some(format!(
            "Transaction failed to simulate with status: {:?}",
            simulation_status
        ))));
    }

    if let Some(user_txn) = simulated_txn.transaction.try_as_signed_user_txn() {
        // gas price 来自模拟；如果请求已提供，则模拟使用的就是该输入值。
        let simulated_gas_unit_price = user_txn.gas_unit_price();

        // 这两个值要么来自估算，要么来自原始输入，可以直接用于 metadata。
        let max_gas_amount = if let Some(max_gas_amount) = options.max_gas_amount.as_ref() {
            max_gas_amount.0
        } else {
            // 估算 max gas 时增加 headroom，提高真实提交成功率。
            adjust_gas_headroom(simulated_txn.info.gas_used(), user_txn.max_gas_amount())
        };

        // 用 gas price 乘以 max gas amount 得到建议费用。
        let suggested_fee = Amount::suggested_gas_fee(simulated_gas_unit_price, max_gas_amount);

        Ok((suggested_fee, simulated_gas_unit_price, max_gas_amount))
    } else {
        // 底层 API 不会模拟非 user transaction，因此正常不会发生。
        Err(ApiError::InternalError(Some(format!(
            "Transaction returned by API was not a user transaction: {:?}",
            simulated_txn.transaction
        ))))
    }
}

/// `/construction/metadata` 命令。
///
/// 读取构造交易所需的链上 metadata，例如 sequence number、gas price、max gas
/// 和建议费用。
///
/// [API Spec](https://www.rosetta-api.org/docs/ConstructionApi.html#constructionmetadata)
async fn construction_metadata(
    request: ConstructionMetadataRequest,
    server_context: RosettaContext,
) -> ApiResult<ConstructionMetadataResponse> {
    debug!("/construction/metadata {:?}", request);
    check_network(request.network_identifier, &server_context)?;

    let rest_client = server_context.rest_client()?;
    let address = request.options.internal_operation.sender();
    let response = get_account(&rest_client, address).await?;

    // 确认请求 network 与当前 Rosetta 实例匹配。
    if server_context.chain_id.id() != response.state().chain_id {
        return Err(ApiError::ChainIdMismatch);
    }

    // 请求未提供 sequence number 时，从 fullnode REST 读取。
    let sequence_number = if let Some(sequence_number) = request.options.sequence_number {
        sequence_number.0
    } else {
        response.inner().sequence_number
    };

    // set operator / set voter 缺少 operator 时，需要在 metadata 阶段读取链上状态补齐。
    let internal_operation = fill_in_operator(
        rest_client.as_ref(),
        request.options.internal_operation.clone(),
    )
    .await?;

    // max gas 和 gas price 都已提供时跳过模拟。
    let (suggested_fee, gas_unit_price, max_gas_amount) = simulate_transaction(
        rest_client.as_ref(),
        server_context.chain_id,
        &request.options,
        &internal_operation,
        sequence_number,
    )
    .await?;

    Ok(ConstructionMetadataResponse {
        metadata: ConstructionMetadata {
            sequence_number: sequence_number.into(),
            max_gas_amount: max_gas_amount.into(),
            gas_price_per_unit: gas_unit_price.into(),
            expiry_time_secs: request.options.expiry_time_secs,
            internal_operation,
        },
        suggested_fee: vec![suggested_fee],
    })
}

/// `/construction/parse` 命令（OFFLINE）。
///
/// 从 signed 或 unsigned transaction 中解析 Rosetta operations，用于校验
/// construction 流程是否按预期构造交易。
///
/// [API Spec](https://www.rosetta-api.org/docs/ConstructionApi.html#constructionparse)
async fn construction_parse(
    request: ConstructionParseRequest,
    server_context: RosettaContext,
) -> ApiResult<ConstructionParseResponse> {
    debug!("/construction/parse {:?}", request);
    check_network(request.network_identifier, &server_context)?;

    // signed transaction 可同时提取 signer 和 raw transaction。
    let metadata;
    let (account_identifier_signers, unsigned_txn) = if request.signed {
        let signed_txn: SignedTransaction = decode_bcs(&request.transaction, "SignedTransaction")?;
        metadata = Some(ConstructionParseMetadata {
            unsigned_transaction: None,
            signed_transaction: Some(signed_txn.clone()),
        });
        let mut account_identifier_signers: Vec<_> =
            vec![AccountIdentifier::base_account(signed_txn.sender())];

        for account in signed_txn.authenticator().secondary_signer_addresses() {
            account_identifier_signers.push(AccountIdentifier::base_account(account))
        }

        (
            Some(account_identifier_signers),
            signed_txn.into_raw_transaction(),
        )
    } else {
        // unsigned transaction 只能提取 raw transaction。
        let unsigned_txn: RawTransaction = decode_bcs(&request.transaction, "UnsignedTransaction")?;
        metadata = Some(ConstructionParseMetadata {
            unsigned_transaction: Some(unsigned_txn.clone()),
            signed_transaction: None,
        });
        (None, unsigned_txn)
    };

    // sender 应始终存在，即使交易尚未签名。
    let sender = unsigned_txn.sender();

    // 这里需要手工匹配 entry function 并转换成 Rosetta operations。
    // TODO: 集中管理 operation -> entry function 与 entry function -> operation 的双向转换。
    let operations = match unsigned_txn.into_payload() {
        TransactionPayload::EntryFunction(inner) => {
            let (module, function_name, type_args, args) = inner.into_inner();

            match (
                *module.address(),
                module.name().as_str(),
                function_name.as_str(),
            ) {
                (AccountAddress::ONE, COIN_MODULE, TRANSFER_FUNCTION)
                | (AccountAddress::ONE, APTOS_ACCOUNT_MODULE, TRANSFER_COINS_FUNCTION) => {
                    parse_transfer_operation(&server_context, sender, &type_args, &args)?
                },
                (AccountAddress::ONE, APTOS_ACCOUNT_MODULE, TRANSFER_FUNCTION) => {
                    parse_account_transfer_operation(sender, &type_args, &args)?
                },
                (AccountAddress::ONE, APTOS_ACCOUNT_MODULE, CREATE_ACCOUNT_FUNCTION) => {
                    parse_create_account_operation(sender, &type_args, &args)?
                },
                (AccountAddress::ONE, PRIMARY_FUNGIBLE_STORE_MODULE, TRANSFER_FUNCTION)
                | (AccountAddress::ONE, APTOS_ACCOUNT_MODULE, TRANSFER_FUNGIBLE_ASSETS_FUNCTION) => {
                    parse_primary_fa_transfer_operation(&server_context, sender, &type_args, &args)?
                },
                (AccountAddress::ONE, FUNGIBLE_ASSET_MODULE, TRANSFER_FUNCTION) => {
                    parse_fa_transfer_operation(&server_context, sender, &type_args, &args)?
                },
                (
                    AccountAddress::ONE,
                    STAKING_CONTRACT_MODULE,
                    SWITCH_OPERATOR_WITH_SAME_COMMISSION_FUNCTION,
                ) => parse_set_operator_operation(sender, &type_args, &args)?,
                (AccountAddress::ONE, STAKING_CONTRACT_MODULE, UPDATE_VOTER_FUNCTION) => {
                    parse_set_voter_operation(sender, &type_args, &args)?
                },
                (
                    AccountAddress::ONE,
                    STAKING_CONTRACT_MODULE,
                    CREATE_STAKING_CONTRACT_FUNCTION,
                ) => parse_create_stake_pool_operation(sender, &type_args, &args)?,
                (AccountAddress::ONE, STAKING_CONTRACT_MODULE, RESET_LOCKUP_FUNCTION) => {
                    parse_reset_lockup_operation(sender, &type_args, &args)?
                },
                (AccountAddress::ONE, STAKING_CONTRACT_MODULE, UPDATE_COMMISSION_FUNCTION) => {
                    parse_update_commission_operation(sender, &type_args, &args)?
                },
                (AccountAddress::ONE, STAKING_CONTRACT_MODULE, UNLOCK_STAKE_FUNCTION) => {
                    parse_unlock_stake_operation(sender, &type_args, &args)?
                },
                (
                    AccountAddress::ONE,
                    STAKING_CONTRACT_MODULE,
                    DISTRIBUTE_STAKING_REWARDS_FUNCTION,
                ) => parse_distribute_staking_rewards_operation(sender, &type_args, &args)?,
                (
                    AccountAddress::ONE,
                    DELEGATION_POOL_MODULE,
                    DELEGATION_POOL_ADD_STAKE_FUNCTION,
                ) => parse_delegation_pool_add_stake_operation(sender, &type_args, &args)?,
                (
                    AccountAddress::ONE,
                    DELEGATION_POOL_MODULE,
                    DELEGATION_POOL_WITHDRAW_FUNCTION,
                ) => parse_delegation_pool_withdraw_operation(sender, &type_args, &args)?,
                (AccountAddress::ONE, DELEGATION_POOL_MODULE, DELEGATION_POOL_UNLOCK_FUNCTION) => {
                    parse_delegation_pool_unlock_operation(sender, &type_args, &args)?
                },
                _ => {
                    return Err(ApiError::TransactionParseError(Some(format!(
                        "Unsupported entry function type {:x}::{}::{}",
                        module.address(),
                        module.name(),
                        function_name
                    ))));
                },
            }
        },
        payload => {
            return Err(ApiError::TransactionParseError(Some(format!(
                "Unsupported transaction payload type {:?}",
                payload
            ))))
        },
    };

    Ok(ConstructionParseResponse {
        operations,
        account_identifier_signers,
        metadata,
    })
}

/// 解析 `0x1::aptos_account::create(auth_key: address)`。
fn parse_create_account_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    // create account 没有 type args。
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Create account should not have type arguments: {:?}",
            type_args
        ))));
    }

    // 构造 create_account operation。
    if let Some(encoded_address) = args.first() {
        let new_address: AccountAddress = bcs::from_bytes(encoded_address)?;

        Ok(vec![Operation::create_account(
            0,
            None,
            new_address,
            sender,
        )])
    } else {
        Err(ApiError::InvalidOperations(Some(
            "Create account doesn't have an address argument".to_string(),
        )))
    }
}

/// 解析 `0x1::coin::transfer<CoinType>(receiver: address, amount: u64)`。
fn parse_transfer_operation(
    server_context: &RosettaContext,
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    let mut operations = Vec::new();

    // 确认 coin type 是 native coin。
    let currency = match type_args.first() {
        Some(TypeTag::Struct(struct_tag)) => parse_coin_currency(server_context, struct_tag)?,
        _ => {
            return Err(ApiError::TransactionParseError(Some(
                "No coin type in transfer".to_string(),
            )))
        },
    };

    // 读取生成 Rosetta operations 所需的参数。
    let receiver: AccountAddress = if let Some(receiver) = args.first() {
        bcs::from_bytes(receiver)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No receiver in transfer".to_string(),
        )));
    };
    let amount: u64 = if let Some(amount) = args.get(1) {
        bcs::from_bytes(amount)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No amount in transfer".to_string(),
        )));
    };

    operations.push(Operation::withdraw(
        0,
        None,
        AccountIdentifier::base_account(sender),
        currency.clone(),
        amount,
    ));
    operations.push(Operation::deposit(
        1,
        None,
        AccountIdentifier::base_account(receiver),
        currency,
        amount,
    ));
    Ok(operations)
}

/// 解析 `0x1::aptos_account::transfer(receiver: address, amount: u64)`。
fn parse_account_transfer_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    // account transfer 没有 type args。
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Account transfer should not have type arguments: {:?}",
            type_args
        ))));
    }
    let mut operations = Vec::new();

    // 读取生成 Rosetta operations 所需的参数。
    // TODO: 与 coin::transfer 逻辑相同，应合并。
    let receiver: AccountAddress = if let Some(receiver) = args.first() {
        bcs::from_bytes(receiver)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No receiver in account transfer".to_string(),
        )));
    };
    let amount: u64 = if let Some(amount) = args.get(1) {
        bcs::from_bytes(amount)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No amount in account transfer".to_string(),
        )));
    };

    operations.push(Operation::withdraw(
        0,
        None,
        AccountIdentifier::base_account(sender),
        native_coin(),
        amount,
    ));
    operations.push(Operation::deposit(
        1,
        None,
        AccountIdentifier::base_account(receiver),
        native_coin(),
        amount,
    ));
    Ok(operations)
}

/// 解析 `0x1::primary_fungible_store::transfer(metadata: address, receiver: address, amount: u64)`，
/// 或 `0x1::aptos_account::transfer_fungible_assets(metadata: address, receiver: address, amount: u64)`。
fn parse_primary_fa_transfer_operation(
    server_context: &RosettaContext,
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    // 这里应有一个 type arg。
    if type_args.len() != 1 {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Primary fungible store transfer should have one type argument: {:?}",
            type_args
        ))));
    }
    let mut operations = Vec::new();

    // 读取生成 Rosetta operations 所需的参数。
    let metadata: AccountAddress = if let Some(metadata) = args.first() {
        bcs::from_bytes(metadata)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No metadata address in primary fungible transfer".to_string(),
        )));
    };
    let receiver: AccountAddress = if let Some(receiver) = args.get(1) {
        bcs::from_bytes(receiver)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No receiver address in primary fungible transfer".to_string(),
        )));
    };
    let amount: u64 = if let Some(amount) = args.get(2) {
        bcs::from_bytes(amount)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No amount in primary fungible transfer".to_string(),
        )));
    };

    // 根据 metadata address 查找对应 Rosetta Currency。

    let maybe_currency = find_fa_currency(&server_context.currencies, metadata);

    if let Some(currency) = maybe_currency {
        operations.push(Operation::withdraw(
            0,
            None,
            AccountIdentifier::base_account(sender),
            currency.clone(),
            amount,
        ));
        operations.push(Operation::deposit(
            1,
            None,
            AccountIdentifier::base_account(receiver),
            currency.clone(),
            amount,
        ));
        Ok(operations)
    } else {
        Err(ApiError::UnsupportedCurrency(Some(metadata.to_string())))
    }
}

/// 解析 `0x1::fungible_asset::transfer(metadata: address, receiver: address, amount: u64)`。
///
/// 该路径只适合直接从 store 转移；优先使用 primary FA 路径。
fn parse_fa_transfer_operation(
    server_context: &RosettaContext,
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    // object 类型有一个 type arg。
    if type_args.len() != 1 {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Fungible asset transfer should have one type argument: {:?}",
            type_args
        ))));
    }
    let mut operations = Vec::new();

    // 读取生成 Rosetta operations 所需的参数。
    let metadata: AccountAddress = if let Some(metadata) = args.first() {
        bcs::from_bytes(metadata)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No metadata address in fungible asset transfer".to_string(),
        )));
    };
    let receiver: AccountAddress = if let Some(receiver) = args.get(1) {
        bcs::from_bytes(receiver)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No receiver address in fungible asset transfer".to_string(),
        )));
    };
    let amount: u64 = if let Some(amount) = args.get(2) {
        bcs::from_bytes(amount)?
    } else {
        return Err(ApiError::TransactionParseError(Some(
            "No amount in fungible transfer".to_string(),
        )));
    };

    // 根据 metadata address 查找对应 Rosetta Currency。

    let maybe_currency = find_fa_currency(&server_context.currencies, metadata);

    if let Some(currency) = maybe_currency {
        operations.push(Operation::withdraw(
            0,
            None,
            AccountIdentifier::base_account(sender),
            currency.clone(),
            amount,
        ));
        operations.push(Operation::deposit(
            1,
            None,
            AccountIdentifier::base_account(receiver),
            currency.clone(),
            amount,
        ));
        Ok(operations)
    } else {
        Err(ApiError::UnsupportedCurrency(Some(metadata.to_string())))
    }
}

/// 把指定下标的 BCS 函数参数解析成给定类型。
pub fn parse_function_arg<T: DeserializeOwned>(
    name: &str,
    args: &[Vec<u8>],
    index: usize,
) -> ApiResult<T> {
    if let Some(arg) = args.get(index) {
        if let Ok(arg) = bcs::from_bytes::<T>(arg) {
            return Ok(arg);
        }
    }

    Err(ApiError::InvalidInput(Some(format!(
        "Argument {} of {} failed to parse",
        index, name
    ))))
}

/// 解析 `0x1::staking_contract::switch_operator_with_same_commission(old_operator: address, new_operator: address)`。
pub fn parse_set_operator_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Set operator should not have type arguments: {:?}",
            type_args
        ))));
    }

    let old_operator = parse_function_arg("set_operator", args, 0)?;
    let new_operator = parse_function_arg("set_operator", args, 1)?;
    Ok(vec![Operation::set_operator(
        0,
        None,
        sender,
        Some(AccountIdentifier::base_account(old_operator)),
        AccountIdentifier::base_account(new_operator),
        None,
    )])
}

/// 解析 `0x1::staking_contract::update_voter(operator: address, new_voter: address)`。
pub fn parse_set_voter_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Set voter should not have type arguments: {:?}",
            type_args
        ))));
    }

    let operator = parse_function_arg("set_voter", args, 0)?;
    let new_voter = parse_function_arg("set_voter", args, 1)?;
    Ok(vec![Operation::set_voter(
        0,
        None,
        sender,
        Some(AccountIdentifier::base_account(operator)),
        AccountIdentifier::base_account(new_voter),
    )])
}

/// 解析 `0x1::staking_contract::create_staking_contract(operator: address, voter: address, amount: u64, commission_percentage: u64)`。
pub fn parse_create_stake_pool_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Create stake pool should not have type arguments: {:?}",
            type_args
        ))));
    }

    let operator = parse_function_arg("create_stake_pool", args, 0)?;
    let voter = parse_function_arg("create_stake_pool", args, 1)?;
    let amount: u64 = parse_function_arg("create_stake_pool", args, 2)?;
    let commission_percentage: u64 = parse_function_arg("create_stake_pool", args, 3)?;
    Ok(vec![Operation::create_stake_pool(
        0,
        None,
        sender,
        Some(operator),
        Some(voter),
        Some(amount),
        Some(commission_percentage),
    )])
}

/// 解析 `0x1::staking_contract::reset_lockup(operator: address)`。
pub fn parse_reset_lockup_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Reset lockup should not have type arguments: {:?}",
            type_args
        ))));
    }

    let operator: AccountAddress = parse_function_arg("reset_lockup", args, 0)?;
    Ok(vec![Operation::reset_lockup(
        0,
        None,
        sender,
        Some(AccountIdentifier::base_account(operator)),
    )])
}

/// 解析 `0x1::staking_contract::unlock_stake(operator: address, amount: u64)`。
pub fn parse_unlock_stake_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Unlock stake should not have type arguments: {:?}",
            type_args
        ))));
    }

    let operator: AccountAddress = parse_function_arg("unlock_stake", args, 0)?;
    let amount: u64 = parse_function_arg("unlock_stake", args, 1)?;

    Ok(vec![Operation::unlock_stake(
        0,
        None,
        sender,
        Some(AccountIdentifier::base_account(operator)),
        Some(amount),
    )])
}

/// 解析 `0x1::staking_contract::update_commission(operator: address, new_commission_percentage: u64)`。
pub fn parse_update_commission_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Unlock stake should not have type arguments: {:?}",
            type_args
        ))));
    }

    let operator: AccountAddress = parse_function_arg("update_commision", args, 0)?;
    let new_commission_percentage: u64 = parse_function_arg("update_commision", args, 1)?;

    Ok(vec![Operation::update_commission(
        0,
        None,
        sender,
        Some(AccountIdentifier::base_account(operator)),
        Some(new_commission_percentage),
    )])
}

/// 解析 `0x1::staking_contract::distribute(staker: address, operator: address)`。
pub fn parse_distribute_staking_rewards_operation(
    sender: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Distribute should not have type arguments: {:?}",
            type_args
        ))));
    }

    let staker: AccountAddress = parse_function_arg("distribute_staking_rewards", args, 0)?;
    let operator: AccountAddress = parse_function_arg("distribute_staking_rewards", args, 1)?;

    Ok(vec![Operation::distribute_staking_rewards(
        0,
        None,
        sender,
        AccountIdentifier::base_account(operator),
        AccountIdentifier::base_account(staker),
    )])
}

/// 解析 `0x1::delegation_pool::add_stake(pool_address: address, amount: u64)`。
pub fn parse_delegation_pool_add_stake_operation(
    delegator: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "add_delegated_stake should not have type arguments: {:?}",
            type_args
        ))));
    }

    let pool_address: AccountAddress = parse_function_arg("add_delegated_stake", args, 0)?;
    let amount: u64 = parse_function_arg("add_delegated_stake", args, 1)?;

    Ok(vec![Operation::add_delegated_stake(
        0,
        None,
        delegator,
        AccountIdentifier::base_account(pool_address),
        Some(amount),
    )])
}

/// 解析 `0x1::delegation_pool::unlock(pool_address: address, amount: u64)`。
pub fn parse_delegation_pool_unlock_operation(
    delegator: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "Unlock delegated stake should not have type arguments: {:?}",
            type_args
        ))));
    }

    let pool_address: AccountAddress = parse_function_arg("unlock_delegated_stake", args, 0)?;
    let amount: u64 = parse_function_arg("unlock_delegated_stake", args, 1)?;

    Ok(vec![Operation::unlock_delegated_stake(
        0,
        None,
        delegator,
        AccountIdentifier::base_account(pool_address),
        Some(amount),
    )])
}

/// 解析 `0x1::delegation_pool::withdraw(pool_address: address, amount: u64)`。
pub fn parse_delegation_pool_withdraw_operation(
    delegator: AccountAddress,
    type_args: &[TypeTag],
    args: &[Vec<u8>],
) -> ApiResult<Vec<Operation>> {
    if !type_args.is_empty() {
        return Err(ApiError::TransactionParseError(Some(format!(
            "add_delegated_stake should not have type arguments: {:?}",
            type_args
        ))));
    }

    let pool_address: AccountAddress = parse_function_arg("withdraw_undelegated", args, 0)?;
    let amount: u64 = parse_function_arg("withdraw_undelegated", args, 1)?;

    Ok(vec![Operation::withdraw_undelegated_stake(
        0,
        None,
        delegator,
        AccountIdentifier::base_account(pool_address),
        Some(amount),
    )])
}

/// `/construction/payloads` 命令（OFFLINE）。
///
/// 根据 Rosetta operations 构造待签名 payload，并把外部 Operation 表示转换成
/// Aptos RawTransaction。
///
/// [API Spec](https://www.rosetta-api.org/docs/ConstructionApi.html#constructionpayloads)
async fn construction_payloads(
    request: ConstructionPayloadsRequest,
    server_context: RosettaContext,
) -> ApiResult<ConstructionPayloadsResponse> {
    debug!("/construction/payloads {:?}", request);
    check_network(request.network_identifier, &server_context)?;

    // 提取要执行的 InternalOperation，用于确定对应的 Aptos entry function。
    let mut operation = InternalOperation::extract(&server_context, &request.operations)?;

    // Rosetta spec 中 metadata 可选，但本实现构造 RawTransaction 必须依赖它。
    let metadata = if let Some(ref metadata) = request.metadata {
        metadata
    } else {
        return Err(ApiError::MissingPayloadMetadata);
    };

    // 确保 payloads 使用 metadata 阶段补齐/覆盖后的 operator，并校验 operations
    // 与 metadata 一致。
    // TODO: 移到独立函数。
    match &mut operation {
        InternalOperation::CreateAccount(_) => {
            if operation != metadata.internal_operation {
                return Err(ApiError::InvalidInput(Some(format!(
                    "CreateAccount operation doesn't match metadata {:?} vs {:?}",
                    operation, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::Transfer(_) => {
            if operation != metadata.internal_operation {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Transfer operation doesn't match metadata {:?} vs {:?}",
                    operation, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::SetOperator(inner) => {
            if let InternalOperation::SetOperator(ref metadata_op) = metadata.internal_operation {
                if inner.owner == metadata_op.owner
                    && inner.new_operator == metadata_op.new_operator
                {
                    if inner.old_operator.is_none() {
                        inner.old_operator = metadata_op.old_operator;
                    }
                } else {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Set operator operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Set operator operation doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::SetVoter(inner) => {
            if let InternalOperation::SetVoter(ref metadata_op) = metadata.internal_operation {
                if inner.owner == metadata_op.owner && inner.new_voter == metadata_op.new_voter {
                    if inner.operator.is_none() {
                        inner.operator = metadata_op.operator;
                    }
                } else {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Set voter operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Set voter operation doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::InitializeStakePool(_) => {
            if operation != metadata.internal_operation {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Initialize stake pool doesn't match metadata {:?} vs {:?}",
                    operation, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::ResetLockup(inner) => {
            if let InternalOperation::ResetLockup(ref metadata_op) = metadata.internal_operation {
                if inner.owner != metadata_op.owner || inner.operator != metadata_op.operator {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Reset lockup operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Reset lockup operation doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::UnlockStake(inner) => {
            if let InternalOperation::UnlockStake(ref metadata_op) = metadata.internal_operation {
                if inner.owner != metadata_op.owner || inner.operator != metadata_op.operator {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Unlock stake operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Unlock stake operation doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::UpdateCommission(inner) => {
            if let InternalOperation::UpdateCommission(ref metadata_op) =
                metadata.internal_operation
            {
                if inner.owner != metadata_op.owner || inner.operator != metadata_op.operator {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Update commission operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Update commission operation doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::DistributeStakingRewards(inner) => {
            if let InternalOperation::DistributeStakingRewards(ref metadata_op) =
                metadata.internal_operation
            {
                if inner.operator != metadata_op.operator || inner.staker != metadata_op.staker {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Distribute staking rewards operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Distribute staking rewards operation doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::AddDelegatedStake(inner) => {
            if let InternalOperation::AddDelegatedStake(ref metadata_op) =
                metadata.internal_operation
            {
                if inner.delegator != metadata_op.delegator
                    || inner.pool_address != metadata_op.pool_address
                {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "AddDelegatedStake internal operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "InternalOperation::AddDelegatedStake doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::UnlockDelegatedStake(inner) => {
            if let InternalOperation::UnlockDelegatedStake(ref metadata_op) =
                metadata.internal_operation
            {
                if inner.delegator != metadata_op.delegator
                    || inner.pool_address != metadata_op.pool_address
                {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Unlock delegated stake operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Unlock delegated stake operation doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
        InternalOperation::WithdrawUndelegated(inner) => {
            if let InternalOperation::WithdrawUndelegated(ref metadata_op) =
                metadata.internal_operation
            {
                if inner.delegator != metadata_op.delegator
                    || inner.pool_address != metadata_op.pool_address
                {
                    return Err(ApiError::InvalidInput(Some(format!(
                        "Withdraw undelegated operation doesn't match metadata {:?} vs {:?}",
                        inner, metadata.internal_operation
                    ))));
                }
            } else {
                return Err(ApiError::InvalidInput(Some(format!(
                    "Withdraw undelegated operation doesn't match metadata {:?} vs {:?}",
                    inner, metadata.internal_operation
                ))));
            }
        },
    }

    // 编码 internal operation，便于后续 parse/校验。
    let (txn_payload, sender) = operation.payload()?;

    // 构造 RawTransaction，准备生成待签名消息。
    let transaction_factory = TransactionFactory::new(server_context.chain_id)
        .with_gas_unit_price(metadata.gas_price_per_unit.0)
        .with_max_gas_amount(metadata.max_gas_amount.0);

    let mut txn_builder = transaction_factory
        .payload(txn_payload)
        .sender(sender)
        .sequence_number(metadata.sequence_number.0);

    // 默认过期时间为当前时间后 30 秒。
    if let Some(expiry_time_secs) = metadata.expiry_time_secs {
        txn_builder = txn_builder.expiration_timestamp_secs(expiry_time_secs.0)
    }
    let unsigned_transaction = txn_builder.build();

    // 构造 signing message，让外部签名器无需理解 BCS 也能使用 Ed25519 签名。
    let signing_message = hex::encode(signing_message(&unsigned_transaction).map_err(|err| {
        ApiError::InvalidInput(Some(format!(
            "Invalid transaction, can't build into a signing message {}",
            err
        )))
    })?);
    let payload = SigningPayload {
        account_identifier: AccountIdentifier::base_account(sender),
        hex_bytes: signing_message,
        signature_type: Some(SignatureType::Ed25519),
    };

    // 返回值同时携带未签名交易和待签名 payload。
    Ok(ConstructionPayloadsResponse {
        unsigned_transaction: encode_bcs(&unsigned_transaction)?,
        payloads: vec![payload],
    })
}

/// `/construction/preprocess` 命令（OFFLINE）。
///
/// 根据 Rosetta operations 生成 metadata 请求所需的 options，并验证输入足以
/// 后续读取链上数据。
///
/// [API Spec](https://www.rosetta-api.org/docs/ConstructionApi.html#constructionpreprocess)
async fn construction_preprocess(
    request: ConstructionPreprocessRequest,
    server_context: RosettaContext,
) -> ApiResult<ConstructionPreprocessResponse> {
    debug!("/construction/preprocess {:?}", request);
    check_network(request.network_identifier, &server_context)?;

    // 从 Rosetta Operation 集合提取实际 InternalOperation。
    let internal_operation = InternalOperation::extract(&server_context, &request.operations)?;

    // 返回需要 public key 的账户；当前只支持一个 signer。
    let required_public_keys = vec![AccountIdentifier::base_account(internal_operation.sender())];

    // 校验 max gas 输入。
    if let Some(max_gas) = request
        .metadata
        .as_ref()
        .and_then(|inner| inner.max_gas_amount)
    {
        if max_gas.0 < 1 {
            return Err(ApiError::InvalidInput(Some(
                "Cannot have a max gas amount less than 1".to_string(),
            )));
        }
    }

    // 校验交易过期时间。
    if let Some(expiry_time_secs) = request
        .metadata
        .as_ref()
        .and_then(|inner| inner.expiry_time_secs)
    {
        // 理想情况下应大于当前时间加安全余量；当前只校验能表示。
        if expiry_time_secs.0
            <= SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|err| {
                    ApiError::InternalError(Some(format!("Failed to get current time {}", err)))
                })?
                .as_secs()
        {
            return Err(ApiError::InvalidInput(Some(
                "Expiry time secs is in the past, please provide a Unix timestamp in the future"
                    .to_string(),
            )));
        }
    }

    // 校验 gas 相关输入组合。
    let public_keys = request
        .metadata
        .as_ref()
        .and_then(|inner| inner.public_keys.as_ref());

    // 可提供 public key 以便 metadata 阶段模拟；否则需要显式提供 max gas amount。
    if request
        .metadata
        .as_ref()
        .and_then(|inner| inner.max_gas_amount)
        .is_none()
        && public_keys
            .as_ref()
            .map(|inner| inner.is_empty())
            .unwrap_or(false)
    {
        return Err(ApiError::InvalidInput(Some(
            "Must provide either max gas amount or public keys to estimate max gas amount"
                .to_string(),
        )));
    }

    // 转换成 metadata 调用的输入。
    // TODO: 重构为只调用一次 `request.metadata.as_ref()`。
    Ok(ConstructionPreprocessResponse {
        options: MetadataOptions {
            internal_operation,
            max_gas_amount: request
                .metadata
                .as_ref()
                .and_then(|inner| inner.max_gas_amount),
            gas_price_per_unit: request.metadata.as_ref().and_then(|inner| inner.gas_price),
            expiry_time_secs: request
                .metadata
                .as_ref()
                .and_then(|inner| inner.expiry_time_secs),
            sequence_number: request
                .metadata
                .as_ref()
                .and_then(|inner| inner.sequence_number),
            public_keys: request
                .metadata
                .as_ref()
                .and_then(|inner| inner.public_keys.clone()),
            gas_price_multiplier: request
                .metadata
                .as_ref()
                .and_then(|inner| inner.gas_price_multiplier),
            gas_price_priority: request
                .metadata
                .as_ref()
                .and_then(|inner| inner.gas_price_priority),
        },
        required_public_keys,
    })
}

/// `/construction/submit` 命令。该接口需要 online fullnode 连接。
///
/// 把 signed transaction 提交到 Aptos REST API，并返回 Rosetta TransactionIdentifier。
///
/// [API Spec](https://www.rosetta-api.org/docs/ConstructionApi.html#constructionsubmit)
async fn construction_submit(
    request: ConstructionSubmitRequest,
    server_context: RosettaContext,
) -> ApiResult<ConstructionSubmitResponse> {
    debug!("/construction/submit {:?}", request);
    check_network(request.network_identifier, &server_context)?;

    let rest_client = server_context.rest_client()?;

    // 提交交易并返回交易哈希。
    let txn: SignedTransaction = decode_bcs(&request.signed_transaction, "SignedTransaction")?;
    let hash = txn.committed_hash();
    rest_client.submit_bcs(&txn).await?;
    Ok(ConstructionSubmitResponse {
        transaction_identifier: hash.into(),
    })
}
