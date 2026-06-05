// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Rosetta Account API。
//!
//! See: [Account API Spec](https://docs.cloud.coinbase.com/rosetta/docs/models#accountbalanceresponse)
//!

use crate::{
    common::{
        check_network, get_block_index_from_request, handle_request, native_coin, with_context,
    },
    error::{ApiError, ApiResult},
    types::{AccountBalanceRequest, AccountBalanceResponse, Amount, Currency, *},
    RosettaContext,
};
use aptos_logger::{debug, trace, warn};
use aptos_rest_client::{
    aptos_api_types::{AptosError, AptosErrorCode, ViewFunction},
    error::{AptosErrorResponse, RestError},
    Client,
};
use aptos_types::{account_address::AccountAddress, account_config::AccountResource};
use move_core_types::{
    ident_str,
    identifier::IdentStr,
    language_storage::{ModuleId, StructTag, TypeTag},
    parser::parse_type_tag,
};
use serde::de::DeserializeOwned;
use std::{collections::HashSet, str::FromStr};
use warp::Filter;

/// Account 相关路由，例如 `/account/balance`。
pub fn routes(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::post().and(
        warp::path!("account" / "balance")
            .and(warp::body::json())
            .and(with_context(server_context))
            .and_then(handle_request(account_balance)),
    )
}

/// `/account/balance` 命令，返回 Rosetta 账户余额表示。
///
/// [API Spec](https://www.rosetta-api.org/docs/AccountApi.html#accountbalance)
async fn account_balance(
    request: AccountBalanceRequest,
    server_context: RosettaContext,
) -> ApiResult<AccountBalanceResponse> {
    debug!("/account/balance");
    trace!(
        request = ?request,
        server_context = ?server_context,
        "account_balance for [{}]",
        request.account_identifier.address
    );

    let network_identifier = request.network_identifier;

    check_network(network_identifier, &server_context)?;

    // 根据请求解析要读取的 block height。
    let block_height =
        get_block_index_from_request(&server_context, request.block_identifier.clone()).await?;

    // 余额读取使用该 block 的最后一个 version，因为余额语义是 block 结束时的状态。
    // 注意：这里按 Rosetta block 读取余额，而不是直接按 ledger version 入参。
    let block_info = server_context
        .block_cache()?
        .get_block_info_by_height(block_height, server_context.chain_id)
        .await?;
    let balance_version = block_info.last_version;

    // 读取余额和账户 metadata，作为 Rosetta 响应的外部表示。
    let (sequence_number, operators, balances, lockup_expiration) = get_balances(
        &server_context,
        request.account_identifier,
        balance_version,
        request.currencies,
    )
    .await?;

    Ok(AccountBalanceResponse {
        block_identifier: block_info.block_id,
        balances,
        metadata: AccountBalanceMetadata {
            sequence_number: sequence_number.into(),
            operators,
            lockup_expiration_time_utc: aptos_rest_client::aptos_api_types::U64(lockup_expiration),
        },
    })
}

/// 按 Rosetta AccountIdentifier 读取账户余额；sub-account 用于 stake/delegation
/// 余额视图，不等同于 Aptos 基础账户地址。
#[allow(clippy::manual_retain)]
async fn get_balances(
    server_context: &RosettaContext,
    account: AccountIdentifier,
    version: u64,
    maybe_filter_currencies: Option<Vec<Currency>>,
) -> ApiResult<(u64, Option<Vec<AccountAddress>>, Vec<Amount>, u64)> {
    let rest_client = server_context.rest_client()?;
    let owner_address = account.account_address()?;
    let pool_address = account.pool_address()?;

    let mut balances = vec![];
    let mut lockup_expiration: u64 = 0;
    let mut maybe_operators = None;

    // 先处理所有账户类型都需要读取的信息。

    // 读取账户 sequence number。
    let sequence_number = get_sequence_number(&rest_client, owner_address, version).await?;

    // 计算需要查询的 currency 集合。
    let currencies_to_lookup = if let Some(currencies) = maybe_filter_currencies {
        currencies.into_iter().collect()
    } else {
        server_context.currencies.clone()
    };

    // 普通账户路径：读取 coin 与 FA 余额。
    if account.is_base_account() {
        balances =
            get_base_balances(&rest_client, owner_address, version, currencies_to_lookup).await?;
    } else if pool_address.is_some() {
        // AccountIdentifier 带 pool 地址时读取 delegation pool；该路径只支持 native coin。
        if currencies_to_lookup.contains(&native_coin()) {
            (balances, lockup_expiration) = get_delegation_info(
                &rest_client,
                &account,
                owner_address,
                pool_address.unwrap(),
                version,
            )
            .await?;
        }
    } else {
        // 非基础账户且没有 pool 地址时，尝试读取 staking 相关子账户余额；
        // 这些都是 Rosetta sub_account 视图，只在 native coin 过滤下有意义。
        if currencies_to_lookup.contains(&native_coin()) {
            (balances, lockup_expiration, maybe_operators) =
                get_staking_info(&rest_client, &account, owner_address, version).await?;
        }
    }

    Ok((
        sequence_number,
        maybe_operators,
        balances,
        lockup_expiration,
    ))
}

async fn get_sequence_number(
    rest_client: &Client,
    owner_address: AccountAddress,
    version: u64,
) -> ApiResult<u64> {
    // 读取 sequence number。
    let sequence_number = match rest_client
        .get_account_resource_at_version_bcs(owner_address, "0x1::account::Account", version)
        .await
    {
        Ok(response) => {
            let account: AccountResource = response.into_inner();
            account.sequence_number()
        },
        Err(RestError::Api(AptosErrorResponse {
            error:
                AptosError {
                    error_code: AptosErrorCode::AccountNotFound,
                    ..
                },
            ..
        }))
        | Err(RestError::Api(AptosErrorResponse {
            error:
                AptosError {
                    error_code: AptosErrorCode::ResourceNotFound,
                    ..
                },
            ..
        })) => {
            // 账户或资源不存在时，Rosetta 响应中 sequence number 视为 0。
            0
        },
        _ => {
            // 其他错误表示无法可靠读取 sequence number。
            return Err(ApiError::InternalError(Some(
                "Failed to retrieve account sequence number".to_string(),
            )));
        },
    };

    Ok(sequence_number)
}

async fn get_staking_info(
    rest_client: &Client,
    account: &AccountIdentifier,
    owner_address: AccountAddress,
    version: u64,
) -> ApiResult<(Vec<Amount>, u64, Option<Vec<AccountAddress>>)> {
    let mut balances = vec![];
    let mut lockup_expiration: u64 = 0;
    let mut maybe_operators = None;
    let mut total_balance = 0;
    let mut has_staking = false;

    if let Ok(response) = rest_client
        .get_account_resource_at_version_bcs(owner_address, "0x1::staking_contract::Store", version)
        .await
    {
        let store: Store = response.into_inner();
        maybe_operators = Some(vec![]);
        for (operator, contract) in store.staking_contracts {
            // 记录该 owner 关联的 operator 列表，作为响应 metadata。
            maybe_operators.as_mut().unwrap().push(operator);
            match get_stake_balances(rest_client, account, contract.pool_address, version).await {
                Ok(Some(balance_result)) => {
                    if let Some(balance) = balance_result.balance {
                        has_staking = true;
                        total_balance += u64::from_str(&balance.value).unwrap_or_default();
                    }
                    // TODO: 这里看起来只适用于单个 staking contract 的情况。
                    lockup_expiration = balance_result.lockup_expiration;
                },
                result => {
                    warn!(
                        "Failed to retrieve requested balance for account: {}, address: {}: {:?}",
                        owner_address, contract.pool_address, result
                    )
                },
            }
        }
        if has_staking {
            balances.push(Amount {
                value: total_balance.to_string(),
                currency: native_coin(),
            })
        }

        /* TODO: Right now operator stake is not supported
        else if account.is_operator_stake() {
            // For operator stake, filter on operator address
            let operator_address = account.operator_address()?;
            if let Some(contract) = store.staking_contracts.get(&operator_address) {
                balances.push(get_total_stake(
                    rest_client,
                    &account,
                    contract.pool_address,
                    version,
                ).await?);
            }
        }*/
    }

    Ok((balances, lockup_expiration, maybe_operators))
}

async fn get_delegation_info(
    rest_client: &Client,
    account: &AccountIdentifier,
    owner_address: AccountAddress,
    pool_address: AccountAddress,
    version: u64,
) -> ApiResult<(Vec<Amount>, u64)> {
    let mut balances = vec![];
    let mut lockup_expiration: u64 = 0;

    match get_delegation_stake_balances(rest_client, account, owner_address, pool_address, version)
        .await
    {
        Ok(Some(balance_result)) => {
            if let Some(balance) = balance_result.balance {
                balances.push(Amount {
                    value: balance.value,
                    currency: native_coin(),
                });
            }
            lockup_expiration = balance_result.lockup_expiration;
        },
        result => {
            warn!(
                    "Failed to retrieve requested balance for delegator_address: {}, pool_address: {}: {:?}",
                    owner_address, pool_address, result
                )
        },
    }
    Ok((balances, lockup_expiration))
}

async fn get_base_balances(
    rest_client: &Client,
    owner_address: AccountAddress,
    version: u64,
    currencies_to_lookup: HashSet<Currency>,
) -> ApiResult<Vec<Amount>> {
    let mut balances = vec![];

    // Retrieve the fungible asset balances and the coin balances
    for currency in currencies_to_lookup.iter() {
        match *currency {
            // FA only
            Currency {
                metadata:
                    Some(CurrencyMetadata {
                        move_type: None,
                        fa_address: Some(ref fa_address),
                    }),
                ..
            } => {
                let response = view::<Vec<u64>>(
                    rest_client,
                    version,
                    AccountAddress::ONE,
                    ident_str!(PRIMARY_FUNGIBLE_STORE_MODULE),
                    ident_str!(BALANCE_FUNCTION),
                    vec![TypeTag::Struct(Box::new(StructTag {
                        address: AccountAddress::ONE,
                        module: ident_str!(OBJECT_MODULE).into(),
                        name: ident_str!(OBJECT_CORE_RESOURCE).into(),
                        type_args: vec![],
                    }))],
                    vec![
                        bcs::to_bytes(&owner_address).unwrap(),
                        bcs::to_bytes(&AccountAddress::from_str(fa_address).unwrap()).unwrap(),
                    ],
                )
                .await?;
                let fa_balance = response.first().copied().unwrap_or(0);
                balances.push(Amount {
                    value: fa_balance.to_string(),
                    currency: currency.clone(),
                })
            },
            // Coin or Coin and FA combined
            Currency {
                metadata:
                    Some(CurrencyMetadata {
                        move_type: Some(ref coin_type),
                        fa_address: _,
                    }),
                ..
            } => {
                if let Ok(type_tag) = parse_type_tag(coin_type) {
                    let response = view::<Vec<u64>>(
                        rest_client,
                        version,
                        AccountAddress::ONE,
                        ident_str!(COIN_MODULE),
                        ident_str!(BALANCE_FUNCTION),
                        vec![type_tag],
                        vec![bcs::to_bytes(&owner_address)?],
                    )
                    .await?;
                    let coin_balance = response.first().copied().unwrap_or(0);
                    balances.push(Amount {
                        value: coin_balance.to_string(),
                        currency: currency.clone(),
                    })
                }
            },
            _ => {
                // None for both, means we can't look it up anyways / it's invalid
            },
        }
    }

    Ok(balances)
}

pub async fn view<T: DeserializeOwned>(
    rest_client: &Client,
    version: u64,
    address: AccountAddress,
    module: &'static IdentStr,
    function: &'static IdentStr,
    type_args: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> ApiResult<T> {
    Ok(rest_client
        .view_bcs::<T>(
            &ViewFunction {
                module: ModuleId {
                    address,
                    name: module.into(),
                },
                function: function.into(),
                ty_args: type_args,
                args,
            },
            Some(version),
        )
        .await?
        .into_inner())
}
