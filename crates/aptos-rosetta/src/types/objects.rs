// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Rosetta spec 的对象类型。
//!
//! 这些结构是 Rosetta 对外 API 的序列化表示，不是 Aptos VM 或 storage
//! 内部类型的权威定义。
//!
//! [规范](https://www.rosetta-api.org/docs/api_objects.html)

use crate::{
    common::{find_coin_currency, find_fa_currency, native_coin},
    construction::{
        parse_create_stake_pool_operation, parse_delegation_pool_add_stake_operation,
        parse_delegation_pool_unlock_operation, parse_delegation_pool_withdraw_operation,
        parse_distribute_staking_rewards_operation, parse_reset_lockup_operation,
        parse_set_operator_operation, parse_set_voter_operation, parse_unlock_stake_operation,
        parse_update_commission_operation,
    },
    error::ApiResult,
    types::{
        move_types::*, AccountIdentifier, BlockIdentifier, Error, OperationIdentifier,
        OperationStatus, OperationStatusType, OperationType, TransactionIdentifier,
    },
    ApiError, RosettaContext,
};
use anyhow::anyhow;
use aptos_cached_packages::aptos_stdlib;
use aptos_crypto::{ed25519::Ed25519PublicKey, ValidCryptoMaterialStringExt};
use aptos_logger::warn;
use aptos_rest_client::aptos_api_types::{ResourceGroup, TransactionOnChainData, U64};
use aptos_types::{
    access_path::Path,
    account_address::AccountAddress,
    account_config::{
        fungible_store::FungibleStoreResource, AccountResource, CoinStoreResourceUntyped,
        CoinWithdraw, DepositFAEvent, ObjectCoreResource, WithdrawEvent,
    },
    contract_event::{ContractEvent, ContractEventV2, FEE_STATEMENT_EVENT_TYPE},
    event::EventKey,
    fee_statement::FeeStatement,
    stake_pool::{SetOperatorEvent, StakePool},
    state_store::state_key::{inner::StateKeyInner, StateKey},
    transaction::{EntryFunction, TransactionPayload},
    write_set::{WriteOp, WriteSet},
};
use itertools::Itertools;
use move_core_types::{
    ident_str,
    language_storage::{ModuleId, StructTag, TypeTag},
    parser::parse_type_tag,
};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap, HashSet},
    convert::TryFrom,
    fmt::{Display, Formatter},
    hash::Hash,
    str::FromStr,
};

static WITHDRAW_TYPE_TAG: Lazy<TypeTag> =
    Lazy::new(|| parse_type_tag("0x1::fungible_asset::Withdraw").unwrap());
static DEPOSIT_TYPE_TAG: Lazy<TypeTag> =
    Lazy::new(|| parse_type_tag("0x1::fungible_asset::Deposit").unwrap());

static COIN_WITHDRAW_TYPE_TAG: Lazy<TypeTag> =
    Lazy::new(|| parse_type_tag("0x1::coin::CoinWithdraw").unwrap());
static COIN_DEPOSIT_TYPE_TAG: Lazy<TypeTag> =
    Lazy::new(|| parse_type_tag("0x1::coin::CoinDeposit").unwrap());

static SET_OPERATOR_EVENT_TAG: Lazy<TypeTag> =
    Lazy::new(|| parse_type_tag("0x1::stake::SetOperator").unwrap());
static UPDATE_VOTER_EVENT_TAG: Lazy<TypeTag> =
    Lazy::new(|| parse_type_tag("0x1::staking_contract::UpdateVoter").unwrap());
static DISTRIBUTE_STAKING_REWARDS_TAG: Lazy<TypeTag> =
    Lazy::new(|| parse_type_tag("0x1::staking_contract::Distribute").unwrap());
static UPDATE_COMMISSION_TAG: Lazy<TypeTag> =
    Lazy::new(|| parse_type_tag("0x1::staking_contract::UpdateCommission").unwrap());

/// Rosetta 实现暴露给客户端的能力描述。
///
/// 客户端可用它校验实现正确性，并检查 operation 名称、错误名称等外部 API 约定。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/Allow.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Allow {
    /// 所有可能的 operation status。
    pub operation_statuses: Vec<OperationStatus>,
    /// 所有可能的 write set operation type。
    pub operation_types: Vec<String>,
    /// 所有可能的 Rosetta 错误。
    pub errors: Vec<Error>,
    /// server 是否允许查询历史交易余额。
    pub historical_balance_lookup: bool,
    /// 大于等于该值的时间戳都有效。
    pub timestamp_start_index: u64,
    /// 支持的所有 call method。
    pub call_methods: Vec<String>,
    /// 余额例外列表；应尽量保持最小，否则会增加客户端理解成本。
    pub balance_exemptions: Vec<BalanceExemption>,
    /// mempool 是否可能改变账户余额；Aptos Rosetta 应设置为 false。
    pub mempool_coins: bool,
}

/// 以最小原子单位表示的 [`Currency`] 数量。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/Amount.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Amount {
    /// 用整数字符串表示的金额。
    pub value: String,
    /// 该金额所属的 [`Currency`]。
    pub currency: Currency,
}

impl Amount {
    pub fn suggested_gas_fee(gas_unit_price: u64, max_gas_amount: u64) -> Amount {
        Amount {
            value: (gas_unit_price * max_gas_amount).to_string(),
            currency: native_coin(),
        }
    }

    pub fn value(&self) -> ApiResult<i128> {
        i128::from_str(&self.value)
            .map_err(|_| ApiError::InvalidTransferOperations(Some("Withdraw amount is invalid")))
    }
}

/// [API 规范](https://www.rosetta-api.org/docs/models/BalanceExemption.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BalanceExemption {}

/// Rosetta block 的外部表示。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/Block.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Block {
    /// 当前 block 的标识符。
    pub block_identifier: BlockIdentifier,
    /// 前一个 block 的标识符。
    pub parent_block_identifier: BlockIdentifier,
    /// 从 UNIX_EPOCH 到该 block 的毫秒时间戳。
    pub timestamp: u64,
    /// 与该 Rosetta block 关联的交易；Aptos 当前每个 version 通常只有一笔交易。
    pub transactions: Vec<Transaction>,
}

/// 交易及其关联 block 的组合。
///
/// 在 Aptos Rosetta 中，这通常等同于交易关联的 version。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/BlockTransaction.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockTransaction {
    /// 交易关联的 block。
    block_identifier: BlockIdentifier,
    /// block 中的 Rosetta transaction。
    transaction: Transaction,
}

/// currency 的外部表示，包含原子单位精度信息。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/Currency.html)
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct Currency {
    /// currency symbol。
    pub symbol: String,
    /// currency 使用的小数位数。
    pub decimals: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<CurrencyMetadata>,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct CurrencyMetadata {
    /// Move coin type，例如 0x1::aptos_coin::AptosCoin。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub move_type: Option<String>,
    /// fungible asset metadata address，例如 0xA。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fa_address: Option<String>,
}

/// Rosetta 支持的签名曲线。
///
/// Aptos Rosetta 只使用 [`CurveType::Edwards25519`]。
/// [API 规范](https://www.rosetta-api.org/docs/models/CurveType.html)
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurveType {
    Edwards25519,
}

/// 交易中单个账户变更的 Rosetta operation 表示。
///
/// 在 Aptos 内部它通常来自 write set change，但这里表示的是外部 API 视图。
/// [API 规范](https://www.rosetta-api.org/docs/models/Operation.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Operation {
    /// transaction 内 operation 的标识符。
    pub operation_identifier: OperationIdentifier,
    /// operation 类型。
    #[serde(rename = "type")]
    pub operation_type: String,
    /// operation status。历史交易必须填充；提交新交易时必须不填。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// 指向该变更所属账户的 AccountIdentifier。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountIdentifier>,
    /// operation 中的金额。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<Amount>,
    /// operation 专用 metadata，用于补充 operation 字段无法承载的信息。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OperationMetadata>,
}

impl Operation {
    fn new(
        operation_type: OperationType,
        operation_index: u64,
        status: Option<OperationStatusType>,
        account: AccountIdentifier,
        amount: Option<Amount>,
        metadata: Option<OperationMetadata>,
    ) -> Operation {
        Operation {
            operation_identifier: OperationIdentifier {
                index: operation_index,
            },
            operation_type: operation_type.to_string(),
            status: status.map(|inner| inner.to_string()),
            account: Some(account),
            amount,
            metadata,
        }
    }

    pub fn create_stake_pool(
        operation_index: u64,
        status: Option<OperationStatusType>,
        owner: AccountAddress,
        operator: Option<AccountAddress>,
        voter: Option<AccountAddress>,
        staked_balance: Option<u64>,
        commission_percentage: Option<u64>,
    ) -> Operation {
        Operation::new(
            OperationType::InitializeStakePool,
            operation_index,
            status,
            AccountIdentifier::base_account(owner),
            None,
            Some(OperationMetadata::create_stake_pool(
                operator.map(AccountIdentifier::base_account),
                voter.map(AccountIdentifier::base_account),
                staked_balance,
                commission_percentage,
            )),
        )
    }

    pub fn create_account(
        operation_index: u64,
        status: Option<OperationStatusType>,
        address: AccountAddress,
        sender: AccountAddress,
    ) -> Operation {
        Operation::new(
            OperationType::CreateAccount,
            operation_index,
            status,
            AccountIdentifier::base_account(address),
            None,
            Some(OperationMetadata::create_account(sender)),
        )
    }

    pub fn staking_reward(
        operation_index: u64,
        status: Option<OperationStatusType>,
        account: AccountIdentifier,
        currency: Currency,
        amount: u64,
    ) -> Operation {
        Operation::new(
            OperationType::StakingReward,
            operation_index,
            status,
            account,
            Some(Amount {
                value: amount.to_string(),
                currency,
            }),
            None,
        )
    }

    pub fn deposit(
        operation_index: u64,
        status: Option<OperationStatusType>,
        account: AccountIdentifier,
        currency: Currency,
        amount: u64,
    ) -> Operation {
        Operation::new(
            OperationType::Deposit,
            operation_index,
            status,
            account,
            Some(Amount {
                value: amount.to_string(),
                currency,
            }),
            None,
        )
    }

    pub fn withdraw(
        operation_index: u64,
        status: Option<OperationStatusType>,
        account: AccountIdentifier,
        currency: Currency,
        amount: u64,
    ) -> Operation {
        Operation::new(
            OperationType::Withdraw,
            operation_index,
            status,
            account,
            Some(Amount {
                value: format!("-{}", amount),
                currency,
            }),
            None,
        )
    }

    pub fn gas_fee(
        operation_index: u64,
        address: AccountAddress,
        gas_used: u64,
        gas_price_per_unit: u64,
    ) -> Operation {
        Operation::new(
            OperationType::Fee,
            operation_index,
            Some(OperationStatusType::Success),
            AccountIdentifier::base_account(address),
            Some(Amount {
                value: format!("-{}", gas_used.saturating_mul(gas_price_per_unit)),
                currency: native_coin(),
            }),
            None,
        )
    }

    pub fn set_operator(
        operation_index: u64,
        status: Option<OperationStatusType>,
        owner: AccountAddress,
        old_operator: Option<AccountIdentifier>,
        new_operator: AccountIdentifier,
        staked_balance: Option<u64>,
    ) -> Operation {
        Operation::new(
            OperationType::SetOperator,
            operation_index,
            status,
            AccountIdentifier::base_account(owner),
            None,
            Some(OperationMetadata::set_operator(
                old_operator,
                new_operator,
                staked_balance,
            )),
        )
    }

    pub fn set_voter(
        operation_index: u64,
        status: Option<OperationStatusType>,
        owner: AccountAddress,
        operator: Option<AccountIdentifier>,
        new_voter: AccountIdentifier,
    ) -> Operation {
        Operation::new(
            OperationType::SetVoter,
            operation_index,
            status,
            AccountIdentifier::base_account(owner),
            None,
            Some(OperationMetadata::set_voter(operator, new_voter)),
        )
    }

    pub fn reset_lockup(
        operation_index: u64,
        status: Option<OperationStatusType>,
        owner: AccountAddress,
        operator: Option<AccountIdentifier>,
    ) -> Operation {
        Operation::new(
            OperationType::ResetLockup,
            operation_index,
            status,
            AccountIdentifier::base_account(owner),
            None,
            Some(OperationMetadata::reset_lockup(operator)),
        )
    }

    pub fn unlock_stake(
        operation_index: u64,
        status: Option<OperationStatusType>,
        owner: AccountAddress,
        operator: Option<AccountIdentifier>,
        amount: Option<u64>,
    ) -> Operation {
        Operation::new(
            OperationType::UnlockStake,
            operation_index,
            status,
            AccountIdentifier::base_account(owner),
            None,
            Some(OperationMetadata::unlock_stake(operator, amount)),
        )
    }

    pub fn update_commission(
        operation_index: u64,
        status: Option<OperationStatusType>,
        owner: AccountAddress,
        operator: Option<AccountIdentifier>,
        new_commission_percentage: Option<u64>,
    ) -> Operation {
        Operation::new(
            OperationType::UpdateCommission,
            operation_index,
            status,
            AccountIdentifier::base_account(owner),
            None,
            Some(OperationMetadata::update_commission(
                operator,
                new_commission_percentage,
            )),
        )
    }

    pub fn distribute_staking_rewards(
        operation_index: u64,
        status: Option<OperationStatusType>,
        account: AccountAddress,
        operator: AccountIdentifier,
        staker: AccountIdentifier,
    ) -> Operation {
        Operation::new(
            OperationType::DistributeStakingRewards,
            operation_index,
            status,
            AccountIdentifier::base_account(account),
            None,
            Some(OperationMetadata::distribute_staking_rewards(
                operator, staker,
            )),
        )
    }

    pub fn account(&self) -> Option<AccountAddress> {
        self.account
            .as_ref()
            .and_then(|inner| inner.account_address().ok())
    }

    pub fn currency(&self) -> Option<&Currency> {
        self.amount.as_ref().map(|inner| &inner.currency)
    }

    pub fn amount(&self) -> Option<i128> {
        self.amount.as_ref().and_then(|inner| inner.value().ok())
    }

    pub fn status(&self) -> Option<OperationStatusType> {
        self.status
            .as_ref()
            .and_then(|inner| OperationStatusType::from_str(inner).ok())
    }

    pub fn operation_type(&self) -> Option<OperationType> {
        OperationType::from_str(&self.operation_type).ok()
    }

    pub fn operator(&self) -> Option<AccountAddress> {
        self.metadata.as_ref().and_then(|inner| {
            inner
                .operator
                .as_ref()
                .and_then(|inner| inner.account_address().ok())
        })
    }

    pub fn old_operator(&self) -> Option<AccountAddress> {
        self.metadata.as_ref().and_then(|inner| {
            inner
                .old_operator
                .as_ref()
                .and_then(|inner| inner.account_address().ok())
        })
    }

    pub fn new_operator(&self) -> Option<AccountAddress> {
        self.metadata.as_ref().and_then(|inner| {
            inner
                .new_operator
                .as_ref()
                .and_then(|inner| inner.account_address().ok())
        })
    }

    pub fn sender(&self) -> Option<AccountAddress> {
        self.metadata.as_ref().and_then(|inner| {
            inner
                .sender
                .as_ref()
                .and_then(|inner| inner.account_address().ok())
        })
    }

    pub fn staker(&self) -> Option<AccountAddress> {
        self.metadata.as_ref().and_then(|inner| {
            inner
                .staker
                .as_ref()
                .and_then(|inner| inner.account_address().ok())
        })
    }

    pub fn new_voter(&self) -> Option<AccountAddress> {
        self.metadata.as_ref().and_then(|inner| {
            inner
                .new_voter
                .as_ref()
                .and_then(|inner| inner.account_address().ok())
        })
    }

    pub fn metadata_amount(&self) -> Option<u64> {
        self.metadata
            .as_ref()
            .and_then(|inner| inner.amount.map(|inner| inner.0))
    }

    pub fn staked_balance(&self) -> Option<u64> {
        self.metadata
            .as_ref()
            .and_then(|inner| inner.staked_balance.map(|inner| inner.0))
    }

    pub fn commission_percentage(&self) -> Option<u64> {
        self.metadata
            .as_ref()
            .and_then(|inner| inner.commission_percentage.map(|inner| inner.0))
    }

    pub fn add_delegated_stake(
        operation_index: u64,
        status: Option<OperationStatusType>,
        delegator: AccountAddress,
        pool_address: AccountIdentifier,
        amount: Option<u64>,
    ) -> Operation {
        Operation::new(
            OperationType::AddDelegatedStake,
            operation_index,
            status,
            AccountIdentifier::base_account(delegator),
            None,
            Some(OperationMetadata::add_delegated_stake(pool_address, amount)),
        )
    }

    pub fn unlock_delegated_stake(
        operation_index: u64,
        status: Option<OperationStatusType>,
        delegator: AccountAddress,
        pool_address: AccountIdentifier,
        amount: Option<u64>,
    ) -> Operation {
        Operation::new(
            OperationType::UnlockDelegatedStake,
            operation_index,
            status,
            AccountIdentifier::base_account(delegator),
            None,
            Some(OperationMetadata::unlock_delegated_stake(
                pool_address,
                amount,
            )),
        )
    }

    pub fn withdraw_undelegated_stake(
        operation_index: u64,
        status: Option<OperationStatusType>,
        owner: AccountAddress,
        pool_address: AccountIdentifier,
        amount: Option<u64>,
    ) -> Operation {
        Operation::new(
            OperationType::WithdrawUndelegatedFunds,
            operation_index,
            status,
            AccountIdentifier::base_account(owner),
            None,
            Some(OperationMetadata::withdraw_undelegated_stake(
                pool_address,
                amount,
            )),
        )
    }
}

impl std::cmp::PartialOrd for Operation {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::cmp::Ord for Operation {
    fn cmp(&self, other: &Self) -> Ordering {
        let self_op = OperationType::from_str(&self.operation_type).ok();
        let other_op = OperationType::from_str(&other.operation_type).ok();
        match (self_op, other_op) {
            (Some(self_op), Some(other_op)) => {
                match self_op.cmp(&other_op) {
                    // operation type 相同时保留原始 index 顺序。
                    Ordering::Equal => self
                        .operation_identifier
                        .index
                        .cmp(&other.operation_identifier.index),
                    order => order,
                }
            },
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    }
}

/// 将多种 operation metadata 展平到 Rosetta 使用的单个 JSON 对象中。
#[derive(Clone, Default, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OperationMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender: Option<AccountIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<AccountIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_operator: Option<AccountIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_operator: Option<AccountIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_voter: Option<AccountIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staked_balance: Option<U64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commission_percentage: Option<U64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<U64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staker: Option<AccountIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_address: Option<AccountIdentifier>,
}

impl OperationMetadata {
    pub fn create_account(sender: AccountAddress) -> Self {
        OperationMetadata {
            sender: Some(AccountIdentifier::base_account(sender)),
            ..Default::default()
        }
    }

    pub fn set_operator(
        old_operator: Option<AccountIdentifier>,
        new_operator: AccountIdentifier,
        staked_balance: Option<u64>,
    ) -> Self {
        OperationMetadata {
            old_operator,
            new_operator: Some(new_operator),
            staked_balance: staked_balance.map(U64::from),
            ..Default::default()
        }
    }

    pub fn set_voter(operator: Option<AccountIdentifier>, new_voter: AccountIdentifier) -> Self {
        OperationMetadata {
            operator,
            new_voter: Some(new_voter),
            ..Default::default()
        }
    }

    pub fn create_stake_pool(
        new_operator: Option<AccountIdentifier>,
        new_voter: Option<AccountIdentifier>,
        staked_balance: Option<u64>,
        commission_percentage: Option<u64>,
    ) -> Self {
        OperationMetadata {
            new_operator,
            new_voter,
            staked_balance: staked_balance.map(U64::from),
            commission_percentage: commission_percentage.map(U64::from),
            ..Default::default()
        }
    }

    pub fn reset_lockup(operator: Option<AccountIdentifier>) -> Self {
        OperationMetadata {
            operator,
            ..Default::default()
        }
    }

    pub fn unlock_stake(operator: Option<AccountIdentifier>, amount: Option<u64>) -> Self {
        OperationMetadata {
            operator,
            amount: amount.map(U64::from),
            ..Default::default()
        }
    }

    pub fn update_commission(
        operator: Option<AccountIdentifier>,
        new_commission_percentage: Option<u64>,
    ) -> Self {
        OperationMetadata {
            operator,
            commission_percentage: new_commission_percentage.map(U64::from),
            ..Default::default()
        }
    }

    pub fn distribute_staking_rewards(
        operator: AccountIdentifier,
        staker: AccountIdentifier,
    ) -> Self {
        OperationMetadata {
            operator: Some(operator),
            staker: Some(staker),
            ..Default::default()
        }
    }

    pub fn add_delegated_stake(pool_address: AccountIdentifier, amount: Option<u64>) -> Self {
        OperationMetadata {
            pool_address: Some(pool_address),
            amount: amount.map(U64::from),
            ..Default::default()
        }
    }

    pub fn unlock_delegated_stake(pool_address: AccountIdentifier, amount: Option<u64>) -> Self {
        OperationMetadata {
            pool_address: Some(pool_address),
            amount: amount.map(U64::from),
            ..Default::default()
        }
    }

    pub fn withdraw_undelegated_stake(
        pool_address: AccountIdentifier,
        amount: Option<u64>,
    ) -> Self {
        OperationMetadata {
            pool_address: Some(pool_address),
            amount: amount.map(U64::from),
            ..Default::default()
        }
    }
}

/// Rosetta 实现使用的公钥表示。
///
/// Rosetta server 只处理公钥，不处理私钥。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/PublicKey.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicKey {
    /// 十六进制编码的公钥 bytes。
    pub hex_bytes: String,
    /// 与该 key 关联的曲线类型。
    pub curve_type: CurveType,
}

impl TryFrom<Ed25519PublicKey> for PublicKey {
    type Error = anyhow::Error;

    fn try_from(public_key: Ed25519PublicKey) -> Result<Self, Self::Error> {
        Ok(PublicKey {
            hex_bytes: public_key.to_encoded_string()?,
            curve_type: CurveType::Edwards25519,
        })
    }
}

impl TryFrom<PublicKey> for Ed25519PublicKey {
    type Error = anyhow::Error;

    fn try_from(public_key: PublicKey) -> Result<Self, Self::Error> {
        if public_key.curve_type != CurveType::Edwards25519 {
            return Err(anyhow!("Invalid curve type"));
        }

        Ok(Ed25519PublicKey::from_encoded_string(
            &public_key.hex_bytes,
        )?)
    }
}

/// 签名对象，包含签名 payload、public key 与签名 bytes。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/Signature.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Signature {
    /// 需要签名的 payload。
    pub signing_payload: SigningPayload,
    /// 该签名对应的公钥。
    pub public_key: PublicKey,
    /// 密码学签名类型。
    pub signature_type: SignatureType,
    /// 十六进制编码的签名 bytes。
    pub hex_bytes: String,
}

/// 交易签名使用的密码学签名类型。
///
/// Aptos Rosetta 只使用 [`SignatureType::Ed25519`]。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/SignatureType.html)
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureType {
    Ed25519,
}

/// 客户端需要使用自己的私钥签名的 payload。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/SigningPayload.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SigningPayload {
    /// signer 的 account identifier。
    pub account_identifier: AccountIdentifier,
    /// 待签名 payload bytes 的十六进制字符串。
    pub hex_bytes: String,
    /// 签名时使用的 signature type。
    pub signature_type: Option<SignatureType>,
}

/// 用 Rosetta operations 表示的一笔 transaction。
///
/// [API 规范](https://www.rosetta-api.org/docs/models/Transaction.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Transaction {
    /// transaction 的标识 hash。
    pub transaction_identifier: TransactionIdentifier,
    /// transaction 中的独立 operations。
    pub operations: Vec<Operation>,
    pub metadata: TransactionMetadata,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransactionMetadata {
    pub transaction_type: TransactionType,
    pub version: U64,
    pub failed: bool,
    pub vm_status: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TransactionType {
    User,
    Genesis,
    BlockMetadata,
    BlockMetadataExt,
    StateCheckpoint,
    Validator,
    BlockEpilogue,
}

impl Display for TransactionType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        use TransactionType::*;
        f.write_str(match self {
            User => "User",
            Genesis => "Genesis",
            BlockMetadata => "BlockResource",
            BlockMetadataExt => "BlockResourceExt",
            StateCheckpoint => "StateCheckpoint",
            Validator => "Validator",
            BlockEpilogue => "BlockEpilogue",
        })
    }
}

impl Transaction {
    pub async fn from_transaction(
        server_context: &RosettaContext,
        txn: TransactionOnChainData,
    ) -> ApiResult<Transaction> {
        // 从链上交易中解析 events、change set 和 metadata，并映射成 Rosetta transaction。
        use aptos_types::transaction::Transaction::*;
        let (txn_type, maybe_user_txn, txn_info, events) = match &txn.transaction {
            UserTransaction(user_txn) => {
                (TransactionType::User, Some(user_txn), txn.info, txn.events)
            },
            GenesisTransaction(_) => (TransactionType::Genesis, None, txn.info, txn.events),
            BlockMetadata(_) => (TransactionType::BlockMetadata, None, txn.info, txn.events),
            BlockMetadataExt(_) => (
                TransactionType::BlockMetadataExt,
                None,
                txn.info,
                txn.events,
            ),
            StateCheckpoint(_) => (TransactionType::StateCheckpoint, None, txn.info, vec![]),
            ValidatorTransaction(_) => (TransactionType::Validator, None, txn.info, txn.events),
            BlockEpilogue(_) => (TransactionType::BlockEpilogue, None, txn.info, vec![]),
        };

        let gas_payer = maybe_user_txn.map(|txn| {
            txn.authenticator()
                .fee_payer_address()
                .unwrap_or_else(|| txn.sender())
        });

        // operations 必须连续，operation index 的顺序必须稳定且不能有空洞。
        let successful = txn_info.status().is_success();
        let mut operations = vec![];
        let mut operation_index: u64 = 0;
        if successful {
            let mut object_to_owner = HashMap::new();
            let mut store_to_currency = HashMap::new();
            let mut framework_changes = vec![];
            // 这里先解析全部 store owner 与 store 关联 asset，便于第二遍生成 operation。
            for (state_key, write_op) in txn.changes.write_op_iter() {
                let new_changes = preprocess_write_set(
                    server_context,
                    state_key,
                    write_op,
                    maybe_user_txn.map(|inner| inner.payload()),
                    txn.version,
                    &mut object_to_owner,
                    &mut store_to_currency,
                );
                framework_changes.extend(new_changes);
            }

            // 成功交易可直接从 write set changes 中解析所有 operations。
            for (struct_tag, account_address, data) in &framework_changes {
                let mut ops = parse_operations_from_write_set(
                    server_context,
                    struct_tag,
                    *account_address,
                    data,
                    &events, // TODO: Filter events down to framework events only
                    maybe_user_txn.map(|inner| inner.sender()),
                    txn.version,
                    operation_index,
                    &txn.changes, // TODO: Move to parsed framework_changes
                    &mut object_to_owner,
                    &mut store_to_currency,
                )
                .await?;
                operation_index += ops.len() as u64;
                operations.append(&mut ops);
            }

            // 处理 storage fee refund。
            if let Some(refund_recipient) = gas_payer {
                let fee_events = get_fee_statement_from_event(&events)
                    .into_iter()
                    .filter(|event| event.storage_fee_refund() > 0);
                for event in fee_events {
                    operations.push(Operation::deposit(
                        operation_index,
                        Some(OperationStatusType::Success),
                        AccountIdentifier::base_account(refund_recipient),
                        native_coin(),
                        event.storage_fee_refund(),
                    ));
                    operation_index += 1;
                }
            }
        } else {
            // 失败交易没有可靠 state change，只能从 payload 中尽量还原 operations。
            if let Some(user_txn) = maybe_user_txn {
                let mut ops = parse_failed_operations_from_txn_payload(
                    &server_context.currencies,
                    operation_index,
                    user_txn.sender(),
                    user_txn.payload(),
                );
                operation_index += ops.len() as u64;
                operations.append(&mut ops);
            }
        };

        // 按 operation type 重新排序，避免无效顺序：
        // Create 在 transfer 前，Withdraw 在 Deposit 前。
        operations.sort();
        for (i, operation) in operations.iter_mut().enumerate() {
            operation.operation_identifier.index = i as u64;
        }

        // 所有已提交的用户交易都会产生 gas 费用。
        if let Some((payer, txn)) = gas_payer.zip(maybe_user_txn) {
            operations.push(Operation::gas_fee(
                operation_index,
                payer,
                txn_info.gas_used(),
                txn.gas_unit_price(),
            ));
        }

        // TODO: 处理 storage gas refund；当前 Rosetta 还没有 refund 对应能力。

        Ok(Transaction {
            transaction_identifier: (&txn_info).into(),
            operations,
            metadata: TransactionMetadata {
                transaction_type: txn_type,
                version: txn.version.into(),
                failed: !successful,
                vm_status: format!("{:?}", txn_info.status()),
            },
        })
    }
}

/// 从 transaction payload 中解析 Rosetta operations。
///
/// 该路径只用于失败交易，因为它比跟随 state changes 更不精确。
fn parse_failed_operations_from_txn_payload(
    currencies: &HashSet<Currency>,
    operation_index: u64,
    sender: AccountAddress,
    payload: &TransactionPayload,
) -> Vec<Operation> {
    let mut operations = vec![];
    if let TransactionPayload::EntryFunction(inner) = payload {
        match (
            *inner.module().address(),
            inner.module().name().as_str(),
            inner.function().as_str(),
        ) {
            (AccountAddress::ONE, COIN_MODULE, TRANSFER_FUNCTION)
            | (AccountAddress::ONE, APTOS_ACCOUNT_MODULE, TRANSFER_COINS_FUNCTION) => {
                // transfer_coins 可能创建账户，但失败路径无法确认是否真的会发生。
                if let Some(type_tag) = inner.ty_args().first() {
                    // 从 type tag 查找 Rosetta currency。
                    let maybe_currency = find_coin_currency(currencies, type_tag);

                    if let Some(currency) = maybe_currency {
                        operations = parse_coin_transfer_from_txn_payload(
                            inner,
                            currency.clone(),
                            sender,
                            operation_index,
                        )
                    }
                }
            },
            (AccountAddress::ONE, APTOS_ACCOUNT_MODULE, TRANSFER_FUNCTION) => {
                // 这里也可能创建账户，但失败路径无法确认是否真的会发生。
                operations = parse_coin_transfer_from_txn_payload(
                    inner,
                    native_coin(),
                    sender,
                    operation_index,
                )
            },
            (AccountAddress::ONE, PRIMARY_FUNGIBLE_STORE_MODULE, TRANSFER_FUNCTION)
            | (AccountAddress::ONE, APTOS_ACCOUNT_MODULE, TRANSFER_FUNGIBLE_ASSETS_FUNCTION) => {
                // primary transfer 的接口类似 coin transfer，但第一个参数是 metadata address，
                // 不是 coin type generic。
                let maybe_metadata_address = inner
                    .args()
                    .first()
                    .map(|encoded| bcs::from_bytes::<AccountAddress>(encoded));
                if let Some(Ok(addr)) = maybe_metadata_address {
                    // 从 metadata address 查找 Rosetta currency。
                    let maybe_currency = find_fa_currency(currencies, addr);

                    if let Some(currency) = maybe_currency {
                        operations = parse_primary_fa_transfer_from_txn_payload(
                            inner,
                            currency.clone(),
                            sender,
                            operation_index,
                        )
                    }
                }
            },
            (AccountAddress::ONE, DISPATCHABLE_FUNGIBLE_ASSET_MODULE, TRANSFER_FUNCTION) => {
                // TODO: 当前不易处理 dispatchable FA；object owner 等信息会变复杂。
            },
            (AccountAddress::ONE, ACCOUNT_MODULE, CREATE_ACCOUNT_FUNCTION) => {
                if let Some(Ok(address)) = inner
                    .args()
                    .first()
                    .map(|encoded| bcs::from_bytes::<AccountAddress>(encoded))
                {
                    operations.push(Operation::create_account(
                        operation_index,
                        Some(OperationStatusType::Failure),
                        address,
                        sender,
                    ));
                } else {
                    warn!("Failed to parse create account {:?}", inner);
                }
            },
            (
                AccountAddress::ONE,
                STAKING_CONTRACT_MODULE,
                SWITCH_OPERATOR_WITH_SAME_COMMISSION_FUNCTION,
            ) => {
                if let Ok(mut ops) =
                    parse_set_operator_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse set operator {:?}", inner);
                }
            },
            (AccountAddress::ONE, STAKING_CONTRACT_MODULE, UPDATE_VOTER_FUNCTION) => {
                if let Ok(mut ops) =
                    parse_set_voter_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse set voter {:?}", inner);
                }
            },
            (AccountAddress::ONE, STAKING_CONTRACT_MODULE, RESET_LOCKUP_FUNCTION) => {
                if let Ok(mut ops) =
                    parse_reset_lockup_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse reset lockup {:?}", inner);
                }
            },
            (AccountAddress::ONE, STAKING_CONTRACT_MODULE, UPDATE_COMMISSION_FUNCTION) => {
                if let Ok(mut ops) =
                    parse_update_commission_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse update commission {:?}", inner);
                }
            },
            (AccountAddress::ONE, STAKING_CONTRACT_MODULE, CREATE_STAKING_CONTRACT_FUNCTION) => {
                if let Ok(mut ops) =
                    parse_create_stake_pool_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse create staking pool {:?}", inner);
                }
            },
            (AccountAddress::ONE, STAKING_CONTRACT_MODULE, UNLOCK_STAKE_FUNCTION) => {
                if let Ok(mut ops) =
                    parse_unlock_stake_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse unlock stake {:?}", inner);
                }
            },
            (AccountAddress::ONE, STAKING_CONTRACT_MODULE, DISTRIBUTE_STAKING_REWARDS_FUNCTION) => {
                if let Ok(mut ops) = parse_distribute_staking_rewards_operation(
                    sender,
                    inner.ty_args(),
                    inner.args(),
                ) {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse distribute staking rewards {:?}", inner);
                }
            },
            (AccountAddress::ONE, DELEGATION_POOL_MODULE, DELEGATION_POOL_ADD_STAKE_FUNCTION) => {
                if let Ok(mut ops) =
                    parse_delegation_pool_add_stake_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse delegation_pool::add_stake {:?}", inner);
                }
            },
            (AccountAddress::ONE, DELEGATION_POOL_MODULE, DELEGATION_POOL_WITHDRAW_FUNCTION) => {
                if let Ok(mut ops) =
                    parse_delegation_pool_withdraw_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse delegation_pool::withdraw {:?}", inner);
                }
            },
            (AccountAddress::ONE, DELEGATION_POOL_MODULE, DELEGATION_POOL_UNLOCK_FUNCTION) => {
                if let Ok(mut ops) =
                    parse_delegation_pool_unlock_operation(sender, inner.ty_args(), inner.args())
                {
                    if let Some(operation) = ops.get_mut(0) {
                        operation.status = Some(OperationStatusType::Failure.to_string());
                    }
                } else {
                    warn!("Failed to parse delegation_pool::unlock {:?}", inner);
                }
            },
            _ => {
                // 无法识别 payload 时，不能可靠解析 operations。
            },
        }
    }
    operations
}

/// 将 0x1::coin::transfer 解析成 Withdraw 和 Deposit。
fn parse_coin_transfer_from_txn_payload(
    payload: &EntryFunction,
    currency: Currency,
    sender: AccountAddress,
    operation_index: u64,
) -> Vec<Operation> {
    let args = payload.args();
    let maybe_receiver = args
        .first()
        .map(|encoded| bcs::from_bytes::<AccountAddress>(encoded));
    let maybe_amount = args.get(1).map(|encoded| bcs::from_bytes::<u64>(encoded));

    build_transfer_operations(
        payload,
        operation_index,
        sender,
        maybe_receiver,
        maybe_amount,
        currency,
    )
}

/// 将 0x1::primary_fungible_store::transfer 解析成 Withdraw 和 Deposit。
fn parse_primary_fa_transfer_from_txn_payload(
    payload: &EntryFunction,
    currency: Currency,
    sender: AccountAddress,
    operation_index: u64,
) -> Vec<Operation> {
    let args = payload.args();
    let maybe_receiver = args
        .get(1)
        .map(|encoded| bcs::from_bytes::<AccountAddress>(encoded));
    let maybe_amount = args.get(2).map(|encoded| bcs::from_bytes::<u64>(encoded));

    build_transfer_operations(
        payload,
        operation_index,
        sender,
        maybe_receiver,
        maybe_amount,
        currency,
    )
}

/// 为 coin 或 FA transfer 构造 Rosetta operations。
fn build_transfer_operations(
    payload: &EntryFunction,
    operation_index: u64,
    sender: AccountAddress,
    maybe_receiver: Option<Result<AccountAddress, bcs::Error>>,
    maybe_amount: Option<Result<u64, bcs::Error>>,
    currency: Currency,
) -> Vec<Operation> {
    let mut operations = vec![];

    if let (Some(Ok(receiver)), Some(Ok(amount))) = (maybe_receiver, maybe_amount) {
        operations.push(Operation::withdraw(
            operation_index,
            Some(OperationStatusType::Failure),
            AccountIdentifier::base_account(sender),
            currency.clone(),
            amount,
        ));
        operations.push(Operation::deposit(
            operation_index + 1,
            Some(OperationStatusType::Failure),
            AccountIdentifier::base_account(receiver),
            currency,
            amount,
        ));
    } else {
        warn!(
            "Failed to parse account's {} transfer {:?}",
            sender, payload
        );
    }

    operations
}

/// 从 write set 中解析 Rosetta operations。
///
/// 只有成功交易才有实际 state changes，因此该路径更精确，也能覆盖未显式跟踪脚本的余额变动。
async fn parse_operations_from_write_set(
    server_context: &RosettaContext,
    struct_tag: &StructTag,
    address: AccountAddress,
    data: &[u8],
    events: &[ContractEvent],
    maybe_sender: Option<AccountAddress>,
    version: u64,
    operation_index: u64,
    changes: &WriteSet,
    object_to_owner: &mut HashMap<AccountAddress, AccountAddress>,
    store_to_currency: &mut HashMap<AccountAddress, Currency>,
) -> ApiResult<Vec<Operation>> {
    // 根据 resource 类型决定要生成的 operation。
    match (
        struct_tag.address,
        struct_tag.module.as_str(),
        struct_tag.name.as_str(),
        struct_tag.type_args.len(),
    ) {
        // TODO: 处理 fungible asset store 本身的 object transfer。
        (AccountAddress::ONE, ACCOUNT_MODULE, ACCOUNT_RESOURCE, 0) => {
            parse_account_resource_changes(version, address, data, maybe_sender, operation_index)
        },
        (AccountAddress::ONE, STAKE_MODULE, STAKE_POOL_RESOURCE, 0) => {
            parse_stake_pool_resource_changes(
                server_context,
                version,
                address,
                data,
                events,
                operation_index,
            )
        },
        (AccountAddress::ONE, STAKING_CONTRACT_MODULE, STORE_RESOURCE, 0) => {
            parse_staking_contract_resource_changes(address, data, events, operation_index, changes)
                .await
        },
        (
            AccountAddress::ONE,
            STAKING_CONTRACT_MODULE,
            STAKING_GROUP_UPDATE_COMMISSION_RESOURCE,
            0,
        ) => parse_update_commission(address, data, events, operation_index, changes).await,
        (AccountAddress::ONE, DELEGATION_POOL_MODULE, DELEGATION_POOL_RESOURCE, 0) => {
            parse_delegation_pool_resource_changes(address, data, events, operation_index, changes)
                .await
        },
        (AccountAddress::ONE, COIN_MODULE, COIN_STORE_RESOURCE, 1) => {
            if let Some(type_tag) = struct_tag.type_args.first() {
                // 查找 currency 并按对应类型解析。
                let maybe_currency = find_coin_currency(&server_context.currencies, type_tag);

                if let Some(currency) = maybe_currency {
                    parse_coinstore_changes(
                        currency.clone(),
                        type_tag.to_canonical_string(),
                        version,
                        address,
                        data,
                        events,
                        operation_index,
                    )
                } else {
                    Ok(vec![])
                }
            } else {
                warn!(
                    "Failed to parse coinstore {} at version {}",
                    struct_tag.to_canonical_string(),
                    version
                );
                Ok(vec![])
            }
        },
        (AccountAddress::ONE, FUNGIBLE_ASSET_MODULE, FUNGIBLE_STORE_RESOURCE, 0) => {
            parse_fungible_store_changes(
                object_to_owner,
                store_to_currency,
                address,
                events,
                operation_index,
            )
        },
        _ => {
            // 未知类型直接跳过，不生成 operation。
            Ok(vec![])
        },
    }
}

fn parse_write_set<'a>(
    state_key: &'a StateKey,
    write_op: &'a WriteOp,
) -> Option<(StructTag, AccountAddress, &'a [u8])> {
    let (struct_tag, address) = match state_key.inner() {
        StateKeyInner::AccessPath(path) => match path.get_path() {
            Path::Resource(struct_tag) => (struct_tag, path.address),
            Path::ResourceGroup(group_tag) => (group_tag, path.address),
            _ => return None,
        },
        _ => {
            // 只处理 access path。
            return None;
        },
    };

    let bytes = write_op.bytes()?;

    Some((struct_tag, address, bytes))
}

fn preprocess_write_set<'a>(
    server_context: &RosettaContext,
    state_key: &'a StateKey,
    write_op: &'a WriteOp,
    _maybe_payload: Option<&TransactionPayload>,
    version: u64,
    object_to_owner: &mut HashMap<AccountAddress, AccountAddress>,
    store_to_currency: &mut HashMap<AccountAddress, Currency>,
) -> Vec<(StructTag, AccountAddress, Vec<u8>)> {
    let write_set_data = parse_write_set(state_key, write_op);
    if write_set_data.is_none() {
        return vec![];
    }
    let (struct_tag, address, data) = write_set_data.unwrap();

    // 预先确定 store owner 以及 store 对应的 metadata address。
    let mut resources = vec![];
    match (
        struct_tag.address,
        struct_tag.module.as_str(),
        struct_tag.name.as_str(),
    ) {
        (AccountAddress::ONE, OBJECT_MODULE, OBJECT_RESOURCE_GROUP) => {
            // 解析 resource group 中的底层 resources。
            let maybe_resource_group = bcs::from_bytes::<ResourceGroup>(data);
            let resource_group = match maybe_resource_group {
                Ok(resource_group) => resource_group,
                Err(err) => {
                    warn!(
                        "Failed to parse object resource group in version {}: {:#}",
                        version, err
                    );
                    return vec![];
                },
            };

            for (struct_tag, bytes) in resource_group.iter() {
                match (
                    struct_tag.address,
                    struct_tag.module.as_str(),
                    struct_tag.name.as_str(),
                ) {
                    (AccountAddress::ONE, OBJECT_MODULE, OBJECT_CORE_RESOURCE) => {
                        parse_object_owner(address, bytes, object_to_owner);
                    },
                    (AccountAddress::ONE, FUNGIBLE_ASSET_MODULE, FUNGIBLE_STORE_RESOURCE) => {
                        parse_fungible_store_metadata(
                            &server_context.currencies,
                            version,
                            address,
                            bytes,
                            store_to_currency,
                        );
                    },
                    _ => {},
                }

                // 只保留 framework address 下的资源变更。
                if struct_tag.address == AccountAddress::ONE {
                    resources.push((struct_tag.clone(), address, bytes.clone()));
                }
            }
        },
        (AccountAddress::ONE, ..) => {
            // 只保留 framework address 下的资源变更。
            // TODO: 这里的过滤条件后续可以更严格。
            resources.push((struct_tag.clone(), address, data.to_vec()));
        },
        _ => {},
    }

    resources
}

fn parse_object_owner(
    object_address: AccountAddress,
    data: &[u8],
    object_to_owner: &mut HashMap<AccountAddress, AccountAddress>,
) {
    if let Ok(object_core) = bcs::from_bytes::<ObjectCoreResource>(data) {
        object_to_owner.insert(object_address, object_core.owner);
    }
}

/// 解析 account resource changes；当前仅支持 create account。
fn parse_account_resource_changes(
    version: u64,
    address: AccountAddress,
    data: &[u8],
    maybe_sender: Option<AccountAddress>,
    operation_index: u64,
) -> ApiResult<Vec<Operation>> {
    // TODO: 处理 key rotation。
    let mut operations = Vec::new();
    if let Ok(account) = bcs::from_bytes::<AccountResource>(data) {
        // account sequence number 增加可能代表账户创建。
        // sequence number 为 0 时视为 create account。
        if 0 == account.sequence_number() {
            operations.push(Operation::create_account(
                operation_index,
                Some(OperationStatusType::Success),
                address,
                maybe_sender.unwrap_or(AccountAddress::ONE),
            ));
        }
    } else {
        warn!(
            "Failed to parse AccountResource for {} at version {}",
            address, version
        );
    }

    Ok(operations)
}

fn parse_stake_pool_resource_changes(
    _server_context: &RosettaContext,
    _version: u64,
    _pool_address: AccountAddress,
    _data: &[u8],
    _events: &[ContractEvent],
    _operation_index: u64,
) -> ApiResult<Vec<Operation>> {
    let operations = Vec::new();

    // 此处只关注 stake pool 带来的余额变动。
    // TODO: 当前尚不支持 staking 余额变更。
    /*    if let Some(owner_address) = server_context.pool_address_to_owner.get(&pool_address) {
            if let Ok(stakepool) = bcs::from_bytes::<StakePool>(data) {
                let total_stake_account = AccountIdentifier::total_stake_account(*owner_address);
                let operator_stake_account = AccountIdentifier::operator_stake_account(
                    *owner_address,
                    stakepool.operator_address,
                );

                // 读取 add stake events。
                let add_stake_events = filter_events(
                    events,
                    stakepool.add_stake_events.key(),
                    |event_key, event| {
                        if let Ok(event) = bcs::from_bytes::<aptos_types::stake_pool::AddStakeEvent>(
                            event.event_data(),
                        ) {
                            Some(event)
                        } else {
                            warn!(
                                "Failed to parse add stake event!  Skipping for {}:{}",
                                event_key.get_creator_address(),
                                event_key.get_creation_number()
                            );
                            None
                        }
                    },
                );

                // 每个 stake event 都分发到两个 sub balance；账户侧 withdraw 由 coin 解析处理。
                for event in add_stake_events {
                    operations.push(Operation::deposit(
                        operation_index,
                        Some(OperationStatusType::Success),
                        total_stake_account.clone(),
                        native_coin(),
                        event.amount_added,
                    ));
                    operation_index += 1;
                    operations.push(Operation::deposit(
                        operation_index,
                        Some(OperationStatusType::Success),
                        operator_stake_account.clone(),
                        native_coin(),
                        event.amount_added,
                    ));
                    operation_index += 1;
                }

                // 读取 withdraw stake events。
                let withdraw_stake_events = filter_events(
                    events,
                    stakepool.withdraw_stake_events.key(),
                    |event_key, event| {
                        if let Ok(event) = bcs::from_bytes::<WithdrawStakeEvent>(event.event_data()) {
                            Some(event)
                        } else {
                            warn!(
                                "Failed to parse withdraw stake event!  Skipping for {}:{}",
                                event_key.get_creator_address(),
                                event_key.get_creation_number()
                            );
                            None
                        }
                    },
                );

                // 每个 withdraw event 都需要从 stake pool 余额中扣除金额。
                for event in withdraw_stake_events {
                    operations.push(Operation::withdraw(
                        operation_index,
                        Some(OperationStatusType::Success),
                        total_stake_account.clone(),
                        native_coin(),
                        event.amount_withdrawn,
                    ));
                    operation_index += 1;
                    operations.push(Operation::withdraw(
                        operation_index,
                        Some(OperationStatusType::Success),
                        operator_stake_account.clone(),
                        native_coin(),
                        event.amount_withdrawn,
                    ));
                    operation_index += 1;
                }

                // 读取 staking rewards events。
                let distribute_rewards_events = filter_events(
                    events,
                    stakepool.distribute_rewards_events.key(),
                    |event_key, event| {
                        if let Ok(event) = bcs::from_bytes::<DistributeRewardsEvent>(event.event_data())
                        {
                            Some(event)
                        } else {
                            warn!(
                                "Failed to parse distribute rewards event!  Skipping for {}:{}",
                                event_key.get_creator_address(),
                                event_key.get_creation_number()
                            );
                            None
                        }
                    },
                );

                // 每个 distribute rewards event 都把奖励加到 staking pools。
                for event in distribute_rewards_events {
                    operations.push(Operation::staking_reward(
                        operation_index,
                        Some(OperationStatusType::Success),
                        total_stake_account.clone(),
                        native_coin(),
                        event.rewards_amount,
                    ));
                    operation_index += 1;
                    operations.push(Operation::staking_reward(
                        operation_index,
                        Some(OperationStatusType::Success),
                        operator_stake_account.clone(),
                        native_coin(),
                        event.rewards_amount,
                    ));
                    operation_index += 1;
                }

                // set voter 必须在 `staking_contract` 处理，因为这里没有对应 event。

                // 处理 set operator events。
                let set_operator_events = filter_events(
                    events,
                    stakepool.set_operator_events.key(),
                    |event_key, event| {
                        if let Ok(event) = bcs::from_bytes::<aptos_types::stake_pool::SetOperatorEvent>(
                            event.event_data(),
                        ) {
                            Some(event)
                        } else {
                            // 解析失败时无法生成对应 operation。
                            warn!(
                                "Failed to parse set operator event!  Skipping for {}:{}",
                                event_key.get_creator_address(),
                                event_key.get_creation_number()
                            );
                            None
                        }
                    },
                );

                // 每个 set operator event 都变更 operator，并在新旧 operator 间转移 stake 余额。
                // 放在余额转移之后处理，便于计算最终余额变化。
                let final_staked_amount = stakepool.get_total_staked_amount();
                for event in set_operator_events {
                    operations.push(Operation::set_operator(
                        operation_index,
                        Some(OperationStatusType::Success),
                        *owner_address,
                        Some(AccountIdentifier::base_account(event.old_operator)),
                        AccountIdentifier::base_account(event.new_operator),
                    ));
                    operation_index += 1;

                    let old_operator_account =
                        AccountIdentifier::operator_stake_account(*owner_address, event.old_operator);
                    operations.push(Operation::withdraw(
                        operation_index,
                        Some(OperationStatusType::Success),
                        old_operator_account,
                        native_coin(),
                        final_staked_amount,
                    ));
                    operation_index += 1;
                    let new_operator_account =
                        AccountIdentifier::operator_stake_account(*owner_address, event.old_operator);
                    operations.push(Operation::deposit(
                        operation_index,
                        Some(OperationStatusType::Success),
                        new_operator_account,
                        native_coin(),
                        final_staked_amount,
                    ));
                    operation_index += 1;
                }
            } else {
                warn!(
                    "Failed to parse stakepool for {} at version {}",
                    pool_address, version
                );
            }
        }
    */
    Ok(operations)
}

/// 处理 0x1::staking_contract resource changes。
async fn parse_staking_contract_resource_changes(
    owner_address: AccountAddress,
    data: &[u8],
    events: &[ContractEvent],
    mut operation_index: u64,
    changes: &WriteSet,
) -> ApiResult<Vec<Operation>> {
    let mut operations = Vec::new();

    // 这里只处理 staking contract 上的 voter events；pool 上的 direct events 会被忽略。
    if let Ok(store) = bcs::from_bytes::<Store>(data) {
        // 收集本次交易创建的所有 stake pools。
        let stake_pools: BTreeMap<AccountAddress, StakePool> = changes
            .write_op_iter()
            .filter_map(|(state_key, write_op)| {
                let data = write_op.bytes();

                let mut ret = None;
                if let (StateKeyInner::AccessPath(path), Some(data)) = (state_key.inner(), data) {
                    if let Some(struct_tag) = path.get_struct_tag() {
                        if let (AccountAddress::ONE, STAKE_MODULE, STAKE_POOL_RESOURCE) = (
                            struct_tag.address,
                            struct_tag.module.as_str(),
                            struct_tag.name.as_str(),
                        ) {
                            if let Ok(pool) = bcs::from_bytes::<StakePool>(data) {
                                ret = Some((path.address, pool))
                            }
                        }
                    }
                }

                ret
            })
            .collect();

        // 收集所有 stake pool 的 operator events，并汇总 total stake。
        let mut set_operator_operations = vec![];
        let mut total_stake = 0;
        for (operator, staking_contract) in store.staking_contracts {
            if let Some(stake_pool) = stake_pools.get(&staking_contract.pool_address) {
                // 跳过 operator 不匹配的 pool。
                if operator != stake_pool.operator_address {
                    continue;
                }
                total_stake += stake_pool.get_total_staked_amount();

                // 获取该 stake pool 的所有 set operator events。
                let set_operator_events = filter_events(
                    events,
                    stake_pool.set_operator_events.key(),
                    |event_key, event| {
                        if let Ok(event) = bcs::from_bytes::<SetOperatorEvent>(event.event_data()) {
                            Some(event)
                        } else {
                            // 解析失败时无法生成对应 operation。
                            warn!(
                                "Failed to parse set operator event!  Skipping for {}:{}",
                                event_key.get_creator_address(),
                                event_key.get_creation_number()
                            );
                            None
                        }
                    },
                );
                let set_operator_events_v2 =
                    filter_v2_events(&SET_OPERATOR_EVENT_TAG, events, |event| {
                        if let Ok(event) = bcs::from_bytes::<SetOperatorEvent>(event.event_data()) {
                            Some(event)
                        } else {
                            // 解析失败时无法生成对应 operation。
                            warn!("Failed to parse set operator event!  Skipping",);
                            None
                        }
                    });

                for event in set_operator_events
                    .into_iter()
                    .chain(set_operator_events_v2)
                {
                    set_operator_operations.push(Operation::set_operator(
                        operation_index,
                        Some(OperationStatusType::Success),
                        owner_address,
                        Some(AccountIdentifier::base_account(event.old_operator)),
                        AccountIdentifier::base_account(event.new_operator),
                        None,
                    ));
                    operation_index += 1;
                }
            }
        }

        // 处理 set voter events；stake pool 上没有对应 events。
        let set_voter_events = filter_events(
            events,
            store.update_voter_events.key(),
            |event_key, event| {
                if let Ok(event) = bcs::from_bytes::<UpdateVoterEvent>(event.event_data()) {
                    Some(event)
                } else {
                    // 解析失败时无法生成对应 operation。
                    warn!(
                        "Failed to parse update voter event!  Skipping for {}:{}",
                        event_key.get_creator_address(),
                        event_key.get_creation_number()
                    );
                    None
                }
            },
        );
        let set_voter_events_v2 = filter_v2_events(&UPDATE_VOTER_EVENT_TAG, events, |event| {
            if let Ok(event) = bcs::from_bytes::<UpdateVoterEvent>(event.event_data()) {
                Some(event)
            } else {
                // 解析失败时无法生成对应 operation。
                warn!("Failed to parse update_voter event!  Skipping",);
                None
            }
        });

        // 解析所有 set voter events。
        for event in set_voter_events.into_iter().chain(set_voter_events_v2) {
            operations.push(Operation::set_voter(
                operation_index,
                Some(OperationStatusType::Success),
                owner_address,
                Some(AccountIdentifier::base_account(event.operator)),
                AccountIdentifier::base_account(event.new_voter),
            ));
            operation_index += 1;
        }

        // 现在附加所有 set operator operations，并带上 total stake。
        for mut operation in set_operator_operations.into_iter() {
            if let Some(inner) = operation.metadata.as_mut() {
                inner.staked_balance = Some(total_stake.into())
            }
            operations.push(operation);
        }

        // 处理 distribute events；stake pool 上没有对应 events。
        let distribute_staking_rewards_events =
            filter_events(events, store.distribute_events.key(), |event_key, event| {
                if let Ok(event) = bcs::from_bytes::<DistributeEvent>(event.event_data()) {
                    Some(event)
                } else {
                    // 解析失败时无法生成对应 operation。
                    warn!(
                        "Failed to parse distribute event!  Skipping for {}:{}",
                        event_key.get_creator_address(),
                        event_key.get_creation_number()
                    );
                    None
                }
            });
        let distribute_staking_rewards_events_v2 =
            filter_v2_events(&DISTRIBUTE_STAKING_REWARDS_TAG, events, |event| {
                if let Ok(event) = bcs::from_bytes::<DistributeEvent>(event.event_data()) {
                    Some(event)
                } else {
                    // 解析失败时无法生成对应 operation。
                    warn!("Failed to parse distribute_rewards event!  Skipping");
                    None
                }
            });

        // 每个 distribute event 都生成 staking reward operation。
        for event in distribute_staking_rewards_events
            .into_iter()
            .chain(distribute_staking_rewards_events_v2)
        {
            operations.push(Operation::staking_reward(
                operation_index,
                Some(OperationStatusType::Success),
                AccountIdentifier::base_account(event.recipient),
                native_coin(),
                event.amount,
            ));
            operation_index += 1;
        }
    }

    Ok(operations)
}

/// 解析 0x1::staking_contract commission updates。
async fn parse_update_commission(
    _owner_address: AccountAddress,
    data: &[u8],
    events: &[ContractEvent],
    mut operation_index: u64,
    _changes: &WriteSet,
) -> ApiResult<Vec<Operation>> {
    let mut operations = Vec::new();

    // 这里只处理 staking contract 上的 commission events；pool 上的 direct events 会被忽略。
    if let Ok(event_holder) = bcs::from_bytes::<StakingGroupUpdateCommissionEvent>(data) {
        let update_commission_events = filter_events(
            events,
            event_holder.update_commission_events.key(),
            |event_key, event| {
                if let Ok(event) = bcs::from_bytes::<UpdateCommissionEvent>(event.event_data()) {
                    Some(event)
                } else {
                    // 解析失败时无法生成对应 operation。
                    warn!(
                        "Failed to parse update commission event!  Skipping for {}:{}",
                        event_key.get_creator_address(),
                        event_key.get_creation_number()
                    );
                    None
                }
            },
        );

        let update_commission_events_v2 =
            filter_v2_events(&UPDATE_COMMISSION_TAG, events, |event| {
                if let Ok(event) = bcs::from_bytes::<UpdateCommissionEvent>(event.event_data()) {
                    Some(event)
                } else {
                    // 解析失败时无法生成对应 operation。
                    warn!("Failed to parse update commission event!  Skipping",);
                    None
                }
            });

        // 每个 update commission event 都生成 update commission operation。
        for event in update_commission_events
            .into_iter()
            .chain(update_commission_events_v2)
        {
            operations.push(Operation::update_commission(
                operation_index,
                Some(OperationStatusType::Success),
                event.staker,
                Some(AccountIdentifier::base_account(event.operator)),
                Some(event.new_commission_percentage),
            ));
            operation_index += 1;
        }
    }
    Ok(operations)
}

/// 解析 delegation pool resource changes。
async fn parse_delegation_pool_resource_changes(
    _owner_address: AccountAddress,
    _data: &[u8],
    events: &[ContractEvent],
    mut operation_index: u64,
    _changes: &WriteSet,
) -> ApiResult<Vec<Operation>> {
    let mut operations = vec![];

    for e in events {
        let struct_tag = match e.type_tag() {
            TypeTag::Struct(struct_tag) => struct_tag,
            _ => continue,
        };

        match (
            struct_tag.address,
            struct_tag.module.as_str(),
            struct_tag.name.as_str(),
        ) {
            (AccountAddress::ONE, DELEGATION_POOL_MODULE, WITHDRAW_STAKE_EVENT)
            | (AccountAddress::ONE, DELEGATION_POOL_MODULE, WITHDRAW_STAKE) => {
                let event: WithdrawUndelegatedEvent =
                    if let Ok(event) = bcs::from_bytes(e.event_data()) {
                        event
                    } else {
                        warn!(
                            "Failed to parse withdraw undelegated event! Skipping for {}:{}",
                            e.v1()?.key().get_creator_address(),
                            e.v1()?.key().get_creation_number()
                        );
                        continue;
                    };

                operations.push(Operation::withdraw_undelegated_stake(
                    operation_index,
                    Some(OperationStatusType::Success),
                    event.delegator_address,
                    AccountIdentifier::base_account(event.pool_address),
                    Some(event.amount_withdrawn),
                ));
                operation_index += 1;
            },
            _ => continue,
        }
    }

    Ok(operations)
}

/// 解析 coin store 的直接变更，生成 withdraw 和 deposit operations。
fn parse_coinstore_changes(
    currency: Currency,
    coin_type: String,
    version: u64,
    address: AccountAddress,
    data: &[u8],
    events: &[ContractEvent],
    mut operation_index: u64,
) -> ApiResult<Vec<Operation>> {
    let coin_store: CoinStoreResourceUntyped = if let Ok(coin_store) = bcs::from_bytes(data) {
        coin_store
    } else {
        warn!(
            "Coin store failed to parse for coin type {:?} and address {} at version {}",
            currency, address, version
        );
        return Ok(vec![]);
    };

    let mut operations = vec![];

    // 找不到 currency 时跳过对应余额变更。
    let mut withdraw_amounts = get_amount_from_event(events, coin_store.withdraw_events().key());
    withdraw_amounts.append(&mut get_amount_from_event_v2(
        events,
        &COIN_WITHDRAW_TYPE_TAG,
        address,
        &coin_type,
    ));
    for amount in withdraw_amounts {
        operations.push(Operation::withdraw(
            operation_index,
            Some(OperationStatusType::Success),
            AccountIdentifier::base_account(address),
            currency.clone(),
            amount,
        ));
        operation_index += 1;
    }

    let mut deposit_amounts = get_amount_from_event(events, coin_store.deposit_events().key());
    deposit_amounts.append(&mut get_amount_from_event_v2(
        events,
        &COIN_DEPOSIT_TYPE_TAG,
        address,
        &coin_type,
    ));
    for amount in deposit_amounts {
        operations.push(Operation::deposit(
            operation_index,
            Some(OperationStatusType::Success),
            AccountIdentifier::base_account(address),
            currency.clone(),
            amount,
        ));
        operation_index += 1;
    }

    Ok(operations)
}

fn parse_fungible_store_metadata(
    currencies: &HashSet<Currency>,
    version: u64,
    address: AccountAddress,
    data: &[u8],
    store_to_currency: &mut HashMap<AccountAddress, Currency>,
) {
    let fungible_store: FungibleStoreResource = if let Ok(fungible_store) = bcs::from_bytes(data) {
        fungible_store
    } else {
        warn!(
            "Fungible store failed to parse for address {} at version {} : {}",
            address,
            version,
            hex::encode(data)
        );
        return;
    };

    let metadata_address = fungible_store.metadata();
    let maybe_currency = find_fa_currency(currencies, metadata_address);
    if let Some(currency) = maybe_currency {
        store_to_currency.insert(address, currency);
    }
}

/// 解析 fungible store 的直接变更，生成 withdraw 和 deposit operations。
///
/// 需要先检查变更内容，才能知道它对应哪个 FA。
fn parse_fungible_store_changes(
    object_to_owner: &HashMap<AccountAddress, AccountAddress>,
    store_to_currency: &HashMap<AccountAddress, Currency>,
    address: AccountAddress,
    events: &[ContractEvent],
    mut operation_index: u64,
) -> ApiResult<Vec<Operation>> {
    let mut operations = vec![];

    // 查找 fungible asset 与 currency 的关联。
    let maybe_currency = store_to_currency.get(&address);
    if maybe_currency.is_none() {
        return Ok(operations);
    }
    let currency = maybe_currency.unwrap();

    // 找到 currency 后填充 operations；如果没有 owner，说明 write set 缺少所需数据。
    let maybe_owner = object_to_owner.get(&address);
    if maybe_owner.is_none() {
        warn!(
            "First pass did not catch owner for fungible store \"{}\", returning no operations",
            address
        );
        return Ok(operations);
    }

    let owner = maybe_owner.copied().unwrap();

    let withdraw_amounts = get_amount_from_fa_event(events, &WITHDRAW_TYPE_TAG, address);
    for amount in withdraw_amounts {
        operations.push(Operation::withdraw(
            operation_index,
            Some(OperationStatusType::Success),
            AccountIdentifier::base_account(owner),
            currency.clone(),
            amount,
        ));
        operation_index += 1;
    }

    let deposit_amounts = get_amount_from_fa_event(events, &DEPOSIT_TYPE_TAG, address);
    for amount in deposit_amounts {
        operations.push(Operation::deposit(
            operation_index,
            Some(OperationStatusType::Success),
            AccountIdentifier::base_account(owner),
            currency.clone(),
            amount,
        ));
        operation_index += 1;
    }

    Ok(operations)
}

/// 从 withdraw 或 deposit event 中提取余额变动。
fn get_amount_from_event(events: &[ContractEvent], event_key: &EventKey) -> Vec<u64> {
    filter_events(events, event_key, |event_key, event| {
        if let Ok(event) = bcs::from_bytes::<WithdrawEvent>(event.event_data()) {
            Some(event.amount())
        } else {
            // 解析失败时无法生成对应余额变动。
            warn!(
                "Failed to parse coin store withdraw event!  Skipping for {}:{}",
                event_key.get_creator_address(),
                event_key.get_creation_number()
            );
            None
        }
    })
}

fn get_amount_from_event_v2(
    events: &[ContractEvent],
    type_tag: &TypeTag,
    account_address: AccountAddress,
    coin_type: &String,
) -> Vec<u64> {
    filter_v2_events(type_tag, events, |event| {
        if let Ok(event) = bcs::from_bytes::<CoinWithdraw>(event.event_data()) {
            if event.account() == &account_address && event.coin_type() == coin_type {
                Some(event.amount())
            } else {
                None
            }
        } else {
            // 解析失败时无法生成对应余额变动。
            warn!("Failed to parse fungible store event!  Skipping");
            None
        }
    })
}

/// 从 FA withdraw 或 deposit event 中提取余额变动。
fn get_amount_from_fa_event(
    events: &[ContractEvent],
    type_tag: &TypeTag,
    store_address: AccountAddress,
) -> Vec<u64> {
    filter_v2_events(type_tag, events, |event| {
        // 这里只做反序列化，DepositFAEvent 与 WithdrawFAEvent 的字段相同。
        if let Ok(event) = bcs::from_bytes::<DepositFAEvent>(event.event_data()) {
            if event.store == store_address {
                Some(event.amount)
            } else {
                None
            }
        } else {
            // 解析失败时无法生成对应余额变动。
            warn!("Failed to parse fungible store event!  Skipping");
            None
        }
    })
}

/// 过滤 storage_fee_refund 非零的 v2 FeeStatement events。
fn get_fee_statement_from_event(events: &[ContractEvent]) -> Vec<FeeStatement> {
    events
        .iter()
        .filter_map(|event| {
            if let Ok(Some(fee_statement)) = event.try_v2_typed(&FEE_STATEMENT_EVENT_TYPE) {
                Some(fee_statement)
            } else {
                None
            }
        })
        .collect()
}

/// 按指定 event key 过滤 events。
fn filter_events<F: Fn(&EventKey, &ContractEvent) -> Option<T>, T>(
    events: &[ContractEvent],
    event_key: &EventKey,
    parser: F,
) -> Vec<T> {
    events
        .iter()
        .filter(|event| event.is_v1())
        .filter(|event| event.v1().unwrap().key() == event_key)
        .sorted_by(|a, b| {
            a.v1()
                .unwrap()
                .sequence_number()
                .cmp(&b.v1().unwrap().sequence_number())
        })
        .filter_map(|event| parser(event_key, event))
        .collect()
}

fn filter_v2_events<F: Fn(&ContractEventV2) -> Option<T>, T>(
    event_type: &TypeTag,
    events: &[ContractEvent],
    parser: F,
) -> Vec<T> {
    events
        .iter()
        .filter(|event| event.is_v2())
        .map(|event| event.v2().unwrap())
        .filter(|event| event_type == event.type_tag())
        .filter_map(parser)
        .collect()
}

/// 辅助判断 transaction 中 operation 类型的枚举。
pub enum OperationDetails {
    CreateAccount,
    TransferCoin {
        currency: Currency,
        withdraw_event_key: Option<EventKey>,
        deposit_event_key: Option<EventKey>,
    },
}

/// 从 [`Operation`] 集合提取出的内部构造操作。
///
/// 这是 Rosetta construction 流程的中间表示，不是链上交易类型。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum InternalOperation {
    CreateAccount(CreateAccount),
    Transfer(Transfer),
    SetOperator(SetOperator),
    SetVoter(SetVoter),
    InitializeStakePool(InitializeStakePool),
    ResetLockup(ResetLockup),
    UnlockStake(UnlockStake),
    UpdateCommission(UpdateCommission),
    WithdrawUndelegated(WithdrawUndelegated),
    DistributeStakingRewards(DistributeStakingRewards),
    AddDelegatedStake(AddDelegatedStake),
    UnlockDelegatedStake(UnlockDelegatedStake),
}

impl InternalOperation {
    /// 从一组 [`Operation`] 提取 [`InternalOperation`]。
    /// TODO: 这里的解析逻辑需要拆分。
    pub fn extract(
        server_context: &RosettaContext,
        operations: &Vec<Operation>,
    ) -> ApiResult<InternalOperation> {
        match operations.len() {
            // 单个 operation 对应的动作。
            1 => {
                if let Some(operation) = operations.first() {
                    match OperationType::from_str(&operation.operation_type) {
                        Ok(OperationType::InitializeStakePool) => {
                            if let (
                                Some(OperationMetadata {
                                    new_operator,
                                    new_voter,
                                    staked_balance,
                                    commission_percentage,
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                let owner_address = account.account_address()?;
                                let operator_address = if let Some(address) = new_operator {
                                    address.account_address()?
                                } else {
                                    owner_address
                                };
                                let voter_address = if let Some(address) = new_voter {
                                    address.account_address()?
                                } else {
                                    owner_address
                                };

                                return Ok(Self::InitializeStakePool(InitializeStakePool {
                                    owner: owner_address,
                                    operator: operator_address,
                                    voter: voter_address,
                                    amount: staked_balance.map(u64::from).unwrap_or_default(),
                                    commission_percentage: commission_percentage
                                        .map(u64::from)
                                        .unwrap_or_default(),
                                    seed: vec![],
                                }));
                            }
                        },
                        Ok(OperationType::CreateAccount) => {
                            if let (
                                Some(OperationMetadata {
                                    sender: Some(sender),
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                return Ok(Self::CreateAccount(CreateAccount {
                                    sender: sender.account_address()?,
                                    new_account: account.account_address()?,
                                }));
                            }
                        },
                        Ok(OperationType::SetOperator) => {
                            if let (
                                Some(OperationMetadata {
                                    old_operator,
                                    new_operator: Some(new_operator),
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                let old_operator = if let Some(old_operator) = old_operator {
                                    Some(old_operator.account_address()?)
                                } else {
                                    None
                                };

                                return Ok(Self::SetOperator(SetOperator {
                                    owner: account.account_address()?,
                                    old_operator,
                                    new_operator: new_operator.account_address()?,
                                }));
                            }
                        },
                        Ok(OperationType::SetVoter) => {
                            if let (
                                Some(OperationMetadata {
                                    operator,
                                    new_voter: Some(new_voter),
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                let operator = if let Some(operator) = operator {
                                    Some(operator.account_address()?)
                                } else {
                                    None
                                };
                                return Ok(Self::SetVoter(SetVoter {
                                    owner: account.account_address()?,
                                    operator,
                                    new_voter: new_voter.account_address()?,
                                }));
                            }
                        },
                        Ok(OperationType::ResetLockup) => {
                            if let (Some(OperationMetadata { operator, .. }), Some(account)) =
                                (&operation.metadata, &operation.account)
                            {
                                let operator = if let Some(operator) = operator {
                                    operator.account_address()?
                                } else {
                                    return Err(ApiError::InvalidInput(Some(
                                        "Reset lockup missing operator field".to_string(),
                                    )));
                                };
                                return Ok(Self::ResetLockup(ResetLockup {
                                    owner: account.account_address()?,
                                    operator,
                                }));
                            }
                        },
                        Ok(OperationType::UnlockStake) => {
                            if let (
                                Some(OperationMetadata {
                                    operator, amount, ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                let operator = if let Some(operator) = operator {
                                    operator.account_address()?
                                } else {
                                    return Err(ApiError::InvalidInput(Some(
                                        "Unlock Stake missing operator field".to_string(),
                                    )));
                                };
                                return Ok(Self::UnlockStake(UnlockStake {
                                    owner: account.account_address()?,
                                    operator,
                                    amount: amount.map(u64::from).unwrap_or_default(),
                                }));
                            }
                        },
                        Ok(OperationType::UpdateCommission) => {
                            if let (
                                Some(OperationMetadata {
                                    operator,
                                    commission_percentage,
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                let operator = if let Some(operator) = operator {
                                    operator.account_address()?
                                } else {
                                    return Err(ApiError::InvalidInput(Some(
                                        "Unlock Stake missing operator field".to_string(),
                                    )));
                                };
                                return Ok(Self::UpdateCommission(UpdateCommission {
                                    owner: account.account_address()?,
                                    operator,
                                    new_commission_percentage: commission_percentage
                                        .map(u64::from)
                                        .unwrap_or_default(),
                                }));
                            }
                        },
                        Ok(OperationType::DistributeStakingRewards) => {
                            if let (
                                Some(OperationMetadata {
                                    operator: Some(operator),
                                    staker: Some(staker),
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                return Ok(Self::DistributeStakingRewards(
                                    DistributeStakingRewards {
                                        sender: account.account_address()?,
                                        operator: operator.account_address()?,
                                        staker: staker.account_address()?,
                                    },
                                ));
                            }
                        },
                        Ok(OperationType::AddDelegatedStake) => {
                            if let (
                                Some(OperationMetadata {
                                    pool_address: Some(pool_address),
                                    amount,
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                return Ok(Self::AddDelegatedStake(AddDelegatedStake {
                                    delegator: account.account_address()?,
                                    pool_address: pool_address.account_address()?,
                                    amount: amount.map(u64::from).unwrap_or_default(),
                                }));
                            }
                        },
                        Ok(OperationType::UnlockDelegatedStake) => {
                            if let (
                                Some(OperationMetadata {
                                    pool_address: Some(pool_address),
                                    amount,
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                return Ok(Self::UnlockDelegatedStake(UnlockDelegatedStake {
                                    delegator: account.account_address()?,
                                    pool_address: pool_address.account_address()?,
                                    amount: amount.map(u64::from).unwrap_or_default(),
                                }));
                            }
                        },
                        Ok(OperationType::WithdrawUndelegatedFunds) => {
                            if let (
                                Some(OperationMetadata {
                                    pool_address: Some(pool_address),
                                    amount,
                                    ..
                                }),
                                Some(account),
                            ) = (&operation.metadata, &operation.account)
                            {
                                return Ok(Self::WithdrawUndelegated(WithdrawUndelegated {
                                    delegator: account.account_address()?,
                                    amount_withdrawn: amount.map(u64::from).unwrap_or_default(),
                                    pool_address: pool_address.account_address()?,
                                }));
                            }
                        },
                        _ => {},
                    }
                }

                // 任意解析失败都返回 invalid operations。
                Err(ApiError::InvalidOperations(Some(format!(
                    "Unrecognized single operation {:?}",
                    operations
                ))))
            },
            // 两个 operation 只支持 coin transfer。
            2 => Ok(Self::Transfer(Transfer::extract_transfer(
                server_context,
                operations,
            )?)),
            // 其他组合都不是预期输入。
            _ => Err(ApiError::InvalidOperations(Some(format!(
                "Unrecognized operation combination {:?}",
                operations
            )))),
        }
    }

    /// transaction sender。
    pub fn sender(&self) -> AccountAddress {
        match self {
            Self::CreateAccount(inner) => inner.sender,
            Self::Transfer(inner) => inner.sender,
            Self::SetOperator(inner) => inner.owner,
            Self::SetVoter(inner) => inner.owner,
            Self::InitializeStakePool(inner) => inner.owner,
            Self::ResetLockup(inner) => inner.owner,
            Self::UnlockStake(inner) => inner.owner,
            Self::UpdateCommission(inner) => inner.owner,
            Self::WithdrawUndelegated(inner) => inner.delegator,
            Self::DistributeStakingRewards(inner) => inner.sender,
            Self::AddDelegatedStake(inner) => inner.delegator,
            Self::UnlockDelegatedStake(inner) => inner.delegator,
        }
    }

    pub fn payload(
        &self,
    ) -> ApiResult<(aptos_types::transaction::TransactionPayload, AccountAddress)> {
        Ok(match self {
            InternalOperation::CreateAccount(create_account) => (
                aptos_stdlib::aptos_account_create_account(create_account.new_account),
                create_account.sender,
            ),
            InternalOperation::Transfer(transfer) => {
                // 检查 currency 是否已知。
                let currency = &transfer.currency;

                // 对 APT 保留特殊处理，避免改变既有行为。
                if currency == &native_coin() {
                    return Ok((
                        aptos_stdlib::aptos_account_transfer(transfer.receiver, transfer.amount.0),
                        transfer.sender,
                    ));
                }

                // 其他 coin 与 FA 按 metadata 分别处理。
                if let Some(ref metadata) = currency.metadata {
                    match (&metadata.move_type, &metadata.fa_address) {
                        // 带 coin type 的 currency 始终使用 coin 路径，即使它已迁移。
                        (Some(coin_type), Some(_)) | (Some(coin_type), None) => {
                            let coin_type_tag = parse_type_tag(coin_type)
                                .map_err(|err| ApiError::InvalidInput(Some(err.to_string())))?;
                            (
                                aptos_stdlib::aptos_account_transfer_coins(
                                    coin_type_tag,
                                    transfer.receiver,
                                    transfer.amount.0,
                                ),
                                transfer.sender,
                            )
                        },
                        // 仅有 FA metadata address 的 currency 使用 FA 路径。
                        (None, Some(fa_address_str)) => {
                            let fa_address = AccountAddress::from_str(fa_address_str)?;

                            (
                                TransactionPayload::EntryFunction(EntryFunction::new(
                                    ModuleId::new(
                                        AccountAddress::ONE,
                                        ident_str!("primary_fungible_store").to_owned(),
                                    ),
                                    ident_str!("transfer").to_owned(),
                                    vec![TypeTag::Struct(Box::new(StructTag {
                                        address: AccountAddress::ONE,
                                        module: ident_str!(OBJECT_MODULE).into(),
                                        name: ident_str!(OBJECT_CORE_RESOURCE).into(),
                                        type_args: vec![],
                                    }))],
                                    vec![
                                        bcs::to_bytes(&fa_address).unwrap(),
                                        bcs::to_bytes(&transfer.receiver).unwrap(),
                                        bcs::to_bytes(&transfer.amount.0).unwrap(),
                                    ],
                                )),
                                transfer.sender,
                            )
                        },
                        _ => {
                            return Err(ApiError::InvalidInput(Some(format!(
                                "{} does not have a move type provided",
                                currency.symbol
                            ))))
                        },
                    }
                } else {
                    // 只有 server currency 列表配置错误时才会走到这里。
                    return Err(ApiError::InvalidInput(Some(format!(
                        "{} does not have a currency information provided",
                        currency.symbol
                    ))));
                }
            },
            InternalOperation::SetOperator(set_operator) => {
                if set_operator.old_operator.is_none() {
                    return Err(ApiError::InvalidInput(Some(
                        "SetOperator doesn't have an old operator".to_string(),
                    )));
                }
                (
                    aptos_stdlib::staking_contract_switch_operator_with_same_commission(
                        set_operator.old_operator.unwrap(),
                        set_operator.new_operator,
                    ),
                    set_operator.owner,
                )
            },
            InternalOperation::SetVoter(set_voter) => {
                if set_voter.operator.is_none() {
                    return Err(ApiError::InvalidInput(Some(
                        "Set voter doesn't have an operator".to_string(),
                    )));
                }
                (
                    aptos_stdlib::staking_contract_update_voter(
                        set_voter.operator.unwrap(),
                        set_voter.new_voter,
                    ),
                    set_voter.owner,
                )
            },
            InternalOperation::InitializeStakePool(init_stake_pool) => (
                aptos_stdlib::staking_contract_create_staking_contract(
                    init_stake_pool.operator,
                    init_stake_pool.voter,
                    init_stake_pool.amount,
                    init_stake_pool.commission_percentage,
                    init_stake_pool.seed.clone(),
                ),
                init_stake_pool.owner,
            ),
            InternalOperation::ResetLockup(reset_lockup) => (
                aptos_stdlib::staking_contract_reset_lockup(reset_lockup.operator),
                reset_lockup.owner,
            ),
            InternalOperation::UnlockStake(unlock_stake) => (
                aptos_stdlib::staking_contract_unlock_stake(
                    unlock_stake.operator,
                    unlock_stake.amount,
                ),
                unlock_stake.owner,
            ),
            InternalOperation::UpdateCommission(update_commision) => (
                aptos_stdlib::staking_contract_update_commision(
                    update_commision.operator,
                    update_commision.new_commission_percentage,
                ),
                update_commision.owner,
            ),
            InternalOperation::DistributeStakingRewards(distribute_staking_rewards) => (
                aptos_stdlib::staking_contract_distribute(
                    distribute_staking_rewards.staker,
                    distribute_staking_rewards.operator,
                ),
                distribute_staking_rewards.sender,
            ),
            InternalOperation::AddDelegatedStake(add_delegated_stake) => (
                aptos_stdlib::delegation_pool_add_stake(
                    add_delegated_stake.pool_address,
                    add_delegated_stake.amount,
                ),
                add_delegated_stake.delegator,
            ),
            InternalOperation::UnlockDelegatedStake(unlock_delegated_stake) => (
                aptos_stdlib::delegation_pool_unlock(
                    unlock_delegated_stake.pool_address,
                    unlock_delegated_stake.amount,
                ),
                unlock_delegated_stake.delegator,
            ),
            InternalOperation::WithdrawUndelegated(withdraw_undelegated) => (
                aptos_stdlib::delegation_pool_withdraw(
                    withdraw_undelegated.pool_address,
                    withdraw_undelegated.amount_withdrawn,
                ),
                withdraw_undelegated.delegator,
            ),
        })
    }
}

/// 创建账户的 construction operation。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CreateAccount {
    pub sender: AccountAddress,
    pub new_account: AccountAddress,
}

/// 账户之间转账的 construction operation。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Transfer {
    pub sender: AccountAddress,
    pub receiver: AccountAddress,
    pub amount: U64,
    pub currency: Currency,
}

impl Transfer {
    pub fn extract_transfer(
        server_context: &RosettaContext,
        operations: &Vec<Operation>,
    ) -> ApiResult<Transfer> {
        // 只支持 1:1 P2P transfer，由一个 Deposit 和一个 Withdraw operation 组成。
        if operations.len() != 2 {
            return Err(ApiError::InvalidTransferOperations(Some(
                "Must have exactly 2 operations a withdraw and a deposit",
            )));
        }

        let mut op_map = HashMap::new();
        for op in operations {
            let op_type = OperationType::from_str(&op.operation_type)?;
            op_map.insert(op_type, op);
        }

        if !op_map.contains_key(&OperationType::Deposit) {
            return Err(ApiError::InvalidTransferOperations(Some(
                "Must have a deposit",
            )));
        }

        // 校验账户与金额。
        let (sender, withdraw_amount) = if let Some(withdraw) = op_map.get(&OperationType::Withdraw)
        {
            if let (Some(account), Some(amount)) = (&withdraw.account, &withdraw.amount) {
                if account.is_base_account() {
                    (account.account_address()?, amount)
                } else {
                    return Err(ApiError::InvalidInput(Some(
                        "Transferring stake amounts is not supported".to_string(),
                    )));
                }
            } else {
                return Err(ApiError::InvalidTransferOperations(Some(
                    "Invalid withdraw account provided",
                )));
            }
        } else {
            return Err(ApiError::InvalidTransferOperations(Some(
                "Must have a withdraw",
            )));
        };

        let (receiver, deposit_amount) = if let Some(deposit) = op_map.get(&OperationType::Deposit)
        {
            if let (Some(account), Some(amount)) = (&deposit.account, &deposit.amount) {
                if account.is_base_account() {
                    (account.account_address()?, amount)
                } else {
                    return Err(ApiError::InvalidInput(Some(
                        "Transferring stake amounts is not supported".to_string(),
                    )));
                }
            } else {
                return Err(ApiError::InvalidTransferOperations(Some(
                    "Invalid deposit account provided",
                )));
            }
        } else {
            return Err(ApiError::InvalidTransferOperations(Some(
                "Must have a deposit",
            )));
        };

        // withdraw 与 deposit 的 currency 必须相同。
        if withdraw_amount.currency != deposit_amount.currency {
            return Err(ApiError::InvalidTransferOperations(Some(
                "Currency mismatch between withdraw and deposit",
            )));
        }

        // 确认 server 支持该 currency。
        if !server_context
            .currencies
            .contains(&withdraw_amount.currency)
        {
            return Err(ApiError::UnsupportedCurrency(Some(
                withdraw_amount.currency.symbol.clone(),
            )));
        }

        let withdraw_value = i128::from_str(&withdraw_amount.value)
            .map_err(|_| ApiError::InvalidTransferOperations(Some("Withdraw amount is invalid")))?;
        let deposit_value = i128::from_str(&deposit_amount.value)
            .map_err(|_| ApiError::InvalidTransferOperations(Some("Deposit amount is invalid")))?;

        // 转账不能创建或销毁 coin，withdraw 与 deposit 必须互为相反数。
        if -withdraw_value != deposit_value {
            return Err(ApiError::InvalidTransferOperations(Some(
                "Withdraw amount must be equal to negative of deposit amount",
            )));
        }

        // 前面使用 i128 避免比较时丢失精度；这里再确认实际金额可放入 u64。
        if deposit_value > u64::MAX as i128 {
            return Err(ApiError::InvalidTransferOperations(Some(
                "Transfer amount must not be greater than u64 max",
            )));
        }

        let transfer_amount = deposit_value as u64;

        Ok(Transfer {
            sender,
            receiver,
            amount: transfer_amount.into(),
            currency: deposit_amount.currency.clone(),
        })
    }
}

/// 设置 staking operator 的 construction operation。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SetOperator {
    pub owner: AccountAddress,
    pub old_operator: Option<AccountAddress>,
    pub new_operator: AccountAddress,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SetVoter {
    pub owner: AccountAddress,
    pub operator: Option<AccountAddress>,
    pub new_voter: AccountAddress,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InitializeStakePool {
    pub owner: AccountAddress,
    pub operator: AccountAddress,
    pub voter: AccountAddress,
    pub amount: u64,
    pub commission_percentage: u64,
    pub seed: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResetLockup {
    pub owner: AccountAddress,
    pub operator: AccountAddress,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UnlockStake {
    pub owner: AccountAddress,
    pub operator: AccountAddress,
    pub amount: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UpdateCommission {
    pub owner: AccountAddress,
    pub operator: AccountAddress,
    pub new_commission_percentage: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WithdrawUndelegated {
    pub delegator: AccountAddress,
    pub pool_address: AccountAddress,
    pub amount_withdrawn: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DistributeStakingRewards {
    pub sender: AccountAddress,
    pub operator: AccountAddress,
    pub staker: AccountAddress,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AddDelegatedStake {
    pub delegator: AccountAddress,
    pub pool_address: AccountAddress,
    pub amount: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UnlockDelegatedStake {
    pub delegator: AccountAddress,
    pub pool_address: AccountAddress,
    pub amount: u64,
}
