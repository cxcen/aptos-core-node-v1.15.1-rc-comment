// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Rosetta spec 中的 identifier 类型。
//!
//! [Spec](https://www.rosetta-api.org/docs/api_identifiers.html)

use crate::{
    common::{to_hex_lower, BlockHash, BLOCKCHAIN},
    error::{ApiError, ApiResult},
};
use aptos_types::{
    account_address::AccountAddress, chain_id::ChainId, transaction::TransactionInfo,
};
use serde::{Deserialize, Serialize};
use std::{
    convert::{TryFrom, TryInto},
    str::FromStr,
};

/// Rosetta AccountIdentifier，使用带 `0x` 前缀的十六进制账户地址表示。
/// 这是外部 API 标识，不等同于内部 storage key。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/AccountIdentifier.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AccountIdentifier {
    /// 带 `0x` 前缀的 AccountAddress 十六进制字符串。
    pub address: String,
    /// Rosetta sub-account，只用于 staking/delegation 等外部余额视图。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_account: Option<SubAccountIdentifier>,
}

impl AccountIdentifier {
    /// 将 Rosetta AccountIdentifier 转为 Aptos AccountAddress。
    pub fn account_address(&self) -> ApiResult<AccountAddress> {
        str_to_account_address(self.address.as_str())
    }

    /// 从 AccountIdentifier metadata 中读取 pool address（如果存在）。
    pub fn pool_address(&self) -> ApiResult<Option<AccountAddress>> {
        if let Some(sub_account) = &self.sub_account {
            if let Some(metadata) = &sub_account.metadata {
                return str_to_account_address(metadata.pool_address.as_str()).map(Some);
            }
        }

        Ok(None)
    }

    /// 为给定地址构造普通账户 AccountIdentifier。
    pub fn base_account(address: AccountAddress) -> Self {
        AccountIdentifier {
            address: to_hex_lower(&address),
            sub_account: None,
        }
    }

    /// 为给定地址构造 total stake sub-account，用于读取 stake 余额。
    pub fn total_stake_account(address: AccountAddress) -> Self {
        AccountIdentifier {
            address: to_hex_lower(&address),
            sub_account: Some(SubAccountIdentifier::new_total_stake()),
        }
    }

    /// 为给定地址构造 pending active stake sub-account。
    pub fn pending_active_stake_account(address: AccountAddress) -> Self {
        AccountIdentifier {
            address: to_hex_lower(&address),
            sub_account: Some(SubAccountIdentifier::new_pending_active_stake()),
        }
    }

    /// 为给定地址构造 active stake sub-account。
    pub fn active_stake_account(address: AccountAddress) -> Self {
        AccountIdentifier {
            address: to_hex_lower(&address),
            sub_account: Some(SubAccountIdentifier::new_active_stake()),
        }
    }

    /// 为给定地址构造 pending inactive stake sub-account。
    pub fn pending_inactive_stake_account(address: AccountAddress) -> Self {
        AccountIdentifier {
            address: to_hex_lower(&address),
            sub_account: Some(SubAccountIdentifier::new_pending_inactive_stake()),
        }
    }

    /// 为给定地址构造 inactive stake sub-account。
    pub fn inactive_stake_account(address: AccountAddress) -> Self {
        AccountIdentifier {
            address: to_hex_lower(&address),
            sub_account: Some(SubAccountIdentifier::new_inactive_stake()),
        }
    }

    /// 为给定 owner/operator 构造 operator stake sub-account。
    pub fn operator_stake_account(
        address: AccountAddress,
        operator_address: AccountAddress,
    ) -> Self {
        AccountIdentifier {
            address: to_hex_lower(&address),
            sub_account: Some(SubAccountIdentifier::new_operator_stake(operator_address)),
        }
    }

    /// 没有 sub-account 时返回 true。
    pub fn is_base_account(&self) -> bool {
        self.sub_account.is_none()
    }

    pub fn is_total_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_total_stake()
        } else {
            false
        }
    }

    pub fn is_commission(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_commission()
        } else {
            false
        }
    }

    pub fn is_rewards(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_rewards()
        } else {
            false
        }
    }

    pub fn is_pending_active_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_pending_active_stake()
        } else {
            false
        }
    }

    pub fn is_active_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_active_stake()
        } else {
            false
        }
    }

    pub fn is_pending_inactive_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_pending_inactive_stake()
        } else {
            false
        }
    }

    pub fn is_inactive_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_inactive_stake()
        } else {
            false
        }
    }

    pub fn is_delegator_active_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_delegator_active_stake()
        } else {
            false
        }
    }

    pub fn is_delegator_inactive_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_delegator_inactive_stake()
        } else {
            false
        }
    }

    pub fn is_delegator_pending_inactive_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            inner.is_delegator_pending_inactive_stake()
        } else {
            false
        }
    }

    pub fn is_operator_stake(&self) -> bool {
        if let Some(ref inner) = self.sub_account {
            !(inner.is_total_stake()
                || inner.is_active_stake()
                || inner.is_pending_active_stake()
                || inner.is_inactive_stake()
                || inner.is_pending_inactive_stake())
        } else {
            false
        }
    }

    /// 如果 sub-account 编码了 operator 地址，则解析并返回。
    pub fn operator_address(&self) -> ApiResult<AccountAddress> {
        if let Some(ref inner) = self.sub_account {
            inner.operator_address()
        } else {
            Err(ApiError::InternalError(Some(
                "Can't get operator address of a non-operator stake account".to_string(),
            )))
        }
    }
}

/// 将字符串解析为 AccountAddress，并转换成 Rosetta ApiError。
fn str_to_account_address(address: &str) -> Result<AccountAddress, ApiError> {
    AccountAddress::from_str(address)
        .map_err(|_| ApiError::InvalidInput(Some("Invalid account address".to_string())))
}

/// Rosetta SubAccountIdentifier 的多种约定：
/// 1. `stake` 表示 total stake；
/// 2. `stake-<operator>` 表示特定 operator 上的 stake；
/// 3. metadata 中的 pool address 和不同 stake 状态表示 delegation 视图。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SubAccountIdentifier {
    /// sub-account 地址或约定字符串，例如 `stake`。
    pub address: String,
    /// delegation staking 使用的附加 metadata。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<SubAccountIdentifierMetadata>,
}

const STAKE: &str = "stake";
const PENDING_ACTIVE_STAKE: &str = "pending_active_stake";
const ACTIVE_STAKE: &str = "active_stake";
const PENDING_INACTIVE_STAKE: &str = "pending_inactive_stake";
const INACTIVE_STAKE: &str = "inactive_stake";
const COMMISSION: &str = "commission";
const REWARDS: &str = "rewards";
const ACCOUNT_SEPARATOR: char = '-';

impl SubAccountIdentifier {
    pub fn new_total_stake() -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: STAKE.to_string(),
            metadata: None,
        }
    }

    pub fn new_pending_active_stake() -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: PENDING_ACTIVE_STAKE.to_string(),
            metadata: None,
        }
    }

    pub fn new_active_stake() -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: ACTIVE_STAKE.to_string(),
            metadata: None,
        }
    }

    pub fn new_pending_inactive_stake() -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: PENDING_INACTIVE_STAKE.to_string(),
            metadata: None,
        }
    }

    pub fn new_inactive_stake() -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: INACTIVE_STAKE.to_string(),
            metadata: None,
        }
    }

    pub fn new_delegated_total_stake(pool: &str) -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: STAKE.to_string(),
            metadata: Some(SubAccountIdentifierMetadata::new_pool_address(
                AccountAddress::from_str(pool).unwrap(),
            )),
        }
    }

    pub fn new_delegated_active_stake(pool: &str) -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: ACTIVE_STAKE.to_string(),
            metadata: Some(SubAccountIdentifierMetadata::new_pool_address(
                AccountAddress::from_str(pool).unwrap(),
            )),
        }
    }

    pub fn new_delegated_pending_inactive_stake(pool: &str) -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: PENDING_INACTIVE_STAKE.to_string(),
            metadata: Some(SubAccountIdentifierMetadata::new_pool_address(
                AccountAddress::from_str(pool).unwrap(),
            )),
        }
    }

    pub fn new_delegated_inactive_stake(pool: &str) -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: INACTIVE_STAKE.to_string(),
            metadata: Some(SubAccountIdentifierMetadata::new_pool_address(
                AccountAddress::from_str(pool).unwrap(),
            )),
        }
    }

    pub fn new_operator_stake(operator: AccountAddress) -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: format!("{}-{}", STAKE, to_hex_lower(&operator)),
            metadata: None,
        }
    }

    pub fn new_commission() -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: COMMISSION.to_string(),
            metadata: None,
        }
    }

    pub fn new_rewards() -> SubAccountIdentifier {
        SubAccountIdentifier {
            address: REWARDS.to_string(),
            metadata: None,
        }
    }

    pub fn is_total_stake(&self) -> bool {
        self.address.as_str() == STAKE
    }

    pub fn is_pending_active_stake(&self) -> bool {
        self.address.as_str() == PENDING_ACTIVE_STAKE
    }

    pub fn is_active_stake(&self) -> bool {
        self.address.as_str() == ACTIVE_STAKE && self.metadata.is_none()
    }

    pub fn is_pending_inactive_stake(&self) -> bool {
        self.address.as_str() == PENDING_INACTIVE_STAKE && self.metadata.is_none()
    }

    pub fn is_inactive_stake(&self) -> bool {
        self.address.as_str() == INACTIVE_STAKE && self.metadata.is_none()
    }

    pub fn is_commission(&self) -> bool {
        self.address.as_str() == COMMISSION && self.metadata.is_none()
    }

    pub fn is_rewards(&self) -> bool {
        self.address.as_str() == REWARDS && self.metadata.is_none()
    }

    pub fn is_delegator_active_stake(&self) -> bool {
        self.address.as_str() == ACTIVE_STAKE && self.metadata.is_some()
    }

    pub fn is_delegator_inactive_stake(&self) -> bool {
        self.address.as_str() == INACTIVE_STAKE && self.metadata.is_some()
    }

    pub fn is_delegator_pending_inactive_stake(&self) -> bool {
        self.address.as_str() == PENDING_INACTIVE_STAKE && self.metadata.is_some()
    }

    pub fn operator_address(&self) -> ApiResult<AccountAddress> {
        let mut parts = self.address.split(ACCOUNT_SEPARATOR);

        if let Some(stake) = parts.next() {
            if stake == STAKE {
                if let Some(operator) = parts.next() {
                    return str_to_account_address(operator);
                }
            }
        }

        Err(ApiError::InvalidInput(Some(format!(
            "Sub account isn't an operator address {:?}",
            self
        ))))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SubAccountIdentifierMetadata {
    /// 带 `0x` 前缀的 pool address 十六进制字符串。
    pub pool_address: String,
}

impl SubAccountIdentifierMetadata {
    pub fn new_pool_address(pool_address: AccountAddress) -> Self {
        SubAccountIdentifierMetadata {
            pool_address: to_hex_lower(&pool_address),
        }
    }
}

/// Rosetta block identifier。Aptos 底层按 version/transaction 组织数据；
/// 这里的 index 表示 Rosetta 视角的 block height，可包含多个交易。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/BlockIdentifier.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockIdentifier {
    /// block index，指向 Rosetta block height。
    pub index: u64,
    /// Rosetta block hash 表示，当前实际编码为 `chain_id-block_height`。
    pub hash: String,
}

impl BlockIdentifier {
    pub fn from_block(
        block: &aptos_rest_client::aptos_api_types::BcsBlock,
        chain_id: ChainId,
    ) -> BlockIdentifier {
        BlockIdentifier {
            index: block.block_height,
            hash: BlockHash::new(chain_id, block.block_height).to_string(),
        }
    }
}

/// 当前 Rosetta 部署对应的 network identifier。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/NetworkIdentifier.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkIdentifier {
    /// blockchain 名称，固定为 `aptos`。
    pub blockchain: String,
    /// network 名称，这里使用 Aptos ChainId 表示。
    pub network: String,
}

impl NetworkIdentifier {
    pub fn chain_id(&self) -> ApiResult<ChainId> {
        self.try_into()
    }
}

impl TryFrom<&NetworkIdentifier> for ChainId {
    type Error = ApiError;

    fn try_from(network_identifier: &NetworkIdentifier) -> Result<Self, Self::Error> {
        ChainId::from_str(network_identifier.network.trim())
            .map_err(|err| ApiError::InvalidInput(Some(err.to_string())))
    }
}

impl From<ChainId> for NetworkIdentifier {
    fn from(chain_id: ChainId) -> Self {
        NetworkIdentifier {
            blockchain: BLOCKCHAIN.to_string(),
            network: chain_id.to_string(),
        }
    }
}

/// 标识某个 Rosetta Transaction 内的一条 Operation。
///
///
/// [API Spec](https://www.rosetta-api.org/docs/models/OperationIdentifier.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OperationIdentifier {
    /// operation 在交易内的唯一索引。
    ///
    /// 在同一交易内必须从 0 到 n 连续递增。
    pub index: u64,
}

/// 用于按 index 或 hash 查询 block 的局部 identifier；二者不应同时提供。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/PartialBlockIdentifier.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PartialBlockIdentifier {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<u64>,
    /// block hash。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

impl PartialBlockIdentifier {
    pub fn latest() -> Self {
        Self {
            index: None,
            hash: None,
        }
    }

    pub fn by_hash(hash: String) -> Self {
        Self {
            index: None,
            hash: Some(hash),
        }
    }

    pub fn block_index(index: u64) -> Self {
        Self {
            index: Some(index),
            hash: None,
        }
    }
}

/// Rosetta TransactionIdentifier，使用交易哈希表示交易。
///
/// [API Spec](https://www.rosetta-api.org/docs/models/TransactionIdentifier.html)
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransactionIdentifier {
    /// 交易哈希，可用于 mempool 或链上交易查询。
    pub hash: String,
}

impl From<&TransactionInfo> for TransactionIdentifier {
    fn from(txn: &TransactionInfo) -> Self {
        TransactionIdentifier {
            hash: to_hex_lower(&txn.transaction_hash()),
        }
    }
}

impl From<aptos_crypto::HashValue> for TransactionIdentifier {
    fn from(hash: aptos_crypto::HashValue) -> Self {
        TransactionIdentifier {
            hash: to_hex_lower(&hash),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_account_id() {
        let account = AccountAddress::ONE;
        let operator = AccountAddress::ZERO;

        let base_account = AccountIdentifier::base_account(account);
        let total_stake_account = AccountIdentifier::total_stake_account(account);
        let operator_stake_account = AccountIdentifier::operator_stake_account(account, operator);
        let active_stake_account = AccountIdentifier::active_stake_account(account);
        let pending_active_stake_account = AccountIdentifier::pending_active_stake_account(account);
        let inactive_stake_account = AccountIdentifier::inactive_stake_account(account);
        let pending_inactive_stake_account =
            AccountIdentifier::pending_inactive_stake_account(account);

        assert!(base_account.is_base_account());
        assert!(!operator_stake_account.is_base_account());
        assert!(!total_stake_account.is_base_account());
        assert!(!active_stake_account.is_base_account());
        assert!(!pending_active_stake_account.is_base_account());
        assert!(!inactive_stake_account.is_base_account());
        assert!(!pending_inactive_stake_account.is_base_account());

        assert!(!base_account.is_operator_stake());
        assert!(operator_stake_account.is_operator_stake());
        assert!(!total_stake_account.is_operator_stake());

        assert!(!base_account.is_total_stake());
        assert!(!operator_stake_account.is_total_stake());
        assert!(total_stake_account.is_total_stake());

        assert!(active_stake_account.is_active_stake());
        assert!(pending_active_stake_account.is_pending_active_stake());
        assert!(inactive_stake_account.is_inactive_stake());
        assert!(pending_inactive_stake_account.is_pending_inactive_stake());

        assert_eq!(Ok(account), base_account.account_address());
        assert_eq!(Ok(account), operator_stake_account.account_address());
        assert_eq!(Ok(account), total_stake_account.account_address());
        assert_eq!(Ok(account), active_stake_account.account_address());
        assert_eq!(Ok(account), pending_active_stake_account.account_address());
        assert_eq!(Ok(account), inactive_stake_account.account_address());
        assert_eq!(
            Ok(account),
            pending_inactive_stake_account.account_address()
        );

        assert!(base_account.operator_address().is_err());
        assert_eq!(Ok(operator), operator_stake_account.operator_address());
        assert!(total_stake_account.operator_address().is_err());
    }

    #[test]
    fn test_sub_account_id() {
        let stake = SubAccountIdentifier::new_total_stake();
        assert!(stake.is_total_stake());

        let operator_address = AccountAddress::ZERO;
        let operator = SubAccountIdentifier::new_operator_stake(operator_address);
        assert!(!operator.is_total_stake());
        assert_eq!(Ok(operator_address), operator.operator_address());

        assert!(stake.operator_address().is_err());
    }
}
