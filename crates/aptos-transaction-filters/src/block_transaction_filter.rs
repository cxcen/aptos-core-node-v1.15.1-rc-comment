// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transaction_filter::TransactionMatcher;
use aptos_crypto::HashValue;
use aptos_types::transaction::SignedTransaction;
use move_core_types::account_address::AccountAddress;
use serde::{Deserialize, Serialize};

/// block transaction filter 会按规则判断某个 block 中的 transaction 在客户端/工具层是否
/// 应被保留或排除。
///
/// 规则按定义顺序应用，第一条匹配规则决定结果；如果没有规则匹配，默认允许。这里的
/// allow/deny 只影响本地筛选结果，不代表执行、mempool、共识或 validator 规则。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockTransactionFilter {
    block_transaction_rules: Vec<BlockTransactionRule>,
}

impl BlockTransactionFilter {
    pub fn new(block_transaction_rules: Vec<BlockTransactionRule>) -> Self {
        Self {
            block_transaction_rules,
        }
    }

    /// 当该客户端/工具层 filter 允许 block 中的 transaction 通过时返回 true。
    pub fn allows_transaction(
        &self,
        block_id: HashValue,
        block_author: Option<AccountAddress>,
        block_epoch: u64,
        block_timestamp: u64,
        signed_transaction: &SignedTransaction,
    ) -> bool {
        // 空 filter 默认允许 transaction 通过。
        if self.is_empty() {
            return true;
        }

        // 检查是否有规则匹配该 block transaction。
        for block_transaction_rule in &self.block_transaction_rules {
            if block_transaction_rule.matches(
                block_id,
                block_author,
                block_epoch,
                block_timestamp,
                signed_transaction,
            ) {
                return match block_transaction_rule {
                    BlockTransactionRule::Allow(_) => true,
                    BlockTransactionRule::Deny(_) => false,
                };
            }
        }

        true // 没有规则匹配时默认允许该 block transaction。
    }

    /// 返回不包含任何规则的空 block transaction filter。
    pub fn empty() -> Self {
        Self {
            block_transaction_rules: Vec::new(),
        }
    }

    /// 找出给定 block 中被 filter 排除的 transactions。
    /// 注意：该结果与 `filter_block_transactions` 互为补集。
    pub fn get_denied_block_transactions(
        &self,
        block_id: HashValue,
        block_author: Option<AccountAddress>,
        block_epoch: u64,
        block_timestamp_usecs: u64,
        transactions: Vec<SignedTransaction>,
    ) -> Vec<SignedTransaction> {
        transactions
            .into_iter()
            .filter(|txn| {
                !self.allows_transaction(
                    block_id,
                    block_author,
                    block_epoch,
                    block_timestamp_usecs,
                    txn,
                )
            })
            .collect()
    }

    /// 筛选给定 block 中的 transactions，仅返回客户端/工具层允许的项。
    pub fn filter_block_transactions(
        &self,
        block_id: HashValue,
        block_author: Option<AccountAddress>,
        block_epoch: u64,
        block_timestamp_usecs: u64,
        transactions: Vec<SignedTransaction>,
    ) -> Vec<SignedTransaction> {
        transactions
            .into_iter()
            .filter(|txn| {
                self.allows_transaction(
                    block_id,
                    block_author,
                    block_epoch,
                    block_timestamp_usecs,
                    txn,
                )
            })
            .collect()
    }

    /// 当 filter 为空（即没有规则）时返回 true。
    pub fn is_empty(&self) -> bool {
        self.block_transaction_rules.is_empty()
    }

    /// 添加一条匹配所有 block transactions 的 filter。
    pub fn add_all_filter(self, allow: bool) -> Self {
        let block_matcher = BlockTransactionMatcher::Block(BlockMatcher::All);
        self.add_multiple_matchers_filter(allow, vec![block_matcher])
    }

    /// 添加一条包含多个 matchers 的 filter rule。
    pub fn add_multiple_matchers_filter(
        mut self,
        allow: bool,
        block_transaction_matchers: Vec<BlockTransactionMatcher>,
    ) -> Self {
        let transaction_rule = if allow {
            BlockTransactionRule::Allow(block_transaction_matchers)
        } else {
            BlockTransactionRule::Deny(block_transaction_matchers)
        };
        self.block_transaction_rules.push(transaction_rule);

        self
    }
}

// 这些方法便于测试中创建和验证 filters。
#[cfg(any(test, feature = "fuzzing"))]
impl BlockTransactionFilter {
    /// 向 filter 添加 block author matcher。
    pub fn add_block_author_filter(self, allow: bool, block_author: AccountAddress) -> Self {
        let block_matcher = BlockTransactionMatcher::Block(BlockMatcher::Author(block_author));
        self.add_multiple_matchers_filter(allow, vec![block_matcher])
    }

    /// 向 filter 添加 block ID matcher。
    pub fn add_block_id_filter(self, allow: bool, block_id: HashValue) -> Self {
        let block_matcher = BlockTransactionMatcher::Block(BlockMatcher::BlockId(block_id));
        self.add_multiple_matchers_filter(allow, vec![block_matcher])
    }

    /// 向 filter 添加 block epoch greater than matcher。
    pub fn add_block_epoch_greater_than_filter(self, allow: bool, epoch: u64) -> Self {
        let block_matcher =
            BlockTransactionMatcher::Block(BlockMatcher::BlockEpochGreaterThan(epoch));
        self.add_multiple_matchers_filter(allow, vec![block_matcher])
    }

    /// 向 filter 添加 block epoch less than matcher。
    pub fn add_block_epoch_less_than_filter(self, allow: bool, epoch: u64) -> Self {
        let block_matcher = BlockTransactionMatcher::Block(BlockMatcher::BlockEpochLessThan(epoch));
        self.add_multiple_matchers_filter(allow, vec![block_matcher])
    }

    /// 向 filter 添加 block timestamp greater than matcher。
    pub fn add_block_timestamp_greater_than_filter(self, allow: bool, timestamp: u64) -> Self {
        let block_matcher =
            BlockTransactionMatcher::Block(BlockMatcher::BlockTimeStampGreaterThan(timestamp));
        self.add_multiple_matchers_filter(allow, vec![block_matcher])
    }

    /// 向 filter 添加 block timestamp less than matcher。
    pub fn add_block_timestamp_less_than_filter(self, allow: bool, timestamp: u64) -> Self {
        let block_matcher =
            BlockTransactionMatcher::Block(BlockMatcher::BlockTimeStampLessThan(timestamp));
        self.add_multiple_matchers_filter(allow, vec![block_matcher])
    }
}

/// 基于一组 matchers 定义 block transaction 在客户端/工具层 allow 或 deny 行为的规则。
/// 只有所有 matchers 都匹配时，该规则才生效。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BlockTransactionRule {
    Allow(Vec<BlockTransactionMatcher>),
    Deny(Vec<BlockTransactionMatcher>),
}

impl BlockTransactionRule {
    /// 当该规则匹配给定 block transaction 时返回 true；规则内所有 matchers 都必须匹配。
    pub fn matches(
        &self,
        block_id: HashValue,
        block_author: Option<AccountAddress>,
        block_epoch: u64,
        block_timestamp: u64,
        signed_transaction: &SignedTransaction,
    ) -> bool {
        let block_transaction_matchers = match self {
            BlockTransactionRule::Allow(matchers) => matchers,
            BlockTransactionRule::Deny(matchers) => matchers,
        };
        block_transaction_matchers.iter().all(|matcher| {
            matcher.matches(
                block_id,
                block_author,
                block_epoch,
                block_timestamp,
                signed_transaction,
            )
        })
    }
}

/// 定义 block 或 transaction 匹配条件的 matcher；仅用于本地筛选判断。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BlockTransactionMatcher {
    Block(BlockMatcher),
    Transaction(TransactionMatcher),
}

impl BlockTransactionMatcher {
    /// 当 matcher 匹配给定 block transaction 时返回 true。
    pub fn matches(
        &self,
        block_id: HashValue,
        block_author: Option<AccountAddress>,
        block_epoch: u64,
        block_timestamp: u64,
        signed_transaction: &SignedTransaction,
    ) -> bool {
        match self {
            BlockTransactionMatcher::Block(block_matcher) => {
                block_matcher.matches(block_id, block_author, block_epoch, block_timestamp)
            },
            BlockTransactionMatcher::Transaction(transaction_matcher) => {
                transaction_matcher.matches(signed_transaction)
            },
        }
    }
}

/// 定义 block 信息匹配条件的 matcher。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BlockMatcher {
    All,                            // 匹配任意 block。
    Author(AccountAddress),         // 匹配指定 author 提议的 block。
    BlockId(HashValue),             // 匹配指定 ID 的 block。
    BlockEpochGreaterThan(u64),     // 匹配 epoch 大于指定值的 block。
    BlockEpochLessThan(u64),        // 匹配 epoch 小于指定值的 block。
    BlockTimeStampGreaterThan(u64), // 匹配 timestamp 大于指定值的 block。
    BlockTimeStampLessThan(u64),    // 匹配 timestamp 小于指定值的 block。
}

impl BlockMatcher {
    /// 当 matcher 匹配给定 block 信息时返回 true。
    fn matches(
        &self,
        block_id: HashValue,
        block_author: Option<AccountAddress>,
        block_epoch: u64,
        block_timestamp: u64,
    ) -> bool {
        match self {
            BlockMatcher::All => true,
            BlockMatcher::Author(target_author) => {
                matches_block_author(block_author, target_author)
            },
            BlockMatcher::BlockId(target_block_id) => matches_block_id(block_id, target_block_id),
            BlockMatcher::BlockEpochGreaterThan(target_epoch) => {
                matches_epoch_greater_than(block_epoch, target_epoch)
            },
            BlockMatcher::BlockEpochLessThan(target_epoch) => {
                matches_epoch_less_than(block_epoch, target_epoch)
            },
            BlockMatcher::BlockTimeStampGreaterThan(target_timestamp) => {
                matches_timestamp_greater_than(block_timestamp, target_timestamp)
            },
            BlockMatcher::BlockTimeStampLessThan(target_timestamp) => {
                matches_timestamp_less_than(block_timestamp, target_timestamp)
            },
        }
    }
}

/// 当 block author 匹配目标 author 时返回 true。
/// 注意：如果 block author 为 None，则不匹配目标 author。
fn matches_block_author(
    block_author: Option<AccountAddress>,
    target_author: &AccountAddress,
) -> bool {
    match block_author {
        Some(block_author) => block_author == *target_author,
        None => false,
    }
}

/// 当 block ID 匹配目标 block ID 时返回 true。
fn matches_block_id(block_id: HashValue, target_block_id: &HashValue) -> bool {
    block_id == *target_block_id
}

/// 当 block epoch 大于目标 epoch 时返回 true。
fn matches_epoch_greater_than(block_epoch: u64, target_epoch: &u64) -> bool {
    block_epoch > *target_epoch
}

/// 当 block epoch 小于目标 epoch 时返回 true。
fn matches_epoch_less_than(block_epoch: u64, target_epoch: &u64) -> bool {
    block_epoch < *target_epoch
}

/// 当 block timestamp 大于目标 timestamp 时返回 true。
fn matches_timestamp_greater_than(block_timestamp: u64, target_timestamp: &u64) -> bool {
    block_timestamp > *target_timestamp
}

/// 当 block timestamp 小于目标 timestamp 时返回 true。
fn matches_timestamp_less_than(block_timestamp: u64, target_timestamp: &u64) -> bool {
    block_timestamp < *target_timestamp
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_matches_block_author() {
        // 创建 block author。
        let block_author = AccountAddress::random();

        // 验证缺失的 block author 不匹配。
        assert!(!matches_block_author(None, &block_author));

        // 验证 block author 能匹配自身。
        assert!(matches_block_author(Some(block_author), &block_author));

        // 验证不同 block author 不匹配。
        let different_block_author = AccountAddress::random();
        assert!(!matches_block_author(
            Some(block_author),
            &different_block_author
        ));
    }

    #[test]
    fn test_matches_block_id() {
        // 创建 block ID。
        let block_id = HashValue::random();

        // 验证 block ID 能匹配自身。
        verify_matches_block_id(block_id, &block_id, true);

        // 验证不同 block ID 不匹配。
        let different_block_id = HashValue::random();
        verify_matches_block_id(block_id, &different_block_id, false);
    }

    #[test]
    fn test_matches_epoch_greater_than() {
        // 创建 epoch。
        let epoch = 10;

        // 验证更大的 epoch 可以匹配。
        verify_matches_epoch_greater_than(epoch + 1, &epoch, true);

        // 验证相等的 epoch 不匹配。
        verify_matches_epoch_greater_than(epoch, &epoch, false);

        // 验证更小的 epoch 不匹配。
        verify_matches_epoch_greater_than(epoch - 1, &epoch, false);
    }

    #[test]
    fn test_matches_epoch_less_than() {
        // 创建 epoch。
        let epoch = 10;

        // 验证更小的 epoch 可以匹配。
        verify_matches_epoch_less_than(epoch - 1, &epoch, true);

        // 验证相等的 epoch 不匹配。
        verify_matches_epoch_less_than(epoch, &epoch, false);

        // 验证更大的 epoch 不匹配。
        verify_matches_epoch_less_than(epoch + 1, &epoch, false);
    }

    #[test]
    fn test_matches_timestamp_greater_than() {
        // 创建 timestamp。
        let timestamp = 100;

        // 验证更大的 timestamp 可以匹配。
        verify_matches_timestamp_greater_than(timestamp + 1, &timestamp, true);

        // 验证相等的 timestamp 不匹配。
        verify_matches_timestamp_greater_than(timestamp, &timestamp, false);

        // 验证更小的 timestamp 不匹配。
        verify_matches_timestamp_greater_than(timestamp - 1, &timestamp, false);
    }

    #[test]
    fn test_matches_timestamp_less_than() {
        // 创建 timestamp。
        let timestamp = 100;

        // 验证更小的 timestamp 可以匹配。
        verify_matches_timestamp_less_than(timestamp - 1, &timestamp, true);

        // 验证相等的 timestamp 不匹配。
        verify_matches_timestamp_less_than(timestamp, &timestamp, false);

        // 验证更大的 timestamp 不匹配。
        verify_matches_timestamp_less_than(timestamp + 1, &timestamp, false);
    }

    /// 验证 block ID 是否匹配目标 block ID。
    fn verify_matches_block_id(block_id: HashValue, target_block_id: &HashValue, matches: bool) {
        let result = matches_block_id(block_id, target_block_id);
        assert_eq!(matches, result);
    }

    /// 验证 block epoch 是否大于目标 epoch。
    fn verify_matches_epoch_greater_than(block_epoch: u64, target_epoch: &u64, matches: bool) {
        let result = matches_epoch_greater_than(block_epoch, target_epoch);
        assert_eq!(matches, result);
    }

    /// 验证 block epoch 是否小于目标 epoch。
    fn verify_matches_epoch_less_than(block_epoch: u64, target_epoch: &u64, matches: bool) {
        let result = matches_epoch_less_than(block_epoch, target_epoch);
        assert_eq!(matches, result);
    }

    /// 验证 block timestamp 是否大于目标 timestamp。
    fn verify_matches_timestamp_greater_than(
        block_timestamp: u64,
        target_timestamp: &u64,
        matches: bool,
    ) {
        let result = matches_timestamp_greater_than(block_timestamp, target_timestamp);
        assert_eq!(matches, result);
    }

    /// 验证 block timestamp 是否小于目标 timestamp。
    fn verify_matches_timestamp_less_than(
        block_timestamp: u64,
        target_timestamp: &u64,
        matches: bool,
    ) {
        let result = matches_timestamp_less_than(block_timestamp, target_timestamp);
        assert_eq!(matches, result);
    }
}
