// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transaction_filter::TransactionMatcher;
use aptos_crypto::HashValue;
use aptos_types::{quorum_store::BatchId, transaction::SignedTransaction, PeerId};
#[cfg(any(test, feature = "fuzzing"))]
use move_core_types::account_address::AccountAddress;
use serde::{Deserialize, Serialize};

/// batch transaction filter 会按规则判断某个 batch 中的 transaction 在客户端/工具层是否
/// 应被保留或排除。
///
/// 规则按定义顺序应用，第一条匹配规则决定结果；如果没有规则匹配，默认允许。这里的
/// allow/deny 只影响本地筛选结果，不代表 quorum store、执行、mempool 或共识规则。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BatchTransactionFilter {
    batch_transaction_rules: Vec<BatchTransactionRule>,
}

impl BatchTransactionFilter {
    pub fn new(batch_transaction_rules: Vec<BatchTransactionRule>) -> Self {
        Self {
            batch_transaction_rules,
        }
    }

    /// 当该客户端/工具层 filter 允许 batch 中的 transaction 通过时返回 true。
    pub fn allows_transaction(
        &self,
        batch_id: BatchId,
        batch_author: PeerId,
        batch_digest: &HashValue,
        signed_transaction: &SignedTransaction,
    ) -> bool {
        // 空 filter 默认允许 transaction 通过。
        if self.is_empty() {
            return true;
        }

        // 检查是否有规则匹配该 batch transaction。
        for batch_transaction_rule in &self.batch_transaction_rules {
            if batch_transaction_rule.matches(
                batch_id,
                batch_author,
                batch_digest,
                signed_transaction,
            ) {
                return match batch_transaction_rule {
                    BatchTransactionRule::Allow(_) => true,
                    BatchTransactionRule::Deny(_) => false,
                };
            }
        }

        true // 没有规则匹配时默认允许该 batch transaction。
    }

    /// 返回不包含任何规则的空 batch transaction filter。
    pub fn empty() -> Self {
        Self {
            batch_transaction_rules: Vec::new(),
        }
    }

    /// 筛选给定 batch 中的 transactions，仅返回客户端/工具层允许的项。
    pub fn filter_batch_transactions(
        &self,
        batch_id: BatchId,
        batch_author: PeerId,
        batch_digest: HashValue,
        transactions: Vec<SignedTransaction>,
    ) -> Vec<SignedTransaction> {
        transactions
            .into_iter()
            .filter(|txn| self.allows_transaction(batch_id, batch_author, &batch_digest, txn))
            .collect()
    }

    /// 当 filter 为空（即没有规则）时返回 true。
    pub fn is_empty(&self) -> bool {
        self.batch_transaction_rules.is_empty()
    }

    /// 添加一条匹配所有 batch transactions 的 filter。
    pub fn add_all_filter(self, allow: bool) -> Self {
        let batch_matcher = BatchTransactionMatcher::Batch(BatchMatcher::All);
        self.add_multiple_matchers_filter(allow, vec![batch_matcher])
    }

    /// 添加一条包含多个 matchers 的 filter rule。
    pub fn add_multiple_matchers_filter(
        mut self,
        allow: bool,
        batch_transaction_matchers: Vec<BatchTransactionMatcher>,
    ) -> Self {
        let transaction_rule = if allow {
            BatchTransactionRule::Allow(batch_transaction_matchers)
        } else {
            BatchTransactionRule::Deny(batch_transaction_matchers)
        };
        self.batch_transaction_rules.push(transaction_rule);

        self
    }
}

// 这些方法便于测试中创建和验证 filters。
#[cfg(any(test, feature = "fuzzing"))]
impl BatchTransactionFilter {
    /// 添加一条匹配指定 batch ID 的 filter rule。
    pub fn add_batch_id_filter(self, allow: bool, batch_id: BatchId) -> Self {
        let batch_matcher = BatchTransactionMatcher::Batch(BatchMatcher::BatchId(batch_id));
        self.add_multiple_matchers_filter(allow, vec![batch_matcher])
    }

    /// 添加一条匹配指定 batch author 的 filter rule。
    pub fn add_batch_author_filter(self, allow: bool, batch_author: PeerId) -> Self {
        let batch_matcher = BatchTransactionMatcher::Batch(BatchMatcher::BatchAuthor(batch_author));
        self.add_multiple_matchers_filter(allow, vec![batch_matcher])
    }

    /// 添加一条匹配指定 batch digest 的 filter rule。
    pub fn add_batch_digest_filter(self, allow: bool, batch_digest: HashValue) -> Self {
        let batch_matcher = BatchTransactionMatcher::Batch(BatchMatcher::BatchDigest(batch_digest));
        self.add_multiple_matchers_filter(allow, vec![batch_matcher])
    }

    /// 添加一条匹配指定 transaction sender 的 filter rule。
    pub fn add_sender_filter(self, allow: bool, sender: AccountAddress) -> Self {
        let transaction_matcher = TransactionMatcher::Sender(sender);
        self.add_multiple_matchers_filter(allow, vec![BatchTransactionMatcher::Transaction(
            transaction_matcher,
        )])
    }
}

/// 基于一组 matchers 定义 batch transaction 在客户端/工具层 allow 或 deny 行为的规则。
/// 只有所有 matchers 都匹配时，该规则才生效。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BatchTransactionRule {
    Allow(Vec<BatchTransactionMatcher>),
    Deny(Vec<BatchTransactionMatcher>),
}

impl BatchTransactionRule {
    /// 当该规则匹配给定 batch transaction 时返回 true；规则内所有 matchers 都必须匹配。
    pub fn matches(
        &self,
        batch_id: BatchId,
        batch_author: PeerId,
        batch_digest: &HashValue,
        signed_transaction: &SignedTransaction,
    ) -> bool {
        let batch_transaction_matchers = match self {
            BatchTransactionRule::Allow(matchers) => matchers,
            BatchTransactionRule::Deny(matchers) => matchers,
        };
        batch_transaction_matchers.iter().all(|matcher| {
            matcher.matches(batch_id, batch_author, batch_digest, signed_transaction)
        })
    }
}

/// 定义 batch 或 transaction 匹配条件的 matcher；仅用于本地筛选判断。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BatchTransactionMatcher {
    Batch(BatchMatcher),
    Transaction(TransactionMatcher),
}

impl BatchTransactionMatcher {
    /// 当 matcher 匹配给定 batch transaction 时返回 true。
    pub fn matches(
        &self,
        batch_id: BatchId,
        batch_author: PeerId,
        batch_digest: &HashValue,
        signed_transaction: &SignedTransaction,
    ) -> bool {
        match self {
            BatchTransactionMatcher::Batch(batch_matcher) => {
                batch_matcher.matches(batch_id, batch_author, batch_digest)
            },
            BatchTransactionMatcher::Transaction(transaction_matcher) => {
                transaction_matcher.matches(signed_transaction)
            },
        }
    }
}

/// 定义 batch 信息匹配条件的 matcher。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BatchMatcher {
    All,                    // 匹配任意 batch。
    BatchId(BatchId),       // 匹配指定 ID 的 batch。
    BatchAuthor(PeerId),    // 匹配指定 peer 作为 author 的 batch。
    BatchDigest(HashValue), // 匹配指定 digest 的 batch。
}

impl BatchMatcher {
    /// 当 matcher 匹配给定 batch 信息时返回 true。
    fn matches(&self, batch_id: BatchId, batch_author: PeerId, batch_digest: &HashValue) -> bool {
        match self {
            BatchMatcher::All => true,
            BatchMatcher::BatchId(target_batch_id) => matches_batch_id(batch_id, target_batch_id),
            BatchMatcher::BatchAuthor(target_author) => {
                matches_batch_author(batch_author, target_author)
            },
            BatchMatcher::BatchDigest(target_digest) => {
                matches_batch_digest(batch_digest, target_digest)
            },
        }
    }
}

/// 当 batch ID 匹配目标 batch ID 时返回 true。
fn matches_batch_id(batch_id: BatchId, target_batch_id: &BatchId) -> bool {
    batch_id == *target_batch_id
}

/// 当 batch author 匹配目标 author 时返回 true。
fn matches_batch_author(batch_author: PeerId, target_author: &PeerId) -> bool {
    batch_author == *target_author
}

/// 当 batch digest 匹配目标 digest 时返回 true。
fn matches_batch_digest(batch_digest: &HashValue, target_digest: &HashValue) -> bool {
    batch_digest == target_digest
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_matches_batch_id() {
        // 创建 batch ID。
        let batch_id = BatchId::new_for_test(1000);

        // 验证 batch ID 能匹配自身。
        verify_matches_batch_id(batch_id, &batch_id, true);

        // 验证不同 batch ID 不匹配。
        let different_batch_id = BatchId::new_for_test(122);
        verify_matches_batch_id(batch_id, &different_batch_id, false);
    }

    #[test]
    fn test_matches_batch_author() {
        // 创建 batch author。
        let batch_author = PeerId::random();

        // 验证 batch author 能匹配自身。
        verify_matches_batch_author(batch_author, &batch_author, true);

        // 验证不同 batch author 不匹配。
        let different_batch_author = PeerId::random();
        verify_matches_batch_author(batch_author, &different_batch_author, false);
    }

    #[test]
    fn test_matches_batch_digest() {
        // 创建 batch digest。
        let batch_digest = HashValue::random();

        // 验证 batch digest 能匹配自身。
        verify_matches_batch_digest(&batch_digest, &batch_digest, true);

        // 验证不同 batch digest 不匹配。
        let different_batch_digest = HashValue::random();
        verify_matches_batch_digest(&batch_digest, &different_batch_digest, false);
    }

    /// 验证 batch ID 是否匹配目标 batch ID。
    fn verify_matches_batch_id(batch_id: BatchId, target_batch_id: &BatchId, matches: bool) {
        let result = matches_batch_id(batch_id, target_batch_id);
        assert_eq!(matches, result);
    }

    /// 验证 batch author 是否匹配目标 author。
    fn verify_matches_batch_author(batch_author: PeerId, target_author: &PeerId, matches: bool) {
        let result = matches_batch_author(batch_author, target_author);
        assert_eq!(matches, result);
    }

    /// 验证 batch digest 是否匹配目标 digest。
    fn verify_matches_batch_digest(
        batch_digest: &HashValue,
        target_digest: &HashValue,
        matches: bool,
    ) {
        let result = matches_batch_digest(batch_digest, target_digest);
        assert_eq!(matches, result);
    }
}
