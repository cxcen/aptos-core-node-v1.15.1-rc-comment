// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transaction_shuffler::TransactionShuffler;
use aptos_types::transaction::{
    signature_verified_transaction::SignatureVerifiedTransaction, use_case::UseCaseKey,
    SignedTransaction,
};
use iterator::ShuffledTransactionIterator;
use std::fmt::Debug;

// 按 use case 和 sender 分散交易顺序的 shuffler。
//
// 该模块只改变同一 proposal 输入列表的遍历顺序，不创建、删除或修改交易。分散
// 策略用于避免某个 sender 或某类 use case 在 block 前缀中过度集中，从而改善
// 执行并行度和费用/资源公平性；交易有效性仍由 mempool、VM 校验和执行器负责。

pub(crate) mod iterator;
pub(crate) mod types;
pub(crate) mod utils;

pub(crate) mod delayed_queue;
pub(crate) mod encrypted_txns_aware;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Default)]
pub struct Config {
    /// 同一 sender 连续输出之间期望插入的其他交易数量。
    pub sender_spread_factor: usize,
    /// 平台级 use case 的分散因子。
    pub platform_use_case_spread_factor: usize,
    /// 用户合约或其他 use case 的分散因子。
    pub user_use_case_spread_factor: usize,
}

impl Config {
    pub(crate) fn sender_spread_factor(&self) -> usize {
        self.sender_spread_factor
    }

    pub(crate) fn use_case_spread_factor(&self, use_case_key: &UseCaseKey) -> usize {
        use UseCaseKey::*;

        match use_case_key {
            Platform => self.platform_use_case_spread_factor,
            ContractAddress(..) | Others => self.user_use_case_spread_factor,
        }
    }
}

pub struct UseCaseAwareShuffler {
    /// shuffler 的分散参数；调用期间只读，不保存交易状态。
    pub config: Config,
}

#[cfg(feature = "fuzzing")]
impl UseCaseAwareShuffler {
    pub fn shuffle_generic<
        Txn: aptos_types::transaction::use_case::UseCaseAwareTransaction + Debug,
    >(
        &self,
        txns: Vec<Txn>,
    ) -> Vec<Txn> {
        ShuffledTransactionIterator::new(self.config.clone())
            .extended_with(txns)
            .collect()
    }
}

impl TransactionShuffler for UseCaseAwareShuffler {
    /// 返回重新排序后的 signed transaction 列表。
    ///
    /// 输出集合和输入集合保持一一对应；这里只改变顺序，不能改变签名校验状态或
    /// 交易内容。
    fn shuffle(&self, txns: Vec<SignedTransaction>) -> Vec<SignedTransaction> {
        self.signed_transaction_iterator(txns).collect()
    }

    /// 构造 signed transaction 的惰性 shuffled iterator。
    fn signed_transaction_iterator(
        &self,
        txns: Vec<SignedTransaction>,
    ) -> Box<dyn Iterator<Item = SignedTransaction> + 'static> {
        let iterator = ShuffledTransactionIterator::new(self.config.clone()).extended_with(txns);
        Box::new(iterator)
    }

    /// 构造已签名校验交易的惰性 shuffled iterator。
    ///
    /// 该路径保持 `SignatureVerifiedTransaction` 的校验结果不变，仅交给同一套
    /// use-case-aware iterator 调整输出顺序。
    fn signature_verified_transaction_iterator(
        &self,
        txns: Vec<SignatureVerifiedTransaction>,
    ) -> Box<dyn Iterator<Item = SignatureVerifiedTransaction> + 'static> {
        let iterator = ShuffledTransactionIterator::new(self.config.clone()).extended_with(txns);
        Box::new(iterator)
    }
}
