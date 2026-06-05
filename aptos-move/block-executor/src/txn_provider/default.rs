// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::txn_provider::TxnProvider;
use aptos_mvhashmap::types::TxnIndex;
use aptos_types::transaction::{AuxiliaryInfoTrait, BlockExecutableTransaction as Transaction};

pub struct DefaultTxnProvider<T: Transaction, A: AuxiliaryInfoTrait> {
    txns: Vec<T>,
    auxiliary_info: Vec<A>,
}

impl<T: Transaction, A: AuxiliaryInfoTrait> DefaultTxnProvider<T, A> {
    pub fn new(txns: Vec<T>, auxiliary_info: Vec<A>) -> Self {
        assert!(txns.len() == auxiliary_info.len());
        Self {
            txns,
            auxiliary_info,
        }
    }

    pub fn new_without_info(txns: Vec<T>) -> Self {
        let len = txns.len();
        let mut auxiliary_info = Vec::with_capacity(len);
        auxiliary_info.resize(len, A::new_empty());
        Self {
            txns,
            auxiliary_info,
        }
    }

    pub fn get_txns(&self) -> &Vec<T> {
        &self.txns
    }

    pub fn into_inner(self) -> (Vec<T>, Vec<A>) {
        (self.txns, self.auxiliary_info)
    }
}

impl<T: Transaction, A: AuxiliaryInfoTrait> TxnProvider<T, A> for DefaultTxnProvider<T, A> {
    fn num_txns(&self) -> usize {
        self.txns.len()
    }

    fn get_txn(&self, idx: TxnIndex) -> &T {
        &self.txns[idx as usize]
    }

    fn get_auxiliary_info(&self, txn_index: TxnIndex) -> A {
        if (txn_index as usize) < self.auxiliary_info.len() {
            self.auxiliary_info[txn_index as usize].clone()
        } else {
            // 辅助信息短于交易列表时，根据已有元素保持版本语义一致。
            if !self.auxiliary_info.is_empty() {
                // 采样已有辅助信息，判断调用方是否使用 version 0 的“无索引”模式。
                let all_auxiliary_infos_are_none = self
                    .auxiliary_info
                    .iter()
                    .all(|info| info.transaction_index().is_none());

                if all_auxiliary_infos_are_none {
                    // 已有元素都没有交易索引时，继续返回空辅助信息以兼容 version 0 行为。
                    A::new_empty()
                } else {
                    // 否则按交易索引构造标准辅助信息，保持 version 1 行为。
                    A::auxiliary_info_at_txn_index(txn_index)
                }
            } else {
                // 没有任何参考元素时，只能退回空辅助信息。
                A::new_empty()
            }
        }
    }
}
