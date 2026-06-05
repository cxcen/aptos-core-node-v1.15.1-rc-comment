// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::txn_provider::TxnProvider;
use aptos_mvhashmap::types::TxnIndex;
use aptos_types::transaction::{AuxiliaryInfoTrait, BlockExecutableTransaction as Transaction};
use once_cell::sync::OnceCell;

pub struct BlockingTxnProvider<T: Transaction + std::fmt::Debug> {
    /// 每个交易槽位用 `OnceCell` 发布一次；消费者调用 `wait()` 时会阻塞到对应交易被填入。
    /// 该 provider 适合交易输入异步到达的测试或特殊执行路径，但所有权仍由内部 `Vec` 保存。
    txns: Vec<OnceCell<T>>,
}

#[allow(dead_code)]
impl<T: Transaction + std::fmt::Debug> BlockingTxnProvider<T> {
    pub fn new(num_txns: usize) -> Self {
        let txns = vec![OnceCell::new(); num_txns];
        Self { txns }
    }

    pub fn set_txn(&self, idx: TxnIndex, txn: T) {
        self.txns[idx as usize]
            .set(txn)
            .expect("Trying to set a txn that is already present");
    }
}

impl<T: Transaction + std::fmt::Debug, A: AuxiliaryInfoTrait> TxnProvider<T, A>
    for BlockingTxnProvider<T>
{
    fn num_txns(&self) -> usize {
        self.txns.len()
    }

    fn get_txn(&self, idx: TxnIndex) -> &T {
        self.txns[idx as usize].wait()
    }

    fn get_auxiliary_info(&self, _idx: TxnIndex) -> A {
        // TODO: 该结构目前看起来没有生产路径使用；需要恢复使用时再补齐辅助信息语义。
        unimplemented!()
    }
}
