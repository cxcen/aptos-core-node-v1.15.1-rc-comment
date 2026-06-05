// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::validator_txn::ValidatorTransaction;
use aptos_validator_transaction_pool as vtxn_pool;
use aptos_validator_transaction_pool::VTxnPoolState;
use std::{
    ops::Add,
    time::{Duration, Instant},
};

/// validator transaction payload 的拉取接口。
///
/// Validator transaction 来自本地 validator transaction pool，用于 DKG、JWK、
/// Chunky DKG 等 validator 内部协议。该接口只按预算取出候选交易；是否符合当前
/// on-chain config、是否已被窗口排除，以及最终是否进入 committed block，都由调用
/// 方和后续共识/执行路径继续约束。
#[async_trait::async_trait]
pub trait ValidatorTxnPayloadClient: Send + Sync {
    /// 在给定时间、数量和字节预算内拉取 validator transaction。
    ///
    /// `exclude` 是共识侧传入的过滤器，用于避免重复选择已知交易。实现必须把预算
    /// 当成上限处理，不能因为本地池中有更多交易就阻塞 proposal 生成。
    async fn pull(
        &self,
        max_time: Duration,
        max_items: u64,
        max_bytes: u64,
        exclude: vtxn_pool::TransactionFilter,
    ) -> Vec<ValidatorTransaction>;
}

#[cfg(test)]
pub struct DummyValidatorTxnClient {
    txns: Vec<ValidatorTransaction>,
}

#[cfg(test)]
impl DummyValidatorTxnClient {
    pub fn new(txns: Vec<ValidatorTransaction>) -> Self {
        Self { txns }
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl ValidatorTxnPayloadClient for DummyValidatorTxnClient {
    async fn pull(
        &self,
        max_time: Duration,
        mut max_items: u64,
        mut max_bytes: u64,
        _exclude: vtxn_pool::TransactionFilter,
    ) -> Vec<ValidatorTransaction> {
        let timer = Instant::now();
        let mut nxt_txn_idx = 0;
        let mut ret = vec![];
        while timer.elapsed() < max_time
            && max_items > 0
            && max_bytes > 0
            && nxt_txn_idx < self.txns.len()
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let txn = self.txns[nxt_txn_idx].clone();
            let txn_size = txn.size_in_bytes() as u64;
            if txn_size > max_bytes {
                break;
            }
            ret.push(txn);
            max_items -= 1;
            max_bytes -= txn_size;
            nxt_txn_idx += 1;
        }
        ret
    }
}

#[async_trait::async_trait]
impl ValidatorTxnPayloadClient for VTxnPoolState {
    async fn pull(
        &self,
        max_time: Duration,
        max_items: u64,
        max_bytes: u64,
        filter: vtxn_pool::TransactionFilter,
    ) -> Vec<ValidatorTransaction> {
        // VTxnPoolState 使用绝对 deadline；这里把共识侧的相对预算转换成池内接口。
        let deadline = Instant::now().add(max_time);
        self.pull(deadline, max_items, max_bytes, filter)
    }
}
