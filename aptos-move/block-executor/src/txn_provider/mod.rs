// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod blocking_txns_provider;
pub mod default;

use aptos_mvhashmap::types::TxnIndex;
use aptos_types::transaction::{AuxiliaryInfoTrait, BlockExecutableTransaction as Transaction};

pub trait TxnProvider<T: Transaction, A: AuxiliaryInfoTrait> {
    /// 返回当前 provider 可提供的交易总数，调度器据此确定 block 内的交易索引范围。
    fn num_txns(&self) -> usize;

    /// 按 block 内交易索引返回交易引用。
    ///
    /// 引用的所有权仍由 provider 持有；调用方只在执行/校验该索引时临时借用，不能缓存到
    /// provider 生命周期之外。
    fn get_txn(&self, idx: TxnIndex) -> &T;

    fn get_auxiliary_info(&self, idx: TxnIndex) -> A;
}
