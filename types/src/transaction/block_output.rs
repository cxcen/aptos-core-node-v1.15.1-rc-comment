// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::BlockExecutableTransaction;
use std::fmt::Debug;

/// 一个区块执行完成后的输出容器。
///
/// `transaction_outputs` 对应输入交易逐笔执行后的结果；`block_epilogue_txn` 是执行器在区块尾部
/// 可能追加的系统交易，通常用于记录区块结束信息或热状态提升。若输入不是区块，或本区块触发
/// epoch change，则不会追加该交易。
#[derive(Debug)]
pub struct BlockOutput<T, Output>
where
    T: BlockExecutableTransaction,
    Output: Debug,
{
    transaction_outputs: Vec<Output>,
    // 区块执行可能在末尾追加 `BlockEpilogueTxn`；非区块输入或触发 epoch change 时为 `None`。
    block_epilogue_txn: Option<T>,
}

impl<T, Output> BlockOutput<T, Output>
where
    T: BlockExecutableTransaction,
    Output: Debug,
{
    /// 构造区块输出，调用方负责保证输出顺序与输入交易顺序一致。
    pub fn new(transaction_outputs: Vec<Output>, block_epilogue_txn: Option<T>) -> Self {
        Self {
            transaction_outputs,
            block_epilogue_txn,
        }
    }

    /// 只取逐笔交易输出，丢弃可能追加的区块尾声交易。
    ///
    /// 仅应在调用方明确不需要提交 `block_epilogue_txn` 的路径使用。
    pub fn into_transaction_outputs_forced(self) -> Vec<Output> {
        self.transaction_outputs
    }

    /// 拆出逐笔交易输出以及可选区块尾声交易。
    pub fn into_inner(self) -> (Vec<Output>, Option<T>) {
        (self.transaction_outputs, self.block_epilogue_txn)
    }

    /// 只查看逐笔交易输出，不包含可能追加的区块尾声交易。
    pub fn get_transaction_outputs_forced(&self) -> &[Output] {
        &self.transaction_outputs
    }
}
