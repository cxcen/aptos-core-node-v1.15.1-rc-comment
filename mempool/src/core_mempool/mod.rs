// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `core_mempool` 维护本节点内存中的交易主存储和多组派生索引。
//!
//! `CoreMempool` 通常被外层 `Arc<Mutex<CoreMempool>>` 包住；这把锁保护的是“主表 +
//! priority queue + timeline + parking lot + TTL/hash 索引”这一整组一致性边界。调用者不应绕过
//! `CoreMempool` 单独改某个索引，否则 commit、reject、GC、eviction 或 shared mempool 广播读取时
//! 都可能看到半更新状态。

mod index;
mod mempool;
pub mod transaction;
mod transaction_store;

pub use self::{
    index::TimelineId, mempool::Mempool as CoreMempool, transaction::TimelineState,
    transaction_store::TXN_INDEX_ESTIMATED_BYTES,
};
#[cfg(test)]
pub use self::{
    transaction::{MempoolTransaction, SubmittedBy},
    transaction_store::sender_bucket,
};
