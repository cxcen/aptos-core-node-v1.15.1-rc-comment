// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]
// `select!` 会展开为较深的类型和分支结构，mempool 主循环需要更高递归上限才能完成宏展开。
#![recursion_limit = "1024"]

//! Aptos mempool 保存已经被节点接收、但尚未被共识确认并执行落库的交易。
//!
//! ## 数据流
//!
//! API、共识测试工具和其他本地调用方通过 `MempoolClientRequest` 把交易送入本地
//! mempool。交易先经过过滤、限流、账户序列号读取和 VM 校验，随后才进入
//! `CoreMempool` 的索引结构。进入池中的交易仍然只是候选数据：它可能被后续提交通知
//! 删除，也可能因为过期、容量限制、账户上限或共识拒绝而被移除。
//!
//! shared mempool 会把本节点新接收且有机会进入下一个区块的交易传播给其他节点。传播
//! 责任只属于交易的接收节点；从远端收到的交易不会被无条件再次转发，这样可以降低
//! 网络放大。可传播性的核心边界是账户序列号：如果账户当前序列号为 `2`，本地已有
//! `2,3,4,7,8`，只有连续可执行的 `2,3,4` 会被广播，`7,8` 会留在 parking lot，
//! 等待缺口被提交或补齐。
//!
//! 共识侧采用拉取模型：mempool 不主动把交易推入 consensus，而是在 consensus 或
//! Quorum Store 请求 batch 时返回候选交易。这样可以让共识在没有准备好提案时继续
//! 积累交易，并按 gas 价格和账户顺序做批处理。mempool 不绑定具体共识分支；调用方
//! 每次拉取时会传入已经拉走但尚未提交的交易集合，mempool 据此避免重复返回。
//!
//! ## 内部状态
//!
//! 核心结构按 `AccountAddress` 组织账户交易，并在其上维护多个索引。`PriorityIndex`
//! 保存已经 ready 的交易，跨账户按 gas 价格排序，同一账户仍按 sequence number 保持
//! 严格顺序。`ParkingLotIndex` 保存因为账户序列号缺口暂时不能执行的交易；当 commit
//! 通知显示缺口被其他节点提交，或者本地补齐缺失序列号时，交易会被移动到 ready 队列。
//!
//! mempool 容量受全局上限和账户上限约束，防止 OOM 和单账户滥用。交易同时受客户端
//! 指定过期时间和 system TTL 约束：客户端过期通常在提交通知路径检查，system TTL
//! 由后台 GC 周期性处理，确保即使 consensus 长时间不推进，交易也不会永久滞留。
//!
//! ## 安全不变量
//!
//! 本 crate 禁止 unsafe。跨任务共享状态通过锁、channel 和显式通知维护：核心池索引由
//! 外层 `Mutex<CoreMempool>` 串行保护；网络广播失败只影响传播进度，不回滚本地插入；
//! commit/reject 通知只删除或更新 mempool 状态，不改变已经写入 storage 的账本事实。

#[cfg(any(test, feature = "fuzzing"))]
mod tests;
pub use shared_mempool::{
    bootstrap, network,
    network::MempoolSyncMsg,
    types::{
        MempoolClientRequest, MempoolClientSender, MempoolEventsReceiver, QuorumStoreRequest,
        QuorumStoreResponse, SubmissionStatus,
    },
};
#[cfg(any(test, feature = "fuzzing"))]
pub use tests::{fuzzing, mocks};

mod core_mempool;
pub mod counters;
mod logging;
mod shared_mempool;
