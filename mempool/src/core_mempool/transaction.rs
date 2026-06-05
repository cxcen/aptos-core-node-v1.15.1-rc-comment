// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{core_mempool::TXN_INDEX_ESTIMATED_BYTES, counters, network::BroadcastPeerPriority};
use aptos_crypto::HashValue;
use aptos_types::{
    account_address::AccountAddress,
    transaction::{ReplayProtector, SignedTransaction},
};
use serde::{Deserialize, Serialize};
use std::{
    mem::size_of,
    sync::{atomic::AtomicUsize, Arc},
    time::{Duration, SystemTime},
};

/// 单笔交易除原始交易字节外，在 core mempool 和索引中额外占用的估算大小。
pub const TXN_FIXED_ESTIMATED_BYTES: usize = size_of::<MempoolTransaction>();

#[derive(Clone, Debug)]
pub struct MempoolTransaction {
    pub txn: SignedTransaction,
    // 系统 TTL 到期时间；到期后由 GC 从主存储和所有派生索引中一起删除。
    pub expiration_time: Duration,
    pub ranking_score: u64,
    pub timeline_state: TimelineState,
    pub insertion_info: InsertionInfo,
    pub was_parked: bool,
    // 本节点对该发送方 bucket 的广播优先级，用于 shared mempool 的 Primary/Failover 传播选择。
    pub priority_of_sender: Option<BroadcastPeerPriority>,
}

impl MempoolTransaction {
    pub(crate) fn new(
        txn: SignedTransaction,
        expiration_time: Duration,
        ranking_score: u64,
        timeline_state: TimelineState,
        insertion_time: SystemTime,
        client_submitted: bool,
        priority_of_sender: Option<BroadcastPeerPriority>,
    ) -> Self {
        Self {
            txn,
            expiration_time,
            ranking_score,
            timeline_state,
            insertion_info: InsertionInfo::new(insertion_time, client_submitted, timeline_state),
            was_parked: false,
            priority_of_sender,
        }
    }

    pub(crate) fn get_sender(&self) -> AccountAddress {
        self.txn.sender()
    }

    pub(crate) fn get_replay_protector(&self) -> ReplayProtector {
        self.txn.replay_protector()
    }

    pub(crate) fn get_gas_price(&self) -> u64 {
        self.txn.gas_unit_price()
    }

    pub(crate) fn get_committed_hash(&self) -> HashValue {
        self.txn.committed_hash()
    }

    pub(crate) fn get_estimated_bytes(&self) -> usize {
        self.txn.raw_txn_bytes_len() + TXN_FIXED_ESTIMATED_BYTES + TXN_INDEX_ESTIMATED_BYTES
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize, Hash, Serialize)]
pub enum TimelineState {
    // 交易可被 shared mempool 广播；内部整数是它在 timeline 日志中的位置。
    Ready(u64),
    // 交易暂不可广播，通常是在同账户序列上还缺少更低序列号；commit/reject 后可能被唤醒。
    NotReady,
    // 交易永不参与本节点广播。当前不会再次广播来自其它 validator peer 的交易。
    NonQualified,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum SubmittedBy {
    /// 交易来自客户端 REST API 提交，而不是 mempool 广播。
    ///
    /// 这个时间点可近似表示交易第一次进入网络，用于衡量全网端到端延迟。但如果客户端同时提交到多个节点，
    /// 指标会把较晚节点看到的副本也当成“首次进入”，从而低估真实延迟。
    Client,
    /// 交易来自下游 peer，也就是既不是本地客户端，也不是同层 validator peer。
    ///
    /// 对 validator 来说，这可近似表示交易进入 validator network 的时间，用于衡量 validator 网络内延迟。
    /// 如果交易在 validator 网络外已经被复制并从多个 validator 入口进入，该指标同样会低估真实延迟。
    Downstream,
    /// validator 从另一个 validator 收到的交易，而不是从下游 VFN 收到。
    ///
    /// 这类交易已经在 validator network 内传播过，不应用来衡量“进入 validator network”的端到端延迟。
    /// 启用 Quorum Store 后，validator 间交易传播由 Quorum Store 拉取边界承接，不会再归类为
    /// `PeerValidator`。
    PeerValidator,
}

#[derive(Debug, Clone)]
pub struct InsertionInfo {
    pub insertion_time: SystemTime,
    pub ready_time: SystemTime,
    pub park_time: Option<SystemTime>,
    pub submitted_by: SubmittedBy,
    pub consensus_pulled_counter: Arc<AtomicUsize>,
}

impl InsertionInfo {
    pub fn new(
        insertion_time: SystemTime,
        client_submitted: bool,
        timeline_state: TimelineState,
    ) -> Self {
        let submitted_by = if client_submitted {
            SubmittedBy::Client
        } else if timeline_state == TimelineState::NonQualified {
            SubmittedBy::PeerValidator
        } else {
            SubmittedBy::Downstream
        };
        Self {
            insertion_time,
            ready_time: insertion_time,
            park_time: None,
            submitted_by,
            consensus_pulled_counter: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn submitted_by_label(&self) -> &'static str {
        match self.submitted_by {
            SubmittedBy::Client => counters::SUBMITTED_BY_CLIENT_LABEL,
            SubmittedBy::Downstream => counters::SUBMITTED_BY_DOWNSTREAM_LABEL,
            SubmittedBy::PeerValidator => counters::SUBMITTED_BY_PEER_VALIDATOR_LABEL,
        }
    }
}

#[cfg(test)]
mod test {
    use crate::{
        core_mempool::{MempoolTransaction, TimelineState},
        network::BroadcastPeerPriority,
    };
    use aptos_crypto::{ed25519::Ed25519PrivateKey, PrivateKey, SigningKey, Uniform};
    use aptos_types::{
        account_address::AccountAddress,
        chain_id::ChainId,
        transaction::{
            RawTransaction, ReplayProtector, Script, SignedTransaction, TransactionExecutable,
        },
    };
    use std::time::{Duration, SystemTime};

    #[test]
    fn test_estimated_bytes() {
        let txn1 = create_test_transaction(ReplayProtector::SequenceNumber(0), vec![0x1]);
        let mempool_txn1 = create_test_mempool_transaction(txn1);
        let txn2 = create_test_transaction(ReplayProtector::SequenceNumber(0), vec![0x1, 0x2]);
        let mempool_txn2 = create_test_mempool_transaction(txn2);

        assert!(mempool_txn1.get_estimated_bytes() < mempool_txn2.get_estimated_bytes());
    }

    fn create_test_mempool_transaction(signed_txn: SignedTransaction) -> MempoolTransaction {
        MempoolTransaction::new(
            signed_txn,
            Duration::from_secs(1),
            1,
            TimelineState::NotReady,
            SystemTime::now(),
            false,
            Some(BroadcastPeerPriority::Primary),
        )
    }

    /// 创建测试用签名交易。
    fn create_test_transaction(
        replay_protector: ReplayProtector,
        code_bytes: Vec<u8>,
    ) -> SignedTransaction {
        let private_key = Ed25519PrivateKey::generate_for_testing();
        let public_key = private_key.public_key();

        let transaction_executable =
            TransactionExecutable::Script(Script::new(code_bytes, vec![], vec![]));

        let raw_transaction = RawTransaction::new_txn(
            AccountAddress::random(),
            replay_protector,
            transaction_executable,
            None,
            0,
            0,
            u64::MAX,
            ChainId::new(10),
        );
        SignedTransaction::new(
            raw_transaction.clone(),
            public_key,
            private_key.sign(&raw_transaction).unwrap(),
        )
    }
}
