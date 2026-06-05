// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! Aptos Core 区块链的 consensus 实现。
//!
//! 当前实现的共识协议是 AptosBFT，基于
//! [DiemBFT](https://developers.diem.com/papers/diem-consensus-state-machine-replication-in-the-diem-blockchain/2021-08-17.pdf)。

#![cfg_attr(feature = "fuzzing", allow(dead_code))]
#![recursion_limit = "512"]

#[macro_use(defer)]
extern crate scopeguard;

extern crate core;

mod block_storage;
mod consensusdb;
mod dag;
mod epoch_manager;
mod error;
mod liveness;
mod logging;
mod metrics_safety_rules;
mod network;
#[cfg(test)]
mod network_tests;
mod payload_client;
mod pending_order_votes;
mod pending_votes;
#[cfg(test)]
mod pending_votes_test;
pub mod persistent_liveness_storage;
mod pipeline;
pub mod quorum_store;
mod rand;
mod recovery_manager;
mod round_manager;
mod state_computer;
mod state_replication;
#[cfg(any(test, feature = "fuzzing"))]
mod test_utils;
#[cfg(test)]
mod twins;
mod txn_notifier;
pub mod util;

mod block_preparer;
pub mod consensus_observer;
/// AptosBFT 实现。
pub mod consensus_provider;
/// telemetry service 需要访问的指标模块。
pub mod counters;
/// AptosNet 网络接口。
pub mod network_interface;
mod payload_manager;
mod transaction_deduper;
mod transaction_shuffler;
#[cfg(feature = "fuzzing")]
pub use transaction_shuffler::transaction_shuffler_fuzzing;
mod txn_hash_and_authenticator_deduper;

use aptos_metrics_core::IntGauge;
pub use consensusdb::create_checkpoint;
/// smoke test 需要访问的 DB 名称。
pub use consensusdb::CONSENSUS_DB_NAME;
pub use quorum_store::quorum_store_db::QUORUM_STORE_DB_NAME;
#[cfg(feature = "fuzzing")]
pub use round_manager::round_manager_fuzzing;

pub struct IntGaugeGuard {
    gauge: IntGauge,
}

impl IntGaugeGuard {
    fn new(gauge: IntGauge) -> Self {
        gauge.inc();
        Self { gauge }
    }
}

impl Drop for IntGaugeGuard {
    fn drop(&mut self) {
        self.gauge.dec();
    }
}

/// 记录外部调用指标的辅助宏。
///
/// 记录调用次数、耗时以及调用是否仍在运行；依赖 `crate::counters` 中的 `OP_COUNTERS`。
#[macro_export]
macro_rules! monitor {
    ($name:literal, $fn:expr) => {{
        use $crate::{counters::OP_COUNTERS, IntGaugeGuard};
        let _timer = OP_COUNTERS.timer($name);
        let _guard = IntGaugeGuard::new(OP_COUNTERS.gauge(concat!($name, "_running")));
        $fn
    }};
}
