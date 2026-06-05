// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

mod args;
mod cluster;
pub mod emitter;
mod instance;
mod wrappers;

// 运行 emitter 的常用顶层入口。
pub use args::{ClusterArgs, CoinSourceArgs, CreateAccountsArgs, EmitArgs};
// 需要更细粒度控制时使用的底层类型和 helper。
pub use cluster::Cluster;
pub use emitter::{
    query_sequence_number, query_sequence_numbers,
    stats::{TxnStats, TxnStatsRate},
    EmitJob, EmitJobMode, EmitJobRequest, EmitModeParams, TxnEmitter,
};
pub use wrappers::{create_accounts_command, emit_transactions, emit_transactions_with_cluster};
