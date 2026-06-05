// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
#![recursion_limit = "1024"]

// TODO(philiphayes): 相关 Rust feature 稳定后再恢复这里的 gate。
// 跟踪 issue: https://github.com/rust-lang/rust/issues/78835

pub mod application;
pub mod connectivity_manager;
pub mod constants;
pub mod counters;
pub mod error;
pub mod logging;
pub mod noise;
pub mod peer;
pub mod peer_manager;
pub mod protocols;
pub mod transport;

#[cfg(feature = "fuzzing")]
pub mod fuzzing;
#[cfg(any(test, feature = "testing", feature = "fuzzing"))]
pub mod testutils;

pub type ConnectivityRequest = connectivity_manager::ConnectivityRequest;
pub type ProtocolId = protocols::wire::handshake::v1::ProtocolId;
