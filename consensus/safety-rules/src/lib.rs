// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! SafetyRules crate 负责把 consensus 私钥封装在受控接口后面。
//!
//! 调用方通过 TSafetyRules 请求 proposal、vote、timeout、order vote 和 commit vote 签名；
//! SafetyRules 在签名前检查持久化的 epoch/round 状态、QC/TC 证明以及当前 ValidatorSet。
//! crate 同时提供本地、序列化、线程和进程几种运行形态，运行形态改变通信边界，不改变签名前置条件。

#![forbid(unsafe_code)]

mod consensus_state;
mod counters;
mod error;
mod local_client;
mod logging;
mod persistent_safety_storage;
mod process;
mod remote_service;
mod safety_rules;
mod safety_rules_2chain;
pub mod safety_rules_manager;
mod serializer;
mod t_safety_rules;
mod thread;

pub use crate::{
    consensus_state::ConsensusState, error::Error,
    persistent_safety_storage::PersistentSafetyStorage, process::Process,
    safety_rules::SafetyRules, safety_rules_manager::SafetyRulesManager,
    t_safety_rules::TSafetyRules,
};

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing_utils;

#[cfg(any(test, feature = "fuzzing"))]
pub use crate::fuzzing_utils::fuzzing;

#[cfg(any(test, feature = "testing"))]
pub mod test_utils;

#[cfg(test)]
mod tests;
