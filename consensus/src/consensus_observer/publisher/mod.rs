// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! consensus publisher。
//!
//! publisher 运行在 validator consensus 路径旁边，把已产生的 ordered block、payload
//! 和 commit decision 推送给下游 observer。它维护 subscriber 集合，但不降低 observer
//! 侧的验证要求；下游仍必须按 epoch verifier 和 payload digest 重新校验。

pub mod consensus_publisher;
