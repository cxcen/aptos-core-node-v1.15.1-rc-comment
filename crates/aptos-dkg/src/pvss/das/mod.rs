// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! DAS/SCRAPE 风格 PVSS 实现。
//! 该模块维护 unweighted 与 weighted transcript、public parameters 和 key conversion 逻辑。
//! 调用方需要保证 player index、threshold/weight、DST、aux/session、signing/encryption key
//! 目录和 public parameters 一致；verify helper 只检查局部数学关系与签名。

mod enc;
mod input_secret;
pub mod public_parameters;
pub mod unweighted_protocol;
mod weighted_protocol;

use crate::pvss::das;
pub use das::{
    public_parameters::PublicParameters, unweighted_protocol::Transcript,
    weighted_protocol::Transcript as WeightedTranscript,
};
