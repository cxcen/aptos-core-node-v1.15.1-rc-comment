// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::unit_arg)]

use anyhow::Result;
#[cfg(any(test, feature = "fuzzing"))]
use proptest::prelude::*;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use std::{convert::TryFrom, fmt};

/// `MempoolStatus` 由必填的语义状态码和可选消息组成。
///
/// 状态码用于机器侧判断插入结果，`message` 只承载补充上下文；不要依赖消息文本做协议判断。
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), proptest(no_params))]
pub struct MempoolStatus {
    /// 插入状态码。
    pub code: MempoolStatusCode,
    /// 可选的补充消息。
    pub message: String,
}

impl MempoolStatus {
    pub fn new(code: MempoolStatusCode) -> Self {
        Self {
            code,
            message: "".to_string(),
        }
    }

    /// 为 Mempool 状态附加补充消息。
    pub fn with_message(mut self, message: String) -> Self {
        self.message = message;
        self
    }
}

impl fmt::Display for MempoolStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.code)?;
        if !self.message.is_empty() {
            write!(f, " - {}", &self.message)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
#[repr(u64)]
pub enum MempoolStatusCode {
    // 交易已被 Mempool 接受。
    Accepted = 0,
    // 序列号过旧等无效序列号问题。
    InvalidSeqNumber = 1,
    // Mempool 已满，达到全局容量上限。
    MempoolIsFull = 2,
    // 账户达到单账户容量上限。
    TooManyTransactions = 3,
    // 无效更新；只允许提高 gas price。
    InvalidUpdate = 4,
    // 交易未通过 vm_validation。
    VmError = 5,
    UnknownStatus = 6,
    // 交易过滤器拒绝了该交易。
    RejectedByFilter = 7,
    // 入站速率限制已超出，交易被丢弃。
    RateLimited = 8,
}

impl TryFrom<u64> for MempoolStatusCode {
    type Error = &'static str;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(MempoolStatusCode::Accepted),
            1 => Ok(MempoolStatusCode::InvalidSeqNumber),
            2 => Ok(MempoolStatusCode::MempoolIsFull),
            3 => Ok(MempoolStatusCode::TooManyTransactions),
            4 => Ok(MempoolStatusCode::InvalidUpdate),
            5 => Ok(MempoolStatusCode::VmError),
            6 => Ok(MempoolStatusCode::UnknownStatus),
            7 => Ok(MempoolStatusCode::RejectedByFilter),
            8 => Ok(MempoolStatusCode::RateLimited),
            _ => Err("invalid StatusCode"),
        }
    }
}

impl From<MempoolStatusCode> for u64 {
    fn from(status: MempoolStatusCode) -> u64 {
        status as u64
    }
}

impl fmt::Display for MempoolStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}
