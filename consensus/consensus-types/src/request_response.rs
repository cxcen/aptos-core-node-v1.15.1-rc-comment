// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{Payload, PayloadFilter},
    payload_pull_params::OptQSPayloadPullParams,
    utils::PayloadTxnsSize,
};
use anyhow::Result;
use futures::channel::oneshot;
use std::{fmt, fmt::Formatter, time::Duration};

pub struct GetPayloadRequest {
    // 区块内允许的最大交易数量/大小。
    pub max_txns: PayloadTxnsSize,
    // 过滤已有 payload 后允许返回的最大交易数。
    pub max_txns_after_filtering: u64,
    // 过滤后的软上限；可包含第一个使数量越过该值的 batch。
    pub soft_max_txns_after_filtering: u64,
    // optimistic Quorum Store payload 拉取参数。
    pub maybe_optqs_payload_pull_params: Option<OptQSPayloadPullParams>,
    // 最大内联交易数，即没有 ProofOfStore 的交易。
    pub max_inline_txns: PayloadTxnsSize,
    // 是否允许返回未填满上限的 payload。
    pub return_non_full: bool,
    // 需要从新 payload 中排除的既有区块 payload。
    pub filter: PayloadFilter,
    // 用于异步返回 payload 拉取结果的回调。
    pub callback: oneshot::Sender<Result<GetPayloadResponse>>,
    // 待生成区块的时间戳。
    pub block_timestamp: Duration,
}

pub enum GetPayloadCommand {
    /// 请求拉取将提交给共识 proposal 的 block payload。
    GetPayloadRequest(GetPayloadRequest),
}

impl fmt::Display for GetPayloadCommand {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            GetPayloadCommand::GetPayloadRequest(request) => {
                write!(f,
                    "GetPayloadRequest [max_txns: {}, max_txns_after_filtering: {}, soft_max_txns_after_filtering: {}, max_inline_txns: {}, return_non_full: {}, block_timestamp: {:?}]",
                    request.max_txns, request.max_txns_after_filtering, request.soft_max_txns_after_filtering, request.max_inline_txns, request.return_non_full, request.block_timestamp
                )
            },
        }
    }
}

#[derive(Debug)]
pub enum GetPayloadResponse {
    GetPayloadResponse(Payload),
}
