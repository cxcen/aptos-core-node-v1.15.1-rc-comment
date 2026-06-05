// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::response::BadRequestError;
use aptos_api_types::{AptosErrorCode, LedgerInfo};
use serde::Deserialize;

const DEFAULT_PAGE_SIZE: u16 = 25;

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Page {
    start: Option<u64>,
    limit: Option<u16>,
    max_page_size: u16,
}

impl Page {
    pub fn new(start: Option<u64>, limit: Option<u16>, max_page_size: u16) -> Self {
        Self {
            start,
            limit,
            max_page_size,
        }
    }

    /// 计算交易分页的起始 version。
    ///
    /// 未显式指定 `start` 时默认取最后一页；显式指定时会校验不超过当前可见
    /// ledger version。pruner 下界由调用方的 storage 查询继续处理。
    pub fn compute_start<E: BadRequestError>(
        &self,
        limit: u16,
        max: u64,
        ledger_info: &LedgerInfo,
    ) -> Result<u64, E> {
        let last_page_start = max.saturating_sub((limit.saturating_sub(1)) as u64);
        self.start(last_page_start, max, ledger_info)
    }

    /// 取出分页起点并校验不超过当前查询上界。
    fn start<E: BadRequestError>(
        &self,
        default: u64,
        max: u64,
        ledger_info: &LedgerInfo,
    ) -> Result<u64, E> {
        let start = self.start.unwrap_or(default);
        if start > max {
            return Err(E::bad_request_with_code(
                format!(
                "Given start value ({}) is higher than the current ledger version, it must be < {}",
                start, max
            ),
                AptosErrorCode::InvalidInput,
                ledger_info,
            ));
        }
        Ok(start)
    }

    /// 返回调用方显式提供的起始值。
    pub fn start_option(&self) -> Option<u64> {
        self.start
    }

    /// 计算本次请求实际使用的 page size。
    pub fn limit<E: BadRequestError>(&self, ledger_info: &LedgerInfo) -> Result<u16, E> {
        determine_limit(
            self.limit,
            DEFAULT_PAGE_SIZE,
            self.max_page_size,
            ledger_info,
        )
    }
}

pub fn determine_limit<E: BadRequestError>(
    // 调用方请求的 limit；没有传入时使用默认值。
    requested_limit: Option<u16>,
    // requested_limit 为 None 时使用的默认 limit。
    default_limit: u16,
    // endpoint 配置的上限；请求值超过该上限时截断到上限。
    max_limit: u16,
    ledger_info: &LedgerInfo,
) -> Result<u16, E> {
    let limit = requested_limit.unwrap_or(default_limit);
    if limit == 0 {
        return Err(E::bad_request_with_code(
            format!("Given limit value ({}) must not be zero", limit),
            AptosErrorCode::InvalidInput,
            ledger_info,
        ));
    }
    // 超过最大 page size 时做截断，而不是拒绝请求，以保持分页 API 兼容性。
    if limit > max_limit {
        Ok(max_limit)
    } else {
        Ok(limit)
    }
}
