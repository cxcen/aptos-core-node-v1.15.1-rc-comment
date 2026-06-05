// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
/// 单个验证者在统计窗口内的 proposal 表现。
pub struct ValidatorPerformance {
    pub successful_proposals: u64,
    pub failed_proposals: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
/// 按验证者顺序保存的 proposal 表现集合。
pub struct ValidatorPerformances {
    pub validators: Vec<ValidatorPerformance>,
}
