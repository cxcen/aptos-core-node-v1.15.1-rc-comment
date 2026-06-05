// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::account_address::AccountAddress;
use serde::{Deserialize, Serialize};

// 该结构包含 TypeInfo（account_address、module_name、struct_name）以及
// 以及 RotationProofChallenge 专属信息（sequence_number、originator、current_auth_key、new_public_key）。
// 因为 RotationProofChallenge 定义在 "0x1::account::RotationProofChallenge"，
// 所以 `account_address` 传 "0x1"，`module_name` 传 "account"，
// `struct_name` 传 "RotationProofChallenge"。Originator 表示用户地址。
#[derive(Serialize, Deserialize)]
/// 账户密钥轮换 proof challenge 的 Rust 表示。
pub struct RotationProofChallenge {
    // 应为 `CORE_CODE_ADDRESS`。
    pub account_address: AccountAddress,
    // 应为 `account`。
    pub module_name: String,
    // 应为 `RotationProofChallenge`。
    pub struct_name: String,
    pub sequence_number: u64,
    pub originator: AccountAddress,
    pub current_auth_key: AccountAddress,
    pub new_public_key: Vec<u8>,
}
