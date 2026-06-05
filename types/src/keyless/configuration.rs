// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! keyless account 链上 resource group 配置。
//!
//! 该配置限制每笔交易的 keyless 签名数量、ephemeral key 过期 horizon、JWT
//! header/issuer/extra field 大小，以及 training wheels 公钥。它位于 Move
//! resource group 中，必须通过 `KeylessOnchainConfig` 读取。

use crate::{
    invalid_signature,
    keyless::{
        circuit_constants, circuit_testcases::SAMPLE_EXP_HORIZON_SECS, KeylessOnchainConfig,
        KEYLESS_ACCOUNT_MODULE_NAME,
    },
    move_utils::as_move_value::AsMoveValue,
};
use move_core_types::{
    ident_str,
    identifier::IdentStr,
    move_resource::MoveStructType,
    value::{MoveStruct, MoveValue},
    vm_status::{StatusCode, VMStatus},
};
use serde::{Deserialize, Serialize};

/// `aptos_framework::keyless_account::Configuration` 的 Rust 映射。
#[derive(Serialize, Deserialize, Eq, PartialEq, Debug)]
pub struct Configuration {
    pub override_aud_vals: Vec<String>,
    pub max_signatures_per_txn: u16,
    pub max_exp_horizon_secs: u64,
    pub training_wheels_pubkey: Option<Vec<u8>>,
    pub max_commited_epk_bytes: u16,
    pub max_iss_val_bytes: u16,
    pub max_extra_field_bytes: u16,
    pub max_jwt_header_b64_bytes: u32,
}

impl AsMoveValue for Configuration {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![
            self.override_aud_vals.as_move_value(),
            self.max_signatures_per_txn.as_move_value(),
            self.max_exp_horizon_secs.as_move_value(),
            self.training_wheels_pubkey.as_move_value(),
            self.max_commited_epk_bytes.as_move_value(),
            self.max_iss_val_bytes.as_move_value(),
            self.max_extra_field_bytes.as_move_value(),
            self.max_jwt_header_b64_bytes.as_move_value(),
        ]))
    }
}

/// 警告：该结构在 Move 侧使用 resource group。不要为它实现 `OnChainConfig`，
/// 因为 `OnChainConfig::fetch_config` 目前尚不能读取 resource group。
impl MoveStructType for Configuration {
    const MODULE_NAME: &'static IdentStr = ident_str!(KEYLESS_ACCOUNT_MODULE_NAME);
    const STRUCT_NAME: &'static IdentStr = ident_str!("Configuration");
}

impl KeylessOnchainConfig for Configuration {}

impl Configuration {
    /// 仅用于测试的 override `aud`。
    pub const OVERRIDE_AUD_FOR_TESTING: &'static str = "test.recovery.aud";

    pub fn new_for_devnet() -> Configuration {
        Configuration {
            override_aud_vals: vec![Self::OVERRIDE_AUD_FOR_TESTING.to_owned()],
            max_signatures_per_txn: 3,
            max_exp_horizon_secs: 10_000_000, // 约 115.74 天。
            training_wheels_pubkey: None,
            max_commited_epk_bytes: circuit_constants::MAX_COMMITED_EPK_BYTES,
            max_iss_val_bytes: circuit_constants::MAX_ISS_VAL_BYTES,
            max_extra_field_bytes: circuit_constants::MAX_EXTRA_FIELD_BYTES,
            max_jwt_header_b64_bytes: circuit_constants::MAX_JWT_HEADER_B64_BYTES,
        }
    }

    pub fn new_for_testing() -> Configuration {
        let mut config = Self::new_for_devnet();
        config.max_exp_horizon_secs = SAMPLE_EXP_HORIZON_SECS + 1; // 约 31,689 年。
        config
    }

    pub fn is_allowed_override_aud(&self, override_aud_val: &String) -> Result<(), VMStatus> {
        let matches = self
            .override_aud_vals
            .iter()
            .filter(|&e| e.eq(override_aud_val))
            .count();

        if matches == 0 {
            Err(invalid_signature!(format!(
                "override aud is not allow-listed in 0x1::{}",
                KEYLESS_ACCOUNT_MODULE_NAME
            )))
        } else {
            Ok(())
        }
    }
}
