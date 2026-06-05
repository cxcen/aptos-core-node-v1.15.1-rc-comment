// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
use aptos_types::{
    on_chain_config::{Features, GasSchedule, GasScheduleV2, OnChainConfig},
    state_store::StateView,
};
use aptos_vm_types::storage::{io_pricing::IoPricing, StorageGasParameters};
use move_core_types::gas_algebra::NumArgs;
use sha3::{digest::Update, Sha3_256};

/// 返回 [GasScheduleV2] 中保存的 gas feature version。
///
/// 如果链上没有 gas schedule v2，则返回 0，表示使用 legacy schedule 视图。
pub fn get_gas_feature_version(state_view: &impl StateView) -> u64 {
    GasScheduleV2::fetch_config(state_view)
        .map(|gas_schedule| gas_schedule.feature_version)
        .unwrap_or(0)
}

/// 从 state 中读取 VM/native gas 参数和 gas feature version。
///
/// 成功读取的原始 config bytes 会写入 `sha3_256`，使 environment hash 能反映 gas schedule 变化。
/// 如果 v2 和 v1 schedule 都不存在，则返回错误和 feature version 0。
fn get_gas_config_from_storage(
    sha3_256: &mut Sha3_256,
    state_view: &impl StateView,
) -> (Result<AptosGasParameters, String>, u64) {
    match GasScheduleV2::fetch_config_and_bytes(state_view) {
        Some((gas_schedule, bytes)) => {
            sha3_256.update(&bytes);
            let feature_version = gas_schedule.feature_version;
            let map = gas_schedule.into_btree_map();
            (
                AptosGasParameters::from_on_chain_gas_schedule(&map, feature_version),
                feature_version,
            )
        },
        None => match GasSchedule::fetch_config_and_bytes(state_view) {
            Some((gas_schedule, bytes)) => {
                sha3_256.update(&bytes);
                let map = gas_schedule.into_btree_map();
                (AptosGasParameters::from_on_chain_gas_schedule(&map, 0), 0)
            },
            None => (Err("Neither gas schedule v2 nor v1 exists.".to_string()), 0),
        },
    }
}

/// 从 state 读取 Aptos gas 参数、storage gas 参数和 gas feature version。
///
/// storage gas 参数依赖主 gas 参数和 feature flags。若主 gas 参数缺失，storage gas 也返回错误；
/// 这只是环境初始化错误，不表示某笔 transaction 的 storage commit 失败。
pub(crate) fn get_gas_parameters(
    sha3_256: &mut Sha3_256,
    features: &Features,
    state_view: &impl StateView,
) -> (
    Result<AptosGasParameters, String>,
    Result<StorageGasParameters, String>,
    u64,
) {
    let (mut gas_params, gas_feature_version) = get_gas_config_from_storage(sha3_256, state_view);

    let storage_gas_params = match &mut gas_params {
        Ok(gas_params) => {
            let storage_gas_params =
                StorageGasParameters::new(gas_feature_version, features, gas_params, state_view);

            // TODO(gas): 目前 table extension 直接使用 IoPricing，因此这里用全局 IO pricing 覆盖 table
            // common load 参数，保证 table read 与普通 state read 的 IO gas 语义一致。
            let g = &mut gas_params.natives.table;
            match gas_feature_version {
                0..=1 => (),
                2..=6 => {
                    if let IoPricing::V2(pricing) = &storage_gas_params.io_pricing {
                        g.common_load_base_legacy = pricing.per_item_read * NumArgs::new(1);
                        g.common_load_base_new = 0.into();
                        g.common_load_per_byte = pricing.per_byte_read;
                        g.common_load_failure = 0.into();
                    }
                }
                7..=9 => {
                    if let IoPricing::V2(pricing) = &storage_gas_params.io_pricing {
                        g.common_load_base_legacy = 0.into();
                        g.common_load_base_new = pricing.per_item_read * NumArgs::new(1);
                        g.common_load_per_byte = pricing.per_byte_read;
                        g.common_load_failure = 0.into();
                    }
                }
                10.. => {
                    g.common_load_base_legacy = 0.into();
                    g.common_load_base_new = gas_params.vm.txn.storage_io_per_state_slot_read * NumArgs::new(1);
                    g.common_load_per_byte = gas_params.vm.txn.storage_io_per_state_byte_read;
                    g.common_load_failure = 0.into();
                }
            };
            Ok(storage_gas_params)
        },
        Err(err) => Err(format!("Failed to initialize storage gas params due to failure to load main gas parameters: {}", err)),
    };

    (gas_params, storage_gas_params, gas_feature_version)
}
