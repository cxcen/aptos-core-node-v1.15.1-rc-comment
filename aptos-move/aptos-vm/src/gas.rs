// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{move_vm_ext::AptosMoveResolver, transaction_metadata::TransactionMetadata};
use aptos_gas_algebra::{Gas, GasExpression, InternalGas};
use aptos_gas_meter::{StandardGasAlgebra, StandardGasMeter};
use aptos_gas_schedule::{
    gas_feature_versions::{RELEASE_V1_13, RELEASE_V1_45},
    gas_params::txn::{
        ENCRYPTED_TXN_DECRYPTION_BASE_COST, KEYLESS_BASE_COST, SLH_DSA_SHA2_128S_BASE_COST,
    },
    AptosGasParameters, VMGasParameters,
};
use aptos_logger::{enabled, Level};
use aptos_memory_usage_tracker::{
    MemoryAlgebra, MemoryTrackedGasMeter, MemoryTrackedGasMeterImpl, StandardMemoryAlgebra,
};
use aptos_types::{on_chain_config::Features, transaction::TxnLimitsRequest};
use aptos_vm_logging::{log_schema::AdapterLogSchema, speculative_log, speculative_warn};
use aptos_vm_types::{
    resolver::BlockSynchronizationKillSwitch,
    storage::{space_pricing::DiskSpacePricing, StorageGasParameters},
};
use move_core_types::vm_status::{StatusCode, VMStatus};
use move_vm_runtime::ModuleStorage;

/// gas version 18 之前使用的治理交易大小上限；之后由链上 gas 参数配置。
const MAXIMUM_APPROVED_TRANSACTION_SIZE_LEGACY: u64 = 1024 * 1024;

/// 生产 validator 路径使用的 gas meter。
///
/// 它把标准 gas 代数、存储 gas 参数和内存使用跟踪组合起来；meter 只约束本次 VM 执行，
/// 最终是否提交由交易输出和上层 executor 决定。
pub type ProdGasMeter<'a, T> = MemoryTrackedGasMeter<StandardGasMeter<StandardGasAlgebra<'a, T>>>;

/// 创建生产交易执行使用的 gas meter。
///
/// 当前组合为标准 gas meter/代数加内存使用跟踪器。`block_synchronization_kill_switch`
/// 只用于执行期间的同步中止信号，不改变 gas 参数或交易元数据。
pub fn make_prod_gas_meter<'a, T: BlockSynchronizationKillSwitch>(
    gas_feature_version: u64,
    vm_gas_params: VMGasParameters,
    storage_gas_params: StorageGasParameters,
    txn_limits_request: Option<&TxnLimitsRequest>,
    meter_balance: Gas,
    block_synchronization_kill_switch: &'a T,
) -> ProdGasMeter<'a, T> {
    make_prod_gas_meter_impl::<T, StandardMemoryAlgebra>(
        gas_feature_version,
        vm_gas_params,
        storage_gas_params,
        txn_limits_request,
        meter_balance,
        block_synchronization_kill_switch,
    )
}

pub fn make_prod_gas_meter_impl<'a, T: BlockSynchronizationKillSwitch, M: MemoryAlgebra>(
    gas_feature_version: u64,
    vm_gas_params: VMGasParameters,
    storage_gas_params: StorageGasParameters,
    txn_limits_request: Option<&TxnLimitsRequest>,
    meter_balance: Gas,
    block_synchronization_kill_switch: &'a T,
) -> MemoryTrackedGasMeterImpl<StandardGasMeter<StandardGasAlgebra<'a, T>>, M> {
    MemoryTrackedGasMeterImpl::new(StandardGasMeter::new(StandardGasAlgebra::new(
        gas_feature_version,
        vm_gas_params,
        storage_gas_params,
        txn_limits_request,
        meter_balance,
        block_synchronization_kill_switch,
    )))
}

pub(crate) fn check_gas(
    gas_params: &AptosGasParameters,
    gas_feature_version: u64,
    resolver: &impl AptosMoveResolver,
    module_storage: &impl ModuleStorage,
    txn_metadata: &TransactionMetadata,
    features: &Features,
    log_context: &AdapterLogSchema,
) -> Result<(), VMStatus> {
    let txn_gas_params = &gas_params.vm.txn;
    let txn_bytes_len = txn_metadata.transaction_size;

    if txn_metadata.is_approved_gov_script() {
        let max_txn_size_gov = if gas_feature_version >= RELEASE_V1_13 {
            gas_params.vm.txn.max_transaction_size_in_bytes_gov
        } else {
            MAXIMUM_APPROVED_TRANSACTION_SIZE_LEGACY.into()
        };

        if txn_bytes_len > max_txn_size_gov
            // 治理交易只允许已批准 payload 超过普通上限；未知的用户输入部分仍必须受原始
            // transaction size 上限约束，避免借治理脚本绕过普通交易大小限制。
            || txn_bytes_len
                > txn_metadata.script_size + txn_gas_params.max_transaction_size_in_bytes
        {
            speculative_warn!(
                log_context,
                format!(
                    "[VM] Governance transaction size too big {} payload size {}",
                    txn_bytes_len, txn_metadata.script_size,
                ),
            );
            return Err(VMStatus::error(
                StatusCode::EXCEEDED_MAX_TRANSACTION_SIZE,
                None,
            ));
        }
    } else if txn_bytes_len > txn_gas_params.max_transaction_size_in_bytes {
        speculative_warn!(
            log_context,
            format!(
                "[VM] Transaction size too big {} (max {})",
                txn_bytes_len, txn_gas_params.max_transaction_size_in_bytes
            ),
        );
        return Err(VMStatus::error(
            StatusCode::EXCEEDED_MAX_TRANSACTION_SIZE,
            None,
        ));
    }

    // 用户声明的最大 gas units 不能超过 VM 为单笔交易设置的全局上界。
    if txn_metadata.max_gas_amount() > txn_gas_params.maximum_number_of_gas_units {
        speculative_warn!(
            log_context,
            format!(
                "[VM] Gas unit error; max {}, submitted {}",
                txn_gas_params.maximum_number_of_gas_units,
                txn_metadata.max_gas_amount()
            ),
        );
        return Err(VMStatus::error(
            StatusCode::MAX_GAS_UNITS_EXCEEDS_MAX_GAS_UNITS_BOUND,
            None,
        ));
    }

    // 用户声明的最大 gas units 至少要覆盖按交易大小和认证器类型计算出的 intrinsic cost。
    let keyless = if txn_metadata.is_keyless() {
        KEYLESS_BASE_COST.evaluate(gas_feature_version, &gas_params.vm)
    } else {
        InternalGas::zero()
    };
    let slh_dsa_sha2_128s = if txn_metadata.is_slh_dsa_sha2_128s() {
        SLH_DSA_SHA2_128S_BASE_COST.evaluate(gas_feature_version, &gas_params.vm)
    } else {
        InternalGas::zero()
    };
    let encrypted_txn_cost =
        if txn_metadata.is_encrypted_txn() && gas_feature_version >= RELEASE_V1_45 {
            // 加密交易需要满足更高的最低 gas unit price。这里取 `max()`，
            // 保证加密交易下限不会低于普通交易下限。
            let encrypted_min = std::cmp::max(
                txn_gas_params.min_price_per_gas_unit,
                txn_gas_params.encrypted_txn_min_price_per_gas_unit,
            );
            if txn_metadata.gas_unit_price() < encrypted_min {
                speculative_warn!(
                    log_context,
                    format!(
                        "[VM] Encrypted txn gas unit price too low; min {}, submitted {}",
                        encrypted_min,
                        txn_metadata.gas_unit_price()
                    ),
                );
                return Err(VMStatus::error(
                    StatusCode::ENCRYPTED_TXN_GAS_UNIT_PRICE_BELOW_MIN_BOUND,
                    None,
                ));
            }
            // 为解密成本收取固定附加费。
            ENCRYPTED_TXN_DECRYPTION_BASE_COST.evaluate(gas_feature_version, &gas_params.vm)
        } else {
            InternalGas::zero()
        };
    let intrinsic_gas = txn_gas_params
        .calculate_intrinsic_gas(txn_bytes_len)
        .evaluate(gas_feature_version, &gas_params.vm);
    let total_rounded: Gas = (intrinsic_gas + keyless + slh_dsa_sha2_128s + encrypted_txn_cost)
        .to_unit_round_up_with_params(txn_gas_params);
    if txn_metadata.max_gas_amount() < total_rounded {
        speculative_warn!(
            log_context,
            format!(
                "[VM] Gas unit error; min {}, submitted {}",
                total_rounded,
                txn_metadata.max_gas_amount()
            ),
        );
        return Err(VMStatus::error(
            StatusCode::MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS,
            None,
        ));
    }

    // 用户提交的 gas price 不能低于 VM 配置的最小 gas unit price。
    // 注意：当前 `MIN_PRICE_PER_GAS_UNIT` 可能为 0，但未来不一定如此，因此保留比较并关闭
    // clippy 的极值比较提示。
    #[allow(clippy::absurd_extreme_comparisons)]
    let below_min_bound = txn_metadata.gas_unit_price() < txn_gas_params.min_price_per_gas_unit;
    if below_min_bound {
        speculative_warn!(
            log_context,
            format!(
                "[VM] Gas unit error; min {}, submitted {}",
                txn_gas_params.min_price_per_gas_unit,
                txn_metadata.gas_unit_price()
            ),
        );
        return Err(VMStatus::error(
            StatusCode::GAS_UNIT_PRICE_BELOW_MIN_BOUND,
            None,
        ));
    }

    if matches!(
        &txn_metadata.txn_limits,
        Some(TxnLimitsRequest::Staking(..))
    ) {
        if txn_metadata.gas_unit_price() < txn_gas_params.high_limit_txn_min_price_per_gas_unit {
            let msg = format!(
                "[VM] High-limit txn gas price too low; min {}, submitted {}",
                txn_gas_params.high_limit_txn_min_price_per_gas_unit,
                txn_metadata.gas_unit_price(),
            );
            speculative_warn!(log_context, msg.clone());
            return Err(VMStatus::error(
                StatusCode::HIGH_LIMIT_TXN_GAS_UNIT_PRICE_BELOW_MIN_BOUND,
                Some(msg),
            ));
        }
    }

    // 用户提交的 gas price 不能超过 VM 配置的最大 gas unit price。
    if txn_metadata.gas_unit_price() > txn_gas_params.max_price_per_gas_unit {
        speculative_warn!(
            log_context,
            format!(
                "[VM] Gas unit error; max {}, submitted {}",
                txn_gas_params.max_price_per_gas_unit,
                txn_metadata.gas_unit_price()
            ),
        );
        return Err(VMStatus::error(
            StatusCode::GAS_UNIT_PRICE_ABOVE_MAX_BOUND,
            None,
        ));
    }

    // 如果交易可能创建新账户，需要预留足够 gas 覆盖存储、执行和 IO 成本。
    // TODO：这不是最终清理路径，因此先把逻辑局限在这里；account v2 可用且无需创建账户后移除。
    let gas_unit_price: u64 = txn_metadata.gas_unit_price().into();
    if crate::aptos_vm::should_create_account_resource(
        txn_metadata,
        features,
        resolver,
        module_storage,
    )? && (gas_unit_price != 0 || !features.is_default_account_resource_enabled())
    {
        let max_gas_amount: u64 = txn_metadata.max_gas_amount().into();
        let pricing = DiskSpacePricing::new(gas_feature_version, features);
        let storage_fee_per_account_create: u64 = pricing
            .hack_estimated_fee_for_account_creation(txn_gas_params)
            .into();

        let expected = gas_unit_price * 10
            + if features.is_new_account_default_to_fa_store() {
                1
            } else {
                2
            } * storage_fee_per_account_create;
        let actual = gas_unit_price * max_gas_amount;
        if actual < expected {
            speculative_warn!(
                log_context,
                format!(
                    "[VM] Insufficient gas for account creation; min {}, submitted {}",
                    expected, actual,
                ),
            );
            return Err(VMStatus::error(
                StatusCode::MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS,
                None,
            ));
        }
    }

    Ok(())
}
