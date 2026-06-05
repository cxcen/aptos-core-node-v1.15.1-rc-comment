// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::traits::GasAlgebra;
use aptos_gas_algebra::{Fee, FeePerGasUnit, Gas, GasExpression, NumBytes, NumModules, Octa};
use aptos_gas_schedule::{gas_feature_versions, VMGasParameters};
use aptos_logger::error;
use aptos_types::transaction::TxnLimitsRequest;
use aptos_vm_types::{
    resolver::BlockSynchronizationKillSwitch,
    storage::{io_pricing::IoPricing, space_pricing::DiskSpacePricing, StorageGasParameters},
};
use move_binary_format::errors::{PartialVMError, PartialVMResult};
use move_core_types::{
    gas_algebra::{InternalGas, InternalGasUnit},
    vm_status::StatusCode,
};
use std::{fmt::Debug, ops::AddAssign};

/// 标准 gas algebra 实现，使用内部计数器跟踪各类 gas 消耗。
///
/// 输入可以是带单位的抽象 gas expression，但进入这里时会立刻按当前 `feature_version` 和
/// `VMGasParameters` 求值为具体 `InternalGas` 或 `Fee`。本结构只维护计费状态，不执行 VM 逻辑。
pub struct StandardGasAlgebra<'a, T>
where
    T: BlockSynchronizationKillSwitch,
{
    feature_version: u64,
    vm_gas_params: VMGasParameters,
    storage_gas_params: StorageGasParameters,

    initial_balance: InternalGas,
    balance: InternalGas,

    max_execution_gas: InternalGas,
    execution_gas_used: InternalGas,

    max_io_gas: InternalGas,
    io_gas_used: InternalGas,

    max_storage_fee: Fee,
    // storage fee 折算后实际从 gas balance 中扣掉的 internal gas。
    storage_fee_in_internal_units: InternalGas,
    // storage operation 产生的长期存储费用，单位是 Octa。
    storage_fee_used: Fee,

    num_dependencies: NumModules,
    total_dependency_size: NumBytes,

    // block synchronization kill switch 用于在 gas charge 边界检查当前执行是否应被外部 block
    // 执行条件中断，例如 block gas limit 已达到。该中断是性能优化，不是 user abort，也不是
    // storage 失败；触发后会返回 speculative execution abort，让 Block-STM 停止当前尝试。
    block_synchronization_kill_switch: &'a T,
    // 为控制开销，gas charging callback 中每 4 次才检查一次 kill switch。
    counter_for_kill_switch: usize,
}

impl<'a, T> StandardGasAlgebra<'a, T>
where
    T: BlockSynchronizationKillSwitch,
{
    pub fn new(
        gas_feature_version: u64,
        vm_gas_params: VMGasParameters,
        storage_gas_params: StorageGasParameters,
        txn_limits_request: Option<&TxnLimitsRequest>,
        balance: impl Into<Gas>,
        block_synchronization_kill_switch: &'a T,
    ) -> Self {
        let balance = balance.into().to_unit_with_params(&vm_gas_params.txn);

        let (max_execution_gas, max_io_gas, max_storage_fee) = match txn_limits_request {
            Some(TxnLimitsRequest::ApprovedGovernanceScript)
                if gas_feature_version >= gas_feature_versions::RELEASE_V1_13 =>
            {
                (
                    vm_gas_params.txn.max_execution_gas_gov,
                    vm_gas_params.txn.max_io_gas_gov,
                    vm_gas_params.txn.max_storage_fee_gov,
                )
            },
            Some(TxnLimitsRequest::Staking(request)) => {
                // staking 请求中的 multiplier 以基础 limit 的百分比表达，100 表示 1x。
                let m = request.multipliers();
                let max_execution_gas = u64::from(vm_gas_params.txn.max_execution_gas)
                    .saturating_mul(m.execution_multiplier_percent())
                    / 100;
                let max_io_gas = u64::from(vm_gas_params.txn.max_io_gas)
                    .saturating_mul(m.io_multiplier_percent())
                    / 100;

                (
                    InternalGas::new(max_execution_gas),
                    InternalGas::new(max_io_gas),
                    // storage fee limit 不随 staking multiplier 放大。
                    vm_gas_params.txn.max_storage_fee,
                )
            },
            // v1.13 前的 governance script 或无特殊请求时使用标准 limit。
            None | Some(TxnLimitsRequest::ApprovedGovernanceScript) => (
                vm_gas_params.txn.max_execution_gas,
                vm_gas_params.txn.max_io_gas,
                vm_gas_params.txn.max_storage_fee,
            ),
        };

        Self {
            feature_version: gas_feature_version,
            vm_gas_params,
            storage_gas_params,
            initial_balance: balance,
            balance,
            max_execution_gas,
            execution_gas_used: 0.into(),
            max_io_gas,
            io_gas_used: 0.into(),
            max_storage_fee,
            storage_fee_in_internal_units: 0.into(),
            storage_fee_used: 0.into(),
            num_dependencies: 0.into(),
            total_dependency_size: 0.into(),
            block_synchronization_kill_switch,
            counter_for_kill_switch: 0,
        }
    }
}

impl<T> GasAlgebra for StandardGasAlgebra<'_, T>
where
    T: BlockSynchronizationKillSwitch,
{
    fn feature_version(&self) -> u64 {
        self.feature_version
    }

    fn vm_gas_params(&self) -> &VMGasParameters {
        &self.vm_gas_params
    }

    fn storage_gas_params(&self) -> &StorageGasParameters {
        &self.storage_gas_params
    }

    fn io_pricing(&self) -> &IoPricing {
        &self.storage_gas_params.io_pricing
    }

    fn disk_space_pricing(&self) -> &DiskSpacePricing {
        &self.storage_gas_params.space_pricing
    }

    fn balance_internal(&self) -> InternalGas {
        self.balance
    }

    fn check_consistency(&self) -> PartialVMResult<()> {
        let total = self
            .initial_balance
            .checked_sub(self.balance)
            .ok_or_else(|| {
                PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR).with_message(
                    format!(
                        "Current balance ({}) exceedes the initial balance ({}) -- how is this ever possible?",
                        self.balance,
                        self.initial_balance
                    ),
                )
            })?;

        let total_calculated =
            self.execution_gas_used + self.io_gas_used + self.storage_fee_in_internal_units;
        if total != total_calculated {
            return Err(
                PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR).with_message(
                    format!(
                        "The per-category costs do not add up. {} (total) != {} = {} (exec) + {} (io) + {} (storage)",
                        total,
                        total_calculated,
                        self.execution_gas_used,
                        self.io_gas_used,
                        self.storage_fee_in_internal_units,
                    ),
                ),
            );
        }

        Ok(())
    }

    #[inline(always)]
    fn charge_execution(
        &mut self,
        abstract_amount: impl GasExpression<VMGasParameters, Unit = InternalGasUnit> + Debug,
    ) -> PartialVMResult<()> {
        self.counter_for_kill_switch += 1;
        if self.counter_for_kill_switch & 3 == 0
            && self.block_synchronization_kill_switch.interrupt_requested()
        {
            return Err(
                PartialVMError::new(StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR)
                    .with_message("Interrupted from block synchronization view".to_string()),
            );
        }

        let amount = abstract_amount.evaluate(self.feature_version, &self.vm_gas_params);

        match self.balance.checked_sub(amount) {
            Some(new_balance) => {
                self.balance = new_balance;
                self.execution_gas_used += amount;
            },
            None => {
                // balance 不足时是 out-of-gas：余额归零并返回 `OUT_OF_GAS`。这与
                // `EXECUTION_LIMIT_REACHED` 不同，后者表示分类计数超过上限但余额未必耗尽。
                let old_balance = self.balance;
                self.balance = 0.into();
                if self.feature_version >= 12 {
                    self.execution_gas_used += old_balance;
                }
                return Err(PartialVMError::new(StatusCode::OUT_OF_GAS));
            },
        };

        if self.feature_version >= 7 && self.execution_gas_used > self.max_execution_gas {
            Err(PartialVMError::new(StatusCode::EXECUTION_LIMIT_REACHED))
        } else {
            Ok(())
        }
    }

    fn charge_io(
        &mut self,
        abstract_amount: impl GasExpression<VMGasParameters, Unit = InternalGasUnit>,
    ) -> PartialVMResult<()> {
        let amount = abstract_amount.evaluate(self.feature_version, &self.vm_gas_params);

        match self.balance.checked_sub(amount) {
            Some(new_balance) => {
                self.balance = new_balance;
                self.io_gas_used += amount;
            },
            None => {
                // IO gas 同样从总余额扣除；余额不足返回 `OUT_OF_GAS`，超过 IO 分类上限则返回
                // `IO_LIMIT_REACHED`。
                let old_balance = self.balance;
                self.balance = 0.into();
                if self.feature_version >= 12 {
                    self.io_gas_used += old_balance;
                }
                return Err(PartialVMError::new(StatusCode::OUT_OF_GAS));
            },
        };

        if self.feature_version >= 7 && self.io_gas_used > self.max_io_gas {
            Err(PartialVMError::new(StatusCode::IO_LIMIT_REACHED))
        } else {
            Ok(())
        }
    }

    fn charge_storage_fee(
        &mut self,
        abstract_amount: impl GasExpression<VMGasParameters, Unit = Octa>,
        gas_unit_price: FeePerGasUnit,
    ) -> PartialVMResult<()> {
        let amount = abstract_amount.evaluate(self.feature_version, &self.vm_gas_params);

        let txn_params = &self.vm_gas_params.txn;

        // storage fee 以固定 APT/Octa 成本定义，扣余额前必须按用户的 gas unit price 折算为
        // gas unit。这里使用向上取整，确保 Octa 成本不会因为整数除法被少收。
        //
        // 使用 u128 是为了避免极端 schedule 或 price 下溢出，并尽量保留精度。
        fn div_ceil(n: u128, d: u128) -> u128 {
            if n.is_multiple_of(d) {
                n / d
            } else {
                n / d + 1
            }
        }
        let gas_consumed_internal = div_ceil(
            (u64::from(amount) as u128) * (u64::from(txn_params.gas_unit_scaling_factor) as u128),
            u64::from(gas_unit_price) as u128,
        );
        let gas_consumed_internal = InternalGas::new(
            if gas_consumed_internal > u64::MAX as u128 {
                error!(
                    "Something's wrong in the gas schedule: gas_consumed_internal ({}) > u64::MAX",
                    gas_consumed_internal
                );
                u64::MAX
            } else {
                gas_consumed_internal as u64
            },
        );

        match self.balance.checked_sub(gas_consumed_internal) {
            Some(new_balance) => {
                self.balance = new_balance;
                self.storage_fee_in_internal_units += gas_consumed_internal;
                self.storage_fee_used += amount;
            },
            None => {
                // storage fee 余额不足仍返回 `OUT_OF_GAS`；若 fee 本身超过 `max_storage_fee`，
                // 则走下面的 `STORAGE_LIMIT_REACHED`，两者语义不同。
                let old_balance = self.balance;
                self.balance = 0.into();
                if self.feature_version >= 12 {
                    self.storage_fee_in_internal_units += old_balance;
                    self.storage_fee_used += amount;
                }
                return Err(PartialVMError::new(StatusCode::OUT_OF_GAS));
            },
        };

        if self.feature_version >= 7 && self.storage_fee_used > self.max_storage_fee {
            return Err(PartialVMError::new(StatusCode::STORAGE_LIMIT_REACHED));
        }

        Ok(())
    }

    fn count_dependency(&mut self, size: NumBytes) -> PartialVMResult<()> {
        if self.feature_version >= 15 {
            // dependency limit 独立于余额。每个非 special address module 先按 module/byte 扣
            // execution gas，再在这里累计数量和总大小，超限返回 `DEPENDENCY_LIMIT_REACHED`。
            self.num_dependencies += 1.into();
            self.total_dependency_size += size;

            if self.num_dependencies > self.vm_gas_params.txn.max_num_dependencies {
                return Err(PartialVMError::new(StatusCode::DEPENDENCY_LIMIT_REACHED));
            }
            if self.total_dependency_size > self.vm_gas_params.txn.max_total_dependency_size {
                return Err(PartialVMError::new(StatusCode::DEPENDENCY_LIMIT_REACHED));
            }
        }
        Ok(())
    }

    fn execution_gas_used(&self) -> InternalGas {
        self.execution_gas_used
    }

    fn io_gas_used(&self) -> InternalGas {
        self.io_gas_used
    }

    fn storage_fee_used_in_gas_units(&self) -> InternalGas {
        self.storage_fee_in_internal_units
    }

    fn storage_fee_used(&self) -> Fee {
        self.storage_fee_used
    }

    // 注入额外余额时同时调整 initial balance 和当前 balance，保持后续 consistency check 的总量关系成立。
    fn inject_balance(&mut self, extra_balance: impl Into<Gas>) -> PartialVMResult<()> {
        let extra_unit = extra_balance
            .into()
            .to_unit_with_params(&self.vm_gas_params.txn);
        self.initial_balance.add_assign(extra_unit);
        self.balance.add_assign(extra_unit);
        Ok(())
    }
}
