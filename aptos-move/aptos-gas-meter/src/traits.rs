// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_gas_algebra::{
    AbstractValueSize, Fee, FeePerGasUnit, Gas, GasExpression, GasScalingFactor, Octa,
};
use aptos_gas_schedule::{gas_feature_versions::RELEASE_V1_30, VMGasParameters};
use aptos_types::{
    contract_event::ContractEvent, state_store::state_key::StateKey, write_set::WriteOpSize,
};
use aptos_vm_types::{
    change_set::ChangeSetInterface,
    module_and_script_storage::module_storage::AptosModuleStorage,
    resolver::ExecutorView,
    storage::{
        io_pricing::IoPricing,
        space_pricing::{ChargeAndRefund, DiskSpacePricing},
        StorageGasParameters,
    },
};
use move_binary_format::errors::{Location, PartialVMResult, VMResult};
use move_core_types::gas_algebra::{InternalGas, InternalGasUnit, NumBytes};
use move_vm_types::gas::GasMeter as MoveGasMeter;
use std::fmt::Debug;

/// gas meter 中负责核心代数和扣费状态的抽象。
///
/// 该 trait 将 execution gas、IO gas、storage fee 和 dependency limit 分开建模。实现者需要保证
/// 余额扣减、分类计数和错误码语义一致：余额不足是 `OUT_OF_GAS`，分类上限超出是对应 limit
/// reached，用户 Move abort 不应通过这里生成。
pub trait GasAlgebra {
    /// 返回当前 gas feature version。
    fn feature_version(&self) -> u64;

    /// 返回非 storage 的 VM gas 参数。
    fn vm_gas_params(&self) -> &VMGasParameters;

    /// 返回 storage gas 参数集合。
    fn storage_gas_params(&self) -> &StorageGasParameters;

    /// 返回 storage IO pricing 策略。
    fn io_pricing(&self) -> &IoPricing;

    /// 返回长期 disk space pricing 策略。
    fn disk_space_pricing(&self) -> &DiskSpacePricing;

    /// 返回当前余额，单位为 internal gas。
    fn balance_internal(&self) -> InternalGas;

    /// 检查内部计数器是否与初始余额和当前余额一致。
    fn check_consistency(&self) -> PartialVMResult<()>;

    /// 在 execution 分类下扣 gas。
    ///
    /// `abstract_amount` 可以是具体数量，也可以是包含 gas parameter 的抽象表达式；实现会按当前
    /// feature version 求值并扣除余额。
    fn charge_execution(
        &mut self,
        abstract_amount: impl GasExpression<VMGasParameters, Unit = InternalGasUnit> + Debug,
    ) -> PartialVMResult<()>;

    /// 在 IO 分类下扣 gas。
    ///
    /// IO gas 覆盖 state read/write、transaction bytes 和 event bytes 等短期执行成本，不等同于
    /// 长期 storage fee。
    fn charge_io(
        &mut self,
        abstract_amount: impl GasExpression<VMGasParameters, Unit = InternalGasUnit>,
    ) -> PartialVMResult<()>;

    /// 扣长期 storage fee。
    ///
    /// storage fee 的表达式单位为 `Octa`，调用者必须提供 gas unit price 以折算为 internal gas。
    fn charge_storage_fee(
        &mut self,
        abstract_amount: impl GasExpression<VMGasParameters, Unit = Octa>,
        gas_unit_price: FeePerGasUnit,
    ) -> PartialVMResult<()>;

    /// 将一个 dependency 计入数量和总大小 limit。
    fn count_dependency(&mut self, size: NumBytes) -> PartialVMResult<()>;

    /// 返回 execution 分类已使用的 internal gas。
    fn execution_gas_used(&self) -> InternalGas;

    /// 返回 IO 分类已使用的 internal gas。
    fn io_gas_used(&self) -> InternalGas;

    /// 返回 storage fee 折算后已使用的 internal gas。
    fn storage_fee_used_in_gas_units(&self) -> InternalGas;

    /// 返回已产生的 storage fee，单位为 Octa。
    fn storage_fee_used(&self) -> Fee;

    /// 给当前 meter 注入额外外部 gas 余额。
    fn inject_balance(&mut self, extra_balance: impl Into<Gas>) -> PartialVMResult<()>;
}

/// Aptos VM 内部使用的 gas meter trait。
///
/// 它扩展 Move VM 的 `GasMeter`，增加 transaction、storage、IO、dependency 等 Aptos 专用回调，
/// 并暴露底层 algebra 以便 VM wrapper 组合使用。
pub trait AptosGasMeter: MoveGasMeter {
    type Algebra: GasAlgebra;

    /// 返回底层 algebra 的只读引用。
    fn algebra(&self) -> &Self::Algebra;

    /// 返回底层 algebra 的可变引用。
    fn algebra_mut(&mut self) -> &mut Self::Algebra;

    /// 扣长期 storage fee。
    ///
    /// fee 以 APT/Octa 计价，需要根据 gas unit price 折算为 gas 后从余额扣除。
    fn charge_storage_fee(
        &mut self,
        amount: Fee,
        gas_unit_price: FeePerGasUnit,
    ) -> PartialVMResult<()>;

    /// 扣 transaction 固有 execution gas。
    ///
    /// 小于阈值的 transaction 使用固定成本；超过阈值后按超额 byte 线性增长。keyless、
    /// encrypted transaction 等额外成本由各自回调单独扣除。
    fn charge_intrinsic_gas_for_transaction(&mut self, txn_size: NumBytes) -> VMResult<()>;

    /// 为 keyless transaction 的昂贵验证计算扣额外 execution gas。
    fn charge_keyless(&mut self) -> VMResult<()>;

    /// 为 SLH-DSA signature verification 扣额外 execution gas，补偿其比 ed25519 更高的计算成本。
    fn charge_slh_dsa_sha2_128s(&mut self) -> VMResult<()>;

    /// 为 encrypted transaction decryption 扣额外 execution gas，补偿 block 级解密延迟。
    fn charge_encrypted_txn_decryption(&mut self) -> VMResult<()>;

    /// 为 transaction bytes 扣 IO gas。
    fn charge_io_gas_for_transaction(&mut self, txn_size: NumBytes) -> VMResult<()>;

    /// 为 emitted event bytes 扣 IO gas。
    fn charge_io_gas_for_event(&mut self, event: &ContractEvent) -> VMResult<()>;

    /// 为 write set item 扣 IO gas。
    ///
    /// 这覆盖执行期写入 IO 成本；长期占用 state 的费用由 storage fee 路径处理。
    fn charge_io_gas_for_write(&mut self, key: &StateKey, op: &WriteOpSize) -> VMResult<()>;

    /// 一次性处理 writes、events 和 transaction storage 的 storage fee，以减少精度损失。
    ///
    /// 可退款部分记录在 `WriteOp` 自身，因此相关参数需要可变引用。
    ///
    /// 该默认实现必须与各 pricing 函数定义的成本保持一致。除非只是插入额外日志等特殊逻辑，
    /// 否则不应覆盖它。
    fn process_storage_fee_for_all(
        &mut self,
        change_set: &mut impl ChangeSetInterface,
        txn_size: NumBytes,
        gas_unit_price: FeePerGasUnit,
        executor_view: &dyn ExecutorView,
        module_storage: &impl AptosModuleStorage,
    ) -> VMResult<Fee> {
        // 新 storage fee 从 feature version 7 起生效。
        if self.feature_version() < 7 {
            return Ok(0.into());
        }

        // TODO(Gas): 部分测试使用 unit price 0，这里临时跳过以避免除零或无意义扣费；
        // 后续应重新设计测试或处理方式。
        if gas_unit_price.is_zero() {
            return Ok(0.into());
        }

        let pricing = self.disk_space_pricing();
        let params = &self.vm_gas_params().txn;

        // write set 的长期 storage fee，并记录可退款部分。
        let mut write_fee = Fee::new(0);
        let mut total_refund = Fee::new(0);
        let fix_prev_materialized_size = self.feature_version() > RELEASE_V1_30;
        for res in change_set.write_op_info_iter_mut(
            executor_view,
            module_storage,
            fix_prev_materialized_size,
        ) {
            let ChargeAndRefund { charge, refund } = pricing.charge_refund_write_op(
                params,
                res.map_err(|err| err.finish(Location::Undefined))?,
            );
            write_fee += charge;
            total_refund += refund;
        }

        // event fee 只属于 legacy storage fee；v2 不再对 event 收长期 fee。
        let event_fee = change_set.events_iter().fold(Fee::new(0), |acc, event| {
            acc + pricing.legacy_storage_fee_per_event(params, event)
        });
        let event_discount = pricing.legacy_storage_discount_for_events(params, event_fee);
        let event_net_fee = event_fee
            .checked_sub(event_discount)
            .expect("event discount should always be less than or equal to total amount");

        // transaction storage fee 只属于 legacy storage fee；v2 不再对 transaction bytes 收长期 fee。
        let txn_fee = pricing.legacy_storage_fee_for_transaction_storage(params, txn_size);

        let fee = write_fee + event_net_fee + txn_fee;
        self.charge_storage_fee(fee, gas_unit_price)
            .map_err(|err| err.finish(Location::Undefined))?;

        Ok(total_refund)
    }

    // 以下 getter 直接转发底层 gas algebra，具体 gas meter 不应重新实现一套状态。

    /// 返回当前 gas feature version。
    fn feature_version(&self) -> u64 {
        self.algebra().feature_version()
    }

    /// 返回非 storage 的 VM gas 参数。
    fn vm_gas_params(&self) -> &VMGasParameters {
        self.algebra().vm_gas_params()
    }

    // 返回 storage IO pricing 参数。
    fn io_pricing(&self) -> &IoPricing {
        self.algebra().io_pricing()
    }

    /// 返回长期 disk space pricing 策略。
    fn disk_space_pricing(&self) -> &DiskSpacePricing {
        self.algebra().disk_space_pricing()
    }

    /// 返回剩余余额，单位为外部 gas。
    ///
    /// internal gas 转 external gas 时向下取整，避免向用户展示超过实际余额的 gas。
    fn balance(&self) -> Gas {
        self.algebra()
            .balance_internal()
            .to_unit_round_down_with_params(&self.vm_gas_params().txn)
    }

    /// 返回 internal gas 与 external gas 的缩放因子。
    fn gas_unit_scaling_factor(&self) -> GasScalingFactor {
        self.algebra().vm_gas_params().txn.scaling_factor()
    }

    /// 返回 execution 使用的外部 gas，向上取整。
    fn execution_gas_used(&self) -> Gas {
        self.algebra()
            .execution_gas_used()
            .to_unit_round_up_with_params(&self.vm_gas_params().txn)
    }

    /// 返回 IO 使用的外部 gas，向上取整。
    fn io_gas_used(&self) -> Gas {
        self.algebra()
            .io_gas_used()
            .to_unit_round_up_with_params(&self.vm_gas_params().txn)
    }

    /// 返回 storage fee 使用量，单位为 Octa。
    fn storage_fee_used(&self) -> Fee {
        self.algebra().storage_fee_used()
    }

    /// 给当前 meter 注入额外外部 gas 余额。
    fn inject_balance(&mut self, extra_balance: impl Into<Gas>) -> VMResult<()> {
        self.algebra_mut()
            .inject_balance(extra_balance)
            .map_err(|e| e.finish(Location::Undefined))
    }
}

pub trait CacheValueSizes: AptosGasMeter {
    /// 使用已缓存的 stack/heap abstract value size 为 `read_ref` 扣 execution gas。
    fn charge_read_ref_cached(
        &mut self,
        stack_size: AbstractValueSize,
        heap_size: AbstractValueSize,
    ) -> PartialVMResult<()>;

    /// 使用已缓存的 stack/heap abstract value size 为 `copy_loc` 扣 execution gas。
    fn charge_copy_loc_cached(
        &mut self,
        stack_size: AbstractValueSize,
        heap_size: AbstractValueSize,
    ) -> PartialVMResult<()>;
}

pub trait PeakMemoryUsage {
    /// 返回本次执行观测到的 peak abstract memory usage。
    fn peak_memory_usage(&self) -> AbstractValueSize;
}
