// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 transaction 级 gas 参数，以及它们在 genesis 初始值和链上 gas schedule 中的映射。
//!
//! 这里的参数覆盖交易固有 execution gas、交易/事件/write set 的 IO gas、长期 storage fee、
//! dependency gas 与各类 limit。外部 `GasUnit` 会通过 `gas_unit_scaling_factor` 转为
//! `InternalGasUnit`，而 storage fee 先以 `Octa` 表达，再按用户的 gas unit price 折算成 gas。

use crate::{
    gas_schedule::VMGasParameters,
    ver::gas_feature_versions::{
        RELEASE_V1_10, RELEASE_V1_11, RELEASE_V1_12, RELEASE_V1_13, RELEASE_V1_15, RELEASE_V1_26,
        RELEASE_V1_41, RELEASE_V1_45,
    },
};
use aptos_gas_algebra::{
    AbstractValueSize, Fee, FeePerByte, FeePerGasUnit, FeePerSlot, Gas, GasExpression,
    GasScalingFactor, GasUnit, NumModules, NumSlots, NumTypeNodes,
};
use move_core_types::gas_algebra::{
    InternalGas, InternalGasPerArg, InternalGasPerByte, InternalGasUnit, NumBytes, ToUnitWithParams,
};

const GAS_SCALING_FACTOR: u64 = 1_000_000;

crate::gas_schedule::macros::define_gas_parameters!(
    TransactionGasParameters,
    "txn",
    VMGasParameters => .txn,
    [
        // 任意 transaction 的固定最低 gas，执行开始时收取。
        // 该值可与额外认证成本叠加，例如 keyless transaction 会再收取单独成本。
        [
            min_transaction_gas_units: InternalGas,
            "min_transaction_gas_units",
            27_600_000
        ],
        // transaction 大于该大小后，超过部分按 byte 追加 intrinsic gas。
        [
            large_transaction_cutoff: NumBytes,
            "large_transaction_cutoff",
            600
        ],
        // transaction size 超过 `large_transaction_cutoff` 时，每个额外 byte 在
        // `min_transaction_gas_units` 之外追加的 gas 单价。
        [
            intrinsic_gas_per_byte: InternalGasPerByte,
            "intrinsic_gas_per_byte",
            11_580
        ],
        // 该值必须与 `MAX_PRICE_PER_GAS_UNIT` 一起满足：
        // MAXIMUM_NUMBER_OF_GAS_UNITS * MAX_PRICE_PER_GAS_UNIT < min(u64::MAX, GasUnits<GasCarrier>::MAX)
        [
            maximum_number_of_gas_units: Gas,
            "maximum_number_of_gas_units",
            aptos_global_constants::MAX_GAS_AMOUNT
        ],
        // transaction 可提交的最低 gas unit price。
        // TODO(Gas): 该值最终可能需要调整为大于 0。
        [
            min_price_per_gas_unit: FeePerGasUnit,
            "min_price_per_gas_unit",
            aptos_global_constants::GAS_UNIT_PRICE
        ],
        [
            high_limit_txn_min_price_per_gas_unit: FeePerGasUnit,
            { RELEASE_V1_45.. => "high_limit_txn_min_price_per_gas_unit" },
            // `min_price_per_gas_unit` 当前生产值 100 的 10 倍。
            1000
        ],
        // transaction 可提交的最高 gas unit price。
        [
            max_price_per_gas_unit: FeePerGasUnit,
            "max_price_per_gas_unit",
            10_000_000_000
        ],
        [
            max_transaction_size_in_bytes: NumBytes,
            "max_transaction_size_in_bytes",
            64 * 1024
        ],
        [
            max_transaction_size_in_bytes_gov: NumBytes,
            { RELEASE_V1_13.. => "max_transaction_size_in_bytes.gov" },
            1024 * 1024
        ],
        [
            gas_unit_scaling_factor: GasScalingFactor,
            "gas_unit_scaling_factor",
            GAS_SCALING_FACTOR
        ],
        // 从 storage 读取 state 时使用的 IO gas 参数。
        [
            storage_io_per_state_slot_read: InternalGasPerArg,
            { 0..=9 => "load_data.base", 10.. => "storage_io_per_state_slot_read"},
            // 按当前 mainnet 规模，假设 hexary JMT 的大多数上层节点在 cache 中，因此每次 read
            // 目标计入 1-2 个 4KB page。寻找 leaf node 的成本由下面的
            // `storage_io_per_state_byte_read` 首个 page 覆盖。
            3_023_850,
        ],
        [
            storage_io_per_state_byte_read: InternalGasPerByte,
            { 0..=9 => "load_data.per_byte", 10.. => "storage_io_per_state_byte_read"},
            // 在最新 IoPricing 中，read bytes 按 4KB 区间计费，即最小 read 也按 4KB 收费；
            // 这反映了约每 4KB 可能触发一次文件系统 random IO 的假设。
            1510,
        ],
        [load_data_failure: InternalGas, "load_data.failure", 0],
        // 写入 storage 时使用的 IO gas 参数；这些不是长期 storage fee。
        [
            storage_io_per_state_slot_write: InternalGasPerArg,
            { 0..=9 => "write_data.per_op", 10.. => "storage_io_per_state_slot_write"},
            // 上层新增 JMT 节点通过 batch 写入，由多笔 transaction 分摊；底层节点通常由单笔
            // transaction 独占，除非多笔交易触碰完全相同 leaf。每个 write op 计入约 1-2 个完整
            // internal JMT node（合计约 0.5-1KB）的写入成本是较合理的目标。
            895_680,
        ],
        [
            legacy_write_data_per_new_item: InternalGasPerArg,
            {0..=9 => "write_data.new_item"},
            12_800_000,
        ],
        [
            storage_io_per_state_byte_write: InternalGasPerByte,
            { 0..=9 => "write_data.per_byte_in_key", 10.. => "storage_io_per_state_byte_write"},
            890,
        ],
        [
            legacy_write_data_per_byte_in_val: InternalGasPerByte,
            { 0..=9 => "write_data.per_byte_in_val" },
            100_000
        ],
        [
            storage_io_per_event_byte_write: InternalGasPerByte,
            { RELEASE_V1_11.. => "storage_io_per_event_byte_write" },
            890,
        ],
        [
            storage_io_per_transaction_byte_write: InternalGasPerByte,
            { RELEASE_V1_11.. => "storage_io_per_transaction_byte_write" },
            890,
        ],
        [memory_quota: AbstractValueSize, { 1.. => "memory_quota" }, 10_000_000],
        [
            legacy_free_write_bytes_quota: NumBytes,
            { 5.. => "free_write_bytes_quota" },
            1024, // 每次 state write 赠送 1KB 免费额度。
        ],
        [
            legacy_free_event_bytes_quota: NumBytes,
            { 7..=13 => "free_event_bytes_quota", 14.. => "legacy_free_event_bytes_quota" },
            1024, // 每笔 transaction 的 event bytes 赠送 1KB 免费额度。
        ],
        [
            max_bytes_per_write_op: NumBytes,
            { 5.. => "max_bytes_per_write_op" },
            1 << 20, // 单个 state item 最大 1MB。
        ],
        [
            max_bytes_all_write_ops_per_transaction: NumBytes,
            { 5.. => "max_bytes_all_write_ops_per_transaction" },
            10 << 20, // 单笔 transaction 的全部 write op 最大 10MB。
        ],
        [
            max_bytes_per_event: NumBytes,
            { 5.. => "max_bytes_per_event" },
            1 << 20, // 单个 event 最大 1MB。
        ],
        [
            max_bytes_all_events_per_transaction: NumBytes,
            { 5.. => "max_bytes_all_events_per_transaction"},
            10 << 20, // 单笔 transaction 的全部 event 最大 10MB。
        ],
        [
            max_write_ops_per_transaction: NumSlots,
            { 11.. => "max_write_ops_per_transaction" },
            8192,
        ],
        [
            legacy_storage_fee_per_state_slot_create: FeePerSlot,
            { 7..=13 => "storage_fee_per_state_slot_create", 14.. => "legacy_storage_fee_per_state_slot_create" },
            500000,
        ],
        [
            storage_fee_per_state_slot: FeePerSlot,
            { 14.. => "storage_fee_per_state_slot" },
            // 20 亿 state slot 对应 800 万 APT。
            400_000,
        ],
        [
            legacy_storage_fee_per_excess_state_byte: FeePerByte,
            { 7..=13 => "storage_fee_per_excess_state_byte", 14.. => "legacy_storage_fee_per_excess_state_byte" },
            500,
        ],
        [
            storage_fee_per_state_byte: FeePerByte,
            { 14.. => "storage_fee_per_state_byte" },
            // 2 TB state bytes 对应 800 万 APT。
            400,
        ],
        [
            legacy_storage_fee_per_event_byte: FeePerByte,
            { 7..=13 => "storage_fee_per_event_byte", 14.. => "legacy_storage_fee_per_event_byte" },
            200,
        ],
        [
            legacy_storage_fee_per_transaction_byte: FeePerByte,
            { 7..=13 => "storage_fee_per_transaction_byte", 14.. => "legacy_storage_fee_per_transaction_byte" },
            200,
        ],
        [
            max_execution_gas: InternalGas,
            { 7.. => "max_execution_gas" },
            9_200_000_000, // 按每 ms 100k gas 计算，约 92ms execution。
        ],
        [
            max_execution_gas_gov: InternalGas,
            { RELEASE_V1_13.. => "max_execution_gas.gov" },
            40_000_000_000,
        ],
        [
            max_io_gas: InternalGas,
            { 7.. => "max_io_gas" },
            10_000_000_000, // 按每 ms 100k gas 计算，约 100ms IO。
        ],
        [
            max_io_gas_gov: InternalGas,
            { RELEASE_V1_13.. => "max_io_gas.gov" },
            20_000_000_000,
        ],
        [
            max_storage_fee: Fee,
            { 7.. => "max_storage_fee" },
            20_0000_0000, // 20 APT。
        ],
        [
            max_storage_fee_gov: Fee,
            { RELEASE_V1_13.. => "max_storage_fee.gov" },
            20_0000_0000,
        ],
        [
            dependency_per_module: InternalGas,
            { RELEASE_V1_10.. => "dependency_per_module" },
            744600,
        ],
        [
            dependency_per_byte: InternalGasPerByte,
            { RELEASE_V1_10.. => "dependency_per_byte" },
            420,
        ],
        [
            max_num_dependencies: NumModules,
            { RELEASE_V1_10.. => "max_num_dependencies" },
            768,
        ],
        [
            max_total_dependency_size: NumBytes,
            { RELEASE_V1_10.. => "max_total_dependency_size" },
            1024 * 1024 * 18 / 10, // 1.8 MB
        ],
        [
            keyless_base_cost: InternalGas,
            { RELEASE_V1_12.. => "keyless.base" },
            320_000_000,
        ],
        [
            max_ty_size: NumTypeNodes,
            { RELEASE_V1_15.. => "max_ty_size" },
            128,
        ],
        [
            max_ty_depth: NumTypeNodes,
            { RELEASE_V1_15.. => "max_ty_depth" },
            20,
        ],
        [
            max_aa_gas: Gas,
            { RELEASE_V1_26.. => "max_aa_gas" },
            600,
        ],
        [
            slh_dsa_sha2_128s_base_cost: InternalGas,
            { RELEASE_V1_41.. => "slh_dsa_sha2_128s.base" },
            138_000_000,
        ],
        [
            encrypted_txn_decryption_base_cost: InternalGas,
            { RELEASE_V1_45.. => "encrypted_txn_decryption.base" },
            // 120ms 端到端解密延迟按 32 笔交易摊销，并按每 ms 100M internal gas 折算。
            // 每个 block 最多 64 笔 encrypted transaction，因此这里假设半满 block。
            375_000_000,
        ],
        [
            encrypted_txn_min_price_per_gas_unit: FeePerGasUnit,
            { RELEASE_V1_45.. => "encrypted_txn_min_price_per_gas_unit" },
            200,  // 当前 `min_price_per_gas_unit` 生产值 100 的 2 倍。
        ],
    ]
);

use gas_params::*;

impl TransactionGasParameters {
    // TODO(Gas): 当前依赖此兜底来避免全零 gas parameters 下出现除零错误；后续应评估更清晰的处理方式。
    pub fn scaling_factor(&self) -> GasScalingFactor {
        match u64::from(self.gas_unit_scaling_factor) {
            0 => 1.into(),
            x => x.into(),
        }
    }

    /// 根据 transaction byte size 计算 intrinsic execution gas。
    ///
    /// 该表达式只覆盖交易大小相关的固定成本和超额 byte 成本，不包含 signature/keyless/encrypted
    /// 等额外认证成本，也不包含后续 instruction、IO、storage fee 或 dependency gas。
    pub fn calculate_intrinsic_gas(
        &self,
        transaction_size: NumBytes,
    ) -> impl GasExpression<VMGasParameters, Unit = InternalGasUnit> + use<> {
        let excess = transaction_size
            .checked_sub(self.large_transaction_cutoff)
            .unwrap_or_else(|| 0.into());

        MIN_TRANSACTION_GAS_UNITS + INTRINSIC_GAS_PER_BYTE * excess
    }
}

impl ToUnitWithParams<TransactionGasParameters, InternalGasUnit> for GasUnit {
    fn multiplier(params: &TransactionGasParameters) -> u64 {
        params.scaling_factor().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InitialGasSchedule;

    /// encrypted transaction 必须至少支付基础 minimum gas unit price 的 2 倍，以反映 block
    /// priority。如果治理提高 `min_price_per_gas_unit`，却没有同步提高
    /// `encrypted_txn_min_price_per_gas_unit`，encrypted premium 会失效。
    ///
    /// test build 中 `aptos_global_constants::GAS_UNIT_PRICE` 为 `0`，直接比较
    /// `TransactionGasParameters::initial().min_price_per_gas_unit` 会让检查无意义通过。
    /// 因此这里用生产值 100 覆盖 `min_price_per_gas_unit` 来模拟 mainnet 并验证不变量。
    #[test]
    fn encrypted_min_price_is_at_least_2x_base_min_price() {
        const MAINNET_MIN_PRICE_PER_GAS_UNIT: u64 = 100;

        let mut params = TransactionGasParameters::initial();
        params.min_price_per_gas_unit = MAINNET_MIN_PRICE_PER_GAS_UNIT.into();

        let base: u64 = u64::from(params.min_price_per_gas_unit);
        let encrypted: u64 = u64::from(params.encrypted_txn_min_price_per_gas_unit);
        assert!(
            encrypted >= base.saturating_mul(2),
            "encrypted_txn_min_price_per_gas_unit ({}) must be at least 2x min_price_per_gas_unit ({})",
            encrypted,
            base,
        );
    }
}
