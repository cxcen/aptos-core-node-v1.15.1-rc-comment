// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::change_set::WriteOpInfo;
use aptos_gas_algebra::{Fee, NumSlots};
use aptos_gas_schedule::TransactionGasParameters;
use aptos_types::{
    account_config::AccountResource, contract_event::ContractEvent, on_chain_config::Features,
    state_store::state_key::StateKey, write_set::WriteOpSize,
};
use move_core_types::gas_algebra::NumBytes;
use std::fmt::Debug;

/// storage 空间费的收费和退款结果。
///
/// `charge` 是本次交易需要额外支付的 fee，`refund` 是删除 state slot 时从 metadata deposit 中返还的 fee。
pub struct ChargeAndRefund {
    pub charge: Fee,
    pub refund: Fee,
}

impl ChargeAndRefund {
    pub fn zero() -> Self {
        Self {
            charge: 0.into(),
            refund: 0.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum DiskSpacePricing {
    /// 旧版空间费：每个 state slot 有 free write quota，event 和 transaction storage 仍按 legacy 规则收费。
    V1,
    /// 新版空间费：使用可退款 bytes deposit，ephemeral event/transaction storage 不再收 legacy 空间费。
    V2,
}

impl DiskSpacePricing {
    pub fn new(gas_feature_version: u64, features: &Features) -> Self {
        if gas_feature_version >= 13 && features.is_refundable_bytes_enabled() {
            Self::V2
        } else {
            Self::V1
        }
    }

    /// 计算 state slot 写入的空间费和退款。
    ///
    /// 调用方传入的 `WriteOpInfo` 已经包含当前写入大小、历史大小和可变 metadata。creation 会设置
    /// deposit，modification 只在需要时追加 bytes deposit，deletion 返还 metadata 中记录的 deposit。
    pub fn charge_refund_write_op(
        &self,
        params: &TransactionGasParameters,
        write_op_info: WriteOpInfo,
    ) -> ChargeAndRefund {
        match self {
            Self::V1 => Self::charge_refund_write_op_v1(params, write_op_info),
            Self::V2 => Self::charge_refund_write_op_v2(params, write_op_info),
        }
    }

    /// 计算 event 的 legacy storage fee。
    ///
    /// V2 下 event 视为 ephemeral storage，不再收取 legacy 空间费。
    pub fn legacy_storage_fee_per_event(
        &self,
        params: &TransactionGasParameters,
        event: &ContractEvent,
    ) -> Fee {
        match self {
            Self::V1 => {
                NumBytes::new(event.size() as u64) * params.legacy_storage_fee_per_event_byte
            },
            Self::V2 => 0.into(),
        }
    }

    /// 基于 free quota 计算 event storage fee 折扣。
    ///
    /// 该逻辑只适用于 `DiskSpacePricing::V1`，且只作用于 event bytes。
    pub fn legacy_storage_discount_for_events(
        &self,
        params: &TransactionGasParameters,
        total_cost: Fee,
    ) -> Fee {
        match self {
            Self::V1 => std::cmp::min(
                total_cost,
                params.legacy_free_event_bytes_quota * params.legacy_storage_fee_per_event_byte,
            ),
            Self::V2 => 0.into(),
        }
    }

    /// 计算交易本身持久化的 legacy storage fee。
    pub fn legacy_storage_fee_for_transaction_storage(
        &self,
        params: &TransactionGasParameters,
        txn_size: NumBytes,
    ) -> Fee {
        match self {
            Self::V1 => {
                txn_size
                    .checked_sub(params.large_transaction_cutoff)
                    .unwrap_or(NumBytes::zero())
                    * params.legacy_storage_fee_per_transaction_byte
            },
            Self::V2 => 0.into(),
        }
    }

    // ----- 私有方法 -----

    fn discounted_write_op_size_for_v1(
        params: &TransactionGasParameters,
        key: &StateKey,
        value_size: u64,
    ) -> NumBytes {
        let size = NumBytes::new(key.size() as u64) + NumBytes::new(value_size);
        size.checked_sub(params.legacy_free_write_bytes_quota)
            .unwrap_or(NumBytes::zero())
    }

    fn charge_refund_write_op_v1(
        params: &TransactionGasParameters,
        op: WriteOpInfo,
    ) -> ChargeAndRefund {
        use WriteOpSize::*;

        match op.op_size {
            Creation { write_len } => {
                let slot_fee = params.legacy_storage_fee_per_state_slot_create * NumSlots::new(1);
                let bytes_fee = Self::discounted_write_op_size_for_v1(params, op.key, write_len)
                    * params.legacy_storage_fee_per_excess_state_byte;

                if !op.metadata_mut.is_none() {
                    op.metadata_mut.set_slot_deposit(slot_fee.into())
                }

                ChargeAndRefund {
                    charge: slot_fee + bytes_fee,
                    refund: 0.into(),
                }
            },
            Modification { write_len } => {
                let bytes_fee = Self::discounted_write_op_size_for_v1(params, op.key, write_len)
                    * params.legacy_storage_fee_per_excess_state_byte;

                ChargeAndRefund {
                    charge: bytes_fee,
                    refund: 0.into(),
                }
            },
            Deletion => ChargeAndRefund {
                charge: 0.into(),
                refund: op.metadata_mut.total_deposit().into(),
            },
        }
    }

    /// V2 bytes fee 规则：
    /// - modification 使 slot 变大时，向 deposit 追加收费；
    /// - 未支付 bytes deposit 的 legacy slot 不会为原本免费分配的 bytes 补收费；
    /// - 若价格变化，只收费到 `current_price_per_byte * num_current_bytes` 对应的目标 deposit；
    /// - slot 变小时不退款，以简化实现；
    /// - slot 大小不变时，即使价格变化也不收费；
    /// - 只有 deletion 会退款；
    /// - 触碰大于 1KB 的 slot 不再有不可退款 penalty。
    fn charge_refund_write_op_v2(
        params: &TransactionGasParameters,
        op: WriteOpInfo,
    ) -> ChargeAndRefund {
        use WriteOpSize::*;

        let key_size = op.key.size() as u64;
        let num_bytes = key_size + op.op_size.write_len().unwrap_or(0);
        let target_bytes_deposit: u64 = num_bytes * u64::from(params.storage_fee_per_state_byte);

        match op.op_size {
            Creation { .. } => {
                // 永久 storage fee。
                let slot_deposit = u64::from(params.storage_fee_per_state_slot);

                op.metadata_mut.maybe_upgrade();
                op.metadata_mut.set_slot_deposit(slot_deposit);
                op.metadata_mut.set_bytes_deposit(target_bytes_deposit);

                ChargeAndRefund {
                    charge: (slot_deposit + target_bytes_deposit).into(),
                    refund: 0.into(),
                }
            },
            Modification { write_len } => {
                // slot 大小或每 byte 价格变化可能导致 bytes fee 追加收费。
                let old_bytes_deposit = op.metadata_mut.bytes_deposit();
                let state_bytes_charge =
                    if write_len > op.prev_size && target_bytes_deposit > old_bytes_deposit {
                        let charge_by_increase: u64 = (write_len - op.prev_size)
                            * u64::from(params.storage_fee_per_state_byte);
                        let gap_from_target = target_bytes_deposit - old_bytes_deposit;
                        std::cmp::min(charge_by_increase, gap_from_target)
                    } else {
                        0
                    };
                op.metadata_mut.maybe_upgrade();
                op.metadata_mut
                    .set_bytes_deposit(old_bytes_deposit + state_bytes_charge);

                ChargeAndRefund {
                    charge: state_bytes_charge.into(),
                    refund: 0.into(),
                }
            },
            Deletion => ChargeAndRefund {
                charge: 0.into(),
                refund: op.metadata_mut.total_deposit().into(),
            },
        }
    }

    pub fn hack_estimated_fee_for_account_creation(
        &self,
        params: &TransactionGasParameters,
    ) -> Fee {
        match self {
            Self::V1 => params.legacy_storage_fee_per_state_slot_create * NumSlots::new(1),
            Self::V2 => {
                params.storage_fee_per_state_slot * NumSlots::new(1)
                    + NumBytes::new(ACCOUNT_RESOURCE_BYTES_OVER_ESTIMATE)
                        * params.storage_fee_per_state_byte
            },
        }
    }

    pub fn hack_account_creation_fee_lower_bound(&self, params: &TransactionGasParameters) -> Fee {
        match self {
            Self::V1 => params.legacy_storage_fee_per_state_slot_create * NumSlots::new(1),
            Self::V2 => {
                // 这是 account creation fee 的下界估算：`AccountResource` 含有 vector 和两个 optional
                // addresses，上链序列化后会展开为更多 bytes。
                params.storage_fee_per_state_slot * NumSlots::new(1)
                    + params.storage_fee_per_state_byte
                        * NumBytes::new(std::mem::size_of::<AccountResource>() as u64)
            },
        }
    }
}

const ACCOUNT_RESOURCE_BYTES_OVER_ESTIMATE: u64 = 300;

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::{
        on_chain_config::CurrentTimeMicroseconds, state_store::state_value::StateValueMetadata,
    };

    /// to make sure hack_estimated_fee_for_account_creation() is safe
    #[test]
    fn account_resource_bytes_over_estimate() {
        let lower_bound = std::mem::size_of::<AccountResource>() as u64;
        println!("lower_bound: {}", lower_bound);
        assert!(ACCOUNT_RESOURCE_BYTES_OVER_ESTIMATE > lower_bound);
    }

    #[test]
    fn test_bytes_deposit() {
        let pricing = DiskSpacePricing::V2;
        let mut params = TransactionGasParameters::random();
        params.storage_fee_per_state_byte = 5.into();
        params.storage_fee_per_state_slot = 1000.into();
        let key = StateKey::raw(&[1, 2, 3]);
        assert_eq!(key.size(), 3); // to make sure our assumptions on the numbers in the assertions below are correct
        let ts = CurrentTimeMicroseconds { microseconds: 0 };
        let mut meta = StateValueMetadata::new(0, 0, &ts);

        // create new
        let ChargeAndRefund { charge: _, refund } =
            pricing.charge_refund_write_op(&params, WriteOpInfo {
                key: &key,
                op_size: WriteOpSize::Creation { write_len: 2 },
                prev_size: 0,
                metadata_mut: &mut meta,
            });
        assert_eq!(refund, 0.into());
        assert_eq!(meta.bytes_deposit(), 25);
        assert_eq!(meta.slot_deposit(), 1000);

        // legacy slots without bytes deposit recorded doesn't get charged if size doesn't increase
        meta.set_bytes_deposit(0); // marks it paid 0 bytes deposit
        let ChargeAndRefund { charge, refund } =
            pricing.charge_refund_write_op(&params, WriteOpInfo {
                key: &key,
                op_size: WriteOpSize::Modification { write_len: 2 },
                prev_size: 2,
                metadata_mut: &mut meta,
            });
        assert_eq!(charge, 0.into());
        assert_eq!(refund, 0.into());
        assert_eq!(meta.bytes_deposit(), 0);

        // but if it does increase in size, new bytes gets charged, at the latest rate
        params.storage_fee_per_state_byte = 20.into();
        let ChargeAndRefund { charge, refund } =
            pricing.charge_refund_write_op(&params, WriteOpInfo {
                key: &key,
                op_size: WriteOpSize::Modification { write_len: 4 },
                prev_size: 2,
                metadata_mut: &mut meta,
            });
        assert_eq!(charge, 40.into());
        assert_eq!(refund, 0.into());
        assert_eq!(meta.bytes_deposit(), 40);

        // price lowered, adding a new byte, the target deposit is (3 + 5) * 10 = 80
        params.storage_fee_per_state_byte = 10.into();
        let ChargeAndRefund { charge, refund } =
            pricing.charge_refund_write_op(&params, WriteOpInfo {
                key: &key,
                op_size: WriteOpSize::Modification { write_len: 5 },
                prev_size: 4,
                metadata_mut: &mut meta,
            });
        assert_eq!(charge, 10.into());
        assert_eq!(refund, 0.into());
        assert_eq!(meta.bytes_deposit(), 50);

        // price lowered, adding a new byte, the target deposit is (3 + 6) * 6 = 54
        // the charge is lower than one byte according to the current pricing so the
        // deposit won't go beyond the target deposit
        params.storage_fee_per_state_byte = 6.into();
        let ChargeAndRefund { charge, refund } =
            pricing.charge_refund_write_op(&params, WriteOpInfo {
                key: &key,
                op_size: WriteOpSize::Modification { write_len: 6 },
                prev_size: 5,
                metadata_mut: &mut meta,
            });
        assert_eq!(charge, 4.into());
        assert_eq!(refund, 0.into());
        assert_eq!(meta.bytes_deposit(), 54);

        // price lowered, adding a new byte, the target deposit is (3 + 7) * 5 = 50
        // no new charge is incurred
        params.storage_fee_per_state_byte = 5.into();
        let ChargeAndRefund { charge, refund } =
            pricing.charge_refund_write_op(&params, WriteOpInfo {
                key: &key,
                op_size: WriteOpSize::Modification { write_len: 7 },
                prev_size: 6,
                metadata_mut: &mut meta,
            });
        assert_eq!(charge, 0.into());
        assert_eq!(refund, 0.into());
        assert_eq!(meta.bytes_deposit(), 54);

        // no refund for reducing size
        let ChargeAndRefund { charge, refund } =
            pricing.charge_refund_write_op(&params, WriteOpInfo {
                key: &key,
                op_size: WriteOpSize::Modification { write_len: 2 },
                prev_size: 7,
                metadata_mut: &mut meta,
            });
        assert_eq!(charge, 0.into());
        assert_eq!(refund, 0.into());
        assert_eq!(meta.bytes_deposit(), 54);

        // refund all on deletion
        let ChargeAndRefund { charge, refund } =
            pricing.charge_refund_write_op(&params, WriteOpInfo {
                key: &key,
                op_size: WriteOpSize::Deletion,
                prev_size: 2,
                metadata_mut: &mut meta,
            });
        assert_eq!(charge, 0.into());
        assert_eq!(refund, 1054.into());
        // no need to clear up the metadata for deletions
        assert_eq!(meta.slot_deposit(), 1000);
        assert_eq!(meta.bytes_deposit(), 54);
    }
}
