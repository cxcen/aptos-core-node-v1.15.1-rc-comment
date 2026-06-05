// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 最新 gas feature version。
///
/// 只要某个 release 改变 gas 语义，就应精确 bump 一次。典型变更包括：
///   - 新增、删除或重命名 gas parameter；
///   - 改变 transaction、instruction、native、storage 或 dependency gas 的计算方式。
///
/// 变更记录：
/// - V45:
///    - 为 higher-limit transaction 增加新的 minimum price per gas unit 参数
///    - 为 encrypted transaction decryption 扣 gas
///    - 增加 encrypted transaction 的 minimum gas unit price
/// - V41:
///    - 为 SLH-DSA-SHA2-128s signature verification 扣 gas
/// - V31:
///    - 为 type tag 中使用的 module 扣 dependency gas
/// - V22
///    - 增加 enum 相关 gas parameter
///    - 增加 native function `bcs::serialized_size` 的 gas parameter
/// - V21
///   - 修复 MoveVM 中 type 到 type tag 的转换
/// - V20
///   - 增加 MoveVM type size 上界
/// - V19
///   - 增加 `aggregator_v2::is_at_least` native function gas
/// - V18
///   - 为 governance script 使用独立 limit
///   - 增加 function info 与 dispatchable token gas parameter
/// - V17
///   - 增加 keyless gas
/// - V16
///   - 为 transaction 本身和 transaction output 中的 event 增加 IO gas
/// - V15
///   - 增加 dependency gas 和 dependency limit
/// - V14
///   - 增加 type creation gas
///   - Storage Fee：在 `REFUNDABLE_BYTES` feature gate 下让 state bytes 可退款，并移除 per slot free quota
/// - V13
///   （因 testnet 误操作跳过）
/// - V12
///   - 增加 BN254 operation
///   - IO gas 变更：1. read bytes 按 4KB 区间计费；2. 忽略 `free_write_bytes_quota`
///   - 增加 aggregator v2 gas
/// - V11
///   - 增加 Ristretto255 natives（point cloning 与 double-scalar multiplication）和 Bulletproofs natives
///   - 为每笔 transaction 的 write op 数量增加硬限制
/// - V10
///   - 增加 `generate_unique_address` 和 `get_txn_hash` native function
///   - storage gas charge（不含 storage fee）不再遵循 storage gas curve
/// - V9
///   - 更准确跟踪加载 resource group 的成本
/// - V8
///   - 增加 BLS12-381 operation
/// - V7
///   - native 层支持 `exists<T>`
///   - 基于固定 APT 成本引入新的 storage fee 公式
///   - 通过提高 scaling factor 降低除新增 storage fee 外的 gas price
/// - V6
///   - 增加 native function `blake2b_256`
/// - V5
///   - u16, u32, u256
///   - free_write_bytes_quota
///   - 可配置 `ChangeSetConfigs`
/// - V4
///   - event native 的内存按 leaked memory 计量
/// - V3
///   - 增加 memory quota
///   - Storage charge：
///     - 区分新建 resource 和已有 resource
///     - 单个 item write 带 1K free bytes
///     - WriteOp 或 Event 过大时以 `STORAGE_WRITE_LIMIT_REACHED` abort
/// - V2
///   - Table
///     - 修复 resource loading gas 公式，使其与其他 global operation 保持一致
/// - V1
///   - TBA
pub const LATEST_GAS_FEATURE_VERSION: u64 = gas_feature_versions::RELEASE_V1_45;

pub mod gas_feature_versions {
    pub const RELEASE_V1_8: u64 = 11;
    pub const RELEASE_V1_9_SKIPPED: u64 = 12;
    pub const RELEASE_V1_9: u64 = 13;
    pub const RELEASE_V1_10: u64 = 15;
    pub const RELEASE_V1_11: u64 = 16;
    pub const RELEASE_V1_12: u64 = 17;
    pub const RELEASE_V1_13: u64 = 18;
    pub const RELEASE_V1_14: u64 = 19;
    pub const RELEASE_V1_15: u64 = 20;
    pub const RELEASE_V1_16: u64 = 21;
    pub const RELEASE_V1_18: u64 = 22;
    pub const RELEASE_V1_19: u64 = 23;
    pub const RELEASE_V1_20: u64 = 24;
    pub const RELEASE_V1_21: u64 = 25;
    pub const RELEASE_V1_22: u64 = 26;
    pub const RELEASE_V1_23: u64 = 27;
    pub const RELEASE_V1_24: u64 = 28;
    pub const RELEASE_V1_26: u64 = 30;
    pub const RELEASE_V1_27: u64 = 31;
    pub const RELEASE_V1_28: u64 = 32;
    pub const RELEASE_V1_29: u64 = 33;
    pub const RELEASE_V1_30: u64 = 34;
    pub const RELEASE_V1_31: u64 = 35;
    pub const RELEASE_V1_32: u64 = 36;
    pub const RELEASE_V1_33: u64 = 37;
    pub const RELEASE_V1_34: u64 = 38;
    pub const RELEASE_V1_35: u64 = 39;
    pub const RELEASE_V1_36: u64 = 40;
    pub const RELEASE_V1_37: u64 = 41;
    pub const RELEASE_V1_38: u64 = 42;
    pub const RELEASE_V1_39: u64 = 43;
    pub const RELEASE_V1_40: u64 = 44;
    pub const RELEASE_V1_41: u64 = 45;
    pub const RELEASE_V1_42: u64 = 46;
    pub const RELEASE_V1_43: u64 = 47;
    pub const RELEASE_V1_44: u64 = 48;
    pub const RELEASE_V1_45: u64 = 49;
}
