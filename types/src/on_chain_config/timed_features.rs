// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 按 block timestamp 生效的 feature gate。
//!
//! timed feature 用于在 testnet/mainnet 的具体时间点切换 VM 或 native 行为。
//! replay 默认不启用这些 flag，除非在 `TimedFeatureOverride::Replay` 中显式覆盖；
//! 因此新增会影响 bytecode verifier、gas 或 native 结果的 flag 时，必须同时考虑
//! 历史重放和测试网络过渡。

use crate::chain_id::{ChainId, NamedChain};
use chrono::{DateTime, TimeZone, Utc};
use chrono_tz::America::Los_Angeles;
use serde::Serialize;
use strum::{EnumCount, IntoEnumIterator};
use strum_macros::{EnumCount as EnumCountMacro, EnumIter};

/// 按时间启用的 feature flag。
///
/// 注意：如果新增的是 bytecode verifier 等限制性规则，并需要通过 replay 检查
/// testnet/mainnet 是否受影响，必须定义 replay override。默认情况下 replay
/// 不启用 timed feature。
#[derive(Debug, EnumCountMacro, EnumIter, Clone, Copy, Eq, PartialEq)]
pub enum TimedFeatureFlag {
    // 历史上一直启用。
    _LimitTypeTagSize,
    // 已在 mainnet 启用，不能关闭。
    _ModuleComplexityCheck,
    EntryCompatibility,
    ChargeBytesForPrints,

    // 修复 table native 未统计其创建 global value 内存占用的问题。
    FixMemoryUsageTracking,
    // 曾用于关闭 captured option type 检查；现在该功能永久启用。
    _DisabledCaptureOption,

    /// 修复 table native 重复统计 global value 内存占用的问题。
    FixTableNativesMemoryDoubleCounting,

    /// 打包 closure 时检查 captured value 深度，防止过深 closure 链导致栈溢出。
    ClosureDepthCheck,

    /// 修复 crypto algebra native 的返回结果处理。
    FixCryptoAlgebraNativesResultHandling,

    /// gas 检查使用完整交易大小（包含 authenticator），而不是仅使用 raw transaction 大小。
    UseFullTransactionSizeForGasCheck,

    /// 在生产 verifier 配置中对 struct、variant、field、function 和 script basic block 启用严格上限。
    EnableStrictBoundsInProdConfig,

    /// 修订之前生产配置已建立的部分上限。
    RevisedBoundsInProdConfig,

    /// 启用后，`bcs::constant_serialized_size` 使用本地 cache 去重相同 struct
    /// 节点遍历；cache 命中按 1 个节点计数，不再展开完整子树。
    ConstantSerializedSizeLocalCache,
}

/// 由 block timestamp 门控的 feature 集合表示。
#[derive(Debug, Clone)]
enum TimedFeaturesImpl {
    OnNamedChain {
        named_chain: NamedChain,
        // Unix epoch 时间戳，单位为微秒。
        timestamp_micros: u64,
    },
    EnableAll,
}

#[derive(Debug, Clone, Serialize)]
pub enum TimedFeatureOverride {
    Replay,
    Testing,
}

impl TimedFeatureOverride {
    #[allow(unused)]
    const fn get_override(&self, flag: TimedFeatureFlag) -> Option<bool> {
        use TimedFeatureFlag::*;
        use TimedFeatureOverride::*;

        match (self, flag) {
            // replay 覆盖项放在这里。
            (Replay, _LimitTypeTagSize) => Some(true),
            (Replay, _ModuleComplexityCheck) => Some(true),
            // testing 覆盖项放在这里。
            (Testing, EntryCompatibility) => Some(true),
            // 对所有 flag 穷尽匹配，强制新增 flag 时做出 override 决策。
            (
                _,
                _LimitTypeTagSize
                | _ModuleComplexityCheck
                | EntryCompatibility
                | ChargeBytesForPrints
                | FixMemoryUsageTracking
                | _DisabledCaptureOption
                | FixTableNativesMemoryDoubleCounting
                | ClosureDepthCheck
                | FixCryptoAlgebraNativesResultHandling
                | UseFullTransactionSizeForGasCheck
                | EnableStrictBoundsInProdConfig
                | RevisedBoundsInProdConfig
                | ConstantSerializedSizeLocalCache,
            ) => None,
        }
    }
}

const BEGINNING_OF_TIME: DateTime<Utc> = DateTime::UNIX_EPOCH;

impl TimedFeatureFlag {
    /// 返回某条具名链上该 feature 的激活时间。
    pub fn activation_time_on(&self, chain_id: &NamedChain) -> DateTime<Utc> {
        use NamedChain::*;
        use TimedFeatureFlag::*;

        match (self, chain_id) {
            // 注意：由于历史 bug，这些 flag 从创世起即视为启用。
            (_LimitTypeTagSize, TESTNET) => BEGINNING_OF_TIME,
            (_LimitTypeTagSize, MAINNET) => BEGINNING_OF_TIME,

            (_ModuleComplexityCheck, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2024, 6, 25, 16, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (_ModuleComplexityCheck, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2024, 7, 3, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            (EntryCompatibility, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2024, 11, 6, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (EntryCompatibility, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2024, 11, 12, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            // 测试链上设为 UNIX epoch 后 1 小时，用于同时覆盖旧/新行为。
            (FixMemoryUsageTracking, TESTING) => Utc.with_ymd_and_hms(1970, 1, 1, 1, 0, 0).unwrap(),
            (FixMemoryUsageTracking, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2025, 3, 7, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (FixMemoryUsageTracking, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2025, 3, 11, 17, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            (ChargeBytesForPrints, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2025, 3, 7, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (ChargeBytesForPrints, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2025, 3, 11, 17, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (_DisabledCaptureOption, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2025, 9, 15, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            // 测试链上设为 UNIX epoch 后 1 小时，用于覆盖旧/新行为。
            (_DisabledCaptureOption, TESTING) => Utc.with_ymd_and_hms(1970, 1, 1, 1, 0, 0).unwrap(),
            // mainnet 上始终启用该 feature。
            (_DisabledCaptureOption, MAINNET) => BEGINNING_OF_TIME,

            (FixTableNativesMemoryDoubleCounting, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2025, 10, 16, 17, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (FixTableNativesMemoryDoubleCounting, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2025, 10, 21, 10, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            // 安全修复：打包 closure 时检查 captured value 深度。
            (ClosureDepthCheck, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 2, 22, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (ClosureDepthCheck, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 9, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            // 测试链上设为 UNIX epoch 后 1 小时，用于覆盖旧/新行为。
            (FixCryptoAlgebraNativesResultHandling, TESTING) => {
                Utc.with_ymd_and_hms(1970, 1, 1, 1, 0, 0).unwrap()
            },
            (FixCryptoAlgebraNativesResultHandling, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 2, 22, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (FixCryptoAlgebraNativesResultHandling, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 9, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            // forge 也需要走带门控的过渡流程。
            (UseFullTransactionSizeForGasCheck, TESTING) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 16, 10, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (UseFullTransactionSizeForGasCheck, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 2, 22, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (UseFullTransactionSizeForGasCheck, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 9, 12, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            (EnableStrictBoundsInProdConfig, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 25, 10, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (EnableStrictBoundsInProdConfig, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2026, 2, 27, 10, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            (RevisedBoundsInProdConfig, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2026, 3, 3, 21, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (RevisedBoundsInProdConfig, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2026, 3, 5, 10, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            (ConstantSerializedSizeLocalCache, TESTNET) => Los_Angeles
                .with_ymd_and_hms(2026, 3, 11, 21, 0, 0)
                .unwrap()
                .with_timezone(&Utc),
            (ConstantSerializedSizeLocalCache, MAINNET) => Los_Angeles
                .with_ymd_and_hms(2026, 3, 13, 10, 0, 0)
                .unwrap()
                .with_timezone(&Utc),

            // testnet/mainnet 之外的具名链，如果未显式列出时间，则从创世起视为启用。
            (_, TESTING | DEVNET | PREMAINNET) => BEGINNING_OF_TIME,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TimedFeaturesBuilder {
    inner: TimedFeaturesImpl,
    override_: Option<TimedFeatureOverride>,
}

impl TimedFeaturesBuilder {
    /// `timestamp_micros` 是 Unix epoch 时间戳，单位为微秒。
    pub fn new(chain_id: ChainId, timestamp_micros: u64) -> Self {
        let inner = match NamedChain::from_chain_id(&chain_id) {
            Ok(named_chain) => TimedFeaturesImpl::OnNamedChain {
                named_chain,
                timestamp_micros,
            },
            Err(_) => TimedFeaturesImpl::EnableAll, // 未知链默认启用全部 timed feature。
        };
        Self {
            inner,
            override_: None,
        }
    }

    pub fn enable_all() -> Self {
        Self {
            inner: TimedFeaturesImpl::EnableAll,
            override_: None,
        }
    }

    pub fn with_override_profile(self, profile: TimedFeatureOverride) -> Self {
        Self {
            inner: self.inner,
            override_: Some(profile),
        }
    }

    /// Determine whether the given feature should be enabled or not.
    fn is_enabled(&self, flag: TimedFeatureFlag) -> bool {
        use TimedFeaturesImpl::*;

        if let Some(override_) = &self.override_ {
            if let Some(enabled) = override_.get_override(flag) {
                return enabled;
            }
        }

        match &self.inner {
            OnNamedChain {
                named_chain,
                timestamp_micros,
            } => {
                *timestamp_micros >= flag.activation_time_on(named_chain).timestamp_micros() as u64
            },
            EnableAll => true,
        }
    }

    pub fn build(self) -> TimedFeatures {
        let mut enabled = [false; TimedFeatureFlag::COUNT];
        for flag in TimedFeatureFlag::iter() {
            enabled[flag as usize] = self.is_enabled(flag)
        }

        TimedFeatures(enabled)
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct TimedFeatures([bool; TimedFeatureFlag::COUNT]);

impl TimedFeatures {
    pub fn is_enabled(&self, flag: TimedFeatureFlag) -> bool {
        self.0[flag as usize]
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use claims::assert_ok;

    #[test]
    fn timed_features_override_is_serializable() {
        let replay = assert_ok!(bcs::to_bytes(&TimedFeatureOverride::Replay));
        let testing = assert_ok!(bcs::to_bytes(&TimedFeatureOverride::Testing));
        assert_ne!(replay, testing);
    }

    #[test]
    fn test_micros_conversion() {
        use NamedChain::*;

        assert_eq!(
            Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0)
                .unwrap()
                .timestamp_micros(),
            1_704_067_200_000_000
        );

        assert_eq!(
            Utc.with_ymd_and_hms(2024, 11, 15, 0, 0, 0)
                .unwrap()
                .timestamp_micros(),
            1_731_628_800_000_000
        );

        assert_eq!(
            TimedFeatureFlag::_ModuleComplexityCheck
                .activation_time_on(&TESTNET)
                .timestamp_micros(),
            1_719_356_400_000_000
        );
        assert_eq!(
            TimedFeatureFlag::_ModuleComplexityCheck
                .activation_time_on(&MAINNET)
                .timestamp_micros(),
            1_720_033_200_000_000
        );

        assert_eq!(
            TimedFeatureFlag::EntryCompatibility
                .activation_time_on(&TESTNET)
                .timestamp_micros(),
            1_730_923_200_000_000
        );
        assert_eq!(
            TimedFeatureFlag::EntryCompatibility
                .activation_time_on(&MAINNET)
                .timestamp_micros(),
            1_731_441_600_000_000
        );
    }

    #[test]
    fn test_timed_features_activation() {
        use TimedFeatureFlag::*;
        let jan_1_2024_micros = Utc
            .with_ymd_and_hms(2024, 1, 1, 0, 0, 0)
            .unwrap()
            .timestamp_micros() as u64;
        let nov_15_2024_micros = Utc
            .with_ymd_and_hms(2024, 11, 15, 0, 0, 0)
            .unwrap()
            .timestamp_micros() as u64;

        // Check testnet on Jan 1, 2024.
        let testnet_jan_1_2024 = TimedFeaturesBuilder::new(ChainId::testnet(), jan_1_2024_micros);
        assert!(
            testnet_jan_1_2024.is_enabled(_LimitTypeTagSize),
            "LimitTypeTagSize should always be enabled"
        );
        assert!(
            !testnet_jan_1_2024.is_enabled(_ModuleComplexityCheck),
            "ModuleComplexityCheck should be disabled on Jan 1, 2024 on testnet"
        );
        assert!(
            !testnet_jan_1_2024.is_enabled(EntryCompatibility),
            "EntryCompatibility should be disabled on Jan 1, 2024 on testnet"
        );
        // Check testnet on Nov 15, 2024.
        let testnet_nov_15_2024 = TimedFeaturesBuilder::new(ChainId::testnet(), nov_15_2024_micros);
        assert!(
            testnet_nov_15_2024.is_enabled(_LimitTypeTagSize),
            "LimitTypeTagSize should always be enabled"
        );
        assert!(
            testnet_nov_15_2024.is_enabled(_ModuleComplexityCheck),
            "ModuleComplexityCheck should be enabled on Nov 15, 2024 on testnet"
        );
        assert!(
            testnet_nov_15_2024.is_enabled(EntryCompatibility),
            "EntryCompatibility should be enabled on Nov 15, 2024 on testnet"
        );
        // Check mainnet on Jan 1, 2024.
        let mainnet_jan_1_2024 = TimedFeaturesBuilder::new(ChainId::mainnet(), jan_1_2024_micros);
        assert!(
            mainnet_jan_1_2024.is_enabled(_LimitTypeTagSize),
            "LimitTypeTagSize should always be enabled"
        );
        assert!(
            !mainnet_jan_1_2024.is_enabled(_ModuleComplexityCheck),
            "ModuleComplexityCheck should be disabled on Jan 1, 2024 on mainnet"
        );
        assert!(
            !mainnet_jan_1_2024.is_enabled(EntryCompatibility),
            "EntryCompatibility should be disabled on Jan 1, 2024 on mainnet"
        );
        // Check mainnet on Nov 15, 2024.
        let mainnet_nov_15_2024 = TimedFeaturesBuilder::new(ChainId::mainnet(), nov_15_2024_micros);
        assert!(
            mainnet_nov_15_2024.is_enabled(_LimitTypeTagSize),
            "LimitTypeTagSize should always be enabled"
        );
        assert!(
            mainnet_nov_15_2024.is_enabled(_ModuleComplexityCheck),
            "ModuleComplexityCheck should be enabled on Nov 15, 2024 on mainnet"
        );
        assert!(
            mainnet_nov_15_2024.is_enabled(EntryCompatibility),
            "EntryCompatibility should be enabled on Nov 15, 2024 on mainnet"
        );
    }
}
