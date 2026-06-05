// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_storage_service_types::{responses::CompleteDataRange, Epoch};
use aptos_types::{ledger_info::LedgerInfoWithSignatures, transaction::Version};
use itertools::Itertools;
use std::{fmt, fmt::Display};

/// Aptos 网络中当前可用数据的聚合快照。
///
/// 该结构由 data client 根据多个 peer 的 `StorageServerSummary` 合成。它只表示“至少有 peer
/// 宣告可提供这些范围”，不代表数据已经在本地验证，也不保证下一次请求时 peer 仍然连接。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GlobalDataSummary {
    pub advertised_data: AdvertisedData,
    pub optimal_chunk_sizes: OptimalChunkSizes,
}

impl GlobalDataSummary {
    /// 返回空的全局 data summary。
    ///
    /// 启动早期、尚未完成 peer poll，或测试需要空网络视图时使用。空 summary 会让上层避免创建
    /// 依赖网络数据范围的 stream。
    pub fn empty() -> Self {
        GlobalDataSummary {
            advertised_data: AdvertisedData::empty(),
            optimal_chunk_sizes: OptimalChunkSizes::empty(),
        }
    }

    /// 判断当前 summary 是否完全为空。
    pub fn is_empty(&self) -> bool {
        self == &Self::empty()
    }
}

impl Display for GlobalDataSummary {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{}, {:?}",
            self.advertised_data, self.optimal_chunk_sizes
        )
    }
}

/// 客户端请求不同数据类型时建议使用的 chunk size。
///
/// 这些值来自 peer 广告的上限聚合，并不保证每个 peer 都接受该大小；它只是让请求更可能在多数
/// 可服务 peer 上成功，同时受本地配置上限约束。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OptimalChunkSizes {
    pub epoch_chunk_size: u64,
    pub state_chunk_size: u64,
    pub transaction_chunk_size: u64,
    pub transaction_output_chunk_size: u64,
}

impl OptimalChunkSizes {
    pub fn empty() -> Self {
        OptimalChunkSizes {
            epoch_chunk_size: 0,
            state_chunk_size: 0,
            transaction_chunk_size: 0,
            transaction_output_chunk_size: 0,
        }
    }
}

/// 当前网络中所有 peer 广告数据范围的聚合。
///
/// 每个字段都是多个 peer 广告的并集式集合。范围可能重叠，也可能存在空洞；调用方需要使用
/// `contains_range()` 或具体 getter 判断目标数据是否连续覆盖。
#[derive(Clone, Eq, PartialEq)]
pub struct AdvertisedData {
    /// 已广告的 epoch ending ledger info 范围。
    ///
    /// 例如范围 `(X, Y)` 表示 `X..=Y` 的 epoch ending ledger infos 可由至少一个 peer 提供。
    pub epoch_ending_ledger_infos: Vec<CompleteDataRange<Epoch>>,

    /// 已广告的 state snapshot 范围。
    ///
    /// 例如范围 `(X, Y)` 表示这些版本的完整 state value 集合可被请求，用于 fast sync snapshot。
    pub states: Vec<CompleteDataRange<Version>>,

    /// peer 当前广告的最高 synced ledger infos。
    ///
    /// 这些 ledger infos 用于估算网络可同步高度；调用方仍需按信任链验证签名和 epoch。
    pub synced_ledger_infos: Vec<LedgerInfoWithSignatures>,

    /// 已广告的 transaction 版本范围。
    ///
    /// 例如 `(X, Y)` 表示 `X..=Y` 的 transactions 可被请求。
    pub transactions: Vec<CompleteDataRange<Version>>,

    /// 已广告的 transaction output 版本范围。
    ///
    /// 例如 `(X, Y)` 表示 `X..=Y` 的 transaction outputs 可被请求。
    pub transaction_outputs: Vec<CompleteDataRange<Version>>,
}

impl fmt::Debug for AdvertisedData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let synced_ledger_infos = self
            .synced_ledger_infos
            .iter()
            .map(|LedgerInfoWithSignatures::V0(ledger)| {
                let version = ledger.commit_info().version();
                let epoch = ledger.commit_info().epoch();
                let ends_epoch = ledger.commit_info().next_epoch_state().is_some();
                format!(
                    "(Version: {:?}, Epoch: {:?}, Ends epoch: {:?})",
                    version, epoch, ends_epoch
                )
            })
            .join(", ");
        write!(
            f,
            "epoch_ending_ledger_infos: {:?}, states: {:?}, synced_ledger_infos: [{}], transactions: {:?}, transaction_outputs: {:?}",
            &self.epoch_ending_ledger_infos, &self.states, synced_ledger_infos, &self.transactions, &self.transaction_outputs
        )
    }
}

/// 以最高/最低边界的形式展示聚合广告数据，便于日志阅读。
impl Display for AdvertisedData {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // 计算网络中广告的最高 epoch ending 和最高 synced ledger info。
        let highest_epoch_ending_ledger_info = self.highest_epoch_ending_ledger_info();
        let highest_synced_ledger_info = self.highest_synced_ledger_info();
        let highest_synced_version = highest_synced_ledger_info
            .as_ref()
            .map(|li| li.ledger_info().version());
        let highest_synced_epoch = highest_synced_ledger_info.map(|li| li.ledger_info().epoch());

        // 计算每类数据广告的最低版本，用于观察是否仍有历史数据覆盖。
        let lowest_transaction_version = self.lowest_transaction_version();
        let lowest_output_version = self.lowest_transaction_output_version();
        let lowest_states_version = self.lowest_state_version();

        write!(
            f,
            "AdvertisedData {{ Highest epoch ending ledger info, epoch: {:?}. Highest synced ledger info, epoch: {:?}, version: {:?}. \
            Lowest transaction version: {:?}, Lowest transaction output version: {:?}, Lowest states version: {:?} }}",
            highest_epoch_ending_ledger_info, highest_synced_epoch, highest_synced_version,
            lowest_transaction_version, lowest_output_version, lowest_states_version
        )
    }
}

impl AdvertisedData {
    pub fn empty() -> Self {
        AdvertisedData {
            epoch_ending_ledger_infos: vec![],
            states: vec![],
            synced_ledger_infos: vec![],
            transactions: vec![],
            transaction_outputs: vec![],
        }
    }

    /// 判断给定范围 `[lowest, highest]` 的所有数据项是否都被广告范围覆盖。
    ///
    /// 该函数逐项检查，允许多个 `CompleteDataRange` 拼接覆盖目标区间。它不要求单个 peer
    /// 覆盖整个范围；调用方在真正发请求前还要选择能服务具体请求的 peer。
    pub fn contains_range(
        lowest: u64,
        highest: u64,
        advertised_ranges: &[CompleteDataRange<u64>],
    ) -> bool {
        for item in lowest..=highest {
            let mut item_exists = false;

            for advertised_range in advertised_ranges {
                if advertised_range.contains(item) {
                    item_exists = true;
                    break;
                }
            }

            if !item_exists {
                return false;
            }
        }
        true
    }

    /// 返回网络中广告的最高 epoch ending ledger info epoch。
    pub fn highest_epoch_ending_ledger_info(&self) -> Option<Epoch> {
        self.epoch_ending_ledger_infos
            .iter()
            .map(|epoch_range| epoch_range.highest())
            .max()
    }

    /// 返回网络中广告的最高 synced ledger info。
    ///
    /// 如果多个 peer 广告不同 ledger info，按 ledger version 取最大项并 clone 返回。
    pub fn highest_synced_ledger_info(&self) -> Option<LedgerInfoWithSignatures> {
        let highest_synced_position = self
            .synced_ledger_infos
            .iter()
            .map(|ledger_info_with_sigs| ledger_info_with_sigs.ledger_info().version())
            .position_max();

        if let Some(highest_synced_position) = highest_synced_position {
            self.synced_ledger_infos
                .get(highest_synced_position)
                .cloned()
        } else {
            None
        }
    }

    /// 返回已广告 state snapshot 范围中的最低版本。
    pub fn lowest_state_version(&self) -> Option<Version> {
        get_lowest_version_from_range_set(&self.states)
    }

    /// 返回已广告 transaction output 范围中的最低版本。
    pub fn lowest_transaction_output_version(&self) -> Option<Version> {
        get_lowest_version_from_range_set(&self.transaction_outputs)
    }

    /// 返回已广告 transaction 范围中的最低版本。
    pub fn lowest_transaction_version(&self) -> Option<Version> {
        get_lowest_version_from_range_set(&self.transactions)
    }
}

/// 从一组数据范围中返回最低版本。
///
/// 空范围集合返回 `None`；非空时只读取每个 `CompleteDataRange` 的 lower bound。
fn get_lowest_version_from_range_set(
    data_ranges: &[CompleteDataRange<Version>],
) -> Option<Version> {
    data_ranges
        .iter()
        .map(|data_range| data_range.lowest())
        .min()
}
