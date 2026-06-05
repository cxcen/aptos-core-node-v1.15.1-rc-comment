// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::schema::*;
use aptos_config::config::{IndexType, RocksdbConfig};
use aptos_schemadb::{
    BlockBasedIndexType, BlockBasedOptions, Cache, ColumnFamilyDescriptor, ColumnFamilyName,
    DBCompressionType, Options, SliceTransform, DEFAULT_COLUMN_FAMILY_NAME,
};
use aptos_types::transaction::Version;

const VERSION_SIZE: usize = std::mem::size_of::<Version>();

pub(super) fn event_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        EVENT_ACCUMULATOR_CF_NAME,
        EVENT_BY_KEY_CF_NAME,
        EVENT_BY_VERSION_CF_NAME,
        EVENT_CF_NAME,
    ]
}

pub(super) fn persisted_auxiliary_info_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        PERSISTED_AUXILIARY_INFO_CF_NAME,
    ]
}

pub(super) fn transaction_accumulator_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        TRANSACTION_ACCUMULATOR_CF_NAME,
        TRANSACTION_ACCUMULATOR_HASH_CF_NAME,
    ]
}

pub(super) fn transaction_auxiliary_data_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        TRANSACTION_AUXILIARY_DATA_CF_NAME,
    ]
}

pub(super) fn transaction_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        TRANSACTION_CF_NAME,
        ORDERED_TRANSACTION_BY_ACCOUNT_CF_NAME,
        TRANSACTION_SUMMARIES_BY_ACCOUNT_CF_NAME,
        TRANSACTION_BY_HASH_CF_NAME,
    ]
}

pub(super) fn transaction_info_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        TRANSACTION_INFO_CF_NAME,
    ]
}

pub(super) fn write_set_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        WRITE_SET_CF_NAME,
    ]
}

pub(super) fn ledger_metadata_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        BLOCK_BY_VERSION_CF_NAME,
        BLOCK_INFO_CF_NAME,
        DB_METADATA_CF_NAME,
        EPOCH_BY_VERSION_CF_NAME,
        LEDGER_INFO_CF_NAME,
        VERSION_DATA_CF_NAME,
    ]
}

pub(super) fn state_merkle_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        JELLYFISH_MERKLE_NODE_CF_NAME,
        STALE_NODE_INDEX_CF_NAME,
        STALE_NODE_INDEX_CROSS_EPOCH_CF_NAME,
    ]
}

pub(super) fn skip_reporting_cf(cf_name: &str) -> bool {
    cf_name == DEFAULT_COLUMN_FAMILY_NAME || cf_name == DB_METADATA_CF_NAME
}

pub(super) fn state_kv_db_new_key_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        STALE_STATE_VALUE_INDEX_BY_KEY_HASH_CF_NAME,
        STATE_VALUE_BY_KEY_HASH_CF_NAME,
        STATE_VALUE_INDEX_CF_NAME, // 在删除所有写入调用点之前仍需保留此 CF。
    ]
}

pub(super) fn hot_state_kv_db_column_families() -> Vec<ColumnFamilyName> {
    vec![
        /* 空 CF */ DEFAULT_COLUMN_FAMILY_NAME,
        DB_METADATA_CF_NAME,
        HOT_STATE_VALUE_BY_KEY_HASH_CF_NAME,
        STALE_STATE_VALUE_INDEX_BY_KEY_HASH_CF_NAME,
    ]
}

fn gen_cfds<F>(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
    cfs: Vec<ColumnFamilyName>,
    cf_opts_post_processor: F,
) -> Vec<ColumnFamilyDescriptor>
where
    F: Fn(ColumnFamilyName, &mut Options),
{
    let mut cfds = Vec::with_capacity(cfs.len());
    for cf_name in cfs {
        let table_options = gen_table_options(rocksdb_config, block_cache, cf_name);

        let mut cf_opts = Options::default();
        cf_opts.set_compression_type(DBCompressionType::Lz4);
        cf_opts.set_block_based_table_factory(&table_options);
        cf_opts.add_compact_on_deletion_collector_factory(0, 0, 0.4);
        cf_opts_post_processor(cf_name, &mut cf_opts);
        cfds.push(ColumnFamilyDescriptor::new((*cf_name).to_string(), cf_opts));
    }
    cfds
}

fn gen_table_options(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
    cf_name: ColumnFamilyName,
) -> BlockBasedOptions {
    let mut table_options = BlockBasedOptions::default();

    table_options.set_block_size(rocksdb_config.block_size as usize);

    table_options.set_index_type(convert_index_type(rocksdb_config.index_type));
    table_options.set_partition_filters(rocksdb_config.partition_filters);
    table_options.set_cache_index_and_filter_blocks(rocksdb_config.cache_index_and_filter_blocks);
    table_options.set_pin_l0_filter_and_index_blocks_in_cache(
        rocksdb_config.pin_l0_filter_and_index_blocks_in_cache,
    );

    if let Some(cache) = block_cache {
        table_options.set_block_cache(cache);
    }

    if let Some(bits) = rocksdb_config.bloom_filter_bits {
        match rocksdb_config.bloom_before_level {
            Some(level) => table_options.set_hybrid_ribbon_filter(bits, level),
            None => table_options.set_bloom_filter(bits, /* block_based = */ false),
        }
    }

    if cf_name == STATE_VALUE_BY_KEY_HASH_CF_NAME || cf_name == HOT_STATE_VALUE_BY_KEY_HASH_CF_NAME
    {
        // 这些表通常不做点查，关闭 whole-key filtering 可减少不必要的过滤器成本。
        table_options.set_whole_key_filtering(false);
    }

    table_options
}

fn convert_index_type(index_type: IndexType) -> BlockBasedIndexType {
    match index_type {
        IndexType::BinarySearch => BlockBasedIndexType::BinarySearch,
        IndexType::HashSearch => BlockBasedIndexType::HashSearch,
        IndexType::TwoLevelIndexSearch => BlockBasedIndexType::TwoLevelIndexSearch,
    }
}

/// 对 append-only、顺序 key 的 CF 禁用写入停顿，这类 CF 主要是按 version 编码的 ledger 子库。
///
/// 这些 CF 的 compaction 基本只是 trivial move（文件重命名，无实际 I/O），但它们与 state DB 共用
/// 后台 compaction 线程池。当线程池被 state DB compaction 占满时，ledger CF 若仍受停顿阈值限制，
/// 会阻塞提交路径。
///
/// 这里关闭两个停顿来源：
/// - pending compaction bytes 设为 0（无限制），因为 trivial move 的估算值不代表真实负载；
/// - L0 文件数阈值设得很高，顺序 key 产生的非重叠 L0 文件不会明显伤害读性能，线程池空闲后
///   auto-compaction 会继续追赶。
fn with_no_compaction_stalling(cf_opts: &mut Options) {
    cf_opts.set_soft_pending_compaction_bytes_limit(0);
    cf_opts.set_hard_pending_compaction_bytes_limit(0);
    cf_opts.set_level_zero_slowdown_writes_trigger(1000);
    cf_opts.set_level_zero_stop_writes_trigger(2000);
}

fn with_state_key_extractor_processor(cf_name: ColumnFamilyName, cf_opts: &mut Options) {
    if cf_name == STATE_VALUE_BY_KEY_HASH_CF_NAME || cf_name == HOT_STATE_VALUE_BY_KEY_HASH_CF_NAME
    {
        let prefix_extractor =
            SliceTransform::create("state_key_extractor", state_key_extractor, None);
        cf_opts.set_prefix_extractor(prefix_extractor);
    }
}

fn state_key_extractor(state_value_raw_key: &[u8]) -> &[u8] {
    &state_value_raw_key[..(state_value_raw_key.len() - VERSION_SIZE)]
}

pub(super) fn gen_event_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = event_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |cf_name, cf_opts| {
        if cf_name == EVENT_CF_NAME || cf_name == EVENT_ACCUMULATOR_CF_NAME {
            with_no_compaction_stalling(cf_opts);
        }
    })
}

pub(super) fn gen_persisted_auxiliary_info_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = persisted_auxiliary_info_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |cf_name, cf_opts| {
        if cf_name == PERSISTED_AUXILIARY_INFO_CF_NAME {
            with_no_compaction_stalling(cf_opts);
        }
    })
}

pub(super) fn gen_transaction_accumulator_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = transaction_accumulator_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |cf_name, cf_opts| {
        if cf_name == TRANSACTION_ACCUMULATOR_CF_NAME
            || cf_name == TRANSACTION_ACCUMULATOR_HASH_CF_NAME
        {
            with_no_compaction_stalling(cf_opts);
        }
    })
}

pub(super) fn gen_transaction_auxiliary_data_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = transaction_auxiliary_data_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |cf_name, cf_opts| {
        if cf_name == TRANSACTION_AUXILIARY_DATA_CF_NAME {
            with_no_compaction_stalling(cf_opts);
        }
    })
}
pub(super) fn gen_transaction_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = transaction_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |cf_name, cf_opts| {
        if cf_name == TRANSACTION_CF_NAME {
            with_no_compaction_stalling(cf_opts);
        }
    })
}

pub(super) fn gen_transaction_info_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = transaction_info_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |cf_name, cf_opts| {
        if cf_name == TRANSACTION_INFO_CF_NAME {
            with_no_compaction_stalling(cf_opts);
        }
    })
}

pub(super) fn gen_write_set_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = write_set_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |cf_name, cf_opts| {
        if cf_name == WRITE_SET_CF_NAME {
            with_no_compaction_stalling(cf_opts);
        }
    })
}

pub(super) fn gen_ledger_metadata_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = ledger_metadata_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |_, _| {})
}

pub(super) fn gen_state_merkle_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = state_merkle_db_column_families();
    gen_cfds(rocksdb_config, block_cache, cfs, |_, _| {})
}

pub(super) fn gen_state_kv_shard_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = state_kv_db_new_key_column_families();
    gen_cfds(
        rocksdb_config,
        block_cache,
        cfs,
        with_state_key_extractor_processor,
    )
}

pub(super) fn gen_hot_state_kv_shard_cfds(
    rocksdb_config: &RocksdbConfig,
    block_cache: Option<&Cache>,
) -> Vec<ColumnFamilyDescriptor> {
    let cfs = hot_state_kv_db_column_families();
    gen_cfds(
        rocksdb_config,
        block_cache,
        cfs,
        with_state_key_extractor_processor,
    )
}
