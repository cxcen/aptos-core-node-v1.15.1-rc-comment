// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::client::CompressionClient;
use aptos_metrics_core::{
    exponential_buckets, register_histogram_vec, register_int_counter_vec, HistogramVec,
    IntCounterVec,
};
use once_cell::sync::Lazy;
use std::time::Instant;

/// compression/decompression metrics 使用的 label 常量。
pub const COMPRESS: &str = "compress";
pub const DECOMPRESS: &str = "decompress";
pub const COMPRESSED_BYTES: &str = "compressed_bytes";
pub const RAW_BYTES: &str = "raw_bytes";

/// 用于跟踪压缩比的累计字节 counter。
pub static BYTE_COUNTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_compression_byte_count",
        "Counters for tracking the data compression ratio",
        &["operation", "data_type", "client"]
    )
    .unwrap()
});

/// 用于跟踪 compression/decompression 错误数量的 counter。
pub static ERROR_COUNTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_compression_error_count",
        "Counters for tracking the data compression errors",
        &["operation", "client"]
    )
    .unwrap()
});

/// compression/decompression 单次操作耗时。
pub static OPERATION_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_compression_operation_latency",
        "Time it takes to perform a compression/decompression operation",
        &["operation", "client"],
        exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 30).unwrap(),
    )
    .unwrap()
});

/// 按给定 data type 增加 compression byte counter。
fn increment_compression_byte_count(
    operation: &str,
    data_type: &str,
    client: &CompressionClient,
    byte_count: u64,
) {
    BYTE_COUNTS
        .with_label_values(&[operation, data_type, client.get_label()])
        .inc_by(byte_count)
}

/// 增加 compression error counter。
pub fn increment_compression_error(client: &CompressionClient) {
    increment_error_count(COMPRESS, client)
}

/// 增加 decompression error counter。
pub fn increment_decompression_error(client: &CompressionClient) {
    increment_error_count(DECOMPRESS, client)
}

/// 按 operation 增加 error counter。
fn increment_error_count(operation: &str, client: &CompressionClient) {
    ERROR_COUNTS
        .with_label_values(&[operation, client.get_label()])
        .inc()
}

/// 记录 compression 操作耗时。
pub fn observe_compression_operation_time(client: &CompressionClient, start_time: Instant) {
    observe_operation_time(COMPRESS, client, start_time)
}

/// 记录 decompression 操作耗时。
pub fn observe_decompression_operation_time(client: &CompressionClient, start_time: Instant) {
    observe_operation_time(DECOMPRESS, client, start_time)
}

/// 按 operation 记录操作耗时。
fn observe_operation_time(operation: &str, client: &CompressionClient, start_time: Instant) {
    OPERATION_LATENCY
        .with_label_values(&[operation, client.get_label()])
        .observe(start_time.elapsed().as_secs_f64());
}

/// 根据原始数据和压缩数据更新 compression metrics。
pub fn update_compression_metrics(
    client: &CompressionClient,
    raw_data: &[u8],
    compressed_data: &[u8],
) {
    update_operation_metrics(COMPRESS, client, raw_data, compressed_data);
}

/// 根据压缩数据和解压后数据更新 decompression metrics。
pub fn update_decompression_metrics(
    client: &CompressionClient,
    compressed_data: &[u8],
    raw_data: &[u8],
) {
    update_operation_metrics(DECOMPRESS, client, raw_data, compressed_data);
}

/// 根据给定数据更新 operation metrics，例如 raw 和 compressed data size。
fn update_operation_metrics(
    operation: &str,
    client: &CompressionClient,
    raw_data: &[u8],
    compressed_data: &[u8],
) {
    increment_compression_byte_count(operation, RAW_BYTES, client, raw_data.len() as u64);
    increment_compression_byte_count(
        operation,
        COMPRESSED_BYTES,
        client,
        compressed_data.len() as u64,
    );
}
