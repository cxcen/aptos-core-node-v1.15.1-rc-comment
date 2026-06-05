// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    client::CompressionClient,
    Error::{CompressionError, DecompressionError},
};
use lz4::block::CompressionMode;
use std::time::Instant;
use thiserror::Error;

/// 提供数据压缩的简单库接口。
///
/// 该 crate 适合压缩网络传输的大块数据，例如 state sync 和 consensus 使用的数据块。内部使用
/// LZ4 fast mode。更多信息见 <https://github.com/10xGenomics/lz4-rs>。
///
/// 注意：这里的压缩、解压和 metrics 都是传输/性能辅助层；调用方仍需负责上层协议的内容校验、
/// 版本兼容和正确性判断。
///
/// 该 crate 还暴露基础压缩指标，用于跟踪累计压缩比和运行时压缩/解压耗时。
pub mod client;
mod metrics;
#[cfg(test)]
mod tests;

/// FAST compression mode 使用的 acceleration 参数。
///
/// 该值来自经验选择，用于在压缩率和 CPU 开销之间取平衡。
const ACCELERATION_PARAMETER: i32 = 1;

/// 表示压缩后数据的类型别名。
pub type CompressedData = Vec<u8>;

/// 表示压缩或解压失败的错误类型。
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Error {
    #[error("Encountered a compression error! Error: {0}")]
    CompressionError(String),
    #[error("Encountered a decompression error! Error: {0}")]
    DecompressionError(String),
}

/// 压缩原始数据。
///
/// `max_bytes` 同时限制输入和输出大小。不可压缩数据可能比原始数据更大；这种情况下会返回
/// [`Error::CompressionError`]，而不是产生超过上限的 payload。
pub fn compress(
    raw_data: Vec<u8>,
    client: CompressionClient,
    max_bytes: usize,
) -> Result<CompressedData, Error> {
    // 启动压缩耗时统计。
    let start_time = Instant::now();

    // 先限制原始数据大小，避免处理超过调用方协议上限的 payload。
    if raw_data.len() > max_bytes {
        let error_string = format!(
            "Raw data size greater than max bytes limit: {}, max: {}",
            raw_data.len(),
            max_bytes
        );
        return create_compression_error(&client, error_string);
    }

    // 使用 LZ4 fast mode 压缩数据。
    let compression_mode = CompressionMode::FAST(ACCELERATION_PARAMETER);
    let compressed_data = match lz4::block::compress(&raw_data, Some(compression_mode), true) {
        Ok(compressed_data) => compressed_data,
        Err(error) => {
            let error_string = format!("Failed to compress the data: {}", error);
            return create_compression_error(&client, error_string);
        },
    };

    // 再限制压缩后大小。不可压缩数据可能导致压缩结果大于原始数据。
    if compressed_data.len() > max_bytes {
        let error_string = format!(
            "Compressed size greater than max bytes limit: {}, max: {}",
            compressed_data.len(),
            max_bytes
        );
        return create_compression_error(&client, error_string);
    }

    // 停止计时并更新压缩 metrics。
    metrics::observe_compression_operation_time(&client, start_time);
    metrics::update_compression_metrics(&client, &raw_data, &compressed_data);

    Ok(compressed_data)
}

/// 解压压缩数据。
///
/// `max_size` 限制解压后的原始数据大小，防止由压缩头声明的 size 触发过大分配。解压成功只表示
/// LZ4 payload 可还原为字节；上层协议仍需验证这些字节是否语义有效。
pub fn decompress(
    compressed_data: &CompressedData,
    client: CompressionClient,
    max_size: usize,
) -> Result<Vec<u8>, Error> {
    // 启动解压耗时统计。
    let start_time = Instant::now();

    // 先解析并校验解压后大小，再按该大小初始化输出 buffer。
    let decompressed_size = match get_decompressed_size(compressed_data, max_size) {
        Ok(size) => size,
        Err(error) => {
            let error_string = format!("Failed to get decompressed size: {}", error);
            return create_decompression_error(&client, error_string);
        },
    };
    let mut raw_data = vec![0u8; decompressed_size];

    // 将 LZ4 payload 解压到预分配 buffer。
    if let Err(error) = lz4::block::decompress_to_buffer(compressed_data, None, &mut raw_data) {
        let error_string = format!("Failed to decompress the data: {}", error);
        return create_decompression_error(&client, error_string);
    };

    // 停止计时并更新解压 metrics。
    metrics::observe_decompression_operation_time(&client, start_time);
    metrics::update_decompression_metrics(&client, compressed_data, &raw_data);

    Ok(raw_data)
}

/// 将错误字符串包装为 compression error，并记录对应 metrics。
fn create_compression_error(
    client: &CompressionClient,
    error_string: String,
) -> Result<CompressedData, Error> {
    // 增加 compression error counter。
    metrics::increment_compression_error(client);

    // 创建并返回错误。
    Err(CompressionError(error_string))
}

/// 将错误字符串包装为 decompression error，并记录对应 metrics。
fn create_decompression_error(
    client: &CompressionClient,
    error_string: String,
) -> Result<Vec<u8>, Error> {
    // 增加 decompression error counter。
    metrics::increment_decompression_error(client);

    // 创建并返回错误。
    Err(DecompressionError(error_string))
}

/// 解析 lz4-rs 在压缩 payload 前置的原始数据大小。
///
/// lz4-rs 会在压缩数据前写入 4 字节 `i32` 原始大小。这里先解析该 size prefix，并对
/// `max_size` 做防护，再允许调用方分配输出 buffer。
/// 参考：https://github.com/10XGenomics/lz4-rs/blob/0abc0a52af1f6010f9a57640b1dc8eb8d2d697aa/src/block/mod.rs#L162
fn get_decompressed_size(
    compressed_data: &CompressedData,
    max_size: usize,
) -> Result<usize, Error> {
    // 至少需要 4 字节 size prefix。
    if compressed_data.len() < 4 {
        return Err(DecompressionError(format!(
            "Compressed data must be at least 4 bytes long! Got: {}",
            compressed_data.len()
        )));
    }

    // 解析 little-endian i32 size prefix。
    let size = (compressed_data[0] as i32)
        | ((compressed_data[1] as i32) << 8)
        | ((compressed_data[2] as i32) << 16)
        | ((compressed_data[3] as i32) << 24);
    if size < 0 {
        return Err(DecompressionError(format!(
            "Parsed size prefix in buffer must not be negative! Got: {}",
            size
        )));
    }

    // 限制解压后大小，避免超过调用方设置的上限。
    let size = size as usize;
    if size > max_size {
        return Err(DecompressionError(format!(
            "Parsed size prefix in buffer is too big: {} > {}",
            size, max_size
        )));
    }

    Ok(size)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_get_decompressed_size() {
        // 创建测试用大小上限。
        let max_compression_size = 100;

        // 压缩数据长度为 0 时应返回错误。
        let result = get_decompressed_size(&vec![0u8; 0], max_compression_size);
        assert!(result.is_err());

        // 压缩数据不足 4 字节 size prefix 时应返回错误。
        let result = get_decompressed_size(&vec![0u8; 3], max_compression_size);
        assert!(result.is_err());

        // size prefix 声明的解压大小超过上限时应返回错误。
        let mut compressed_data = vec![0u8; max_compression_size];
        compressed_data[0] = (max_compression_size + 1) as u8;
        let result = get_decompressed_size(&compressed_data, max_compression_size);
        assert!(result.is_err());

        // 合法压缩数据应返回正确的解压后大小。
        let raw_data = vec![0u8; max_compression_size];
        let compressed_data = compress(
            raw_data.clone(),
            CompressionClient::StateSync,
            max_compression_size,
        )
        .unwrap();
        let result = get_decompressed_size(&compressed_data, max_compression_size);
        assert_eq!(result.unwrap(), raw_data.len());
    }
}
