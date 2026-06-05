// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use move_binary_format::{file_format::CompiledScript, CompiledModule};
use move_core_types::metadata::Metadata;

/// 统一访问 [`CompiledModule`] 和 [`CompiledScript`] 的 trait，用于提取 metadata。
pub trait CompiledCodeMetadata {
    /// 返回二进制文件格式版本。
    fn version(&self) -> u32;
    /// 返回模块或脚本中存储的 [`Metadata`] 切片。
    fn metadata(&self) -> &[Metadata];
}

impl CompiledCodeMetadata for CompiledModule {
    fn version(&self) -> u32 {
        self.version
    }

    fn metadata(&self) -> &[Metadata] {
        &self.metadata
    }
}

impl CompiledCodeMetadata for CompiledScript {
    fn version(&self) -> u32 {
        self.version
    }

    fn metadata(&self) -> &[Metadata] {
        &self.metadata
    }
}
