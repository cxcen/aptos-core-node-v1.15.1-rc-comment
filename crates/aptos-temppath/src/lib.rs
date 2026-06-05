// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use rand::RngCore;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// 自动清理临时路径的轻量封装。
///
/// `TempPath` 只生成一个随机路径名，默认不会立即创建文件或目录；调用方需要显式调用
/// `create_as_file` 或 `create_as_dir`。Drop 时会尝试删除该路径对应的目录或文件，失败会被忽略，
/// 因此它适合测试和临时工作目录，不适合承载必须可靠清理的生产状态。调用 `persist` 后不会清理。
#[derive(Debug, PartialEq, Eq)]
pub struct TempPath {
    path_buf: PathBuf,
    persist: bool,
}

impl Drop for TempPath {
    fn drop(&mut self) {
        if !self.persist {
            fs::remove_dir_all(&self.path_buf)
                .or_else(|_| fs::remove_file(&self.path_buf))
                .unwrap_or(());
        }
    }
}

impl TempPath {
    /// 在系统临时目录中创建一个尚未初始化的随机路径。
    pub fn new() -> Self {
        Self::new_with_temp_dir(std::env::temp_dir())
    }

    /// 在指定目录下创建一个尚未初始化的随机路径。
    ///
    /// 该函数只拼接路径，不创建父目录，也不检查是否已存在；实际创建由后续 `create_as_*` 完成。
    pub fn new_with_temp_dir(temp_dir: PathBuf) -> Self {
        let mut temppath = temp_dir;
        let mut rng = rand::thread_rng();
        let mut bytes = [0_u8; 16];
        rng.fill_bytes(&mut bytes);
        temppath.push(hex::encode(bytes));

        TempPath {
            path_buf: temppath,
            persist: false,
        }
    }

    /// 返回底层临时路径。
    pub fn path(&self) -> &Path {
        &self.path_buf
    }

    /// 保留临时路径，阻止 Drop 阶段删除文件或目录。
    pub fn persist(&mut self) {
        self.persist = true;
    }

    /// 以文件形式创建该路径，要求路径此前不存在。
    pub fn create_as_file(&self) -> io::Result<()> {
        let mut builder = fs::OpenOptions::new();
        builder.write(true).create_new(true);
        builder.open(self.path())?;
        Ok(())
    }

    /// 以目录形式创建该路径，要求路径此前不存在且父目录可写。
    pub fn create_as_dir(&self) -> io::Result<()> {
        let builder = fs::DirBuilder::new();
        builder.create(self.path())?;
        Ok(())
    }
}

impl std::convert::AsRef<Path> for TempPath {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl Default for TempPath {
    fn default() -> Self {
        Self::new()
    }
}
