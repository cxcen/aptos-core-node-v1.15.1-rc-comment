// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供工具函数，用于按区块链使用的不同格式读写 crypto keys。

use crate::{traits::ValidCryptoMaterialStringExt, ValidCryptoMaterial};
use core::{
    fmt::{Display, Formatter},
    str::FromStr,
};
use std::{fmt::Debug, path::Path};
use thiserror::Error;

/// 编码错误。
#[derive(Debug, Error)]
pub enum EncodingError {
    /// 编码或解码 BCS 时出错。
    #[error("Error (de)serializing '{0}': {1}")]
    BCS(&'static str, bcs::Error),
    /// 无法解析时的错误。
    #[error("Unable to parse '{0}': error: {1}")]
    UnableToParse(&'static str, String),
    /// 无法读取给定文件时的错误。
    #[error("Unable to read file '{0}', error: {1}")]
    UnableToReadFile(String, String),
    /// UTF8 错误。
    #[error("Unexpected error: {0}")]
    UTF8(String),
}

impl std::convert::From<std::string::FromUtf8Error> for EncodingError {
    fn from(e: std::string::FromUtf8Error) -> Self {
        EncodingError::UTF8(e.to_string())
    }
}

/// 区块链使用的编码类型。
#[derive(Clone, Copy, Debug, Default)]
pub enum EncodingType {
    /// Binary Canonical Serialization。
    BCS,
    /// Hex 编码，例如 0xABCDE12345。
    #[default]
    Hex,
    /// Base64 编码。
    Base64,
}

impl EncodingType {
    /// 将 `Key` 编码为某个 `EncodingType`。
    pub fn encode_key<Key: ValidCryptoMaterial>(
        &self,
        name: &'static str,
        key: &Key,
    ) -> Result<Vec<u8>, EncodingError> {
        Ok(match self {
            EncodingType::Hex => hex::encode_upper(key.to_bytes()).into_bytes(),
            EncodingType::BCS => bcs::to_bytes(key).map_err(|err| EncodingError::BCS(name, err))?,
            EncodingType::Base64 => base64::encode(key.to_bytes()).into_bytes(),
        })
    }

    /// 从文件加载 key。
    pub fn load_key<Key: ValidCryptoMaterial>(
        &self,
        name: &'static str,
        path: &Path,
    ) -> Result<Key, EncodingError> {
        self.decode_key(name, read_from_file(path)?)
    }

    /// 在已知编码类型的情况下解码 key。
    pub fn decode_key<Key: ValidCryptoMaterial>(
        &self,
        name: &'static str,
        data: Vec<u8>,
    ) -> Result<Key, EncodingError> {
        match self {
            EncodingType::BCS => {
                bcs::from_bytes(&data).map_err(|err| EncodingError::BCS(name, err))
            },
            EncodingType::Hex => {
                let hex_string = String::from_utf8(data)?;
                Key::from_encoded_string(hex_string.trim())
                    .map_err(|err| EncodingError::UnableToParse(name, err.to_string()))
            },
            EncodingType::Base64 => {
                let string = String::from_utf8(data)?;
                let bytes = base64::decode(string.trim())
                    .map_err(|err| EncodingError::UnableToParse(name, err.to_string()))?;
                Key::try_from(bytes.as_slice()).map_err(|err| {
                    EncodingError::UnableToParse(name, format!("Failed to parse key {:?}", err))
                })
            },
        }
    }
}

/// 从文件读取字节。
///
/// TODO: 确认这里是否存在重复实现。
pub fn read_from_file(path: &Path) -> Result<Vec<u8>, EncodingError> {
    std::fs::read(path)
        .map_err(|e| EncodingError::UnableToReadFile(format!("{}", path.display()), e.to_string()))
}

impl Display for EncodingType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            EncodingType::BCS => "bcs",
            EncodingType::Hex => "hex",
            EncodingType::Base64 => "base64",
        };
        write!(f, "{}", str)
    }
}

impl FromStr for EncodingType {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "hex" => Ok(EncodingType::Hex),
            "bcs" => Ok(EncodingType::BCS),
            "base64" => Ok(EncodingType::Base64),
            _ => Err("Invalid encoding type"),
        }
    }
}
