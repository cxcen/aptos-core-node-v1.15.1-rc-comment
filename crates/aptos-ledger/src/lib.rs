// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! # aptos-ledger
//!
//! `aptos-ledger` 提供与 Ledger 上 Aptos app 通信的便捷方法

#![deny(missing_docs)]

use aptos_crypto::ed25519::Ed25519Signature;
pub use aptos_crypto::{ed25519::Ed25519PublicKey, ValidCryptoMaterialStringExt};
pub use aptos_types::{
    account_address::AccountAddress, transaction::authenticator::AuthenticationKey,
};
use hex::encode;
use ledger_apdu::APDUCommand;
use ledger_transport_hid::{hidapi::HidApi, LedgerHIDError, TransportNativeHID};
use std::{
    collections::BTreeMap,
    fmt,
    fmt::{Debug, Display},
    ops::Range,
    str,
    string::ToString,
};
use thiserror::Error;

/// 派生路径模板
/// 该数据会告诉 wallet 如何在 key tree 中派生特定 key
/// 637 是 Aptos 对应的 key
pub const DERIVATION_PATH: &str = "m/44'/637'/{index}'/0'/0'";

const CLA_APTOS: u8 = 0x5B; // Aptos CLA 指令类别
const INS_GET_VERSION: u8 = 0x03; // 获取 version 的 instruction code
const INS_GET_APP_NAME: u8 = 0x04; // 获取 app name 的 instruction code
const INS_GET_PUB_KEY: u8 = 0x05; // 获取 public key 的 instruction code
const INS_SIGN_TXN: u8 = 0x06; // 签名 transaction
const APDU_CODE_SUCCESS: u16 = 36864; // transport.exchange 的 success code

const MAX_APDU_LEN: usize = 255;
const P1_NON_CONFIRM: u8 = 0x00;
const P1_CONFIRM: u8 = 0x01;
const P1_START: u8 = 0x00;
const P2_MORE: u8 = 0x80;
const P2_LAST: u8 = 0x00;

#[derive(Debug, Error)]
/// 与 Aptos Ledger 相关的 error
pub enum AptosLedgerError {
    /// 尝试打开到 Ledger device 的连接时出错
    #[error("Device not found")]
    DeviceNotFound,

    /// 与 Ledger 上的 Aptos app 通信时出错
    #[error("Error - {0}")]
    AptosError(AptosLedgerStatusCode),

    /// 意外错误，`Option<u16>` 是从 ledger transport 收到的 retcode
    #[error("Unexpected Error: {0} (StatusCode {1:?})")]
    UnexpectedError(String, Option<u16>),
}

impl From<LedgerHIDError> for AptosLedgerError {
    fn from(e: LedgerHIDError) -> Self {
        AptosLedgerError::UnexpectedError(e.to_string(), None)
    }
}

#[derive(Debug, Copy, Clone)]
#[repr(u16)]
/// 与 ledger 通信时返回的 status code
/// 大多数 Aptos 相关 code 定义在这里 <https://github.com/aptos-labs/ledger-app-aptos/blob/main/doc/COMMANDS.md#status-words>
/// 部分 ledger status code 定义在这里 - <https://www.eftlab.com/knowledge-base/complete-list-of-apdu-responses>
pub enum AptosLedgerStatusCode {
    /// 与 Aptos ledger app 相关的 status code

    /// 被用户拒绝
    Deny = 0x6985,

    /// 参数 P1 或 P2 不正确
    WrongPip2 = 0x6A86,

    /// 参数 Lc 或最小 APDU length 不正确
    WrongDataLength = 0x6A87,

    /// 没有与 INS 对应的命令
    InsNotSupported = 0x6D00,

    /// 此 application 使用了错误 CLA
    ClaNotSupported = 0x6E00,

    /// 返回的 response length 错误（buffer size 问题）
    WrongResponseLength = 0xB000,

    /// 将 BIP32 path 转换为 string 失败
    DisplayBip32PathFail = 0xB001,

    /// 将 Address 转换为 string 失败
    DisplayAddressFail = 0xB002,

    /// 将 Amount 转换为 string 失败
    DisplayAmountFail = 0xB003,

    /// 原始 raw transaction length 错误
    WrongTxnLength = 0xB004,

    /// 解析 raw transaction 失败
    TxnParsingFail = 0xB005,

    /// 计算 raw transaction 的 hash digest 失败
    TxnHashFail = 0xB006,

    /// 错误的 bad state 导致 security issue
    BadState = 0xB007,

    /// 原始 raw transaction 签名失败
    SignatureFail = 0xB008,

    /// 成功
    Success = 0x9000,

    /// 与 Ledger device 相关的通用 status code

    /// 还有更多 status code，但这里仅列出最常见的 code
    /// 该 Ledger device 已锁定
    LedgerLocked = 0x5515,

    /// 该 Aptos ledger app 未打开
    AppNotOpen = 0x6E01,

    /// 为 unknown code 自定义的 status code
    /// 未知 status code
    Unknown = 0x0000,
}

impl AptosLedgerStatusCode {
    fn description(&self) -> &str {
        match self {
            AptosLedgerStatusCode::Deny => "Request rejected by user",
            AptosLedgerStatusCode::WrongPip2 => "Wrong P1 or P2",
            AptosLedgerStatusCode::WrongDataLength => "Wrong data length",
            AptosLedgerStatusCode::InsNotSupported => "Ins(Instruction) not supported",
            AptosLedgerStatusCode::ClaNotSupported => "Cla not supported",
            AptosLedgerStatusCode::WrongResponseLength => "Wrong response length",
            AptosLedgerStatusCode::DisplayBip32PathFail => "BIP32 path conversion to string failed",
            AptosLedgerStatusCode::DisplayAddressFail => "Address conversion to string failed",
            AptosLedgerStatusCode::DisplayAmountFail => "Amount conversion to string failed",
            AptosLedgerStatusCode::WrongTxnLength => "Wrong raw transaction length",
            AptosLedgerStatusCode::TxnParsingFail => "Failed to parse raw transaction",
            AptosLedgerStatusCode::TxnHashFail => {
                "Failed to compute hash digest of raw transaction"
            },
            AptosLedgerStatusCode::BadState => "Security issue with bad state",
            AptosLedgerStatusCode::SignatureFail => "Signature of raw transaction failed",
            AptosLedgerStatusCode::Success => "Success",
            AptosLedgerStatusCode::LedgerLocked => "Ledger device is locked",
            AptosLedgerStatusCode::AppNotOpen => "Aptos ledger app is not opened",
            AptosLedgerStatusCode::Unknown => "Unknown status code",
        }
    }

    fn map_status_code(status_code: u16) -> AptosLedgerStatusCode {
        match status_code {
            0x6985 => AptosLedgerStatusCode::Deny,
            0x6A86 => AptosLedgerStatusCode::WrongPip2,
            0x6A87 => AptosLedgerStatusCode::WrongDataLength,
            0x6D00 => AptosLedgerStatusCode::InsNotSupported,
            0x6E00 => AptosLedgerStatusCode::ClaNotSupported,
            0xB000 => AptosLedgerStatusCode::WrongResponseLength,
            0xB001 => AptosLedgerStatusCode::DisplayBip32PathFail,
            0xB002 => AptosLedgerStatusCode::DisplayAddressFail,
            0xB003 => AptosLedgerStatusCode::DisplayAmountFail,
            0xB004 => AptosLedgerStatusCode::WrongTxnLength,
            0xB005 => AptosLedgerStatusCode::TxnParsingFail,
            0xB006 => AptosLedgerStatusCode::TxnHashFail,
            0xB007 => AptosLedgerStatusCode::BadState,
            0xB008 => AptosLedgerStatusCode::SignatureFail,
            0x9000 => AptosLedgerStatusCode::Success,
            0x5515 => AptosLedgerStatusCode::LedgerLocked,
            0x6E01 => AptosLedgerStatusCode::AppNotOpen,
            _ => AptosLedgerStatusCode::Unknown,
        }
    }
}

impl Display for AptosLedgerStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (0x{:x})", self.description(), *self as u16)
    }
}

/// 版本格式为 Aptos major.minor.patch
#[derive(Debug)]
pub struct Version {
    major: u8,
    minor: u8,
    patch: u8,
}

impl Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// 验证输入 derivation path 是否有效
pub fn validate_derivation_path(input: &str) -> bool {
    let prefix = "m/44'/637'/";
    let suffix = "'";

    if input.starts_with(prefix) && input.ends_with(suffix) {
        let inner_input = &input[prefix.len()..input.len()];

        // 示例：0'/0'/0'
        let sections: Vec<&str> = inner_input.split('/').collect();
        if sections.len() != 3 {
            return false;
        }

        for section in sections {
            if !section.ends_with(suffix) {
                return false;
            }

            let section_value = &section.trim_end_matches('\'');
            if section_value.parse::<u32>().is_ok() {
                continue;
            }
            return false;
        }

        return true;
    }
    false
}

/// 返回 Ledger 上 Aptos app 的当前 version
pub fn get_app_version() -> Result<Version, AptosLedgerError> {
    // 打开到 ledger 的连接
    let transport = open_ledger_transport()?;

    match transport.exchange(&APDUCommand {
        cla: CLA_APTOS,
        ins: INS_GET_VERSION,
        p1: P1_NON_CONFIRM,
        p2: P2_LAST,
        data: vec![],
    }) {
        Ok(response) => {
            // 已从 Ledger 收到 response
            if response.retcode() == APDU_CODE_SUCCESS {
                let major = response.data()[0];
                let minor = response.data()[1];
                let patch = response.data()[2];
                Ok(Version {
                    major,
                    minor,
                    patch,
                })
            } else {
                let error_code = AptosLedgerStatusCode::map_status_code(response.retcode());
                Err(AptosLedgerError::AptosError(error_code))
            }
        },
        Err(err) => Err(AptosLedgerError::from(err)),
    }
}

/// 返回 Ledger 中注册的官方 app name
pub fn get_app_name() -> Result<String, AptosLedgerError> {
    // 打开到 ledger 的连接
    let transport = open_ledger_transport()?;

    match transport.exchange(&APDUCommand {
        cla: CLA_APTOS,
        ins: INS_GET_APP_NAME,
        p1: P1_NON_CONFIRM,
        p2: P2_LAST,
        data: vec![],
    }) {
        Ok(response) => {
            if response.retcode() == APDU_CODE_SUCCESS {
                let app_name = match str::from_utf8(response.data()) {
                    Ok(v) => v,
                    Err(e) => return Err(AptosLedgerError::UnexpectedError(e.to_string(), None)),
                };
                Ok(app_name.to_string())
            } else {
                let error_code = AptosLedgerStatusCode::map_status_code(response.retcode());
                Err(AptosLedgerError::AptosError(error_code))
            }
        },
        Err(err) => Err(AptosLedgerError::from(err)),
    }
}

/// 返回 index_range 中 account index 对应的 account batch/HashMap
/// 注意：出于性能考虑，只允许范围为 10
///
/// # Arguments
///
/// * `index_range` - 要获取的 account，start（含）到 end（不含）；如果为 None，默认 0-10
pub fn fetch_batch_accounts(
    index_range: Option<Range<u32>>,
) -> Result<BTreeMap<String, AccountAddress>, AptosLedgerError> {
    let range = if let Some(range) = index_range {
        range
    } else {
        0..10
    };

    // 确保范围不超过 10 个
    if range.end - range.start > 10 {
        return Err(AptosLedgerError::UnexpectedError(
            "Unexpected Error: Make sure the range is less than or equal to 10".to_string(),
            None,
        ));
    }

    // 打开到 ledger 的连接
    let transport = open_ledger_transport()?;

    let mut accounts = BTreeMap::new();
    for i in range {
        let path = DERIVATION_PATH.replace("{index}", &i.to_string());
        let cdata = serialize_bip32(&path);

        match transport.exchange(&APDUCommand {
            cla: CLA_APTOS,
            ins: INS_GET_PUB_KEY,
            p1: P1_NON_CONFIRM,
            p2: P2_LAST,
            data: cdata,
        }) {
            Ok(response) => {
                // 用户在 ledger wallet 上确认后，收到了 ledger response
                if response.retcode() == APDU_CODE_SUCCESS {
                    // 从 response data 中提取 Public key
                    let mut offset = 0;
                    let response_buffer = response.data();
                    let pub_key_len: usize = (response_buffer[offset] - 1).into();
                    offset += 1;

                    // 跳过特殊的 0x04，因为 Aptos Ledger 返回 pub key 时的解析方式如此
                    offset += 1;

                    let pub_key_buffer = response_buffer[offset..offset + pub_key_len].to_vec();
                    let hex_string = encode(pub_key_buffer);
                    let public_key = match Ed25519PublicKey::from_encoded_string(&hex_string) {
                        Ok(pk) => Ok(pk),
                        Err(err) => Err(AptosLedgerError::UnexpectedError(
                            err.to_string(),
                            Some(response.retcode()),
                        )),
                    };
                    let account = account_address_from_public_key(&public_key?);
                    accounts.insert(path, account);
                } else {
                    let error_code = AptosLedgerStatusCode::map_status_code(response.retcode());
                    return Err(AptosLedgerError::AptosError(error_code));
                }
            },
            Err(err) => return Err(AptosLedgerError::from(err)),
        }
    }

    Ok(accounts)
}

/// 返回 Ledger device 中 index 0 处 Aptos account 的 public key
///
/// # Arguments
///
/// * `display` - 如果为 true，public key 会显示在 Ledger device 上，并且需要确认
pub fn get_public_key(path: &str, display: bool) -> Result<Ed25519PublicKey, AptosLedgerError> {
    // 打开到 ledger 的连接
    let transport = open_ledger_transport()?;

    // 序列化 derivation path
    let cdata = serialize_bip32(path);

    // 该 APDU command 的 instruction parameter 1，即 p1
    let p1: u8 = match display {
        true => P1_CONFIRM,
        false => P1_NON_CONFIRM,
    };

    match transport.exchange(&APDUCommand {
        cla: CLA_APTOS,
        ins: INS_GET_PUB_KEY,
        p1,
        p2: 0,
        data: cdata,
    }) {
        Ok(response) => {
            // 用户在 ledger wallet 上确认后，收到了 ledger response
            if response.retcode() == APDU_CODE_SUCCESS {
                // 从 response data 中提取 Public key
                let mut offset = 0;
                let response_buffer = response.data();
                let pub_key_len: usize = (response_buffer[offset] - 1).into();
                offset += 1;

                // 跳过特殊的 0x04，因为 Aptos Ledger 返回 pub key 时的解析方式如此
                offset += 1;

                let pub_key_buffer = response_buffer[offset..offset + pub_key_len].to_vec();
                let hex_string = encode(pub_key_buffer);
                match Ed25519PublicKey::from_encoded_string(&hex_string) {
                    Ok(pk) => Ok(pk),
                    Err(err) => Err(AptosLedgerError::UnexpectedError(err.to_string(), None)),
                }
            } else {
                let error_code = AptosLedgerStatusCode::map_status_code(response.retcode());
                Err(AptosLedgerError::AptosError(error_code))
            }
        },
        Err(err) => Err(AptosLedgerError::from(err)),
    }
}

/// 返回用户提供的 raw transaction 的签名结果
///
/// # Arguments
///
/// * `path` - ledger account 的 derivation path
/// * `raw_message` - 需要签名的 raw message
pub fn sign_message(path: &str, raw_message: &[u8]) -> Result<Ed25519Signature, AptosLedgerError> {
    // 打开到 ledger 的连接
    let transport = open_ledger_transport()?;

    // 序列化 derivation path
    let derivation_path_bytes = serialize_bip32(path);

    // 将 derivation path 作为第一条 message 发送
    let sign_start = transport.exchange(&APDUCommand {
        cla: CLA_APTOS,
        ins: INS_SIGN_TXN,
        p1: P1_START,
        p2: P2_MORE,
        data: derivation_path_bytes,
    });

    if let Err(err) = sign_start {
        return Err(AptosLedgerError::UnexpectedError(err.to_string(), None));
    }

    let chunks = raw_message.chunks(MAX_APDU_LEN);
    let chunks_count = chunks.len();

    for (i, chunk) in chunks.enumerate() {
        let is_last_chunk = chunks_count == i + 1;
        match transport.exchange(&APDUCommand {
            cla: CLA_APTOS,
            ins: INS_SIGN_TXN,
            p1: (i + 1) as u8,
            p2: if is_last_chunk { P2_LAST } else { P2_MORE },
            data: chunk.to_vec(),
        }) {
            Ok(response) => {
                // 成功 response
                if response.retcode() == APDU_CODE_SUCCESS {
                    if is_last_chunk {
                        let response_buffer = response.data();

                        let signature_len: usize = response_buffer[0] as usize;
                        let signature_buffer = &response_buffer[1..1 + signature_len];
                        return Ed25519Signature::try_from(signature_buffer).map_err(|err| {
                            AptosLedgerError::UnexpectedError(err.to_string(), None)
                        });
                    }
                } else {
                    let error_code = AptosLedgerStatusCode::map_status_code(response.retcode());
                    return Err(AptosLedgerError::AptosError(error_code));
                }
            },
            Err(err) => return Err(AptosLedgerError::from(err)),
        };
    }
    Err(AptosLedgerError::UnexpectedError(
        "Unable to process request".to_string(),
        None,
    ))
}

/// 这是 Petra Wallet 中 BIP32 序列化逻辑的 Rust 版本
fn serialize_bip32(path: &str) -> Vec<u8> {
    let parts: Vec<u32> = path
        .split('/')
        .skip(1)
        .map(|part| {
            if let Some(part) = part.strip_suffix('\'') {
                part.parse::<u32>().unwrap() + 0x80000000
            } else {
                part.parse::<u32>().unwrap()
            }
        })
        .collect();

    let mut serialized = vec![0u8; 1 + parts.len() * 4];
    serialized[0] = parts.len() as u8;

    for (i, part) in parts.iter().enumerate() {
        serialized[(1 + i * 4)..(5 + i * 4)].copy_from_slice(&part.to_be_bytes());
    }

    serialized
}

fn open_ledger_transport() -> Result<TransportNativeHID, AptosLedgerError> {
    // 打开到 ledger 的连接
    // 注意：ledger 必须已解锁
    let hidapi = match HidApi::new() {
        Ok(hidapi) => hidapi,
        Err(_err) => return Err(AptosLedgerError::DeviceNotFound),
    };

    // 打开到第一个 device 的 transport
    let transport = match TransportNativeHID::new(&hidapi) {
        Ok(transport) => transport,
        Err(_err) => return Err(AptosLedgerError::DeviceNotFound),
    };

    Ok(transport)
}

fn account_address_from_public_key(public_key: &Ed25519PublicKey) -> AccountAddress {
    let auth_key = AuthenticationKey::ed25519(public_key);
    AccountAddress::new(*auth_key.account_address())
}
