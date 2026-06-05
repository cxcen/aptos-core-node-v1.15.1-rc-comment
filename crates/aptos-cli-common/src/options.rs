// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `aptos` 与 `aptos-move-cli` 共用的 CLI 选项定义。
//!
//! 本模块只负责把命令行参数、`.aptos/config.yaml` profile 和默认值解析成
//! 客户端侧配置；profile、`--url`、`--faucet-url`、`--encoding`、gas 与交易选项
//! 最终仍会交给具体命令或 REST client 使用，不在这里替代链上验证。

use crate::{
    CliConfig, CliError, CliTypedResult, ConfigSearchMode, Network, ProfileConfig,
    DEFAULT_EXPIRATION_SECS, DEFAULT_PROFILE,
};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    encoding_type::EncodingType,
    x25519, PrivateKey, ValidCryptoMaterialStringExt,
};
use aptos_keygen::KeyGen;
use aptos_rest_client::{AptosBaseUrl, Client};
use aptos_types::transaction::authenticator::AuthenticationKey;
use clap::Parser;
use move_core_types::account_address::AccountAddress;
use serde::Serialize;
use std::{fmt::Display, fs::OpenOptions, path::PathBuf, str::FromStr, time::Duration};

// 用于 REST 请求的客户端标识 header 值，便于节点端区分 `aptos-cli` 流量。
const X_APTOS_CLIENT_VALUE: &str = concat!("aptos-cli/", env!("CARGO_PKG_VERSION"));

// ────────────────────────────────────────────────────────────────────────────
// ReplayProtectionType（来自 transactions.rs 的交易重放保护选项）
// ────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, Default, Parser, PartialEq, clap::ValueEnum)]
pub enum ReplayProtectionType {
    Nonce,
    #[default]
    Seqnum,
}

impl Display for ReplayProtectionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", match self {
            ReplayProtectionType::Nonce => "nonce",
            ReplayProtectionType::Seqnum => "seqnum",
        })
    }
}

// ────────────────────────────────────────────────────────────────────────────
// ProfileOptions
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default, Parser)]
pub struct ProfileOptions {
    /// 从 CLI 配置中选择要使用的 profile。
    ///
    /// 指定后会覆盖默认 profile，并作为解析 REST URL、Faucet URL、私钥、
    /// 公钥、账号地址和硬件钱包派生路径等字段的配置入口。
    ///
    /// 未指定时默认使用 "default"。
    #[clap(long)]
    pub profile: Option<String>,
}

impl ProfileOptions {
    pub fn account_address(&self) -> CliTypedResult<AccountAddress> {
        let profile = self.profile()?;
        if let Some(account) = profile.account {
            return Ok(account);
        }

        Err(CliError::ConfigNotFoundError(
            self.profile
                .clone()
                .unwrap_or_else(|| DEFAULT_PROFILE.to_string()),
        ))
    }

    pub fn derivation_path(&self) -> CliTypedResult<Option<String>> {
        let profile = self.profile()?;
        Ok(profile.derivation_path)
    }

    pub fn public_key(&self) -> CliTypedResult<Ed25519PublicKey> {
        let profile = self.profile()?;
        if let Some(public_key) = profile.public_key {
            return Ok(public_key);
        }

        Err(CliError::ConfigNotFoundError(
            self.profile
                .clone()
                .unwrap_or_else(|| DEFAULT_PROFILE.to_string()),
        ))
    }

    pub fn profile_name(&self) -> Option<&str> {
        self.profile.as_ref().map(|inner| inner.trim())
    }

    pub fn profile(&self) -> CliTypedResult<ProfileConfig> {
        if let Some(profile) =
            CliConfig::load_profile(self.profile_name(), ConfigSearchMode::CurrentDirAndParents)?
        {
            return Ok(profile);
        }

        Err(CliError::ConfigNotFoundError(
            self.profile
                .clone()
                .unwrap_or_else(|| DEFAULT_PROFILE.to_string()),
        ))
    }
}

// ────────────────────────────────────────────────────────────────────────────
// RngArgs
// ────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Parser)]
pub struct RngArgs {
    /// 用于生成密钥的 seed，应为 64 字符十六进制字符串且只应在测试中使用。
    ///
    /// 可预测 seed 会生成可复现且不安全的密钥；除非输入本身具有足够随机性，
    /// 否则不要在真实 profile 或交易签名路径中使用。
    #[clap(long)]
    random_seed: Option<String>,
}

impl RngArgs {
    pub fn from_seed(seed: [u8; 32]) -> RngArgs {
        RngArgs {
            random_seed: Some(hex::encode(seed)),
        }
    }

    pub fn from_string_seed(str: &str) -> RngArgs {
        assert!(str.len() < 32);

        let mut seed = [0u8; 32];
        for (i, byte) in str.bytes().enumerate() {
            seed[i] = byte;
        }

        RngArgs {
            random_seed: Some(hex::encode(seed)),
        }
    }

    /// 根据 `--random-seed` 返回确定性 `KeyGen`，否则使用系统随机源。
    pub fn key_generator(&self) -> CliTypedResult<KeyGen> {
        if let Some(ref seed) = self.random_seed {
            // 允许用户输入带 `0x` 前缀的十六进制 seed。
            let seed = seed.strip_prefix("0x").unwrap_or(seed);
            let mut seed_slice = [0u8; 32];

            hex::decode_to_slice(seed, &mut seed_slice)?;
            Ok(KeyGen::from_seed(seed_slice))
        } else {
            Ok(KeyGen::from_os_rng())
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// PromptOptions
// ────────────────────────────────────────────────────────────────────────────

/// 可嵌入其它命令的交互确认选项。
#[derive(Clone, Copy, Debug, Default, Parser, PartialEq, Eq)]
pub struct PromptOptions {
    /// 对所有 yes/no 提示默认回答 yes。
    #[clap(short = 'y', long, group = "prompt_options")]
    pub assume_yes: bool,
    /// 对所有 yes/no 提示默认回答 no。
    #[clap(long, group = "prompt_options")]
    pub assume_no: bool,
}

impl PromptOptions {
    pub fn yes() -> Self {
        Self {
            assume_yes: true,
            assume_no: false,
        }
    }

    pub fn no() -> Self {
        Self {
            assume_yes: false,
            assume_no: true,
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// EncodingOptions
// ────────────────────────────────────────────────────────────────────────────

/// 可嵌入其它命令的输入编码选项。
#[derive(Debug, Default, Parser, Clone, Copy)]
pub struct EncodingOptions {
    /// 数据编码格式，可选 [base64, bcs, hex] 之一。
    #[clap(long, default_value_t = EncodingType::Hex)]
    pub encoding: EncodingType,
}

// ────────────────────────────────────────────────────────────────────────────
// AuthenticationKeyInputOptions
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Parser)]
pub struct AuthenticationKeyInputOptions {
    /// 从文件读取 Authentication Key。
    #[clap(long, group = "authentication_key_input", value_parser)]
    auth_key_file: Option<PathBuf>,

    /// 直接从命令行读取 Authentication Key。
    #[clap(long, group = "authentication_key_input")]
    auth_key: Option<String>,
}

impl AuthenticationKeyInputOptions {
    pub fn extract_auth_key(
        &self,
        encoding: EncodingType,
    ) -> CliTypedResult<Option<AuthenticationKey>> {
        if let Some(ref file) = self.auth_key_file {
            Ok(Some(encoding.load_key("--auth-key-file", file.as_path())?))
        } else if let Some(ref key) = self.auth_key {
            let key = key.as_bytes().to_vec();
            Ok(Some(encoding.decode_key("--auth-key", key)?))
        } else {
            Ok(None)
        }
    }

    pub fn from_public_key(key: &Ed25519PublicKey) -> AuthenticationKeyInputOptions {
        let auth_key = AuthenticationKey::ed25519(key);
        AuthenticationKeyInputOptions {
            auth_key: Some(auth_key.to_encoded_string().unwrap()),
            auth_key_file: None,
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// ExtractEd25519PublicKey trait
// ────────────────────────────────────────────────────────────────────────────

pub trait ExtractEd25519PublicKey {
    fn extract_public_key(
        &self,
        encoding: EncodingType,
        profile: &ProfileOptions,
    ) -> CliTypedResult<Ed25519PublicKey>;
}

// ────────────────────────────────────────────────────────────────────────────
// PublicKeyInputOptions
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Parser)]
pub struct PublicKeyInputOptions {
    /// Ed25519 公钥输入文件。
    ///
    /// 与 `--public-key` 互斥。
    #[clap(long, group = "public_key_input", value_parser)]
    public_key_file: Option<PathBuf>,
    /// 使用 `--encoding` 指定格式编码的 Ed25519 公钥。
    ///
    /// 与 `--public-key-file` 互斥。
    #[clap(long, group = "public_key_input")]
    public_key: Option<String>,
}

impl PublicKeyInputOptions {
    pub fn from_key(key: &Ed25519PublicKey) -> PublicKeyInputOptions {
        PublicKeyInputOptions {
            public_key: Some(key.to_encoded_string().unwrap()),
            public_key_file: None,
        }
    }
}

impl ExtractEd25519PublicKey for PublicKeyInputOptions {
    fn extract_public_key(
        &self,
        encoding: EncodingType,
        profile: &ProfileOptions,
    ) -> CliTypedResult<Ed25519PublicKey> {
        if let Some(ref file) = self.public_key_file {
            Ok(encoding.load_key("--public-key-file", file.as_path())?)
        } else if let Some(ref key) = self.public_key {
            let key = key.as_bytes().to_vec();
            Ok(encoding.decode_key("--public-key", key)?)
        } else if let Some(Some(public_key)) = CliConfig::load_profile(
            profile.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| p.public_key)
        {
            Ok(public_key)
        } else {
            Err(CliError::CommandArgumentError(
                "One of ['--public-key', '--public-key-file', '--profile'] must be used"
                    .to_string(),
            ))
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// ParseEd25519PrivateKey trait
// ────────────────────────────────────────────────────────────────────────────

pub trait ParseEd25519PrivateKey {
    fn parse_private_key(
        &self,
        encoding: EncodingType,
        private_key_file: Option<PathBuf>,
        private_key: Option<String>,
    ) -> CliTypedResult<Option<Ed25519PrivateKey>> {
        if let Some(ref file) = private_key_file {
            Ok(Some(
                encoding.load_key("--private-key-file", file.as_path())?,
            ))
        } else if let Some(ref key) = private_key {
            let key = crate::strip_private_key_prefix(key)?.as_bytes().to_vec();
            Ok(Some(encoding.decode_key("--private-key", key)?))
        } else {
            Ok(None)
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// HardwareWalletOptions
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default, Parser)]
pub struct HardwareWalletOptions {
    /// 硬件钱包账号的 BIP44 派生路径，例如 `m/44'/637'/0'/0'/0'`。
    ///
    /// 某些 shell 中需要转义单引号，例如
    /// `m/44'/637'/0'/0'/0'` 可能需要写成 `m/44\'/637\'/0\'/0\'/0\'`。
    #[clap(long, conflicts_with = "derivation_index")]
    pub derivation_path: Option<String>,

    /// 硬件钱包账号的 BIP44 account index，例如 `0`。
    ///
    /// index `n` 会映射到 BIP44 派生路径 `m/44'/637'/n'/0'/0`。
    #[clap(long, conflicts_with = "derivation_path")]
    pub derivation_index: Option<String>,
}

impl HardwareWalletOptions {
    pub fn extract_derivation_path(&self) -> CliTypedResult<Option<String>> {
        if let Some(derivation_path) = &self.derivation_path {
            Ok(Some(derivation_path.clone()))
        } else if let Some(derivation_index) = &self.derivation_index {
            let derivation_path = format!("m/44'/637'/{}'/0'/0'", derivation_index);
            Ok(Some(derivation_path))
        } else {
            Ok(None)
        }
    }

    pub fn is_hardware_wallet(&self) -> bool {
        self.derivation_path.is_some() || self.derivation_index.is_some()
    }
}

// ────────────────────────────────────────────────────────────────────────────
// PrivateKeyInputOptions
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default, Parser)]
pub struct PrivateKeyInputOptions {
    /// 用于签名的 Ed25519 私钥文件路径。
    ///
    /// 文件内容按 `--encoding` 指定的格式解码；与 `--private-key` 互斥。
    #[clap(long, group = "private_key_input", value_parser)]
    pub private_key_file: Option<PathBuf>,
    /// 用于签名的 Ed25519 私钥。
    ///
    /// 输入内容按 `--encoding` 指定的格式解码；与 `--private-key-file` 互斥。
    #[clap(long, group = "private_key_input")]
    pub private_key: Option<String>,
}

impl ParseEd25519PrivateKey for PrivateKeyInputOptions {}

impl PrivateKeyInputOptions {
    pub fn from_private_key(private_key: &Ed25519PrivateKey) -> CliTypedResult<Self> {
        Ok(PrivateKeyInputOptions {
            private_key: Some(
                private_key
                    .to_encoded_string()
                    .map_err(|err| CliError::UnexpectedError(err.to_string()))?,
            ),
            private_key_file: None,
        })
    }

    pub fn from_x25519_private_key(private_key: &x25519::PrivateKey) -> CliTypedResult<Self> {
        Ok(PrivateKeyInputOptions {
            private_key: Some(
                private_key
                    .to_encoded_string()
                    .map_err(|err| CliError::UnexpectedError(err.to_string()))?,
            ),
            private_key_file: None,
        })
    }

    pub fn from_file(file: PathBuf) -> Self {
        PrivateKeyInputOptions {
            private_key: None,
            private_key_file: Some(file),
        }
    }

    pub fn has_key_or_file(&self) -> bool {
        self.private_key.is_some() || self.private_key_file.is_some()
    }

    /// 从 CLI 参数或 profile 中解析 Ed25519 公钥和账号地址。
    ///
    /// 优先使用 `--private-key` / `--private-key-file` 派生公钥；没有显式输入时回退到
    /// profile 的 `public_key` 和 `account`。硬件钱包 profile 不保存私钥，因此这条路径
    /// 应优先于 `extract_private_key_and_address`。
    pub fn extract_ed25519_public_key_and_address(
        &self,
        encoding: EncodingType,
        profile: &ProfileOptions,
        maybe_address: Option<AccountAddress>,
    ) -> CliTypedResult<(Ed25519PublicKey, AccountAddress)> {
        // 解析顺序：1. CLI 显式输入；2. profile；3. 由公钥派生账号地址。
        if let Some(private_key) = self.extract_private_key_cli(encoding)? {
            // 使用 CLI 私钥输入时，账号地址来自 `--sender-account` 或从公钥派生。
            if let Some(address) = maybe_address {
                Ok((private_key.public_key(), address))
            } else {
                let address = account_address_from_public_key(&private_key.public_key());
                Ok((private_key.public_key(), address))
            }
        } else if let Some((Some(public_key), maybe_config_address)) = CliConfig::load_profile(
            profile.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| (p.public_key, p.account))
        {
            match (maybe_address, maybe_config_address) {
                (Some(address), _) => Ok((public_key, address)),
                (_, Some(address)) => Ok((public_key, address)),
                (None, None) => {
                    let address = account_address_from_public_key(&public_key);
                    Ok((public_key, address))
                },
            }
        } else {
            Err(CliError::CommandArgumentError(
                "One of ['--private-key', '--private-key-file'], or ['public_key'] must present in profile".to_string(),
            ))
        }
    }

    /// 解析账号地址，优先使用显式传入值，其次使用 profile，最后尝试由公钥派生。
    pub fn extract_address(
        &self,
        encoding: EncodingType,
        profile: &ProfileOptions,
        maybe_address: Option<AccountAddress>,
    ) -> CliTypedResult<AccountAddress> {
        // 解析顺序：1. CLI 显式输入；2. profile；3. 由公钥派生账号地址。
        if let Some(address) = maybe_address {
            return Ok(address);
        }

        if let Some(private_key) = self.extract_private_key_cli(encoding)? {
            // 使用 CLI 私钥输入时，只能从该私钥公钥派生账号地址。
            let address = account_address_from_public_key(&private_key.public_key());
            Ok(address)
        } else if let Some((Some(public_key), maybe_config_address)) = CliConfig::load_profile(
            profile.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| (p.public_key, p.account))
        {
            if let Some(address) = maybe_config_address {
                Ok(address)
            } else {
                let address = account_address_from_public_key(&public_key);
                Ok(address)
            }
        } else {
            Err(CliError::CommandArgumentError(
                "One of ['--private-key', '--private-key-file'], or ['public_key'] must present in profile".to_string(),
            ))
        }
    }

    /// 从 CLI 参数解析私钥和账号地址，缺省时回退到 profile 中保存的私钥。
    pub fn extract_private_key_and_address(
        &self,
        encoding: EncodingType,
        profile: &ProfileOptions,
        maybe_address: Option<AccountAddress>,
    ) -> CliTypedResult<(Ed25519PrivateKey, AccountAddress)> {
        // 解析顺序：1. CLI 显式输入；2. profile；3. 由私钥公钥派生账号地址。
        if let Some(key) = self.extract_private_key_cli(encoding)? {
            // 使用 CLI 私钥输入时，账号地址来自 `--sender-account` 或从公钥派生。
            if let Some(address) = maybe_address {
                Ok((key, address))
            } else {
                let address = account_address_from_public_key(&key.public_key());
                Ok((key, address))
            }
        } else if let Some((Some(key), maybe_config_address)) = CliConfig::load_profile(
            profile.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| (p.private_key, p.account))
        {
            match (maybe_address, maybe_config_address) {
                (Some(address), _) => Ok((key, address)),
                (_, Some(address)) => Ok((key, address)),
                (None, None) => {
                    let address = account_address_from_public_key(&key.public_key());
                    Ok((key, address))
                },
            }
        } else {
            Err(CliError::CommandArgumentError(
                "One of ['--private-key', '--private-key-file'] must be used".to_string(),
            ))
        }
    }

    /// 从 CLI 参数解析私钥，缺省时回退到 profile 中保存的私钥。
    pub fn extract_private_key(
        &self,
        encoding: EncodingType,
        profile: &ProfileOptions,
    ) -> CliTypedResult<Ed25519PrivateKey> {
        if let Some(key) = self.extract_private_key_cli(encoding)? {
            Ok(key)
        } else if let Some(Some(private_key)) = CliConfig::load_profile(
            profile.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| p.private_key)
        {
            Ok(private_key)
        } else {
            Err(CliError::CommandArgumentError(
                "One of ['--private-key', '--private-key-file'] must be used".to_string(),
            ))
        }
    }

    /// 只从 CLI 参数解析私钥，不读取 profile。
    pub fn extract_private_key_cli(
        &self,
        encoding: EncodingType,
    ) -> CliTypedResult<Option<Ed25519PrivateKey>> {
        self.parse_private_key(
            encoding,
            self.private_key_file.clone(),
            self.private_key.clone(),
        )
    }

    pub fn extract_private_key_input_from_cli_args(&self) -> CliTypedResult<Vec<u8>> {
        if let Some(ref file) = self.private_key_file {
            crate::read_from_file(file)
        } else if let Some(ref key) = self.private_key {
            Ok(crate::strip_private_key_prefix(key)?.as_bytes().to_vec())
        } else {
            Err(CliError::CommandArgumentError(
                "No --private-key or --private-key-file provided".to_string(),
            ))
        }
    }
}

// 解析公钥的顺序：
// 1. 读取 CLI 输入或 profile 私钥并派生公钥。
// 2. 否则直接读取 profile 中的公钥。
// 3. 两者都不存在时报错。
impl ExtractEd25519PublicKey for PrivateKeyInputOptions {
    fn extract_public_key(
        &self,
        encoding: EncodingType,
        profile: &ProfileOptions,
    ) -> CliTypedResult<Ed25519PublicKey> {
        // 先尝试拿到私钥并派生公钥。
        let private_key = if let Some(key) = self.extract_private_key_cli(encoding)? {
            Some(key)
        } else if let Some(Some(private_key)) = CliConfig::load_profile(
            profile.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| p.private_key)
        {
            Some(private_key)
        } else {
            None
        };

        // 没有私钥时，再读取 profile 中保存的公钥；仍不存在则报错。
        if let Some(key) = private_key {
            Ok(key.public_key())
        } else if let Some(Some(public_key)) = CliConfig::load_profile(
            profile.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| p.public_key)
        {
            Ok(public_key)
        } else {
            Err(CliError::CommandArgumentError(
                "Unable to extract public key from Private Key input nor Profile".to_string(),
            ))
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// account_address_from_public_key / account_address_from_auth_key
// ────────────────────────────────────────────────────────────────────────────

pub fn account_address_from_public_key(public_key: &Ed25519PublicKey) -> AccountAddress {
    let auth_key = AuthenticationKey::ed25519(public_key);
    account_address_from_auth_key(&auth_key)
}

pub fn account_address_from_auth_key(auth_key: &AuthenticationKey) -> AccountAddress {
    AccountAddress::new(*auth_key.account_address())
}

// ────────────────────────────────────────────────────────────────────────────
// SaveFile
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Parser, Clone)]
pub struct SaveFile {
    /// 输出文件路径。
    #[clap(long, value_parser)]
    pub output_file: PathBuf,

    #[clap(flatten)]
    pub prompt_options: PromptOptions,
}

impl SaveFile {
    /// 检查 `output_file` 是否已存在，并根据 prompt 选项决定是否允许覆盖。
    pub fn check_file(&self) -> CliTypedResult<()> {
        crate::check_if_file_exists(self.output_file.as_path(), self.prompt_options)
    }

    /// 将字节写入 `output_file`。
    pub fn save_to_file(&self, name: &str, bytes: &[u8]) -> CliTypedResult<()> {
        crate::write_to_file(self.output_file.as_path(), name, bytes)
    }

    /// 以受限权限（mode 0600）将敏感字节写入 `output_file`。
    pub fn save_to_file_confidential(&self, name: &str, bytes: &[u8]) -> CliTypedResult<()> {
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        crate::write_to_file_with_opts(self.output_file.as_path(), name, bytes, &mut opts)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// RestOptions
// ────────────────────────────────────────────────────────────────────────────

/// 使用 fullnode REST endpoint 的通用选项。
#[derive(Debug, Parser)]
pub struct RestOptions {
    /// 网络中 fullnode 的 REST URL。
    ///
    /// `--url` 优先级高于 profile 中的 `rest_url`；未提供时从当前 profile 读取。
    #[clap(long)]
    pub url: Option<reqwest::Url>,

    /// fullnode REST endpoint 的连接超时时间，单位为秒。
    #[clap(long, default_value_t = DEFAULT_EXPIRATION_SECS, alias = "connection-timeout-s")]
    pub connection_timeout_secs: u64,

    /// 节点 API 限流使用的 key。
    ///
    /// 该值会作为 `Authorization: Bearer <key>` 发送，也可通过 NODE_API_KEY
    /// 环境变量设置。
    #[clap(long, env)]
    pub node_api_key: Option<String>,
}

impl Default for RestOptions {
    fn default() -> Self {
        Self {
            url: None,
            connection_timeout_secs: DEFAULT_EXPIRATION_SECS,
            node_api_key: None,
        }
    }
}

impl RestOptions {
    pub fn new(url: Option<reqwest::Url>, connection_timeout_secs: Option<u64>) -> Self {
        RestOptions {
            url,
            connection_timeout_secs: connection_timeout_secs.unwrap_or(DEFAULT_EXPIRATION_SECS),
            node_api_key: None,
        }
    }

    /// 按 `--url`、当前 profile 的 `rest_url` 顺序解析 REST URL。
    pub fn url(&self, profile: &ProfileOptions) -> CliTypedResult<reqwest::Url> {
        if let Some(ref url) = self.url {
            Ok(url.clone())
        } else if let Some(Some(url)) = CliConfig::load_profile(
            profile.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| p.rest_url)
        {
            reqwest::Url::parse(&url)
                .map_err(|err| CliError::UnableToParse("Rest URL", err.to_string()))
        } else {
            Err(CliError::CommandArgumentError("No rest url given.  Please add --url or add a rest_url to the .aptos/config.yaml for the current profile".to_string()))
        }
    }

    pub fn client(&self, profile: &ProfileOptions) -> CliTypedResult<Client> {
        let mut client = Client::builder(AptosBaseUrl::Custom(self.url(profile)?))
            .timeout(Duration::from_secs(self.connection_timeout_secs))
            .header(aptos_api_types::X_APTOS_CLIENT, X_APTOS_CLIENT_VALUE)?;
        if let Some(node_api_key) = &self.node_api_key {
            client = client.api_key(node_api_key)?;
        }
        Ok(client.build())
    }
}

// ────────────────────────────────────────────────────────────────────────────
// AccountAddressWrapper
// ────────────────────────────────────────────────────────────────────────────

/// `AccountAddress` 包装类型，允许命令参数直接引用 profile 名称。
#[derive(Clone, Copy, Debug)]
pub struct AccountAddressWrapper {
    pub account_address: AccountAddress,
}

impl FromStr for AccountAddressWrapper {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(AccountAddressWrapper {
            account_address: load_account_arg(s)?,
        })
    }
}

// ────────────────────────────────────────────────────────────────────────────
// load_account_arg
// ────────────────────────────────────────────────────────────────────────────

/// 解析账号参数：先按地址解析，再按 profile 名称查找账号或私钥派生地址。
pub fn load_account_arg(str: &str) -> Result<AccountAddress, CliError> {
    if let Ok(account_address) = AccountAddress::from_str(str) {
        Ok(account_address)
    } else if let Some(Some(account_address)) =
        CliConfig::load_profile(Some(str), ConfigSearchMode::CurrentDirAndParents)?
            .map(|p| p.account)
    {
        Ok(account_address)
    } else if let Some(Some(private_key)) =
        CliConfig::load_profile(Some(str), ConfigSearchMode::CurrentDirAndParents)?
            .map(|p| p.private_key)
    {
        let public_key = private_key.public_key();
        Ok(account_address_from_public_key(&public_key))
    } else {
        Err(CliError::CommandArgumentError(
            "'--account' or '--profile' after using aptos init must be provided".to_string(),
        ))
    }
}

// ────────────────────────────────────────────────────────────────────────────
// MoveManifestAccountWrapper / load_manifest_account_arg
// ────────────────────────────────────────────────────────────────────────────

/// Move manifest 账号包装类型，额外允许 "_" 表示占位账号。
#[derive(Clone, Copy, Debug)]
pub struct MoveManifestAccountWrapper {
    pub account_address: Option<AccountAddress>,
}

impl FromStr for MoveManifestAccountWrapper {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(MoveManifestAccountWrapper {
            account_address: load_manifest_account_arg(s)?,
        })
    }
}

/// 解析 Move manifest 账号参数：支持 "_"、字面地址以及 profile 私钥派生地址。
pub fn load_manifest_account_arg(str: &str) -> Result<Option<AccountAddress>, CliError> {
    if str == "_" {
        Ok(None)
    } else if let Ok(account_address) = AccountAddress::from_str(str) {
        Ok(Some(account_address))
    } else if let Some(Some(private_key)) =
        CliConfig::load_profile(Some(str), ConfigSearchMode::CurrentDirAndParents)?
            .map(|p| p.private_key)
    {
        let public_key = private_key.public_key();
        Ok(Some(account_address_from_public_key(&public_key)))
    } else {
        Err(CliError::CommandArgumentError(
            "Invalid Move manifest account address".to_string(),
        ))
    }
}

// ────────────────────────────────────────────────────────────────────────────
// FaucetOptions
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default, Parser)]
pub struct FaucetOptions {
    /// Faucet endpoint URL，例如 `https://faucet.devnet.aptoslabs.com`。
    #[clap(long)]
    pub faucet_url: Option<reqwest::Url>,

    /// 用于绕过 faucet ratelimits 的认证 token，也可通过 FAUCET_AUTH_TOKEN 设置。
    #[clap(long, env)]
    pub faucet_auth_token: Option<String>,
}

impl FaucetOptions {
    pub fn new(faucet_url: Option<reqwest::Url>, faucet_auth_token: Option<String>) -> Self {
        FaucetOptions {
            faucet_url,
            faucet_auth_token,
        }
    }

    pub fn faucet_url(&self, profile_options: &ProfileOptions) -> CliTypedResult<reqwest::Url> {
        if let Some(ref faucet_url) = self.faucet_url {
            return Ok(faucet_url.clone());
        }
        let profile = CliConfig::load_profile(
            profile_options.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?;
        let profile = match profile {
            Some(profile) => profile,
            None => {
                return Err(CliError::CommandArgumentError(format!(
                    "Profile \"{}\" not found.",
                    profile_options.profile_name().unwrap_or(DEFAULT_PROFILE)
                )))
            },
        };

        match profile.faucet_url {
            Some(url) => reqwest::Url::parse(&url)
                .map_err(|err| CliError::UnableToParse("config faucet_url", err.to_string())),
            None => match profile.network {
                Some(Network::Mainnet) => {
                    Err(CliError::CommandArgumentError("There is no faucet for mainnet. Please create and fund the account by transferring funds from another account. If you are confident you want to use a faucet, set --faucet-url or add a faucet URL to .aptos/config.yaml for the current profile".to_string()))
                },
                Some(Network::Testnet) => {
                    Err(CliError::CommandArgumentError(format!("To get testnet APT you must visit {}. If you are confident you want to use a faucet programmatically, set --faucet-url or add a faucet URL to .aptos/config.yaml for the current profile", get_mint_site_url(None))))
                },
                _ => {
                    Err(CliError::CommandArgumentError("No faucet given. Please set --faucet-url or add a faucet URL to .aptos/config.yaml for the current profile".to_string()))
                },
            },
        }
    }

    /// 通过 faucet 为账号充值。
    ///
    /// 这里仅调用 faucet 服务并等待其提交的交易完成；实际铸币、账号创建和额度限制
    /// 仍由 faucet 服务及链上逻辑决定。
    pub async fn fund_account(
        &self,
        rest_client: Client,
        profile: &ProfileOptions,
        num_octas: u64,
        address: AccountAddress,
    ) -> CliTypedResult<()> {
        crate::fund_account(
            rest_client,
            self.faucet_url(profile)?,
            self.faucet_auth_token.as_deref(),
            address,
            num_octas,
        )
        .await
    }
}

// ────────────────────────────────────────────────────────────────────────────
// GasOptions
// ────────────────────────────────────────────────────────────────────────────

/// 调整交易 gas 价格、gas 上限和过期时间的选项。
#[derive(Debug, Clone, Eq, Parser, PartialEq)]
pub struct GasOptions {
    /// 每个 gas unit 的价格。
    ///
    /// 交易消耗的 Octas（10^-8 APT）等于 `gas_unit_price * gas_used`；
    /// 更高的 `gas_unit_price` 通常会提升交易优先级。
    ///
    /// 未设置时会通过 REST 估算当前 gas 价格。
    #[clap(long)]
    pub gas_unit_price: Option<u64>,
    /// 本次交易允许消耗的最大 gas unit 数量。
    ///
    /// 它表示愿意为交易支付的 gas unit 上限，可理解为
    /// `max gas in Octas / gas unit price`。
    ///
    /// 例如最大愿意支付 100 Octas 且 `gas_unit_price` 为 1 时，`max_gas` 可设为 100；
    /// 若 `gas_unit_price` 为 2，则 `max_gas` 需设为 50 才仍保持 100 Octas 上限。
    ///
    /// 未设置时会通过模拟当前交易估算 gas 上限。
    #[clap(long)]
    pub max_gas: Option<u64>,
    /// 交易过期秒数。
    ///
    /// 该值从本机当前时间开始计算，并在构造交易时写入过期时间。
    #[clap(long, default_value_t = DEFAULT_EXPIRATION_SECS)]
    pub expiration_secs: u64,
}

impl Default for GasOptions {
    fn default() -> Self {
        GasOptions {
            gas_unit_price: None,
            max_gas: None,
            expiration_secs: DEFAULT_EXPIRATION_SECS,
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// AccountType
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub enum AccountType {
    Local,
    HardwareWallet,
}

// ────────────────────────────────────────────────────────────────────────────
// TransactionOptions
// ────────────────────────────────────────────────────────────────────────────

/// 构造、模拟或提交交易时共用的账号与交易选项。
#[derive(Debug, Default, Parser)]
pub struct TransactionOptions {
    /// 发送方账号地址。
    ///
    /// 当账号经历 authentication key rotation，或需要代表 resource account 发送交易时，
    /// 可用该参数覆盖由公钥派生出的地址。
    #[clap(long, value_parser = crate::load_account_arg)]
    pub sender_account: Option<AccountAddress>,

    #[clap(flatten)]
    pub private_key_options: PrivateKeyInputOptions,
    #[clap(flatten)]
    pub encoding_options: EncodingOptions,
    #[clap(flatten)]
    pub profile_options: ProfileOptions,
    #[clap(flatten)]
    pub rest_options: RestOptions,
    #[clap(flatten)]
    pub gas_options: GasOptions,
    #[clap(flatten)]
    pub prompt_options: PromptOptions,

    /// 设置后在本地模拟交易，不提交到链上。
    #[clap(long)]
    pub local: bool,

    /// 设置后在本地对交易执行路径做 benchmark，不提交到链上。
    #[clap(long)]
    pub benchmark: bool,

    /// 设置后使用 debugger 本地模拟交易，并生成反映 gas 使用情况的 flamegraph。
    #[clap(long)]
    pub profile_gas: bool,

    /// 设置后在生成 gas profile 报告前按唯一 stack trace 折叠调用图。
    /// 这会聚合同样的调用路径，减少大型报告体积。
    #[clap(long, requires("profile_gas"))]
    pub fold_unique_stack: bool,

    /// 设置后绕过 gas profiler 的内部一致性检查。
    /// 检查失败通常表示 gas profiler 自身存在问题；该 flag 允许仍然产出可能不完整的报告。
    #[clap(long, requires("profile_gas"))]
    pub skip_gas_profiler_consistency_check: bool,

    /// 设置后使用本地 session 文件模拟交易，不访问远端链状态提交交易。
    #[clap(long)]
    pub session: Option<PathBuf>,

    /// 生成交易时使用的 replay protection 机制。
    ///
    /// 选择 "nonce" 时会生成 orderless transaction，并包含 replay protection nonce。
    ///
    /// 选择 "seqnum" 时，交易会包含与发送方链上 sequence number 匹配的序列号。
    #[clap(long, default_value_t = ReplayProtectionType::Seqnum)]
    pub replay_protection_type: ReplayProtectionType,
}

impl TransactionOptions {
    /// 使用解析后的 REST URL、超时和可选 API key 构建 REST client。
    pub fn rest_client(&self) -> CliTypedResult<Client> {
        self.rest_options.client(&self.profile_options)
    }

    pub fn get_transaction_account_type(&self) -> CliTypedResult<AccountType> {
        if self.private_key_options.private_key.is_some()
            || self.private_key_options.private_key_file.is_some()
        {
            Ok(AccountType::Local)
        } else if let Some(profile) = CliConfig::load_profile(
            self.profile_options.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )? {
            if profile.private_key.is_some() {
                Ok(AccountType::Local)
            } else {
                Ok(AccountType::HardwareWallet)
            }
        } else {
            Err(CliError::CommandArgumentError(
                "One of ['--private-key', '--private-key-file'] or profile must be used"
                    .to_string(),
            ))
        }
    }

    /// 获取私钥和对应发送方地址。
    /// TODO: 缓存这部分信息。
    pub fn get_key_and_address(&self) -> CliTypedResult<(Ed25519PrivateKey, AccountAddress)> {
        self.private_key_options.extract_private_key_and_address(
            self.encoding_options.encoding,
            &self.profile_options,
            self.sender_account,
        )
    }

    pub fn get_public_key_and_address(&self) -> CliTypedResult<(Ed25519PublicKey, AccountAddress)> {
        self.private_key_options
            .extract_ed25519_public_key_and_address(
                self.encoding_options.encoding,
                &self.profile_options,
                self.sender_account,
            )
    }

    pub fn sender_address(&self) -> CliTypedResult<AccountAddress> {
        Ok(self.get_key_and_address()?.1)
    }

    pub fn get_public_key(&self) -> CliTypedResult<Ed25519PublicKey> {
        self.private_key_options
            .extract_public_key(self.encoding_options.encoding, &self.profile_options)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// OptionalPoolAddressArgs / PoolAddressArgs
// ────────────────────────────────────────────────────────────────────────────

#[derive(Parser)]
pub struct OptionalPoolAddressArgs {
    /// Staking pool 地址。
    ///
    /// 未设置时默认使用 profile 中的 `AccountAddress`。
    #[clap(long, value_parser = crate::load_account_arg)]
    pub pool_address: Option<AccountAddress>,
}

#[derive(Parser)]
pub struct PoolAddressArgs {
    /// Staking pool 地址。
    #[clap(long, value_parser = crate::load_account_arg)]
    pub pool_address: AccountAddress,
}

// ────────────────────────────────────────────────────────────────────────────
// MultisigAccount / MultisigAccountWithSequenceNumber
// ────────────────────────────────────────────────────────────────────────────

/// 与 multisig account 交互时共用的账号参数。
#[derive(Clone, Debug, Parser, Serialize)]
pub struct MultisigAccount {
    /// 要交互的 multisig account 地址。
    #[clap(long, value_parser = crate::load_account_arg)]
    pub multisig_address: AccountAddress,
}

#[derive(Clone, Debug, Parser, Serialize)]
pub struct MultisigAccountWithSequenceNumber {
    #[clap(flatten)]
    pub multisig_account: MultisigAccount,
    /// 要交互的 multisig account sequence number。
    #[clap(long)]
    pub sequence_number: u64,
}

// ────────────────────────────────────────────────────────────────────────────
// get_mint_site_url
// ────────────────────────────────────────────────────────────────────────────

/// 返回领取 testnet APT 的网页 URL。
pub fn get_mint_site_url(address: Option<AccountAddress>) -> String {
    let params = match address {
        Some(address) => format!("?address={}", address.to_standard_string()),
        None => "".to_string(),
    };
    format!("https://aptos.dev/network/faucet{}", params)
}
