// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::types::{
    account_address_from_auth_key, account_address_from_public_key, AuthenticationKeyInputOptions,
    CliCommand, CliConfig, CliError, CliTypedResult, ConfigSearchMode, EncodingOptions,
    ExtractEd25519PublicKey, HardwareWalletOptions, ParseEd25519PrivateKey, ProfileConfig,
    ProfileOptions, PublicKeyInputOptions, RestOptions, TransactionOptions, TransactionOptionsExt,
    TransactionSummary,
};
use aptos_cached_packages::aptos_stdlib;
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    encoding_type::EncodingType,
    PrivateKey, SigningKey,
};
use aptos_ledger;
use aptos_rest_client::{error::RestError, Client};
use aptos_types::{
    account_address::AccountAddress,
    account_config::{RotationProofChallenge, CORE_CODE_ADDRESS},
    transaction::authenticator::AuthenticationKey,
};
use async_trait::async_trait;
use clap::{Args, Parser};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};

/// 轮换账号的 authentication key。
///
/// key rotation 允许同一账号地址改用新的私钥或 Ledger 派生公钥。命令会读取当前
/// sequence number 和 auth key，构造 rotation proof challenge，并分别用旧 key 和新 key
/// 签名，随后提交链上 rotation 交易。
///
/// 轮换完成后仍使用原账号地址，只是签名 key 变更；CLI 可交互保存新 profile。
/// 如果从 Ledger wallet 轮换，当前 key 必须有独立 profile；如果轮换到 Ledger wallet，
/// 需要指定新的派生路径或 index。
#[derive(Debug, Parser)]
pub struct RotateKey {
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,

    #[clap(flatten)]
    pub(crate) new_auth_key_options: NewAuthKeyOptions,

    #[clap(flatten)]
    pub(crate) new_profile_options: NewProfileOptions,
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
pub(crate) struct NewAuthKeyOptions {
    /// 包含新私钥的文件，内容按 `--encoding` 指定格式编码。
    #[clap(long, value_parser)]
    pub(crate) new_private_key_file: Option<PathBuf>,

    /// 按 `--encoding` 指定格式编码的新私钥。
    #[clap(long)]
    pub(crate) new_private_key: Option<String>,

    /// 硬件钱包账号的 BIP44 派生路径，例如 `m/44'/637'/0'/0'/0'`。
    ///
    /// 某些 shell 中需要转义单引号，例如
    /// `m/44'/637'/0'/0'/0'` 可能需要写成 `m/44\'/637\'/0\'/0\'/0\'`。
    #[clap(long)]
    pub(crate) new_derivation_path: Option<String>,

    /// 硬件钱包账号的 BIP44 account index，例如 `0`。
    ///
    /// index `n` 会映射到 BIP44 派生路径 `m/44'/637'/n'/0'/0`。
    #[clap(long)]
    pub(crate) new_derivation_index: Option<String>,
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
pub(crate) struct NewProfileOptions {
    /// 不希望保存新 profile 时指定。
    #[clap(long)]
    pub(crate) skip_saving_profile: bool,

    /// 为新的 authentication key 保存的 profile 名称。
    #[clap(long)]
    pub(crate) save_to_profile: Option<String>,
}

impl ParseEd25519PrivateKey for RotateKey {}

impl RotateKey {
    /// 从 CLI 参数中解析新私钥。
    pub fn extract_private_key(
        &self,
        encoding: EncodingType,
    ) -> CliTypedResult<Option<Ed25519PrivateKey>> {
        self.parse_private_key(
            encoding,
            self.new_auth_key_options.new_private_key_file.clone(),
            self.new_auth_key_options.new_private_key.clone(),
        )
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct RotateSummary {
    message: Option<String>,
    transaction: TransactionSummary,
}

#[async_trait]
impl CliCommand<RotateSummary> for RotateKey {
    fn command_name(&self) -> &'static str {
        "RotateKey"
    }

    async fn execute(self) -> CliTypedResult<RotateSummary> {
        // 先校验新 profile 名称，避免链上 rotation 成功后本地配置写入失败造成状态不一致。
        if let Some(ref new_profile_name) = self.new_profile_options.save_to_profile {
            if new_profile_name.is_empty() {
                return Err(CliError::CommandArgumentError(
                    "New profile name may not be empty".to_string(),
                ));
            };

            // 通过加载配置确认当前工作区存在 CLI config。
            let config = CliConfig::load(ConfigSearchMode::CurrentDirAndParents)?;

            // 避免覆盖已有 profile。
            if let Some(profiles) = config.profiles {
                if profiles.contains_key(new_profile_name) {
                    return Err(CliError::CommandArgumentError(format!(
                        "Profile {} already exists",
                        new_profile_name
                    )));
                };
            }
        };

        // 解析当前 signer；Ledger profile 没有本地私钥，只能读取账号地址、公钥和派生路径。
        let current_derivation_path = if self.txn_options.profile_options.profile.is_some() {
            self.txn_options.profile_options.derivation_path()?
        } else {
            None
        };
        let (current_private_key, current_address, current_public_key) = if current_derivation_path
            .is_some()
        {
            (
                None,
                self.txn_options.profile_options.account_address()?,
                self.txn_options.profile_options.public_key()?,
            )
        } else {
            let (current_private_key, current_address) = self.txn_options.get_key_and_address()?;
            (
                Some(current_private_key),
                current_address,
                self.txn_options.get_public_key()?,
            )
        };

        // 解析新 signer；可以是本地私钥，也可以是 Ledger 上的新派生路径。
        let new_hardware_wallet_options = HardwareWalletOptions {
            derivation_path: self.new_auth_key_options.new_derivation_path.clone(),
            derivation_index: self.new_auth_key_options.new_derivation_index.clone(),
        };
        let new_derivation_path = new_hardware_wallet_options.extract_derivation_path()?;
        let (new_private_key, new_public_key) = if new_derivation_path.is_some() {
            (
                None,
                aptos_ledger::get_public_key(new_derivation_path.clone().unwrap().as_str(), false)?,
            )
        } else {
            let new_private_key = self
                .extract_private_key(self.txn_options.encoding_options.encoding)?
                .ok_or_else(|| {
                    CliError::CommandArgumentError("Unable to parse new private key".to_string())
                })?;
            (Some(new_private_key.clone()), new_private_key.public_key())
        };

        // 公钥必须发生变化，否则 rotation 没有意义且链上会拒绝。
        if new_public_key == current_public_key {
            return Err(CliError::CommandArgumentError(
                "New public key cannot be the same as the current public key".to_string(),
            ));
        }

        // 构造链上 account 模块要求的 rotation proof challenge。
        let sequence_number = self.txn_options.sequence_number(current_address).await?;
        let auth_key = self.txn_options.auth_key(current_address).await?;
        let rotation_proof = RotationProofChallenge {
            account_address: CORE_CODE_ADDRESS,
            module_name: "account".to_string(),
            struct_name: "RotationProofChallenge".to_string(),
            sequence_number,
            originator: current_address,
            current_auth_key: AccountAddress::from_bytes(auth_key)
                .map_err(|err| CliError::UnableToParse("auth_key", err.to_string()))?,
            new_public_key: new_public_key.to_bytes().to_vec(),
        };
        let rotation_msg =
            bcs::to_bytes(&rotation_proof).map_err(|err| CliError::BCS("rotation_proof", err))?;

        // 记录当前 key 和新 key 是否为硬件钱包，用于给用户提示需要在哪台设备上签名。
        let current_is_hardware_wallet = current_derivation_path.is_some();
        let new_is_hardware_wallet = new_derivation_path.is_some();

        // challenge 必须由当前 key 和新 key 各自签名，证明双方都授权这次 rotation。
        let rotation_proof_signed_by_current_private_key =
            if let Some(current_derivation_path) = current_derivation_path.clone() {
                eprintln!("Sign rotation proof challenge on your Ledger device (current key)");
                let challenge_signature = aptos_ledger::sign_message(
                    current_derivation_path.as_str(),
                    &rotation_msg.clone(),
                )?;
                eprintln!("Rotation proof challenge successfully signed (current key)");
                if !new_is_hardware_wallet {
                    eprintln!("You will still need to sign the transaction on your Ledger device");
                }
                challenge_signature
            } else {
                current_private_key
                    .unwrap()
                    .sign_arbitrary_message(&rotation_msg.clone())
            };
        let rotation_proof_signed_by_new_private_key =
            if let Some(new_derivation_path) = new_derivation_path.clone() {
                eprintln!("Sign rotation proof challenge on your Ledger device (new key)");
                let challenge_signature = aptos_ledger::sign_message(
                    new_derivation_path.clone().as_str(),
                    &rotation_msg.clone(),
                )?;
                eprintln!("Rotation proof challenge successfully signed (new key)");
                if current_is_hardware_wallet {
                    eprintln!("You will still need to sign the transaction on your Ledger device");
                }
                challenge_signature
            } else {
                new_private_key
                    .clone()
                    .unwrap()
                    .sign_arbitrary_message(&rotation_msg.clone())
            };

        // 提交 rotation 交易；最终仍由链上验证 proof、sequence number 和账号状态。
        if current_derivation_path.is_some() {
            eprintln!("Approve transaction on your Ledger device");
        };
        let txn_summary = self
            .txn_options
            .submit_transaction(aptos_stdlib::account_rotate_authentication_key(
                0,
                current_public_key.to_bytes().to_vec(),
                0,
                new_public_key.to_bytes().to_vec(),
                rotation_proof_signed_by_current_private_key
                    .to_bytes()
                    .to_vec(),
                rotation_proof_signed_by_new_private_key.to_bytes().to_vec(),
            ))
            .await
            .map(TransactionSummary::from)?;

        let txn_string = serde_json::to_string_pretty(&txn_summary)
            .map_err(|err| CliError::UnableToParse("transaction summary", err.to_string()))?;
        eprintln!("{}", txn_string);

        if let Some(txn_success) = txn_summary.success {
            if !txn_success {
                return Err(CliError::ApiError(
                    "Transaction was not executed successfully".to_string(),
                ));
            }
        } else {
            return Err(CliError::UnexpectedError(
                "Malformed transaction response".to_string(),
            ));
        }

        if self.new_profile_options.skip_saving_profile {
            return Ok(RotateSummary {
                transaction: txn_summary,
                message: None,
            });
        }

        // 这里可以安全 unwrap：NewProfileOptions arg group 要求要么跳过保存，
        // 要么提供新 profile 名称；如果提供名称，上面已经完成校验。
        let new_profile_name = self.new_profile_options.save_to_profile.unwrap();

        // 如果 config 不存在，前面的 profile 名称校验阶段已经会报错。
        let mut config = CliConfig::load(ConfigSearchMode::CurrentDirAndParents)?;
        if config.profiles.is_none() {
            config.profiles = Some(BTreeMap::new());
        }

        // 基于旧 profile 创建新 profile，保留网络/URL 等上下文并替换 key 信息。
        let mut new_profile_config = ProfileConfig {
            public_key: Some(new_public_key),
            account: Some(current_address),
            private_key: new_private_key,
            derivation_path: new_derivation_path,
            ..self.txn_options.profile_options.profile()?
        };

        if let Some(url) = self.txn_options.rest_options.url {
            new_profile_config.rest_url = Some(url.into());
        }

        config
            .profiles
            .as_mut()
            .unwrap()
            .insert(new_profile_name.clone(), new_profile_config);
        config.save()?;

        Ok(RotateSummary {
            transaction: txn_summary,
            message: Some(format!("Saved new profile {}", new_profile_name)),
        })
    }
}

/// 通过链上 lookup table 查询 authentication key 对应的账号地址。
///
/// 如果账号发生过 key rotation，REST 会返回 rotation 后仍对应的账号地址；如果没有发生过
/// rotation，只有账号已存在链上时才会返回由 auth key 派生的地址。
#[derive(Debug, Parser)]
pub struct LookupAddress {
    #[clap(flatten)]
    pub(crate) encoding_options: EncodingOptions,

    #[clap(flatten)]
    pub(crate) public_key_options: PublicKeyInputOptions,

    #[clap(flatten)]
    pub(crate) profile_options: ProfileOptions,

    #[clap(flatten)]
    pub(crate) rest_options: RestOptions,

    #[clap(flatten)]
    pub(crate) authentication_key_options: AuthenticationKeyInputOptions,
}

impl LookupAddress {
    pub(crate) fn public_key(&self) -> CliTypedResult<Ed25519PublicKey> {
        self.public_key_options
            .extract_public_key(self.encoding_options.encoding, &self.profile_options)
    }

    pub(crate) fn auth_key(&self) -> CliTypedResult<Option<AuthenticationKey>> {
        self.authentication_key_options
            .extract_auth_key(self.encoding_options.encoding)
    }

    /// 构建用于 lookup 的 REST client。
    fn rest_client(&self) -> CliTypedResult<Client> {
        self.rest_options.client(&self.profile_options)
    }
}

#[async_trait]
impl CliCommand<AccountAddress> for LookupAddress {
    fn command_name(&self) -> &'static str {
        "LookupAddress"
    }

    async fn execute(self) -> CliTypedResult<AccountAddress> {
        let rest_client = self.rest_client()?;

        // TODO: 支持任意 auth key，以覆盖 MultiEd25519 等其它认证方式。
        let address = match self.auth_key()? {
            Some(key) => account_address_from_auth_key(&key),
            None => account_address_from_public_key(&self.public_key()?),
        };
        Ok(lookup_address(&rest_client, address, true).await?)
    }
}

pub async fn lookup_address(
    rest_client: &Client,
    address_key: AccountAddress,
    must_exist: bool,
) -> Result<AccountAddress, RestError> {
    Ok(rest_client
        .lookup_address(address_key, must_exist)
        .await?
        .into_inner())
}
