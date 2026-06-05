// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::{format_output, NetworkArgs, UrlArgs};
use aptos::common::types::{EncodingOptions, PrivateKeyInputOptions, ProfileOptions};
use aptos_logger::info;
use aptos_rosetta::types::{Currency, TransactionIdentifier};
use aptos_types::account_address::AccountAddress;
use clap::{Parser, Subcommand};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Construction 命令。
///
/// 提供 Rosetta construction API 的端到端客户端命令，用于诊断和验证构造流程。
#[derive(Debug, Subcommand)]
pub enum ConstructionCommand {
    CreateAccount(CreateAccountCommand),
    SetOperator(SetOperatorCommand),
    SetVoter(SetVoterCommand),
    Transfer(TransferCommand),
    CreateStakePool(CreateStakePoolCommand),
}

impl ConstructionCommand {
    pub async fn execute(self) -> anyhow::Result<String> {
        use ConstructionCommand::*;
        match self {
            CreateAccount(inner) => format_output(inner.execute().await),
            SetOperator(inner) => format_output(inner.execute().await),
            SetVoter(inner) => format_output(inner.execute().await),
            Transfer(inner) => format_output(inner.execute().await),
            CreateStakePool(inner) => format_output(inner.execute().await),
        }
    }
}

#[derive(Debug, Parser)]
pub struct TransactionArgs {
    /// 从当前时间起多少秒后过期。
    ///
    /// 未提供时默认 60 秒。
    #[clap(long, default_value_t = 60)]
    expiry_offset_secs: i64,
    /// transaction sequence number。
    ///
    /// 未提供时由 Rosetta server 从链上读取。
    #[clap(long)]
    sequence_number: Option<u64>,
    /// transaction 的最大 gas amount。
    ///
    /// 未提供时由 Rosetta server 估算。
    #[clap(long)]
    max_gas: Option<u64>,
    /// 每个 gas unit 的 gas price。
    ///
    /// 未提供时由 Rosetta server 估算。
    #[clap(long)]
    gas_price: Option<u64>,
}

impl TransactionArgs {
    /// 根据 offset seconds 计算 expiry time。
    pub fn expiry_time(&self) -> anyhow::Result<u64> {
        let offset = self.expiry_offset_secs;
        if offset > 0 {
            Ok(
                (SystemTime::now().duration_since(UNIX_EPOCH)?
                    + Duration::from_secs(offset as u64))
                .as_secs(),
            )
        } else {
            Ok((SystemTime::now().duration_since(UNIX_EPOCH)?
                - Duration::from_secs((-offset) as u64))
            .as_secs())
        }
    }
}

/// 通过 Rosetta 创建账户，不转移资金。
///
/// 这里保留 EncodingOptions，以便支持 BCS 编码的 mint key。
#[derive(Debug, Parser)]
pub struct CreateAccountCommand {
    #[clap(flatten)]
    network_args: NetworkArgs,
    #[clap(flatten)]
    url_args: UrlArgs,
    #[clap(flatten)]
    encoding_options: EncodingOptions,
    #[clap(flatten)]
    profile_options: ProfileOptions,
    #[clap(flatten)]
    private_key_options: PrivateKeyInputOptions,
    #[clap(flatten)]
    txn_args: TransactionArgs,
    /// 发送账户；key rotation 后 private key 不一定匹配 AccountAddress。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    sender: Option<AccountAddress>,
    /// 新账户。（TODO: 也许应改为接收公钥。）
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    new_account: AccountAddress,
}

impl CreateAccountCommand {
    pub async fn execute(self) -> anyhow::Result<TransactionIdentifier> {
        info!("Create account: {:?}", self);
        let client = self.url_args.client();
        let network_identifier = self.network_args.network_identifier();
        let private_key = self
            .private_key_options
            .extract_private_key(self.encoding_options.encoding, &self.profile_options)?;

        client
            .create_account(
                &network_identifier,
                &private_key,
                self.new_account,
                self.txn_args.expiry_time()?,
                self.txn_args.sequence_number,
                self.txn_args.max_gas,
                self.txn_args.gas_price,
            )
            .await
    }
}

/// 通过 Rosetta 转账 coin。
///
/// 当前只允许 native coin；接收账户不存在时会创建账户。
#[derive(Debug, Parser)]
pub struct TransferCommand {
    #[clap(flatten)]
    network_args: NetworkArgs,
    #[clap(flatten)]
    url_args: UrlArgs,
    #[clap(flatten)]
    encoding_options: EncodingOptions,
    #[clap(flatten)]
    profile_options: ProfileOptions,
    #[clap(flatten)]
    private_key_options: PrivateKeyInputOptions,
    #[clap(flatten)]
    txn_args: TransactionArgs,
    /// 发送账户；key rotation 后 private key 不一定匹配 AccountAddress。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    sender: Option<AccountAddress>,
    /// 接收账户。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    receiver: AccountAddress,
    /// 要发送的 coin 数量。
    #[clap(long)]
    amount: u64,
    #[clap(long, value_parser = parse_currency)]
    currency: Currency,
}

fn parse_currency(str: &str) -> anyhow::Result<Currency> {
    Ok(serde_json::from_str(str)?)
}

impl TransferCommand {
    pub async fn execute(self) -> anyhow::Result<TransactionIdentifier> {
        info!("Transfer {:?}", self);
        let client = self.url_args.client();
        let network_identifier = self.network_args.network_identifier();
        let private_key = self
            .private_key_options
            .extract_private_key(self.encoding_options.encoding, &self.profile_options)?;

        client
            .transfer(
                &network_identifier,
                &private_key,
                self.receiver,
                self.amount,
                self.txn_args.expiry_time()?,
                self.txn_args.sequence_number,
                self.txn_args.max_gas,
                self.txn_args.gas_price,
                self.currency,
            )
            .await
    }
}

/// 设置 operator。
///
///
#[derive(Debug, Parser)]
pub struct SetOperatorCommand {
    #[clap(flatten)]
    network_args: NetworkArgs,
    #[clap(flatten)]
    url_args: UrlArgs,
    #[clap(flatten)]
    encoding_options: EncodingOptions,
    #[clap(flatten)]
    profile_options: ProfileOptions,
    #[clap(flatten)]
    private_key_options: PrivateKeyInputOptions,
    #[clap(flatten)]
    txn_args: TransactionArgs,
    /// 发送账户；key rotation 后 private key 不一定匹配 AccountAddress。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    sender: Option<AccountAddress>,
    /// stake pool 的旧 operator。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    old_operator: Option<AccountAddress>,
    /// stake pool 的新 operator。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    new_operator: AccountAddress,
}

impl SetOperatorCommand {
    pub async fn execute(self) -> anyhow::Result<TransactionIdentifier> {
        info!("Set operator {:?}", self);
        let client = self.url_args.client();
        let network_identifier = self.network_args.network_identifier();
        let private_key = self
            .private_key_options
            .extract_private_key(self.encoding_options.encoding, &self.profile_options)?;

        client
            .set_operator(
                &network_identifier,
                &private_key,
                self.old_operator,
                self.new_operator,
                self.txn_args.expiry_time()?,
                self.txn_args.sequence_number,
                self.txn_args.max_gas,
                self.txn_args.gas_price,
            )
            .await
    }
}

/// 设置 voter。
///
///
#[derive(Debug, Parser)]
pub struct SetVoterCommand {
    #[clap(flatten)]
    network_args: NetworkArgs,
    #[clap(flatten)]
    url_args: UrlArgs,
    #[clap(flatten)]
    encoding_options: EncodingOptions,
    #[clap(flatten)]
    profile_options: ProfileOptions,
    #[clap(flatten)]
    private_key_options: PrivateKeyInputOptions,
    #[clap(flatten)]
    txn_args: TransactionArgs,
    /// 发送账户；key rotation 后 private key 不一定匹配 AccountAddress。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    sender: Option<AccountAddress>,
    /// stake pool 的 operator。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    operator: Option<AccountAddress>,
    /// stake pool 的新 voter。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    new_voter: AccountAddress,
}

impl SetVoterCommand {
    pub async fn execute(self) -> anyhow::Result<TransactionIdentifier> {
        info!("Set voter {:?}", self);
        let client = self.url_args.client();
        let network_identifier = self.network_args.network_identifier();
        let private_key = self
            .private_key_options
            .extract_private_key(self.encoding_options.encoding, &self.profile_options)?;

        client
            .set_voter(
                &network_identifier,
                &private_key,
                self.operator,
                self.new_voter,
                self.txn_args.expiry_time()?,
                self.txn_args.sequence_number,
                self.txn_args.max_gas,
                self.txn_args.gas_price,
            )
            .await
    }
}

/// 初始化 stake amount。
///
///
#[derive(Debug, Parser)]
pub struct CreateStakePoolCommand {
    #[clap(flatten)]
    network_args: NetworkArgs,
    #[clap(flatten)]
    url_args: UrlArgs,
    #[clap(flatten)]
    encoding_options: EncodingOptions,
    #[clap(flatten)]
    profile_options: ProfileOptions,
    #[clap(flatten)]
    private_key_options: PrivateKeyInputOptions,
    #[clap(flatten)]
    txn_args: TransactionArgs,
    /// 发送账户；key rotation 后 private key 不一定匹配 AccountAddress。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    sender: Option<AccountAddress>,
    /// operator。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    operator: Option<AccountAddress>,
    /// voter。
    #[clap(long, value_parser = aptos::common::types::load_account_arg)]
    voter: Option<AccountAddress>,
    /// stake amount。
    #[clap(long)]
    amount: Option<u64>,
    /// commission percentage。
    #[clap(long)]
    commission_percentage: Option<u64>,
}

impl CreateStakePoolCommand {
    pub async fn execute(self) -> anyhow::Result<TransactionIdentifier> {
        info!("CreateStakePool {:?}", self);
        let client = self.url_args.client();
        let network_identifier = self.network_args.network_identifier();
        let private_key = self
            .private_key_options
            .extract_private_key(self.encoding_options.encoding, &self.profile_options)?;

        client
            .create_stake_pool(
                &network_identifier,
                &private_key,
                self.operator,
                self.voter,
                self.amount,
                self.commission_percentage,
                self.txn_args.expiry_time()?,
                self.txn_args.sequence_number,
                self.txn_args.max_gas,
                self.txn_args.gas_price,
            )
            .await
    }
}
