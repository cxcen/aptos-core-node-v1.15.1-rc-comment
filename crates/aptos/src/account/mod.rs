// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::types::{CliCommand, CliResult};
use clap::Subcommand;

pub mod balance;
pub mod create;
pub mod create_resource_account;
pub mod derive_resource_account;
pub mod fund;
pub mod key_rotation;
pub mod list;
pub mod multisig_account;
pub mod transfer;

/// 与普通账号交互的命令集合。
///
/// 这些命令会查询 REST、调用 faucet，或构造并提交账号相关交易；实际账号创建、
/// 余额变更、key rotation 和资源访问权限仍由链上逻辑验证。
#[derive(Debug, Subcommand)]
pub enum AccountTool {
    Create(create::CreateAccount),
    CreateResourceAccount(create_resource_account::CreateResourceAccount),
    DeriveResourceAccountAddress(derive_resource_account::DeriveResourceAccount),
    FundWithFaucet(fund::FundWithFaucet),
    Balance(balance::Balance),
    List(list::ListAccount),
    LookupAddress(key_rotation::LookupAddress),
    RotateKey(key_rotation::RotateKey),
    Transfer(transfer::TransferCoins),
}

impl AccountTool {
    pub async fn execute(self) -> CliResult {
        match self {
            AccountTool::Create(tool) => tool.execute_serialized().await,
            AccountTool::CreateResourceAccount(tool) => tool.execute_serialized().await,
            AccountTool::DeriveResourceAccountAddress(tool) => tool.execute_serialized().await,
            AccountTool::FundWithFaucet(tool) => tool.execute_serialized().await,
            AccountTool::Balance(tool) => tool.execute_serialized().await,
            AccountTool::List(tool) => tool.execute_serialized().await,
            AccountTool::LookupAddress(tool) => tool.execute_serialized().await,
            AccountTool::RotateKey(tool) => tool.execute_serialized().await,
            AccountTool::Transfer(tool) => tool.execute_serialized().await,
        }
    }
}

/// 与 multisig account 交互的命令集合。
#[derive(Debug, Subcommand)]
pub enum MultisigAccountTool {
    Approve(multisig_account::Approve),
    Create(multisig_account::Create),
    CreateTransaction(multisig_account::CreateTransaction),
    CreateScriptTransaction(multisig_account::CreateScriptTransaction),
    Execute(multisig_account::Execute),
    ExecuteReject(multisig_account::ExecuteReject),
    ExecuteWithPayload(multisig_account::ExecuteWithPayload),
    ExecuteWithScriptPayload(multisig_account::ExecuteWithScriptPayload),
    Reject(multisig_account::Reject),
    VerifyProposal(multisig_account::VerifyProposal),
    VerifyScriptProposal(multisig_account::VerifyScriptProposal),
}

impl MultisigAccountTool {
    pub async fn execute(self) -> CliResult {
        match self {
            MultisigAccountTool::Approve(tool) => tool.execute_serialized().await,
            MultisigAccountTool::Create(tool) => tool.execute_serialized().await,
            MultisigAccountTool::CreateTransaction(tool) => tool.execute_serialized().await,
            MultisigAccountTool::CreateScriptTransaction(tool) => tool.execute_serialized().await,
            MultisigAccountTool::Execute(tool) => tool.execute_serialized().await,
            MultisigAccountTool::ExecuteReject(tool) => tool.execute_serialized().await,
            MultisigAccountTool::ExecuteWithPayload(tool) => tool.execute_serialized().await,
            MultisigAccountTool::ExecuteWithScriptPayload(tool) => tool.execute_serialized().await,
            MultisigAccountTool::Reject(tool) => tool.execute_serialized().await,
            MultisigAccountTool::VerifyProposal(tool) => tool.execute_serialized().await,
            MultisigAccountTool::VerifyScriptProposal(tool) => tool.execute_serialized().await,
        }
    }
}
