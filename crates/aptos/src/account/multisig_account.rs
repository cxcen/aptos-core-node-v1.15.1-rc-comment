// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{
        types::{
            CliCommand, CliError, CliTypedResult, MultisigAccount,
            MultisigAccountWithSequenceNumber, TransactionOptions, TransactionOptionsExt,
            TransactionSummary,
        },
        utils::view_json_option_str,
    },
    governance::CompileScriptFunction,
};
use aptos_api_types::ViewFunction;
use aptos_cached_packages::aptos_stdlib;
use aptos_crypto::HashValue;
use aptos_move_cli::{EntryFunctionArguments, ScriptFunctionArguments};
use aptos_rest_client::{
    aptos_api_types::{HexEncodedBytes, WriteResource, WriteSetChange},
    Transaction,
};
use aptos_types::{
    account_address::AccountAddress,
    transaction::{Multisig, MultisigTransactionPayload, TransactionPayload},
};
use async_trait::async_trait;
use bcs::to_bytes;
use clap::Parser;
use move_core_types::{diag_writer::DiagWriter, ident_str, language_storage::ModuleId};
use serde::Serialize;
use serde_json::json;

/// 在链上创建新的 multisig account (v2)。
///
/// 该命令构造 multisig 创建交易并提交，发送方会成为 owners 之一；owners、阈值和账号创建
/// 仍由链上 multisig 模块验证。
#[derive(Debug, Parser)]
pub struct Create {
    /// 除交易发送方之外，新 multisig 的额外 owners 地址。
    #[clap(long, num_args = 0.., value_parser = crate::common::types::load_account_arg)]
    pub(crate) additional_owners: Vec<AccountAddress>,
    /// 执行或移除 proposed transaction 所需的签名数量（approvals 或 rejections）。
    #[clap(long)]
    pub(crate) num_signatures_required: u64,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

/// 精简后的 multisig account 创建输出。
#[derive(Clone, Debug, Serialize)]
pub struct CreateSummary {
    #[serde(flatten)]
    pub multisig_account: Option<MultisigAccount>,
    #[serde(flatten)]
    pub transaction_summary: TransactionSummary,
}

impl From<Transaction> for CreateSummary {
    fn from(transaction: Transaction) -> Self {
        let transaction_summary = TransactionSummary::from(&transaction);

        let mut summary = CreateSummary {
            transaction_summary,
            multisig_account: None,
        };

        if let Transaction::UserTransaction(txn) = transaction {
            summary.multisig_account = txn.info.changes.iter().find_map(|change| match change {
                WriteSetChange::WriteResource(WriteResource { address, data, .. }) => {
                    if data.typ.name.as_str() == "Account"
                        && *address.inner().to_hex() != *txn.request.sender.inner().to_hex()
                    {
                        Some(MultisigAccount {
                            multisig_address: *address.inner(),
                        })
                    } else {
                        None
                    }
                },
                _ => None,
            });
        }

        summary
    }
}

#[async_trait]
impl CliCommand<CreateSummary> for Create {
    fn command_name(&self) -> &'static str {
        "CreateMultisig"
    }

    async fn execute(self) -> CliTypedResult<CreateSummary> {
        self.txn_options
            .submit_transaction(aptos_stdlib::multisig_account_create_with_owners(
                self.additional_owners,
                self.num_signatures_required,
                // TODO: 支持传入自定义 metadata。
                vec![],
                vec![],
            ))
            .await
            .map(CreateSummary::from)
    }
}

/// 提议一笔新的 multisig transaction。
///
/// multisig owner 可以创建提案；创建时会隐式批准该提案，因此初始 approval 数为 1。
/// 交易能否执行取决于链上记录的 approval 数是否达到 `num_signatures_required`。
#[derive(Debug, Parser)]
pub struct CreateTransaction {
    #[clap(flatten)]
    pub(crate) multisig_account: MultisigAccount,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
    #[clap(flatten)]
    pub(crate) entry_function_args: EntryFunctionArguments,
    /// 仅在链上存储 transaction hash 时传入该 flag；否则会存储完整 payload。
    #[clap(long)]
    pub(crate) store_hash_only: bool,
}

#[async_trait]
impl CliCommand<TransactionSummary> for CreateTransaction {
    fn command_name(&self) -> &'static str {
        "CreateTransactionMultisig"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        let entry_function = self
            .entry_function_args
            .parse_with_optional_client(|| self.txn_options.rest_client())
            .await?;
        let multisig_transaction_payload_bytes = to_bytes::<MultisigTransactionPayload>(
            &MultisigTransactionPayload::EntryFunction(entry_function),
        )?;
        let transaction_payload = if self.store_hash_only {
            aptos_stdlib::multisig_account_create_transaction_with_hash(
                self.multisig_account.multisig_address,
                HashValue::sha3_256_of(&multisig_transaction_payload_bytes).to_vec(),
            )
        } else {
            aptos_stdlib::multisig_account_create_transaction(
                self.multisig_account.multisig_address,
                multisig_transaction_payload_bytes,
            )
        };
        self.txn_options
            .submit_transaction(transaction_payload)
            .await
            .map(|inner| inner.into())
    }
}

/// 校验本地 entry function 是否匹配链上 transaction proposal。
#[derive(Debug, Parser)]
pub struct VerifyProposal {
    #[clap(flatten)]
    pub(crate) multisig_account_with_sequence_number: MultisigAccountWithSequenceNumber,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
    #[clap(flatten)]
    pub(crate) entry_function_args: EntryFunctionArguments,
}

#[async_trait]
impl CliCommand<serde_json::Value> for VerifyProposal {
    fn command_name(&self) -> &'static str {
        "VerifyProposalMultisig"
    }

    async fn execute(self) -> CliTypedResult<serde_json::Value> {
        // 通过 view function 读取链上的 multisig transaction proposal。
        let multisig_transaction = &self
            .txn_options
            .view(ViewFunction {
                module: ModuleId::new(
                    AccountAddress::ONE,
                    ident_str!("multisig_account").to_owned(),
                ),
                function: ident_str!("get_transaction").to_owned(),
                ty_args: vec![],
                args: vec![
                    bcs::to_bytes(
                        &self
                            .multisig_account_with_sequence_number
                            .multisig_account
                            .multisig_address,
                    )
                    .unwrap(),
                    bcs::to_bytes(&self.multisig_account_with_sequence_number.sequence_number)
                        .unwrap(),
                ],
            })
            .await?[0];
        // 根据用户提供的 entry function 计算期望的 multisig transaction payload hash。
        let entry_function = self
            .entry_function_args
            .parse_with_optional_client(|| self.txn_options.rest_client())
            .await?;
        let expected_payload_hash =
            HashValue::sha3_256_of(&to_bytes::<MultisigTransactionPayload>(
                &MultisigTransactionPayload::EntryFunction(entry_function),
            )?)
            .to_hex_literal();
        // 读取链上 payload hash；如果链上保存的是完整 payload，则先对 payload 重新哈希。
        let actual_payload_hash =
            if let Some(actual_payload) = view_json_option_str(&multisig_transaction["payload"])? {
                // 链上存完整 payload 时，实际 hash 是链上 payload 的哈希。
                HashValue::sha3_256_of(actual_payload.parse::<HexEncodedBytes>()?.inner())
                    .to_hex_literal()
            // 链上未存完整 payload 时，直接读取 proposal 中的 payload hash。
            } else {
                view_json_option_str(&multisig_transaction["payload_hash"])?.ok_or_else(|| {
                    CliError::UnexpectedError(
                        "Neither payload nor payload hash provided on-chain".to_string(),
                    )
                })?
            };
        // 本地计算值与链上记录一致时才认为 proposal 匹配。
        if expected_payload_hash.eq(&actual_payload_hash) {
            Ok(json!({
                "Status": "Transaction match",
                "Multisig transaction": multisig_transaction
            }))
        } else {
            Err(CliError::UnexpectedError(format!(
                "Transaction mismatch: The transaction you provided has a payload hash of \
                {expected_payload_hash}, but the on-chain transaction proposal you specified has \
                a payload hash of {actual_payload_hash}. For more info, see \
                https://aptos.dev/move/move-on-aptos/cli#multisig-governance"
            )))
        }
    }
}

/// 批准一笔 multisig transaction。
///
/// 该命令只提交 approval 交易；调用者是否为 owner、是否重复投票以及 approval 是否足够，
/// 都由链上 multisig 模块验证。approval 数达到阈值后可通过 Execute 执行。
#[derive(Debug, Parser)]
pub struct Approve {
    #[clap(flatten)]
    pub(crate) multisig_account_with_sequence_number: MultisigAccountWithSequenceNumber,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for Approve {
    fn command_name(&self) -> &'static str {
        "ApproveMultisig"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        self.txn_options
            .submit_transaction(aptos_stdlib::multisig_account_approve_transaction(
                self.multisig_account_with_sequence_number
                    .multisig_account
                    .multisig_address,
                self.multisig_account_with_sequence_number.sequence_number,
            ))
            .await
            .map(|inner| inner.into())
    }
}

/// 拒绝一笔 multisig transaction。
///
/// 该命令只提交 rejection 交易；调用者身份、重复投票和 rejection 阈值由链上验证。
/// rejection 数达到阈值后可通过 ExecuteReject 移除提案。
#[derive(Debug, Parser)]
pub struct Reject {
    #[clap(flatten)]
    pub(crate) multisig_account_with_sequence_number: MultisigAccountWithSequenceNumber,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for Reject {
    fn command_name(&self) -> &'static str {
        "RejectMultisig"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        self.txn_options
            .submit_transaction(aptos_stdlib::multisig_account_reject_transaction(
                self.multisig_account_with_sequence_number
                    .multisig_account
                    .multisig_address,
                self.multisig_account_with_sequence_number.sequence_number,
            ))
            .await
            .map(|inner| inner.into())
    }
}

/// 执行链上已保存完整 payload 的 proposed multisig transaction。
#[derive(Debug, Parser)]
pub struct Execute {
    #[clap(flatten)]
    pub(crate) multisig_account: MultisigAccount,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for Execute {
    fn command_name(&self) -> &'static str {
        "ExecuteMultisig"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        // TODO[Orderless]: 改为 payload v2 格式。
        self.txn_options
            .submit_transaction(TransactionPayload::Multisig(Multisig {
                multisig_address: self.multisig_account.multisig_address,
                transaction_payload: None,
            }))
            .await
            .map(|inner| inner.into())
    }
}

/// 执行链上仅保存 payload hash 的 proposed multisig transaction。
#[derive(Debug, Parser)]
pub struct ExecuteWithPayload {
    #[clap(flatten)]
    pub(crate) execute: Execute,
    #[clap(flatten)]
    pub(crate) entry_function_args: EntryFunctionArguments,
}

#[async_trait]
impl CliCommand<TransactionSummary> for ExecuteWithPayload {
    fn command_name(&self) -> &'static str {
        "ExecuteWithPayloadMultisig"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        let entry_function = self
            .entry_function_args
            .parse_with_optional_client(|| self.execute.txn_options.rest_client())
            .await?;
        self.execute
            .txn_options
            .submit_transaction(TransactionPayload::Multisig(Multisig {
                multisig_address: self.execute.multisig_account.multisig_address,
                transaction_payload: Some(MultisigTransactionPayload::EntryFunction(
                    entry_function,
                )),
            }))
            .await
            .map(|inner| inner.into())
    }
}

/// 使用 Move script payload 提议新的 multisig transaction。
///
/// owner 创建 script 提案时会隐式批准该提案，因此初始 approval 数为 1。script 可来自源码
/// `--script-path` 或预编译 bytecode `--compiled-script-path`；最终执行仍要求链上 approval
/// 数达到阈值。
#[derive(Debug, Parser)]
pub struct CreateScriptTransaction {
    #[clap(flatten)]
    pub(crate) multisig_account: MultisigAccount,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
    #[clap(flatten)]
    pub(crate) compile_proposal_args: CompileScriptFunction,
    #[clap(flatten)]
    pub(crate) script_function_args: ScriptFunctionArguments,
    /// 仅在链上存储 transaction hash 时传入该 flag；否则会存储完整 payload。
    #[clap(long)]
    pub(crate) store_hash_only: bool,
}

#[async_trait]
impl CliCommand<TransactionSummary> for CreateScriptTransaction {
    fn command_name(&self) -> &'static str {
        "CreateScriptTransactionMultisig"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        let (bytecode, _script_hash) = self.compile_proposal_args.compile(
            &DiagWriter::stderr(),
            "MultisigScript",
            self.txn_options.prompt_options,
        )?;
        let script_payload = self.script_function_args.create_script_payload(bytecode)?;
        let multisig_payload = match script_payload {
            TransactionPayload::Script(script) => MultisigTransactionPayload::Script(script),
            _ => unreachable!("create_script_payload always returns Script"),
        };
        let multisig_transaction_payload_bytes =
            to_bytes::<MultisigTransactionPayload>(&multisig_payload)?;
        let transaction_payload = if self.store_hash_only {
            aptos_stdlib::multisig_account_create_transaction_with_hash(
                self.multisig_account.multisig_address,
                HashValue::sha3_256_of(&multisig_transaction_payload_bytes).to_vec(),
            )
        } else {
            aptos_stdlib::multisig_account_create_transaction(
                self.multisig_account.multisig_address,
                multisig_transaction_payload_bytes,
            )
        };
        self.txn_options
            .submit_transaction(transaction_payload)
            .await
            .map(|inner| inner.into())
    }
}

/// 校验本地 script proposal 是否匹配链上 transaction proposal。
///
/// 命令会先编译提供的 script，计算 payload hash，再与链上 proposal 保存的完整 payload 或
/// payload hash 比对；它只做只读校验，不批准或执行提案。
#[derive(Debug, Parser)]
pub struct VerifyScriptProposal {
    #[clap(flatten)]
    pub(crate) multisig_account_with_sequence_number: MultisigAccountWithSequenceNumber,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
    #[clap(flatten)]
    pub(crate) compile_proposal_args: CompileScriptFunction,
    #[clap(flatten)]
    pub(crate) script_function_args: ScriptFunctionArguments,
}

#[async_trait]
impl CliCommand<serde_json::Value> for VerifyScriptProposal {
    fn command_name(&self) -> &'static str {
        "VerifyScriptProposalMultisig"
    }

    async fn execute(self) -> CliTypedResult<serde_json::Value> {
        // 编译 script 并构造 multisig payload。
        let (bytecode, _script_hash) = self.compile_proposal_args.compile(
            &DiagWriter::stderr(),
            "VerifyScript",
            self.txn_options.prompt_options,
        )?;
        let script_payload = self.script_function_args.create_script_payload(bytecode)?;
        let multisig_payload = match script_payload {
            TransactionPayload::Script(script) => MultisigTransactionPayload::Script(script),
            _ => unreachable!("create_script_payload always returns Script"),
        };

        // 根据本地 script payload 计算期望的 multisig transaction payload hash。
        let expected_payload_hash =
            HashValue::sha3_256_of(&to_bytes::<MultisigTransactionPayload>(&multisig_payload)?)
                .to_hex_literal();

        // 通过 view function 读取链上的 multisig transaction proposal。
        let multisig_transaction = &self
            .txn_options
            .view(ViewFunction {
                module: ModuleId::new(
                    AccountAddress::ONE,
                    ident_str!("multisig_account").to_owned(),
                ),
                function: ident_str!("get_transaction").to_owned(),
                ty_args: vec![],
                args: vec![
                    bcs::to_bytes(
                        &self
                            .multisig_account_with_sequence_number
                            .multisig_account
                            .multisig_address,
                    )
                    .unwrap(),
                    bcs::to_bytes(&self.multisig_account_with_sequence_number.sequence_number)
                        .unwrap(),
                ],
            })
            .await?[0];

        // 读取链上 payload hash；如果链上保存的是完整 payload，则先对 payload 重新哈希。
        let actual_payload_hash =
            if let Some(actual_payload) = view_json_option_str(&multisig_transaction["payload"])? {
                // 链上存完整 payload 时，实际 hash 是链上 payload 的哈希。
                HashValue::sha3_256_of(actual_payload.parse::<HexEncodedBytes>()?.inner())
                    .to_hex_literal()
            // 链上未存完整 payload 时，直接读取 proposal 中的 payload hash。
            } else {
                view_json_option_str(&multisig_transaction["payload_hash"])?.ok_or_else(|| {
                    CliError::UnexpectedError(
                        "Neither payload nor payload hash provided on-chain".to_string(),
                    )
                })?
            };

        // 本地计算值与链上记录一致时才认为 proposal 匹配。
        if expected_payload_hash.eq(&actual_payload_hash) {
            Ok(json!({
                "Status": "Transaction match",
                "Multisig transaction": multisig_transaction
            }))
        } else {
            Err(CliError::UnexpectedError(format!(
                "Transaction mismatch: The transaction you provided has a payload hash of \
                {expected_payload_hash}, but the on-chain transaction proposal you specified has \
                a payload hash of {actual_payload_hash}. For more info, see \
                https://aptos.dev/move/move-on-aptos/cli#multisig-governance"
            )))
        }
    }
}

/// 执行链上仅保存 payload hash、执行时由本地提供 script payload 的 multisig transaction。
///
/// 命令会编译本地 script 并作为执行 payload 提交；payload hash 必须与创建提案时链上保存的值一致。
#[derive(Debug, Parser)]
pub struct ExecuteWithScriptPayload {
    #[clap(flatten)]
    pub(crate) execute: Execute,
    #[clap(flatten)]
    pub(crate) compile_proposal_args: CompileScriptFunction,
    #[clap(flatten)]
    pub(crate) script_function_args: ScriptFunctionArguments,
}

#[async_trait]
impl CliCommand<TransactionSummary> for ExecuteWithScriptPayload {
    fn command_name(&self) -> &'static str {
        "ExecuteWithScriptPayloadMultisig"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        let (bytecode, _script_hash) = self.compile_proposal_args.compile(
            &DiagWriter::stderr(),
            "MultisigScript",
            self.execute.txn_options.prompt_options,
        )?;
        let script_payload = self.script_function_args.create_script_payload(bytecode)?;
        let multisig_payload = match script_payload {
            TransactionPayload::Script(script) => MultisigTransactionPayload::Script(script),
            _ => unreachable!("create_script_payload always returns Script"),
        };
        self.execute
            .txn_options
            .submit_transaction(TransactionPayload::Multisig(Multisig {
                multisig_address: self.execute.multisig_account.multisig_address,
                transaction_payload: Some(multisig_payload),
            }))
            .await
            .map(|inner| inner.into())
    }
}

/// 移除一笔已被足够 owners 拒绝的 proposed multisig transaction。
///
/// 是否达到 rejection 阈值由链上 multisig 模块判断；CLI 只提交执行移除的交易。
#[derive(Debug, Parser)]
pub struct ExecuteReject {
    #[clap(flatten)]
    pub(crate) multisig_account: MultisigAccount,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for ExecuteReject {
    fn command_name(&self) -> &'static str {
        "ExecuteRejectMultisig"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        self.txn_options
            .submit_transaction(aptos_stdlib::multisig_account_execute_rejected_transaction(
                self.multisig_account.multisig_address,
            ))
            .await
            .map(|inner| inner.into())
    }
}
