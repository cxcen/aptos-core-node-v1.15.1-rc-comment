// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub mod delegation_pool;
pub mod utils;

#[cfg(feature = "no-upload-proposal")]
use crate::common::utils::read_from_file;
use crate::{
    common::{
        types::{
            CliError, CliTypedResult, PoolAddressArgs, ProfileOptions, PromptOptions, RestOptions,
            TransactionOptions, TransactionOptionsExt, TransactionSummary,
        },
        utils::prompt_yes_with_override,
    },
    governance::utils::*,
    CliCommand, CliResult,
};
use aptos_api_types::ViewFunction;
use aptos_cached_packages::aptos_stdlib;
use aptos_crypto::HashValue;
use aptos_framework::{new_release_package, BuiltPackage};
use aptos_logger::warn;
pub use aptos_move_cli::CompileScriptFunction;
use aptos_move_cli::{FrameworkPackageArgs, IncludedArtifacts, MovePackageOptions};
use aptos_rest_client::{
    aptos_api_types::{Address, HexEncodedBytes, U128, U64},
    Client, Transaction,
};
use aptos_sdk::move_types::language_storage::CORE_CODE_ADDRESS;
use aptos_types::{
    account_address::AccountAddress,
    account_config::is_aptos_governance_create_proposal_event,
    event::EventHandle,
    governance::VotingRecords,
    stake_pool::StakePool,
    state_store::table::TableHandle,
    transaction::{Script, TransactionPayload},
};
use async_trait::async_trait;
use clap::Parser;
use move_core_types::{
    diag_writer::DiagWriter, ident_str, language_storage::ModuleId, parser::parse_type_tag,
    transaction_argument::TransactionArgument,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt::Formatter, path::PathBuf};

/// 用于链上治理的工具
///
/// 此工具允许拥有质押投票权的投票者提出链上变更，
/// 并对这些提案投票和执行提案。
#[derive(Parser)]
pub enum GovernanceTool {
    Propose(SubmitProposal),
    Vote(SubmitVote),
    ShowProposal(ViewProposal),
    ListProposals(ListProposals),
    VerifyProposal(VerifyProposal),
    ExecuteProposal(ExecuteProposal),
    GenerateUpgradeProposal(GenerateUpgradeProposal),
    ApproveExecutionHash(ApproveExecutionHash),
    #[clap(subcommand)]
    DelegationPool(delegation_pool::DelegationPoolTool),
}

impl GovernanceTool {
    pub async fn execute(self) -> CliResult {
        use GovernanceTool::*;
        match self {
            Propose(tool) => tool.execute_serialized().await,
            Vote(tool) => tool.execute_serialized().await,
            ExecuteProposal(tool) => tool.execute_serialized().await,
            GenerateUpgradeProposal(tool) => tool.execute_serialized_success().await,
            ShowProposal(tool) => tool.execute_serialized().await,
            ListProposals(tool) => tool.execute_serialized().await,
            VerifyProposal(tool) => tool.execute_serialized().await,
            ApproveExecutionHash(tool) => tool.execute_serialized().await,
            DelegationPool(tool) => tool.execute().await,
        }
    }
}

/// 查看已知的链上治理提案
///
/// 此命令会返回请求的提案，并计算 metadata 的 hash，
/// 用于判断该 metadata 是否已验证。
#[derive(Parser)]
pub struct ViewProposal {
    /// 链上治理提案的标识符
    #[clap(long)]
    proposal_id: u64,

    #[clap(flatten)]
    rest_options: RestOptions,
    #[clap(flatten)]
    profile: ProfileOptions,
}

#[async_trait]
impl CliCommand<VerifiedProposal> for ViewProposal {
    fn command_name(&self) -> &'static str {
        "ViewProposal"
    }

    async fn execute(mut self) -> CliTypedResult<VerifiedProposal> {
        // 读取提案
        let client = self.rest_options.client(&self.profile)?;
        let forum = client
            .get_account_resource_bcs::<VotingForum>(
                AccountAddress::ONE,
                "0x1::voting::VotingForum<0x1::governance_proposal::GovernanceProposal>",
            )
            .await?
            .into_inner();
        let voting_table = forum.table_handle.0;

        let proposal: Proposal = get_proposal(&client, voting_table, self.proposal_id)
            .await?
            .into();

        let metadata_hash = proposal.metadata.get("metadata_hash").unwrap();
        let metadata_url = proposal.metadata.get("metadata_location").unwrap();

        // 计算 hash 并据此验证
        let mut metadata_verified = false;
        let mut actual_metadata_hash = "Unable to fetch metadata url".to_string();
        let mut actual_metadata = None;
        if let Ok(url) = Url::parse(metadata_url) {
            if let Ok(bytes) = get_metadata_from_url(&url).await {
                let hash = HashValue::sha3_256_of(&bytes);
                metadata_verified = metadata_hash == &hash.to_hex();
                actual_metadata_hash = hash.to_hex();
                if let Ok(metadata) = String::from_utf8(bytes) {
                    actual_metadata = Some(metadata);
                }
            }
        }

        Ok(VerifiedProposal {
            metadata_verified,
            actual_metadata_hash,
            actual_metadata,
            proposal,
        })
    }
}

/// 列出最近 100 个可见的链上提案
///
/// 注意，如果当前访问的 full node 正在裁剪数据，
/// 这里显示的一些提案可能无法在该节点上读取。
#[derive(Parser)]
pub struct ListProposals {
    #[clap(flatten)]
    rest_options: RestOptions,
    #[clap(flatten)]
    profile: ProfileOptions,
}

#[async_trait]
impl CliCommand<Vec<ProposalSummary>> for ListProposals {
    fn command_name(&self) -> &'static str {
        "ListProposals"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<ProposalSummary>> {
        // 根据事件列出已知提案
        let client = self.rest_options.client(&self.profile)?;

        let events = client
            .get_account_events_bcs(
                AccountAddress::ONE,
                "0x1::aptos_governance::GovernanceEvents",
                "create_proposal_events",
                None,
                Some(100),
            )
            .await?
            .into_inner();
        let mut proposals = vec![];

        for event in &events {
            match bcs::from_bytes::<CreateProposalFullEvent>(event.event.event_data()) {
                Ok(valid_event) => proposals.push(valid_event.into()),
                Err(err) => {
                    eprintln!(
                        "Event: {:?} cannot be parsed as a proposal: {:?}",
                        event, err
                    )
                },
            }
        }

        // 待办：显示更多提案信息？
        Ok(proposals)
    }
}

/// 使用脚本源码验证提案
///
/// 可以提供脚本的 bytecode 或源码，并验证其 hash 是否匹配链上 hash
#[derive(Parser)]
pub struct VerifyProposal {
    /// 链上提案的 id
    #[clap(long)]
    pub(crate) proposal_id: u64,

    #[clap(flatten)]
    pub(crate) compile_proposal_args: CompileScriptFunction,
    #[clap(flatten)]
    pub(crate) rest_options: RestOptions,
    #[clap(flatten)]
    pub(crate) profile: ProfileOptions,
    #[clap(flatten)]
    pub(crate) prompt_options: PromptOptions,
}

#[async_trait]
impl CliCommand<VerifyProposalResponse> for VerifyProposal {
    fn command_name(&self) -> &'static str {
        "VerifyProposal"
    }

    async fn execute(mut self) -> CliTypedResult<VerifyProposalResponse> {
        // 先在本地编译以获得 hash
        let (_, hash) = self.compile_proposal_args.compile(
            &DiagWriter::stderr(),
            "SubmitProposal",
            self.prompt_options,
        )?;

        // 读取链上提案
        let client = self.rest_options.client(&self.profile)?;
        let forum = client
            .get_account_resource_bcs::<VotingForum>(
                AccountAddress::ONE,
                "0x1::voting::VotingForum<0x1::governance_proposal::GovernanceProposal>",
            )
            .await?
            .into_inner();
        let voting_table = forum.table_handle.0;

        let proposal: Proposal = get_proposal(&client, voting_table, self.proposal_id)
            .await?
            .into();

        // 比较 hash
        let computed_hash = hash.to_hex();
        let onchain_hash = proposal.execution_hash;

        Ok(VerifyProposalResponse {
            verified: computed_hash == onchain_hash,
            computed_hash,
            onchain_hash,
        })
    }
}

async fn get_proposal(
    client: &aptos_rest_client::Client,
    voting_table: AccountAddress,
    proposal_id: u64,
) -> CliTypedResult<JsonProposal> {
    let json = client
        .get_table_item(
            voting_table,
            "u64",
            "0x1::voting::Proposal<0x1::governance_proposal::GovernanceProposal>",
            format!("{}", proposal_id),
        )
        .await?
        .into_inner();
    serde_json::from_value(json)
        .map_err(|err| CliError::CommandArgumentError(format!("Failed to parse proposal {}", err)))
}

/// 提交治理提案
#[derive(Parser)]
pub struct SubmitProposal {
    #[clap(flatten)]
    pub(crate) pool_address_args: PoolAddressArgs,
    #[clap(flatten)]
    pub(crate) args: SubmitProposalArgs,
}

#[derive(Parser)]
pub struct SubmitProposalArgs {
    /// 提案 JSON metadata 的位置
    ///
    /// 如果该位置没有以精确格式保存 metadata，
    /// 投票者将无法验证它，因此更不可能批准该提案。
    #[clap(long)]
    pub(crate) metadata_url: Url,

    #[cfg(feature = "no-upload-proposal")]
    /// 稍后要上传到 metadata URL 的 JSON 文件
    ///
    /// 如果内容无法正确匹配，投票者可能会选择投 no。
    /// 对于真实提案，最好在提交前已经将其上传到该 URL。
    #[clap(long)]
    pub(crate) metadata_path: Option<PathBuf>,

    #[clap(long)]
    pub(crate) is_multi_step: bool,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
    #[clap(flatten)]
    pub(crate) compile_proposal_args: CompileScriptFunction,
}

impl SubmitProposalArgs {
    /// 编译提案并返回脚本 hash 与 metadata hash。
    pub async fn compile_proposals(&self) -> CliTypedResult<(HashValue, HashValue)> {
        let (_bytecode, script_hash) = self.compile_proposal_args.compile(
            &DiagWriter::stderr(),
            "SubmitProposal",
            self.txn_options.prompt_options,
        )?;

        // 验证提案 metadata
        let (metadata, metadata_hash) = self.get_metadata().await?;

        println!(
            "{}\n\tMetadata Hash: {}\n\tScript Hash: {}",
            metadata, metadata_hash, script_hash
        );
        Ok((script_hash, metadata_hash))
    }

    /// 读取并验证 metadata
    async fn get_metadata(&self) -> CliTypedResult<(ProposalMetadata, HashValue)> {
        #[cfg(feature = "no-upload-proposal")]
        let bytes = if let Some(ref path) = self.metadata_path {
            read_from_file(path)?
        } else {
            get_metadata_from_url(&self.metadata_url).await?
        };
        #[cfg(not(feature = "no-upload-proposal"))]
        let bytes = get_metadata_from_url(&self.metadata_url).await?;

        let metadata: ProposalMetadata = serde_json::from_slice(&bytes).map_err(|err| {
            CliError::CommandArgumentError(format!(
                "Metadata is not in a proper JSON format: {}",
                err
            ))
        })?;
        Url::parse(&metadata.source_code_url).map_err(|err| {
            CliError::CommandArgumentError(format!(
                "Source code URL {} is invalid {}",
                metadata.source_code_url, err
            ))
        })?;
        Url::parse(&metadata.discussion_url).map_err(|err| {
            CliError::CommandArgumentError(format!(
                "Discussion URL {} is invalid {}",
                metadata.discussion_url, err
            ))
        })?;
        let metadata_hash = HashValue::sha3_256_of(&bytes);
        Ok((metadata, metadata_hash))
    }
}

#[async_trait]
impl CliCommand<ProposalSubmissionSummary> for SubmitProposal {
    fn command_name(&self) -> &'static str {
        "SubmitProposal"
    }

    async fn execute(mut self) -> CliTypedResult<ProposalSubmissionSummary> {
        // 验证提案 metadata
        let (script_hash, metadata_hash) = self.args.compile_proposals().await?;
        prompt_yes_with_override(
            "Do you want to submit this proposal?",
            self.args.txn_options.prompt_options,
        )?;

        let txn: Transaction = if self.args.is_multi_step {
            self.args
                .txn_options
                .submit_transaction(aptos_stdlib::aptos_governance_create_proposal_v2(
                    self.pool_address_args.pool_address,
                    script_hash.to_vec(),
                    self.args.metadata_url.to_string().as_bytes().to_vec(),
                    metadata_hash.to_hex().as_bytes().to_vec(),
                    true,
                ))
                .await?
        } else {
            self.args
                .txn_options
                .submit_transaction(aptos_stdlib::aptos_governance_create_proposal(
                    self.pool_address_args.pool_address,
                    script_hash.to_vec(),
                    self.args.metadata_url.to_string().as_bytes().to_vec(),
                    metadata_hash.to_hex().as_bytes().to_vec(),
                ))
                .await?
        };
        let txn_summary = TransactionSummary::from(&txn);
        let proposal_id = extract_proposal_id(&txn)?;
        Ok(ProposalSubmissionSummary {
            proposal_id,
            transaction: txn_summary,
        })
    }
}

/// 从给定 URL 读取 Metadata
async fn get_metadata_from_url(metadata_url: &Url) -> CliTypedResult<Vec<u8>> {
    let client = reqwest::ClientBuilder::default()
        .tls_built_in_root_certs(true)
        .build()
        .map_err(|err| CliError::UnexpectedError(format!("Failed to build HTTP client {}", err)))?;
    client
        .get(metadata_url.clone())
        .send()
        .await
        .map_err(|err| {
            CliError::CommandArgumentError(format!(
                "Failed to fetch metadata url {}: {}",
                metadata_url, err
            ))
        })?
        .bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|err| {
            CliError::CommandArgumentError(format!(
                "Failed to fetch metadata url {}: {}",
                metadata_url, err
            ))
        })
}

/// 从创建提案交易的事件中提取 proposal id。
fn extract_proposal_id(txn: &Transaction) -> CliTypedResult<Option<u64>> {
    if let Transaction::UserTransaction(inner) = txn {
        // 查找包含 proposal id 的事件
        let proposal_id =
            if let Some(event) = inner.events.iter().find(|event| {
                is_aptos_governance_create_proposal_event(event.typ.to_string().as_str())
            }) {
                let data: CreateProposalEvent = serde_json::from_value(event.data.clone())
                    .map_err(|_| {
                        CliError::UnexpectedError(
                            "Failed to parse Proposal event to get ProposalId".to_string(),
                        )
                    })?;
                Some(data.proposal_id.0)
            } else {
                warn!("No proposal event found to find proposal id");
                None
            };

        return Ok(proposal_id);
    }
    Err(CliError::UnexpectedError(
        "Unable to find parse proposal transaction output".to_string(),
    ))
}

#[derive(Debug, Deserialize, Serialize)]
struct CreateProposalEvent {
    proposal_id: U64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ProposalSubmissionSummary {
    pub proposal_id: Option<u64>,
    #[serde(flatten)]
    transaction: TransactionSummary,
}

/// 对提案提交投票
///
/// 只有当前开放投票的提案才能投票。可用 `--yes` 投赞成票，
/// 用 `--no` 投反对票。
#[derive(Parser)]
pub struct SubmitVote {
    /// 以空格分隔的 pool 地址列表。
    #[clap(long, num_args = 0.., value_parser = crate::common::types::load_account_arg)]
    pub(crate) pool_addresses: Vec<AccountAddress>,

    #[clap(flatten)]
    pub(crate) args: SubmitVoteArgs,
}

#[derive(Parser)]
#[group(id = "vote", required = true, multiple = false)]
pub struct SubmitVoteArgs {
    /// 要投票的提案 id
    #[clap(long)]
    pub(crate) proposal_id: u64,

    /// 投票接受该提案
    #[clap(long, group = "vote")]
    pub(crate) yes: bool,

    /// 投票拒绝该提案
    #[clap(long, group = "vote")]
    pub(crate) no: bool,

    /// 本次投票使用的 voting power。若未指定，则使用全部 voting power。
    #[clap(long)]
    pub(crate) voting_power: Option<u64>,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

impl SubmitVote {
    // 该 Partial governance voting 由 feature flag 控制。若该 feature flag 开启，
    // 检查 voting power 的方式会不同。
    async fn vote_before_partial_governance_voting(
        &self,
        client: &Client,
        vote: bool,
    ) -> CliTypedResult<Vec<TransactionSummary>> {
        if self.args.voting_power.is_some() {
            return Err(CliError::CommandArgumentError(
                "Specifying voting power is not supported before partial governance voting feature flag is enabled".to_string(),
            ));
        };

        let proposal_id = self.args.proposal_id;
        let voting_records = client
            .get_account_resource_bcs::<VotingRecords>(
                CORE_CODE_ADDRESS,
                "0x1::aptos_governance::VotingRecords",
            )
            .await
            .unwrap()
            .into_inner()
            .votes;

        let mut summaries: Vec<TransactionSummary> = vec![];
        for pool_address in &self.pool_addresses {
            let voting_record = client
                .get_table_item(
                    voting_records,
                    "0x1::aptos_governance::RecordKey",
                    "bool",
                    VotingRecord {
                        proposal_id: proposal_id.to_string(),
                        stake_pool: *pool_address,
                    },
                )
                .await;
            let voted = if let Ok(voting_record) = voting_record {
                voting_record.into_inner().as_bool().unwrap()
            } else {
                false
            };
            if voted {
                println!("Stake pool {} already voted", *pool_address);
                continue;
            }

            let stake_pool = client
                .get_account_resource_bcs::<StakePool>(*pool_address, "0x1::stake::StakePool")
                .await?
                .into_inner();
            let voting_power = stake_pool.get_governance_voting_power();

            prompt_yes_with_override(
                &format!(
                    "Vote {} with voting power = {} from stake pool {}?",
                    vote_to_string(vote),
                    voting_power,
                    pool_address
                ),
                self.args.txn_options.prompt_options,
            )?;

            summaries.push(
                self.args
                    .txn_options
                    .submit_transaction(aptos_stdlib::aptos_governance_vote(
                        *pool_address,
                        proposal_id,
                        vote,
                    ))
                    .await
                    .map(TransactionSummary::from)?,
            );
        }
        Ok(summaries)
    }

    // 该 Partial governance voting 由 feature flag 控制。若该 feature flag 开启，
    // 检查 voting power 的方式会不同。
    async fn vote_after_partial_governance_voting(
        &self,
        vote: bool,
    ) -> CliTypedResult<Vec<TransactionSummary>> {
        if self.args.voting_power.is_some() && self.pool_addresses.len() > 1 {
            return Err(CliError::CommandArgumentError(
                "Only 1 pool address can be provided when voting power is specified".to_string(),
            ));
        };
        let proposal_id = self.args.proposal_id;
        let is_proposal_closed = self
            .args
            .txn_options
            .view(ViewFunction {
                module: ModuleId::new(AccountAddress::ONE, ident_str!("voting").to_owned()),
                function: ident_str!("is_voting_closed").to_owned(),
                ty_args: vec![
                    parse_type_tag("0x1::governance_proposal::GovernanceProposal").unwrap(),
                ],
                args: vec![
                    bcs::to_bytes(&AccountAddress::ONE).unwrap(),
                    bcs::to_bytes(&proposal_id).unwrap(),
                ],
            })
            .await?[0]
            .as_bool()
            .unwrap();
        if is_proposal_closed {
            return Err(CliError::CommandArgumentError(format!(
                "Proposal {} is closed.",
                proposal_id
            )));
        };

        let mut summaries: Vec<TransactionSummary> = vec![];
        for pool_address in &self.pool_addresses {
            let remaining_voting_power = self
                .args
                .txn_options
                .view(ViewFunction {
                    module: ModuleId::new(
                        AccountAddress::ONE,
                        ident_str!("aptos_governance").to_owned(),
                    ),
                    function: ident_str!("get_remaining_voting_power").to_owned(),
                    ty_args: vec![],
                    args: vec![
                        bcs::to_bytes(&pool_address).unwrap(),
                        bcs::to_bytes(&proposal_id).unwrap(),
                    ],
                })
                .await?[0]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            if remaining_voting_power == 0 {
                println!(
                    "Stake pool {} has no voting power on proposal {}. This is because the \
                    stake pool has already voted before enabling partial governance voting, or the \
                    stake pool has already used all its voting power.",
                    *pool_address, proposal_id
                );
                continue;
            }
            let voting_power =
                check_remaining_voting_power(remaining_voting_power, self.args.voting_power);

            prompt_yes_with_override(
                &format!(
                    "Vote {} with voting power = {} from stake pool {}?",
                    vote_to_string(vote),
                    voting_power,
                    pool_address
                ),
                self.args.txn_options.prompt_options,
            )?;

            summaries.push(
                self.args
                    .txn_options
                    .submit_transaction(aptos_stdlib::aptos_governance_partial_vote(
                        *pool_address,
                        proposal_id,
                        voting_power,
                        vote,
                    ))
                    .await
                    .map(TransactionSummary::from)?,
            );
        }
        Ok(summaries)
    }
}

#[async_trait]
impl CliCommand<Vec<TransactionSummary>> for SubmitVote {
    fn command_name(&self) -> &'static str {
        "SubmitVote"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<TransactionSummary>> {
        // 该 vote 选项是一个组，因此 yes 和 no 中只能有一个为 true。
        let vote = self.args.yes;

        let client: &Client = &self
            .args
            .txn_options
            .rest_options
            .client(&self.args.txn_options.profile_options)?;

        if is_partial_governance_voting_enabled(client).await? {
            self.vote_after_partial_governance_voting(vote).await
        } else {
            return self
                .vote_before_partial_governance_voting(client, vote)
                .await;
        }
    }
}

/// 提交交易以批准提案的脚本 hash，从而绕过交易大小限制。
/// 升级 aptos-framework 等大型 package 时需要这样做。
#[derive(Parser)]
pub struct ApproveExecutionHash {
    /// 要投票的提案 id
    #[clap(long)]
    pub(crate) proposal_id: u64,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for ApproveExecutionHash {
    fn command_name(&self) -> &'static str {
        "ApproveExecutionHash"
    }

    async fn execute(mut self) -> CliTypedResult<TransactionSummary> {
        Ok(self
            .txn_options
            .submit_transaction(
                aptos_stdlib::aptos_governance_add_approved_script_hash_script(self.proposal_id),
            )
            .await
            .map(TransactionSummary::from)?)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VotingRecord {
    proposal_id: String,
    stake_pool: AccountAddress,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposalMetadata {
    title: String,
    description: String,
    source_code_url: String,
    discussion_url: String,
}

impl std::fmt::Display for ProposalMetadata {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Proposal:\n\tTitle:{}\n\tDescription:{}\n\tSource code URL:{}\n\tDiscussion URL:{}",
            self.title, self.description, self.source_code_url, self.discussion_url
        )
    }
}

/// 执行已满足投票要求的提案
#[derive(Parser)]
pub struct ExecuteProposal {
    /// 正在执行的 Proposal Id
    #[clap(long)]
    pub(crate) proposal_id: u64,
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
    #[clap(flatten)]
    pub(crate) compile_proposal_args: CompileScriptFunction,
}

#[async_trait]
impl CliCommand<TransactionSummary> for ExecuteProposal {
    fn command_name(&self) -> &'static str {
        "ExecuteProposal"
    }

    async fn execute(mut self) -> CliTypedResult<TransactionSummary> {
        let (bytecode, _script_hash) = self.compile_proposal_args.compile(
            &DiagWriter::stderr(),
            "ExecuteProposal",
            self.txn_options.prompt_options,
        )?;
        // 待办：检查 hash，避免无效的往返请求？

        let args = vec![TransactionArgument::U64(self.proposal_id)];
        let txn = TransactionPayload::Script(Script::new(bytecode, vec![], args));

        self.txn_options
            .submit_transaction(txn)
            .await
            .map(TransactionSummary::from)
    }
}

/// 生成 package 升级提案脚本。
#[derive(Parser)]
pub struct GenerateUpgradeProposal {
    /// 该提案所针对账户的地址。
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub(crate) account: AccountAddress,

    /// 生成提案的保存位置
    #[clap(long, value_parser, default_value = "proposal.move")]
    pub(crate) output: PathBuf,

    /// 该 package 中要包含的 artifact。可为 `none`、`sparse` 或 `all`。
    /// `none` 是最紧凑的形式，但无法从链上重建源码 package；`sparse` 是重建
    /// 源码 package 所需的最小 artifact 集；`all` 包含所有可用 artifact。
    /// 选择包含哪些 artifact 会显著影响发布大小及 gas 成本：`none` 仅为 bytecode
    /// 大小；`sparse` 约为其 2 倍；`all` 约为其 3-4 倍。
    #[clap(long, default_value_t = IncludedArtifacts::Sparse)]
    pub(crate) included_artifacts: IncludedArtifacts,

    /// 默认生成 mainnet 治理提案脚本，或生成 testnet 升级脚本。
    #[clap(long)]
    pub(crate) testnet: bool,

    #[clap(long, default_value = "")]
    pub(crate) next_execution_hash: String,

    #[clap(flatten)]
    pub(crate) move_options: MovePackageOptions,
}

#[async_trait]
impl CliCommand<()> for GenerateUpgradeProposal {
    fn command_name(&self) -> &'static str {
        "GenerateUpgradeProposal"
    }

    async fn execute(self) -> CliTypedResult<()> {
        let GenerateUpgradeProposal {
            move_options,
            account,
            included_artifacts,
            output,
            testnet,
            next_execution_hash,
        } = self;
        let package_path = move_options.get_package_path()?;
        let options = included_artifacts.build_options(&move_options)?;
        let package = BuiltPackage::build(package_path, options)?;
        let release = new_release_package(package)?;

        // 如果正在 testnet 上生成单步提案
        if testnet && next_execution_hash.is_empty() {
            release.generate_script_proposal_testnet(account, output)?;
            // 如果正在 mainnet 上生成单步提案
        } else if next_execution_hash.is_empty() {
            release.generate_script_proposal(account, output)?;
            // 如果正在生成多步提案
        } else {
            let next_execution_hash_bytes = hex::decode(next_execution_hash)?;
            let next_execution_hash =
                HashValue::from_slice(next_execution_hash_bytes).map_err(|_err| {
                    CliError::CommandArgumentError("Invalid next execution hash".to_string())
                })?;
            release.generate_script_proposal_multi_step(
                account,
                output,
                Some(next_execution_hash),
            )?;
        };
        Ok(())
    }
}

/// 为指定脚本生成 execution hash。
#[derive(Parser)]
pub struct GenerateExecutionHash {
    #[clap(long)]
    pub script_path: Option<PathBuf>,
    #[clap(long)]
    pub framework_local_dir: Option<PathBuf>,
}

impl GenerateExecutionHash {
    pub fn generate_hash(&self) -> CliTypedResult<(Vec<u8>, HashValue)> {
        let framework_local_dir = if self.framework_local_dir.is_some() {
            self.framework_local_dir.clone()
        } else {
            Option::from({
                let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
                path.pop();
                path.pop();
                path.join("aptos-move")
                    .join("framework")
                    .join("aptos-framework")
                    .canonicalize()
                    .map_err(|err| {
                        CliError::IO(
                            format!("Failed to canonicalize aptos framework path: {:?}", path),
                            err,
                        )
                    })?
            })
        };
        CompileScriptFunction {
            script_path: self.script_path.clone(),
            framework_package_args: FrameworkPackageArgs {
                framework_local_dir,
                ..FrameworkPackageArgs::default()
            },
            ..CompileScriptFunction::default()
        }
        .compile(
            &DiagWriter::stderr(),
            "execution_hash",
            PromptOptions::yes(),
        )
    }
}

/// `verify proposal` 的响应
#[derive(Serialize, Deserialize, Debug)]
pub struct VerifyProposalResponse {
    pub verified: bool,
    pub computed_hash: String,
    pub onchain_hash: String,
}

/// 链上 Voting forum 类型
///
/// 待办：移到共享位置
#[derive(Serialize, Deserialize, Debug)]
pub struct VotingForum {
    table_handle: TableHandle,
    events: VotingEvents,
    next_proposal_id: u64,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct VotingEvents {
    create_proposal_events: EventHandle,
    register_forum_events: EventHandle,
    resolve_proposal_events: EventHandle,
    vote_events: EventHandle,
}

/// 从 `ListProposals` 的列表事件中得到的提案摘要
#[derive(Serialize, Deserialize, Debug)]
struct ProposalSummary {
    proposer: AccountAddress,
    stake_pool: AccountAddress,
    proposal_id: u64,
    execution_hash: String,
    proposal_metadata: BTreeMap<String, String>,
}

impl From<CreateProposalFullEvent> for ProposalSummary {
    fn from(event: CreateProposalFullEvent) -> Self {
        let proposal_metadata = event
            .proposal_metadata
            .into_iter()
            .map(|(key, value)| (key, String::from_utf8(value).unwrap()))
            .collect();
        ProposalSummary {
            proposer: event.proposer,
            stake_pool: event.stake_pool,
            proposal_id: event.proposal_id,
            execution_hash: hex::encode(event.execution_hash),
            proposal_metadata,
        }
    }
}

#[derive(Deserialize)]
struct CreateProposalFullEvent {
    proposer: AccountAddress,
    stake_pool: AccountAddress,
    proposal_id: u64,
    execution_hash: Vec<u8>,
    proposal_metadata: Vec<(String, Vec<u8>)>,
}

/// 提案及其验证信息
#[derive(Serialize, Deserialize, Debug)]
pub struct VerifiedProposal {
    metadata_verified: bool,
    actual_metadata_hash: String,
    actual_metadata: Option<String>,
    proposal: Proposal,
}

/// 重新格式化后的类型，提供链上提案的人类可读版本
#[derive(Serialize, Deserialize, Debug)]
pub struct Proposal {
    proposer: AccountAddress,
    metadata: BTreeMap<String, String>,
    creation_time_secs: u64,
    execution_hash: String,
    min_vote_threshold: u128,
    expiration_secs: u64,
    early_resolution_vote_threshold: Option<u128>,
    yes_votes: u128,
    no_votes: u128,
    is_resolved: bool,
    resolution_time_secs: u64,
}

impl From<JsonProposal> for Proposal {
    fn from(proposal: JsonProposal) -> Self {
        let metadata = proposal
            .metadata
            .data
            .into_iter()
            .map(|pair| {
                let value = match pair.key.as_str() {
                    "metadata_hash" => String::from_utf8(pair.value.0)
                        .unwrap_or_else(|_| "Failed to parse utf8".to_string()),
                    "metadata_location" => String::from_utf8(pair.value.0)
                        .unwrap_or_else(|_| "Failed to parse utf8".to_string()),
                    "RESOLVABLE_TIME_METADATA_KEY" => bcs::from_bytes::<u64>(pair.value.inner())
                        .map(|inner| inner.to_string())
                        .unwrap_or_else(|_| "Failed to parse u64".to_string()),
                    _ => pair.value.to_string(),
                };
                (pair.key, value)
            })
            .collect();

        Proposal {
            proposer: proposal.proposer.into(),
            metadata,
            creation_time_secs: proposal.creation_time_secs.into(),
            execution_hash: format!("{:x}", proposal.execution_hash),
            min_vote_threshold: proposal.min_vote_threshold.into(),
            expiration_secs: proposal.expiration_secs.into(),
            early_resolution_vote_threshold: proposal
                .early_resolution_vote_threshold
                .vec
                .first()
                .map(|inner| inner.0),
            yes_votes: proposal.yes_votes.into(),
            no_votes: proposal.no_votes.into(),
            is_resolved: proposal.is_resolved,
            resolution_time_secs: proposal.resolution_time_secs.into(),
        }
    }
}

/// 从 JSON API 读取时使用的临时 JSON 解析版本
#[derive(Serialize, Deserialize, Debug)]
struct JsonProposal {
    creation_time_secs: U64,
    early_resolution_vote_threshold: JsonEarlyResolutionThreshold,
    execution_hash: aptos_rest_client::aptos_api_types::HashValue,
    expiration_secs: U64,
    is_resolved: bool,
    min_vote_threshold: U128,
    no_votes: U128,
    resolution_time_secs: U64,
    yes_votes: U128,
    proposer: Address,
    metadata: JsonMetadata,
}

#[derive(Serialize, Deserialize, Debug)]
struct JsonEarlyResolutionThreshold {
    vec: Vec<U128>,
}

#[derive(Serialize, Deserialize, Debug)]
struct JsonMetadata {
    data: Vec<JsonMetadataPair>,
}

#[derive(Serialize, Deserialize, Debug)]
struct JsonMetadataPair {
    key: String,
    value: HexEncodedBytes,
}
