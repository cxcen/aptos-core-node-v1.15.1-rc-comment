// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::types::TransactionOptionsExt,
    governance::{utils::*, *},
};
use clap::Subcommand;

/// 用于 delegation pool 链上治理的工具
///
/// 此工具允许在 delegation pool 中拥有质押的投票者提交提案或对提案投票。
#[derive(Subcommand)]
pub enum DelegationPoolTool {
    Propose(SubmitProposal),
    Vote(SubmitVote),
}

impl DelegationPoolTool {
    pub async fn execute(self) -> CliResult {
        use DelegationPoolTool::*;
        match self {
            Propose(tool) => tool.execute_serialized().await,
            Vote(tool) => tool.execute_serialized().await,
        }
    }
}

/// 提交治理提案
///
/// 只有当该 delegation pool 的剩余锁定期长于提案持续时间，
/// 且你拥有足够 voting power 达到最低提案门槛时，才能提交提案。
/// 如果使用尚未启用 partial governance voting 的 delegation pool 投票，
/// 此命令会为你启用它。
#[derive(Parser)]
pub struct SubmitProposal {
    /// 用于提交提案的 delegation pool 地址。
    #[clap(long)]
    delegation_pool_address: AccountAddress,
    #[clap(flatten)]
    pub(crate) args: SubmitProposalArgs,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ProposalSubmissionSummary {
    proposal_id: Option<u64>,
    txn_summaries: Vec<TransactionSummary>,
}

#[async_trait]
impl CliCommand<ProposalSubmissionSummary> for SubmitProposal {
    fn command_name(&self) -> &'static str {
        "SubmitDelegationPoolProposal"
    }

    async fn execute(mut self) -> CliTypedResult<ProposalSubmissionSummary> {
        let mut summaries = vec![];
        if let Some(txn_summary) = delegation_pool_governance_precheck(
            &self.args.txn_options,
            self.delegation_pool_address,
        )
        .await?
        {
            summaries.push(txn_summary);
        };
        // 验证提案 metadata
        let (script_hash, metadata_hash) = self.args.compile_proposals().await?;
        prompt_yes_with_override(
            "Do you want to submit this proposal?",
            self.args.txn_options.prompt_options,
        )?;

        let txn: Transaction = self
            .args
            .txn_options
            .submit_transaction(aptos_stdlib::delegation_pool_create_proposal(
                self.delegation_pool_address,
                script_hash.to_vec(),
                self.args.metadata_url.to_string().as_bytes().to_vec(),
                metadata_hash.to_hex().as_bytes().to_vec(),
                self.args.is_multi_step,
            ))
            .await?;
        let proposal_id = extract_proposal_id(&txn)?;
        summaries.push(TransactionSummary::from(&txn));
        Ok(ProposalSubmissionSummary {
            proposal_id,
            txn_summaries: summaries,
        })
    }
}

/// 对提案提交投票
///
/// 只有当前开放投票的提案才能投票。可用 `--yes` 投赞成票，
/// 用 `--no` 投反对票。如果使用尚未启用 partial governance voting 的
/// 使用 delegation pool 投票时，此命令会为你启用它。
#[derive(Parser)]
pub struct SubmitVote {
    /// 用于投票的 delegation pool 地址。
    #[clap(long)]
    delegation_pool_address: AccountAddress,

    #[clap(flatten)]
    pub(crate) args: SubmitVoteArgs,
}

#[async_trait]
impl CliCommand<Vec<TransactionSummary>> for SubmitVote {
    fn command_name(&self) -> &'static str {
        "SubmitDelegationPoolVote"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<TransactionSummary>> {
        // 该 vote 选项是一个组，因此 yes 和 no 中只能有一个为 true。
        let vote = self.args.yes;
        let mut summaries: Vec<TransactionSummary> = vec![];
        if let Some(txn_summary) = delegation_pool_governance_precheck(
            &self.args.txn_options,
            self.delegation_pool_address,
        )
        .await?
        {
            summaries.push(txn_summary);
        };

        let client = &self
            .args
            .txn_options
            .rest_options
            .client(&self.args.txn_options.profile_options)?;
        let voter_address = self.args.txn_options.profile_options.account_address()?;
        let remaining_voting_power = get_remaining_voting_power(
            client,
            self.delegation_pool_address,
            voter_address,
            self.args.proposal_id,
        )
        .await?;
        if remaining_voting_power == 0 {
            return Err(CliError::CommandArgumentError(
                "Voter has no voting power left on this proposal".to_string(),
            ));
        };
        let voting_power =
            check_remaining_voting_power(remaining_voting_power, self.args.voting_power);
        prompt_yes_with_override(
            &format!(
                "Vote {} with voting power = {} from stake pool {} on proposal {}?",
                vote_to_string(vote),
                voting_power,
                self.delegation_pool_address,
                self.args.proposal_id,
            ),
            self.args.txn_options.prompt_options,
        )?;
        summaries.push(
            self.args
                .txn_options
                .submit_transaction(aptos_stdlib::delegation_pool_vote(
                    self.delegation_pool_address,
                    self.args.proposal_id,
                    voting_power,
                    vote,
                ))
                .await
                .map(TransactionSummary::from)?,
        );

        Ok(summaries)
    }
}

/// 在任何 delegation pool 治理操作前预检查 feature flag 是否启用。
/// 同时检查该 delegation pool 是否已启用 partial governance voting；
/// 若未启用，则发送交易启用它。
async fn delegation_pool_governance_precheck(
    txn_options: &TransactionOptions,
    pool_address: AccountAddress,
) -> CliTypedResult<Option<TransactionSummary>> {
    let client = &txn_options
        .rest_options
        .client(&txn_options.profile_options)?;
    if !is_partial_governance_voting_enabled(client).await? {
        return Err(CliError::CommandArgumentError(
            "Partial governance voting feature flag is not enabled".to_string(),
        ));
    };
    if !is_delegation_pool_partial_governance_voting_enabled(client).await? {
        return Err(CliError::CommandArgumentError(
            "Delegation pool partial governance voting feature flag is not enabled".to_string(),
        ));
    };
    if is_partial_governance_voting_enabled_for_delegation_pool(client, pool_address).await? {
        Ok(None)
    } else {
        println!("Partial governance voting for delegation pool {} hasn't been enabled yet. Enabling it now...",
                 pool_address);
        let txn_summary = txn_options
            .submit_transaction(
                aptos_stdlib::delegation_pool_enable_partial_governance_voting(pool_address),
            )
            .await
            .map(TransactionSummary::from)?;
        Ok(Some(txn_summary))
    }
}

async fn is_partial_governance_voting_enabled_for_delegation_pool(
    client: &Client,
    pool_address: AccountAddress,
) -> CliTypedResult<bool> {
    let response = client
        .view_bcs_with_json_response(
            &ViewFunction {
                module: ModuleId::new(
                    AccountAddress::ONE,
                    ident_str!("delegation_pool").to_owned(),
                ),
                function: ident_str!("partial_governance_voting_enabled").to_owned(),
                ty_args: vec![],
                args: vec![bcs::to_bytes(&pool_address).unwrap()],
            },
            None,
        )
        .await?;
    response.inner()[0].as_bool().ok_or_else(|| {
        CliError::UnexpectedError(
            "Unexpected response from node when checking if partial governance_voting is \
        enabled for delegation pool"
                .to_string(),
        )
    })
}

async fn get_remaining_voting_power(
    client: &Client,
    pool_address: AccountAddress,
    voter_address: AccountAddress,
    proposal_id: u64,
) -> CliTypedResult<u64> {
    let response = client
        .view_bcs_with_json_response(
            &ViewFunction {
                module: ModuleId::new(
                    AccountAddress::ONE,
                    ident_str!("delegation_pool").to_owned(),
                ),
                function: ident_str!("calculate_and_update_remaining_voting_power").to_owned(),
                ty_args: vec![],
                args: vec![
                    bcs::to_bytes(&pool_address).unwrap(),
                    bcs::to_bytes(&voter_address).unwrap(),
                    bcs::to_bytes(&proposal_id).unwrap(),
                ],
            },
            None,
        )
        .await?;
    let remaining_voting_power_str = response.inner()[0].as_str().ok_or_else(|| {
        CliError::UnexpectedError(format!(
            "Unexpected response from node when getting remaining voting power of {}\
        in delegation pool {}",
            pool_address, voter_address
        ))
    })?;
    remaining_voting_power_str.parse().map_err(|err| {
        CliError::UnexpectedError(format!(
            "Unexpected response from node when getting remaining voting power of {}\
        in delegation pool {}: {}",
            pool_address, voter_address, err
        ))
    })
}
