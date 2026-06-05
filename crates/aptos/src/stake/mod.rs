// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{
        types::{
            CliCommand, CliError, CliResult, CliTypedResult, TransactionOptions,
            TransactionOptionsExt, TransactionSummary,
        },
        utils::prompt_yes_with_override,
    },
    node::{get_stake_pools, StakePoolType},
};
use aptos_cached_packages::aptos_stdlib;
use aptos_types::{
    account_address::{
        create_vesting_contract_address, default_stake_pool_address, AccountAddress,
    },
    vesting::VestingAdminStore,
};
use async_trait::async_trait;
use clap::Parser;

/// 用于操作质押和质押池的工具
///
#[derive(Parser)]
pub enum StakeTool {
    AddStake(AddStake),
    CreateStakingContract(CreateStakingContract),
    DistributeVestedCoins(DistributeVestedCoins),
    IncreaseLockup(IncreaseLockup),
    InitializeStakeOwner(InitializeStakeOwner),
    RequestCommission(RequestCommission),
    SetDelegatedVoter(SetDelegatedVoter),
    SetOperator(SetOperator),
    UnlockStake(UnlockStake),
    UnlockVestedCoins(UnlockVestedCoins),
    WithdrawStake(WithdrawStake),
}

impl StakeTool {
    pub async fn execute(self) -> CliResult {
        use StakeTool::*;
        match self {
            AddStake(tool) => tool.execute_serialized().await,
            CreateStakingContract(tool) => tool.execute_serialized().await,
            DistributeVestedCoins(tool) => tool.execute_serialized().await,
            IncreaseLockup(tool) => tool.execute_serialized().await,
            InitializeStakeOwner(tool) => tool.execute_serialized().await,
            RequestCommission(tool) => tool.execute_serialized().await,
            SetDelegatedVoter(tool) => tool.execute_serialized().await,
            SetOperator(tool) => tool.execute_serialized().await,
            UnlockStake(tool) => tool.execute_serialized().await,
            UnlockVestedCoins(tool) => tool.execute_serialized().await,
            WithdrawStake(tool) => tool.execute_serialized().await,
        }
    }
}

/// 向质押池添加 APT
///
/// 此命令允许质押池所有者向自己的质押中添加 APT。
#[derive(Parser)]
pub struct AddStake {
    /// 要添加到质押中的 Octas (10^-8 APT) 数量
    #[clap(long)]
    pub amount: u64,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<Vec<TransactionSummary>> for AddStake {
    fn command_name(&self) -> &'static str {
        "AddStake"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<TransactionSummary>> {
        let client = self
            .txn_options
            .rest_options
            .client(&self.txn_options.profile_options)?;
        let amount = self.amount;
        let owner_address = self.txn_options.sender_address()?;
        let mut transaction_summaries: Vec<TransactionSummary> = vec![];

        let stake_pool_results = get_stake_pools(&client, owner_address).await?;
        for stake_pool in stake_pool_results {
            match stake_pool.pool_type {
                StakePoolType::Direct => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::stake_add_stake(amount))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::StakingContract => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::staking_contract_add_stake(
                                stake_pool.operator_address,
                                amount,
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::Vesting => {
                    return Err(CliError::UnexpectedError(
                        "Adding stake is not supported for vesting contracts".into(),
                    ))
                },
            }
        }
        Ok(transaction_summaries)
    }
}

/// 解锁质押池中已质押的 APT
///
/// 只有不再受锁定期约束的 APT coin 才能解锁
#[derive(Parser)]
pub struct UnlockStake {
    /// 要解锁的 Octas (10^-8 APT) 数量
    #[clap(long)]
    pub amount: u64,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<Vec<TransactionSummary>> for UnlockStake {
    fn command_name(&self) -> &'static str {
        "UnlockStake"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<TransactionSummary>> {
        let client = self
            .txn_options
            .rest_options
            .client(&self.txn_options.profile_options)?;
        let amount = self.amount;
        let owner_address = self.txn_options.sender_address()?;
        let mut transaction_summaries: Vec<TransactionSummary> = vec![];

        let stake_pool_results = get_stake_pools(&client, owner_address).await?;
        for stake_pool in stake_pool_results {
            match stake_pool.pool_type {
                StakePoolType::Direct => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::stake_unlock(amount))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::StakingContract => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::staking_contract_unlock_stake(
                                stake_pool.operator_address,
                                amount,
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::Vesting => {
                    return Err(CliError::UnexpectedError(
                        "Unlocking stake is not supported for vesting contracts".into(),
                    ))
                },
            }
        }
        Ok(transaction_summaries)
    }
}

/// 从质押池提取已解锁的已质押 APT
///
/// 这允许用户将质押提回自己的 CoinStore。
/// 调用 `WithdrawStake` 前必须先调用 `UnlockStake`。
#[derive(Parser)]
pub struct WithdrawStake {
    /// 要提取的 Octas (10^-8 APT) 数量。
    /// 这只适用于所有者账户直接拥有的质押池，而不适用于通过 staking contract
    /// 持有的质押池。后一种情况下，发起提取时会分发所有 coin
    #[clap(long)]
    pub amount: u64,

    #[clap(flatten)]
    pub(crate) node_op_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<Vec<TransactionSummary>> for WithdrawStake {
    fn command_name(&self) -> &'static str {
        "WithdrawStake"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<TransactionSummary>> {
        let client = self
            .node_op_options
            .rest_options
            .client(&self.node_op_options.profile_options)?;
        let amount = self.amount;
        let owner_address = self.node_op_options.sender_address()?;
        let mut transaction_summaries: Vec<TransactionSummary> = vec![];

        let stake_pool_results = get_stake_pools(&client, owner_address).await?;
        for stake_pool in stake_pool_results {
            match stake_pool.pool_type {
                StakePoolType::Direct => {
                    transaction_summaries.push(
                        self.node_op_options
                            .submit_transaction(aptos_stdlib::stake_withdraw(amount))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::StakingContract => {
                    transaction_summaries.push(
                        self.node_op_options
                            .submit_transaction(aptos_stdlib::staking_contract_distribute(
                                owner_address,
                                stake_pool.operator_address,
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::Vesting => {
                    return Err(CliError::UnexpectedError(
                        "Stake withdrawal from vesting contract should use distribute-vested-coins"
                            .into(),
                    ))
                },
            }
        }
        Ok(transaction_summaries)
    }
}

/// 延长质押池中所有已质押 APT 的锁定期
///
/// 为了对提案投票，可能需要延长锁定期。
#[derive(Parser)]
pub struct IncreaseLockup {
    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<Vec<TransactionSummary>> for IncreaseLockup {
    fn command_name(&self) -> &'static str {
        "IncreaseLockup"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<TransactionSummary>> {
        let client = self
            .txn_options
            .rest_options
            .client(&self.txn_options.profile_options)?;
        let owner_address = self.txn_options.sender_address()?;
        let mut transaction_summaries: Vec<TransactionSummary> = vec![];

        let stake_pool_results = get_stake_pools(&client, owner_address).await?;
        for stake_pool in stake_pool_results {
            match stake_pool.pool_type {
                StakePoolType::Direct => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::stake_increase_lockup())
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::StakingContract => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::staking_contract_reset_lockup(
                                stake_pool.operator_address,
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::Vesting => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::vesting_reset_lockup(
                                stake_pool.vesting_contract.unwrap(),
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
            }
        }
        Ok(transaction_summaries)
    }
}

/// 初始化质押池所有者
///
/// 初始化质押所有者会增加能力：可将质押池委托给 operator，
/// 或将投票权委托给其他账户。
#[derive(Parser)]
pub struct InitializeStakeOwner {
    /// 初始质押的 Octas (10^-8 APT) 数量
    #[clap(long)]
    pub initial_stake_amount: u64,

    /// 被委托 operator 的 Account Address
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub operator_address: Option<AccountAddress>,

    /// 被委托 voter 的 Account address
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub voter_address: Option<AccountAddress>,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for InitializeStakeOwner {
    fn command_name(&self) -> &'static str {
        "InitializeStakeOwner"
    }

    async fn execute(mut self) -> CliTypedResult<TransactionSummary> {
        let owner_address = self.txn_options.sender_address()?;
        self.txn_options
            .submit_transaction(aptos_stdlib::stake_initialize_stake_owner(
                self.initial_stake_amount,
                self.operator_address.unwrap_or(owner_address),
                self.voter_address.unwrap_or(owner_address),
            ))
            .await
            .map(|inner| inner.into())
    }
}

/// 将 operator 能力委托给其他账户
///
/// 这会把 operator 能力从当前 operator 改为另一个 operator。
/// 默认情况下，质押池的 operator 是质押池所有者
#[derive(Parser)]
pub struct SetOperator {
    /// 被委托 operator 的 Account Address
    ///
    /// 如果未指定，则与所有者相同
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub operator_address: AccountAddress,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<Vec<TransactionSummary>> for SetOperator {
    fn command_name(&self) -> &'static str {
        "SetOperator"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<TransactionSummary>> {
        let client = self
            .txn_options
            .rest_options
            .client(&self.txn_options.profile_options)?;
        let owner_address = self.txn_options.sender_address()?;
        let new_operator_address = self.operator_address;
        let mut transaction_summaries: Vec<TransactionSummary> = vec![];

        let stake_pool_results = get_stake_pools(&client, owner_address).await?;
        for stake_pool in stake_pool_results {
            match stake_pool.pool_type {
                StakePoolType::Direct => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::stake_set_operator(
                                new_operator_address,
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::StakingContract => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(
                                aptos_stdlib::staking_contract_switch_operator_with_same_commission(
                                    stake_pool.operator_address,
                                    new_operator_address,
                                ),
                            )
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::Vesting => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(
                                aptos_stdlib::vesting_update_operator_with_same_commission(
                                    stake_pool.vesting_contract.unwrap(),
                                    new_operator_address,
                                ),
                            )
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
            }
        }
        Ok(transaction_summaries)
    }
}

/// 将投票能力委托给其他账户
///
/// 将投票能力从当前 voter 委托给另一个 voter。
/// 默认情况下，质押池的 voter 是质押池所有者
#[derive(Parser)]
pub struct SetDelegatedVoter {
    /// 被委托 voter 的 Account Address
    ///
    /// 如果未指定，则与所有者相同
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub voter_address: AccountAddress,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<Vec<TransactionSummary>> for SetDelegatedVoter {
    fn command_name(&self) -> &'static str {
        "SetDelegatedVoter"
    }

    async fn execute(mut self) -> CliTypedResult<Vec<TransactionSummary>> {
        let client = self
            .txn_options
            .rest_options
            .client(&self.txn_options.profile_options)?;
        let owner_address = self.txn_options.sender_address()?;
        let new_voter_address = self.voter_address;
        let mut transaction_summaries: Vec<TransactionSummary> = vec![];

        let stake_pool_results = get_stake_pools(&client, owner_address).await?;
        for stake_pool in stake_pool_results {
            match stake_pool.pool_type {
                StakePoolType::Direct => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::stake_set_delegated_voter(
                                new_voter_address,
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::StakingContract => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::staking_contract_update_voter(
                                stake_pool.operator_address,
                                new_voter_address,
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
                StakePoolType::Vesting => {
                    transaction_summaries.push(
                        self.txn_options
                            .submit_transaction(aptos_stdlib::vesting_update_voter(
                                stake_pool.vesting_contract.unwrap(),
                                new_voter_address,
                            ))
                            .await
                            .map(|inner| inner.into())?,
                    );
                },
            }
        }
        Ok(transaction_summaries)
    }
}

/// 创建 staking contract 质押池
///
///
#[derive(Parser)]
pub struct CreateStakingContract {
    /// 该 operator 的账户地址
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub operator: AccountAddress,

    /// 被委托 voter 的 Account Address
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub voter: AccountAddress,

    /// 创建 staking contract 时使用的数量
    #[clap(long)]
    pub amount: u64,

    /// 支付给 operator 作为佣金的累计奖励百分比
    #[clap(long)]
    pub commission_percentage: u64,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for CreateStakingContract {
    fn command_name(&self) -> &'static str {
        "CreateStakingContract"
    }

    async fn execute(mut self) -> CliTypedResult<TransactionSummary> {
        let pool_address = default_stake_pool_address(
            self.txn_options.profile_options.account_address()?,
            self.operator,
        );
        prompt_yes_with_override(
            &format!(
                "Creating a new staking contract with pool address 0x{}. Confirm?",
                pool_address
            ),
            self.txn_options.prompt_options,
        )?;

        self.txn_options
            .submit_transaction(aptos_stdlib::staking_contract_create_staking_contract(
                self.operator,
                self.voter,
                self.amount,
                self.commission_percentage,
                vec![],
            ))
            .await
            .map(|inner| inner.into())
    }
}

/// 从 vesting 中分发已完全解锁的 coin
///
/// 将 vesting contract 中已完全解锁的 coin（奖励和/或已归属 coin）分发给股东。
#[derive(Parser)]
pub struct DistributeVestedCoins {
    /// 该 vesting contract 管理员的地址。
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub admin_address: AccountAddress,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for DistributeVestedCoins {
    fn command_name(&self) -> &'static str {
        "DistributeVestedCoins"
    }

    async fn execute(mut self) -> CliTypedResult<TransactionSummary> {
        let vesting_contract_address = create_vesting_contract_address(self.admin_address, 0, &[]);
        self.txn_options
            .submit_transaction(aptos_stdlib::vesting_distribute(vesting_contract_address))
            .await
            .map(|inner| inner.into())
    }
}

/// 解锁已归属 coin
///
/// 根据 vesting contract 的计划解锁已归属 coin。
/// 这也会解锁所有累计质押奖励，并先向 vesting contract 质押池的 operator 支付佣金。
///
/// 已解锁的归属 token 和质押奖励仍受质押锁定期约束，
/// 必须等锁定期到期后才能提取。
#[derive(Parser)]
pub struct UnlockVestedCoins {
    /// 该 vesting contract 管理员的地址。
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub admin_address: AccountAddress,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for UnlockVestedCoins {
    fn command_name(&self) -> &'static str {
        "UnlockVestedCoins"
    }

    async fn execute(mut self) -> CliTypedResult<TransactionSummary> {
        let vesting_contract_address = create_vesting_contract_address(self.admin_address, 0, &[]);
        self.txn_options
            .submit_transaction(aptos_stdlib::vesting_vest(vesting_contract_address))
            .await
            .map(|inner| inner.into())
    }
}

/// 请求领取运行质押池产生的佣金
///
/// 允许 operator 或所有者请求领取运行质押池产生的佣金
/// （仅当 staker 设置了 staking contract 时）。
/// 该佣金会在质押池当前锁定期结束后变为可提取。
#[derive(Parser)]
pub struct RequestCommission {
    /// 质押池所有者的地址
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub owner_address: AccountAddress,

    /// 质押池 operator 的地址
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub operator_address: AccountAddress,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for RequestCommission {
    fn command_name(&self) -> &'static str {
        "RequestCommission"
    }

    async fn execute(mut self) -> CliTypedResult<TransactionSummary> {
        let client = self
            .txn_options
            .rest_options
            .client(&self.txn_options.profile_options)?;

        // 如果这是 vesting 质押池，则取回关联的 vesting contract
        let vesting_admin_store = client
            .get_account_resource_bcs::<VestingAdminStore>(
                self.owner_address,
                "0x1::vesting::AdminStore",
            )
            .await;

        // 注意：这只在该 vesting contract 恰好只关联一个 staking contract 时有效
        let staker_address = if let Ok(vesting_admin_store) = vesting_admin_store {
            vesting_admin_store.into_inner().vesting_contracts[0]
        } else {
            self.owner_address
        };
        self.txn_options
            .submit_transaction(aptos_stdlib::staking_contract_request_commission(
                staker_address,
                self.operator_address,
            ))
            .await
            .map(|inner| inner.into())
    }
}
