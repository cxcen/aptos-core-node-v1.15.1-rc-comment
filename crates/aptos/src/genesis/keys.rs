// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{
        types::{CliError, CliTypedResult, OptionalPoolAddressArgs, PromptOptions, RngArgs},
        utils::{
            check_if_file_exists, create_dir_if_not_exist, current_dir, dir_default_to_current,
            read_from_file, write_to_user_only_file,
        },
    },
    genesis::git::{from_yaml, to_yaml, GitOptions, LAYOUT_FILE, OPERATOR_FILE, OWNER_FILE},
    governance::CompileScriptFunction,
    CliCommand,
};
use aptos_genesis::{
    config::{HostAndPort, Layout, OperatorConfiguration, OwnerConfiguration},
    keys::{generate_key_objects, PublicIdentity},
};
use aptos_types::{
    account_address::AccountAddress,
    transaction::{Script, Transaction, WriteSetPayload},
};
use async_trait::async_trait;
use clap::Parser;
use move_core_types::diag_writer::DiagWriter;
use std::path::{Path, PathBuf};

const PRIVATE_KEYS_FILE: &str = "private-keys.yaml";
pub const PUBLIC_KEYS_FILE: &str = "public-keys.yaml";
const VALIDATOR_FILE: &str = "validator-identity.yaml";
const VFN_FILE: &str = "validator-full-node-identity.yaml";

/// 为新 validator 生成密钥
///
/// 为 validator 生成 account key、consensus key 和 network key。
/// 这些密钥用于在网络中运行 validator 或 operator。
#[derive(Parser)]
pub struct GenerateKeys {
    /// 密钥文件的输出目录
    #[clap(long, value_parser)]
    pub(crate) output_dir: Option<PathBuf>,

    #[clap(flatten)]
    pub(crate) pool_address_args: OptionalPoolAddressArgs,
    #[clap(flatten)]
    pub(crate) prompt_options: PromptOptions,
    #[clap(flatten)]
    pub rng_args: RngArgs,
}

#[async_trait]
impl CliCommand<Vec<PathBuf>> for GenerateKeys {
    fn command_name(&self) -> &'static str {
        "GenerateKeys"
    }

    async fn execute(self) -> CliTypedResult<Vec<PathBuf>> {
        let output_dir = dir_default_to_current(self.output_dir.clone())?;

        let private_keys_file = output_dir.join(PRIVATE_KEYS_FILE);
        let public_keys_file = output_dir.join(PUBLIC_KEYS_FILE);
        let validator_file = output_dir.join(VALIDATOR_FILE);
        let vfn_file = output_dir.join(VFN_FILE);
        check_if_file_exists(private_keys_file.as_path(), self.prompt_options)?;
        check_if_file_exists(public_keys_file.as_path(), self.prompt_options)?;
        check_if_file_exists(validator_file.as_path(), self.prompt_options)?;
        check_if_file_exists(vfn_file.as_path(), self.prompt_options)?;

        let mut key_generator = self.rng_args.key_generator()?;
        let (mut validator_blob, mut vfn_blob, private_identity, public_identity) =
            generate_key_objects(&mut key_generator)?;

        // 允许 owner 与 operator 不同
        if let Some(pool_address) = self.pool_address_args.pool_address {
            validator_blob.account_address = Some(pool_address);
            vfn_blob.account_address = Some(pool_address);
        }

        // 如果目录不存在则创建
        create_dir_if_not_exist(output_dir.as_path())?;

        write_to_user_only_file(
            private_keys_file.as_path(),
            PRIVATE_KEYS_FILE,
            to_yaml(&private_identity)?.as_bytes(),
        )?;
        write_to_user_only_file(
            public_keys_file.as_path(),
            PUBLIC_KEYS_FILE,
            to_yaml(&public_identity)?.as_bytes(),
        )?;
        write_to_user_only_file(
            validator_file.as_path(),
            VALIDATOR_FILE,
            to_yaml(&validator_blob)?.as_bytes(),
        )?;
        write_to_user_only_file(vfn_file.as_path(), VFN_FILE, to_yaml(&vfn_blob)?.as_bytes())?;
        Ok(vec![
            public_keys_file,
            private_keys_file,
            validator_file,
            vfn_file,
        ])
    }
}

/// 为单个 validator 设置配置
///
/// 这会在 git repository 中设置单个 validator 的配置。
/// 预期参与 genesis 的每个 validator 都需要运行一次。
#[derive(Parser)]
pub struct SetValidatorConfiguration {
    /// 该 validator 的名称
    #[clap(long)]
    pub(crate) username: String,

    /// 该 validator 的 host 和 port 对，例如 127.0.0.1:6180 或 aptoslabs.com:6180
    #[clap(long)]
    pub(crate) validator_host: HostAndPort,

    /// 该 fullnode 的 host 和 port 对，例如 127.0.0.1:6180 或 aptoslabs.com:6180
    #[clap(long)]
    pub(crate) full_node_host: Option<HostAndPort>,

    /// 用于质押分配的 stake amount
    #[clap(long, default_value_t = 1)]
    pub(crate) stake_amount: u64,

    /// 支付给 operator 的佣金比例
    ///
    /// 这是 0% 到 100% 之间的百分比
    #[clap(long, default_value_t = 0)]
    pub(crate) commission_percentage: u64,

    /// 该 validator 是否加入 genesis validator set
    ///
    /// 如果设置，则该 validator 会在 genesis 时已位于 validator set 中
    #[clap(long)]
    pub(crate) join_during_genesis: bool,

    /// 由 GenerateKeys 生成的 private identity 路径
    #[clap(long, value_parser)]
    pub(crate) owner_public_identity_file: Option<PathBuf>,

    /// 该 operator public identity 路径，默认使用 owner identity
    #[clap(long, value_parser)]
    pub(crate) operator_public_identity_file: Option<PathBuf>,

    /// 该 voter public identity 路径，默认使用 owner identity
    #[clap(long, value_parser)]
    pub(crate) voter_public_identity_file: Option<PathBuf>,

    #[clap(flatten)]
    pub(crate) git_options: GitOptions,
}

#[async_trait]
impl CliCommand<()> for SetValidatorConfiguration {
    fn command_name(&self) -> &'static str {
        "SetValidatorConfiguration"
    }

    async fn execute(self) -> CliTypedResult<()> {
        // 加载 owner
        let owner_keys_file = if let Some(owner_keys_file) = self.owner_public_identity_file {
            owner_keys_file
        } else {
            current_dir()?.join(PUBLIC_KEYS_FILE)
        };
        let owner_identity = read_public_identity_file(owner_keys_file.as_path())?;

        // 加载 voter
        let voter_identity = if let Some(voter_keys_file) = self.voter_public_identity_file {
            read_public_identity_file(voter_keys_file.as_path())?
        } else {
            owner_identity.clone()
        };

        // 加载 operator
        let (operator_identity, operator_keys_file) =
            if let Some(operator_keys_file) = self.operator_public_identity_file {
                (
                    read_public_identity_file(operator_keys_file.as_path())?,
                    operator_keys_file,
                )
            } else {
                (owner_identity.clone(), owner_keys_file)
            };

        // 提取可能存在的可选字段
        let consensus_public_key =
            if let Some(consensus_public_key) = operator_identity.consensus_public_key {
                consensus_public_key
            } else {
                return Err(CliError::CommandArgumentError(format!(
                    "Failed to read consensus public key from public identity file {}",
                    operator_keys_file.display()
                )));
            };

        let validator_network_public_key = if let Some(validator_network_public_key) =
            operator_identity.validator_network_public_key
        {
            validator_network_public_key
        } else {
            return Err(CliError::CommandArgumentError(format!(
                "Failed to read validator network public key from public identity file {}",
                operator_keys_file.display()
            )));
        };

        let consensus_proof_of_possession = if let Some(consensus_proof_of_possession) =
            operator_identity.consensus_proof_of_possession
        {
            consensus_proof_of_possession
        } else {
            return Err(CliError::CommandArgumentError(format!(
                "Failed to read consensus proof of possession from public identity file {}",
                operator_keys_file.display()
            )));
        };

        // 只有存在 full node 时才添加 public key
        let full_node_network_public_key = if self.full_node_host.is_some() {
            operator_identity.full_node_network_public_key
        } else {
            None
        };

        // 构建 operator 配置文件
        let operator_config = OperatorConfiguration {
            operator_account_address: operator_identity.account_address.into(),
            operator_account_public_key: operator_identity.account_public_key.clone(),
            consensus_public_key,
            consensus_proof_of_possession,
            validator_network_public_key,
            validator_host: self.validator_host,
            full_node_network_public_key,
            full_node_host: self.full_node_host,
        };

        let owner_config = OwnerConfiguration {
            owner_account_address: owner_identity.account_address.into(),
            owner_account_public_key: owner_identity.account_public_key,
            voter_account_address: voter_identity.account_address.into(),
            voter_account_public_key: voter_identity.account_public_key,
            operator_account_address: operator_identity.account_address.into(),
            operator_account_public_key: operator_identity.account_public_key,
            stake_amount: self.stake_amount,
            commission_percentage: self.commission_percentage,
            join_during_genesis: self.join_during_genesis,
        };

        let directory = PathBuf::from(&self.username);
        let operator_file = directory.join(OPERATOR_FILE);
        let owner_file = directory.join(OWNER_FILE);

        let git_client = self.git_options.get_client()?;
        git_client.put(operator_file.as_path(), &operator_config)?;
        git_client.put(owner_file.as_path(), &owner_config)
    }
}

pub fn read_public_identity_file(public_identity_file: &Path) -> CliTypedResult<PublicIdentity> {
    let bytes = read_from_file(public_identity_file)?;
    from_yaml(&String::from_utf8(bytes).map_err(CliError::from)?)
}

/// 生成 Layout 模板文件
///
/// 这会为 genesis 生成带有默认值的 layout 模板文件。
/// 启动新链时，应仔细评估并选择这些默认值。
#[derive(Parser)]
pub struct GenerateLayoutTemplate {
    /// 输出 layout 模板的路径
    #[clap(long, value_parser, default_value = LAYOUT_FILE)]
    pub(crate) output_file: PathBuf,

    #[clap(flatten)]
    pub(crate) prompt_options: PromptOptions,
}

#[async_trait]
impl CliCommand<()> for GenerateLayoutTemplate {
    fn command_name(&self) -> &'static str {
        "GenerateLayoutTemplate"
    }

    async fn execute(self) -> CliTypedResult<()> {
        check_if_file_exists(self.output_file.as_path(), self.prompt_options)?;
        let layout = Layout::default();

        write_to_user_only_file(
            self.output_file.as_path(),
            &self.output_file.display().to_string(),
            to_yaml(&layout)?.as_bytes(),
        )
    }
}

/// 生成 WriteSet genesis
///
/// 这会编译 Move 脚本，并从该脚本生成 writeset。
#[derive(Parser)]
pub struct GenerateAdminWriteSet {
    /// 输出 genesis 文件的路径
    #[clap(long, value_parser)]
    pub(crate) output_file: PathBuf,

    /// 执行该脚本的账户地址。
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub(crate) execute_as: AccountAddress,

    #[clap(flatten)]
    pub(crate) compile_proposal_args: CompileScriptFunction,

    #[clap(flatten)]
    pub(crate) prompt_options: PromptOptions,
}

#[async_trait]
impl CliCommand<()> for GenerateAdminWriteSet {
    fn command_name(&self) -> &'static str {
        "GenerateAdminWriteSet"
    }

    async fn execute(self) -> CliTypedResult<()> {
        check_if_file_exists(self.output_file.as_path(), self.prompt_options)?;
        let (bytecode, _script_hash) = self.compile_proposal_args.compile(
            &DiagWriter::stderr(),
            "GenerateAdminWriteSet",
            self.prompt_options,
        )?;

        let txn = Transaction::GenesisTransaction(WriteSetPayload::Script {
            execute_as: self.execute_as,
            script: Script::new(bytecode, vec![], vec![]),
        });

        write_to_user_only_file(
            self.output_file.as_path(),
            &self.output_file.display().to_string(),
            &bcs::to_bytes(&txn).map_err(CliError::from)?,
        )
    }
}
