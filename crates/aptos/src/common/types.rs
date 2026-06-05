// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// ── 从 aptos-cli-common 重导出 ──
//
// 这些类型过去在本 crate 内重复定义，现在迁移到 `aptos-cli-common`。
// 此处重导出以保持现有 `use crate::common::types::...` 路径继续可用。
pub use aptos_cli_common::{
    // 函数
    account_address_from_auth_key,
    account_address_from_public_key,
    get_mint_site_url,
    load_account_arg,
    load_manifest_account_arg,
    // 选项结构体
    AccountAddressWrapper,
    // 枚举
    AccountType,
    AuthenticationKeyInputOptions,
    // 数据类型
    ChangeSummary,
    // 特征
    CliCommand,
    // 配置类型
    CliConfig,
    // 错误类型
    CliError,
    // 类型别名
    CliResult,
    CliTypedResult,
    ConfigSearchMode,
    EncodingOptions,
    ExtractEd25519PublicKey,
    FaucetOptions,
    GasOptions,
    HardwareWalletOptions,
    KeyType,
    MoveManifestAccountWrapper,
    MultisigAccount,
    MultisigAccountWithSequenceNumber,
    OptionalPoolAddressArgs,
    ParseEd25519PrivateKey,
    PoolAddressArgs,
    PrivateKeyInputOptions,
    ProfileConfig,
    ProfileOptions,
    ProfileSummary,
    PromptOptions,
    PublicKeyInputOptions,
    ReplayProtectionType,
    RestOptions,
    RngArgs,
    SaveFile,
    TransactionOptions,
    TransactionSummary,
    // 常量
    ACCEPTED_CLOCK_SKEW_US,
    APTOS_FOLDER_GIT_IGNORE,
    CONFIG_FOLDER,
    DEFAULT_EXPIRATION_SECS,
    DEFAULT_PROFILE,
    GIT_IGNORE,
    MOVE_FOLDER_GIT_IGNORE,
    US_IN_SECS,
};
use aptos_cli_common::{
    explorer_transaction_link, get_account_with_state, get_auth_key, get_sequence_number,
    prompt_yes_with_override, Network,
};
use aptos_crypto::ed25519::Ed25519Signature;
use aptos_global_constants::adjust_gas_headroom;
use aptos_rest_client::{aptos_api_types::ViewFunction, Transaction};
use aptos_sdk::{
    transaction_builder::TransactionFactory,
    types::{HardwareWalletAccount, HardwareWalletType, LocalAccount, TransactionSigner},
};
use aptos_transaction_simulation::SimulationStateStore;
use aptos_transaction_simulation_session::Session;
use aptos_types::{
    account_config::AccountResource,
    chain_id::ChainId,
    transaction::{authenticator::AuthenticationKey, SignedTransaction, TransactionPayload},
};
use async_trait::async_trait;
use move_core_types::account_address::AccountAddress;
use std::{
    cmp::max,
    convert::TryFrom,
    time::{SystemTime, UNIX_EPOCH},
};

/// full Aptos CLI 使用的 user-agent 字符串。
pub const USER_AGENT: &str = concat!("aptos-cli/", env!("CARGO_PKG_VERSION"));

// ── TransactionOptions 扩展 trait ──
//
// 这些方法保留在 full `aptos` CLI crate 中，因为它们依赖 debugger、session 和 SDK signer
// 等较重 crate，`aptos-cli-common` 有意不引入这些依赖。这里提供链上提交、本地 session
// 和 view function 支持。

#[async_trait]
pub trait TransactionOptionsExt {
    /// 向链上提交交易，并返回已确认的 `Transaction`。
    async fn submit_transaction(&self, payload: TransactionPayload) -> CliTypedResult<Transaction>;

    /// 通过 REST API 读取账号的 authentication key。
    async fn auth_key(&self, sender_address: AccountAddress) -> CliTypedResult<AuthenticationKey>;

    /// 读取 sequence number，或从本地 session 推导。
    async fn sequence_number(&self, sender_address: AccountAddress) -> CliTypedResult<u64>;

    /// 执行 view function 并返回 JSON 结果。
    async fn view(&self, payload: ViewFunction) -> CliTypedResult<Vec<serde_json::Value>>;
}

#[async_trait]
impl TransactionOptionsExt for TransactionOptions {
    async fn submit_transaction(&self, payload: TransactionPayload) -> CliTypedResult<Transaction> {
        let client = self.rest_client()?;
        let (sender_public_key, sender_address) = self.get_public_key_and_address()?;

        // 自动估算 gas unit price 时，需要用户确认最终可能支付的价格。
        let ask_to_confirm_price;
        let gas_unit_price = if let Some(gas_unit_price) = self.gas_options.gas_unit_price {
            ask_to_confirm_price = false;
            gas_unit_price
        } else {
            let gas_unit_price = client.estimate_gas_price().await?.into_inner().gas_estimate;

            ask_to_confirm_price = true;
            gas_unit_price
        };

        // 从链上账号资源读取 sequence number；CLI 不自行绕过重放保护。
        let (account, state) = get_account_with_state(&client, sender_address).await?;
        let sequence_number = account.sequence_number;

        // 读取本地时间，并检查与链上时间的偏移是否在预期范围内。
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| CliError::UnexpectedError(err.to_string()))?
            .as_secs();
        let now_usecs = now * US_IN_SECS;

        // 本地时钟明显落后链上时间时提醒用户；实时钟与链上时间总会有少量延迟。
        if now_usecs < state.timestamp_usecs - ACCEPTED_CLOCK_SKEW_US {
            eprintln!("Local clock is is skewed from blockchain clock.  Clock is more than {} seconds behind the blockchain {}", ACCEPTED_CLOCK_SKEW_US, state.timestamp_usecs / US_IN_SECS );
        }
        let expiration_time_secs = now + self.gas_options.expiration_secs;

        let chain_id = ChainId::new(state.chain_id);
        // TODO: 对比当前私钥和 auth key，并提供更清晰的错误信息。

        let max_gas = if let Some(max_gas) = self.gas_options.max_gas {
            // 若 gas unit price 来自估算，则让用户确认；显式指定时视为用户已选择预算。
            if ask_to_confirm_price {
                let message = format!("Do you want to submit transaction for a maximum of {} Octas at a gas unit price of {} Octas?",  max_gas * gas_unit_price, gas_unit_price);
                prompt_yes_with_override(&message, self.prompt_options)?;
            }
            max_gas
        } else {
            let transaction_factory =
                TransactionFactory::new(chain_id).with_gas_unit_price(gas_unit_price);

            let txn_builder = transaction_factory
                .payload(payload.clone())
                .sender(sender_address)
                .sequence_number(sequence_number)
                .expiration_timestamp_secs(expiration_time_secs);

            let unsigned_transaction = if self.replay_protection_type == ReplayProtectionType::Nonce
            {
                let mut rng = rand::thread_rng();
                txn_builder
                    .upgrade_payload_with_rng(&mut rng, true, true)
                    .build()
            } else {
                txn_builder.build()
            };

            let signed_transaction = SignedTransaction::new(
                unsigned_transaction,
                sender_public_key.clone(),
                Ed25519Signature::try_from([0u8; 64].as_ref()).unwrap(),
            );

            let txns = client
                .simulate_with_gas_estimation(&signed_transaction, true, false)
                .await?
                .into_inner();
            let simulated_txn = txns.first().unwrap();

            // 模拟失败时不提交交易，直接返回 VM status。
            if !simulated_txn.info.success {
                return Err(CliError::SimulationError(
                    simulated_txn.info.vm_status.clone(),
                ));
            }

            // 在模拟 gas used 基础上增加 headroom。
            let gas_used = simulated_txn.info.gas_used.0;
            // TODO: 移除硬编码 530；它是自动创建 stateless account 时所需的最小 gas units。
            let adjusted_max_gas =
                adjust_gas_headroom(gas_used, max(simulated_txn.request.max_gas_amount.0, 530));

            // 提交前询问用户是否接受估算费用范围。
            let upper_cost_bound = adjusted_max_gas * gas_unit_price;
            let lower_cost_bound = gas_used * gas_unit_price;
            let message = format!(
                    "Do you want to submit a transaction for a range of [{} - {}] Octas at a gas unit price of {} Octas?",
                    lower_cost_bound,
                    upper_cost_bound,
                    gas_unit_price);
            prompt_yes_with_override(&message, self.prompt_options)?;
            adjusted_max_gas
        };

        // 构造最终交易。
        let transaction_factory = TransactionFactory::new(chain_id)
            .with_gas_unit_price(gas_unit_price)
            .with_max_gas_amount(max_gas)
            .with_transaction_expiration_time(self.gas_options.expiration_secs);

        // 根据账号类型选择本地私钥或 Ledger signer 签名。
        let transaction = match self.get_transaction_account_type() {
            Ok(AccountType::Local) => {
                let (private_key, _) = self.get_key_and_address()?;
                let sender_account =
                    &mut LocalAccount::new(sender_address, private_key, sequence_number);
                let mut txn_builder = transaction_factory.payload(payload);
                if self.replay_protection_type == ReplayProtectionType::Nonce {
                    let mut rng = rand::thread_rng();
                    txn_builder = txn_builder.upgrade_payload_with_rng(&mut rng, true, true);
                };
                sender_account.sign_with_transaction_builder(txn_builder)
            },
            Ok(AccountType::HardwareWallet) => {
                let sender_account = &mut HardwareWalletAccount::new(
                    sender_address,
                    sender_public_key,
                    self.profile_options
                        .derivation_path()
                        .expect("derivative path is missing from profile")
                        .unwrap(),
                    HardwareWalletType::Ledger,
                    sequence_number,
                );
                let mut txn_builder = transaction_factory.payload(payload);
                if self.replay_protection_type == ReplayProtectionType::Nonce {
                    let mut rng = rand::thread_rng();
                    txn_builder = txn_builder.upgrade_payload_with_rng(&mut rng, true, true);
                };
                sender_account.sign_with_transaction_builder(txn_builder)?
            },
            Err(err) => return Err(err),
        };

        // 提交交易，并打印便于排障的 explorer 链接。
        client
            .submit_bcs(&transaction)
            .await
            .map_err(|err| CliError::ApiError(err.to_string()))?;
        let transaction_hash = transaction.clone().committed_hash();
        let network = self.profile_options.profile().ok().and_then(|profile| {
            if let Some(network) = profile.network {
                Some(network)
            } else {
                // 从 REST URL 近似推断网络，用于 explorer 链接。
                match profile.rest_url {
                    None => None,
                    Some(url) => {
                        if url.contains("mainnet") {
                            Some(Network::Mainnet)
                        } else if url.contains("testnet") {
                            Some(Network::Testnet)
                        } else if url.contains("devnet") {
                            Some(Network::Devnet)
                        } else if url.contains("localhost") || url.contains("127.0.0.1") {
                            Some(Network::Local)
                        } else {
                            None
                        }
                    },
                }
            }
        });
        eprintln!(
            "Transaction submitted: {}",
            explorer_transaction_link(transaction_hash, network)
        );
        let response = client
            .wait_for_signed_transaction(&transaction)
            .await
            .map_err(|err| CliError::ApiError(err.to_string()))?;

        Ok(response.into_inner())
    }

    /// 按账号地址读取 auth key。
    ///
    /// 这里必须从 REST API 读取链上 auth key，而不是由本地公钥推导；key rotation 后两者可能不同。
    async fn auth_key(&self, sender_address: AccountAddress) -> CliTypedResult<AuthenticationKey> {
        let client = self.rest_client()?;
        get_auth_key(&client, sender_address).await
    }

    async fn sequence_number(&self, sender_address: AccountAddress) -> CliTypedResult<u64> {
        match &self.session {
            None => {
                let client = self.rest_client()?;
                get_sequence_number(&client, sender_address).await
            },
            Some(session_path) => {
                let sess = Session::load(session_path)?;

                let account = sess
                    .state_store()
                    .get_resource::<AccountResource>(sender_address)?;
                let seq_num = account.map(|account| account.sequence_number).unwrap_or(0);

                Ok(seq_num)
            },
        }
    }

    async fn view(&self, payload: ViewFunction) -> CliTypedResult<Vec<serde_json::Value>> {
        match &self.session {
            None => {
                let client = self.rest_client()?;
                Ok(client
                    .view_bcs_with_json_response(&payload, None)
                    .await?
                    .into_inner())
            },

            Some(session_path) => {
                let mut sess = Session::load(session_path)?;
                let output = sess.execute_view_function(
                    payload.module,
                    payload.function,
                    payload.ty_args,
                    payload.args,
                    false,
                    false,
                )?;
                Ok(output)
            },
        }
    }
}
