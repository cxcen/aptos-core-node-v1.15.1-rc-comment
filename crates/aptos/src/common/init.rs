// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::types::FaucetOptions;
use crate::{
    account::key_rotation::lookup_address,
    common::{
        types::{
            account_address_from_public_key, get_mint_site_url, CliCommand, CliConfig, CliError,
            CliTypedResult, ConfigSearchMode, EncodingOptions, HardwareWalletOptions,
            PrivateKeyInputOptions, ProfileConfig, ProfileOptions, PromptOptions, RngArgs,
            DEFAULT_PROFILE,
        },
        utils::{
            explorer_account_link, fund_account, prompt_yes_with_override, read_line,
            strip_private_key_prefix,
        },
    },
};
use aptos_crypto::{ed25519::Ed25519PrivateKey, PrivateKey, ValidCryptoMaterialStringExt};
use aptos_ledger;
use async_trait::async_trait;
use clap::Parser;
use reqwest::Url;
use std::{collections::BTreeMap, str::FromStr};

/// 默认请求 1 APT；实际到账数量可能受 faucet 策略限制。
const NUM_DEFAULT_OCTAS: u64 = 100000000;

/// 初始化当前目录的 Aptos CLI 配置。
///
/// 配置会写入 `.aptos/config.yaml`；该命令只创建/更新本地 profile，并按需调用 faucet。
#[derive(Debug, Parser)]
pub struct InitTool {
    /// 用于填充默认设置的网络。
    ///
    /// 如果要自定义 `rest_url` 和 `faucet_url`，使用 `custom`。
    #[clap(long)]
    pub network: Option<Network>,

    /// 网络中 fullnode 的 REST URL。
    #[clap(long)]
    pub rest_url: Option<Url>,

    #[clap(flatten)]
    pub faucet_options: FaucetOptions,

    /// 对无 faucet 或不希望使用 faucet 的 endpoint 跳过 faucet 配置。
    #[clap(long)]
    pub skip_faucet: bool,

    /// 是否从 Ledger 账号创建 profile。
    ///
    /// 请确保 Ledger 设备已连接并解锁，已安装并打开 Aptos app。
    /// 还必须在设备上启用 "Blind Signing"，CLI 才能请求设备签名交易。
    #[clap(long)]
    pub ledger: bool,

    #[clap(flatten)]
    pub(crate) hardware_wallet_options: HardwareWalletOptions,

    #[clap(flatten)]
    pub rng_args: RngArgs,
    #[clap(flatten)]
    pub(crate) private_key_options: PrivateKeyInputOptions,
    #[clap(flatten)]
    pub(crate) profile_options: ProfileOptions,
    #[clap(flatten)]
    pub(crate) prompt_options: PromptOptions,
    #[clap(flatten)]
    pub(crate) encoding_options: EncodingOptions,
}

#[async_trait]
impl CliCommand<()> for InitTool {
    fn command_name(&self) -> &'static str {
        "AptosInit"
    }

    #[allow(clippy::literal_string_with_formatting_args)]
    async fn execute(self) -> CliTypedResult<()> {
        let mut config = if CliConfig::config_exists(ConfigSearchMode::CurrentDir) {
            CliConfig::load(ConfigSearchMode::CurrentDir)?
        } else {
            CliConfig::default()
        };

        let profile_name = self
            .profile_options
            .profile_name()
            .unwrap_or(DEFAULT_PROFILE);

        // 选择并准备要写入的 profile。
        let mut profile_config = if let Some(profile_config) = config.remove_profile(profile_name) {
            prompt_yes_with_override(&format!("Aptos already initialized for profile {}, do you want to overwrite the existing config?", profile_name), self.prompt_options)?;
            profile_config
        } else {
            ProfileConfig::default()
        };
        eprintln!("Configuring for profile {}", profile_name);

        // 选择网络；非 custom 网络会使用内置 REST/faucet endpoint。
        let network = if let Some(network) = self.network {
            eprintln!("Configuring for network {:?}", network);
            network
        } else {
            eprintln!(
                "Choose network from [devnet, testnet, mainnet, local, custom | defaults to devnet]"
            );
            let input = read_line("network")?;
            let input = input.trim();
            if input.is_empty() {
                eprintln!("No network given, using devnet...");
                Network::Devnet
            } else {
                Network::from_str(input)?
            }
        };

        if network != Network::Custom {
            if self.rest_url.is_some() {
                return Err(CliError::CommandArgumentError(
                    "--rest-url can only be used with --network custom".to_string(),
                ));
            }
            if self.faucet_options.faucet_url.is_some() {
                return Err(CliError::CommandArgumentError(
                    "--faucet-url can only be used with --network custom".to_string(),
                ));
            }
        }

        // 在 profile 中记录当前使用的网络。
        profile_config.network = Some(network);

        // 每个 profile 至少需要 REST URL；faucet URL 只有支持时才写入。
        match network {
            Network::Mainnet => {
                profile_config.rest_url =
                    Some("https://fullnode.mainnet.aptoslabs.com".to_string());
                profile_config.faucet_url = None;
            },
            Network::Testnet => {
                profile_config.rest_url =
                    Some("https://fullnode.testnet.aptoslabs.com".to_string());
                // testnet faucet 需要某种 bypass，普通用户通常意味着 auth token。
                // 未配置 token 时不写入 faucet URL；如果用户确认要程序化使用 testnet faucet，
                // 可以通过 `--network custom` 和 `--faucet-url` 手动设置。
                profile_config.faucet_url = None;
            },
            Network::Devnet => {
                profile_config.rest_url = Some("https://fullnode.devnet.aptoslabs.com".to_string());
                profile_config.faucet_url = Some("https://faucet.devnet.aptoslabs.com".to_string());
            },
            Network::Local => {
                profile_config.rest_url = Some("http://localhost:8080".to_string());
                profile_config.faucet_url = Some("http://localhost:8081".to_string());
            },
            Network::Custom => self.custom_network(&mut profile_config)?,
        }

        // 检查是否启用 Ledger，并解析最终派生路径。
        let derivation_path = if let Some(deri_path) =
            self.hardware_wallet_options.extract_derivation_path()?
        {
            Some(deri_path)
        } else if self.ledger {
            // 从 Ledger 读取前 5 个账号（index 0-4）供用户选择。
            let account_map = aptos_ledger::fetch_batch_accounts(Some(0..5))?;
            eprintln!(
                "Please choose an index from the following {} ledger accounts, or choose an arbitrary index that you want to use:",
                account_map.len()
            );

            // 打印候选派生路径和地址。
            for (index, (derivation_path, account)) in account_map.iter().enumerate() {
                eprintln!(
                    "[{}] Derivation path: {} (Address: {})",
                    index, derivation_path, account
                );
            }
            let input_index = read_line("derivation_index")?;
            let input_index = input_index.trim();
            let path = aptos_ledger::DERIVATION_PATH.replace("{index}", input_index);

            // 校验用户选择得到的派生路径。
            if !aptos_ledger::validate_derivation_path(&path) {
                return Err(CliError::UnexpectedError(
                    "Invalid index input. Please make sure the input is a valid number index"
                        .to_owned(),
                ));
            }
            Some(path)
        } else {
            None
        };

        // 将用户选择的派生路径写入 profile。
        profile_config.derivation_path.clone_from(&derivation_path);

        // 解析私钥；Ledger 模式下私钥始终留在设备中。
        let private_key = if self.is_hardware_wallet() {
            // 私钥保留在 Ledger 中，本地 profile 只保存公钥和派生路径。
            None
        } else {
            let ed25519_private_key = if let Some(key) = self
                .private_key_options
                .extract_private_key_cli(self.encoding_options.encoding)?
            {
                eprintln!("Using command line argument for private key");
                key
            } else {
                eprintln!("Enter your private key as a hex literal (0x...) [Current: {} | No input: Generate new key (or keep one if present)]", profile_config.private_key.as_ref().map(|_| "Redacted").unwrap_or("None"));
                let input = read_line("Private key")?;
                let input = input.trim();
                if input.is_empty() {
                    if let Some(key) = profile_config.private_key {
                        eprintln!("No key given, keeping existing key...");
                        key
                    } else {
                        eprintln!("No key given, generating key...");
                        self.rng_args
                            .key_generator()?
                            .generate_ed25519_private_key()
                    }
                } else {
                    let input_string = input.to_string();
                    let stripped = strip_private_key_prefix(&input_string)?;
                    Ed25519PrivateKey::from_encoded_string(stripped).map_err(|err| {
                        CliError::UnableToParse("Ed25519PrivateKey", err.to_string())
                    })?
                }
            };

            Some(ed25519_private_key)
        };

        // 解析公钥；Ledger 模式下从设备读取，本地私钥模式下由私钥派生。
        let public_key = if self.is_hardware_wallet() {
            match aptos_ledger::get_public_key(
                derivation_path
                    .ok_or_else(|| {
                        CliError::UnexpectedError("Invalid derivation path".to_string())
                    })?
                    .as_str(),
                false,
            ) {
                Ok(pub_key_str) => pub_key_str,
                Err(err) => {
                    return Err(CliError::UnexpectedError(format!(
                        "Unexpected Ledger Error: {:?}",
                        err.to_string()
                    )))
                },
            }
        } else {
            private_key.clone().unwrap().public_key()
        };

        let rest_url = Url::parse(
            profile_config
                .rest_url
                .as_ref()
                .expect("Must have rest client as created above"),
        )
        .map_err(|err| CliError::UnableToParse("rest_url", err.to_string()))?;
        let client = aptos_rest_client::Client::new(rest_url);

        // 从链上 lookup 地址而不是直接派生；如果 key 已 rotation，直接派生会得到错误地址。
        let derived_address = account_address_from_public_key(&public_key);
        let address = lookup_address(&client, derived_address, false).await?;

        profile_config.private_key = private_key;
        profile_config.public_key = Some(public_key);
        profile_config.account = Some(address);

        // 如果配置了 faucet 且账号未有余额，尝试通过 faucet 创建/充值账号。
        let funded = matches!(client
            .get_account_balance(address, "0x1::AptosCoin::AptosCoin")
            .await, Ok(res) if *res.inner() > 0);

        // 用户可能只想创建本地私钥/profile，不希望 faucet 充值；此时允许跳过 faucet。
        let maybe_faucet_url = if self.skip_faucet {
            None
        } else {
            profile_config.faucet_url.as_ref()
        };

        if let Some(faucet_url) = maybe_faucet_url {
            if funded {
                eprintln!("Account {} has been already funded onchain", address);
            } else {
                eprintln!(
                    "Account {} is not funded, funding it with {} Octas",
                    address, NUM_DEFAULT_OCTAS
                );
                fund_account(
                    client,
                    Url::parse(faucet_url)
                        .map_err(|err| CliError::UnableToParse("rest_url", err.to_string()))?,
                    self.faucet_options.faucet_auth_token.as_deref(),
                    address,
                    NUM_DEFAULT_OCTAS,
                )
                .await?;
                eprintln!("Account {} funded successfully", address);
            }
        } else if funded {
            eprintln!("Account {} has been already funded onchain", address);
        } else if network == Network::Mainnet || network == Network::Testnet {
            // 暂不处理，后面会按网络打印充值指引。
        } else {
            eprintln!("Account {} has been initialized locally, but you must transfer coins to it to send transactions", address);
        }

        // 空配置文件可能没有 profiles 字段，这里补齐后再写入当前 profile。
        if config.profiles.is_none() {
            config.profiles = Some(BTreeMap::new());
        }
        config
            .profiles
            .as_mut()
            .expect("Must have profiles, as created above")
            .insert(profile_name.to_string(), profile_config);
        config.save()?;

        let profile_name = self
            .profile_options
            .profile_name()
            .unwrap_or(DEFAULT_PROFILE);

        eprintln!(
            "\n---\nAptos CLI is now set up for account {} as profile {}!\n---\n",
            address, profile_name,
        );

        if !funded {
            match network {
                Network::Mainnet => {
                    eprintln!("The account has not been funded on chain yet, you will need to create and fund the account by transferring funds from another account");
                },
                Network::Testnet => {
                    let mint_site_url = get_mint_site_url(Some(address));
                    eprintln!("The account has not been funded on chain yet. To fund the account and get APT on testnet you must visit {}", mint_site_url);
                    // 这里不用 `prompt_yes_with_override`，因为只有交互式场景才自动打开 minting site。
                    if !self.prompt_options.assume_yes {
                        eprint!("Press [Enter] to go there now > ");
                        read_line("Confirmation")?;
                        open::that(&mint_site_url).map_err(|err| {
                            CliError::UnexpectedError(format!(
                                "Failed to open minting site: {}",
                                err
                            ))
                        })?;
                    }
                },
                _ => {},
            }
        } else {
            eprintln!(
                "See the account here: {}",
                explorer_account_link(address, Some(network))
            );
        }

        Ok(())
    }
}

impl InitTool {
    /// 配置 custom 网络；custom 网络必须提供 REST URL。
    fn custom_network(&self, profile_config: &mut ProfileConfig) -> CliTypedResult<()> {
        // REST endpoint 优先使用命令行参数，其次交互式读取或保留旧值。
        let rest_url = if let Some(ref rest_url) = self.rest_url {
            eprintln!("Using command line argument for rest URL {}", rest_url);
            Some(rest_url.to_string())
        } else {
            let current = profile_config.rest_url.as_deref();
            eprintln!(
                    "Enter your rest endpoint [Current: {} | No input: Exit (or keep the existing if present)]",
                    current.unwrap_or("None"),
                );
            let input = read_line("Rest endpoint")?;
            let input = input.trim();
            if input.is_empty() {
                if let Some(current) = current {
                    eprintln!("No rest url given, keeping the existing url...");
                    Some(current.to_string())
                } else {
                    eprintln!("No rest url given, exiting...");
                    return Err(CliError::AbortedError);
                }
            } else {
                Some(
                    reqwest::Url::parse(input)
                        .map_err(|err| CliError::UnableToParse("Rest Endpoint", err.to_string()))?
                        .to_string(),
                )
            }
        };
        profile_config.rest_url = rest_url;

        // Faucet endpoint 可显式跳过、从命令行读取、交互式读取或保留旧值。
        let faucet_url = if self.skip_faucet {
            eprintln!("Not configuring a faucet because --skip-faucet was provided");
            None
        } else if let Some(ref faucet_url) = self.faucet_options.faucet_url {
            eprintln!("Using command line argument for faucet URL {}", faucet_url);
            Some(faucet_url.to_string())
        } else {
            let current = profile_config.faucet_url.as_deref();
            eprintln!(
                    "Enter your faucet endpoint [Current: {} | No input: Skip (or keep the existing one if present) | 'skip' to not use a faucet]",
                    current
                        .unwrap_or("None"),
                );
            let input = read_line("Faucet endpoint")?;
            let input = input.trim();
            if input.is_empty() {
                if let Some(current) = current {
                    eprintln!("No faucet url given, keeping the existing url...");
                    Some(current.to_string())
                } else {
                    eprintln!("No faucet url given, skipping faucet...");
                    None
                }
            } else if input.to_lowercase() == "skip" {
                eprintln!("Skipping faucet...");
                None
            } else {
                Some(
                    reqwest::Url::parse(input)
                        .map_err(|err| CliError::UnableToParse("Faucet Endpoint", err.to_string()))?
                        .to_string(),
                )
            }
        };
        profile_config.faucet_url = faucet_url;
        Ok(())
    }

    fn is_hardware_wallet(&self) -> bool {
        self.hardware_wallet_options.is_hardware_wallet() || self.ledger
    }
}

// 从 aptos-cli-common 重导出，保持现有 `use crate::common::init::Network` 路径可用。
pub use aptos_cli_common::Network;
