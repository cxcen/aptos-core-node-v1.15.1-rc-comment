// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// ── 从 aptos-cli-common 重导出 ──
//
// 这些工具函数过去在本 crate 内重复定义，现在迁移到 `aptos-cli-common`。
// 此处重导出以保持现有 `use crate::common::utils::...` 路径继续可用。
use crate::common::types::{account_address_from_public_key, CliError, CliTypedResult};
use aptos_build_info::build_information;
pub use aptos_cli_common::{
    append_file_extension, check_if_file_exists, create_dir_if_not_exist, current_dir,
    deserialize_address_str, deserialize_material_with_prefix, dir_default_to_current,
    explorer_account_link, explorer_transaction_link, fund_account, get_account,
    get_account_with_state, get_auth_key, get_sequence_number, parse_json_file, parse_map,
    prompt_yes, prompt_yes_with_override, read_dir_files, read_from_file, read_line,
    serialize_address_str, serialize_material_with_prefix, start_logger, strip_private_key_prefix,
    to_common_result, to_common_success_result, view_json_option_str, wait_for_transactions,
    write_to_file, write_to_file_with_opts, write_to_user_only_file,
};
use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use aptos_keygen::KeyGen;
use aptos_rest_client::Client;
use aptos_types::{
    account_address::create_multisig_account_address,
    chain_id::ChainId,
    on_chain_config::{FeatureFlag, Features},
};
use move_core_types::language_storage::CORE_CODE_ADDRESS;
use std::collections::BTreeMap;

/// full Aptos CLI 二进制的构建信息。
///
/// 这里使用 `aptos-build-info` 的 `build_information!()` 宏捕获 git revision、
/// build profile 等信息；`aptos-cli-common` 中的简化版本只返回 package version。
pub fn cli_build_information() -> BTreeMap<String, String> {
    build_information!()
}

/// 通过 REST client 读取指定 feature flag 的链上值。
pub async fn get_feature_flag(client: &Client, flag: FeatureFlag) -> CliTypedResult<bool> {
    let features = client
        .get_account_resource_bcs::<Features>(CORE_CODE_ADDRESS, "0x1::features::Features")
        .await?
        .into_inner();
    Ok(features.is_enabled(flag))
}

/// 通过 REST client 读取 chain id。
pub async fn chain_id(rest_client: &Client) -> CliTypedResult<ChainId> {
    let state = rest_client
        .get_ledger_information()
        .await
        .map_err(|err| CliError::ApiError(err.to_string()))?
        .into_inner();
    Ok(ChainId::new(state.chain_id))
}

/// 为 Ed25519 single signer 方案生成 vanity account，支持普通账号或 multisig。
///
/// Ed25519 账号的默认 authentication key 与账号地址相同。因此对普通账号，本函数会不断生成
/// Ed25519 私钥，直到找到 authentication key（账号地址）以前缀匹配的密钥。
///
/// 对 multisig account，本函数会不断生成私钥，直到该私钥在第一笔交易（sequence number 0）
/// 创建出的 multisig account 地址匹配指定前缀。
///
/// 有效十六进制字符串必须有偶数字符，但 vanity prefix 可以是奇数字符，因为账号地址按人类可读
/// 字符串比较。
///
/// `vanity_prefix_ref` 是十六进制 vanity prefix，可选带 "0x" 前缀，例如 "0xaceface" 或 "d00d"。
pub fn generate_vanity_account_ed25519(
    vanity_prefix_ref: &str,
    multisig: bool,
) -> CliTypedResult<Ed25519PrivateKey> {
    let vanity_prefix_ref = vanity_prefix_ref
        .strip_prefix("0x")
        .unwrap_or(vanity_prefix_ref); // 可选剥离输入字符串开头的 0x。
    let mut to_check_if_is_hex = String::from(vanity_prefix_ref);
    // 字符数为奇数时临时追加 0，用于校验 prefix 是否是合法 hex。
    if to_check_if_is_hex.len() % 2 != 0 {
        to_check_if_is_hex += "0"
    };
    hex::decode(to_check_if_is_hex).  // 确认 vanity prefix 可被解码为 hex。
        map_err(|error| CliError::CommandArgumentError(format!(
            "The vanity prefix could not be decoded to hex: {}", error)))?;
    let mut key_generator = KeyGen::from_os_rng(); // 获取随机 key generator。
    loop {
        // 持续生成新 key，直到账号地址匹配 vanity prefix。
        let private_key = key_generator.generate_ed25519_private_key();
        let mut account_address =
            account_address_from_public_key(&Ed25519PublicKey::from(&private_key));
        if multisig {
            account_address = create_multisig_account_address(account_address, 0)
        };
        if account_address
            .short_str_lossless()
            .starts_with(vanity_prefix_ref)
        {
            return Ok(private_key);
        };
    }
}
