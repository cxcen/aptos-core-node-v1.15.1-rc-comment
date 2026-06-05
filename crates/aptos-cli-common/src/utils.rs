// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 文件 I/O、prompt、账号查询、explorer 链接和其它 CLI 公共操作。
//!
//! 本模块中的 REST 与 faucet 辅助函数只是客户端包装：它们读取 fullnode 或 faucet
//! 响应并等待交易结果，不替代节点执行、faucet 限流或链上验证。

use crate::{CliError, CliResult, CliTypedResult, GlobalConfig, Network, PromptOptions};
use aptos_crypto::{ValidCryptoMaterial, ValidCryptoMaterialStringExt};
use aptos_logger::{debug, Level};
use aptos_rest_client::{aptos_api_types::HashValue, Account, Client, FaucetClient, State};
use itertools::Itertools;
use move_core_types::account_address::AccountAddress;
use reqwest::Url;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::BTreeMap,
    env,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, Instant, SystemTime},
};

/// 反复提示用户确认，直到显式输入 yes 或 no。
pub fn prompt_yes(prompt: &str) -> bool {
    let mut result: Result<bool, ()> = Err(());

    // 持续读取输入，直到用户给出明确 yes/no。
    while result.is_err() {
        println!("{} [yes/no] >", prompt);
        let mut input = String::new();
        if std::io::stdin().read_line(&mut input).is_err() {
            continue;
        }
        result = match input.trim().to_lowercase().as_str() {
            "yes" | "y" => Ok(true),
            "no" | "n" => Ok(false),
            _ => Err(()),
        };
    }
    result.unwrap()
}

/// 从标准输入读取一行。
pub fn read_line(input_name: &str) -> CliTypedResult<String> {
    let mut input_buf = String::new();
    let _ = std::io::stdin()
        .read_line(&mut input_buf)
        .map_err(|err| CliError::IO(input_name.to_string(), err))?;

    Ok(input_buf)
}

/// 统一展示成功执行结果或错误的包装类型。
///
/// 目的在于让 CLI 输出保持容易识别的 JSON 格式，例如：
///
/// {
///   "Result":{
///     "encoded":{ ... }
///   }
/// }
///
/// {
///   "Error":"Failed to run command"
/// }
///
#[derive(Debug, Serialize)]
enum ResultWrapper<T> {
    Result(T),
    Error(String),
}

impl<T> From<CliTypedResult<T>> for ResultWrapper<T> {
    fn from(result: CliTypedResult<T>) -> Self {
        match result {
            Ok(inner) => ResultWrapper::Result(inner),
            Err(inner) => ResultWrapper::Error(format!("{:#}", inner)),
        }
    }
}

/// 将输出格式化为 JSON；当 `jsonify_error` 为 false 时，错误会直接以字符串返回。
///
/// 如果已经通过 [`crate::register_telemetry`] 注册 telemetry callback，
/// 这里会报告命令延迟和执行结果。
pub async fn to_common_result<T: Serialize>(
    command: &str,
    start_time: Instant,
    result: CliTypedResult<T>,
    jsonify_error: bool,
) -> CliResult {
    let latency = start_time.elapsed();

    // 已注册 telemetry callback 时上报命令耗时与成功/失败状态。
    if let Some(telemetry) = crate::telemetry_callback() {
        if !telemetry.is_disabled() {
            telemetry.send_event(command, latency.as_secs_f64(), result.is_ok());
        }
    }

    // 调用方要求非 JSON 错误时，提前返回字符串错误。
    if let Err(err) = &result {
        if !jsonify_error {
            return Err(format!("{:#}", err));
        }
    }

    let is_err = result.is_err();
    let result = ResultWrapper::<T>::from(result);
    let string = serde_json::to_string_pretty(&result).unwrap();
    if is_err {
        Err(string)
    } else {
        Ok(string)
    }
}

/// 将任意成功响应压缩为 Success；错误默认仍按 JSON 输出，除非 `jsonify_error` 为 false。
pub async fn to_common_success_result<T>(
    command: &str,
    start_time: Instant,
    result: CliTypedResult<T>,
    jsonify_error: bool,
) -> CliResult {
    to_common_result(
        command,
        start_time,
        result.map(|_| "Success"),
        jsonify_error,
    )
    .await
}

/// 检查文件是否存在，并允许 `PromptOptions` 覆盖交互确认。
pub fn check_if_file_exists(file: &Path, prompt_options: PromptOptions) -> CliTypedResult<()> {
    if file.exists() {
        prompt_yes_with_override(
            &format!(
                "{:?} already exists, are you sure you want to overwrite it?",
                file.as_os_str(),
            ),
            prompt_options,
        )?
    }

    Ok(())
}

pub fn prompt_yes_with_override(prompt: &str, prompt_options: PromptOptions) -> CliTypedResult<()> {
    if prompt_options.assume_no {
        return Err(CliError::AbortedError);
    } else if prompt_options.assume_yes {
        return Ok(());
    }

    let is_yes = if let Some(response) = GlobalConfig::load()?.get_default_prompt_response() {
        response
    } else {
        prompt_yes(prompt)
    };

    if is_yes {
        Ok(())
    } else {
        Err(CliError::AbortedError)
    }
}

/// 将 `&[u8]` 写入文件。
pub fn write_to_file(path: &Path, name: &str, bytes: &[u8]) -> CliTypedResult<()> {
    write_to_file_with_opts(path, name, bytes, &mut OpenOptions::new())
}

/// 使用指定 `OpenOptions` 将 `&[u8]` 写入文件。
pub fn write_to_file_with_opts(
    path: &Path,
    name: &str,
    bytes: &[u8],
    opts: &mut OpenOptions,
) -> CliTypedResult<()> {
    let mut file = opts
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| CliError::IO(name.to_string(), e))?;
    file.write_all(bytes)
        .map_err(|e| CliError::IO(name.to_string(), e))
}

/// 写入只有当前用户可读写的文件。
pub fn write_to_user_only_file(path: &Path, name: &str, bytes: &[u8]) -> CliTypedResult<()> {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    opts.mode(0o600);
    write_to_file_with_opts(path, name, bytes, &mut opts)
}

pub fn read_from_file(path: &Path) -> CliTypedResult<Vec<u8>> {
    std::fs::read(path)
        .map_err(|e| CliError::UnableToReadFile(format!("{}", path.display()), e.to_string()))
}

/// 列出目录中满足谓词条件的文件。
pub fn read_dir_files(
    path: &Path,
    predicate: impl Fn(&Path) -> bool,
) -> CliTypedResult<Vec<PathBuf>> {
    let to_cli_err = |err| CliError::IO(path.display().to_string(), err);
    let mut result = vec![];
    for entry in std::fs::read_dir(path).map_err(to_cli_err)? {
        let path = entry.map_err(to_cli_err)?.path();
        if predicate(path.as_path()) {
            result.push(path)
        }
    }
    Ok(result)
}

pub fn create_dir_if_not_exist(dir: &Path) -> CliTypedResult<()> {
    // 目录不存在或路径不是目录时，统一走创建目录路径并暴露 I/O 错误。
    if !dir.exists() || !dir.is_dir() {
        std::fs::create_dir_all(dir).map_err(|e| CliError::IO(dir.display().to_string(), e))?;
        debug!("Created {} folder", dir.display());
    } else {
        debug!("{} folder already exists", dir.display());
    }
    Ok(())
}

pub fn current_dir() -> CliTypedResult<PathBuf> {
    env::current_dir().map_err(|err| {
        CliError::UnexpectedError(format!("Failed to get current directory {}", err))
    })
}

pub fn dir_default_to_current(maybe_dir: Option<PathBuf>) -> CliTypedResult<PathBuf> {
    if let Some(dir) = maybe_dir {
        Ok(dir)
    } else {
        current_dir()
    }
}

/// 追加文件扩展名，同时保留原始扩展名。
pub fn append_file_extension(
    file: &Path,
    appended_extension: &'static str,
) -> CliTypedResult<PathBuf> {
    let extension = file
        .extension()
        .map(|extension| extension.to_str().unwrap_or_default());
    if let Some(extension) = extension {
        Ok(file.with_extension(extension.to_owned() + "." + appended_extension))
    } else {
        Ok(file.with_extension(appended_extension))
    }
}

pub fn start_logger(level: Level) {
    let mut logger = aptos_logger::Logger::new();
    logger.channel_size(1000).is_async(false).level(level);
    logger.build();
}

/// 解析 map 参数时使用的固定错误消息。
const PARSE_MAP_SYNTAX_MSG: &str = "Invalid syntax for map. Example: Name=Value,Name2=Value";

/// 解析内联 map 参数。
///
/// 示例：Name=Value,Name2=Value
pub fn parse_map<K: FromStr + Ord, V: FromStr>(str: &str) -> anyhow::Result<BTreeMap<K, V>>
where
    K::Err: 'static + std::error::Error + Send + Sync,
    V::Err: 'static + std::error::Error + Send + Sync,
{
    let mut map = BTreeMap::new();

    // 先按逗号拆分键值对。
    for pair in str.split_terminator(',') {
        // 再按等号拆分 key/value，并去除空白。
        let (first, second): (&str, &str) = pair
            .split_terminator('=')
            .collect_tuple()
            .ok_or_else(|| anyhow::Error::msg(PARSE_MAP_SYNTAX_MSG))?;
        let first = first.trim();
        let second = second.trim();
        if first.is_empty() || second.is_empty() {
            return Err(anyhow::Error::msg(PARSE_MAP_SYNTAX_MSG));
        }

        // 结构合法后，把具体类型解析错误原样交给调用方。
        let key: K = K::from_str(first)?;
        let value: V = V::from_str(second)?;
        map.insert(key, value);
    }
    Ok(map)
}

/// 通过 REST client 读取账号资源。
pub async fn get_account(client: &Client, address: AccountAddress) -> CliTypedResult<Account> {
    let account_response = client
        .get_account(address)
        .await
        .map_err(|err| CliError::ApiError(err.to_string()))?;
    Ok(account_response.into_inner())
}

/// 通过 REST client 读取账号资源，并保留响应附带的 ledger state。
pub async fn get_account_with_state(
    client: &Client,
    address: AccountAddress,
) -> CliTypedResult<(Account, State)> {
    let account_response = client
        .get_account(address)
        .await
        .map_err(|err| CliError::ApiError(err.to_string()))?;
    Ok(account_response.into_parts())
}

/// 通过 REST client 读取账号当前 sequence number。
pub async fn get_sequence_number(client: &Client, address: AccountAddress) -> CliTypedResult<u64> {
    Ok(get_account(client, address).await?.sequence_number)
}

/// 通过 REST client 读取账号当前 authentication key。
pub async fn get_auth_key(
    client: &Client,
    address: AccountAddress,
) -> CliTypedResult<aptos_types::transaction::authenticator::AuthenticationKey> {
    Ok(get_account(client, address).await?.authentication_key)
}

/// 通过 faucet 为账号充值，并代表调用方等待 faucet 提交的交易完成。
///
/// faucet 可能创建账号，也可能因网络、限流或额度策略少发/拒绝发放；本函数不绕过
/// faucet 服务和链上逻辑，只把请求发送到 `faucet_url`。
pub async fn fund_account(
    rest_client: Client,
    faucet_url: Url,
    faucet_auth_token: Option<&str>,
    address: AccountAddress,
    num_octas: u64,
) -> CliTypedResult<()> {
    let mut client = FaucetClient::new_from_rest_client(faucet_url, rest_client);
    if let Some(token) = faucet_auth_token {
        client = client.with_auth_token(token.to_string());
    }
    client
        .fund(address, num_octas)
        .await
        .map_err(|err| CliError::ApiError(format!("Faucet issue: {:#}", err)))
}

/// 等待一组交易完成，任一交易失败或超时都会返回错误。
pub async fn wait_for_transactions(client: &Client, hashes: Vec<HashValue>) -> CliTypedResult<()> {
    let sys_time = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|e| CliError::UnexpectedError(e.to_string()))?
        .as_secs()
        + 30;
    for hash in hashes {
        client
            .wait_for_transaction_by_hash(
                hash.into(),
                sys_time,
                Some(Duration::from_secs(60)),
                None,
            )
            .await?;
    }
    Ok(())
}

pub fn explorer_account_link(hash: AccountAddress, network: Option<Network>) -> String {
    // 没有网络信息时沿用 explorer 当前浏览器默认网络，因此链接可能不是目标网络。
    if let Some(network) = network {
        format!(
            "https://explorer.aptoslabs.com/account/{}?network={}",
            hash, network
        )
    } else {
        format!("https://explorer.aptoslabs.com/account/{}", hash)
    }
}

pub fn explorer_transaction_link(
    hash: aptos_crypto::HashValue,
    network: Option<Network>,
) -> String {
    // 没有网络信息时沿用 explorer 当前浏览器默认网络，因此链接可能不是目标网络。
    if let Some(network) = network {
        format!(
            "https://explorer.aptoslabs.com/txn/{}?network={}",
            hash.to_hex_literal(),
            network
        )
    } else {
        format!(
            "https://explorer.aptoslabs.com/txn/{}",
            hash.to_hex_literal()
        )
    }
}

/// 如果私钥字符串符合 AIP-80，剥离已启用的私钥前缀。
///
/// [Read about AIP-80](https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-80.md)
pub fn strip_private_key_prefix(key: &str) -> CliTypedResult<&str> {
    let disabled_prefixes = ["secp256k1-priv-"];
    let enabled_prefixes = ["ed25519-priv-"];

    // 先拒绝已知但当前不支持的前缀。
    for prefix in disabled_prefixes {
        if key.starts_with(prefix) {
            return Err(CliError::UnexpectedError(format!(
                "Private key not supported. Cannot parse private key with '{}' prefix.",
                prefix
            )));
        }
    }

    // 再尝试剥离已启用的前缀。
    for prefix in enabled_prefixes {
        if let Some(stripped) = key.strip_prefix(prefix) {
            return Ok(stripped);
        }
    }

    // 没有前缀时保持旧格式私钥输入不变。
    Ok(key)
}

pub fn serialize_address_str<S: Serializer>(
    addr: &Option<AccountAddress>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if let Some(addr) = addr {
        serializer.serialize_some(&addr.to_standard_string())
    } else {
        serializer.serialize_none()
    }
}

pub fn deserialize_address_str<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<AccountAddress>, D::Error> {
    use serde::de::Error;

    // 先把字段反序列化为 Option<String>。
    let opt: Option<String> = Option::deserialize(deserializer)?;

    // 再把 Option<String> 转成 Option<AccountAddress>。
    opt.map_or(Ok(None), |s| {
        AccountAddress::from_str(&s)
            .map(Some)
            .map_err(D::Error::custom)
    })
}

/// 按 AIP-80 格式序列化 [`ValidCryptoMaterial`]，可用时带上对应前缀。
///
/// [Read about AIP-80](https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-80.md)
pub fn serialize_material_with_prefix<S: Serializer, T: ValidCryptoMaterial>(
    material: &Option<T>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::Error;

    if let Some(material) = material {
        serializer.serialize_some(
            &material
                .to_aip_80_string()
                .map_err(|err| S::Error::custom(err.to_string()))?,
        )
    } else {
        serializer.serialize_none()
    }
}

/// 反序列化可能带 AIP-80 前缀的 [`ValidCryptoMaterial`]。
///
/// [Read about AIP-80](https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-80.md)
pub fn deserialize_material_with_prefix<'de, D: Deserializer<'de>, T: ValidCryptoMaterial>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    use serde::de::Error;

    // 先把字段反序列化为 Option<String>。
    let opt: Option<String> = Option::deserialize(deserializer)?;

    // 再让具体密钥类型解析编码字符串。
    opt.map_or(Ok(None), |s| {
        T::from_encoded_string(&s)
            .map(Some)
            .map_err(D::Error::custom)
    })
}

/// 尝试把路径上的 JSON 文件解析为指定类型。
pub fn parse_json_file<T: for<'a> Deserialize<'a>>(path_ref: &Path) -> CliTypedResult<T> {
    serde_json::from_slice::<T>(&read_from_file(path_ref)?).map_err(|err| {
        CliError::UnableToReadFile(format!("{}", path_ref.display()), err.to_string())
    })
}

/// 将 view function 返回的 JSON 字段转换为字符串 option。
///
/// view function 的 JSON 返回会用名为 `vec` 的内部数组表示 option。
pub fn view_json_option_str(option_ref: &serde_json::Value) -> CliTypedResult<Option<String>> {
    if let Some(vec_field) = option_ref.get("vec") {
        if let Some(vec_array) = vec_field.as_array() {
            if vec_array.is_empty() {
                Ok(None)
            } else if vec_array.len() > 1 {
                Err(CliError::UnexpectedError(format!(
                    "JSON `vec` array has more than one element: {:?}",
                    vec_array
                )))
            } else {
                let option_val_ref = &vec_array[0];
                if let Some(inner_str) = option_val_ref.as_str() {
                    Ok(Some(inner_str.to_string()))
                } else {
                    Err(CliError::UnexpectedError(format!(
                        "JSON option is not a string: {}",
                        option_val_ref
                    )))
                }
            }
        } else {
            Err(CliError::UnexpectedError(format!(
                "JSON `vec` field is not an array: {}",
                vec_field
            )))
        }
    } else {
        Err(CliError::UnexpectedError(format!(
            "JSON field does not have an inner `vec` field: {}",
            option_ref
        )))
    }
}

/// 返回 CLI 构建信息。
///
/// 这是简化版本，只返回 package version，避免依赖 `aptos-build-info`。
pub fn cli_build_information() -> BTreeMap<String, String> {
    let mut info = BTreeMap::new();
    info.insert(
        "package_version".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    );
    info
}
