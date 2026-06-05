// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 通过链上 allowlist 验证 custom contract 客户端身份的鉴权入口。
///
/// 流程：Challenge request → Sign challenge → Verify signature + on-chain allowlist → JWT token。
/// JWT 只授权该 contract 的 telemetry ingest，不授予链上资源访问权限。
use crate::{
    context::Context,
    debug, error,
    errors::{ServiceError, ServiceErrorCode},
    jwt_auth::create_jwt_token,
    metrics::{record_custom_contract_error, CustomContractEndpoint, CustomContractErrorType},
    types::common::NodeType,
    warn,
};
use anyhow::{anyhow, Result};
use aptos_crypto::{
    ed25519::{Ed25519PublicKey, Ed25519Signature},
    CryptoMaterialError, Signature,
};
use aptos_rest_client::Client as RestClient;
use aptos_types::{account_address::AccountAddress, chain_id::ChainId};
use reqwest::header::AUTHORIZATION;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use warp::{filters::BoxedFilter, reject, reply, Filter, Rejection, Reply};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub address: AccountAddress,
    pub chain_id: ChainId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomAuthRequest {
    pub address: AccountAddress,
    /// 客户端声明的 Chain ID。
    pub chain_id: ChainId,
    /// 客户端签名的服务端 challenge。
    pub challenge: String,
    /// 针对 challenge 的 Ed25519 signature。
    pub signature: Vec<u8>,
    /// 用于签名的 Ed25519 public key，必须为 32 bytes。
    pub public_key: Vec<u8>,
}

/// custom contract 鉴权成功后的 JWT 响应。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomAuthResponse {
    /// 后续 ingest 请求携带的 JWT token。
    pub token: String,
}

/// 获取 custom contract challenge 的 HTTP 端点。
pub fn auth_challenge(context: Context) -> BoxedFilter<(impl Reply,)> {
    warp::path!("custom-contract" / String / "auth-challenge")
        .and(warp::post())
        .and(context.filter())
        .and(warp::body::json())
        .and_then(handle_auth_challenge)
        .boxed()
}

/// 处理 challenge 请求，只为已配置的 contract 生成服务端 nonce。
async fn handle_auth_challenge(
    contract_name: String,
    context: Context,
    body: ChallengeRequest,
) -> Result<impl Reply, Rejection> {
    debug!(
        "received custom contract '{}' auth challenge request: {:?}",
        contract_name, body
    );

    // 只有配置中存在该 contract 时才签发 challenge，避免客户端绕过 contract 维度的隔离。
    if context.get_custom_contract(&contract_name).is_none() {
        warn!("custom contract '{}' not configured", contract_name);
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::AuthChallenge,
            CustomContractErrorType::ContractNotConfigured,
        );
        return Err(reject::custom(ServiceError::forbidden(
            ServiceErrorCode::CustomContractAuthError(
                format!("custom contract '{}' not configured", contract_name),
                body.chain_id,
            ),
        )));
    }

    // 使用随机 UUID 作为一次性 challenge nonce。
    let challenge = Uuid::new_v4().to_string();

    // 写入 challenge cache，并把过期时间返回给调用方用于本地提示。
    let expires_at = context.challenge_cache().store_challenge(
        &contract_name,
        &body.chain_id,
        &body.address,
        challenge.clone(),
    );

    let response = ChallengeResponse {
        challenge,
        expires_at,
    };

    Ok(reply::json(&response))
}

/// custom contract 正式鉴权端点。
pub fn auth(context: Context) -> BoxedFilter<(impl Reply,)> {
    warp::path!("custom-contract" / String / "auth")
        .and(warp::post())
        .and(context.filter())
        .and(warp::body::json())
        .and_then(handle_auth)
        .boxed()
}

/// 验证 challenge、签名和 allowlist 后签发该 contract 专属 JWT。
async fn handle_auth(
    contract_name: String,
    context: Context,
    body: CustomAuthRequest,
) -> Result<impl Reply, Rejection> {
    debug!(
        "received custom contract '{}' auth request for address: {}",
        contract_name, body.address
    );

    // 读取 custom contract 配置；缺失配置时不接受该 contract 的任何 ingest 身份。
    let instance = context.get_custom_contract(&contract_name).ok_or_else(|| {
        warn!("custom contract '{}' not configured", contract_name);
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::Auth,
            CustomContractErrorType::ContractNotConfigured,
        );
        reject::custom(ServiceError::forbidden(
            ServiceErrorCode::CustomContractAuthError(
                format!("custom contract '{}' not configured", contract_name),
                body.chain_id,
            ),
        ))
    })?;

    // 先验证并消费 challenge，再校验签名。
    // 成功消费后同一个 challenge 不能再次使用，且客户端不能提交自造 challenge。
    context
        .challenge_cache()
        .verify_and_consume(
            &contract_name,
            &body.chain_id,
            &body.address,
            &body.challenge,
        )
        .map_err(|e| {
            warn!(
                "challenge verification failed for address {}: {}",
                body.address, e
            );
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::Auth,
                CustomContractErrorType::ChallengeFailed,
            );
            reject::custom(ServiceError::bad_request(
                ServiceErrorCode::CustomContractAuthError(
                    format!("invalid or expired challenge: {}", e),
                    body.chain_id,
                ),
            ))
        })?;

    // 签名验证始终必需。即使处于未配置 on_chain_auth 的 open telemetry 模式，
    // 客户端也必须证明自己控制声明的 address。
    verify_signature(&body).map_err(|e| {
        warn!("signature verification failed: {}", e);
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::Auth,
            CustomContractErrorType::SignatureInvalid,
        );
        reject::custom(ServiceError::bad_request(
            ServiceErrorCode::CustomContractAuthError(e.to_string(), body.chain_id),
        ))
    })?;

    // 根据可信状态决定 JWT 中的 NodeType。优先级：
    // 1. static_allowlist：配置文件直接信任；
    // 2. on_chain_auth allowlist：链上 allowlist 信任；
    // 3. allow_unknown_nodes：允许但标记为 untrusted；
    // 4. 其余情况拒绝。
    let node_type = if instance.is_in_static_allowlist(&body.chain_id, &body.address) {
        // static_allowlist 命中时无需链上查询，直接进入 trusted sinks。
        debug!(
            "address {} in static_allowlist for contract '{}' chain {}: trusted",
            body.address, contract_name, body.chain_id
        );
        NodeType::Custom(contract_name.clone())
    } else if instance.config.is_none() {
        // open telemetry 模式没有 on_chain_auth 且未命中 static_allowlist，
        // 请求方会被归入 unknown/untrusted 路由。
        debug!(
            "open telemetry mode for contract '{}': treating address {} as unknown",
            contract_name, body.address
        );
        NodeType::CustomUnknown(contract_name.clone())
    } else {
        // 标准模式依赖后台 allowlist cache，避免每个 auth 请求同步访问链上 REST。
        let allowlist_status =
            check_allowlist_status(&context, &contract_name, &body.address, &body.chain_id);

        match allowlist_status {
            AllowlistStatus::InAllowlist => NodeType::Custom(contract_name.clone()),

            AllowlistStatus::NotInAllowlist if instance.allow_unknown_nodes => {
                // 允许 unknown 时仍签发 token，但后续 ingest 会路由到 untrusted sinks。
                NodeType::CustomUnknown(contract_name.clone())
            },

            AllowlistStatus::NotInAllowlist => {
                // 未在 allowlist 且配置不允许 unknown，直接拒绝。
                warn!(
                    "address {} NOT in allowlist for contract '{}' and unknown nodes not allowed",
                    body.address, contract_name
                );
                record_custom_contract_error(
                    &contract_name,
                    CustomContractEndpoint::Auth,
                    CustomContractErrorType::NotInAllowlist,
                );
                return Err(reject::custom(ServiceError::forbidden(
                    ServiceErrorCode::CustomContractAuthError(
                        format!(
                            "address {} not in allowlist for contract '{}'",
                            body.address, contract_name
                        ),
                        body.chain_id,
                    ),
                )));
            },

            AllowlistStatus::CacheMiss => {
                // cache miss 表示当前无法确认可信状态；为避免误接收，按拒绝处理。
                record_custom_contract_error(
                    &contract_name,
                    CustomContractEndpoint::Auth,
                    CustomContractErrorType::NotInAllowlist,
                );
                return Err(reject::custom(ServiceError::forbidden(
                    ServiceErrorCode::CustomContractAuthError(
                        format!(
                            "allowlist not available for contract '{}' (cache miss)",
                            contract_name
                        ),
                        body.chain_id,
                    ),
                )));
            },
        }
    };

    // 为 custom contract 客户端签发 JWT。
    // 关键点：JWT 中保存 contract_name，而不是展示用的 node_type_name。
    // 这样 contract_A 的 token 不能拿去写入 contract_B 的 sinks，避免跨 contract 重放。
    let run_uuid = Uuid::new_v4();
    let token = create_jwt_token(
        context.jwt_service(),
        body.chain_id,
        body.address, // custom contract 客户端用 address 填入 PeerId 字段。
        node_type,    // allowlisted 为 Custom，unknown/untrusted 为 CustomUnknown。
        0,            // custom contract 客户端不依赖 validator epoch。
        run_uuid,
    )
    .map_err(|e| {
        error!("unable to create jwt token: {}", e);
        reject::custom(ServiceError::internal(
            ServiceErrorCode::CustomContractAuthError(e.to_string(), body.chain_id),
        ))
    })?;

    Ok(reply::json(&CustomAuthResponse { token }))
}

/// 校验 challenge 上的 Ed25519 signature。
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn verify_signature(request: &CustomAuthRequest) -> Result<()> {
    // 先解析 public key，并保持错误分类清晰。
    if request.public_key.len() != 32 {
        return Err(anyhow!(
            "invalid public key length: expected 32 bytes, got {}",
            request.public_key.len()
        ));
    }

    let public_key = Ed25519PublicKey::try_from(&request.public_key[..])
        .map_err(|e: CryptoMaterialError| anyhow!("invalid public key: {}", e))?;

    // public key 必须能推导出请求中声明的 address。
    let derived_address = aptos_types::account_address::from_public_key(&public_key);
    if derived_address != request.address {
        return Err(anyhow!("public key does not match claimed address"));
    }

    // 签名字节只在长度和编码合法时进入实际验签。
    let signature = Ed25519Signature::try_from(&request.signature[..])
        .map_err(|e: CryptoMaterialError| anyhow!("invalid signature: {}", e))?;

    // 只验证 challenge 原文，不绑定额外 payload；调用方负责保证 challenge 来自本服务缓存。
    signature
        .verify_arbitrary_msg(request.challenge.as_bytes(), &public_key)
        .map_err(|e| anyhow!("signature verification failed: {}", e))?;

    Ok(())
}

/// address 对链上 allowlist cache 的查询结果。
#[derive(Debug, Clone, PartialEq, Eq)]
enum AllowlistStatus {
    /// 已确认 address 在 allowlist 中。
    InAllowlist,
    /// 已确认 address 不在 allowlist 中。
    NotInAllowlist,
    /// cache miss，通常表示服务刚启动或后台刷新尚未成功。
    CacheMiss,
}

/// 查询 address 是否登记在链上 allowlist 的本地缓存中。
///
/// 这里不发起链上请求，只读取 AllowlistCacheUpdater 后台维护的缓存。
/// 因此 cache miss 会被视为不可验证状态，而不是临时放行。
fn check_allowlist_status(
    context: &Context,
    contract_name: &str,
    address: &AccountAddress,
    chain_id: &ChainId,
) -> AllowlistStatus {
    let cache = context.allowlist_cache();

    match cache.check_address(contract_name, chain_id, address) {
        Some(true) => {
            debug!(
                "address {} is in allowlist for contract '{}' chain {}",
                address, contract_name, chain_id
            );
            AllowlistStatus::InAllowlist
        },
        Some(false) => {
            debug!(
                "address {} is NOT in allowlist for contract '{}' chain {}",
                address, contract_name, chain_id
            );
            AllowlistStatus::NotInAllowlist
        },
        None => {
            // 正常运行中后台任务应先填充缓存；刚启动或刷新失败时可能进入该分支。
            AllowlistStatus::CacheMiss
        },
    }
}

/// 通过 view function 读取 allowlist address 列表，推荐用于新集成。
/// crate 内公开是为了启动时预热 cache。
pub(crate) async fn fetch_addresses_via_view_function(
    rest_url: &reqwest::Url,
    function_path: &str,
    function_args: &[String],
    address_field: &str,
) -> Result<Vec<AccountAddress>> {
    use aptos_rest_client::aptos_api_types::{EntryFunctionId, ViewRequest};
    use std::str::FromStr;

    // 将 "0x...::module::function" 解析成 REST view 请求需要的 EntryFunctionId。
    let function_id = EntryFunctionId::from_str(function_path)
        .map_err(|e| anyhow!("invalid function path '{}': {}", function_path, e))?;

    // 配置中的字符串参数按 JSON string 传入 view function。
    let arguments: Vec<serde_json::Value> = function_args
        .iter()
        .map(|arg| serde_json::Value::String(arg.clone()))
        .collect();

    // 当前只支持无 type_arguments 的 view request。
    let view_request = ViewRequest {
        function: function_id,
        type_arguments: vec![],
        arguments,
    };

    // 通过 Aptos REST client 调用 view function；错误文本保留英文以便现有调用方匹配。
    let client = RestClient::new(rest_url.clone());
    let response = client.view(&view_request, None).await.map_err(|e| {
        // 对常见 HTTP/节点错误给出更易诊断的错误分类。
        let error_msg = format!("{}", e);
        if error_msg.contains("404") || error_msg.contains("not found") {
            anyhow!(
                "view function '{}' does not exist or account not found on chain",
                function_path
            )
        } else if error_msg.contains("403") || error_msg.contains("Forbidden") {
            anyhow!(
                "access denied when calling view function '{}' - check API credentials",
                function_path
            )
        } else if error_msg.contains("500") || error_msg.contains("Internal Server Error") {
            anyhow!(
                "blockchain node error when calling view function '{}': {}",
                function_path,
                error_msg
            )
        } else {
            anyhow!(
                "failed to call view function '{}': {}",
                function_path,
                error_msg
            )
        }
    })?;

    // REST view 返回 Vec<serde_json::Value>，后续按配置字段抽取 address。
    let result = response.inner();

    // 空结果通常意味着函数不存在、返回格式不对或当前链上没有数据。
    if result.is_empty() {
        return Err(anyhow!(
            "view function '{}' returned empty result - function may not exist or returned no data",
            function_path
        ));
    }

    // view function 返回 list 时常被外层数组包裹；统一转成 JSON 后交给字段路径解析。
    let result_json = serde_json::to_value(result)
        .map_err(|e| anyhow!("failed to convert view result to JSON: {}", e))?;

    // 按 address_list_field 从结果中抽取 address。
    extract_address_list(&result_json, address_field)
}

/// 通过 get_account_resource 读取 allowlist address 列表，主要用于兼容旧配置。
/// crate 内公开是为了启动时预热 cache。
pub(crate) async fn fetch_addresses_via_resource(
    rest_url: &reqwest::Url,
    resource_path: &str,
    address_field: &str,
) -> Result<Vec<AccountAddress>> {
    // 解析 resource path，格式必须为 "0x123::module::Resource"。
    let parts: Vec<&str> = resource_path.split("::").collect();
    if parts.len() != 3 {
        return Err(anyhow!(
            "invalid resource path format, expected '0xADDRESS::module::Resource', got '{}'",
            resource_path
        ));
    }

    let resource_address = AccountAddress::from_hex_literal(parts[0])
        .map_err(|e| anyhow!("invalid address in resource path '{}': {}", parts[0], e))?;
    let resource_type = format!(
        "{}::{}::{}",
        resource_address.to_hex_literal(),
        parts[1],
        parts[2]
    );

    let client = RestClient::new(rest_url.clone());

    // 从链上 REST 读取 resource；失败只影响 allowlist 刷新，不改变链上状态。
    let response = client
        .get_account_resource(resource_address, &resource_type)
        .await
        .map_err(|e| {
            // 对常见 HTTP/节点错误给出更易诊断的错误分类。
            let error_msg = format!("{}", e);
            if error_msg.contains("404") || error_msg.contains("not found") {
                anyhow!(
                    "resource '{}' does not exist at address {} or account not found on chain",
                    resource_type,
                    resource_address
                )
            } else if error_msg.contains("403") || error_msg.contains("Forbidden") {
                anyhow!(
                    "access denied when fetching resource '{}' - check API credentials",
                    resource_type
                )
            } else if error_msg.contains("500") || error_msg.contains("Internal Server Error") {
                anyhow!(
                    "blockchain node error when fetching resource '{}': {}",
                    resource_type,
                    error_msg
                )
            } else {
                anyhow!(
                    "failed to fetch resource '{}': {}",
                    resource_type,
                    error_msg
                )
            }
        })?;

    let resource = response
        .into_inner()
        .ok_or_else(|| {
            anyhow!(
                "resource '{}' not found at address {} - the resource type may not exist or account may not have this resource",
                resource_type, resource_address
            )
        })?;

    // 按配置字段路径从 resource JSON 中抽取 address list。
    extract_address_list(&resource.data, address_field)
        .map_err(|e| {
            anyhow!(
                "failed to extract addresses from resource '{}' using field path '{}': {} - check that the field exists and contains valid address data",
                resource_type, address_field, e
            )
        })
}

/// 使用字段路径从 JSON 中抽取 address 列表。
///
/// 支持：
/// - "providers"：顶层字段；
/// - "data.providers"：嵌套字段；
/// - "[0].address"：根为数组，从每个对象读取 address 字段；
/// - "" 或 "."：根节点本身就是数组。
fn extract_address_list(json: &serde_json::Value, field_path: &str) -> Result<Vec<AccountAddress>> {
    // 处理数组迭代语法："[0].field" 或 "[].field"。
    if field_path.starts_with("[0].") || field_path.starts_with("[].") {
        let field_in_object = field_path.split('.').nth(1).unwrap_or("address");
        return extract_addresses_from_array_of_objects(json, field_in_object);
    }

    // 空路径和 "." 都表示直接使用根节点。
    if field_path.is_empty() || field_path == "." {
        return extract_addresses_from_value(json);
    }

    // 逐段沿字段路径向下查找。
    let mut current = json;
    for field in field_path.split('.') {
        if field.is_empty() {
            continue;
        }
        current = current
            .get(field)
            .ok_or_else(|| anyhow!("field '{}' not found in path '{}'", field, field_path))?;
    }

    extract_addresses_from_value(current)
}

/// 从 JSON array 中抽取 address；元素可以是字符串或带 address/account 字段的对象。
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn extract_addresses_from_value(
    json: &serde_json::Value,
) -> Result<Vec<AccountAddress>> {
    // 当前格式要求该值是 address 数组。
    let array = json
        .as_array()
        .ok_or_else(|| anyhow!("expected an array, got {:?}", json))?;

    // 每个元素可直接是 address 字符串，也可以是包含 "address"/"account" 字段的对象。
    let mut addresses = Vec::new();
    for (i, item) in array.iter().enumerate() {
        let addr = if let Some(addr_str) = item.as_str() {
            // 直接的字符串 address。
            AccountAddress::from_hex_literal(addr_str)
                .map_err(|e| anyhow!("invalid address at index {}: {}", i, e))?
        } else if let Some(obj) = item.as_object() {
            // 对象格式兼容 "address" 和 "account" 两种字段名。
            let addr_str = obj
                .get("address")
                .or_else(|| obj.get("account"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("address not found in object at index {}", i))?;
            AccountAddress::from_hex_literal(addr_str)
                .map_err(|e| anyhow!("invalid address at index {}: {}", i, e))?
        } else {
            return Err(anyhow!("invalid address format at index {}", i));
        };
        addresses.push(addr);
    }

    Ok(addresses)
}

/// 从对象数组中按指定字段读取 address。
fn extract_addresses_from_array_of_objects(
    json: &serde_json::Value,
    address_field: &str,
) -> Result<Vec<AccountAddress>> {
    let outer_array = json
        .as_array()
        .ok_or_else(|| anyhow!("expected an array at root"))?;

    // view function 结果常见形态是 [[{...}]]；首元素仍是数组时展开一层。
    let array = if outer_array.len() == 1 {
        if let Some(inner) = outer_array.first().and_then(|v| v.as_array()) {
            inner
        } else {
            outer_array
        }
    } else {
        outer_array
    };

    let mut addresses = Vec::new();
    for (i, item) in array.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("expected object at index {}, got {:?}", i, item))?;
        let addr_str = obj
            .get(address_field)
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                anyhow!(
                    "field '{}' not found in object at index {}",
                    address_field,
                    i
                )
            })?;
        let addr = AccountAddress::from_hex_literal(addr_str)
            .map_err(|e| anyhow!("invalid address at index {}: {}", i, e))?;
        addresses.push(addr);
    }

    Ok(addresses)
}

/// 按 Chain ID 推导默认 REST URL，或优先读取环境变量覆盖。
#[allow(dead_code)]
fn get_rest_url_for_chain(chain_id: &ChainId) -> Result<reqwest::Url> {
    // 先检查 APTOS_REST_URL_CHAIN_<id> 环境变量。
    let env_var = format!("APTOS_REST_URL_CHAIN_{}", chain_id.id());
    if let Ok(url) = std::env::var(&env_var) {
        return reqwest::Url::parse(&url).map_err(|e| anyhow!("invalid URL in {}: {}", env_var, e));
    }

    // 已知网络使用内置默认 URL。
    let url_str = match chain_id.id() {
        1 => "https://api.mainnet.aptoslabs.com/v1",
        2 => "https://api.testnet.aptoslabs.com/v1",
        _ => {
            return Err(anyhow!(
                "unknown chain_id {}, set {} environment variable",
                chain_id.id(),
                env_var
            ))
        },
    };

    reqwest::Url::parse(url_str).map_err(|e| anyhow!("invalid default URL: {}", e))
}

/// custom contract ingest 请求的 JWT 鉴权 filter。
///
/// 从 JWT claims 返回 `(contract_name, peer_id, chain_id, is_trusted)`：
/// contract_name 只从 NodeType::Custom/CustomUnknown 取出，is_trusted 表示是否命中 allowlist。
pub fn with_custom_contract_auth(
    context: Context,
) -> impl Filter<Extract = ((String, aptos_types::PeerId, ChainId, bool),), Error = Rejection> + Clone
{
    warp::header::optional(AUTHORIZATION.as_str())
        .and_then(crate::jwt_auth::jwt_from_header)
        .and(warp::any().map(move || context.clone()))
        .and_then(authorize_custom_contract_jwt)
}

/// 校验 custom contract JWT，并提取 ingest 路由所需的身份信息。
///
/// contract_name 存在 NodeType::Custom/CustomUnknown 内，用于防止跨 contract token 复用。
/// is_trusted 为 true 时表示 allowlisted，false 时表示 CustomUnknown，需要写入 untrusted sinks。
async fn authorize_custom_contract_jwt(
    token: String,
    context: Context,
) -> Result<(String, aptos_types::PeerId, ChainId, bool), Rejection> {
    use crate::types::auth::Claims;

    let claims = context
        .jwt_service()
        .decode::<Claims>(&token)
        .map_err(|e| {
            debug!("jwt decode error: {}", e);
            reject::custom(ServiceError::unauthorized(
                ServiceErrorCode::CustomContractAuthError(
                    "invalid token".to_string(),
                    ChainId::test(),
                ),
            ))
        })?
        .claims;

    // 只接受 custom contract 专属 NodeType；CustomUnknown 可以通过，但后续会被路由到 untrusted sinks。
    let (jwt_contract_name, is_trusted) = match &claims.node_type {
        NodeType::Custom(name) => (name.clone(), true),
        NodeType::CustomUnknown(name) => (name.clone(), false),
        _ => {
            return Err(reject::custom(ServiceError::forbidden(
                ServiceErrorCode::CustomContractAuthError(
                    "token is not for a custom contract client".to_string(),
                    claims.chain_id,
                ),
            )));
        },
    };

    Ok((
        jwt_contract_name,
        claims.peer_id,
        claims.chain_id,
        is_trusted,
    ))
}
