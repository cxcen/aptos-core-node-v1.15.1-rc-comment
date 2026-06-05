// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{anyhow, Context, Result};
use reqwest::Url;
use tracing::info;

pub const HASURA_IMAGE: &str = "hasura/graphql-engine:v2.44.0-ce";

/// 这份 Hasura metadata 来自 aptos-indexer-processors repo。
///
/// 这里的 metadata 应来自与 `processor` dep 相同的 revision。
///
/// 该 metadata 文件并非原样使用；当前会手动编辑，
/// 移除对 Rust processor migration 未创建表的任何引用。
///
/// 为得到最终编辑文件，通常会从新的 metadata 文件开始，
/// 尝试启动 localnet，并检查 .aptos/testnet/main/tracing.log
/// 查看 Hasura 返回的 error。随后从 metadata 中移除问题项，
/// 通常是若干表及其关系，然后重试，直到 Hasura 接受该 metadata。
///
/// 当前这样做可行，因为 localnet 所需的关键 processor 都在 Rust 编写的 processor 集合中。
/// 如果情况变化，可以探索替代方案，例如用 container 运行其他语言编写的 processor。
pub const HASURA_METADATA: &str = include_str!("hasura_metadata.json");

/// 这会提交 POST request，将 metadata 应用到 Hasura API。
pub async fn post_metadata(url: Url, metadata_content: &str) -> Result<()> {
    // 将 metadata 内容解析为 JSON。
    let metadata_json: serde_json::Value = serde_json::from_str(metadata_content)?;

    // 发起 request。
    info!("Submitting request to apply Hasura metadata");
    let response =
        make_hasura_metadata_request(url, "replace_metadata", Some(metadata_json)).await?;
    info!(
        "Received response for applying Hasura metadata: {:?}",
        response
    );

    // 确认 metadata 已成功应用，且 schema 与底层 DB schema 之间不存在不一致。
    if let Some(obj) = response.as_object() {
        if let Some(is_consistent_val) = obj.get("is_consistent") {
            if is_consistent_val.as_bool() == Some(true) {
                return Ok(());
            }
        }
    }

    Err(anyhow!(
        "Something went wrong applying the Hasura metadata, perhaps it is not consistent with the DB. Response: {:#?}",
        response
    ))
}

/// 这会确认 metadata 已应用。health checker 会使用它。
pub async fn confirm_metadata_applied(url: Url) -> Result<()> {
    // 发起 request。
    info!("Confirming Hasura metadata applied...");
    let response = make_hasura_metadata_request(url, "export_metadata", None).await?;
    info!(
        "Received response for confirming Hasura metadata applied: {:?}",
        response
    );

    // 如果 sources 字段已设置，表示 metadata 已成功应用。
    if let Some(obj) = response.as_object() {
        if let Some(sources) = obj.get("sources") {
            if let Some(sources) = sources.as_array() {
                if !sources.is_empty() {
                    return Ok(());
                }
            }
        }
    }

    Err(anyhow!(
        "The Hasura metadata has not been applied yet. Response: {:#?}",
        response
    ))
}

/// /v1/metadata endpoint 会根据 request body 中的 `type` 字段支持几种不同操作。
/// 所有 request 格式类似，都会带有这些 `type` 和 `args` 字段。
pub async fn make_hasura_metadata_request(
    mut url: Url,
    typ: &str,
    args: Option<serde_json::Value>,
) -> Result<serde_json::Value> {
    let client = reqwest::Client::new();

    // 更新 query path。
    url.set_path("/v1/metadata");

    // 构造 payload。
    let mut payload = serde_json::Map::new();
    payload.insert(
        "type".to_string(),
        serde_json::Value::String(typ.to_string()),
    );

    // 如果提供了 args，则使用该值；否则使用空 object。
    // 无论如何都必须设置它，因为 API 期望 args key 存在。
    let args = match args {
        Some(args) => args,
        None => serde_json::Value::Object(serde_json::Map::new()),
    };
    payload.insert("args".to_string(), args);

    // 发送 POST request。
    let response = client.post(url).json(&payload).send().await?;

    // 将 response 作为 JSON value 返回。
    response
        .json()
        .await
        .context("Failed to parse response as JSON")
}
