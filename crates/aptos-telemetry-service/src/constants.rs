// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// HTTP body 接收的最大长度，针对压缩后的请求体。
pub const MAX_CONTENT_LENGTH: u64 = 1024 * 1024;

/// 接收的最大解压后长度，当前为压缩上限的 10 倍。
/// 用于限制 decompression bomb 对内存的冲击。
pub const MAX_DECOMPRESSED_LENGTH: usize = 10 * 1024 * 1024;

/// 当前请求 trace ID 使用的 GCP header 字段。
pub const GCP_CLOUD_TRACE_CONTEXT_HEADER: &str = "X-Cloud-Trace-Context";

/// 当前部署 revision 对应的 GCP Cloud Run 环境变量。
pub const GCP_CLOUD_RUN_REVISION_ENV: &str = "K_REVISION";
/// service name 对应的 GCP Cloud Run 环境变量。
pub const GCP_CLOUD_RUN_SERVICE_ENV: &str = "K_SERVICE";
/// 当前服务所在的 GCP Project。
/// 该变量应由启动流程调用 metadata server 后设置。
pub const GCP_SERVICE_PROJECT_ID_ENV: &str = "GCP_METADATA_PROJECT_ID";
/// 当前 Cloud Run revision 的 container identifier 环境变量。
/// 该变量应由启动流程调用 metadata server 后设置。
pub const GCP_CLOUD_RUN_INSTANCE_ID_ENV: &str = "GCP_CLOUD_RUN_INSTANCE_ID";
/// custom event 参数中记录客户端 IP 的 key。
pub const IP_ADDRESS_KEY: &str = "IP_ADDRESS";
