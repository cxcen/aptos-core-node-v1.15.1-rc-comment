// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::server::utils::CONTENT_TYPE_TEXT;
use aptos_config::config::NodeConfig;
use aptos_data_client::client::AptosDataClient;
use aptos_logger::debug;
use aptos_network::application::storage::PeersAndMetadata;
use hyper::{
    service::{make_service_fn, service_fn},
    Body, Method, Request, Response, Server, StatusCode,
};
use std::{
    convert::Infallible,
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, OnceLock},
};
use tokio::runtime::Runtime;

/// 保存 inspection service 启动后注入的组件。
/// 使用 `OnceLock<T>`，使 service 可在这些组件可用前先启动。
#[derive(Default)]
pub struct InspectionServiceComponents {
    pub data_client: OnceLock<AptosDataClient>,
    pub peers_and_metadata: OnceLock<Arc<PeersAndMetadata>>,
}

impl InspectionServiceComponents {
    pub fn new() -> Self {
        Self {
            data_client: OnceLock::new(),
            peers_and_metadata: OnceLock::new(),
        }
    }

    /// 在两个组件可用后注入它们。
    pub fn set(&self, data_client: AptosDataClient, peers_and_metadata: Arc<PeersAndMetadata>) {
        self.data_client
            .set(data_client)
            .expect("data_client already set");
        self.peers_and_metadata
            .set(peers_and_metadata)
            .expect("peers_and_metadata already set");
    }
}

mod configuration;
mod identity_information;
mod index;
mod json_encoder;
mod metrics;
mod peer_information;
mod system_information;
pub mod utils;

#[cfg(test)]
mod tests;

// 该 inspection service 提供的 endpoint 列表
pub const CONFIGURATION_PATH: &str = "/configuration";
pub const CONSENSUS_HEALTH_CHECK_PATH: &str = "/consensus_health_check";
pub const FORGE_METRICS_PATH: &str = "/forge_metrics";
pub const IDENTITY_INFORMATION_PATH: &str = "/identity_information";
pub const INDEX_PATH: &str = "/";
pub const JSON_METRICS_PATH: &str = "/json_metrics";
pub const METRICS_PATH: &str = "/metrics";
pub const PEER_INFORMATION_PATH: &str = "/peer_information";
pub const SYSTEM_INFORMATION_PATH: &str = "/system_information";

// 常用 string 常量
pub const HEADER_CONTENT_TYPE: &str = "Content-Type";
pub const INVALID_ENDPOINT_MESSAGE: &str = "The requested endpoint is invalid!";
pub const UNEXPECTED_ERROR_MESSAGE: &str = "An unexpected error was encountered!";

/// 启动 inspection service，监听配置的地址并处理各种 endpoint request。
/// 返回 runtime，使调用方可保持它存活。
///
/// `components` 是一个 `Arc<InspectionServiceComponents>`，其字段初始为
/// `None`；节点其余部分完成初始化后会通过 `components.set(...)` 填充。
/// 在此之前，需要这些值的 endpoint（例如 `/peer_information`）会返回 503。
pub fn start_inspection_service(
    node_config: NodeConfig,
    components: Arc<InspectionServiceComponents>,
) -> Runtime {
    // 获取 service port 和 address
    let service_port = node_config.inspection_service.port;
    let service_address = node_config.inspection_service.address.clone();

    // 创建 inspection service socket address
    let address: SocketAddr = (service_address.as_str(), service_port)
        .to_socket_addrs()
        .unwrap_or_else(|_| {
            panic!(
                "Failed to parse {}:{} as address",
                service_address, service_port
            )
        })
        .next()
        .unwrap();

    // 为 inspection service 创建 runtime
    let runtime = aptos_runtimes::spawn_named_runtime(
        "inspection".into(),
        node_config.inspection_service.num_threads,
    );

    // 在 runtime 上 spawn inspection service
    runtime.spawn(async move {
        // 创建处理 endpoint request 的 service function
        let make_service = make_service_fn(move |_conn| {
            let node_config = node_config.clone();
            let components = components.clone();
            async move {
                Ok::<_, Infallible>(service_fn(move |request| {
                    serve_requests(request, node_config.clone(), components.clone())
                }))
            }
        });

        // 启动 server
        let server = Server::bind(&address).serve(make_service);
        server.await.unwrap();
    });

    runtime
}

/// 处理每个 endpoint request 的简单 helper function
async fn serve_requests(
    req: Request<Body>,
    node_config: NodeConfig,
    components: Arc<InspectionServiceComponents>,
) -> Result<Response<Body>, hyper::Error> {
    // 读取可选组件（早期启动期间可能为 None）
    let aptos_data_client = components.data_client.get().cloned();
    let peers_and_metadata = components.peers_and_metadata.get().cloned();

    // 处理 request 并取得 response 组件
    let (status_code, body, content_type) = match req.uri().path() {
        CONFIGURATION_PATH => {
            // /configuration
            // 暴露 node configuration
            configuration::handle_configuration_request(&node_config)
        },
        CONSENSUS_HEALTH_CHECK_PATH => {
            // /consensus_health_check
            // 暴露 consensus health check
            metrics::handle_consensus_health_check(&node_config).await
        },
        FORGE_METRICS_PATH => {
            // /forge_metrics
            // 暴露 forge 编码的 metrics
            metrics::handle_forge_metrics()
        },
        IDENTITY_INFORMATION_PATH => {
            // /identity_information
            // 暴露 node identity information
            identity_information::handle_identity_information_request(&node_config)
        },
        INDEX_PATH => {
            // /
            // 暴露 index 和可用 endpoint 列表
            index::handle_index_request()
        },
        JSON_METRICS_PATH => {
            // /json_metrics
            // 暴露 JSON 编码的 metrics
            metrics::handle_json_metrics_request()
        },
        METRICS_PATH => {
            // /metrics
            // 暴露 text 编码的 metrics
            metrics::handle_metrics_request()
        },
        PEER_INFORMATION_PATH => {
            // /peer_information
            // 暴露 peer information
            peer_information::handle_peer_information_request(
                &node_config,
                aptos_data_client,
                peers_and_metadata,
            )
        },
        SYSTEM_INFORMATION_PATH => {
            // /system_information
            // 暴露 system 和 build information
            system_information::handle_system_information_request(node_config)
        },
        _ => {
            // 处理无效 path
            (
                StatusCode::NOT_FOUND,
                Body::from(INVALID_ENDPOINT_MESSAGE),
                CONTENT_TYPE_TEXT.into(),
            )
        },
    };

    // 创建 response builder
    let response_builder = Response::builder()
        .header(HEADER_CONTENT_TYPE, content_type)
        .status(status_code);

    // 根据 request method 构建 response
    let response = match *req.method() {
        Method::HEAD => response_builder.body(Body::empty()), // 只返回 header
        Method::GET => response_builder.body(body),           // 包含 response body
        _ => {
            // 发现无效 method
            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Body::empty())
        },
    };

    // 返回处理后的 response
    Ok(response.unwrap_or_else(|error| {
        // 记录内部 error
        debug!("Error encountered when generating response: {:?}", error);

        // 返回失败 response
        let mut response = Response::new(Body::from(UNEXPECTED_ERROR_MESSAGE));
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        response
    }))
}
