// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub use aptos_network::protocols::rpc::error::RpcError;
pub mod builder;

// TODO: 该模块理论上应只用于测试，例如 #[cfg(any(feature = "testing", test))]。
// 目前还不能这样做，因为 network_builder 必须作为独立 crate 存在，而 DummyNetwork
// 当前拆分方式又依赖 network_builder。需要整体梳理 network 目录以打破内部循环依赖。
pub mod dummy;
#[cfg(test)]
mod test;
