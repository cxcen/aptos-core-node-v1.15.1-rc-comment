// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{validator_set::extract_validator_set_updates, DiscoveryError};
use aptos_config::{
    config::{BaseConfig, NodeType, PeerSet},
    network_id::NetworkContext,
};
use aptos_logger::info;
use aptos_time_service::{Interval, TimeService, TimeServiceTrait};
use aptos_types::{account_address::AccountAddress, on_chain_config::ValidatorSet};
use futures::{executor::block_on, Stream};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

/// 使用 REST client 查询 validator set 的 discovery stream。
///
/// REST discovery 适用于本地 genesis 明显落后、需要从远端 REST 获取较新链上
/// validator set 的场景。它只读取链上资源并转换为 `PeerSet`；REST 服务可信度、
/// 返回版本以及后续连接成功与否由调用方部署和网络层共同约束。
pub struct RestStream {
    network_context: NetworkContext,
    rest_client: aptos_rest_client::Client,
    interval: Pin<Box<Interval>>,
    node_type: NodeType,
    base_config: BaseConfig,
}

impl RestStream {
    pub(crate) fn new(
        network_context: NetworkContext,
        rest_url: url::Url,
        interval_duration: Duration,
        time_service: TimeService,
        node_type: NodeType,
        base_config: BaseConfig,
    ) -> Self {
        RestStream {
            network_context,
            rest_client: aptos_rest_client::Client::new(rest_url),
            interval: Box::pin(time_service.interval(interval_duration)),
            node_type,
            base_config,
        }
    }
}

impl Stream for RestStream {
    type Item = Result<PeerSet, DiscoveryError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // 等待本轮间隔，同时为下一轮轮询注册 wake。
        futures::ready!(self.interval.as_mut().poll_next(cx));

        // 按间隔读取链上资源。
        // TODO 应避免在 poll 中通过 block_on 把异步 REST 调用转换为阻塞等待。
        let response = block_on(self.rest_client.get_account_resource_bcs::<ValidatorSet>(
            AccountAddress::ONE,
            "0x1::stake::ValidatorSet",
        ));
        Poll::Ready(match response {
            Ok(inner) => {
                let validator_set = inner.into_inner();
                Some(Ok(extract_validator_set_updates(
                    self.network_context,
                    validator_set,
                    self.node_type,
                    &self.base_config,
                )))
            },
            Err(err) => {
                info!(
                    "Failed to retrieve validator set by REST discovery {:?}",
                    err
                );
                Some(Err(DiscoveryError::Rest(err)))
            },
        })
    }
}
