// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_network::protocols::network::RpcError;
use thiserror::Error;

/// consensus observer 子系统的边界错误。
///
/// 这些错误覆盖网络输入校验、订阅健康、observer 进度和 fallback 触发条件。错误
/// 文案保留给日志和调试，`get_label()` 提供稳定的指标标签。
#[derive(Debug, Error)]
pub enum Error {
    #[error("Invalid message error: {0}")]
    InvalidMessageError(String),

    #[error("Network error: {0}")]
    NetworkError(String),

    #[error("Consensus observer falling behind: {0}")]
    ObserverFallingBehind(String),

    #[error("Consensus observer progress stopped: {0}")]
    ObserverProgressStopped(String),

    #[error("Aptos network rpc error: {0}")]
    RpcError(#[from] RpcError),

    #[error("Subscription disconnected: {0}")]
    SubscriptionDisconnected(String),

    #[error("Subscription progress stopped: {0}")]
    SubscriptionProgressStopped(String),

    #[error("Subscriptions reset: {0}")]
    SubscriptionsReset(String),

    #[error("Subscription suboptimal: {0}")]
    SubscriptionSuboptimal(String),

    #[error("Subscription timeout: {0}")]
    SubscriptionTimeout(String),

    #[error("Unexpected error encountered: {0}")]
    UnexpectedError(String),
}

impl Error {
    /// 返回用于日志和指标聚合的错误标签。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::InvalidMessageError(_) => "invalid_message_error",
            Self::NetworkError(_) => "network_error",
            Self::ObserverFallingBehind(_) => "observer_falling_behind",
            Self::ObserverProgressStopped(_) => "observer_progress_stopped",
            Self::RpcError(_) => "rpc_error",
            Self::SubscriptionDisconnected(_) => "subscription_disconnected",
            Self::SubscriptionProgressStopped(_) => "subscription_progress_stopped",
            Self::SubscriptionsReset(_) => "subscriptions_reset",
            Self::SubscriptionSuboptimal(_) => "subscription_suboptimal",
            Self::SubscriptionTimeout(_) => "subscription_timeout",
            Self::UnexpectedError(_) => "unexpected_error",
        }
    }
}

impl From<aptos_network::application::error::Error> for Error {
    fn from(error: aptos_network::application::error::Error) -> Self {
        Error::NetworkError(error.to_string())
    }
}
