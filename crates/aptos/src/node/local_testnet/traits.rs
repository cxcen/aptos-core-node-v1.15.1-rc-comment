// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::health_checker::HealthChecker;
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::{collections::HashSet, fmt::Debug};
use tracing::warn;

#[async_trait]
pub trait ServiceManager: Debug + Send + Sync + 'static {
    /// 展示给用户的服务名称。
    fn get_name(&self) -> String;

    /// 服务运行前调用，用于完成镜像拉取、旧容器清理、目录准备等启动前工作。
    async fn pre_run(&self) -> Result<()> {
        Ok(())
    }

    /// 返回该服务对外暴露的 health checker。
    ///
    /// 后续服务通过这些 checker 等待 prerequisite 启动；ready server 也会聚合它们，
    /// 提供统一的 localnet readiness endpoint。
    fn get_health_checkers(&self) -> HashSet<HealthChecker>;

    /// 返回当前服务启动前需要等待的 prerequisite health checker。
    //
    // 如果使用面向对象语言，可以让 superclass constructor 强制接收 health checker。
    // Rust trait 没有这种结构，因此实现者需要自行保存并暴露 prerequisite checker。
    // 该函数理论上应为私有，但 trait 中函数当前必须对实现者可见。
    fn get_prerequisite_health_checkers(&self) -> HashSet<&HealthChecker>;

    /// 外部启动服务时调用的统一入口。
    ///
    /// 它先等待所有 prerequisite 服务 ready，再调用内部 `run_service`；通常不应覆盖该实现。
    async fn run(self: Box<Self>) -> Result<()> {
        // 每个服务在自己的 run 中等待 prerequisite，因此外层可以任意顺序 spawn 服务。
        let name = self.get_name();
        let name_clone = name.to_string();
        for health_checker in self.get_prerequisite_health_checkers() {
            health_checker
                .wait(Some(&self.get_name()))
                .await
                .context("Prerequisite service did not start up successfully")?;
        }
        self.run_service()
            .await
            .context("Service ended with an error")?;
        warn!(
            "Service {} ended unexpectedly without any error",
            name_clone
        );
        Ok(())
    }

    /// 返回服务 ready 后运行的步骤；工具会在所有服务启动后执行这些步骤。
    /// 参见 `PostHealthyStep`。
    //
    // 不直接设计成 `post_healthy` 函数，是因为 `run` 会消费 self，让实现者无需为配置实现 Clone；
    // self 被消费后 ServiceManager 已不存在，因此改为提前返回步骤对象。
    fn get_post_healthy_steps(&self) -> Vec<Box<dyn PostHealthyStep>> {
        vec![]
    }

    /// 返回 shutdown 时要执行的步骤。
    ///
    /// 这些步骤是 best effort；如果进程 abort 或收到 SIGKILL，代码无法保证它们执行。
    ///
    /// 参见 `ShutdownStep`。
    fn get_shutdown_steps(&self) -> Vec<Box<dyn ShutdownStep>> {
        vec![]
    }

    /// 负责真正运行服务。服务异常结束时应返回错误；由 `run` 调用。
    async fn run_service(self: Box<Self>) -> Result<()>;
}

/// 服务 ready 后需要执行额外动作时，实现该 trait 并返回实例。
///
/// 更多信息见 `ServiceManager::get_post_healthy_steps`。
#[async_trait]
pub trait PostHealthyStep: Debug + Send + Sync + 'static {
    async fn run(self: Box<Self>) -> Result<()>;
}

/// 服务 shutdown 时需要执行清理动作时，实现该 trait 并返回实例。
///
/// 更多信息见 `ServiceManager::get_shutdown_steps`。
#[async_trait]
pub trait ShutdownStep: Debug + Send + Sync + 'static {
    async fn run(self: Box<Self>) -> Result<()>;
}
