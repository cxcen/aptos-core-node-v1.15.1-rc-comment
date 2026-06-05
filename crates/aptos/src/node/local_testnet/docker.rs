// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::traits::ShutdownStep;
use anyhow::{Context, Result};
pub use aptos_localnet::docker::get_docker;
use async_trait::async_trait;
use bollard::{
    container::{RemoveContainerOptions, StopContainerOptions},
    errors::Error as BollardError,
    image::CreateImageOptions,
    network::CreateNetworkOptions,
    volume::{CreateVolumeOptions, RemoveVolumeOptions},
};
use futures::TryStreamExt;
use std::{fs::create_dir_all, path::Path};
use tracing::{info, warn};

pub const CONTAINER_NETWORK_NAME: &str = "aptos-local-testnet-network";

/// 删除容器；容器不存在时只记录并继续。
pub async fn delete_container(container_name: &str) -> Result<()> {
    info!(
        "Removing container with name {} (if it exists)",
        container_name
    );

    let docker = get_docker().await?;

    let options = Some(RemoveContainerOptions {
        force: true,
        ..Default::default()
    });

    // 删除失败通常表示容器不存在；这里不把它视为致命错误。
    let result = docker.remove_container(container_name, options).await;

    match result {
        Ok(_) => info!("Successfully removed container {}", container_name),
        Err(err) => warn!(
            "Failed to remove container {}: {:#} (it probably didn't exist)",
            container_name, err
        ),
    }

    Ok(())
}

/// 停止容器；容器不存在时只记录并继续。
pub async fn stop_container(container_name: &str) -> Result<()> {
    info!(
        "Stopping container with name {} (if it exists)",
        container_name
    );

    let docker = get_docker().await?;

    let options = Some(StopContainerOptions {
        // 强制 kill 前等待的秒数。
        t: 1,
    });

    // 停止失败通常表示容器不存在；这里不把它视为致命错误。
    let result = docker.stop_container(container_name, options).await;

    match result {
        Ok(_) => info!("Successfully stopped container {}", container_name),
        Err(err) => warn!(
            "Failed to stop container {}: {:#} (it probably didn't exist)",
            container_name, err
        ),
    }

    Ok(())
}

pub async fn pull_docker_image(image_name: &str) -> Result<()> {
    info!("Checking if we have to pull docker image {}", image_name);

    let docker = get_docker().await?;

    let options = Some(CreateImageOptions {
        from_image: image_name,
        ..Default::default()
    });

    // 本地已有镜像时直接返回；用户如需更新，可自行手动 pull。
    if docker.inspect_image(image_name).await.is_ok() {
        info!(
            "Image {} found locally, not attempting to pull it",
            image_name
        );
        return Ok(());
    }

    // 本地没有镜像时提示用户即将拉取。
    eprintln!("Image {} not found, pulling it now...", image_name);

    // The docker pull CLI command is just sugar around this API.
    docker
        .create_image(options, None, None)
        // 等完整 pull stream 结束；这里不需要并行做其它工作。
        .try_collect::<Vec<_>>()
        .await
        .with_context(|| format!("Failed to pull image {}", image_name))?;

    info!("Pulled docker image {}", image_name);

    Ok(())
}

/// 检查 Docker network 是否存在。
pub async fn network_exists(network_name: &str) -> Result<bool> {
    let docker = get_docker().await?;

    // inspect 成功表示 network 存在；404 表示不存在。
    match docker.inspect_network::<&str>(network_name, None).await {
        Ok(_) => Ok(true),
        Err(BollardError::DockerResponseServerError {
            status_code: 404, ..
        }) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// 创建 Docker network；已存在时视为成功。
pub async fn create_network(network_name: &str) -> Result<()> {
    let docker = get_docker().await?;

    info!("Creating network {}", network_name);

    let config = CreateNetworkOptions {
        name: network_name,
        internal: false,
        check_duplicate: true,
        ..Default::default()
    };
    let response = docker.create_network(config).await;

    match response {
        Ok(_) => {
            info!("Created volume {}", network_name);
            Ok(())
        },
        Err(err) => match err {
            BollardError::DockerResponseServerError { status_code, .. } => {
                if status_code == 409 {
                    info!("Network {} already exists, not creating it", network_name);
                    Ok(())
                } else {
                    Err(err.into())
                }
            },
            wildcard => Err(wildcard.into()),
        },
    }
}

pub async fn create_volume(volume_name: &str) -> Result<()> {
    let docker = get_docker().await?;

    info!("Creating volume {}", volume_name);

    let config = CreateVolumeOptions {
        name: volume_name,
        ..Default::default()
    };
    docker.create_volume(config).await?;

    info!("Created volume {}", volume_name);

    Ok(())
}

pub async fn delete_volume(volume_name: &str) -> Result<()> {
    let docker = get_docker().await?;

    info!("Removing volume {}", volume_name);

    let config = RemoveVolumeOptions { force: true };

    // 与其它 remove_x endpoint 不同，volume 不存在时该 API 也返回 Ok，因此可直接用 ?。
    docker
        .remove_volume(volume_name, Some(config))
        .await
        .context(format!("Failed to remove volume {}", volume_name))?;

    info!(
        "Successfully removed volume {} (if it existed in the first place)",
        volume_name
    );

    Ok(())
}

/// 在 `test_dir` 下创建 `dir_name` 目录，并写入 README.md 告诉用户如何查看容器日志。
///
/// localnet 优先让用户使用 `docker logs`，而不是把容器日志写入文件；后者更复杂且可能拖慢容器。
pub fn setup_docker_logging(test_dir: &Path, dir_name: &str, container_name: &str) -> Result<()> {
    // 创建日志提示目录。
    let log_dir = test_dir.join(dir_name);
    create_dir_all(log_dir.as_path()).context(format!("Failed to create {}", log_dir.display()))?;

    // 写入查看 Docker 日志的说明。
    let data = format!(
        "To see logs for {} run the following command:\n\ndocker logs {}\n",
        dir_name, container_name
    );
    std::fs::write(log_dir.join("README.md"), data).context("Unable to write README file")?;

    Ok(())
}

/// shutdown 时停止指定容器；容器不存在时继续执行。
///
/// 这里选择 stop 而不是 delete，是为了异常退出后用户仍可查看日志；localnet 下次启动时会清理残留容器。
#[derive(Clone, Debug)]
pub struct StopContainerShutdownStep {
    container_name: &'static str,
}

impl StopContainerShutdownStep {
    pub fn new(container_name: &'static str) -> Self {
        Self { container_name }
    }
}

#[async_trait]
impl ShutdownStep for StopContainerShutdownStep {
    async fn run(self: Box<Self>) -> Result<()> {
        stop_container(self.container_name).await?;
        Ok(())
    }
}
