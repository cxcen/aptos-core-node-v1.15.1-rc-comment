// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{Context, Result};
use bollard::Docker;
#[cfg(unix)]
use bollard::API_DEFAULT_VERSION;
use tracing::{info, warn};
use version_compare::Version;

const ERROR_MESSAGE: &str = "Docker is not available, confirm it is installed and running. See https://aptos.dev/guides/local-development-network#faq for assistance.";

/// 此函数返回 Docker client。返回前会确认可以实际查询 API，
/// 并检查 API version 是否足够。它会先尝试连接默认 socket 位置；
/// 如果失败，则尝试在用户 home directory 中查找 socket。
/// 在 Windows NT 上不会这样做，因为那里没有第二个位置，只有一个 named pipe。
pub async fn get_docker() -> Result<Docker> {
    let docker = Docker::connect_with_local_defaults()
        .context(format!("{} (init_default)", ERROR_MESSAGE))
        .inspect_err(|e| eprintln!("{:#}", e))?;

    // 必须显式指定类型，因为在系统为 Unix 时 compiler 无法推断 error 类型。
    let out: Result<(Docker, bollard::system::Version), bollard::errors::Error> =
        match docker.version().await {
            Ok(version) => Ok((docker, version)),
            Err(err) => {
                warn!(
                    "Received this error trying to use default Docker socket location: {:#}",
                    err
                );
                // 在 ~/.docker/run 中查找 socket
                // 如果该 issue 被修复，就不需要这样做：
                // https://github.com/fussybeaver/bollard/issues/345
                #[cfg(unix)]
                {
                    let path = dirs::home_dir()
                        .context(format!("{} (home_dir)", ERROR_MESSAGE))?
                        .join(".docker")
                        .join("run")
                        .join("docker.sock");
                    info!("Looking for Docker socket at {}", path.display());
                    let path = path.to_str().context(format!("{} (path)", ERROR_MESSAGE))?;
                    let docker = Docker::connect_with_socket(path, 120, API_DEFAULT_VERSION)
                        .context(format!("{} (init_home)", ERROR_MESSAGE))?;
                    let version = docker
                        .version()
                        .await
                        .context(format!("{} (version_home)", ERROR_MESSAGE))?;
                    Ok((docker, version))
                }
                // 直接返回原始 error。
                #[cfg(not(unix))]
                Err(err)
            },
        };
    let (docker, version) = out?;

    // 尝试警告用户 Docker version 过旧。即使版本过旧也不直接报错，
    // 因为我们可能误判了其特定系统的最低版本；这里只打印 warning。
    match version.api_version {
        Some(current_api_version) => match Version::from(&current_api_version) {
            Some(current_api_version) => {
                let minimum_api_version = Version::from("1.42").unwrap();
                if current_api_version < minimum_api_version {
                    eprintln!(
                            "WARNING: Docker API version {} is too old, minimum required version is {}. Please update Docker!",
                            current_api_version,
                            minimum_api_version,
                        );
                } else {
                    info!("Docker version is sufficient: {}", current_api_version);
                }
            },
            None => {
                eprintln!(
                    "WARNING: Failed to parse Docker API version: {}",
                    current_api_version
                );
            },
        },
        None => {
            eprintln!(
                "WARNING: Failed to determine Docker version, confirm your Docker is up to date!"
            );
        },
    }

    Ok(docker)
}
