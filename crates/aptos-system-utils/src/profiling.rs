// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::utils::{reply_with, reply_with_status};
use anyhow::{anyhow, ensure};
use async_mutex::Mutex;
use http::header::{HeaderValue, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::{Body, Request, Response, StatusCode};
use lazy_static::lazy_static;
use pprof::protos::Message;
use regex::Regex;
use std::{collections::HashMap, time::Duration};
use tracing::info;

lazy_static! {
    static ref CPU_PROFILE_MUTEX: Mutex<()> = Mutex::new(());
}

/// 处理 CPU profiling HTTP 请求并返回 proto 或 flamegraph。
///
/// 支持的 query 参数包括 `seconds`、`frequency` 和 `format`。该入口只负责参数解析、
/// 错误转换和响应 header；真正采样由 `start_cpu_profiling` 完成。
pub async fn handle_cpu_profiling_request(req: Request<Body>) -> hyper::Result<Response<Body>> {
    let query = req.uri().query().unwrap_or("");
    let query_pairs: HashMap<_, _> = url::form_urlencoded::parse(query.as_bytes()).collect();

    let seconds: u64 = match query_pairs.get("seconds") {
        Some(val) => match val.parse() {
            Ok(val) => val,
            Err(err) => return Ok(reply_with_status(StatusCode::BAD_REQUEST, err.to_string())),
        },
        None => 10,
    };

    let frequency: i32 = match query_pairs.get("frequency") {
        Some(val) => match val.parse() {
            Ok(val) => val,
            Err(err) => return Ok(reply_with_status(StatusCode::BAD_REQUEST, err.to_string())),
        },
        None => 99,
    };

    let use_proto = match query_pairs.get("format") {
        Some(format) => match format.as_ref() {
            "proto" => true,
            "flamegraph" => false,
            _ => {
                return Ok(reply_with_status(
                    StatusCode::BAD_REQUEST,
                    "Unsupported format.",
                ))
            },
        },
        _ => true,
    };

    match start_cpu_profiling(seconds, frequency, use_proto).await {
        Ok(body) => {
            let content_type = if use_proto {
                mime::APPLICATION_OCTET_STREAM
            } else {
                mime::IMAGE_SVG
            };
            let headers: Vec<(_, HeaderValue)> = vec![
                (CONTENT_LENGTH, HeaderValue::from(body.len())),
                (CONTENT_DISPOSITION, HeaderValue::from_static("inline")),
                (
                    CONTENT_TYPE,
                    HeaderValue::from_str(content_type.as_ref()).unwrap(),
                ),
            ];
            Ok(reply_with(headers, body))
        },
        Err(e) => {
            info!("Failed to generate cpu profile: {e:?}");
            Ok(reply_with_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            ))
        },
    }
}

/// 在当前进程中启动一次 CPU profiling，并返回序列化后的报告。
///
/// 同一时间只允许一个 profiling 任务运行，避免多个采样器互相干扰。函数会 sleep 指定秒数后
/// 生成报告；调用方取消 future 时，采样 guard 会随 drop 停止，已经消耗的采样时间不会重试。
pub async fn start_cpu_profiling(
    seconds: u64,
    frequency: i32,
    use_proto: bool,
) -> anyhow::Result<Vec<u8>> {
    info!(
        seconds = seconds,
        frequency = frequency,
        use_proto = use_proto,
        "Starting cpu profiling."
    );
    let lock = CPU_PROFILE_MUTEX.try_lock();
    ensure!(lock.is_some(), "A profiling task is already running.");

    // TODO(grao)：与 aptos-profiler crate 合并，减少 profiling 实现重复。
    let guard = pprof::ProfilerGuard::new(frequency)
        .map_err(|e| anyhow!("Failed to start cpu profiling: {e:?}."))?;

    tokio::time::sleep(Duration::from_secs(seconds)).await;

    let mut body = Vec::new();
    let report = guard
        .report()
        .frames_post_processor(frames_post_processor())
        .build()
        .map_err(|e| anyhow!("Failed to generate cpu profiling report: {e:?}."))?;

    if use_proto {
        report
            .pprof()
            .map_err(|e| anyhow!("Failed to generate proto report: {e:?}."))?
            .write_to_vec(&mut body)
            .map_err(|e| anyhow!("Failed to serialize proto report: {e:?}."))?;
    } else {
        report
            .flamegraph(&mut body)
            .map_err(|e| anyhow!("Failed to generate flamegraph report: {e:?}."))?;
    }

    info!("Cpu profiling is done.");

    Ok(body)
}

fn frames_post_processor() -> impl Fn(&mut pprof::Frames) {
    let regex = Regex::new(r"^(.*)-(\d*)$").unwrap();

    move |frames| {
        // Tokio/rayon 等线程名常带数字后缀；去掉后缀可让 flamegraph 聚合同类 worker。
        if let Some((_, [name, _])) = regex.captures(&frames.thread_name).map(|c| c.extract()) {
            frames.thread_name = name.to_string();
        }
    }
}
