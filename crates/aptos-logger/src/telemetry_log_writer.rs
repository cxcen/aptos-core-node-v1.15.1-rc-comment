// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::counters::{APTOS_LOG_INGEST_WRITER_DISCONNECTED, APTOS_LOG_INGEST_WRITER_FULL};
use futures::channel;
use std::{
    io::{Error, ErrorKind},
    sync,
};

#[derive(Debug)]
pub enum TelemetryLog {
    Log(String),
    Flush(sync::mpsc::SyncSender<()>),
}

/// 写入 telemetry 日志队列的轻量适配器。
/// `write` 和 `flush` 都使用 `try_send`，不会等待接收端消费；通道满或断开时立即返回错误。
#[derive(Debug)]
pub(crate) struct TelemetryLogWriter {
    tx: channel::mpsc::Sender<TelemetryLog>,
}

impl TelemetryLogWriter {
    pub fn new(tx: channel::mpsc::Sender<TelemetryLog>) -> Self {
        Self { tx }
    }
}

impl TelemetryLogWriter {
    /// 尝试把一条日志写入 telemetry 队列，并按失败字节数更新写入失败指标。
    pub fn write(&mut self, log: String) -> std::io::Result<usize> {
        let len = log.len();
        match self.tx.try_send(TelemetryLog::Log(log)) {
            Ok(_) => Ok(len),
            Err(err) => {
                if err.is_full() {
                    APTOS_LOG_INGEST_WRITER_FULL.inc_by(len as u64);
                    Err(Error::new(ErrorKind::WouldBlock, "Channel full"))
                } else {
                    APTOS_LOG_INGEST_WRITER_DISCONNECTED.inc_by(len as u64);
                    Err(Error::new(ErrorKind::ConnectionRefused, "Disconnected"))
                }
            },
        }
    }

    #[allow(dead_code)]
    /// 尝试发送刷新请求，返回用于等待刷新完成的接收端。
    pub fn flush(&mut self) -> std::io::Result<sync::mpsc::Receiver<()>> {
        let (tx, rx) = sync::mpsc::sync_channel(1);
        match self.tx.try_send(TelemetryLog::Flush(tx)) {
            Ok(_) => Ok(rx),
            Err(err) => {
                if err.is_full() {
                    Err(Error::new(ErrorKind::WouldBlock, "Channel full"))
                } else {
                    Err(Error::new(ErrorKind::ConnectionRefused, "Disconnected"))
                }
            },
        }
    }
}
