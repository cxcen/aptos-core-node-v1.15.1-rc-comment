// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{metrics::increment_log_ingest_too_large_by, sender::TelemetrySender};
use aptos_logger::{prelude::*, telemetry_log_writer::TelemetryLog};
use futures::{channel::mpsc, StreamExt};
use std::time::Duration;
use tokio::time::interval;
use tokio_stream::wrappers::IntervalStream;

const MAX_BYTES: usize = 128 * 1024;
const MAX_BATCH_TIME: Duration = Duration::from_secs(5);

/// telemetry log 批量发送器。
///
/// 该结构从 logger 的异步通道接收日志，按字节上限或时间窗口 flush。
/// 超过单批上限的单条日志会被直接丢弃并计数，不会阻塞节点执行路径。
pub(crate) struct TelemetryLogSender {
    sender: TelemetrySender,
    batch: Vec<String>,
    max_bytes: usize,
    current_bytes: usize,
}

impl TelemetryLogSender {
    pub fn new(sender: TelemetrySender) -> Self {
        Self {
            // TODO: 评估是否复用外部 sender，避免重复保存客户端状态。
            sender,
            batch: Vec::new(),
            max_bytes: MAX_BYTES,
            current_bytes: 0,
        }
    }

    fn drain_batch(&mut self) -> Vec<String> {
        // drain 会重置当前批次大小；调用方随后负责异步发送。
        let batch: Vec<_> = self.batch.drain(..).collect();
        self.current_bytes = 0;
        batch
    }

    pub(crate) fn add_to_batch(&mut self, log: String) -> Option<Vec<String>> {
        if log.len() > self.max_bytes {
            // 单条日志过大时直接忽略，避免一个日志占满 telemetry 发送缓冲。
            warn!("Log ignored, size: {}", log.len());
            increment_log_ingest_too_large_by(1);
            return None;
        }

        self.current_bytes += log.len();
        self.batch.push(log);

        if self.current_bytes > self.max_bytes {
            // 达到批次上限后返回完整批次，由调用方立即发送。
            return Some(self.drain_batch());
        }
        None
    }

    pub async fn handle_next_log(&mut self, log: TelemetryLog) {
        match log {
            TelemetryLog::Log(log) => {
                if let Some(batch) = self.add_to_batch(log) {
                    self.sender.try_send_logs(batch).await;
                }
            },
            TelemetryLog::Flush(tx) => {
                // Flush 请求要求尽力发送当前批次，然后通知调用方 flush 已处理。
                self.flush_batch().await;
                let _ = tx.send(());
            },
        }
    }

    pub async fn flush_batch(&mut self) {
        if !self.batch.is_empty() {
            let drained = self.drain_batch();
            self.sender.try_send_logs(drained).await;
        }
    }

    pub async fn start(mut self, mut rx: mpsc::Receiver<TelemetryLog>) {
        debug!("Started Telemetry Log Sender");
        let mut interval = IntervalStream::new(interval(MAX_BATCH_TIME)).fuse();

        loop {
            ::futures::select! {
                log = rx.select_next_some() => {
                    self.handle_next_log(log).await;
                },
                _ = interval.select_next_some() => {
                    // 时间窗口到达时 flush 当前批次，即使尚未达到字节上限。
                    self.flush_batch().await;
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        sender::TelemetrySender,
        telemetry_log_sender::{TelemetryLogSender, MAX_BYTES},
    };
    use aptos_config::config::NodeConfig;
    use aptos_types::chain_id::ChainId;
    use reqwest::Url;

    #[tokio::test]
    async fn test_add_to_batch() {
        let telemetry_sender = TelemetrySender::new(
            Url::parse("https://telemetry.svc").expect("unable to parse url"),
            ChainId::test(),
            &NodeConfig::default(),
        );
        let mut sender = TelemetryLogSender::new(telemetry_sender);

        for _i in 0..2 {
            // 超过上限的单条日志不应进入批次。
            let batch = sender.add_to_batch("a".repeat(MAX_BYTES + 1));
            assert!(batch.is_none());

            // 未达到大小上限时不会自动 flush。
            let to_send = vec!["test"];
            let batch = sender.add_to_batch(to_send[0].to_string());
            assert!(batch.is_none());
            let batch = sender.drain_batch();
            assert_eq!(batch.len(), 1);
            assert_eq!(batch, to_send);

            // 构造会触发 max bytes 的批次。
            let bytes_per_string = 11;
            let mut num_strings = (MAX_BYTES + 1) / bytes_per_string;
            if !(MAX_BYTES + 1).is_multiple_of(bytes_per_string) {
                num_strings += 1;
            }
            let to_send: Vec<_> = (0..num_strings).map(|i| format!("{:11}", i)).collect();
            to_send.iter().enumerate().for_each(|(i, s)| {
                // 每轮仍验证超大单条日志会被拒绝。
                let batch = sender.add_to_batch("a".repeat(MAX_BYTES + 1));
                assert!(batch.is_none());

                let batch = sender.add_to_batch(s.clone());
                if i == (num_strings - 1) {
                    assert!(batch.is_some());
                    assert_eq!(batch.unwrap(), to_send);
                } else {
                    assert!(batch.is_none());
                }
            })
        }
    }
}
