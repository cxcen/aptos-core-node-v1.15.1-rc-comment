// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! conn_notifs_channel 是按 peer id 做 key 的 LIFO mpsc 通道。
//!
//! 多个 sender 在 receiver 下一次 poll 前为同一 key 发送多条通知时，receiver 只会看到最后
//! 一条；不同 key 的通知彼此独立。Sender/Receiver 的行为与普通 mpsc 类似。
use crate::peer_manager::ConnectionNotification;
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_types::PeerId;

pub type Sender = aptos_channel::Sender<PeerId, ConnectionNotification>;
pub type Receiver = aptos_channel::Receiver<PeerId, ConnectionNotification>;

pub fn new() -> (Sender, Receiver) {
    aptos_channel::new(QueueStyle::LIFO, 1, None)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::transport::ConnectionMetadata;
    use aptos_config::network_id::NetworkId;
    use futures::{executor::block_on, future::FutureExt, stream::StreamExt};

    fn send_new_peer(sender: &mut Sender, connection: ConnectionMetadata) {
        let peer_id = connection.remote_peer_id;
        let notif = ConnectionNotification::NewPeer(connection, NetworkId::Validator);
        sender.push(peer_id, notif).unwrap()
    }

    fn send_lost_peer(sender: &mut Sender, connection: ConnectionMetadata) {
        let peer_id = connection.remote_peer_id;
        let notif = ConnectionNotification::LostPeer(connection, NetworkId::Validator);
        sender.push(peer_id, notif).unwrap()
    }

    #[test]
    fn send_n_get_1() {
        let (mut sender, mut receiver) = super::new();
        let peer_id_a = PeerId::random();
        let peer_id_b = PeerId::random();
        let task = async move {
            let conn_a = ConnectionMetadata::mock(peer_id_a);
            let conn_b = ConnectionMetadata::mock(peer_id_b);
            send_new_peer(&mut sender, conn_a.clone());
            send_lost_peer(&mut sender, conn_a.clone());
            send_new_peer(&mut sender, conn_a.clone());
            send_lost_peer(&mut sender, conn_a.clone());
            // 同一个 peer 的多条通知只保留最后一条。
            let notif = ConnectionNotification::LostPeer(conn_a.clone(), NetworkId::Validator);
            assert_eq!(receiver.select_next_some().await, notif,);
            // 确认没有同 key 的旧通知残留。
            assert_eq!(receiver.select_next_some().now_or_never(), None);

            send_new_peer(&mut sender, conn_a);
            send_new_peer(&mut sender, conn_b);
            // 不同 peer id 是不同 key，因此会各自保留一条通知。
            let _ = receiver.select_next_some().await;
            let _ = receiver.select_next_some().await;
            // 两条不同 key 的通知消费完后，receiver 不应再 ready。
            assert_eq!(receiver.select_next_some().now_or_never(), None);
        };
        block_on(task);
    }
}
