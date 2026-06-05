// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 与远端交换本节点支持协议信息的 handshake 交换协议。

use crate::protocols::wire::handshake::v1::HandshakeMsg;
use aptos_netcore::framing::{read_u16frame, write_u16frame};
use bytes::BytesMut;
use futures::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use std::io;

/// 执行一次 HandshakeMsg 双向交换。
pub async fn exchange_handshake<T>(
    own_handshake: &HandshakeMsg,
    socket: &mut T,
) -> io::Result<HandshakeMsg>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    // 先把本端 handshake 消息序列化并发送给远端。
    let msg = bcs::to_bytes(own_handshake).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to serialize identity msg: {}", e),
        )
    })?;
    write_u16frame(socket, &msg).await?;
    socket.flush().await?;
    // 再读取远端返回的 handshake 消息。
    let mut response = BytesMut::new();
    read_u16frame(socket, &mut response).await?;
    let identity = bcs::from_bytes(&response).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to parse identity msg: {}", e),
        )
    })?;
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use crate::{
        protocols::{
            identity::exchange_handshake,
            wire::handshake::v1::{HandshakeMsg, MessagingProtocolVersion, ProtocolIdSet},
        },
        ProtocolId,
    };
    use aptos_config::network_id::NetworkId;
    use aptos_memsocket::MemorySocket;
    use aptos_types::chain_id::ChainId;
    use futures::{executor::block_on, future::join};
    use std::{collections::BTreeMap, iter::FromIterator};

    fn build_test_connection() -> (MemorySocket, MemorySocket) {
        MemorySocket::new_pair()
    }

    #[test]
    fn simple_handshake() {
        let network_id = NetworkId::Validator;
        let chain_id = ChainId::test();
        let (mut outbound, mut inbound) = build_test_connection();
        // 创建服务端和客户端 handshake 消息。
        let mut supported_protocols = BTreeMap::new();
        supported_protocols.insert(
            MessagingProtocolVersion::V1,
            ProtocolIdSet::from_iter([
                ProtocolId::ConsensusDirectSendBcs,
                ProtocolId::MempoolDirectSend,
            ]),
        );
        let server_handshake = HandshakeMsg {
            chain_id,
            network_id,
            supported_protocols: std::sync::Arc::new(supported_protocols),
        };
        let mut supported_protocols = BTreeMap::new();
        supported_protocols.insert(
            MessagingProtocolVersion::V1,
            ProtocolIdSet::from_iter([
                ProtocolId::ConsensusRpcBcs,
                ProtocolId::ConsensusDirectSendBcs,
            ]),
        );
        let client_handshake = HandshakeMsg {
            supported_protocols: std::sync::Arc::new(supported_protocols),
            chain_id,
            network_id,
        };

        let server_handshake_clone = server_handshake.clone();
        let client_handshake_clone = client_handshake.clone();

        let server = async move {
            let handshake = exchange_handshake(&server_handshake, &mut inbound)
                .await
                .expect("Handshake fails");

            assert_eq!(
                bcs::to_bytes(&handshake).unwrap(),
                bcs::to_bytes(&client_handshake_clone).unwrap()
            );
        };

        let client = async move {
            let handshake = exchange_handshake(&client_handshake, &mut outbound)
                .await
                .expect("Handshake fails");

            assert_eq!(
                bcs::to_bytes(&handshake).unwrap(),
                bcs::to_bytes(&server_handshake_clone).unwrap()
            );
        };

        block_on(join(server, client));
    }

    #[test]
    fn handshake_chain_id_mismatch() {
        let (mut outbound, mut inbound) = MemorySocket::new_pair();
        // 服务端保持默认测试 handshake。
        let server_handshake = HandshakeMsg::new_for_testing();
        // 客户端使用不同 chain id。
        let mut client_handshake = server_handshake.clone();
        client_handshake.chain_id = ChainId::new(client_handshake.chain_id.id() + 1);
        // 双方交换 handshake 后都会在协商阶段发现 chain id 不匹配。
        let server = async move {
            let remote_handshake = exchange_handshake(&server_handshake, &mut inbound)
                .await
                .unwrap();
            server_handshake
                .perform_handshake(&remote_handshake)
                .unwrap_err()
        };

        let client = async move {
            let remote_handshake = exchange_handshake(&client_handshake, &mut outbound)
                .await
                .unwrap();
            client_handshake
                .perform_handshake(&remote_handshake)
                .unwrap_err()
        };

        block_on(join(server, client));
    }

    #[test]
    fn handshake_network_id_mismatch() {
        let (mut outbound, mut inbound) = MemorySocket::new_pair();
        // 服务端保持默认测试 handshake。
        let server_handshake = HandshakeMsg::new_for_testing();
        // 客户端使用不同 network id。
        let mut client_handshake = server_handshake.clone();
        client_handshake.network_id = NetworkId::Public;
        // 双方交换 handshake 后都会在协商阶段发现 network id 不匹配。
        let server = async move {
            let remote_handshake = exchange_handshake(&server_handshake, &mut inbound)
                .await
                .unwrap();
            server_handshake
                .perform_handshake(&remote_handshake)
                .unwrap_err()
        };

        let client = async move {
            let remote_handshake = exchange_handshake(&client_handshake, &mut outbound)
                .await
                .unwrap();
            client_handshake
                .perform_handshake(&remote_handshake)
                .unwrap_err()
        };

        block_on(join(server, client));
    }
}
