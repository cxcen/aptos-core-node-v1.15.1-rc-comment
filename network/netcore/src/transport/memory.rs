// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transport::Transport;
use aptos_memsocket::{MemoryListener, MemorySocket};
use aptos_types::{
    network_address::{parse_memory, NetworkAddress, Protocol},
    PeerId,
};
use futures::{future, stream::Stream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

/// 用于构建本进程内存连接的 transport。
///
/// 该 transport 只在测试、fuzzing 或 testing feature 下启用。它通过
/// `aptos_memsocket` 的全局 switchboard 连接同一进程内的端口，不经过 OS 网络栈，
/// 因此没有真实 TCP 的路由、防火墙、半关闭和缓冲区平台差异。
#[derive(Clone, Debug, Default)]
pub struct MemoryTransport;

impl Transport for MemoryTransport {
    type Error = io::Error;
    type Inbound = future::Ready<Result<Self::Output, Self::Error>>;
    type Listener = Listener;
    type Outbound = future::Ready<Result<Self::Output, Self::Error>>;
    type Output = MemorySocket;

    fn listen_on(
        &self,
        addr: NetworkAddress,
    ) -> Result<(Self::Listener, NetworkAddress), Self::Error> {
        let port = match addr.as_slice() {
            [Protocol::Memory(port)] => *port,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Unexpected listening network address: '{}', \
                         expected format: '/memory/<port>'",
                        addr
                    ),
                ))
            },
        };

        let listener = MemoryListener::bind(port)?;
        let actual_port = listener.local_addr();
        let listen_addr = NetworkAddress::from(Protocol::Memory(actual_port));

        Ok((Listener::new(listener), listen_addr))
    }

    fn dial(&self, _peer_id: PeerId, addr: NetworkAddress) -> Result<Self::Outbound, Self::Error> {
        let (port, _addr_suffix) = parse_memory(addr.as_slice()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Unexpected dialing network address: '{}', \
                     expected format: '/memory/<port>/..'",
                    addr
                ),
            )
        })?;
        // TODO(philiphayes): 基础 memory transport 不应允许尾随协议。
        let socket = MemorySocket::connect(port)?;
        Ok(future::ready(Ok(socket)))
    }
}

#[must_use = "streams do nothing unless polled"]
#[derive(Debug)]
pub struct Listener {
    inner: MemoryListener,
}

impl Listener {
    pub fn new(inner: MemoryListener) -> Self {
        Listener { inner }
    }
}

impl Stream for Listener {
    type Item = io::Result<(future::Ready<io::Result<MemorySocket>>, NetworkAddress)>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<Option<Self::Item>> {
        // `incoming()` 返回的 stream 只临时借用 listener；wake 注册委托给底层 memory channel。
        // Ready 后把 socket 包成立即完成的 inbound future，保持 `Transport` trait 的统一形态。
        let mut incoming = self.inner.incoming();
        match Pin::new(&mut incoming).poll_next(context) {
            Poll::Ready(Some(Ok(socket))) => {
                // MemoryTransport 的 dialer 地址不代表可回拨地址；使用端口 0
                // 明确表示该地址不应用于后续拨号。
                let dialer_addr = NetworkAddress::from(Protocol::Memory(0));
                Poll::Ready(Some(Ok((future::ready(Ok(socket)), dialer_addr))))
            },
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod test {
    use crate::transport::{memory::MemoryTransport, Transport};
    use aptos_types::PeerId;
    use futures::{
        executor::block_on,
        future::join,
        io::{AsyncReadExt, AsyncWriteExt},
        stream::StreamExt,
    };

    #[test]
    fn simple_listen_and_dial() -> Result<(), ::std::io::Error> {
        let t = MemoryTransport;

        let (listener, addr) = t.listen_on("/memory/0".parse().unwrap())?;

        let listener = async move {
            let (item, _listener) = listener.into_future().await;
            let (inbound, _addr) = item.unwrap().unwrap();
            let mut socket = inbound.await.unwrap();

            let mut buf = Vec::new();
            socket.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"hello world");
        };
        let peer_id = PeerId::random();
        let outbound = t.dial(peer_id, addr)?;

        let dialer = async move {
            let mut socket = outbound.await.unwrap();
            socket.write_all(b"hello world").await.unwrap();
            socket.flush().await.unwrap();
        };

        block_on(join(dialer, listener));
        Ok(())
    }

    #[test]
    fn unsupported_multiaddrs() {
        let t = MemoryTransport;

        let result = t.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap());
        assert!(result.is_err());

        let peer_id = PeerId::random();
        let result = t.dial(peer_id, "/ip4/127.0.0.1/tcp/22".parse().unwrap());
        assert!(result.is_err());
    }
}
