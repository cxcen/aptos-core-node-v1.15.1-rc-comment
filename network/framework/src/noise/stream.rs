// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `NoiseStream` 在 `AsyncRead`/`AsyncWrite` 上封装 Noise 会话加解密。读侧按帧解密后暴露
//! 明文，写侧先把明文封装为 Noise frame 再交给底层 socket。
//! `poll_read`、`poll_write`、`poll_flush` 和 `poll_close` 必须正确传播 wake 和 EOF；一旦
//! 解密失败或底层 IO 关闭，PeerManager 会把它视为连接终止并清理对应 sender。

use aptos_crypto::{noise, x25519};
use aptos_logger::prelude::*;
use futures::{
    io::{AsyncRead, AsyncWrite},
    ready,
};
use std::{
    convert::TryInto,
    io,
    pin::Pin,
    task::{Context, Poll},
};

//
// NoiseStream
// ------------
//

/// 与远端 peer 建立 Noise 会话后的加密流。
///
/// 写入时把明文封装为带 u16 大端长度前缀的 Noise payload；读取时按同样帧格式取出密文并解密。
#[derive(Debug)]
pub struct NoiseStream<TSocket> {
    /// 底层可读写 socket。
    socket: TSocket,
    /// 已完成 handshake 的 Noise 会话，负责实际加解密。
    session: noise::NoiseSession,
    /// 读写状态机复用的缓冲区。
    buffers: Box<NoiseBuffers>,
    /// 渐进读取一个 Noise frame 的状态。
    read_state: ReadState,
    /// 渐进写入一个 Noise frame 的状态。
    write_state: WriteState,
}

impl<TSocket> NoiseStream<TSocket> {
    /// 用底层 socket 和 post-handshake Noise session 构造 NoiseStream。
    pub fn new(socket: TSocket, session: noise::NoiseSession) -> Self {
        Self {
            socket,
            session,
            buffers: Box::new(NoiseBuffers::new()),
            read_state: ReadState::Init,
            write_state: WriteState::Init,
        }
    }

    /// 返回远端的静态 Noise 公钥。
    pub fn get_remote_static(&self) -> x25519::PublicKey {
        self.session.get_remote_static()
    }
}

//
// Reading a stream
// ----------------
//

/// NoiseStream 读侧状态机。
#[derive(Debug)]
enum ReadState {
    /// 初始状态，下一步读取 frame length。
    Init,
    /// 正在读取两字节的大端 frame length。
    ReadFrameLen { buf: [u8; 2], offset: usize },
    /// 正在读取完整的加密 frame。
    ReadFrame { frame_len: u16, offset: usize },
    /// 把解密后的 frame 分批复制到调用方提供的缓冲区。
    CopyDecryptedFrame { decrypted_len: usize, offset: usize },
    /// 已到达 EOF；Ok 表示正常关闭，Err 表示非预期 EOF。
    Eof(Result<(), ()>),
    /// 解密失败后进入固定错误状态。
    DecryptionError(noise::NoiseError),
}

impl<TSocket> NoiseStream<TSocket>
where
    TSocket: AsyncRead + Unpin,
{
    fn poll_read(&mut self, context: &mut Context, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            trace!("NoiseStream ReadState::{:?}", self.read_state);
            match self.read_state {
                ReadState::Init => {
                    self.read_state = ReadState::ReadFrameLen {
                        buf: [0, 0],
                        offset: 0,
                    };
                },
                ReadState::ReadFrameLen {
                    ref mut buf,
                    ref mut offset,
                } => {
                    match ready!(poll_read_u16frame_len(
                        context,
                        Pin::new(&mut self.socket),
                        buf,
                        offset
                    )) {
                        Ok(Some(frame_len)) => {
                            // 空 frame 不属于合法 NoiseStream payload，按非预期 EOF 处理。
                            if frame_len == 0 {
                                self.read_state = ReadState::Eof(Err(()));
                            } else {
                                self.read_state = ReadState::ReadFrame {
                                    frame_len,
                                    offset: 0,
                                };
                            }
                        },
                        Ok(None) => {
                            self.read_state = ReadState::Eof(Ok(()));
                        },
                        Err(e) => {
                            if e.kind() == io::ErrorKind::UnexpectedEof {
                                self.read_state = ReadState::Eof(Err(()));
                            }
                            return Poll::Ready(Err(e));
                        },
                    }
                },
                ReadState::ReadFrame {
                    frame_len,
                    ref mut offset,
                } => {
                    match ready!(poll_read_exact(
                        context,
                        Pin::new(&mut self.socket),
                        &mut self.buffers.read_buffer[..(frame_len as usize)],
                        offset
                    )) {
                        Ok(()) => {
                            match self.session.read_message_in_place(
                                &mut self.buffers.read_buffer[..(frame_len as usize)],
                            ) {
                                Ok(decrypted) => {
                                    self.read_state = ReadState::CopyDecryptedFrame {
                                        decrypted_len: decrypted.len(),
                                        offset: 0,
                                    };
                                },
                                Err(e) => {
                                    error!(error = %e, "Decryption Error: {}", e);
                                    self.read_state = ReadState::DecryptionError(e);
                                },
                            }
                        },
                        Err(e) => {
                            if e.kind() == io::ErrorKind::UnexpectedEof {
                                self.read_state = ReadState::Eof(Err(()));
                            }
                            return Poll::Ready(Err(e));
                        },
                    }
                },
                ReadState::CopyDecryptedFrame {
                    decrypted_len,
                    ref mut offset,
                } => {
                    let bytes_to_copy = ::std::cmp::min(decrypted_len - *offset, buf.len());
                    buf[..bytes_to_copy].copy_from_slice(
                        &self.buffers.read_buffer[*offset..(*offset + bytes_to_copy)],
                    );
                    trace!(
                        "CopyDecryptedFrame: copied {}/{} bytes",
                        *offset + bytes_to_copy,
                        decrypted_len
                    );
                    *offset += bytes_to_copy;
                    if *offset == decrypted_len {
                        self.read_state = ReadState::Init;
                    }
                    return Poll::Ready(Ok(bytes_to_copy));
                },
                ReadState::Eof(Ok(())) => return Poll::Ready(Ok(0)),
                ReadState::Eof(Err(())) => {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                },
                ReadState::DecryptionError(ref e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("DecryptionError: {}", e),
                    )))
                },
            }
        }
    }
}

//
// Writing a stream
// ----------------
//

/// NoiseStream 写侧状态机。
#[derive(Debug)]
enum WriteState {
    /// 初始状态，等待新的明文输入或 flush。
    Init,
    /// 正在把调用方提供的明文复制到写缓冲区。
    BufferData { offset: usize },
    /// 正在把加密 frame 写到底层 socket。
    WriteEncryptedFrame { frame_len: u16, offset: usize },
    /// 正在 flush 底层 socket。
    Flush,
    /// 底层 socket 已无法继续写入。
    Eof,
    /// 加密失败后进入固定错误状态。
    EncryptionError(noise::NoiseError),
}

impl<TSocket> NoiseStream<TSocket>
where
    TSocket: AsyncWrite + Unpin,
{
    fn poll_write_or_flush(
        &mut self,
        context: &mut Context,
        buf: Option<&[u8]>,
    ) -> Poll<io::Result<Option<usize>>> {
        loop {
            trace!(
                "NoiseStream {} WriteState::{:?}",
                if buf.is_some() {
                    "poll_write"
                } else {
                    "poll_flush"
                },
                self.write_state,
            );
            match self.write_state {
                WriteState::Init => {
                    if buf.is_some() {
                        self.write_state = WriteState::BufferData { offset: 0 };
                    } else {
                        return Poll::Ready(Ok(None));
                    }
                },
                WriteState::BufferData { ref mut offset } => {
                    let bytes_buffered = if let Some(buf) = buf {
                        let bytes_to_copy =
                            ::std::cmp::min(MAX_WRITE_BUFFER_LENGTH - *offset, buf.len());
                        self.buffers.write_buffer[*offset..(*offset + bytes_to_copy)]
                            .copy_from_slice(&buf[..bytes_to_copy]);
                        trace!("BufferData: buffered {}/{} bytes", bytes_to_copy, buf.len());
                        *offset += bytes_to_copy;
                        Some(bytes_to_copy)
                    } else {
                        None
                    };

                    if buf.is_none() || *offset == MAX_WRITE_BUFFER_LENGTH {
                        match self
                            .session
                            .write_message_in_place(&mut self.buffers.write_buffer[..*offset])
                        {
                            Ok(authentication_tag) => {
                                // 加密后的 payload 需要追加认证 tag。
                                self.buffers.write_buffer[*offset..*offset + noise::AES_GCM_TAGLEN]
                                    .copy_from_slice(&authentication_tag);
                                // frame length 是明文长度加密后得到的总密文长度。
                                let frame_len = noise::encrypted_len(*offset);
                                let frame_len = frame_len
                                    .try_into()
                                    .expect("offset should be able to fit in u16");
                                self.write_state = WriteState::WriteEncryptedFrame {
                                    frame_len,
                                    offset: 0,
                                };
                            },
                            Err(e) => {
                                error!(error = %e, "Encryption Error: {}", e);
                                let err = io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("EncryptionError: {}", e),
                                );
                                self.write_state = WriteState::EncryptionError(e);
                                return Poll::Ready(Err(err));
                            },
                        }
                    }

                    if let Some(bytes_buffered) = bytes_buffered {
                        return Poll::Ready(Ok(Some(bytes_buffered)));
                    }
                },
                WriteState::WriteEncryptedFrame {
                    frame_len,
                    ref mut offset,
                } => {
                    // TODO: 后续改为零拷贝或复用缓冲区，避免这里的内存拷贝。
                    let frame_len_bytes = &u16::to_be_bytes(frame_len);
                    let message_bytes = &self.buffers.write_buffer[..(frame_len as usize)];
                    let message_and_len_bytes = [frame_len_bytes, message_bytes].concat();
                    match ready!(poll_write_all(
                        context,
                        Pin::new(&mut self.socket),
                        &message_and_len_bytes,
                        offset
                    )) {
                        Ok(()) => {
                            self.write_state = WriteState::Flush;
                        },
                        Err(e) => {
                            if e.kind() == io::ErrorKind::WriteZero {
                                self.write_state = WriteState::Eof;
                            }
                            return Poll::Ready(Err(e));
                        },
                    }
                },
                WriteState::Flush => {
                    ready!(Pin::new(&mut self.socket).poll_flush(context))?;
                    self.write_state = WriteState::Init;
                },
                WriteState::Eof => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                WriteState::EncryptionError(ref e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("EncryptionError: {}", e),
                    )))
                },
            }
        }
    }

    fn poll_write(&mut self, context: &mut Context, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(bytes_written) = ready!(self.poll_write_or_flush(context, Some(buf)))? {
            Poll::Ready(Ok(bytes_written))
        } else {
            unreachable!();
        }
    }

    fn poll_flush(&mut self, context: &mut Context) -> Poll<io::Result<()>> {
        if ready!(self.poll_write_or_flush(context, None))?.is_none() {
            Poll::Ready(Ok(()))
        } else {
            unreachable!();
        }
    }
}

//
// Trait implementations
// ---------------------
//

impl<TSocket> AsyncRead for NoiseStream<TSocket>
where
    TSocket: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_read(context, buf)
    }
}

impl<TSocket> AsyncWrite for NoiseStream<TSocket>
where
    TSocket: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write(context, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush(context)
    }

    fn poll_close(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_close(context)
    }
}

//
// NoiseBuffers
// ------------
//
// 加密消息由 payload 和认证 tag 组成，因此最大可写明文长度要扣掉 Noise 额外开销。
const MAX_WRITE_BUFFER_LENGTH: usize = noise::decrypted_len(noise::MAX_SIZE_NOISE_MSG);

/// NoiseStream 读写状态机使用的缓冲区集合。
struct NoiseBuffers {
    /// 读缓冲区先保存收到的密文，随后原地保存解密后的明文。
    read_buffer: [u8; noise::MAX_SIZE_NOISE_MSG],
    /// 写缓冲区先保存待发送明文，随后原地保存加密后的密文。
    write_buffer: [u8; noise::MAX_SIZE_NOISE_MSG],
}

impl NoiseBuffers {
    fn new() -> Self {
        Self {
            read_buffer: [0; noise::MAX_SIZE_NOISE_MSG],
            write_buffer: [0; noise::MAX_SIZE_NOISE_MSG],
        }
    }
}

/// 手写 Debug，避免日志中打印大块缓冲区内容。
impl ::std::fmt::Debug for NoiseBuffers {
    fn fmt(&self, f: &mut ::std::fmt::Formatter) -> ::std::fmt::Result {
        f.debug_struct("NoiseBuffers").finish()
    }
}

//
// Helpers for writing to and reading from a socket
// ------------------------------------------------
//

/// 将 buf 从 offset 开始完整写入 socket；只有写完才返回 Ready。
fn poll_write_all<TSocket>(
    context: &mut Context,
    mut socket: Pin<&mut TSocket>,
    buf: &[u8],
    offset: &mut usize,
) -> Poll<io::Result<()>>
where
    TSocket: AsyncWrite,
{
    assert!(*offset <= buf.len());
    loop {
        let n = ready!(socket.as_mut().poll_write(context, &buf[*offset..]))?;
        trace!("poll_write_all: wrote {}/{} bytes", *offset + n, buf.len());
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        assert!(n <= buf.len() - *offset);
        *offset += n;

        if *offset == buf.len() {
            return Poll::Ready(Ok(()));
        }
    }
}

/// 从 socket 读取 u16 frame length。
///
/// 返回 Ok(None) 表示远端正常关闭；UnexpectedEof 表示只读到部分长度字节；Ok(Some(n)) 表示新 frame 长度。
fn poll_read_u16frame_len<TSocket>(
    context: &mut Context,
    socket: Pin<&mut TSocket>,
    buf: &mut [u8; 2],
    offset: &mut usize,
) -> Poll<io::Result<Option<u16>>>
where
    TSocket: AsyncRead,
{
    match ready!(poll_read_exact(context, socket, buf, offset)) {
        Ok(()) => Poll::Ready(Ok(Some(u16::from_be_bytes(*buf)))),
        Err(e) => {
            if *offset == 0 && e.kind() == io::ErrorKind::UnexpectedEof {
                return Poll::Ready(Ok(None));
            }
            Poll::Ready(Err(e))
        },
    }
}

/// 持续调用 poll_read，直到缓冲区读满。
///
/// TCP 数据可能被分片，因此该函数可能长时间 pending，调用方需要在外层设置超时。
fn poll_read_exact<TSocket>(
    context: &mut Context,
    mut socket: Pin<&mut TSocket>,
    buf: &mut [u8],
    offset: &mut usize,
) -> Poll<io::Result<()>>
where
    TSocket: AsyncRead,
{
    assert!(*offset <= buf.len());
    loop {
        let n = ready!(socket.as_mut().poll_read(context, &mut buf[*offset..]))?;
        trace!("poll_read_exact: read {}/{} bytes", *offset + n, buf.len());
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        assert!(n <= buf.len() - *offset);
        *offset += n;
        if *offset == buf.len() {
            return Poll::Ready(Ok(()));
        }
    }
}

//
// Tests
// -----
//

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        noise::{AntiReplayTimestamps, HandshakeAuthMode, NoiseUpgrader},
        testutils::fake_socket::{ReadOnlyTestSocket, ReadWriteTestSocket},
    };
    use aptos_config::network_id::NetworkContext;
    use aptos_crypto::{test_utils::TEST_SEED, traits::Uniform as _, x25519};
    use aptos_memsocket::MemorySocket;
    use futures::{
        executor::block_on,
        future::join,
        io::{AsyncReadExt, AsyncWriteExt},
    };
    use rand::SeedableRng as _;
    use std::io;

    /// 构造一对测试用 NoiseUpgrader 和公钥。
    fn build_peers() -> (
        (NoiseUpgrader, x25519::PublicKey),
        (NoiseUpgrader, x25519::PublicKey),
    ) {
        let mut rng = ::rand::rngs::StdRng::from_seed(TEST_SEED);

        let client_private = x25519::PrivateKey::generate(&mut rng);
        let client_public = client_private.public_key();
        let client_peer_id = aptos_types::account_address::from_identity_public_key(client_public);
        let client_network_context = NetworkContext::mock_with_peer_id(client_peer_id);

        let server_private = x25519::PrivateKey::generate(&mut rng);
        let server_public = server_private.public_key();
        let server_peer_id = aptos_types::account_address::from_identity_public_key(server_public);
        let server_network_context = NetworkContext::mock_with_peer_id(server_peer_id);

        let client = NoiseUpgrader::new(
            client_network_context,
            client_private,
            HandshakeAuthMode::server_only(&[client_network_context.network_id()]),
        );
        let server = NoiseUpgrader::new(
            server_network_context,
            server_private,
            HandshakeAuthMode::server_only(&[server_network_context.network_id()]),
        );

        ((client, client_public), (server, server_public))
    }

    /// 在内存 socket 上完成一对测试 peer 的 Noise handshake。
    fn perform_handshake(
        client: NoiseUpgrader,
        server_public_key: x25519::PublicKey,
        server: NoiseUpgrader,
    ) -> (NoiseStream<MemorySocket>, NoiseStream<MemorySocket>) {
        // 使用内存 socket 避免测试依赖真实网络。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        // 客户端和服务端并发执行 handshake，模拟真实拨入/拨出路径。
        let server_peer_id = server.network_context.peer_id();
        let (client_session, server_session) = block_on(join(
            client.upgrade_outbound(
                dialer_socket,
                server_peer_id,
                server_public_key,
                AntiReplayTimestamps::now,
            ),
            server.upgrade_inbound(listener_socket),
        ));

        // 测试 helper 只需要握手后的 NoiseStream，peer role 在这里丢弃。
        let (client_session, _) = client_session.unwrap();
        let (server_session, _, _) = server_session.unwrap();
        (client_session, server_session)
    }

    #[test]
    fn simple_test() -> io::Result<()> {
        // 建立完成 handshake 的测试连接。
        let ((client, _client_public), (server, server_public)) = build_peers();
        let (mut client, mut server) = perform_handshake(client, server_public, server);

        block_on(client.write_all(b"stormlight"))?;
        block_on(client.write_all(b" "))?;
        block_on(client.write_all(b"archive"))?;
        block_on(client.flush())?;
        block_on(client.close())?;

        let mut buf = Vec::new();
        block_on(server.read_to_end(&mut buf))?;

        assert_eq!(buf, b"stormlight archive");

        Ok(())
    }

    // 以前全 0 输入会导致持续读取并最终超时；现在应快速返回 EOF/错误。
    #[test]
    fn dont_read_forever() {
        // 构造一个会持续返回 0 的假 socket。
        let mut fake_socket = ReadOnlyTestSocket::new(&[0u8]);
        fake_socket.set_trailing();
        // 使用测试 NoiseSession，让测试只覆盖流读取状态机。
        let noise_session = noise::NoiseSession::new_for_testing();
        let mut peer = NoiseStream::new(fake_socket, noise_session);
        // 确认不会无限读取。
        block_on(async move {
            let mut buffer = [0u8; 128];
            let res = peer.read(&mut buffer).await;
            assert!(res.is_err());
        });
    }

    #[test]
    fn interleaved_writes() {
        // 建立完成 handshake 的测试连接。
        let ((client, _client_public), (server, server_public)) = build_peers();
        let (mut client, mut server) = perform_handshake(client, server_public, server);

        block_on(client.write_all(b"The Name of the Wind")).unwrap();
        block_on(client.flush()).unwrap();
        block_on(client.write_all(b"The Wise Man's Fear")).unwrap();
        block_on(client.flush()).unwrap();

        block_on(server.write_all(b"The Doors of Stone")).unwrap();
        block_on(server.flush()).unwrap();

        let mut buf = [0; 20];
        block_on(server.read_exact(&mut buf)).unwrap();
        assert_eq!(&buf, b"The Name of the Wind");
        let mut buf = [0; 19];
        block_on(server.read_exact(&mut buf)).unwrap();
        assert_eq!(&buf, b"The Wise Man's Fear");

        let mut buf = [0; 18];
        block_on(client.read_exact(&mut buf)).unwrap();
        assert_eq!(&buf, b"The Doors of Stone");
    }

    #[test]
    fn u16_max_writes() {
        // 建立完成 handshake 的测试连接。
        let ((client, _client_public), (server, server_public)) = build_peers();
        let (mut client, mut server) = perform_handshake(client, server_public, server);

        let buf_send = [1; noise::MAX_SIZE_NOISE_MSG];
        block_on(client.write_all(&buf_send)).unwrap();
        block_on(client.flush()).unwrap();

        let mut buf_receive = [0; noise::MAX_SIZE_NOISE_MSG];
        block_on(server.read_exact(&mut buf_receive)).unwrap();
        assert_eq!(&buf_receive[..], &buf_send[..]);
    }

    #[test]
    fn fragmented_stream() {
        // 使用可分片读的测试 socket，覆盖 TCP 分片场景。
        let (mut dialer_socket, mut listener_socket) = ReadWriteTestSocket::new_pair();
        // 强制两端读操作分片返回。
        dialer_socket.set_fragmented_read();
        listener_socket.set_fragmented_read();
        // 构造测试 peer 并在分片 socket 上完成 handshake。
        let ((client, _client_public_key), (server, server_public_key)) = build_peers();
        let server_peer_id = server.network_context.peer_id();
        let (client, server) = block_on(join(
            client.upgrade_outbound(
                dialer_socket,
                server_peer_id,
                server_public_key,
                AntiReplayTimestamps::now,
            ),
            server.upgrade_inbound(listener_socket),
        ));
        // 取出握手成功后的 NoiseStream。
        let (mut client, _) = client.unwrap();
        let (mut server, _, _) = server.unwrap();
        // 验证多次写入和交错读写在分片底层流上仍能保持消息内容。
        block_on(client.write_all(b"The Name of the Wind")).unwrap();
        block_on(client.flush()).unwrap();
        block_on(client.write_all(b"The Wise Man's Fear")).unwrap();
        block_on(client.flush()).unwrap();

        block_on(server.write_all(b"The Doors of Stone")).unwrap();
        block_on(server.flush()).unwrap();

        let mut buf = [0; 20];
        block_on(server.read_exact(&mut buf)).unwrap();
        assert_eq!(&buf, b"The Name of the Wind");
        let mut buf = [0; 19];
        block_on(server.read_exact(&mut buf)).unwrap();
        assert_eq!(&buf, b"The Wise Man's Fear");

        let mut buf = [0; 18];
        block_on(client.read_exact(&mut buf)).unwrap();
        assert_eq!(&buf, b"The Doors of Stone");
    }
}
