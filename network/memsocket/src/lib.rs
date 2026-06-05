// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_infallible::Mutex;
use bytes::{Buf, Bytes};
use futures::{
    channel::mpsc::{self, UnboundedReceiver, UnboundedSender},
    io::{AsyncRead, AsyncWrite, Error, ErrorKind, Result},
    ready,
    stream::{FusedStream, Stream},
    task::{Context, Poll},
};
use once_cell::sync::Lazy;
use std::{collections::HashMap, num::NonZeroU16, pin::Pin};

/// 所有内存 socket server 的全局交换板。
static SWITCHBOARD: Lazy<Mutex<SwitchBoard>> = Lazy::new(|| Mutex::new(SwitchBoard::new()));

/// 搜索可用端口时的起始端口。
const PORT_TO_START_AT: u16 = 1; // 端口 0 用来请求随机端口。

/// 保存已绑定内存 socket server 以及下一次端口搜索位置的结构。
///
/// 该结构由全局 `SWITCHBOARD` 的互斥锁保护。它只模拟同一进程内的端口注册表，
/// 不对应 OS 端口，也不提供跨进程可见性。
struct SwitchBoard {
    pub port_to_sender_map: HashMap<NonZeroU16, UnboundedSender<MemorySocket>>,
    pub next_port_to_check: u16,
}

impl SwitchBoard {
    pub fn new() -> Self {
        SwitchBoard {
            port_to_sender_map: HashMap::new(),
            next_port_to_check: PORT_TO_START_AT,
        }
    }
}

/// 监听内存连接的 socket server。
///
/// 通过 [`bind`] 绑定端口后，`MemoryListener` 会把该端口注册到全局
/// `SWITCHBOARD`。调用 [`incoming`][`MemoryListener::incoming`] 得到的异步
/// stream 会接收 `MemorySocket::connect` 送入的 socket。
///
/// 当 listener 被 drop 时，它会从 `SWITCHBOARD` 移除发送端；之后新的连接会失败，
/// 已经交给调用方的 socket pair 不受影响。
///
/// [`bind`]: #method.bind
/// [`MemoryListener::incoming`]: #method.incoming
///
/// # 示例
///
/// ```rust,no_run
/// use std::io::Result;
///
/// use aptos_memsocket::{MemoryListener, MemorySocket};
/// use futures::prelude::*;
///
/// async fn write_stormlight(mut stream: MemorySocket) -> Result<()> {
///     let msg = b"The most important step a person can take is always the next one.";
///     stream.write_all(msg).await?;
///     stream.flush().await
/// }
///
/// async fn listen() -> Result<()> {
///     let mut listener = MemoryListener::bind(16)?;
///     let mut incoming = listener.incoming();
///
///     // 串行接受并处理连接。
///     while let Some(stream) = incoming.next().await {
///         write_stormlight(stream?).await?;
///     }
///     Ok(())
/// }
/// ```
#[derive(Debug)]
pub struct MemoryListener {
    incoming: UnboundedReceiver<MemorySocket>,
    port: NonZeroU16,
}

impl Drop for MemoryListener {
    fn drop(&mut self) {
        let mut switchboard = (*SWITCHBOARD).lock();
        // listener drop 时移除 switchboard 中的发送端，使后续 connect 无法再找到该端口。
        switchboard.port_to_sender_map.remove(&self.port);
    }
}

impl MemoryListener {
    /// 创建并绑定到指定端口的 `MemoryListener`。
    ///
    /// 返回的 listener 已可接受连接。
    ///
    /// 端口号为 0 时表示请求自动分配端口；实际分配结果可通过 [`local_addr`] 查询。
    /// 端口分配只在本进程全局 switchboard 内生效，不占用 OS 网络端口。
    ///
    /// # 示例
    /// 创建绑定到端口 16 的 `MemoryListener`：
    ///
    /// ```rust,no_run
    /// use aptos_memsocket::MemoryListener;
    ///
    /// # fn main () -> ::std::io::Result<()> {
    /// let listener = MemoryListener::bind(16)?;
    /// # Ok(())}
    /// ```
    ///
    /// [`local_addr`]: #method.local_addr
    pub fn bind(port: u16) -> Result<Self> {
        let mut switchboard = (*SWITCHBOARD).lock();

        // 确定要绑定的端口；传入 0 时从可用端口中分配一个。
        let port = if port != 0 {
            let port = NonZeroU16::new(port).unwrap_or_else(|| unreachable!());
            if switchboard.port_to_sender_map.contains_key(&port) {
                return Err(ErrorKind::AddrInUse.into());
            }
            port
        } else {
            // 检查 switchboard 是否已经占满所有非零端口。
            if Some(switchboard.port_to_sender_map.len())
                == u16::MAX.checked_sub(1).map(usize::from)
            {
                return Err(ErrorKind::AddrInUse.into());
            }

            // 查找一个未使用端口。
            loop {
                let port = NonZeroU16::new(switchboard.next_port_to_check)
                    .unwrap_or_else(|| unreachable!());

                // 避免溢出到 0；端口 0 是自动分配哨兵值，不能作为实际绑定端口。
                switchboard.next_port_to_check = switchboard
                    .next_port_to_check
                    .checked_add(1)
                    .unwrap_or(PORT_TO_START_AT);
                if !switchboard.port_to_sender_map.contains_key(&port) {
                    break port;
                }
            }
        };

        let (sender, receiver) = mpsc::unbounded();
        switchboard.port_to_sender_map.insert(port, sender);

        Ok(Self {
            incoming: receiver,
            port,
        })
    }

    /// 返回该 listener 绑定的本地内存端口。
    ///
    /// 绑定端口 0 后，可用该方法确认实际分配到的端口。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use aptos_memsocket::MemoryListener;
    ///
    /// # fn main () -> ::std::io::Result<()> {
    /// let listener = MemoryListener::bind(16)?;
    ///
    /// assert_eq!(listener.local_addr(), 16);
    /// # Ok(())}
    /// ```
    pub fn local_addr(&self) -> u16 {
        self.port.get()
    }

    /// 返回该 listener 接受的 socket stream。
    ///
    /// 返回的 [`Stream`] 通过轮询内部 mpsc receiver 接收新连接。`poll` 为
    /// `Pending` 时，waker 由 mpsc receiver 保存；有新的 `connect` 发送 socket
    /// 时会唤醒任务。
    ///
    /// # 示例
    ///
    /// ```rust,no_run
    /// use futures::prelude::*;
    /// use aptos_memsocket::MemoryListener;
    ///
    /// # async fn work () -> ::std::io::Result<()> {
    /// let mut listener = MemoryListener::bind(16)?;
    /// let mut incoming = listener.incoming();
    ///
    /// // 串行接受并处理连接。
    /// while let Some(stream) = incoming.next().await {
    ///     match stream {
    ///         Ok(stream) => {
    ///             println!("new connection!");
    ///         },
    ///         Err(e) => { /* 连接失败 */ }
    ///     }
    /// }
    /// # Ok(())}
    /// ```
    pub fn incoming(&mut self) -> Incoming<'_> {
        Incoming { inner: self }
    }

    fn poll_accept(&mut self, context: &mut Context) -> Poll<Result<MemorySocket>> {
        match Pin::new(&mut self.incoming).poll_next(context) {
            Poll::Ready(Some(socket)) => Poll::Ready(Ok(socket)),
            Poll::Ready(None) => {
                let err = Error::other("MemoryListener unknown error");
                Poll::Ready(Err(err))
            },
            Poll::Pending => Poll::Pending,
        }
    }
}

/// `MemoryListener::incoming` 返回的 stream，表示 listener 接收到的 socket。
#[must_use = "streams do nothing unless polled"]
#[derive(Debug)]
pub struct Incoming<'a> {
    inner: &'a mut MemoryListener,
}

impl Stream for Incoming<'_> {
    type Item = Result<MemorySocket>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<Option<Self::Item>> {
        let socket = ready!(self.inner.poll_accept(context)?);
        Poll::Ready(Some(Ok(socket)))
    }
}

/// 两个本地 socket 之间的内存流。
///
/// `MemorySocket` 可以通过 [`connect`] 连接某个内存端口创建，也可以由
/// [listener] [accepting] 得到。读写接口实现了 `futures::io` 的 `AsyncRead` 和
/// `AsyncWrite`。
///
/// 每一端用无界 mpsc channel 向对端发送 `Bytes`。这意味着写入不模拟内核 TCP
/// 背压，flush 也是 no-op；它适合测试连接生命周期和协议 framing，不适合模拟真实
/// 网络性能。
///
/// # 示例
///
/// ```rust, no_run
/// use futures::prelude::*;
/// use aptos_memsocket::MemorySocket;
///
/// # async fn run() -> ::std::io::Result<()> {
/// let (mut socket_a, mut socket_b) = MemorySocket::new_pair();
///
/// socket_a.write_all(b"stormlight").await?;
/// socket_a.flush().await?;
///
/// let mut buf = [0; 10];
/// socket_b.read_exact(&mut buf).await?;
/// assert_eq!(&buf, b"stormlight");
///
/// # Ok(())}
/// ```
///
/// [`connect`]: struct.MemorySocket.html#method.connect
/// [accepting]: struct.MemoryListener.html#method.accept
/// [listener]: struct.MemoryListener.html
#[derive(Debug)]
pub struct MemorySocket {
    incoming: UnboundedReceiver<Bytes>,
    outgoing: UnboundedSender<Bytes>,
    current_buffer: Option<Bytes>,
    seen_eof: bool,
}

impl MemorySocket {
    /// 构造一对互相连接的内存 socket。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use aptos_memsocket::MemorySocket;
    ///
    /// let (socket_a, socket_b) = MemorySocket::new_pair();
    /// ```
    pub fn new_pair() -> (Self, Self) {
        let (a_tx, a_rx) = mpsc::unbounded();
        let (b_tx, b_rx) = mpsc::unbounded();
        let a = Self {
            incoming: a_rx,
            outgoing: b_tx,
            current_buffer: None,
            seen_eof: false,
        };
        let b = Self {
            incoming: b_rx,
            outgoing: a_tx,
            current_buffer: None,
            seen_eof: false,
        };

        (a, b)
    }

    /// 创建连接到指定端口的新内存 socket。
    ///
    /// 该函数会创建一对 `MemorySocket`，把其中一端发送给绑定在 `port` 上的
    /// listener，另一端返回给拨号方。若端口未绑定或 listener 已断开，则返回地址
    /// 不可用错误。
    ///
    /// # 示例
    ///
    /// ```rust,no_run
    /// use aptos_memsocket::MemorySocket;
    ///
    /// # fn main () -> ::std::io::Result<()> {
    /// let socket = MemorySocket::connect(16)?;
    /// # Ok(())}
    /// ```
    pub fn connect(port: u16) -> Result<MemorySocket> {
        let mut switchboard = (*SWITCHBOARD).lock();

        // 查找要连接的端口。
        let port = NonZeroU16::new(port).ok_or(ErrorKind::AddrNotAvailable)?;

        let sender = switchboard
            .port_to_sender_map
            .get_mut(&port)
            .ok_or(ErrorKind::AddrNotAvailable)?;

        let (socket_a, socket_b) = Self::new_pair();
        // 将 socket pair 的 listener 端发送给对应端口。
        if let Err(e) = sender.unbounded_send(socket_a) {
            if e.is_disconnected() {
                return Err(ErrorKind::AddrNotAvailable.into());
            }

            unreachable!();
        }

        Ok(socket_b)
    }
}

impl AsyncRead for MemorySocket {
    /// 尝试从 `AsyncRead` 读取数据到 `buf`。
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context,
        buf: &mut [u8],
    ) -> Poll<Result<usize>> {
        if self.incoming.is_terminated() {
            if self.seen_eof {
                return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
            } else {
                self.seen_eof = true;
                return Poll::Ready(Ok(0));
            }
        }

        let mut bytes_read = 0;

        loop {
            // 目标缓冲区已填满时立即返回。
            if bytes_read == buf.len() {
                return Poll::Ready(Ok(bytes_read));
            }

            match self.current_buffer {
                // 当前缓存中还有数据可复制到目标缓冲区。
                Some(ref mut current_buffer) if current_buffer.has_remaining() => {
                    let bytes_to_read =
                        ::std::cmp::min(buf.len() - bytes_read, current_buffer.remaining());
                    debug_assert!(bytes_to_read > 0);

                    current_buffer
                        .take(bytes_to_read)
                        .copy_to_slice(&mut buf[bytes_read..(bytes_read + bytes_to_read)]);
                    bytes_read += bytes_to_read;
                },

                // 当前缓存已耗尽或尚未取得缓存，需要轮询 incoming channel。
                _ => {
                    self.current_buffer = {
                        match Pin::new(&mut self.incoming).poll_next(context) {
                            Poll::Pending => {
                                // 已经读取到部分数据时先返回，避免在同一次 poll 中继续等待。
                                if bytes_read > 0 {
                                    return Poll::Ready(Ok(bytes_read));
                                } else {
                                    return Poll::Pending;
                                }
                            },
                            Poll::Ready(Some(buf)) => Some(buf),
                            Poll::Ready(None) => return Poll::Ready(Ok(bytes_read)),
                        }
                    };
                },
            }
        }
    }
}

impl AsyncWrite for MemorySocket {
    /// 尝试把 `buf` 中的字节写入 outgoing channel。
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context,
        buf: &[u8],
    ) -> Poll<Result<usize>> {
        let len = buf.len();

        match self.outgoing.poll_ready(context) {
            Poll::Ready(Ok(())) => {
                if let Err(e) = self.outgoing.start_send(Bytes::copy_from_slice(buf)) {
                    if e.is_disconnected() {
                        return Poll::Ready(Err(Error::new(ErrorKind::BrokenPipe, e)));
                    }

                    // 无界 channel 这里理论上只会产生 Disconnected 错误。
                    unreachable!();
                }
            },
            Poll::Ready(Err(e)) => {
                if e.is_disconnected() {
                    return Poll::Ready(Err(Error::new(ErrorKind::BrokenPipe, e)));
                }

                // 无界 channel 这里理论上只会产生 Disconnected 错误。
                unreachable!();
            },
            Poll::Pending => return Poll::Pending,
        }

        Poll::Ready(Ok(len))
    }

    /// 尝试刷新 channel；无界内存 channel 没有额外缓冲需要刷新。
    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// 关闭 outgoing channel，使对端后续读到 EOF。
    fn poll_close(self: Pin<&mut Self>, _context: &mut Context) -> Poll<Result<()>> {
        self.outgoing.close_channel();

        Poll::Ready(Ok(()))
    }
}
