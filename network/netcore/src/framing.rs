// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use bytes::BytesMut;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::{convert::TryInto, io::Result};

/// 从 `Stream` 读取一个以 u16 长度为前缀的 frame，并写入 `buf`。
///
/// 长度字段使用 big-endian 编码。函数会先读取长度，再把 `buf` 调整到精确
/// 长度并 `read_exact` 数据区，因此短读或 EOF 会作为底层 IO 错误向上传递。
pub async fn read_u16frame<'stream, 'buf, 'c, TSocket>(
    mut stream: &'stream mut TSocket,
    buf: &'buf mut BytesMut,
) -> Result<()>
where
    'stream: 'c,
    'buf: 'c,
    TSocket: AsyncRead + Unpin,
{
    let len = read_u16frame_len(&mut stream).await?;
    buf.resize(len as usize, 0);
    stream.read_exact(buf.as_mut()).await?;
    Ok(())
}

/// 从 `Stream` 读取 big-endian u16，并返回后续 frame 的长度。
async fn read_u16frame_len<TSocket>(stream: &mut TSocket) -> Result<u16>
where
    TSocket: AsyncRead + Unpin,
{
    let mut len_buf = [0, 0];
    stream.read_exact(&mut len_buf).await?;

    Ok(u16::from_be_bytes(len_buf))
}

/// 将 `buf` 以 u16 长度前缀写入 `stream`。
///
/// `buf` 的长度必须不超过 `u16::MAX`；超过时返回 IO 错误，避免在线路上写出
/// 无法由该 framing 格式表示的消息。
///
/// 调用方负责在需要时对 `stream` 执行 flush。本函数只保证按顺序写入长度和
/// 数据，不强制刷新底层缓冲。
pub async fn write_u16frame<'stream, 'buf, 'c, TSocket>(
    mut stream: &'stream mut TSocket,
    buf: &'buf [u8],
) -> Result<()>
where
    'stream: 'c,
    'buf: 'c,
    TSocket: AsyncWrite + Unpin,
{
    let len = buf
        .len()
        .try_into()
        .map_err(|_e| std::io::Error::other("Too big"))?;
    write_u16frame_len(&mut stream, len).await?;
    stream.write_all(buf).await?;

    Ok(())
}

/// 将 u16 `len` 按 big-endian 字节序写入 `stream`。
///
/// 调用方负责在需要时刷新 `stream`。
async fn write_u16frame_len<TSocket>(stream: &mut TSocket, len: u16) -> Result<()>
where
    TSocket: AsyncWrite + Unpin,
{
    let len = u16::to_be_bytes(len);
    stream.write_all(&len).await?;

    Ok(())
}

#[cfg(test)]
mod test {
    use super::{read_u16frame, read_u16frame_len, write_u16frame, write_u16frame_len};
    use aptos_memsocket::MemorySocket;
    use bytes::BytesMut;
    use futures::{executor::block_on, io::AsyncWriteExt};
    use std::io::Result;

    #[test]
    fn write_read_u16frame_len() -> Result<()> {
        let (mut a, mut b) = MemorySocket::new_pair();

        block_on(write_u16frame_len(&mut a, 17))?;
        block_on(a.flush())?;
        let len = block_on(read_u16frame_len(&mut b))?;
        assert_eq!(len, 17);

        Ok(())
    }

    #[test]
    fn read_u16frame_len_eof() -> Result<()> {
        let (mut a, mut b) = MemorySocket::new_pair();

        block_on(a.write_all(&[42]))?;
        block_on(a.flush())?;
        drop(a);

        let result = block_on(read_u16frame_len(&mut b));
        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn write_u16frame_len_eof() {
        let (mut a, b) = MemorySocket::new_pair();
        drop(b);

        let result = block_on(a.write_all(&[42]));
        assert!(result.is_err());
    }

    #[test]
    fn write_read_u16frame() -> Result<()> {
        let (mut a, mut b) = MemorySocket::new_pair();

        block_on(write_u16frame(&mut a, b"The Name of the Wind"))?;
        block_on(a.flush())?;

        let mut buf = BytesMut::new();
        block_on(read_u16frame(&mut b, &mut buf))?;

        assert_eq!(buf.as_ref(), b"The Name of the Wind");

        Ok(())
    }

    #[test]
    fn write_read_multiple_u16frames() -> Result<()> {
        let (mut a, mut b) = MemorySocket::new_pair();

        block_on(write_u16frame(&mut a, b"The Name of the Wind"))?;
        block_on(write_u16frame(&mut b, b"The Wise Man's Fear"))?;
        block_on(b.flush())?;
        block_on(write_u16frame(&mut a, b"The Doors of Stone"))?;
        block_on(a.flush())?;

        let mut buf = BytesMut::new();
        block_on(read_u16frame(&mut b, &mut buf))?;
        assert_eq!(buf.as_ref(), b"The Name of the Wind");
        block_on(read_u16frame(&mut b, &mut buf))?;
        assert_eq!(buf.as_ref(), b"The Doors of Stone");
        block_on(read_u16frame(&mut a, &mut buf))?;
        assert_eq!(buf.as_ref(), b"The Wise Man's Fear");

        Ok(())
    }

    #[test]
    fn write_large_u16frame() {
        let (mut a, _b) = MemorySocket::new_pair();

        let buf = vec![0; (u16::MAX as usize) * 2];

        let result = block_on(write_u16frame(&mut a, &buf));
        assert!(result.is_err());
    }
}
