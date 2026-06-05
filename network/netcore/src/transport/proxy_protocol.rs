// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! # HAProxy ProxyProtocol 实现
//! <https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt>
//!
//! ## 限制
//! - 只支持 ProxyProtocol V2
//! - 拒绝 ProxyProtocol V1
//! - 只解析 IPv4 和 IPv6 TCP 模式
//! - 其他合法连接会被接受，但忽略其中地址信息，继续使用 proxy 自身地址
//! - 不解释 TLV
//!
//! ## 规范外的本地解释
//! - 地址区域小于期望大小时拒绝，例如 IPv4 地址字段不足
//! - 地址区域大于当前支持的请求也会被读入，但只使用已支持字段

use aptos_types::network_address::NetworkAddress;
use futures::io::{AsyncRead, AsyncReadExt};
use std::{
    convert::TryInto,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

/// 每条 PPv2 连接开头必须携带的固定签名。
const PPV2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

// 命令类型。
/// healthcheck 和本地流量使用的命令。
const PPV2_LOCAL: u8 = 0x20;
/// proxy 转发流量使用的命令。
const PPV2_PROXY: u8 = 0x21;

// 协议族。
const LOCAL_PROTOCOL: u8 = 0x00;
const TCP_IPV4: u8 = 0x11;
const TCP_IPV6: u8 = 0x21;
const TCP_UNIX: u8 = 0x31;
const UDP_IPV4: u8 = 0x12;
const UDP_IPV6: u8 = 0x22;
const UDP_UNIX: u8 = 0x32;

// 地址字段大小。
const IPV4_SIZE: u16 = 12;
const IPV6_SIZE: u16 = 36;

/// 读取 proxy protocol header，并提取其中携带的源地址信息。
///
/// 该函数只消费 PPv2 header 和地址区域；header 后面的业务数据保留在 stream 中，
/// 供后续协议层继续读取。若命令或协议族表示本地/UDP/UNIX 流量，则按照本模块策略
/// 接受连接但返回原始 proxy 地址。
pub async fn read_header<T: AsyncRead + std::marker::Unpin>(
    original_addr: &NetworkAddress,
    stream: &mut T,
) -> io::Result<NetworkAddress> {
    // 固定 header 只有 16 字节，正常情况下不会被 TCP 分片成多次语义消息。
    let mut header = [0u8; 16];
    stream.read_exact(&mut header).await?;

    // 签名不匹配说明这不是 PPv2 连接，立即停止解析。
    if header[0..12] != PPV2_SIGNATURE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ProxyProtocol: Invalid signature",
        ));
    }

    // 高 4 bit 是版本，低 4 bit 是命令。
    let version_and_command = header[12];
    match version_and_command {
        PPV2_LOCAL | PPV2_PROXY => (),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ProxyProtocol: Unsupported command or protocol version",
            ));
        },
    };

    // 高 4 bit 是地址族，低 4 bit 是传输协议。
    let family_and_protocol = header[13];
    let address_size: [u8; 2] = header[14..16].try_into().unwrap();
    let address_size = u16::from_be_bytes(address_size);

    let mut address_bytes: Vec<u8> = vec![0; address_size as usize];
    stream.read_exact(&mut address_bytes).await?;

    let source_address = match family_and_protocol {
        // TODO: 未来支持 UDP 地址解析。
        LOCAL_PROTOCOL | UDP_IPV4 | UDP_IPV6 | TCP_UNIX | UDP_UNIX => {
            // UNSPEC、UDP 和 UNIX stream/datagram：接受连接，但按规范忽略地址信息。
            original_addr.clone()
        },
        TCP_IPV4 => {
            // 规范未明确要求该检查；这里校验大小，避免按 IPv4 布局读取越界或误读。
            if address_size < IPV4_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ProxyProtocol: Header size doesn't match expected address type",
                ));
            }

            let src_addr = u32::from_be_bytes(address_bytes[0..4].try_into().unwrap());
            let src_port = u16::from_be_bytes(address_bytes[8..10].try_into().unwrap());
            let socket_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(src_addr)), src_port);
            NetworkAddress::from(socket_addr)
        },
        TCP_IPV6 => {
            // 规范未明确要求该检查；这里校验大小，避免按 IPv6 布局读取越界或误读。
            if address_size < IPV6_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ProxyProtocol: Header size doesn't match expected address type",
                ));
            }

            let src_addr = u128::from_be_bytes(address_bytes[0..16].try_into().unwrap());
            let src_port = u16::from_be_bytes(address_bytes[32..34].try_into().unwrap());

            let socket_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_addr)), src_port);
            NetworkAddress::from(socket_addr)
        },
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ProxyProtocol: Unsupported Address Family or Protocol",
            ));
        },
    };

    Ok(source_address)
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_memsocket::MemorySocket;
    use futures::{executor::block_on, future::join, io::AsyncWriteExt};
    use std::net::ToSocketAddrs;

    const TEST_DATA: &[u8; 4] = &[0xDE, 0xAD, 0xBE, 0xEF];
    const IPV4_ADDR_1: &[u8; 4] = &[0x00, 0x00, 0x00, 0x01];
    const IPV4_ADDR_2: &[u8; 4] = &[0x00, 0x00, 0x00, 0x02];
    const IPV6_ADDR_1: &[u8; 16] = &[
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x01,
    ];
    const IPV6_ADDR_2: &[u8; 16] = &[
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x02,
    ];
    const PORT_80: &[u8; 2] = &[0x00, 80];
    const IPV4_ADDR_SIZE: &[u8; 2] = &[0x00, IPV4_SIZE as u8];
    const IPV6_ADDR_SIZE: &[u8; 2] = &[0x00, IPV6_SIZE as u8];

    async fn send_v4(sender: &mut MemorySocket) -> io::Result<()> {
        sender.write_all(&PPV2_SIGNATURE).await?; // V2 签名
        sender.write_all(&[PPV2_PROXY]).await?; // 版本 2，Proxy
        sender.write_all(&[TCP_IPV4]).await?; // TCP IPv4
        sender.write_all(IPV4_ADDR_SIZE).await?; // 地址区域大小
        sender.write_all(IPV4_ADDR_1).await?; // 发送方地址
        sender.write_all(IPV4_ADDR_2).await?; // 接收方地址
        sender.write_all(PORT_80).await?; // 发送方端口
        sender.write_all(PORT_80).await?; // 接收方端口
        sender.write_all(TEST_DATA).await // 业务数据
    }

    async fn send_v6(sender: &mut MemorySocket) -> io::Result<()> {
        sender.write_all(&PPV2_SIGNATURE).await?; // V2 签名
        sender.write_all(&[PPV2_PROXY]).await?; // 版本 2，Proxy
        sender.write_all(&[TCP_IPV6]).await?; // TCP IPv6
        sender.write_all(IPV6_ADDR_SIZE).await?; // 地址区域大小
        sender.write_all(IPV6_ADDR_1).await?; // 发送方地址
        sender.write_all(IPV6_ADDR_2).await?; // 接收方地址
        sender.write_all(PORT_80).await?; // 发送方端口
        sender.write_all(PORT_80).await?; // 接收方端口
        sender.write_all(TEST_DATA).await // 业务数据
    }

    #[test]
    fn test_ipv4_proxy_protocol() {
        let (mut sender, mut receiver) = MemorySocket::new_pair();
        let original_addr = NetworkAddress::mock();

        let server = async move {
            send_v4(&mut sender).await.expect("Successful send");
        };

        let reader = read_header(&original_addr, &mut receiver);

        // 验证能提取正确源地址。
        let client = async move {
            let addr = reader.await.expect("An address");
            let addresses: Vec<_> = addr.to_socket_addrs().unwrap().collect();
            let socket_addr = addresses.first().unwrap();
            assert_eq!(IpAddr::V4(Ipv4Addr::from(0x0000000001)), socket_addr.ip());
            assert_eq!(80, socket_addr.port());
        };

        block_on(join(server, client));

        // 验证 header 后的业务数据不受解析影响。
        let check_data = async move {
            let data: &mut [u8; 4] = &mut [0; 4];
            receiver.read_exact(data).await.unwrap();
            assert_eq!(TEST_DATA, data);
        };

        block_on(check_data);
    }

    #[test]
    fn test_ipv6_proxy_protocol() {
        let (mut sender, mut receiver) = MemorySocket::new_pair();
        let original_addr = NetworkAddress::mock();

        let server = async move {
            send_v6(&mut sender).await.expect("Successful send");
        };

        let reader = read_header(&original_addr, &mut receiver);
        // 验证能提取正确源地址。
        let client = async move {
            let addr = reader.await.expect("An address");
            let addresses: Vec<_> = addr.to_socket_addrs().unwrap().collect();
            let socket_addr = addresses.first().unwrap();
            assert_eq!(
                IpAddr::V6(Ipv6Addr::from(0x00000001000000010000000100000001)),
                socket_addr.ip()
            );
            assert_eq!(80, socket_addr.port());
        };

        block_on(join(server, client));

        // 验证 header 后的业务数据不受解析影响。
        let check_data = async move {
            let data: &mut [u8; 4] = &mut [0; 4];
            receiver.read_exact(data).await.unwrap();
            assert_eq!(TEST_DATA, data);
        };

        block_on(check_data);
    }

    #[test]
    fn test_local_proxy_protocol() {
        let address_bytes: [&[u8; 1]; 5] =
            [&[LOCAL_PROTOCOL], &[UDP_IPV4], &[UDP_IPV6], &[TCP_UNIX], &[
                UDP_UNIX,
            ]];

        address_bytes
            .iter()
            .for_each(|addr| test_skip_address(addr));
    }

    fn test_skip_address(address_byte: &[u8; 1]) {
        let (mut sender, mut receiver) = MemorySocket::new_pair();
        let original_addr = NetworkAddress::mock();

        let server = async move {
            sender.write_all(&PPV2_SIGNATURE).await.unwrap(); // V2 签名
            sender.write_all(&[PPV2_PROXY]).await.unwrap(); // 版本 2，Proxy
            sender.write_all(address_byte).await.unwrap(); // 本地/非 TCP，忽略地址
            sender.write_all(IPV4_ADDR_SIZE).await.unwrap(); // 地址区域大小
            sender.write_all(IPV4_ADDR_1).await.unwrap(); // 发送方地址
            sender.write_all(IPV4_ADDR_2).await.unwrap(); // 接收方地址
            sender.write_all(PORT_80).await.unwrap(); // 发送方端口
            sender.write_all(PORT_80).await.unwrap(); // 接收方端口
            sender.write_all(TEST_DATA).await.unwrap() // 业务数据
        };

        let reader = read_header(&original_addr, &mut receiver);
        let proxy_addr = original_addr.clone();
        // 验证本地/非 TCP 类型不会替换原始 proxy 地址。
        let client = async move {
            let addr = reader.await.expect("An address");
            assert_eq!(addr, proxy_addr.clone());
        };

        block_on(join(server, client));

        // 验证 header 后的业务数据不受解析影响。
        let check_data = async move {
            let data: &mut [u8; 4] = &mut [0; 4];
            receiver.read_exact(data).await.unwrap();
            assert_eq!(TEST_DATA, data);
        };

        block_on(check_data);
    }

    #[test]
    fn test_error_handling() {
        // 错误 header。
        test_error_case(&[&[0; 12]]);

        // 错误版本。
        test_error_case(&[&PPV2_SIGNATURE, &[0x00]]);

        // 错误命令。
        test_error_case(&[&PPV2_SIGNATURE, &[0x22]]);

        // 无效地址类型。
        test_error_case(&[&PPV2_SIGNATURE, &[PPV2_PROXY], &[0x55], &[0x00, 0x00]]);

        // IPv4 / IPv6 地址大小不匹配。
        test_error_case(&[&PPV2_SIGNATURE, &[PPV2_PROXY], &[TCP_IPV4], &[0x00, 0x00]]);
        test_error_case(&[&PPV2_SIGNATURE, &[PPV2_PROXY], &[TCP_IPV6], &[0x00, 0x00]]);
    }

    fn test_error_case(input: &[&[u8]]) {
        let (mut sender, mut receiver) = MemorySocket::new_pair();
        let original_addr = NetworkAddress::mock();

        let server = async move {
            for array in input {
                sender.write_all(array).await.expect("Successful send");
            }
        };

        let reader = read_header(&original_addr, &mut receiver);
        // 错误 header 应失败。
        let client = async move {
            reader.await.expect_err("Expected error");
        };

        block_on(join(server, client));
    }
}
