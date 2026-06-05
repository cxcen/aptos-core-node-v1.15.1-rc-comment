// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::arc_with_non_send_sync)]

use aptos_crypto::{
    traits::{CryptoMaterialError, ValidCryptoMaterialStringExt},
    x25519,
};
#[cfg(any(test, feature = "fuzzing"))]
use proptest::prelude::*;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::{
    convert::{Into, TryFrom},
    fmt,
    iter::IntoIterator,
    net::{self, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    num,
    str::FromStr,
    string::ToString,
};
use thiserror::Error;

const MAX_DNS_NAME_SIZE: usize = 255;

/// ## 概览
///
/// Aptos `NetworkAddress` 是一种紧凑、高效、自描述且便于未来升级的网络地址，
/// 表示为协议栈。本质上它类似 libp2p 的 [multiaddr]，但使用 [`bcs`] 描述二进制格式。
///
/// 大多数 validator 会广播如下网络地址：
///
/// `/dns/example.com/tcp/6180/noise-ik/<x25519-pubkey>/handshake/1`
///
/// 展开后，上述地址含义是：
///
/// 1. 将 DNS 名称 "example.com" 解析为 IP 地址 `addr`。
/// 2. 打开到 `(addr, 6180)` 的 TCP 连接。
/// 3. 执行 Noise IK 握手，并假定对端静态公钥为 `<x25519-pubkey>`。完成后，双方获得
///    安全且已认证的连接。
/// 4. 执行 AptosNet 版本协商握手（version 1）。
///
/// ## 自描述与可升级
///
/// `NetworkAddress` 的核心概念是完全自描述：它允许我们“预协商”协议，同时保留未来升级空间。
/// 例如，通常不应在带内协商安全传输。借助 `NetworkAddress`，节点可以通过 discovery
/// 广播自己支持的具体安全传输协议和公钥，甚至同时广播多个互不兼容的版本。对端发起连接时，
/// 已经知道应该使用哪种安全传输协议；从这个意义上说，安全传输协议由 dialer 选择某个已广播
/// 协议而完成“预协商”。
///
/// 每个网络地址都会先编码 `NetworkAddress` 的长度，再编码序列化后的 protocol slice，
/// 从而支持透明升级。例如，当前软件即使无法解码 `Vec<NetworkAddress>` 中的某个
/// `NetworkAddress`，仍可解码底层 `Vec<u8>` 并继续读取后续 `Vec<NetworkAddress>`。
///
/// ## 传输
///
/// 此外，`NetworkAddress` 与 AptosNet 的 [`Transport`] 概念集成：拨号时
/// [`Transport`] 接收一个 `NetworkAddress`，逐层剥离 [`Protocol`] 来建立连接并执行初始握手。
/// 监听时，[`Transport`] 也接收 `NetworkAddress`，用来声明 socket 上预期的协议层。
///
/// ## 示例
///
/// 一个序列化后的 `NetworkAddress` 示例：
///
/// ```rust
/// // 人类可读格式：
/// //
/// //   "/ip4/10.0.0.16/tcp/80"
/// //
/// // 序列化后的 NetworkAddress：
/// //
/// //      [ 09 02 00 0a 00 00 10 05 80 00 ]
/// //          \  \  \  \           \  \
/// //           \  \  \  \           \  '-- u16 tcp 端口
/// //            \  \  \  \           '-- /tcp 的 uvarint protocol id
/// //             \  \  \  '-- u32 ipv4 地址
/// //              \  \  '-- /ip4 的 uvarint protocol id
/// //               \  '-- protocol 数量的 uvarint
/// //                '-- 已编码 network address 的长度
///
/// use aptos_types::network_address::NetworkAddress;
/// use bcs;
/// use std::{str::FromStr, convert::TryFrom};
///
/// let addr = NetworkAddress::from_str("/ip4/10.0.0.16/tcp/80").unwrap();
/// let actual_ser_addr = bcs::to_bytes(&addr).unwrap();
///
/// let expected_ser_addr: Vec<u8> = [9, 2, 0, 10, 0, 0, 16, 5, 80, 0].to_vec();
///
/// assert_eq!(expected_ser_addr, actual_ser_addr);
/// ```
///
/// [multiaddr]: https://multiformats.io/multiaddr/
/// [`Transport`]: ../netcore/transport/trait.Transport.html
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct NetworkAddress(Vec<Protocol>);

/// [`NetworkAddress`] 协议栈中的单个协议层。
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum Protocol {
    Ip4(Ipv4Addr),
    Ip6(Ipv6Addr),
    Dns(DnsName),
    Dns4(DnsName),
    Dns6(DnsName),
    Tcp(u16),
    Memory(u16),
    // 人类可读的 x25519::PublicKey 使用小写 hex 编码。
    NoiseIK(x25519::PublicKey),
    // TODO(philiphayes): 使用真正的 handshake::MessagingProtocolVersion。为避免 network
    // 与 types 之间的循环依赖，可能需要把 network wire 移到独立 crate。
    Handshake(u8),
}

/// 最小解析的 DNS 名称。除以下约束外，不做额外校验：
///
/// 1. 不能为空字符串
/// 2. 长度不能超过 255 字节
/// 3. 不能包含正斜杠 '/' 字符
/// 4. 必须是有效 ASCII（禁止 Unicode 字符以降低钓鱼攻击风险）
///
/// 按 [DNS name syntax RFC](https://tools.ietf.org/html/rfc2181#page-13)，标准规则是：
///
/// 1. 总大小 <= 255 字节
/// 2. 每个 label <= 63 字节
/// 3. 任意二进制字符串均有效
///
/// 因此这里额外增加的限制是：(1) 不允许 '/' 字符；(2) 名称必须是有效 ASCII 字符串。
/// 这样做是因为 '/' 已经是协议分隔符，而 Rust 的 [`std::net::ToSocketAddrs`] API 需要
/// `&str`。
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct DnsName(String);

/// 解析人类可读 [`NetworkAddress`] 时可能出现的错误。
#[derive(Error, Debug)]
pub enum ParseError {
    #[error("unknown protocol type: '{0}'")]
    UnknownProtocolType(String),

    #[error("unexpected end of protocol string")]
    UnexpectedEnd,

    #[error("error parsing ip4/ip6 address: {0}")]
    ParseAddrError(#[from] net::AddrParseError),

    #[error("error parsing integer: {0}")]
    ParseIntError(#[from] num::ParseIntError),

    #[error("error parsing x25519 public key: {0}")]
    ParseX25519PubkeyError(#[from] CryptoMaterialError),

    #[error("network address cannot be empty")]
    EmptyProtocolString,

    #[error("protocol string must start with '/'")]
    InvalidProtocolString,

    #[error("dns name cannot be empty")]
    EmptyDnsNameString,

    #[error("dns name cannot contain '/' characters")]
    InvalidDnsNameCharacter,

    #[error("dns name contains non-ASCII characters: {0}")]
    DnsNameNonASCII(String),

    #[error("dns name is too long: len: {0} bytes, max len: 255 bytes")]
    DnsNameTooLong(usize),

    #[error("error decrypting network address")]
    DecryptError,

    #[error("bcs error: {0}")]
    BCSError(#[from] bcs::Error),

    #[error("NetworkAddress must start with one of Protocol::Ip4/Ip6/Dns/Dns4/Dns6")]
    NetworkLayerMissing,

    #[error(
        "NetworkAddress must start with one of Protocol::Ip4/Ip6/Dns/Dns4/Dns6 followed by TCP"
    )]
    TransportLayerMissing,

    #[error("NetworkAddress must have a NoiseIK protocol following the TCP protocol")]
    SessionLayerMissing,

    #[error("NetworkAddress must have a Handshake protocol following the NoiseIK protocol")]
    HandshakeLayerMissing,

    #[error("NetworkAddress must not have duplicate layer protocols")]
    RedundantLayer,
}

#[derive(Error, Debug)]
#[error("network address cannot be empty")]
pub struct EmptyError;

////////////////////
// NetworkAddress //
////////////////////
// 网络层
// 传输层
// 会话层 - Noise
// 表示层 - Handshake

fn is_network_layer(p: Option<&Protocol>) -> bool {
    use Protocol::*;

    matches!(
        p,
        Some(Ip4(_))
            | Some(Ip6(_))
            | Some(Dns(_))
            | Some(Dns4(_))
            | Some(Dns6(_))
            /* cfg!(test) 是正确取值，但它不会从外部测试正确传播过来。 */
            | Some(Memory(_))
    )
}

fn is_transport_layer(p: Option<&Protocol>) -> bool {
    use Protocol::*;

    matches!(p, Some(Tcp(_)))
}

fn is_session_layer(p: Option<&Protocol>, allow_empty: bool) -> bool {
    use Protocol::*;
    match p {
        None => allow_empty,
        Some(NoiseIK(_)) => true,
        _ => false,
    }
}

fn is_handshake_layer(p: Option<&Protocol>, allow_empty: bool) -> bool {
    use Protocol::*;
    match p {
        None => allow_empty,
        Some(Handshake(_)) => true,
        _ => false,
    }
}

impl NetworkAddress {
    pub fn from_protocols(protocols: Vec<Protocol>) -> Result<Self, ParseError> {
        use Protocol::*;

        let mut iter = protocols.iter();

        let mut p = iter.next();

        if p.is_none() {
            return Ok(Self(protocols));
        }

        if !is_network_layer(p) {
            return Err(ParseError::NetworkLayerMissing);
        }

        if !matches!(p, Some(Memory(_))) {
            p = iter.next();
            if p.is_none() {
                return Ok(Self(protocols));
            }
            if !is_transport_layer(p) {
                return Err(ParseError::TransportLayerMissing);
            }
        }

        p = iter.next();
        if p.is_none() {
            return Ok(Self(protocols));
        }
        if !is_session_layer(p, true) {
            return Err(ParseError::SessionLayerMissing);
        }

        p = iter.next();
        if p.is_none() {
            return Ok(Self(protocols));
        }
        if !is_handshake_layer(p, true) {
            return Err(ParseError::HandshakeLayerMissing);
        }

        p = iter.next();
        if p.is_none() {
            Ok(Self(protocols))
        } else {
            Err(ParseError::RedundantLayer)
        }
    }

    pub fn as_slice(&self) -> &[Protocol] {
        self.0.as_slice()
    }

    fn push(mut self, proto: Protocol) -> Self {
        self.0.push(proto);
        self
    }

    /// 在基础 `NetworkAddress` 后追加生产环境使用的协议层，并返回修改后的 `NetworkAddress`。
    ///
    /// ### 示例
    ///
    /// ```rust
    /// use aptos_crypto::{traits::ValidCryptoMaterialStringExt, x25519};
    /// use aptos_types::network_address::NetworkAddress;
    /// use std::str::FromStr;
    ///
    /// let pubkey_str = "080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120";
    /// let pubkey = x25519::PublicKey::from_encoded_string(pubkey_str).unwrap();
    /// let addr = NetworkAddress::from_str("/dns/example.com/tcp/6180").unwrap();
    /// let addr = addr.append_prod_protos(pubkey, 0);
    /// assert_eq!(
    ///     addr.to_string(),
    ///     "/dns/example.com/tcp/6180/noise-ik/0x080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120/handshake/0",
    /// );
    /// ```
    // TODO(philiphayes): 使用 handshake version enum。
    pub fn append_prod_protos(
        self,
        network_pubkey: x25519::PublicKey,
        handshake_version: u8,
    ) -> Self {
        self.push(Protocol::NoiseIK(network_pubkey))
            .push(Protocol::Handshake(handshake_version))
    }

    /// 检查 `NetworkAddress` 是否符合典型 AptosNet 地址及其关联协议层。
    ///
    /// “典型” AptosNet 地址以 transport protocol 开始：
    ///
    /// `"/ip4/<addr>/tcp/<port>"`，或
    /// `"/ip6/<addr>/tcp/<port>"`，或
    /// `"/dns4/<domain>/tcp/<port>"`，或
    /// `"/dns6/<domain>/tcp/<port>"`，或
    /// `"/dns/<domain>/tcp/<port>"`，或
    /// cfg!(test) `"/memory/<port>"`
    ///
    /// 随后是 transport upgrade handshake protocol：
    ///
    /// `"/noise-ik/<pubkey>/handshake/<version>"`
    ///
    /// ### 示例
    ///
    /// ```rust
    /// use aptos_types::network_address::NetworkAddress;
    /// use std::str::FromStr;
    ///
    /// let addr_str = "/ip4/1.2.3.4/tcp/6180/noise-ik/080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120/handshake/0";
    /// let addr = NetworkAddress::from_str(addr_str).unwrap();
    /// assert!(addr.is_aptosnet_addr());
    /// ```
    pub fn is_aptosnet_addr(&self) -> bool {
        parse_aptosnet_protos(self.as_slice()).is_some()
    }

    /// 从 network address 中提取 IP 地址。
    pub fn find_ip_addr(&self) -> Option<IpAddr> {
        self.0.iter().find_map(|proto| match proto {
            Protocol::Ip4(addr) => Some(IpAddr::V4(*addr)),
            Protocol::Ip6(addr) => Some(IpAddr::V6(*addr)),
            _ => None,
        })
    }

    /// 从 network address 中提取端口。
    pub fn find_port(&self) -> Option<u16> {
        self.0.iter().find_map(|proto| match proto {
            Protocol::Tcp(port) => Some(*port),
            _ => None,
        })
    }

    /// 临时函数，用于从 `NetworkAddress` 中解析第一个 `/noise-ik/<pubkey>`。
    ///
    /// 迁移到过渡期的 "monolithic" transport model 后即可移除。
    pub fn find_noise_proto(&self) -> Option<x25519::PublicKey> {
        self.0.iter().find_map(|proto| match proto {
            Protocol::NoiseIK(pubkey) => Some(*pubkey),
            _ => None,
        })
    }

    /// 轮换 `NoiseIK` 协议层中的公钥。
    pub fn rotate_noise_public_key(
        &mut self,
        to_replace: &x25519::PublicKey,
        new_public_key: &x25519::PublicKey,
    ) {
        for protocol in self.0.iter_mut() {
            // 替换所有匹配旧 key 的 Noise 协议公钥。
            if let Protocol::NoiseIK(public_key) = protocol {
                if public_key == to_replace {
                    *protocol = Protocol::NoiseIK(*new_public_key);
                }
            }
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn mock() -> Self {
        NetworkAddress::from_protocols(vec![Protocol::Memory(1234)]).unwrap()
    }
}

impl IntoIterator for NetworkAddress {
    type IntoIter = std::vec::IntoIter<Self::Item>;
    type Item = Protocol;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl FromStr for NetworkAddress {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(ParseError::EmptyProtocolString);
        }

        let mut protocols = Vec::new();
        let mut parts_iter = s.split('/');

        // 首字符必须是 '/'。
        if parts_iter.next() != Some("") {
            return Err(ParseError::InvalidProtocolString);
        }

        // 解析所有 `Protocol`。
        while let Some(protocol_type) = parts_iter.next() {
            // 允许末尾或重复的 '/'。
            if protocol_type.is_empty() {
                continue;
            }
            protocols.push(Protocol::parse(protocol_type, &mut parts_iter)?);
        }
        if protocols.is_empty() {
            Err(ParseError::EmptyProtocolString)
        } else {
            NetworkAddress::from_protocols(protocols)
        }
    }
}

impl ToSocketAddrs for NetworkAddress {
    type Iter = std::vec::IntoIter<SocketAddr>;

    fn to_socket_addrs(&self) -> Result<Self::Iter, std::io::Error> {
        if let Some(((ipaddr, port), _)) = parse_ip_tcp(self.as_slice()) {
            Ok(vec![SocketAddr::new(ipaddr, port)].into_iter())
        } else if let Some(((ip_filter, dns_name, port), _)) = parse_dns_tcp(self.as_slice()) {
            format!("{}:{}", dns_name, port).to_socket_addrs().map(|v| {
                v.filter(|addr| ip_filter.matches(addr.ip()))
                    .collect::<Vec<_>>()
                    .into_iter()
            })
        } else {
            Ok(vec![].into_iter())
        }
    }
}

impl TryFrom<Vec<Protocol>> for NetworkAddress {
    type Error = ParseError;

    fn try_from(value: Vec<Protocol>) -> Result<Self, Self::Error> {
        if value.is_empty() {
            Err(ParseError::EmptyProtocolString)
        } else {
            NetworkAddress::from_protocols(value)
        }
    }
}

impl From<Protocol> for NetworkAddress {
    fn from(proto: Protocol) -> NetworkAddress {
        NetworkAddress::from_protocols(vec![proto]).unwrap()
    }
}

impl From<SocketAddr> for NetworkAddress {
    fn from(sockaddr: SocketAddr) -> NetworkAddress {
        let ip_proto = Protocol::from(sockaddr.ip());
        let tcp_proto = Protocol::Tcp(sockaddr.port());
        NetworkAddress::from_protocols(vec![ip_proto, tcp_proto]).unwrap()
    }
}

impl fmt::Display for NetworkAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for protocol in self.0.iter() {
            protocol.fmt(f)?;
        }
        Ok(())
    }
}

impl fmt::Debug for NetworkAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for NetworkAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            #[derive(Serialize)]
            #[serde(rename = "NetworkAddress")]
            struct Wrapper<'a>(#[serde(with = "serde_bytes")] &'a [u8]);

            bcs::to_bytes(&self.as_slice())
                .map_err(serde::ser::Error::custom)
                .and_then(|v| Wrapper(&v).serialize(serializer))
        }
    }
}

impl<'de> Deserialize<'de> for NetworkAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let s = <String>::deserialize(deserializer)?;
            NetworkAddress::from_str(s.as_str()).map_err(de::Error::custom)
        } else {
            #[derive(Deserialize)]
            #[serde(rename = "NetworkAddress")]
            struct Wrapper(#[serde(with = "serde_bytes")] Vec<u8>);

            Wrapper::deserialize(deserializer)
                .and_then(|v| bcs::from_bytes(&v.0).map_err(de::Error::custom))
                .and_then(|v: Vec<Protocol>| NetworkAddress::try_from(v).map_err(de::Error::custom))
        }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
pub fn arb_aptosnet_addr() -> impl Strategy<Value = NetworkAddress> {
    let arb_transport_protos = prop_oneof![
        any::<u16>().prop_map(|port| vec![Protocol::Memory(port)]),
        any::<(Ipv4Addr, u16)>()
            .prop_map(|(addr, port)| vec![Protocol::Ip4(addr), Protocol::Tcp(port)]),
        any::<(Ipv6Addr, u16)>()
            .prop_map(|(addr, port)| vec![Protocol::Ip6(addr), Protocol::Tcp(port)]),
        any::<(DnsName, u16)>()
            .prop_map(|(name, port)| vec![Protocol::Dns(name), Protocol::Tcp(port)]),
        any::<(DnsName, u16)>()
            .prop_map(|(name, port)| vec![Protocol::Dns4(name), Protocol::Tcp(port)]),
        any::<(DnsName, u16)>()
            .prop_map(|(name, port)| vec![Protocol::Dns6(name), Protocol::Tcp(port)]),
    ];
    let arb_aptosnet_protos = any::<(x25519::PublicKey, u8)>()
        .prop_map(|(pubkey, hs)| vec![Protocol::NoiseIK(pubkey), Protocol::Handshake(hs)]);

    (arb_transport_protos, arb_aptosnet_protos).prop_map(
        |(mut transport_protos, mut aptosnet_protos)| {
            transport_protos.append(&mut aptosnet_protos);
            NetworkAddress::from_protocols(transport_protos).unwrap()
        },
    )
}

//////////////
// Protocol //
//////////////

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use self::Protocol::*;
        match self {
            Ip4(addr) => write!(f, "/ip4/{}", addr),
            Ip6(addr) => write!(f, "/ip6/{}", addr),
            Dns(domain) => write!(f, "/dns/{}", domain),
            Dns4(domain) => write!(f, "/dns4/{}", domain),
            Dns6(domain) => write!(f, "/dns6/{}", domain),
            Tcp(port) => write!(f, "/tcp/{}", port),
            Memory(port) => write!(f, "/memory/{}", port),
            NoiseIK(pubkey) => write!(
                f,
                "/noise-ik/{}",
                pubkey
                    .to_encoded_string()
                    .expect("ValidCryptoMaterialStringExt::to_encoded_string is infallible")
            ),
            Handshake(version) => write!(f, "/handshake/{}", version),
        }
    }
}

fn parse_one<'a, T>(args: &mut impl Iterator<Item = &'a str>) -> Result<T, ParseError>
where
    T: FromStr,
    T::Err: Into<ParseError>,
{
    let next_arg = args.next().ok_or(ParseError::UnexpectedEnd)?;
    next_arg.parse().map_err(Into::into)
}

impl Protocol {
    fn parse<'a>(
        protocol_type: &str,
        args: &mut impl Iterator<Item = &'a str>,
    ) -> Result<Protocol, ParseError> {
        let protocol = match protocol_type {
            "ip4" => Protocol::Ip4(parse_one(args)?),
            "ip6" => Protocol::Ip6(parse_one(args)?),
            "dns" => Protocol::Dns(parse_one(args)?),
            "dns4" => Protocol::Dns4(parse_one(args)?),
            "dns6" => Protocol::Dns6(parse_one(args)?),
            "tcp" => Protocol::Tcp(parse_one(args)?),
            "memory" => Protocol::Memory(parse_one(args)?),
            "noise-ik" => Protocol::NoiseIK(x25519::PublicKey::from_encoded_string(
                args.next().ok_or(ParseError::UnexpectedEnd)?,
            )?),
            "handshake" => Protocol::Handshake(parse_one(args)?),
            unknown => return Err(ParseError::UnknownProtocolType(unknown.to_string())),
        };
        Ok(protocol)
    }
}

impl From<IpAddr> for Protocol {
    fn from(addr: IpAddr) -> Protocol {
        match addr {
            IpAddr::V4(addr) => Protocol::Ip4(addr),
            IpAddr::V6(addr) => Protocol::Ip6(addr),
        }
    }
}

/////////////
// DnsName //
/////////////

impl DnsName {
    fn validate(s: &str) -> Result<(), ParseError> {
        if s.is_empty() {
            Err(ParseError::EmptyDnsNameString)
        } else if s.len() > MAX_DNS_NAME_SIZE {
            Err(ParseError::DnsNameTooLong(s.len()))
        } else if s.contains('/') {
            Err(ParseError::InvalidDnsNameCharacter)
        } else if !s.is_ascii() {
            Err(ParseError::DnsNameNonASCII(s.into()))
        } else {
            Ok(())
        }
    }
}

impl From<DnsName> for String {
    fn from(dns_name: DnsName) -> String {
        dns_name.0
    }
}

impl AsRef<str> for DnsName {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}

impl TryFrom<String> for DnsName {
    type Error = ParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        DnsName::validate(s.as_str()).map(|_| DnsName(s))
    }
}

impl FromStr for DnsName {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        DnsName::validate(s).map(|_| DnsName(s.to_owned()))
    }
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<'de> Deserialize<'de> for DnsName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename = "DnsName")]
        struct DeserializeWrapper(String);

        let wrapper = DeserializeWrapper::deserialize(deserializer)?;
        let name = DnsName::try_from(wrapper.0).map_err(de::Error::custom)?;
        Ok(name)
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for DnsName {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        // 生成任意 Unicode 字符串：
        // + 不包含 '/'
        // + 不包含控制字符，便于打印
        // + 长度在 1 到 255 字节之间
        r"[^/\pC]{1,255}"
            // 需要该 filter，因为 Unicode 字符数量不一定等于字节数。
            .prop_filter_map("string too long", |s| {
                if s.len() > MAX_DNS_NAME_SIZE {
                    None
                } else {
                    Some(DnsName(s))
                }
            })
            .boxed()
    }
}

/////////////
// 解析 //
/////////////

/// 将 `&[Protocol]` 解析为 `"/memory/<port>"` 前缀，以及尚未解析的 `&[Protocol]` 后缀。
pub fn parse_memory(protos: &[Protocol]) -> Option<(u16, &[Protocol])> {
    protos
        .split_first()
        .and_then(|(first, suffix)| match first {
            Protocol::Memory(port) => Some((*port, suffix)),
            _ => None,
        })
}

/// 将 `&[Protocol]` 解析为 `"/ip4/<addr>/tcp/<port>"` 或
/// `"/ip6/<addr>/tcp/<port>"` 前缀，以及尚未解析的 `&[Protocol]` 后缀。
pub fn parse_ip_tcp(protos: &[Protocol]) -> Option<((IpAddr, u16), &[Protocol])> {
    use Protocol::*;

    if protos.len() < 2 {
        return None;
    }

    let (prefix, suffix) = protos.split_at(2);
    match prefix {
        [Ip4(ip), Tcp(port)] => Some(((IpAddr::V4(*ip), *port), suffix)),
        [Ip6(ip), Tcp(port)] => Some(((IpAddr::V6(*ip), *port), suffix)),
        _ => None,
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IpFilter {
    Any,
    OnlyIp4,
    OnlyIp6,
}

impl IpFilter {
    pub fn matches(&self, ipaddr: IpAddr) -> bool {
        match self {
            IpFilter::Any => true,
            IpFilter::OnlyIp4 => ipaddr.is_ipv4(),
            IpFilter::OnlyIp6 => ipaddr.is_ipv6(),
        }
    }
}

/// 将 `&[Protocol]` 解析为 `"/dns/<domain>/tcp/<port>"`、
/// `"/dns4/<domain>/tcp/<port>"` 或 `"/dns6/<domain>/tcp/<port>"` 前缀，以及尚未解析的
/// `&[Protocol]` 后缀。
pub fn parse_dns_tcp(protos: &[Protocol]) -> Option<((IpFilter, &DnsName, u16), &[Protocol])> {
    use Protocol::*;

    if protos.len() < 2 {
        return None;
    }

    let (prefix, suffix) = protos.split_at(2);
    match prefix {
        [Dns(name), Tcp(port)] => Some(((IpFilter::Any, name, *port), suffix)),
        [Dns4(name), Tcp(port)] => Some(((IpFilter::OnlyIp4, name, *port), suffix)),
        [Dns6(name), Tcp(port)] => Some(((IpFilter::OnlyIp6, name, *port), suffix)),
        _ => None,
    }
}

pub fn parse_tcp(protos: &[Protocol]) -> Option<((String, u16), &[Protocol])> {
    use Protocol::*;

    if protos.len() < 2 {
        return None;
    }

    let (prefix, suffix) = protos.split_at(2);
    match prefix {
        [Ip4(ip), Tcp(port)] => Some(((ip.to_string(), *port), suffix)),
        [Ip6(ip), Tcp(port)] => Some(((ip.to_string(), *port), suffix)),
        [Dns(name), Tcp(port)] => Some(((name.to_string(), *port), suffix)),
        [Dns4(name), Tcp(port)] => Some(((name.to_string(), *port), suffix)),
        [Dns6(name), Tcp(port)] => Some(((name.to_string(), *port), suffix)),
        _ => None,
    }
}

/// 将 `&[Protocol]` 解析为 `"/noise-ik/<pubkey>"` 前缀，以及尚未解析的 `&[Protocol]`
/// 后缀。
pub fn parse_noise_ik(protos: &[Protocol]) -> Option<(&x25519::PublicKey, &[Protocol])> {
    match protos.split_first() {
        Some((Protocol::NoiseIK(pubkey), suffix)) => Some((pubkey, suffix)),
        _ => None,
    }
}

/// 从 `&[Protocol]` 中解析 `"/handshake/<version>"` 协议层。
pub fn parse_handshake(protos: &[Protocol]) -> Option<u8> {
    match protos.last() {
        Some(Protocol::Handshake(version)) => Some(*version),
        _ => None,
    }
}

/// 解析 canonical AptosNet 协议栈。
///
/// 参见：[`NetworkAddress::is_aptosnet_addr`]。
fn parse_aptosnet_protos(protos: &[Protocol]) -> Option<&[Protocol]> {
    // 解析基础 transport layer。
    // ---
    // parse_ip_tcp
    // <或> parse_dns_tcp
    // <或> cfg!(test) parse_memory

    let transport_suffix = parse_ip_tcp(protos)
        .map(|x| x.1)
        .or_else(|| parse_dns_tcp(protos).map(|x| x.1))
        .or_else(|| {
            if cfg!(test) {
                parse_memory(protos).map(|x| x.1)
            } else {
                None
            }
        })?;

    // 解析 authentication layer。
    // ---
    // parse_noise_ik

    let auth_suffix = parse_noise_ik(transport_suffix).map(|x| x.1)?;

    // 解析 handshake layer。

    // 同时确保 handshake 后没有多余 protocol。
    parse_handshake(auth_suffix)?;

    Some(protos)
}

///////////
// 测试 //
///////////

#[cfg(test)]
mod test {
    use super::*;
    use anyhow::format_err;
    use bcs::test_helpers::assert_canonical_encode_decode;
    use claims::assert_matches;

    #[test]
    fn test_network_address_display() {
        use super::Protocol::*;
        let pubkey_str = "080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120";
        let pubkey = x25519::PublicKey::from_encoded_string(pubkey_str).unwrap();
        let protocols = vec![
            Dns(DnsName("example.com".to_owned())),
            Tcp(1234),
            NoiseIK(pubkey),
            Handshake(0),
        ];

        let addr = NetworkAddress::from_protocols(protocols).unwrap();

        let noise_addr_str = format!(
            "/dns/example.com/tcp/1234/noise-ik/0x{}/handshake/0",
            pubkey_str
        );
        assert_eq!(noise_addr_str, addr.to_string());
    }

    #[test]
    fn test_network_address_parse_success() {
        use super::Protocol::*;

        let pubkey_str = "080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120";
        let pubkey = x25519::PublicKey::from_encoded_string(pubkey_str).unwrap();
        let noise_addr_str = format!(
            "/dns/example.com/tcp/1234/noise-ik/{}/handshake/5",
            pubkey_str
        );

        let test_cases = [
            ("/memory/1234", vec![Memory(1234)]),
            (
                &(format!(
                    "/ip4/12.34.56.78/tcp/1234/noise-ik/{}/handshake/123",
                    pubkey_str
                )),
                vec![
                    Ip4(Ipv4Addr::new(12, 34, 56, 78)),
                    Tcp(1234),
                    NoiseIK(pubkey),
                    Handshake(123),
                ],
            ),
            ("/ip6/::1/tcp/0", vec![
                Ip6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
                Tcp(0),
            ]),
            ("/ip6/dead:beef::c0de/tcp/8080", vec![
                Ip6(Ipv6Addr::new(0xDEAD, 0xBEEF, 0, 0, 0, 0, 0, 0xC0DE)),
                Tcp(8080),
            ]),
            ("/dns/example.com/tcp/80", vec![
                Dns(DnsName("example.com".to_owned())),
                Tcp(80),
            ]),
            (&noise_addr_str, vec![
                Dns(DnsName("example.com".to_owned())),
                Tcp(1234),
                NoiseIK(pubkey),
                Handshake(5),
            ]),
        ];

        for (addr_str, expected_address) in &test_cases {
            let actual_address = NetworkAddress::from_str(addr_str)
                .map_err(|err| format_err!("failed to parse: input: '{}', err: {}", addr_str, err))
                .unwrap();
            let expected_address =
                NetworkAddress::from_protocols(expected_address.clone()).unwrap();
            assert_eq!(actual_address, expected_address);
        }
    }

    #[test]
    fn test_network_address_parse_fail() {
        let test_cases = [
            "",
            "/",
            "/foobar",
            "/tcp",
            "tcp/1234",
            "/tcp/1234/",
            "/tcp/1234/foobar/5",
            "/tcp/99999",
            "/ip4/1.1.1",
            "/ip4/1.1.1.1.",
            "/ip4/1.1.1.1.1",
            "/ip4/1.1.1.999.1",
        ];

        for &addr_str in &test_cases {
            if let Ok(addr) = NetworkAddress::from_str(addr_str) {
                panic!(
                    "parsing should fail: input: '{}', output: '{}'",
                    addr_str, addr
                );
            }
        }
    }

    #[test]
    fn test_parse_memory() {
        let addr = NetworkAddress::from_str("/memory/123").unwrap();
        let expected_suffix: &[Protocol] = &[];
        assert_eq!(
            parse_memory(addr.as_slice()).unwrap(),
            (123, expected_suffix)
        );
    }

    #[test]
    fn test_parse_ip_tcp() {
        let addr = NetworkAddress::from_str("/ip4/1.2.3.4/tcp/123").unwrap();
        let expected_suffix: &[Protocol] = &[];
        assert_eq!(
            parse_ip_tcp(addr.as_slice()).unwrap(),
            ((IpAddr::from_str("1.2.3.4").unwrap(), 123), expected_suffix)
        );

        let addr = NetworkAddress::from_str("/ip6/::1/tcp/123").unwrap();
        let expected_suffix: &[Protocol] = &[];
        assert_eq!(
            parse_ip_tcp(addr.as_slice()).unwrap(),
            ((IpAddr::from_str("::1").unwrap(), 123), expected_suffix)
        );
    }

    #[test]
    fn test_parse_dns_tcp() {
        let dns_name = DnsName::from_str("example.com").unwrap();
        let addr = NetworkAddress::from_str("/dns/example.com/tcp/123").unwrap();
        let expected_suffix: &[Protocol] = &[];
        assert_eq!(
            parse_dns_tcp(addr.as_slice()).unwrap(),
            ((IpFilter::Any, &dns_name, 123), expected_suffix)
        );

        let addr = NetworkAddress::from_str("/dns4/example.com/tcp/123").unwrap();
        let expected_suffix: &[Protocol] = &[];
        assert_eq!(
            parse_dns_tcp(addr.as_slice()).unwrap(),
            ((IpFilter::OnlyIp4, &dns_name, 123), expected_suffix)
        );

        let addr = NetworkAddress::from_str("/dns6/example.com/tcp/123").unwrap();
        let expected_suffix: &[Protocol] = &[];
        assert_eq!(
            parse_dns_tcp(addr.as_slice()).unwrap(),
            ((IpFilter::OnlyIp6, &dns_name, 123), expected_suffix)
        );

        // `example.com` 中第一个 `e` 是 Unicode 字符，不是普通的 `e`！
        let bad_address = "/dns6/еxample.com/tcp/123";
        assert_matches!(
            NetworkAddress::from_str(bad_address),
            Err(ParseError::DnsNameNonASCII(_))
        );
    }

    #[test]
    fn test_find_noise_proto() {
        let pubkey_str = "080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120";
        let pubkey = x25519::PublicKey::from_encoded_string(pubkey_str).unwrap();
        let addr = NetworkAddress::from_str(&format!(
            "/dns4/example.com/tcp/1024/noise-ik/{}/handshake/0",
            pubkey_str
        ))
        .unwrap();

        assert_eq!(addr.find_noise_proto().unwrap(), pubkey);

        let addr = NetworkAddress::from_str(&format!(
            "/dns4/example.com/tcp/999/noise-ik/{}/handshake/0",
            pubkey_str
        ))
        .unwrap();
        assert_eq!(addr.find_noise_proto().unwrap(), pubkey);
    }

    #[test]
    fn test_parse_handshake() {
        let pubkey_str = "080e287879c918794170e258bfaddd75acac5b3e350419044655e4983a487120";
        let addr = NetworkAddress::from_str(&format!(
            "/dns4/example.com/tcp/999/noise-ik/{}/handshake/0",
            pubkey_str
        ))
        .unwrap();

        assert_eq!(parse_handshake(addr.as_slice()).unwrap(), 0);

        let addr = NetworkAddress::from_str(&format!(
            "/ip4/127.0.0.1/tcp/999/noise-ik/{}/handshake/0/",
            pubkey_str
        ))
        .unwrap();
        assert_eq!(parse_handshake(addr.as_slice()).unwrap(), 0);
    }

    proptest! {
        #[test]
        fn test_network_address_canonical_serialization(addr in arb_aptosnet_addr()) {
            if addr.to_string().is_ascii() {
                assert_canonical_encode_decode(addr);
            } else {
                let addr_bytes = bcs::to_bytes(&addr).unwrap();
                bcs::from_bytes::<NetworkAddress>(&addr_bytes).unwrap_err();
            }
        }

        #[test]
        fn test_network_address_display_roundtrip(addr in arb_aptosnet_addr()) {
            let addr_str = addr.to_string();
            let addr_parsed = NetworkAddress::from_str(&addr_str);
            if addr_str.is_ascii() {
                assert_eq!(addr, addr_parsed.unwrap());
            } else {
                assert_matches!(
                    addr_parsed,
                    Err(ParseError::DnsNameNonASCII(_))
                );
            }
        }

        #[test]
        fn test_is_aptosnet_addr(addr in arb_aptosnet_addr()) {
            assert!(addr.is_aptosnet_addr(), "addr.is_aptosnet_addr() = false; addr: '{}'", addr);
        }
    }
}
