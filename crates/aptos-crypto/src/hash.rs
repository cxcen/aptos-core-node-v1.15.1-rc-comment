// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义
//! [cryptographic hash functions](https://en.wikipedia.org/wiki/Cryptographic_hash_function)
//! 的 trait 与实现。
//!
//! 它用于帮助调用方防御两类现实攻击：
//!
//! 1. **语义歧义**：假设 Alice 拥有一个私钥，并同时使用两个应用 X 与 Y。
//!    X 请求 Alice 签名消息 "I am Alice"。Alice 在 X 的上下文中同意签名。
//!    但 Alice 不知道，在应用 Y 中，以字母 "I" 开头的消息表示转账，
//!    " am " 表示转账 500 个 coin，而 "Alice" 可以被解释为目标地址。
//!    Alice 签名时必须清楚其他应用可能如何解释同一段消息。
//!
//! 2. **格式歧义**：假设某个程序要对一对字符串做 hash。为了 hash 字符串
//!    `a` 和 `b`，它实际 hash 的内容是 `a + "||" + b`。字符串对
//!    `a="foo||", b = "bar"` 与 `a="foo", b = "||bar"` 会产生相同的
//!    hash 输入，因此得到相同 hash，形成碰撞。
//!
//! 针对 (1)，本库让开发者可以按需创建新的可 hash Rust 类型。每个被 hash
//! 并签名的 Rust 类型都应具有唯一语义，从而无歧义地表达签名者意图。
//!
//! 针对 (2)，本库提供 `CryptoHasher` 抽象来管理 hash 所用的 cryptographic
//! seeds。seed 的目标是确保某个类型 `MyNewStruct` 的值所产生的 hash 不会与其他类型
//! 的值所产生的 hash 混用或碰撞。
//!
//! 最后，为了避免同一类型 `MyNewStruct` 内部的格式歧义，并便于协议规范化描述，
//! 推荐使用 [Binary Canonical Serialization (BCS)](https://docs.rs/bcs/)
//! 将 Rust 值写入 hasher。
//!
//! # 快速开始
//!
//! 要为任意新类型 `MyNewStruct` 获得 `hash()` 方法，强烈建议如下使用
//! `serde` 与 `aptos_crypto_derive` 的 derive macro：
//! ```
//! use aptos_crypto::hash::CryptoHash;
//! use aptos_crypto_derive::{CryptoHasher, BCSCryptoHash};
//! use serde::{Deserialize, Serialize};
//! #[derive(Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
//! struct MyNewStruct { /*...*/ }
//!
//! let value = MyNewStruct { /*...*/ };
//! value.hash();
//! ```
//!
//! 其内部会为 `CryptoHasher` trait 生成新的实现 `MyNewStructHasher`，并使用 BCS
//! 为 `MyNewStruct` 实现 `CryptoHash` trait。
//!
//! # 实现新的 Hasher
//!
//! `CryptoHasher` trait 表示一个预置 seed 的 hash 函数，也就是 "hasher"。
//! 新实现可以通过两种方式定义。
//!
//! ## Derive macro（推荐）
//!
//! 对任何需要被 hash 的新结构 `MyNewStruct`，推荐直接使用 derive macro
//! [`CryptoHasher`](https://doc.rust-lang.org/reference/procedural-macros.html)。
//!
//! ```
//! use aptos_crypto_derive::CryptoHasher;
//! use serde::Deserialize;
//! #[derive(Deserialize, CryptoHasher)]
//! #[serde(rename = "OptionalCustomSerdeName")]
//! struct MyNewStruct { /*...*/ }
//! ```
//!
//! `CryptoHasher` macro 会自动定义名为 `MyNewStructHasher` 的 hasher，并使用 Serde
//! 看到的类型名派生 salt。在上例中，这个名称通过 Serde 参数 `rename` 被改写；
//! 因此 salt 会基于 `OptionalCustomSerdeName`，而不是默认名称 `MyNewStruct`。
//!
//! ## 自定义 hasher
//!
//! **IMPORTANT:** 除非你非常清楚安全边界，否则不要在新代码中使用这种方式。
//!
//! 本库还提供少量直接在代码中定义的自定义 hasher，如下所示：
//!
//! ```
//! # // 绕过无法对未导出 macro 做 doc-test 的限制：
//! # macro_rules! define_hasher { ($e:expr) => () }
//! define_hasher! { (MyNewDataHasher, MY_NEW_DATA_HASHER, MY_NEW_DATA_SEED, b"MyUniqueSaltString") }
//! ```
//!
//! # 直接使用 hasher
//!
//! **IMPORTANT:** 除非你非常清楚安全边界，否则不要在新代码中直接绕过类型化 hash。
//!
//! ```
//! use aptos_crypto::hash::{CryptoHasher, TestOnlyHasher};
//!
//! let mut hasher = TestOnlyHasher::default();
//! hasher.update("Test message".as_bytes());
//! let hash_value = hasher.finish();
//! ```
#![allow(clippy::arithmetic_side_effects)]
use bytes::Bytes;
use hex::FromHex;
use more_asserts::debug_assert_lt;
use once_cell::sync::{Lazy, OnceCell};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use rand::{distributions::Standard, prelude::Distribution, rngs::OsRng, Rng};
use serde::{de, ser, Deserialize, Serialize};
use std::{
    self,
    borrow::Cow,
    convert::{AsRef, TryFrom},
    fmt,
    ops::Deref,
    str::FromStr,
    sync::Arc,
};
use tiny_keccak::{Hasher, Sha3};

/// SHA3-256 的 rate 字节数：200 - 2*32 = 136。
const SHA3_256_RATE: usize = 136;

/// 使用一次 Keccak-f[1600] permutation 计算 `SHA3-256(seed || h1 || h2)`。
///
/// 这是对常见场景的优化特化：使用 32 字节 domain separator seed hash 两个恰好为
/// 32 字节的 hash 值。总输入为 96 字节，能放入 SHA3-256 rate（136 字节）内，
/// 因此只需要一次 permutation，避免通用 hasher 的开销（克隆状态、多次 update
/// 以及循环/分支开销等）。
#[inline]
#[allow(clippy::needless_range_loop)]
fn hash_sha3_256_two_x32b(seed: &[u8; 32], h1: &[u8; 32], h2: &[u8; 32]) -> HashValue {
    // SHA3-256 参数：
    //   state  = 1600 bits = 200 bytes = 25 u64 words
    //   rate   = 1088 bits = 136 bytes = 17 u64 words
    //   capacity = 512 bits = 64 bytes = 8 u64 words
    //   delimiter = 0x06
    //
    // state 中的输入布局（按字节偏移）：
    //   [0..32)   = seed   -> words [0..4)
    //   [32..64)  = h1     -> words [4..8)
    //   [64..96)  = h2     -> words [8..12)
    //   [96]      = 0x06   (SHA3 delimiter) -> word 12, byte 0
    //   [135]     = 0x80   (final pad bit)  -> word 16, byte 7
    //
    // 总计：96 字节 < 136 字节（rate），因此恰好执行一次 keccak-f permutation。

    #[inline(always)]
    fn load_u64_le(bytes: &[u8; 32], word_idx: usize) -> u64 {
        let o = word_idx * 8;
        u64::from_le_bytes([
            bytes[o],
            bytes[o + 1],
            bytes[o + 2],
            bytes[o + 3],
            bytes[o + 4],
            bytes[o + 5],
            bytes[o + 6],
            bytes[o + 7],
        ])
    }

    let mut state = [0u64; 25];

    // 将 seed、h1、h2 作为 little-endian u64 word 载入 state。
    // 由于 state 初始全为 0，XOR 等价于赋值。
    for i in 0..4 {
        state[i] = load_u64_le(seed, i);
    }
    for i in 0..4 {
        state[4 + i] = load_u64_le(h1, i);
    }
    for i in 0..4 {
        state[8 + i] = load_u64_le(h2, i);
    }

    // SHA3-256 multi-rate padding：字节 96 处为 0x06，字节 135 处为 0x80。
    state[12] = 0x06;
    state[SHA3_256_RATE / 8 - 1] = 0x80u64 << 56; // byte 135 = word 16, MSB

    tiny_keccak::keccakf(&mut state);

    // 提取前 32 字节（4 个 u64 LE word）作为 hash 输出。
    let mut output = [0u8; 32];
    for i in 0..4 {
        output[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    HashValue::new(output)
}

/// 每个可 hash 结构的 salt 前缀。salt 由这个全局前缀与结构指定的序列化名称拼接而成。
pub(crate) const HASH_PREFIX: &[u8] = b"APTOS::";

/// 本库 hash 函数的输出值。该类型刻意保持不透明，以维护安全边界和模块化。
#[derive(Clone, Copy, Eq, Hash, PartialEq, PartialOrd, Ord)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct HashValue {
    hash: [u8; HashValue::LENGTH],
}

impl HashValue {
    /// hash 的字节长度。
    pub const LENGTH: usize = 32;
    /// hash 的 bit 长度。
    pub const LENGTH_IN_BITS: usize = Self::LENGTH * 8;

    /// 从字节数组创建新的 [`HashValue`]。
    pub fn new(hash: [u8; HashValue::LENGTH]) -> Self {
        HashValue { hash }
    }

    /// 从 slice 创建（例如从存储中读取）。
    pub fn from_slice<T: AsRef<[u8]>>(bytes: T) -> Result<Self, HashValueParseError> {
        <[u8; Self::LENGTH]>::try_from(bytes.as_ref())
            .map_err(|_| HashValueParseError)
            .map(Self::new)
    }

    /// 导出为 vector。
    pub fn to_vec(&self) -> Vec<u8> {
        self.hash.to_vec()
    }

    /// 创建全零初始化的实例。
    pub const fn zero() -> Self {
        HashValue {
            hash: [0; HashValue::LENGTH],
        }
    }

    /// 创建 cryptographically random 实例。
    pub fn random() -> Self {
        Self::random_with_rng(&mut OsRng)
    }

    /// 使用给定 rng 创建随机实例，常用于单元测试。
    pub fn random_with_rng<R: Rng>(rng: &mut R) -> Self {
        rng.r#gen()
    }

    /// 便捷函数，计算内部等价于某个字节缓冲区 sha3_256 的 `HashValue`。
    /// 它会处理 hasher 创建、数据写入和 finalize。
    ///
    /// 注意：这不会得到任何合理结构体 T 的 `<T as CryptoHash>::hash()` 结果，
    /// 因为这里计算的是没有 domain separation 装饰的原始 sha3。
    pub fn sha3_256_of(buffer: &[u8]) -> Self {
        let mut sha3 = Sha3::v256();
        sha3.update(buffer);
        HashValue::from_keccak(sha3)
    }

    /// 对一组 buffer 计算 sha3_256 的便捷函数。
    #[cfg(test)]
    pub fn from_iter_sha3<'a, I>(buffers: I) -> Self
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut sha3 = Sha3::v256();
        for buffer in buffers {
            sha3.update(buffer);
        }
        HashValue::from_keccak(sha3)
    }

    fn as_ref_mut(&mut self) -> &mut [u8] {
        &mut self.hash[..]
    }

    fn from_keccak(state: Sha3) -> Self {
        let mut hash = Self::zero();
        state.finalize(hash.as_ref_mut());
        hash
    }

    /// 返回字节中的第 `index` 个 bit。
    pub fn bit(&self, index: usize) -> bool {
        debug_assert!(index < Self::LENGTH_IN_BITS); // 假定的前置条件
        let pos = index / 8;
        let bit = 7 - index % 8;
        (self.hash[pos] >> bit) & 1 != 0
    }

    /// 返回字节中的第 `index` 个 nibble。
    pub fn nibble(&self, index: usize) -> u8 {
        debug_assert!(index < Self::LENGTH * 2); // 假定的前置条件
        let pos = index / 2;
        let shift = if index.is_multiple_of(2) { 4 } else { 0 };
        (self.hash[pos] >> shift) & 0x0F
    }

    /// 返回字节中的第 `index` 个 byte。
    pub fn byte(&self, index: usize) -> u8 {
        debug_assert!(index < Self::LENGTH); // 假定的前置条件
        self.hash[index]
    }

    /// 返回遍历此 `HashValue` 所有表示 bit 的 `HashValueBitIterator`。
    pub fn iter_bits(&self) -> HashValueBitIterator<'_> {
        HashValueBitIterator::new(self)
    }

    /// 从 bit 迭代器构造 `HashValue`。
    pub fn from_bit_iter(
        iter: impl ExactSizeIterator<Item = bool>,
    ) -> Result<Self, HashValueParseError> {
        if iter.len() != Self::LENGTH_IN_BITS {
            return Err(HashValueParseError);
        }

        let mut buf = [0; Self::LENGTH];
        for (i, bit) in iter.enumerate() {
            if bit {
                buf[i / 8] |= 1 << (7 - i % 8);
            }
        }
        Ok(Self::new(buf))
    }

    /// 返回 `self` 与 `other` 共同前缀的 bit 长度。
    pub fn common_prefix_bits_len(&self, other: HashValue) -> usize {
        self.iter_bits()
            .zip(other.iter_bits())
            .take_while(|(x, y)| x == y)
            .count()
    }

    /// 给定 hash 值的完整 hex 表示。
    pub fn to_hex(&self) -> String {
        format!("{:x}", self)
    }

    /// 带 `0x` 前缀的完整 hex 表示。
    pub fn to_hex_literal(&self) -> String {
        format!("{:#x}", self)
    }

    /// 将给定 hex 字符串解析为 hash 值。
    pub fn from_hex<T: AsRef<[u8]>>(hex: T) -> Result<Self, HashValueParseError> {
        <[u8; Self::LENGTH]>::from_hex(hex)
            .map_err(|_| HashValueParseError)
            .map(Self::new)
    }

    /// 创建内容仅为给定整数的 hash 值，适合生成基础 mock hash 值。
    ///
    /// Ex: HashValue::from_u64(0x1234) => HashValue([0, .., 0, 0x12, 0x34])
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn from_u64(v: u64) -> Self {
        let mut hash = [0u8; Self::LENGTH];
        let bytes = v.to_be_bytes();
        hash[Self::LENGTH - bytes.len()..].copy_from_slice(&bytes[..]);
        Self::new(hash)
    }
}

impl ser::Serialize for HashValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            // 为了保留 Serde 数据模型并辅助分析工具，确保将值包在一个与原始类型
            // 同名的容器中。
            #[derive(Serialize)]
            #[serde(rename = "HashValue")]
            struct Value<'a> {
                hash: &'a [u8; HashValue::LENGTH],
            }
            Value { hash: &self.hash }.serialize(serializer)
        }
    }
}

impl<'de> de::Deserialize<'de> for HashValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let encoded_hash = <String>::deserialize(deserializer)?;
            HashValue::from_hex(encoded_hash.as_str())
                .map_err(<D::Error as ::serde::de::Error>::custom)
        } else {
            // 参见 serialize 中的注释。
            #[derive(Deserialize)]
            #[serde(rename = "HashValue")]
            struct Value {
                hash: [u8; HashValue::LENGTH],
            }

            let value = Value::deserialize(deserializer)
                .map_err(<D::Error as ::serde::de::Error>::custom)?;
            Ok(Self::new(value.hash))
        }
    }
}

impl Default for HashValue {
    fn default() -> Self {
        HashValue::zero()
    }
}

impl AsRef<[u8; HashValue::LENGTH]> for HashValue {
    fn as_ref(&self) -> &[u8; HashValue::LENGTH] {
        &self.hash
    }
}

impl std::ops::Deref for HashValue {
    type Target = [u8; Self::LENGTH];

    fn deref(&self) -> &Self::Target {
        &self.hash
    }
}

impl std::ops::Index<usize> for HashValue {
    type Output = u8;

    fn index(&self, s: usize) -> &u8 {
        self.hash.index(s)
    }
}

impl fmt::Binary for HashValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.hash {
            write!(f, "{:08b}", byte)?;
        }
        Ok(())
    }
}

impl fmt::LowerHex for HashValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            write!(f, "0x")?;
        }
        for byte in &self.hash {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

impl fmt::Debug for HashValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HashValue(")?;
        <Self as fmt::LowerHex>::fmt(self, f)?;
        write!(f, ")")?;
        Ok(())
    }
}

/// 打印缩短后的 hash（4 字节）。
impl fmt::Display for HashValue {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for byte in self.hash.iter().take(4) {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

impl From<HashValue> for Bytes {
    fn from(value: HashValue) -> Bytes {
        Bytes::copy_from_slice(value.hash.as_ref())
    }
}

impl FromStr for HashValue {
    type Err = HashValueParseError;

    fn from_str(s: &str) -> Result<Self, HashValueParseError> {
        HashValue::from_hex(s)
    }
}

impl Distribution<HashValue> for Standard {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> HashValue {
        HashValue { hash: rng.r#gen() }
    }
}

/// 尝试构造 HashValue 时的解析错误。
#[derive(Clone, Copy, Debug)]
pub struct HashValueParseError;

impl fmt::Display for HashValueParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "unable to parse HashValue")
    }
}

impl std::error::Error for HashValueParseError {}

/// 遍历 `HashValue` 的迭代器，每次迭代产生一个 bit。
pub struct HashValueBitIterator<'a> {
    /// 指向表示 `HashValue` 的字节的引用。
    hash_bytes: &'a [u8],
    pos: std::ops::Range<usize>,
    // 不变量：hash_bytes.len() == HashValue::LENGTH;
    // 不变量：pos.end == hash_bytes.len() * 8;
}

impl<'a> HashValueBitIterator<'a> {
    /// 使用给定 `HashValue` 构造新的 `HashValueBitIterator`。
    fn new(hash_value: &'a HashValue) -> Self {
        HashValueBitIterator {
            hash_bytes: hash_value.as_ref(),
            pos: (0..HashValue::LENGTH_IN_BITS),
        }
    }

    /// 返回字节中的第 `index` 个 bit。
    fn get_bit(&self, index: usize) -> bool {
        debug_assert_eq!(self.hash_bytes.len(), HashValue::LENGTH); // 不变量
        debug_assert_lt!(index, HashValue::LENGTH_IN_BITS); // 假定的前置条件
        let pos = index / 8;
        let bit = 7 - index % 8;
        (self.hash_bytes[pos] >> bit) & 1 != 0
    }
}

impl std::iter::Iterator for HashValueBitIterator<'_> {
    type Item = bool;

    fn next(&mut self) -> Option<Self::Item> {
        self.pos.next().map(|x| self.get_bit(x))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.pos.size_hint()
    }
}

impl std::iter::DoubleEndedIterator for HashValueBitIterator<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.pos.next_back().map(|x| self.get_bit(x))
    }
}

impl std::iter::ExactSizeIterator for HashValueBitIterator<'_> {}

/// 可以被 cryptographically hashed 并产生 `HashValue` 的类型。
///
/// 在大多数情况下，不应手写实现该 trait，而应通过 `serde::Serialize`、`CryptoHasher`
/// 和 `BCSCryptoHash` macro 派生。派生出的 hasher seed 是类型级 domain separation
/// 边界；调用方不应把不同类型的 `HashValue` 当作同一语义空间中的值混用。
pub trait CryptoHash {
    /// 关联的 `Hasher` 类型，携带该类型独有的 salt。
    type Hasher: CryptoHasher;

    /// 对对象做 hash 并产生 `HashValue`。
    fn hash(&self) -> HashValue;
}

impl<T> CryptoHash for Arc<T>
where
    T: CryptoHash,
{
    type Hasher = T::Hasher;

    fn hash(&self) -> HashValue {
        self.as_ref().hash()
    }
}

impl<T> CryptoHash for Cow<'_, T>
where
    T: CryptoHash + Clone,
{
    type Hasher = T::Hasher;

    fn hash(&self) -> HashValue {
        self.deref().hash()
    }
}

/// 表示 cryptographic hasher 状态的 trait。
pub trait CryptoHasher: Default + std::io::Write {
    /// 在实际值的序列化字节之前，用于初始化 `Self` hash 的 seed。
    fn seed() -> &'static [u8; 32];

    /// 向 hasher 写入字节。
    fn update(&mut self, bytes: &[u8]);

    /// 完成并构造 [`HashValue`]。
    fn finish(self) -> HashValue;

    /// 计算完整字节 slice 的 hash 的便捷方法。
    fn hash_all(bytes: &[u8]) -> HashValue {
        let mut hasher = Self::default();
        hasher.update(bytes);
        hasher.finish()
    }

    /// 优化方法，用于 hash 恰好两个 32 字节值（例如 Merkle tree 节点中的子 hash）。
    /// 由于总输入（32 字节 seed + 32 + 32 = 96 字节）能放入 SHA3-256 rate，
    /// 因此只使用一次 Keccak-f permutation。
    fn hash_two_children(h1: &HashValue, h2: &HashValue) -> HashValue {
        hash_sha3_256_two_x32b(Self::seed(), h1.as_ref(), h2.as_ref())
    }
}

/// 生成的 `CryptoHasher` 实现所使用的默认 hasher。
#[doc(hidden)]
#[derive(Clone)]
pub struct DefaultHasher {
    state: Sha3,
}

impl DefaultHasher {
    #[doc(hidden)]
    /// 此函数返回的不是通常意义上的 HashValue，而是提供一个 (bcs) 序列化名称后，
    /// 将被送入任意 hash 的初始字节构造。
    pub fn prefixed_hash(buffer: &[u8]) -> [u8; HashValue::LENGTH] {
        // salt 是实际值字节之前的初始材料，用于 domain separation，长度可变。
        let salt: Vec<u8> = [HASH_PREFIX, buffer].concat();
        // seed 是 salt 的固定长度 hash，从而防止针对 domain separation 字节的后缀攻击。
        HashValue::sha3_256_of(&salt[..]).hash
    }

    #[doc(hidden)]
    pub fn new(typename: &[u8]) -> Self {
        let mut state = Sha3::v256();
        if !typename.is_empty() {
            state.update(&Self::prefixed_hash(typename));
        }
        DefaultHasher { state }
    }

    #[doc(hidden)]
    pub fn update(&mut self, bytes: &[u8]) {
        self.state.update(bytes);
    }

    #[doc(hidden)]
    pub fn finish(self) -> HashValue {
        let mut hasher = HashValue::default();
        self.state.finalize(hasher.as_ref_mut());
        hasher
    }
}

impl fmt::Debug for DefaultHasher {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "DefaultHasher: state = Sha3")
    }
}

macro_rules! define_hasher {
    (
        $(#[$attr:meta])*
        ($hasher_type: ident, $hasher_name: ident, $seed_name: ident, $salt: expr)
    ) => {

        #[derive(Clone, Debug)]
        $(#[$attr])*
        pub struct $hasher_type(DefaultHasher);

        impl $hasher_type {
            fn new() -> Self {
                $hasher_type(DefaultHasher::new($salt))
            }
        }

        static $hasher_name: Lazy<$hasher_type> = Lazy::new(|| { $hasher_type::new() });
        static $seed_name: OnceCell<[u8; 32]> = OnceCell::new();

        impl Default for $hasher_type {
            fn default() -> Self {
                $hasher_name.clone()
            }
        }

        impl CryptoHasher for $hasher_type {
            fn seed() -> &'static [u8;32] {
                $seed_name.get_or_init(|| {
                    DefaultHasher::prefixed_hash($salt)
                })
            }

            fn update(&mut self, bytes: &[u8]) {
                self.0.update(bytes);
            }

            fn finish(self) -> HashValue {
                self.0.finish()
            }

            fn hash_two_children(h1: &HashValue, h2: &HashValue) -> HashValue {
                // salt 为空时（仅 TestOnlyHasher），不会有 seed 被吸收到 hasher 状态中，
                // 因此回退到通用路径。编译器会将此检查常量折叠掉。
                if ($salt as &[u8]).is_empty() {
                    let mut state = Self::default();
                    state.update(h1.as_ref());
                    state.update(h2.as_ref());
                    state.finish()
                } else {
                    hash_sha3_256_two_x32b(Self::seed(), h1.as_ref(), h2.as_ref())
                }
            }
        }

        impl std::io::Write for $hasher_type {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.update(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
    };
}

define_hasher! {
    /// 用于计算 transaction accumulator 内部节点 hash 的 hasher。
    (
        TransactionAccumulatorHasher,
        TRANSACTION_ACCUMULATOR_HASHER,
        TRANSACTION_ACCUMULATOR_SEED,
        b"TransactionAccumulator"
    )
}

define_hasher! {
    /// 用于计算 event accumulator 内部节点 hash 的 hasher。
    (
        EventAccumulatorHasher,
        EVENT_ACCUMULATOR_HASHER,
        EVENT_ACCUMULATOR_SEED,
        b"EventAccumulator"
    )
}

define_hasher! {
    /// 用于计算 Sparse Merkle Tree 内部节点 hash 的 hasher。
    (
        SparseMerkleInternalHasher,
        SPARSE_MERKLE_INTERNAL_HASHER,
        SPARSE_MERKLE_INTERNAL_SEED,
        b"SparseMerkleInternal"
    )
}

define_hasher! {
    /// 用于计算 Sparse Merkle Tree 内部节点 hash 的 hasher。
    (
        HexyHasher,
        HEXY_HASHER,
        HEXY_SEED,
        b"Hexy"
    )
}

define_hasher! {
    /// 用作 placeholder 的 hasher。
    (
        DummyHasher,
        DUMMY_HASHER,
        DUMMY_SEED,
        b"Dummy"
    )
}

define_hasher! {
    /// 仅用于测试的 hasher，不带 salt。
    (TestOnlyHasher, TEST_ONLY_HASHER, TEST_ONLY_SEED, b"")
}

fn create_literal_hash(word: &str) -> HashValue {
    let mut s = word.as_bytes().to_vec();
    assert!(s.len() <= HashValue::LENGTH);
    s.resize(HashValue::LENGTH, 0);
    HashValue::from_slice(&s).expect("Cannot fail")
}

/// `Accumulator` 的 placeholder hash。
pub static ACCUMULATOR_PLACEHOLDER_HASH: Lazy<HashValue> =
    Lazy::new(|| create_literal_hash("ACCUMULATOR_PLACEHOLDER_HASH"));

/// `SparseMerkleTree` 的 placeholder hash。
pub static SPARSE_MERKLE_PLACEHOLDER_HASH: Lazy<HashValue> =
    Lazy::new(|| create_literal_hash("SPARSE_MERKLE_PLACEHOLDER_HASH"));

/// 在尚不知道实际 hash 但必须先设置 placeholder hash 的位置使用。
pub static CORRUPTION_SENTINEL: Lazy<HashValue> =
    Lazy::new(|| create_literal_hash("CORRUPTION_SENTINEL"));

/// hot state tier Merkle Tree 的 placeholder hash。
pub static HOT_STATE_PLACE_HOLDER_HASH: Lazy<HashValue> =
    Lazy::new(|| create_literal_hash("HOT_STATE_PLACEHOLDER_HASH"));

/// 保留的 block id，用作 genesis block 的 parent block id。
pub static PRE_GENESIS_BLOCK_ID: Lazy<HashValue> =
    Lazy::new(|| create_literal_hash("PRE_GENESIS_BLOCK_ID"));

/// Genesis block id 用作 executor 执行的第一个 block 的 parent。
pub static GENESIS_BLOCK_ID: Lazy<HashValue> = Lazy::new(|| {
    // 这会为 genesis block 维持 block.id() == block.hash() 的不变量，
    // 并允许我们一致地序列化/反序列化它。
    HashValue::new([
        0x5E, 0x10, 0xBA, 0xD4, 0x5B, 0x35, 0xED, 0x92, 0x9C, 0xD6, 0xD2, 0xC7, 0x09, 0x8B, 0x13,
        0x5D, 0x02, 0xDD, 0x25, 0x9A, 0xE8, 0x8A, 0x8D, 0x09, 0xF4, 0xEB, 0x5F, 0xBA, 0xE9, 0xA6,
        0xF6, 0xE4,
    ])
});

/// 为实现 `serde::Serialize` 的类型提供可在测试中使用的 test_only_hash() 方法。
///
/// # 示例
/// ```
/// use aptos_crypto::hash::TestOnlyHash;
///
/// b"hello world".test_only_hash();
/// ```
pub trait TestOnlyHash {
    /// 生成仅用于测试的 hash。
    fn test_only_hash(&self) -> HashValue;
}

impl<T: ser::Serialize + ?Sized> TestOnlyHash for T {
    fn test_only_hash(&self) -> HashValue {
        let bytes = bcs::to_bytes(self).expect("serialize failed during hash.");
        let mut hasher = TestOnlyHasher::default();
        hasher.update(&bytes);
        hasher.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// 使用通用 hasher 路径的参考实现。
    fn hash_two_children_reference<H: CryptoHasher>(h1: &HashValue, h2: &HashValue) -> HashValue {
        let mut state = H::default();
        state.update(h1.as_ref());
        state.update(h2.as_ref());
        state.finish()
    }

    proptest! {
        #[test]
        fn hash_two_children_matches_reference_sparse_merkle_internal(
            h1 in any::<HashValue>(),
            h2 in any::<HashValue>(),
        ) {
            let optimized = SparseMerkleInternalHasher::hash_two_children(&h1, &h2);
            let reference = hash_two_children_reference::<SparseMerkleInternalHasher>(&h1, &h2);
            prop_assert_eq!(optimized, reference);
        }

        #[test]
        fn hash_two_children_matches_reference_transaction_accumulator(
            h1 in any::<HashValue>(),
            h2 in any::<HashValue>(),
        ) {
            let optimized = TransactionAccumulatorHasher::hash_two_children(&h1, &h2);
            let reference = hash_two_children_reference::<TransactionAccumulatorHasher>(&h1, &h2);
            prop_assert_eq!(optimized, reference);
        }

        #[test]
        fn hash_two_children_matches_reference_event_accumulator(
            h1 in any::<HashValue>(),
            h2 in any::<HashValue>(),
        ) {
            let optimized = EventAccumulatorHasher::hash_two_children(&h1, &h2);
            let reference = hash_two_children_reference::<EventAccumulatorHasher>(&h1, &h2);
            prop_assert_eq!(optimized, reference);
        }

        #[test]
        fn hash_two_children_matches_reference_test_only(
            h1 in any::<HashValue>(),
            h2 in any::<HashValue>(),
        ) {
            let optimized = TestOnlyHasher::hash_two_children(&h1, &h2);
            let reference = hash_two_children_reference::<TestOnlyHasher>(&h1, &h2);
            prop_assert_eq!(optimized, reference);
        }

    }
}
