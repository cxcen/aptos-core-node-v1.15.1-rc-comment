// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `NibblePath` 为 modified sparse Merkle tree/Jellyfish Merkle Tree 提供紧凑 nibble
//! 路径操作，并暴露按 bit 或按 nibble 前进的 iterator。

#[cfg(test)]
mod nibble_path_test;

use crate::{
    nibble::{Nibble, ROOT_NIBBLE_HEIGHT},
    state_store::state_key::StateKey,
};
use aptos_crypto::hash::CryptoHash;
#[cfg(any(test, feature = "fuzzing"))]
use proptest::{collection::vec, prelude::*};
use serde::{Deserialize, Serialize};
use std::{fmt, iter::FromIterator};

/// `NibblePath` 以 nibble（4 bit）为单位表示 Merkle tree 中的路径。
///
/// 路径长度不能超过 [`ROOT_NIBBLE_HEIGHT`]；对奇数个 nibble，最后一个字节的低 4 bit
/// 必须补 0，避免同一路径出现多种字节编码。
#[derive(Clone, Hash, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct NibblePath {
    /// 路径包含的 nibble 总数；只能是 `bytes.len() * 2 - 1` 或 `bytes.len() * 2`。
    // 依赖结构体字段自上而下的声明顺序，保证期望的排序语义。
    num_nibbles: usize,
    /// 存储路径的底层字节，每字节 2 个 nibble。若 nibble 数为奇数，最后一个字节的后半
    /// 个 nibble 必须为 0。
    bytes: Vec<u8>,
    // 不变量：num_nibbles <= ROOT_NIBBLE_HEIGHT。
}

/// Debug 格式会按字面量拼接 nibble。例如，包含 3 个 nibble 的 [0x12, 0xa0] 会打印为
/// "12a"。
impl fmt::Debug for NibblePath {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.nibbles().try_for_each(|x| write!(f, "{:x}", x))
    }
}

/// 从 nibble iterator 构造 `NibblePath`，每个输入值都会作为一个低 4 bit nibble 追加。
impl FromIterator<Nibble> for NibblePath {
    fn from_iter<I: IntoIterator<Item = Nibble>>(iter: I) -> Self {
        let mut nibble_path = NibblePath::new_even(vec![]);
        for nibble in iter {
            nibble_path.push(nibble);
        }
        nibble_path
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for NibblePath {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        arb_nibble_path().boxed()
    }
}

#[cfg(any(test, feature = "fuzzing"))]
prop_compose! {
    fn arb_nibble_path()(
        mut bytes in vec(any::<u8>(), 0..=ROOT_NIBBLE_HEIGHT/2),
        is_odd in any::<bool>()
    ) -> NibblePath {
        if let Some(last_byte) = bytes.last_mut() {
            if is_odd {
                *last_byte &= 0xf0;
                return NibblePath::new_odd(bytes);
            }
        }
        NibblePath::new_even(bytes)
    }
}

#[cfg(any(test, feature = "fuzzing"))]
prop_compose! {
    fn arb_internal_nibble_path()(
        nibble_path in arb_nibble_path().prop_filter(
            "Filter out leaf paths.",
            |p| p.num_nibbles() < ROOT_NIBBLE_HEIGHT,
        )
    ) -> NibblePath {
        nibble_path
    }
}

impl NibblePath {
    /// 从字节向量创建新的 `NibblePath`，假设每个字节都包含 2 个有效 nibble。
    pub fn new_even(bytes: Vec<u8>) -> Self {
        assert!(bytes.len() <= ROOT_NIBBLE_HEIGHT / 2);
        let num_nibbles = bytes.len() * 2;
        NibblePath { num_nibbles, bytes }
    }

    /// 与 `new_even()` 类似，但断言最后一个字节只包含 1 个有效 nibble。
    pub fn new_odd(bytes: Vec<u8>) -> Self {
        assert!(bytes.len() <= ROOT_NIBBLE_HEIGHT / 2);
        assert_eq!(
            bytes.last().expect("Should have odd number of nibbles.") & 0x0F,
            0,
            "Last nibble must be 0."
        );
        let num_nibbles = bytes.len() * 2 - 1;
        NibblePath { num_nibbles, bytes }
    }

    pub fn new_from_state_key(state_key: &StateKey, num_nibbles: usize) -> Self {
        NibblePath::new_from_byte_array(state_key.hash().as_ref(), num_nibbles)
    }

    fn new_from_byte_array(bytes: &[u8], num_nibbles: usize) -> Self {
        assert!(num_nibbles <= ROOT_NIBBLE_HEIGHT);
        if num_nibbles % 2 == 1 {
            // 需要读取的字节数向上取整。
            let num_bytes = num_nibbles.div_ceil(2);
            assert!(bytes.len() >= num_bytes);
            let mut nibble_bytes = bytes[..num_bytes].to_vec();
            // 如果 nibble 数为奇数，确保最后一个低半字节补 0。
            let last_byte_padded = bytes[num_bytes - 1] & 0xF0;
            nibble_bytes[num_bytes - 1] = last_byte_padded;
            NibblePath::new_odd(nibble_bytes)
        } else {
            assert!(bytes.len() >= num_nibbles / 2);
            NibblePath::new_even(bytes[..num_nibbles / 2].to_vec())
        }
    }

    /// 在 nibble path 末尾追加一个 nibble。
    pub fn push(&mut self, nibble: Nibble) {
        assert!(ROOT_NIBBLE_HEIGHT > self.num_nibbles);
        if self.num_nibbles.is_multiple_of(2) {
            self.bytes.push(u8::from(nibble) << 4);
        } else {
            self.bytes[self.num_nibbles / 2] |= u8::from(nibble);
        }
        self.num_nibbles += 1;
    }

    /// 从 nibble path 末尾弹出一个 nibble。
    pub fn pop(&mut self) -> Option<Nibble> {
        let poped_nibble = if self.num_nibbles.is_multiple_of(2) {
            self.bytes.last_mut().map(|last_byte| {
                let nibble = *last_byte & 0x0F;
                *last_byte &= 0xF0;
                Nibble::from(nibble)
            })
        } else {
            self.bytes.pop().map(|byte| Nibble::from(byte >> 4))
        };
        if poped_nibble.is_some() {
            self.num_nibbles -= 1;
        }
        poped_nibble
    }

    /// 返回最后一个 nibble。
    pub fn last(&self) -> Option<Nibble> {
        let last_byte_option = self.bytes.last();
        if self.num_nibbles.is_multiple_of(2) {
            last_byte_option.map(|last_byte| Nibble::from(*last_byte & 0x0F))
        } else {
            let last_byte = last_byte_option.expect("Last byte must exist if num_nibbles is odd.");
            Some(Nibble::from(*last_byte >> 4))
        }
    }

    /// 获取第 i 个 bit。
    fn get_bit(&self, i: usize) -> bool {
        assert!(i < self.num_nibbles * 4);
        let pos = i / 8;
        let bit = 7 - i % 8;
        ((self.bytes[pos] >> bit) & 1) != 0
    }

    /// 获取第 i 个 nibble。
    pub fn get_nibble(&self, i: usize) -> Nibble {
        assert!(i < self.num_nibbles);
        Nibble::from((self.bytes[i / 2] >> (if i % 2 == 1 { 0 } else { 4 })) & 0xF)
    }

    /// 获取覆盖整个 nibble path 的 bit iterator。
    pub fn bits(&self) -> BitIterator<'_> {
        BitIterator {
            nibble_path: self,
            pos: (0..self.num_nibbles * 4),
        }
    }

    /// 获取覆盖整个 nibble path 的 nibble iterator。
    pub fn nibbles(&self) -> NibbleIterator<'_> {
        NibbleIterator::new(self, 0, self.num_nibbles)
    }

    /// 获取已存储的 nibble 总数。
    pub fn num_nibbles(&self) -> usize {
        self.num_nibbles
    }

    /// 若不包含任何 nibble，则返回 `true`。
    pub fn is_empty(&self) -> bool {
        self.num_nibbles() == 0
    }

    /// 获取存储 nibble 的底层字节。
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn truncate(&mut self, len: usize) {
        assert!(len <= self.num_nibbles);
        self.num_nibbles = len;
        self.bytes.truncate(len.div_ceil(2));
        if !len.is_multiple_of(2) {
            *self.bytes.last_mut().expect("must exist.") &= 0xF0;
        }
    }

    // 返回 NibblePath 的 shard_id；如果是 root，则返回 None。
    pub fn get_shard_id(&self) -> Option<usize> {
        if self.num_nibbles() > 0 {
            Some(usize::from(self.get_nibble(0)))
        } else {
            None
        }
    }
}

pub trait Peekable: Iterator {
    /// 返回 `next()` 的值，但不推进 iterator。
    fn peek(&self) -> Option<Self::Item>;
}

/// `BitIterator` 按 bit 遍历 nibble path。
pub struct BitIterator<'a> {
    nibble_path: &'a NibblePath,
    pos: std::ops::Range<usize>,
}

impl Peekable for BitIterator<'_> {
    /// 返回 `next()` 的值，但不推进 iterator。
    fn peek(&self) -> Option<Self::Item> {
        if self.pos.start < self.pos.end {
            Some(self.nibble_path.get_bit(self.pos.start))
        } else {
            None
        }
    }
}

/// `BitIterator` 每次产出一个布尔值，true/false 分别表示 1/0。
impl Iterator for BitIterator<'_> {
    type Item = bool;

    fn next(&mut self) -> Option<Self::Item> {
        self.pos.next().map(|i| self.nibble_path.get_bit(i))
    }
}

/// 支持按反向顺序遍历 bit。
impl DoubleEndedIterator for BitIterator<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.pos.next_back().map(|i| self.nibble_path.get_bit(i))
    }
}

/// `NibbleIterator` 按 nibble 遍历 nibble path。
#[derive(Debug)]
pub struct NibbleIterator<'a> {
    /// 存储 nibble 的底层 nibble path。
    nibble_path: &'a NibblePath,

    /// 当前索引；每次调用 `next()` 后 `pos.start` 增加 1，直到 `pos.start == pos.end`。
    pos: std::ops::Range<usize>,

    /// iterator 的起始索引。初始状态下 `pos.start == start`。[start, pos.end) 定义该
    /// iterator 遍历的 `nibble_path` 范围；`nibble_path` 指向完整底层缓冲区，但遍历范围
    /// 可以只是其中一段。
    start: usize,
    // 不变量：self.start <= self.pos.start。
    // 不变量：self.pos.start <= self.pos.end。
    // 不变量：self.pos.end <= ROOT_NIBBLE_HEIGHT。
}

/// `NibbleIterator` 每次产出一个 nibble；其数值范围必须是 [0, 16)。
impl Iterator for NibbleIterator<'_> {
    type Item = Nibble;

    fn next(&mut self) -> Option<Self::Item> {
        self.pos.next().map(|i| self.nibble_path.get_nibble(i))
    }
}

impl Peekable for NibbleIterator<'_> {
    /// 返回 `next()` 的值，但不推进 iterator。
    fn peek(&self) -> Option<Self::Item> {
        if self.pos.start < self.pos.end {
            Some(self.nibble_path.get_nibble(self.pos.start))
        } else {
            None
        }
    }
}

impl<'a> NibbleIterator<'a> {
    fn new(nibble_path: &'a NibblePath, start: usize, end: usize) -> Self {
        assert!(start <= end);
        assert!(start <= ROOT_NIBBLE_HEIGHT);
        assert!(end <= ROOT_NIBBLE_HEIGHT);
        Self {
            nibble_path,
            pos: (start..end),
            start,
        }
    }

    /// 返回遍历所有已访问 nibble 的 iterator。
    pub fn visited_nibbles(&self) -> NibbleIterator<'a> {
        Self::new(self.nibble_path, self.start, self.pos.start)
    }

    /// 返回遍历所有剩余 nibble 的 iterator。
    pub fn remaining_nibbles(&self) -> NibbleIterator<'a> {
        Self::new(self.nibble_path, self.pos.start, self.pos.end)
    }

    /// 将该范围转换为 `BitIterator`。
    pub fn bits(&self) -> BitIterator<'a> {
        BitIterator {
            nibble_path: self.nibble_path,
            pos: (self.pos.start * 4..self.pos.end * 4),
        }
    }

    /// 将当前 iterator 覆盖的底层 `nibble_path` 范围截取出来，并作为新的 `NibblePath` 返回。
    pub fn get_nibble_path(&self) -> NibblePath {
        self.visited_nibbles()
            .chain(self.remaining_nibbles())
            .collect()
    }

    /// 获取该 iterator 覆盖的 nibble 数。
    pub fn num_nibbles(&self) -> usize {
        assert!(self.start <= self.pos.end); // invariant
        self.pos.end - self.start
    }

    /// 若遍历已经结束，则返回 `true`。
    pub fn is_finished(&self) -> bool {
        self.peek().is_none()
    }
}

/// 当两个 iterator 的下一个 nibble 相同时同时推进，直到任一 iterator 结束或遇到不匹配。
/// 返回匹配的 nibble 数量。
pub fn skip_common_prefix<I1, I2>(x: &mut I1, y: &mut I2) -> usize
where
    I1: Iterator + Peekable,
    I2: Iterator + Peekable,
    <I1 as Iterator>::Item: std::cmp::PartialEq<<I2 as Iterator>::Item>,
{
    let mut count = 0;
    loop {
        let x_peek = x.peek();
        let y_peek = y.peek();
        if x_peek.is_none()
            || y_peek.is_none()
            || x_peek.expect("cannot be none") != y_peek.expect("cannot be none")
        {
            break;
        }
        count += 1;
        x.next();
        y.next();
    }
    count
}
