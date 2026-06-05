// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 提供面向 Aptos 内部编码场景的紧凑 bit vector。
//!
//! `BitVec` 只负责本地位图编码、集合运算和 Serde/BCS 形状约束，不参与上层协议校验。
//! 调用方需要自行解释每个 bit index 的业务含义，并保证反序列化得到的位图不会被误用为
//! 已完成的共识或执行验证结果。

#[cfg(any(test, feature = "fuzzing"))]
use proptest::{
    arbitrary::{any, Arbitrary, StrategyFor},
    collection::{vec, VecStrategy},
    strategy::{Map, Strategy},
};
use serde::{de::Error, Deserialize, Deserializer, Serialize};
use std::{
    iter::FromIterator,
    ops::{BitAnd, BitOr},
};

// 每个 u8 作为 8 个 bit 的 bucket；支持的最大 bit index 是 u16::MAX，因此最多 65536 / 8 个 bucket。
const BUCKET_SIZE: usize = 8;
const MAX_BUCKETS: usize = 8192;

/// 支持单调置位、查询、计数和最后置位位置查询的 bit vector。
///
/// 内部使用 `Vec<u8>` 存储：
///
/// * bit vector 的前 8 个位置编码在第一个元素中，接下来的 8 个位置编码在第二个元素中。
/// * 每个 bucket 内从左到右读取 bit。例如
///   `[0b0001_0000, 0b0000_0000, 0b0000_0000, 0b0000_0001]` 表示第 3 和第 31 位被置位。
/// * 置位位置对应的 bit 为 1，未置位为 0。
/// * 只允许 `u16::MAX` 以内的位置，因此内部 vector 长度限制为 8192。
/// * `set` 是单调操作：bit 一旦被置位就不能通过该类型清除，内部 vector 也不会主动收缩。
/// * 位置可以按任意顺序重复设置；重复设置同一位置保持幂等。
///
/// # 示例
/// ```
/// use aptos_bitvec::BitVec;
/// use std::ops::BitAnd;
///
/// let mut bv = BitVec::default();
/// bv.set(2);
/// bv.set(5);
/// assert!(bv.is_set(2));
/// assert!(bv.is_set(5));
/// assert_eq!(false, bv.is_set(0));
/// assert_eq!(bv.count_ones(), 2);
/// assert_eq!(bv.last_set_bit(), Some(5));
///
/// // 可以通过 `&` 运算符计算两个 BitVec 的按位交集。
/// let mut bv1 = BitVec::default();
/// bv1.set(2);
/// bv1.set(3);
/// let mut bv2 = BitVec::default();
/// bv2.set(2);
/// let intersection = bv1.bitand(&bv2);
/// assert!(intersection.is_set(2));
/// assert_eq!(false, intersection.is_set(3));
/// ```
#[derive(Clone, Default, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct BitVec {
    #[serde(with = "serde_bytes")]
    inner: Vec<u8>,
}

impl BitVec {
    fn with_capacity(num_buckets: usize) -> Self {
        Self {
            inner: Vec::with_capacity(num_buckets),
        }
    }

    /// 初始化一个足以容纳 `num_bits` 个 bit 的 `BitVec`。
    pub fn with_num_bits(num_bits: u16) -> Self {
        Self {
            inner: vec![0; Self::required_buckets(num_bits)],
        }
    }

    /// 将 `pos` 位置置为 1；如果对应 bucket 尚不存在，会扩展内部 vector。
    pub fn set(&mut self, pos: u16) {
        // 等价于 `pos >> 3`，这里保持除法写法便于读者看到 bucket 大小。
        let bucket: usize = pos as usize / BUCKET_SIZE;
        if self.inner.len() <= bucket {
            self.inner.resize(bucket + 1, 0);
        }
        // 计算 bucket 内从高位到低位的偏移。
        let bucket_pos = pos as usize - (bucket * BUCKET_SIZE);
        self.inner[bucket] |= 0b1000_0000 >> bucket_pos as u8;
    }

    /// 检查 `pos` 位置是否为 1；超出当前 vector 长度的位置视为未置位。
    #[inline]
    pub fn is_set(&self, pos: u16) -> bool {
        // 等价于 `pos >> 3`，这里保持除法写法便于读者看到 bucket 大小。
        let bucket: usize = pos as usize / BUCKET_SIZE;
        if self.inner.len() <= bucket {
            return false;
        }
        // 计算 bucket 内从高位到低位的偏移。
        let bucket_pos = pos as usize - (bucket * BUCKET_SIZE);
        (self.inner[bucket] & (0b1000_0000 >> bucket_pos as u8)) != 0
    }

    /// 如果所有已分配 bucket 都为 0，返回 true。
    pub fn all_zeros(&self) -> bool {
        self.inner.iter().all(|byte| *byte == 0)
    }

    /// 返回所有 bucket 中置位 bit 的总数。
    pub fn count_ones(&self) -> u32 {
        self.inner.iter().map(|a| a.count_ones()).sum()
    }

    /// 返回最高 index 的置位 bit；空位图或全零位图返回 `None`。
    pub fn last_set_bit(&self) -> Option<u16> {
        self.inner
            .iter()
            .rev()
            .enumerate()
            .find(|(_, byte)| byte != &&0u8)
            .map(|(i, byte)| {
                (8 * (self.inner.len() - i) - byte.trailing_zeros() as usize - 1) as u16
            })
    }

    /// 返回所有值为 1 的 bit index 迭代器。
    pub fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.inner.len() * BUCKET_SIZE).filter(move |idx| self.is_set(*idx as u16))
    }

    /// 返回当前已分配 bucket 数量，不等价于业务上的最大有效 index。
    pub fn num_buckets(&self) -> usize {
        self.inner.len()
    }

    /// 计算容纳 `num_bits` 个 bit 所需的 bucket 数量。
    pub fn required_buckets(num_bits: u16) -> usize {
        num_bits
            .checked_sub(1)
            .map_or(0, |pos| pos as usize / BUCKET_SIZE + 1)
    }
}

impl BitAnd for &BitVec {
    type Output = BitVec;

    /// 返回两个 `BitVec` 的按位交集；缺失 bucket 按 0 处理。
    fn bitand(self, other: Self) -> Self::Output {
        let len = std::cmp::min(self.inner.len(), other.inner.len());
        let mut ret = BitVec::with_capacity(len);
        for i in 0..len {
            ret.inner.push(self.inner[i] & other.inner[i]);
        }
        ret
    }
}

impl BitOr for &BitVec {
    type Output = BitVec;

    /// 返回两个 `BitVec` 的按位并集；缺失 bucket 按 0 处理。
    fn bitor(self, other: Self) -> Self::Output {
        let len = std::cmp::max(self.inner.len(), other.inner.len());
        let mut ret = BitVec::with_capacity(len);
        for i in 0..len {
            let a = self.inner.get(i).copied().unwrap_or(0);
            let b = other.inner.get(i).copied().unwrap_or(0);
            ret.inner.push(a | b);
        }
        ret
    }
}

impl FromIterator<u8> for BitVec {
    fn from_iter<T: IntoIterator<Item = u8>>(iter: T) -> Self {
        let mut bitvec = Self::default();
        for bit in iter {
            bitvec.set(bit as u16);
        }
        bitvec
    }
}

impl From<Vec<u8>> for BitVec {
    fn from(raw_bytes: Vec<u8>) -> Self {
        assert!(raw_bytes.len() <= MAX_BUCKETS);
        Self { inner: raw_bytes }
    }
}

impl From<BitVec> for Vec<u8> {
    fn from(bitvec: BitVec) -> Self {
        bitvec.inner
    }
}

impl From<Vec<bool>> for BitVec {
    fn from(bits: Vec<bool>) -> Self {
        BitVec::from(&bits)
    }
}

impl From<&Vec<bool>> for BitVec {
    fn from(bits: &Vec<bool>) -> Self {
        assert!(bits.len() <= MAX_BUCKETS * BUCKET_SIZE);
        let mut bitvec = Self::with_num_bits(bits.len() as u16);
        for (index, b) in bits.iter().enumerate() {
            if *b {
                bitvec.set(index as u16);
            }
        }
        bitvec
    }
}

impl FromIterator<bool> for BitVec {
    fn from_iter<T: IntoIterator<Item = bool>>(iter: T) -> Self {
        let mut bitvec = Self::default();
        for (index, bit) in iter.into_iter().enumerate() {
            if bit {
                bitvec.set(index as u16);
            }
        }
        bitvec
    }
}

impl<'de> Deserialize<'de> for BitVec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename = "BitVec")]
        struct RawData {
            #[serde(with = "serde_bytes")]
            inner: Vec<u8>,
        }
        let v = RawData::deserialize(deserializer)?.inner;
        if v.len() > MAX_BUCKETS {
            return Err(D::Error::custom(format!("BitVec too long: {}", v.len())));
        }
        Ok(BitVec { inner: v })
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for BitVec {
    type Parameters = ();
    type Strategy = Map<VecStrategy<StrategyFor<u8>>, fn(Vec<u8>) -> BitVec>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        vec(any::<u8>(), 0..=MAX_BUCKETS).prop_map(|inner| BitVec { inner })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use proptest::proptest;

    #[test]
    fn test_count_ones() {
        let p0 = BitVec::default();
        assert_eq!(p0.count_ones(), 0);
        // 7 = b'00000111'，15 = b'00001111'。
        let p1 = BitVec {
            inner: vec![7u8, 15u8],
        };
        assert_eq!(p1.count_ones(), 7);

        let p2 = BitVec {
            inner: vec![7u8; MAX_BUCKETS],
        };
        assert_eq!(p2.count_ones(), 3 * MAX_BUCKETS as u32);

        // 255 = b'11111111'。
        let p3 = BitVec {
            inner: vec![255u8; MAX_BUCKETS],
        };
        assert_eq!(p3.count_ones(), 8 * MAX_BUCKETS as u32);

        // 0 = b'00000000'。
        let p4 = BitVec {
            inner: vec![0u8; MAX_BUCKETS],
        };
        assert_eq!(p4.count_ones(), 0);
    }

    #[test]
    fn test_last_set_bit() {
        let p0 = BitVec::default();
        assert_eq!(p0.last_set_bit(), None);
        // 224 = b'11100000'。
        let p1 = BitVec { inner: vec![224u8] };
        assert_eq!(p1.inner.len(), 1);
        assert_eq!(p1.last_set_bit(), Some(2));

        // 128 = 0b1000_0000。
        let p2 = BitVec {
            inner: vec![7u8, 128u8],
        };
        assert_eq!(p2.inner.len(), 2);
        assert_eq!(p2.last_set_bit(), Some(8));

        let p3 = BitVec {
            inner: vec![255u8; MAX_BUCKETS],
        };
        assert_eq!(p3.inner.len(), MAX_BUCKETS);
        assert_eq!(p3.last_set_bit(), Some(65535));

        let p4 = BitVec {
            inner: vec![0u8; MAX_BUCKETS],
        };
        assert_eq!(p4.last_set_bit(), None);

        // 额外覆盖从左到右的 bucket 内编码顺序。
        let mut p5 = BitVec {
            inner: vec![0b0000_0001, 0b0100_0000],
        };
        assert_eq!(p5.last_set_bit(), Some(9));
        assert!(p5.is_set(7));
        assert!(p5.is_set(9));
        assert!(!p5.is_set(0));

        p5.set(10);
        assert!(p5.is_set(10));
        assert_eq!(p5.last_set_bit(), Some(10));
        assert_eq!(p5.inner, vec![0b0000_0001, 0b0110_0000]);

        let p6 = BitVec {
            inner: vec![0b1000_0000],
        };
        assert_eq!(p6.inner.len(), 1);
        assert_eq!(p6.last_set_bit(), Some(0));
    }

    #[test]
    fn test_empty() {
        let p = BitVec::default();
        for i in 0..=u16::MAX {
            assert!(!p.is_set(i));
        }
    }

    #[test]
    fn test_extremes() {
        let mut p = BitVec::default();
        p.set(u16::MAX);
        p.set(0);
        assert!(p.is_set(u16::MAX));
        assert!(p.is_set(0));
        for i in 1..u16::MAX {
            assert!(!p.is_set(i));
        }
        assert_eq!(
            vec![0, u16::MAX as usize],
            p.iter_ones().collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_conversion() {
        let bitmaps = vec![
            false, true, true, false, false, true, true, false, true, true, true,
        ];
        let bitvec = BitVec::from(bitmaps.clone());
        for (index, is_set) in bitmaps.into_iter().enumerate() {
            assert_eq!(bitvec.is_set(index as u16), is_set);
        }
    }

    #[test]
    fn test_deserialization() {
        let raw = vec![0u8; 9000];
        let bytes = bcs::to_bytes(&raw).unwrap();
        assert!(bcs::from_bytes::<Vec<u8>>(&bytes).is_ok());
        // 9000 > MAX_BUCKETS，反序列化必须拒绝过长输入。
        assert!(bcs::from_bytes::<BitVec>(&bytes).is_err());
        let mut bytes = [0u8; 33];
        bytes[0] = 32;
        let bv = BitVec {
            inner: Vec::from([0u8; 32].as_ref()),
        };
        assert_eq!(Ok(bv), bcs::from_bytes::<BitVec>(&bytes));
    }

    // 覆盖两个 bitvec 的按位 AND/OR 与迭代器行为。
    proptest! {
        #[test]
        fn test_and(bv1 in any::<BitVec>(), bv2 in any::<BitVec>()) {
            let intersection = bv1.bitand(&bv2);

            assert!(intersection.count_ones() <= bv1.count_ones());
            assert!(intersection.count_ones() <= bv2.count_ones());

            for i in 0..=u16::MAX {
                if bv1.is_set(i) && bv2.is_set(i) {
                    assert!(intersection.is_set(i));
                } else {
                    assert!(!intersection.is_set(i));
                }
            }
        }

        #[test]
        fn test_or(bv1 in any::<BitVec>(), bv2 in any::<BitVec>()) {
            let union = bv1.bitor(&bv2);

            assert!(union.count_ones() >= bv1.count_ones());
            assert!(union.count_ones() >= bv2.count_ones());

            for i in 0..=u16::MAX {
                if bv1.is_set(i) || bv2.is_set(i) {
                    assert!(union.is_set(i));
                } else {
                    assert!(!union.is_set(i));
                }
            }
        }

        #[test]
        fn test_iter_ones(bv1 in any::<BitVec>()) {
            assert_eq!(bv1.iter_ones().count(), bv1.count_ones() as usize);
        }

        #[test]
        fn test_serde_roundtrip(bits in vec(any::<bool>(), 0..u16::MAX as usize)) {
            let bitvec = BitVec::from(bits);
            let bytes = serde_json::to_vec(&bitvec).unwrap();
            let back = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(bitvec, back);
        }

    }
}
