// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use mirai_annotations::debug_checked_precondition;
use serde::{Serialize, Serializer};
use static_assertions::const_assert;
use std::{fmt, str};
use thiserror::Error;

/// 在栈上保存短十六进制字符串的高效显示容器。
///
/// `ShortHexStr` 只编码输入的前 `SOURCE_LENGTH` 个字节，适合日志、metric label 或调试输出中的
/// 短标识显示。它不是完整哈希、不是唯一 ID，也不能用于安全比较。相比 `hex::encode`，
/// 这里避免堆分配并让小型编码函数更容易内联。
#[derive(Ord, PartialOrd, Eq, PartialEq, Hash, Clone, Copy)]
pub struct ShortHexStr([u8; ShortHexStr::LENGTH]);

#[derive(Error, Debug)]
#[error("Input bytes are too short")]
/// 输入长度小于 `ShortHexStr::SOURCE_LENGTH` 时返回的错误。
pub struct InputTooShortError;

impl ShortHexStr {
    /// 输出字符串长度，以 ASCII 字节计。
    pub const LENGTH: usize = 2 * ShortHexStr::SOURCE_LENGTH;
    /// 参与短十六进制显示的源字节数量。
    pub const SOURCE_LENGTH: usize = 4;

    /// 从字节切片的前 `SOURCE_LENGTH` 字节构造新的 `ShortHexStr`。
    ///
    /// 如果输入长度小于 `SOURCE_LENGTH`，返回 `Err(InputTooShortError)`；额外字节会被忽略。
    pub fn try_from_bytes(src_bytes: &[u8]) -> Result<ShortHexStr, InputTooShortError> {
        if src_bytes.len() >= ShortHexStr::SOURCE_LENGTH {
            let src_short_bytes = &src_bytes[0..ShortHexStr::SOURCE_LENGTH];
            let mut dest_bytes = [0u8; ShortHexStr::LENGTH];

            // 使用本地小型 hex encoder，避免跨 crate 调用导致的内联损耗。
            hex_encode(src_short_bytes, &mut dest_bytes);
            Ok(Self(dest_bytes))
        } else {
            Err(InputTooShortError)
        }
    }

    /// 返回内部小写十六进制字符串视图。
    pub fn as_str(&self) -> &str {
        // 这里可以用 str::from_utf8_unchecked 去掉运行期检查，但安全收益不值得引入 unsafe。
        str::from_utf8(&self.0).expect(
            "This can never fail since &self.0 will only ever contain the \
             following characters: '0123456789abcdef', which are all valid \
             ASCII characters and therefore all valid UTF-8",
        )
    }
}

impl fmt::Debug for ShortHexStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for ShortHexStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ShortHexStr {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

/// nibble 到小写十六进制 ASCII 字符的查找表。
const HEX_CHARS_LOWER: &[u8; 16] = b"0123456789abcdef";

/// 把一个字节格式化成两个小写十六进制 ASCII 字节，高位字符在前。
#[inline(always)]
fn byte2hex(byte: u8) -> (u8, u8) {
    #[allow(clippy::arithmetic_side_effects)] // 对任意 u8 做右移 4 位都有效。
    let hi = HEX_CHARS_LOWER[((byte >> 4) & 0x0F) as usize];
    let lo = HEX_CHARS_LOWER[(byte & 0x0F) as usize];
    (hi, lo)
}

/// 将源字节切片 hex 编码到目标切片；目标长度必须恰好为源长度的两倍。
#[inline(always)]
#[allow(clippy::arithmetic_side_effects)] // 仅用于 debug precondition 中的长度计算。
#[allow(unexpected_cfgs)] // 仅用于 debug precondition。
fn hex_encode(src: &[u8], dst: &mut [u8]) {
    debug_checked_precondition!(dst.len() == 2 * src.len());

    for (byte, out) in src.iter().zip(dst.chunks_mut(2)) {
        let (hi, lo) = byte2hex(*byte);
        out[0] = hi;
        out[1] = lo;
    }
}

/// 为固定长度字节数组提供短十六进制显示转换。
///
/// 该 trait 只为已知长度至少为 `SOURCE_LENGTH` 的数组实现，因此实现内部可以安全地 unwrap。
pub trait AsShortHexStr {
    /// 返回数组前 `SOURCE_LENGTH` 个字节的短十六进制表示。
    fn short_str(&self) -> ShortHexStr;
}

impl AsShortHexStr for [u8; 16] {
    fn short_str(&self) -> ShortHexStr {
        const_assert!(16 >= ShortHexStr::SOURCE_LENGTH);
        ShortHexStr::try_from_bytes(self)
            .expect("This can never fail since 16 >= ShortHexStr::SOURCE_LENGTH")
    }
}

impl AsShortHexStr for [u8; 32] {
    fn short_str(&self) -> ShortHexStr {
        const_assert!(32 >= ShortHexStr::SOURCE_LENGTH);
        ShortHexStr::try_from_bytes(self)
            .expect("This can never fail since 32 >= ShortHexStr::SOURCE_LENGTH")
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use proptest::prelude::*;
    use std::str;

    #[test]
    fn test_hex_encode() {
        let src = [0x12_u8, 0x34, 0xFE, 0xBA];
        let mut actual = [0u8; 8];
        hex_encode(&src, &mut actual);
        let expected = b"1234feba";
        assert_eq!(&actual, expected);
    }

    #[test]
    fn test_byte2hex_equivalence() {
        for byte in 0..=u8::MAX {
            let (hi, lo) = byte2hex(byte);
            let formatted_bytes = [hi, lo];
            let actual = str::from_utf8(&formatted_bytes[..]).unwrap();
            let expected = hex::encode(&[byte][..]);
            assert_eq!(actual, expected.as_str());
        }
    }

    proptest! {
        #[test]
        fn test_address_short_str_equivalence(addr in any::<[u8; 16]>()) {
            let short_str_old = hex::encode(&addr[0..ShortHexStr::SOURCE_LENGTH]);
            let short_str_new = ShortHexStr::try_from_bytes(&addr).unwrap();
            prop_assert_eq!(short_str_old.as_str(), short_str_new.as_str());
        }
    }
}
