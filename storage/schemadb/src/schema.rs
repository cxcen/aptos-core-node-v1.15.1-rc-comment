// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 schema、key codec、value codec 和 seek key codec。
//!
//! `KeyCodec` 的输出不仅用于存取，也决定 RocksDB 的排序和前缀 seek 边界；`ValueCodec`
//! 负责把 column family 中的 bytes 解释为 schema value。实现这些 trait 时不能只考虑
//! BCS 往返，还必须确认字节序满足调用方的范围扫描需求。
use crate::ColumnFamilyName;
use anyhow::Result;
use std::fmt::Debug;

/// 定义 SchemaDB schema 的宏。
///
/// `define_schema!` 可以按以下语法定义 schema：
/// ```
/// use anyhow::Result;
/// use aptos_schemadb::{
///     define_schema,
///     schema::{KeyCodec, SeekKeyCodec, ValueCodec},
/// };
///
/// // 定义 schema 的 key/value 类型，并派生 Clone、Debug、Eq 和 PartialEq。
/// #[derive(Clone, Debug, Eq, PartialEq)]
/// pub struct Key;
/// #[derive(Clone, Debug, Eq, PartialEq)]
/// pub struct Value;
///
/// // 为 key/value 类型实现 KeyCodec/ValueCodec trait。
/// impl KeyCodec<ExampleSchema> for Key {
///     fn encode_key(&self) -> Result<Vec<u8>> {
///         Ok(vec![])
///     }
///
///     fn decode_key(data: &[u8]) -> Result<Self> {
///         Ok(Key)
///     }
/// }
///
/// impl ValueCodec<ExampleSchema> for Value {
///     fn encode_value(&self) -> Result<Vec<u8>> {
///         Ok(vec![])
///     }
///
///     fn decode_value(data: &[u8]) -> Result<Self> {
///         Ok(Value)
///     }
/// }
///
/// // 最后定义 schema 类型，将它与 key/value 类型和 column family 名称关联；
/// // 宏会生成为该类型实现 `Schema` trait 的代码。
/// define_schema!(ExampleSchema, Key, Value, "example_cf_name");
///
/// // SeekKeyCodec 会自动由 KeyCodec 实现，
/// // 因此可以用 Key 类型 seek iterator：
/// // iter.seek(&Key);
///
/// // 如果需要按前缀 seek，也可以自行实现 SeekKey。
/// #[derive(Clone, Eq, PartialEq, Debug)]
/// pub struct PrefixSeekKey;
///
/// impl SeekKeyCodec<ExampleSchema> for PrefixSeekKey {
///     fn encode_seek_key(&self) -> Result<Vec<u8>> {
///         Ok(vec![])
///     }
/// }
/// // 然后这样 seek：
/// // iter.seek(&PrefixSeekKey);
/// ```
#[macro_export]
macro_rules! define_schema {
    ($schema_type:ident, $key_type:ty, $value_type:ty, $cf_name:expr) => {
        #[derive(Debug)]
        pub(crate) struct $schema_type;

        impl $crate::schema::Schema for $schema_type {
            type Key = $key_type;
            type Value = $value_type;

            const COLUMN_FAMILY_NAME: $crate::ColumnFamilyName = $cf_name;
        }
    };
}

#[macro_export]
macro_rules! define_pub_schema {
    ($schema_type:ident, $key_type:ty, $value_type:ty, $cf_name:expr) => {
        #[derive(Debug)]
        pub struct $schema_type;

        impl $crate::schema::Schema for $schema_type {
            type Key = $key_type;
            type Value = $value_type;

            const COLUMN_FAMILY_NAME: $crate::ColumnFamilyName = $cf_name;
        }
    };
}

/// 可作为 [`Schema::Key`] 的类型必须实现的编码接口。
pub trait KeyCodec<S: Schema + ?Sized>: Sized + PartialEq + Debug {
    /// 将 key 编码为 RocksDB 中实际存储和排序的 bytes。
    fn encode_key(&self) -> Result<Vec<u8>>;
    /// 将 RocksDB 读取出的 raw key 解码回 typed key。
    fn decode_key(data: &[u8]) -> Result<Self>;
}

/// 可作为 [`Schema::Value`] 的类型必须实现的编码接口。
pub trait ValueCodec<S: Schema + ?Sized>: Sized + PartialEq + Debug {
    /// 将 value 编码为 RocksDB 中的 raw bytes。
    fn encode_value(&self) -> Result<Vec<u8>>;
    /// 将 RocksDB 读取出的 raw value 解码回 typed value。
    fn decode_value(data: &[u8]) -> Result<Self>;
}

/// 可用于 [`SchemaIterator`](crate::SchemaIterator) seek 的 key 类型。
///
/// seek key 可以是完整 key，也可以是前缀 key；它只负责产生 RocksDB raw seek bytes，不参与
/// 迭代结果的解码。
pub trait SeekKeyCodec<S: Schema + ?Sized>: Sized {
    /// 将 seek key 编码为底层 raw iterator 使用的 seek bytes。
    fn encode_seek_key(&self) -> Result<Vec<u8>>;
}

/// 完整 schema key 默认也可作为 seek key。
impl<S, K> SeekKeyCodec<S> for K
where
    S: Schema,
    K: KeyCodec<S>,
{
    /// 直接复用 [`KeyCodec::encode_key`]。
    fn encode_seek_key(&self) -> Result<Vec<u8>> {
        <K as KeyCodec<S>>::encode_key(self)
    }
}

/// schema 定义：绑定 column family 名称、key 类型和值类型。
pub trait Schema: Debug + Send + Sync + 'static {
    /// 与该 schema 绑定的 column family 名称。
    ///
    /// 同一个 SchemaDB 内所有 schema 的 column family 名称必须互不相同。
    const COLUMN_FAMILY_NAME: ColumnFamilyName;

    /// schema key 类型。
    type Key: KeyCodec<Self>;
    /// schema value 类型。
    type Value: ValueCodec<Self>;
}

#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    use crate::schema::{KeyCodec, Schema, ValueCodec};
    use proptest::{collection::vec, prelude::*};

    /// Helper used in tests to assert a (key, value) pair for a certain [`Schema`] is able to convert
    /// to bytes and convert back.
    pub fn assert_encode_decode<S: Schema>(key: &S::Key, value: &S::Value) {
        {
            let encoded = key.encode_key().expect("Encoding key should work.");
            let decoded = S::Key::decode_key(&encoded).expect("Decoding key should work.");
            assert_eq!(*key, decoded);
        }
        {
            let encoded = value.encode_value().expect("Encoding value should work.");
            let decoded = S::Value::decode_value(&encoded).expect("Decoding value should work.");
            assert_eq!(*value, decoded);
        }
    }

    /// Helper used in tests and fuzzers to make sure a schema never panics when decoding random bytes.
    #[allow(unused_must_use)]
    pub fn assert_no_panic_decoding<S: Schema>(bytes: &[u8]) {
        S::Key::decode_key(bytes);
        S::Value::decode_value(bytes);
    }

    pub fn arb_small_vec_u8() -> impl Strategy<Value = Vec<u8>> {
        vec(any::<u8>(), 0..2048)
    }

    #[macro_export]
    macro_rules! test_no_panic_decoding {
        ($schema_type:ty) => {
            use aptos_schemadb::schema::fuzzing::{arb_small_vec_u8, assert_no_panic_decoding};
            use proptest::prelude::*;

            proptest! {
                #[test]
                fn test_no_panic_decoding(bytes in arb_small_vec_u8()) {
                    assert_no_panic_decoding::<$schema_type>(&bytes)
                }
            }
        };
    }
}
