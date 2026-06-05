// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 日志宏使用的 key-value 定义。
//!
//! 示例：
//! ```
//! use aptos_logger::info;
//! info!(
//!   key = "value"
//! );
//! ```

use serde::Serialize;
use std::{borrow::Cow, fmt};

/// 日志 key-value 对中的 key 部分，例如 `info!(key = value)`。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct Key(Cow<'static, str>);

impl Key {
    pub fn new(s: &'static str) -> Self {
        Self(Cow::Borrowed(s))
    }

    pub fn new_owned(s: String) -> Self {
        Self(Cow::Owned(s))
    }

    pub fn as_str(&self) -> &'_ Self {
        self
    }
}

/// 日志 key-value 对中的 value 部分，例如 `info!(key = value)`。
#[derive(Clone, Copy)]
pub enum Value<'v> {
    Debug(&'v dyn fmt::Debug),
    Display(&'v dyn fmt::Display),
    Serde(&'v dyn erased_serde::Serialize),
}

impl fmt::Debug for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self {
            Value::Debug(d) => fmt::Debug::fmt(d, f),
            Value::Display(d) => fmt::Display::fmt(d, f),
            Value::Serde(s) => {
                fmt::Debug::fmt(&serde_json::to_value(s).map_err(|_| fmt::Error)?, f)
            },
        }
    }
}

impl<'v> Value<'v> {
    /// 从可 serde 序列化的类型创建 value。
    pub fn from_serde<T: serde::Serialize>(value: &'v T) -> Self {
        Value::Serde(value)
    }

    /// 从可 Debug 输出的类型创建 value。
    pub fn from_debug<T: fmt::Debug>(value: &'v T) -> Self {
        Value::Debug(value)
    }

    /// 从可 Display 输出的类型创建 value。
    pub fn from_display<T: fmt::Display>(value: &'v T) -> Self {
        Value::Display(value)
    }
}

/// 日志 key-value 对，例如 `info!(key = value)`。
#[derive(Clone, Debug)]
pub struct KeyValue<'v> {
    key: Key,
    value: Value<'v>,
}

impl<'v> KeyValue<'v> {
    pub fn new(key: &'static str, value: Value<'v>) -> Self {
        Self {
            key: Key::new(key),
            value,
        }
    }
}

impl Schema for KeyValue<'_> {
    fn visit(&self, visitor: &mut dyn Visitor) {
        visitor.visit_pair(self.key.clone(), self.value)
    }
}

/// 用于 key-value 对的 schema。
///
/// 该 schema 可以是单个 pair、一组 pair，或一组 pair 上的过滤器。
/// 使用 [`Visitor`](trait.Visitor.html) trait 检查 schema 中的结构化数据。
pub trait Schema {
    /// 访问 key-value 对。
    fn visit(&self, visitor: &mut dyn Visitor);
}

/// [`Schema`](trait.Schema.html) 中 key-value 对的 visitor。
pub trait Visitor {
    /// 访问一个 key-value 对。
    fn visit_pair(&mut self, key: Key, value: Value<'_>);
}

impl<'a, 'b: 'a> Visitor for fmt::DebugMap<'a, 'b> {
    fn visit_pair(&mut self, key: Key, value: Value<'_>) {
        self.entry(&key, &value);
    }
}
