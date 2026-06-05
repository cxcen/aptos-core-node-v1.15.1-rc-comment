// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供 `Validate` trait 和 `Validatable` 类型，用于支持延迟验证。

use crate::ValidCryptoMaterial;
use anyhow::Result;
use once_cell::sync::OnceCell;
use serde::{Deserialize, Serialize};
use std::hash::Hash;

/// `Validate` trait 与 `Validatable` 类型配合使用，为类型提供延迟验证。
///
/// ## Trait 契约
///
/// 任何实现此 trait 的类型 `V` 都必须遵守以下契约：
///
/// * `V` 与 `V::Unvalidated` 必须逐字节等价。
/// * `V` 与 `V::Unvalidated` 必须具有等价的 `Hash` 实现。
/// * `V` 与 `V::Unvalidated` 必须具有等价的 `Serialize` 和 `Deserialize` 实现。
///   这意味着 `V` 与 `V:Unvalidated` 具有等价的序列化格式，并且可以从先前序列化的
///   `V` 反序列化得到 `V::Unvalidated`。
///
/// 这里的验证只表达类型自身的结构约束，不能替代调用方对上下文、权限、epoch 或协议状态
/// 的校验。
pub trait Validate: Sized {
    /// 某个类型 `V` 的未验证形式。
    type Unvalidated: ValidCryptoMaterial;

    /// 尝试验证 `V::Unvalidated`，成功时返回已验证的 `V`。
    fn validate(unvalidated: &Self::Unvalidated) -> Result<Self>;

    /// 返回类型 `V` 的未验证形式。
    fn to_unvalidated(&self) -> Self::Unvalidated;
}

/// 与 `Validate` trait 配合使用，用来表示可从延迟验证性能优化中受益的类型。
#[derive(Clone, Debug)]
pub struct Validatable<V: Validate> {
    unvalidated: V::Unvalidated,
    maybe_valid: OnceCell<V>,
}

impl<V: Validate> Validatable<V> {
    /// 从已验证类型创建新的 `Validatable`。这里假设输入已由调用方验证，因此
    /// `Validatable::<V>::validate().is_ok()` 将始终返回 true。
    pub fn from_validated(valid: V) -> Self {
        let unvalidated = valid.to_unvalidated();

        let maybe_valid = OnceCell::new();
        maybe_valid.set(valid).unwrap_or_else(|_| unreachable!());

        Self {
            unvalidated,
            maybe_valid,
        }
    }

    /// 从未验证类型创建新的 `Validatable`。
    pub fn from_unvalidated(unvalidated: V::Unvalidated) -> Self {
        Self {
            unvalidated,
            maybe_valid: OnceCell::new(),
        }
    }

    /// 返回指向未验证形式 `V::Unvalidated` 的引用。
    pub fn unvalidated(&self) -> &V::Unvalidated {
        &self.unvalidated
    }

    /// 尝试验证未验证形式，成功返回 `Some(&V)`，失败返回 `None`。
    pub fn valid(&self) -> Option<&V> {
        self.validate().ok()
    }

    // TODO: 可优化为失败后只尝试一次并记录失败，避免 valid() 在验证失败时多次调用 validate()。
    /// 尝试验证 `V::Unvalidated`，并返回指向有效 `V` 的引用。
    pub fn validate(&self) -> Result<&V> {
        self.maybe_valid
            .get_or_try_init(|| V::validate(&self.unvalidated))
    }
}

/// 使用 `V::Unvalidated` 的 `serde::Serialize` 实现序列化 `Validatable<V>`。
impl<V> Serialize for Validatable<V>
where
    V: Validate + Serialize,
    V::Unvalidated: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.unvalidated.serialize(serializer)
    }
}

/// 使用 `V::Unvalidated` 的 `serde::Deserialize` 实现反序列化 `Validatable<V>`。
/// 不会对反序列化得到的 `V::Unvalidated` 对象执行验证。
impl<'de, V> Deserialize<'de> for Validatable<V>
where
    V: Validate,
    V::Unvalidated: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let unvalidated = <V::Unvalidated>::deserialize(deserializer)?;
        Ok(Self::from_unvalidated(unvalidated))
    }
}

/// 直接调用 `V::Unvalidated` 的相等运算符。
impl<V> PartialEq for Validatable<V>
where
    V: Validate,
    V::Unvalidated: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.unvalidated == other.unvalidated
    }
}

impl<V> Eq for Validatable<V>
where
    V: Validate,
    V::Unvalidated: Eq,
{
}

/// 直接调用 `V::Unvalidated` 的 `Hash` 实现。
impl<V> Hash for Validatable<V>
where
    V: Validate,
    V::Unvalidated: Hash,
{
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.unvalidated.hash(state);
    }
}
