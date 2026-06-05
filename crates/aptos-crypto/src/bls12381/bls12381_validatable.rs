// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 该模块为 BLS12-381 public key 实现 Validate trait，使库用户能够确保用于验证普通
//!（non-aggregated）signature 的 public key 位于 BLS12-381 群的 prime-order subgroup 中。
//!
//! NOTE: 对用于验证 multisignatures、aggregate signatures 和 signature shares 的 public key，
//! 库用户不需要依赖这个 `Validatable<PublicKey>` wrapper，而应验证 public key 的
//! proof-of-possession (PoP)；这会隐式保证 PK 位于 prime-order subgroup 中。
//! （详见 `bls12381_pop.rs` 和 `mod.rs`。）

use crate::{bls12381::PublicKey, validatable::Validate, CryptoMaterialError, ValidCryptoMaterial};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::{convert::TryFrom, hash::Hash};

/// 未验证的 `PublicKey`。
#[derive(Debug, Clone, Eq)]
pub struct UnvalidatedPublicKey(pub(crate) [u8; PublicKey::LENGTH]);

impl UnvalidatedPublicKey {
    /// 以字节形式返回 key。
    pub fn to_bytes(&self) -> [u8; PublicKey::LENGTH] {
        self.0
    }
}

impl TryFrom<&[u8]> for UnvalidatedPublicKey {
    type Error = CryptoMaterialError;

    /// 从字节序列反序列化 UnvalidatedPublicKey。
    ///
    /// WARNING: 除长度检查外，不会对这些字节执行任何检查。返回的 `UnvalidatedPublicKey`
    /// 只能用于通过 `Validatable::<PublicKey>::from_unvalidated` 创建 `Validatable::<PublicKey>`。
    fn try_from(bytes: &[u8]) -> std::result::Result<Self, CryptoMaterialError> {
        if bytes.len() != PublicKey::LENGTH {
            Err(CryptoMaterialError::DeserializationError)
        } else {
            Ok(Self(<[u8; PublicKey::LENGTH]>::try_from(bytes).unwrap()))
        }
    }
}

impl ValidCryptoMaterial for UnvalidatedPublicKey {
    const AIP_80_PREFIX: &'static str = "bls12381-pub-";

    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl Serialize for UnvalidatedPublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            let encoded = ::hex::encode(self.0);
            serializer.serialize_str(&format!("0x{}", encoded))
        } else {
            // 见 deserialize_key 中的注释。
            serializer
                .serialize_newtype_struct("PublicKey", serde_bytes::Bytes::new(self.0.as_ref()))
        }
    }
}

impl<'de> Deserialize<'de> for UnvalidatedPublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        if deserializer.is_human_readable() {
            let encoded_key = <String>::deserialize(deserializer)?;
            let bytes_out = ::hex::decode(&encoded_key[2..]).map_err(D::Error::custom)?;
            <[u8; PublicKey::LENGTH]>::try_from(bytes_out.as_ref() as &[u8])
                .map(UnvalidatedPublicKey)
                .map_err(D::Error::custom)
        } else {
            // 为了保留 Serde 数据模型并帮助分析工具，确保把值包装在与原始类型同名的容器中。
            #[derive(Deserialize)]
            #[serde(rename = "PublicKey")]
            struct Value<'a>(&'a [u8]);

            let value = Value::deserialize(deserializer)?;
            <[u8; PublicKey::LENGTH]>::try_from(value.0)
                .map(UnvalidatedPublicKey)
                .map_err(D::Error::custom)
        }
    }
}

impl Hash for UnvalidatedPublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

impl PartialEq for UnvalidatedPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Validate for PublicKey {
    type Unvalidated = UnvalidatedPublicKey;

    fn validate(unvalidated: &Self::Unvalidated) -> Result<Self> {
        let pk = Self::try_from(unvalidated.0.as_ref())?;

        if pk.subgroup_check().is_err() {
            return Err(anyhow!("{:?}", CryptoMaterialError::SmallSubgroupError));
        }

        Ok(pk)
    }

    fn to_unvalidated(&self) -> Self::Unvalidated {
        UnvalidatedPublicKey(self.to_bytes())
    }
}

#[cfg(test)]
mod test {
    use crate::{
        bls12381::{PrivateKey, PublicKey, UnvalidatedPublicKey},
        test_utils::uniform_keypair_strategy,
        validatable::Validate,
    };
    use proptest::{prop_assert_eq, proptest};
    use std::{
        collections::hash_map::DefaultHasher,
        hash::{Hash, Hasher},
    };

    proptest! {
        #[test]
        fn bls12381_validatable_pk(
            keypair in uniform_keypair_strategy::<PrivateKey, PublicKey>()
        ) {
            let valid = keypair.public_key;
            let unvalidated = valid.to_unvalidated();

            prop_assert_eq!(&unvalidated, &UnvalidatedPublicKey(valid.to_bytes()));
            prop_assert_eq!(&valid, &PublicKey::validate(&unvalidated).unwrap());

            // 确保 Serialize 和 Deserialize 的实现保持一致。

            // BCS - 非人类可读格式。
            {
                let serialized_valid = bcs::to_bytes(&valid).unwrap();
                let serialized_unvalidated = bcs::to_bytes(&unvalidated).unwrap();
                prop_assert_eq!(&serialized_valid, &serialized_unvalidated);

                let deserialized_valid_from_unvalidated: PublicKey = bcs::from_bytes(&serialized_unvalidated).unwrap();
                let deserialized_unvalidated_from_valid: UnvalidatedPublicKey = bcs::from_bytes(&serialized_valid).unwrap();

                prop_assert_eq!(&valid, &deserialized_valid_from_unvalidated);
                prop_assert_eq!(&unvalidated, &deserialized_unvalidated_from_valid);
            }

            // JSON - 人类可读格式。
            {
                let serialized_valid = serde_json::to_string(&valid).unwrap();
                let serialized_unvalidated = serde_json::to_string(&unvalidated).unwrap();
                prop_assert_eq!(&serialized_valid, &serialized_unvalidated);

                let deserialized_valid_from_unvalidated: PublicKey = serde_json::from_str(&serialized_unvalidated).unwrap();
                let deserialized_unvalidated_from_valid: UnvalidatedPublicKey = serde_json::from_str(&serialized_valid).unwrap();

                prop_assert_eq!(&valid, &deserialized_valid_from_unvalidated);
                prop_assert_eq!(&unvalidated, &deserialized_unvalidated_from_valid);
            }


            // 确保 Hash 的实现保持一致。
            let valid_hash = {
                let mut hasher = DefaultHasher::new();
                valid.hash(&mut hasher);
                hasher.finish()
            };

            let unvalidated_hash = {
                let mut hasher = DefaultHasher::new();
                unvalidated.hash(&mut hasher);
                hasher.finish()
            };

            prop_assert_eq!(valid_hash, unvalidated_hash);
        }
    }
}
