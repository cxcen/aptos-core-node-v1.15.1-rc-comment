// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! OIDC provider JWK 集合的公共类型。
//!
//! JWK 是 keyless 验证的外部信任根材料：validator 通过共识观察并发布 provider
//! 的 key set，VM 再用 `iss` + `kid` 精确选择公钥验证 JWT。这里的类型只表示
//! 链上存储和 Move/Rust 转换，不代表某个 JWT 或 provider 响应已被信任。

use self::{
    jwk::JWK,
    rsa::{INSECURE_TEST_RSA_JWK, RSA_JWK, SECURE_TEST_RSA_JWK},
};
#[cfg(test)]
use crate::move_any;
use crate::{
    aggregate_signature::AggregateSignature, jwks::unsupported::UnsupportedJWK,
    move_utils::as_move_value::AsMoveValue, on_chain_config::OnChainConfig,
};
use anyhow::{bail, ensure, Context};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use jwk::JWKMoveStruct;
use move_core_types::{
    ident_str,
    identifier::IdentStr,
    language_storage::TypeTag,
    move_resource::MoveStructType,
    value::{MoveStruct, MoveValue},
};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
};

pub mod jwk;
pub mod patch;
pub mod rsa;
pub mod unsupported;

pub type Issuer = Vec<u8>;
/// JWK Key ID 的字节表示。
pub type KID = Vec<u8>;

pub fn secure_test_rsa_jwk() -> RSA_JWK {
    SECURE_TEST_RSA_JWK.clone()
}

pub fn insecure_test_rsa_jwk() -> RSA_JWK {
    INSECURE_TEST_RSA_JWK.clone()
}

pub fn issuer_from_str(s: &str) -> Issuer {
    s.as_bytes().to_vec()
}

#[cfg(any(test, feature = "fuzzing"))]
pub fn dummy_issuer() -> Issuer {
    issuer_from_str("https:://dummy.issuer")
}

/// Move 类型 `0x1::jwks::OIDCProvider` 的 Rust 表示。
///
/// `name` 通常对应 JWT `iss`，`config_url` 是 discovery 文档地址。该类型只是
/// provider 入口，不直接携带 JWK 公钥。
#[derive(Default, Serialize, Deserialize)]
pub struct OIDCProvider {
    pub name: Issuer,
    pub config_url: Vec<u8>,
}

impl OIDCProvider {
    pub fn new(name: String, config_url: String) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            config_url: config_url.as_bytes().to_vec(),
        }
    }
}

impl From<crate::on_chain_config::OIDCProvider> for OIDCProvider {
    fn from(value: crate::on_chain_config::OIDCProvider) -> Self {
        OIDCProvider {
            name: value.name.as_bytes().to_vec(),
            config_url: value.config_url.as_bytes().to_vec(),
        }
    }
}

impl TryFrom<OIDCProvider> for crate::on_chain_config::OIDCProvider {
    type Error = anyhow::Error;

    fn try_from(value: OIDCProvider) -> Result<Self, Self::Error> {
        let OIDCProvider { name, config_url } = value;
        let name = String::from_utf8(name)?;
        let config_url = String::from_utf8(config_url)?;
        Ok(crate::on_chain_config::OIDCProvider { name, config_url })
    }
}

impl Debug for OIDCProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OIDCProvider")
            .field("name", &String::from_utf8(self.name.clone()))
            .field("config_url", &String::from_utf8(self.config_url.clone()))
            .finish()
    }
}

impl AsMoveValue for OIDCProvider {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![
            MoveValue::Vector(self.name.iter().copied().map(MoveValue::U8).collect()),
            MoveValue::Vector(self.config_url.iter().copied().map(MoveValue::U8).collect()),
        ]))
    }
}

/// Move 类型 `0x1::jwks::SupportedOIDCProviders` 的 Rust 表示。
///
/// 旧配置路径使用它列出允许参与 JWK consensus 的 provider。
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct SupportedOIDCProviders {
    pub providers: Vec<OIDCProvider>,
}

impl SupportedOIDCProviders {
    pub fn into_provider_vec(self) -> Vec<OIDCProvider> {
        self.providers
    }
}

impl OnChainConfig for SupportedOIDCProviders {
    const MODULE_IDENTIFIER: &'static str = "jwks";
    const TYPE_IDENTIFIER: &'static str = "SupportedOIDCProviders";
}

/// Move 类型 `0x1::jwks::ProviderJWKs` 的 Rust 表示。
///
/// 单个 issuer 下的 JWK 集合及其版本。`version` 用于观察更新顺序，
/// 验证 JWT 时仍需要按 `kid` 精确匹配具体 JWK。
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub struct ProviderJWKs {
    #[serde(with = "serde_bytes")]
    pub issuer: Issuer,
    pub version: u64,
    pub jwks: Vec<JWKMoveStruct>,
}

impl ProviderJWKs {
    pub fn new(issuer: Issuer) -> Self {
        Self {
            issuer,
            version: 0,
            jwks: vec![],
        }
    }

    pub fn indexed(&self) -> anyhow::Result<ProviderJWKsIndexed> {
        let mut jwks = HashMap::new();
        for jwk_in_move in self.jwks.iter() {
            let jwk = JWK::try_from(jwk_in_move)
                .context("ProviderJWKs::indexed failed by JWK conversion")?;
            jwks.insert(jwk.id(), jwk);
        }
        Ok(ProviderJWKsIndexed {
            issuer: self.issuer.clone(),
            version: self.version,
            jwks,
        })
    }
}

impl Debug for ProviderJWKs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderJWKs")
            .field("issuer", &String::from_utf8(self.issuer.clone()))
            .field("version", &self.version)
            .field("jwks", &self.jwks)
            .finish()
    }
}

impl ProviderJWKs {
    pub fn jwks(&self) -> &Vec<JWKMoveStruct> {
        &self.jwks
    }

    pub fn get_jwk(&self, id: &str) -> anyhow::Result<&JWKMoveStruct> {
        for jwk_move in self.jwks() {
            let jwk = JWK::try_from(jwk_move)?;
            match jwk {
                JWK::RSA(rsa_jwk) => {
                    if rsa_jwk.kid.eq(id) {
                        return Ok(jwk_move);
                    }
                },
                JWK::Unsupported(unsupported_jwk) => {
                    if unsupported_jwk.id.eq(id.as_bytes()) {
                        return Ok(jwk_move);
                    }
                },
            }
        }
        bail!("JWK with id {} not found", id);
    }
}

impl AsMoveValue for ProviderJWKs {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![
            self.issuer.as_move_value(),
            self.version.as_move_value(),
            self.jwks.as_move_value(),
        ]))
    }
}

/// 与 `ProviderJWKs` 类似，但 JWK 已按 key ID 建索引，便于验证时按 `kid` 查找。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ProviderJWKsIndexed {
    pub issuer: Issuer,
    pub version: u64,
    pub jwks: HashMap<KID, JWK>,
}

impl ProviderJWKsIndexed {
    pub fn new(issuer: Issuer) -> Self {
        Self {
            issuer,
            version: 0,
            jwks: HashMap::default(),
        }
    }
}

/// Move 类型 `0x1::jwks::JWKs` 的 Rust 表示。
///
/// 包含多个 provider 的 JWK 集合。调用方应同时匹配 issuer 和 kid，避免跨 provider
/// 误用同名 key id。
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AllProvidersJWKs {
    pub entries: Vec<ProviderJWKs>,
}

impl AllProvidersJWKs {
    pub fn get_provider_jwks(&self, iss: &str) -> Option<&ProviderJWKs> {
        self.entries
            .iter()
            .find(|&provider_jwk_set| provider_jwk_set.issuer.eq(&issuer_from_str(iss)))
    }

    pub fn get_jwk(&self, iss: &str, kid: &str) -> anyhow::Result<&JWKMoveStruct> {
        let provider_jwk_set = self
            .get_provider_jwks(iss)
            .context("JWK not found for issuer")?;
        let jwk = provider_jwk_set.get_jwk(kid)?;
        Ok(jwk)
    }

    pub fn indexed(&self) -> anyhow::Result<HashMap<Issuer, ProviderJWKsIndexed>> {
        let mut ret = HashMap::new();
        for entry in self.entries.iter() {
            let entry_indexed = entry
                .indexed()
                .context("AllProvidersJWKs::indexed failed at entry indexing")?;
            ret.insert(entry.issuer.clone(), entry_indexed);
        }
        Ok(ret)
    }
}

impl From<AllProvidersJWKs> for HashMap<Issuer, ProviderJWKs> {
    fn from(value: AllProvidersJWKs) -> Self {
        let AllProvidersJWKs { entries } = value;
        entries
            .into_iter()
            .map(|entry| (entry.issuer.clone(), entry))
            .collect()
    }
}

/// Move 类型 `0x1::jwks::ObservedJWKs` 的 Rust 表示。
///
/// 保存 validator 通过 JWK consensus 观察并认证后的 provider JWK 集合。
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ObservedJWKs {
    pub jwks: AllProvidersJWKs,
}

impl ObservedJWKs {
    pub fn into_providers_jwks(self) -> AllProvidersJWKs {
        let Self { jwks } = self;
        jwks
    }
}

impl OnChainConfig for ObservedJWKs {
    const MODULE_IDENTIFIER: &'static str = "jwks";
    const TYPE_IDENTIFIER: &'static str = "ObservedJWKs";
}

/// Move 类型 `0x1::jwks::PatchedJWKs` 的 Rust 映射。
///
/// 用于链上 patch 后的 JWK 集合视图，调用方仍需按 issuer/kid 选择具体 key。
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct PatchedJWKs {
    pub jwks: AllProvidersJWKs,
}

impl OnChainConfig for PatchedJWKs {
    const MODULE_IDENTIFIER: &'static str = "jwks";
    const TYPE_IDENTIFIER: &'static str = "PatchedJWKs";
}

/// Move 类型 `0x1::jwks::FederatedJWKs` 的 Rust 映射。
///
/// federated keyless 账户可从特定地址发布的 JWK 集合中取信任根。
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct FederatedJWKs {
    pub jwks: AllProvidersJWKs,
}

impl MoveStructType for FederatedJWKs {
    const MODULE_NAME: &'static IdentStr = ident_str!("jwks");
    const STRUCT_NAME: &'static IdentStr = ident_str!("FederatedJWKs");
}

/// 一个 quorum-certified JWK 更新。
///
/// `update` 使用 `ProviderJWKs` 表示某个 issuer 的新 key set，`multi_sig` 是
/// validator 对该更新的 quorum certificate。消费方必须用当前 epoch verifier
/// 验证签名后才能把它作为信任根更新。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub struct QuorumCertifiedUpdate {
    pub update: ProviderJWKs,
    pub multi_sig: AggregateSignature,
}

impl QuorumCertifiedUpdate {
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy() -> Self {
        Self {
            update: ProviderJWKs::new(dummy_issuer()),
            multi_sig: AggregateSignature::empty(),
        }
    }
}

/// 使用现有 `ProviderJWKs` 类型表示 DELETE 操作时的特殊载荷。
///
/// 删除不会携带真实 RSA modulus，而是把 unsupported JWK payload 设为该值。
pub const DELETE_COMMAND_INDICATOR: &str = "THIS_IS_A_DELETE_COMMAND";

/// 单个 key 级别的 JWK 更新。
///
/// `base_version` 必须与 issuer 当前版本匹配；`to_upsert = None` 表示删除该 `kid`。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub struct KeyLevelUpdate {
    pub issuer: Issuer,
    pub base_version: u64,
    pub kid: KID,
    pub to_upsert: Option<JWK>, // None 表示删除。
}

impl KeyLevelUpdate {
    pub fn unknown() -> Self {
        Self {
            issuer: issuer_from_str("unknown issuer"),
            base_version: 999999999,
            kid: "unknown kid".as_bytes().to_vec(),
            to_upsert: None,
        }
    }

    pub fn try_as_issuer_level_repr(&self) -> anyhow::Result<ProviderJWKs> {
        let jwk_repr = self.to_upsert.clone().unwrap_or_else(|| {
            JWK::Unsupported(UnsupportedJWK {
                id: self.kid.clone(),
                payload: DELETE_COMMAND_INDICATOR.as_bytes().to_vec(),
            })
        });
        let version = self
            .base_version
            .checked_add(1)
            .context("KeyLevelUpdate::as_issuer_level_repr failed on version")?;
        Ok(ProviderJWKs {
            issuer: self.issuer.clone(),
            version,
            jwks: vec![JWKMoveStruct::from(jwk_repr)],
        })
    }

    pub fn try_from_issuer_level_repr(repr: &ProviderJWKs) -> anyhow::Result<Self> {
        ensure!(
            repr.jwks.len() == 1,
            "wrapped repr of a key-level update should have exactly 1 jwk"
        );
        let jwk =
            JWK::try_from(&repr.jwks[0]).context("try_from_issuer_level_repr failed on JWK")?;
        let base_version = repr
            .version
            .checked_sub(1)
            .context("try_from_issuer_level_repr on version")?;
        Ok(Self {
            issuer: repr.issuer.clone(),
            base_version,
            kid: jwk.id(),
            to_upsert: match jwk {
                JWK::Unsupported(unsupported)
                    if unsupported.payload.as_slice() == DELETE_COMMAND_INDICATOR.as_bytes() =>
                {
                    None
                },
                _ => Some(jwk),
            },
        })
    }
}

#[test]
fn key_level_upsert_repr_conversions() {
    let jwk = JWK::RSA(RSA_JWK::new_256_aqab("kid123", "magic n"));
    let key_level = KeyLevelUpdate {
        issuer: issuer_from_str("issuer-alice"),
        base_version: 789,
        kid: "kid123".as_bytes().to_vec(),
        to_upsert: Some(jwk.clone()),
    };
    let expected_issuer_level = ProviderJWKs {
        issuer: issuer_from_str("issuer-alice"),
        version: 790,
        jwks: vec![JWKMoveStruct::from(jwk)],
    };
    let issuer_level = key_level.try_as_issuer_level_repr().unwrap();
    assert_eq!(expected_issuer_level, issuer_level);
    let key_level_another = KeyLevelUpdate::try_from_issuer_level_repr(&issuer_level).unwrap();
    assert_eq!(key_level, key_level_another);
}

#[test]
fn key_level_delete_repr_conversions() {
    let key_level = KeyLevelUpdate {
        issuer: issuer_from_str("issuer-alice"),
        base_version: 789,
        kid: "kid123".as_bytes().to_vec(),
        to_upsert: None,
    };
    let expected_issuer_level = ProviderJWKs {
        issuer: issuer_from_str("issuer-alice"),
        version: 790,
        jwks: vec![JWKMoveStruct::from(JWK::Unsupported(UnsupportedJWK {
            id: "kid123".as_bytes().to_vec(),
            payload: DELETE_COMMAND_INDICATOR.as_bytes().to_vec(),
        }))],
    };
    let issuer_level = key_level.try_as_issuer_level_repr().unwrap();
    assert_eq!(expected_issuer_level, issuer_level);
    let key_level_another = KeyLevelUpdate::try_from_issuer_level_repr(&issuer_level).unwrap();
    assert_eq!(key_level, key_level_another);
}

#[test]
fn repr_conversion_failures() {
    let key_level = KeyLevelUpdate {
        issuer: issuer_from_str("issuer-alice"),
        base_version: u64::MAX,
        kid: "kid123".as_bytes().to_vec(),
        to_upsert: None,
    };
    assert!(key_level.try_as_issuer_level_repr().is_err());

    let issuer_level = ProviderJWKs {
        issuer: issuer_from_str("issuer-alice"),
        version: 0,
        jwks: vec![JWKMoveStruct::from(JWK::RSA(RSA_JWK::new_256_aqab(
            "kid123",
            DELETE_COMMAND_INDICATOR,
        )))],
    };
    assert!(KeyLevelUpdate::try_from_issuer_level_repr(&issuer_level).is_err());

    let issuer_level = ProviderJWKs {
        issuer: issuer_from_str("issuer-alice"),
        version: 1,
        jwks: vec![
            JWKMoveStruct::from(JWK::RSA(RSA_JWK::new_256_aqab(
                "kid123",
                DELETE_COMMAND_INDICATOR,
            ))),
            JWKMoveStruct::from(JWK::RSA(RSA_JWK::new_256_aqab(
                "kid124",
                DELETE_COMMAND_INDICATOR,
            ))),
        ],
    };
    assert!(KeyLevelUpdate::try_from_issuer_level_repr(&issuer_level).is_err());

    let issuer_level = ProviderJWKs {
        issuer: issuer_from_str("issuer-alice"),
        version: 1,
        jwks: vec![JWKMoveStruct {
            variant: move_any::Any {
                type_name: "0x2::unknown_module::UnknownType".to_string(),
                data: vec![],
            },
        }],
    };
    assert!(KeyLevelUpdate::try_from_issuer_level_repr(&issuer_level).is_err());
}

/// Move 事件 `0x1::jwks::ObservedJWKsUpdated` 的 Rust 表示。
///
/// 事件中的 `epoch` 用于把观测到的 JWK 集合和对应 validator set 绑定。
#[derive(Serialize, Deserialize)]
pub struct ObservedJWKsUpdated {
    pub epoch: u64,
    pub jwks: AllProvidersJWKs,
}

impl MoveStructType for ObservedJWKsUpdated {
    const MODULE_NAME: &'static IdentStr = ident_str!("jwks");
    const STRUCT_NAME: &'static IdentStr = ident_str!("ObservedJWKsUpdated");
}

pub static OBSERVED_JWK_UPDATED_MOVE_TYPE_TAG: Lazy<TypeTag> =
    Lazy::new(|| TypeTag::Struct(Box::new(ObservedJWKsUpdated::struct_tag())));
