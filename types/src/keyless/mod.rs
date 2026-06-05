// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! keyless 账户认证材料的公共类型。
//!
//! keyless 交易不暴露用户长期私钥；验证路径由 OIDC provider 的 JWT/JWK、
//! identity commitment、可选 Groth16 ZKP、ephemeral public key 及其交易签名
//! 共同组成。这里的类型只是序列化和字段绑定边界，真正接受交易还需要 VM 使用
//! 当前链上 keyless 配置、JWK 集合和 block timestamp 完成全套检查。

use crate::{
    keyless::circuit_constants::prepared_vk_for_testing,
    state_store::state_key::StateKey,
    transaction::{
        authenticator::{
            AnyPublicKey, AnySignature, EphemeralPublicKey, EphemeralSignature, MAX_NUM_OF_SIGS,
        },
        SignedTransaction,
    },
};
use anyhow::bail;
use aptos_crypto::{poseidon_bn254, CryptoMaterialError, ValidCryptoMaterial};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use ark_bn254::Bn254;
use ark_groth16::PreparedVerifyingKey;
use ark_serialize::CanonicalSerialize;
use base64::URL_SAFE_NO_PAD;
use bytes::Bytes;
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    identifier::IdentStr,
    language_storage::{StructTag, CORE_CODE_ADDRESS},
    move_resource::{MoveResource, MoveStructType},
};
use once_cell::sync::Lazy;
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};
use std::{
    collections::BTreeMap,
    str,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub mod bn254_circom;
pub mod circuit_constants;
pub mod circuit_testcases;
mod configuration;
mod groth16_sig;
mod groth16_vk;
mod openid_sig;
pub mod proof_simulation;
pub mod test_utils;
mod zkp_sig;

use crate::state_store::StateView;
pub use bn254_circom::{
    g1_projective_str_to_affine, g2_projective_str_to_affine, get_public_inputs_hash, G1Bytes,
    G2Bytes, G1_PROJECTIVE_COMPRESSED_NUM_BYTES, G2_PROJECTIVE_COMPRESSED_NUM_BYTES,
};
pub use configuration::Configuration;
pub use groth16_sig::{Groth16Proof, Groth16ProofAndStatement, ZeroKnowledgeSig};
pub use groth16_vk::Groth16VerificationKey;
pub use openid_sig::{Claims, OpenIdSig};
pub use zkp_sig::ZKP;

/// 部署在 `0x1` 的 keyless account Move 模块名。
pub const KEYLESS_ACCOUNT_MODULE_NAME: &str = "keyless_account";

/// keyless e2e/smoke 测试常用的验证密钥。
pub static VERIFICATION_KEY_FOR_TESTING: Lazy<PreparedVerifyingKey<Bn254>> =
    Lazy::new(prepared_vk_for_testing);

/// 存放 keyless 配置 resource group 的 Rust 表示。
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
pub struct KeylessGroupResource {
    pub group: BTreeMap<StructTag, Bytes>,
}

impl MoveStructType for KeylessGroupResource {
    const MODULE_NAME: &'static IdentStr = ident_str!(KEYLESS_ACCOUNT_MODULE_NAME);
    const STRUCT_NAME: &'static IdentStr = ident_str!("Group");
}

impl MoveResource for KeylessGroupResource {}

pub trait KeylessConfigStorage {
    fn fetch_keyless_config_bytes(&self, state_key: &StateKey) -> Option<Bytes>;
}

impl<T> KeylessConfigStorage for T
where
    T: StateView,
{
    fn fetch_keyless_config_bytes(&self, state_key: &StateKey) -> Option<Bytes> {
        self.get_state_value(state_key)
            .ok()?
            .map(|s| s.bytes().clone())
    }
}

pub trait KeylessOnchainConfig: MoveStructType + DeserializeOwned {
    fn fetch_keyless_config<T>(storage: &T) -> Option<(Self, Bytes)>
    where
        T: KeylessConfigStorage + ?Sized,
    {
        let state_key =
            StateKey::resource_group(&CORE_CODE_ADDRESS, &KeylessGroupResource::struct_tag());
        let bytes = storage.fetch_keyless_config_bytes(&state_key)?;
        let group = bcs::from_bytes::<KeylessGroupResource>(&bytes).ok()?;
        let bytes = group.group.get(&Self::struct_tag())?;
        let config = bcs::from_bytes::<Self>(bytes).ok()?;
        Some((config, bytes.clone()))
    }
}

#[macro_export]
macro_rules! invalid_signature {
    ($message:expr) => {
        VMStatus::error(StatusCode::INVALID_SIGNATURE, Some($message.to_owned()))
    };
}

/// arkworks 压缩序列化的便捷宏。
#[macro_export]
macro_rules! serialize {
    ($obj:expr) => {{
        let mut buf = vec![];
        $obj.serialize_compressed(&mut buf).unwrap();
        buf
    }};
}

/// 绑定 ephemeral public key 与 keyless 账户的临时证书。
///
/// 证书来自 OIDC provider 对 JWT 的签名，或该签名的零知识证明。JWT 中的
/// `aud`、`sub`/`email`、`iss`、`nonce` 等字段用于绑定应用、用户身份和
/// provider；其中 `nonce` 承诺了 `ephemeral_pubkey` 与 `exp_timestamp_secs`。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub enum EphemeralCertificate {
    ZeroKnowledgeSig(ZeroKnowledgeSig),
    OpenIdSig(OpenIdSig),
}

/// keyless 交易签名材料。
///
/// 注意：不能命名为 `Signature` 的原因见 `KeylessPublicKey` 注释。这里同时包含
/// OIDC/ZKP 证书和 ephemeral key 对交易的签名；任一部分单独存在都不足以认证交易。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
pub struct KeylessSignature {
    pub cert: EphemeralCertificate,

    /// 解码后的 JWT header 明文，即不是 base64url 编码文本。关键字段包括：
    /// 1. `kid`：指示应使用 OIDC provider 的哪一个 JWK 验证 OpenID 签名或其 ZKPoK；
    /// 2. `alg`：指示 JWT 使用的签名算法。
    pub jwt_header_json: String,

    /// `ephemeral_pubkey` 的过期时间，Unix epoch 秒。
    pub exp_date_secs: u64,

    /// 短期公钥，用于验证 `ephemeral_signature`。
    pub ephemeral_pubkey: EphemeralPublicKey,

    /// `ephemeral_pubkey` 下对交易和可选 ZKP 的签名。
    ///
    /// 将 ZKP 纳入签名可防止证明材料被替换导致的 malleability attack。
    pub ephemeral_signature: EphemeralSignature,
}

/// 被 ephemeral secret key 签名的消息：交易本体和可选 ZKP。
#[derive(Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub struct TransactionAndProof<T> {
    pub message: T,
    pub proof: Option<ZKP>,
}

impl TryFrom<&[u8]> for KeylessSignature {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, CryptoMaterialError> {
        bcs::from_bytes::<KeylessSignature>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

impl ValidCryptoMaterial for KeylessSignature {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self).expect("Only unhandleable errors happen here.")
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JWTHeader {
    pub kid: String,
    pub alg: String,
}

impl KeylessSignature {
    /// keyless signature 的合理字节上限，fullnode 接收交易时会执行该限制。
    pub const MAX_LEN: usize = 4000;

    pub fn parse_jwt_header(&self) -> anyhow::Result<JWTHeader> {
        let header: JWTHeader = serde_json::from_str(&self.jwt_header_json)?;
        Ok(header)
    }

    pub fn verify_expiry(&self, current_time_microseconds: u64) -> anyhow::Result<()> {
        let block_time = UNIX_EPOCH.checked_add(Duration::from_micros(current_time_microseconds))
            .ok_or_else(|| anyhow::anyhow!("Overflowed on UNIX_EPOCH + current_time_microseconds when checking exp_date_secs"))?;
        let expiry_time = seconds_from_epoch(self.exp_date_secs)?;

        if block_time > expiry_time {
            bail!("Keyless signature is expired");
        } else {
            Ok(())
        }
    }
}

/// 用于派生 keyless 地址时生成隐藏式 identity commitment（IDC）的 pepper。
///
/// pepper 长度固定为 `poseidon_bn254::keyless::BYTES_PACKED_PER_SCALAR`，以避免
/// 计算 public inputs hash 时额外 hash。该长度不能改变，因为链上地址基于它派生；
/// 例如使用更大的 pepper 会得到不同地址。
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct Pepper(pub(crate) [u8; poseidon_bn254::keyless::BYTES_PACKED_PER_SCALAR]);

impl Pepper {
    pub const NUM_BYTES: usize = poseidon_bn254::keyless::BYTES_PACKED_PER_SCALAR;

    pub fn new(bytes: [u8; Self::NUM_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn to_bytes(&self) -> &[u8; Self::NUM_BYTES] {
        &self.0
    }

    // 测试辅助函数。`#[cfg(test)]` 不能覆盖 smoke test 使用场景。
    pub fn from_number(num: u128) -> Self {
        let big_int = num_bigint::BigUint::from(num);
        let bytes: Vec<u8> = big_int.to_bytes_le();
        let mut extended_bytes = [0u8; Self::NUM_BYTES];
        extended_bytes[..bytes.len()].copy_from_slice(&bytes);
        Self(extended_bytes)
    }
}

impl<'de> Deserialize<'de> for Pepper {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let s = <String>::deserialize(deserializer)?;
            let bytes = hex::decode(s)
                .map_err(serde::de::Error::custom)?
                .try_into()
                .map_err(|e| serde::de::Error::custom(format!("{:?}", e)))?;

            Ok(Pepper::new(bytes))
        } else {
            // 为保留 Serde 数据模型并帮助分析工具，将值包装在同名容器中。
            #[derive(::serde::Deserialize)]
            #[serde(rename = "Pepper")]
            struct Value([u8; Pepper::NUM_BYTES]);

            let value = Value::deserialize(deserializer)?;
            Ok(Pepper::new(value.0))
        }
    }
}

impl Serialize for Pepper {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            hex::encode(self.0).serialize(serializer)
        } else {
            // 见 deserialize 中的说明。
            serializer.serialize_newtype_struct("Pepper", &self.0)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct IdCommitment(#[serde(with = "serde_bytes")] pub(crate) Vec<u8>);

impl IdCommitment {
    /// circuit 支持的 JWT `aud` 字段最大长度。keyless 地址派生依赖该值，不能改变。
    pub const MAX_AUD_VAL_BYTES: usize = circuit_constants::MAX_AUD_VAL_BYTES;
    /// circuit 支持的用户 ID 字段名最大长度，例如 `sub` 或 `email`。地址派生依赖该值。
    pub const MAX_UID_KEY_BYTES: usize = circuit_constants::MAX_UID_KEY_BYTES;
    /// circuit 支持的用户 ID 字段值最大长度，例如 `sub` 或 `email`。地址派生依赖该值。
    pub const MAX_UID_VAL_BYTES: usize = circuit_constants::MAX_UID_VAL_BYTES;
    /// 用于派生 keyless 地址的 IDC 字节长度。该值不能改变，因为链上地址基于它派生。
    pub const NUM_BYTES: usize = 32;

    pub fn new_from_preimage(
        pepper: &Pepper,
        aud: &str,
        uid_key: &str,
        uid_val: &str,
    ) -> anyhow::Result<Self> {
        let aud_val_hash =
            poseidon_bn254::keyless::pad_and_hash_string(aud, Self::MAX_AUD_VAL_BYTES)?;
        // println!("aud_val_hash: {}", aud_val_hash);
        let uid_key_hash =
            poseidon_bn254::keyless::pad_and_hash_string(uid_key, Self::MAX_UID_KEY_BYTES)?;
        // println!("uid_key_hash: {}", uid_key_hash);
        let uid_val_hash =
            poseidon_bn254::keyless::pad_and_hash_string(uid_val, Self::MAX_UID_VAL_BYTES)?;
        // println!("uid_val_hash: {}", uid_val_hash);
        let pepper_scalar = poseidon_bn254::keyless::pack_bytes_to_one_scalar(pepper.0.as_slice())?;
        // println!("Pepper Fr: {}", pepper_scalar);

        let fr = poseidon_bn254::hash_scalars(vec![
            pepper_scalar,
            aud_val_hash,
            uid_val_hash,
            uid_key_hash,
        ])?;

        let mut idc_bytes = vec![0u8; IdCommitment::NUM_BYTES];
        fr.serialize_uncompressed(&mut idc_bytes[..])?;
        Ok(IdCommitment(idc_bytes))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self).expect("Only unhandleable errors happen here.")
    }
}

impl TryFrom<&[u8]> for IdCommitment {
    type Error = CryptoMaterialError;

    fn try_from(_value: &[u8]) -> Result<Self, Self::Error> {
        bcs::from_bytes::<IdCommitment>(_value)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

/// keyless public key。
///
/// 注意：这里不能直接命名为 `keyless::PublicKey`，因为 `testsuite/generate-format`
/// 的工作方式会与其他 `PublicKey` 冲突。`#[key_name(...)]` 只适用于
/// `[De]SerializeKey` 宏，而这些宏会要求重新实现序列化。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct KeylessPublicKey {
    /// JWT 的 `iss` 字段值，表示 OIDC provider，例如 <https://accounts.google.com>。
    pub iss_val: String,

    /// 对以下内容的 SNARK-friendly commitment：
    /// 1. 应用 ID，即已签名 OIDC JWT 中代表 OAuth client ID 的 `aud` 字段；
    /// 2. OIDC provider 内部用户标识，例如已签名 OIDC JWT 中的 `sub`，或 `email`。
    ///
    /// 形式近似 `H(aud || uid_key || uid_val || pepper)`，其中 `pepper` 用于隐藏
    /// `aud` 和用户标识。
    pub idc: IdCommitment,
}

/// federated keyless public key。
///
/// 与普通 keyless 账户不同，federated keyless 账户接受特定合约地址发布的 JWK。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct FederatedKeylessPublicKey {
    pub jwk_addr: AccountAddress,
    pub pk: KeylessPublicKey,
}

impl FederatedKeylessPublicKey {
    /// federated keyless public key 的合理字节上限，fullnode 接收交易时会执行该限制。
    pub const MAX_LEN: usize = AccountAddress::LENGTH + KeylessPublicKey::MAX_LEN;

    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self).expect("Only unhandleable errors happen here.")
    }
}

impl TryFrom<&[u8]> for FederatedKeylessPublicKey {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        bcs::from_bytes::<FederatedKeylessPublicKey>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub enum AnyKeylessPublicKey {
    Normal(KeylessPublicKey),
    Federated(FederatedKeylessPublicKey),
}

impl AnyKeylessPublicKey {
    pub fn inner_keyless_pk(&self) -> &KeylessPublicKey {
        match self {
            AnyKeylessPublicKey::Normal(pk) => pk,
            AnyKeylessPublicKey::Federated(fed_pk) => &fed_pk.pk,
        }
    }
}

impl From<AnyKeylessPublicKey> for AnyPublicKey {
    fn from(apk: AnyKeylessPublicKey) -> Self {
        match apk {
            AnyKeylessPublicKey::Normal(pk) => AnyPublicKey::Keyless { public_key: pk },
            AnyKeylessPublicKey::Federated(fed_pk) => {
                AnyPublicKey::FederatedKeyless { public_key: fed_pk }
            },
        }
    }
}

impl KeylessPublicKey {
    /// keyless public key 的合理字节上限，fullnode 接收交易时会执行该限制。
    pub const MAX_LEN: usize = 200 + IdCommitment::NUM_BYTES;

    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self).expect("Only unhandleable errors happen here.")
    }
}

impl TryFrom<&[u8]> for KeylessPublicKey {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        bcs::from_bytes::<KeylessPublicKey>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

pub fn get_authenticators(
    transaction: &SignedTransaction,
) -> anyhow::Result<Vec<(AnyKeylessPublicKey, KeylessSignature)>> {
    // 检查交易中的所有 signer，提取 keyless 或 federated keyless authenticator。
    let single_key_authenticators = transaction
        .authenticator_ref()
        .to_single_key_authenticators()?;
    let mut authenticators = Vec::with_capacity(MAX_NUM_OF_SIGS);
    for authenticator in single_key_authenticators {
        match (authenticator.public_key(), authenticator.signature()) {
            (AnyPublicKey::Keyless { public_key }, AnySignature::Keyless { signature }) => {
                authenticators.push((
                    AnyKeylessPublicKey::Normal(public_key.clone()),
                    signature.clone(),
                ))
            },
            (
                AnyPublicKey::FederatedKeyless { public_key },
                AnySignature::Keyless { signature },
            ) => authenticators.push((
                AnyKeylessPublicKey::Federated(FederatedKeylessPublicKey {
                    jwk_addr: public_key.jwk_addr,
                    pk: public_key.pk.clone(),
                }),
                signature.clone(),
            )),
            _ => {
                // 非 keyless authenticator 与此流程无关。
            },
        }
    }
    Ok(authenticators)
}

pub fn base64url_encode_str(data: &str) -> String {
    base64::encode_config(data.as_bytes(), URL_SAFE_NO_PAD)
}

pub(crate) fn base64url_encode_bytes(data: &[u8]) -> String {
    base64::encode_config(data, URL_SAFE_NO_PAD)
}

#[allow(unused)]
fn base64url_decode_as_str(b64: &str) -> anyhow::Result<String> {
    let decoded_bytes = base64::decode_config(b64, URL_SAFE_NO_PAD)?;
    // Convert the decoded bytes to a UTF-8 string
    let str = String::from_utf8(decoded_bytes)?;
    Ok(str)
}

fn seconds_from_epoch(secs: u64) -> anyhow::Result<SystemTime> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .ok_or_else(|| anyhow::anyhow!("Overflowed on UNIX_EPOCH + secs in seconds_from_epoch"))
}

#[cfg(test)]
mod tests;
