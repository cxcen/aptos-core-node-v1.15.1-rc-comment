// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! OIDC JWT 签名及 claim 校验。
//!
//! `OpenIdSig` 持有 provider 签发的 JWT payload/signature，以及用于重建
//! OAuth nonce 和 IDC 的公开材料。这里的校验只确认 JWT claim 与 keyless public
//! key、ephemeral key 和链上配置一致；RSA 签名本身需要用当前 JWK 集合另行验证。

use crate::{
    jwks::rsa::RSA_JWK,
    keyless::{
        base64url_encode_bytes, base64url_encode_str, seconds_from_epoch, Configuration,
        IdCommitment, KeylessPublicKey, Pepper,
    },
    transaction::authenticator::EphemeralPublicKey,
};
use anyhow::{ensure, Context};
use aptos_crypto::{poseidon_bn254, CryptoMaterialError};
use ark_bn254::Fr;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_with::skip_serializing_none;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct OpenIdSig {
    /// JWT 中 JWS signature 的解码后字节。
    #[serde(with = "serde_bytes")]
    pub jwt_sig: Vec<u8>,
    /// JWT payload 的解码后 JSON 明文。
    pub jwt_payload_json: String,
    /// claim 中映射到用户标识的字段名，例如 `sub` 或 `email`。
    pub uid_key: String,
    /// nonce 字段中用于向 OIDC provider 隐藏 EPK 的随机盲化值。
    #[serde(with = "serde_bytes")]
    pub epk_blinder: Vec<u8>,
    /// 用于计算 identity commitment 的隐私保护值，通常由
    /// `(iss, client_id, uid_key, uid_val)` 唯一派生。
    pub pepper: Pepper,
    /// 使用 override `aud` 时，签名材料需要携带 IDC 中承诺的原始 `aud`，
    /// 因为 JWT 本身会包含 override 值。
    pub idc_aud_val: Option<String>,
}

impl OpenIdSig {
    /// 用于计算 EPK 与过期时间 nonce commitment 的 blinding factor 字节数。
    ///
    /// 只有在 OAuth nonce 重建逻辑同步升级时才能调整。
    pub const EPK_BLINDER_NUM_BYTES: usize = poseidon_bn254::keyless::BYTES_PACKED_PER_SCALAR;

    /// 校验 `OpenIdSig` 中的 JWT claim 绑定关系：
    /// 1. ephemeral public key 的生命周期不能超过配置允许的最大 horizon；
    /// 2. `PublicKey` 中的 `iss` 必须匹配 `jwt_payload` 中的 `iss`；
    /// 3. `PublicKey` 中的 identity commitment 必须能由 `jwt_payload` 和 pepper 重建；
    /// 4. 由 ephemeral public key、blinder 和 `exp_timestamp_secs` 重建的 nonce
    ///    必须匹配 `jwt_payload` 中的 nonce。
    ///
    /// TODO(keyless): 该函数现在由 VM 调用，且 `is_override_aud_allowed` 返回
    /// `VMStatus`，后续可统一改为 `Result<(), VMStatus>`。
    pub fn verify_jwt_claims(
        &self,
        exp_timestamp_secs: u64,
        epk: &EphemeralPublicKey,
        pk: &KeylessPublicKey,
        config: &Configuration,
    ) -> anyhow::Result<()> {
        let claims: Claims = serde_json::from_str(&self.jwt_payload_json)?;

        let max_expiration_date = seconds_from_epoch(
            claims
                .oidc_claims
                .iat
                .checked_add(config.max_exp_horizon_secs)
                .ok_or_else(|| {
                    anyhow::anyhow!("Overflow when adding iat and max_exp_horizon_secs")
                })?,
        )?;
        let expiration_date = seconds_from_epoch(exp_timestamp_secs)?;

        ensure!(
            expiration_date < max_expiration_date,
            "The ephemeral public key's expiration date is too far into the future"
        );

        ensure!(
            claims.oidc_claims.iss.eq(&pk.iss_val),
            "'iss' claim was supposed to match \"{}\"",
            pk.iss_val
        );

        // 设置 aud override 时，OpenID signature 旁会携带 IDC 中承诺的 `aud`。
        let idc_aud_val = match self.idc_aud_val.as_ref() {
            None => &claims.oidc_claims.aud,
            Some(idc_aud_val) => {
                // 如果存在 override，JWT 中的 override `aud` 必须在链上配置 allow-list 中。
                ensure!(
                    config
                        .is_allowed_override_aud(&claims.oidc_claims.aud)
                        .is_ok(),
                    "{} is not an allow-listed override aud",
                    &claims.oidc_claims.aud
                );
                idc_aud_val
            },
        };
        let uid_val = claims.get_uid_val(&self.uid_key)?;
        ensure!(
            IdCommitment::new_from_preimage(&self.pepper, idc_aud_val, &self.uid_key, &uid_val)?
                .eq(&pk.idc),
            "Address IDC verification failed"
        );

        let actual_nonce = OpenIdSig::reconstruct_oauth_nonce(
            &self.epk_blinder[..],
            exp_timestamp_secs,
            epk,
            config,
        )?;
        ensure!(
            actual_nonce.eq(&claims.oidc_claims.nonce),
            "'nonce' claim did not match: JWT contained {} but recomputed {}",
            claims.oidc_claims.nonce,
            actual_nonce
        );

        Ok(())
    }

    /// `jwt_header_json` 是解码后的 JWT header，不是 base64url 编码文本。
    pub fn verify_jwt_signature(
        &self,
        rsa_jwk: &RSA_JWK,
        jwt_header_json: &str,
    ) -> anyhow::Result<()> {
        let jwt_b64 = format!(
            "{}.{}.{}",
            base64url_encode_str(jwt_header_json),
            base64url_encode_str(&self.jwt_payload_json),
            base64url_encode_bytes(&self.jwt_sig)
        );
        rsa_jwk.verify_signature_without_exp_check(&jwt_b64)?;
        Ok(())
    }

    pub fn reconstruct_oauth_nonce(
        epk_blinder: &[u8],
        exp_timestamp_secs: u64,
        epk: &EphemeralPublicKey,
        config: &Configuration,
    ) -> anyhow::Result<String> {
        let mut frs = poseidon_bn254::keyless::pad_and_pack_bytes_to_scalars_with_len(
            epk.to_bytes().as_slice(),
            config.max_commited_epk_bytes as usize,
        )?;

        frs.push(Fr::from(exp_timestamp_secs));
        frs.push(poseidon_bn254::keyless::pack_bytes_to_one_scalar(
            epk_blinder,
        )?);

        let nonce_fr = poseidon_bn254::hash_scalars(frs)?;
        Ok(nonce_fr.to_string())
    }
}

impl TryFrom<&[u8]> for OpenIdSig {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, CryptoMaterialError> {
        bcs::from_bytes::<OpenIdSig>(bytes).map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub nonce: String,
    pub iat: u64,
    pub exp: u64,
    pub email: Option<String>,
    pub email_verified: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    #[serde(flatten)]
    pub oidc_claims: OidcClaims,
    #[serde(default)]
    #[serde(flatten)]
    pub additional_claims: BTreeMap<String, Value>,
}

impl Claims {
    pub fn get_uid_val(&self, uid_key: &String) -> anyhow::Result<String> {
        match uid_key.as_str() {
            "email" => {
                let email_verified = self
                    .oidc_claims
                    .email_verified
                    .clone()
                    .context("'email_verified' claim is missing")?;
                // `email_verified` claim 可能是 boolean，也可能是字符串形式的 boolean。
                let email_verified_as_bool = email_verified.as_bool().unwrap_or(false);
                let email_verified_as_str = email_verified.as_str().unwrap_or("false");
                ensure!(
                    email_verified_as_bool || email_verified_as_str.eq("true"),
                    "'email_verified' claim was not \"true\""
                );
                self.oidc_claims
                    .email
                    .clone()
                    .context("email claim missing on jwt")
            },
            "sub" => Ok(self.oidc_claims.sub.clone()),
            _ => {
                let uid_val = self
                    .additional_claims
                    .get(uid_key)
                    .context(format!("{} claim missing on jwt", uid_key))?
                    .as_str()
                    .context(format!("{} value is not a string", uid_key))?;
                Ok(uid_val.to_string())
            },
        }
    }
}
