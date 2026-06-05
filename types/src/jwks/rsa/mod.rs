// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! RSA JWK 支持。
//!
//! keyless 当前只接受 circuit 支持的 RSA/RS256 JWK。`verify_signature_without_exp_check`
//! 只验证 JWT 签名并刻意关闭 `exp` 检查；过期时间由 keyless 交易的
//! `exp_date_secs` 与 block timestamp 绑定校验，不能把该函数单独当成完整 JWT 验证。

use crate::{keyless::Claims, move_any::AsMoveAny, move_utils::as_move_value::AsMoveValue};
use anyhow::{anyhow, bail, ensure, Result};
use aptos_crypto::poseidon_bn254;
use base64::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, TokenData, Validation};
use move_core_types::value::{MoveStruct, MoveValue};
use once_cell::sync::Lazy;
use poem_openapi_derive::Object;
use ring::signature::RsaKeyPair;
use rsa::{pkcs1::EncodeRsaPrivateKey, pkcs8::DecodePrivateKey};
use serde::{Deserialize, Serialize};
/// Move 类型 `0x1::jwks::RSA_JWK` 的 Rust 表示。
///
/// 字段采用标准 JWK 字符串形式：`kid` 用于 key selection，`kty`/`alg` 约束
/// 支持算法，`e` 和 `n` 是 RSA public exponent 与 modulus。
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, Hash, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct RSA_JWK {
    pub kid: String,
    pub kty: String,
    pub alg: String,
    pub e: String,
    pub n: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct RsaJwkSet {
    keys: Vec<RSA_JWK>,
}

pub fn get_jwk_from_str(s: &str) -> RSA_JWK {
    let RsaJwkSet { keys } = serde_json::from_str(s).expect("Unable to parse JSON");
    keys[0].clone()
}

pub static SECURE_TEST_RSA_JWK: Lazy<RSA_JWK> =
    Lazy::new(|| get_jwk_from_str(include_str!("secure_test_jwk.json")));

pub static INSECURE_TEST_RSA_JWK: Lazy<RSA_JWK> =
    Lazy::new(|| get_jwk_from_str(include_str!("insecure_test_jwk.json")));

pub static INSECURE_TEST_RSA_KEY_PAIR: Lazy<RsaKeyPair> = Lazy::new(|| {
    // TODO(keyless): 这里绕过 `pem` crate 解析 PKCS#8 PEM 文件的限制。
    let der = rsa::RsaPrivateKey::from_pkcs8_pem(include_str!("insecure_test_jwk_private_key.txt"))
        .unwrap()
        .to_pkcs1_der()
        .unwrap();
    RsaKeyPair::from_der(der.as_bytes()).unwrap()
});

impl RSA_JWK {
    /// keyless circuit 支持的 RSA modulus 字节数。
    pub const RSA_MODULUS_BYTES: usize = 256;

    /// 使用常见参数 `kty="RSA"`、`alg="RS256"`、`e="AQAB"`，并由调用方提供
    /// `kid` 与 `n` 构造 `RSA_JWK`。
    pub fn new_256_aqab(kid: &str, n: &str) -> Self {
        Self {
            kid: kid.to_string(),
            kty: "RSA".to_string(),
            alg: "RS256".to_string(),
            e: "AQAB".to_string(),
            n: n.to_string(),
        }
    }

    pub fn new_from_strs(kid: &str, kty: &str, alg: &str, e: &str, n: &str) -> Self {
        Self {
            kid: kid.to_string(),
            kty: kty.to_string(),
            alg: alg.to_string(),
            e: e.to_string(),
            n: n.to_string(),
        }
    }

    // 该 JWK 的测试私钥位于 gcloud secrets 中 aptos-keyless-prod 的
    // INTERNAL_TEST_OIDC_PROVIDER_PRIVATE_KEY。
    pub fn secure_test_jwk() -> RSA_JWK {
        RSA_JWK {
            kid:"test-rsa".to_owned(),
            kty:"RSA".to_owned(),
            alg:"RS256".to_owned(),
            e:"AQAB".to_owned(),
            n:"y5Efs1ZzisLLKCARSvTztgWj5JFP3778dZWt-od78fmOZFxem3a_aYbOXSJToRp862do0PxJ4PDMpmqwV5f7KplFI6NswQV-WPufQH8IaHXZtuPdCjPOcHybcDiLkO12d0dG6iZQUzypjAJf63APcadio-4JDNWlGC5_Ow_XQ9lIY71kTMiT9lkCCd0ZxqEifGtnJe5xSoZoaMRKrvlOw-R6iVjLUtPAk5hyUX95LDKxwAR-oshnj7gmATejga2EvH9ozdn3M8Go11PSDa04OQxPcA25OoDTfxLvT28LRpSXrbmUWZ-O_lGtDl3ZAtjIguYGEobTk4N11eRssC95Cw".to_owned()
        }
    }

    pub fn verify_signature_without_exp_check(&self, jwt_token: &str) -> Result<TokenData<Claims>> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = false;
        let key = &DecodingKey::from_rsa_components(&self.n, &self.e)?;
        let claims = jsonwebtoken::decode::<Claims>(jwt_token, key, &validation)?;
        Ok(claims)
    }

    pub fn id(&self) -> Vec<u8> {
        self.kid.as_bytes().to_vec()
    }

    // TODO(keyless): 下沉到 aptos-crypto，便于其他服务复用。
    pub fn to_poseidon_scalar(&self) -> Result<ark_bn254::Fr> {
        let mut modulus = base64::decode_config(&self.n, URL_SAFE_NO_PAD)?;
        // circuit 只支持 256 字节 RSA modulus。
        if modulus.len() != Self::RSA_MODULUS_BYTES {
            bail!(
                "Wrong modulus size, must be {} bytes",
                Self::RSA_MODULUS_BYTES
            );
        }

        // 与 circuit 的 RSA 验证格式保持一致：modulus 需要按特定字节序进入 hash。
        modulus.reverse();

        let mut scalars = modulus
            .chunks(24) // 每个 scalar 打包 3 个 64-bit limb，即 24 字节。
            .map(|chunk| {
                poseidon_bn254::keyless::pack_bytes_to_one_scalar(chunk)
                    .expect("chunk converts to scalar")
            })
            .collect::<Vec<ark_bn254::Fr>>();
        scalars.push(ark_bn254::Fr::from(Self::RSA_MODULUS_BYTES as i32));
        poseidon_bn254::hash_scalars(scalars)
    }
}

impl AsMoveAny for RSA_JWK {
    const MOVE_TYPE_NAME: &'static str = "0x1::jwks::RSA_JWK";
}

impl TryFrom<&serde_json::Value> for RSA_JWK {
    type Error = anyhow::Error;

    fn try_from(json_value: &serde_json::Value) -> Result<Self, Self::Error> {
        let kty = json_value
            .get("kty")
            .ok_or_else(|| anyhow!("Field `kty` not found"))?
            .as_str()
            .ok_or_else(|| anyhow!("Field `kty` is not a string"))?
            .to_string();

        ensure!(
            kty.as_str() == "RSA",
            "json to rsa jwk conversion failed with incorrect kty"
        );

        let ret = Self {
            kty,
            kid: json_value
                .get("kid")
                .ok_or_else(|| anyhow!("Field `kid` not found"))?
                .as_str()
                .ok_or_else(|| anyhow!("Field `kid` is not a string"))?
                .to_string(),
            alg: json_value
                .get("alg")
                .ok_or_else(|| anyhow!("Field `alg` not found"))?
                .as_str()
                .ok_or_else(|| anyhow!("Field `alg` is not a string"))?
                .to_string(),
            e: json_value
                .get("e")
                .ok_or_else(|| anyhow!("Field `e` not found"))?
                .as_str()
                .ok_or_else(|| anyhow!("Field `e` is not a string"))?
                .to_string(),
            n: json_value
                .get("n")
                .ok_or_else(|| anyhow!("Field `n` not found"))?
                .as_str()
                .ok_or_else(|| anyhow!("Field `n` is not a string"))?
                .to_string(),
        };

        Ok(ret)
    }
}

impl AsMoveValue for RSA_JWK {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![
            self.kid.as_move_value(),
            self.kty.as_move_value(),
            self.alg.as_move_value(),
            self.e.as_move_value(),
            self.n.as_move_value(),
        ]))
    }
}

#[cfg(test)]
mod tests;
