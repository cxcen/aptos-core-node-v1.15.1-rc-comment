// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transaction::authenticator::AnyPublicKey;
use anyhow::{anyhow, Result};
use aptos_crypto::{
    hash::CryptoHash, secp256r1_ecdsa, signing_message, CryptoMaterialError, HashValue, Signature,
};
use passkey_types::{crypto::sha256, webauthn::CollectedClientData, Bytes};
use serde::{Deserialize, Serialize};

pub const MAX_WEBAUTHN_SIGNATURE_BYTES: usize = 1024;

/// 返回以下两部分的二进制拼接：
/// 1. [`authenticator_data_bytes`](PartialAuthenticatorAssertionResponse)
/// 2. [`client_data_json`](PartialAuthenticatorAssertionResponse) 的 SHA-256 哈希
///
/// 参见 <https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion>。
fn generate_verification_data(authenticator_data_bytes: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    // hash 是对 clientData 执行 SHA-256 后的结果。
    let client_data_json_hash = sha256(client_data_json);
    // authData 和 hash 的二进制拼接。
    // 注意：这兼容 FIDO U2F authenticator 生成的签名。见 §6.1.2 FIDO U2F
    // Signature Format Compatibility。
    // 参见 <https://www.w3.org/TR/webauthn-3/#sctn-fido-u2f-sig-format-compat>。
    [authenticator_data_bytes, &client_data_json_hash]
        .concat()
        .to_vec()
}

/// 校验 [`signing_message(message)`](signing_message) 的 SHA3-256 是否等于
/// `PartialAuthenticatorAssertionResponse` 的 `client_data_json` 中实际携带的 `challenge`。
fn verify_expected_challenge_from_message_matches_actual<T: Serialize + CryptoHash>(
    message: &T,
    actual_challenge: &[u8],
) -> std::result::Result<(), CryptoMaterialError> {
    // 生成 signing_message，即带哈希前缀的消息 BCS 编码字节。
    let signing_message_bytes = signing_message(message)?;
    // 期望 challenge 是 RawTransaction 签名消息字节的 SHA3-256 摘要。
    let expected_challenge = HashValue::sha3_256_of(signing_message_bytes.as_slice());

    expected_challenge
        .to_vec()
        .as_slice()
        .eq(actual_challenge)
        .then_some(())
        .ok_or(CryptoMaterialError::ValidationError)
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
/// WebAuthn assertion 支持的签名类型。
pub enum AssertionSignature {
    Secp256r1Ecdsa {
        signature: secp256r1_ecdsa::Signature,
    },
}

/// fuzzing 使用的自定义 arbitrary 实现。
/// `secp256r1_ecdsa::Signature` 来自外部依赖 p256::ecdsa::Signature。
#[cfg(feature = "fuzzing")]
impl<'a> arbitrary::Arbitrary<'a> for AssertionSignature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        // 为签名生成固定长度字节数组。
        let bytes: [u8; aptos_crypto::secp256r1_ecdsa::Signature::LENGTH] = u.arbitrary()?;

        // 创建签名但不在这里校验。
        let signature = aptos_crypto::secp256r1_ecdsa::Signature::from_bytes_unchecked(&bytes)
            .map_err(|_| arbitrary::Error::IncorrectFormat)?;

        Ok(AssertionSignature::Secp256r1Ecdsa { signature })
    }
}

/// `PartialAuthenticatorAssertionResponse` 包含
/// [`AuthenticatorAssertionResponse`](passkey_types::webauthn::AuthenticatorAssertionResponse)
/// 返回字段的一个子集。
///
/// 该类型只携带 Aptos 交易验证所需的签名、authenticator data 和原始 clientDataJSON。
/// 它不会校验 RP ID、origin 或用户在场/用户验证标志；这些 WebAuthn 策略边界由调用方或
/// 账户认证逻辑决定。
///
/// 参见 <https://www.w3.org/TR/webauthn-3/#authenticatorassertionresponse>。
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct PartialAuthenticatorAssertionResponse {
    /// authenticator 返回的原始签名。
    /// 注意：很多 WebAuthn assertion 返回的签名并不是原始签名。例如 Secp256r1 ECDSA 签名会编码为
    /// [ASN.1 DER Ecdsa-Sig_value](https://www.w3.org/TR/webauthn-3/#sctn-signature-attestation-types)。
    /// 如果签名带编码，客户端需要先转换成原始签名，再放入交易。
    signature: AssertionSignature,
    /// authenticator 返回的 authenticator data。
    /// 参见 [`AuthenticatorData`](passkey_types::ctap2::AuthenticatorData)。
    #[serde(with = "serde_bytes")]
    authenticator_data: Vec<u8>,
    /// 客户端传给 authenticator 用于生成凭证的 [`CollectedClientData`](CollectedClientData)
    /// JSON 字节序列化。必须保留完全相同的 JSON 序列化字节，因为签名中的 client data
    /// 哈希就是基于这些字节计算的。
    #[serde(with = "serde_bytes")]
    client_data_json: Vec<u8>,
}

impl PartialAuthenticatorAssertionResponse {
    pub fn new(
        assertion_signature: AssertionSignature,
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
    ) -> Self {
        PartialAuthenticatorAssertionResponse {
            signature: assertion_signature,
            authenticator_data,
            client_data_json,
        }
    }

    /// 使用 BCS 序列化。
    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self).expect("Only unhandleable errors happen here.")
    }

    pub fn signature(&self) -> &AssertionSignature {
        &self.signature
    }

    pub fn signature_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self.signature).expect("Only unhandleable errors happen here.")
    }

    /// 在 Aptos 对 WebAuthn 的适配中，传给 `authenticatorGetAssertion` 的 `challenge`
    /// 是 `RawTransaction` 签名消息的 SHA3-256 摘要。
    ///
    /// 该函数只执行以下校验：
    /// 1. 校验 `actual_challenge` 与从 message 得到的期望 challenge 相等。
    /// 2. 构造 `verification_data`，即 authenticator_data 与 SHA-256(client_data_json)
    ///    的二进制拼接。
    /// 3. 对 `verification_data` 执行签名验证。
    ///
    /// 更多信息见 WebAuthn §6.3.3 `authenticatorGetAssertion`。
    pub fn verify<T: Serialize + CryptoHash>(
        &self,
        message: &T,
        public_key: &AnyPublicKey,
    ) -> Result<()> {
        let collected_client_data: CollectedClientData =
            serde_json::from_slice(self.client_data_json.as_slice())?;
        let challenge_bytes = Bytes::try_from(collected_client_data.challenge.as_str())
            .map_err(|e| anyhow!("Failed to decode challenge bytes {:?}", e))?;

        // 检查期望 challenge 与实际 challenge 是否匹配；不匹配则返回错误。
        verify_expected_challenge_from_message_matches_actual(message, challenge_bytes.as_slice())?;

        // 生成 authenticator_data 与 hash(client_data_json) 的二进制拼接。
        let verification_data = generate_verification_data(
            self.authenticator_data.as_slice(),
            self.client_data_json.as_slice(),
        );

        // 注意：这里必须调用 verify_arbitrary_msg，而不是 verify。我们不希望 verify 通过
        // signing_message 再次对消息执行 BCS 序列化和哈希前缀处理。
        match (&public_key, &self.signature) {
            (
                AnyPublicKey::Secp256r1Ecdsa { public_key },
                AssertionSignature::Secp256r1Ecdsa { signature },
            ) => signature.verify_arbitrary_msg(&verification_data, public_key),
            _ => Err(anyhow!(
                "WebAuthn verification failure, invalid key, signature pairing"
            )),
        }
    }

    /// 在 Aptos 对 WebAuthn 的适配中，传给 `authenticatorGetAssertion` 的 `challenge`
    /// 可以直接对应调用方给定的任意消息字节。
    ///
    /// 该函数只执行以下校验：
    /// 1. 校验 `actual_challenge` 与 `message` 字节相等。
    /// 2. 构造 `verification_data`，即 authenticator_data 与 SHA-256(client_data_json)
    ///    的二进制拼接。
    /// 3. 对 `verification_data` 执行签名验证。
    ///
    /// 更多信息见 WebAuthn §6.3.3 `authenticatorGetAssertion`。
    pub fn verify_arbitrary_msg(&self, message: &[u8], public_key: &AnyPublicKey) -> Result<()> {
        let collected_client_data: CollectedClientData =
            serde_json::from_slice(self.client_data_json.as_slice())?;
        let challenge_bytes = Bytes::try_from(collected_client_data.challenge.as_str())
            .map_err(|e| anyhow!("Failed to decode challenge bytes {:?}", e))?;

        // 检查期望 challenge 与实际 challenge 是否匹配；不匹配则返回错误。
        challenge_bytes
            .as_slice()
            .eq(message)
            .then_some(())
            .ok_or(CryptoMaterialError::ValidationError)?;

        // 生成 authenticator_data 与 hash(client_data_json) 的二进制拼接。
        let verification_data = generate_verification_data(
            self.authenticator_data.as_slice(),
            self.client_data_json.as_slice(),
        );

        // 注意：这里必须调用 verify_arbitrary_msg，而不是 verify。我们不希望 verify 通过
        // signing_message 再次对消息执行 BCS 序列化和哈希前缀处理。
        match (&public_key, &self.signature) {
            (
                AnyPublicKey::Secp256r1Ecdsa { public_key },
                AssertionSignature::Secp256r1Ecdsa { signature },
            ) => signature.verify_arbitrary_msg(&verification_data, public_key),
            _ => Err(anyhow!(
                "WebAuthn verification failure, invalid key, signature pairing"
            )),
        }
    }
}

impl TryFrom<&[u8]> for PartialAuthenticatorAssertionResponse {
    type Error = CryptoMaterialError;

    /// 使用 BCS 序列化。
    fn try_from(
        bytes: &[u8],
    ) -> core::result::Result<PartialAuthenticatorAssertionResponse, CryptoMaterialError> {
        bcs::from_bytes::<PartialAuthenticatorAssertionResponse>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        test_helpers::transaction_test_helpers::get_test_raw_transaction,
        transaction::{
            authenticator::{AnyPublicKey, AuthenticationKey},
            webauthn::{AssertionSignature, PartialAuthenticatorAssertionResponse},
            RawTransaction,
        },
    };
    use anyhow::anyhow;
    use aptos_crypto::{
        secp256r1_ecdsa,
        secp256r1_ecdsa::{PrivateKey, PublicKey, Signature},
        signing_message, HashValue, PrivateKey as PrivateKeyTrait, Uniform,
        ValidCryptoMaterialStringExt,
    };
    use coset::CoseKey;
    use move_core_types::account_address::AccountAddress;
    use p256::pkcs8::DecodePublicKey;
    use passkey_authenticator::{
        public_key_der_from_cose_key, Authenticator, UserValidationMethod,
    };
    use passkey_client::Client;
    use passkey_types::{
        ctap2,
        ctap2::Aaguid,
        rand::random_vec,
        webauthn::{
            AttestationConveyancePreference, AuthenticatedPublicKeyCredential, CollectedClientData,
            CreatedPublicKeyCredential, CredentialCreationOptions, CredentialRequestOptions,
            PublicKeyCredentialCreationOptions, PublicKeyCredentialParameters,
            PublicKeyCredentialRequestOptions, PublicKeyCredentialRpEntity,
            PublicKeyCredentialType, PublicKeyCredentialUserEntity, UserVerificationRequirement,
        },
        Bytes, Passkey,
    };
    use rand::{rngs::StdRng, SeedableRng};
    use url::Url;

    type Challenge = Vec<u8>;
    type RawTxnSigningMessage = Vec<u8>;

    struct MyUserValidationMethod {}
    #[async_trait::async_trait]
    impl UserValidationMethod for MyUserValidationMethod {
        async fn check_user_verification(&self) -> bool {
            true
        }

        async fn check_user_presence(&self) -> bool {
            true
        }

        fn is_presence_enabled(&self) -> bool {
            true
        }

        fn is_verification_enabled(&self) -> Option<bool> {
            Some(true)
        }
    }

    /// 包含 Passkey 凭证的公钥。
    /// 该值包含在 passkey 注册响应中，并使用 `passkeys-ts` 从真实
    /// [AuthenticatorAttestationResponse](passkey_types::webauthn::AuthenticatorAttestationResponse)
    /// 派生。
    ///
    /// 参见 <https://github.com/aptos-labs/passkeys-ts>。
    static ATTESTATION_OBJECT: &str = "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViYSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NdAAAAAAAAAAAAAAAAAAAAAAAAAAAAFG_FKuGMNWGiFATwhbpPPcm-wkFLpQECAyYgASFYIMXShkyn1SgV8l9FKzTdChTDgnn9HB2TuXHLf1GA_VuGIlggRj8IW2yK6AcefsrfbM_6WIqK5CTVpkhtT8WFRvUAfcg";

    /// 包含启用 Secure Payment Confirmation（SPC）的 Passkey 凭证公钥。
    /// 该值包含在 passkey 注册响应中，并使用 `passkeys-ts` 从真实
    /// [AuthenticatorAttestationResponse](passkey_types::webauthn::AuthenticatorAttestationResponse)
    /// 派生。
    ///
    /// 参见 <https://github.com/aptos-labs/passkeys-ts>。
    static SPC_ATTESTATION_OBJECT: &str = "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVikSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFAAAAAK3OAAI1vMYKZIsLJfHwVQMAIIwkb4vzhrcbFEOzI6_J233DJiKugvfuflXjcIXQunjupQECAyYgASFYIB1yTmeAb93Xv2GaYO_SV3cDKqJeRX5jYqqgijy_9d0bIlggur6NDT5HhEu0VPlzpevZt2lOGh0qiNXfFytsqCLPZ8E";

    /// `BCS` 编码的 coin transfer 原始交易。
    static RAW_TXN_BCS_BYTES: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 13, 97, 112, 116, 111, 115, 95, 97, 99, 99, 111,
        117, 110, 116, 14, 116, 114, 97, 110, 115, 102, 101, 114, 95, 99, 111, 105, 110, 115, 1, 7,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 10, 97, 112, 116, 111, 115, 95, 99, 111, 105, 110, 9, 65, 112, 116, 111, 115, 67,
        111, 105, 110, 0, 2, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 8, 232, 3, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 100,
        0, 0, 0, 0, 0, 0, 0, 128, 116, 23, 188, 190, 0, 0, 0, 89,
    ];

    /// `Passkey Authenticator Data`。
    /// 该值使用 `passkeys-ts` 从真实
    /// [AuthenticatorAssertionResponse](passkey_types::webauthn::AuthenticatorAssertionResponse)
    /// 生成。
    ///
    /// 参见 <https://github.com/aptos-labs/passkeys-ts>。
    static AUTHENTICATOR_DATA: &[u8] = &[
        73, 150, 13, 229, 136, 14, 140, 104, 116, 52, 23, 15, 100, 118, 96, 91, 143, 228, 174, 185,
        162, 134, 50, 199, 153, 92, 243, 186, 131, 29, 151, 99, 29, 0, 0, 0, 0,
    ];

    /// `Client Data JSON`，使用 `SHA3-256(signed_message(raw_transaction))` 作为 `challenge`。
    /// 该值使用 `passkeys-ts` 从真实
    /// [AuthenticatorAssertionResponse](passkey_types::webauthn::AuthenticatorAssertionResponse)
    /// 生成。
    ///
    /// 参见 <https://github.com/aptos-labs/passkeys-ts>。
    static CLIENT_DATA_JSON: &[u8] = &[
        123, 34, 116, 121, 112, 101, 34, 58, 34, 119, 101, 98, 97, 117, 116, 104, 110, 46, 103,
        101, 116, 34, 44, 34, 99, 104, 97, 108, 108, 101, 110, 103, 101, 34, 58, 34, 101, 85, 102,
        49, 97, 88, 119, 100, 116, 72, 75, 110, 73, 89, 85, 88, 107, 84, 103, 72, 120, 109, 87,
        116, 89, 81, 95, 85, 48, 99, 51, 79, 56, 76, 100, 109, 120, 51, 80, 84, 65, 95, 103, 34,
        44, 34, 111, 114, 105, 103, 105, 110, 34, 58, 34, 104, 116, 116, 112, 58, 47, 47, 108, 111,
        99, 97, 108, 104, 111, 115, 116, 58, 53, 49, 55, 51, 34, 44, 34, 99, 114, 111, 115, 115,
        79, 114, 105, 103, 105, 110, 34, 58, 102, 97, 108, 115, 101, 125,
    ];

    /// 对 AUTHENTICATOR_DATA 与 SHA-256(CLIENT_DATA_JSON) 的二进制拼接计算得到的
    /// compact Secp256r1 ECDSA 签名。
    ///
    /// 该值使用 `passkeys-ts` 从真实
    /// [AuthenticatorAssertionResponse](passkey_types::webauthn::AuthenticatorAssertionResponse)
    /// 生成。
    ///
    /// 参见 <https://github.com/aptos-labs/passkeys-ts>。
    static SIGNATURE: &[u8] = &[
        113, 168, 216, 132, 231, 240, 12, 39, 184, 16, 246, 230, 166, 142, 70, 117, 131, 2, 3, 155,
        44, 87, 236, 192, 192, 28, 110, 2, 33, 143, 17, 200, 62, 221, 102, 227, 147, 24, 126, 96,
        10, 168, 199, 184, 85, 11, 3, 212, 24, 148, 12, 118, 60, 116, 123, 117, 228, 159, 139, 235,
        130, 6, 114, 60,
    ];

    /// 函数 `ccd_to_string` 被
    /// [`collected_client_data_to_json_bytes`](collected_client_data_to_json_bytes) 使用，
    /// 定义如下：
    /// 1. 令 encoded 为空字节串。
    /// 2. 向 encoded 追加 0x22 (")。0x22 是双引号 (") 的十六进制值。
    /// 3. 对给定对象调用 ToString，将其转换为字符串。
    /// 4. 对结果字符串中的每个 code point：
    ///
    ///     -> is in the set {U+0020, U+0021, U+0023–U+005B, U+005D–U+10FFFF}
    ///             向 encoded 追加该 code point 的 UTF-8 编码。
    ///
    ///     -> is U+0022
    ///             向 encoded 追加 0x5c22 (\")。
    ///
    ///     -> is U+005C
    ///             向 encoded 追加 0x5c5c (\\)。
    ///
    ///     -> otherwise
    ///             向 encoded 追加 0x5c75 (\u)，后接四个小写十六进制数字；这些数字按 16
    ///             进制解释后表示该 code point。
    ///
    /// 5. 向 encoded 追加 0x22 (")。
    /// 6. 该函数的结果就是 encoded 的值。
    fn ccd_to_string(input: &str) -> Vec<u8> {
        let mut encoded = Vec::new();

        // 追加 0x22 (")。
        encoded.push(0x22);

        for code_point in input.chars() {
            match code_point {
                '\u{0020}' | '\u{0021}' | '\u{0023}'..='\u{005B}' | '\u{005D}'..='\u{10FFFF}' => {
                    // 追加该 code point 的 UTF-8 编码。
                    let utf8_bytes = code_point.to_string().into_bytes();
                    encoded.extend_from_slice(&utf8_bytes);
                },
                '\u{0022}' => {
                    // 追加 0x5c22 (\")。
                    encoded.push(0x5C);
                    encoded.push(0x22);
                },
                '\u{005C}' => {
                    // 追加 0x5c5c (\\)。
                    encoded.push(0x5C);
                    encoded.push(0x5C);
                },
                _ => {
                    // 追加 0x5c75 (\u)，后接四个小写十六进制数字。
                    encoded.push(0x5C);
                    encoded.push(0x75);
                    let hex_digits = format!("{:04x}", code_point as u32);
                    for hex_byte in hex_digits.bytes() {
                        encoded.push(hex_byte);
                    }
                },
            }
        }

        // 追加 0x22 (")。
        encoded.push(0x22);

        encoded
    }

    /// 这是 device authenticator 执行的 [`CollectedClientData`](CollectedClientData)
    /// 自定义序列化，对应 WebAuthn 规范 §5.8.1.1 Serialization。
    ///
    /// 该辅助函数用于确保 [`CollectedClientData`](CollectedClientData) 的序列化与
    /// device authenticator 在 client assertion 中输出的 clientDataJSON 完全一致。
    ///
    /// [`CollectedClientData`](CollectedClientData) 的序列化是 JSON-to-bytes 算法的子集。
    /// 它会生成有效的 `CollectedClientData` JSON 编码，同时保留额外结构，使 verifier 可以在不集成
    /// 完整 JSON parser 的情况下利用这些结构。虽然推荐 verifier 执行标准 JSON 解析，但在完整
    /// JSON parser 过大的场景，也可以使用下面这个受限算法。该验证算法只需要 base64url 编码、
    /// 字节串追加（可以通过写入固定模板实现）以及三个条件检查（假设输入已知不需要转义）。
    ///
    /// 该序列化算法从空的中间结果开始，连续追加字节串，直到得到完整结果。
    ///
    /// 1. 令 result 为空字节串。
    /// 2. 向 result 追加 0x7b2274797065223a ({"type":)。
    /// 3. 向 result 追加 CCDToString(type)。
    /// 4. 向 result 追加 0x2c226368616c6c656e6765223a (,"challenge":)。
    /// 5. 向 result 追加 CCDToString(challenge)。
    /// 6. 向 result 追加 0x2c226f726967696e223a (,"origin":)。
    /// 7. 向 result 追加 CCDToString(origin)。
    /// 8. 向 result 追加 0x2c2263726f73734f726967696e223a (,"crossOrigin":)。
    /// 9. 如果 crossOrigin 不存在或为 false：
    ///     1. 向 result 追加 0x66616c7365 (false)。
    /// 10. 否则：
    ///     1. 向 result 追加 0x74727565 (true)。
    /// 11. 创建 CollectedClientData 的临时副本，并移除 type、challenge、origin 和
    ///     crossOrigin（如果存在）字段。
    /// 12. 如果临时副本中没有剩余字段：
    ///     1. 向 result 追加 0x7d (})。
    /// 13. 否则：
    ///     1. 对临时副本调用 serialize JSON to bytes，生成字节串 remainder。
    ///        （具体方式见下文）
    ///     2. 向 result 追加 0x2c (,)。
    ///     3. 移除 remainder 的首字节。
    ///     4. 将 remainder 追加到 result。
    /// 14. 序列化结果就是 result 的值。
    ///
    /// 来自步骤 13.1：
    /// 给定 JavaScript value，把它序列化为 JSON bytes：
    ///     1. 令 string 为将该 JavaScript value 序列化为 JSON string 的结果。
    ///     2. 返回对 string 执行 UTF-8 encode 的结果。
    fn collected_client_data_to_json_bytes(ccd: &CollectedClientData) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        // 追加 {"type":
        result.extend(b"{\"type\":");
        // 追加 type 值。
        result.extend(ccd_to_string(ccd.ty.to_string().as_str()));
        // 追加 ,"challenge":
        result.extend(b",\"challenge\":");
        // 追加 challenge 值。
        result.extend(ccd_to_string(ccd.challenge.to_string().as_str()));
        // 追加 ,"origin":
        result.extend(b",\"origin\":");
        // 追加 origin 值。
        result.extend(ccd_to_string(ccd.origin.as_str()));
        // 追加 ,"crossOrigin":
        result.extend(b",\"crossOrigin\":");

        if let Some(cross_origin) = ccd.cross_origin {
            if cross_origin {
                // 追加 true。
                result.extend(b"true");
            } else {
                // 追加 false。
                result.extend(b"false");
            }
        } else {
            // crossOrigin 不存在时追加 false。
            result.extend(b"false");
        }

        // 创建 CollectedClientData 的临时副本。
        let temp_copy = ccd.clone();

        // 检查临时副本中是否还存在 type、challenge、origin 和 crossOrigin 之外的字段。
        if temp_copy.unknown_keys.is_empty() {
            // 如果没有剩余字段，追加 }。
            result.push(b'}');
        } else {
            // 否则，对临时副本执行 JSON 到字节的序列化，生成字节串 remainder。
            let remainder = serde_json::to_vec(&temp_copy.unknown_keys)
                .expect("Unable to serialize CollectedClientData to vector");

            // 追加 ,。
            result.push(b',');

            // 移除 remainder 的首字节。
            let mut remainder = remainder.into_iter();
            remainder.next();

            // 将 remainder 追加到 result。
            result.extend(remainder);
        }

        result
    }

    /// 该辅助函数生成随机字节来模拟原始交易和 challenge。返回：
    /// 1. 伪造的固定字节原始交易 `t`
    /// 2. challenge -> SHA3_256(t)
    ///
    /// 背景：WebAuthn assertion 期间，device authenticator 会对 `authenticatorData` 与
    /// SHA256(`clientDataJSON`) 的二进制拼接签名。
    ///
    /// `ClientDataJSON` 包含 `challenge` 字段，用于保存 `RawTransaction` 的 SHA3_256。
    fn generate_random_challenge_data(
        sender_addr: AccountAddress,
    ) -> (RawTransaction, RawTxnSigningMessage, Challenge) {
        let raw_txn = get_test_raw_transaction(sender_addr, 0, None, None, None, None);

        // 生成签名消息（返回哈希前缀 || 交易 BCS 序列化 的拼接）。
        let raw_txn_signing_message =
            signing_message(&raw_txn).expect("Unexpected BCS serialization error");
        // 然后生成签名消息的 SHA3-256 摘要作为 challenge。
        let challenge = HashValue::sha3_256_of(raw_txn_signing_message.as_slice()).to_vec();

        (raw_txn, raw_txn_signing_message, challenge)
    }

    /// 为原始交易随机生成发送方。
    fn generate_sender() -> (PublicKey, AccountAddress) {
        let sender = PrivateKey::generate_for_testing();
        let sender_pub = sender.public_key();

        let single_sender_auth =
            AuthenticationKey::any_key(AnyPublicKey::secp256r1_ecdsa(sender_pub.clone()));
        let single_sender_addr = single_sender_auth.account_address();

        (sender_pub, single_sender_addr)
    }

    /// 将 DER 编码公钥转换为 [`Secp256r1PublicKey`](PublicKey)。
    fn secp256r1_der_to_webauthn_pub_key(der_pub_key_bytes: Bytes) -> anyhow::Result<PublicKey> {
        let verifying_key =
            p256::ecdsa::VerifyingKey::from_public_key_der(der_pub_key_bytes.as_slice())
                .map_err(|e| anyhow!("{:?}", e))?;

        // 转换为未压缩的 encoded point。
        let encoded_string = hex::encode(verifying_key.to_encoded_point(false).as_bytes());
        PublicKey::from_encoded_string(encoded_string.as_str()).map_err(|e| anyhow!("{:?}", e))
    }

    /// 将 DER 编码签名转换为 [`AssertionSignature`](AssertionSignature)。
    fn secp256r1_der_to_signature(der_sig_bytes: Bytes) -> anyhow::Result<Signature> {
        let signature = p256::ecdsa::Signature::from_der(der_sig_bytes.as_slice())
            .map_err(|e| anyhow!("{:?}", e))?;
        let sig_bytes = signature.to_bytes();
        Signature::make_canonical_from_bytes_unchecked(sig_bytes.as_slice())
            .map_err(|e| anyhow!("{:?}", e))
    }

    /// 创建 WebAuthn 注册（创建新 passkey）所需样板数据的辅助函数。
    async fn registration_helper(
        challenge: Challenge,
    ) -> anyhow::Result<(
        CreatedPublicKeyCredential,
        PublicKey,
        AuthenticatedPublicKeyCredential,
    )> {
        // 解析用户提供的 challenge。
        let challenge_bytes = Bytes::from(challenge);

        // 用户实体。
        let user_entity = PublicKeyCredentialUserEntity {
            id: random_vec(32).into(),
            display_name: "Aptos Passkey".into(),
            name: "aptos@aptos.dev".into(),
        };
        let origin = Url::parse("http://localhost:4000")?;
        // 首先创建供 Client 使用的 Authenticator。
        let my_aaguid = Aaguid::new_empty();
        let user_validation_method = MyUserValidationMethod {};
        // 为 Authenticator 创建 CredentialStore。
        // `Option<Passkey>` 是 CredentialStore 最简单的实现。
        let store: Option<Passkey> = None;
        let my_authenticator = Authenticator::new(my_aaguid, store, user_validation_method);

        // 创建 Client，并允许基于 localhost 的 origin。
        // 创建凭证时需要把 Client 声明为 mut。
        let mut my_client = Client::new(my_authenticator).allows_insecure_localhost(true);

        let parameters_from_rp = PublicKeyCredentialParameters {
            ty: PublicKeyCredentialType::PublicKey,
            alg: coset::iana::Algorithm::ES256,
        };

        // 以下作为该函数参数提供的值，通常会根据应用上下文从 Relying Party 获取。
        let request = CredentialCreationOptions {
            public_key: PublicKeyCredentialCreationOptions {
                rp: PublicKeyCredentialRpEntity {
                    id: None, // ID 留空表示使用有效域名。
                    name: origin.domain().unwrap().into(),
                },
                user: user_entity,
                challenge: challenge_bytes.clone(),
                pub_key_cred_params: vec![parameters_from_rp],
                timeout: None,
                exclude_credentials: None,
                authenticator_selection: None,
                attestation: AttestationConveyancePreference::None,
                attestation_formats: None,
                extensions: None,
                hints: None,
            },
        };

        // 现在创建凭证。
        let my_webauthn_credential = my_client
            .register(&origin, request, None)
            .await
            .map_err(|e| anyhow!("{:?}", e))?;

        // 然后尝试认证。
        let credential_request = CredentialRequestOptions {
            public_key: PublicKeyCredentialRequestOptions {
                challenge: challenge_bytes,
                timeout: None,
                rp_id: Some(String::from(origin.domain().unwrap())),
                allow_credentials: None,
                user_verification: UserVerificationRequirement::default(),
                attestation: Default::default(),
                attestation_formats: None,
                extensions: None,
                hints: None,
            },
        };

        let authenticated_cred = my_client
            .authenticate(&origin, credential_request, None)
            .await
            .map_err(|e| anyhow!("{:?}", e))?;

        let secp256r1_public_key = secp256r1_der_to_webauthn_pub_key(
            my_webauthn_credential.response.public_key.clone().unwrap(),
        )?;

        Ok((
            my_webauthn_credential,
            secp256r1_public_key,
            authenticated_cred,
        ))
    }

    /// 使用 `passkey-rs` 的模拟 passkey 注册和 assertion 辅助函数，测试
    /// `PartialAuthenticatorAssertionResponse` 验证。
    #[tokio::test]
    async fn verify_partial_authenticator_assertion_response() {
        let (.., sender_address) = generate_sender();
        let (raw_txn, _raw_txn_signing_message, challenge) =
            generate_random_challenge_data(sender_address);

        // 断言 challenge 是 32 字节，即 SHA3-256(hash prefix + BCS encoded raw txn)。
        assert_eq!(challenge.len(), 32);

        let (.., p256_pub_key, auth_pub_key_cred) =
            registration_helper(challenge.clone()).await.unwrap();
        let any_public_key = AnyPublicKey::Secp256r1Ecdsa {
            public_key: p256_pub_key,
        };

        let webauthn_p256_signature =
            secp256r1_der_to_signature(auth_pub_key_cred.response.signature).unwrap();
        let canonical_webauthn_p256_signature = Signature::make_canonical(&webauthn_p256_signature);

        let webauthn_signature = AssertionSignature::Secp256r1Ecdsa {
            signature: canonical_webauthn_p256_signature,
        };
        let authenticator_data = auth_pub_key_cred
            .response
            .authenticator_data
            .as_slice()
            .to_vec();
        let client_data_json = auth_pub_key_cred
            .response
            .client_data_json
            .as_slice()
            .to_vec();

        // 部分 Authenticator Assertion Response。
        let paar = PartialAuthenticatorAssertionResponse::new(
            webauthn_signature,
            authenticator_data,
            client_data_json,
        );

        let verification = paar.verify(&raw_txn, &any_public_key);
        assert!(verification.is_ok());
    }

    fn parse_cose_key_from_att_obj(att_obj: &str) -> anyhow::Result<CoseKey> {
        let att_obj_bytes = Bytes::try_from(att_obj).map_err(|e| anyhow!("{:?}", e))?;

        // 解码 CBOR 编码的 attestation object，得到 attestation object。
        let att_obj: ctap2::make_credential::Response =
            ciborium::de::from_reader(att_obj_bytes.as_slice())
                .expect("could not deserialize response");

        let attested_credential_data = att_obj
            .auth_data
            .attested_credential_data
            .expect("does not contain attested credential data");

        Ok(attested_credential_data.key)
    }

    fn generate_secp256r1_public_key_from_cose_key(
        cose_key: &CoseKey,
    ) -> anyhow::Result<PublicKey> {
        let public_key_der =
            public_key_der_from_cose_key(cose_key).map_err(|e| anyhow!("{:?}", e))?;
        secp256r1_der_to_webauthn_pub_key(public_key_der)
    }

    /// 该测试使用由 `passkeys-ts` 测试客户端生成的 passkey 所产生的真实 WebAuthn
    /// [AuthenticatorAssertionResponse](passkey_types::webauthn::AuthenticatorAssertionResponse)。
    ///
    /// 参见 <https://github.com/aptos-labs/passkeys-ts>。
    #[tokio::test]
    async fn verify_real_partial_authenticator_assertion_response() {
        // 解析 passkey 凭证注册响应以获取公钥。
        let cose_key = parse_cose_key_from_att_obj(ATTESTATION_OBJECT).unwrap();
        let secp256r1_public_key = generate_secp256r1_public_key_from_cose_key(&cose_key).unwrap();
        let any_public_key = AnyPublicKey::Secp256r1Ecdsa {
            public_key: secp256r1_public_key,
        };

        let raw_txn: RawTransaction = bcs::from_bytes(RAW_TXN_BCS_BYTES).unwrap();
        let secp256r1_signature = Signature::try_from(SIGNATURE).unwrap();
        let paar = PartialAuthenticatorAssertionResponse::new(
            AssertionSignature::Secp256r1Ecdsa {
                signature: secp256r1_signature,
            },
            AUTHENTICATOR_DATA.to_vec(),
            CLIENT_DATA_JSON.to_vec(),
        );

        let verification_result = paar.verify(&raw_txn, &any_public_key);
        assert!(verification_result.is_ok());
    }

    /// 使用 SPC payload 测试即使 clientDataJSON 或 `CollectedClientData` 被扩展也能验证。
    ///
    /// 参见 <https://w3c.github.io/secure-payment-confirmation/>。
    #[tokio::test]
    async fn verify_real_partial_authenticator_assertion_response_from_spc() {
        // 解析 passkey 凭证注册响应以获取公钥。
        let cose_key = parse_cose_key_from_att_obj(SPC_ATTESTATION_OBJECT).unwrap();
        let secp256r1_public_key = generate_secp256r1_public_key_from_cose_key(&cose_key).unwrap();
        let any_public_key = AnyPublicKey::Secp256r1Ecdsa {
            public_key: secp256r1_public_key,
        };

        let raw_txn: RawTransaction = bcs::from_bytes(RAW_TXN_BCS_BYTES).unwrap();

        let authenticator_data: Vec<u8> = vec![
            73, 150, 13, 229, 136, 14, 140, 104, 116, 52, 23, 15, 100, 118, 96, 91, 143, 228, 174,
            185, 162, 134, 50, 199, 153, 92, 243, 186, 131, 29, 151, 99, 5, 0, 0, 0, 0,
        ];

        let client_data_json: Vec<u8> = vec![
            123, 34, 116, 121, 112, 101, 34, 58, 34, 112, 97, 121, 109, 101, 110, 116, 46, 103,
            101, 116, 34, 44, 34, 99, 104, 97, 108, 108, 101, 110, 103, 101, 34, 58, 34, 101, 85,
            102, 49, 97, 88, 119, 100, 116, 72, 75, 110, 73, 89, 85, 88, 107, 84, 103, 72, 120,
            109, 87, 116, 89, 81, 95, 85, 48, 99, 51, 79, 56, 76, 100, 109, 120, 51, 80, 84, 65,
            95, 103, 34, 44, 34, 111, 114, 105, 103, 105, 110, 34, 58, 34, 104, 116, 116, 112, 58,
            47, 47, 108, 111, 99, 97, 108, 104, 111, 115, 116, 58, 53, 49, 55, 51, 34, 44, 34, 99,
            114, 111, 115, 115, 79, 114, 105, 103, 105, 110, 34, 58, 102, 97, 108, 115, 101, 44,
            34, 112, 97, 121, 109, 101, 110, 116, 34, 58, 123, 34, 114, 112, 73, 100, 34, 58, 34,
            108, 111, 99, 97, 108, 104, 111, 115, 116, 34, 44, 34, 116, 111, 112, 79, 114, 105,
            103, 105, 110, 34, 58, 34, 104, 116, 116, 112, 58, 47, 47, 108, 111, 99, 97, 108, 104,
            111, 115, 116, 58, 53, 49, 55, 51, 34, 44, 34, 112, 97, 121, 101, 101, 79, 114, 105,
            103, 105, 110, 34, 58, 34, 104, 116, 116, 112, 115, 58, 47, 47, 108, 111, 99, 97, 108,
            104, 111, 115, 116, 58, 52, 48, 48, 48, 34, 44, 34, 116, 111, 116, 97, 108, 34, 58,
            123, 34, 118, 97, 108, 117, 101, 34, 58, 34, 49, 46, 48, 49, 34, 44, 34, 99, 117, 114,
            114, 101, 110, 99, 121, 34, 58, 34, 65, 80, 84, 34, 125, 44, 34, 105, 110, 115, 116,
            114, 117, 109, 101, 110, 116, 34, 58, 123, 34, 105, 99, 111, 110, 34, 58, 34, 104, 116,
            116, 112, 115, 58, 47, 47, 97, 112, 116, 111, 115, 108, 97, 98, 115, 46, 99, 111, 109,
            47, 97, 115, 115, 101, 116, 115, 47, 102, 97, 118, 105, 99, 111, 110, 45, 50, 99, 57,
            101, 50, 51, 97, 98, 99, 51, 97, 51, 102, 52, 99, 52, 53, 48, 51, 56, 101, 56, 99, 55,
            56, 52, 98, 48, 97, 52, 101, 99, 98, 57, 48, 53, 49, 98, 97, 97, 46, 105, 99, 111, 34,
            44, 34, 100, 105, 115, 112, 108, 97, 121, 78, 97, 109, 101, 34, 58, 34, 80, 101, 116,
            114, 97, 32, 116, 101, 115, 116, 34, 125, 125, 44, 34, 111, 116, 104, 101, 114, 95,
            107, 101, 121, 115, 95, 99, 97, 110, 95, 98, 101, 95, 97, 100, 100, 101, 100, 95, 104,
            101, 114, 101, 34, 58, 34, 100, 111, 32, 110, 111, 116, 32, 99, 111, 109, 112, 97, 114,
            101, 32, 99, 108, 105, 101, 110, 116, 68, 97, 116, 97, 74, 83, 79, 78, 32, 97, 103, 97,
            105, 110, 115, 116, 32, 97, 32, 116, 101, 109, 112, 108, 97, 116, 101, 46, 32, 83, 101,
            101, 32, 104, 116, 116, 112, 115, 58, 47, 47, 103, 111, 111, 46, 103, 108, 47, 121, 97,
            98, 80, 101, 120, 34, 125,
        ];

        let collected_client_data_string = r#"
            {
              "type": "payment.get",
              "challenge": "eUf1aXwdtHKnIYUXkTgHxmWtYQ_U0c3O8Ldmx3PTA_g",
              "origin": "http://localhost:5173",
              "crossOrigin": false,
              "payment": {
                "rpId": "localhost",
                "topOrigin": "http://localhost:5173",
                "payeeOrigin": "https://localhost:4000",
                "total": {
                  "value": "1.01",
                  "currency": "APT"
                },
                "instrument": {
                  "icon": "https://aptoslabs.com/assets/favicon-2c9e23abc3a3f4c45038e8c784b0a4ecb9051baa.ico",
                  "displayName": "Petra test"
                }
              },
              "other_keys_can_be_added_here": "do not compare clientDataJSON against a template. See https://goo.gl/yabPex"
            }"#;

        let collected_client_data: CollectedClientData =
            serde_json::from_str(collected_client_data_string).unwrap();

        // 确保字节序列化正确。
        assert_eq!(
            collected_client_data_to_json_bytes(&collected_client_data),
            client_data_json
        );

        let signature: Vec<u8> = vec![
            254, 40, 71, 181, 216, 187, 97, 118, 196, 106, 251, 170, 106, 47, 184, 77, 174, 187,
            18, 135, 14, 184, 149, 146, 37, 80, 10, 37, 137, 187, 68, 84, 43, 29, 246, 120, 32, 23,
            254, 69, 228, 43, 148, 122, 244, 216, 183, 80, 139, 56, 12, 62, 195, 49, 97, 184, 185,
            170, 184, 138, 123, 39, 106, 237,
        ];
        let secp256r1_signature = Signature::try_from(signature.as_slice()).unwrap();

        let paar = PartialAuthenticatorAssertionResponse::new(
            AssertionSignature::Secp256r1Ecdsa {
                signature: secp256r1_signature,
            },
            authenticator_data,
            client_data_json,
        );

        let verification_result = paar.verify(&raw_txn, &any_public_key);
        assert!(verification_result.is_ok());
    }

    /// 检查 `PartialAuthenticatorAssertionResponse` 验证在以下情况下会失败：
    /// 1. `client_data_json` 为空。
    /// 2. `authenticator_data` 为空。
    /// 3. 原始交易不正确（与 challenge 不匹配）。
    /// 4. 公钥不正确。
    #[test]
    fn verify_real_partial_authenticator_assertion_response_failure() {
        // 解析 passkey 凭证注册响应以获取公钥。
        let cose_key = parse_cose_key_from_att_obj(ATTESTATION_OBJECT).unwrap();
        let secp256r1_public_key = generate_secp256r1_public_key_from_cose_key(&cose_key).unwrap();
        let any_public_key = AnyPublicKey::Secp256r1Ecdsa {
            public_key: secp256r1_public_key,
        };

        let raw_txn: RawTransaction = bcs::from_bytes(RAW_TXN_BCS_BYTES).unwrap();

        let secp256r1_signature = Signature::try_from(SIGNATURE).unwrap();

        // 空 client_data_json。
        let bad_paar = PartialAuthenticatorAssertionResponse::new(
            AssertionSignature::Secp256r1Ecdsa {
                signature: secp256r1_signature.clone(),
            },
            AUTHENTICATOR_DATA.to_vec(),
            vec![],
        );
        let verification_result = bad_paar.verify(&raw_txn, &any_public_key);
        assert!(verification_result.is_err());

        // 空 authenticator_data。
        let bad_paar = PartialAuthenticatorAssertionResponse::new(
            AssertionSignature::Secp256r1Ecdsa {
                signature: secp256r1_signature.clone(),
            },
            vec![],
            CLIENT_DATA_JSON.to_vec(),
        );
        let verification_result = bad_paar.verify(&raw_txn, &any_public_key);
        assert!(verification_result.is_err());

        // 错误的原始交易。
        let (.., sender_address) = generate_sender();
        let bad_raw_txn = get_test_raw_transaction(sender_address, 0, None, None, None, None);
        let bad_paar = PartialAuthenticatorAssertionResponse::new(
            AssertionSignature::Secp256r1Ecdsa {
                signature: secp256r1_signature.clone(),
            },
            AUTHENTICATOR_DATA.to_vec(),
            CLIENT_DATA_JSON.to_vec(),
        );
        let verification_result = bad_paar.verify(&bad_raw_txn, &any_public_key);
        assert!(verification_result.is_err());

        // 错误的公钥。
        let paar = PartialAuthenticatorAssertionResponse::new(
            AssertionSignature::Secp256r1Ecdsa {
                signature: secp256r1_signature,
            },
            AUTHENTICATOR_DATA.to_vec(),
            CLIENT_DATA_JSON.to_vec(),
        );
        let mut rng: StdRng = SeedableRng::from_seed([0; 32]);
        let bad_private_key: secp256r1_ecdsa::PrivateKey =
            aptos_crypto::Uniform::generate(&mut rng);
        let bad_public_key = PrivateKey::public_key(&bad_private_key);
        let bad_any_public_key = AnyPublicKey::Secp256r1Ecdsa {
            public_key: bad_public_key,
        };
        let verification_result = paar.verify(&raw_txn, &bad_any_public_key);
        assert!(verification_result.is_err());

        // 正确路径。
        let verification_result = paar.verify(&raw_txn, &any_public_key);
        assert!(verification_result.is_ok());
    }
}
