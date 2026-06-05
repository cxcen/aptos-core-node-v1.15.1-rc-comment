// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供 PureEdDSA signature scheme 的 API，该 scheme 基于
//! [RFC8032](https://tools.ietf.org/html/rfc8032) 定义的 Ed25519 twisted Edwards curve。
//!
//! Signature verification 也会检查并拒绝 non-canonical signatures，避免同一消息和 key
//! 下存在可由第三方构造的等价签名表示。
//!
//! # Examples
//!
//! ```
//! use aptos_crypto_derive::{CryptoHasher, BCSCryptoHash};
//! use aptos_crypto::{
//!     ed25519::*,
//!     traits::{Signature, SigningKey, Uniform},
//!     test_utils::KeyPair
//! };
//! use rand::{rngs::StdRng, SeedableRng};
//! use rand_core::OsRng;
//! use serde::{Serialize, Deserialize};
//!
//! #[derive(Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
//! pub struct TestCryptoDocTest(String);
//! let message = TestCryptoDocTest("Test message".to_string());
//!
//! let mut rng = OsRng;
//! let kp = KeyPair::<Ed25519PrivateKey, Ed25519PublicKey>::generate(&mut rng);
//!
//! let signature = kp.private_key.sign(&message).unwrap();
//! assert!(signature.verify(&message, &kp.public_key).is_ok());
//! ```

/// Ed25519PrivateKey 的长度。
pub const ED25519_PRIVATE_KEY_LENGTH: usize = ed25519_dalek::SECRET_KEY_LENGTH;
/// Ed25519PublicKey 的长度。
pub const ED25519_PUBLIC_KEY_LENGTH: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;
/// Ed25519Signature 的长度。
pub const ED25519_SIGNATURE_LENGTH: usize = ed25519_dalek::SIGNATURE_LENGTH;

/// [RFC8032](https://tools.ietf.org/html/rfc8032) 定义的 ed25519 阶。
const L: [u8; 32] = [
    0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

pub mod ed25519_keys;
pub mod ed25519_sigs;

#[cfg(any(test, feature = "fuzzing"))]
pub use ed25519_keys::keypair_strategy;
pub use ed25519_keys::{
    Ed25519PrivateKey, Ed25519PrivateKey as PrivateKey, Ed25519PublicKey,
    Ed25519PublicKey as PublicKey,
};
pub use ed25519_sigs::{Ed25519Signature, Ed25519Signature as Signature};
