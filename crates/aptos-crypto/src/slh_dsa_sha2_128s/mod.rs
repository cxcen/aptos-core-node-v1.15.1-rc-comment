// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! 本模块提供 SLH-DSA (SPHINCS+) signature scheme 的 API，使用
//! [FIPS-205](https://csrc.nist.gov/publications/detail/fips/205/final)
//! 描述的 SHA2-128s variant。
//!
//! SLH-DSA 是 stateless hash-based signature scheme，提供 post-quantum security。
//!
//! # Examples
//!
//! ```
//! use aptos_crypto_derive::{CryptoHasher, BCSCryptoHash};
//! use aptos_crypto::{
//!     slh_dsa_sha2_128s::*,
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
//! let kp = KeyPair::<PrivateKey, PublicKey>::generate(&mut rng);
//!
//! let signature = kp.private_key.sign(&message).unwrap();
//! assert!(signature.verify(&message, &kp.public_key).is_ok());
//! ```

// 常量直接在下方定义，这里不需要 import。

/// SLH-DSA SHA2-128s PrivateKey 的字节长度：包含 SK seed、PRF seed 和 PK seed。
/// PK seed 实际上是公开的，但必须存储在 SK 中，因为它是随机选择且独立于所有其他 SK material。
pub const PRIVATE_KEY_LENGTH: usize = 16 * 3;
/// SLH-DSA SHA2-128s PublicKey 的字节长度：包含 PK seed 和 PK root。
// 对 SHA2-128s，public key 为 32 字节。
pub const PUBLIC_KEY_LENGTH: usize = 16 * 2;
/// SLH-DSA SHA2-128s Signature 的字节长度。
// 对 SHA2-128s，signature 为 7,856 字节（succinct variant）。
pub const SIGNATURE_LENGTH: usize = 7_856;

pub mod slh_dsa_keys;
pub mod slh_dsa_sigs;

#[cfg(any(test, feature = "fuzzing"))]
pub use slh_dsa_keys::keypair_strategy;
pub use slh_dsa_keys::{PrivateKey, PublicKey};
pub use slh_dsa_sigs::Signature;
