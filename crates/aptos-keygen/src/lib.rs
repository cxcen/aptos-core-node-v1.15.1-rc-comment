// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::{
    bls12381,
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    x25519, CryptoMaterialError, PrivateKey, Uniform,
};
use aptos_types::{account_address::AccountAddress, transaction::authenticator::AuthenticationKey};
use rand::{
    rngs::{OsRng, StdRng},
    Rng, SeedableRng,
};

/// 基于内部 `StdRng` 的密钥生成器。
///
/// 使用同一个 seed 构造时，后续派生出的密钥序列是确定性的。调用方需要像保管私钥
/// 一样保管 seed，因为任何持有该 seed 的一方都可以重放同一派生序列。
#[derive(Debug)]
pub struct KeyGen(StdRng);

impl KeyGen {
    /// 使用指定 seed 构造密钥生成器。
    ///
    /// 该构造函数不会持久化或保护 seed；seed 的存储、传输和销毁边界由调用方负责。
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(StdRng::from_seed(seed))
    }

    /// 使用随机 seed 构造密钥生成器。
    /// 随机 seed 由 OS rng 生成，生成后只保存在本实例的内部 RNG 状态中。
    pub fn from_os_rng() -> Self {
        let mut seed_rng = OsRng;
        let seed: [u8; 32] = seed_rng.r#gen();
        Self::from_seed(seed)
    }

    /// 生成一个 Ed25519 private key。
    pub fn generate_ed25519_private_key(&mut self) -> Ed25519PrivateKey {
        Ed25519PrivateKey::generate(&mut self.0)
    }

    /// 生成一个 bls12381 private key。
    pub fn generate_bls12381_private_key(&mut self) -> bls12381::PrivateKey {
        bls12381::PrivateKey::generate(&mut self.0)
    }

    /// 生成一对 Ed25519 key pair。
    pub fn generate_ed25519_keypair(&mut self) -> (Ed25519PrivateKey, Ed25519PublicKey) {
        let private_key = self.generate_ed25519_private_key();
        let public_key = private_key.public_key();
        (private_key, public_key)
    }

    /// 通过当前派生出的 Ed25519 private key 生成一个 x25519 private key。
    pub fn generate_x25519_private_key(
        &mut self,
    ) -> Result<x25519::PrivateKey, CryptoMaterialError> {
        let ed25519_private_key = self.generate_ed25519_private_key();
        x25519::PrivateKey::from_ed25519_private_bytes(&ed25519_private_key.to_bytes())
    }

    /// 生成一对 x25519 key pair。
    pub fn generate_x25519_keypair(
        &mut self,
    ) -> Result<(x25519::PrivateKey, x25519::PublicKey), CryptoMaterialError> {
        let private_key = self.generate_x25519_private_key()?;
        let public_key = private_key.public_key();
        Ok((private_key, public_key))
    }

    /// 先生成一对 Ed25519 key pair，再返回账户创建所需的
    /// `(private_key, auth_key, account_addr)`。
    ///
    /// 返回值由同一个确定性 RNG 状态派生；调用方负责安全保管 `private_key` 以及任何可
    /// 用来重建该 RNG 状态的 seed。
    pub fn generate_credentials_for_account_creation(
        &mut self,
    ) -> (Ed25519PrivateKey, Vec<u8>, AccountAddress) {
        let (private_key, public_key) = self.generate_ed25519_keypair();
        let auth_key = AuthenticationKey::ed25519(&public_key).to_vec();
        let account_addr = AccountAddress::from_bytes(&auth_key).unwrap();
        (private_key, auth_key, account_addr)
    }
}
