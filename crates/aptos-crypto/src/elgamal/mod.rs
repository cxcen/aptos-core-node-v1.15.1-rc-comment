// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供 ElGamal 的泛型构造与具体 scheme。

use rand_core::{CryptoRng, RngCore};
use std::fmt::Debug;

/// 此 trait 捕获实现 ElGamal 所需的群操作。
pub trait ElGamalFriendlyGroup {
    /// scalar 类型。
    type Scalar: Debug;

    /// group element 类型。
    type Element: Debug + Eq;

    /// 生成随机 scalar。
    fn rand_scalar<R: CryptoRng + RngCore>(rng: &mut R) -> Self::Scalar;

    /// 计算 `s*G`，其中 `s` 是 scalar，`G` 是群 generator。
    fn generator_mul(scalar: &Self::Scalar) -> Self::Element;

    /// 计算 `A+B`，其中 `A` 和 `B` 是两个 group element。
    fn add(a: &Self::Element, b: &Self::Element) -> Self::Element;

    /// 计算 `A-B`，其中 `A` 和 `B` 是两个 group element。
    fn sub(a: &Self::Element, b: &Self::Element) -> Self::Element;

    /// 计算 `s*A`，其中 `A` 是 group element，`s` 是 scalar。
    fn mul(a: &Self::Element, s: &Self::Scalar) -> Self::Element;

    /// 生成随机 group element。
    fn rand_element<R: CryptoRng + RngCore>(rng: &mut R) -> Self::Element {
        Self::generator_mul(&Self::rand_scalar(rng))
    }
}

/// Curve25519 上的 ElGamal encryption scheme。
pub mod curve25519;

/// 返回用于 ElGamal encryption 的 key pair `(private_key, public_key)`。
/// 原注释提到 BLS12-381 G1；当前函数实际对任意 `ElGamalFriendlyGroup` 泛型工作，
/// 具体群由类型参数 `G` 决定。
pub fn key_gen<G: ElGamalFriendlyGroup, R: CryptoRng + RngCore>(
    rng: &mut R,
) -> (G::Scalar, G::Element) {
    let sk = G::rand_scalar(rng);
    let pk = G::generator_mul(&sk);
    (sk, pk)
}

/// ElGamal encryption。
pub fn encrypt<G: ElGamalFriendlyGroup, R: CryptoRng + RngCore>(
    rng: &mut R,
    pk: &G::Element,
    msg: &G::Element,
) -> (G::Element, G::Element) {
    let r = G::rand_scalar(rng);
    let c0 = G::generator_mul(&r);
    let c1 = G::add(msg, &G::mul(pk, &r));
    (c0, c1)
}

/// ElGamal decryption。
pub fn decrypt<G: ElGamalFriendlyGroup>(
    sk: &G::Scalar,
    c0: &G::Element,
    c1: &G::Element,
) -> G::Element {
    G::sub(c1, &G::mul(c0, sk))
}

#[cfg(test)]
fn test_keygen_enc_dec<G: ElGamalFriendlyGroup>() {
    let mut rng = rand_core::OsRng;
    let (sk, pk) = key_gen::<G, _>(&mut rng);
    let msg = G::rand_element(&mut rng);
    let (c0, c1) = encrypt::<G, _>(&mut rng, &pk, &msg);
    assert_eq!(msg, decrypt::<G>(&sk, &c0, &c1));
}
