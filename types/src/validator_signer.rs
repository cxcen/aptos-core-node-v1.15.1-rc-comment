// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! validator 共识签名者。
//!
//! `ValidatorSigner` 绑定 validator author 地址和 BLS 私钥，只负责对实现
//! `CryptoHash` 的消息生成结构化签名。它不判断签名是否达到 quorum，也不验证
//! author 是否属于当前 epoch；这些信任边界由 `ValidatorVerifier` 和 `EpochState`
//! 负责。

use crate::account_address::AccountAddress;
use aptos_crypto::{
    bls12381, hash::CryptoHash, test_utils::TEST_SEED, CryptoMaterialError, PrivateKey, SigningKey,
    Uniform,
};
use rand::{rngs::StdRng, SeedableRng};
use serde::ser::Serialize;
use std::{convert::TryFrom, sync::Arc};

/// validator author 与共识私钥的绑定。
///
/// 该结构可用于 block、vote、网络消息等共识相关签名。私钥保存在 `Arc` 中以便
/// 测试和组件共享，但生产代码不应通过该类型暴露私钥字节。
#[derive(Debug)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Clone))]
pub struct ValidatorSigner {
    author: AccountAddress,
    private_key: Arc<bls12381::PrivateKey>,
}

impl ValidatorSigner {
    pub fn new(author: AccountAddress, private_key: Arc<bls12381::PrivateKey>) -> Self {
        ValidatorSigner {
            author,
            private_key,
        }
    }

    /// 使用内部私钥为 `message` 构造结构化签名。
    pub fn sign<T: Serialize + CryptoHash>(
        &self,
        message: &T,
    ) -> Result<bls12381::Signature, CryptoMaterialError> {
        self.private_key.sign(message)
    }

    /// 返回该 signer 绑定的 author 地址。
    pub fn author(&self) -> AccountAddress {
        self.author
    }

    /// 返回该 signer 对应的共识公钥。
    pub fn public_key(&self) -> bls12381::PublicKey {
        self.private_key.public_key()
    }

    /// 返回该 signer 对应的私钥，仅测试/fuzzing 可用。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn private_key(&self) -> &bls12381::PrivateKey {
        self.private_key.as_ref()
    }
}

impl ValidatorSigner {
    /// 生成随机 author 与密钥对。
    ///
    /// 可传入 seed；若为 `None`，使用 `test_utils::TEST_SEED`。
    pub fn random(opt_rng_seed: impl for<'a> Into<Option<[u8; 32]>>) -> Self {
        let mut rng = StdRng::from_seed(opt_rng_seed.into().unwrap_or(TEST_SEED));
        Self::new(
            AccountAddress::random(),
            Arc::new(bls12381::PrivateKey::generate(&mut rng)),
        )
    }

    /// 仅测试使用：构造地址首字节为指定整数、其余为 0 的 signer，方便阅读日志。
    pub fn from_int(num: u8) -> Self {
        let mut address = [0; AccountAddress::LENGTH];
        address[0] = num;
        let private_key = bls12381::PrivateKey::generate_for_testing();
        Self::new(
            AccountAddress::try_from(&address[..]).unwrap(),
            Arc::new(private_key),
        )
    }
}

#[cfg(any(test, feature = "fuzzing"))]
pub mod proptests {
    use super::*;
    use aptos_crypto::Genesis;
    use proptest::{prelude::*, sample, strategy::LazyJust};

    #[allow(clippy::redundant_closure)]
    pub fn arb_signing_key() -> impl Strategy<Value = bls12381::PrivateKey> {
        prop_oneof![
            // no_shrink 表示随机选到哪个具体 keypair 对测试性质无关紧要。
            LazyJust::new(|| bls12381::PrivateKey::generate_for_testing()),
            LazyJust::new(|| bls12381::PrivateKey::genesis()),
        ]
    }

    pub fn signer_strategy(
        signing_key_strategy: impl Strategy<Value = bls12381::PrivateKey>,
    ) -> impl Strategy<Value = ValidatorSigner> {
        signing_key_strategy.prop_map(|signing_key| {
            ValidatorSigner::new(
                AccountAddress::from_bytes(&signing_key.public_key().to_bytes()[0..32]).unwrap(),
                Arc::new(signing_key),
            )
        })
    }

    #[allow(clippy::redundant_closure)]
    pub fn rand_signer() -> impl Strategy<Value = ValidatorSigner> {
        signer_strategy(arb_signing_key())
    }

    #[allow(clippy::redundant_closure)]
    pub fn arb_signer() -> impl Strategy<Value = ValidatorSigner> {
        prop_oneof![
            rand_signer(),
            LazyJust::new(|| {
                let genesis_key = bls12381::PrivateKey::genesis();
                ValidatorSigner::new(AccountAddress::random(), Arc::new(genesis_key))
            })
        ]
    }

    fn select_keypair(
        keys: Vec<bls12381::PrivateKey>,
    ) -> impl Strategy<Value = bls12381::PrivateKey> {
        sample::select(keys)
    }

    pub fn mostly_in_keypair_pool(
        keys: Vec<bls12381::PrivateKey>,
    ) -> impl Strategy<Value = ValidatorSigner> {
        prop::strategy::Union::new_weighted(vec![
            (9, signer_strategy(select_keypair(keys)).boxed()),
            (1, arb_signer().boxed()),
        ])
    }

    proptest! {
        #[test]
        fn test_new_signer(signing_key in arb_signing_key()){
            let public_key = signing_key.public_key();
            let signer = ValidatorSigner::new(AccountAddress::random(), Arc::new(signing_key));
            prop_assert_eq!(public_key, signer.public_key());
        }

    }
}
