// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! keyless 支持的零知识证明枚举。
//!
//! 当前只支持 Groth16。保留 enum 层是为了在不改变 keyless signature 外层布局的
//! 前提下扩展证明系统；验证方仍必须按具体变体验证证明和 public inputs。

use crate::keyless::Groth16Proof;
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use serde::{Deserialize, Serialize};

#[derive(
    Copy, Clone, Debug, Deserialize, PartialEq, Eq, Hash, Serialize, CryptoHasher, BCSCryptoHash,
)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub enum ZKP {
    Groth16(Groth16Proof),
}

impl From<Groth16Proof> for ZKP {
    fn from(proof: Groth16Proof) -> Self {
        ZKP::Groth16(proof)
    }
}

impl From<ZKP> for Groth16Proof {
    fn from(zkp: ZKP) -> Self {
        match zkp {
            ZKP::Groth16(proof) => proof,
        }
    }
}
