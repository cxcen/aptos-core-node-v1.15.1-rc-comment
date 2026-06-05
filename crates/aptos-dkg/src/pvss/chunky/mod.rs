// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `chunky` PVSS 把 scalar share 拆成固定 bit 宽的 chunks，再结合 chunked ElGamal、
//! hiding KZG/DeKART range proof 和 weighted transcript 验证。模块不保存线上状态；
//! 调用方需要在 dealing、verify、decrypt 和 aggregation 中复用同一 `PublicParameters`、
//! player index、权重配置、threshold、DST 和 session id。

use crate::pvss::signed::GenericSigning;
use ark_ec::pairing::Pairing;

pub mod chunked_elgamal;
pub mod chunked_elgamal_pp;
pub mod chunked_scalar_mul; // 测试需要直接访问该模块。
pub mod chunks;
mod hkzg_chunked_elgamal;
mod hkzg_chunked_elgamal_commit;
mod input_secret;
mod keys;
pub mod public_parameters;
mod subtranscript;
mod verify_common;
mod weighted_transcript;
mod weighted_transcript_v2;

pub use input_secret::InputSecret;
pub use keys::{DecryptPrivKey, EncryptPubKey};
pub use public_parameters::{
    PublicParameters, DEFAULT_ELL_FOR_DEPLOYMENT, DEFAULT_ELL_FOR_TESTING,
};
pub use subtranscript::Subtranscript as WeightedSubtranscript;
pub use verify_common::SokContext;
pub use weighted_transcript::Transcript as UnsignedWeightedTranscript;
pub use weighted_transcript_v2::Transcript as UnsignedWeightedTranscriptv2;
#[allow(type_alias_bounds)]
pub type SignedWeightedTranscript<E: Pairing> = GenericSigning<UnsignedWeightedTranscript<E>>;
#[allow(type_alias_bounds)]
pub type SignedWeightedTranscriptv2<E: Pairing> = GenericSigning<UnsignedWeightedTranscriptv2<E>>;
