// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! DKG 公共类型入口。
//!
//! DKG 输出为下一 epoch 的随机数或加密交易解密路径提供密钥材料。所有 transcript、
//! session metadata 和阈值配置都必须绑定 dealer epoch、dealer validator set 与
//! target validator set；跨 epoch 复用或混用 validator set 会破坏安全假设。

use self::real_dkg::RealDKG;

pub mod chunky_dkg;
pub mod dummy_dkg;
pub mod randomness_dkg;
pub mod real_dkg;

pub use randomness_dkg::{
    DKGSessionMetadata, DKGSessionState, DKGStartEvent, DKGState, DKGTrait, DKGTranscript,
    DKGTranscriptMetadata, MayHaveRoundingSummary, RoundingSummary, DKG_START_EVENT_MOVE_TYPE_TAG,
};

pub type DefaultDKG = RealDKG;
