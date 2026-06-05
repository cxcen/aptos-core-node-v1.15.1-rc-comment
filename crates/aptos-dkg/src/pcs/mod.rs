// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use ark_serialize::CanonicalSerialize;

pub mod shplonked;
pub(crate) mod shplonked_sigma;
pub mod traits;
pub mod univariate_hiding_kzg;
pub mod univariate_kzg;
pub mod zeromorph;
//pub mod zk_samaritan;

// ---------------------------------------------------------------------------
// 泛化 evaluation set 与 zero polynomial helper
// ---------------------------------------------------------------------------

/// 单个 polynomial 对应的 evaluation set：`S_i = S_i^rev ⊔ S_i^hid`。
/// `rev` 与 `hid` 中 point 的顺序会决定 `y^rev` 和 `y^hid` 的 flat index，
/// 因此 prover/verifier 必须在同一 transcript、public parameters 和 Fiat-Shamir context
/// 下使用一致顺序。
///
/// **Shplonked 前置条件：** 每个 evaluation set 内的 point 必须互不重复：
/// `rev` 内不能重复，`hid` 内不能重复，且 `rev` 与 `hid` 必须不相交。
/// 这里的结构体只保存输入集合，不主动验证 PCS/KZG/SHPLONK 安全上下文。
#[derive(CanonicalSerialize, Clone, Debug)]
pub struct EvaluationSet<F: CanonicalSerialize> {
    /// prover 明文揭示 evaluation 的 point 集合，对应 `y^rev`。
    pub rev: Vec<F>,
    /// evaluation 被隐藏的 point 集合，对应 `y^hid`；协议中发送 commitment `C_{y^hid}`。
    pub hid: Vec<F>,
}

impl<F: CanonicalSerialize> EvaluationSet<F> {
    /// 返回该 set 中全部 point，顺序固定为先 `rev` 后 `hid`。
    pub fn all_points(&self) -> impl Iterator<Item = &F> {
        self.rev.iter().chain(self.hid.iter())
    }

    pub fn len(&self) -> usize {
        self.rev.len() + self.hid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rev.is_empty() && self.hid.is_empty()
    }
}
