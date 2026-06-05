// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pipeline::signing_phase::CommitSignerProvider;
use aptos_crypto::bls12381;
use aptos_types::validator_signer::ValidatorSigner;
use std::sync::Arc;

/// DAG pipeline 使用的提交投票签名器。
///
/// 这里直接持有本 validator 的 `ValidatorSigner`，只对 pipeline 已经构造好的
/// `new_ledger_info` 签名。安全前置条件来自调用方：`new_ledger_info` 必须已经由
/// DAG 排序和执行流水线确定，且不能依赖这里重新检查父 ledger info 或安全规则状态。
/// 因此本适配器只负责把签名错误映射成 safety-rules 兼容错误，不额外声明共识安全保证。
pub struct DagCommitSigner {
    signer: Arc<ValidatorSigner>,
}

impl DagCommitSigner {
    pub fn new(signer: Arc<ValidatorSigner>) -> Self {
        Self { signer }
    }
}

impl CommitSignerProvider for DagCommitSigner {
    /// 对新的 LedgerInfo 生成 BLS commit vote。
    ///
    /// `_ledger_info` 只保留为接口兼容；DAG commit signer 不在此处比较旧/新 LedgerInfo。
    /// 如果调用方把未执行、未排序或 epoch 不匹配的 LedgerInfo 传入，这里仍会尝试序列化签名，
    /// 所以安全边界必须在进入 signing phase 前完成。
    fn sign_commit_vote(
        &self,
        _ledger_info: aptos_types::ledger_info::LedgerInfoWithSignatures,
        new_ledger_info: aptos_types::ledger_info::LedgerInfo,
    ) -> Result<bls12381::Signature, aptos_safety_rules::Error> {
        let signature = self
            .signer
            .sign(&new_ledger_info)
            .map_err(|err| aptos_safety_rules::Error::SerializationError(err.to_string()))?;

        Ok(signature)
    }
}
