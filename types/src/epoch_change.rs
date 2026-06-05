// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use crate::ledger_info::{LedgerInfo, LedgerInfoWithSignatures};
use anyhow::{ensure, format_err, Result};
#[cfg(any(test, feature = "fuzzing"))]
use proptest::{collection::vec, prelude::*};
use serde::{Deserialize, Serialize};
use std::fmt::Debug;

/// epoch change proof 的验证从客户端信任的 verifier 开始：它可以是启动时使用的 waypoint，
/// 也可以是已知的 epoch 信息。
pub trait Verifier: Debug + Send + Sync {
    /// 验证 ledger_info 是否可信。
    fn verify(&self, ledger_info: &LedgerInfoWithSignatures) -> Result<()>;

    /// 当给定 epoch 超出现有 verifier 可支持范围时返回 true。
    /// 此时需要验证 `EpochChangeProof` 并更新 verifier。
    fn epoch_change_verification_required(&self, epoch: u64) -> bool;

    /// 如果给定 [`LedgerInfo`] 已经过期且很可能位于本地受信前缀中，则返回 true。
    ///
    /// 例如，如果本地 waypoint 的 version 为 5，那么 version 3 < 5 的 epoch change ledger info
    /// 已经位于本地受信前缀中，可以忽略。
    ///
    /// 同理，如果本地已经处于 epoch 10 并拥有相应验证者集合，那么 epoch 6 的 epoch change
    /// ledger info 可以安全忽略。
    fn is_ledger_info_stale(&self, ledger_info: &LedgerInfo) -> bool;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
/// epoch 编号连续递增的 `LedgerInfo` 向量，用于证明从首个 `LedgerInfo` 的 epoch 开始的一系列
/// epoch 变更。
pub struct EpochChangeProof {
    pub ledger_info_with_sigs: Vec<LedgerInfoWithSignatures>,
    pub more: bool,
}
impl EpochChangeProof {
    pub fn new(ledger_info_with_sigs: Vec<LedgerInfoWithSignatures>, more: bool) -> Self {
        Self {
            ledger_info_with_sigs,
            more,
        }
    }

    /// proof 中第一个也是最低的 epoch，用于表示该 proof 正在辅助验证哪个 epoch。
    pub fn epoch(&self) -> Result<u64> {
        self.ledger_info_with_sigs
            .first()
            .map(|li| li.ledger_info().epoch())
            .ok_or_else(|| format_err!("Empty EpochChangeProof"))
    }

    /// 验证该 proof 是否能与已知 epoch 和验证者 verifier 正确串联，并返回用于进入目标 epoch 的
    /// [`LedgerInfoWithSignatures`]。
    ///
    /// 如果传入的是 waypoint，它会用于验证第一个 epoch change。调用方需要确保只在必要时传入
    /// waypoint。
    ///
    /// 验证过程中也会跳过 [`EpochChangeProof`] 中已经过期的 ledger info。
    pub fn verify(&self, verifier: &dyn Verifier) -> Result<&LedgerInfoWithSignatures> {
        ensure!(
            !self.ledger_info_with_sigs.is_empty(),
            "The EpochChangeProof is empty"
        );
        ensure!(
            !verifier
                .is_ledger_info_stale(self.ledger_info_with_sigs.last().unwrap().ledger_info()),
            "The EpochChangeProof is stale as our verifier is already ahead \
             of the entire EpochChangeProof"
        );
        let mut verifier_ref = verifier;

        for ledger_info_with_sigs in self
            .ledger_info_with_sigs
            .iter()
            // 跳过 proof 前缀中已经过期的 ledger info。注意，上面的断言保证 proof 中至少有一个
            // 未过期 ledger info。
            //
            // 跳过这些过期 ledger info 有助于支持并发客户端请求。
            //
            // 例如，假设：
            //
            // 1. 当前受信状态位于 epoch 5。
            // 2. 同时向验证者 A 和 B 发出请求，二者分别位于 epoch 9 和 epoch 11。
            //
            // 如果 A 的响应先返回，本地受信状态会推进到 epoch 9。当 B 的响应返回时，即使 B 的
            // EpochChangeProof 包含一批已经过期的 ledger info（epoch 5、6、7、8），本地仍然可以
            // 继续推进到 epoch 11。
            //
            // 如果 B 的响应先返回，则之后会拒绝 A 的响应，因为它已经完全过期。
            .skip_while(|&ledger_info_with_sigs| {
                verifier.is_ledger_info_stale(ledger_info_with_sigs.ledger_info())
            })
        {
            // 尝试验证 EpochChangeProof 中每一次 (epoch -> epoch + 1) 跳转。
            verifier_ref.verify(ledger_info_with_sigs)?;
            // 初始验证可能通过 waypoint 完成，但后续 epoch change 都使用已经受信的验证者集合验证。
            verifier_ref = ledger_info_with_sigs
                .ledger_info()
                .next_epoch_state()
                .ok_or_else(|| format_err!("LedgerInfo doesn't carry a ValidatorSet"))?;
        }

        Ok(self.ledger_info_with_sigs.last().unwrap())
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for EpochChangeProof {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        (vec(any::<LedgerInfoWithSignatures>(), 0..10), any::<bool>())
            .prop_map(|(ledger_infos_with_sigs, more)| Self::new(ledger_infos_with_sigs, more))
            .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        aggregate_signature::{AggregateSignature, PartialSignatures},
        block_info::BlockInfo,
        epoch_state::EpochState,
        waypoint::Waypoint,
    };
    use std::sync::Arc;

    #[test]
    fn verify_epoch_change_proof() {
        use crate::{ledger_info::LedgerInfo, validator_verifier::random_validator_verifier};
        use aptos_crypto::hash::HashValue;

        let all_epoch: Vec<u64> = (1..=10).collect();
        let mut valid_ledger_info = vec![];
        let mut validator_verifier = vec![];

        // 生成 epoch 1 到 10 的 end-epoch ledger info；每个都由当前验证者集合签名，并携带下一
        // epoch 信息。
        let (mut current_signers, current_verifier) = random_validator_verifier(1, None, true);
        let mut current_verifier = Arc::new(current_verifier);
        let mut current_version = 123;
        for epoch in &all_epoch {
            validator_verifier.push(current_verifier.clone());
            let (next_signers, next_verifier) =
                random_validator_verifier((*epoch + 1) as usize, None, true);
            let next_verifier = Arc::new(next_verifier);
            let epoch_state = EpochState {
                epoch: *epoch + 1,
                verifier: next_verifier.clone(),
            };
            let ledger_info = LedgerInfo::new(
                BlockInfo::new(
                    *epoch,
                    0,
                    HashValue::zero(),
                    HashValue::zero(),
                    current_version,
                    0,
                    Some(epoch_state),
                ),
                HashValue::zero(),
            );
            let partial_signatures = PartialSignatures::new(
                current_signers
                    .iter()
                    .map(|s| (s.author(), s.sign(&ledger_info).unwrap()))
                    .collect(),
            );

            let aggregated_signature = current_verifier
                .aggregate_signatures(partial_signatures.signatures_iter())
                .unwrap();

            valid_ledger_info.push(LedgerInfoWithSignatures::new(
                ledger_info,
                aggregated_signature,
            ));
            current_signers = next_signers;
            current_verifier = next_verifier;
            current_version += 1;
        }

        // 格式正确的 proof 会验证成功。
        let proof_1 = EpochChangeProof::new(valid_ledger_info.clone(), /* more = */ false);
        assert!(proof_1
            .verify(&EpochState {
                epoch: all_epoch[0],
                verifier: validator_verifier[0].clone(),
            })
            .is_ok());

        let proof_2 =
            EpochChangeProof::new(valid_ledger_info[2..5].to_vec(), /* more = */ false);
        assert!(proof_2
            .verify(&EpochState {
                epoch: all_epoch[2],
                verifier: validator_verifier[2].clone(),
            })
            .is_ok());

        // 带过期前缀的 proof 仍会验证成功。
        assert!(proof_1
            .verify(&EpochState {
                epoch: all_epoch[4],
                verifier: validator_verifier[4].clone(),
            })
            .is_ok());

        // 空 proof 会验证失败。
        let proof_3 = EpochChangeProof::new(vec![], /* more = */ false);
        assert!(proof_3
            .verify(&EpochState {
                epoch: all_epoch[0],
                verifier: validator_verifier[0].clone(),
            })
            .is_err());

        // 非连续 proof 会验证失败。
        let mut list = valid_ledger_info[3..5].to_vec();
        list.extend_from_slice(&valid_ledger_info[8..9]);
        let proof_4 = EpochChangeProof::new(list, /* more = */ false);
        assert!(proof_4
            .verify(&EpochState {
                epoch: all_epoch[3],
                verifier: validator_verifier[3].clone(),
            })
            .is_err());

        // 非递增 proof 会验证失败。
        let mut list = valid_ledger_info.clone();
        list.reverse();
        let proof_5 = EpochChangeProof::new(list, /* more = */ false);
        assert!(proof_5
            .verify(&EpochState {
                epoch: all_epoch[9],
                verifier: validator_verifier[9].clone(),
            })
            .is_err());

        // 带无效签名的 proof 会验证失败。
        let proof_6 = EpochChangeProof::new(
            vec![LedgerInfoWithSignatures::new(
                valid_ledger_info[0].ledger_info().clone(),
                AggregateSignature::empty(),
            )],
            /* more = */ false,
        );
        assert!(proof_6
            .verify(&EpochState {
                epoch: all_epoch[0],
                verifier: validator_verifier[0].clone(),
            })
            .is_err());

        // 与第一个 epoch change 对应的 waypoint 会验证成功。
        let waypoint_for_1_to_2 =
            Waypoint::new_epoch_boundary(valid_ledger_info[0].ledger_info()).unwrap();
        assert!(proof_1.verify(&waypoint_for_1_to_2).is_ok());

        // 带过期前缀的 proof 也可以通过 Waypoint 验证。
        let waypoint_for_5_to_6 =
            Waypoint::new_epoch_boundary(valid_ledger_info[4].ledger_info()).unwrap();
        assert!(proof_1.verify(&waypoint_for_5_to_6).is_ok());

        // proof 范围之前的 Waypoint 会验证失败。
        let waypoint_for_3_to_4 =
            Waypoint::new_epoch_boundary(valid_ledger_info[2].ledger_info()).unwrap();
        let proof_7 =
            EpochChangeProof::new(valid_ledger_info[4..8].to_vec(), /* more */ false);
        assert!(proof_7.verify(&waypoint_for_3_to_4).is_err());

        // proof 范围之后的 Waypoint 会验证失败。
        let proof_8 = EpochChangeProof::new(valid_ledger_info[..1].to_vec(), /* more */ false);
        assert!(proof_8.verify(&waypoint_for_3_to_4).is_err());
    }
}
