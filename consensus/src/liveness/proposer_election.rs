// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_consensus_types::common::{Author, Round};
use aptos_fallible::copy_from_slice::copy_slice_to_vec;
use num_traits::CheckedAdd;
use std::cmp::Ordering;

/// 在多个候选 validator 中选择每个 round proposer 的接口。
pub trait ProposerElection {
    /// 判断给定 author 是否是该 round 的合法 proposer。
    ///
    /// 该函数同步执行，调用方通常在处理 proposal 前用它做快速准入检查。
    fn is_valid_proposer(&self, author: Author, round: Round) -> bool {
        self.get_valid_proposer(round) == author
    }

    /// 返回给定 round 的合法 proposer；voter 可据此选择 vote 发送目标。
    fn get_valid_proposer(&self, round: Round) -> Author;

    /// 返回参与共识的 voting power 比例，用作链健康度指标。
    fn get_voting_power_participation_ratio(&self, _round: Round) -> f64 {
        1.0
    }

    fn get_valid_proposer_and_voting_power_participation_ratio(
        &self,
        round: Round,
    ) -> (Author, f64) {
        (
            self.get_valid_proposer(round),
            self.get_voting_power_participation_ratio(round),
        )
    }
}

// 消耗 seed，确定性地产生 `[0, max)` 范围内的随机值。
fn next_in_range(state: Vec<u8>, max: u128) -> u128 {
    // hash = SHA-3-256(state)
    let hash = aptos_crypto::HashValue::sha3_256_of(&state).to_vec();
    let mut temp = [0u8; 16];
    copy_slice_to_vec(&hash[..16], &mut temp).expect("next failed");
    // 使用 hash 的前 16 字节构造 u128。
    u128::from_le_bytes(temp) % max
}

// 按给定权重分布确定性随机选择索引。
pub(crate) fn choose_index(mut weights: Vec<u128>, state: Vec<u8>) -> usize {
    let mut total_weight = 0;
    // 将权重原地转为前缀和；函数拥有该 vector，因此可以直接修改。
    for w in &mut weights {
        total_weight = total_weight
            .checked_add(w)
            .expect("Total stake shouldn't exceed u128::MAX");
        *w = total_weight;
    }
    let chosen_weight = next_in_range(state, total_weight);
    weights
        .binary_search_by(|w| {
            if *w <= chosen_weight {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        })
        .expect_err("Comparison never returns equals, so it's always guaranteed to be error")
}

#[test]
fn test_bounds() {
    // 检查边界正确，首尾权重都能被选中。
    let mut selected = [0, 0];
    let weights = [u64::MAX as u128 * 1000, u64::MAX as u128 * 1000].to_vec();
    // 10 次足以覆盖两个候选各至少一次。
    for i in 0i32..10 {
        let state = i.to_le_bytes().to_vec();
        selected[choose_index(weights.clone(), state)] += 1;
    }

    assert!(selected[0] >= 1);
    assert!(selected[1] >= 1);
}
