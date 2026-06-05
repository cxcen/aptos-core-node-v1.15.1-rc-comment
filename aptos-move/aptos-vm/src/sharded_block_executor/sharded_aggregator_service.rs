// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::sharded_block_executor::aggr_overridden_state_view::TOTAL_SUPPLY_AGGR_BASE_VAL;
use aptos_experimental_runtimes::thread_manager::optimal_min_len;
use aptos_types::{
    state_store::{state_key::StateKey, StateView},
    transaction::TransactionOutput,
    write_set::TOTAL_SUPPLY_STATE_KEY,
};
use rayon::prelude::*;
use serde::de::DeserializeOwned;
use std::{ops, sync::Arc};

pub fn get_state_value<S: StateView, T: DeserializeOwned>(
    state_key: &StateKey,
    state_view: &S,
) -> Option<T> {
    let value = state_view
        .get_state_value_bytes(state_key)
        .ok()?
        .map(move |value| bcs::from_bytes(&value));
    value.transpose().map_err(anyhow::Error::msg).unwrap()
}

/// 表示带符号含义的 u128 delta。
///
/// 该类型让正负 delta 都能使用完整 128 位数值，而不需要转换成 i128 并损失符号位。
/// 它不隐藏上溢或下溢；若调用方组合 delta 的逻辑有误，会在普通 u128 运算处暴露出来。
#[derive(Clone, Copy)]
struct DeltaU128 {
    delta: u128,
    is_positive: bool,
}

impl DeltaU128 {
    pub fn get_delta(minuend: u128, subtrahend: u128) -> Self {
        if minuend >= subtrahend {
            Self {
                delta: minuend - subtrahend,
                is_positive: true,
            }
        } else {
            Self {
                delta: subtrahend - minuend,
                is_positive: false,
            }
        }
    }

    fn add_delta(self, other: u128) -> u128 {
        if self.is_positive {
            self.delta + other
        } else {
            other - self.delta
        }
    }
}

impl Default for DeltaU128 {
    fn default() -> Self {
        Self {
            delta: 0,
            is_positive: true,
        }
    }
}

impl ops::Add for DeltaU128 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        // 两个 delta 同号时相加，并保留相同符号。
        if self.is_positive == rhs.is_positive {
            return Self {
                delta: self.delta + rhs.delta,
                is_positive: self.is_positive,
            };
        }

        // 两个 delta 异号时用较大绝对值减去较小绝对值，并保留较大绝对值一侧的符号。
        let (pos, neg) = if self.is_positive {
            (self.delta, rhs.delta)
        } else {
            (rhs.delta, self.delta)
        };

        if pos >= neg {
            return Self {
                delta: pos - neg,
                is_positive: true,
            };
        }
        Self {
            delta: neg - pos,
            is_positive: false,
        }
    }
}

#[test]
fn test_delta_u128() {
    assert_eq!(DeltaU128::default().delta, 0);
    assert!(DeltaU128::default().is_positive);

    {
        // 获取正 delta。
        let delta_pos = DeltaU128::get_delta(100, 50);
        assert_eq!(delta_pos.delta, 50);
        assert!(delta_pos.is_positive);

        // 获取负 delta。
        let delta_neg = DeltaU128::get_delta(50, 100);
        assert_eq!(delta_neg.delta, 50);
        assert!(!delta_neg.is_positive);
    }

    {
        // 测试 `add_delta`。
        let delta1 = DeltaU128 {
            delta: 100,
            is_positive: true,
        };
        assert_eq!(delta1.add_delta(50), 150);

        let delta2 = DeltaU128 {
            delta: 50,
            is_positive: false,
        };
        assert_eq!(delta2.add_delta(50), 0);
    }

    {
        // 覆盖 `ops::Add` 的主要符号组合。
        let delta1 = DeltaU128 {
            delta: 100,
            is_positive: true,
        };
        let delta2 = DeltaU128 {
            delta: 50,
            is_positive: false,
        };
        let delta3 = DeltaU128 {
            delta: 100,
            is_positive: true,
        };
        // 覆盖 [pos > neg] 和 [pos, pos]。
        let mut delta_sum = delta1 + delta2 + delta3;
        assert_eq!(delta_sum.delta, 150);
        assert!(delta_sum.is_positive);

        let delta4 = DeltaU128 {
            delta: 500,
            is_positive: false,
        };
        let delta5 = DeltaU128 {
            delta: 200,
            is_positive: false,
        };
        // 覆盖 [neg > pos] 和 [neg, neg]。
        delta_sum = delta_sum + delta4 + delta5;
        assert_eq!(delta_sum.delta, 550);
        assert!(!delta_sum.is_positive);
    }
}

pub fn aggregate_and_update_total_supply<S: StateView>(
    sharded_output: &mut Vec<Vec<Vec<TransactionOutput>>>,
    global_output: &mut [TransactionOutput],
    state_view: &S,
    executor_thread_pool: Arc<rayon::ThreadPool>,
) {
    let num_shards = sharded_output.len();
    let num_rounds = sharded_output[0].len();

    // 第一个元素为 0，表示 shard 0 / round 0 的初始 delta；额外 +1 元素保存 global shard 的 delta。
    let mut aggr_total_supply_delta = vec![DeltaU128::default(); num_shards * num_rounds + 1];

    // 该循环复杂度为 O(num_shards * num_rounds)，无需并行。
    // TODO：获取 `sharded_output` 时直接从各 shard 带回该信息。
    let mut aggr_ts_idx = 1;
    for round in 0..num_rounds {
        sharded_output.iter().for_each(|shard_output| {
            let mut curr_delta = DeltaU128::default();
            // 通常每个 txn output 都有 total_supply，但 block meta（区块第一笔）和 chkpt info
            //（区块最后一笔）可能没有。因此从后向前查找最后一个带 total_supply 的输出。
            for txn in shard_output[round].iter().rev() {
                if let Some(last_txn_total_supply) = txn.write_set().get_total_supply() {
                    curr_delta =
                        DeltaU128::get_delta(last_txn_total_supply, TOTAL_SUPPLY_AGGR_BASE_VAL);
                    break;
                }
            }
            aggr_total_supply_delta[aggr_ts_idx] =
                curr_delta + aggr_total_supply_delta[aggr_ts_idx - 1];
            aggr_ts_idx += 1;
        });
    }

    // txn_outputs 中的 `txn_total_supply` 以 `TOTAL_SUPPLY_AGGR_BASE_VAL` 为基准值。
    // 真实 `total_supply_base_val` 来自 state_view；对应 shard/round 的 delta 位于
    // `aggr_total_supply_delta[round * num_shards + shard_id + 1]`。
    // 每个 txn_output 需要计算：
    // txn_total_supply = txn_total_supply - TOTAL_SUPPLY_AGGR_BASE_VAL + total_supply_base_val + delta。
    // 虽然 `txn_total_supply` 是 u128，中间值可能为负，因此使用 `DeltaU128` 避免中间下溢。
    let total_supply_base_val: u128 = get_state_value(&TOTAL_SUPPLY_STATE_KEY, state_view).unwrap();
    let base_val_delta = DeltaU128::get_delta(total_supply_base_val, TOTAL_SUPPLY_AGGR_BASE_VAL);

    let aggr_total_supply_delta_ref = &aggr_total_supply_delta;
    // 该阶段复杂度为 O(num_txns)，因此同时按 shard 和交易输出并行。
    executor_thread_pool.scope(|_| {
        sharded_output
            .par_iter_mut()
            .enumerate()
            .for_each(|(shard_id, shard_output)| {
                for (round, txn_outputs) in shard_output.iter_mut().enumerate() {
                    let delta_for_round =
                        aggr_total_supply_delta_ref[round * num_shards + shard_id] + base_val_delta;
                    let num_txn_outputs = txn_outputs.len();
                    txn_outputs
                        .par_iter_mut()
                        .with_min_len(optimal_min_len(num_txn_outputs, 32))
                        .for_each(|txn_output| {
                            if let Some(txn_total_supply) =
                                txn_output.write_set().get_total_supply()
                            {
                                txn_output.update_total_supply(
                                    delta_for_round.add_delta(txn_total_supply),
                                );
                            }
                        });
                }
            });
    });

    let delta_for_global_shard = aggr_total_supply_delta[num_shards * num_rounds] + base_val_delta;
    let delta_for_global_shard_ref = &delta_for_global_shard;
    executor_thread_pool.scope(|_| {
        let num_txn_outputs = global_output.len();
        global_output
            .par_iter_mut()
            .with_min_len(optimal_min_len(num_txn_outputs, 32))
            .for_each(|txn_output| {
                if let Some(txn_total_supply) = txn_output.write_set().get_total_supply() {
                    txn_output.update_total_supply(
                        delta_for_global_shard_ref.add_delta(txn_total_supply),
                    );
                }
            });
    });
}
