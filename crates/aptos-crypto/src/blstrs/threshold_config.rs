// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 基于 BLSTRS 的 PVSS 使用的 threshold secret sharing 配置。

use crate::{
    blstrs::evaluation_domain::{BatchEvaluationDomain, EvaluationDomain},
    player::Player,
    traits::{self, ThresholdConfig as _},
};
use anyhow::anyhow;
use rand::{seq::IteratorRandom, Rng};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt::{Display, Formatter};

/// 编码普通/非加权 PVSS 的 *threshold configuration*：即阈值 $t$ 和 player 数量 $n$，
/// 使任意 $t$ 个或更多 player 都可以基于 PVSS transcript 重构 dealt secret。
/// 由于最后几个字段，该结构只应在 `blstrs` 上下文中使用。
#[derive(Clone, PartialEq, Serialize, Debug, Eq)]
pub struct ThresholdConfigBlstrs {
    /// 重构 dealt secret 所需达到的 reconstruction threshold $t$；即需要 $t$ 个或更多 share。
    pub t: usize,
    /// 参与 PVSS 协议的 player 总数。
    pub n: usize,
    /// Evaluation domain，包含 $N$ 次单位根以及计算大小为 $N$ 的 FFT 所需的其他辅助信息。
    #[serde(skip)]
    dom: EvaluationDomain,
    /// Batch evaluation domain，包含所有（标量域中的）$N$ 次单位根，其中 N 是满足 n <= N 的最小 2 的幂。
    #[serde(skip)]
    batch_dom: BatchEvaluationDomain,
}

impl<'de> Deserialize<'de> for ThresholdConfigBlstrs {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // 只反序列化可序列化字段 (t, n)。
        #[derive(Deserialize)]
        struct SerializedFields {
            t: usize,
            n: usize,
        }

        let serialized = SerializedFields::deserialize(deserializer)?;

        // 使用 `new` 重建被跳过的字段。
        ThresholdConfigBlstrs::new(serialized.t, serialized.n).map_err(serde::de::Error::custom)
    }
}

impl ThresholdConfigBlstrs {
    /// 返回预计算 batch evaluation domain 的引用。
    pub fn get_batch_evaluation_domain(&self) -> &BatchEvaluationDomain {
        &self.batch_dom
    }

    /// 返回主 evaluation domain 的引用。
    pub fn get_evaluation_domain(&self) -> &EvaluationDomain {
        &self.dom
    }
}

impl Display for ThresholdConfigBlstrs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "threshold/{}-out-of-{}", self.t, self.n)
    }
}

impl traits::TSecretSharingConfig for ThresholdConfigBlstrs {
    /// 仅用于测试。
    fn get_random_player<R>(&self, rng: &mut R) -> Player
    where
        R: RngCore + CryptoRng,
    {
        Player {
            id: rng.gen_range(0, self.n),
        }
    }

    /// 仅用于测试。
    fn get_random_eligible_subset_of_players<R>(&self, mut rng: &mut R) -> Vec<Player>
    where
        R: RngCore,
    {
        (0..self.get_total_num_shares())
            .choose_multiple(&mut rng, self.t)
            .into_iter()
            .map(|i| self.get_player(i))
            .collect::<Vec<Player>>()
    }

    fn get_total_num_players(&self) -> usize {
        self.n
    }

    fn get_total_num_shares(&self) -> usize {
        self.n
    }
}

impl traits::ThresholdConfig for ThresholdConfigBlstrs {
    /// 创建新的 $t$-out-of-$n$ secret sharing 配置，其中任意 $t$ 个或更多 player 子集都可以重构 secret。
    fn new(t: usize, n: usize) -> anyhow::Result<Self> {
        if t == 0 {
            return Err(anyhow!("expected the reconstruction threshold to be > 0"));
        }

        if n == 0 {
            return Err(anyhow!("expected the number of shares to be > 0"));
        }

        if t > n {
            return Err(anyhow!(
                "expected the reconstruction threshold {t} to be < than the number of shares {n}"
            ));
        }

        let batch_dom = BatchEvaluationDomain::new(n);
        let dom = batch_dom.get_subdomain(n);
        Ok(ThresholdConfigBlstrs {
            t,
            n,
            dom,
            batch_dom,
        })
    }

    /// 返回阈值 $t$。注意，重构时需要 $\ge t$ 个 share。
    fn get_threshold(&self) -> usize {
        self.t
    }
}

#[cfg(test)]
mod test {
    use crate::{blstrs::threshold_config::ThresholdConfigBlstrs, traits::ThresholdConfig as _};

    #[test]
    fn create_many_configs() {
        let mut _tcs = vec![];

        for t in 1..100 {
            for n in t..100 {
                _tcs.push(ThresholdConfigBlstrs::new(t, n).unwrap())
            }
        }
    }
}
