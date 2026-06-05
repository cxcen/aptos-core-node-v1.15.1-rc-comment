// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 基于 arkworks 和 BLSTRS 的 PVSS 使用的 weighted threshold secret sharing 配置。

use crate::{
    arkworks::{
        shamir::{Reconstructable, ShamirShare, ShamirThresholdConfig},
        weighted_sum::WeightedSum,
    },
    blstrs::{
        evaluation_domain::{BatchEvaluationDomain, EvaluationDomain},
        threshold_config::ThresholdConfigBlstrs,
    },
    player::Player,
    traits::{self, TSecretSharingConfig as _, ThresholdConfig},
};
use anyhow::{anyhow, ensure};
use ark_ec::CurveGroup;
use ark_ff::FftField;
use rand::Rng;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// 由 player 及其关联 share value 组成的 Shamir share。
#[allow(type_alias_bounds)]
pub type WeightedShamirShare<F: WeightedSum> = (Player, Vec<F>);
/// 针对 elliptic curve group 特化的 Shamir share。
#[allow(type_alias_bounds)]
pub type WeightedShamirGroupShare<G: CurveGroup> = WeightedShamirShare<G>;

/// 编码 *weighted* PVSS 的 *threshold configuration*：即最小权重 $w$ 和总权重 $W$，
/// 使权重 $\ge w$ 的任意 player 子集都可以基于 PVSS transcript 重构 dealt secret。
#[allow(non_snake_case)]
#[derive(Clone, Deserialize, Serialize, Debug, PartialEq, Eq)]
pub struct WeightedConfig<TC: ThresholdConfig> {
    /// weighted config 是一个 $w$-out-of-$W$ threshold config，其中 $w$ 是重构 secret
    /// 所需的最小权重，$W$ 是总权重。
    tc: TC,
    /// 协议中的 player 总数。
    num_players: usize,
    /// 每个 player 的权重。
    weights: Vec<usize>,
    /// player 在包含全部 `W` 个 share 的向量中的起始索引 `a`，使该 player 拥有
    /// `W[a, a + weight[player])` 这些 share。weighted secret reconstruction 时会用到。
    starting_index: Vec<usize>,
    /// 任意 player 的最大权重。
    max_weight: usize,
    /// 任意 player 的最小权重。
    min_weight: usize,
}

/// 基于 BLSTRS 的 PVSS 使用的 weighted config。
pub type WeightedConfigBlstrs = WeightedConfig<ThresholdConfigBlstrs>;

/// 基于 Arkworks 的 PVSS 使用的 weighted config。
#[allow(type_alias_bounds)]
pub type WeightedConfigArkworks<F: FftField> = WeightedConfig<ShamirThresholdConfig<F>>;

impl<TC: ThresholdConfig> WeightedConfig<TC> {
    #[allow(non_snake_case)]
    /// 初始化 weighted secret sharing 配置，其中阈值权重为 `threshold_weight`，
    /// 第 $i$ 个 player 的权重存储在 `weight[i]` 中。
    pub fn new(threshold_weight: usize, weights: Vec<usize>) -> anyhow::Result<Self> {
        if threshold_weight == 0 {
            return Err(anyhow!(
                "expected the minimum reconstruction weight to be > 0"
            ));
        }

        if weights.is_empty() {
            return Err(anyhow!("expected a non-empty vector of player weights"));
        }
        let max_weight = *weights.iter().max().unwrap();
        let min_weight = *weights.iter().min().unwrap();

        let n = weights.len();
        let W = weights.iter().sum();

        // 例如，假设 players 0、1、2 的权重为 [2, 4, 3]。
        // 那么 PVSS transcript 实现会存储一个包含 2 + 4 + 3 = 9 个 share 的向量，使得：
        //  - Player 0 拥有索引 [0..2) 处的 share，即起始索引 0
        //  - Player 1 拥有索引 [2..2 + 4) = [2..6) 处的 share，即起始索引 2
        //  - Player 2 拥有索引 [6, 6 + 3) = [6..9) 处的 share，即起始索引 6
        let mut starting_index = Vec::with_capacity(weights.len());
        starting_index.push(0);

        for w in weights.iter().take(n - 1) {
            starting_index.push(starting_index.last().unwrap() + w);
        }

        let tc = TC::new(threshold_weight, W)?;
        Ok(WeightedConfig {
            tc,
            num_players: n,
            weights,
            starting_index,
            max_weight,
            min_weight,
        })
    }

    /// 返回该 weighted secret sharing 配置中所有 player 的最小权重。
    pub fn get_min_weight(&self) -> usize {
        self.min_weight
    }

    /// 返回一个拥有最小权重的 player。
    pub fn get_min_weight_player(&self) -> Player {
        if let Some((i, _weight)) = self
            .weights
            .iter()
            .enumerate()
            .min_by_key(|&(_, &weight)| weight)
        {
            // println!("Player {} has the smallest weight: {}", i, _weight);
            self.get_player(i)
        } else {
            panic!("Weights vector should not be empty");
        }
    }

    /// 返回一个拥有最大权重的 player。
    pub fn get_max_weight_player(&self) -> Player {
        if let Some((i, _weight)) = self
            .weights
            .iter()
            .enumerate()
            .max_by_key(|&(_, &weight)| weight)
        {
            // println!("Player {} has the largest weight: {}", i, _weight);
            self.get_player(i)
        } else {
            panic!("Weights vector should not be empty");
        }
    }

    /// 返回该 weighted secret sharing 配置中所有 player 的最大权重。
    pub fn get_max_weight(&self) -> usize {
        self.max_weight
    }

    /// 返回底层非加权 threshold configuration 的引用。
    pub fn get_threshold_config(&self) -> &TC {
        &self.tc
    }

    /// 返回重构 secret 所需的阈值权重。
    pub fn get_threshold_weight(&self) -> usize {
        self.tc.get_threshold()
    }

    /// 返回所有 player 的总权重。
    pub fn get_total_weight(&self) -> usize {
        self.tc.get_total_num_shares()
    }

    /// 返回指定 player 的权重。
    ///
    /// 如果 `player.id` 越界，则返回错误。
    pub fn get_player_weight(&self, player: &Player) -> anyhow::Result<usize> {
        self.weights.get(player.id).copied().ok_or_else(|| {
            anyhow!(
                "get_player_weight: player id {} out of bounds (num_players={})",
                player.id,
                self.num_players
            )
        })
    }

    /// 返回某个 player 的 share 在全部 weighted share 展平向量中的起始索引。
    pub fn get_player_starting_index(&self, player: &Player) -> usize {
        self.starting_index[player.id]
    }

    /// 在非加权 secret sharing 方案中，每个 player 拥有一个 share。可通过把一个 player
    /// 拆成与其权重相同数量的 "virtual" player 来为该方案加权，并为每个 "virtual player"
    /// 分配一个 share。
    ///
    /// 该函数返回与该 player 第 $i$ 个 sub-share 关联的 "virtual" player。
    ///
    /// 如果 `player.id` 越界，或 `j` 大于等于 `player` 的权重，则返回错误。
    /// 这使得该函数可以安全处理不可信输入（例如攻击者控制的 `Player` id 或 share vector 长度），
    /// 而不会让进程 panic。
    pub fn get_virtual_player(&self, player: &Player, j: usize) -> anyhow::Result<Player> {
        let weight = self.weights.get(player.id).copied().ok_or_else(|| {
            anyhow!(
                "get_virtual_player: player id {} out of bounds (num_players={})",
                player.id,
                self.num_players
            )
        })?;
        ensure!(
            j < weight,
            "get_virtual_player: share index {} out of bounds for player {} (weight={})",
            j,
            player.id,
            weight
        );
        Ok(Player {
            id: self.starting_index[player.id] + j,
        })
    }

    /// 根据给定 player 的权重，返回其对应的所有 "virtual" player。
    ///
    /// 如果 `player.id` 越界，则返回错误。
    pub fn get_all_virtual_players(&self, player: &Player) -> anyhow::Result<Vec<Player>> {
        let w = self.get_player_weight(player)?;

        Ok((0..w)
            .map(|i| {
                self.get_virtual_player(player, i)
                    .expect("j < weight holds by construction")
            })
            .collect::<Vec<Player>>())
    }

    /// `i` 是 player 的索引，范围从 0 到 `self.tc.n`。
    /// `j` 是 player 的 share 序号，范围从 0 到 `self.weight[i]`。
    ///
    /// 返回该 player 的 share 在 share 向量中的索引；如果越界则返回 None。
    pub fn get_share_index(&self, i: usize, j: usize) -> Option<usize> {
        if j < self.weights[i] {
            Some(self.starting_index[i] + j)
        } else {
            None
        }
    }

    /// NOTE: 传入 RNG 是为了保持函数签名与
    /// `SecretSharingConfig::get_random_eligible_subset_of_players` 兼容，便于用不同子集采样方法
    /// 做 benchmark。
    pub fn get_best_case_eligible_subset_of_players<R: RngCore + CryptoRng>(
        &self,
        _rng: &mut R,
    ) -> Vec<Player> {
        let mut player_and_weights = self.sort_players_by_weight();

        self.pop_eligible_subset(&mut player_and_weights)
    }

    /// NOTE: 传入 RNG 是为了保持函数签名与
    /// `SecretSharingConfig::get_random_eligible_subset_of_players` 兼容，便于用不同子集采样方法
    /// 做 benchmark。
    pub fn get_worst_case_eligible_subset_of_players<R: RngCore + CryptoRng>(
        &self,
        _rng: &mut R,
    ) -> Vec<Player> {
        let mut player_and_weights = self.sort_players_by_weight();

        player_and_weights.reverse();

        self.pop_eligible_subset(&mut player_and_weights)
    }

    /// 计算随机选择的 eligible player 子集的平均大小。
    pub fn get_average_size_of_eligible_subset<R: RngCore + CryptoRng>(
        &self,
        sample_size: usize,
        rng: &mut R,
    ) -> usize {
        let mut average = 0;
        for _ in 0..sample_size {
            average += self.get_random_eligible_subset_of_players(rng).len();
        }
        average / sample_size
    }

    fn sort_players_by_weight(&self) -> Vec<(Player, usize)> {
        // 剩余 player 集合；后续会从中挑选 "capable" 子集。
        let mut player_and_weights = self
            .weights
            .iter()
            .enumerate()
            .map(|(i, w)| (self.get_player(i), *w))
            .collect::<Vec<(Player, usize)>>();

        player_and_weights.sort_by(|a, b| a.1.cmp(&b.1));
        player_and_weights
    }

    fn pop_eligible_subset(&self, player_and_weights: &mut Vec<(Player, usize)>) -> Vec<Player> {
        let mut picked_players = vec![];

        let mut current_weight = 0;
        while current_weight < self.tc.get_threshold() {
            let (player, weight) = player_and_weights.pop().unwrap();

            picked_players.push(player);

            // 重复直到已选择 player 的合计权重足够。
            current_weight += weight;
        }

        picked_players
    }

    /// 便利函数：接收任意类型的切片，并按该配置中的 player 权重对元素分组。
    pub fn group_by_player<T: Clone>(&self, items: &[T]) -> Vec<Vec<T>> {
        self.get_players()
            .into_iter()
            .map(|player| {
                self.get_all_virtual_players(&player)
                    .expect("player is from get_players() so id is in bounds")
                    .into_iter()
                    .map(|virt_player| items[virt_player.get_id()].clone())
                    .collect::<Vec<T>>()
            })
            .collect()
    }
}

impl WeightedConfigBlstrs {
    /// 返回预计算 batch evaluation domain 的引用。
    pub fn get_batch_evaluation_domain(&self) -> &BatchEvaluationDomain {
        self.tc.get_batch_evaluation_domain()
    }

    /// 返回主 evaluation domain 的引用。
    pub fn get_evaluation_domain(&self) -> &EvaluationDomain {
        self.tc.get_evaluation_domain()
    }
}

impl<TC: ThresholdConfig> Display for WeightedConfig<TC> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "weighted/{}-out-of-{}/{}-players",
            self.tc.get_threshold(),
            self.tc.get_total_num_shares(),
            self.num_players
        )
    }
}

impl<TC: ThresholdConfig> traits::TSecretSharingConfig for WeightedConfig<TC> {
    /// 仅用于测试。
    fn get_random_player<R>(&self, rng: &mut R) -> Player
    where
        R: RngCore + CryptoRng,
    {
        Player {
            id: rng.gen_range(0, self.get_total_num_players()),
        }
    }

    fn get_random_eligible_subset_of_players<R>(&self, rng: &mut R) -> Vec<Player>
    where
        R: RngCore,
    {
        // 随机选择的 "capable" player 子集，它们可以重构 secret。
        let mut picked_players = vec![];
        // 剩余 player 集合；后续会从中挑选 "capable" 子集。
        let mut player_and_weights = self
            .weights
            .iter()
            .enumerate()
            .map(|(i, w)| (i, *w))
            .collect::<Vec<(usize, usize)>>();
        let mut current_weight = 0;

        while current_weight < self.tc.get_threshold() {
            // 随机选择一个 player，并把它移动到已选择集合。
            let idx = rng.gen_range(0, player_and_weights.len());
            let (player_id, weight) = player_and_weights[idx];
            picked_players.push(self.get_player(player_id));

            // 从剩余 player 集合中高效移除已选择的 player。
            let len = player_and_weights.len();
            if len > 1 {
                player_and_weights.swap(idx, len - 1);
                player_and_weights.pop();
            }

            // 重复直到已选择 player 的合计权重足够。
            current_weight += weight;
        }

        // println!();
        // println!(
        //     "Returned random capable subset {{ {} }}",
        //     vec_to_str!(picked_players)
        // );
        picked_players
    }

    fn get_total_num_players(&self) -> usize {
        self.num_players
    }

    fn get_total_num_shares(&self) -> usize {
        self.tc.get_total_num_shares()
    }
}

/// 通过 `SK` 现有的非加权 reconstruction 实现，完成 secret `SK` 的 weighted reconstruction。
impl<SK: Reconstructable<ThresholdConfigBlstrs>> Reconstructable<WeightedConfigBlstrs> for SK {
    type ShareValue = Vec<SK::ShareValue>;

    fn reconstruct(
        sc: &WeightedConfigBlstrs,
        shares: &[ShamirShare<Self::ShareValue>],
    ) -> anyhow::Result<Self> {
        let mut flattened_shares = Vec::with_capacity(sc.get_total_weight());

        // println!();
        for (player, sub_shares) in shares {
            // println!(
            //     "Flattening {} share(s) for player {player}",
            //     sub_shares.len()
            // );
            let expected_weight = sc.get_player_weight(player)?;
            ensure!(
                sub_shares.len() == expected_weight,
                "reconstruct: player {} has {} sub-shares but expected weight {}",
                player.id,
                sub_shares.len(),
                expected_weight
            );
            for (pos, share) in sub_shares.iter().enumerate() {
                let virtual_player = sc.get_virtual_player(player, pos)?;

                // println!(
                //     " + Adding share {pos} as virtual player {virtual_player}: {:?}",
                //     share
                // );
                // TODO(Performance): 如果能避免这里的 clone 会更好；当前保留 clone 是为了不改变所有权边界。
                let tuple = (virtual_player, share.clone());
                flattened_shares.push(tuple);
            }
        }

        SK::reconstruct(sc.get_threshold_config(), &flattened_shares)
    }
}

/// 通过 `SK` 现有的非加权 reconstruction 实现，完成 secret `SK` 的 weighted reconstruction。
impl<F: FftField, SK: Reconstructable<ShamirThresholdConfig<F>>>
    Reconstructable<WeightedConfigArkworks<F>> for SK
{
    type ShareValue = Vec<SK::ShareValue>;

    fn reconstruct(
        sc: &WeightedConfigArkworks<F>,
        shares: &[ShamirShare<Self::ShareValue>],
    ) -> anyhow::Result<Self> {
        let mut flattened_shares = Vec::with_capacity(sc.get_total_weight());

        // println!();
        for (player, sub_shares) in shares {
            // println!(
            //     "Flattening {} share(s) for player {player}",
            //     sub_shares.len()
            // );
            let expected_weight = sc.get_player_weight(player)?;
            ensure!(
                sub_shares.len() == expected_weight,
                "reconstruct: player {} has {} sub-shares but expected weight {}",
                player.id,
                sub_shares.len(),
                expected_weight
            );
            for (pos, share) in sub_shares.iter().enumerate() {
                let virtual_player = sc.get_virtual_player(player, pos)?;

                // println!(
                //     " + Adding share {pos} as virtual player {virtual_player}: {:?}",
                //     share
                // );
                // TODO(Performance): 如果能避免这里的 clone 会更好；当前保留 clone 是为了不改变所有权边界。
                let tuple = (virtual_player, share.clone());
                flattened_shares.push(tuple);
            }
        }
        flattened_shares.truncate(sc.get_threshold_weight());

        SK::reconstruct(sc.get_threshold_config(), &flattened_shares)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn bvt() {
        // 1-out-of-1 weighted。
        let wc = WeightedConfigBlstrs::new(1, vec![1]).unwrap();
        assert_eq!(wc.starting_index.len(), 1);
        assert_eq!(wc.starting_index[0], 0);
        assert_eq!(wc.get_virtual_player(&wc.get_player(0), 0).unwrap().id, 0);

        // 1-out-of-2，权重为 2。
        let wc = WeightedConfigBlstrs::new(1, vec![2]).unwrap();
        assert_eq!(wc.starting_index.len(), 1);
        assert_eq!(wc.starting_index[0], 0);
        assert_eq!(wc.get_virtual_player(&wc.get_player(0), 0).unwrap().id, 0);
        assert_eq!(wc.get_virtual_player(&wc.get_player(0), 1).unwrap().id, 1);

        // 1-out-of-2，权重为 1, 1。
        let wc = WeightedConfigBlstrs::new(1, vec![1, 1]).unwrap();
        assert_eq!(wc.starting_index.len(), 2);
        assert_eq!(wc.starting_index[0], 0);
        assert_eq!(wc.starting_index[1], 1);
        assert_eq!(wc.get_virtual_player(&wc.get_player(0), 0).unwrap().id, 0);
        assert_eq!(wc.get_virtual_player(&wc.get_player(1), 0).unwrap().id, 1);

        // 3-out-of-5，其中部分权重为 0。
        let wc = WeightedConfigBlstrs::new(1, vec![0, 0, 0, 2, 2, 2, 0, 0, 0, 3, 3, 3, 0, 0, 0])
            .unwrap();
        assert_eq!(
            vec![0, 0, 0, 0, 2, 4, 6, 6, 6, 6, 9, 12, 15, 15, 15],
            wc.starting_index
        );
        assert_eq!(wc.get_virtual_player(&wc.get_player(3), 0).unwrap().id, 0);
        assert_eq!(wc.get_virtual_player(&wc.get_player(3), 1).unwrap().id, 1);
        assert_eq!(wc.get_virtual_player(&wc.get_player(4), 0).unwrap().id, 2);
        assert_eq!(wc.get_virtual_player(&wc.get_player(4), 1).unwrap().id, 3);
        assert_eq!(wc.get_virtual_player(&wc.get_player(5), 0).unwrap().id, 4);
        assert_eq!(wc.get_virtual_player(&wc.get_player(5), 1).unwrap().id, 5);
        assert_eq!(wc.get_virtual_player(&wc.get_player(9), 0).unwrap().id, 6);
        assert_eq!(wc.get_virtual_player(&wc.get_player(9), 1).unwrap().id, 7);
        assert_eq!(wc.get_virtual_player(&wc.get_player(9), 2).unwrap().id, 8);
        assert_eq!(wc.get_virtual_player(&wc.get_player(10), 0).unwrap().id, 9);
        assert_eq!(wc.get_virtual_player(&wc.get_player(10), 1).unwrap().id, 10);
        assert_eq!(wc.get_virtual_player(&wc.get_player(10), 2).unwrap().id, 11);
        assert_eq!(wc.get_virtual_player(&wc.get_player(11), 0).unwrap().id, 12);
        assert_eq!(wc.get_virtual_player(&wc.get_player(11), 1).unwrap().id, 13);
        assert_eq!(wc.get_virtual_player(&wc.get_player(11), 2).unwrap().id, 14);
    }

    #[test]
    fn test_get_virtual_player_j_out_of_bounds() {
        // player 0 的权重为 2，因此 j=2 应返回 Err。
        let wc = WeightedConfigBlstrs::new(1, vec![2, 3]).unwrap();
        let player0 = wc.get_player(0);
        assert!(wc.get_virtual_player(&player0, 0).is_ok());
        assert!(wc.get_virtual_player(&player0, 1).is_ok());
        let err = wc.get_virtual_player(&player0, 2).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("out of bounds"),
            "unexpected error message: {msg}"
        );
    }

    #[test]
    fn test_get_virtual_player_player_id_out_of_bounds() {
        let wc = WeightedConfigBlstrs::new(1, vec![2, 3]).unwrap();
        let bogus_player = Player { id: 99 };
        let err = wc.get_virtual_player(&bogus_player, 0).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("out of bounds"),
            "unexpected error message: {msg}"
        );
    }
}
