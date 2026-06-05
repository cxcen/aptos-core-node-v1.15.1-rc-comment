// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use crate::{ObjectPool, TransactionGenerator, TransactionGeneratorCreator};
use aptos_sdk::{
    move_types::account_address::AccountAddress,
    transaction_builder::{aptos_stdlib, TransactionFactory},
    types::{chain_id::ChainId, transaction::SignedTransaction, LocalAccount},
};
use rand::{
    distributions::{Distribution, Standard},
    prelude::SliceRandom,
    rngs::StdRng,
    Rng, RngCore, SeedableRng,
};
use std::{
    cmp::{max, min},
    sync::Arc,
};

pub enum SamplingMode {
    /// 使用 `BasicSampler`，每次从地址池随机抽样，样本立即可再次被选中。
    Basic,
    /// 使用 `BurnAndRecycleSampler`，按子池分批消耗后再洗牌回收，降低同区块冲突。
    BurnAndRecycle(usize),
}

/// 定义如何从共享池中抽取指定数量样本。
pub trait Sampler<T>: Send + Sync {
    fn sample_from_pool(
        &mut self,
        rng: &mut StdRng,
        pool: &mut Vec<T>,
        num_samples: usize,
    ) -> Vec<T>;
}

/// 立即放回样本的随机采样器。
///
/// 该模式适合普通 P2P transfer 压测，但可能在同一区块内多次命中同一地址，产生资源冲突。
pub struct BasicSampler {}

impl BasicSampler {
    fn new() -> Self {
        Self {}
    }
}

impl<T: Clone + Send + Sync> Sampler<T> for BasicSampler {
    fn sample_from_pool(
        &mut self,
        rng: &mut StdRng,
        pool: &mut Vec<T>,
        num_samples: usize,
    ) -> Vec<T> {
        let mut samples = Vec::with_capacity(num_samples);
        let num_available = pool.len();
        for _ in 0..num_samples {
            let idx = rng.gen_range(0, num_available);
            samples.push(pool[idx].clone());
        }
        samples
    }
}

/// 分批消耗后再回收的采样器。
///
/// 地址池被划分为若干子池；样本在当前轮被消耗后先进入 `to_be_replaced`，直到池被取空，
/// 再按子池内部洗牌并回填。例如初始池为 `[I, J, K, X, Y, Z]` 且
/// `replace_batch_size=3` 时，前 6 次采样会消耗两个子池；第 7 次采样前分别洗牌
/// `{I, J, K}` 与 `{X, Y, Z}` 并重新放回。
///
/// 当存在至少两个不小于 block size 的子池时，该行为有助于生成不冲突的 coin transfer 批次。
pub struct BurnAndRecycleSampler<T> {
    /// 所有子池连续存放在同一个 Vec 中：
    /// `item_pool[segment_size * x..segment_size * (x+1)]` 表示第 x 个子池。
    to_be_replaced: Vec<T>,
    sub_pool_size: usize,
}

impl<T: Clone + Send + Sync> BurnAndRecycleSampler<T> {
    fn new(replace_batch_size: usize) -> Self {
        Self {
            to_be_replaced: vec![],
            sub_pool_size: replace_batch_size,
        }
    }

    fn sample_one_from_pool(&mut self, rng: &mut StdRng, pool: &mut Vec<T>) -> T {
        if pool.is_empty() {
            let num_addresses = self.to_be_replaced.len();
            for replace_batch_start in (0..num_addresses).step_by(self.sub_pool_size) {
                let end = min(replace_batch_start + self.sub_pool_size, num_addresses);
                self.to_be_replaced[replace_batch_start..end].shuffle(rng);
            }
            for _ in 0..num_addresses {
                pool.push(self.to_be_replaced.pop().unwrap());
            }
        }
        let sample = pool.pop().unwrap();
        self.to_be_replaced.push(sample.clone());
        sample
    }
}

impl<T: Clone + Send + Sync> Sampler<T> for BurnAndRecycleSampler<T> {
    fn sample_from_pool(
        &mut self,
        rng: &mut StdRng,
        pool: &mut Vec<T>,
        num_samples: usize,
    ) -> Vec<T> {
        (0..num_samples)
            .map(|_| self.sample_one_from_pool(rng, pool))
            .collect()
    }
}

#[test]
fn test_burn_and_recycle_sampler() {
    use std::collections::HashSet;
    let mut rng = StdRng::from_entropy();
    let mut sampler = BurnAndRecycleSampler::new(3);
    let mut pool: Vec<u8> = (0..8).collect();
    let samples = (0..16)
        .map(|_| sampler.sample_one_from_pool(&mut rng, &mut pool))
        .collect::<Vec<_>>();
    // `samples[0..3]` 和 `samples[8..11]` 是子池 0 的两次排列。
    assert_eq!(
        samples[0..3].iter().collect::<HashSet<_>>(),
        samples[8..11].iter().collect::<HashSet<_>>()
    );
    // `samples[3..6]` 和 `samples[11..14]` 是子池 1 的两次排列。
    assert_eq!(
        samples[3..6].iter().collect::<HashSet<_>>(),
        samples[11..14].iter().collect::<HashSet<_>>()
    );
    // `samples[6..8]` 和 `samples[14..16]` 是尾部不足一个完整子池的两次排列。
    assert_eq!(
        samples[6..8].iter().collect::<HashSet<_>>(),
        samples[14..16].iter().collect::<HashSet<_>>()
    );
}

pub struct P2PTransactionGenerator {
    rng: StdRng,
    send_amount: u64,
    txn_factory: TransactionFactory,
    all_addresses: Arc<ObjectPool<AccountAddress>>,
    sampler: Box<dyn Sampler<AccountAddress>>,
    invalid_transaction_ratio: usize,
    use_fa_transfer: bool,
    use_txn_payload_v2_format: bool,
    use_orderless_transactions: bool,
}

impl P2PTransactionGenerator {
    pub fn new(
        rng: StdRng,
        send_amount: u64,
        txn_factory: TransactionFactory,
        all_addresses: Arc<ObjectPool<AccountAddress>>,
        invalid_transaction_ratio: usize,
        use_fa_transfer: bool,
        sampler: Box<dyn Sampler<AccountAddress>>,
        use_txn_payload_v2_format: bool,
        use_orderless_transactions: bool,
    ) -> Self {
        Self {
            rng,
            send_amount,
            txn_factory,
            all_addresses,
            sampler,
            invalid_transaction_ratio,
            use_fa_transfer,
            use_txn_payload_v2_format,
            use_orderless_transactions,
        }
    }

    fn gen_single_txn(
        &self,
        from: &LocalAccount,
        to: &AccountAddress,
        num_coins: u64,
        txn_factory: &TransactionFactory,
        rng: &mut impl Rng,
        use_txn_payload_v2_format: bool,
        use_orderless_transactions: bool,
    ) -> SignedTransaction {
        from.sign_with_transaction_builder(
            if self.use_fa_transfer {
                txn_factory
                    .payload(aptos_stdlib::aptos_account_fungible_transfer_only(
                        *to, num_coins,
                    ))
                    .upgrade_payload_with_rng(
                        rng,
                        use_txn_payload_v2_format,
                        use_orderless_transactions,
                    )
            } else {
                txn_factory
                    .payload(aptos_stdlib::aptos_coin_transfer(*to, num_coins))
                    .upgrade_payload_with_rng(
                        rng,
                        use_txn_payload_v2_format,
                        use_orderless_transactions,
                    )
            },
        )
    }

    fn generate_invalid_transaction(
        &mut self,
        rng: &mut StdRng,
        sender: &LocalAccount,
        receiver: &AccountAddress,
        reqs: &[SignedTransaction],
    ) -> SignedTransaction {
        let invalid_account = LocalAccount::generate(rng);
        let invalid_address = invalid_account.address();
        match Standard.sample(rng) {
            InvalidTransactionType::ChainId => {
                let txn_factory = &self.txn_factory.clone().with_chain_id(ChainId::new(255));
                self.gen_single_txn(
                    sender,
                    receiver,
                    self.send_amount,
                    txn_factory,
                    rng,
                    false,
                    false,
                )
            },
            InvalidTransactionType::Sender => self.gen_single_txn(
                &invalid_account,
                receiver,
                self.send_amount,
                &self.txn_factory,
                rng,
                false,
                false,
            ),
            InvalidTransactionType::Receiver => self.gen_single_txn(
                sender,
                &invalid_address,
                self.send_amount,
                &self.txn_factory,
                rng,
                false,
                false,
            ),
            InvalidTransactionType::Duplication => {
                // 如果这是批次内第一笔交易，则退回生成错误 chain id 的无效交易；
                // 否则直接复制一笔已有有效交易，制造重复提交。
                if reqs.is_empty() {
                    let txn_factory = &self.txn_factory.clone().with_chain_id(ChainId::new(255));
                    self.gen_single_txn(
                        sender,
                        receiver,
                        self.send_amount,
                        txn_factory,
                        rng,
                        false,
                        false,
                    )
                } else {
                    let random_index = rng.gen_range(0, reqs.len());
                    reqs[random_index].clone()
                }
            },
        }
    }
}

#[derive(Debug)]
enum InvalidTransactionType {
    /// 使用错误 chain id 的无效交易。
    ChainId,
    /// sender 未上链的无效交易。
    Sender,
    /// receiver 未上链的无效交易。
    Receiver,
    /// 复制批次中已有交易形成重复交易。
    Duplication,
}

impl Distribution<InvalidTransactionType> for Standard {
    fn sample<R: RngCore + ?Sized>(&self, rng: &mut R) -> InvalidTransactionType {
        match rng.gen_range(0, 4) {
            0 => InvalidTransactionType::ChainId,
            1 => InvalidTransactionType::Sender,
            2 => InvalidTransactionType::Receiver,
            _ => InvalidTransactionType::Duplication,
        }
    }
}

impl TransactionGenerator for P2PTransactionGenerator {
    fn generate_transactions(
        &mut self,
        account: &LocalAccount,
        num_to_create: usize,
    ) -> Vec<SignedTransaction> {
        let mut requests = Vec::with_capacity(num_to_create);
        let invalid_size = if self.invalid_transaction_ratio != 0 {
            // 启用无效交易混合时，每个批次至少放入 1 笔无效交易。
            max(1, self.invalid_transaction_ratio / 100)
        } else {
            0
        };
        let mut num_valid_tx = num_to_create * (1 - invalid_size);

        let receivers: Vec<AccountAddress> = {
            let mut all_addrs = self.all_addresses.write_view();
            self.sampler
                .sample_from_pool(&mut self.rng, all_addrs.as_mut(), num_to_create)
        };

        assert!(
            receivers.len() >= num_to_create,
            "failed: {} >= {}",
            receivers.len(),
            num_to_create
        );
        let mut rng = self.rng.clone();
        for i in 0..num_to_create {
            let receiver = receivers.get(i).expect("all_addresses can't be empty");
            let request = if num_valid_tx > 0 {
                num_valid_tx -= 1;
                self.gen_single_txn(
                    account,
                    receiver,
                    self.send_amount,
                    &self.txn_factory,
                    &mut rng,
                    self.use_txn_payload_v2_format,
                    self.use_orderless_transactions,
                )
            } else {
                self.generate_invalid_transaction(&mut rng, account, receiver, &requests)
            };
            requests.push(request);
        }
        requests
    }
}

pub struct P2PTransactionGeneratorCreator {
    txn_factory: TransactionFactory,
    amount: u64,
    all_addresses: Arc<ObjectPool<AccountAddress>>,
    invalid_transaction_ratio: usize,
    use_fa_transfer: bool,
    sampling_mode: SamplingMode,
    use_txn_payload_v2_format: bool,
    use_orderless_transactions: bool,
}

impl P2PTransactionGeneratorCreator {
    pub fn new(
        txn_factory: TransactionFactory,
        amount: u64,
        all_addresses: Arc<ObjectPool<AccountAddress>>,
        invalid_transaction_ratio: usize,
        use_fa_transfer: bool,
        sampling_mode: SamplingMode,
        use_txn_payload_v2_format: bool,
        use_orderless_transactions: bool,
    ) -> Self {
        let mut rng = StdRng::from_entropy();
        all_addresses.shuffle(&mut rng);

        Self {
            txn_factory,
            amount,
            all_addresses,
            invalid_transaction_ratio,
            use_fa_transfer,
            sampling_mode,
            use_txn_payload_v2_format,
            use_orderless_transactions,
        }
    }
}

impl TransactionGeneratorCreator for P2PTransactionGeneratorCreator {
    fn create_transaction_generator(&self) -> Box<dyn TransactionGenerator> {
        let rng = StdRng::from_entropy();
        let sampler: Box<dyn Sampler<AccountAddress>> = match self.sampling_mode {
            SamplingMode::Basic => Box::new(BasicSampler::new()),
            SamplingMode::BurnAndRecycle(recycle_batch_size) => {
                Box::new(BurnAndRecycleSampler::new(recycle_batch_size))
            },
        };
        Box::new(P2PTransactionGenerator::new(
            rng,
            self.amount,
            self.txn_factory.clone(),
            self.all_addresses.clone(),
            self.invalid_transaction_ratio,
            self.use_fa_transfer,
            sampler,
            self.use_txn_payload_v2_format,
            self.use_orderless_transactions,
        ))
    }
}
