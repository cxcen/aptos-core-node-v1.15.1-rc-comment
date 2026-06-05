// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{ObjectPool, TransactionGenerator, TransactionGeneratorCreator};
use aptos_sdk::types::{transaction::SignedTransaction, LocalAccount};
use rand::{rngs::StdRng, SeedableRng};
use std::sync::Arc;

/// 为内部交易生成器提供一次性 sender account 的 wrapper。
///
/// 默认压测通常让一个账户连续发 5 到 20 笔交易；该 wrapper 改为从共享账户池中取出账户，
/// 每个账户只生成一笔交易。取出的账户可选地放入目标池，支持多阶段 workflow 中的账户传递。
/// 对没有目标池的场景，账户会被“burn” 掉，避免失败时 sequence number 未更新而再次复用。
pub struct AccountsPoolWrapperGenerator {
    rng: StdRng,
    generator: Box<dyn TransactionGenerator>,
    source_accounts_pool: Arc<ObjectPool<LocalAccount>>,
    destination_accounts_pool: Option<Arc<ObjectPool<LocalAccount>>>,
}

impl AccountsPoolWrapperGenerator {
    pub fn new(
        rng: StdRng,
        generator: Box<dyn TransactionGenerator>,
        source_accounts_pool: Arc<ObjectPool<LocalAccount>>,
        destination_accounts_pool: Option<Arc<ObjectPool<LocalAccount>>>,
    ) -> Self {
        Self {
            rng,
            generator,
            source_accounts_pool,
            destination_accounts_pool,
        }
    }
}

impl TransactionGenerator for AccountsPoolWrapperGenerator {
    fn generate_transactions(
        &mut self,
        _account: &LocalAccount,
        num_to_create: usize,
    ) -> Vec<SignedTransaction> {
        let accounts_to_use =
            self.source_accounts_pool
                .take_from_pool(num_to_create, true, &mut self.rng);
        if accounts_to_use.is_empty() {
            return Vec::new();
        }
        let txns = accounts_to_use
            .iter()
            .flat_map(|account| self.generator.generate_transactions(account, 1))
            .collect();
        if let Some(destination_accounts_pool) = &self.destination_accounts_pool {
            destination_accounts_pool.add_to_pool(accounts_to_use);
        }
        txns
    }
}

pub struct AccountsPoolWrapperCreator {
    creator: Box<dyn TransactionGeneratorCreator>,
    source_accounts_pool: Arc<ObjectPool<LocalAccount>>,
    destination_accounts_pool: Option<Arc<ObjectPool<LocalAccount>>>,
}

impl AccountsPoolWrapperCreator {
    pub fn new(
        creator: Box<dyn TransactionGeneratorCreator>,
        source_accounts_pool: Arc<ObjectPool<LocalAccount>>,
        destination_accounts_pool: Option<Arc<ObjectPool<LocalAccount>>>,
    ) -> Self {
        Self {
            creator,
            source_accounts_pool,
            destination_accounts_pool,
        }
    }
}

impl TransactionGeneratorCreator for AccountsPoolWrapperCreator {
    fn create_transaction_generator(&self) -> Box<dyn TransactionGenerator> {
        Box::new(AccountsPoolWrapperGenerator::new(
            StdRng::from_entropy(),
            self.creator.create_transaction_generator(),
            self.source_accounts_pool.clone(),
            self.destination_accounts_pool.clone(),
        ))
    }
}
