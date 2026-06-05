// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    counters::{TXN_DEDUP_FILTERED, TXN_DEDUP_SECONDS},
    transaction_deduper::TransactionDeduper,
};
use aptos_experimental_runtimes::thread_manager::optimal_min_len;
use aptos_types::transaction::SignedTransaction;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};

/// TransactionDeduper 的一个实现。重复过滤使用 (raw_txn.hash(), authenticator) 这组值。
/// 由于去重发生在签名验证和 transaction prologue 检查之前，因此 hash 和签名都需要参与判断。
/// （例如，一个无效 transaction 可能包含互不相关的 txn 和签名。）如果这些检查预先完成，
/// 则只需要 txn hash 或签名中的一个即可。
///
/// 这里的输入是 block preparation 阶段已经收集到的 `SignedTransaction` 列表，而不是
/// mempool 的完整候选池；它只删除同一输入中完全相同的交易签名组合，并保留第一次出现的顺序。
/// 对于只有 sender/replay protector 相同、但 hash 或 authenticator 不同的交易，后续 VM/prologue
/// 仍必须按 block 中的顺序处理。也就是说，去重是执行前的局部 CPU 优化，不能替代共识排序、
/// 签名验证或已排序 block 的执行义务。
///
/// 该实现会尽量避开最昂贵的操作，或将其并行化。步骤如下：
/// 1. 标记可能重复项（顺序执行）：借助辅助 HashMap，将具有 2 个或更多相同 (sender, seq_no)
///    对的 transaction 标记为可能重复项。如果没有可能重复项，直接返回原始 transactions。
/// 2. 计算 txn hashes（并行执行）：为所有可能重复项计算 txn hash。这是成本较高的操作。
/// 3. 过滤重复项（顺序执行）：借助辅助 HashSet，以及上一步计算出的 txn hashes 和签名，
///    过滤真正重复的 transactions。
///
/// 未来可能的优化：
/// a. 第 1 步中的可能重复项彼此独立，因此可以独立分组，并在第 3 步中并行执行。
/// b. validator 内部很多位置都会计算 txn hashes。按 txn 建立 hash 缓存可以加速去重或后续操作。
/// c. 如果签名验证移动到去重之前，则判断重复项时只需要匹配签名，而不需要匹配 hash。
pub(crate) struct TxnHashAndAuthenticatorDeduper {}

impl TransactionDeduper for TxnHashAndAuthenticatorDeduper {
    fn dedup(&self, transactions: Vec<SignedTransaction>) -> Vec<SignedTransaction> {
        let _timer = TXN_DEDUP_SECONDS.start_timer();
        let mut seen = HashMap::new();
        let mut is_possible_duplicate = false;
        let mut possible_duplicates = vec![false; transactions.len()];
        for (i, txn) in transactions.iter().enumerate() {
            match seen.get(&(txn.sender(), txn.replay_protector())) {
                None => {
                    seen.insert((txn.sender(), txn.replay_protector()), i);
                },
                Some(first_index) => {
                    is_possible_duplicate = true;
                    possible_duplicates[*first_index] = true;
                    possible_duplicates[i] = true;
                },
            }
        }
        if !is_possible_duplicate {
            TXN_DEDUP_FILTERED.observe(0 as f64);
            return transactions;
        }

        let num_txns = transactions.len();

        let hash_and_authenticators: Vec<_> = possible_duplicates
            .into_par_iter()
            .zip(&transactions)
            .with_min_len(optimal_min_len(num_txns, 48))
            .map(|(need_hash, txn)| match need_hash {
                true => Some((txn.committed_hash(), txn.authenticator())),
                false => None,
            })
            .collect();

        // TODO: 可能可以并行化。参见 struct 注释。
        let mut seen_hashes = HashSet::new();
        let mut num_duplicates: usize = 0;
        let filtered: Vec<_> = hash_and_authenticators
            .into_iter()
            .zip(transactions)
            .filter_map(|(maybe_hash, txn)| match maybe_hash {
                None => Some(txn),
                Some(hash_and_authenticator) => {
                    if seen_hashes.insert(hash_and_authenticator) {
                        Some(txn)
                    } else {
                        num_duplicates += 1;
                        None
                    }
                },
            })
            .collect();

        TXN_DEDUP_FILTERED.observe(num_duplicates as f64);
        filtered
    }
}

impl TxnHashAndAuthenticatorDeduper {
    pub fn new() -> Self {
        Self {}
    }
}

// TODO[Orderless]: 生成带 nonce 的 transaction 时，也需要同步更新这些测试。
#[cfg(test)]
mod tests {
    use crate::{
        transaction_deduper::TransactionDeduper,
        txn_hash_and_authenticator_deduper::TxnHashAndAuthenticatorDeduper,
    };
    use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
    use aptos_keygen::KeyGen;
    use aptos_types::{
        chain_id::ChainId,
        transaction::{
            EntryFunction, RawTransaction, ReplayProtector, Script, SignedTransaction,
            TransactionExecutable,
        },
        utility_coin::AptosCoinType,
        CoinType,
    };
    use move_core_types::{account_address::AccountAddress, ident_str, language_storage::ModuleId};
    use std::time::Instant;

    struct Account {
        addr: AccountAddress,
        /// 该账户当前使用的私钥。
        pub privkey: Ed25519PrivateKey,
        /// 该账户当前使用的公钥。
        pub pubkey: Ed25519PublicKey,
    }

    impl Account {
        pub fn new() -> Self {
            let (privkey, pubkey) = KeyGen::from_os_rng().generate_ed25519_keypair();
            Self::with_keypair(privkey, pubkey)
        }

        pub fn with_keypair(privkey: Ed25519PrivateKey, pubkey: Ed25519PublicKey) -> Self {
            let addr = aptos_types::account_address::from_public_key(&pubkey);
            Account {
                addr,
                privkey,
                pubkey,
            }
        }
    }

    fn raw_txn(
        executable: TransactionExecutable,
        sender: AccountAddress,
        replay_protector: ReplayProtector,
        gas_unit_price: u64,
    ) -> RawTransaction {
        RawTransaction::new_txn(
            sender,
            replay_protector,
            executable,
            None,
            500_000,
            gas_unit_price,
            0,
            ChainId::new(10),
        )
    }

    fn empty_txn(sender: AccountAddress, seq_num: u64, gas_unit_price: u64) -> RawTransaction {
        let executable = TransactionExecutable::Script(Script::new(vec![], vec![], vec![]));
        raw_txn(
            executable,
            sender,
            ReplayProtector::SequenceNumber(seq_num),
            gas_unit_price,
        )
    }

    fn peer_to_peer_txn(
        sender: AccountAddress,
        receiver: AccountAddress,
        seq_num: u64,
        gas_unit_price: u64,
    ) -> RawTransaction {
        let entry_func = EntryFunction::new(
            ModuleId::new(AccountAddress::ONE, ident_str!("coin").to_owned()),
            ident_str!("transfer").to_owned(),
            vec![AptosCoinType::type_tag()],
            vec![
                bcs::to_bytes(&receiver).unwrap(),
                bcs::to_bytes(&1).unwrap(),
            ],
        );
        let executable = TransactionExecutable::EntryFunction(entry_func);
        raw_txn(
            executable,
            sender,
            ReplayProtector::SequenceNumber(seq_num),
            gas_unit_price,
        )
    }

    fn block(refs: Vec<&SignedTransaction>) -> Vec<SignedTransaction> {
        refs.into_iter().cloned().collect()
    }

    #[test]
    fn test_single_txn() {
        let deduper = TxnHashAndAuthenticatorDeduper::new();

        let sender = Account::new();
        let txn = empty_txn(sender.addr, 0, 100)
            .sign(&sender.privkey, sender.pubkey)
            .unwrap()
            .into_inner();
        let txns = vec![txn];
        let deduped_txns = deduper.dedup(txns.clone());
        assert_eq!(txns.len(), deduped_txns.len());
        assert_eq!(txns, deduped_txns);
    }

    #[test]
    fn test_single_duplicate() {
        let deduper = TxnHashAndAuthenticatorDeduper::new();

        let sender = Account::new();
        let txn = empty_txn(sender.addr, 0, 100)
            .sign(&sender.privkey, sender.pubkey)
            .unwrap()
            .into_inner();
        let txns = block(vec![&txn, &txn]);
        let expected = block(vec![&txn]);
        let deduped_txns = deduper.dedup(txns);
        assert_eq!(expected.len(), deduped_txns.len());
        assert_eq!(expected, deduped_txns);
    }

    #[test]
    fn test_repeated_sequence_number() {
        let deduper = TxnHashAndAuthenticatorDeduper::new();

        let sender = Account::new();
        let receiver = Account::new();

        let txn_0a = empty_txn(sender.addr, 0, 100)
            .sign(&sender.privkey, sender.pubkey.clone())
            .unwrap()
            .into_inner();
        // 不同 transaction，但 sender 和 sequence number 相同；不应被过滤。
        let txn_0b = peer_to_peer_txn(sender.addr, receiver.addr, 0, 100)
            .sign(&sender.privkey, sender.pubkey)
            .unwrap()
            .into_inner();
        let txns = block(vec![&txn_0a, &txn_0b, &txn_0a]);
        let expected = block(vec![&txn_0a, &txn_0b]);
        let deduped_txns = deduper.dedup(txns);
        assert_eq!(expected.len(), deduped_txns.len());
        assert_eq!(expected, deduped_txns);
    }

    #[test]
    fn test_bad_signer() {
        let deduper = TxnHashAndAuthenticatorDeduper::new();

        let sender = Account::new();
        let bad_signer = Account::new();

        // 由错误 signer（不是 sender）签名的 transaction。
        let txn_0a = empty_txn(sender.addr, 0, 100)
            .sign(&bad_signer.privkey, bad_signer.pubkey.clone())
            .unwrap()
            .into_inner();
        // 同一 transaction，但由正确 signer（sender）签名；不应被过滤。
        let txn_0b = empty_txn(sender.addr, 0, 100)
            .sign(&sender.privkey, sender.pubkey.clone())
            .unwrap()
            .into_inner();
        let txns = block(vec![&txn_0a, &txn_0b]);
        let deduped_txns = deduper.dedup(txns.clone());
        assert_eq!(txns.len(), deduped_txns.len());
        assert_eq!(txns, deduped_txns);
    }

    // perf 测试只是简单微基准，只输出结果，不检查回归。
    static PERF_TXN_PER_BLOCK: usize = 10_000;

    fn measure_dedup_time(
        deduper: TxnHashAndAuthenticatorDeduper,
        txns: Vec<SignedTransaction>,
    ) -> f64 {
        let start = Instant::now();
        let mut iterations = 0;
        loop {
            deduper.dedup(txns.clone());
            iterations += 1;
            if iterations % 100 == 0 && start.elapsed().as_millis() > 2000 {
                break;
            }
        }
        let elapsed = start.elapsed();
        println!(
            "elapsed: {}, iterations: {}, time per iteration: {}",
            elapsed.as_secs_f64(),
            iterations,
            elapsed.as_secs_f64() / iterations as f64,
        );
        elapsed.as_secs_f64() / iterations as f64
    }

    #[test]
    fn test_performance_unique_empty_txns() {
        let deduper = TxnHashAndAuthenticatorDeduper::new();

        let sender = Account::new();
        let txns: Vec<_> = (0..PERF_TXN_PER_BLOCK)
            .map(|i| {
                empty_txn(sender.addr, i as u64, 100)
                    .sign(&sender.privkey, sender.pubkey.clone())
                    .unwrap()
                    .into_inner()
            })
            .collect();
        let deduped_txns = deduper.dedup(txns.clone());
        assert_eq!(txns.len(), deduped_txns.len());
        assert_eq!(txns, deduped_txns);

        measure_dedup_time(deduper, txns);
    }

    #[test]
    fn test_performance_duplicate_empty_txns() {
        let deduper = TxnHashAndAuthenticatorDeduper::new();

        let sender = Account::new();
        let txn = empty_txn(sender.addr, 0, 100)
            .sign(&sender.privkey, sender.pubkey)
            .unwrap()
            .into_inner();
        let txns: Vec<_> = std::iter::repeat_n(txn.clone(), PERF_TXN_PER_BLOCK).collect();
        let expected = block(vec![&txn]);
        let deduped_txns = deduper.dedup(txns.clone());
        assert_eq!(expected.len(), deduped_txns.len());
        assert_eq!(expected, deduped_txns);

        measure_dedup_time(deduper, txns);
    }

    #[test]
    fn test_performance_unique_p2p_txns() {
        let deduper = TxnHashAndAuthenticatorDeduper::new();

        let sender = Account::new();
        let receiver = Account::new();
        let txns: Vec<_> = (0..PERF_TXN_PER_BLOCK)
            .map(|i| {
                peer_to_peer_txn(sender.addr, receiver.addr, i as u64, 100)
                    .sign(&sender.privkey, sender.pubkey.clone())
                    .unwrap()
                    .into_inner()
            })
            .collect();
        let deduped_txns = deduper.dedup(txns.clone());
        assert_eq!(txns.len(), deduped_txns.len());
        assert_eq!(txns, deduped_txns);

        measure_dedup_time(deduper, txns);
    }

    #[test]
    fn test_performance_duplicate_p2p_txns() {
        let deduper = TxnHashAndAuthenticatorDeduper::new();

        let sender = Account::new();
        let receiver = Account::new();
        let txn = peer_to_peer_txn(sender.addr, receiver.addr, 0, 100)
            .sign(&sender.privkey, sender.pubkey)
            .unwrap()
            .into_inner();
        let txns: Vec<_> = std::iter::repeat_n(txn.clone(), PERF_TXN_PER_BLOCK).collect();
        let expected = block(vec![&txn]);
        let deduped_txns = deduper.dedup(txns.clone());
        assert_eq!(expected.len(), deduped_txns.len());
        assert_eq!(expected, deduped_txns);

        measure_dedup_time(deduper, txns);
    }
}
