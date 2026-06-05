// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transaction_shuffler::use_case_aware::{
    types::{InputIdx, OutputIdx},
    utils::StrictMap,
    Config,
};
use aptos_types::transaction::use_case::{UseCaseAwareTransaction, UseCaseKey};
use move_core_types::account_address::AccountAddress;
use std::{
    collections::{hash_map, BTreeMap, HashMap, VecDeque},
    fmt::Debug,
};

/// 优先队列使用的 key。
///
/// key 中包含 txn 的输入索引，保证 use case 队列或 account 队列中不会出现相同
/// `DelayKey`。当 `try_delay_till` 相同，输入更早的 txn 优先。
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct DelayKey {
    try_delay_till: OutputIdx,
    input_idx: InputIdx,
}

impl DelayKey {
    fn new(try_delay_till: OutputIdx, input_idx: InputIdx) -> Self {
        Self {
            try_delay_till,
            input_idx,
        }
    }
}

impl Debug for DelayKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DelayKey({}, {})", self.try_delay_till, self.input_idx)
    }
}

struct TxnWithInputIdx<Txn> {
    input_idx: InputIdx,
    txn: Txn,
}

impl<Txn> Debug for TxnWithInputIdx<Txn>
where
    Txn: Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Txn({}: {:?})", self.input_idx, self.txn)
    }
}

#[derive(Debug)]
struct Account<Txn> {
    try_delay_till: OutputIdx,
    /// 队首 txn 的 `input_idx`。当 txns 队列为空时，保留最后一个出队 txn 的值，
    /// 用于 placeholder 的稳定排序。
    input_idx: InputIdx,
    txns: VecDeque<TxnWithInputIdx<Txn>>,
}

impl<Txn> Account<Txn>
where
    Txn: UseCaseAwareTransaction,
{
    fn new_with_txn(try_delay_till: OutputIdx, input_idx: InputIdx, txn: Txn) -> Self {
        let txns = vec![TxnWithInputIdx { input_idx, txn }].into();
        Self {
            try_delay_till,
            input_idx,
            txns,
        }
    }

    fn new_empty(try_delay_till: OutputIdx, input_idx: InputIdx) -> Self {
        Self {
            try_delay_till,
            input_idx,
            txns: VecDeque::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.txns.is_empty()
    }

    fn delay_key(&self) -> DelayKey {
        DelayKey {
            try_delay_till: self.try_delay_till,
            input_idx: self.input_idx,
        }
    }

    fn expect_first_txn(&self) -> &TxnWithInputIdx<Txn> {
        self.txns.front().expect("Must exist.")
    }

    fn expect_use_case_key(&self) -> UseCaseKey {
        self.expect_first_txn().txn.parse_use_case()
    }

    fn queue_txn(&mut self, input_idx: InputIdx, txn: Txn) {
        if let Some(last_txn) = self.txns.back() {
            assert!(last_txn.input_idx < input_idx);
        } else {
            self.input_idx = input_idx;
        }
        self.txns.push_back(TxnWithInputIdx { input_idx, txn });
    }

    fn expect_dequeue_txn(&mut self) -> TxnWithInputIdx<Txn> {
        let txn = self.txns.pop_front().expect("Must exist.");
        if let Some(next_txn) = self.txns.front() {
            self.input_idx = next_txn.input_idx;
        }
        txn
    }

    fn update_try_delay_till(&mut self, try_delay_till: OutputIdx) {
        self.try_delay_till = try_delay_till;
    }
}

#[derive(Debug)]
struct UseCase {
    try_delay_till: OutputIdx,
    /// 队首 account 的 `input_idx`。当 accounts 队列为空时，保留最后一个移除 account
    /// 的值，用于 placeholder 的稳定排序。
    input_idx: InputIdx,
    account_by_delay: BTreeMap<DelayKey, AccountAddress>,
}

impl UseCase {
    fn new_empty(try_delay_till: OutputIdx, input_idx: InputIdx) -> Self {
        Self {
            try_delay_till,
            input_idx,
            account_by_delay: BTreeMap::new(),
        }
    }

    fn new_with_account<Txn>(
        try_delay_till: OutputIdx,
        address: AccountAddress,
        account: &Account<Txn>,
    ) -> Self
    where
        Txn: UseCaseAwareTransaction,
    {
        let mut account_by_delay = BTreeMap::new();
        account_by_delay.strict_insert(account.delay_key(), address);
        Self {
            try_delay_till,
            input_idx: account.input_idx,
            account_by_delay,
        }
    }

    fn is_empty(&self) -> bool {
        self.account_by_delay.is_empty()
    }

    fn delay_key(&self) -> DelayKey {
        // 如果队首 account 比 use case 本身更晚 ready，则以 account 的时间为准。
        let try_delay_till = std::cmp::max(
            self.try_delay_till,
            self.account_by_delay
                .first_key_value()
                .map_or(0, |(k, _)| k.try_delay_till),
        );

        DelayKey {
            try_delay_till,
            input_idx: self.input_idx,
        }
    }

    /// 弹出队首 account；如果不存在则 panic，并返回该 entry 的 `DelayKey` 和地址。
    fn expect_pop_head_account(&mut self) -> (DelayKey, AccountAddress) {
        let (account_delay_key, address) = self.account_by_delay.pop_first().expect("Must exist.");
        if let Some((next_account_delay_key, _)) = self.account_by_delay.first_key_value() {
            self.input_idx = next_account_delay_key.input_idx;
        }
        (account_delay_key, address)
    }

    fn update_try_delay_till(&mut self, try_delay_till: OutputIdx) {
        self.try_delay_till = try_delay_till;
    }

    fn add_account<Txn>(&mut self, address: AccountAddress, account: &Account<Txn>)
    where
        Txn: UseCaseAwareTransaction,
    {
        let account_delay_key = account.delay_key();
        self.account_by_delay
            .strict_insert(account_delay_key, address);
        let (_, head_address) = self
            .account_by_delay
            .first_key_value()
            .expect("Must exist.");
        if head_address == &address {
            self.input_idx = account_delay_key.input_idx;
        }
    }
}

/// 跟踪需要延迟的 use cases、accounts 和已延迟交易。
///
/// 即使某个 use case/account 当前没有 pending txn，只要它仍处于延迟窗口内，也会用
/// placeholder 继续跟踪。这样输入流后续出现同一 use case/account 的交易时，仍能继承
/// 应有的延迟。
///
/// 非空延迟 txn 挂在 account 下，account 挂在 use case 的优先队列中，use case 再挂到
/// 顶层优先队列中。
#[derive(Debug, Default)]
pub(crate) struct DelayedQueue<Txn> {
    /// 所有 account 的注册表；每项包含延迟到的 `output_idx`，以及该 sender 的 txn 队列。
    ///
    /// 空 account 地址由 `account_placeholders_by_delay` 跟踪；非空 account 挂在 `use_cases` 下。
    accounts: HashMap<AccountAddress, Account<Txn>>,
    /// 所有 use case 的注册表；每项包含延迟到的 `output_idx`，以及队首 txn 属于该
    /// use case 的非空 account 优先队列。
    ///
    /// 空 use case 由 `use_case_placeholders_by_delay` 跟踪；非空 use case
    /// 由顶层 `use_cases_by_delay` 跟踪。
    use_cases: HashMap<UseCaseKey, UseCase>,

    /// txn 的主延迟队列。这里的 use case 都非空，并且只包含非空 account；
    /// 所有 pending txn 都可从该嵌套结构到达。
    ///
    /// `DelayKey` 由队首 account 的 `DelayKey` 与 use case 自身 `DelayKey` 合成。
    ///
    /// 顶层队首 use case 的队首 account 的队首 txn，是下一个可能 ready 的 txn。
    use_cases_by_delay: BTreeMap<DelayKey, UseCaseKey>,
    /// 空 account placeholder，按 `DelayKey` 排序，用来跟踪尚无已知延迟 txn 的延迟窗口。
    account_placeholders_by_delay: BTreeMap<DelayKey, AccountAddress>,
    /// 空 use case placeholder，按 `DelayKey` 排序，用来跟踪尚无已知延迟 txn 的延迟窗口。
    use_case_placeholders_by_delay: BTreeMap<DelayKey, UseCaseKey>,

    /// 外部设置的输出索引；当 `try_delay_till <= output_idx` 时，该项视为 ready。
    output_idx: OutputIdx,

    config: Config,
}

impl<Txn> DelayedQueue<Txn>
where
    Txn: UseCaseAwareTransaction,
{
    pub fn new(config: Config) -> Self {
        Self {
            accounts: HashMap::new(),
            use_cases: HashMap::new(),

            account_placeholders_by_delay: BTreeMap::new(),
            use_case_placeholders_by_delay: BTreeMap::new(),

            use_cases_by_delay: BTreeMap::new(),

            output_idx: 0,

            config,
        }
    }

    /// 移除过期 placeholder，即 `try_delay_till <= self.output_idx` 的空 use case/account。
    fn drain_placeholders(&mut self) {
        let least_to_keep = DelayKey::new(self.output_idx + 1, 0);

        let remaining_use_case_placeholders = self
            .use_case_placeholders_by_delay
            .split_off(&least_to_keep);
        let remaining_account_placeholders =
            self.account_placeholders_by_delay.split_off(&least_to_keep);

        self.use_case_placeholders_by_delay
            .iter()
            .for_each(|(_delay_key, use_case_key)| self.use_cases.strict_remove(use_case_key));
        self.account_placeholders_by_delay
            .iter()
            .for_each(|(_delay_key, address)| self.accounts.strict_remove(address));

        self.use_case_placeholders_by_delay = remaining_use_case_placeholders;
        self.account_placeholders_by_delay = remaining_account_placeholders;
    }

    pub fn bump_output_idx(&mut self, output_idx: OutputIdx) {
        assert!(output_idx >= self.output_idx);
        // 上一轮可能没有从队列返回任何 txn，因此 output idx 可能没有前进。
        if output_idx > self.output_idx {
            self.output_idx = output_idx;
            self.drain_placeholders();
        }
    }

    pub fn pop_head(&mut self, only_if_ready: bool) -> Option<Txn> {
        // 先检查是否存在延迟 txn；不存在则返回 None。
        let use_case_entry = match self.use_cases_by_delay.first_entry() {
            None => {
                return None;
            },
            Some(occupied_entry) => occupied_entry,
        };
        let use_case_delay_key = use_case_entry.key();

        // 检查队首项是否 ready。
        if only_if_ready && use_case_delay_key.try_delay_till > self.output_idx {
            return None;
        }

        // 接下来返回顶层队首 use case 中队首 account 的队首 txn。

        // 先把 use case 和 account 从对应优先队列中移除，更新后再插回。
        let use_case_delay_key = *use_case_delay_key;
        let use_case_key = use_case_entry.remove();
        let use_case = self.use_cases.expect_mut(&use_case_key);
        let (account_delay_key, address) = use_case.expect_pop_head_account();
        assert!(account_delay_key.try_delay_till <= use_case_delay_key.try_delay_till);
        assert_eq!(account_delay_key.input_idx, use_case_delay_key.input_idx);

        // 从 account 弹出队首 txn，稍后返回。
        let account = self.accounts.expect_mut(&address);
        let txn = account.expect_dequeue_txn();

        // 根据当前 output idx 更新 account/use case 的下一次延迟边界。
        account.update_try_delay_till(self.output_idx + 1 + self.config.sender_spread_factor());
        use_case.update_try_delay_till(
            self.output_idx + 1 + self.config.use_case_spread_factor(&use_case_key),
        );

        // 将 account 和原 use case 放回延迟队列或 placeholder 队列。

        if account.is_empty() {
            self.account_placeholders_by_delay
                .strict_insert(account.delay_key(), address);
            if use_case.is_empty() {
                self.use_case_placeholders_by_delay
                    .strict_insert(use_case.delay_key(), use_case_key.clone());
            } else {
                self.use_cases_by_delay
                    .strict_insert(use_case.delay_key(), use_case_key.clone());
            }
        } else {
            // 检查 account 新的队首 txn 是否属于不同 use case。
            let new_use_case_key = account.expect_use_case_key();
            if new_use_case_key == use_case_key {
                use_case.add_account(address, account);
                self.use_cases_by_delay
                    .strict_insert(use_case.delay_key(), use_case_key.clone());
            } else {
                // account 现在属于另一个 use case。

                // 先把原 use case 放回延迟队列。
                if use_case.is_empty() {
                    self.use_case_placeholders_by_delay
                        .strict_insert(use_case.delay_key(), use_case_key.clone());
                } else {
                    self.use_cases_by_delay
                        .strict_insert(use_case.delay_key(), use_case_key.clone());
                }

                // 再把 account 加到新的 use case。
                match self.use_cases.entry(new_use_case_key.clone()) {
                    hash_map::Entry::Occupied(mut occupied_entry) => {
                        // 新 use case 已存在，先从优先队列中移除。
                        let new_use_case = occupied_entry.get_mut();
                        if new_use_case.is_empty() {
                            self.use_case_placeholders_by_delay
                                .strict_remove(&new_use_case.delay_key());
                        } else {
                            self.use_cases_by_delay
                                .strict_remove(&new_use_case.delay_key());
                        }
                        // 将 account 加入该 use case。
                        new_use_case.add_account(address, account);
                        // 将新 use case 放回延迟队列。
                        self.use_cases_by_delay
                            .strict_insert(new_use_case.delay_key(), new_use_case_key.clone());
                    },
                    hash_map::Entry::Vacant(entry) => {
                        // 之前未跟踪该 use case，`try_delay_till = output_idx + 1`。
                        let new_use_case = entry.insert(UseCase::new_with_account(
                            self.output_idx + 1,
                            address,
                            account,
                        ));
                        self.use_cases_by_delay
                            .strict_insert(new_use_case.delay_key(), new_use_case_key.clone());
                    },
                }
            }
        }

        Some(txn.txn)
    }

    /// txn 必须延迟时，将其挂到对应 account 和 use case 下。
    fn queue_txn(
        &mut self,
        input_idx: InputIdx,
        address: AccountAddress,
        use_case_key: UseCaseKey,
        txn: Txn,
    ) {
        match self.accounts.get_mut(&address) {
            Some(account) => {
                if account.is_empty() {
                    // account placeholder 已存在，将它从 placeholder 队列移动到主队列。
                    self.account_placeholders_by_delay
                        .remove(&account.delay_key());
                    account.queue_txn(input_idx, txn);
                    match self.use_cases.entry(use_case_key.clone()) {
                        hash_map::Entry::Occupied(occupied) => {
                            let use_case = occupied.into_mut();
                            if use_case.is_empty() {
                                self.use_case_placeholders_by_delay
                                    .strict_remove(&use_case.delay_key());
                            } else {
                                self.use_cases_by_delay.strict_remove(&use_case.delay_key());
                            }
                            use_case.add_account(address, account);
                            self.use_cases_by_delay
                                .strict_insert(use_case.delay_key(), use_case_key.clone());
                        },
                        hash_map::Entry::Vacant(vacant) => {
                            // 之前未跟踪该 use case。这里让 use case 在当前 output_idx ready，
                            // 而不是 output_idx + 1；否则后续同 use case 但不受 account
                            // 延迟阻塞的 txn 会被错误判断为未 ready。
                            let use_case =
                                UseCase::new_with_account(self.output_idx, address, account);
                            self.use_cases_by_delay
                                .strict_insert(use_case.delay_key(), use_case_key.clone());
                            vacant.insert(use_case);
                        },
                    }
                } else {
                    // account 已跟踪且非空，追加 txn 不会改变延迟队列中的位置。
                    account.queue_txn(input_idx, txn);
                }
            },
            None => {
                // 之前未跟踪该 account。
                let account = Account::new_with_txn(self.output_idx + 1, input_idx, txn);
                // account 不存在时，use case 必须已经被跟踪；否则该 txn 会被直接选出，
                // 不会进入延迟队列。
                let use_case = self.use_cases.expect_mut(&use_case_key);
                if use_case.is_empty() {
                    self.use_case_placeholders_by_delay
                        .strict_remove(&use_case.delay_key());
                } else {
                    self.use_cases_by_delay.strict_remove(&use_case.delay_key());
                }
                use_case.add_account(address, &account);

                self.accounts.strict_insert(address, account);
                self.use_cases_by_delay
                    .strict_insert(use_case.delay_key(), use_case_key.clone());
            },
        }
    }

    /// 输入队列中的 txn 被直接选为输出后，更新其 account 和 use case 的延迟窗口。
    fn update_delays_for_selected_txn(
        &mut self,
        input_idx: InputIdx,
        address: AccountAddress,
        use_case_key: UseCaseKey,
    ) {
        let account_try_delay_till = self.output_idx + 1 + self.config.sender_spread_factor();
        let use_case_try_delay_till =
            self.output_idx + 1 + self.config.use_case_spread_factor(&use_case_key);

        match self.use_cases.entry(use_case_key.clone()) {
            hash_map::Entry::Occupied(occupied) => {
                let use_case = occupied.into_mut();
                // 如果 use case 为空且仍在延迟窗口内，该 txn 不会被直接选出。
                assert!(!use_case.is_empty());

                self.use_cases_by_delay.strict_remove(&use_case.delay_key());
                use_case.update_try_delay_till(use_case_try_delay_till);
                self.use_cases_by_delay
                    .strict_insert(use_case.delay_key(), use_case_key);
            },
            hash_map::Entry::Vacant(vacant) => {
                let use_case = UseCase::new_empty(use_case_try_delay_till, input_idx);
                self.use_case_placeholders_by_delay
                    .strict_insert(use_case.delay_key(), use_case_key);
                vacant.insert(use_case);
            },
        }

        // 该函数只在 txn 无需延迟而被选出后调用，因此 account 必须此前未被跟踪；
        // 否则它不会绕过延迟队列。
        let new_account = Account::new_empty(account_try_delay_till, input_idx);
        let new_account_delay_key = new_account.delay_key();
        self.accounts.strict_insert(address, new_account);
        self.account_placeholders_by_delay
            .strict_insert(new_account_delay_key, address);
    }

    /// 如果相关 use case 和 sender 都不需要延迟，则直接返回 txn；否则入队等待。
    pub fn queue_or_return(&mut self, input_idx: InputIdx, txn: Txn) -> Option<Txn> {
        let address = txn.parse_sender();
        let account_opt = self.accounts.get_mut(&address);
        let use_case_key = txn.parse_use_case();
        let use_case_opt = self.use_cases.get_mut(&use_case_key);

        let account_should_delay = account_opt.as_ref().is_some_and(|account| {
            !account.is_empty()  // 同一 account 下已有排队 txn，因此需要延迟。
                    || account.try_delay_till > self.output_idx
        });
        let use_case_should_delay = use_case_opt
            .as_ref()
            .is_some_and(|use_case| use_case.try_delay_till > self.output_idx);

        if account_should_delay || use_case_should_delay {
            self.queue_txn(input_idx, address, use_case_key, txn);
            None
        } else {
            self.update_delays_for_selected_txn(input_idx, address, use_case_key);
            Some(txn)
        }
    }
}
