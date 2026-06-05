// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos 账号模拟基础设施。
//!
//! 这些类型用于在本地构造账号、签名交易和初始化状态 write set。它们不会自动把账号提交到真实
//! AptosDB；调用方必须显式把 `AccountData::to_writeset()` 应用到某个 simulation store。

use aptos_crypto::ed25519::*;
use aptos_keygen::KeyGen;
use aptos_types::{
    access_path::AccessPath,
    account_address::AccountAddress,
    account_config::{
        self, primary_apt_store, AccountResource, CoinStoreResource,
        ConcurrentFungibleBalanceResource, FungibleStoreResource, MigrationFlag,
        ObjectCoreResource, ObjectGroupResource,
    },
    chain_id::ChainId,
    event::{EventHandle, EventKey},
    keyless::AnyKeylessPublicKey,
    state_store::state_key::StateKey,
    transaction::{
        authenticator::{AnyPublicKey, AuthenticationKey},
        EntryFunction, RawTransaction, Script, SignedTransaction, TransactionPayload,
    },
    write_set::{WriteOp, WriteSet, WriteSetMut},
    AptosCoinType,
};
use aptos_vm_genesis::GENESIS_KEYPAIR;
use move_core_types::move_resource::MoveStructType;
use proptest::prelude::*;

// 默认过期时间保留为测试友好的大值；session 初始链上时间为 0。
const DEFAULT_EXPIRATION_TIME: u64 = 4_000_000;

/***************************************************************************************************
 * AccountPublicKey
 *
 **************************************************************************************************/
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AccountPublicKey {
    Ed25519(Ed25519PublicKey),
    AnyPublicKey(AnyPublicKey),
}

impl AccountPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            AccountPublicKey::Ed25519(pk) => pk.to_bytes().to_vec(),
            AccountPublicKey::AnyPublicKey(pk) => pk.to_bytes().to_vec(),
        }
    }

    pub fn as_ed25519(&self) -> Option<Ed25519PublicKey> {
        match self {
            AccountPublicKey::Ed25519(pk) => Some(pk.clone()),
            AccountPublicKey::AnyPublicKey(pk) => match pk {
                AnyPublicKey::Ed25519 { public_key } => Some(public_key.clone()),
                _ => None,
            },
        }
    }

    pub fn as_keyless(&self) -> Option<AnyKeylessPublicKey> {
        match self {
            AccountPublicKey::AnyPublicKey(pk) => match pk {
                AnyPublicKey::Keyless { public_key } => {
                    Some(AnyKeylessPublicKey::Normal(public_key.clone()))
                },
                AnyPublicKey::FederatedKeyless { public_key } => {
                    Some(AnyKeylessPublicKey::Federated(public_key.clone()))
                },
                _ => None,
            },
            AccountPublicKey::Ed25519(_) => None,
        }
    }
}

/***************************************************************************************************
 * Account
 *
 **************************************************************************************************/
/// 本地模拟中的 Aptos 账号。
///
/// 测试和 simulation 通常先创建一组 `Account`，再用它们构造签名交易。该结构只保存本地密钥和地址；
/// 账号资源、余额和序列号需要通过 [`AccountData`] 写入状态 store。
///
/// TODO: 这段历史测试代码仍以 Ed25519 私钥为中心；keyless 等 `AnyPublicKey` 账号需要更清晰的密钥模型。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Account {
    addr: AccountAddress,
    /// 当前账号用于签名的 Ed25519 私钥。
    ///
    /// TODO: 当 `pubkey` 是 keyless 等 `AnyPublicKey` 变体时，这个字段没有真实含义，应重构为
    /// 与认证方式匹配的 signer 抽象。
    pub privkey: Ed25519PrivateKey,
    /// 当前账号的公钥或通用公钥包装。
    pub pubkey: AccountPublicKey,
}

impl Account {
    /// 在内存中创建一个新账号。
    ///
    /// 返回值只是逻辑账号，不会自动写入 Aptos 状态。要让 VM 读取到账号资源，需要构造
    /// [`AccountData`] 并把其 write set 应用到 simulation store。每次调用都会生成不同密钥。
    pub fn new() -> Self {
        let (privkey, pubkey) = KeyGen::from_os_rng().generate_ed25519_keypair();
        Self::with_keypair(privkey, pubkey)
    }

    /// 使用指定随机源在内存中创建账号，适合需要可复现密钥的测试。
    pub fn new_from_seed(seed: &mut KeyGen) -> Self {
        let (privkey, pubkey) = seed.generate_ed25519_keypair();
        Self::with_keypair(privkey, pubkey)
    }

    /// 使用指定地址创建逻辑账号。
    ///
    /// TODO: 当前仍生成一组占位 Ed25519 私钥/公钥；地址和密钥不一定匹配。
    pub fn new_from_addr(addr: AccountAddress, pubkey: AccountPublicKey) -> Self {
        let (privkey, _) = KeyGen::from_os_rng().generate_ed25519_keypair();
        Self {
            addr,
            privkey,
            pubkey,
        }
    }

    pub fn new_from_addr_with_new_keypair_from_seed(
        addr: AccountAddress,
        seed: &mut KeyGen,
    ) -> Self {
        let (privkey, pubkey) = seed.generate_ed25519_keypair();
        Self {
            addr,
            privkey,
            pubkey: AccountPublicKey::Ed25519(pubkey),
        }
    }

    /// 使用给定 Ed25519 keypair 创建账号。
    ///
    /// 与 [`Account::new`] 一样，返回值只是本地逻辑账号，不会自动写入状态。
    pub fn with_keypair(privkey: Ed25519PrivateKey, pubkey: Ed25519PublicKey) -> Self {
        let addr = aptos_types::account_address::from_public_key(&pubkey);
        Account {
            addr,
            privkey,
            pubkey: AccountPublicKey::Ed25519(pubkey),
        }
    }

    /// 使用指定地址和 keypair 创建 validator 账号模型。
    ///
    /// 地址由调用方给出，因此可用于模拟 genesis 或 validator 配置中已有的账号。
    pub fn new_validator(
        addr: AccountAddress,
        privkey: Ed25519PrivateKey,
        pubkey: Ed25519PublicKey,
    ) -> Self {
        Account {
            addr,
            privkey,
            pubkey: AccountPublicKey::Ed25519(pubkey),
        }
    }

    /// 创建一个代表 genesis 交易中已有账号的本地账号。
    ///
    /// 地址由调用方传入，密钥使用固定的 [`GENESIS_KEYPAIR`][static@@GENESIS_KEYPAIR]，方便测试中
    /// 对 genesis 账号签名。
    pub fn new_genesis_account(address: AccountAddress) -> Self {
        Account {
            addr: address,
            pubkey: AccountPublicKey::Ed25519(GENESIS_KEYPAIR.1.clone()),
            privkey: GENESIS_KEYPAIR.0.clone(),
        }
    }

    /// 创建代表测试 aptos root 的本地账号。
    ///
    /// 地址为 [`aptos_test_root_address`][account_config::aptos_test_root_address]，密钥使用固定
    /// [`GENESIS_KEYPAIR`][static@GENESIS_KEYPAIR]。
    pub fn new_aptos_root() -> Self {
        Self::new_genesis_account(account_config::aptos_test_root_address())
    }

    /// 返回账号地址。
    ///
    /// 对普通 Ed25519 账号，地址通常来自初始公钥哈希；后续 [rotate key][Account::rotate_key]
    /// 不会改变这里保存的地址。
    pub fn address(&self) -> &AccountAddress {
        &self.addr
    }

    /// 返回账号 `Account` resource 的 `AccessPath`。
    ///
    /// 可用于构造旧式 resource 状态键或写入账号资源 blob。
    pub fn make_account_access_path(&self) -> AccessPath {
        AccessPath::resource_access_path(self.addr, AccountResource::struct_tag())
            .expect("access path in test")
    }

    /// 返回账号 legacy `CoinStore` resource 的 `AccessPath`。
    ///
    /// 只适用于 legacy coin store 路径；fungible store 使用 resource group。
    pub fn make_coin_store_access_path(&self) -> AccessPath {
        AccessPath::resource_access_path(
            self.addr,
            CoinStoreResource::<AptosCoinType>::struct_tag(),
        )
        .expect("access path in  test")
    }

    /// 更新本地账号用于后续签名的密钥。
    ///
    /// 该操作不会自动修改链上 authentication key；如果需要模拟 key rotation，还必须执行相应交易
    /// 或手工 patch 账号资源。
    pub fn rotate_key(&mut self, privkey: Ed25519PrivateKey, pubkey: Ed25519PublicKey) {
        self.privkey = privkey;
        self.pubkey = AccountPublicKey::Ed25519(pubkey);
    }

    /// 计算该账号应写入链上资源的 authentication key。
    ///
    /// 从未 rotate key 的普通账号通常满足 auth key 与地址派生关系一致。
    pub fn auth_key(&self) -> Vec<u8> {
        match &self.pubkey {
            AccountPublicKey::Ed25519(pk) => AuthenticationKey::ed25519(pk),
            AccountPublicKey::AnyPublicKey(pk) => AuthenticationKey::any_key(pk.clone()),
        }
        .to_vec()
    }

    pub fn transaction(&self) -> TransactionBuilder {
        TransactionBuilder::new(self.clone())
    }
}

impl Default for Account {
    fn default() -> Self {
        Self::new()
    }
}

impl Arbitrary for Account {
    type Parameters = ();
    type Strategy = fn() -> Account;

    fn arbitrary_with(_params: ()) -> Self::Strategy {
        // 使用 `Account::new` 作为 canonical strategy；账号内部没有适合 shrink 的结构。
        Account::new as Self::Strategy
    }
}

/***************************************************************************************************
 * TransactionBuilder
 *
 **************************************************************************************************/
pub struct TransactionBuilder {
    pub sender: Account,
    pub secondary_signers: Vec<Account>,
    pub fee_payer: Option<Account>,
    pub sequence_number: Option<u64>,
    pub program: Option<TransactionPayload>,
    pub max_gas_amount: Option<u64>,
    pub gas_unit_price: Option<u64>,
    pub chain_id: Option<ChainId>,
    pub ttl: Option<u64>,
}

impl TransactionBuilder {
    pub fn new(sender: Account) -> Self {
        Self {
            sender,
            secondary_signers: Vec::new(),
            fee_payer: None,
            sequence_number: None,
            program: None,
            max_gas_amount: None,
            gas_unit_price: None,
            chain_id: None,
            ttl: None,
        }
    }

    pub fn secondary_signers(mut self, secondary_signers: Vec<Account>) -> Self {
        self.secondary_signers = secondary_signers;
        self
    }

    pub fn fee_payer(mut self, fee_payer: Account) -> Self {
        self.fee_payer = Some(fee_payer);
        self
    }

    pub fn sequence_number(mut self, sequence_number: u64) -> Self {
        self.sequence_number = Some(sequence_number);
        self
    }

    pub fn chain_id(mut self, id: ChainId) -> Self {
        self.chain_id = Some(id);
        self
    }

    pub fn payload(mut self, payload: TransactionPayload) -> Self {
        self.program = Some(payload);
        self
    }

    pub fn script(mut self, s: Script) -> Self {
        self.program = Some(TransactionPayload::Script(s));
        self
    }

    pub fn entry_function(mut self, f: EntryFunction) -> Self {
        self.program = Some(TransactionPayload::EntryFunction(f));
        self
    }

    pub fn max_gas_amount(mut self, max_gas_amount: u64) -> Self {
        self.max_gas_amount = Some(max_gas_amount);
        self
    }

    pub fn gas_unit_price(mut self, gas_unit_price: u64) -> Self {
        self.gas_unit_price = Some(gas_unit_price);
        self
    }

    pub fn ttl(mut self, ttl: u64) -> Self {
        self.ttl = Some(ttl);
        self
    }

    pub fn raw(&self) -> RawTransaction {
        let payload = self.program.clone().expect("transaction payload not set");
        let sequence_number = if payload.replay_protection_nonce().is_some() {
            u64::MAX
        } else {
            self.sequence_number.expect("sequence number not set")
        };
        RawTransaction::new(
            *self.sender.address(),
            sequence_number,
            payload,
            self.max_gas_amount.unwrap_or(5_000_000),
            self.gas_unit_price.unwrap_or(0),
            self.ttl.unwrap_or(DEFAULT_EXPIRATION_TIME),
            self.chain_id.unwrap_or_else(ChainId::test), //ChainId::test(),
        )
    }

    pub fn sign(self) -> SignedTransaction {
        self.raw()
            .sign(
                &self.sender.privkey,
                self.sender.pubkey.as_ed25519().unwrap(),
            )
            .unwrap()
            .into_inner()
    }

    pub fn sign_multi_agent(self) -> SignedTransaction {
        let secondary_signer_addresses: Vec<AccountAddress> = self
            .secondary_signers
            .iter()
            .map(|signer| *signer.address())
            .collect();
        let secondary_private_keys: Vec<&Ed25519PrivateKey> = self
            .secondary_signers
            .iter()
            .map(|signer| &signer.privkey)
            .collect();
        self.raw()
            .sign_multi_agent(
                &self.sender.privkey,
                secondary_signer_addresses,
                secondary_private_keys,
            )
            .unwrap()
            .into_inner()
    }

    pub fn sign_fee_payer(self) -> SignedTransaction {
        let secondary_signer_addresses: Vec<AccountAddress> = self
            .secondary_signers
            .iter()
            .map(|signer| *signer.address())
            .collect();
        let secondary_private_keys: Vec<&Ed25519PrivateKey> = self
            .secondary_signers
            .iter()
            .map(|signer| &signer.privkey)
            .collect();
        let fee_payer = self.fee_payer.clone().unwrap();
        self.raw()
            .sign_fee_payer(
                &self.sender.privkey,
                secondary_signer_addresses,
                secondary_private_keys,
                *fee_payer.address(),
                &fee_payer.privkey,
            )
            .unwrap()
            .into_inner()
    }
}

/***************************************************************************************************
 * CoinStore resource representation
 *
 **************************************************************************************************/
/// 测试和 simulation 中的 legacy `CoinStore` resource 表示。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoinStore {
    coin: u64,
    frozen: bool,
    deposit_events: EventHandle,
    withdraw_events: EventHandle,
}

impl CoinStore {
    /// 创建 legacy `CoinStore` 模型。
    pub fn new(coin: u64, deposit_events: EventHandle, withdraw_events: EventHandle) -> Self {
        Self {
            coin,
            frozen: false,
            deposit_events,
            withdraw_events,
        }
    }

    /// 返回该 legacy store 中的余额。
    pub fn coin(&self) -> u64 {
        self.coin
    }

    /// 将 legacy `CoinStore` 编码为链上 resource blob。
    pub fn to_bytes(&self) -> Vec<u8> {
        let coin_store = CoinStoreResource::<AptosCoinType>::new(
            self.coin,
            self.frozen,
            self.deposit_events.clone(),
            self.withdraw_events.clone(),
        );
        bcs::to_bytes(&coin_store).unwrap()
    }
}

/// 测试和 simulation 中 primary fungible store resource group 的简化表示。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FungibleStore {
    pub owner: AccountAddress,
    pub metadata: AccountAddress,
    pub balance: u64,
    pub frozen: bool,
    pub concurrent_balance: bool,
}

impl FungibleStore {
    pub fn new(
        owner: AccountAddress,
        metadata: AccountAddress,
        balance: u64,
        frozen: bool,
        concurrent_balance: bool,
    ) -> Self {
        Self {
            owner,
            metadata,
            balance,
            frozen,
            concurrent_balance,
        }
    }

    /// 返回 fungible store 余额。
    pub fn balance(&self) -> u64 {
        self.balance
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let primary_store_object_address = primary_apt_store(self.owner);
        let mut object_group = ObjectGroupResource::default();
        object_group.insert(
            ObjectCoreResource::struct_tag(),
            bcs::to_bytes(&ObjectCoreResource::new(
                self.owner,
                false,
                new_event_handle(0, primary_store_object_address),
            ))
            .unwrap(),
        );
        object_group.insert(
            FungibleStoreResource::struct_tag(),
            bcs::to_bytes(&FungibleStoreResource::new(
                self.metadata,
                if self.concurrent_balance {
                    0
                } else {
                    self.balance
                },
                self.frozen,
            ))
            .unwrap(),
        );
        if self.concurrent_balance {
            object_group.insert(
                ConcurrentFungibleBalanceResource::struct_tag(),
                bcs::to_bytes(&ConcurrentFungibleBalanceResource::new(self.balance)).unwrap(),
            );
        }
        object_group.insert(
            MigrationFlag::struct_tag(),
            bcs::to_bytes(&MigrationFlag::default()).unwrap(),
        );
        bcs::to_bytes(&object_group).unwrap()
    }
}

/***************************************************************************************************
 * Account resource representation
 *
 **************************************************************************************************/
/// 账号及其初始链上状态的本地描述。
///
/// `AccountData` 可以转为 write set，用于把账号资源、余额资源和事件 handle 写入 simulation store。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountData {
    account: Account,
    sequence_number: u64,
    coin_register_events: EventHandle,
    key_rotation_events: EventHandle,
    coin_store: Option<CoinStore>,
    fungible_store: Option<FungibleStore>,
}

fn new_event_handle(count: u64, address: AccountAddress) -> EventHandle {
    EventHandle::new(EventKey::new(count, address), 0)
}

impl AccountData {
    /// 使用随机新账号创建 `AccountData`。
    ///
    /// 该构造器非确定性，不适合生成 golden file。
    pub fn new(balance: u64, sequence_number: u64) -> Self {
        Self::with_account(Account::new(), balance, sequence_number, true, false)
    }

    pub fn increment_sequence_number(&mut self) {
        self.sequence_number += 1;
    }

    /// 用指定随机源创建新账号对应的 `AccountData`。
    ///
    /// 多数需要可复现账号的测试应使用该构造器。
    pub fn new_from_seed(seed: &mut KeyGen, balance: u64, sequence_number: u64) -> Self {
        Self::with_account(
            Account::new_from_seed(seed),
            balance,
            sequence_number,
            true,
            false,
        )
    }

    /// 使用已有账号创建 `AccountData`。
    pub fn with_account(
        account: Account,
        balance: u64,
        sequence_number: u64,
        use_fa_apt: bool,
        use_concurrent_balance: bool,
    ) -> Self {
        if use_fa_apt {
            Self::with_account_and_fungible_store(
                account,
                balance,
                sequence_number,
                use_concurrent_balance,
            )
        } else {
            Self::with_account_and_event_counts(account, balance, sequence_number, 0, 0)
        }
    }

    /// 使用给定 keypair 创建账号及其 `AccountData`。
    pub fn with_keypair(
        privkey: Ed25519PrivateKey,
        pubkey: Ed25519PublicKey,
        balance: u64,
        sequence_number: u64,
    ) -> Self {
        let account = Account::with_keypair(privkey, pubkey);
        Self::with_account(account, balance, sequence_number, false, false)
    }

    /// 使用自定义 event count 和 legacy coin store 创建 `AccountData`。
    pub fn with_account_and_event_counts(
        account: Account,
        balance: u64,
        sequence_number: u64,
        sent_events_count: u64,
        received_events_count: u64,
    ) -> Self {
        let addr = *account.address();
        Self {
            account,
            coin_store: Some(CoinStore::new(
                balance,
                new_event_handle(received_events_count, addr),
                new_event_handle(sent_events_count, addr),
            )),
            fungible_store: None,
            sequence_number,
            coin_register_events: new_event_handle(0, addr),
            key_rotation_events: new_event_handle(1, addr),
        }
    }

    /// 使用 primary fungible store 创建 `AccountData`。
    pub fn with_account_and_fungible_store(
        account: Account,
        fungible_balance: u64,
        sequence_number: u64,
        use_concurrent_balance: bool,
    ) -> Self {
        let addr = *account.address();
        Self {
            account,
            coin_store: None,
            fungible_store: Some(FungibleStore::new(
                addr,
                AccountAddress::TEN,
                fungible_balance,
                false,
                use_concurrent_balance,
            )),
            sequence_number,
            coin_register_events: new_event_handle(0, addr),
            key_rotation_events: new_event_handle(1, addr),
        }
    }

    /// 更新本地账号密钥。
    pub fn rotate_key(&mut self, privkey: Ed25519PrivateKey, pubkey: Ed25519PublicKey) {
        self.account.rotate_key(privkey, pubkey)
    }

    /// 创建账号顶层 `AccountResource` 的 BCS blob。
    pub fn to_bytes(&self) -> Vec<u8> {
        let account = AccountResource::new(
            self.sequence_number,
            self.account.auth_key(),
            self.coin_register_events.clone(),
            self.key_rotation_events.clone(),
        );
        bcs::to_bytes(&account).unwrap()
    }

    /// 返回账号 `Account` resource 的 `AccessPath`。
    ///
    /// 可用于旧式 resource 读写。
    pub fn make_account_access_path(&self) -> AccessPath {
        self.account.make_account_access_path()
    }

    /// 返回账号 legacy `CoinStore` resource 的 `AccessPath`。
    ///
    /// 可用于旧式 `CoinStore` 读写。
    pub fn make_coin_store_access_path(&self) -> AccessPath {
        self.account.make_coin_store_access_path()
    }

    /// 创建包含账号初始状态的 write set，可直接应用到 simulation store。
    ///
    /// 该 write set 是测试/模拟用补丁，不经过 VM prologue、事件生成或 gas 计费。
    pub fn to_writeset(&self) -> WriteSet {
        let mut write_set = vec![(
            StateKey::resource_typed::<AccountResource>(self.address()).unwrap(),
            WriteOp::legacy_modification(self.to_bytes().into()),
        )];

        if let Some(coin_store) = &self.coin_store {
            write_set.push((
                StateKey::resource_typed::<CoinStoreResource<AptosCoinType>>(self.address())
                    .unwrap(),
                WriteOp::legacy_modification(coin_store.to_bytes().into()),
            ));
        }

        if let Some(fungible_store) = &self.fungible_store {
            let primary_store_object_address = primary_apt_store(*self.address());

            write_set.push((
                StateKey::resource_group(
                    &primary_store_object_address,
                    &ObjectGroupResource::struct_tag(),
                ),
                WriteOp::legacy_modification(fungible_store.to_bytes().into()),
            ));
        }

        WriteSetMut::new(write_set).freeze().unwrap()
    }

    /// 返回账号地址。
    ///
    /// 本地 rotate key 不会改变该地址。
    pub fn address(&self) -> &AccountAddress {
        self.account.address()
    }

    /// 返回底层 [`Account`]。
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// 消耗 `AccountData` 并取出底层 [`Account`]。
    pub fn into_account(self) -> Account {
        self.account
    }

    /// 返回 legacy coin store 初始余额。
    pub fn coin_balance(&self) -> Option<u64> {
        self.coin_store.as_ref().map(CoinStore::coin)
    }

    pub fn fungible_balance(&self) -> Option<u64> {
        self.fungible_store.as_ref().map(FungibleStore::balance)
    }

    /// 返回初始序列号。
    pub fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    /// 返回 legacy withdraw event handle 的初始计数。
    pub fn sent_events_count(&self) -> u64 {
        self.coin_store.as_ref().unwrap().withdraw_events.count()
    }

    /// 返回 legacy deposit event handle 的初始计数。
    pub fn received_events_count(&self) -> u64 {
        self.coin_store.as_ref().unwrap().deposit_events.count()
    }
}

// proptest 辅助构造器。
impl AccountData {
    /// 返回生成 `AccountData` 的 [`Strategy`]。
    pub fn strategy(balance_strategy: impl Strategy<Value = u64>) -> impl Strategy<Value = Self> {
        // 序列号和 event count 取较小范围，便于生成有效交易。
        // XXX 是否也应覆盖极大序列号的边界情况？
        let sequence_strategy = 0u64..(1 << 32);

        (any::<Account>(), balance_strategy, sequence_strategy).prop_map(
            |(account, balance, sequence_number)| {
                AccountData::with_account_and_fungible_store(
                    account,
                    balance,
                    sequence_number,
                    false,
                )
            },
        )
    }
}
