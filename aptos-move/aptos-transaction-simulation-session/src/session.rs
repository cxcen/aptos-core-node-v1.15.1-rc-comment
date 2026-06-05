// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    config::{BaseState, Config},
    delta::{load_delta, save_delta},
    txn_output::{save_events, save_write_set},
};
use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_gas_profiling::GasProfiler;
use aptos_resource_viewer::{AnnotatedMoveValue, AptosValueAnnotator};
use aptos_rest_client::{AptosBaseUrl, Client};
use aptos_transaction_simulation::{
    DeltaStateStore, EitherStateView, EmptyStateView, SimulationStateStore, GENESIS_CHANGE_SET_HEAD,
};
use aptos_types::{
    account_address::{create_derived_object_address, AccountAddress},
    account_config::events::new_block::BlockResource,
    block_metadata::BlockMetadata,
    fee_statement::FeeStatement,
    on_chain_config::{ConfigurationResource, CurrentTimeMicroseconds, ValidatorSet},
    randomness::PerBlockRandomness,
    state_store::{state_key::StateKey, TStateView},
    transaction::{
        signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo,
        SignedTransaction, Transaction, TransactionExecutable, TransactionOutput,
        TransactionPayload, TransactionPayloadInner, TransactionStatus,
    },
    vm_status::VMStatus,
};
use aptos_validator_interface::{DebuggerStateView, RestDebuggerInterface};
use aptos_vm::{data_cache::AsMoveResolver, AptosVM};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_logging::log_schema::AdapterLogSchema;
use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
use move_core_types::{
    identifier::Identifier,
    language_storage::{ModuleId, StructTag, TypeTag},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use url::Url;

type SessionStateStore = DeltaStateStore<EitherStateView<EmptyStateView, DebuggerStateView>>;

/// 格式化账号地址用于输出目录和摘要展示。
///
/// 地址过长时只保留前缀，避免本地调试文件名过长。
fn format_address(address: &AccountAddress) -> String {
    let address_str = address.to_hex_literal();
    if address_str.len() > 6 {
        format!("{}...", &address_str[..6])
    } else {
        address_str
    }
}

/// 格式化模块 ID，用短地址提升 session 输出的可读性。
fn format_module_id(module_id: &ModuleId) -> String {
    let address = module_id.address();
    let name = module_id.name();
    format!("{}::{}", format_address(address), name)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ViewResult {
    Success(Vec<serde_json::Value>),
    Error(String),
}

/// 单次 session 操作的摘要，写入对应操作目录的 `summary.json`。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Summary {
    FundFungible {
        account: AccountAddress,
        amount: u64,
        before: u64,
        after: u64,
    },
    ExecuteTransaction {
        status: TransactionStatus,
        gas_used: u64,
        fee_statement: Option<FeeStatement>,
    },
    View {
        result: ViewResult,
        gas_used: u64,
    },
    ViewResource {
        resource_type: String,
        resource_value: Option<serde_json::Value>,
    },
    ViewResourceGroup {
        group_type: String,
        group_value: Option<serde_json::Value>,
    },
    NewBlock {
        old_timestamp_usecs: u64,
        new_timestamp_usecs: u64,
        old_epoch: u64,
        new_epoch: u64,
    },
}

/// 指定模拟新区块的时间戳来源。
#[derive(Debug, Clone, Copy, Default)]
pub enum BlockTimestamp {
    /// 使用当前链上时间戳加 1 微秒，满足 block prologue 的严格递增要求。
    #[default]
    Default,
    /// 使用绝对微秒时间戳。
    Absolute(u64),
    /// 在当前链上时间戳基础上前进指定微秒数。
    Offset(u64),
}

/// 执行模拟新区块后的结果信息。
#[derive(Debug, Serialize, Deserialize)]
pub struct NewBlockResult {
    /// 新区块写入链上时间资源的微秒时间戳。
    pub new_timestamp_usecs: u64,
    /// 执行 block prologue 前的 epoch。
    pub old_epoch: u64,
    /// 执行 block prologue 后的 epoch；如果触发 reconfiguration，可能不同于 `old_epoch`。
    pub new_epoch: u64,
}

/// 可持久化的交易模拟会话。
///
/// session 把基础状态配置、本地 delta 和每次操作的输出写到目录中，便于后续恢复或人工检查。
/// 这些文件只描述本地模拟过程，不代表生产链上的版本、共识提交或状态同步结果。
pub struct Session {
    config: Config,
    path: PathBuf,
    state_store: SessionStateStore,
}

impl Session {
    /// 返回底层状态 store。
    ///
    /// 调用方看到的是基础状态加本地 delta 的叠加视图；直接修改它只影响当前 session。
    pub fn state_store(&self) -> &(impl SimulationStateStore + use<>) {
        &self.state_store
    }

    /// 创建基于本地空状态的 session，并在其上应用当前分支生成的 Aptos genesis change set。
    ///
    /// 适合需要干净 genesis 状态的本地模拟或集成测试。该路径不会连接远端节点，也不会走
    /// mempool、consensus 或 executor commit。
    pub fn init(session_path: impl AsRef<Path>) -> Result<Self> {
        let session_path = session_path.as_ref().to_path_buf();

        std::fs::create_dir_all(&session_path)?;

        if session_path.read_dir()?.next().is_some() {
            anyhow::bail!(
                "Cannot initialize new session at {} -- directory is not empty.",
                session_path.display()
            );
        }

        // 记录空基础状态配置，后续 `load` 会据此重建同样的 base view。
        let config = Config::new();
        let config_path = session_path.join("config.json");
        config.save_to_file(&config_path)?;

        // 初始化本地 overlay，并先写入当前源码生成的 genesis。
        // TODO: 允许调用方指定自定义 genesis。
        let state_store = DeltaStateStore::new_with_base(EitherStateView::Left(EmptyStateView));
        state_store.apply_write_set(GENESIS_CHANGE_SET_HEAD.write_set())?;

        // 注入合成随机数种子，让调用 randomness API 的交易能在本地执行。真实网络中的种子来自
        // validator consensus，本地 session 无法复现；每次 block metadata 后还会再次 patch。
        Self::patch_randomness_seed(&state_store)?;

        // 保存初始 delta，之后每个写操作都会覆盖这个文件。
        let delta_path = session_path.join("delta.json");
        save_delta(&delta_path, &state_store.delta())?;

        Ok(Self {
            config,
            path: session_path,
            state_store,
        })
    }

    /// 向状态 store 写入合成的 randomness seed。
    ///
    /// 该 helper 只服务于本地模拟。真实网络的 seed 由共识路径产生并随区块推进；这里的随机值
    /// 只避免 randomness 交易因缺少 seed 直接 abort，因此依赖随机性的结果不能视为生产等价。
    fn patch_randomness_seed(state_store: &impl SimulationStateStore) -> Result<()> {
        let mut seed = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);

        state_store.set_on_chain_config(&PerBlockRandomness {
            epoch: 0,
            round: 0,
            seed: Some(seed),
        })
    }

    /// 通过远端节点版本创建 fork session，缺失状态会按需从远端读取。
    ///
    /// 建议调用方提供 API key，避免大量状态读取触发限流。
    ///
    /// 与本地 genesis 模式不同，这里不会 patch randomness seed。如果远端版本没有启用或设置 seed，
    /// 使用链上 randomness 的交易会失败；这是为了忠实反映该远端版本的状态。
    pub fn init_with_remote_state(
        session_path: impl AsRef<Path>,
        node_url: Url,
        network_version: u64,
        api_key: Option<String>,
    ) -> Result<Self> {
        let session_path = session_path.as_ref().to_path_buf();

        std::fs::create_dir_all(&session_path)?;

        if session_path.read_dir()?.next().is_some() {
            anyhow::bail!(
                "Cannot initialize new session at {} -- directory is not empty.",
                session_path.display()
            );
        }

        let config = Config::with_remote(node_url.clone(), network_version, api_key.clone());
        let config_path = session_path.join("config.json");
        config.save_to_file(&config_path)?;

        let delta_path = session_path.join("delta.json");
        save_delta(&delta_path, &Default::default())?;

        let mut builder = Client::builder(AptosBaseUrl::Custom(node_url));
        if let Some(api_key) = api_key {
            builder = builder.api_key(&api_key)?;
        }
        let client = builder.build();

        let state_store =
            DeltaStateStore::new_with_base(EitherStateView::Right(DebuggerStateView::new(
                Arc::new(RestDebuggerInterface::new(client)),
                network_version,
            )));

        Ok(Self {
            config,
            path: session_path,
            state_store,
        })
    }

    /// 从磁盘恢复先前保存的 session。
    ///
    /// 恢复时会重建基础状态来源，再把 `delta.json` 叠加上去；远端 base 仍按配置中的
    /// `network_version` 读取。
    pub fn load(session_path: impl AsRef<Path>) -> Result<Self> {
        let session_path = session_path.as_ref().to_path_buf();
        let config = Config::load_from_file(&session_path.join("config.json"))?;

        let base = match &config.base {
            BaseState::Empty => EitherStateView::Left(EmptyStateView),
            BaseState::Remote {
                node_url,
                network_version,
                api_key,
            } => {
                let mut builder = Client::builder(AptosBaseUrl::Custom(node_url.clone()));
                if let Some(api_key) = api_key {
                    builder = builder.api_key(api_key)?;
                }
                let client = builder.build();

                let debugger = DebuggerStateView::new(
                    Arc::new(RestDebuggerInterface::new(client)),
                    *network_version,
                );
                EitherStateView::Right(debugger)
            },
        };

        let delta = load_delta(&session_path.join("delta.json"))?;
        let state_store = DeltaStateStore::new_with_base_and_delta(base, delta);

        Ok(Self {
            config,
            path: session_path,
            state_store,
        })
    }

    /// 完成一次 session 操作：递增操作计数并持久化配置和可选状态 delta。
    ///
    /// 只有修改状态的操作才保存 delta，例如 fund、execute、new_block；view 只保存摘要，
    /// 不改变本地 overlay。
    fn finish_op(&mut self, save_state: bool) -> Result<()> {
        self.config.ops += 1;
        self.config.save_to_file(&self.path.join("config.json"))?;
        if save_state {
            save_delta(&self.path.join("delta.json"), &self.state_store.delta())?;
        }
        Ok(())
    }

    /// 直接给账号的 APT fungible store 充值。
    ///
    /// 这是一个 session 操作，但不是链上交易；它直接修改本地 overlay，不执行 VM prologue/epilogue，
    /// 也不会产生真实交易事件。
    ///
    /// 常用于模拟前准备资金，例如给新账号发送第一笔交易前补余额。
    pub fn fund_account(&mut self, account: AccountAddress, amount: u64) -> Result<()> {
        let (before, after) = self.state_store.fund_apt_fungible_store(account, amount)?;

        let summary = Summary::FundFungible {
            account,
            amount,
            before,
            after,
        };
        let summary_path = self
            .path
            .join(format!("[{}] fund (fungible)", self.config.ops))
            .join("summary.json");
        std::fs::create_dir_all(summary_path.parent().unwrap())?;
        std::fs::write(summary_path, serde_json::to_string_pretty(&summary)?)?;

        self.finish_op(true)?;

        Ok(())
    }

    /// 在指定时间戳执行一个模拟新区块。
    ///
    /// 该方法构造 `BlockMetadata` 并通过 VM 执行 Move block prologue，效果包括：
    /// - 把 `CurrentTimeMicroseconds` 更新为 `timestamp_usecs`
    /// - 发出 `NewBlockEvent`
    /// - 距离上次 reconfiguration 足够久时触发 epoch change
    /// - 更新 staking performance 统计
    ///
    /// 新时间戳必须严格大于当前链上时间戳。
    pub fn new_block(&mut self, timestamp: BlockTimestamp) -> Result<NewBlockResult> {
        let config_resource: ConfigurationResource = self.state_store.get_on_chain_config()?;
        let old_epoch = config_resource.epoch();

        let current_timestamp: CurrentTimeMicroseconds = self.state_store.get_on_chain_config()?;
        let old_timestamp_usecs = current_timestamp.microseconds;

        let new_timestamp_usecs = match timestamp {
            BlockTimestamp::Default => old_timestamp_usecs.checked_add(1).ok_or_else(|| {
                anyhow::anyhow!("timestamp overflow: current timestamp is u64::MAX")
            })?,
            BlockTimestamp::Absolute(ts) => {
                if ts <= old_timestamp_usecs {
                    anyhow::bail!(
                        "timestamp must be strictly greater than the current on-chain \
                         timestamp ({old_timestamp_usecs}), got {ts}"
                    );
                }
                ts
            },
            BlockTimestamp::Offset(delta) => {
                if delta == 0 {
                    anyhow::bail!(
                        "offset must be greater than zero to ensure the new timestamp is \
                         strictly greater than the current on-chain timestamp \
                         ({old_timestamp_usecs})"
                    );
                }
                old_timestamp_usecs.checked_add(delta).ok_or_else(|| {
                    anyhow::anyhow!(
                        "timestamp overflow: {old_timestamp_usecs} + {delta} exceeds u64::MAX"
                    )
                })?
            },
        };

        self.run_new_block(new_timestamp_usecs, old_timestamp_usecs, old_epoch)
    }

    /// 推进模拟环境到下一个 epoch。
    ///
    /// 该方法计算跨过 epoch 边界所需的最小时间戳，并在该时间执行新区块。block prologue
    /// 会检测距离上次 reconfiguration 的时间并调用 `reconfiguration::reconfigure()`。
    ///
    /// epoch interval 从链上 `BlockResource` 读取，因此即使模拟过程中修改过配置也能生效。
    pub fn advance_epoch(&mut self) -> Result<NewBlockResult> {
        let config_resource: ConfigurationResource = self.state_store.get_on_chain_config()?;
        let old_epoch = config_resource.epoch();
        let last_reconfig_time = config_resource.last_reconfiguration_time_micros();

        let current_timestamp: CurrentTimeMicroseconds = self.state_store.get_on_chain_config()?;
        let old_timestamp_usecs = current_timestamp.microseconds;

        let block_resource: BlockResource = self
            .state_store
            .get_resource(AccountAddress::ONE)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "BlockResource not found at 0x1 -- is the chain properly initialized?"
                )
            })?;
        let epoch_interval_usecs = block_resource.epoch_interval();

        // block prologue 在以下条件成立时触发 reconfiguration：
        //   timestamp - last_reconfiguration_time >= epoch_interval
        //
        // 同时新时间戳还必须严格大于当前链上时间戳。
        let epoch_boundary = last_reconfig_time
            .checked_add(epoch_interval_usecs)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "timestamp overflow: last_reconfig_time ({last_reconfig_time}) + \
                 epoch_interval ({epoch_interval_usecs}) exceeds u64::MAX"
                )
            })?;
        let min_next = old_timestamp_usecs
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("timestamp overflow: current timestamp is u64::MAX"))?;
        let new_timestamp_usecs = epoch_boundary.max(min_next);

        self.run_new_block(new_timestamp_usecs, old_timestamp_usecs, old_epoch)
    }

    /// [`new_block`](Self::new_block) 和 [`advance_epoch`](Self::advance_epoch) 的共享实现。
    fn run_new_block(
        &mut self,
        new_timestamp_usecs: u64,
        old_timestamp_usecs: u64,
        old_epoch: u64,
    ) -> Result<NewBlockResult> {
        let txn_output = self.execute_block_metadata_transaction(old_epoch, new_timestamp_usecs)?;

        let new_epoch = self
            .state_store
            .get_on_chain_config::<ConfigurationResource>()?
            .epoch();

        // 保存摘要、事件和 write set，便于人工检查 block prologue 的影响。
        let output_path = self.path.join(format!("[{}] new block", self.config.ops));
        std::fs::create_dir_all(&output_path)?;

        let summary = Summary::NewBlock {
            old_timestamp_usecs,
            new_timestamp_usecs,
            old_epoch,
            new_epoch,
        };
        std::fs::write(
            output_path.join("summary.json"),
            serde_json::to_string_pretty(&summary)?,
        )?;
        save_events(
            &output_path.join("events.json"),
            &self.state_store,
            txn_output.events(),
        )?;
        save_write_set(
            &self.state_store,
            &output_path.join("write_set.json"),
            txn_output.write_set(),
        )?;

        self.finish_op(true)?;

        Ok(NewBlockResult {
            new_timestamp_usecs,
            old_epoch,
            new_epoch,
        })
    }

    /// 通过 VM 执行一笔 `BlockMetadata` 交易。
    ///
    /// 这是 [`new_block`](Self::new_block) 使用的底层 helper，负责构造 metadata、执行 VM、
    /// 把输出 write set 应用到本地 overlay，并重新注入 randomness seed。
    ///
    /// 这里使用旧的 `Transaction::BlockMetadata`，而不是生产 validator 在启用 randomness 后使用的
    /// `Transaction::BlockMetadataExt`。旧路径会立即调用 `reconfiguration::reconfigure()`；
    /// ext 路径会调用 `reconfiguration_with_dkg::try_start()`，需要多个 block 和 validator 参与
    /// 完成 DKG。对 simulation 来说，单个 block 内完成 epoch 切换更可控，也与 e2e harness 的
    /// `FakeExecutor` 保持一致。
    fn execute_block_metadata_transaction(
        &mut self,
        epoch: u64,
        timestamp_usecs: u64,
    ) -> Result<TransactionOutput> {
        // 更新时间戳时 block prologue 要求 proposer 非零；这里从当前 validator set 取第一个。
        let validator_set: ValidatorSet = self.state_store.get_on_chain_config()?;
        let proposer = *validator_set
            .payload()
            .next()
            .ok_or_else(|| {
                anyhow::anyhow!("validator set is empty -- cannot create block metadata")
            })?
            .account_address();

        let num_validators = validator_set.num_validators();
        let previous_block_votes_bitvec = vec![0u8; num_validators.div_ceil(8)];

        let block_metadata = BlockMetadata::new(
            HashValue::zero(),
            epoch,
            0, // round (not tracked in simulation)
            proposer,
            previous_block_votes_bitvec,
            vec![], // no failed proposers
            timestamp_usecs,
        );

        let env = AptosEnvironment::new(&self.state_store);
        let vm = AptosVM::new(&env);
        let log_context = AdapterLogSchema::new(self.state_store.id(), 0);
        let resolver = self.state_store.as_move_resolver();
        let code_storage = self.state_store.as_aptos_code_storage(&env);

        let txn = SignatureVerifiedTransaction::Valid(Transaction::BlockMetadata(block_metadata));
        let (vm_status, vm_output) = vm
            .execute_single_transaction(
                &txn,
                &resolver,
                &code_storage,
                &log_context,
                &AuxiliaryInfo::new_timestamp_not_yet_assigned(0),
            )
            .map_err(|e| anyhow::anyhow!("block prologue execution failed: {:?}", e))?;

        if vm_status != VMStatus::Executed {
            anyhow::bail!(
                "block prologue execution returned non-success status: {:?}",
                vm_status
            );
        }

        let txn_output = vm_output.try_materialize_into_transaction_output(&resolver)?;
        self.state_store.apply_write_set(txn_output.write_set())?;

        // block prologue 会清掉 randomness seed；当前 `BlockMetadata` 不携带真实共识 seed，
        // 因此需要重新 patch，避免后续使用 randomness API 的交易直接 abort。
        Self::patch_randomness_seed(&self.state_store)?;

        Ok(txn_output)
    }

    /// 执行用户交易并把输出应用到 session 本地状态。
    ///
    /// 执行后会把便于审阅的输出写入独立目录：
    /// - write set 变化
    /// - 交易事件
    ///
    /// 如果 `profile_gas` 为 `true`，交易会在启用 gas profiler 的情况下执行，并在输出目录生成
    /// `gas-report`，其中包含 HTML、flamegraph 和细分 gas 报告。
    ///
    /// 启用 profiler 时，`skip_gas_profiler_consistency_check = false` 会运行 profiler 内部一致性
    /// 检查并在不一致时 panic；`true` 完全跳过检查，也不会输出诊断。CLI 等用户入口如果需要自定义
    /// 错误信息或 warn/panic 策略，应直接检查返回的 log，而不是只依赖这个布尔值。
    /// `profile_gas` 为 `false` 时该参数无效。
    pub fn execute_transaction(
        &mut self,
        txn: SignedTransaction,
        profile_gas: bool,
        skip_gas_profiler_consistency_check: bool,
    ) -> Result<(VMStatus, TransactionOutput)> {
        let env = AptosEnvironment::new(&self.state_store);
        let vm = AptosVM::new(&env);
        let log_context = AdapterLogSchema::new(self.state_store.id(), 0);

        let resolver = self.state_store.as_move_resolver();
        let code_storage = self.state_store.as_aptos_code_storage(&env);

        // 按配置执行交易；profiler 只影响计量和报告，不改变 VM 输出语义。
        let (vm_status, txn_output, gas_log) = if profile_gas {
            let (vm_status, vm_output, gas_profiler) = vm
                .execute_user_transaction_with_modified_gas_meter(
                    &resolver,
                    &code_storage,
                    &txn,
                    &log_context,
                    |gas_meter| match txn.payload() {
                        TransactionPayload::EntryFunction(entry_function) => {
                            GasProfiler::new_function(
                                gas_meter,
                                entry_function.module().clone(),
                                entry_function.function().to_owned(),
                                entry_function.ty_args().to_vec(),
                            )
                        },
                        _ => GasProfiler::new_script(gas_meter),
                    },
                    &AuxiliaryInfo::new_timestamp_not_yet_assigned(0),
                )
                .map_err(|e| anyhow::anyhow!("transaction execution failed: {:?}", e))?;
            let txn_output = vm_output.try_materialize_into_transaction_output(&resolver)?;
            // `finish` 在一致性失败时使用库内通用信息 panic；`finish_without_consistency_check`
            // 会跳过检查。需要自定义诊断的用户工具可以拿到 log 后自行调用 `check_consistency`。
            let gas_log = if skip_gas_profiler_consistency_check {
                gas_profiler.finish_without_consistency_check()
            } else {
                gas_profiler.finish()
            };
            (vm_status, txn_output, Some(gas_log))
        } else {
            let (vm_status, vm_output) = vm.execute_user_transaction(
                &resolver,
                &code_storage,
                &txn,
                &log_context,
                &AuxiliaryInfo::new_timestamp_not_yet_assigned(0),
            );
            let txn_output = vm_output.try_materialize_into_transaction_output(&resolver)?;
            (vm_status, txn_output, None)
        };

        self.state_store.apply_write_set(txn_output.write_set())?;

        fn name_from_executable(executable: &TransactionExecutable) -> String {
            match executable {
                TransactionExecutable::Script(_script) => "script".to_string(),
                TransactionExecutable::EntryFunction(entry_function) => {
                    format!(
                        "{}::{}",
                        format_module_id(entry_function.module()),
                        entry_function.function()
                    )
                },
                // TODO(ibalajiarun): 明确 encrypted transaction 在 simulation 中应如何构造和解密。
                TransactionExecutable::Empty | TransactionExecutable::Encrypted => {
                    unimplemented!(
                        "empty/encrypted executable -- unclear how this should be handled"
                    )
                },
            }
        }
        let name = match &txn.payload() {
            TransactionPayload::EntryFunction(entry_function) => {
                format!(
                    "{}::{}",
                    format_module_id(entry_function.module()),
                    entry_function.function()
                )
            },
            TransactionPayload::Script(_script) => "script".to_string(),
            TransactionPayload::Multisig(multi_sig) => {
                name_from_executable(&multi_sig.as_transaction_executable())
            },
            TransactionPayload::Payload(TransactionPayloadInner::V1 { executable, .. }) => {
                name_from_executable(executable)
            },
            TransactionPayload::ModuleBundle(_) => unreachable!(),
            TransactionPayload::EncryptedPayload(_) => "encrypted".to_string(),
        };

        let output_path = self
            .path
            .join(format!("[{}] execute {}", self.config.ops, name));
        std::fs::create_dir_all(&output_path)?;

        let summary = Summary::ExecuteTransaction {
            status: txn_output.status().clone(),
            gas_used: txn_output.gas_used(),
            fee_statement: txn_output.try_extract_fee_statement()?,
        };
        let summary_path = output_path.join("summary.json");
        std::fs::write(summary_path, serde_json::to_string_pretty(&summary)?)?;

        let events_path = output_path.join("events.json");
        save_events(&events_path, &self.state_store, txn_output.events())?;

        let write_set_path = output_path.join("write_set.json");
        save_write_set(&self.state_store, &write_set_path, txn_output.write_set())?;

        // 如果启用了 gas profiler，将报告保存为 HTML，供离线查看。
        if let Some(gas_log) = gas_log {
            gas_log.generate_html_report(output_path.join("gas-report"), name)?;
        }

        self.finish_op(true)?;

        Ok((vm_status, txn_output))
    }

    /// 执行 view function 并返回 JSON 化后的返回值。
    ///
    /// 如果 `profile_gas` 为 `true`，view 会在启用 gas profiler 的情况下执行，并在输出目录生成
    /// `gas-report`。
    ///
    /// view 不会修改本地 delta；profiler 一致性检查语义与用户交易执行相同。
    pub fn execute_view_function(
        &mut self,
        module_id: ModuleId,
        function_name: Identifier,
        ty_args: Vec<TypeTag>,
        args: Vec<Vec<u8>>,
        profile_gas: bool,
        skip_gas_profiler_consistency_check: bool,
    ) -> Result<Vec<serde_json::Value>> {
        let (output, gas_log) = if profile_gas {
            let (output, gas_profiler) = AptosVM::execute_view_function_with_modified_gas_meter(
                &self.state_store,
                module_id.clone(),
                function_name.clone(),
                ty_args.clone(),
                args,
                u64::MAX,
                |gas_meter| {
                    GasProfiler::new_function(
                        gas_meter,
                        module_id.clone(),
                        function_name.clone(),
                        ty_args.clone(),
                    )
                },
            );
            let gas_log = gas_profiler.map(|p| {
                if skip_gas_profiler_consistency_check {
                    p.finish_without_consistency_check()
                } else {
                    p.finish()
                }
            });
            (output, gas_log)
        } else {
            let output = AptosVM::execute_view_function(
                &self.state_store,
                module_id.clone(),
                function_name.clone(),
                ty_args.clone(),
                args,
                u64::MAX,
            );
            (output, None)
        };

        let (summary, res) = match output.values {
            Ok(values) => {
                let annotator = AptosValueAnnotator::new(&self.state_store);

                let returns = annotator.view_function_returns(
                    &module_id,
                    &function_name,
                    &ty_args,
                    &values,
                )?;

                let mut vals = Vec::new();
                for ret_val in returns {
                    vals.push(aptos_api_types::MoveValue::try_from(ret_val)?.json()?);
                }

                let summary = Summary::View {
                    result: ViewResult::Success(vals.clone()),
                    gas_used: output.gas_used,
                };

                (summary, Ok(vals))
            },
            Err(e) => {
                let summary = Summary::View {
                    result: ViewResult::Error(e.to_string()),
                    gas_used: output.gas_used,
                };

                (summary, Err(anyhow::anyhow!(e)))
            },
        };

        let name = format!("{}::{}", format_module_id(&module_id), function_name);

        let output_path = self
            .path
            .join(format!("[{}] view {}", self.config.ops, name,));
        std::fs::create_dir_all(&output_path)?;

        let summary_path = output_path.join("summary.json");
        std::fs::write(summary_path, serde_json::to_string_pretty(&summary)?)?;

        // 如果启用了 gas profiler，将报告保存到本次 view 的输出目录。
        if let Some(gas_log) = gas_log {
            gas_log.generate_html_report(output_path.join("gas-report"), name)?;
        }

        self.finish_op(false)?;

        res
    }

    /// 读取并 JSON 化一个 Move resource。
    ///
    /// 这是只读操作，只保存摘要，不修改 session delta。
    pub fn view_resource(
        &mut self,
        account_addr: AccountAddress,
        resource_tag: &StructTag,
    ) -> Result<Option<serde_json::Value>> {
        let state_key = StateKey::resource(&account_addr, resource_tag)?;

        let json_val = match self.state_store.get_state_value_bytes(&state_key)? {
            Some(bytes) => {
                let annotator = AptosValueAnnotator::new(&self.state_store);
                let annotated =
                    AnnotatedMoveValue::Struct(annotator.view_resource(resource_tag, &bytes)?);
                Some(aptos_api_types::MoveValue::try_from(annotated)?.json()?)
            },
            None => None,
        };

        let summary = Summary::ViewResource {
            resource_type: resource_tag.to_canonical_string(),
            resource_value: json_val.clone(),
        };

        let summary_path = self
            .path
            .join(format!(
                "[{}] view resource {}::{}::{}::{}",
                self.config.ops,
                format_address(&account_addr),
                format_address(&resource_tag.address),
                resource_tag.module,
                resource_tag.name,
            ))
            .join("summary.json");
        std::fs::create_dir_all(summary_path.parent().unwrap())?;
        std::fs::write(summary_path, serde_json::to_string_pretty(&summary)?)?;

        self.finish_op(false)?;

        Ok(json_val)
    }

    /// 读取并 JSON 化一个 Move resource group。
    ///
    /// 如果传入 `derived_object_address`，会先计算派生对象地址，再按 resource group 的状态键读取。
    pub fn view_resource_group(
        &mut self,
        account_addr: AccountAddress,
        resource_group_tag: &StructTag,
        derived_object_address: Option<AccountAddress>,
    ) -> Result<Option<serde_json::Value>> {
        let account_addr = match derived_object_address {
            Some(addr) => create_derived_object_address(account_addr, addr),
            None => account_addr,
        };

        let state_key = StateKey::resource_group(&account_addr, resource_group_tag);

        let json_val = match self.state_store.get_state_value_bytes(&state_key)? {
            Some(bytes) => {
                let group: BTreeMap<StructTag, Vec<u8>> = bcs::from_bytes(&bytes)?;

                let annotator = AptosValueAnnotator::new(&self.state_store);

                let mut group_deserialized = BTreeMap::new();
                for (resource_tag, bytes) in group {
                    let annotated =
                        AnnotatedMoveValue::Struct(annotator.view_resource(&resource_tag, &bytes)?);
                    group_deserialized.insert(
                        resource_tag.to_canonical_string(),
                        aptos_api_types::MoveValue::try_from(annotated)?.json()?,
                    );
                }

                Some(json!(group_deserialized))
            },
            None => None,
        };

        let summary = Summary::ViewResourceGroup {
            group_type: resource_group_tag.to_canonical_string(),
            group_value: json_val.clone(),
        };

        let summary_path = self
            .path
            .join(format!(
                "[{}] view resource group {}::{}::{}::{}",
                self.config.ops,
                format_address(&account_addr),
                format_address(&resource_group_tag.address),
                resource_group_tag.module,
                resource_group_tag.name,
            ))
            .join("summary.json");
        std::fs::create_dir_all(summary_path.parent().unwrap())?;
        std::fs::write(summary_path, serde_json::to_string_pretty(&summary)?)?;

        self.finish_op(false)?;

        Ok(json_val)
    }
}
