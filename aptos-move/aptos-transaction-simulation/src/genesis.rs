// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 交易模拟使用的测试 genesis change set。
//!
//! 该模块只为 simulation 工具提供一个可复用的初始状态头：它调用 `aptos-vm-genesis`
//! 生成测试用 genesis 写集，并在进程内通过 `Lazy` 缓存。生产节点的 genesis 初始化会走
//! node/bootstrap 配置路径，不会通过这里决定链上真实初始状态或共识提交结果。

use aptos_types::transaction::ChangeSet;
use aptos_vm_genesis::generate_genesis_change_set_for_testing;
use once_cell::sync::Lazy;

/// simulation 本地 overlay 的 genesis 基线。
///
/// 该值表示“从空状态应用测试 genesis 后”的 change set 头部，供后续模拟交易叠加 delta。
/// 它不会写入真实 AptosDB，也不携带生产链的 validator set、waypoint 或 reconfiguration
/// 证明语义；调用方只能把它当成离线复现和单机调试的便利输入。
pub static GENESIS_CHANGE_SET_HEAD: Lazy<ChangeSet> =
    Lazy::new(generate_genesis_change_set_for_testing);
