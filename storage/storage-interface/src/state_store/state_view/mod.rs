// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! state view 适配层。
//!
//! 这些 view 把执行和查询所需的状态读取固定在明确版本上：DB view 直接读持久化版本，
//! cached view 叠加 speculative delta 并记忆化读取，hot view 则作为 cold DB 之前的
//! 覆盖层。历史读取是否成功仍受 AptosDB pruner 进度约束。

pub mod cached_state_view;
pub mod db_state_view;
pub mod hot_state_view;
