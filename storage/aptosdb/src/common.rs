// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub const LEDGER_DB_NAME: &str = "ledger_db";
pub const STATE_MERKLE_DB_NAME: &str = "state_merkle_db";

// TODO: 要么实现迭代 API，让非常旧的客户端可以分段追赶长历史；要么保证总有足够新的
// waypoint，并且客户端知道从该 waypoint 启动。
pub(crate) const MAX_NUM_EPOCH_ENDING_LEDGER_INFO: usize = 100;
