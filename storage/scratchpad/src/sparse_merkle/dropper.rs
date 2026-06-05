// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_drop_helper::async_concurrent_dropper::AsyncConcurrentDropper;
use once_cell::sync::Lazy;

/// 后台 subtree dropper。
///
/// sparse merkle tree 的 root 可能持有大量递归节点；在 `Inner::drop` 中把 root 交给后台
/// dropper，可以避免同步析构阻塞执行线程，并降低深递归 drop 造成栈压力的风险。
pub static SUBTREE_DROPPER: Lazy<AsyncConcurrentDropper> =
    Lazy::new(|| AsyncConcurrentDropper::new("smt_subtree", 32, 8));
