// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos 内部使用的小型集合 helper。
//!
//! 这些类型只封装本地内存中的数据结构行为，不提供持久化、并发同步或协议级正确性保证。

mod bounded_vec_deque;

pub use bounded_vec_deque::BoundedVecDeque;
