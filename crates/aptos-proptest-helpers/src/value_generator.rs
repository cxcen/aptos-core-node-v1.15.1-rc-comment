// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use proptest::{
    strategy::{Strategy, ValueTree},
    test_runner::{Config, TestRng, TestRunner},
};

/// 从 proptest strategy 中生成单个值的测试上下文。
///
/// Proptest 的核心是 value tree：它既能生成复杂值，也能在失败时 shrink 到更简单的值。
/// benchmark 或语料生成场景通常只需要当前值，不需要 shrink 流程；该结构封装 `TestRunner`
/// 来提供这种便捷入口。生成结果只用于测试，不提供生产随机性或安全不可预测性。
#[derive(Default)]
pub struct ValueGenerator {
    runner: TestRunner,
}

impl ValueGenerator {
    /// 使用 proptest 默认 RNG 创建 value generator。
    pub fn new() -> Self {
        Default::default()
    }

    /// 使用调用方提供的 `TestRng` 创建 value generator。
    pub fn new_with_rng(rng: TestRng) -> Self {
        Self {
            runner: TestRunner::new_with_rng(Config::default(), rng),
        }
    }

    /// 使用确定性 RNG 创建 value generator。
    ///
    /// 该 generator 使用 proptest 的硬编码 seed，因此同一 proptest 版本下测试结果可预测。
    /// 升级 proptest 可能改变 seed 或生成策略的具体输出。
    pub fn deterministic() -> Self {
        Self {
            runner: TestRunner::deterministic(),
        }
    }

    /// 为给定 strategy 生成一个当前值。
    ///
    /// 如果创建 value tree 失败会 panic；实际场景通常是 strategy 内部 reject 次数过多。
    pub fn generate<S: Strategy>(&mut self, strategy: S) -> S::Value {
        strategy
            .new_tree(&mut self.runner)
            .expect("creating a new value should succeed")
            .current()
    }
}
