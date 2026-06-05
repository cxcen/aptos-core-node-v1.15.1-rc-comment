// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! randomness native 的交易内计数器上下文。
//!
//! 随机性 API 依赖入口函数的 `#[randomness]`/unbiasable 标记。native 不直接生成随机数，
//! 只返回并递增交易本地 8 字节 counter；调用方再把 counter 纳入随机字节派生。若当前
//! 交易未标记为 unbiasable，返回 `E_API_USE_SUSCEPTIBLE_TO_TEST_AND_ABORT` Move abort，
//! 防止 test-and-abort 偏置。

use aptos_gas_schedule::{
    gas_feature_versions::RELEASE_V1_23,
    gas_params::natives::aptos_framework::RANDOMNESS_FETCH_AND_INC_COUNTER,
};
use aptos_native_interface::{
    RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError, SafeNativeResult,
};
use better_any::{Tid, TidAble};
use move_vm_runtime::{
    native_extensions::{NativeRuntimeRefCheckModelsCompleted, SessionListener},
    native_functions::NativeFunction,
};
use move_vm_types::{loaded_data::runtime_types::Type, values::Value};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

const E_API_USE_SUSCEPTIBLE_TO_TEST_AND_ABORT: u64 = 1;

#[derive(Tid, Default)]
pub struct RandomnessContext {
    // 交易本地 8 字节 counter；每请求一次 32 字节随机 blob 就递增。
    txn_local_state: Vec<u8>,
    // 当前交易 payload 是带 `#[randomness]` 注解的 public(friend)/private entry 时为 true。
    unbiasable: bool,
}

impl SessionListener for RandomnessContext {
    fn start(&mut self, _session_hash: &[u8; 32], _script_hash: &[u8], _session_counter: u8) {
        self.txn_local_state = vec![0; 8];
        self.unbiasable = false;
    }

    fn finish(&mut self) {
        // 随机性上下文不写 storage。
    }

    fn abort(&mut self) {
        // abort 不需要回滚 storage；下一次 session start 会重置本地 counter。
    }
}

impl NativeRuntimeRefCheckModelsCompleted for RandomnessContext {
    // 这些 native 不返回引用，不需要 ref-check model。
}

impl RandomnessContext {
    pub fn new() -> Self {
        Self {
            txn_local_state: vec![0; 8],
            unbiasable: false,
        }
    }

    pub fn increment(&mut self) {
        for byte in self.txn_local_state.iter_mut() {
            if *byte < 255 {
                *byte += 1;
                break;
            } else {
                *byte = 0;
            }
        }
    }

    pub fn mark_unbiasable(&mut self) {
        self.unbiasable = true;
    }

    pub fn is_unbiasable(&self) -> bool {
        self.unbiasable
    }
}

pub fn fetch_and_increment_txn_counter(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    _args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    if context.gas_feature_version() >= RELEASE_V1_23 {
        context.charge(RANDOMNESS_FETCH_AND_INC_COUNTER)?;
    }

    let ctx = context.extensions_mut().get_mut::<RandomnessContext>();
    if !ctx.is_unbiasable() {
        // 这是 Move 级 abort，用于禁止可通过 abort 偏置结果的调用上下文。
        return Err(SafeNativeError::abort(
            E_API_USE_SUSCEPTIBLE_TO_TEST_AND_ABORT,
        ));
    }

    let ret = ctx.txn_local_state.to_vec();
    ctx.increment();
    // 返回旧 counter，并把上下文递增到下一次调用；`SmallVec` 中只含一个 vector<u8>。
    Ok(smallvec![Value::vector_u8(ret)])
}

pub fn is_unbiasable(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    _args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    // 随机性交易需要特殊 prologue 预扣最大 gas，因此要求入口函数显式标记为
    // unbiasable；这里在运行时读取该标记。
    let is_unbiasable = context
        .extensions()
        .get::<RandomnessContext>()
        .is_unbiasable();

    // TODO: 评估是否补充 gas charge。
    Ok(smallvec![Value::bool(is_unbiasable)])
}

pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = vec![
        (
            "fetch_and_increment_txn_counter",
            fetch_and_increment_txn_counter as RawSafeNative,
        ),
        ("is_unbiasable", is_unbiasable),
    ];

    builder.make_named_natives(natives)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_extension_update() {
        let mut ctx = RandomnessContext::new();
        ctx.unbiasable = true;
        ctx.txn_local_state = vec![1; 8];
        ctx.start(&[0; 32], &[], 0);

        let RandomnessContext {
            txn_local_state,
            unbiasable,
        } = ctx;
        assert!(!unbiasable);
        assert_eq!(txn_local_state, vec![0; 8]);
    }
}
