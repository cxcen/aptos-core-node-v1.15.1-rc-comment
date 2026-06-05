// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! AptosVM 的发布与调用 verifier 集合。
//!
//! 子模块只校验模块 metadata、native 发布、resource group、event、transaction argument 和
//! view function 规则；校验失败会阻止执行继续，但 verifier 本身不产生提交写集。

pub(crate) mod event_validation;
pub(crate) mod module_init;
pub(crate) mod native_validation;
pub(crate) mod resource_groups;
pub mod transaction_arg_validation;
pub(crate) mod view_function;
