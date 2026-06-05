// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! PVSS transcript 的签名 wrapper。
//! 该模块把 dealt public key 与 session id 绑定到 BLS12-381 签名中，用于上层 DKG
//! 认证 dealer contribution；签名验证不替代 transcript 数学验证，也不替代 epoch/member
//! set 一致性检查。

pub mod generic_signing;

pub use generic_signing::GenericSigning;
