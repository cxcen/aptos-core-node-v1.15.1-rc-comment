// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! FPTX 方案共享的代数、ciphertext、digest 和 key derivation 组件。
//!
//! 这里的 helper 只验证本地数学关系，例如 KZG eval proof、shifted BLS share 或
//! associated data 绑定；调用方仍需保证 round、ciphertext 顺序和上层共识输入一致。
pub mod algebra;
pub mod ciphertext;
pub mod digest;
pub mod digest_key_file;
pub mod encryption_key;
pub mod ids;
pub mod key_derivation;
pub mod symmetric;
