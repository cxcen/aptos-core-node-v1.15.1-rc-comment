// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! batch encryption digest 计算所需的多项式工具。
//!
//! 这些模块实现乘积树、多点求值和 FK/Toeplitz 加速路径，用来为每个 ciphertext `Id`
//! 生成 KZG eval proof；它们不负责判断输入 batch 是否来自合法共识流程。
pub mod differentiate;
pub mod fk_algorithm;
pub mod mult_tree;
pub mod multi_point_eval;
