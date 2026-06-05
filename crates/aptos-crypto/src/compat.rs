// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 为需要实现 [RustCrypto](https://github.com/RustCrypto) trait 的类型提供 wrapper 结构。

use digest::{
    consts::{U136, U32},
    generic_array::GenericArray,
    BlockInput, Digest, FixedOutput, Reset, Update,
};
use tiny_keccak::{Hasher, Sha3};

/// [`tiny_keccak::Sha3::v256`] 的 wrapper，实现 RustCrypto [`digest`] trait
/// [`BlockInput`]、[`Update`]、[`Reset`] 和 [`FixedOutput`]。因此，该 wrapper 可用于
/// 需要 hash 函数的 RustCrypto API（通常要求实现 [`Digest`]）。
#[derive(Clone)]
pub struct Sha3_256(Sha3);

// 确保实现 Digest trait alias 所需的全部子 trait。
static_assertions::assert_impl_all!(Sha3_256: Digest);

impl Default for Sha3_256 {
    #[inline]
    fn default() -> Self {
        Self(Sha3::v256())
    }
}

impl BlockInput for Sha3_256 {
    type BlockSize = U136;
}

impl Update for Sha3_256 {
    #[inline]
    fn update(&mut self, data: impl AsRef<[u8]>) {
        self.0.update(data.as_ref());
    }
}

impl Reset for Sha3_256 {
    #[inline]
    fn reset(&mut self) {
        *self = Self::default();
    }
}

impl FixedOutput for Sha3_256 {
    type OutputSize = U32;

    #[inline]
    fn finalize_into(self, out: &mut GenericArray<u8, Self::OutputSize>) {
        self.0.finalize(out.as_mut());
    }

    #[inline]
    fn finalize_into_reset(&mut self, out: &mut GenericArray<u8, Self::OutputSize>) {
        self.clone().finalize_into(out);
        Reset::reset(self)
    }
}
