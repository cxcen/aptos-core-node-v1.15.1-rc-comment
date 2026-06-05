// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `aptos-dkg` 提供 DKG/PVSS、PCS、range proof、sigma protocol 和 weighted VUF
//! 的密码学构件。crate 本身不维护线上持久状态，调用方通常是共识或随机性相关的
//! 上层协议，负责在每个 epoch/session 中传入一致的 player index、权重、threshold、
//! public parameters、domain separator 以及 transcript 上下文。
//!
//! 这里的 proof/verify helper 只检查局部数学关系、序列化一致性和
//! Fiat-Shamir transcript 中显式写入的上下文；它们不会自动保证 DKG 会话安全，
//! 也不会替调用方校验网络观察、epoch 绑定、参与者集合或公钥目录是否一致。错误通过
//! `anyhow::Result`、反序列化校验或断言暴露，正常生产路径应避免把测试用
//! `generate`/insecure public parameters 接入线上热路径。

#![allow(clippy::redundant_static_lifetimes)]
#![allow(clippy::needless_return)]
#![allow(clippy::clone_on_copy)]
#![allow(clippy::needless_borrow)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::let_and_return)]
#![allow(clippy::ptr_arg)]
#![allow(clippy::useless_conversion)]
#![allow(clippy::declare_interior_mutable_const)]
#![allow(clippy::redundant_closure)]
#![allow(clippy::map_identity)]
#![allow(clippy::let_unit_value)]
#![allow(clippy::vec_init_then_push)]
#![allow(clippy::to_string_in_format_args)]
#![allow(clippy::borrow_interior_mutable_const)]

use crate::pvss::{traits, Player};
use aptos_crypto::arkworks::{
    random::{sample_field_element, UniformRand},
    shamir::{Reconstructable, ShamirShare, ShamirThresholdConfig},
};
pub use aptos_crypto::{
    blstrs as algebra,
    blstrs::{G1_PROJ_NUM_BYTES, G2_PROJ_NUM_BYTES, SCALAR_NUM_BYTES},
};
use ark_ff::{Fp, FpConfig, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use more_asserts::{assert_ge, assert_le};
use rand::Rng;
pub use utils::random::DST_RAND_CORE_HELL;

pub mod dlog;
pub(crate) mod fiat_shamir;
pub mod pcs;
pub mod pvss;
pub mod range_proofs;
pub mod sigma_protocol;
pub mod utils;
pub mod weighted_vuf;

/// `E::ScalarField` 的透明包装，用来避免 trait implementation 重叠。
/// 如果直接同时为 `blstrs::Scalar` 和某个通用 `E::ScalarField` 实现同一 trait，
/// Rust 需要考虑未来某个 pairing engine 可能令 `E::ScalarField = blstrs::Scalar`，
/// 从而拒绝这些 impl。例如：
///
/// - `impl<Trait> for blstrs::Scalar`
/// - `impl<Trait> for E::ScalarField`
///
/// 类似问题也会出现在 `impl<T: Trait> for Vec<T>` 这类 blanket implementation 上，
/// 因为类型系统也必须保守地处理 `Vec<T>` 与 `E::ScalarField` 的潜在重叠。
#[repr(transparent)]
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scalar<F: PrimeField>(pub F);

impl<F: PrimeField> Scalar<F> {
    /// 将 `&[Scalar<F>]` 安全复制为 `Vec<F>`。虽然 `#[repr(transparent)]`
    /// 理论上可配合 unsafe 做零拷贝转换，但这里保持安全 Rust，避免把布局假设扩散到调用方。
    pub fn slice_as_inner(slice: &[Self]) -> Vec<F> {
        slice.iter().map(|s| s.0).collect()
    }

    /// 将 `Vec<Scalar<F>>` 安全拆成内部 `Vec<F>`。
    pub fn vec_into_inner(v: Vec<Self>) -> Vec<F> {
        v.into_iter().map(|s| s.0).collect()
    }

    /// 将 `Vec<F>` 安全包装为 `Vec<Scalar<F>>`。
    pub fn vec_from_inner(v: Vec<F>) -> Vec<Self> {
        v.into_iter().map(Self).collect()
    }

    /// 将二维内部标量向量安全包装为二维 `Scalar<F>` 向量。
    pub fn vecvec_from_inner(vv: Vec<Vec<F>>) -> Vec<Vec<Self>> {
        vv.into_iter().map(Self::vec_from_inner).collect()
    }

    /// 从内部标量 slice 复制并包装出 `Vec<Scalar<F>>`。
    pub fn vec_from_inner_slice(slice: &[F]) -> Vec<Self> {
        slice.iter().copied().map(Self).collect()
    }

    /// 将三维内部标量向量安全包装为三维 `Scalar<F>` 向量。
    pub fn vecvecvec_from_inner(vvv: Vec<Vec<Vec<F>>>) -> Vec<Vec<Vec<Self>>> {
        vvv.into_iter().map(Self::vecvec_from_inner).collect()
    }

    pub fn into_fr(&self) -> F {
        self.0
    }
}

impl<F: PrimeField> UniformRand for Scalar<F> {
    fn rand<R: Rng>(rng: &mut R) -> Self {
        Scalar(sample_field_element(rng))
    }
}

impl<const N: usize, P: FpConfig<N>> Reconstructable<ShamirThresholdConfig<Fp<P, N>>>
    for Scalar<Fp<P, N>>
{
    type ShareValue = Scalar<Fp<P, N>>;

    fn reconstruct(
        sc: &ShamirThresholdConfig<Fp<P, N>>,
        shares: &[ShamirShare<Self::ShareValue>],
    ) -> anyhow::Result<Self> {
        assert_ge!(shares.len(), sc.get_threshold());
        assert_le!(shares.len(), sc.get_total_num_players());

        let shares_destructured: Vec<(Player, Fp<P, N>)> = shares
            .iter()
            .map(|(player, scalar)| (*player, scalar.0))
            .collect();

        Ok(Scalar(Fp::<P, N>::reconstruct(sc, &shares_destructured)?))
    }
}
