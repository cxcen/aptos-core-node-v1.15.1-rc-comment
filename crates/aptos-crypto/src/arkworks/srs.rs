// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Structured Reference String (SRS) 辅助工具。
//!
//! 本模块定义在 pairing-based 和 polynomial-commitment 风格密码学协议中使用
//! Structured Reference String (SRS) 的数据结构与 helper。

use crate::utils;
use ark_ec::CurveGroup;
use ark_ff::Field;
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, Read, SerializationError, Valid, Validate,
    Write,
};
use std::ops::Sub;

/// 表示 Structured Reference String (SRS) 的 basis 类型。
///
/// 该枚举是轻量级 discriminator，用于 *selecting* 要使用的 SRS 构造。
pub enum SrsType {
    /// SRS 使用 Lagrange basis。
    Lagrange,
    /// SRS 使用 Powers-of-Tau basis。
    PowersOfTau,
}

/// Structured Reference String (SRS) 的具体表示。
///
/// 该枚举保存定义 SRS 的实际 group elements，并由曲线 group 表示参数化。
/// 每个 variant 对应一种常见于 polynomial commitment schemes 的 basis。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SrsBasis<C: CurveGroup> {
    /// SRS 以 Lagrange basis 表示。
    Lagrange {
        /// 向量 `[G·ℓ_0(τ), G·ℓ_1(τ), G·ℓ_2(τ), …]`，其中 `G` 是固定 generator。
        lagr: Vec<C::Affine>,
    },

    /// SRS 以 Powers-of-Tau basis 表示。
    PowersOfTau {
        /// 向量 `[G, G·τ, G·τ², …]`，其中 `G` 是固定 generator。
        tau_powers: Vec<C::Affine>,
    },
}

impl<C: CurveGroup> SrsBasis<C> {
    /// basis 大小。
    pub fn size(&self) -> usize {
        match self {
            SrsBasis::Lagrange { lagr } => lagr.len(),
            SrsBasis::PowersOfTau { tau_powers } => tau_powers.len(),
        }
    }
}

// 枚举需要手写 (de)serialization。
impl<C: CurveGroup> CanonicalSerialize for SrsBasis<C> {
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        match self {
            SrsBasis::Lagrange { lagr: lagr_g1 } => {
                0u8.serialize_with_mode(&mut writer, compress)?; // variant tag。
                lagr_g1.serialize_with_mode(&mut writer, compress)?;
            },
            SrsBasis::PowersOfTau {
                tau_powers: tau_powers_g1,
            } => {
                1u8.serialize_with_mode(&mut writer, compress)?; // variant tag。
                tau_powers_g1.serialize_with_mode(&mut writer, compress)?;
            },
        }
        Ok(())
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        1 + match self {
            SrsBasis::Lagrange { lagr: lagr_g1 } => lagr_g1.serialized_size(compress),
            SrsBasis::PowersOfTau {
                tau_powers: tau_powers_g1,
            } => tau_powers_g1.serialized_size(compress),
        }
    }
}

impl<C: CurveGroup> Valid for SrsBasis<C> {
    fn check(&self) -> Result<(), SerializationError> {
        match self {
            SrsBasis::Lagrange { lagr: lagr_g1 } => {
                for g in lagr_g1 {
                    g.check()?;
                }
            },
            SrsBasis::PowersOfTau {
                tau_powers: tau_powers_g1,
            } => {
                for g in tau_powers_g1 {
                    g.check()?;
                }
            },
        }
        Ok(())
    }
}

impl<C: CurveGroup> CanonicalDeserialize for SrsBasis<C> {
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: Compress,
        validate: Validate,
    ) -> Result<Self, SerializationError> {
        // 先读取 variant tag。
        let tag = u8::deserialize_with_mode(&mut reader, compress, validate)?;

        match tag {
            0 => {
                // Lagrange variant。
                let lagr =
                    Vec::<C::Affine>::deserialize_with_mode(&mut reader, compress, validate)?;
                Ok(SrsBasis::Lagrange { lagr })
            },
            1 => {
                // Powers-of-Tau variant。
                let tau_powers =
                    Vec::<C::Affine>::deserialize_with_mode(&mut reader, compress, validate)?;
                Ok(SrsBasis::PowersOfTau { tau_powers })
            },
            _ => Err(SerializationError::InvalidData),
        }
    }
}

/// 构造 Lagrange basis 下的 Structured Reference String (SRS)。
///
/// 该函数生成序列：
/// `[G·ℓ_0(τ), G·ℓ_1(τ), G·ℓ_2(τ), …, G·ℓ_{n - 1}(τ)]`,
/// 并以 affine form 返回结果。
/// 调用方负责保证 `tau` 的来源满足协议的可信设置/不可知性要求。
#[allow(non_snake_case)]
pub fn lagrange_basis<C: CurveGroup>(
    group_generator: C,
    tau: C::ScalarField,
    n: usize,
    eval_dom: Radix2EvaluationDomain<C::ScalarField>,
) -> Vec<C::Affine> {
    let powers_of_tau = utils::powers(tau, n);
    let lagr_basis_scalars = eval_dom.ifft(&powers_of_tau);
    debug_assert!(lagr_basis_scalars.iter().sum::<C::ScalarField>() == C::ScalarField::ONE);

    group_generator.batch_mul(&lagr_basis_scalars)
}

/// 构造 Powers-of-Tau basis 下的 Structured Reference String (SRS)。
///
/// 该函数生成序列：
/// `[G, G·τ, G·τ², …, G·τ^(n - 1)]`,
/// 并以 affine form 返回结果。这里的常量/τ 幂不是运行时可随意调节的安全参数；
/// 其安全性由外层 SRS 生成流程决定。
#[allow(non_snake_case)]
pub fn powers_of_tau<C: CurveGroup>(
    group_generator: C,
    tau: C::ScalarField,
    n: usize,
) -> Vec<C::Affine> {
    // 这里和上面的 `lagrange_basis()` 必须在 `CurveGroup` 而不是 `AffineRepr` 上工作，
    // 因为目前只有前者为其元素实现了 `batch_mul()`，并且它明显快于朴素做法：
    //
    // let mut proj = Vec::with_capacity(n);
    // proj.push(base.into_group());
    // for i in 0..(n - 1) {
    //     proj.push(proj[i] * tau);
    // }
    // A::Group::normalize_batch(&proj)

    let powers_of_tau = utils::powers(tau, n);

    group_generator.batch_mul(&powers_of_tau)
}

/// 将 coefficient basis 下的 SRS 转换为 Lagrange basis。
pub fn convert_to_lagrange_basis<C: CurveGroup>(
    powers_of_tau: &[C::Affine],
    eval_dom: Radix2EvaluationDomain<C::ScalarField>,
) -> Vec<C::Affine>
where
    C::Affine: Sub<Output = C>,
{
    let powers_of_tau_projective: Vec<C> = powers_of_tau.iter().map(|elt| C::from(*elt)).collect();
    eval_dom
        .ifft(&powers_of_tau_projective)
        .into_iter()
        .map(|elt| C::Affine::from(elt))
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::arkworks::srs::{convert_to_lagrange_basis, lagrange_basis, powers_of_tau};
    use ark_bls12_381::{Fr, G1Affine, G1Projective};
    use ark_ec::PrimeGroup as _;
    use ark_ff::UniformRand;
    use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
    use ark_std::rand::thread_rng;

    #[test]
    fn test_pot_lagrange_basis_equivalence() {
        let n = 8;
        let mut rng = thread_rng();
        let tau = Fr::rand(&mut rng);
        let eval_domain = Radix2EvaluationDomain::new(n).unwrap();

        let pot: Vec<G1Affine> = powers_of_tau(G1Projective::generator(), tau, n);
        let lagrange: Vec<G1Affine> =
            lagrange_basis(G1Projective::generator(), tau, n, eval_domain);
        let lagrange_converted: Vec<G1Affine> =
            convert_to_lagrange_basis::<G1Projective>(&pot, eval_domain);
        assert_eq!(lagrange_converted.len(), lagrange.len());
        assert_eq!(lagrange_converted, lagrange);
    }

    #[test]
    fn test_pot_lagrange_basis_equivalence_random_generator() {
        let n = 8;
        let mut rng = thread_rng();
        let tau = Fr::rand(&mut rng);
        let eval_domain = Radix2EvaluationDomain::new(n).unwrap();

        let generator = G1Projective::rand(&mut rng);

        let pot: Vec<G1Affine> = powers_of_tau(generator, tau, n);
        let lagrange: Vec<G1Affine> = lagrange_basis(generator, tau, n, eval_domain);
        let lagrange_converted: Vec<G1Affine> =
            convert_to_lagrange_basis::<G1Projective>(&pot, eval_domain);
        assert_eq!(lagrange_converted.len(), lagrange.len());
        assert_eq!(lagrange_converted, lagrange);
    }
}
