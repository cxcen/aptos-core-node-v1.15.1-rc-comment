// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    pvss::chunky::chunks::le_chunks_to_scalar,
    sigma_protocol,
    sigma_protocol::{
        homomorphism,
        homomorphism::{fixed_base_msms, EntrywiseMap},
    },
    Scalar,
};
use anyhow::{anyhow, Result};
use aptos_crypto::arkworks::{self, msm::MsmInput};
use aptos_crypto_derive::SigmaProtocolWitness;
use ark_ec::{scalar_mul::BatchMulPreprocessing, CurveGroup};
use ark_ff::PrimeField;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Write,
};
use std::fmt::{Debug, Formatter, Result as FmtResult};

pub const DST: &[u8; 34] = b"APTOS_CHUNKED_COMMIT_HOM_SIGMA_DST";

/// 本文件定义一个 "commitment" homomorphism：
/// 输入是 scalar 的 chunk 表示，先 unchunk 回 scalar，再用 affine 表示的 base group element
/// 逐个相乘。
///
/// 等价于 `[base * unchunk(chunks) for chunks in chunked_scalars]`。
///
/// 这里没有按 player 组织数据，而采用更扁平的 layout；旧的按 player 版本仍在仓库历史中。
/// 这主要减少嵌套层级，不改变证明语义。调用方必须保证 chunk 顺序、`ell` 和 public parameters
/// 与 transcript 中的 range proof/SoK 一致。
pub struct Homomorphism<'a, C: CurveGroup> {
    pub base: C::Affine,
    pub table: &'a BatchMulPreprocessing<C>, // TODO: 是否改用 Arc。
    pub ell: usize,
}

impl<'a, C: CurveGroup> Clone for Homomorphism<'a, C> {
    fn clone(&self) -> Self {
        Self {
            base: self.base.clone(),
            table: self.table, // 只复制引用。
            ell: self.ell,
        }
    }
}

impl<'a, C: CurveGroup> PartialEq for Homomorphism<'a, C> {
    fn eq(&self, other: &Self) -> bool {
        self.base == other.base && self.ell == other.ell
        // equality 忽略可重建的预处理表。
    }
}

impl<'a, C: CurveGroup> Eq for Homomorphism<'a, C> {}

impl<'a, C: CurveGroup> Debug for Homomorphism<'a, C> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Homomorphism")
            .field("base", &self.base)
            .field("ell", &self.ell)
            .field("table", &"<skipped>")
            .finish()
    }
}

impl<'a, C: CurveGroup> CanonicalSerialize for Homomorphism<'a, C> {
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        self.base.serialize_with_mode(&mut writer, compress)?;
        self.ell.serialize_with_mode(&mut writer, compress)?;
        Ok(())
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        self.base.serialized_size(compress) + self.ell.serialized_size(compress)
    }
}

// pub type CodomainShape<T> = VectorShape<T>;
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct CodomainShape<T: CanonicalSerialize + CanonicalDeserialize + Clone>(pub Vec<T>);

impl<T> EntrywiseMap<T> for CodomainShape<T>
where
    T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq,
{
    type Output<U>
        = CodomainShape<U>
    where
        U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;

    fn try_map<U, E, F>(self, f: F) -> Result<Self::Output<U>, E>
    where
        F: FnMut(T) -> Result<U, E>,
        U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq,
    {
        Ok(CodomainShape(
            self.0.into_iter().map(f).collect::<Result<Vec<_>, _>>()?,
        ))
    }
}

impl<T> IntoIterator for CodomainShape<T>
where
    T: CanonicalSerialize + CanonicalDeserialize + Clone,
{
    type IntoIter = std::vec::IntoIter<T>;
    type Item = T;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

// scalar 列表上的向量；每个 scalar 又对应一个 chunk 向量。
#[derive(
    SigmaProtocolWitness, CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq,
)]
pub struct Witness<F: PrimeField> {
    pub chunked_values: Vec<Vec<Scalar<F>>>,
}

impl<'a, C: CurveGroup> homomorphism::Trait for Homomorphism<'a, C> {
    type Codomain = CodomainShape<C>;
    type CodomainNormalized = CodomainShape<C::Affine>;
    type Domain = Witness<C::ScalarField>;

    fn apply(&self, input: &Self::Domain) -> Result<Self::Codomain> {
        // 逐项将 chunked value 转回 scalar。
        let scalars: Vec<C::ScalarField> = input
            .chunked_values
            .iter()
            .map(|chunks| le_chunks_to_scalar(self.ell, &Scalar::slice_as_inner(chunks)))
            .collect();

        // 使用 base element 执行 batch multiplication。
        let outputs = arkworks::batch_mul(&self.table, &scalars);

        Ok(CodomainShape(outputs))
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        <Homomorphism<C> as fixed_base_msms::Trait>::normalize_output(value)
    }
}

impl<'a, C: CurveGroup> fixed_base_msms::Trait for Homomorphism<'a, C> {
    type Base = C::Affine;
    type CodomainShape<T>
        = CodomainShape<T>
    where
        T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;
    type MsmOutput = C;
    type Scalar = C::ScalarField;

    fn msm_terms(
        &self,
        input: &Self::Domain,
    ) -> Result<Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>> {
        let mut terms = Vec::new();

        for chunks in &input.chunked_values {
            terms.push(MsmInput {
                bases: vec![self.base.clone()],
                scalars: vec![le_chunks_to_scalar(
                    self.ell,
                    &Scalar::slice_as_inner(chunks),
                )],
            });
        }

        Ok(CodomainShape(terms))
    }

    fn msm_eval(input: MsmInput<Self::Base, Self::Scalar>) -> Result<Self::MsmOutput> {
        C::msm(input.bases(), input.scalars())
            .map_err(|e| anyhow!("MSM failed: length mismatch (min length {})", e))
    }

    fn batch_normalize(msm_output: Vec<Self::MsmOutput>) -> Vec<Self::Base> {
        C::normalize_batch(&msm_output)
    }
}

impl<'a, C: CurveGroup> sigma_protocol::CurveGroupTrait for Homomorphism<'a, C> {
    type Group = C;

    fn dst(&self) -> Vec<u8> {
        DST.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pvss::chunky::chunks::{le_chunks_to_scalar, scalar_to_le_chunks},
        sigma_protocol::homomorphism::Trait as _,
    };
    use aptos_crypto::arkworks::random::{sample_field_elements, unsafe_random_point};
    use ark_bls12_381::{G1Affine, G1Projective};
    use rand::thread_rng;

    #[test]
    #[allow(non_snake_case)]
    fn test_chunked_homomorphism_ell_16() {
        let mut rng = thread_rng();

        // 参数。
        let ell = 16;
        let num_scalars = 8;

        // 随机 base。
        let base = unsafe_random_point::<G1Affine, _>(&mut rng);

        // 创建随机 scalars。
        let scalars = sample_field_elements(num_scalars, &mut rng);

        // 将每个 scalar 拆成 `ell` bit 的 little-endian chunks。
        let chunked_values: Vec<Vec<Scalar<_>>> = scalars
            .iter()
            .map(|s| {
                scalar_to_le_chunks(ell, s)
                    .into_iter()
                    .map(|chunk| Scalar(chunk))
                    .collect::<Vec<_>>()
            })
            .collect();

        let witness = Witness {
            chunked_values: chunked_values.clone(),
        };

        // 从 projective base 创建预处理表，模式与 `chunked_elgamal_pp.rs` 相同。
        let table = BatchMulPreprocessing::new(base.into(), num_scalars);
        let hom = Homomorphism::<G1Projective> {
            base,
            table: &table,
            ell,
        };

        // 应用 homomorphism。
        let CodomainShape(outputs) = hom.apply(&witness).expect("apply");

        // 检查正确性：
        // base * unchunk(chunks) == output。
        let mut output_iter = outputs.iter();
        for scalar_chunks in chunked_values.iter() {
            let V = output_iter.next().expect("Mismatch in output length");

            let reconstructed = le_chunks_to_scalar(ell, &Scalar::slice_as_inner(scalar_chunks));

            let expected = base * reconstructed;
            assert_eq!(
                *V, expected,
                "Homomorphism output does not match expected base * scalar"
            );
        }
    }
}
