// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use super::multi_point_eval::multi_point_eval;
use crate::shared::algebra::multi_point_eval::multi_point_eval_naive;
use aptos_crypto::arkworks::serialization::{ark_de_uncompressed_no_validate, ark_se_uncompressed};
use ark_ec::VariableBaseMSM;
use ark_ff::FftField;
use ark_poly::{domain::DomainCoeff, EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rayon::iter::{
    IndexedParallelIterator, IntoParallelRefIterator, IntoParallelRefMutIterator,
    ParallelIterator as _,
};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    ser::SerializeStruct as _,
    Deserialize, Serialize,
};
use std::{fmt, marker::PhantomData, ops::Mul};

/// 用于高效求值 `n x n` circulant matrix 的 FFT domain。
///
/// 对 circulant matrix 做快速求值时，需要大小为 `n` 的 FFT-friendly field 子集；沿用
/// Arkworks 术语，这里称为 domain。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CirculantDomain<F: FftField> {
    #[serde(
        serialize_with = "ark_se_uncompressed",
        deserialize_with = "ark_de_uncompressed_no_validate"
    )]
    fft_domain: Radix2EvaluationDomain<F>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedInput<F: FftField, T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>
{
    #[serde(
        serialize_with = "ark_se_uncompressed",
        deserialize_with = "ark_de_uncompressed_no_validate"
    )]
    pub y: Vec<T>,
    _phantom: PhantomData<F>,
}

impl<F: FftField, T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>
    PreparedInput<F, T>
{
    pub fn new(y: Vec<T>) -> Self {
        Self {
            y,
            _phantom: PhantomData,
        }
    }
}

impl<F: FftField> CirculantDomain<F> {
    /// 创建支持 `dimension x dimension` circulant matrix 求值的 `CirculantDomain`。
    pub fn new(dimension: usize) -> Option<Self> {
        Some(Self {
            fft_domain: Radix2EvaluationDomain::new(dimension)?,
        })
    }

    pub fn dimension(&self) -> usize {
        self.fft_domain.size()
    }

    /// 在输入 `input` 上求值由向量 `circulant` 表示的 circulant matrix。
    ///
    /// circulant matrix
    /// ```txt
    /// ┌       ┐
    /// │ a c b │
    /// │ b a c │
    /// │ c b a │
    /// └       ┘
    /// ```
    /// 表示为向量
    /// ```txt
    /// ┌       ┐
    /// │ a b c │
    /// └       ┘
    /// ```
    ///
    /// 可把 circulant matrix `C` 看成多项式 `C(X) = a + bX + cX^2`。输入向量
    /// `v = [v_0, v_1, v_2]^T` 也可看成多项式 `v(X) = v_0 + v_1 X + v_2 X^2`。在
    /// `v` 上求值 `C` 等价于在 `F[X]/(X^n - 1)` 中计算两个多项式的 convolution。该
    /// convolution 可通过 evaluation domain 中的逐点乘法完成，因此流程是 FFT 到 eval
    /// domain、逐点相乘，再 iFFT 回 coefficient domain。
    pub fn eval<T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>(
        &self,
        circulant: &[F],
        input: &[T],
    ) -> Vec<T> {
        assert_eq!(circulant.len(), input.len());
        assert_eq!(circulant.len(), self.dimension());

        let prepared_input = self.prepare_input(input);
        self.eval_prepared(circulant, &prepared_input)
    }

    /// 对输入预先执行 FFT，生成可复用的 [`PreparedInput`]。
    ///
    /// 如果多个 circulant matrix 要在同一输入上求值，提前完成这一步可以避免重复 FFT。
    pub fn prepare_input<T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>(
        &self,
        input: &[T],
    ) -> PreparedInput<F, T> {
        let y = self.fft_domain.fft(input);
        PreparedInput::new(y)
    }

    /// 在已经预处理的输入 `prepared_input` 上求值由 `circulant` 表示的 circulant matrix。
    pub fn eval_prepared<T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>(
        &self,
        circulant: &[F],
        prepared_input: &PreparedInput<F, T>,
    ) -> Vec<T> {
        assert_eq!(circulant.len(), prepared_input.y.len());
        assert_eq!(circulant.len(), self.dimension());

        let v = self.fft_domain.fft(circulant);

        // y 和 v 的 Hadamard product。理想写法是
        // let u : Vec<T> = zip(y, v).map(|(yi, vi)| yi * vi).collect();
        // 但 DomainCoeff 只要求实现 MulAssign<F>，不要求 Mul<F>，因此这里就地乘。
        let mut u: Vec<T> = prepared_input.y.clone();
        u.par_iter_mut().zip(v.par_iter()).for_each(|(u, v)| {
            *u *= *v;
        });

        self.fft_domain.ifft(&u)
    }
}

/// 用于高效求值 `n x n` Toeplitz matrix 的 FFT domain。
///
/// Toeplitz matrix 会被嵌入到大小 `2 * n` 的 circulant matrix 中，因此需要相应大小的
/// FFT-friendly field 子集。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(serialize = "", deserialize = ""))]
pub struct ToeplitzDomain<F: FftField + Sized> {
    pub circulant_domain: CirculantDomain<F>,
}

impl<F: FftField + Sized> ToeplitzDomain<F> {
    /// `dimension` 是 Toeplitz matrix 的 `n`，因此矩阵的向量表示长度为 `2*n - 1`。
    pub fn new(dimension: usize) -> Option<Self> {
        Some(Self {
            circulant_domain: CirculantDomain::new(2 * dimension)?,
        })
    }

    pub fn dimension(&self) -> usize {
        self.circulant_domain.dimension() / 2
    }

    /// 将 Toeplitz matrix `T` 转换为对应的 circulant matrix `C`。
    ///
    /// 转换保持 `Tx = C[x 0^dimension]^T`，其中输入尾部补 `dimension` 个零。
    ///
    /// Toeplitz matrix
    /// ```txt
    /// ┌       ┐
    /// │ c b a │
    /// │ d c b │
    /// │ e d c │
    /// └       ┘
    /// ```
    /// 表示为向量
    /// ```txt
    /// ┌           ┐
    /// │ a b c d e │
    /// └           ┘
    /// ```
    /// 并转换为两倍 dimension 的 circulant matrix：
    /// ```txt
    /// ┌              ┐
    /// │ c b a  c e d │
    /// │ d c b  a c e │
    /// │ e d c  b a c │
    /// │              │
    /// │ c e d  c b a │
    /// │ a c e  d c b │
    /// │ b a c  e d c │
    /// └              ┘
    /// ```
    /// 该 circulant matrix 表示为向量
    /// ```txt
    /// ┌             ┐
    /// │ c d e c a b │
    /// └             ┘
    /// ```
    /// 上述求值等式在该表示下成立。推导见
    /// [https://alinush.github.io/2020/03/19/multiplying-a-vector-by-a-toeplitz-matrix.html#multiplying-a-toeplitz-matrix-by-a-vector](https://alinush.github.io/2020/03/19/multiplying-a-vector-by-a-toeplitz-matrix.html#multiplying-a-toeplitz-matrix-by-a-vector).
    pub fn toeplitz_to_circulant(&self, toeplitz: &[F]) -> Vec<F> {
        assert_eq!(toeplitz.len() + 1, self.circulant_domain.dimension());
        let middle_element = vec![toeplitz[toeplitz.len() / 2]];
        let beginning = Vec::from(&toeplitz[0..toeplitz.len() / 2]);
        let end = Vec::from(&toeplitz[toeplitz.len() / 2 + 1..]);

        let circulant: Vec<F> = middle_element
            .clone()
            .into_iter()
            .chain(end)
            .chain(middle_element)
            .chain(beginning)
            .collect();

        debug_assert_eq!(circulant.len(), self.circulant_domain.dimension());

        circulant
    }

    /// 在输入 `input` 上求值由向量 `toeplitz` 表示的 Toeplitz matrix。
    ///
    /// 实现会先通过 [`Self::toeplitz_to_circulant()`] 转成保持求值结果的 circulant matrix，
    /// 再使用 [`CirculantDomain::eval()`] 高效求值。
    pub fn eval<T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>(
        &self,
        toeplitz: &[F],
        input: &[T],
    ) -> Vec<T> {
        assert_eq!(toeplitz.len() + 1, self.circulant_domain.dimension());
        assert_eq!(2 * input.len(), self.circulant_domain.dimension());

        let prepared_input = self.prepare_input(input);

        self.eval_prepared(toeplitz, &prepared_input)
    }

    /// 以类似 [`CirculantDomain::prepare_input`] 的方式预处理输入 `input`。
    pub fn prepare_input<T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>(
        &self,
        input: &[T],
    ) -> PreparedInput<F, T> {
        let expanded_input: Vec<T> = Vec::from(input)
            .into_iter()
            .chain(vec![T::zero(); input.len()])
            .collect();

        self.circulant_domain.prepare_input(&expanded_input)
    }

    /// 在已经预处理的输入 `prepared_input` 上求值由 `toeplitz` 表示的 Toeplitz matrix。
    pub fn eval_prepared<T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>(
        &self,
        toeplitz: &[F],
        prepared_input: &PreparedInput<F, T>,
    ) -> Vec<T> {
        assert_eq!(toeplitz.len() + 1, self.circulant_domain.dimension());
        assert_eq!(prepared_input.y.len(), self.circulant_domain.dimension());

        Vec::from(
            &self
                .circulant_domain
                .eval_prepared(&self.toeplitz_to_circulant(toeplitz), prepared_input)
                [..self.dimension()],
        )
    }
}

/// 运行 FK algorithm 所需的 [`ToeplitzDomain`]、FFT evaluation domain 和预处理输入。
///
/// 该结构服务于 KZG eval proof 生成；调用方必须保证 `tau_powers` 与 `DigestKey` 的 round
/// 维度一致。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FKDomain<F: FftField, T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize> {
    pub toeplitz_domain: ToeplitzDomain<F>,
    pub fft_domain: Radix2EvaluationDomain<F>,
    pub prepared_toeplitz_inputs: Vec<PreparedInput<F, T>>,
}

impl<
        F: FftField,
        T: DomainCoeff<F>
            + Mul<F, Output = T>
            + VariableBaseMSM<ScalarField = F>
            + CanonicalSerialize
            + CanonicalDeserialize,
    > FKDomain<F, T>
{
    pub fn new(
        max_poly_degree: usize,
        eval_domain_size: usize,
        tau_powers: Vec<Vec<T>>,
    ) -> Option<Self> {
        let toeplitz_domain = ToeplitzDomain::new(max_poly_degree)?;

        let tau_powers_reversed: Vec<Vec<T>> = tau_powers
            .into_iter()
            .map(|tau_powers_for_round| tau_powers_for_round.into_iter().rev().collect())
            .collect();

        let prepared_toeplitz_inputs = tau_powers_reversed
            .into_iter()
            .map(|tau_powers_reversed_for_round| {
                toeplitz_domain.prepare_input(&tau_powers_reversed_for_round[1..])
            })
            .collect();

        Some(Self {
            toeplitz_domain,
            fft_domain: Radix2EvaluationDomain::new(eval_domain_size)?,
            prepared_toeplitz_inputs,
        })
    }

    /// 为多项式 `f` 计算对应 Toeplitz matrix，推导见：
    /// [https://alinush.github.io/feist-khovratovich#computing-the-h_j--gh_jtau-commitments](https://alinush.github.io/feist-khovratovich#computing-the-h_j--gh_jtau-commitments)
    ///
    /// 下图展示 `H_j(X)` 系列多项式如何由 `f` 的系数组成 Toeplitz 线性变换。
    /// ```txt
    /// [        ]     [            ]   [  ]
    /// [ H (X)  ]     [ f   f   f  ]   [ 2]
    /// [  1     ]     [  3   2   1 ]   [X ]
    /// [        ]     [            ]   [  ]
    /// [ H (X)  ]  =  [ 0   f   f  ] * [ 1]
    /// [  2     ]     [      3   2 ]   [X ]
    /// [        ]     [            ]   [  ]
    /// [ H (X)  ]     [ 0   0   f  ]   [ 0]
    /// [  3     ]     [          3 ]   [X ]
    /// [        ]     [            ]   [  ]
    /// ```
    pub fn toeplitz_for_poly(&self, f: &[F]) -> Vec<F> {
        let toeplitz: Vec<F> = Vec::from(&f[1..])
            .into_iter()
            .chain(vec![F::zero(); f.len() - 2])
            .collect();

        debug_assert_eq!(toeplitz.len(), self.toeplitz_domain.dimension() * 2 - 1);

        toeplitz
    }

    fn compute_h_term_commitments(&self, f: &[F], round: usize) -> Vec<T> {
        let mut f = Vec::from(f);
        f.extend(std::iter::repeat_n(
            F::zero(),
            self.toeplitz_domain.dimension() + 1 - f.len(),
        ));
        // f.len() = degree(f) + 1；这里要求 degree(f) 等于 toeplitz domain dimension。
        debug_assert_eq!(self.toeplitz_domain.dimension(), f.len() - 1);

        self.toeplitz_domain.eval_prepared(
            &self.toeplitz_for_poly(&f),
            // Toeplitz matrix 只需要在最高 max_poly_degree - 1 的 powers 上求值，因为
            // `H_j(X)` 多项式的 degree 至多如此。
            &self.prepared_toeplitz_inputs[round],
        )
    }

    /// 在该 [`FKDomain`] 封装的 FFT domain 上，为多项式 `f` 的 KZG commitment 计算
    /// roots-of-unity 位置的 eval proof。
    pub fn eval_proofs_at_roots_of_unity(&self, f: &[F], round: usize) -> Vec<T> {
        let h_term_commitments = self.compute_h_term_commitments(f, round);
        self.fft_domain.fft(&h_term_commitments)
    }

    pub fn eval_proofs_at_x_coords(&self, f: &[F], x_coords: &[F], round: usize) -> Vec<T> {
        let h_term_commitments = self.compute_h_term_commitments(f, round);
        multi_point_eval(&h_term_commitments, x_coords)
    }

    pub fn eval_proofs_at_x_coords_naive_multi_point_eval(
        &self,
        f: &[F],
        x_coords: &[F],
        round: usize,
    ) -> Vec<T> {
        let h_term_commitments = self.compute_h_term_commitments(f, round);

        multi_point_eval_naive(
            &h_term_commitments
                .into_iter()
                .map(T::MulBase::from)
                .collect::<Vec<T::MulBase>>(),
            x_coords,
        )
    }
}

impl<F: FftField, T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize> Serialize
    for FKDomain<F, T>
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("FKDomain", 3)?;
        state.serialize_field(
            "toeplitz_domain_dimension",
            &self.toeplitz_domain.dimension(),
        )?;
        state.serialize_field("fft_domain_size", &self.fft_domain.size)?;
        state.serialize_field("prepared_toeplitz_inputs", &self.prepared_toeplitz_inputs)?;
        state.end()
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum Field {
    ToeplitzDomainDimension,
    FftDomainSize,
    PreparedToeplitzInputs,
}

struct FKDomainVisitor<F: FftField, T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize> {
    _phantom: PhantomData<F>,
    _phantom2: PhantomData<T>,
}

impl<'de, F: FftField, T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize> Visitor<'de>
    for FKDomainVisitor<F, T>
{
    type Value = FKDomain<F, T>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("struct FKDomain")
    }

    fn visit_seq<V>(self, mut seq: V) -> Result<FKDomain<F, T>, V::Error>
    where
        V: SeqAccess<'de>,
    {
        let toeplitz_domain_dimension = seq
            .next_element()?
            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let fft_domain_size = seq
            .next_element()?
            .ok_or_else(|| de::Error::invalid_length(1, &self))?;
        let prepared_toeplitz_inputs = seq
            .next_element()?
            .ok_or_else(|| de::Error::invalid_length(2, &self))?;
        Ok(FKDomain {
            toeplitz_domain: ToeplitzDomain::new(toeplitz_domain_dimension)
                .ok_or(de::Error::custom("Toeplitz domain initialization failed"))?,
            fft_domain: Radix2EvaluationDomain::new(fft_domain_size).ok_or(de::Error::custom(
                "Radix2EvaluationDomain initialization failed",
            ))?,
            prepared_toeplitz_inputs,
        })
    }

    fn visit_map<V>(self, mut map: V) -> Result<FKDomain<F, T>, V::Error>
    where
        V: MapAccess<'de>,
    {
        let mut toeplitz_domain_dimension: Option<usize> = None;
        let mut fft_domain_size: Option<usize> = None;
        let mut prepared_toeplitz_inputs: Option<Vec<PreparedInput<F, T>>> = None;
        while let Some(key) = map.next_key()? {
            match key {
                Field::ToeplitzDomainDimension => {
                    if toeplitz_domain_dimension.is_some() {
                        return Err(de::Error::duplicate_field("toeplitz_domain_dimension"));
                    }
                    toeplitz_domain_dimension = Some(map.next_value()?);
                },
                Field::FftDomainSize => {
                    if fft_domain_size.is_some() {
                        return Err(de::Error::duplicate_field("fft_domain_size"));
                    }
                    fft_domain_size = Some(map.next_value()?);
                },
                Field::PreparedToeplitzInputs => {
                    if prepared_toeplitz_inputs.is_some() {
                        return Err(de::Error::duplicate_field("prepared_toeplitz_inputs"));
                    }
                    prepared_toeplitz_inputs = Some(map.next_value()?);
                },
            }
        }
        let toeplitz_domain_dimension = toeplitz_domain_dimension
            .ok_or_else(|| de::Error::missing_field("toeplitz_domain_dimension"))?;
        let fft_domain_size =
            fft_domain_size.ok_or_else(|| de::Error::missing_field("fft_domain_size"))?;
        let prepared_toeplitz_inputs = prepared_toeplitz_inputs
            .ok_or_else(|| de::Error::missing_field("prepared_toeplitz_inputs"))?;
        Ok(FKDomain {
            toeplitz_domain: ToeplitzDomain::new(toeplitz_domain_dimension)
                .ok_or(de::Error::custom("Toeplitz domain initialization failed"))?,
            fft_domain: Radix2EvaluationDomain::new(fft_domain_size).ok_or(de::Error::custom(
                "Radix2EvaluationDomain initialization failed",
            ))?,
            prepared_toeplitz_inputs,
        })
    }
}

impl<'de, F: FftField, T: DomainCoeff<F> + CanonicalSerialize + CanonicalDeserialize>
    Deserialize<'de> for FKDomain<F, T>
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        const FIELDS: &[&str] = &[
            "toeplitz_domain_dimension",
            "fft_domain_size",
            "prepared_toeplitz_inputs",
        ];
        deserializer.deserialize_struct("FKDomain", FIELDS, FKDomainVisitor {
            _phantom: PhantomData,
            _phantom2: PhantomData,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::FKDomain;
    use crate::group::{Fr, G1Affine, G1Projective, G2Affine, G2Projective, PairingSetting};
    use ark_ec::{pairing::Pairing, AffineRepr as _, PrimeGroup, ScalarMul as _, VariableBaseMSM};
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial, EvaluationDomain, Polynomial};
    use ark_std::{rand::thread_rng, One, UniformRand};

    #[test]
    fn test_serialize_deserialize() {
        for poly_degree_exp in 1..4 {
            let poly_degree = 2usize.pow(poly_degree_exp);
            let mut rng = thread_rng();

            let tau = Fr::rand(&mut rng);

            let mut tau_powers_fr = vec![Fr::one()];
            let mut cur = tau;
            for _ in 0..poly_degree {
                tau_powers_fr.push(cur);
                cur *= &tau;
            }

            let tau_powers_g1 = G1Projective::from(G1Affine::generator()).batch_mul(&tau_powers_fr);
            let tau_powers_g1_projective: Vec<Vec<G1Projective>> = vec![tau_powers_g1
                .iter()
                .map(|g| G1Projective::from(*g))
                .collect()];

            let fk_domain: FKDomain<Fr, G1Projective> =
                FKDomain::new(poly_degree, poly_degree, tau_powers_g1_projective).unwrap();

            let bytes = bcs::to_bytes(&fk_domain).unwrap();

            let fk_domain2: FKDomain<Fr, G1Projective> = bcs::from_bytes(&bytes).unwrap();

            assert_eq!(fk_domain, fk_domain2);

            let json = serde_json::to_string(&fk_domain).unwrap();

            let fk_domain2: FKDomain<Fr, G1Projective> = serde_json::from_str(&json).unwrap();

            assert_eq!(fk_domain, fk_domain2);
        }
    }

    #[test]
    fn compute_eval_proofs_at_roots_of_unity() {
        // TODO: 当前只支持 2 的幂作为最大多项式 degree；之后可放宽以提升易用性。
        for poly_degree_exp in 1..4 {
            let poly_degree = 2usize.pow(poly_degree_exp);
            let mut rng = thread_rng();

            let tau = Fr::rand(&mut rng);

            let mut tau_powers_fr = vec![Fr::one()];
            let mut cur = tau;
            for _ in 0..poly_degree {
                tau_powers_fr.push(cur);
                cur *= &tau;
            }

            let poly: DensePolynomial<Fr> = DensePolynomial::from_coefficients_vec(
                (0..(poly_degree + 1)).map(|_| Fr::rand(&mut rng)).collect(),
            );

            let tau_powers_g1 = G1Projective::from(G1Affine::generator()).batch_mul(&tau_powers_fr);
            let tau_powers_g1_projective: Vec<Vec<G1Projective>> = vec![tau_powers_g1
                .iter()
                .map(|g| G1Projective::from(*g))
                .collect()];
            let tau_g2: G2Affine = (G2Affine::generator() * tau).into();

            let fk_domain =
                FKDomain::new(poly_degree, poly_degree, tau_powers_g1_projective).unwrap();
            let commitment: G1Affine = G1Projective::msm(&tau_powers_g1, &poly.coeffs)
                .unwrap()
                .into();

            let evaluation_proofs = fk_domain.eval_proofs_at_roots_of_unity(&poly.coeffs, 0);

            for (i, pf) in evaluation_proofs.iter().enumerate().take(poly_degree) {
                let lhs = PairingSetting::pairing(
                    G1Projective::from(commitment)
                        - (G1Projective::generator()
                            * poly.evaluate(&fk_domain.fft_domain.element(i))),
                    G2Projective::generator(),
                );
                let rhs = PairingSetting::pairing(
                    pf,
                    G2Projective::from(tau_g2)
                        - (G2Projective::generator() * fk_domain.fft_domain.element(i)),
                );
                assert_eq!(lhs, rhs);
            }
        }
    }
}
