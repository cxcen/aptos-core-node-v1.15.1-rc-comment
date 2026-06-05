// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use ark_ff::FftField;
use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};

/// 对系数形式的多项式求形式导数。
///
/// 该 trait 只执行代数层转换，调用方需要保证多项式所在 field 与后续 eval proof
/// 计算使用的 `DigestKey` 参数一致。
pub trait DifferentiableFn {
    fn differentiate(&self) -> Self;
}

impl<F: FftField> DifferentiableFn for DensePolynomial<F> {
    fn differentiate(&self) -> Self {
        let result_coeffs: Vec<F> = self
            .coeffs()
            .iter()
            .skip(1)
            .enumerate()
            .map(|(i, x)| *x * F::from(i as u64 + 1))
            .collect();

        Self::from_coefficients_vec(result_coeffs)
    }
}

#[cfg(test)]
mod tests {
    use super::DifferentiableFn;
    use crate::group::Fr;
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};
    use ark_std::One;

    #[test]
    fn test_differentiate() {
        let p = DensePolynomial::from_coefficients_vec(vec![Fr::one(), Fr::one()]);
        let d = p.differentiate();
        assert_eq!(d.coeffs, vec![Fr::one()]);
    }

    #[test]
    fn test_differentiate_2() {
        let p = DensePolynomial::from_coefficients_vec(vec![Fr::one(), Fr::from(2), Fr::from(3)]);
        let d = p.differentiate();
        assert_eq!(d.coeffs, vec![Fr::from(2), Fr::from(6)]);
    }
}
