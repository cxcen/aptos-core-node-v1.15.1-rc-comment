// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义用于可微函数（如 polynomials）的 `DifferentiableFn` trait，
//! 并为 arkworks 库中的 `DensePolynomial` 提供实现。

use ark_ff::Field;
use ark_poly::univariate::DensePolynomial;

/// 可求导函数的 trait。
pub trait DifferentiableFn {
    /// 原地对 `self` 求导。
    fn differentiate_in_place(&mut self);

    /// 返回一个新的求导后实例。
    fn differentiate(&self) -> Self
    where
        Self: Clone,
    {
        let mut copy = self.clone();
        copy.differentiate_in_place();
        copy
    }
}

impl<F: Field> DifferentiableFn for DensePolynomial<F> {
    fn differentiate_in_place(&mut self) {
        if self.coeffs.len() <= 1 {
            // 零多项式或常数多项式。
            self.coeffs.clear();
            return;
        }

        for i in 1..self.coeffs.len() {
            self.coeffs[i - 1] = self.coeffs[i] * F::from(i as u64);
        }
        self.coeffs.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;
    use ark_ff::UniformRand;
    use ark_poly::DenseUVPolynomial;
    use ark_std::{rand::thread_rng, Zero};

    #[test]
    fn test_zero() {
        let p = DensePolynomial::<Fr>::zero();
        let d = p.differentiate();
        assert!(d.coeffs.is_empty()); // 零多项式的导数为零。
    }

    #[test]
    fn test_constant() {
        let mut rng = thread_rng();
        let constant = Fr::rand(&mut rng);
        let p = DensePolynomial::from_coefficients_vec(vec![constant]);
        let d = p.differentiate();
        assert!(d.coeffs.is_empty()); // 常数的导数为零。
    }

    #[test]
    fn test_differentiate_linear() {
        let mut rng = thread_rng();
        let a0 = Fr::rand(&mut rng);
        let a1 = Fr::rand(&mut rng);
        let p = DensePolynomial::from_coefficients_vec(vec![a0, a1]);
        let d = p.differentiate();
        assert_eq!(d.coeffs, vec![a1]); // a0 + a1*x 的导数为 a1。
    }

    #[test]
    fn test_differentiate_quadratic() {
        let mut rng = thread_rng();
        let a0 = Fr::rand(&mut rng);
        let a1 = Fr::rand(&mut rng);
        let a2 = Fr::rand(&mut rng);
        let p = DensePolynomial::from_coefficients_vec(vec![a0, a1, a2]);
        let d = p.differentiate();
        assert_eq!(d.coeffs, vec![a1, a2 + a2]); // a0 + a1*x + a2*x² 的导数为 a1 + 2*a2*x。
    }
}
