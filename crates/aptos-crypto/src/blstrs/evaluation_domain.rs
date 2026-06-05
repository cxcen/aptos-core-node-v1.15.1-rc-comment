// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! BLS12-381 标量域上 radix-2 FFT 使用的 evaluation domain 和 batch evaluation domain。

use crate::CryptoMaterialError;
use blstrs::Scalar;
use ff::{Field, PrimeField};
use more_asserts::{assert_gt, assert_le};
use serde::{Deserialize, Serialize};

/// 该结构抽象了曲线标量域上的 FFT evaluation domain。
/// 它由 $N = 2^k$ 和一个 $N$ 次单位根组成。（$\log_2{N}$ 字段只是为了方便 FFT 实现。）
#[allow(non_snake_case)]
#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Serialize)]
pub struct EvaluationDomain {
    /// 期望得到的实际 evaluation 数量 $n$，它不一定是 2 的幂。
    pub(crate) n: usize,
    /// 满足 $N \ge n$ 的最小 2 的幂。
    pub(crate) N: usize,
    /// $\log_2{N}$
    pub(crate) log_N: usize,
    /// $N$ 次本原单位根 $\omega$，它生成乘法子群 $\{\omega^0, \omega^1, \ldots, \omega^{N-1}\}$。
    pub(crate) omega: Scalar,
    /// 逆元 $\omega^{-1}$。
    pub(crate) omega_inverse: Scalar,
    // geninv: Scalar,
    /// 把 $N$ 视为标量域乘法群元素时的逆元。
    pub(crate) N_inverse: Scalar,
}

/// `BatchEvaluationDomain` 结构以更高效的方式编码多个 `EvaluationDomain`。
/// 当需要执行不同大小的 FFT（例如 accumulator-style polynomial multiplication 中的
/// 1, 2, 4, 8, 16, ...；见 `accumulator_poly` 函数）时很有用，可避免多次重复计算
/// 相同的单位根以及其他标量。
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct BatchEvaluationDomain {
    /// $\log_2{N}$
    pub(crate) log_N: usize,
    /// 所有 $N$ 次单位根组成的向量 $\{\omega^0, \omega^1, \omega^2, \ldots, \omega^{N-1}\}$。
    omegas: Vec<Scalar>,
    /// 所有 $i \in \{1, 2, 4, 8, \ldots, N/2, N\}$ 的 $i^{-1}$ 组成的向量。
    N_inverses: Vec<Scalar>,
}

/// 返回满足 $N \ge n$ 的最小 $N = 2^k$。
#[allow(non_snake_case)]
pub fn smallest_power_of_2_greater_than_or_eq(n: usize) -> (usize, usize) {
    let mut N = 1;
    let mut log_N: usize = 0;

    while N < n {
        N <<= 1;
        log_N += 1;
    }

    (N, log_N)
    // TODO: 替换为：
    // let N = n.next_power_of_two();
    // let log_N = N.trailing_zeros() as usize;
    // (N, log_N)
}

impl EvaluationDomain {
    /// `n` 是希望在单位根上得到的最大 evaluation 数量，但它可能不是 2 的幂。
    /// 因此这里寻找满足 $N >= n$ 且为 2 的幂的最小 $N$。
    ///
    /// 对基于 FFT 的乘法，会把 $n - 1$ 设为被乘多项式的次数。
    #[allow(non_snake_case)]
    pub fn new(n: usize) -> Result<EvaluationDomain, CryptoMaterialError> {
        // 计算 evaluation domain 的大小。
        let (N, log_N) = smallest_power_of_2_greater_than_or_eq(n);

        // pairing-friendly curve 可能无法支持足够大的 radix-2 evaluation domain。
        if log_N >= Scalar::S as usize {
            return Err(CryptoMaterialError::WrongLengthError);
        }

        // 计算 $\omega$，即 $N$ 次本原单位根。
        let omega = Self::get_Nth_root_of_unity(log_N);

        Ok(EvaluationDomain {
            n,
            N,
            log_N,
            omega,
            omega_inverse: omega.invert().unwrap(),
            // geninv: Scalar::multiplicative_generator().invert().unwrap(),
            N_inverse: Scalar::from(N as u64).invert().unwrap(),
        })
    }

    /// 高效返回该 evaluation domain 中预计算的 $N$ 次本原单位根。
    pub fn get_primitive_root_of_unity(&self) -> &Scalar {
        &self.omega
    }

    /// 给定 $\log_2{N}$，返回标量域中的 $N$ 次本原单位根。
    #[allow(non_snake_case)]
    fn get_Nth_root_of_unity(log_N: usize) -> Scalar {
        let mut omega = Scalar::ROOT_OF_UNITY;
        for _ in log_N..Scalar::S as usize {
            omega = omega.square();
        }
        omega
    }
}

impl BatchEvaluationDomain {
    /// 返回用于大小为 $1, 2, 4, 8, 16, \ldots n$ 的 FFT 的 batch evaluation domain，
    /// 其中 $n$ 是多项式 $f(X) \cdot g(X)$ 的系数数量。
    ///
    /// 相比 `get_evaluation_dom_for_multiplication`，这允许更高效地获取这些大小对应的 subdomain。
    #[allow(non_snake_case)]
    pub fn new(n: usize) -> Self {
        let (N, log_N) = smallest_power_of_2_greater_than_or_eq(n);
        let omega = EvaluationDomain::get_Nth_root_of_unity(log_N);

        let mut omegas = Vec::with_capacity(N);
        omegas.push(Scalar::ONE);

        let mut acc = omega;
        for _ in 1..N {
            omegas.push(acc);
            acc *= omega; // $\omega^i$
        }

        debug_assert_eq!(omegas.len(), N);

        let mut N_inverses = Vec::with_capacity(log_N);
        let mut i = 1u64;
        for _ in 0..=log_N {
            N_inverses.push(Scalar::from(i).invert().unwrap());

            i *= 2;
        }

        debug_assert_eq!(
            N_inverses.last().unwrap().invert().unwrap(),
            Scalar::from(N as u64)
        );

        BatchEvaluationDomain {
            log_N,
            omegas,
            N_inverses,
        }
    }

    /// 返回 batch evaluation domain 的大小 `N`。
    #[allow(non_snake_case)]
    pub fn N(&self) -> usize {
        self.omegas.len()
    }

    /// 返回等价于 `EvaluationDomain::new(k)` 的 domain，但由于所有内容都已预计算，所以更快。
    #[allow(non_snake_case)]
    pub fn get_subdomain(&self, k: usize) -> EvaluationDomain {
        assert_le!(k, self.omegas.len());
        assert_ne!(k, 0);

        let (K, log_K) = smallest_power_of_2_greater_than_or_eq(k);
        assert_gt!(K, 0);

        let K_inverse = self.N_inverses[log_K];
        debug_assert_eq!(K_inverse.invert().unwrap(), Scalar::from(K as u64));

        let mut idx = 1;
        for _ in log_K..self.log_N {
            // 即 omega = omega.square();
            idx *= 2;
        }
        // TODO: idx == 2^(self.log_N - log_K)

        let N = self.omegas.len();
        let omega = self.omegas[idx % N]; // TODO: %N seems unnecessary
        debug_assert!(Self::is_order(&omega, K));

        let omega_inverse = self.omegas[(N - idx) % N]; // TODO: %N seems unnecessary
        debug_assert_eq!(omega_inverse.invert().unwrap(), omega);

        EvaluationDomain {
            n: k,
            N: K,
            log_N: log_K,
            omega,
            omega_inverse,
            N_inverse: K_inverse,
        }
    }

    /// 高效返回第 $i$ 个 $N$ 次单位根 $\omega^i$，其中 $i\in[0, N)$。
    pub fn get_root_of_unity(&self, i: usize) -> Scalar {
        self.omegas[i]
    }

    /// 高效返回所有 $N$ 次单位根。
    pub fn get_all_roots_of_unity(&self) -> &Vec<Scalar> {
        self.omegas.as_ref()
    }

    /// 断言 $\omega$ 的阶为 $K$。
    #[allow(non_snake_case)]
    fn is_order(omega: &Scalar, K: usize) -> bool {
        assert_gt!(K, 0);
        let mut acc = *omega;

        // 首先检查 \omega^1, \omega^2, \omega^{K-1} 都不是 identity。
        for _ in 1..=K - 1 {
            // println!("\\omega^{i}: {acc}");
            if acc == Scalar::ONE {
                return false;
            }
            acc *= omega;
        }

        // 最后检查 \omega^K = \omega^0，即 identity。
        // println!("\\omega^{K}: {acc}");
        if acc != Scalar::ONE {
            return false;
        }
        // println!();

        true
    }
}
