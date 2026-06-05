// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! BLS12-381 标量域上的 Fast Fourier Transform (FFT) 工具。

use crate::blstrs::evaluation_domain::EvaluationDomain;
use blstrs::{G1Projective, G2Projective, Scalar};
use ff::Field;
use std::ops::{AddAssign, MulAssign, SubAssign};

/// 对 `poly` 中的多项式 $f(X)$ 计算 Discrete Fourier Transform (DFT)，也就是 FFT，
/// 返回单位根处的全部 $N$ 个 evaluation：$f(\omega^0), f(\omega^1), \ldots, f(\omega^{N-1})$，
/// 其中 `dom.log_N` 是 $\log_2{N}$，`dom.omega` 是 $\omega$。
pub fn fft_assign(poly: &mut Vec<Scalar>, dom: &EvaluationDomain) {
    // 如有必要，用零填充。
    if poly.len() < dom.N {
        poly.resize(dom.N, Scalar::ZERO);
    }

    serial_fft_assign(poly.as_mut_slice(), &dom.omega, dom.log_N as u32)
}

/// 计算多项式的正向 Fast Fourier Transform (FFT)。
pub fn fft(poly: &[Scalar], dom: &EvaluationDomain) -> Vec<Scalar> {
    let mut evals = Vec::with_capacity(dom.N);
    evals.resize(poly.len(), Scalar::ZERO);
    evals.copy_from_slice(poly);

    fft_assign(&mut evals, dom);

    evals
}

/// 计算 `fft_assign` 的逆变换。
pub fn ifft_assign(poly: &mut Vec<Scalar>, dom: &EvaluationDomain) {
    serial_fft_assign(poly.as_mut_slice(), &dom.omega_inverse, dom.log_N as u32);

    for coeff in poly {
        coeff.mul_assign(&dom.N_inverse);
    }
}

/// TODO: 用宏或其他方式去重。
pub fn ifft_assign_g1(poly: &mut Vec<G1Projective>, dom: &EvaluationDomain) {
    serial_fft_assign_g1(poly.as_mut_slice(), &dom.omega_inverse, dom.log_N as u32);

    for coeff in poly {
        coeff.mul_assign(&dom.N_inverse);
    }
}

/// TODO: 用宏或其他方式去重。
pub fn ifft_assign_g2(poly: &mut Vec<G2Projective>, dom: &EvaluationDomain) {
    serial_fft_assign_g2(poly.as_mut_slice(), &dom.omega_inverse, dom.log_N as u32);

    for coeff in poly {
        coeff.mul_assign(&dom.N_inverse);
    }
}

/// 适配到 `blstrs::Scalar` 的 `bellman` FFT 代码。
fn serial_fft_assign(a: &mut [Scalar], omega: &Scalar, log_n: u32) {
    fn bitreverse(mut n: u32, l: u32) -> u32 {
        let mut r = 0;
        for _ in 0..l {
            r = (r << 1) | (n & 1);
            n >>= 1;
        }
        r
    }

    let n = a.len() as u32;
    assert_eq!(n, 1 << log_n);

    for k in 0..n {
        let rk = bitreverse(k, log_n);
        if k < rk {
            a.swap(rk as usize, k as usize);
        }
    }

    let mut m = 1;
    for _ in 0..log_n {
        // TODO(Performance): 可以通过 BatchEvaluationDomain 预计算这些值，但需要更新所有上游调用，
        // 让它们传入 `BatchEvaluationDomain`。
        let w_m = omega.pow_vartime([u64::from(n / (2 * m))]);

        let mut k = 0;
        while k < n {
            let mut w = Scalar::ONE;
            for j in 0..m {
                let mut t = a[(k + j + m) as usize];
                t.mul_assign(&w);
                let mut tmp = a[(k + j) as usize];
                tmp.sub_assign(&t);
                a[(k + j + m) as usize] = tmp;
                a[(k + j) as usize].add_assign(&t);
                w.mul_assign(&w_m);
            }

            k += 2 * m;
        }

        m *= 2;
    }
}

/// TODO: 用宏或其他方式去重。
pub fn serial_fft_assign_g1(a: &mut [G1Projective], omega: &Scalar, log_n: u32) {
    fn bitreverse(mut n: u32, l: u32) -> u32 {
        let mut r = 0;
        for _ in 0..l {
            r = (r << 1) | (n & 1);
            n >>= 1;
        }
        r
    }

    let n = a.len() as u32;
    assert_eq!(n, 1 << log_n);

    for k in 0..n {
        let rk = bitreverse(k, log_n);
        if k < rk {
            a.swap(rk as usize, k as usize);
        }
    }

    let mut m = 1;
    for _ in 0..log_n {
        // TODO(Performance): 可以通过 BatchEvaluationDomain 预计算这些值，但需要更新所有上游调用，
        // 让它们传入 `BatchEvaluationDomain`。
        let w_m = omega.pow_vartime([u64::from(n / (2 * m))]);

        let mut k = 0;
        while k < n {
            let mut w = Scalar::ONE;
            for j in 0..m {
                let mut t = a[(k + j + m) as usize];
                t.mul_assign(&w);
                let mut tmp = a[(k + j) as usize];
                tmp.sub_assign(&t);
                a[(k + j + m) as usize] = tmp;
                a[(k + j) as usize].add_assign(&t);
                w.mul_assign(&w_m);
            }

            k += 2 * m;
        }

        m *= 2;
    }
}

/// TODO: 用宏或其他方式去重。
pub fn serial_fft_assign_g2(a: &mut [G2Projective], omega: &Scalar, log_n: u32) {
    fn bitreverse(mut n: u32, l: u32) -> u32 {
        let mut r = 0;
        for _ in 0..l {
            r = (r << 1) | (n & 1);
            n >>= 1;
        }
        r
    }

    let n = a.len() as u32;
    assert_eq!(n, 1 << log_n);

    for k in 0..n {
        let rk = bitreverse(k, log_n);
        if k < rk {
            a.swap(rk as usize, k as usize);
        }
    }

    let mut m = 1;
    for _ in 0..log_n {
        // TODO(Performance): 可以通过 BatchEvaluationDomain 预计算这些值，但需要更新所有上游调用，
        // 让它们传入 `BatchEvaluationDomain`。
        let w_m = omega.pow_vartime([u64::from(n / (2 * m))]);

        let mut k = 0;
        while k < n {
            let mut w = Scalar::ONE;
            for j in 0..m {
                let mut t = a[(k + j + m) as usize];
                t.mul_assign(&w);
                let mut tmp = a[(k + j) as usize];
                tmp.sub_assign(&t);
                a[(k + j + m) as usize] = tmp;
                a[(k + j) as usize].add_assign(&t);
                w.mul_assign(&w_m);
            }

            k += 2 * m;
        }

        m *= 2;
    }
}

#[cfg(test)]
mod test {
    use crate::blstrs::{
        evaluation_domain::{smallest_power_of_2_greater_than_or_eq, EvaluationDomain},
        fft::fft_assign,
        random::random_scalars,
    };
    use rand::thread_rng;

    #[test]
    #[allow(non_snake_case)]
    fn fft_assign_full_domain() {
        for n in [1, 2, 3, 5, 7, 8, 10, 16] {
            let dom = EvaluationDomain::new(n).unwrap();
            let (N, _) = smallest_power_of_2_greater_than_or_eq(n);

            let mut rng = thread_rng();
            let mut f = random_scalars(n, &mut rng);

            assert_eq!(f.len(), n);
            fft_assign(&mut f, &dom);
            assert_eq!(f.len(), N);
        }
    }
}
