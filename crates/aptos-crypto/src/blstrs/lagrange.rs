// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 在 FFT evaluation domain 上计算 Lagrange 系数及相关多项式的工具。

use crate::blstrs::{
    evaluation_domain::BatchEvaluationDomain,
    fft::{fft, fft_assign},
    polynomials::{accumulator_poly, poly_differentiate, poly_eval, poly_mul_slow},
};
use blstrs::Scalar;
use ff::{BatchInvert, Field};
use more_asserts::{assert_gt, debug_assert_le};
use std::ops::{Mul, MulAssign};

const FFT_THRESH: usize = 64 * 2; // 之前设为 64。

/// 返回插值集合 $T = \{\omega^0, \omega^1, \ldots, \omega^{N-1}\}$ 的全部 $N$ 个
/// Lagrange 系数，其中 $\omega$ 是 $N$ 次单位根，$N$ 是 `dom` 的大小。
///
/// 这比在该集合上调用 `lagrange_coefficients` 快得多，因为每个 Lagrange 系数都有简洁的闭式公式。
///
/// 具体而言，若 $f(X) = \sum_{i = 0}^{N-1} \ell_i(X) f(\omega^i)$，
/// 展开 $\ell_i(X)$ 可得 $\ell_i(X) = \frac{(1-X^N) \omega^i}{N (\omega^i - X)}$。
///
/// 当 $X = \alpha$ 时，可得 $\ell_i(\alpha) = \frac{(1-\alpha^N) N^{-1} \omega^i}{(\omega^i - \alpha)}$。
///
/// (See <https://ethresear.ch/t/kate-commitments-from-the-lagrange-basis-without-ffts/6950/2>)
#[allow(non_snake_case)]
pub fn all_n_lagrange_coefficients(dom: &BatchEvaluationDomain, alpha: &Scalar) -> Vec<Scalar> {
    let alpha_to_N = alpha.pow_vartime([dom.N() as u64]); // \alpha^N
    let N_inverse = dom.get_subdomain(dom.N()).N_inverse; // N^{-1}
    let one_minus_alpha_to_N = Scalar::ONE - alpha_to_N; // 1 - \alpha^N

    let lhs_numerator = N_inverse * one_minus_alpha_to_N; // (1 - \alpha^N) / N
    let omegas = dom.get_all_roots_of_unity(); // \omega^i, for all i
    let mut denominators = omegas.clone(); // clone
    denominators.iter_mut().for_each(|d| *d -= alpha);

    denominators.batch_invert(); // (\omega^i - \alpha)^{-1}

    debug_assert_eq!(denominators.len(), dom.N());

    let mut coeffs = Vec::with_capacity(dom.N());

    for i in 0..dom.N() {
        // 也就是 (1 - \alpha^N * \omega^i) / (N (\omega^i - \alpha))。
        coeffs.push(lhs_numerator * omegas[i] * denominators[i])
    }

    coeffs
}

/// 令 $b$ 表示 `include_zero` 的布尔取值。
///
/// 如果 `include_zero` 为 false，则：
///
///    $$S = {\omega^0, ..., \omega^{n-1}}$$
///
/// 否则：
///
///    $$S = {\omega^0, ..., \omega^{n-1}, 0}$$
///
/// 对所有 $e \in S$，返回如下值的乘法逆元：
///
///    $$A'(e) = \prod_{e' \ne e, e' \in S} (e - e')$$,
///
/// 例如，当 `include_zero` 为 false 时：
///
///    $$A'(\omega^i) = \prod_{j \ne i, j \in [0, n)} (\omega^i - \omega^j)$$
///
/// 当 `include_zero` 为 false 时，根据 [TAB+20e] 附录 A，可以用闭式公式计算所有 evaluation：
/// $A'(\omega^i) = n\omega^{-i}$。
///
/// 但不能总是假设 `include_zero` 为 false；即使可以，也不能总是假设该算法中存在 $n$ 次本原单位根
///（即 $n$ 可能不是 2 的幂），因此这里改为对上面的 $A'(X)$ 做多点求值。
///
/// [TAB+20e] Aggregatable Subvector Commitments for Stateless Cryptocurrencies; by Alin Tomescu and
/// Ittai Abraham and Vitalik Buterin and Justin Drake and Dankrad Feist and Dmitry Khovratovich;
/// 2020; <https://eprint.iacr.org/2020/527>
#[allow(non_snake_case)]
pub fn all_lagrange_denominators(
    batch_dom: &BatchEvaluationDomain,
    n: usize,
    include_zero: bool,
) -> Vec<Scalar> {
    // println!(
    //     "all_lagr_denominators> N: {}, n: {n}, include_zero: {include_zero}",
    //     batch_dom.N()
    // );
    // A(X) = \prod_{i \in [0, n-1]} (X - \omega^i)
    let mut A = accumulator_poly_helper(batch_dom, (0..n).collect::<Vec<usize>>().as_slice());

    // A'(X) = \sum_{i \in [0, n-1]} \prod_{j \ne i, j \in [0, n-1]} (X - \omega^j)
    poly_differentiate(&mut A);
    let A_prime = A;
    // println!("all_lagr_denominators> |A_prime|: {}", A_prime.len());

    // A'(\omega^i) = \prod_{j\ne i, j \in [n] } (\omega^i - \omega^j)
    let mut denoms = fft(&A_prime, &batch_dom.get_subdomain(n));
    denoms.truncate(n);

    // 如果 `include_zero`，需要：
    if include_zero {
        // 1. 对所有 i\ in [0, n)，扩展 A'(\omega_i) = A'(\omega_i) * \omega^i。
        denoms
            .iter_mut()
            .enumerate()
            .for_each(|(i, d)| *d *= batch_dom.get_root_of_unity(i));

        // 2. 计算 A'(0) = \prod_{j \in [0, n)} (0 - \omega^j)。
        denoms.push((0..n).map(|i| -batch_dom.get_root_of_unity(i)).product());
    }

    denoms.batch_invert();

    denoms
}

/// 返回 $|T|$ 个 Lagrange 系数：
/// $\ell_i(\alpha) = \prod_{j \in T, j \ne i} \frac{\alpha - \omega^j}{\omega^i - \omega_j}$
/// 使用 [TCZ+20] 中的 $O(|T| \log^2{|T|})$ 算法，其中 $\omega$ 是 $N$ 次本原单位根
///（$N$ 见下文）。
///
/// 假设 `dom` 中的 batch evaluation domain 拥有所有 $N$ 次单位根，其中 $N = 2^k$。
///
/// $T$ 包含 player 标识符，这些标识符是从 0 到 $N - 1$（含）的数字。
/// 标识符为 $i$ 的 player 对应 $\omega^i$。
///
/// [TCZ+20]: **Towards Scalable Threshold Cryptosystems**, by Alin Tomescu and Robert Chen and
/// Yiming Zheng and Ittai Abraham and Benny Pinkas and Guy Golan Gueta and Srinivas Devadas,
/// *in IEEE S\&P'20*, 2020
#[allow(non_snake_case)]
pub fn lagrange_coefficients(
    dom: &BatchEvaluationDomain,
    T: &[usize],
    alpha: &Scalar,
) -> Vec<Scalar> {
    let N = dom.N();
    let t = T.len();
    assert_gt!(N, 0);

    // 严格来说，accumulator poly 的次数为 t，因此需要在 t+1 个点上求值。
    // 当 t = N 时这会有问题，因为 evaluation domain 的大小是 N 而不是 N+1。
    // 不过 `accumulator_poly_helper` 会处理该情况。
    debug_assert_le!(t, N);

    // 所有 $i\in [0, N)$ 对应的 $\omega_i$ 集合。
    let omegas = dom.get_all_roots_of_unity();
    //println!("N = {N}, |T| = t = {t}, T = {:?}, omegas = {:?}", T, omegas);

    // 令 $Z(X) = \prod_{i \in T} (X - \omega^i)$。
    let mut Z = accumulator_poly_helper(dom, T);

    //println!("Z(0): {}", &Z[0]);
    // 对所有 $i \in T$，令 $Z_i(X) = Z(X) / (X - \omega^i)$。
    // 下面的变量保存所有 $i\in T$ 对应的 $Z_i(\alpha) = Z(\alpha) / (\alpha - \omega^i)$。
    let Z_i_at_alpha = if alpha.is_zero_vartime() {
        compute_numerators_at_zero(omegas, T, &Z[0])
    } else {
        compute_numerators(&Z, omegas, T, alpha)
    };

    // 原地计算 Z'(X)，覆盖 Z(X)。
    poly_differentiate(&mut Z);

    // 原地计算所有 $i\in [0, N)$ 的 $Z'(\omega^i)$，覆盖 $Z'(X)$。
    // （只需要其中 $t$ 个，但通过 FFT 计算全部值比通过多点求值计算它们更快。）
    //
    // NOTE: FFT 实现可以并行化，但这里只占总耗时的 17.7%。
    fft_assign(&mut Z, &dom.get_subdomain(N));

    // 计算分母 1 / Z'(\omega^i) 时使用批量求逆（节省 3 ms）。
    let mut denominators = Vec::with_capacity(T.len());
    for i in 0..T.len() {
        debug_assert_ne!(Z[T[i]], Scalar::ZERO);
        denominators.push(Z[T[i]]);
    }
    denominators.batch_invert();

    for i in 0..T.len() {
        Z[i] = Z_i_at_alpha[i].mul(denominators[i]);
    }

    Z.truncate(t);

    Z
}

/// 计算 $Z(X) = \prod_{i \in T} (X - \omega^i)$。
#[allow(non_snake_case)]
fn accumulator_poly_helper(dom: &BatchEvaluationDomain, T: &[usize]) -> Vec<Scalar> {
    let omegas = dom.get_all_roots_of_unity();

    // 构建所有 $i\in T$ 对应的 $\omega_i$ 子集。
    let mut set = Vec::with_capacity(T.len());
    for &s in T {
        set.push(omegas[s]);
    }

    // TODO(Performance): 这是性能瓶颈：75.58% 的时间花在这里。
    //
    // Let $Z(X) = \prod_{i \in T} (X - \omega^i)$
    //
    // 这里处理一个麻烦的边界情况：做 N-out-of-N interpolation 且 N = 2^k 时，batch evaluation
    // domain 有 N 个单位根，但 accumulator poly 的次数也是 N，因此做 FFT 需要 N + 1 个单位根。
    // 这会在 `accumulator_poly` 执行最后一次基于 FFT 的乘法时触发错误，因为它需要大小为 2N 的
    // FFT evaluation domain，而当前并没有这样的 domain。
    //
    // 为修复该问题，这里单独处理这种情况：把 accumulator poly 拆成一个可由 `accumulator_poly`
    // 安全插值的 `lhs`，以及一个次数为 1 的 `rhs`。随后将二者相乘。由于不会使用 N-out-of-N
    // interpolation，这里的性能影响并不重要。
    //
    // 这样做是为了避免复杂化 Lagrange coefficients API 和 BatchEvaluationDomain API
    //（例如通过返回 `Result::Err` 禁止 N-out-of-N Lagrange reconstruction）。
    if set.len() < dom.N() {
        accumulator_poly(&set, dom, FFT_THRESH)
    } else {
        // 手动处理 |set| = 1，因为 `else` 分支在从 `set` 执行 `pop()` 后会得到空的 `lhs` 向量
        //（即零系数多项式）。这会让 `poly_mul_slow` 出错，因为该情况的语义并不清晰。
        // TODO: 更仔细地定义多项式乘法语义，以避免这类问题。
        if set.len() == 1 {
            accumulator_poly(&set, dom, FFT_THRESH)
        } else {
            let last = set.pop().unwrap();

            let lhs = accumulator_poly(&set, dom, FFT_THRESH);
            let rhs = accumulator_poly(&[last], dom, FFT_THRESH);

            poly_mul_slow(&lhs, &rhs)
        }
    }
}

/// 令 $Z_i(X) = Z(X) / (X - \omega^i)$。返回所有 $i\in T$ 对应的 $Z_i(0)$ 向量。
/// 这里 `Z_0` 是 $Z(0)$。
#[allow(non_snake_case)]
fn compute_numerators_at_zero(omegas: &[Scalar], T: &[usize], Z_0: &Scalar) -> Vec<Scalar> {
    let N = omegas.len();

    let mut numerators = Vec::with_capacity(T.len());

    for &i in T {
        /*
         * 回忆：
         *
         * 当 N 为偶数且 N > 1 时：
         *  a) 逆元可快速计算为：(\omega^k)^{-1} = \omega^{-k} = \omega^N \omega^{-k} = \omega^{N-k}
         *  b) 取负可快速计算为：-\omega^k = \omega^{k + N/2}
         *
         * So, (0 - \omega^i)^{-1} = (\omega^{i + N/2})^{-1} = \omega^{N - (i + N/2)} = \omega^{N/2 - i}
         * 如果 N/2 < i，则环绕到 N + N/2 - i。
         *
         * 当 N = 1（因此 T = { 0 }）时，上面的公式不成立：它会把 `idx` 设为
         * N / 2 - i = 1/2 - 0 = 0，导致函数使用 \omega^0 自身而不是 -\omega^0。
         */
        if N > 1 {
            let idx = if N / 2 < i { N + N / 2 - i } else { N / 2 - i };

            //println!("Z_{i}(0) = {}", Z_0 * omegas[idx]);
            numerators.push(Z_0 * omegas[idx]);
        } else {
            debug_assert_eq!(T.len(), 1);
            debug_assert_eq!(i, 0);
            numerators.push(Scalar::ONE);
        }
    }

    debug_assert_eq!(numerators.len(), T.len());

    numerators
}

/// 令 $Z_i(X) = Z(X) / (X - \omega^i)$。返回所有 $i\in T$ 对应的 $Z_i(\alpha)$ 向量。
#[allow(non_snake_case)]
fn compute_numerators(
    Z: &Vec<Scalar>,
    omegas: &[Scalar],
    ids: &[usize],
    alpha: &Scalar,
) -> Vec<Scalar> {
    let mut numerators = Vec::with_capacity(ids.len());

    // Z(\alpha)
    let Z_of_alpha = poly_eval(Z, alpha);

    for &i in ids {
        // \alpha - \omega^i
        numerators.push(alpha - omegas[i]);
    }

    // (\alpha - \omega^i)^{-1}
    numerators.batch_invert();

    for numerator in numerators.iter_mut() {
        // Z(α) / (α - ω^i)^{-1}
        numerator.mul_assign(Z_of_alpha);
    }

    numerators
}

#[cfg(test)]
mod test {
    use crate::blstrs::{
        evaluation_domain::BatchEvaluationDomain,
        fft::fft_assign,
        lagrange::{all_n_lagrange_coefficients, lagrange_coefficients, FFT_THRESH},
        polynomials::poly_eval,
        random::random_scalars,
        random_scalar,
    };
    use blstrs::Scalar;
    use ff::Field;
    use rand::{seq::IteratorRandom, thread_rng};
    use std::ops::Mul;

    #[test]
    fn test_lagrange() {
        let mut rng = thread_rng();

        for n in 1..=FFT_THRESH * 2 {
            for t in 1..=n {
                // println!("t = {t}, n = {n}");
                let deg = t - 1; // the degree of the polynomial

                // pick a random $f(X)$
                let f = random_scalars(deg + 1, &mut rng);

                // give shares to all the $n$ players: i.e., evals[i] = f(\omega^i)
                let batch_dom = BatchEvaluationDomain::new(n);
                let mut evals = f.clone();
                fft_assign(&mut evals, &batch_dom.get_subdomain(n));

                // try to reconstruct $f(0)$ from a random subset of t shares
                let mut players: Vec<usize> = (0..n)
                    .choose_multiple(&mut rng, t)
                    .into_iter()
                    .collect::<Vec<usize>>();

                players.sort();

                let lagr = lagrange_coefficients(&batch_dom, players.as_slice(), &Scalar::ZERO);
                // println!("lagr: {:?}", lagr);

                let mut s = Scalar::ZERO;
                for i in 0..t {
                    s += lagr[i].mul(evals[players[i]]);
                }

                // println!("s   : {s}");
                // println!("f[0]: {}", f[0]);

                assert_eq!(s, f[0]);
            }
        }
    }

    #[test]
    #[allow(non_snake_case)]
    fn test_all_N_lagrange() {
        let mut rng = thread_rng();

        let mut Ns = vec![2];
        while *Ns.last().unwrap() < FFT_THRESH {
            Ns.push(Ns.last().unwrap() * 2);
        }

        for N in Ns {
            // the degree of the polynomial is N - 1

            // pick a random $f(X)$
            let f = random_scalars(N, &mut rng);

            // give shares to all the $n$ players: i.e., evals[i] = f(\omega^i)
            let batch_dom = BatchEvaluationDomain::new(N);
            let mut evals = f.clone();
            fft_assign(&mut evals, &batch_dom.get_subdomain(N));

            // try to reconstruct $f(\alpha)$ from all $N$ shares
            let alpha = random_scalar(&mut rng);
            let lagr1 = all_n_lagrange_coefficients(&batch_dom, &alpha);

            let all = (0..N).collect::<Vec<usize>>();
            let lagr2 = lagrange_coefficients(&batch_dom, all.as_slice(), &alpha);
            assert_eq!(lagr1, lagr2);

            let mut f_of_alpha = Scalar::ZERO;
            for i in 0..N {
                f_of_alpha += lagr1[i].mul(evals[i]);
            }

            let f_of_alpha_eval = poly_eval(&f, &alpha);
            // println!("f(\\alpha) interpolated: {f_of_alpha}");
            // println!("f(\\alpha) evaluated   : {f_of_alpha_eval}");

            assert_eq!(f_of_alpha, f_of_alpha_eval);
        }
    }
}
