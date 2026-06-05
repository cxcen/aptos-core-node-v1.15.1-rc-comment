// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 基于 BLSTRS 的密码学所用多项式工具和 threshold secret sharing。

use crate::{
    blstrs::{
        evaluation_domain::{BatchEvaluationDomain, EvaluationDomain},
        fft,
        random::random_scalars,
        threshold_config::ThresholdConfigBlstrs,
    },
    input_secret::InputSecret,
};
use ark_ff::Field;
use blstrs::Scalar;
use ff::Field as FieldOld;
use more_asserts::debug_assert_le;
use std::ops::{AddAssign, Mul, MulAssign, SubAssign};

/// 检查给定 `usize` 是否为 2 的幂。
#[inline]
pub fn is_power_of_two(n: usize) -> bool {
    n != 0 && (n & (n - 1) == 0)
}

/// 根据系数计算多项式的导数。
pub fn differentiate<F: Field>(coeffs: &[F]) -> Vec<F> {
    let degree = coeffs.len().saturating_sub(1);
    let mut result = Vec::with_capacity(degree);

    for i in 0..degree {
        result.push(coeffs[i + 1].mul(F::from((i + 1) as u64)));
    }

    result
}

/// 原地计算多项式导数，并修改输入向量。
pub fn differentiate_in_place<F: Field>(coeffs: &mut Vec<F>) {
    let degree = coeffs.len() - 1;
    for i in 0..degree {
        coeffs[i] = coeffs[i + 1].mul(F::from((i + 1) as u64));
    }

    coeffs.truncate(degree);
}

/// 对 field element 切片 `f_vals` 和 `x_vals` 批量计算 `(f_i - y) / (x_i - x)`
/// 形式的 quotient evaluation。
///
/// 这有助于计算为 $f(\gamma) = y$ 插值 KZG proof（即 quotient commitment）所需的标量：
///    $\pi = sum_i ( f(\omega^i) - f(\gamma) ) / (\omega^i - \gamma) ) * L_i$
/// 这里 $y_i = f(\omega^i), x_i$ = \omega^i, y=f(\gamma)，且 $x=\gamma$。
///
/// # 参数
/// * `f_vals` - 表示 `f_i` 的 field element 切片。
/// * `x_vals` - 表示 `x_i` 的 field element 切片。长度必须与 `f_vals` 相同。
/// * `x` - 出现在每个分母 `(x_i - x)` 中的 field element `x`。
/// * `y` - 在每个分子中从 `f_i` 减去的 field element `y`。
///
/// # 返回
/// 包含每个索引 `i` 对应 `(f_i - y) / (x_i - x)` evaluation 的 `Vec<F>`。
/// 如果某个 `x_i` 等于 `x`，则会 panic。
pub fn quotient_evaluations_batch<F: Field>(f_vals: &[F], x_vals: &[F], x: F, y: F) -> Vec<F> {
    assert_eq!(f_vals.len(), x_vals.len());

    // Step 1: 计算分母 x_i - x。
    let mut denoms: Vec<F> = x_vals.iter().map(|&xi| xi - x).collect();

    // Step 2: 原地批量求逆。
    ark_ff::batch_inversion(&mut denoms);

    // Step 3: 将分子乘以逆元。
    f_vals
        .iter()
        .zip(denoms.iter())
        .map(|(&f_val, &denom_inv)| (f_val - y) * denom_inv)
        .collect()
}

/// 使用 field `F` 中的 barycentric formula，对以 Lagrange basis 给出的多项式求值
///（即多项式由其在单位根处的值给出）。
///
/// `evals[j] = f(roots_of_unity_in_eval_dom[j])`
///
/// # 参数
/// * `evals` - 多项式在单位根处的 evaluation。
/// * `roots_of_unity_in_eval_dom` - 单位根。
/// * `x` - 多项式求值点。
/// * `n_inv` - 预计算的 n 的逆元，其中 n 是单位根数量。
///
/// # 返回
/// * `F` 中的 `f(x)`。
pub fn barycentric_eval<F: Field>(
    evals: &[F],
    roots_of_unity_in_eval_dom: &[F],
    x: F,
    n_inv: F,
) -> F {
    let n = evals.len();
    assert_eq!(n, roots_of_unity_in_eval_dom.len());
    debug_assert_eq!(n_inv, F::from(n as u64).inverse().unwrap());

    let mut denoms = Vec::with_capacity(roots_of_unity_in_eval_dom.len());

    for (&omega_j, &val) in roots_of_unity_in_eval_dom.iter().zip(evals.iter()) {
        let denom = x - omega_j;
        if denom.is_zero() {
            // x 正好等于某个根，因此可以提前返回。
            return val;
        }
        denoms.push(denom);
    }

    // 计算 prefactor: (x^n - 1) / n。
    let mut z_pow_n = x.pow([n as u64]);
    z_pow_n -= F::one();
    let prefactor = z_pow_n * n_inv;

    // 高效批量求逆。
    ark_ff::batch_inversion(&mut denoms); // 这里改用 `batch_inversion_and_mul()` 不应该带来提速。

    // 计算 sum_j (omega^j * f(omega^j) * (prefactor / (x - omega^j)))。
    let mut sum = F::zero();
    for ((omega_j, &f_j), &inv_pref_denom_j) in roots_of_unity_in_eval_dom
        .iter()
        .zip(evals.iter())
        .zip(denoms.iter())
    {
        sum += *omega_j * f_j * inv_pref_denom_j;
    }
    sum *= prefactor;
    sum
}

/// 返回 $\[1, \tau, \tau^2, \tau^3, \ldots, \tau^{n-1}\]$。
pub fn get_powers_of_tau(tau: &Scalar, n: usize) -> Vec<Scalar> {
    if n == 0 {
        return vec![];
    }

    let mut taus = Vec::with_capacity(n);

    taus.push(Scalar::ONE);

    for _ in 0..n - 1 {
        taus.push(taus.last().unwrap().mul(tau));
    }
    debug_assert_eq!(taus.len(), n);

    taus
}

/// 返回 $\[\tau, \tau^2, \tau^3, \ldots, \tau^n\]$。
pub fn get_nonzero_powers_of_tau(tau: &Scalar, n: usize) -> Vec<Scalar> {
    let mut taus = Vec::with_capacity(n);

    taus.push(*tau);

    for _ in 0..n - 1 {
        taus.push(taus.last().unwrap().mul(tau));
    }
    debug_assert_eq!(taus.len(), n);

    taus
}

/// 返回通过 FFT 乘这两个多项式所需的 evaluation domain 大小。
pub fn get_evaluation_dom_size_for_multiplication(f: &[Scalar], g: &[Scalar]) -> usize {
    //println!("get_eval_dom: |f| = {}, |g| = {}", f.len(), g.len());
    let f_deg = f.len() - 1;
    let g_deg = g.len() - 1;

    // $f \cdot g$ 的次数 $d$ 为 $\deg{f} + \deg{g}$。
    let fg_deg = f_deg + g_deg;
    // 但插值一个次数为 $d$ 的多项式需要 $d+1$ 个 evaluation。
    fg_deg + 1
}

/// 返回一个 evaluation domain，其 FFT 大小等于多项式 $f(X) \cdot g(X)$ 的系数数量。
pub fn get_evaluation_dom_for_multiplication(f: &[Scalar], g: &[Scalar]) -> EvaluationDomain {
    let num_evals = get_evaluation_dom_size_for_multiplication(f, g);
    EvaluationDomain::new(num_evals).unwrap()
}

/// 对多项式 $f$ 和点 $x$ 返回 $f(x)$。
pub fn poly_eval(f: &Vec<Scalar>, x: &Scalar) -> Scalar {
    assert!(!f.is_empty());

    //let deg = f.len() - 1;
    let mut eval = Scalar::ZERO; // f(x)
    let mut x_i = Scalar::ONE; // x^i, i = {0, 1, ..., deg(f)}
    for c_i in f {
        eval += c_i * x_i;

        x_i *= x;
    }

    eval
}

/// 令 $f(X) = f(X) + g(X)$。结果保存在 `f` 中，因此假设 $\deg(f) \ge \deg(g)$。
pub fn poly_add_assign(f: &mut Vec<Scalar>, g: &[Scalar]) {
    if g.len() > f.len() {
        f.resize(g.len(), Scalar::ZERO);
    }

    for i in 0..g.len() {
        f[i].add_assign(g[i]);
    }
}

/// 令 $f(X) = f(X) - g(X)$。结果保存在 `f` 中，因此假设 $\deg(f) \ge \deg(g)$。
pub fn poly_sub_assign(f: &mut Vec<Scalar>, g: &[Scalar]) {
    if g.len() > f.len() {
        f.resize(g.len(), Scalar::ZERO);
    }
    for i in 0..g.len() {
        f[i].sub_assign(g[i]);
    }
}

/// 返回 $g(X) = a f(X)$。
pub fn poly_mul_scalar(f: &[Scalar], a: Scalar) -> Vec<Scalar> {
    let mut g = f.to_owned();
    for c in g.iter_mut() {
        c.mul_assign(&a);
    }
    g
}

/// 用 `x^n+c` 除 `f(x)`。多项式使用系数表示，最低次系数在前。
pub fn poly_div_xnc(mut coefs: Vec<Scalar>, n: usize, c: Scalar) -> (Vec<Scalar>, Vec<Scalar>) {
    let max_degree = coefs.len() - 1 - n;
    let mut quotient = vec![Scalar::ZERO; max_degree + 1];
    for i in (n..coefs.len()).rev() {
        let coef = coefs.pop().unwrap();
        quotient[i - n] = coef;
        coefs[i - n] -= c * coef;
    }
    (quotient, coefs)
}

/// 计算 $f$ 和 $g$ 的乘积，令 $f = f \cdot g$ 且 $g = FFT(g)$。
/// 令 $d = \deg(f) + \deg(g)$。通过三次 FFT 耗时 $O(d\log{d})$。
///
/// 注意：如果已有 $n = \deg(f) + \deg(g) + 1$ 对应的 `EvaluationDomain`，请使用更快的
/// `poly_mul_assign_fft_with_dom`，以避免重新计算单位根和其他逆元。
pub fn poly_mul_assign_fft(f: &mut Vec<Scalar>, g: &mut Vec<Scalar>) {
    debug_assert!(!f.is_empty());
    debug_assert!(!g.is_empty());

    poly_mul_assign_fft_with_dom(f, g, &get_evaluation_dom_for_multiplication(f, g))
}

/// 类似 `poly_mul_assign`，但返回结果而不是修改参数。
pub fn poly_mul_fft(f: &[Scalar], g: &[Scalar]) -> Vec<Scalar> {
    debug_assert!(!f.is_empty());
    debug_assert!(!g.is_empty());

    let mut f_copy = f.to_owned();
    let mut g_copy = g.to_owned();

    poly_mul_assign_fft_with_dom(
        &mut f_copy,
        &mut g_copy,
        &get_evaluation_dom_for_multiplication(f, g),
    );

    f_copy
}

/// 如果调用方已有 $n = \deg(f) + \deg(g) + 1$ 对应的 `EvaluationDomain`，该函数会避免一些
/// 冗余 field 运算，因此略快于 `poly_mul_assign_fft`。
pub fn poly_mul_assign_fft_with_dom(
    f: &mut Vec<Scalar>,
    g: &mut Vec<Scalar>,
    dom: &EvaluationDomain,
) {
    debug_assert!(!f.is_empty());
    debug_assert!(!g.is_empty());
    debug_assert_eq!((f.len() - 1) + (g.len() - 1) + 1, dom.n);

    fft::fft_assign(f, dom);
    fft::fft_assign(g, dom);
    for i in 0..dom.N {
        f[i].mul_assign(g[i]);
    }

    fft::ifft_assign(f, dom);
    f.truncate(dom.n);
}

/// 类似 `poly_mul_assign_fft`，但更慢，耗时 $\deg(f) \cdot \deg(g)$，并将乘积返回到 `out`，
/// 不修改 `f` 和 `g`。
/// TODO(Performance): 是否能在 `f` 或 `g` 上原地完成，而不需要单独的 `out`。
pub fn poly_mul_assign_slow(f: &[Scalar], g: &[Scalar], out: &mut Vec<Scalar>) {
    assert!(!f.is_empty());
    assert!(!g.is_empty());

    let f_len = f.len();
    let g_len = g.len();

    // 将 `out` 设为全零。
    out.truncate(0); // Rust 文档说：“该方法不会影响 vector 已分配的容量。”
    out.resize(f_len + g_len - 1, Scalar::ZERO);
    for (i1, a) in f.iter().enumerate() {
        for (i2, b) in g.iter().enumerate() {
            let mut prod = *a;
            prod.mul_assign(b);
            out[i1 + i2].add_assign(&prod);
        }
    }
}

/// 类似 `poly_mul_fft`，但更慢：耗时 $\deg(f) \cdot \deg(g)$。
/// 返回乘积，不修改 `f` 和 `g`。
///
/// 性能备注：当 $t \ge 32$ 时优于 FFT。
pub fn poly_mul_slow(f: &[Scalar], g: &[Scalar]) -> Vec<Scalar> {
    let mut out = Vec::with_capacity(get_evaluation_dom_size_for_multiplication(f, g));
    // println!(
    //     "poly_mul_slow: |f| = {}, |g| = {}, |out| = {}",
    //     f.len(),
    //     g.len(),
    //     out.capacity()
    // );
    poly_mul_assign_slow(f, g, &mut out);
    out
}

/// 类似 `poly_mul_assign_fft`，但耗时 $O(n)^{1.58})$。
/// 假设对某个 $k$，有 $\deg{f} - 1 = \deg{g} - 1 = 2^k$。
/// 将乘积返回到 `out`，不修改 `f` 和 `g`。
///
/// 性能备注：当 $t \ge 512$ 后开始优于 `poly_mul_slow`。但它从未优于 FFT，
/// 因为 $t > 64$ 后 FFT 优于 naive 方法，所以该函数实际用途有限。
pub fn poly_mul_assign_less_slow(f: &Vec<Scalar>, g: &Vec<Scalar>, out: &mut Vec<Scalar>) {
    let mut result = poly_mul_less_slow(f.as_slice(), g.as_slice());

    out.truncate(0);
    out.append(&mut result);
}

/// 使用分治方法在标量域上乘两个多项式。
pub fn poly_mul_less_slow(f: &[Scalar], g: &[Scalar]) -> Vec<Scalar> {
    let n = f.len();
    assert!(is_power_of_two(n));

    // TODO(Performance): 是否应对任意 f_len < threshold 的情况都用 naive n^2 乘法作为 base case？
    // 处理 base case。
    if n == 1 {
        return vec![f[0].mul(g[0])];
    }

    let g_len = g.len();
    let half_n = n / 2;
    assert_eq!(n, g_len);

    // 将 f 拆成两半。
    let f_0 = &f[0..half_n];
    let f_1 = &f[half_n..n];
    debug_assert_eq!(f_0.len() + f_1.len(), n);

    // 将 g 拆成两半。
    let g_0 = &g[0..half_n];
    let g_1 = &g[half_n..n];
    debug_assert_eq!(g_0.len() + g_1.len(), n);

    // let f_01 = f_0 + f_1
    let mut f_01 = Vec::with_capacity(half_n);
    f_0.clone_into(&mut f_01);
    for i in 0..half_n {
        f_01[i].add_assign(f_1[i]);
    }

    // let g_01 = g_0 + g_1
    let mut g_01 = Vec::with_capacity(half_n);
    g_0.clone_into(&mut g_01);
    for i in 0..half_n {
        g_01[i].add_assign(g_1[i]);
    }

    // $y = (f_0 + f_1) \cdot (g_0 + g_1)$
    let mut y = poly_mul_less_slow(&f_01, &g_01);
    // $z = f_0 \cdot g_0$
    let mut z = poly_mul_less_slow(f_1, g_1);
    // $u = f_1 \cdot g_0$
    let mut u = poly_mul_less_slow(f_0, g_0);

    // 第一步，计算 (y - u - z)。
    poly_sub_assign(&mut y, &u);
    poly_sub_assign(&mut y, &z);

    // 第二步，计算 (y - u - z) * X^{n/2}。
    poly_xnmul_assign(&mut y, half_n);

    // 第三步，计算 z * X^n。
    poly_xnmul_assign(&mut z, n);

    // 第四步，把所有项与 $u(X)$ 相加。
    poly_add_assign(&mut u, &y);
    poly_add_assign(&mut u, &z);

    u
}

/// 通过简单移动系数，设置 $f(X) = f(X) \cdot X^n$。
/// 与往常一样，假设 $\deg{f}$ 为 `f.len() - 1`。
pub fn poly_xnmul_assign(f: &mut Vec<Scalar>, n: usize) {
    if n == 0 {
        return;
    }

    let old_len = f.len();

    // 为 X^n, X^{n-1}, \dots, X 扩展零系数。
    f.resize(old_len + n, Scalar::ZERO);

    // 将系数移动 `n` 个位置。
    f.copy_within(0..old_len, n);

    // 将最后 n 个系数 $f_{n-1}, \cdots, f_0$ 设为 0。
    f[..n].fill(Scalar::ZERO);
}

/// 类似 `poly_mul_by_xn_assign`，但返回结果。
pub fn poly_xnmul(f: &[Scalar], n: usize) -> Vec<Scalar> {
    if n == 0 {
        return f.to_owned();
    }

    let len = n + f.len();

    // 令 result = f。
    let mut result = Vec::with_capacity(len);
    result.resize(f.len(), Scalar::ZERO);
    result.copy_from_slice(f);

    poly_xnmul_assign(&mut result, n);

    result
}

/// 计算 $f(X)$ 的导数。
pub fn poly_differentiate(f: &mut Vec<Scalar>) {
    let f_deg = f.len() - 1;

    for i in 0..f_deg {
        f[i] = f[i + 1].mul(Scalar::from((i + 1) as u64));
    }

    f.truncate(f_deg);
}

/// 给定标量集合 $S$，返回 *accumulator* 多项式 $Z(X) = \prod_{a \in S} (X - a)$。
#[allow(non_snake_case)]
pub fn accumulator_poly_slow(S: &[Scalar]) -> Vec<Scalar> {
    let set_size = S.len();
    // println!("len: {len}");

    if set_size == 0 {
        return vec![];
    } else if set_size == 1 {
        // println!("Returning (X - {})", S[0]);
        return vec![-S[0], Scalar::ONE];
    }

    let m = set_size / 2;
    // println!("m: {m}");

    let left = &S[0..m];
    // println!("left: {}", left.len());
    let right = &S[m..set_size];
    // println!("right: {}", right.len());

    let mut left_poly = accumulator_poly_slow(left);
    let mut right_poly = accumulator_poly_slow(right);
    if left_poly.is_empty() {
        return right_poly;
    }
    if right_poly.is_empty() {
        return left_poly;
    }

    poly_mul_assign_fft(&mut left_poly, &mut right_poly);

    left_poly
}

/// 类似 `accumulator_poly_slow`，但：
///  - 避免重复计算过多不同的单位根（EvaluationDomain::new 需要 3.5 微秒，
///    `accumulator_poly_slow` 大约会调用它 2000 次）。在总共 70 毫秒中节省 10 毫秒。
///  - 当相乘多项式满足 $\deg{f} + \deg{g} - 1 \le fft_thresh$ 时避免 FFT。
///    可节省 35 毫秒。
#[allow(non_snake_case)]
pub fn accumulator_poly(
    S: &[Scalar],
    batch_dom: &BatchEvaluationDomain,
    fft_thresh: usize,
) -> Vec<Scalar> {
    let set_size = S.len();

    if set_size == 0 {
        return vec![];
    } else if set_size == 1 {
        return vec![-S[0], Scalar::ONE];
    } else if set_size == 2 {
        return vec![
            S[0] * S[1],    // X^0 coeff is (-1)^0 (S[0] S[1]) = S[0] S[1]
            -(S[0] + S[1]), // X^1 coeff is (-1)^1 (S[0] + S[1]) = -(S[0] + S[1])
            Scalar::ONE,    // X^2 coeff is 1
        ];
    } else if set_size == 3 {
        // https://math.stackexchange.com/questions/88917/relation-betwen-coefficients-and-roots-of-a-polynomial
        let s1_add_s2 = S[1] + S[2];
        let s1_mul_s2 = S[1] * S[2];

        return vec![
            -(S[0] * s1_mul_s2),          // X^3 coeff is -(S[0] S[1] S[2])
            S[0] * s1_add_s2 + s1_mul_s2, // X^2 coeff is S[0] S[1] + S[0] S[2] + S[1] S[2]
            -(S[0] + S[1] + S[2]),        // X^1 coeff is -(S[0] + S[1] + S[2])
            Scalar::ONE,                  // X^0 coeff is 1
        ];
    }

    let m = set_size / 2;

    let left = &S[0..m];
    let right = &S[m..set_size];

    let mut left_poly = accumulator_poly(left, batch_dom, fft_thresh);
    let mut right_poly = accumulator_poly(right, batch_dom, fft_thresh);
    if left_poly.is_empty() {
        return right_poly;
    }
    if right_poly.is_empty() {
        return left_poly;
    }

    let dom_size = get_evaluation_dom_size_for_multiplication(&left_poly, &right_poly);
    if dom_size < fft_thresh {
        poly_mul_slow(&left_poly, &right_poly)
    } else {
        poly_mul_assign_fft_with_dom(
            &mut left_poly,
            &mut right_poly,
            &batch_dom.get_subdomain(dom_size),
        );
        left_poly
    }
}

/// 更合理地调度通过 FFT 相乘的多项式大小。具体来说，始终确保将次数为 (2^k - 1) 的多项式
/// 与次数为 2^k 的多项式相乘，以得到次数为 (2^{k+1} - 1) 的多项式。这样可最优利用 3 次 FFT：
/// 前两次针对次数 2^k - 1 和 2^k 的 FFT 有 50% 利用率，而最后一次输出 2^{k+1} 个系数的
/// inverse FFT 有 100% 利用率。
///
/// 原本预期它会比 `accumulator_poly` 快很多，但在以下参数下最多只快 1 毫秒：
///
///   128 FFT thresh, 256 naive -thresh > 15.4 ms
///   256 FFT thresh, 512 naive thresh -> 14.8 ms
///   256 FFT thresh, 128 naive thresh -> 14.1 ms
#[allow(non_snake_case)]
pub fn accumulator_poly_scheduled(
    S: &[Scalar],
    batch_dom: &BatchEvaluationDomain,
    naive_thresh: usize,
    fft_thresh: usize,
) -> Vec<Scalar> {
    let mut n = S.len() + 1;

    if S.len() < naive_thresh {
        // println!("Directly returning accumulator for set size {}", S.len());
        return accumulator_poly(S, batch_dom, fft_thresh);
    }

    let mut batch_size = 1;
    while n != 1 {
        n /= 2;
        batch_size *= 2;
    }
    batch_size -= 1; // 2^k - 1 <= |S|

    debug_assert_le!(batch_size, S.len());
    assert!(is_power_of_two(batch_size + 1));

    let left =
        accumulator_poly_scheduled_inner(&S[0..batch_size], batch_dom, naive_thresh, fft_thresh);
    if batch_size == S.len() {
        left
    } else {
        let right =
            accumulator_poly_scheduled(&S[batch_size..], batch_dom, naive_thresh, fft_thresh);

        poly_mul_fft(&left, &right)
    }
}

#[allow(non_snake_case)]
fn accumulator_poly_scheduled_inner(
    S: &[Scalar],
    batch_dom: &BatchEvaluationDomain,
    naive_thresh: usize,
    fft_thresh: usize,
) -> Vec<Scalar> {
    let len = S.len();
    debug_assert!(is_power_of_two(len + 1));

    if len < naive_thresh {
        // println!("Directly returning accumulator for set size {len}");
        return accumulator_poly(S, batch_dom, fft_thresh);
    }

    let batch_size = len.div_ceil(2) - 1;
    debug_assert_eq!(batch_size * 2 + 1, len);

    let mut b1 =
        accumulator_poly_scheduled_inner(&S[0..batch_size], batch_dom, naive_thresh, fft_thresh);
    debug_assert_eq!(b1.len(), batch_size + 1);
    let b2 = accumulator_poly_scheduled_inner(
        &S[batch_size..2 * batch_size],
        batch_dom,
        naive_thresh,
        fft_thresh,
    );
    debug_assert_eq!(b2.len(), batch_size + 1);
    let deg1 = accumulator_poly(&S[2 * batch_size..], batch_dom, fft_thresh);
    debug_assert_eq!(deg1.len(), 2);

    // println!(
    //     "Multiplying deg-{} by deg-{}",
    //     b1.len() - 1,
    //     b2.len() - 1 + deg1.len() - 1
    // );

    let mut b2 = poly_mul_slow(&deg1, &b2);
    poly_mul_assign_fft_with_dom(&mut b1, &mut b2, &batch_dom.get_subdomain(len + 1));

    b1
}

/// 按照 `sc` 以 `t`-out-of-`n` 方式 deal secret `s`，返回 (1) 编码该 secret 的次数为 `t-1`
/// 的多项式，以及 (2) 它在全部 `n` 个 $N$ 次单位根处的 evaluation，其中 $N$ 是满足
/// $N \ge n$ 的最小 2 的幂。
///
/// 任意 `t` 个 evaluation 都足以重构 secret `s`。
pub fn shamir_secret_share<
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
>(
    sc: &ThresholdConfigBlstrs,
    s: &InputSecret,
    rng: &mut R,
) -> (Vec<Scalar>, Vec<Scalar>) {
    // 随机的次数 t-1 多项式 $f(X) = [a_0, \dots, a_{t-1}]，其中 $a_0$ 设为 `s.a`。
    let mut f = random_scalars(sc.t, rng);
    f[0] = *s.get_secret_a();

    // 在所有 $N$ 次单位根处对 $f$ 求值。
    let mut f_evals = fft::fft(&f, sc.get_evaluation_domain());
    f_evals.truncate(sc.n);
    (f, f_evals)
}
