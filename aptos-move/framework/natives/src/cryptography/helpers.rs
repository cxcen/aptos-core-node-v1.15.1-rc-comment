// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 对所有 $n > 0$ 返回包在 `Some` 中的 $\floor{\log_2{n}}$。
/// 当 $n = 0$ 时返回 `None`，由调用方决定这是可恢复输入还是 native 不变式被破坏。
pub fn log2_floor(n: usize) -> Option<usize> {
    if n == 0 {
        return None;
    }

    // 注意：这里已有 n > 0，因此 n.leading_zeros() 不会等于 usize::BITS，
    // 也就不会把 -1 转成 usize。
    Some(((usize::BITS - n.leading_zeros()) - 1) as usize)
}

#[test]
fn test_log2_floor() {
    assert_eq!(log2_floor(usize::MIN), None);
    assert_eq!(log2_floor(0), None);
    assert_eq!(log2_floor(1), Some(0));
    assert_eq!(log2_floor(2), Some(1));
    assert_eq!(log2_floor(3), Some(1));
    assert_eq!(log2_floor(4), Some(2));
    assert_eq!(log2_floor(5), Some(2));
    assert_eq!(log2_floor(6), Some(2));
    assert_eq!(log2_floor(7), Some(2));
    assert_eq!(log2_floor(8), Some(3));
    assert_eq!(log2_floor(9), Some(3));
    assert_eq!(log2_floor(10), Some(3));
    assert_eq!(log2_floor(11), Some(3));
    assert_eq!(log2_floor(12), Some(3));
    assert_eq!(log2_floor(13), Some(3));
    assert_eq!(log2_floor(14), Some(3));
    assert_eq!(log2_floor(15), Some(3));
    assert_eq!(log2_floor(16), Some(4));
    assert_eq!(log2_floor(usize::MAX), Some((usize::BITS - 1) as usize));
}

/// 对所有 $n > 0$ 返回包在 `Some` 中的 $\ceil{\log_2{n}}$。
/// 当 $n = 0$ 时返回 `None`，常用于 MSM 等需要非空输入的 gas 模型检查。
pub fn log2_ceil(n: usize) -> Option<usize> {
    match n {
        0 => None,
        1 => Some(0),
        _ => log2_floor(n - 1).map(|x| x + 1),
    }
}

#[test]
fn test_log2_ceil() {
    assert_eq!(log2_ceil(usize::MIN), None);
    assert_eq!(log2_ceil(0), None);
    assert_eq!(log2_ceil(1), Some(0));
    assert_eq!(log2_ceil(2), Some(1));
    assert_eq!(log2_ceil(3), Some(2));
    assert_eq!(log2_ceil(4), Some(2));
    assert_eq!(log2_ceil(5), Some(3));
    assert_eq!(log2_ceil(6), Some(3));
    assert_eq!(log2_ceil(7), Some(3));
    assert_eq!(log2_ceil(8), Some(3));
    assert_eq!(log2_ceil(9), Some(4));
    assert_eq!(log2_ceil(10), Some(4));
    assert_eq!(log2_ceil(11), Some(4));
    assert_eq!(log2_ceil(12), Some(4));
    assert_eq!(log2_ceil(13), Some(4));
    assert_eq!(log2_ceil(14), Some(4));
    assert_eq!(log2_ceil(15), Some(4));
    assert_eq!(log2_ceil(16), Some(4));
    assert_eq!(log2_ceil(usize::MAX), Some(usize::BITS as usize));
}
