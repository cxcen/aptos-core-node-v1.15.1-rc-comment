// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 围绕 `std::num::NonZeroUsize::new` 的宏封装。
///
/// 该宏用于表达“值必须非零”的程序不变量；传入 0 时会 panic，而不是返回一个可忽略的
/// `Option`。
#[macro_export]
macro_rules! NonZeroUsize {
    ($num:expr) => {
        NonZeroUsize!($num, "Must be non-zero")
    };
    ($num:expr, $message:literal) => {
        std::num::NonZeroUsize::new($num).expect($message)
    };
}

#[cfg(test)]
mod tests {

    #[test]
    fn test_nonzero() {
        assert_eq!(1, NonZeroUsize!(1).get());
        assert_eq!(usize::MAX, NonZeroUsize!(usize::MAX).get());
    }

    #[test]
    #[should_panic(expected = "Must be non-zero")]
    fn test_zero() {
        NonZeroUsize!(0);
    }

    #[test]
    #[should_panic(expected = "Custom message")]
    fn test_zero_custom_message() {
        NonZeroUsize!(0, "Custom message");
    }
}
