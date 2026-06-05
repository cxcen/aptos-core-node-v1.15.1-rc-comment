// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! PVSS (Publicly Verifiable Secret Sharing) dealing 协议使用的输入 secret。

use crate::{blstrs::random_scalar, Uniform};
use aptos_crypto_derive::{SilentDebug, SilentDisplay};
use blstrs::Scalar;
use ff::Field;
use num_traits::Zero;
use rand_core::{CryptoRng, RngCore};
use std::ops::{Add, AddAssign};

/// 传给 PVSS dealing 算法的 *input secret*。它的类型会不同于 PVSS reconstruction
/// 算法返回的 *dealt secret*。
///
/// 验证者不需要持久化这个 secret：验证者会先选择这样的 secret，然后通过 PVSS 对它执行
/// dealing。如果验证者在 dealing 期间崩溃，整个任务会用新生成的 input secret 重新开始。
#[derive(SilentDebug, SilentDisplay, PartialEq)]
pub struct InputSecret {
    /// 实际被 dealing 的 secret；一个标量 $a \in F$。
    a: Scalar,
}

/// 确保 input secret 可以相加。
impl Add<&InputSecret> for InputSecret {
    type Output = InputSecret;

    fn add(self, rhs: &InputSecret) -> Self::Output {
        InputSecret {
            a: self.a.add(rhs.a),
        }
    }
}

impl AddAssign<&InputSecret> for InputSecret {
    fn add_assign(&mut self, rhs: &InputSecret) {
        self.a.add_assign(rhs.a)
    }
}

impl Add<InputSecret> for InputSecret {
    type Output = InputSecret;

    fn add(self, rhs: InputSecret) -> Self::Output {
        InputSecret {
            a: self.a.add(rhs.a),
        }
    }
}

impl Zero for InputSecret {
    fn zero() -> Self {
        InputSecret { a: Scalar::ZERO }
    }

    fn is_zero(&self) -> bool {
        self.a.is_zero_vartime()
    }
}

#[cfg(feature = "assert-private-keys-not-cloneable")]
static_assertions::assert_not_impl_any!(InputSecret: Clone);

impl InputSecret {
    /// 返回 input secret 底层标量值的引用。
    pub fn get_secret_a(&self) -> &Scalar {
        &self.a
    }
}

impl Uniform for InputSecret {
    fn generate<R>(rng: &mut R) -> Self
    where
        R: RngCore + CryptoRng,
    {
        let a = random_scalar(rng);

        InputSecret { a }
    }
}
