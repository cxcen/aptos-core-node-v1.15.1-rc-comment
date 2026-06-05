// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use either::Either;
use move_core_types::gas_algebra::{GasQuantity, UnitDiv};
use std::{
    marker::PhantomData,
    ops::{Add, Mul},
};

/// gas expression 的动态 AST 形式。
///
/// 普通 gas expression 通过 Rust 类型静态编码，便于内联和维度检查；但这种形式不适合记录、
/// 调试或交给外部分析工具。`DynamicExpression` 在性能不敏感的场景中保留表达式树，
/// 例如 gas calibration hook 可以观察 native gas 公式，而验证者热路径仍使用静态形式求值。
#[derive(Debug, Clone)]
pub enum DynamicExpression {
    //// 表示 `GasAdd` 节点。
    Add {
        left: Box<DynamicExpression>,
        right: Box<DynamicExpression>,
    },
    //// 表示 `GasMul` 节点。
    Mul {
        left: Box<DynamicExpression>,
        right: Box<DynamicExpression>,
    },
    //// 表示按类型命名的 gas parameter 节点。
    GasParam {
        name: String,
    },
    //// 表示已经具体化的 gas quantity 节点。
    GasValue {
        value: u64,
    },
}

/***************************************************************************************************
 * Gas Expression 与 Visitor
 *
 **************************************************************************************************/
/// 可在给定 environment 下求值的抽象 gas 表达式。
///
/// `Env` 通常是 `VMGasParameters` 或 `NativeGasParameters`。表达式的 `Unit` 在类型层面保留
/// 维度，只有 `evaluate` 时才结合 `feature_version` 和 environment 变成具体 `GasQuantity`。
pub trait GasExpression<Env> {
    type Unit;

    /// 在指定 feature version 和参数 environment 中，把表达式求值成具体数量。
    fn evaluate(&self, feature_version: u64, env: &Env) -> GasQuantity<Self::Unit>;

    /// 用后序顺序遍历表达式；遍历顺序见 [`GasExpressionVisitor`]。
    fn visit(&self, visitor: &mut impl GasExpressionVisitor);

    /// 将表达式原本的单位除以另一个单位。
    ///
    /// 这用于把“每 byte gas”“每 arg gas”等单价表达成 `UnitDiv`，之后再乘以计数恢复到目标单位。
    fn per<U>(self) -> GasPerUnit<Self, U>
    where
        Self: Sized,
    {
        GasPerUnit {
            inner: self,
            phantom: PhantomData,
        }
    }

    fn to_dynamic(&self) -> DynamicExpression {
        pub struct DynamicExpressionBuilder {
            //// 用栈保存后序遍历构造出来的 AST。
            pub node: Vec<DynamicExpression>,
        }

        impl GasExpressionVisitor for DynamicExpressionBuilder {
            fn add(&mut self) {
                let expr = DynamicExpression::Add {
                    left: (Box::new(self.node.pop().unwrap())),
                    right: (Box::new(self.node.pop().unwrap())),
                };
                self.node.push(expr);
            }

            fn mul(&mut self) {
                let expr = DynamicExpression::Mul {
                    left: (Box::new(self.node.pop().unwrap())),
                    right: (Box::new(self.node.pop().unwrap())),
                };
                self.node.push(expr);
            }

            fn gas_param<P>(&mut self) {
                let tn = std::any::type_name::<P>().split("::");
                let expr = DynamicExpression::GasParam {
                    name: (tn.last().unwrap().to_string()),
                };
                self.node.push(expr);
            }

            fn quantity<U>(&mut self, quantity: GasQuantity<U>) {
                let expr = DynamicExpression::GasValue {
                    value: (quantity.into()),
                };
                self.node.push(expr);
            }

            fn per<U>(&mut self) {}
        }

        let mut visitor = DynamicExpressionBuilder { node: Vec::new() };
        self.visit(&mut visitor);
        visitor
            .node
            .pop()
            .expect("Failed: there should be a root node in AST")
    }
}

/// 对 gas expression 树做后序遍历的 visitor 接口。
///
/// 也可以把回调顺序理解为表达式的 Reverse Polish notation。这样 visitor 不需要知道完整泛型类型，
/// 仍能恢复表达式结构或做符号分析。
///
/// 例子：
/// - `1 + 2`
///   - `quantity(1)`
///   - `quantity(2)`
///   - `add()`
/// - `A + B * 50`
///   - `gas_param<A>()`
///   - `gas_param<B>()`
///   - `quantity(50)`
///   - `mul()`
///   - `add()`
pub trait GasExpressionVisitor {
    fn add(&mut self);

    fn mul(&mut self);

    fn gas_param<P>(&mut self);

    fn quantity<U>(&mut self, quantity: GasQuantity<U>);

    fn per<U>(&mut self);
}

/***************************************************************************************************
 * 内建 gas expression
 *
 **************************************************************************************************/
/// 两个同单位 gas expression 相加。
#[derive(Debug, Clone)]
pub struct GasAdd<L, R> {
    pub left: L,
    pub right: R,
}

/// 两个 gas expression 相乘，输出单位由两侧单位相乘得到。
#[derive(Debug, Clone)]
pub struct GasMul<L, R> {
    pub left: L,
    pub right: R,
}

/// 将 gas expression 标记为“每某单位”的表达式，便于后续乘以数量。
#[derive(Debug, Clone)]
pub struct GasPerUnit<T, U> {
    pub inner: T,
    phantom: PhantomData<U>,
}

/***************************************************************************************************
 * gas expression 类型推导规则
 *
 **************************************************************************************************/
// 记号：
//   E | T: U 表示在 environment E 下，T 是单位为 U 的合法 gas expression。

// E | T: U
// ---------
// E | &T: U
impl<E, T> GasExpression<E> for &T
where
    T: GasExpression<E>,
{
    type Unit = T::Unit;

    #[inline]
    fn evaluate(&self, feature_version: u64, env: &E) -> GasQuantity<Self::Unit> {
        (*self).evaluate(feature_version, env)
    }

    #[inline]
    fn visit(&self, visitor: &mut impl GasExpressionVisitor) {
        (*self).visit(visitor)
    }
}

// ---------------------
// E | GasQuantity<U>: U
impl<E, U> GasExpression<E> for GasQuantity<U> {
    type Unit = U;

    #[inline]
    fn evaluate(&self, _feature_version: u64, _env: &E) -> GasQuantity<Self::Unit> {
        *self
    }

    #[inline]
    fn visit(&self, visitor: &mut impl GasExpressionVisitor) {
        visitor.quantity(*self)
    }
}

// E | L: U,  E | R: U
// -------------------
//    E | L + R: U
impl<E, L, R, U> GasExpression<E> for GasAdd<L, R>
where
    L: GasExpression<E, Unit = U>,
    R: GasExpression<E, Unit = U>,
{
    type Unit = U;

    #[inline]
    fn evaluate(&self, feature_version: u64, env: &E) -> GasQuantity<Self::Unit> {
        self.left.evaluate(feature_version, env) + self.right.evaluate(feature_version, env)
    }

    #[inline]
    fn visit(&self, visitor: &mut impl GasExpressionVisitor) {
        self.left.visit(visitor);
        self.right.visit(visitor);
        visitor.add();
    }
}

// E | L: UL,  E | R: UR,  O = UL * UR
// -----------------------------------
//           E | L * R: O
impl<E, L, R, UL, UR, O> GasExpression<E> for GasMul<L, R>
where
    L: GasExpression<E, Unit = UL>,
    R: GasExpression<E, Unit = UR>,
    GasQuantity<UL>: Mul<GasQuantity<UR>, Output = GasQuantity<O>>,
{
    type Unit = O;

    #[inline]
    fn evaluate(&self, feature_version: u64, env: &E) -> GasQuantity<Self::Unit> {
        self.left.evaluate(feature_version, env) * self.right.evaluate(feature_version, env)
    }

    #[inline]
    fn visit(&self, visitor: &mut impl GasExpressionVisitor) {
        self.left.visit(visitor);
        self.right.visit(visitor);
        visitor.mul();
    }
}

// E | L: U,  E | R: U
// -------------------
// E | Either<L, R>: U
impl<E, L, R, U> GasExpression<E> for Either<L, R>
where
    L: GasExpression<E, Unit = U>,
    R: GasExpression<E, Unit = U>,
{
    type Unit = U;

    #[inline]
    fn evaluate(&self, feature_version: u64, env: &E) -> GasQuantity<Self::Unit> {
        match self {
            Either::Left(left) => left.evaluate(feature_version, env),
            Either::Right(right) => right.evaluate(feature_version, env),
        }
    }

    #[inline]
    fn visit(&self, visitor: &mut impl GasExpressionVisitor) {
        match self {
            Either::Left(left) => left.visit(visitor),
            Either::Right(right) => right.visit(visitor),
        }
    }
}

//       E | T: U1
// ----------------------
// E | T.per<U2>(): U1/U2
impl<E, T, U1, U2> GasExpression<E> for GasPerUnit<T, U2>
where
    T: GasExpression<E, Unit = U1>,
{
    type Unit = UnitDiv<U1, U2>;

    #[inline]
    fn evaluate(&self, feature_version: u64, env: &E) -> GasQuantity<Self::Unit> {
        self.inner.evaluate(feature_version, env).per()
    }

    #[inline]
    fn visit(&self, visitor: &mut impl GasExpressionVisitor) {
        self.inner.visit(visitor);
        visitor.per::<U2>();
    }
}

/***************************************************************************************************
 * Arithmetic Operations
 *
 **************************************************************************************************/
macro_rules! impl_add_and_mul {
    (<$($tp: ident),*>, $left_ty: ty, $right_ty: ty) => {
        impl<$($tp),*> Add<$right_ty> for $left_ty {
            type Output = GasAdd<Self, $right_ty>;

            #[inline]
            fn add(self, rhs: $right_ty) -> Self::Output {
                GasAdd {
                    left: self,
                    right: rhs,
                }
            }
        }

        impl<$($tp),*> Mul<$right_ty> for $left_ty {
            type Output = GasMul<Self, $right_ty>;

            #[inline]
            fn mul(self, rhs: $right_ty) -> Self::Output {
                GasMul {
                    left: self,
                    right: rhs,
                }
            }
        }
    };
}

impl_add_and_mul!(<L, R, T>, GasAdd<L, R>, T);
impl_add_and_mul!(<L, R, T>, GasMul<L, R>, T);
impl_add_and_mul!(<T, U, X>, GasPerUnit<T, U>, X);

impl_add_and_mul!(<U, L, R>, GasQuantity<U>, GasAdd<L, R>);
impl_add_and_mul!(<U, L, R>, GasQuantity<U>, GasMul<L, R>);
impl_add_and_mul!(<X, T, U>, GasQuantity<X>, GasPerUnit<T, U>);
