// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

macro_rules! define_gas_parameters_extract_key_at_version {
    // 单一 key 表示该 gas parameter 在所有 feature version 下都使用同一个链上名称。
    ($key: literal, $cur_ver: expr) => {
        Some($key)
    };

    // 版本化 key 允许 gas schedule 在某个 feature version 后新增、删除或重命名参数。
    // 返回 None 表示当前版本没有该参数，导入和导出链上 schedule 时都会跳过。
    ({ $($ver: pat => $key: literal),+ }, $cur_ver: expr) => {
        match $cur_ver {
            $($ver => Some($key)),+,
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }
}

macro_rules! define_gas_parameters {
    (
        $params_name: ident,
        $prefix: literal,
        $env: ty => $(.$field: ident)*,
        [$(
            [$name: ident: $ty: ident, $key_bindings: tt, $initial: expr $(, $tn: ident)? $(,)?]
        ),* $(,)?]
    ) => {
        /// 由 `define_gas_parameters!` 生成的强类型 gas 参数集合。
        ///
        /// 每个字段都保留单位类型；链上 schedule 只存 `u64`，进入 Rust 后才恢复成带维度的
        /// `GasQuantity`，供 VM 或 native gas expression 使用。
        #[derive(Debug, Clone)]
        pub struct $params_name {
            $(pub $name : $ty),*
        }

        impl $crate::traits::FromOnChainGasSchedule for $params_name {
            #[allow(unused)]
            fn from_on_chain_gas_schedule(gas_schedule: &std::collections::BTreeMap<String, u64>, feature_version: u64) -> Result<Self, String> {
                let mut params = $params_name::zeros();

                $(
                    // 对每个参数按 feature version 选择链上 key；必需 key 缺失时立即报错，
                    // 避免使用全零默认值掩盖链上 schedule 不完整。
                    if let Some(key) = $crate::gas_schedule::macros::define_gas_parameters_extract_key_at_version!($key_bindings, feature_version) {
                        let name = format!("{}.{}", $prefix, key);
                        params.$name = gas_schedule.get(&name).cloned().ok_or_else(|| format!("Gas parameter {} does not exist. Feature version: {}.", name, feature_version))?.into();
                    }
                )*

                Ok(params)
            }
        }

        impl $crate::traits::ToOnChainGasSchedule for $params_name {
            #[allow(unused)]
            fn to_on_chain_gas_schedule(&self, feature_version: u64) -> Vec<(String, u64)> {
                let mut output = vec![];

                $(
                    // 导出时同样只写当前 feature version 中存在的参数，保持 proposal 与版本视图一致。
                    if let Some(key) = $crate::gas_schedule::macros::define_gas_parameters_extract_key_at_version!($key_bindings, feature_version) {
                        output.push((format!("{}.{}", $prefix, key), self.$name.into()))
                    }
                )*

                output
            }
        }

        impl $params_name {
            pub fn zeros() -> Self {
                // `zeros` 只用于测试、错误兜底或手动构造；生产路径必须从链上 schedule 成功读取。
                Self {
                    $($name: 0.into()),*
                }
            }

            #[cfg(feature = "testing")]
            pub fn random() -> Self {
                Self {
                    $($name: rand::random::<u64>().into()),*
                }
            }
        }

        impl $crate::traits::InitialGasSchedule for $params_name {
            fn initial() -> Self {
                // genesis/proposal 生成使用这里的初始值，真实链上执行仍以 on-chain config 为准。
                Self {
                    $($name: $initial.into()),*
                }
            }
        }

        #[allow(unused)]
        pub mod gas_params {
            use super::*;
            use aptos_gas_algebra::{GasExpression, GasExpressionVisitor, GasMul, GasAdd};
            use $crate::{
                gas_schedule::AptosGasParameters,
            };
            use std::ops::{Add, Mul};
            use move_core_types::gas_algebra::{GasQuantity, GasQuantityGetUnit};

            macro_rules! get {
                ($gas_params: expr, $leaf: ident) => {
                    $gas_params $(.$field)* .$leaf
                }
            }

            $(
                paste::paste! {
                    #[derive(Debug)]
                    #[doc = "Type representing the `" $name "` gas parameter."]
                    #[allow(non_camel_case_types)]
                    pub struct [<$name:upper>];

                    impl GasExpression<$env> for [<$name:upper>] {
                        type Unit =  <super::$ty as GasQuantityGetUnit>::Unit;

                        #[inline]
                        fn evaluate(
                            &self,
                            _feature_version: u64,
                            gas_params: &$env,
                        ) -> GasQuantity<Self::Unit> {
                            // 参数表达式求值时直接从当前 environment 读取字段；表达式节点本身不持有数值。
                            get!(gas_params, $name)
                        }

                        #[inline]
                        fn visit(&self, visitor: &mut impl GasExpressionVisitor) {
                            visitor.gas_param::<Self>();
                        }
                    }

                    impl<T> Add<T> for [<$name:upper>]
                    {
                        type Output = GasAdd<Self, T>;

                        #[inline]
                        fn add(self, rhs: T) -> Self::Output {
                            GasAdd { left: self, right: rhs }
                        }
                    }

                    impl<T> Mul<T> for [<$name:upper>]
                    {
                        type Output = GasMul<Self, T>;

                        #[inline]
                        fn mul(self, rhs: T) -> Self::Output {
                            GasMul { left: self, right: rhs }
                        }
                    }

                    impl Add<[<$name:upper>]> for GasQuantity<<super::$ty as GasQuantityGetUnit>::Unit> {
                        type Output = GasAdd<Self, [<$name:upper>]>;

                        #[inline]
                        fn add(self, rhs: [<$name:upper>]) -> Self::Output {
                            GasAdd { left: self, right: rhs }
                        }
                    }

                    impl Mul<[<$name:upper>]> for GasQuantity<<super::$ty as GasQuantityGetUnit>::Unit> {
                        type Output = GasMul<Self, [<$name:upper>]>;

                        #[inline]
                        fn mul(self, rhs: [<$name:upper>]) -> Self::Output {
                            GasMul { left: self, right: rhs }
                        }
                    }
                }
            )*
        }

        #[test]
        fn keys_should_be_unique_for_all_versions() {
            for ver in 0..=$crate::LATEST_GAS_FEATURE_VERSION {
                let mut map = std::collections::BTreeMap::<&str, ()>::new();

                $(
                    if let Some(key) = $crate::gas_schedule::macros::define_gas_parameters_extract_key_at_version!($key_bindings, ver) {
                        if map.insert(key, ()).is_some() {
                            panic!("duplicated key {} at version {}", key, ver);
                        }
                    }
                )*
            }
        }
    };
}

pub(crate) use define_gas_parameters;
pub(crate) use define_gas_parameters_extract_key_at_version;
