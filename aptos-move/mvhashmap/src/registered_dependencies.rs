// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 多版本 entry 上记录的读取依赖集合。
//!
//! Block-STM v2 读取某个 entry 时，会把读取交易的 `(txn_idx, incarnation)` 登记到该 entry。
//! 后续更低 index 写入或删除 entry 时，可通过这些依赖决定哪些更高 index 交易需要 abort。
//! 本模块只维护集合不变量，不负责实际调度 abort。

use crate::types::{Incarnation, TxnIndex};
use aptos_infallible::Mutex;
use aptos_types::error::{code_invariant_error, PanicError};
use std::collections::{btree_map::Entry, BTreeMap};

// 检查最低依赖 index 必须严格大于给定 `txn_idx`。
// 对存放在多版本结构某个 `txn_idx` entry 上的依赖而言，读者只能是更高 index 交易。
pub(crate) fn check_lowest_dependency_idx(
    dependencies: &BTreeMap<TxnIndex, Incarnation>,
    txn_idx: TxnIndex,
) -> Result<(), PanicError> {
    if let Some((lowest_dep_idx, _)) = dependencies.first_key_value() {
        if *lowest_dep_idx <= txn_idx {
            return Err(code_invariant_error(format!(
                "Dependency for txn {} recorded at idx {}",
                *lowest_dep_idx, txn_idx
            )));
        }
    }
    Ok(())
}

// 多版本结构中记录读取依赖的包装类型。
// 不暴露内部 map，避免调用方直接合并集合时丢失“每个交易只保留最新 incarnation”的不变量。
#[derive(Debug)]
pub(crate) struct RegisteredReadDependencies {
    /// 读取过当前 entry 的交易 index 到 incarnation 的映射。
    ///
    /// 使用 map 是为了每个 `txn_idx` 最多保留最新 incarnation；旧 incarnation 的依赖可以安全丢弃。
    // TODO(BlockSTMv2)：增加 behavioral validation 支持，记录读取种类。
    dependencies: BTreeMap<TxnIndex, Incarnation>,
}

impl RegisteredReadDependencies {
    pub(crate) fn new() -> Self {
        Self {
            dependencies: BTreeMap::new(),
        }
    }

    pub(crate) fn from_dependencies(dependencies: BTreeMap<TxnIndex, Incarnation>) -> Self {
        Self { dependencies }
    }

    // 插入读取依赖。若新 incarnation 小于已有 incarnation，返回 `PanicError`；
    // 调用方必须保证同一交易 index 的 incarnation 单调递增。
    pub(crate) fn insert(
        &mut self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<(), PanicError> {
        if let Some(prev_incarnation) = self.dependencies.insert(txn_idx, incarnation) {
            if prev_incarnation > incarnation {
                // 同一交易 index 的 incarnation 单调递增，因此不应先记录更高 incarnation 再回退。
                //
                // TODO(BlockSTMv2)：考虑检查相等 incarnation 的重复记录；本地缓存理论上应避免同一
                // incarnation 对同一 entry 重复读取。
                return Err(code_invariant_error(format!(
                    "Recording dependency on txn {} incarnation {}, found incarnation {}",
                    txn_idx, incarnation, prev_incarnation
                )));
            }
        }

        Ok(())
    }

    fn extend_impl(
        self_dependencies: &mut BTreeMap<TxnIndex, Incarnation>,
        other_dependencies: BTreeMap<TxnIndex, Incarnation>,
    ) {
        for (txn_idx, incarnation) in other_dependencies {
            match self_dependencies.entry(txn_idx) {
                Entry::Occupied(mut entry) => {
                    if *entry.get() < incarnation {
                        entry.insert(incarnation);
                    }
                },
                Entry::Vacant(entry) => {
                    entry.insert(incarnation);
                },
            }
        }
    }

    // 通用合并依赖集合时必须保留每个交易 index 的最新 incarnation。其他集合可能来自不同多版本结构的
    // invalidated dependencies。
    pub(crate) fn extend(&mut self, other: BTreeMap<TxnIndex, Incarnation>) {
        Self::extend_impl(&mut self.dependencies, other);
    }

    // 合并另一组依赖，但要求另一组所有交易 index 都严格更大。
    // 删除某个 entry 并把仍通过校验的依赖迁移到更低 entry 时，该不变量由 entry index 作为分隔线保证。
    pub(crate) fn extend_with_higher_dependencies(
        &mut self,
        other: BTreeMap<TxnIndex, Incarnation>,
    ) -> Result<(), PanicError> {
        let dependencies = &mut self.dependencies;
        if let Some((highest_dep_idx, _)) = dependencies.last_key_value() {
            // 当前集合最高依赖 index 必须仍小于待合并集合的最低依赖 index。
            check_lowest_dependency_idx(&other, *highest_dep_idx)?;
        }

        Self::extend_impl(dependencies, other);

        Ok(())
    }

    // 分离并返回 index 大于等于 `txn_idx` 的依赖。
    pub(crate) fn split_off(&mut self, txn_idx: TxnIndex) -> BTreeMap<TxnIndex, Incarnation> {
        self.dependencies.split_off(&txn_idx)
    }

    pub(crate) fn take(self) -> BTreeMap<TxnIndex, Incarnation> {
        self.dependencies
    }

    #[cfg(test)]
    pub(crate) fn clone_dependencies_for_test(&self) -> BTreeMap<TxnIndex, Incarnation> {
        self.dependencies.clone()
    }
}

pub(crate) fn take_dependencies(
    dependencies_in_mutex: &Mutex<RegisteredReadDependencies>,
) -> BTreeMap<TxnIndex, Incarnation> {
    std::mem::take(&mut dependencies_in_mutex.lock().dependencies)
}

#[cfg(test)]
mod tests {
    use super::*;
    use claims::{assert_err, assert_ok};

    #[test]
    fn test_check_lowest_dependency_idx() {
        let mut deps = BTreeMap::new();
        // 空集合应通过检查。
        assert_ok!(check_lowest_dependency_idx(&deps, 5));

        deps.insert(10, 1);
        deps.insert(12, 1);

        // 最低依赖 10 大于 `txn_idx` 5，应通过。
        assert_ok!(check_lowest_dependency_idx(&deps, 5));
        // 最低依赖 10 大于 `txn_idx` 9，应通过。
        assert_ok!(check_lowest_dependency_idx(&deps, 9));

        // 最低依赖 10 等于 `txn_idx` 10，应失败。
        assert_err!(check_lowest_dependency_idx(&deps, 10));
        // 最低依赖 10 小于 `txn_idx` 11，应失败。
        assert_err!(check_lowest_dependency_idx(&deps, 11));
    }

    #[test]
    fn test_dependencies_construction_and_insertion() {
        // 测试 `new` 与 `from_dependencies`。
        let deps = RegisteredReadDependencies::new();
        assert!(deps.dependencies.is_empty());

        let initial_map = BTreeMap::from([(10, 1), (20, 2)]);
        let mut deps = RegisteredReadDependencies::from_dependencies(initial_map.clone());
        assert_eq!(deps.dependencies, initial_map);

        // 插入新的依赖。
        assert_ok!(deps.insert(30, 3));
        assert_eq!(deps.dependencies.get(&30), Some(&3));

        // 对已有依赖插入更高 incarnation。
        assert_ok!(deps.insert(20, 5));
        assert_eq!(deps.dependencies.get(&20), Some(&5));

        // 对已有依赖插入相同 incarnation；当前暂不报错。
        assert_ok!(deps.insert(20, 5));
        assert_eq!(deps.dependencies.get(&20), Some(&5));

        // 对已有依赖插入更低 incarnation 必须失败。
        assert_err!(deps.insert(20, 4));
    }

    #[test]
    fn test_extend_and_extend_with_higher() {
        let mut deps = RegisteredReadDependencies::from_dependencies(BTreeMap::from([
            (10, 5),
            (11, 3),
            (20, 5),
        ]));

        // 测试通用合并。
        let other1 = BTreeMap::from([(11, 4), (15, 6), (20, 3), (25, 6)]);
        deps.extend(other1);
        let final_map = deps.clone_dependencies_for_test();
        assert_eq!(final_map.get(&10), Some(&5)); // 保持不变。
        assert_eq!(final_map.get(&11), Some(&4)); // 采用 other1 中更高 incarnation。
        assert_eq!(final_map.get(&15), Some(&6)); // 新依赖。
        assert_eq!(final_map.get(&20), Some(&5)); // 保留更高 incarnation。
        assert_eq!(final_map.get(&25), Some(&6)); // 新依赖。
        assert_eq!(final_map.len(), 5);

        // `extend_with_higher_dependencies` 成功路径。
        let other2 = BTreeMap::from([(30, 1), (40, 1)]);
        assert_ok!(deps.extend_with_higher_dependencies(other2));
        assert_eq!(deps.clone_dependencies_for_test().len(), 7);

        // 失败路径：index 重叠。
        let other3 = BTreeMap::from([(40, 2), (50, 2)]);
        assert_err!(deps.extend_with_higher_dependencies(other3));

        // 失败路径：待合并集合含有更低 index。
        let other4 = BTreeMap::from([(35, 2)]);
        assert_err!(deps.extend_with_higher_dependencies(other4));
    }

    #[test]
    fn test_split_off() {
        let mut deps = RegisteredReadDependencies::from_dependencies(BTreeMap::from([
            (10, 1),
            (20, 1),
            (30, 1),
            (40, 1),
            (50, 1),
        ]));

        // 在已有 key 处分离。
        let split_map = deps.split_off(30);
        assert_eq!(
            deps.clone_dependencies_for_test(),
            BTreeMap::from([(10, 1), (20, 1)])
        );
        assert_eq!(split_map, BTreeMap::from([(30, 1), (40, 1), (50, 1)]));

        // 在不存在的 key 处分离。
        let split_map_2 = deps.split_off(15);
        assert_eq!(
            deps.clone_dependencies_for_test(),
            BTreeMap::from([(10, 1)])
        );
        assert_eq!(split_map_2, BTreeMap::from([(20, 1)]));

        // 分离全部依赖。
        let split_map_3 = deps.split_off(0);
        assert!(deps.clone_dependencies_for_test().is_empty());
        assert_eq!(split_map_3, BTreeMap::from([(10, 1)]));
    }

    #[test]
    fn test_take_and_clone() {
        let initial_map = BTreeMap::from([(10, 1), (20, 2)]);
        let deps = RegisteredReadDependencies::from_dependencies(initial_map.clone());

        // 测试 clone。
        let cloned_deps = deps.clone_dependencies_for_test();
        assert_eq!(cloned_deps, initial_map);
        // 原依赖集合不应被 clone 修改。
        assert_eq!(deps.dependencies, initial_map);

        // 测试 take。
        let deps = Mutex::new(deps);
        let taken_deps = take_dependencies(&deps);
        assert_eq!(taken_deps, initial_map);
        // take 后原集合应为空。
        assert!(deps.lock().dependencies.is_empty());
    }
}
