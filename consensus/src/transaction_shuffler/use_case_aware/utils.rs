// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
};

// use-case-aware shuffler 的严格 map 辅助接口。
//
// 这些方法把“必须存在/必须不存在”的状态机不变量写成断言，适合 shuffler 内部
// 维护 sender、use case 和延迟队列索引。断言失败代表内部索引被破坏，不应被
// 当作外部输入错误吞掉。

pub(crate) trait StrictMap<K, V> {
    /// 插入一个此前不存在的键。
    fn strict_insert(&mut self, key: K, value: V);

    /// 删除一个此前必须存在的键。
    fn strict_remove(&mut self, key: &K);

    /// 返回一个此前必须存在的可变值引用。
    fn expect_mut(&mut self, key: &K) -> &mut V;
}

impl<K: Eq + Hash, V> StrictMap<K, V> for HashMap<K, V> {
    fn strict_insert(&mut self, key: K, value: V) {
        assert!(self.insert(key, value).is_none())
    }

    fn strict_remove(&mut self, key: &K) {
        assert!(self.remove(key).is_some())
    }

    fn expect_mut(&mut self, key: &K) -> &mut V {
        self.get_mut(key).expect("Known to exist.")
    }
}

impl<K: Ord, V> StrictMap<K, V> for BTreeMap<K, V> {
    fn strict_insert(&mut self, key: K, value: V) {
        assert!(self.insert(key, value).is_none())
    }

    fn strict_remove(&mut self, key: &K) {
        assert!(self.remove(key).is_some())
    }

    fn expect_mut(&mut self, key: &K) -> &mut V {
        self.get_mut(key).expect("Known to exist.")
    }
}
