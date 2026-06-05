// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    erased::Node,
    log::{ExecutionAndIOCosts, ExecutionGasEvent},
    render::{Render, TableKey},
};
use aptos_gas_algebra::{GasQuantity, InternalGas, InternalGasUnit};
use std::collections::{btree_map, BTreeMap};

/// 表示对 execution gas 事件日志的聚合结果，包含每类事件的命中次数和累计 gas。
///
/// 这里聚合的是 profiler 已记录的观测事件，不会重新扣费或重新计算 storage fee。
/// 各列表按累计 gas 从高到低排序。
#[derive(Debug)]
pub struct AggregatedExecutionGasEvents {
    // TODO: 这里可以改成更强类型的表示。
    pub ops: Vec<(String, usize, InternalGas)>,
    pub methods: Vec<(String, usize, InternalGas)>,
    pub methods_self: Vec<(String, usize, InternalGas)>,
    pub transaction_write: InternalGas,
    pub event_writes: Vec<(String, usize, InternalGas)>,
    pub storage_reads: Vec<(String, usize, InternalGas)>,
    pub storage_writes: Vec<(String, usize, InternalGas)>,
}

fn insert_or_add<K, U>(
    map: &mut BTreeMap<K, (usize, GasQuantity<U>)>,
    key: K,
    amount: GasQuantity<U>,
) where
    K: Ord,
{
    if amount.is_zero() {
        return;
    }
    match map.entry(key) {
        btree_map::Entry::Occupied(entry) => {
            let r = entry.into_mut();
            r.0 += 1;
            r.1 += amount;
        },
        btree_map::Entry::Vacant(entry) => {
            entry.insert((1, amount));
        },
    }
}

fn into_sorted_vec<I, K, N>(collection: I) -> Vec<(K, usize, N)>
where
    N: Ord,
    I: IntoIterator<Item = (K, (usize, N))>,
{
    let mut v = collection
        .into_iter()
        .map(|(key, (count, amount))| (key, count, amount))
        .collect::<Vec<_>>();
    // 按累计值降序排列，让最高成本项排在前面。
    v.sort_by(|(_key1, _count1, amount1), (_key2, _count2, amount2)| amount2.cmp(amount1));
    v
}

impl ExecutionAndIOCosts {
    /// 统计每类观测事件的命中次数，并聚合这些事件对应的 gas 成本。
    ///
    /// bytecode/native/load resource 来自执行事件流；event/write set 是 IO transient 成本；
    /// storage fee 的 Octa 维度不在这里聚合。
    pub fn aggregate_gas_events(&self) -> AggregatedExecutionGasEvents {
        use ExecutionGasEvent::*;

        let mut ops = BTreeMap::new();
        let mut storage_reads = BTreeMap::new();
        let mut storage_writes = BTreeMap::new();
        let mut event_writes = BTreeMap::new();

        for event in self.gas_events() {
            match event {
                Loc(..) | Call(..) => (),
                Bytecode { op, cost } => insert_or_add(
                    &mut ops,
                    format!("{:?}", op).to_ascii_lowercase().to_string(),
                    *cost,
                ),
                CallNative {
                    module_id,
                    fn_name,
                    ty_args,
                    cost,
                } => insert_or_add(
                    &mut ops,
                    format!(
                        "{}",
                        Render(&(module_id, fn_name.as_ident_str(), ty_args.as_slice())),
                    ),
                    *cost,
                ),
                LoadResource {
                    addr: _addr,
                    ty,
                    cost,
                } => insert_or_add(&mut storage_reads, ty.to_canonical_string(), *cost),
                CreateTy { cost } => insert_or_add(&mut ops, "create_ty".to_string(), *cost),
            }
        }

        for event in &self.events_transient {
            insert_or_add(
                &mut event_writes,
                format!("{}", Render(&event.ty)),
                event.cost,
            );
        }

        for write in &self.write_set_transient {
            use aptos_types::state_store::state_key::inner::StateKeyInner::*;

            let key = match write.key.inner() {
                AccessPath(ap) => format!("{}", Render(&ap.get_path())),
                TableItem { handle, key } => {
                    format!("table_item<{},{}>", Render(handle), TableKey { bytes: key },)
                },
                Raw(..) => panic!("not supported"),
            };

            insert_or_add(&mut storage_writes, key, write.cost);
        }

        let tree = self.to_erased(false).tree;
        let mut methods = BTreeMap::new();
        compute_method_recursive_cost(&tree, &mut methods);
        let mut methods_self = BTreeMap::new();
        compute_method_self_cost(&tree, &mut methods_self);

        AggregatedExecutionGasEvents {
            ops: into_sorted_vec(ops),
            methods: into_sorted_vec(methods),
            methods_self: into_sorted_vec(methods_self),
            transaction_write: self.transaction_transient.unwrap_or_else(InternalGas::zero),
            event_writes: into_sorted_vec(event_writes),
            storage_reads: into_sorted_vec(storage_reads),
            storage_writes: into_sorted_vec(storage_writes),
        }
    }
}

/// 判断名称是否看起来像函数调用，例如 "0xcafe::module::function"。
fn is_function_name(name: &str) -> bool {
    name.contains("::")
}

fn compute_method_recursive_cost(
    node: &Node<GasQuantity<InternalGasUnit>>,
    methods: &mut BTreeMap<String, (usize, GasQuantity<InternalGasUnit>)>,
) -> GasQuantity<InternalGasUnit> {
    let mut sum = node.val;
    for child in &node.children {
        sum += compute_method_recursive_cost(child, methods);
    }

    // 只纳入看起来像函数名的条目，即包含 "::" 的节点。
    if !node.children.is_empty() && is_function_name(&node.text) {
        insert_or_add(methods, node.text.clone(), sum);
    }
    sum
}

fn compute_method_self_cost(
    node: &Node<GasQuantity<InternalGasUnit>>,
    methods: &mut BTreeMap<String, (usize, GasQuantity<InternalGasUnit>)>,
) {
    let mut sum = node.val;
    for child in &node.children {
        compute_method_self_cost(child, methods);

        // 方法调用自身的成本会同时计入父节点和子节点。
        sum += child.val;
    }

    // 只纳入看起来像函数名的条目，即包含 "::" 的节点。
    if !node.children.is_empty() && is_function_name(&node.text) {
        insert_or_add(methods, node.text.clone(), sum);
    }
}
