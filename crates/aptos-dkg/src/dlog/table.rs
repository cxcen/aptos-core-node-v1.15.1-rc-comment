// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::arkworks::serialization::{ark_de, ark_se};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::Zero;
use ark_serialize::{CanonicalSerialize, SerializationError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// baby-step 表和预计算 giant-step 项。
/// 表中保存 `j*G`，`j in [0, m)`；同时保存 base point `G`、`table_size`
/// 和 giant-step 循环使用的 `-table_size*G`。点以 `CanonicalSerialize`
/// 压缩字节作为 key，调用方必须保证后续查找使用同一曲线、同一 base point 和同一序列化规则。
#[allow(non_snake_case)]
#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(bound(serialize = "", deserialize = ""))]
pub struct BabyStepTable<A: AffineRepr> {
    /// baby-step 使用的 base point，其中 point = `j*G`。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub G: A,
    /// baby steps: `compressed(point) -> exponent j`，其中 point 是 `j*G` 的 affine 表示。
    table: HashMap<Vec<u8>, u32>,
    /// baby-step 数量，也就是表长度。
    pub table_size: usize,
    /// giant-step 使用的预计算 `-table_size*G`。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub G_neg_table_size: A,
}

impl<A: AffineRepr> BabyStepTable<A> {
    /// 构造 baby-step 表，并预计算 `table_size` 与 `G_neg_table_size`。
    ///
    /// 先用 projective 表示计算所有点 `[0, G, 2*G, ...]`，再一次性 batch normalize，
    /// 最后用压缩序列化后的 affine point 插入表中。
    #[allow(non_snake_case)]
    pub fn new(G: A, table_size: usize) -> Self {
        assert!(table_size < 1 << 32);
        let mut points: Vec<A::Group> = Vec::with_capacity(table_size);
        let mut current = A::Group::zero();
        for _ in 0..table_size {
            points.push(current);
            current += G;
        }
        let normalized = A::Group::normalize_batch(&points);
        let mut table = HashMap::with_capacity(table_size);
        for (j, aff) in normalized.into_iter().enumerate() {
            let key = compressed_bytes(&aff).expect("baby-step table: serialization failed");
            table.insert(key, j as u32);
        }
        let G_neg_table_size = (G * -A::ScalarField::from(table_size as u64)).into_affine();
        Self {
            G,
            table,
            table_size,
            G_neg_table_size,
        }
    }

    /// 在表中查找 affine point；若存在 `point = j*G`，返回指数 `j`。
    pub fn get(&self, point: &A) -> Option<u32> {
        let key = compressed_bytes(point).ok()?;
        self.table.get(&key).copied()
    }

    /// 估算表的内存占用，单位为 GB。
    /// 只计入压缩 key 和 `u32` value 字节数，不包含 `HashMap` 自身开销。
    pub fn size_gb(&self) -> f64 {
        let key_size = self.G.compressed_size();
        let bytes_approx = self.table.len() * (key_size + std::mem::size_of::<u32>());
        bytes_approx as f64 / 1e9
    }
}

fn compressed_bytes<A: CanonicalSerialize>(value: &A) -> Result<Vec<u8>, SerializationError> {
    let mut bytes = Vec::with_capacity(value.compressed_size());
    value.serialize_compressed(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use super::*;
    use ark_bn254::{Fr, G1Affine};
    use ark_ec::{AffineRepr, CurveGroup};

    /// 表中必须正好有 `table_size` 项，且每个 `j in [0, table_size)` 都映射到 `j*G`。
    #[test]
    fn table_entries_correct() {
        let G = G1Affine::generator();
        let table_size = 32;
        let tbl = BabyStepTable::<G1Affine>::new(G, table_size);

        assert_eq!(tbl.table_size, table_size);

        for j in 0..table_size {
            let point = (G * Fr::from(j as u64)).into_affine();
            let stored = tbl.get(&point);
            assert_eq!(
                stored,
                Some(j as u32),
                "table should map j*G -> j for j = {}",
                j
            );
        }
    }
}
