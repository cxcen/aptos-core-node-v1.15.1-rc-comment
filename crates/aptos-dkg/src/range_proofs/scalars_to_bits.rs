// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! range proof prover 使用的 scalar-to-bit matrix 转换 helper。
//! 这里不验证输入是否真的小于 `2^number_of_bits`；range proof 协议会把这些 bit
//! 与 commitment 关系绑定起来，调用方仍需保证 `ell`、public parameters 和 transcript context 一致。

use ark_ff::PrimeField;

/// 转置 bit matrix：输入中 `bits[i]` 是第 `i` 行。
/// 返回矩阵的第 `j` 行是输入的第 `j` 列，即 `out[j][i] == bits[i][j]`。
/// 列数取自第一行；若输入为空则返回空矩阵。
pub fn transpose_bit_matrix(bit_matrix: &[Vec<bool>]) -> Vec<Vec<bool>> {
    let num_cols = match bit_matrix.first() {
        Some(row) => row.len(),
        None => return vec![],
    };
    (0..num_cols)
        .map(|j| bit_matrix.iter().map(|row| row[j]).collect())
        .collect()
}

/// 将每个 field scalar 转成 little-endian 顺序的前 `number_of_bits` 个 bit。
pub fn scalars_to_bits_le<F: PrimeField>(scalars: &[F], number_of_bits: usize) -> Vec<Vec<bool>> {
    scalars
        .iter()
        .map(|scalar| {
            scalar_to_bits_le(scalar)
                .into_iter()
                .take(number_of_bits)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn scalar_to_bits_le<F: PrimeField>(x: &F) -> Vec<bool> {
    let bigint: F::BigInt = x.into_bigint();
    ark_ff::BitIteratorLE::new(&bigint).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;

    #[test]
    fn test_matches_inline_computation() {
        let scalars: Vec<Fr> = vec![
            Fr::from(0u64),
            Fr::from(42u64),
            Fr::from(1u64),
            Fr::from(100u64),
        ];
        let number_of_bits = 8;

        let bits = scalars_to_bits_le::<Fr>(&scalars, number_of_bits);
        let transposed = transpose_bit_matrix(&bits);
        assert_eq!(transposed.len(), number_of_bits);
        assert_eq!(transposed[0].len(), scalars.len());
        // Roundtrip: transpose(transpose(bits)) should match bits
        let bits_rt = transpose_bit_matrix(&transposed);
        assert_eq!(bits, bits_rt);
    }
}
