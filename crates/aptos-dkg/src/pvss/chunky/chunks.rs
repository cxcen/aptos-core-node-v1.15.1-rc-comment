// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use ark_ff::{BigInteger, PrimeField};

/// 将 field element 转换为 little-endian chunks，每个 chunk 为 `num_bits` bit。
/// 支持 1 到 64 bit 的任意 chunk size，例如 43 或 52 bit；为了测试保持 `pub`。
pub fn scalar_to_le_chunks<F: PrimeField>(num_bits: usize, scalar: &F) -> Vec<F> {
    assert!(num_bits > 0 && num_bits <= 64, "Invalid chunk size");
    if num_bits.is_multiple_of(8) {
        return scalar_to_le_chunks_byte_aligned(num_bits, scalar);
    }

    let bytes = scalar.into_bigint().to_bytes_le();
    let total_bits = bytes.len() * 8;
    let num_chunks = total_bits.div_ceil(num_bits);

    let mut chunks = Vec::with_capacity(num_chunks);

    for chunk_idx in 0..num_chunks {
        let start = chunk_idx * num_bits;
        let mut value: u64 = 0;
        for i in 0..num_bits {
            let bit_idx = start + i;
            if bit_idx < total_bits {
                let byte_idx = bit_idx / 8;
                let bit_in_byte = bit_idx % 8;
                let bit = (bytes[byte_idx] >> bit_in_byte) & 1;
                value |= (bit as u64) << i;
            }
        }
        chunks.push(F::from(value));
    }

    chunks
}

/// byte-aligned chunking，与 `scalar_to_le_chunks` 语义相同，但要求 `num_bits` 是 8 的倍数。
/// 对 8、16、32、64 这类大小会更快，因为它按整字节处理；为了测试和 benchmark 保持 `pub`。
///
/// benchmark 显示 32 bit 时大约比 `scalar_to_le_chunks` 快 1.5x，64 bit 时约快 2x。
pub fn scalar_to_le_chunks_byte_aligned<F: PrimeField>(num_bits: usize, scalar: &F) -> Vec<F> {
    assert!(
        num_bits.is_multiple_of(8) && num_bits > 0 && num_bits <= 64,
        "Invalid chunk size (must be multiple of 8)"
    );

    let bytes = scalar.into_bigint().to_bytes_le();
    let num_bytes = num_bits / 8;
    let num_chunks = bytes.len().div_ceil(num_bytes);

    let mut chunks = Vec::with_capacity(num_chunks);

    for bytes_chunk in bytes.chunks(num_bytes) {
        let mut padded = [0u8; 8]; // 最后一个 chunk 可能更短，这里补成固定 8-byte buffer。
        padded[..bytes_chunk.len()].copy_from_slice(bytes_chunk);

        let chunk_val = u64::from_le_bytes(padded);
        let chunk = F::from(chunk_val);
        chunks.push(chunk);
    }

    chunks
}

/// 从 `num_bits` bit 的 little-endian chunks 重构 field element。
/// 这是 `scalar_to_le_chunks` 的逆操作，为了测试保持 `pub`。
/// 每个 chunk 必须位于 `[0, 2^num_bits)` 范围内；range proof 负责在协议中约束该条件。
pub fn le_chunks_to_scalar<F: PrimeField>(num_bits: usize, chunks: &[F]) -> F {
    assert!(num_bits > 0 && num_bits <= 64, "Invalid chunk size");

    let base = F::from(1u128 << num_bits); // `num_bits = 64` 时需要 u128，避免 `chunk * multiplier` 前溢出。
    let mut acc = F::zero();
    let mut multiplier = F::one(); // TODO: 若能带来性能收益，可预计算这些 powers。

    for &chunk in chunks {
        acc += chunk * multiplier;
        multiplier *= base;
    }

    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Fr;
    use ark_ff::{UniformRand, Zero};
    use ark_std::test_rng;

    #[test]
    fn test_chunk_unchunk_roundtrip() {
        let mut rng = test_rng();
        let num_bits_list = [1, 7, 8, 16, 32, 43, 52, 64];

        for &num_bits in &num_bits_list {
            for _ in 0..100 {
                let original: Fr = Fr::rand(&mut rng);
                let chunks = scalar_to_le_chunks(num_bits, &original);
                let reconstructed = le_chunks_to_scalar(num_bits, &chunks);

                assert_eq!(
                    original, reconstructed,
                    "Roundtrip failed for num_bits={}",
                    num_bits
                );
            }
        }
    }

    /// zero roundtrip：先 chunk 再 reconstruct 应得到 zero。zero 表示为单 chunk `[0]`，不是空向量。
    #[test]
    fn test_zero_roundtrips() {
        let zero = Fr::zero();
        for &num_bits in &[1, 7, 8, 16, 32, 52, 64] {
            let chunks = scalar_to_le_chunks(num_bits, &zero);
            let reconstructed = le_chunks_to_scalar(num_bits, &chunks);
            assert_eq!(
                reconstructed, zero,
                "zero must roundtrip for num_bits={}",
                num_bits
            );
        }
    }

    /// byte-aligned 与 arbitrary-bit chunking 在 8、16、32、64 bit 下应一致。
    #[test]
    fn test_byte_aligned_matches_arbitrary() {
        let mut rng = test_rng();
        for &num_bits in &[8, 16, 32, 64] {
            for _ in 0..50 {
                let scalar: Fr = Fr::rand(&mut rng);
                let chunks_arb = scalar_to_le_chunks(num_bits, &scalar);
                let chunks_byte = scalar_to_le_chunks_byte_aligned(num_bits, &scalar);
                assert_eq!(
                    chunks_arb, chunks_byte,
                    "byte_aligned and arbitrary must match for num_bits={}",
                    num_bits
                );
            }
        }
    }
}
