// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 基于 Poseidon scalar hashing 实现 keyless 专用的 domain-separated hash functions。
use crate::{
    poseidon_bn254,
    poseidon_bn254::{hash_scalars, MAX_NUM_INPUT_SCALARS},
};
use anyhow::bail;
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};

/// BN254 scalar 为 254 bits，因此最多只能存储 31 bytes 数据。理论上可以使用更复杂的
/// packing 利用未使用的 6 bits，但这里不这样做，因为当前布局能保持 SNARK circuits 更简单。
pub const BYTES_PACKED_PER_SCALAR: usize = 31;

/// `BYTES_PACKED_PER_SCALAR` 的 u64 limbs 版本。
pub const LIMBS_PACKED_PER_SCALAR: usize = 3;

/// byte-oriented Poseidon-BN254 hash function 可接收的最大输入字节数，
/// 对外由 `pad_and_hash_bytes` 类 helper 暴露。
///
/// 注意：一个额外 scalar 用于编码 byte array 长度。16 个 scalars 最多能存储
/// 16 * 31 = 496 bytes，因此长度可编码在 scalar 的 `ceil(log_2(496)) = 9` bits 中。
/// 这会剩下 254 - 9 = 245 bits > 30 bytes 可在该 scalar 中存数据。当前不计划利用这部分
/// 额外空间，因为 SNARK circuits 需要实现更复杂的 packing。
pub const MAX_NUM_INPUT_BYTES: usize = MAX_NUM_INPUT_SCALARS * BYTES_PACKED_PER_SCALAR;

/// `MAX_NUM_INPUT_BYTES` 的 u64 limbs 版本。
pub const MAX_NUM_INPUT_LIMBS: usize = MAX_NUM_INPUT_SCALARS * LIMBS_PACKED_PER_SCALAR;

/// 给定字符串和 `max_bytes`，将字符串的字节数组用零填充到 `max_bytes`，
/// 再打包为 scalars，并返回这些 scalars 的 hash。
///
/// 字符串 helper 使用带长度编码的路径，以避免尾部零字节相关碰撞；它只是编码/hash helper，
/// 不验证字符串是否满足更高层 keyless 语义。
pub fn pad_and_hash_string(str: &str, max_bytes: usize) -> anyhow::Result<Fr> {
    pad_and_hash_bytes_with_len(str.as_bytes(), max_bytes)
}

/// 给定 $n$ bytes，本函数返回 $k$ 个 field elements，尽可能紧凑地打包这些 bytes。
/// 该函数不会存储长度 $n$。
///
/// 假设使用 little-endian (LE) encoding，将第 $i$ 个 31-byte chunk 打包进 $e_(i-1)$。
///
/// 如果最后一个 chunk 小于 31 bytes，则由于 LE encoding，对应 field element 中剩余字节会补零。
pub(crate) fn pack_bytes_to_scalars(bytes: &[u8]) -> anyhow::Result<Vec<ark_bn254::Fr>> {
    if bytes.len() > MAX_NUM_INPUT_BYTES {
        bail!(
            "Cannot hash more than {} bytes. Was given {} bytes.",
            MAX_NUM_INPUT_BYTES,
            bytes.len()
        );
    }

    let scalars = bytes
        .chunks(BYTES_PACKED_PER_SCALAR)
        .map(|chunk| pack_bytes_to_one_scalar(chunk).expect("chunk converts to scalar"))
        .collect::<Vec<ark_bn254::Fr>>();

    Ok(scalars)
}

fn pack_limbs_to_scalars(limbs: &[u64]) -> anyhow::Result<Vec<Fr>> {
    if limbs.len() > MAX_NUM_INPUT_LIMBS {
        bail!(
            "Cannot hash more than {} limbs. Was given {} limbs.",
            MAX_NUM_INPUT_LIMBS,
            limbs.len()
        );
    }

    let scalars = limbs
        .chunks(LIMBS_PACKED_PER_SCALAR)
        .map(|chunk| pack_limbs_to_one_scalar(chunk).expect("chunk converts to scalar"))
        .collect::<Vec<Fr>>();

    Ok(scalars)
}

/// 给定 $n$ bytes，本函数用 `max_bytes - n` 个零字节填充 bytes，并返回 $k+1$ 个
/// 尽可能紧凑打包这些 bytes 的 field elements，其中最后一个额外 element 编码 $n$，
/// $k$ 为 `max_bytes` / `BYTES_PACKED_PER_SCALAR` 的上取整。
pub fn pad_and_pack_bytes_to_scalars_with_len(
    bytes: &[u8],
    max_bytes: usize,
) -> anyhow::Result<Vec<ark_bn254::Fr>> {
    let len = bytes.len();
    if max_bytes > MAX_NUM_INPUT_BYTES {
        bail!(
            "Cannot hash more than {} bytes. Was given {} bytes.",
            MAX_NUM_INPUT_BYTES,
            len
        );
    }
    if len > max_bytes {
        bail!(
            "Byte array length of {} is NOT <= max length of {} bytes.",
            bytes.len(),
            max_bytes
        );
    }

    let len_scalar = pack_bytes_to_one_scalar(&len.to_le_bytes())?;
    let scalars = pad_and_pack_bytes_to_scalars_no_len(bytes, max_bytes)?
        .into_iter()
        .chain([len_scalar])
        .collect::<Vec<ark_bn254::Fr>>();
    Ok(scalars)
}

/// `pad_and_pack_bytes_to_scalars_with_len` 的 u64 limbs 版本。
pub fn pad_and_pack_limbs_to_scalars_with_len(
    limbs: &[u64],
    max_limbs: usize,
) -> anyhow::Result<Vec<Fr>> {
    let len = limbs.len();
    if max_limbs > MAX_NUM_INPUT_LIMBS {
        bail!(
            "Cannot hash more than {} limbs. Was given {} limbs.",
            MAX_NUM_INPUT_LIMBS,
            len
        );
    }
    if len > max_limbs {
        bail!(
            "Limb array length of {} is NOT <= max length of {} limbs.",
            limbs.len(),
            max_limbs
        );
    }

    let len_scalar = From::from(len as u64);
    let scalars = pad_and_pack_limbs_to_scalars_no_len(limbs, max_limbs)?
        .into_iter()
        .chain([len_scalar])
        .collect::<Vec<Fr>>();
    Ok(scalars)
}

/// 给定 $n$ bytes，本函数用 `max_bytes - n` 个零字节填充 bytes，并返回 $k$ 个
/// 尽可能紧凑打包这些 bytes 的 field elements，其中 $k$ 为
/// `max_bytes` / `BYTES_PACKED_PER_SCALAR` 的上取整。
pub(crate) fn pad_and_pack_bytes_to_scalars_no_len(
    bytes: &[u8],
    max_bytes: usize,
) -> anyhow::Result<Vec<ark_bn254::Fr>> {
    let len = bytes.len();
    if max_bytes > MAX_NUM_INPUT_BYTES {
        bail!(
            "Cannot hash more than {} bytes. Was given {} bytes.",
            MAX_NUM_INPUT_BYTES,
            len
        );
    }
    if bytes.len() > max_bytes {
        bail!(
            "Byte array length of {} is NOT <= max length of {} bytes.",
            bytes.len(),
            max_bytes
        );
    }

    let padded = zero_pad_bytes(bytes, max_bytes)?;
    let scalars = pack_bytes_to_scalars(padded.as_slice())?;
    Ok(scalars)
}

fn pad_and_pack_limbs_to_scalars_no_len(
    limbs: &[u64],
    max_limbs: usize,
) -> anyhow::Result<Vec<ark_bn254::Fr>> {
    let len = limbs.len();
    if max_limbs > MAX_NUM_INPUT_LIMBS {
        bail!(
            "Cannot hash more than {} limbs. Was given {} limbs.",
            MAX_NUM_INPUT_LIMBS,
            len
        );
    }
    if limbs.len() > max_limbs {
        bail!(
            "Limb array length of {} is NOT <= max length of {} limbs.",
            limbs.len(),
            max_limbs
        );
    }

    let padded = zero_pad_limbs(limbs, max_limbs)?;
    let scalars = pack_limbs_to_scalars(padded.as_slice())?;
    Ok(scalars)
}

/// 将 bytes 打包为 scalar 向量（见 `pack_bytes_to_scalars`），再通过 `hash_scalars` hash。
///
/// 注意：byte packing 会正确编码 bytes 长度，以避免例如 0x00 与 0x0000 在 hashing
/// 时发生碰撞。
///
/// WARNING: 该函数不对输入语义做密码学验证，只是编码后 hash。为避免不必要 bug，尤其是
/// SNARK circuits 总是需要 hash padded byte arrays，因此不暴露该函数。必要时，熟悉
/// 约束的开发者可以通过 `pad_and_hash_bytes(bytes, bytes.len())` 间接调用。
#[allow(unused)]
fn hash_bytes(bytes: &[u8]) -> anyhow::Result<ark_bn254::Fr> {
    let scalars = pack_bytes_to_scalars(bytes)?;
    poseidon_bn254::hash_scalars(scalars)
}

/// 给定 `bytes`，如果 `bytes` 长度小于 `max_bytes`，则用零填充到 `max_bytes`。
/// 随后打包 padded `bytes`，并通过 `hash_scalars` 返回 scalars 的 hash。
///
/// 仅当调用方知道 `bytes` 不会以 0 结尾并且可以跳过长度编码时使用，例如 ASCII strings。
/// 否则可能发生非预期碰撞。
///
/// 由于调用方误用可能导致碰撞风险，因此不暴露该函数。
pub fn pad_and_hash_bytes_no_len(bytes: &[u8], max_bytes: usize) -> anyhow::Result<ark_bn254::Fr> {
    let scalars = pad_and_pack_bytes_to_scalars_no_len(bytes, max_bytes)?;
    hash_scalars(scalars)
}

/// 给定 `bytes`，如果 `bytes` 长度小于 `max_bytes`，则用零填充到 `max_bytes`。
/// 随后打包这些 padded `bytes`，并把原始长度作为额外 scalar 保留，再通过
/// `hash_scalars` 返回 scalars 的 hash。
///
/// 当需要保留 `bytes` 长度以防止以 0 结尾造成碰撞时使用。
pub fn pad_and_hash_bytes_with_len(bytes: &[u8], max_bytes: usize) -> anyhow::Result<Fr> {
    let scalars = pad_and_pack_bytes_to_scalars_with_len(bytes, max_bytes)?;
    hash_scalars(scalars)
}

/// `pad_and_hash_bytes_with_len` 的 u64 limbs 版本。
pub fn pad_and_hash_limbs_with_len(limbs: &[u64], max_limbs: usize) -> anyhow::Result<Fr> {
    let scalars = pad_and_pack_limbs_to_scalars_with_len(limbs, max_limbs)?;
    hash_scalars(scalars)
}

/// 经常需要将 byte arrays 用 0 填充到某个最大长度。
/// 给定 `bytes` 中的字节数组，如果其长度小于 `size`，则追加零字节直到长度等于 `size`。
fn zero_pad_bytes(bytes: &[u8], size: usize) -> anyhow::Result<Vec<u8>> {
    if size > MAX_NUM_INPUT_BYTES {
        bail!(
            "Cannot pad to more than {} bytes. Requested size is {}.",
            MAX_NUM_INPUT_BYTES,
            size
        );
    }

    if bytes.len() > size {
        bail!("Cannot pad {} byte(s) to size {}", bytes.len(), size);
    }

    let mut padded = bytes.to_vec();
    padded.resize(size, 0x00);
    Ok(padded)
}

fn zero_pad_limbs(limbs: &[u64], size: usize) -> anyhow::Result<Vec<u64>> {
    if size > MAX_NUM_INPUT_LIMBS {
        bail!(
            "Cannot pad to more than {} limbs. Requested size is {}.",
            MAX_NUM_INPUT_LIMBS,
            size
        );
    }

    if limbs.len() > size {
        bail!("Cannot pad {} limb(s) to size {}", limbs.len(), size);
    }

    let mut padded = limbs.to_vec();
    padded.resize(size, 0);
    Ok(padded)
}

/// 将 bytes chunk 转换为 scalar，前提是其大小不超过 `BYTES_PACKED_PER_SCALAR`。
pub fn pack_bytes_to_one_scalar(chunk: &[u8]) -> anyhow::Result<ark_bn254::Fr> {
    if chunk.len() > BYTES_PACKED_PER_SCALAR {
        bail!(
            "Cannot convert chunk to scalar. Max chunk size is {} bytes. Was given {} bytes.",
            BYTES_PACKED_PER_SCALAR,
            chunk.len(),
        );
    }
    let fr = ark_bn254::Fr::from_le_bytes_mod_order(chunk);
    Ok(fr)
}

/// `pack_bytes_to_one_scalar` 的 u64 limbs 版本。
pub fn pack_limbs_to_one_scalar(chunk: &[u64]) -> anyhow::Result<Fr> {
    if chunk.len() > LIMBS_PACKED_PER_SCALAR {
        bail!(
            "Cannot convert chunk to scalar. Max chunk size is {} limbs. Was given {} limbs.",
            LIMBS_PACKED_PER_SCALAR,
            chunk.len(),
        );
    }
    let bytes_chunk: Vec<u8> = chunk
        .iter()
        .flat_map(|&limb| limb.to_le_bytes().into_iter())
        .collect();
    let fr = ark_bn254::Fr::from_le_bytes_mod_order(bytes_chunk.as_slice());
    Ok(fr)
}

/// 将 Fr 转换为 32-byte slice 的辅助方法。
pub fn fr_to_bytes_le(fr: &ark_bn254::Fr) -> [u8; 32] {
    fr.into_bigint()
        .to_bytes_le()
        .try_into()
        .expect("expected 32-byte public inputs hash")
}

#[cfg(test)]
mod test {
    use crate::poseidon_bn254::{
        keyless,
        keyless::{pack_bytes_to_scalars, BYTES_PACKED_PER_SCALAR, MAX_NUM_INPUT_BYTES},
        MAX_NUM_INPUT_SCALARS,
    };
    use ark_ff::{BigInteger, One, PrimeField, Zero};
    use num_bigint::BigUint;

    #[test]
    fn test_poseidon_bn254_pad_and_hash_bytes() {
        let aud = "google";
        const LEN: usize = 248;
        let aud_val_hash = keyless::pad_and_hash_string(aud, LEN).unwrap();
        assert_eq!(
            aud_val_hash.to_string(),
            "4022319167392179362271493931675371567039199401695470709241660273812313544045"
        );
    }

    #[test]
    fn test_poseidon_bn254_pad_and_hash_bytes_no_collision() {
        let s1: [u8; 3] = [0, 0, 1];
        let s2: [u8; 4] = [0, 0, 1, 0];
        const MAX_BYTES: usize = 248;
        let h1 = keyless::pad_and_hash_bytes_with_len(&s1, MAX_BYTES).unwrap();
        let h2 = keyless::pad_and_hash_bytes_with_len(&s2, MAX_BYTES).unwrap();

        assert_ne!(h1, h2);
    }

    #[test]
    fn test_poseidon_bn254_pack_bytes() {
        // b"" -> vec![Fr(0)]
        let scalars = pack_bytes_to_scalars(b"").unwrap();
        assert_eq!(scalars.len(), 0);

        // 0x01 -> vec![Fr(0)]
        let scalars = pack_bytes_to_scalars(vec![0x01].as_slice()).unwrap();
        assert_eq!(scalars.len(), 1);
        assert_eq!(scalars[0], ark_bn254::Fr::one());

        // (2^247).to_le_bytes() -> vec![Fr(31), Fr(2^247)]
        let pow_2_to_247 = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80";
        let scalars = pack_bytes_to_scalars(pow_2_to_247.as_slice()).unwrap();
        assert_eq!(scalars.len(), 1);
        let pow_2_to_247_le_bytes = BigUint::from(2u8).pow(247).to_bytes_le();
        assert_eq!(
            scalars[0],
            ark_bn254::Fr::from_le_bytes_mod_order(pow_2_to_247_le_bytes.as_slice())
        );

        // (2^248).to_le_bytes() -> vec![Fr(32), Fr(2^248)]
        let pow_2_to_248 = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
        let scalars = pack_bytes_to_scalars(pow_2_to_248.as_slice()).unwrap();
        assert_eq!(scalars.len(), 2);
        assert_eq!(scalars[0], ark_bn254::Fr::zero());
        assert_eq!(scalars[1], ark_bn254::Fr::one());

        // 尝试打包最大允许字节数不应失败。
        let full_bytes = (0..MAX_NUM_INPUT_BYTES).map(|_| 0xFF).collect::<Vec<u8>>();
        let scalars = pack_bytes_to_scalars(full_bytes.as_slice()).unwrap();
        assert_eq!(scalars.len(), MAX_NUM_INPUT_SCALARS);

        let mut expected_bytes = (0..BYTES_PACKED_PER_SCALAR)
            .map(|_| 0xFF)
            .collect::<Vec<u8>>();
        expected_bytes.push(0x00); // last 32nd byte is zero
        for scalar in scalars.iter().take(MAX_NUM_INPUT_SCALARS).skip(1) {
            assert_eq!(scalar.into_bigint().to_bytes_le(), expected_bytes)
        }

        // 尝试打包超过限制 1 个字节应失败。
        let too_many_bytes = (0..MAX_NUM_INPUT_BYTES + 1)
            .map(|_| 0xFF)
            .collect::<Vec<u8>>();
        let result = pack_bytes_to_scalars(too_many_bytes.as_slice());
        assert!(result.is_err())
    }
}
