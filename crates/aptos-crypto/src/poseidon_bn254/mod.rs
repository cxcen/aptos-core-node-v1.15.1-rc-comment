// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 实现 BN-254 上的 Poseidon hash function：输入 $\le$ 16 个 field elements，
//! 输出单个 field element。
mod alt_fr;
mod constants;
pub mod keyless;

use crate::poseidon_bn254::constants::*;
use anyhow::bail;
use keyless::{
    pack_bytes_to_scalars, pad_and_pack_bytes_to_scalars_no_len,
    pad_and_pack_bytes_to_scalars_with_len,
};
use neptune::poseidon::{HashMode::OptimizedStatic, Poseidon};

/// `hash_scalars` 暴露的 Poseidon-BN254 hash function 最多可接收的 input scalars 数。
/// 该上限与预生成 Poseidon 参数/电路约束绑定，不是运行时可随意调节的配置。
pub const MAX_NUM_INPUT_SCALARS: usize = 16;

/// 对 scalar 向量执行 Poseidon-BN254 hashing 的 macro。
macro_rules! neptune_hash {
    ($elems:expr, $constants:expr) => {{
        let mut hasher = Poseidon::new(&$constants);
        hasher.reset();
        for elem in $elems.into_iter() {
            hasher.input(elem.into()).expect("Too many inputs");
        }
        hasher.hash_in_mode(OptimizedStatic);
        hasher.elements[0]
    }};
}

/// 给定最多 `MAX_NUM_INPUT_SCALARS` 个 BN254 scalar field elements，
/// 使用 Poseidon-BN254 将其 hash 为单个 field element。
pub fn hash_scalars(inputs: Vec<ark_bn254::Fr>) -> anyhow::Result<ark_bn254::Fr> {
    if inputs.is_empty() || inputs.len() > MAX_NUM_INPUT_SCALARS {
        bail!(
            "Poseidon-BN254 needs > 0 and <= {} inputs, but was called with {} inputs",
            MAX_NUM_INPUT_SCALARS,
            inputs.len()
        );
    }

    let result = match inputs.len() {
        1 => neptune_hash!(inputs, POSEIDON_1),
        2 => neptune_hash!(inputs, POSEIDON_2),
        3 => neptune_hash!(inputs, POSEIDON_3),
        4 => neptune_hash!(inputs, POSEIDON_4),
        5 => neptune_hash!(inputs, POSEIDON_5),
        6 => neptune_hash!(inputs, POSEIDON_6),
        7 => neptune_hash!(inputs, POSEIDON_7),
        8 => neptune_hash!(inputs, POSEIDON_8),
        9 => neptune_hash!(inputs, POSEIDON_9),
        10 => neptune_hash!(inputs, POSEIDON_10),
        11 => neptune_hash!(inputs, POSEIDON_11),
        12 => neptune_hash!(inputs, POSEIDON_12),
        13 => neptune_hash!(inputs, POSEIDON_13),
        14 => neptune_hash!(inputs, POSEIDON_14),
        15 => neptune_hash!(inputs, POSEIDON_15),
        16 => neptune_hash!(inputs, POSEIDON_16),
        _ => bail!(
            "Poseidon-BN254 was called with {} inputs, more than the maximum 16 allowed inputs.",
            inputs.len()
        ),
    };

    Ok(result.into())
}

/// 给定字符串和 `max_bytes`，将该字符串的字节数组用零填充到 `max_bytes`，
/// 再打包为 scalars，并返回这些 scalars 的 hash。
pub fn pad_and_hash_string(str: &str, max_bytes: usize) -> anyhow::Result<ark_bn254::Fr> {
    pad_and_hash_bytes_with_len(str.as_bytes(), max_bytes)
}

/// 将 bytes 打包为 scalar 向量（见 `pack_bytes_to_scalars`），再通过 `hash_scalars` hash。
///
/// 注意：byte packing 会正确编码 bytes 长度，以避免例如 0x00 与 0x0000 在 hashing
/// 时发生碰撞。
///
/// 注意：该函数不对输入语义做密码学验证，只是编码后 hash。为避免不必要 bug，尤其是
/// SNARK circuits 总是需要 hash padded byte arrays，因此不暴露该函数。必要时，熟悉
/// 约束的开发者可以通过 `pad_and_hash_bytes(bytes, bytes.len())` 间接调用。
#[allow(unused)]
fn hash_bytes(bytes: &[u8]) -> anyhow::Result<ark_bn254::Fr> {
    let scalars = pack_bytes_to_scalars(bytes)?;
    hash_scalars(scalars)
}

/// 给定 `bytes`，如果 `bytes` 长度小于 `max_bytes`，则用零填充到 `max_bytes`。
/// 随后打包 padded `bytes`，并通过 `hash_scalars` 返回 scalars 的 hash。
///
/// 仅当调用方知道 `bytes` 不会以 0 结尾并且可以跳过长度编码时使用，例如 ASCII strings。
/// 否则可能发生非预期碰撞。
///
/// 为降低调用方误用导致碰撞的风险，不暴露该函数。
pub fn pad_and_hash_bytes_no_len(bytes: &[u8], max_bytes: usize) -> anyhow::Result<ark_bn254::Fr> {
    let scalars = pad_and_pack_bytes_to_scalars_no_len(bytes, max_bytes)?;
    hash_scalars(scalars)
}

/// 给定 `bytes`，如果 `bytes` 长度小于 `max_bytes`，则用零填充到 `max_bytes`。
/// 随后打包这些 padded `bytes`，并把原始长度作为额外 scalar 保留，再通过
/// `hash_scalars` 返回 scalars 的 hash。
///
/// 当需要保留 `bytes` 长度以防止以 0 结尾造成碰撞时使用。
pub fn pad_and_hash_bytes_with_len(
    bytes: &[u8],
    max_bytes: usize,
) -> anyhow::Result<ark_bn254::Fr> {
    let scalars = pad_and_pack_bytes_to_scalars_with_len(bytes, max_bytes)?;
    hash_scalars(scalars)
}

#[cfg(test)]
mod test {
    use crate::poseidon_bn254::hash_scalars;
    use std::str::FromStr;

    #[test]
    fn test_poseidon_bn254_poseidon_ark_vectors() {
        let mut inputs = vec!["1", "2"]
            .into_iter()
            .map(|hex| ark_bn254::Fr::from_str(hex).unwrap())
            .collect::<Vec<ark_bn254::Fr>>();

        // 来源：https://github.com/arnaucube/poseidon-ark/blob/6d2487aa1308d9d3860a2b724c485d73095c1c68/src/lib.rs#L170
        let h = hash_scalars(inputs.clone()).unwrap();
        assert_eq!(
            h.to_string(),
            "7853200120776062878684798364095072458815029376092732009249414926327459813530"
        );

        // 来源同上。
        inputs.pop();
        let h = hash_scalars(inputs).unwrap();
        assert_eq!(
            h.to_string(),
            "18586133768512220936620570745912940619677854269274689475585506675881198879027"
        );
    }
}
