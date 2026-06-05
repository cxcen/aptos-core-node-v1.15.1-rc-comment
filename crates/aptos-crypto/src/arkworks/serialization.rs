// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 改编自 https://github.com/arkworks-rs/algebra/issues/178#issuecomment-1413219278

use ark_ec::pairing::Pairing;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Validate, Write,
};
use bytes::{Buf, Bytes};

/// 使用 [`ark_serialize`](https://docs.rs/ark-serialize) 格式，将实现
/// `CanonicalSerialize` 的类型压缩序列化为字节，并写入 Serde serializer。
///
/// 这用于把 Arkworks 类型（例如椭圆曲线元素、域元素）接入 JSON、CBOR 或 MessagePack
/// 等 Serde-compatible 格式。这里只做编码转换，不额外证明输入属于某个协议实例。
pub fn ark_se<S, A: CanonicalSerialize>(a: &A, s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut bytes = vec![];
    a.serialize_with_mode(&mut bytes, Compress::Yes)
        .map_err(serde::ser::Error::custom)?;
    s.serialize_bytes(&bytes)
}

/// 从 [`ark_se`] 生成的字节中反序列化实现 `CanonicalDeserialize` 的类型。
///
/// 该函数允许从 Serde-compatible 数据源反序列化 Arkworks 类型。
/// 它假设数据使用压缩格式序列化；当前以 `Validate::No` 调用 arkworks，因此只依赖
/// 反序列化器的格式解析，不执行完整曲线/子群有效性校验。
pub fn ark_de<'de, D, A: CanonicalDeserialize>(data: D) -> Result<A, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    let s: Bytes = serde::de::Deserialize::deserialize(data)?;
    let a = A::deserialize_with_mode(s.reader(), Compress::Yes, Validate::No);
    a.map_err(serde::de::Error::custom)
}

/// 不压缩地序列化。
pub fn ark_se_uncompressed<S, A: CanonicalSerialize>(a: &A, s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut bytes = vec![];
    a.serialize_with_mode(&mut bytes, Compress::No)
        .map_err(serde::ser::Error::custom)?;
    s.serialize_bytes(&bytes)
}

/// 不压缩且不进行完整有效性校验地反序列化。
pub fn ark_de_uncompressed_no_validate<'de, D, A: CanonicalDeserialize>(
    data: D,
) -> Result<A, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    let s: Bytes = serde::de::Deserialize::deserialize(data)?;
    let a = A::deserialize_with_mode(s.reader(), Compress::No, Validate::No);
    a.map_err(serde::de::Error::custom)
}

/// TODO: 还不确定这个抽象是否合适，后续 PR 可能移除。
pub trait BatchSerializable<E: Pairing> {
    /// 按 canonical order 收集 *all* 曲线元素。
    fn collect_points(&self, g1: &mut Vec<E::G1>, g2: &mut Vec<E::G2>);

    /// 使用已经归一化的 affine points 进行序列化。
    fn serialize_from_affine<W: Write>(
        &self,
        writer: &mut W,
        compress: Compress,
        g1_iter: &mut impl Iterator<Item = E::G1Affine>,
        g2_iter: &mut impl Iterator<Item = E::G2Affine>,
    ) -> Result<(), SerializationError>;
}

/// 本模块包含 BN254 曲线上椭圆曲线点的 Serde 序列化/反序列化单元测试，
/// 使用自定义函数 `ark_se` 和 `ark_de`。
#[cfg(test)]
pub mod tests {
    use super::*;
    use ark_bn254::{G1Affine, G1Projective, G2Affine, G2Projective};
    use ark_ec::{AffineRepr as _, PrimeGroup};
    use serde::{Deserialize, Serialize};

    const MAX_DOUBLINGS: usize = 5; // 测试 1G, 2G, 4G, 8G, 16G。

    #[test]
    fn test_g1_serialization_multiple_points() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct A(#[serde(serialize_with = "ark_se", deserialize_with = "ark_de")] G1Affine);

        let mut points = vec![G1Affine::zero()]; // 包含零元。
        let mut g = G1Projective::generator();

        for _ in 0..MAX_DOUBLINGS {
            points.push(g.into());
            g += g; // 下一轮使用倍点。
        }

        for p in points {
            let serialized = bcs::to_bytes(&A(p)).expect("Serialization failed");
            let deserialized: A = bcs::from_bytes(&serialized).expect("Deserialization failed");

            assert_eq!(deserialized.0, p, "G1 point round-trip failed for {:?}", p);
        }
    }

    #[test]
    fn test_g2_serialization_multiple_points() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct A(#[serde(serialize_with = "ark_se", deserialize_with = "ark_de")] G2Affine);

        let mut points = vec![G2Affine::zero()]; // 包含零元。
        let mut g = G2Projective::generator();

        for _ in 0..MAX_DOUBLINGS {
            points.push(g.into());
            g += g; // 下一轮使用倍点。
        }

        for p in points {
            let serialized = bcs::to_bytes(&A(p)).expect("Serialization failed");
            let deserialized: A = bcs::from_bytes(&serialized).expect("Deserialization failed");

            assert_eq!(deserialized.0, p, "G2 point round-trip failed for {:?}", p);
        }
    }
}
