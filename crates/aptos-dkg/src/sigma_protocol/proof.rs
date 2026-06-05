// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::sigma_protocol::{homomorphism, Statement, Witness};
use ark_ff::Field;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, Read, SerializationError, Valid, Validate,
    Write,
};

#[derive(CanonicalSerialize, Debug, CanonicalDeserialize, Clone)]
pub struct Proof<F: Field, H: homomorphism::Trait>
where
    H::Domain: Witness<F>,
    H::CodomainNormalized: Statement,
{
    /// proof 中记录的第一项，可以是：
    /// - prover commitment (`H::Codomain`)
    /// - verifier challenge (`E::ScalarField`)
    pub first_proof_item: FirstProofItem<F, H>,
    /// prover 的第二条消息，也就是 response。
    pub z: H::Domain,
}

impl<F: Field, H: homomorphism::Trait> Proof<F, H>
where
    H::Domain: Witness<F>,
    H::CodomainNormalized: Statement,
{
    /// 当 proof 存储 commitment 时，返回 prover 第一条消息的引用。
    /// 如果第一项是 challenge，则返回 `None`；这种 proof 不适合当前 Fiat-Shamir
    /// batch 验证路径，虽然在交互式视角下 commitment 可重算。
    pub fn prover_commitment(&self) -> Option<&H::CodomainNormalized> {
        match &self.first_proof_item {
            FirstProofItem::Commitment(a) => Some(a),
            FirstProofItem::Challenge(_) => None,
        }
    }

    /// 语义上的 no-op，用于绕开 proof 继承 homomorphism lifetime 的限制。
    /// 该方法在运行时不应改变任何 proof 内容，只替换类型层面的 homomorphism 参数。
    #[allow(non_snake_case)]
    pub fn change_lifetime<H2>(self) -> Proof<F, H2>
    where
        H2: homomorphism::Trait<Domain = H::Domain, CodomainNormalized = H::CodomainNormalized>,
    {
        let first = match self.first_proof_item {
            FirstProofItem::Commitment(A) => FirstProofItem::Commitment(A),
            FirstProofItem::Challenge(c) => FirstProofItem::Challenge(c),
        };

        Proof {
            first_proof_item: first,
            z: self.z,
        }
    }
}

// 这里手写 PartialEq/Eq，避免 derive 自动要求 `H` 本身实现 PartialEq/Eq。
// 另一种方案是让 `Proof` 直接泛型化到 `H::Domain` 和 `H::Codomain`，但当前设计保留 `H`。
impl<F: Field, H: homomorphism::Trait> PartialEq for Proof<F, H>
where
    H::Domain: Witness<F>,
    H::CodomainNormalized: Statement,
{
    fn eq(&self, other: &Self) -> bool {
        self.first_proof_item == other.first_proof_item && self.z == other.z
    }
}

// 空实现只声明 reflexivity。
impl<F: Field, H: homomorphism::Trait> Eq for Proof<F, H>
where
    H::Domain: Witness<F>,
    H::CodomainNormalized: Statement,
{
}

/// sigma proof 中记录的第一项：
/// - 协议第一条消息，也就是 prover commitment，用于更紧凑的 proof。
/// - 协议第二条消息，也就是 verifier challenge，用于另一类更容易批量处理的 proof。
///
/// TODO: 需要更准确的命名；在 https://github.com/sigma-rs/sigma-proofs 中类似概念称为
/// "compact" 和 "batchable" proof。
#[derive(Clone, Debug, Eq)]
pub enum FirstProofItem<F: Field, H: homomorphism::Trait>
where
    H::CodomainNormalized: Statement,
{
    Commitment(H::CodomainNormalized),
    Challenge(F), // 更一般地说，这里应是 H::Domain::Scalar。
}

// 手写 PartialEq，避免 derive 自动要求 `H` 本身实现 PartialEq。
impl<F: Field, H: homomorphism::Trait> PartialEq for FirstProofItem<F, H>
where
    H::CodomainNormalized: Statement,
{
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (FirstProofItem::Commitment(a), FirstProofItem::Commitment(b)) => a == b,
            (FirstProofItem::Challenge(a), FirstProofItem::Challenge(b)) => a == b,
            _ => false,
        }
    }
}

// `FirstProofItem` 的自然 CanonicalSerialize/Deserialize 实现，按 enum 常规方式写入 tag。
// CanonicalDeserialize 需要 Valid。
impl<F: Field, H: homomorphism::Trait> Valid for FirstProofItem<F, H>
where
    H::Domain: Witness<F>,
    H::CodomainNormalized: Statement + Valid,
{
    fn check(&self) -> Result<(), SerializationError> {
        match self {
            FirstProofItem::Commitment(c) => c.check(),
            FirstProofItem::Challenge(f) => f.check(),
        }
    }
}

impl<F: Field, H: homomorphism::Trait> CanonicalSerialize for FirstProofItem<F, H>
where
    H::Domain: Witness<F>,
    H::CodomainNormalized: Statement + CanonicalSerialize,
{
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        match self {
            FirstProofItem::Commitment(c) => {
                0u8.serialize_with_mode(writer.by_ref(), compress)?;
                c.serialize_with_mode(writer, compress)
            },
            FirstProofItem::Challenge(f) => {
                1u8.serialize_with_mode(writer.by_ref(), compress)?;
                f.serialize_with_mode(writer, compress)
            },
        }
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        1 + match self {
            FirstProofItem::Commitment(c) => c.serialized_size(compress),
            FirstProofItem::Challenge(f) => f.serialized_size(compress),
        }
    }
}

impl<F: Field, H: homomorphism::Trait> CanonicalDeserialize for FirstProofItem<F, H>
where
    H::Domain: Witness<F>,
    H::CodomainNormalized: Statement + CanonicalDeserialize + Valid,
{
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: Compress,
        validate: Validate,
    ) -> Result<Self, SerializationError> {
        // 读取 enum discriminant tag。
        let tag = u8::deserialize_with_mode(&mut reader, compress, validate)?;

        let item = match tag {
            0 => {
                let c = H::CodomainNormalized::deserialize_with_mode(reader, compress, validate)?;
                FirstProofItem::Commitment(c)
            },
            1 => {
                let f = F::deserialize_with_mode(reader, compress, validate)?;
                FirstProofItem::Challenge(f)
            },
            _ => return Err(SerializationError::InvalidData),
        };

        // 如调用方要求，则执行有效性检查。
        if validate == Validate::Yes {
            item.check()?;
        }

        Ok(item)
    }
}
