// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    pvss::{schnorr, Player},
    utils::HasMultiExp,
};
use anyhow::bail;
use aptos_crypto::bls12381;
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use blstrs::Scalar;
use group::Group;
use serde::{Deserialize, Serialize};
use std::{fmt::Display, ops::Mul};

/// PVSS transcript 中被签名的 contribution。
/// `player` 必须是 dealer 的 player index，`aux` 由上层协议提供，用于绑定 session/epoch
/// 或防重放上下文。签名只覆盖这里序列化出的材料，不会自动验证网络观察是否一致。
///
/// TODO(TechDebt): `CryptoHasher` 当前不能处理 lifetime，因此该 struct 不能存引用，
/// 会导致代码中出现不必要的 clone。
#[derive(Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub struct Contribution<Gr, A> {
    pub comm: Gr,
    pub player: Player,
    pub aux: A,
}

pub type SoK<Gr> = (Player, Gr, bls12381::Signature, schnorr::PoK<Gr>);

pub fn batch_verify_soks<Gr, A>(
    soks: &[SoK<Gr>],
    pk_base: &Gr,
    pk: &Gr,
    spks: &[bls12381::PublicKey],
    aux: &[A],
    tau: &Scalar,
) -> anyhow::Result<()>
where
    Gr: Serialize + HasMultiExp + Display + Copy + Group + for<'a> Mul<&'a Scalar>,
    A: Serialize + Clone,
{
    if soks.len() != spks.len() {
        bail!(
            "Expected {} signing PKs, but got {}",
            soks.len(),
            spks.len()
        );
    }

    if soks.len() != aux.len() {
        bail!(
            "Expected {} auxiliary infos, but got {}",
            soks.len(),
            aux.len()
        );
    }

    // 先验证所有 PoK 的局部关系。
    let mut c = Gr::identity();
    for (_, c_i, _, _) in soks {
        c.add_assign(c_i)
    }

    if c.ne(pk) {
        bail!(
            "The PoK does not correspond to the dealt secret. Expected {} but got {}",
            pk,
            c
        );
    }

    let poks = soks
        .iter()
        .map(|(_, c, _, pok)| (*c, *pok))
        .collect::<Vec<(Gr, schnorr::PoK<Gr>)>>();

    // TODO(Performance): 考虑使用 128-bit exponent 替代 powers of tau。
    schnorr::pok_batch_verify::<Gr>(&poks, pk_base, &tau)?;

    // 再批量验证 contribution 签名。
    let msgs = soks
        .iter()
        .zip(aux)
        .map(|((player, comm, _, _), aux)| Contribution::<Gr, A> {
            comm: *comm,
            player: *player,
            aux: aux.clone(),
        })
        .collect::<Vec<Contribution<Gr, A>>>();
    let msgs_refs = msgs
        .iter()
        .map(|c| c)
        .collect::<Vec<&Contribution<Gr, A>>>();
    let pks = spks
        .iter()
        .map(|pk| pk)
        .collect::<Vec<&bls12381::PublicKey>>();
    let sig = bls12381::Signature::aggregate(
        soks.iter()
            .map(|(_, _, sig, _)| sig.clone())
            .collect::<Vec<bls12381::Signature>>(),
    )?;

    sig.verify_aggregate(&msgs_refs[..], &pks[..])?;
    Ok(())
}
