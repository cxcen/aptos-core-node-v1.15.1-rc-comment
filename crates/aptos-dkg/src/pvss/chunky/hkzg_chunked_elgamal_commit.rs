// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    pvss::chunky::{
        chunked_elgamal_pp, chunked_scalar_mul, hkzg_chunked_elgamal,
        hkzg_chunked_elgamal::HkzgElgamalWitness,
    },
    sigma_protocol,
    sigma_protocol::{
        homomorphism::{
            tuple::{TupleCodomainShape, TupleHomomorphism},
            LiftHomomorphism,
        },
        FirstProofItem,
    },
};
use aptos_crypto::{
    arkworks::random::unsafe_random_points, weighted_config::WeightedConfigArkworks,
};
use ark_ec::{pairing::Pairing, scalar_mul::BatchMulPreprocessing, AffineRepr, CurveGroup};

pub(crate) type HkzgElgamalHomomorphism<'a, E> = hkzg_chunked_elgamal::Homomorphism<'a, E>;
pub(crate) type LiftedCommitHomomorphism<'a, C> = LiftHomomorphism<
    chunked_scalar_mul::Homomorphism<'a, C>,
    HkzgElgamalWitness<<<C as CurveGroup>::Affine as AffineRepr>::ScalarField>,
>;

pub type Homomorphism<'a, E> = TupleHomomorphism<
    HkzgElgamalHomomorphism<'a, E>,
    LiftedCommitHomomorphism<'a, <E as Pairing>::G2>,
>;
pub type Proof<'a, E> = sigma_protocol::Proof<<E as Pairing>::ScalarField, Homomorphism<'a, E>>;

impl<'a, E: Pairing> Proof<'a, E> {
    /// 生成外形随机但不保证有效的 proof。
    /// 仅用于测试和 benchmark。
    pub fn generate<R: rand::Rng + rand::CryptoRng>(
        sc: &WeightedConfigArkworks<E::ScalarField>,
        number_of_chunks_per_share: usize,
        rng: &mut R,
    ) -> Self {
        // `number_of_chunks_per_share` 是否应为 const 需要后续确认。
        let hkzg_chunked_elgamal::Proof::<E> {
            first_proof_item,
            z,
        } = hkzg_chunked_elgamal::Proof::generate(sc, number_of_chunks_per_share, rng);
        match first_proof_item {
            FirstProofItem::Commitment(first_proof_item_inner) => Self {
                first_proof_item: FirstProofItem::Commitment(TupleCodomainShape(
                    first_proof_item_inner,
                    chunked_scalar_mul::CodomainShape(unsafe_random_points(
                        sc.get_total_weight(),
                        rng,
                    )),
                )),
                z,
            },
            FirstProofItem::Challenge(_) => {
                panic!("Unexpected Challenge variant!");
            },
        }
    }
}

#[allow(non_snake_case)]
impl<'a, E: Pairing> Homomorphism<'a, E> {
    pub fn new(
        lagr_g1: &'a [E::G1Affine],
        xi_1: E::G1Affine,
        pp: &'a chunked_elgamal_pp::PublicParameters<E::G1>,
        G2_table: &'a BatchMulPreprocessing<E::G2>,
        eks: &'a [E::G1Affine],
        base: E::G2Affine,
        ell: usize,
    ) -> Self {
        // 设置 HKZG-EG homomorphism，并用 projection map 将其 lift 到 HkzgElgamalCommitWitness。
        let hkzg_el_hom = hkzg_chunked_elgamal::Homomorphism::<E>::new(lagr_g1, xi_1, pp, eks);

        // 设置 lifted commit homomorphism。
        let lifted_commit_hom = LiftedCommitHomomorphism::<'a, E::G2> {
            hom: chunked_scalar_mul::Homomorphism {
                base,
                table: G2_table,
                ell,
            },
            // projection map 只负责 unchunk chunks。
            projection: |dom: &HkzgElgamalWitness<E::ScalarField>| chunked_scalar_mul::Witness {
                chunked_values: dom.chunked_plaintexts.iter().flatten().cloned().collect(),
            },
        };

        // 将刚构造的两个 lifted homomorphism 组合成所需的 `TupleHomomorphism`。
        Self {
            hom1: hkzg_el_hom,
            hom2: lifted_commit_hom,
        }
    }
}
