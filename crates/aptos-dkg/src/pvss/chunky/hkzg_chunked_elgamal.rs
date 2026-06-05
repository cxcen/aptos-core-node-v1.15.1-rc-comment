// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    pcs::univariate_hiding_kzg,
    pvss::chunky::{
        chunked_elgamal, chunked_elgamal_pp, chunks, public_parameters::PublicParameters,
    },
    sigma_protocol::{
        self,
        homomorphism::{
            tuple::{CurveGroupTupleHomomorphism, TupleCodomainShape},
            LiftHomomorphism, TrivialShape,
        },
        FirstProofItem,
    },
    Scalar,
};
use aptos_crypto::{
    arkworks::random::{
        sample_field_element, sample_field_elements, unsafe_random_point, unsafe_random_points,
        UniformRand,
    },
    weighted_config::WeightedConfigArkworks,
    TSecretSharingConfig,
};
use aptos_crypto_derive::SigmaProtocolWitness;
use ark_ec::{pairing::Pairing, AdditiveGroup, AffineRepr, CurveGroup};
use ark_ff::{PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::{CryptoRng, RngCore};
use std::{iter::repeat_with, marker::PhantomData};

/// `chunked_elgamal_field` PVSS protocol 的 witness data。
///
/// 在该 PVSS scheme 中，plaintexts（也就是 shares）会先被拆成 chunks，然后生成两类独立数据：
///
/// - **HKZG randomness**，用于 DeKARTv2 range proof，证明 chunks 位于正确 range。
/// - **ElGamal randomness**，用于加密 chunks。
///
/// 为证明这些 component 之间一致，本模块构造一个定义在联合 domain 上的 sigma protocol，
/// domain 同时包含 HKZG randomness、chunked plaintexts 和 ElGamal randomness。
/// 该 proof 只验证这些局部关系，调用方仍需绑定 player index、权重配置、DST 和 session。
#[derive(
    SigmaProtocolWitness, CanonicalSerialize, CanonicalDeserialize, Debug, Clone, PartialEq, Eq,
)]
pub struct HkzgElgamalWitness<F: PrimeField> {
    pub hkzg_randomness: univariate_hiding_kzg::CommitmentRandomness<F>,
    pub chunked_plaintexts: Vec<Vec<Vec<Scalar<F>>>>, // 每个 player 的 plaintexts z_i，拆成 z_{i,j} chunks。
    pub elgamal_randomness: Vec<Vec<Scalar<F>>>, // 最多 max_weight 行；每个 chunk 对应一个 blinding factor。
}

/// 为 chunked ElGamal 与 range proof 准备好的 witness data。
pub struct WitnessData<E: Pairing> {
    pub witness: HkzgElgamalWitness<E::ScalarField>,
    /// range proof 使用的 flattened chunked shares，长度为 `W * m`。
    /// 这些数据已存在于 witness 中，这里展平只是为了方便 DeKART 调用。
    pub f_evals_chunked_flat: Vec<E::ScalarField>,
}

/// 为 v1/v2 `encrypt_chunked_shares` 准备 chunked witness 和 flattened chunked values。
/// 调用方随后运行各自的 homomorphism 与 SoK，并把 `f_evals_chunked_flat` 和
/// `witness.hkzg_randomness` 交给 DeKART range proof。
#[allow(non_snake_case)]
pub fn prepare_chunked_witness<E: Pairing, R: RngCore + CryptoRng>(
    f_evals: &[E::ScalarField],
    pp: &PublicParameters<E>,
    sc: &WeightedConfigArkworks<E::ScalarField>,
    rng: &mut R,
) -> WitnessData<E> {
    // Step 3: 将 Shamir shares 转成 chunked values。
    let f_evals_chunked: Vec<Vec<E::ScalarField>> = f_evals
        .iter()
        .map(|f_eval| chunks::scalar_to_le_chunks(pp.ell, f_eval))
        .collect();
    let f_evals_chunked_flat: Vec<E::ScalarField> =
        f_evals_chunked.iter().flatten().copied().collect();
    let f_evals_weighted = sc.group_by_player(&f_evals_chunked);

    // Step 4a: 采样 HKZG randomness，以及 ElGamal encryptions 使用的 correlated randomness。
    let hkzg_randomness: univariate_hiding_kzg::CommitmentRandomness<E::ScalarField> =
        Scalar(sample_field_element(rng));
    let elgamal_randomness = Scalar::vecvec_from_inner(
        repeat_with(|| {
            chunked_elgamal::correlated_randomness(
                rng,
                1 << pp.ell as u64,
                chunked_elgamal::num_chunks_per_scalar::<E::ScalarField>(pp.ell),
                &E::ScalarField::zero(),
            )
        })
        .take(sc.get_max_weight())
        .collect(),
    );

    let witness = HkzgElgamalWitness {
        hkzg_randomness,
        chunked_plaintexts: Scalar::vecvecvec_from_inner(f_evals_weighted),
        elgamal_randomness,
    };

    WitnessData {
        witness,
        f_evals_chunked_flat,
    }
}

/// 前述两个 component：（1）为 DeKARTv2 proof 生成 HKZG randomness，
/// （2）使用 ElGamal randomness 加密，属于同一个 sigma protocol。
/// 该 protocol 证明 prover 知道某个 tuple homomorphism 下的 *preimage*，它由下列两部分组成：
///
/// (i) HKZG commitment homomorphism；
/// (ii) `chunked_elgamal` homomorphism。
///
/// 在 domain 侧，tuple homomorphism 的两个部分分别对应这两个 component。每个部分都会从
/// witness 的三个字段中忽略一个字段，然后应用相应 homomorphism。因此整体可视为两个
/// *lifted* homomorphism 的 tuple。
type LiftedHkzg<'a, E> = LiftHomomorphism<
    univariate_hiding_kzg::CommitmentHomomorphism<'a, E>,
    HkzgElgamalWitness<<E as Pairing>::ScalarField>,
>;
type LiftedChunkedElgamal<'a, C> = LiftHomomorphism<
    chunked_elgamal::Homomorphism<'a, C>,
    HkzgElgamalWitness<<<C as CurveGroup>::Affine as AffineRepr>::ScalarField>,
>;

//                                 ┌───────────────────────────────┐
//                                 │     HkzgElgamalWitness<E>     │
//                                 │-------------------------------│
//                                 │ hkzg_randomness               │
//                                 │ chunked_plaintexts            │
//                                 │ elgamal_randomness            │
//                                 └───────────────┬───────────────┘
//                                                 │
//              ┌────────────────────────────────┬─╫─┬──-----────────────────────────┐
//              │                                ║ ╫ ║                               │
// projection_1 │         lifted HKZG hom ╔══════╝ ╫ ╚══════╗      lifted Chunked    │ projection_2
//              │                         ║        ╫        ║      ElGamal hom       │
//              ▼                         ║        ╫        ║                        ▼
//  ┌───────────────────────────────────┐ ║        ╫        ║       ┌──────────────────────────────┐
//  │ univariate_hiding_kzg::Witness<E> │ ║        ╫        ║       │ chunked_elgamal::Witness<E>  │
//  │-----------------------------------│ ║        ╫        ║       │------------------------------│
//  │ hkzg_randomness                   │ ║        ╫        ║       │ chunked_plaintexts           │
//  │ flattened_chunked_plaintexts      │ ║        ╫        ║       │ elgamal_randomness           │
//  └──────────────┬────────────────────┘ ║        ╫        ║       └──────────────┬───────────────┘
//                 │ ╔════════════════════╝        ╫        ╚═=====══════════════╗ │
//       HKZG hom  │ ║                             ╫                             ║ │ Chunked ElGamal hom
//                 │ ║                             ╫ CurveGroupTupleHomomorphism ║ │
//                 ▼ ▼                             ╫                             ▼ ▼
//   ┌──────────────────────────┐                  ╫         ┌──────────────────────────┐
//   │ HKZG output (commitment) │                  ╫         │ Chunked ElGamal output   │
//   └──────────────┬───────────┘                  ╫         └──────────────┬───────────┘
//                  │                              ╫                        │
//                  └─────────────────────────────►╫◄───────────────────────┘
//                                                 ╫
//                                                 ▼
//                                ┌─────────────────────────────────────┐
//                                │ CurveGroupTupleHomomorphism output  │
//                                │     (pair of HKZG image and         │
//                                │      Chunked ElGamal image)         │
//                                └─────────────────────────────────────┘
//
//
// 换言之，tuple homomorphism 大致如下：
//
// ( rho, z_{i,j} , r_j ) │----> ( HKZG(rho, (0, z_{i,j}) ) , chunked_elgamal( z_{i,j} , r_j )
//                             = (
//			                         \rho [\xi]_1 + \sum_i,j z_i,j [\ell_{i * B + j + 1}(\tau)]_1,
//                                  ( z_i,j G_1 + r_j ek_i )_i,j,
//                                  ( r_j H_1 )_j,
//			                   )
// 其中 B 表示 chunk 数量。
//
// TODO: 这里需要说明我们必须在 z_{i,j} 前放一个 0，因为 DeKARTv2 当前就是这样做的。
// 也许更准确的描述是：这是 DeKARTv2::commitment_homomorphism 与
// chunked_elgamal::homomorphism 的 lifted tuple。
//pub type Homomorphism<'a, E> = CurveGroupTupleHomomorphism<LiftedHkzg<'a, E>, LiftedChunkedElgamal<'a, <E as Pairing>::G1>>;
pub type Homomorphism<'a, E> = CurveGroupTupleHomomorphism<
    <E as Pairing>::G1,
    LiftedHkzg<'a, E>,
    LiftedChunkedElgamal<'a, <E as Pairing>::G1>,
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
        Self {
            first_proof_item: FirstProofItem::Commitment(TupleCodomainShape(
                TrivialShape(unsafe_random_point(rng)), // TrivialShape 是 univariate_hiding_kzg::CommitmentHomomorphism 的 codomain。TODO: 是否为其增加 generate()，或放进 sigma_protocol::Trait。
                chunked_elgamal::CodomainShape {
                    chunks: (0..sc.get_total_num_players())
                        .map(|i| {
                            let w = sc
                                .get_player_weight(&sc.get_player(i))
                                .expect("player id from sc.get_player is in bounds"); // TODO: 合并这些函数调用。
                            (0..w)
                                .map(|_| unsafe_random_points(number_of_chunks_per_share, rng))
                                .collect()
                        })
                        .collect(),
                    randomness: vec![
                        unsafe_random_points(number_of_chunks_per_share, rng);
                        sc.get_max_weight()
                    ],
                },
            )),
            z: HkzgElgamalWitness {
                hkzg_randomness:
                    univariate_hiding_kzg::CommitmentRandomness::<E::ScalarField>::rand(rng),
                chunked_plaintexts: (0..sc.get_total_num_players())
                    .map(|i| {
                        let w = sc
                            .get_player_weight(&sc.get_player(i))
                            .expect("player id from sc.get_player is in bounds"); // TODO: 合并这些函数调用。
                        (0..w)
                            .map(|_| {
                                Scalar::vec_from_inner(sample_field_elements(
                                    number_of_chunks_per_share,
                                    rng,
                                ))
                            })
                            .collect()
                    })
                    .collect(),
                elgamal_randomness: vec![
                    vec![
                        Scalar(sample_field_element(rng));
                        number_of_chunks_per_share
                    ];
                    sc.get_max_weight()
                ],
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
        eks: &'a [E::G1Affine],
    ) -> Self {
        // 设置 HKZG homomorphism，并用 projection map 将其 lift 到 HkzgElgamalWitness。
        let lifted_hkzg = LiftedHkzg::<E> {
            hom: univariate_hiding_kzg::CommitmentHomomorphism {
                msm_basis: lagr_g1,
                xi_1,
            },
            // projection map 忽略 `elgamal_randomness` component，并在前置 0 后展平 chunked plaintexts。
            projection: |dom: &HkzgElgamalWitness<E::ScalarField>| {
                let HkzgElgamalWitness {
                    hkzg_randomness,
                    chunked_plaintexts,
                    ..
                } = dom;
                let flattened_chunked_plaintexts: Vec<Scalar<E::ScalarField>> =
                    std::iter::once(Scalar(E::ScalarField::ZERO))
                        .chain(chunked_plaintexts.iter().flatten().flatten().cloned())
                        .collect();
                univariate_hiding_kzg::Witness::<E::ScalarField> {
                    hiding_randomness: hkzg_randomness.clone(),
                    values: flattened_chunked_plaintexts,
                }
            },
        };
        // 设置 chunked_elgamal homomorphism，并用 projection map 将其 lift 到 HkzgElgamalWitness。
        let lifted_chunked_elgamal = LiftedChunkedElgamal::<E::G1> {
            hom: chunked_elgamal::Homomorphism { pp, eks },
            // projection map 只忽略 `hkzg_randomness` component。
            projection: |dom: &HkzgElgamalWitness<E::ScalarField>| {
                let HkzgElgamalWitness {
                    chunked_plaintexts,
                    elgamal_randomness,
                    ..
                } = dom;
                chunked_elgamal::Witness {
                    plaintext_chunks: chunked_plaintexts.clone(),
                    plaintext_randomness: elgamal_randomness.clone(),
                }
            },
        };

        // 将刚构造的两个 lifted homomorphism 组合成所需的 CurveGroupTupleHomomorphism。
        Self {
            hom1: lifted_hkzg,
            hom2: lifted_chunked_elgamal,
            _group: PhantomData::<E::G1>,
        }
    }
}
