// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! weighted chunky PVSS transcript v2。
//! 该版本将 SCRAPE LDT 与 SoK 的 G2-side MSM 合并，verify 主路径不直接执行 pairing
//! （range proof 内部仍可能使用 pairing），share consistency check 是 sigma protocol 的一部分。
//! 调用方仍需保证 player index、权重、threshold、session id、DST、`eks`、`spks`
//! 和 public parameters 一致。

use crate::{
    delegate_transcript_core_to_subtrs,
    pcs::univariate_hiding_kzg,
    pvss::{
        chunky::{
            chunked_elgamal::{self, num_chunks_per_scalar},
            chunked_scalar_mul, hkzg_chunked_elgamal,
            hkzg_chunked_elgamal::WitnessData,
            hkzg_chunked_elgamal_commit,
            input_secret::InputSecret,
            keys,
            public_parameters::PublicParameters,
            subtranscript::Subtranscript,
            verify_common::{verify_weighted_preamble, SokContext},
        },
        traits::{
            self,
            transcript::{HasAggregatableSubtranscript, MalleableTranscript},
        },
        Player,
    },
    range_proofs::{dekart_univariate_v2, traits::BatchedRangeProof},
    sigma_protocol::{
        self,
        homomorphism::{tuple::TupleCodomainShape, Trait as HomTrait},
        CurveGroupTrait, Trait as _,
    },
};
use anyhow::{anyhow, bail, Result};
use aptos_crypto::{
    arkworks::{
        msm,
        random::{sample_field_element, unsafe_random_point},
        scrape::LowDegreeTest,
        serialization::{ark_de, ark_se},
        srs::SrsBasis,
    },
    bls12381::{self},
    weighted_config::WeightedConfigArkworks as SecretSharingConfig,
    CryptoMaterialError, TSecretSharingConfig, ValidCryptoMaterial,
};
use ark_ec::{pairing::Pairing, CurveGroup, VariableBaseMSM};
use ark_ff::{AdditiveGroup, Field, Fp, FpConfig};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

/// 协议内 cryptographic hash 和 transcript 操作使用的 domain-separation tag。
pub const DST: &[u8; 42] = b"APTOS_WEIGHTED_CHUNKY_FIELD_PVSS_v2_FS_DST";

/// weighted chunky PVSS transcript；verifier 除 range proof 间接路径外不使用 pairing。
#[allow(non_snake_case)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Transcript<E: Pairing> {
    dealer: Player,
    /// 可聚合 subtranscript。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub subtrs: Subtranscript<E>,
    /// sharing proof，证明 `C` 中的 `s_{i,j}` 是 base-radix chunk 表示，并证明 `R`
    /// 中的 `r_j` 确实用于 `C`；v2 还把 `Vs` consistency 放入 sigma statement。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub sharing_proof: SharingProof<E>,
}

/// chunked ciphertext 与 commitments 一致性的 proof，由 SoK 与 batched range proof 组成。
#[allow(non_snake_case)]
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct SharingProof<E: Pairing> {
    /// SoK: 证明 prover 知道 witness `s_{i,j}` 和 randomness，使其 image 等于
    /// range proof commitment、chunked ElGamal ciphertext、randomness 和 G2 share commitments，
    /// 并把 `cntxt` 绑定进 Fiat-Shamir transcript。
    pub SoK: hkzg_chunked_elgamal_commit::Proof<'static, E>, // static 是为了避免 proof lifetime 依赖 Homomorphism。TODO: 尝试移除。
    /// batched range proof，证明所有 committed `s_{i,j}` 位于 `ell` 指定的 range。
    pub range_proof: dekart_univariate_v2::Proof<E>, // TODO: 增加 affine 版本。
    /// KZG-style commitment，承诺 range proof 使用的 `s_{i,j}` 值。
    pub range_proof_commitment:
        <dekart_univariate_v2::Proof<E> as BatchedRangeProof<E>>::CommitmentNormalised,
}

impl<E: Pairing> ValidCryptoMaterial for Transcript<E> {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        // TODO: 返回 `Result<Vec<u8>>` 并映射到 `CryptoMaterialError::DeserializationError`
        // 可能更一致。
        bcs::to_bytes(&self).expect("Unexpected error during PVSS transcript serialization")
    }
}

impl<E: Pairing> TryFrom<&[u8]> for Transcript<E> {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        bcs::from_bytes::<Transcript<E>>(bytes)
            .map_err(|_| CryptoMaterialError::DeserializationError)
    }
}

impl<const N: usize, P: FpConfig<N>, E: Pairing<ScalarField = Fp<P, N>>> traits::Transcript
    for Transcript<E>
{
    type InputSecret = InputSecret<E::ScalarField>;
    type SigningPubKey = bls12381::PublicKey;
    type SigningSecretKey = bls12381::PrivateKey;

    fn scheme_name() -> String {
        "chunky_v2".to_string()
    }

    /// 返回 domain-separation tag (DST)。
    fn dst() -> Vec<u8> {
        DST.to_vec()
    }

    #[allow(non_snake_case)]
    fn deal<A: Serialize + Clone, R: RngCore + CryptoRng>(
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        _ssk: &Self::SigningSecretKey,
        spk: &Self::SigningPubKey,
        eks: &[Self::EncryptPubKey],
        s: &Self::InputSecret,
        session_id: &A,
        dealer: &Player,
        rng: &mut R,
    ) -> Self {
        debug_assert_eq!(
            eks.len(),
            sc.get_total_num_players(),
            "Number of encryption keys must equal total number of players"
        );

        // 初始化 PVSS SoK context，把 dealer signing key、session id、dealer id 和 DST 绑定进 proof。
        let sok_cntxt = SokContext::new(spk.clone(), session_id, dealer.id, Self::dst());

        let (f, f_evals) = sc
            .get_threshold_config()
            .sample_polynomial_and_compute_shares(*s.get_secret_a(), rng);

        // 加密 chunked shares 并生成 sharing proof。
        let (Cs, Rs, Vs, sharing_proof) =
            Self::encrypt_chunked_shares(&f_evals, eks, pp, sc, sok_cntxt, rng)
                .expect("encrypt_chunked_shares");

        let V0_proj: E::G2 = pp.get_commitment_base() * f[0];

        Transcript {
            dealer: *dealer,
            subtrs: Subtranscript {
                V0: V0_proj.into_affine(), // TODO: Vs 已因 statement 序列化而是 affine；理想情况下应统一处理。
                Vs,
                Cs,
                Rs,
            },
            sharing_proof,
        }
    }

    fn get_dealers(&self) -> Vec<Player> {
        vec![self.dealer]
    }

    #[allow(non_snake_case)]
    fn generate<R: RngCore + CryptoRng>(
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        rng: &mut R,
    ) -> Self {
        let num_chunks_per_share = num_chunks_per_scalar::<E::ScalarField>(pp.ell);

        Transcript {
            dealer: sc.get_player(0),
            subtrs: Subtranscript::generate(sc, num_chunks_per_share, rng),
            sharing_proof: SharingProof {
                range_proof_commitment: univariate_hiding_kzg::CommitmentNormalised(
                    unsafe_random_point(rng),
                ),
                SoK: hkzg_chunked_elgamal_commit::Proof::generate(sc, num_chunks_per_share, rng),
                range_proof: dekart_univariate_v2::Proof::generate(pp.ell, rng),
            },
        }
    }
}

impl<const N: usize, P: FpConfig<N>, E: Pairing<ScalarField = Fp<P, N>>> Transcript<E> {
    /// 加密 chunked shares 并构造 sharing proof (SoK + range proof)。
    /// 若 `pp.pk_range_proof.ck_S` 不是 Lagrange SRS basis 会 panic；verify 路径也有相同要求。
    /// 调用方必须保证 `f_evals`、`eks`、`pp`、`sc` 和 `sok_cntxt` 来自同一 transcript。
    #[allow(non_snake_case)]
    pub fn encrypt_chunked_shares<'a, A: Serialize + Clone, R: RngCore + CryptoRng>(
        f_evals: &[E::ScalarField],
        eks: &[keys::EncryptPubKey<E>],
        pp: &PublicParameters<E>,
        sc: &<Self as traits::TranscriptCore>::SecretSharingConfig, // 主要用于维度/debug 检查。
        sok_cntxt: SokContext<'a, A>,
        rng: &mut R,
    ) -> Result<(
        Vec<Vec<Vec<E::G1Affine>>>,
        Vec<Vec<E::G1Affine>>,
        Vec<Vec<E::G2Affine>>,
        SharingProof<E>,
    )> {
        let WitnessData {
            witness,
            f_evals_chunked_flat,
        } = hkzg_chunked_elgamal::prepare_chunked_witness(f_evals, pp, sc, rng);

        // 设置 tuple homomorphism 并生成 SoK。
        let eks_inner: Vec<_> = eks.iter().map(|ek| ek.ek).collect(); // TODO: 该转换略显笨重。
        let lagr_g1: &[E::G1Affine] = match &pp.pk_range_proof.ck_S.msm_basis {
            SrsBasis::Lagrange { lagr: lagr_g1 } => lagr_g1,
            SrsBasis::PowersOfTau { .. } => {
                panic!("Expected a Lagrange basis, received powers of tau basis instead")
            },
        };
        let hom = hkzg_chunked_elgamal_commit::Homomorphism::<E>::new(
            lagr_g1,
            pp.pk_range_proof.ck_S.xi_1,
            &pp.pp_elgamal,
            &pp.G2_table,
            &eks_inner,
            pp.get_commitment_base(),
            pp.ell,
        );
        // (2b) 计算 image，也就是 public statement，其中包含 range proof commitment 和 chunked_elgamal encryptions。
        let statement = hom.apply(&witness)?; // 这里会 unchunk，略低效；可考虑为该部分设置更小的 hom。
                                              // (2c) 生成 SoK。
        let (SoK, normalized_statement) = hom.prove(&witness, statement, &sok_cntxt, rng)?;
        let SoK = SoK.change_lifetime(); // 避免 proof lifetime 绑定到持有引用的 `hom`。

        // 解构上述 sigma protocol 的 public statement。
        let TupleCodomainShape(
            TupleCodomainShape(
                range_proof_commitment,
                chunked_elgamal::CodomainShape {
                    chunks: Cs,
                    randomness: Rs,
                },
            ),
            chunked_scalar_mul::CodomainShape(Vs_flat),
        ) = normalized_statement;

        // 按 player 分组 Vs，将 flat `Vec<E::G2>` 转为 `Vec<Vec<E::G2>>`。
        // `Vs_flat` 是 CodomainShape 中的内部 `Vec<E::G2>`。
        let Vs: Vec<Vec<E::G2Affine>> = sc.group_by_player(&Vs_flat);

        // 使用 SoK 中生成的 `range_proof_commitment` 构造 batch range proof。
        let range_proof_projective = dekart_univariate_v2::Proof::prove(
            &pp.pk_range_proof,
            &f_evals_chunked_flat,
            pp.ell,
            &univariate_hiding_kzg::CommitmentNormalised(range_proof_commitment.0.clone()),
            &witness.hkzg_randomness,
            rng,
        );

        // 组装 sharing proof。
        let sharing_proof = SharingProof {
            SoK,
            range_proof: range_proof_projective.into(), // 这里执行 G1 normalisation。
            range_proof_commitment: univariate_hiding_kzg::CommitmentNormalised(
                range_proof_commitment.0.clone(),
            ),
        };

        // homomorphism codomain 中的 Vs_flat 已在上面按 player 分组为 Vs。

        Ok((Cs, Rs, Vs, sharing_proof))
    }
}

impl<const N: usize, P: FpConfig<N>, E: Pairing<ScalarField = Fp<P, N>>>
    HasAggregatableSubtranscript for Transcript<E>
{
    type Subtranscript = Subtranscript<E>;

    fn get_subtranscript(&self) -> Self::Subtranscript {
        self.subtrs.clone()
    }

    #[allow(non_snake_case)]
    fn verify<A: Serialize + Clone, R: RngCore + CryptoRng>(
        &self,
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        spks: &[Self::SigningPubKey],
        eks: &[Self::EncryptPubKey],
        sid: &A,
        rng: &mut R,
    ) -> anyhow::Result<()> {
        let sok_cntxt = verify_weighted_preamble(
            sc,
            pp,
            &self.subtrs,
            &self.dealer,
            spks,
            eks,
            sid,
            <Self as traits::Transcript>::dst(),
        )?;

        {
            // 验证 range proof。
            if let Err(err) = self.sharing_proof.range_proof.verify(
                &pp.pk_range_proof.vk,
                sc.get_total_weight() * num_chunks_per_scalar::<E::ScalarField>(pp.ell),
                pp.ell,
                &self.sharing_proof.range_proof_commitment,
                rng,
            ) {
                bail!("Range proof batch verification failed: {:?}", err);
            }
        }

        // 执行 SCRAPE LDT。
        let ldt = LowDegreeTest::random(
            rng,
            sc.get_threshold_weight(),
            sc.get_total_weight() + 1,
            true,
            &sc.get_threshold_config().domain,
        );
        let Vs_flat = self.subtrs.all_Vs_flat();
        let ldt_msm_terms = ldt.ldt_msm_input(&Vs_flat)?;

        let eks_inner: Vec<_> = eks.iter().map(|ek| ek.ek).collect();
        let lagr_g1: &[E::G1Affine] = match &pp.pk_range_proof.ck_S.msm_basis {
            SrsBasis::Lagrange { lagr: lagr_g1 } => lagr_g1,
            SrsBasis::PowersOfTau { .. } => {
                bail!("Expected a Lagrange basis, received powers of tau basis instead")
            },
        };
        let hom = hkzg_chunked_elgamal_commit::Homomorphism::<E>::new(
            lagr_g1,
            pp.pk_range_proof.ck_S.xi_1,
            &pp.pp_elgamal,
            &pp.G2_table,
            &eks_inner,
            pp.get_commitment_base(),
            pp.ell,
        );

        let public_statement = TupleCodomainShape(
            TupleCodomainShape(
                sigma_protocol::homomorphism::TrivialShape(
                    self.sharing_proof.range_proof_commitment.0.clone(),
                ),
                chunked_elgamal::CodomainShape {
                    chunks: self.subtrs.Cs.clone(),
                    randomness: self.subtrs.Rs.clone(),
                },
            ),
            chunked_scalar_mul::CodomainShape(self.subtrs.Vs.iter().flatten().cloned().collect()),
        );
        let prover_first_message = self
            .sharing_proof
            .SoK
            .prover_commitment()
            .ok_or_else(|| anyhow!("SoK prover commitment missing"))?;
        let c = hom.fiat_shamir_challenge_for_sigma_protocol(
            &sok_cntxt,
            &public_statement,
            prover_first_message,
        );

        let first_msm_terms = hom.hom1.msm_terms_for_verify_with_challenge(
            &public_statement.0,
            &prover_first_message.0,
            &self.sharing_proof.SoK.z,
            c,
        )?;
        let first_merged = msm::merge_msm_inputs::<E::G1Affine, _>(&first_msm_terms, rng)?;
        hom.hom1.check_msm_eval_zero(first_merged)?;

        let second_msm_terms = hom.hom2.msm_terms_for_verify_with_challenge(
            &public_statement.1,
            &prover_first_message.1,
            &self.sharing_proof.SoK.z,
            c,
        )?;
        let second_merged = msm::merge_msm_inputs::<E::G2Affine, _>(&second_msm_terms, rng)?;
        let beta = sample_field_element(rng);
        let g2_inputs = vec![second_merged, ldt_msm_terms];
        let merged_g2 = msm::merge_msm_inputs_with_scales::<E::G2Affine>(&g2_inputs, &[
            E::ScalarField::ONE,
            beta,
        ])?;
        let g2_msm = E::G2::msm(merged_g2.bases(), merged_g2.scalars())
            .map_err(|len| anyhow!("Failed to compute merged G2 MSM in chunky v2 (bases/scalars length mismatch, shortest length: {})", len))?;
        if g2_msm != E::G2::ZERO {
            bail!("G2 MSM check failed (expected zero)");
        }

        Ok(())
    }
}

delegate_transcript_core_to_subtrs!(Transcript<E>, subtrs);

impl<const N: usize, P: FpConfig<N>, E: Pairing<ScalarField = Fp<P, N>>> MalleableTranscript
    for Transcript<E>
{
    fn maul_signature<A: Serialize + Clone>(
        &mut self,
        _ssk: &Self::SigningSecretKey,
        _aux: &A,
        _player: &Player,
    ) {
        // TODO: 当前未使用；若要实现，可能需要几乎重算整个 transcript，且需要 `eks` 和 `pp`。
        panic!("Doesn't work for this PVSS, at least for now");
    }
}
