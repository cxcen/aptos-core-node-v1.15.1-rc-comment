// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! weighted chunky PVSS transcript v1。
//! 该版本组合 SCRAPE LDT、SoK (knowledge-of-exponent)、range proof 和 share consistency
//! check，并把验证合并为一个 G1 MSM、一个 G2 MSM 和一次 pairing equation。
//!
//! 主要参考 <https://alinush.github.io/chunky#chunky-a-weighted-non-malleable-pvss>。
//! verify 只检查 transcript 的局部数学关系；调用方仍需保证 player index、权重、threshold、
//! session id、DST、`eks`、`spks` 和 public parameters 一致。
use crate::{
    delegate_transcript_core_to_subtrs,
    pcs::univariate_hiding_kzg,
    pvss::{
        chunky::{
            chunked_elgamal::{self, num_chunks_per_scalar},
            hkzg_chunked_elgamal,
            hkzg_chunked_elgamal::WitnessData,
            input_secret::InputSecret,
            keys,
            public_parameters::PublicParameters,
            subtranscript::Subtranscript,
            verify_common::{verify_weighted_preamble, SokContext},
        },
        traits::{
            self,
            transcript::{HasAggregatableSubtranscript, MalleableTranscript},
            HasEncryptionPublicParams,
        },
        Player,
    },
    range_proofs::{dekart_univariate_v2, traits::BatchedRangeProof},
    sigma_protocol::{
        self,
        homomorphism::{tuple::TupleCodomainShape, Trait as _},
        traits::{CurveGroupTrait as _, Trait},
    },
};
use anyhow::bail;
use aptos_crypto::{
    arkworks::{
        self,
        msm::{self, MsmInput},
        random::{sample_field_element, sample_field_element_with_powers, unsafe_random_point},
        scrape::LowDegreeTest,
        serialization::{ark_de, ark_se},
        srs::SrsBasis,
    },
    bls12381::{self},
    weighted_config::WeightedConfigArkworks as SecretSharingConfig,
    CryptoMaterialError, TSecretSharingConfig as _, ValidCryptoMaterial,
};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    CurveGroup, VariableBaseMSM,
};
use ark_ff::{AdditiveGroup, Field, Fp, FpConfig};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

/// 协议内 cryptographic hash 和 transcript 操作使用的 domain-separation tag。
pub const DST: &[u8; 39] = b"APTOS_WEIGHTED_CHUNKY_FIELD_PVSS_FS_DST";

/// weighted chunky PVSS transcript。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Transcript<P: Pairing> {
    dealer: Player,
    /// 可聚合 subtranscript。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    // 虽然 `Subtranscript` 实现了 serde，但 `Pairing` 不实现 serde，因此仍需要该属性宏。
    pub subtrs: Subtranscript<P>,
    /// sharing proof，证明 `C` 中的 `s_{i,j}` 是 base-radix chunk 表示，并证明 `R`
    /// 中的 `r_j` 确实用于 `C`。`s_i` 与 `V` 的一致性由额外 share consistency check 处理。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub sharing_proof: SharingProof<P>,
}

/// chunked ciphertext 与 commitment 一致性的 proof，由 SoK 与 batched range proof 组成。
#[allow(non_snake_case)]
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct SharingProof<E: Pairing> {
    /// SoK: 证明 prover 知道 witness `s_{i,j}` 和 randomness，使其 image 等于
    /// range proof commitment、`C` 与 `R`，并把 `cntxt` 绑定进 Fiat-Shamir transcript。
    pub SoK: sigma_protocol::Proof<E::ScalarField, hkzg_chunked_elgamal::Homomorphism<'static, E>>, // static because we don't want the lifetime of the Proof to depend on the Homomorphism
    /// batched range proof，证明所有 committed `s_{i,j}` 位于 `ell` 指定的 range。
    pub range_proof: dekart_univariate_v2::Proof<E>,
    /// KZG-style commitment，承诺 range proof 使用的 `s_{i,j}` 值。
    pub range_proof_commitment:
        <dekart_univariate_v2::Proof<E> as BatchedRangeProof<E>>::CommitmentNormalised,
}

impl<E: Pairing> ValidCryptoMaterial for Transcript<E> {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self)
            .expect("Unexpected error during chunky field PVSS transcript serialization")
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
        "chunky_v1".to_string()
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

        // Step 1: 采样 secret-sharing polynomial 并计算 Shamir shares。
        let (f, mut f_evals) = sc
            .get_threshold_config()
            .sample_polynomial_and_compute_shares(*s.get_secret_a(), rng);

        // Step 3-6: 加密 chunked shares 并生成 sharing proof。
        let (Cs, Rs, sharing_proof) =
            Self::encrypt_chunked_shares(&f_evals, eks, pp, sc, sok_cntxt, rng);

        // Step 2: 为了效率放在 3-6 之后，因为这里会修改 `f_evals`。
        // 使用 `batch_mul` 对 polynomial evaluations 和 constant term 做 commitment。
        f_evals.push(f[0]);
        let flattened_Vs_proj = arkworks::batch_mul::<E::G2>(&pp.G2_table, &f_evals);

        debug_assert_eq!(flattened_Vs_proj.len(), sc.get_total_weight() + 1);

        // 剩余步骤只是 batch normalize G2 元素，并重新拆分出 V0 与每个 player 的 Vs。
        let g2_affine = E::G2::normalize_batch(&flattened_Vs_proj);
        let Vs = sc.group_by_player(&g2_affine); // Doesn't use the last value
        let V0 = *g2_affine.last().unwrap();

        Transcript {
            dealer: *dealer,
            subtrs: Subtranscript { V0, Vs, Cs, Rs },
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
                SoK: hkzg_chunked_elgamal::Proof::generate(sc, num_chunks_per_share, rng),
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
        sc: &<Self as traits::TranscriptCore>::SecretSharingConfig,
        sok_cntxt: SokContext<'a, A>,
        rng: &mut R,
    ) -> (
        Vec<Vec<Vec<E::G1Affine>>>,
        Vec<Vec<E::G1Affine>>,
        SharingProof<E>,
    ) {
        // Step 3-4a: 准备 SoK witness data。
        let WitnessData {
            witness,
            f_evals_chunked_flat,
        } = hkzg_chunked_elgamal::prepare_chunked_witness(f_evals, pp, sc, rng);

        // Step 4b 和 5a: 计算 encryptions 与 KZG commitment。
        let ek_g1_affines: Vec<E::G1Affine> = eks.iter().map(|ek| ek.ek).collect();
        let lagr_g1: &[E::G1Affine] = match &pp.pk_range_proof.ck_S.msm_basis {
            SrsBasis::Lagrange { lagr } => lagr,
            SrsBasis::PowersOfTau { .. } => {
                panic!("Expected a Lagrange basis, received powers of tau basis instead")
            },
        };
        let hom = hkzg_chunked_elgamal::Homomorphism::<E>::new(
            lagr_g1,
            pp.pk_range_proof.ck_S.xi_1,
            &pp.pp_elgamal,
            &ek_g1_affines,
        );
        let statement = hom.apply(&witness).expect("hom.apply");

        // Step 6: 生成 SoK。该步骤放在 5b 之前，因为它会自然归一化 statement。
        let (SoK, normalized_statement) = hom
            .prove(&witness, statement, &sok_cntxt, rng)
            .expect("hom.prove");
        let SoK = SoK.change_lifetime(); // 避免 proof lifetime 绑定到持有引用的 `hom`。

        // Step 5b: 计算 range proof。
        // 解构上述 sigma protocol 的 public statement。
        let TupleCodomainShape(
            range_proof_commitment,
            chunked_elgamal::CodomainShape {
                chunks: Cs,
                randomness: Rs,
            },
        ) = normalized_statement;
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

        (Cs, Rs, sharing_proof)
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
        let Vs_flat = self.subtrs.all_Vs_flat(); // Also has the public key V[0]

        // Step 1: 执行 SCRAPE LDT (G2)。
        let ldt = LowDegreeTest::random(
            rng,
            sc.get_threshold_weight(),
            sc.get_total_weight() + 1,
            true, // 因为这里包含 public key V[0]。
            &sc.get_threshold_config().domain,
        );
        let ldt_msm_terms = ldt.ldt_msm_input(&Vs_flat)?;

        // Step 2: 验证 range proof。
        // Note(Rex): g1_terms 和 g2_terms 是 hiding KZG verification pairing terms。
        let (dekart_verification_g1_terms, dekart_verification_g2_terms) =
            self.sharing_proof.range_proof.pairing_for_verify(
                &pp.pk_range_proof.vk,
                sc.get_total_weight() * num_chunks_per_scalar::<E::ScalarField>(pp.ell),
                pp.ell,
                &self.sharing_proof.range_proof_commitment,
                rng,
            )?;

        // Step 3: 检查 ciphertexts 是否加密了 committed shares。
        let n = sc.get_total_weight();
        let (_, powers_of_beta) = sample_field_element_with_powers(n, rng);

        let Cs_flat: Vec<_> = self.subtrs.Cs.iter().flatten().cloned().collect();

        let (weighted_Cs_base, weighted_Cs_scalar): (Vec<_>, Vec<_>) = Cs_flat
            .iter()
            .enumerate()
            .flat_map(|(i, row)| {
                let beta_power = &powers_of_beta[i];
                let radix = &pp.powers_of_radix;
                row.iter()
                    .enumerate()
                    .map(move |(j, base)| (*base, radix[j] * beta_power))
            })
            .unzip();

        let weighted_Cs_msm = MsmInput::new(weighted_Cs_base, weighted_Cs_scalar)?;
        let weighted_Vs_msm = MsmInput::new(Vs_flat[..n].to_vec(), powers_of_beta.to_vec())?;
        // 另一种得到同一 MSM 的方式：
        // 把 Cs_flat 视为 MSM bases 列表，每个 MSM 配套 scalars `pp.powers_of_radix`，
        // 再用 powers_of_beta 合并；Vs_flat 则是 "single" MSM bases 列表，并使用同一 powers_of_beta 混合。

        // Step 4: 验证 SoK (G1)。
        let ek_g1_affines: Vec<E::G1Affine> = eks.iter().map(|ek| ek.ek).collect();
        let lagr_g1: &[E::G1Affine] = match &pp.pk_range_proof.ck_S.msm_basis {
            SrsBasis::Lagrange { lagr: lagr_g1 } => lagr_g1,
            SrsBasis::PowersOfTau { .. } => {
                bail!("Expected a Lagrange basis, received powers of tau basis instead")
            },
        };
        let hom = hkzg_chunked_elgamal::Homomorphism::<E>::new(
            lagr_g1,
            pp.pk_range_proof.ck_S.xi_1,
            &pp.pp_elgamal,
            &ek_g1_affines,
        );
        let sok_statement = TupleCodomainShape(
            sigma_protocol::homomorphism::TrivialShape(
                self.sharing_proof.range_proof_commitment.0.clone(),
            ),
            chunked_elgamal::CodomainShape {
                chunks: self.subtrs.Cs.clone(),
                randomness: self.subtrs.Rs.clone(),
            },
        );
        let sok_msm_terms =
            hom.msm_terms_for_verify(&sok_statement, &self.sharing_proof.SoK, &sok_cntxt)?;

        // Final step: 合并 MSM terms 并检查 multi-pairing。
        let (_, powers_of_gamma) = sample_field_element_with_powers::<E::ScalarField, _>(3, rng);

        let pok_merged = msm::merge_msm_inputs::<E::G1Affine, _>(&sok_msm_terms, rng)?;
        let g1_inputs = vec![pok_merged, weighted_Cs_msm];
        let merged_g1 = msm::merge_msm_inputs_with_scales::<E::G1Affine>(&g1_inputs, &[
            powers_of_gamma[1],
            E::ScalarField::ONE,
        ])?;
        let combined_G1 =
            E::G1::msm(merged_g1.bases(), merged_g1.scalars()).map_err(|min_len| {
                anyhow::anyhow!(
                    "Failed to compute merged G1 MSM in chunky (bases/scalars min length: {})",
                    min_len
                )
            })?;

        let g2_inputs = vec![ldt_msm_terms, weighted_Vs_msm];
        let merged_g2 = msm::merge_msm_inputs_with_scales(&g2_inputs, &[
            powers_of_gamma[2],
            E::ScalarField::ONE,
        ])?;
        let combined_G2 =
            E::G2::msm(merged_g2.bases(), merged_g2.scalars()).map_err(|min_len| {
                anyhow::anyhow!(
                    "Failed to compute merged G2 MSM in chunky (bases/scalars min length: {})",
                    min_len
                )
            })?;

        let random_scalar_for_dekart: E::ScalarField = sample_field_element(rng);
        let random_scalar_for_ciphertext_check: E::ScalarField = sample_field_element(rng);

        let res = E::multi_pairing(
            dekart_verification_g1_terms
                .into_iter()
                .map(|g| (g * random_scalar_for_dekart).into_affine())
                .chain([
                    (combined_G1 * random_scalar_for_ciphertext_check).into_affine(),
                    (*pp.get_encryption_public_params().message_base()
                        * random_scalar_for_ciphertext_check)
                        .into_affine(),
                ]),
            dekart_verification_g2_terms
                .into_iter()
                .chain([pp.get_commitment_base(), (-combined_G2).into_affine()]),
        );
        if PairingOutput::<E>::ZERO != res {
            bail!("Expected zero during multi-pairing check");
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
