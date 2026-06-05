// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::chunked_elgamal_pp::PublicParameters;
use crate::{
    dlog::bsgs,
    pvss::chunky::chunks,
    sigma_protocol,
    sigma_protocol::homomorphism::{self, fixed_base_msms, EntrywiseMap},
    Scalar,
};
use anyhow::{anyhow, ensure, Result};
use aptos_crypto::arkworks::{self, msm::MsmInput, random::sample_field_element};
use aptos_crypto_derive::SigmaProtocolWitness;
use ark_ec::CurveGroup;
use ark_ff::PrimeField;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Write,
};
use ark_std::fmt::Debug;
use std::ops::Sub;

pub const DST: &[u8; 31] = b"APTOS_CHUNKED_ELGAMAL_SIGMA_DST"; // sigma protocol Fiat-Shamir challenge 使用的 DST。

/// 形式化地说，给定：
/// - `G_1, H_1` ∈ G₁，即 group generators。
/// - `ek_i` ∈ G₁，即每个 player 的 encryption key。
/// - `z_i,j` ∈ Scalar<E>，来自 plaintext scalar `z_i` 的 chunk 向量。
/// - `r_j` ∈ Scalar<E>，对应第 `j` 个 share/weight level 的 chunk randomness。
///
/// homomorphism 将输入 `[z_i,j]` 和 randomness `[r_j]` 映射到下列 codomain elements：
///
/// ```text
/// C_i,j = G_1 * z_i,j + ek_i * r_j
/// R_j  = H_1 * r_j
/// ```
///
/// `C_i,j` 表示 plaintext 的 chunked homomorphic encryption，`R_j` 携带对应 randomness
/// contribution。该关系只绑定局部 ciphertext 数学等式；调用方仍需保证 player index、
/// 权重展开、`eks`、`ell` 和 public parameters 一致。
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(non_snake_case)]
pub struct Homomorphism<'a, C: CurveGroup> {
    pub pp: &'a PublicParameters<C>, // 参数较小，复制引用即可。
    pub eks: &'a [C::Affine],        // TODO: 是否命名为 EKs。
}

// `Homomorphism` 持有引用而不是 owned values，因此需要手写 `CanonicalSerialize`。
impl<'a, C: CurveGroup> CanonicalSerialize for Homomorphism<'a, C> {
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        self.pp.G.serialize_with_mode(&mut writer, compress)?;
        self.pp.H.serialize_with_mode(&mut writer, compress)?;
        for ek in self.eks {
            ek.serialize_with_mode(&mut writer, compress)?;
        }
        Ok(())
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        self.pp.G.serialized_size(compress)
            + self.pp.H.serialized_size(compress)
            + self
                .eks
                .iter()
                .map(|ek| ek.serialized_size(compress))
                .sum::<usize>()
    }
}

/// 作为 `CodomainShape<T>` 使用的结构；同样的 layout 也适用于 `Witness`。
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct CodomainShape<T: CanonicalSerialize + CanonicalDeserialize + Clone> {
    pub chunks: Vec<Vec<Vec<T>>>, // 根据 T 的不同，可以是 chunked ciphertexts 或对应 MSM 表示。
    pub randomness: Vec<Vec<T>>,  // 同理，根据 T 表示 randomness component 或其 MSM 表示。
}

// Witness shape 恰好与 CodomainShape 相同，这主要是实现巧合。
// 若写成 `type Witness = CodomainShape<Scalar<E>>`，后续需要为 CodomainShape<T> 派生
// SigmaProtocolWitness，且会引入 `T` 被当作 Pairing 的问题，因此这里单独定义。
#[derive(
    SigmaProtocolWitness, CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq,
)]
pub struct Witness<F: PrimeField> {
    pub plaintext_chunks: Vec<Vec<Vec<Scalar<F>>>>,
    pub plaintext_randomness: Vec<Vec<Scalar<F>>>, // 最多 max_weight 行，每行 randomness 用于加密一个 chunk 向量。
}

#[allow(non_snake_case)]
impl<C: CurveGroup> homomorphism::Trait for Homomorphism<'_, C> {
    type Codomain = CodomainShape<C>;
    type CodomainNormalized = CodomainShape<C::Affine>;
    type Domain = Witness<C::ScalarField>;

    fn apply(&self, input: &Self::Domain) -> Result<Self::Codomain> {
        // 取出 batch multiplication 预处理表。
        let G_table = &*self.pp.G_table;
        let H_table = &*self.pp.H_table;

        // 1. 计算 C_{i,j,k} = z_{i,j,k} * G + r_{j,k} * ek_i。
        //    其中 i 是 player，j 是 share index（对应 weight level），k 是 chunk。

        // 1a. 将所有 z_{i,j,k} 与 G 做 batch multiplication。
        let all_z_chunks: Vec<C::ScalarField> = input
            .plaintext_chunks
            .iter()
            .flatten()
            .flatten()
            .map(|scalar| scalar.0)
            .collect();
        let G_mults = arkworks::batch_mul(G_table, &all_z_chunks);

        // 1b. 对每个 player i 和 share j，计算所有 chunks k 的 r_{j,k} * ek_i。
        //     TODO: 可考虑为每个 ek_i 也建立预处理表。
        //     share index j 直接对应 plaintext_randomness 中的 weight level index。
        let mut chunks_result = Vec::new();
        let mut G_idx = 0;

        for (player_idx, player_chunks) in input.plaintext_chunks.iter().enumerate() {
            let mut player_Cs = Vec::new();
            let ek: C = self.eks[player_idx].into();
            for (share_idx, share_chunks) in player_chunks.iter().enumerate() {
                // share_idx 对应 plaintext_randomness 中的 weight level index。
                let r_chunks = &input.plaintext_randomness[share_idx];

                // 为每个 chunk k 计算 r_{j,k} * ek_i。
                // 这里一个 base (ek_i) 对应多个 scalars，因此逐项计算。

                // 合并得到 C_{i,j,k} = z_{i,j,k} * G + r_{j,k} * ek_i。
                let mut share_Cs = Vec::new();
                for k in 0..share_chunks.len() {
                    let ek_mult = ek * r_chunks[k].0;
                    share_Cs.push(G_mults[G_idx] + ek_mult);
                    G_idx += 1;
                }
                player_Cs.push(share_Cs);
            }
            chunks_result.push(player_Cs);
        }

        // 2. 为所有 weight levels j 和 chunks k 计算 R_{j,k} = r_{j,k} * H。
        let all_r_chunks: Vec<C::ScalarField> = input
            .plaintext_randomness
            .iter()
            .flatten()
            .map(|scalar| scalar.0)
            .collect();
        let H_mults = arkworks::batch_mul(H_table, &all_r_chunks);

        // 3. 将 R 结果收集为与 plaintext_randomness 匹配的 nested structure。
        let mut randomness_result = Vec::new();
        let mut H_idx = 0;
        for r_row in &input.plaintext_randomness {
            let mut R_row = Vec::new();
            for _ in r_row {
                R_row.push(H_mults[H_idx]);
                H_idx += 1;
            }
            randomness_result.push(R_row);
        }

        Ok(CodomainShape {
            chunks: chunks_result,
            randomness: randomness_result,
        })
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        <Homomorphism<C> as fixed_base_msms::Trait>::normalize_output(value)
    }
}

impl<T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq> EntrywiseMap<T>
    for CodomainShape<T>
{
    type Output<U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq> =
        CodomainShape<U>;

    fn try_map<U, E, F>(self, mut f: F) -> Result<Self::Output<U>, E>
    where
        F: FnMut(T) -> Result<U, E>,
        U: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq,
    {
        let chunks = self
            .chunks
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|inner_row| {
                        inner_row
                            .into_iter()
                            .map(&mut f)
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;

        let randomness = self
            .randomness
            .into_iter()
            .map(|inner_vec| {
                inner_vec
                    .into_iter()
                    .map(&mut f)
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(CodomainShape { chunks, randomness })
    }
}

impl<T: CanonicalSerialize + CanonicalDeserialize + Clone> IntoIterator for CodomainShape<T> {
    type IntoIter = std::vec::IntoIter<T>;
    type Item = T;

    fn into_iter(self) -> Self::IntoIter {
        let mut combined: Vec<T> = self.chunks.into_iter().flatten().flatten().collect();
        combined.extend(self.randomness.into_iter().flatten());
        combined.into_iter()
    }
}

// 给定 chunked scalar [z_j] 和 randomness vector [r_j]，返回 C_j = z_j * G_1 + r_j * ek
// 的 MSM terms，因此每项形如 [(G_1, ek), (z_j, r_j)]_j。
fn chunks_msm_terms<C: CurveGroup>(
    pp: &PublicParameters<C>,
    ek: C::Affine,
    chunks: &[Scalar<C::ScalarField>],
    correlated_randomness: &[Scalar<C::ScalarField>],
) -> Result<Vec<MsmInput<C::Affine, C::ScalarField>>> {
    ensure!(
        chunks.len() == correlated_randomness.len(),
        "chunks length {} does not match correlated_randomness length {}",
        chunks.len(),
        correlated_randomness.len()
    );
    Ok(chunks
        .iter()
        .zip(correlated_randomness.iter())
        .map(|(&z_ij, &r_j)| MsmInput {
            bases: vec![pp.G, ek],
            scalars: vec![z_ij.0, r_j.0],
        })
        .collect())
}

// 给定 chunked scalar 向量 [[z_j]] 和 randomness 向量 [[r_j]]，返回二维 MSM terms。
// weighted PVSS 中每个 player 会获得多个 chunk 向量，因此使用该形状。
pub fn chunks_vec_msm_terms<C: CurveGroup>(
    pp: &PublicParameters<C>,
    ek: C::Affine,
    chunks_vec: &[Vec<Scalar<C::ScalarField>>],
    correlated_randomness_vec: &[Vec<Scalar<C::ScalarField>>],
) -> Result<Vec<Vec<MsmInput<C::Affine, C::ScalarField>>>> {
    ensure!(
        chunks_vec.len() == correlated_randomness_vec.len(),
        "chunks_vec length {} does not match correlated_randomness_vec length {}",
        chunks_vec.len(),
        correlated_randomness_vec.len()
    );
    chunks_vec
        .iter()
        .zip(correlated_randomness_vec.iter())
        .map(|(chunks, correlated_randomness)| {
            chunks_msm_terms::<C>(pp, ek, chunks, correlated_randomness)
        })
        .collect()
}

#[allow(non_snake_case)]
impl<'a, C: CurveGroup> fixed_base_msms::Trait for Homomorphism<'a, C> {
    type Base = C::Affine;
    type CodomainShape<T>
        = CodomainShape<T>
    where
        T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;
    type MsmOutput = C;
    type Scalar = C::ScalarField;

    fn msm_terms(
        &self,
        input: &Self::Domain,
    ) -> Result<Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>> {
        ensure!(
            input.plaintext_chunks.len() <= self.eks.len(),
            "plaintext_chunks length {} exceeds encryption keys length {}",
            input.plaintext_chunks.len(),
            self.eks.len()
        );
        // C_{i,j} = z_{i,j} * G_1 + r_j * ek[i]。
        // 对每个 player i，z_i 的长度等于该 player 权重；只使用 plaintext_randomness 的前
        // z_i.len() 行，其中第 j 行对应该 player 的第 j 个 share。
        let Cs = input
            .plaintext_chunks
            .iter()
            .enumerate()
            .map(|(i, z_i)| {
                // 这里 `i` 是 player id；上方边界检查保证 self.eks[i] 有效。
                ensure!(
                    input.plaintext_randomness.len() >= z_i.len(),
                    "plaintext_randomness has {} rows but need {} for player {}",
                    input.plaintext_randomness.len(),
                    z_i.len(),
                    i
                );
                let randomness_slice = &input.plaintext_randomness[0..z_i.len()];
                chunks_vec_msm_terms::<C>(self.pp, self.eks[i], z_i, randomness_slice)
            })
            .collect::<Result<Vec<_>>>()?;

        // R_j = r_j * H_1。
        let Rs = input
            .plaintext_randomness
            .iter()
            .map(|inner_vec| {
                inner_vec
                    .iter()
                    .map(|&r_j| MsmInput {
                        bases: vec![self.pp.H],
                        scalars: vec![r_j.0],
                    })
                    .collect()
            })
            .collect();

        Ok(CodomainShape {
            chunks: Cs,
            randomness: Rs,
        })
    }

    fn msm_eval(input: MsmInput<Self::Base, Self::Scalar>) -> Result<Self::MsmOutput> {
        C::msm(input.bases(), input.scalars())
            .map_err(|e| anyhow!("MSM failed: length mismatch (min length {})", e))
    }

    fn batch_normalize(msm_output: Vec<Self::MsmOutput>) -> Vec<Self::Base> {
        C::normalize_batch(&msm_output)
    }
}

impl<'a, C: CurveGroup> sigma_protocol::CurveGroupTrait for Homomorphism<'a, C> {
    type Group = C;

    fn dst(&self) -> Vec<u8> {
        let mut result = b"WEIGHTED_".to_vec();
        result.extend(DST);
        result
    }
}

pub fn correlated_randomness<F, R>(
    rng: &mut R,
    radix: u64,
    num_chunks: usize,
    target_sum: &F,
) -> Vec<F>
where
    F: PrimeField, // 这里需要 `PrimeField`，因为会调用 `sample_field_element()`。
    R: rand_core::RngCore + rand_core::CryptoRng,
{
    let mut r_vals = vec![F::zero(); num_chunks];
    let mut remaining = *target_sum;
    let radix_f = F::from(radix);
    let mut cur_base = radix_f;

    for i in 1..num_chunks {
        r_vals[i] = sample_field_element(rng);
        remaining -= r_vals[i] * cur_base;
        cur_base *= radix_f;
    }
    r_vals[0] = remaining;

    r_vals
}

pub fn num_chunks_per_scalar<F: PrimeField>(ell: usize) -> usize {
    (F::MODULUS_BIT_SIZE as usize).div_ceil(ell)
}

/// 使用对应 committed randomness 和 decryption key 解密一组 chunked ciphertexts。
///
/// # 参数
/// - `Cs_rows`: vector slice，每个 inner vector 包含一个 scalar 的 chunks。
/// - `Rs_rows`: 与 `Cs_rows` 同形状的 vector slice，包含对应 committed randomness。
/// - `dk`: 当前 player 的 decryption key。
/// - `pp`: public parameters，提供 group generator。
/// - `table`: 预计算 BSGS table，用于恢复每个 chunk 的离散对数。
/// - `ell`: 拆分和重构 chunks 使用的 bit 宽。
///
/// # 返回
/// 解密得到的 scalars。若 dlog table/range 与 ciphertext 不匹配会 panic；调用方必须保证
/// table range 覆盖聚合后的最大 chunk 值。
#[allow(non_snake_case)]
pub fn decrypt_chunked_scalars<C: CurveGroup>(
    Cs_rows: &[Vec<C::Affine>],
    Rs_rows: &[Vec<C::Affine>],
    dk: &C::ScalarField,
    _pp: &PublicParameters<C>,
    table: &crate::dlog::table::BabyStepTable<C::Affine>,
    table_dlog_range_bound: u64,
    ell: usize,
) -> Vec<C::ScalarField> {
    let mut decrypted_scalars = Vec::with_capacity(Cs_rows.len());

    for (row, Rs_row) in Cs_rows.iter().zip(Rs_rows.iter()) {
        // 对每个 chunk 计算 C - d_k * R。
        let exp_chunks: Vec<C> = row
            .iter()
            .zip(Rs_row.iter())
            .map(|(C_ij, &R_j)| C_ij.sub(R_j * *dk))
            .collect();

        // 通过 BSGS 恢复 plaintext chunks。
        let chunk_values: Vec<_> = bsgs::dlog_vec(table, &exp_chunks, table_dlog_range_bound)
            .expect("dlog_vec failed")
            .into_iter()
            .map(|x| C::ScalarField::from(x))
            .collect();

        // 将 chunks 转回 scalar。
        let recovered = chunks::le_chunks_to_scalar(ell, &chunk_values);

        decrypted_scalars.push(recovered);
    }

    decrypted_scalars
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dlog, pvss::chunky::chunks, sigma_protocol::homomorphism::Trait as _};
    use aptos_crypto::{
        arkworks::{random::sample_field_elements, shamir::ShamirThresholdConfig},
        weighted_config::WeightedConfig,
    };
    use ark_ec::CurveGroup;
    use rand::thread_rng;

    fn test_correlated_randomness_generic<F: PrimeField>() {
        let mut rng = thread_rng();
        let target_sum = F::one();
        let radix: u64 = 4;
        let num_chunks: usize = 8;

        let coefs = correlated_randomness(&mut rng, radix, num_chunks, &target_sum);

        // 计算实际和：Σ coef[i] * radix^i。
        let actual_sum: F = (0..num_chunks)
            .map(|i| coefs[i] * F::from(radix.pow(i as u32)))
            .sum();

        assert_eq!(target_sum, actual_sum);
    }

    #[test]
    fn test_correlated_randomness_bn254() {
        use ark_bn254::Fr;
        test_correlated_randomness_generic::<Fr>();
    }

    fn prepare_chunked_witness<F: PrimeField>(
        sc: WeightedConfig<ShamirThresholdConfig<F>>,
        ell: usize,
    ) -> (Vec<F>, Witness<F>, usize, usize) {
        let mut rng = thread_rng();

        // 1. 生成随机值。
        let zs = sample_field_elements(sc.get_total_weight(), &mut rng);

        // 2. 计算 chunk 数量。
        let number_of_chunks = num_chunks_per_scalar::<F>(ell);

        // 3. 生成 correlated randomness。
        let rs: Vec<Vec<F>> = (0..sc.get_max_weight())
            .map(|_| correlated_randomness(&mut rng, 1 << ell, number_of_chunks, &F::ZERO))
            .collect();

        // 4. 将 values 转成 little-endian chunks。
        let chunked_values: Vec<Vec<F>> = zs
            .iter()
            .map(|z| chunks::scalar_to_le_chunks(ell, z))
            .collect();

        // 5. 构造 witness。
        let witness = Witness {
            plaintext_chunks: sc.group_by_player(&Scalar::vecvec_from_inner(chunked_values)),
            plaintext_randomness: Scalar::vecvec_from_inner(rs),
        };

        (zs, witness, ell, number_of_chunks)
    }

    #[allow(non_snake_case)]
    fn test_decrypt_roundtrip<C: CurveGroup>() {
        // 2-out-of-3，权重为 2 和 1。
        let sc =
            WeightedConfig::<ShamirThresholdConfig<C::ScalarField>>::new(2, vec![2, 1]).unwrap();

        let (zs, witness, radix_exponent, _num_chunks) =
            prepare_chunked_witness::<C::ScalarField>(sc, 16);

        // 6. 初始化 homomorphism。
        let pp: PublicParameters<C> = PublicParameters::new(3);
        let dks: Vec<C::ScalarField> = sample_field_elements(2, &mut thread_rng());

        let hom = Homomorphism::<C> {
            pp: &pp,
            eks: &C::normalize_batch(&[pp.H * dks[0], pp.H * dks[1]]), // 2 players
        };

        // 7. 应用 homomorphism，得到 chunked ciphertexts。
        let CodomainShape::<C> {
            chunks: Cs,
            randomness: Rs,
        } = hom.apply(&witness).expect("apply");

        // 8. 构造 baby-step giant-step table，用于计算离散对数。
        let table = dlog::table::BabyStepTable::new(pp.G, 1 << (radix_exponent / 2));

        // 9. 解密每个 ciphertext 并重构 plaintext。
        // TODO: 应改为调用内置 helper。
        let mut decrypted_scalars = Vec::new();
        for player_id in 0..Cs.len() {
            // 将 projective Cs[player_id] 转成 affine。
            let Cs_player_affine: Vec<Vec<C::Affine>> = Cs[player_id]
                .iter()
                .map(|row| {
                    let proj_vec: Vec<C> = row.to_vec();
                    C::normalize_batch(&proj_vec)
                })
                .collect();

            // 将 projective Rs 转成 affine。
            let Rs_affine: Vec<Vec<C::Affine>> = Rs
                .iter()
                .map(|row| {
                    let proj_vec: Vec<C> = row.to_vec();
                    C::normalize_batch(&proj_vec)
                })
                .collect();

            let decrypted_for_player = decrypt_chunked_scalars(
                &Cs_player_affine,
                &Rs_affine,
                &dks[player_id],
                &pp,
                &table,
                1 << radix_exponent, // 本测试没有聚合。TODO: crate 内应覆盖聚合后解密，目前似乎只在 fptx_smoke 测试中覆盖。
                radix_exponent,
            );

            decrypted_scalars.extend(decrypted_for_player);
        }

        // 10. 比较解密 scalars 与原始 plaintexts。
        for (i, (orig, recovered)) in zs.iter().zip(decrypted_scalars.iter()).enumerate() {
            assert_eq!(
                orig, recovered,
                "Decrypted plaintext {} does not match original",
                i
            );
        }
    }

    #[test]
    fn test_decrypt_roundtrip_bn254() {
        test_decrypt_roundtrip::<ark_bn254::G1Projective>();
    }
}
