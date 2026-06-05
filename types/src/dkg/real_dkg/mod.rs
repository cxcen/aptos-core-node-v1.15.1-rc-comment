// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 生产 randomness DKG 的 PVSS 实现。
//!
//! RealDKG 使用 dealer epoch 的 validator consensus key 签发 transcript，并为
//! target validator set 的加密公钥生成可验证分享。`aux` 数据中绑定
//! `(epoch, author)`，用于防止 transcript 在不同 epoch 或 dealer 身份间重放。

use crate::{
    dkg::{
        randomness_dkg::{DKGSessionMetadata, DKGTrait, MayHaveRoundingSummary, RoundingSummary},
        real_dkg::rounding::DKGRounding,
    },
    on_chain_config::OnChainRandomnessConfig,
    validator_verifier::{ValidatorConsensusInfo, ValidatorVerifier},
};
use anyhow::{anyhow, bail, ensure, Context};
#[cfg(any(test, feature = "testing"))]
use aptos_crypto::Uniform;
use aptos_crypto::{arkworks::shamir::Reconstructable, bls12381, bls12381::PrivateKey};
use aptos_dkg::{
    pvss,
    pvss::{
        traits::{
            transcript::{Aggregatable, AggregatableTranscript, Aggregated, TranscriptCore},
            Convert, Transcript,
        },
        Player,
    },
};
use fixed::types::U64F64;
use move_core_types::account_address::AccountAddress;
use num_traits::Zero;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
    time::Instant,
};

pub mod rounding;

pub type WTrx = pvss::das::WeightedTranscript;
pub type DkgPP = <WTrx as TranscriptCore>::PublicParameters;
pub type SSConfig = <WTrx as TranscriptCore>::SecretSharingConfig;
pub type EncPK = <WTrx as TranscriptCore>::EncryptPubKey;

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct DKGPvssConfig {
    pub epoch: u64,
    // 随机数生成使用的加权阈值配置。
    pub wconfig: SSConfig,
    // 为 BCS 向后兼容保留，历史上用于 fast path randomness。
    pub fast_wconfig: Option<SSConfig>,
    // DKG public parameters。
    pub pp: DkgPP,
    // target validator 的 DKG 加密公钥。
    pub eks: Vec<EncPK>,
    // 调用方可消费的取整摘要指标。
    #[serde(skip)]
    pub rounding_summary: RoundingSummary,
}

impl PartialEq for DKGPvssConfig {
    fn eq(&self, other: &Self) -> bool {
        (
            self.epoch,
            &self.wconfig,
            &self.fast_wconfig,
            &self.pp,
            &self.eks,
        ) == (
            other.epoch,
            &other.wconfig,
            &other.fast_wconfig,
            &other.pp,
            &other.eks,
        )
    }
}

impl DKGPvssConfig {
    pub fn new(
        epoch: u64,
        wconfig: SSConfig,
        fast_wconfig: Option<SSConfig>,
        pp: DkgPP,
        eks: Vec<EncPK>,
        rounding_summary: RoundingSummary,
    ) -> Self {
        Self {
            epoch,
            wconfig,
            fast_wconfig,
            pp,
            eks,
            rounding_summary,
        }
    }
}

pub fn build_dkg_pvss_config(
    cur_epoch: u64,
    secrecy_threshold: U64F64,
    reconstruct_threshold: U64F64,
    maybe_fast_path_secrecy_threshold: Option<U64F64>,
    next_validators: &[ValidatorConsensusInfo],
) -> DKGPvssConfig {
    let validator_stakes: Vec<u64> = next_validators.iter().map(|vi| vi.voting_power).collect();
    let timer = Instant::now();
    let DKGRounding {
        profile,
        wconfig,
        fast_wconfig,
        rounding_error,
        rounding_method,
    } = DKGRounding::new(
        &validator_stakes,
        secrecy_threshold,
        reconstruct_threshold,
        maybe_fast_path_secrecy_threshold,
    );
    let rounding_time = timer.elapsed();
    let validator_consensus_keys: Vec<bls12381::PublicKey> = next_validators
        .iter()
        .map(|vi| vi.public_key.clone())
        .collect();

    let consensus_keys: Vec<EncPK> = validator_consensus_keys
        .iter()
        .map(|k| k.to_bytes().as_slice().try_into().unwrap())
        .collect::<Vec<_>>();

    let pp = DkgPP::default_with_bls_base();

    let rounding_summary = RoundingSummary {
        method: rounding_method,
        output: profile,
        exec_time: rounding_time,
        error: rounding_error,
    };

    DKGPvssConfig::new(
        cur_epoch,
        wconfig,
        fast_wconfig,
        pp,
        consensus_keys,
        rounding_summary,
    )
}

#[derive(Debug)]
pub struct RealDKG {}

/// Real DKG 的 public parameters。
///
/// 包含 session metadata、按 target validator stake 取整后的 PVSS 配置，以及按
/// dealer validator set 构造的 verifier。
#[derive(Clone, Debug)]
pub struct RealDKGPublicParams {
    pub session_metadata: DKGSessionMetadata,
    pub pvss_config: DKGPvssConfig,
    pub verifier: Arc<ValidatorVerifier>,
}

impl MayHaveRoundingSummary for RealDKGPublicParams {
    fn rounding_summary(&self) -> Option<&RoundingSummary> {
        Some(&self.pvss_config.rounding_summary)
    }
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct Transcripts {
    // main path transcript。
    pub main: WTrx,
    // fast path transcript，为 BCS 序列化兼容保留。
    pub fast: Option<WTrx>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct DealtPubKeyShares {
    // main path 的 dealt public key share。
    pub main: <WTrx as TranscriptCore>::DealtPubKeyShare,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct DealtSecretKeyShares {
    // main path 的 dealt secret key share。
    pub main: <WTrx as TranscriptCore>::DealtSecretKeyShare,
}

impl DKGTrait for RealDKG {
    type DealerPrivateKey = <WTrx as Transcript>::SigningSecretKey;
    type DealerPublicKey = <WTrx as Transcript>::SigningPubKey;
    type DealtPubKeyShare = DealtPubKeyShares;
    type DealtSecret = <WTrx as TranscriptCore>::DealtSecretKey;
    type DealtSecretShare = DealtSecretKeyShares;
    type InputSecret = <WTrx as Transcript>::InputSecret;
    type NewValidatorDecryptKey = <WTrx as TranscriptCore>::DecryptPrivKey;
    type PublicParams = RealDKGPublicParams;
    type Transcript = Transcripts;

    fn new_public_params(dkg_session_metadata: &DKGSessionMetadata) -> RealDKGPublicParams {
        let randomness_config = dkg_session_metadata
            .randomness_config_derived()
            .unwrap_or_else(OnChainRandomnessConfig::default_enabled);
        let secrecy_threshold = randomness_config
            .secrecy_threshold()
            .unwrap_or_else(|| *rounding::DEFAULT_SECRECY_THRESHOLD);
        let reconstruct_threshold = randomness_config
            .reconstruct_threshold()
            .unwrap_or_else(|| *rounding::DEFAULT_RECONSTRUCT_THRESHOLD);
        let maybe_fast_path_secrecy_threshold = randomness_config.fast_path_secrecy_threshold();

        let pvss_config = build_dkg_pvss_config(
            dkg_session_metadata.dealer_epoch,
            secrecy_threshold,
            reconstruct_threshold,
            maybe_fast_path_secrecy_threshold,
            &dkg_session_metadata.target_validator_consensus_infos_cloned(),
        );
        let verifier = ValidatorVerifier::new(dkg_session_metadata.dealer_consensus_infos_cloned());
        RealDKGPublicParams {
            session_metadata: dkg_session_metadata.clone(),
            pvss_config,
            verifier: verifier.into(),
        }
    }

    fn aggregate_input_secret(secrets: Vec<Self::InputSecret>) -> Self::InputSecret {
        secrets
            .into_iter()
            .fold(<WTrx as Transcript>::InputSecret::zero(), |acc, item| {
                acc + item
            })
    }

    fn dealt_secret_from_input(
        pub_params: &Self::PublicParams,
        input: &Self::InputSecret,
    ) -> Self::DealtSecret {
        input.to(&pub_params.pvss_config.pp)
    }

    fn generate_transcript<R: CryptoRng + RngCore>(
        rng: &mut R,
        pub_params: &Self::PublicParams,
        input_secret: &Self::InputSecret,
        my_index: u64,
        sk: &Self::DealerPrivateKey,
        pk: &Self::DealerPublicKey,
    ) -> Self::Transcript {
        let my_index = my_index as usize;
        let my_addr = pub_params.session_metadata.dealer_validator_set[my_index].addr;
        let aux = (pub_params.session_metadata.dealer_epoch, my_addr);

        let wtrx = WTrx::deal(
            &pub_params.pvss_config.wconfig,
            &pub_params.pvss_config.pp,
            sk,
            pk,
            &pub_params.pvss_config.eks,
            input_secret,
            &aux,
            &Player { id: my_index },
            rng,
        );
        Transcripts {
            main: wtrx,
            fast: None,
        }
    }

    /// 执行 `verify_transcript` 不覆盖的额外检查。
    ///
    /// 额外语义：
    /// - block proposal 校验需要 `check_voting_power`，以确认 transcript dealer 集合
    ///   具备足够 voting power；
    /// - peer transcript 校验可设置 `ensures_single_dealer`，确认 transcript 中的
    ///   dealer 集合只包含该 peer。
    fn verify_transcript_extra(
        trx: &Self::Transcript,
        verifier: &ValidatorVerifier,
        checks_voting_power: bool,
        ensures_single_dealer: Option<AccountAddress>,
    ) -> anyhow::Result<()> {
        let all_validator_addrs = verifier.get_ordered_account_addresses();
        let main_trx_dealers = trx.main.get_dealers();
        let mut dealer_set = HashSet::with_capacity(main_trx_dealers.len());
        for dealer in main_trx_dealers.iter() {
            if let Some(dealer_addr) = all_validator_addrs.get(dealer.id) {
                dealer_set.insert(*dealer_addr);
            } else {
                bail!("invalid dealer idx");
            }
        }
        ensure!(main_trx_dealers.len() == dealer_set.len());
        if ensures_single_dealer.is_some() {
            let expected_dealer_set: HashSet<AccountAddress> =
                ensures_single_dealer.into_iter().collect();
            ensure!(expected_dealer_set == dealer_set);
        }

        if checks_voting_power {
            verifier
                .check_voting_power(dealer_set.iter(), true)
                .context("not enough power")?;
        }

        Ok(())
    }

    /// 注意：VM 中会调用该 transcript 校验。
    fn verify_transcript(
        params: &Self::PublicParams,
        trx: &Self::Transcript,
    ) -> anyhow::Result<()> {
        // 先确认 transcript 中的 dealer index 均落在 dealer validator set 范围内。
        let dealers = trx
            .main
            .get_dealers()
            .iter()
            .map(|player| player.id)
            .collect::<Vec<usize>>();
        let num_validators = params.session_metadata.dealer_validator_set.len();
        ensure!(
            dealers.iter().all(|id| *id < num_validators),
            "real_dkg::verify_transcript failed with invalid dealer index."
        );

        let all_eks = params.pvss_config.eks.clone();

        let addresses = params.verifier.get_ordered_account_addresses();
        let dealers_addresses = dealers
            .iter()
            .filter_map(|&pos| addresses.get(pos))
            .cloned()
            .collect::<Vec<_>>();

        let spks = dealers_addresses
            .iter()
            .filter_map(|author| params.verifier.get_public_key(author))
            .collect::<Vec<_>>();

        let aux = dealers_addresses
            .iter()
            .map(|address| (params.pvss_config.epoch, address))
            .collect::<Vec<_>>();

        trx.main.verify(
            &params.pvss_config.wconfig,
            &params.pvss_config.pp,
            &spks,
            &all_eks,
            &aux,
        )?;

        Ok(())
    }

    fn aggregate_transcripts(
        params: &Self::PublicParams,
        accumulator: &mut Self::Transcript,
        element: Self::Transcript,
    ) {
        let mut agg = accumulator.main.to_aggregated();
        agg.aggregate_with(&params.pvss_config.wconfig, &element.main)
            .expect("Transcript aggregation failed");
        accumulator.main = agg.normalize(); // TODO: 后续可更新 normalize 策略。
        accumulator.fast = None;
    }

    fn decrypt_secret_share_from_transcript(
        pub_params: &Self::PublicParams,
        trx: &Self::Transcript,
        player_idx: u64,
        dk: &Self::NewValidatorDecryptKey,
    ) -> anyhow::Result<(Self::DealtSecretShare, Self::DealtPubKeyShare)> {
        let (sk, pk) = trx.main.decrypt_own_share(
            &pub_params.pvss_config.wconfig,
            &Player {
                id: player_idx as usize,
            },
            dk,
            &pub_params.pvss_config.pp,
        );
        Ok((DealtSecretKeyShares { main: sk }, DealtPubKeyShares {
            main: pk,
        }))
    }

    // 仅测试使用的 secret 重构函数。
    fn reconstruct_secret_from_shares(
        pub_params: &Self::PublicParams,
        input_player_share_pairs: Vec<(u64, Self::DealtSecretShare)>,
    ) -> anyhow::Result<Self::DealtSecret> {
        let player_share_pairs: Vec<_> = input_player_share_pairs
            .into_iter()
            .map(|(x, y)| (Player { id: x as usize }, y.main))
            .collect();
        let reconstructed_secret = <WTrx as TranscriptCore>::DealtSecretKey::reconstruct(
            &pub_params.pvss_config.wconfig,
            &player_share_pairs,
        )
        .unwrap();
        Ok(reconstructed_secret)
    }

    fn get_dealers(transcript: &Self::Transcript) -> BTreeSet<u64> {
        transcript
            .main
            .get_dealers()
            .into_iter()
            .map(|x| x.id as u64)
            .collect()
    }
}

impl RealDKG {
    #[cfg(any(test, feature = "testing"))]
    pub fn sample_secret_and_generate_transcript<R: CryptoRng + RngCore>(
        rng: &mut R,
        pub_params: &<RealDKG as DKGTrait>::PublicParams,
        my_index: u64,
        sk: &<RealDKG as DKGTrait>::DealerPrivateKey,
        pk: &<RealDKG as DKGTrait>::DealerPublicKey,
    ) -> <RealDKG as DKGTrait>::Transcript {
        let secret = <RealDKG as DKGTrait>::InputSecret::generate(rng);
        Self::generate_transcript(rng, pub_params, &secret, my_index, sk, pk)
    }

    /// 同一个 dealer 出两份分享并聚合 transcript，仅用于测试。
    #[cfg(any(test, feature = "testing"))]
    pub fn deal_twice_and_aggregate<R: CryptoRng + RngCore>(
        rng: &mut R,
        pub_params: &<RealDKG as DKGTrait>::PublicParams,
        my_index: u64,
        sk: &<RealDKG as DKGTrait>::DealerPrivateKey,
        pk: &<RealDKG as DKGTrait>::DealerPublicKey,
    ) -> <RealDKG as DKGTrait>::Transcript {
        let secret_0 = <RealDKG as DKGTrait>::InputSecret::generate(rng);
        let mut trx_0 = Self::generate_transcript(rng, pub_params, &secret_0, my_index, sk, pk);
        let secret_1 = <RealDKG as DKGTrait>::InputSecret::generate(rng);
        let trx_1 = Self::generate_transcript(rng, pub_params, &secret_1, my_index, sk, pk);
        Self::aggregate_transcripts(pub_params, &mut trx_0, trx_1);
        assert_eq!(2, trx_0.main.get_dealers().len());
        trx_0
    }
}
pub fn maybe_dk_from_bls_sk(
    sk: &PrivateKey,
) -> anyhow::Result<<WTrx as TranscriptCore>::DecryptPrivKey> {
    let mut bytes = sk.to_bytes(); // in big-endian
    bytes.reverse();
    <WTrx as TranscriptCore>::DecryptPrivKey::try_from(bytes.as_slice())
        .map_err(|e| anyhow!("dk_from_bls_sk failed with dk deserialization error: {e}"))
}
