// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pvss::{
    chunky::{
        PublicParameters, SignedWeightedTranscript, SignedWeightedTranscriptv2,
        UnsignedWeightedTranscript, UnsignedWeightedTranscriptv2,
    },
    traits::{
        transcript::{Transcript, TranscriptCore, WithMaxNumShares},
        Convert, HasEncryptionPublicParams,
    },
    Player, ThresholdConfigBlstrs,
};
use aptos_crypto::{
    arkworks::shamir::Reconstructable,
    traits::{self, TSecretSharingConfig as _, ThresholdConfig as _},
    weighted_config::{WeightedConfig, WeightedConfigArkworks},
    SigningKey, Uniform,
};
use ark_ec::pairing::Pairing;
use ark_ff::{FftField, Fp, FpConfig};
use num_traits::Zero;
use rand::{prelude::ThreadRng, thread_rng};
use rand_core::{CryptoRng, RngCore};
use serde::Serialize;
use std::ops::AddAssign;

/// 表示 dealer 在 PVSS transcript 签名中不携带任何 auxiliary data 的标记类型。
#[derive(Clone, Serialize)]
pub struct NoAux;

/// 测试和 benchmark 中执行 deal 所需参数的集合。
///
/// 该结构把 public parameters、签名密钥、加密/解密密钥、输入 secret 以及聚合后的 dealt key
/// 放在一起，便于同一测试场景复用；它不表示线上 DKG 持久状态。
pub struct DealingArgs<T: Transcript> {
    pub pp: T::PublicParameters,
    pub ssks: Vec<T::SigningSecretKey>,
    pub spks: Vec<T::SigningPubKey>,
    pub dks: Vec<T::DecryptPrivKey>,
    pub eks: Vec<T::EncryptPubKey>,
    pub iss: Vec<T::InputSecret>,
    pub s: T::InputSecret,
    pub dsk: T::DealtSecretKey,
    pub dpk: T::DealtPubKey,
}

/// 根据 `n` 个 players 的 sharing configuration 生成测试 deal 所需材料。
///
/// 返回的 `DealingArgs` 包括 public parameters、`n` 个 signing SK/PK、`n` 个 decryption
/// SK、`n` 个 encryption PK、`n` 个 input secrets（`iss`），以及由 `sum_i iss[i]`
/// 得到的聚合 dealt secret/public key。该 helper 只服务测试和 benchmark 中快速生成并验证
/// transcript；生产协议中的密钥分发和 transcript 聚合由调用方负责。
pub fn setup_dealing<T: Transcript, R: RngCore + CryptoRng>(
    sc: &T::SecretSharingConfig,
    ell: Option<usize>,
    mut rng: &mut R,
) -> DealingArgs<T> {
    println!(
        "Setting up dealing for {} PVSS, with {} and bit-size {:?} (and some elliptic curve)",
        T::scheme_name(),
        sc,
        ell
    );

    let pp = match ell {
        None => {
            T::PublicParameters::with_max_num_shares(sc.get_total_num_shares().try_into().unwrap())
        },
        Some(bit_size) => T::PublicParameters::with_max_num_shares_and_bit_size(
            sc.get_total_num_shares().try_into().unwrap(),
            bit_size,
        ),
    };

    let (ssks, spks, dks, eks, iss, s, dsk, dpk) =
        generate_keys_and_secrets::<T, R>(sc, &pp, &mut rng);

    DealingArgs {
        pp,
        ssks,
        spks,
        dks,
        eks,
        iss,
        s,
        dsk,
        dpk,
    }
}

// TODO: 目前还不是 dead code，但后续可以考虑合并或删除。
pub fn setup_dealing_weighted<
    F: FftField,
    T: Transcript<SecretSharingConfig = WeightedConfigArkworks<F>>,
    R: rand_core::RngCore + rand_core::CryptoRng,
>(
    sc: &T::SecretSharingConfig,
    mut rng: &mut R,
) -> DealingArgs<T> {
    println!(
        "Setting up weighted dealing for {} PVSS, with {}",
        T::scheme_name(),
        sc
    );

    let pp = T::PublicParameters::with_max_num_shares(sc.get_total_weight().try_into().unwrap());

    let (ssks, spks, dks, eks, iss, s, dsk, dpk) =
        generate_keys_and_secrets::<T, R>(sc, &pp, &mut rng);

    DealingArgs {
        pp,
        ssks,
        spks,
        dks,
        eks,
        iss,
        s,
        dsk,
        dpk,
    }
}

/// 为两个 unsigned chunky transcript variant（v1 和 v2）同时准备 dealing 参数。
///
/// public parameters（包括 table 和 dekart 参数）只创建一次并复用；keys 和 secrets 因具体 key
/// 类型不可 clone，需要分别为两个 variant 生成。
pub fn setup_dealing_chunky_both<const N: usize, P, E, R>(
    sc: &WeightedConfigArkworks<E::ScalarField>,
    ell: Option<usize>,
    rng: &mut R,
) -> (
    DealingArgs<UnsignedWeightedTranscript<E>>,
    DealingArgs<UnsignedWeightedTranscriptv2<E>>,
)
where
    P: FpConfig<N>,
    E: Pairing<ScalarField = Fp<P, N>>,
    R: RngCore + CryptoRng,
{
    let bit_size_msg = match ell {
        Some(b) => format!(" and bit-size {b}"),
        None => String::new(),
    };
    println!(
        "Setting up dealing for both chunky PVSSs (shared PP), with {}{bit_size_msg}",
        sc
    );
    let n = sc.get_total_weight().try_into().unwrap();
    let pp = match ell {
        None => PublicParameters::<E>::with_max_num_shares(n),
        Some(bit_size) => PublicParameters::<E>::with_max_num_shares_and_bit_size(n, bit_size),
    };
    let (ssks1, spks1, dks1, eks1, iss1, s1, dsk1, dpk1) =
        generate_keys_and_secrets::<UnsignedWeightedTranscript<E>, R>(sc, &pp, rng);
    let d1 = DealingArgs {
        pp: pp.clone(),
        ssks: ssks1,
        spks: spks1,
        dks: dks1,
        eks: eks1,
        iss: iss1,
        s: s1,
        dsk: dsk1,
        dpk: dpk1,
    };
    let (ssks2, spks2, dks2, eks2, iss2, s2, dsk2, dpk2) =
        generate_keys_and_secrets::<UnsignedWeightedTranscriptv2<E>, R>(sc, &pp, rng);
    let d2 = DealingArgs {
        pp,
        ssks: ssks2,
        spks: spks2,
        dks: dks2,
        eks: eks2,
        iss: iss2,
        s: s2,
        dsk: dsk2,
        dpk: dpk2,
    };
    (d1, d2)
}

/// 使用预先构造的 public parameters，为四种 chunky weighted transcript variant 准备 dealing 参数。
///
/// 覆盖 unsigned v1/v2 和 signed v1/v2。预构造参数适合在多个配置间复用同一个 dlog table，
/// 减少测试和 benchmark 的 setup 成本。
pub fn setup_dealing_chunky_all_four_with_pp<const N: usize, P, E, R>(
    sc: &WeightedConfigArkworks<E::ScalarField>,
    pp: &PublicParameters<E>,
    rng: &mut R,
) -> (
    DealingArgs<UnsignedWeightedTranscript<E>>,
    DealingArgs<UnsignedWeightedTranscriptv2<E>>,
    DealingArgs<SignedWeightedTranscript<E>>,
    DealingArgs<SignedWeightedTranscriptv2<E>>,
)
where
    P: FpConfig<N>,
    E: Pairing<ScalarField = Fp<P, N>>,
    R: RngCore + CryptoRng,
{
    let (ssks1, spks1, dks1, eks1, iss1, s1, dsk1, dpk1) =
        generate_keys_and_secrets::<UnsignedWeightedTranscript<E>, R>(sc, pp, rng);
    let d1 = DealingArgs {
        pp: pp.clone(),
        ssks: ssks1,
        spks: spks1,
        dks: dks1,
        eks: eks1,
        iss: iss1,
        s: s1,
        dsk: dsk1,
        dpk: dpk1,
    };
    let (ssks2, spks2, dks2, eks2, iss2, s2, dsk2, dpk2) =
        generate_keys_and_secrets::<UnsignedWeightedTranscriptv2<E>, R>(sc, pp, rng);
    let d2 = DealingArgs {
        pp: pp.clone(),
        ssks: ssks2,
        spks: spks2,
        dks: dks2,
        eks: eks2,
        iss: iss2,
        s: s2,
        dsk: dsk2,
        dpk: dpk2,
    };
    let (ssks3, spks3, dks3, eks3, iss3, s3, dsk3, dpk3) =
        generate_keys_and_secrets::<SignedWeightedTranscript<E>, R>(sc, pp, rng);
    let d3 = DealingArgs {
        pp: pp.clone(),
        ssks: ssks3,
        spks: spks3,
        dks: dks3,
        eks: eks3,
        iss: iss3,
        s: s3,
        dsk: dsk3,
        dpk: dpk3,
    };
    let (ssks4, spks4, dks4, eks4, iss4, s4, dsk4, dpk4) =
        generate_keys_and_secrets::<SignedWeightedTranscriptv2<E>, R>(sc, pp, rng);
    let d4 = DealingArgs {
        pp: pp.clone(),
        ssks: ssks4,
        spks: spks4,
        dks: dks4,
        eks: eks4,
        iss: iss4,
        s: s4,
        dsk: dsk4,
        dpk: dpk4,
    };
    (d1, d2, d3, d4)
}

pub fn generate_keys_and_secrets<T: Transcript, R: rand_core::RngCore + rand_core::CryptoRng>(
    sc: &T::SecretSharingConfig,
    pp: &T::PublicParameters,
    rng: &mut R,
) -> (
    Vec<T::SigningSecretKey>,
    Vec<T::SigningPubKey>,
    Vec<T::DecryptPrivKey>,
    Vec<T::EncryptPubKey>,
    Vec<T::InputSecret>,
    T::InputSecret,
    <T as TranscriptCore>::DealtSecretKey,
    <T as TranscriptCore>::DealtPubKey,
) {
    let ssks = (0..sc.get_total_num_players())
        .map(|_| T::SigningSecretKey::generate(rng))
        .collect::<Vec<_>>();
    let spks = ssks
        .iter()
        .map(|ssk| ssk.verifying_key())
        .collect::<Vec<_>>();

    let dks = (0..sc.get_total_num_players())
        .map(|_| T::DecryptPrivKey::generate(rng))
        .collect::<Vec<_>>();
    let eks = dks
        .iter()
        .map(|dk| dk.to(&pp.get_encryption_public_params()))
        .collect::<Vec<_>>();

    let iss = (0..sc.get_total_num_players())
        .map(|_| T::InputSecret::generate(rng))
        .collect::<Vec<_>>();

    let mut aggregated_secret = T::InputSecret::zero();
    for is in &iss {
        aggregated_secret.add_assign(is);
    }

    let dpk = aggregated_secret.to(pp);
    let dsk = aggregated_secret.to(pp);

    assert_eq!(ssks.len(), spks.len());

    (ssks, spks, dks, eks, iss, aggregated_secret, dsk, dpk)
}

/// 打印变量的 Rust 类型名，方便调试泛型测试。
pub fn print_type_of<T>(_: &T) {
    println!("{}", std::any::type_name::<T>())
}

pub fn get_threshold_config_and_rng(t: usize, n: usize) -> (ThresholdConfigBlstrs, ThreadRng) {
    let sc = ThresholdConfigBlstrs::new(t, n).unwrap();

    (sc, thread_rng())
}

#[allow(unused)]
macro_rules! vec_to_str {
    ($vec:ident) => {
        $vec.iter()
            .map(|e| format!("{}", e))
            .collect::<Vec<String>>()
            .join(", ")
    };
}

#[allow(unused)]
pub(crate) use vec_to_str;

pub fn get_threshold_configs_for_testing<T: traits::ThresholdConfig>() -> Vec<T> {
    let mut tcs = vec![];

    for t in 1..8 {
        for n in t..8 {
            let tc = T::new(t, n).unwrap();
            tcs.push(tc)
        }
    }

    tcs
}

// setup 较慢时使用更小的参数集合，保持测试运行时间可控。
pub fn get_threshold_configs_for_testing_smaller<T: traits::ThresholdConfig>() -> Vec<T> {
    let mut tcs = vec![];

    for t in 1..4 {
        for n in t..5 {
            let tc = T::new(t, n).unwrap();
            tcs.push(tc)
        }
    }

    tcs
}

pub fn get_weighted_configs_for_testing<T: traits::ThresholdConfig>() -> Vec<WeightedConfig<T>> {
    let mut wcs = vec![];

    // 1-out-of-1 weighted。
    wcs.push(WeightedConfig::<T>::new(1, vec![1]).unwrap());

    // 1-out-of-2，weights 2 0。
    wcs.push(WeightedConfig::<T>::new(1, vec![2]).unwrap());
    // 1-out-of-2，weights 1 1。
    wcs.push(WeightedConfig::<T>::new(1, vec![1, 1]).unwrap());
    // 2-out-of-2，weights 1 1。
    wcs.push(WeightedConfig::<T>::new(2, vec![1, 1]).unwrap());
    // 2-out-of-3，weights 2 1。
    wcs.push(WeightedConfig::<T>::new(2, vec![2, 1]).unwrap());

    // 1-out-of-3，weights 1 1 1。
    wcs.push(WeightedConfig::<T>::new(1, vec![1, 1, 1]).unwrap());
    // 2-out-of-3，weights 1 1 1。
    wcs.push(WeightedConfig::<T>::new(2, vec![1, 1, 1]).unwrap());
    // 3-out-of-3，weights 1 1 1。
    wcs.push(WeightedConfig::<T>::new(3, vec![1, 1, 1]).unwrap());

    // 3-out-of-5，weights 2 1 2。
    wcs.push(WeightedConfig::<T>::new(3, vec![2, 1, 2]).unwrap());

    // 3-out-of-7，weights 2 3 2。
    wcs.push(WeightedConfig::<T>::new(3, vec![2, 3, 2]).unwrap());

    // Rex 提供的样例：5-out-of-8，weights 1 2 5。
    wcs.push(WeightedConfig::<T>::new(5, vec![1, 2, 5]).unwrap());

    // 7-out-of-15，weights [0, 0, 0, 2, 2, 2, 0, 0, 0, 3, 3, 3, 0, 0, 0]。
    wcs.push(
        WeightedConfig::<T>::new(7, vec![0, 0, 0, 2, 2, 2, 0, 0, 0, 3, 3, 3, 0, 0, 0]).unwrap(),
    );

    // 50-out-of-100，weights [11, 13, 9, 10, 12, 8, 7, 14, 10, 6]。
    // 当前禁用，因为该测试耗时过长。
    // wcs.push(WeightedConfig::<T>::new(50, vec![11, 13, 9, 10, 12, 8, 7, 14, 10, 6]).unwrap());

    wcs
}

pub const BENCHMARK_CONFIGS: &[(usize, usize)] = &[
    // (t, n)
    (129, 219), // 见下方 2025 年 11 月中旬的 weighted config。
    (143, 254),
    (184, 254),
    (548, 821),
    (333, 1_000),
    (666, 1_000),
    (3_333, 10_000),
    (6_666, 10_000),
];

pub fn get_threshold_configs_for_benchmarking<T: traits::ThresholdConfig>() -> Vec<T> {
    BENCHMARK_CONFIGS
        .iter()
        .map(|&(t, n)| T::new(t, n).unwrap())
        .collect()
}

pub fn get_weighted_configs_for_benchmarking<T: traits::ThresholdConfig>() -> Vec<WeightedConfig<T>>
{
    let mut wcs = vec![];

    // let weights = vec![
    //     1, 1, 1
    // ];
    // let threshold = 1; // slow path。
    // wcs.push(WeightedConfig::<T>::new(threshold, weights.clone()).unwrap());

    // 这个配置生成于 2025 年 11 月中旬。
    let weights = vec![
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2,
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
        3, 3, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 6, 7,
    ];
    let threshold = 129; // slow path。
    wcs.push(WeightedConfig::<T>::new(threshold, weights.clone()).unwrap());
    // let threshold = 166; // fast path；当前不纳入，因为 threshold 大小对 benchmark 影响很小。
    // wcs.push(WeightedConfig::<T>::new(threshold, weights).unwrap());

    let weights = vec![
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 4, 4, 4,
        4, 4, 4, 5, 5, 5, 6, 6, 6, 7, 7, 7, 9, 10, 14, 14, 15, 15, 15, 15, 15, 15, 16, 16, 16, 17,
        17, 17, 17, 17, 17, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 19, 19, 20,
        20, 20, 20,
    ];
    let total_weight: usize = weights.iter().sum();
    let threshold = total_weight * 2 / 3 + 1;
    wcs.push(WeightedConfig::<T>::new(threshold, weights).unwrap());

    let weights = vec![
        3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
        3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 5, 5, 5, 5, 5, 5, 6, 7, 7, 10, 11, 11,
        11, 11, 11, 13, 14, 14, 15, 18, 18, 20, 20, 20, 22, 28, 31, 42, 44, 44, 44, 45, 46, 46, 46,
        47, 47, 48, 50, 51, 51, 51, 51, 52, 54, 54, 54, 54, 54, 54, 54, 54, 54, 54, 54, 54, 54, 54,
        54, 57, 57, 60, 60, 60, 60,
    ];
    let total_weight: usize = weights.iter().sum();
    let threshold = total_weight * 2 / 3 + 1;
    wcs.push(WeightedConfig::<T>::new(threshold, weights).unwrap());

    let weights = vec![
        5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
        5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 6, 8, 8, 8, 8, 8, 9, 11, 11, 12, 16, 18,
        18, 18, 18, 19, 22, 23, 23, 25, 29, 30, 32, 33, 34, 36, 46, 51, 69, 72, 72, 73, 73, 76, 76,
        76, 77, 78, 79, 82, 84, 84, 84, 84, 86, 89, 89, 89, 89, 89, 89, 89, 89, 89, 89, 89, 89, 89,
        89, 89, 93, 94, 98, 98, 98, 98,
    ];
    let total_weight: usize = weights.iter().sum();
    let threshold = total_weight * 2 / 3 + 1;
    wcs.push(WeightedConfig::<T>::new(threshold, weights).unwrap());

    wcs
}

pub fn reconstruct_dealt_secret_key_randomly<R, T: TranscriptCore>(
    sc: &<T as TranscriptCore>::SecretSharingConfig,
    rng: &mut R,
    dks: &Vec<<T as TranscriptCore>::DecryptPrivKey>,
    trx: T,
    pp: &T::PublicParameters,
) -> <T as TranscriptCore>::DealtSecretKey
where
    R: rand_core::RngCore,
{
    // 从随机选取的 t 个 shares 测试重建。
    let players_and_shares = sc
        .get_random_eligible_subset_of_players(rng)
        .into_iter()
        .map(|p| {
            let (sk, pk) = trx.decrypt_own_share(sc, &p, &dks[p.get_id()], pp);

            assert_eq!(pk, trx.get_public_key_share(sc, &p));

            (p, sk)
        })
        .collect::<Vec<(Player, T::DealtSecretKeyShare)>>();

    T::DealtSecretKey::reconstruct(sc, &players_and_shares).unwrap()
}
