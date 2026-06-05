// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::range_proofs::traits::BatchedRangeProof;
use ark_ec::pairing::Pairing;
use rand::{CryptoRng, RngCore};

/// 在固定 setup 下生成随机 range proof instance（输入值、commitment 和 randomness）。
///
/// 该 helper 只用于测试：它按 `ell` 截断随机 `u64` 生成小范围输入，并不代表生产协议中的
/// witness 采样策略。调用方仍需保证 `n`、`ell` 不超过 prover key 支持的参数范围。
pub fn range_proof_random_instance<E: Pairing, B: BatchedRangeProof<E>, R: RngCore + CryptoRng>(
    pk: &B::ProverKey,
    n: usize,
    ell: usize,
    rng: &mut R,
) -> (Vec<B::Input>, B::Commitment, B::CommitmentRandomness) {
    // TODO: 如果 ProverKey 暴露最大 n，例如通过 HasMaxN trait，这里可以断言 n <= pk.max_n。
    let ell_bit_values: Vec<B::Input> = (0..n)
        .map(|_| {
            let val = rng.next_u64() >> (64 - ell);
            B::Input::from(val)
        })
        .collect();

    let (comm, r) = B::commit(&B::commitment_key_from_prover_key(pk), &ell_bit_values, rng);

    (ell_bit_values, comm, r)
}
