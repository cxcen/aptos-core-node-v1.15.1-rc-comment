// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    block_data::{BlockData, BlockType},
    common::{Author, Payload, Round},
    opt_block_data::OptBlockData,
    payload::{OptQuorumStorePayload, TDataInfo},
    quorum_cert::QuorumCert,
};
use anyhow::{bail, ensure, format_err, Result};
use aptos_bitvec::BitVec;
use aptos_crypto::{bls12381, hash::CryptoHash, HashValue};
use aptos_infallible::duration_since_epoch;
use aptos_types::{
    account_address::AccountAddress,
    block_info::BlockInfo,
    block_metadata::BlockMetadata,
    block_metadata_ext::BlockMetadataExt,
    decryption::BlockTxnDecryptionKey,
    epoch_state::EpochState,
    ledger_info::LedgerInfo,
    randomness::Randomness,
    transaction::{SignedTransaction, Transaction, Version},
    validator_signer::ValidatorSigner,
    validator_txn::ValidatorTransaction,
    validator_verifier::ValidatorVerifier,
};
use mirai_annotations::debug_checked_verify_eq;
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    convert::TryFrom,
    fmt::{self, Display, Formatter},
    iter::once,
};

#[path = "block_test_utils.rs"]
#[cfg(any(test, feature = "fuzzing"))]
pub mod block_test_utils;

#[cfg(test)]
#[path = "block_test.rs"]
pub mod block_test;

#[derive(Serialize, Clone, PartialEq, Eq)]
/// `Block` 保存共识区块在网络、BlockStore 和恢复路径中需要持久化的核心数据。
/// 每个非 genesis 区块都显式记录父区块 id，并携带指向父区块的 `QuorumCert`；
/// 该 QC 证明父区块已被排序，但不等价于当前区块的提交证明。
pub struct Block {
    /// 当前区块的哈希 id；从 `BlockData` 计算得出，反序列化后会重新校验。
    #[serde(skip)]
    id: HashValue,
    /// 区块主体，包含 epoch、round、payload、父 QC 和区块类型。
    block_data: BlockData,
    /// 提案者对 `BlockData` 的签名；只有普通 Proposal/ProposalExt 需要，
    /// NIL、genesis 和 optimistic proposal 不在这里携带提案者签名。
    signature: Option<bls12381::Signature>,
}

impl fmt::Debug for Block {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for Block {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let author = self
            .author()
            .map(|addr| format!("{}", addr))
            .unwrap_or_else(|| "(NIL)".to_string());
        write!(
            f,
            "[id: {}, author: {}, epoch: {}, round: {:02}, parent_id: {}, timestamp: {}]",
            self.id,
            author,
            self.epoch(),
            self.round(),
            self.parent_id(),
            self.timestamp_usecs(),
        )
    }
}

impl Block {
    pub fn author(&self) -> Option<Author> {
        self.block_data.author()
    }

    pub fn epoch(&self) -> u64 {
        self.block_data.epoch()
    }

    pub fn id(&self) -> HashValue {
        self.id
    }

    // 判断当前区块是否为参数区块的直接父区块。
    #[cfg(test)]
    pub fn is_parent_of(&self, block: &Self) -> bool {
        block.parent_id() == self.id
    }

    pub fn parent_id(&self) -> HashValue {
        self.block_data.parent_id()
    }

    pub fn payload(&self) -> Option<&Payload> {
        self.block_data.payload()
    }

    pub fn payload_size(&self) -> usize {
        match self.block_data.payload() {
            None => 0,
            Some(payload) => match payload {
                Payload::DirectMempool(_txns) => 0,
                Payload::OptQuorumStore(opt_quorum_store_payload) => {
                    opt_quorum_store_payload.num_txns()
                },
                _ => 0,
            },
        }
    }

    /// 返回可用性证明数量，以及这些证明覆盖的交易数量和交易字节数。
    pub fn proof_stats(&self) -> (usize, usize, usize) {
        match self.block_data.payload() {
            None => (0, 0, 0),
            Some(payload) => match payload {
                Payload::OptQuorumStore(opt_quorum_store_payload) => match opt_quorum_store_payload
                {
                    OptQuorumStorePayload::V1(p) => (
                        p.proof_with_data().num_proofs(),
                        p.proof_with_data().num_txns(),
                        p.proof_with_data().num_bytes(),
                    ),
                    OptQuorumStorePayload::V2(p) => (
                        p.proof_with_data().num_proofs(),
                        p.proof_with_data().num_txns(),
                        p.proof_with_data().num_bytes(),
                    ),
                },
                _ => (0, 0, 0),
            },
        }
    }

    /// 返回内联 batch 数量，以及内联 batch 中的交易数量和交易字节数。
    pub fn inline_batch_stats(&self) -> (usize, usize, usize) {
        match self.block_data.payload() {
            None => (0, 0, 0),
            Some(payload) => match payload {
                Payload::OptQuorumStore(opt_quorum_store_payload) => match opt_quorum_store_payload
                {
                    OptQuorumStorePayload::V1(p) => (
                        p.inline_batches().num_batches(),
                        p.inline_batches().num_txns(),
                        p.inline_batches().num_bytes(),
                    ),
                    OptQuorumStorePayload::V2(p) => (
                        p.inline_batches().num_batches(),
                        p.inline_batches().num_txns(),
                        p.inline_batches().num_bytes(),
                    ),
                },
                _ => (0, 0, 0),
            },
        }
    }

    /// 返回 optimistic batch 数量，以及这些 batch 中的交易数量和交易字节数。
    pub fn opt_batch_stats(&self) -> (usize, usize, usize) {
        match self.block_data.payload() {
            None => (0, 0, 0),
            Some(payload) => match payload {
                Payload::OptQuorumStore(opt_quorum_store_payload) => match opt_quorum_store_payload
                {
                    OptQuorumStorePayload::V1(p) => (
                        p.opt_batches().len(),
                        p.opt_batches().iter().map(|b| b.num_txns() as usize).sum(),
                        p.opt_batches().iter().map(|b| b.num_bytes() as usize).sum(),
                    ),
                    OptQuorumStorePayload::V2(p) => (
                        p.opt_batches().len(),
                        p.opt_batches().iter().map(|b| b.num_txns() as usize).sum(),
                        p.opt_batches().iter().map(|b| b.num_bytes() as usize).sum(),
                    ),
                },
                _ => (0, 0, 0),
            },
        }
    }

    pub fn quorum_cert(&self) -> &QuorumCert {
        self.block_data.quorum_cert()
    }

    pub fn round(&self) -> Round {
        self.block_data.round()
    }

    pub fn signature(&self) -> Option<&bls12381::Signature> {
        self.signature.as_ref()
    }

    pub fn timestamp_usecs(&self) -> u64 {
        self.block_data.timestamp_usecs()
    }

    pub fn gen_block_info(
        &self,
        executed_state_id: HashValue,
        version: Version,
        next_epoch_state: Option<EpochState>,
    ) -> BlockInfo {
        BlockInfo::new(
            self.epoch(),
            self.round(),
            self.id(),
            executed_state_id,
            version,
            self.timestamp_usecs(),
            next_epoch_state,
        )
    }

    pub fn block_data(&self) -> &BlockData {
        &self.block_data
    }

    pub fn is_genesis_block(&self) -> bool {
        self.block_data.is_genesis_block()
    }

    pub fn is_nil_block(&self) -> bool {
        self.block_data.is_nil_block()
    }

    pub fn is_opt_block(&self) -> bool {
        self.block_data.is_opt_block()
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn make_genesis_block() -> Self {
        Self::make_genesis_block_from_ledger_info(&LedgerInfo::mock_genesis(None))
    }

    /// 从上一 epoch 的结束 `LedgerInfo` 确定性构造下一 epoch 的 genesis 区块。
    /// 除 round 和 block id 外，大部分账本状态会作为新 epoch 的根状态继承。
    pub fn make_genesis_block_from_ledger_info(ledger_info: &LedgerInfo) -> Self {
        let block_data = BlockData::new_genesis_from_ledger_info(ledger_info);
        Block {
            id: block_data.hash(),
            block_data,
            signature: None,
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    // 仅供测试和 fuzzing 构造任意 `Block`，生产路径不得绕过正常签名和哈希生成。
    pub fn new_for_testing(
        id: HashValue,
        block_data: BlockData,
        signature: Option<bls12381::Signature>,
    ) -> Self {
        Block {
            id,
            block_data,
            signature,
        }
    }

    /// NIL 区块不携带真实 payload，也没有提案者签名。
    /// 不同验证者可在 timeout 后独立生成它，用于让某个 round 仍能被 QC 覆盖。
    pub fn new_nil(
        round: Round,
        quorum_cert: QuorumCert,
        failed_authors: Vec<(Round, Author)>,
    ) -> Self {
        let block_data = BlockData::new_nil(round, quorum_cert, failed_authors);

        Block {
            id: block_data.hash(),
            block_data,
            signature: None,
        }
    }

    pub fn new_for_dag(
        epoch: u64,
        round: Round,
        timestamp: u64,
        validator_txns: Vec<ValidatorTransaction>,
        payload: Payload,
        author: Author,
        failed_authors: Vec<(Round, Author)>,
        parent_block_id: HashValue,
        parents_bitvec: BitVec,
        node_digests: Vec<HashValue>,
    ) -> Self {
        let block_data = BlockData::new_for_dag(
            epoch,
            round,
            timestamp,
            validator_txns,
            payload,
            author,
            failed_authors,
            parent_block_id,
            parents_bitvec,
            node_digests,
        );
        Self {
            id: block_data.hash(),
            block_data,
            signature: None,
        }
    }

    pub fn new_proposal(
        payload: Payload,
        round: Round,
        timestamp_usecs: u64,
        quorum_cert: QuorumCert,
        validator_signer: &ValidatorSigner,
        failed_authors: Vec<(Round, Author)>,
    ) -> anyhow::Result<Self> {
        let block_data = BlockData::new_proposal(
            payload,
            validator_signer.author(),
            failed_authors,
            round,
            timestamp_usecs,
            quorum_cert,
        );

        Self::new_proposal_from_block_data(block_data, validator_signer)
    }

    pub fn new_proposal_ext(
        validator_txns: Vec<ValidatorTransaction>,
        payload: Payload,
        round: Round,
        timestamp_usecs: u64,
        quorum_cert: QuorumCert,
        validator_signer: &ValidatorSigner,
        failed_authors: Vec<(Round, Author)>,
    ) -> anyhow::Result<Self> {
        let block_data = BlockData::new_proposal_ext(
            validator_txns,
            payload,
            validator_signer.author(),
            failed_authors,
            round,
            timestamp_usecs,
            quorum_cert,
        );

        Self::new_proposal_from_block_data(block_data, validator_signer)
    }

    pub fn new_proposal_from_block_data(
        block_data: BlockData,
        validator_signer: &ValidatorSigner,
    ) -> anyhow::Result<Self> {
        let signature = validator_signer.sign(&block_data)?;
        Ok(Self::new_proposal_from_block_data_and_signature(
            block_data, signature,
        ))
    }

    pub fn new_proposal_from_block_data_and_signature(
        block_data: BlockData,
        signature: bls12381::Signature,
    ) -> Self {
        Block {
            id: block_data.hash(),
            block_data,
            signature: Some(signature),
        }
    }

    pub fn new_from_opt(opt_block_data: OptBlockData, quorum_cert: QuorumCert) -> Self {
        let block_data = BlockData::new_from_opt(opt_block_data, quorum_cert);
        Block {
            id: block_data.hash(),
            block_data,
            signature: None,
        }
    }

    pub fn validator_txns(&self) -> Option<&Vec<ValidatorTransaction>> {
        self.block_data.validator_txns()
    }

    /// 校验提案签名以及父 QC/祖父 QC 的聚合签名。
    /// Genesis 不接受来自网络的外部区块，因此这里直接拒绝；NIL 只校验 QC。
    pub fn validate_signature(&self, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        match self.block_data.block_type() {
            BlockType::Genesis => bail!("We should not accept genesis from others"),
            BlockType::NilBlock { .. } => self.quorum_cert().verify(validator),
            BlockType::Proposal { author, .. } => {
                let signature = self
                    .signature
                    .as_ref()
                    .ok_or_else(|| format_err!("Missing signature in Proposal"))?;
                let (res1, res2) = rayon::join(
                    || validator.verify(*author, &self.block_data, signature),
                    || self.quorum_cert().verify(validator),
                );
                res1?;
                res2
            },
            BlockType::ProposalExt(proposal_ext) => {
                let signature = self
                    .signature
                    .as_ref()
                    .ok_or_else(|| format_err!("Missing signature in Proposal"))?;
                let (res1, res2) = rayon::join(
                    || validator.verify(*proposal_ext.author(), &self.block_data, signature),
                    || self.quorum_cert().verify(validator),
                );
                res1?;
                res2
            },
            BlockType::OptimisticProposal(p) => {
                // Optimistic proposal 不像普通 proposal 那样由提案者签名。
                let (res1, res2) = rayon::join(
                    || p.grandparent_qc().verify(validator),
                    || self.quorum_cert().verify(validator),
                );
                res1?;
                res2
            },
            BlockType::DAGBlock { .. } => bail!("We should not accept DAG block from others"),
        }
    }

    /// 在不依赖本地 BlockStore 状态的前提下检查区块格式和协议不变量。
    /// 这里验证 round、epoch、payload epoch、时间戳和 reconfiguration 后缀等静态条件。
    #[allow(unexpected_cfgs)]
    pub fn verify_well_formed(&self) -> anyhow::Result<()> {
        ensure!(
            !self.is_genesis_block(),
            "We must not accept genesis from others"
        );
        let parent = self.quorum_cert().certified_block();
        ensure!(
            parent.round() < self.round(),
            "Block must have a greater round than parent's block"
        );
        ensure!(
            parent.epoch() == self.epoch(),
            "block's parent should be in the same epoch"
        );
        if parent.has_reconfiguration() {
            ensure!(
                self.payload().is_none_or(|p| p.is_empty()),
                "Reconfiguration suffix should not carry payload"
            );
        }

        if let Some(payload) = self.payload() {
            payload.verify_epoch(self.epoch())?;
        }

        if let Some(failed_authors) = self.block_data().failed_authors() {
            // 格式校验阶段允许 `failed_authors` 少报，例如不同配置导致的最大长度差异；
            // 但不能包含超出父子 round 区间的条目。
            //
            // 该字段的完整正确性会在 `round_manager.process_proposal()` 中结合本地状态校验。
            let succ_round = self
                .round()
                .checked_add(u64::from(self.is_nil_block()))
                .ok_or_else(|| format_err!("Block round overflow"))?;
            let skipped_rounds = succ_round.checked_sub(parent.round() + 1);
            ensure!(
                skipped_rounds.is_some(),
                "Block round is smaller than block's parent round"
            );
            ensure!(
                failed_authors.len() <= skipped_rounds.unwrap() as usize,
                "Block has more failed authors than missed rounds"
            );
            let mut bound = parent.round();
            for (round, _) in failed_authors {
                ensure!(
                    bound < *round && *round < succ_round,
                    "Incorrect round in failed authors"
                );
                bound = *round;
            }
        }

        if self.is_nil_block() || parent.has_reconfiguration() {
            ensure!(
                self.timestamp_usecs() == parent.timestamp_usecs(),
                "Nil/reconfig suffix block must have same timestamp as parent"
            );
        } else {
            ensure!(
                self.timestamp_usecs() > parent.timestamp_usecs(),
                "Blocks must have strictly increasing timestamps"
            );

            let current_ts = duration_since_epoch();

            // 当前实现把“过远的未来时间戳”定义为超过本地时钟 5 分钟。
            const TIMEBOUND: u64 = 300_000_000;
            ensure!(
                self.timestamp_usecs() <= (current_ts.as_micros() as u64).saturating_add(TIMEBOUND),
                "Blocks must not be too far in the future"
            );
        }
        ensure!(
            !self.quorum_cert().ends_epoch(),
            "Block cannot be proposed in an epoch that has ended"
        );
        debug_checked_verify_eq!(
            self.id(),
            self.block_data.hash(),
            "Block id mismatch the hash"
        );
        Ok(())
    }

    pub fn combine_to_input_transactions(
        validator_txns: Vec<ValidatorTransaction>,
        txns: Vec<SignedTransaction>,
        metadata: BlockMetadataExt,
    ) -> Vec<Transaction> {
        once(Transaction::from(metadata))
            .chain(
                validator_txns
                    .into_iter()
                    .map(Transaction::ValidatorTransaction),
            )
            .chain(txns.into_iter().map(Transaction::UserTransaction))
            .collect()
    }

    /// 返回上一排序证明中的投票者 bitvec。
    /// 普通 proposal 使用父区块 QC，optimistic proposal 使用祖父区块 QC。
    fn previous_bitvec(&self) -> BitVec {
        match self.block_data.block_type() {
            BlockType::DAGBlock { parents_bitvec, .. } => parents_bitvec.clone(),
            BlockType::OptimisticProposal(p) => {
                p.grandparent_qc().ledger_info().get_voters_bitvec().clone()
            },
            _ => self.quorum_cert().ledger_info().get_voters_bitvec().clone(),
        }
    }

    pub fn new_block_metadata(&self, validators: &[AccountAddress]) -> BlockMetadata {
        BlockMetadata::new(
            self.id(),
            self.epoch(),
            self.round(),
            self.author().unwrap_or(AccountAddress::ZERO),
            self.previous_bitvec().into(),
            // NIL 区块没有真实作者，Move 侧约定用 0x0 表示 nil address。
            self.block_data()
                .failed_authors()
                .map_or(vec![], |failed_authors| {
                    Self::failed_authors_to_indices(validators, failed_authors)
                }),
            self.timestamp_usecs(),
        )
    }

    pub fn new_metadata_with_randomness(
        &self,
        validators: &[AccountAddress],
        randomness: Option<Randomness>,
    ) -> BlockMetadataExt {
        BlockMetadataExt::new_v1(
            self.id(),
            self.epoch(),
            self.round(),
            self.author().unwrap_or(AccountAddress::ZERO),
            self.previous_bitvec().into(),
            // NIL 区块没有真实作者，Move 侧约定用 0x0 表示 nil address。
            self.block_data()
                .failed_authors()
                .map_or(vec![], |failed_authors| {
                    Self::failed_authors_to_indices(validators, failed_authors)
                }),
            self.timestamp_usecs(),
            randomness,
        )
    }

    pub fn new_metadata_with_rand_and_dec_key(
        &self,
        validators: &[AccountAddress],
        randomness: Option<Randomness>,
        decryption_key: Option<BlockTxnDecryptionKey>,
    ) -> BlockMetadataExt {
        BlockMetadataExt::new_v2(
            self.id(),
            self.epoch(),
            self.round(),
            self.author().unwrap_or(AccountAddress::ZERO),
            self.previous_bitvec().into(),
            // NIL 区块没有真实作者，Move 侧约定用 0x0 表示 nil address。
            self.block_data()
                .failed_authors()
                .map_or(vec![], |failed_authors| {
                    Self::failed_authors_to_indices(validators, failed_authors)
                }),
            self.timestamp_usecs(),
            randomness,
            decryption_key,
        )
    }

    fn failed_authors_to_indices(
        validators: &[AccountAddress],
        failed_authors: &[(Round, Author)],
    ) -> Vec<u32> {
        failed_authors
            .iter()
            .map(|(_round, failed_author)| {
                validators
                    .iter()
                    .position(|&v| v == *failed_author)
                    .unwrap_or_else(|| {
                        panic!(
                            "Failed author {} not in validator list {:?}",
                            *failed_author, validators
                        )
                    })
            })
            .map(|index| u32::try_from(index).expect("Index is out of bounds for u32"))
            .collect()
    }
}

impl<'de> Deserialize<'de> for Block {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename = "Block")]
        struct BlockWithoutId {
            block_data: BlockData,
            signature: Option<bls12381::Signature>,
        }

        let BlockWithoutId {
            block_data,
            signature,
        } = BlockWithoutId::deserialize(deserializer)?;

        Ok(Block {
            id: block_data.hash(),
            block_data,
            signature,
        })
    }
}
