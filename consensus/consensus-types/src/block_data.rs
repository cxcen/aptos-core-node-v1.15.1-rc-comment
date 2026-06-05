// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{Author, Payload, Round},
    opt_block_data::OptBlockData,
    proposal_ext::{OptBlockBody, ProposalExt},
    quorum_cert::QuorumCert,
    vote_data::VoteData,
};
use aptos_bitvec::BitVec;
use aptos_crypto::{
    hash::{CryptoHash, CryptoHasher},
    HashValue,
};
use aptos_crypto_derive::CryptoHasher;
use aptos_types::{
    aggregate_signature::AggregateSignature,
    block_info::BlockInfo,
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    validator_txn::ValidatorTransaction,
};
use mirai_annotations::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub enum BlockType {
    Proposal {
        /// 区块携带的共识 payload，通常是交易 batch 或 Quorum Store 引用。
        payload: Payload,
        /// 区块作者；普通 proposal 的签名必须能用该作者公钥验证。
        author: Author,
        /// 从父区块到当前区块之间未成功产块的作者列表。
        /// 这些条目对应紧邻当前 round 之前、连续缺失成功 proposal 的轮次。
        failed_authors: Vec<(Round, Author)>,
    },
    /// NIL 区块没有作者和签名；验证者在 timeout 后生成它来填补 round 间隙。
    NilBlock {
        /// 从父区块到该 NIL 区块之间未成功产块的作者列表，包含该 NIL round。
        /// 这些条目对应紧邻当前 round 之前、连续缺失成功 proposal 的轮次。
        failed_authors: Vec<(Round, Author)>,
    },
    /// Genesis 是每个 epoch 的第一个已提交区块。
    /// 所有验证者都从证明上一 epoch 结束的 `LedgerInfo` 确定性构造它，
    /// 并把它作为该 epoch `BlockTree` 的初始根。
    Genesis,

    /// 带扩展字段的 proposal，例如额外携带 validator/system transactions。
    ProposalExt(ProposalExt),

    /// Optimistic proposal，使用祖父 QC 支撑快速排序路径。
    OptimisticProposal(OptBlockBody),

    /// 节点从 DAG 本地构造的虚拟区块。
    /// 该类型只服务本地执行/排序衔接，不通过 serde 从网络反序列化。
    #[serde(skip_deserializing)]
    DAGBlock {
        author: Author,
        failed_authors: Vec<(Round, Author)>,
        validator_txns: Vec<ValidatorTransaction>,
        payload: Payload,
        node_digests: Vec<HashValue>,
        parent_block_id: HashValue,
        parents_bitvec: BitVec,
    },
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, CryptoHasher)]
/// `BlockData` 是区块哈希和签名覆盖的主体。
/// 它记录 epoch/round/timestamp、父排序证明和区块类型；执行结果不在此结构中，
/// 而是由投票时生成的 `VoteData` 和 `LedgerInfo` 绑定。
pub struct BlockData {
    /// 当前区块所属 epoch，对应本轮可参与投票的 validator set。
    epoch: u64,
    /// 共识内部单调递增的 round，用于安全规则和活性推进。
    round: Round,
    /// 提案者给出的近似物理时间，单位为微秒。
    /// 该时间会进入 block metadata，供 Move 中依赖时间的逻辑和客户端新鲜度判断使用。
    ///
    /// 协议依赖以下性质：
    /// 1. 链上时间随区块高度严格单调递增。
    /// 2. 若时间戳为 T 的区块获得 QC，至少 f+1 个诚实验证者认为 T 已经不在未来；
    ///    诚实验证者只有在本地时钟达到 T 后才会投票。
    /// 3. 诚实验证者不会在本地时钟达到 T 之前向其他节点提供带有时间戳 T 的 QC 区块。
    /// 4. 当前实现把超过本地时钟 5 分钟的提案视为过远未来时间戳。
    timestamp_usecs: u64,
    /// 指向父区块的 QC，证明父区块已经获得 quorum 排序。
    /// 它携带的 `LedgerInfo` 可能包含提交信息，但当前区块自身的本地执行结果不在这里。
    quorum_cert: QuorumCert,
    /// 区块类型及其附加数据；真实 proposal 的作者位于该枚举中，签名位于外层 `Block`。
    block_type: BlockType,
}

impl CryptoHash for BlockData {
    type Hasher = BlockDataHasher;

    fn hash(&self) -> HashValue {
        let mut state = Self::Hasher::default();
        if self.is_opt_block() {
            #[derive(Serialize)]
            struct OptBlockDataForHash<'a> {
                epoch: u64,
                round: Round,
                timestamp_usecs: u64,
                quorum_cert_vote_data: &'a VoteData,
                block_type: &'a BlockType,
            }

            let opt_block_data_for_hash = OptBlockDataForHash {
                epoch: self.epoch,
                round: self.round,
                timestamp_usecs: self.timestamp_usecs,
                quorum_cert_vote_data: self.quorum_cert.vote_data(),
                block_type: &self.block_type,
            };
            bcs::serialize_into(&mut state, &opt_block_data_for_hash)
                .expect("OptBlockDataForHash must be serializable");
        } else {
            bcs::serialize_into(&mut state, &self).expect("BlockData must be serializable");
        }
        state.finish()
    }
}

impl BlockData {
    pub fn author(&self) -> Option<Author> {
        match &self.block_type {
            BlockType::Proposal { author, .. } | BlockType::DAGBlock { author, .. } => {
                Some(*author)
            },
            BlockType::ProposalExt(p) => Some(*p.author()),
            BlockType::OptimisticProposal(p) => Some(*p.author()),
            _ => None,
        }
    }

    pub fn block_type(&self) -> &BlockType {
        &self.block_type
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn parent_id(&self) -> HashValue {
        if let BlockType::DAGBlock {
            parent_block_id, ..
        } = self.block_type()
        {
            *parent_block_id
        } else {
            self.quorum_cert.certified_block().id()
        }
    }

    pub fn payload(&self) -> Option<&Payload> {
        match &self.block_type {
            BlockType::Proposal { payload, .. } | BlockType::DAGBlock { payload, .. } => {
                Some(payload)
            },
            BlockType::ProposalExt(p) => p.payload(),
            BlockType::OptimisticProposal(p) => Some(p.payload()),
            _ => None,
        }
    }

    pub fn validator_txns(&self) -> Option<&Vec<ValidatorTransaction>> {
        match &self.block_type {
            BlockType::ProposalExt(p) => p.validator_txns(),
            BlockType::OptimisticProposal(p) => p.validator_txns(),
            BlockType::Proposal { .. } | BlockType::NilBlock { .. } | BlockType::Genesis => None,
            BlockType::DAGBlock { validator_txns, .. } => Some(validator_txns),
        }
    }

    pub fn dag_nodes(&self) -> Option<&Vec<HashValue>> {
        if let BlockType::DAGBlock {
            node_digests: nodes_digests,
            ..
        } = &self.block_type
        {
            Some(nodes_digests)
        } else {
            None
        }
    }

    pub fn round(&self) -> Round {
        self.round
    }

    pub fn timestamp_usecs(&self) -> u64 {
        self.timestamp_usecs
    }

    pub fn quorum_cert(&self) -> &QuorumCert {
        &self.quorum_cert
    }

    pub fn is_genesis_block(&self) -> bool {
        matches!(self.block_type, BlockType::Genesis)
    }

    pub fn is_nil_block(&self) -> bool {
        matches!(self.block_type, BlockType::NilBlock { .. })
    }

    pub fn is_opt_block(&self) -> bool {
        matches!(self.block_type, BlockType::OptimisticProposal { .. })
    }

    /// 返回紧邻当前区块之前连续未成功产块的 proposer 列表。
    pub fn failed_authors(&self) -> Option<&Vec<(Round, Author)>> {
        match &self.block_type {
            BlockType::Proposal { failed_authors, .. }
            | BlockType::NilBlock { failed_authors, .. }
            | BlockType::DAGBlock { failed_authors, .. } => Some(failed_authors),
            BlockType::ProposalExt(p) => Some(p.failed_authors()),
            BlockType::OptimisticProposal(_) | BlockType::Genesis => None,
        }
    }

    pub fn new_genesis_from_ledger_info(ledger_info: &LedgerInfo) -> Self {
        assert!(ledger_info.ends_epoch());
        let ancestor = BlockInfo::new(
            ledger_info.epoch(),
            0,                 /* round */
            HashValue::zero(), /* parent block id */
            ledger_info.transaction_accumulator_hash(),
            ledger_info.version(),
            ledger_info.timestamp_usecs(),
            None,
        );

        // Genesis 携带一个指向占位父 id 的 QC；其中 LedgerInfo 继承上一 epoch
        // 最后一个 LedgerInfo 的 version/state 信息。
        let genesis_quorum_cert = QuorumCert::new(
            VoteData::new(ancestor.clone(), ancestor.clone()),
            LedgerInfoWithSignatures::new(
                LedgerInfo::new(ancestor, HashValue::zero()),
                AggregateSignature::empty(),
            ),
        );

        BlockData::new_genesis(ledger_info.timestamp_usecs(), genesis_quorum_cert)
    }

    #[cfg(any(test, feature = "fuzzing"))]
    // 仅供测试和 fuzzing 构造任意 `BlockData`，生产路径不得绕过正常构造器。
    pub fn new_for_testing(
        epoch: u64,
        round: Round,
        timestamp_usecs: u64,
        quorum_cert: QuorumCert,
        block_type: BlockType,
    ) -> Self {
        Self {
            epoch,
            round,
            timestamp_usecs,
            quorum_cert,
            block_type,
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_with_validator_txns(txns: Vec<ValidatorTransaction>) -> Self {
        Self::new_proposal_ext(
            txns,
            Payload::empty(false),
            Author::ONE,
            vec![],
            1,
            1,
            QuorumCert::dummy(),
        )
    }

    #[allow(unexpected_cfgs)]
    pub fn new_genesis(timestamp_usecs: u64, quorum_cert: QuorumCert) -> Self {
        assume!(quorum_cert.certified_block().epoch() < u64::MAX); // 在正常链上状态中不应触发。
        Self {
            epoch: quorum_cert.certified_block().epoch() + 1,
            round: 0,
            timestamp_usecs,
            quorum_cert,
            block_type: BlockType::Genesis,
        }
    }

    #[allow(unexpected_cfgs)]
    pub fn new_nil(
        round: Round,
        quorum_cert: QuorumCert,
        failed_authors: Vec<(Round, Author)>,
    ) -> Self {
        // NIL 区块由不同验证者独立生成，但必须得到一致时间戳，因此直接沿用父区块时间。
        assume!(quorum_cert.certified_block().timestamp_usecs() < u64::MAX); // 在正常链上状态中不应触发。
        let timestamp_usecs = quorum_cert.certified_block().timestamp_usecs();

        Self {
            epoch: quorum_cert.certified_block().epoch(),
            round,
            timestamp_usecs,
            quorum_cert,
            block_type: BlockType::NilBlock { failed_authors },
        }
    }

    pub fn new_for_dag(
        epoch: u64,
        round: Round,
        timestamp_usecs: u64,
        validator_txns: Vec<ValidatorTransaction>,
        payload: Payload,
        author: Author,
        failed_authors: Vec<(Round, Author)>,
        parent_block_id: HashValue,
        parents_bitvec: BitVec,
        node_digests: Vec<HashValue>,
    ) -> Self {
        Self {
            epoch,
            round,
            timestamp_usecs,
            quorum_cert: QuorumCert::new(
                VoteData::new(BlockInfo::empty(), BlockInfo::empty()),
                LedgerInfoWithSignatures::new(
                    LedgerInfo::new(BlockInfo::empty(), HashValue::zero()),
                    AggregateSignature::new(BitVec::default(), None),
                ),
            ),
            block_type: BlockType::DAGBlock {
                author,
                validator_txns,
                payload,
                failed_authors,
                node_digests,
                parent_block_id,
                parents_bitvec,
            },
        }
    }

    pub fn new_proposal(
        payload: Payload,
        author: Author,
        failed_authors: Vec<(Round, Author)>,
        round: Round,
        timestamp_usecs: u64,
        quorum_cert: QuorumCert,
    ) -> Self {
        Self {
            epoch: quorum_cert.certified_block().epoch(),
            round,
            timestamp_usecs,
            quorum_cert,
            block_type: BlockType::Proposal {
                payload,
                author,
                failed_authors,
            },
        }
    }

    pub fn new_proposal_ext(
        validator_txns: Vec<ValidatorTransaction>,
        payload: Payload,
        author: Author,
        failed_authors: Vec<(Round, Author)>,
        round: Round,
        timestamp_usecs: u64,
        quorum_cert: QuorumCert,
    ) -> Self {
        Self {
            epoch: quorum_cert.certified_block().epoch(),
            round,
            timestamp_usecs,
            quorum_cert,
            block_type: BlockType::ProposalExt(ProposalExt::V0 {
                validator_txns,
                payload,
                author,
                failed_authors,
            }),
        }
    }

    /// 将 `OptBlockData` 转换为普通 `BlockData`，并补入当前路径使用的父 QC。
    pub fn new_from_opt(opt_block_data: OptBlockData, quorum_cert: QuorumCert) -> Self {
        let OptBlockData {
            epoch,
            round,
            timestamp_usecs,
            block_body: proposal_body,
            ..
        } = opt_block_data;
        Self {
            epoch,
            round,
            timestamp_usecs,
            quorum_cert,
            block_type: BlockType::OptimisticProposal(proposal_body),
        }
    }

    /// 若父区块执行结果已经携带 next epoch state，则当前区块属于 reconfiguration 后缀。
    pub fn is_reconfiguration_suffix(&self) -> bool {
        self.quorum_cert.certified_block().has_reconfiguration()
    }
}

#[test]
fn test_reconfiguration_suffix() {
    use aptos_types::{
        account_address::AccountAddress, epoch_state::EpochState, on_chain_config::ValidatorSet,
    };

    let reconfig_block_info = BlockInfo::new(
        1,
        1,
        HashValue::random(),
        HashValue::random(),
        100,
        1,
        Some(EpochState::empty()),
    );
    let quorum_cert = QuorumCert::new(
        VoteData::new(reconfig_block_info, BlockInfo::random(0)),
        LedgerInfoWithSignatures::new(
            LedgerInfo::new(
                BlockInfo::genesis(HashValue::random(), ValidatorSet::empty()),
                HashValue::zero(),
            ),
            AggregateSignature::empty(),
        ),
    );
    let reconfig_suffix_block = BlockData::new_proposal(
        Payload::empty(false),
        AccountAddress::random(),
        Vec::new(),
        2,
        2,
        quorum_cert,
    );
    assert!(reconfig_suffix_block.is_reconfiguration_suffix());
}

#[test]
fn test_dag_block_no_deserialize() {
    #[derive(Serialize)]
    #[serde(rename = "BlockType")]
    #[allow(dead_code)]
    pub enum FakeBlockType {
        Proposal,
        NilBlock,
        Genesis,
        DAG {
            author: Author,
            failed_authors: Vec<(Round, Author)>,
            payload: Payload,
            node_digests: Vec<HashValue>,
        },
    }
    // 验证 DAGBlock 不能从网络字节流反序列化。
    let fake = FakeBlockType::DAG {
        author: Author::ZERO,
        failed_authors: vec![],
        payload: Payload::DirectMempool(vec![]),
        node_digests: vec![],
    };
    let bytes = bcs::to_bytes(&fake).unwrap();
    bcs::from_bytes::<BlockType>(&bytes).unwrap_err();
}
