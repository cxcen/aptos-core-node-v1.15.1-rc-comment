// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{block::Block, quorum_cert::QuorumCert};
use aptos_types::block_info::BlockInfo;
use serde::{Deserialize, Serialize};
use std::{
    fmt::{Display, Formatter},
    sync::Arc,
};

/// SafetyRules 生成排序票时需要评估的输入。
/// 它包含待排序区块、该区块对应的 `BlockInfo`，以及证明该区块已获 quorum 投票的 QC。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OrderVoteProposal {
    #[serde(bound(deserialize = "Block: Deserialize<'de>"))]
    block: Block,
    /// 上方区块对应的 `BlockInfo`，描述排序位置而非本地执行结果。
    block_info: BlockInfo,
    /// 该区块的 QC，用于证明排序票签名前置条件已经满足。
    quorum_cert: Arc<QuorumCert>,
}

impl OrderVoteProposal {
    pub fn new(block: Block, block_info: BlockInfo, quorum_cert: Arc<QuorumCert>) -> Self {
        Self {
            block,
            block_info,
            quorum_cert,
        }
    }

    pub fn block(&self) -> &Block {
        &self.block
    }

    pub fn block_info(&self) -> &BlockInfo {
        &self.block_info
    }

    pub fn quorum_cert(&self) -> &QuorumCert {
        &self.quorum_cert
    }
}

impl Display for OrderVoteProposal {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "OrderVoteProposal[block: {}]", self.block,)
    }
}
