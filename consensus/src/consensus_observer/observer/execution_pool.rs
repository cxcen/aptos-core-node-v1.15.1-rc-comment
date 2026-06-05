// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#[cfg(test)]
use crate::consensus_observer::network::observer_message::ExecutionPoolWindow;
use crate::consensus_observer::network::observer_message::{OrderedBlock, OrderedBlockWithWindow};
#[cfg(test)]
use rand::{rngs::OsRng, Rng};

/// observer 接收到的 ordered block 包装。
///
/// 普通 `Ordered` 表示 block 自身携带完整执行依赖；`OrderedWithWindow` 额外携带
/// execution pool window，用于让 observer 执行路径和 validator consensus 的执行窗口
/// 保持一致。无论哪种形式，内部 ordered proof 仍需单独校验。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObservedOrderedBlock {
    Ordered(OrderedBlock),
    OrderedWithWindow(OrderedBlockWithWindow),
}

impl ObservedOrderedBlock {
    /// 创建不带 execution pool window 的 observed ordered block。
    pub fn new(ordered_block: OrderedBlock) -> Self {
        Self::Ordered(ordered_block)
    }

    /// 创建带 execution pool window 的 observed ordered block。
    pub fn new_with_window(ordered_block_with_window: OrderedBlockWithWindow) -> Self {
        Self::OrderedWithWindow(ordered_block_with_window)
    }

    #[cfg(test)]
    /// 创建测试用 observed ordered block。
    /// 注意：具体 observed 类型随机决定。
    pub fn new_for_testing(ordered_block: OrderedBlock) -> Self {
        if OsRng.r#gen::<u8>() % 2 == 0 {
            ObservedOrderedBlock::new(ordered_block.clone())
        } else {
            let ordered_block_with_window = OrderedBlockWithWindow::new(
                ordered_block.clone(),
                ExecutionPoolWindow::new(vec![]),
            );
            ObservedOrderedBlock::new_with_window(ordered_block_with_window)
        }
    }

    /// 消费 observed ordered block 并返回内部 ordered block。
    pub fn consume_ordered_block(self) -> OrderedBlock {
        match self {
            Self::Ordered(ordered_block) => ordered_block,
            Self::OrderedWithWindow(ordered_block_with_window) => {
                let (ordered_block, _) = ordered_block_with_window.into_parts();
                ordered_block
            },
        }
    }

    /// 返回内部 ordered block 的引用。
    pub fn ordered_block(&self) -> &OrderedBlock {
        match self {
            Self::Ordered(ordered_block) => ordered_block,
            Self::OrderedWithWindow(ordered_block_with_window) => {
                ordered_block_with_window.ordered_block()
            },
        }
    }
}
