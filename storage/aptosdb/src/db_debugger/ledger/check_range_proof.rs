// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 使用本地 LedgerInfo 校验一段 transaction accumulator range proof。
//!
//! 该命令用于确认本地 transaction info hashes 与 accumulator proof/ledger info root 能对应起来。
//! 它只信任本地 DB 中已有的 LedgerInfo，不负责把 LedgerInfo 链接到外部 waypoint。

use crate::db_debugger::common::DbDir;
use aptos_crypto::hash::CryptoHash;
use aptos_storage_interface::{db_ensure as ensure, AptosDbError, Result};
use aptos_types::transaction::Version;
use clap::Parser;
use std::sync::Arc;

#[derive(Parser)]
#[clap(
    about = "Check the accumulator by verifying a range proof against all LedgerInfos newer than it."
)]
pub struct Cmd {
    #[clap(flatten)]
    db_dir: DbDir,

    start_version: Version,

    num_versions: usize,
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        let ledger_db = Arc::new(self.db_dir.open_ledger_db()?);
        let ledger_metadata_db = ledger_db.metadata_db();
        let ledger_info = ledger_metadata_db.get_latest_ledger_info()?;
        println!("Latest LedgerInfo: {:?}", ledger_info);

        println!("Checking Range proof...");

        let txn_infos: Vec<_> = ledger_db
            .transaction_info_db()
            .get_transaction_info_iter(self.start_version, self.num_versions)?
            .collect::<Result<_>>()?;
        ensure!(
            txn_infos.len() == self.num_versions,
            "expecting {} txns, got {}",
            self.num_versions,
            txn_infos.len(),
        );
        let txn_info_hashes: Vec<_> = txn_infos.iter().map(CryptoHash::hash).collect();

        let last_version = self.start_version + self.num_versions as u64 - 1;
        let last_version_epoch = ledger_metadata_db.get_epoch(last_version)?;
        // 用从目标 version 所属 epoch 到最新 epoch 的本地 LedgerInfo 逐个验证，
        // 以发现 accumulator 某段 proof 与不同 epoch root 的不一致。
        for epoch in last_version_epoch..=ledger_info.ledger_info().epoch() {
            println!("Check against epoch {} LedgerInfo.", epoch);
            let li = ledger_metadata_db.get_latest_ledger_info_in_epoch(epoch)?;
            println!(
                "    Root hash: {:?}",
                li.ledger_info().transaction_accumulator_hash()
            );
            let range_proof = ledger_db
                .transaction_accumulator_db()
                .get_transaction_range_proof(
                    Some(self.start_version),
                    self.num_versions as u64,
                    li.ledger_info().version(),
                )?;
            range_proof.verify(
                li.ledger_info().transaction_accumulator_hash(),
                Some(self.start_version),
                &txn_info_hashes,
            )?;
        }

        println!("Done.");
        Ok(())
    }
}
