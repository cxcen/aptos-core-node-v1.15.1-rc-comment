// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义按账户查询交易摘要的物理索引 schema。
//!
//! key 由 `account_address` 和交易版本组成，value 是可直接用于账户交易列表的
//! `IndexedTransactionSummary`。拿到版本后仍可回表读取 `TransactionSchema` 或
//! `TransactionInfoSchema`。
//!
//! ```text
//! |<-------key------->|<---value--->|
//! | address | version | txn_summary |
//! ```

use crate::schema::{ensure_slice_len_eq, TRANSACTION_SUMMARIES_BY_ACCOUNT_CF_NAME};
use anyhow::Result;
use aptos_schemadb::{
    define_pub_schema,
    schema::{KeyCodec, ValueCodec},
};
use aptos_types::{
    account_address::AccountAddress,
    transaction::{IndexedTransactionSummary, Version},
};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use std::{convert::TryFrom, mem::size_of};

define_pub_schema!(
    TransactionSummariesByAccountSchema,
    Key,
    IndexedTransactionSummary,
    TRANSACTION_SUMMARIES_BY_ACCOUNT_CF_NAME
);

type Key = (AccountAddress, Version);

impl KeyCodec<TransactionSummariesByAccountSchema> for Key {
    fn encode_key(&self) -> Result<Vec<u8>> {
        let (ref account_address, version) = *self;

        let mut encoded = account_address.to_vec();
        encoded.write_u64::<BigEndian>(version)?;

        Ok(encoded)
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<Self>())?;

        let address = AccountAddress::try_from(&data[..AccountAddress::LENGTH])?;
        let version = (&data[AccountAddress::LENGTH..]).read_u64::<BigEndian>()?;

        Ok((address, version))
    }
}

impl ValueCodec<TransactionSummariesByAccountSchema> for IndexedTransactionSummary {
    fn encode_value(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(Into::into)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        bcs::from_bytes(data).map_err(Into::into)
    }
}

#[cfg(test)]
mod test;
