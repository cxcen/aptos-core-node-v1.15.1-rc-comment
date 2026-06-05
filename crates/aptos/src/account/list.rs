// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::types::{
    CliCommand, CliConfig, CliError, CliTypedResult, ConfigSearchMode, ProfileOptions, RestOptions,
};
use aptos_types::account_address::AccountAddress;
use async_trait::async_trait;
use clap::{Parser, ValueEnum};
use serde_json::json;
use std::{
    fmt::{Display, Formatter},
    str::FromStr,
};

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum ListQuery {
    Balance,
    Modules,
    Resources,
}

impl Display for ListQuery {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            ListQuery::Balance => "balance",
            ListQuery::Modules => "modules",
            ListQuery::Resources => "resources",
        };
        write!(f, "{}", str)
    }
}

impl FromStr for ListQuery {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "balance" => Ok(ListQuery::Balance),
            "modules" => Ok(ListQuery::Modules),
            "resources" => Ok(ListQuery::Resources),
            _ => Err("Invalid query. Valid values are balance, modules, resources"),
        }
    }
}

/// 列出某个地址拥有的 resources、modules 或 balance。
///
/// 该命令通过 REST 读取查询时刻的链上状态；请求返回后发生的交易可能立即改变这些结果。
#[derive(Debug, Parser)]
pub struct ListAccount {
    /// 要列出 resources/modules/balance 的账号地址。
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub(crate) account: Option<AccountAddress>,

    /// 要列出的项目类型：[balance, resources, modules]。
    #[clap(long, value_enum, ignore_case = true, default_value_t = ListQuery::Resources)]
    pub(crate) query: ListQuery,

    #[clap(flatten)]
    pub(crate) rest_options: RestOptions,
    #[clap(flatten)]
    pub(crate) profile_options: ProfileOptions,
}

#[async_trait]
impl CliCommand<Vec<serde_json::Value>> for ListAccount {
    fn command_name(&self) -> &'static str {
        "ListAccount"
    }

    async fn execute(self) -> CliTypedResult<Vec<serde_json::Value>> {
        let account = if let Some(account) = self.account {
            account
        } else if let Some(Some(account)) = CliConfig::load_profile(
            self.profile_options.profile_name(),
            ConfigSearchMode::CurrentDirAndParents,
        )?
        .map(|p| p.account)
        {
            account
        } else {
            return Err(CliError::CommandArgumentError(
                "Please provide an account using --account or run aptos init".to_string(),
            ));
        };

        let client = self.rest_options.client(&self.profile_options)?;
        let response = match self.query {
            ListQuery::Balance => vec![client
                .get_account_balance(account, "0x1::aptos_coin::AptosCoin")
                .await?
                .into_inner()
                .into()],
            ListQuery::Modules => client
                .get_account_modules(account)
                .await?
                .into_inner()
                .into_iter()
                .map(|module| json!(module.try_parse_abi().unwrap()))
                .collect::<Vec<serde_json::Value>>(),
            ListQuery::Resources => client
                .get_account_resources(account)
                .await?
                .into_inner()
                .into_iter()
                .map(|resource| {
                    let mut map = serde_json::Map::new();
                    map.insert(resource.resource_type.to_canonical_string(), resource.data);
                    serde_json::Value::Object(map)
                })
                .collect::<Vec<serde_json::Value>>(),
        };

        Ok(response)
    }
}
