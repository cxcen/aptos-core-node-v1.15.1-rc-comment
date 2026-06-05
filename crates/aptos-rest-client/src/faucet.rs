// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{error::FaucetClientError, Client, Result};
use aptos_types::transaction::SignedTransaction;
use move_core_types::account_address::AccountAddress;
use reqwest::{Client as ReqwestClient, Response, Url};
use std::time::Duration;

pub struct FaucetClient {
    faucet_url: Url,
    inner: ReqwestClient,
    rest_client: Client,
    token: Option<String>,
}

impl FaucetClient {
    pub fn new(faucet_url: Url, rest_url: Url) -> Self {
        Self::new_from_rest_client(faucet_url, Client::new(rest_url))
    }

    pub fn new_for_testing(faucet_url: Url, rest_url: Url) -> Self {
        Self {
            faucet_url,
            inner: ReqwestClient::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
            rest_client: Client::new(rest_url)
                // 默认路径会带版本前缀，例如 `v1`。faucet 测试使用的 fake API 没有
                // versioned API，因此这里设置为 `/`。
                .version_path_base("/".to_string())
                .unwrap(),
            token: None,
        }
    }

    pub fn new_from_rest_client(faucet_url: Url, rest_client: Client) -> Self {
        Self {
            faucet_url,
            inner: ReqwestClient::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
            rest_client,
            token: None,
        }
    }

    // 设置 auth token。
    pub fn with_auth_token(mut self, token: String) -> Self {
        self.token = Some(token);
        self
    }

    /// 通过 faucet 服务端创建零余额账户。
    pub async fn create_account(&self, address: AccountAddress) -> Result<()> {
        let mut url = self.faucet_url.clone();
        url.set_path("mint");
        let query = format!("auth_key={}&amount=0&return_txns=true", address);
        url.set_query(Some(&query));

        let response = self.build_and_submit_request(url).await?;
        let status_code = response.status();
        let body = response.text().await.map_err(FaucetClientError::decode)?;
        if !status_code.is_success() {
            return Err(anyhow::anyhow!("body: {}", body));
        }

        let bytes = hex::decode(body).map_err(FaucetClientError::decode)?;
        let txns: Vec<SignedTransaction> =
            bcs::from_bytes(&bytes).map_err(FaucetClientError::decode)?;

        self.rest_client
            .wait_for_signed_transaction(&txns[0])
            .await
            .map_err(FaucetClientError::unknown)?;

        Ok(())
    }

    /// 请求 faucet 服务端给账户注入指定金额。
    pub async fn fund(&self, address: AccountAddress, amount: u64) -> Result<()> {
        let mut url = self.faucet_url.clone();
        url.set_path("mint");
        let query = format!("auth_key={}&amount={}&return_txns=true", address, amount);
        url.set_query(Some(&query));

        // Faucet 服务端返回创建/注资账户的 transaction；客户端在返回前等待该
        // transaction 被 REST fullnode 观察到。
        let response = self.build_and_submit_request(url).await?;
        let status_code = response.status();
        let body = response.text().await.map_err(FaucetClientError::decode)?;
        if !status_code.is_success() {
            return Err(FaucetClientError::status(status_code.as_u16()).into());
        }

        let bytes = hex::decode(body).map_err(FaucetClientError::decode)?;
        let txns: Vec<SignedTransaction> =
            bcs::from_bytes(&bytes).map_err(FaucetClientError::decode)?;

        self.rest_client
            .wait_for_signed_transaction(&txns[0])
            .await
            .map_err(FaucetClientError::unknown)?;

        Ok(())
    }

    // 创建账户并注资。
    pub async fn mint(&self, address: AccountAddress, amount: u64) -> Result<()> {
        self.create_account(address).await?;
        self.fund(address, amount).await?;

        Ok(())
    }

    // 构造并发送 faucet 请求的客户端辅助函数；这里只负责客户端请求构造和提交。
    async fn build_and_submit_request(&self, url: Url) -> Result<Response> {
        // 构造 POST 请求，设置空 body 的 content-length，并按需附加 Authorization。
        let mut request = self.inner.post(url).header("content-length", 0);
        if let Some(token) = &self.token {
            request = request.header("Authorization", format!("Bearer {}", token));
        }

        // 发送请求并返回 faucet 服务端的原始响应。
        let response = request.send().await.map_err(FaucetClientError::request)?;
        Ok(response)
    }
}
