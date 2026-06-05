// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 警告：当前 captcha challenge 保存在内存中，没有按年龄或 map 大小淘汰；
//! 如果外部持续请求 challenge，可能造成服务进程内存膨胀。

use super::{CheckerData, CheckerTrait};
use crate::endpoints::{
    AptosTapError, AptosTapErrorCode, RejectionReason, RejectionReasonCode, CAPTCHA_KEY,
    CAPTCHA_VALUE,
};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use captcha::{
    filters::{Dots, Grid, Noise, Wave},
    Captcha,
};
use futures::lock::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TapCaptchaCheckerConfig {}

pub struct TapCaptchaChecker {
    #[allow(dead_code)]
    config: TapCaptchaCheckerConfig,

    /// 指向共享 CaptchaManager 的引用；checker 和 `/request_captcha` 端点
    /// 必须看到同一份 challenge 状态。
    captcha_manager: Arc<Mutex<CaptchaManager>>,
}

impl TapCaptchaChecker {
    pub fn new(
        config: TapCaptchaCheckerConfig,
        captcha_manager: Arc<Mutex<CaptchaManager>>,
    ) -> Result<Self> {
        Ok(Self {
            config,
            captcha_manager,
        })
    }
}

#[async_trait]
impl CheckerTrait for TapCaptchaChecker {
    async fn check(
        &self,
        data: CheckerData,
        _dry_run: bool,
    ) -> Result<Vec<RejectionReason>, AptosTapError> {
        let captcha_key = match data.headers.get(CAPTCHA_KEY) {
            Some(header_value) => match header_value
                .to_str()
                .map_err(|e| {
                    AptosTapError::new_with_error_code(e, AptosTapErrorCode::InvalidRequest)
                })?
                .parse::<u32>()
            {
                Ok(value) => value,
                Err(e) => {
                    return Ok(vec![RejectionReason::new(
                        format!("Captcha value not a number: {:#}", e),
                        RejectionReasonCode::CaptchaInvalid,
                    )])
                },
            },
            None => {
                return Ok(vec![RejectionReason::new(
                    format!("Captcha header {} not found", CAPTCHA_KEY),
                    RejectionReasonCode::CaptchaInvalid,
                )])
            },
        };

        let captcha_value = match data.headers.get(CAPTCHA_VALUE) {
            Some(header_value) => header_value.to_str().map_err(|e| {
                AptosTapError::new_with_error_code(e, AptosTapErrorCode::InvalidRequest)
            })?,
            None => {
                return Ok(vec![RejectionReason::new(
                    format!("Captcha header {} not found", CAPTCHA_VALUE),
                    RejectionReasonCode::CaptchaInvalid,
                )])
            },
        };

        let captcha_correct = match self
            .captcha_manager
            .lock()
            .await
            .check_challenge(captcha_key, captcha_value)
        {
            Ok(correct) => correct,
            Err(e) => {
                return Ok(vec![RejectionReason::new(
                    format!("Captcha key unknown: {}", e),
                    RejectionReasonCode::CaptchaInvalid,
                )])
            },
        };

        if !captcha_correct {
            return Ok(vec![RejectionReason::new(
                format!("Captcha value {} incorrect", captcha_value),
                RejectionReasonCode::CaptchaInvalid,
            )]);
        }

        Ok(vec![])
    }

    fn cost(&self) -> u8 {
        3
    }
}

/// CaptchaManager 负责生成 captcha challenge，并在后续 `/fund` 请求中校验。
/// 当前实现只使用进程内内存，因此多实例部署时客户端应依赖 cookie sticky
/// routing 命中同一实例；后续可以抽象成 trait 并接入持久化存储。
#[derive(Debug, Default)]
pub struct CaptchaManager {
    /// challenge 创建后返回 captcha 图片和随机 key；客户端第二次请求必须
    /// 带回该 key。本 map 保存随机 key 到 captcha 正确答案的映射。
    challenges: HashMap<u32, String>,
}

impl CaptchaManager {
    pub fn new() -> Self {
        Self {
            challenges: HashMap::new(),
        }
    }

    /// 创建新的 captcha challenge，返回图片字节和客户端提交答案时必须携带
    /// 的 key。
    pub fn create_challenge(&mut self) -> Result<(u32, Vec<u8>)> {
        // 生成客户端后续要带回的随机 key。
        let key = rand::thread_rng().gen_range(0, u32::MAX - 1);

        // 生成 captcha 图片和对应答案。
        let (name, image) = Captcha::new()
            .add_chars(5)
            .apply_filter(Noise::new(0.4))
            .apply_filter(Wave::new(4.0, 6.0).vertical())
            .apply_filter(Wave::new(3.0, 2.0).horizontal())
            .apply_filter(Grid::new(10, 6))
            .apply_filter(Dots::new(8))
            .as_tuple()
            .context("Failed to generate captcha")?;

        // 记录 key 到答案的映射，等待 `/fund` 校验。
        self.challenges.insert(key, name);

        // 返回 `(key, captcha image bytes)`。
        Ok((key, image))
    }

    /// 校验 captcha challenge；答案正确时消费该 key，避免重复使用。
    pub fn check_challenge(&mut self, key: u32, value: &str) -> Result<bool> {
        match self.challenges.get(&key) {
            Some(captcha) => {
                if captcha == value {
                    self.challenges.remove(&key);
                    Ok(true)
                } else {
                    Ok(false)
                }
            },
            None => bail!("Captcha key unknown: {}", key),
        }
    }
}
