// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! challenge-response 鉴权使用的本地 challenge cache。
//!
//! cache 只保存服务端签发的 challenge，用于防止：
//! - replay attack：同一个 challenge 成功消费后不能再次使用；
//! - bypass attack：客户端不能用自造 challenge 直接完成签名验证。

use crate::metrics::{
    ChallengeCacheOp, CHALLENGE_CACHE_KEYS, CHALLENGE_CACHE_LAST_STORE_TIMESTAMP,
    CHALLENGE_CACHE_OPERATIONS, CHALLENGE_CACHE_SIZE,
};
use aptos_infallible::RwLock;
use aptos_types::{account_address::AccountAddress, chain_id::ChainId};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// challenge 默认 TTL，当前为 5 分钟。
const CHALLENGE_CACHE_TTL: Duration = Duration::from_secs(300);

/// 单个 address 最多保留的未消费 challenge 数，避免恶意请求耗尽内存。
const MAX_CHALLENGES_PER_ADDRESS: usize = 5;

/// 带过期元数据的缓存 challenge。
#[derive(Clone, Debug)]
struct CachedChallenge {
    /// 实际 challenge 字符串。
    challenge: String,
    /// 该 challenge 的绝对过期时间。
    expires_at: Instant,
}

impl CachedChallenge {
    fn new(challenge: String, ttl: Duration) -> Self {
        Self {
            challenge,
            expires_at: Instant::now() + ttl,
        }
    }

    fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}

/// challenge cache 的键：(contract_name, chain_id, address)。
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
struct CacheKey {
    contract_name: String,
    chain_id: ChainId,
    address: AccountAddress,
}

/// 线程安全的服务端 challenge cache。
#[derive(Clone)]
pub struct ChallengeCache {
    /// 从 cache key 到该身份下未消费 challenge 列表的映射。
    cache: Arc<RwLock<HashMap<CacheKey, Vec<CachedChallenge>>>>,
    /// challenge 存活时间。
    ttl: Duration,
}

impl ChallengeCache {
    /// 使用默认 TTL 创建 challenge cache。
    pub fn new() -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            ttl: CHALLENGE_CACHE_TTL,
        }
    }

    /// 使用自定义 TTL 创建 challenge cache，仅用于测试。
    #[cfg(test)]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            ttl,
        }
    }

    /// 保存新签发的 challenge。
    ///
    /// 返回 Unix 秒级过期时间；调用方可把该值返回给客户端展示或调试。
    pub fn store_challenge(
        &self,
        contract_name: &str,
        chain_id: &ChainId,
        address: &AccountAddress,
        challenge: String,
    ) -> u64 {
        let key = CacheKey {
            contract_name: contract_name.to_string(),
            chain_id: *chain_id,
            address: *address,
        };

        let cached = CachedChallenge::new(challenge, self.ttl);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expires_at_unix = now_unix + self.ttl.as_secs();

        let mut cache = self.cache.write();
        let challenges = cache.entry(key).or_default();

        // 先清理已过期 challenge，避免过期条目占用 per-address 配额。
        challenges.retain(|c| !c.is_expired());

        // 限制单个 address 的 pending challenge 数。
        let evicted = challenges.len() >= MAX_CHALLENGES_PER_ADDRESS;
        if evicted {
            // 超过上限时移除最早的 challenge。
            challenges.remove(0);
            CHALLENGE_CACHE_OPERATIONS
                .with_label_values(&[contract_name, ChallengeCacheOp::Evicted.as_str()])
                .inc();
        }

        challenges.push(cached);

        // 记录 store 操作并更新 gauge；这些指标只用于观测鉴权缓存状态。
        CHALLENGE_CACHE_OPERATIONS
            .with_label_values(&[contract_name, ChallengeCacheOp::Store.as_str()])
            .inc();
        CHALLENGE_CACHE_LAST_STORE_TIMESTAMP
            .with_label_values(&[contract_name])
            .set(now_unix as i64);

        // 按 contract 维度统计缓存大小。
        let contract_challenges: usize = cache
            .iter()
            .filter(|(k, _)| k.contract_name == contract_name)
            .map(|(_, v)| v.len())
            .sum();
        let contract_keys: usize = cache
            .iter()
            .filter(|(k, _)| k.contract_name == contract_name)
            .count();
        CHALLENGE_CACHE_SIZE
            .with_label_values(&[contract_name])
            .set(contract_challenges as i64);
        CHALLENGE_CACHE_KEYS
            .with_label_values(&[contract_name])
            .set(contract_keys as i64);

        expires_at_unix
    }

    /// 验证并消费 challenge。
    ///
    /// challenge 合法时返回 `Ok(())`，并从 cache 中删除该 challenge。
    /// 无效、已消费或过期时返回错误。
    ///
    /// 注意：成功路径一定会消费 challenge，这是防 replay 的核心语义。
    pub fn verify_and_consume(
        &self,
        contract_name: &str,
        chain_id: &ChainId,
        address: &AccountAddress,
        challenge: &str,
    ) -> Result<(), ChallengeError> {
        let key = CacheKey {
            contract_name: contract_name.to_string(),
            chain_id: *chain_id,
            address: *address,
        };

        let mut cache = self.cache.write();

        // 找到该 contract/chain/address 对应的 pending challenge 列表。
        let challenges = match cache.get_mut(&key) {
            Some(c) => c,
            None => {
                CHALLENGE_CACHE_OPERATIONS
                    .with_label_values(&[contract_name, ChallengeCacheOp::VerifyNotFound.as_str()])
                    .inc();
                return Err(ChallengeError::NotFound);
            },
        };

        // 先清理过期 challenge；被清理的 challenge 随后会表现为 NotFound。
        challenges.retain(|c| !c.is_expired());

        // 查找与客户端提交值完全一致的 challenge。
        let idx = match challenges.iter().position(|c| c.challenge == challenge) {
            Some(i) => i,
            None => {
                CHALLENGE_CACHE_OPERATIONS
                    .with_label_values(&[contract_name, ChallengeCacheOp::VerifyNotFound.as_str()])
                    .inc();
                return Err(ChallengeError::NotFound);
            },
        };

        // retain 后理论上不会再过期，这里保留二次检查作为保守防线。
        if challenges[idx].is_expired() {
            challenges.remove(idx);
            CHALLENGE_CACHE_OPERATIONS
                .with_label_values(&[contract_name, ChallengeCacheOp::VerifyExpired.as_str()])
                .inc();
            Self::update_size_metrics(&cache, contract_name);
            return Err(ChallengeError::Expired);
        }

        // 删除 challenge，确保同一个签名不能再次通过验证。
        challenges.remove(idx);

        // 删除空列表，避免 cache key 泄漏。
        if challenges.is_empty() {
            cache.remove(&key);
        }

        // 记录成功验证并刷新 size 指标。
        CHALLENGE_CACHE_OPERATIONS
            .with_label_values(&[contract_name, ChallengeCacheOp::VerifySuccess.as_str()])
            .inc();
        Self::update_size_metrics(&cache, contract_name);

        Ok(())
    }

    /// cache 变更后按 contract 刷新 size 指标的辅助函数。
    fn update_size_metrics(cache: &HashMap<CacheKey, Vec<CachedChallenge>>, contract_name: &str) {
        let contract_challenges: usize = cache
            .iter()
            .filter(|(k, _)| k.contract_name == contract_name)
            .map(|(_, v)| v.len())
            .sum();
        let contract_keys: usize = cache
            .iter()
            .filter(|(k, _)| k.contract_name == contract_name)
            .count();
        CHALLENGE_CACHE_SIZE
            .with_label_values(&[contract_name])
            .set(contract_challenges as i64);
        CHALLENGE_CACHE_KEYS
            .with_label_values(&[contract_name])
            .set(contract_keys as i64);
    }

    /// 清理 cache 中所有过期 challenge。
    #[allow(dead_code)]
    pub fn cleanup_expired(&self) {
        let mut cache = self.cache.write();
        // 先在每个 key 内移除过期 challenge。
        for challenges in cache.values_mut() {
            challenges.retain(|c| !c.is_expired());
        }
        // 再移除空列表对应的 key。
        cache.retain(|_, v| !v.is_empty());
    }

    /// 返回 cache 统计信息，仅用于测试或诊断。
    #[allow(dead_code)]
    pub fn stats(&self) -> CacheStats {
        let cache = self.cache.read();
        let mut total_challenges = 0;
        let mut expired_challenges = 0;

        for challenges in cache.values() {
            for c in challenges {
                total_challenges += 1;
                if c.is_expired() {
                    expired_challenges += 1;
                }
            }
        }

        CacheStats {
            total_keys: cache.len(),
            total_challenges,
            active_challenges: total_challenges - expired_challenges,
            expired_challenges,
        }
    }
}

impl Default for ChallengeCache {
    fn default() -> Self {
        Self::new()
    }
}

/// challenge 验证错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeError {
    /// 未找到 challenge，可能从未签发、已消费或被过期清理。
    NotFound,
    /// challenge 已过期。
    Expired,
}

impl std::fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChallengeError::NotFound => {
                write!(f, "challenge not found (not issued or already used)")
            },
            ChallengeError::Expired => write!(f, "challenge has expired"),
        }
    }
}

impl std::error::Error for ChallengeError {}

/// challenge cache 统计信息。
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CacheStats {
    pub total_keys: usize,
    pub total_challenges: usize,
    pub active_challenges: usize,
    pub expired_challenges: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;

    #[test]
    fn test_store_and_verify_challenge() {
        let cache = ChallengeCache::new();
        let contract = "test_contract";
        let chain_id = ChainId::new(1);
        let addr = AccountAddress::from_hex_literal("0x1").unwrap();
        let challenge = "test-challenge-123";

        // 存储 challenge。
        cache.store_challenge(contract, &chain_id, &addr, challenge.to_string());

        // 第一次验证并消费应成功。
        assert!(cache
            .verify_and_consume(contract, &chain_id, &addr, challenge)
            .is_ok());

        // 第二次验证应失败，因为 challenge 已被消费。
        assert_eq!(
            cache.verify_and_consume(contract, &chain_id, &addr, challenge),
            Err(ChallengeError::NotFound)
        );
    }

    #[test]
    fn test_challenge_not_found() {
        let cache = ChallengeCache::new();
        let contract = "test_contract";
        let chain_id = ChainId::new(1);
        let addr = AccountAddress::from_hex_literal("0x1").unwrap();

        // 验证不存在的 challenge。
        assert_eq!(
            cache.verify_and_consume(contract, &chain_id, &addr, "fake-challenge"),
            Err(ChallengeError::NotFound)
        );
    }

    #[test]
    fn test_wrong_challenge() {
        let cache = ChallengeCache::new();
        let contract = "test_contract";
        let chain_id = ChainId::new(1);
        let addr = AccountAddress::from_hex_literal("0x1").unwrap();

        // 存储一个真实 challenge。
        cache.store_challenge(contract, &chain_id, &addr, "real-challenge".to_string());

        // 提交不同 challenge 应失败。
        assert_eq!(
            cache.verify_and_consume(contract, &chain_id, &addr, "fake-challenge"),
            Err(ChallengeError::NotFound)
        );

        // 原始 challenge 未被错误请求消费，仍应可用。
        assert!(cache
            .verify_and_consume(contract, &chain_id, &addr, "real-challenge")
            .is_ok());
    }

    #[test]
    fn test_challenge_expiration() {
        let cache = ChallengeCache::with_ttl(Duration::from_millis(50));
        let contract = "test_contract";
        let chain_id = ChainId::new(1);
        let addr = AccountAddress::from_hex_literal("0x1").unwrap();
        let challenge = "expiring-challenge";

        // 存储会过期的 challenge。
        cache.store_challenge(contract, &chain_id, &addr, challenge.to_string());

        // 等待过期。
        sleep(Duration::from_millis(100));

        // 过期 challenge 已被 retain 清理，因此表现为 NotFound。
        assert_eq!(
            cache.verify_and_consume(contract, &chain_id, &addr, challenge),
            Err(ChallengeError::NotFound) // NotFound because expired challenges are removed
        );
    }

    #[test]
    fn test_different_contracts_isolated() {
        let cache = ChallengeCache::new();
        let chain_id = ChainId::new(1);
        let addr = AccountAddress::from_hex_literal("0x1").unwrap();
        let challenge = "shared-challenge";

        // 为 contract1 存储 challenge。
        cache.store_challenge("contract1", &chain_id, &addr, challenge.to_string());

        // contract2 不能消费 contract1 的 challenge。
        assert_eq!(
            cache.verify_and_consume("contract2", &chain_id, &addr, challenge),
            Err(ChallengeError::NotFound)
        );

        // contract1 自身仍应能消费该 challenge。
        assert!(cache
            .verify_and_consume("contract1", &chain_id, &addr, challenge)
            .is_ok());
    }

    #[test]
    fn test_different_addresses_isolated() {
        let cache = ChallengeCache::new();
        let contract = "test_contract";
        let chain_id = ChainId::new(1);
        let addr1 = AccountAddress::from_hex_literal("0x1").unwrap();
        let addr2 = AccountAddress::from_hex_literal("0x2").unwrap();
        let challenge = "shared-challenge";

        // 为 addr1 存储 challenge。
        cache.store_challenge(contract, &chain_id, &addr1, challenge.to_string());

        // addr2 不能消费 addr1 的 challenge。
        assert_eq!(
            cache.verify_and_consume(contract, &chain_id, &addr2, challenge),
            Err(ChallengeError::NotFound)
        );

        // addr1 自身仍应能消费该 challenge。
        assert!(cache
            .verify_and_consume(contract, &chain_id, &addr1, challenge)
            .is_ok());
    }

    #[test]
    fn test_max_challenges_per_address() {
        let cache = ChallengeCache::new();
        let contract = "test_contract";
        let chain_id = ChainId::new(1);
        let addr = AccountAddress::from_hex_literal("0x1").unwrap();

        // 存储超过 MAX_CHALLENGES_PER_ADDRESS 的 challenge。
        for i in 0..=MAX_CHALLENGES_PER_ADDRESS {
            cache.store_challenge(contract, &chain_id, &addr, format!("challenge-{}", i));
        }

        // 最早的 challenge 应被淘汰。
        assert_eq!(
            cache.verify_and_consume(contract, &chain_id, &addr, "challenge-0"),
            Err(ChallengeError::NotFound)
        );

        // 最新 challenge 应保留并可消费。
        let last_challenge = format!("challenge-{}", MAX_CHALLENGES_PER_ADDRESS);
        assert!(cache
            .verify_and_consume(contract, &chain_id, &addr, &last_challenge)
            .is_ok());
    }
}
