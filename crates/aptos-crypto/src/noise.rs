// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Noise 是一个 [protocol framework](https://noiseprotocol.org/)，本库用它加密并认证
//! 网络节点之间的通信。
//!
//! 本文件实现 Noise_IK_25519_AESGCM_SHA256 的精简版本，即只实现我们需要的部分
//! （IK handshake）。
//!
//! 注意：要受益于 AES 硬件支持，必须用以下 flags 构建此 crate：
//! `RUSTFLAGS="-Ctarget-cpu=skylake -Ctarget-feature=+aes,+sse2,+sse4.1,+ssse3"`。
//!
//! 注意：这里不能使用 `ring` crate 中更不容易误用的类型，例如 OpeningKey/SealingKey 和
//! NonceSequence，因为 Noise 的 key derivation 并不简单，且要求我们以字节数组形式处理
//! keys。因此这里使用 `LessSafeKey`、`UnboundKey` 和 `Nonce::assume_unique_for_key`。
//! 调用方必须维护每个 session 中 nonce 不重复的边界。
//!
//! 使用示例：
//!
//! ```
//! use aptos_crypto::{noise, x25519, traits::*};
//! use rand::prelude::*;
//!
//! # fn main() -> Result<(), aptos_crypto::noise::NoiseError> {
//! let mut rng = rand::thread_rng();
//! let initiator_static = x25519::PrivateKey::generate(&mut rng);
//! let responder_static = x25519::PrivateKey::generate(&mut rng);
//! let responder_public = responder_static.public_key();
//!
//! let initiator = noise::NoiseConfig::new(initiator_static);
//! let responder = noise::NoiseConfig::new(responder_static);
//!
//! let payload1 = b"the client can send an optional payload in the first message";
//! let mut buffer = vec![0u8; noise::handshake_init_msg_len(payload1.len())];
//! let initiator_state = initiator
//!   .initiate_connection(&mut rng, b"prologue", responder_public, Some(payload1), &mut buffer)?;
//!
//! let payload2 = b"the server can send an optional payload as well as part of the handshake";
//! let mut buffer2 = vec![0u8; noise::handshake_resp_msg_len(payload2.len())];
//! let (received_payload, mut responder_session) = responder
//!   .respond_to_client_and_finalize(&mut rng, b"prologue", &buffer, Some(payload2), &mut buffer2)?;
//! assert_eq!(received_payload.as_slice(), &payload1[..]);
//!
//! let (received_payload, mut initiator_session) = initiator
//!   .finalize_connection(initiator_state, &buffer2)?;
//! assert_eq!(received_payload.as_slice(), &payload2[..]);
//!
//! let message_sent = b"hello world".to_vec();
//! let mut buffer = message_sent.clone();
//! let auth_tag = initiator_session
//!   .write_message_in_place(&mut buffer)?;
//! buffer.extend_from_slice(&auth_tag);
//!
//! let received_message = responder_session
//!   .read_message_in_place(&mut buffer)?;
//!
//! assert_eq!(received_message, message_sent.as_slice());
//!
//! # Ok(())
//! # }
//! ```
//!
#![allow(clippy::arithmetic_side_effects)]

use crate::{hash::HashValue, hkdf::Hkdf, traits::Uniform as _, x25519, ValidCryptoMaterial};
use ring::aead::{self, Aad, LessSafeKey, UnboundKey};
use sha2::Digest;
use std::{
    convert::{TryFrom as _, TryInto},
    io::{Cursor, Read as _, Write as _},
};
use thiserror::Error;

//
// 常用常量
// --------
//

/// 按规范，Noise 消息不能大于 65535 字节。
pub const MAX_SIZE_NOISE_MSG: usize = 65535;

/// AES-GCM 的 authentication tag 长度。
pub const AES_GCM_TAGLEN: usize = 16;

/// 本文件实现的唯一 Noise handshake protocol。
const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_AESGCM_SHA256\0\0\0\0";

/// 本实现用于 AES-GCM 的 nonce 大小。
const AES_NONCE_SIZE: usize = 12;

/// 获取明文加密后扩展大小的便捷 const fn。
pub const fn encrypted_len(plaintext_len: usize) -> usize {
    plaintext_len + AES_GCM_TAGLEN
}

/// 根据 ciphertext 大小获取 plaintext 大小的便捷 const fn。
pub const fn decrypted_len(ciphertext_len: usize) -> usize {
    ciphertext_len - AES_GCM_TAGLEN
}

/// 获取第一条 handshake message 大小的便捷 const fn。
pub const fn handshake_init_msg_len(payload_len: usize) -> usize {
    // e
    let e_len = x25519::PUBLIC_KEY_SIZE;
    // 加密后的 s
    let enc_s_len = encrypted_len(x25519::PUBLIC_KEY_SIZE);
    // 加密后的 payload
    let enc_payload_len = encrypted_len(payload_len);
    //
    e_len + enc_s_len + enc_payload_len
}

/// 获取第二条 handshake message 大小的便捷 const fn。
pub const fn handshake_resp_msg_len(payload_len: usize) -> usize {
    // e
    let e_len = x25519::PUBLIC_KEY_SIZE;
    // 加密后的 payload
    let enc_payload_len = encrypted_len(payload_len);
    //
    e_len + enc_payload_len
}

/// 将 `&[u8]` AES key 包装成 `ring` crate 的 `LessSafeKey` 类型的便捷方法。
fn aes_key(key: &[u8]) -> LessSafeKey {
    LessSafeKey::new(
        UnboundKey::new(&aead::AES_256_GCM, key).expect("Unexpected AES256-GCM key length"),
    )
}

/// 本实现依赖所用 hash 函数输出为 256 bit 这一事实。
#[rustfmt::skip]
const _: [(); 32] = [(); HashValue::LENGTH];

//
// 错误
// ----
//

/// NoiseError enum 表示 noise 可能返回给 crate 用户的不同错误类型。
#[derive(Debug, Error)]
pub enum NoiseError {
    /// 收到的消息太短，无法包含预期数据。
    #[error("noise: the received message is too short to contain the expected data")]
    MsgTooShort,

    /// HKDF 失败（实践中 HKDF 没有理由失败）。
    #[error("noise: HKDF has failed")]
    Hkdf,

    /// 加密失败（实践中加密没有理由失败）。
    #[error("noise: encryption has failed")]
    Encrypt,

    /// 无法解密收到的数据（很可能数据已被篡改）。
    #[error("noise: could not decrypt the received data")]
    Decrypt,

    /// 收到的 public key 格式错误。
    #[error("noise: the public key received is of the wrong format")]
    WrongPublicKeyReceived,

    /// session 因解密错误而关闭。
    #[error("noise: session was closed due to decrypt error")]
    SessionClosed,

    /// 尝试发送的 payload 太大。
    #[error("noise: the payload that we are trying to send is too large")]
    PayloadTooLarge,

    /// 收到的消息太大。
    #[error("noise: the message we received is too large")]
    ReceivedMsgTooLarge,

    /// 作为参数传入的 response buffer 太小。
    #[error("noise: the response buffer passed as argument is too small")]
    ResponseBufferTooSmall,

    /// nonce 超过 u64 最大值（实践中不应发生）。
    #[error("noise: the nonce exceeds the maximum u64 value")]
    NonceOverflow,
}

//
// 辅助函数
// --------
//

fn hash(data: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(data).to_vec()
}

fn hkdf(ck: &[u8], dh_output: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>), NoiseError> {
    let dh_output = dh_output.unwrap_or(&[]);
    let hkdf_output = if dh_output.is_empty() {
        Hkdf::<sha2::Sha256>::extract_then_expand_no_ikm(Some(ck), None, 64)
    } else {
        Hkdf::<sha2::Sha256>::extract_then_expand(Some(ck), dh_output, None, 64)
    };

    let hkdf_output = hkdf_output.map_err(|_| NoiseError::Hkdf)?;
    let (k1, k2) = hkdf_output.split_at(32);
    Ok((k1.to_vec(), k2.to_vec()))
}

fn mix_hash(h: &mut Vec<u8>, data: &[u8]) {
    h.extend_from_slice(data);
    *h = hash(h);
}

fn mix_key(ck: &mut Vec<u8>, dh_output: &[u8]) -> Result<Vec<u8>, NoiseError> {
    let (new_ck, k) = hkdf(ck, Some(dh_output))?;
    *ck = new_ck;
    Ok(k)
}

//
// Noise 实现
// ----------
//

/// initiator 和 responder 共用的 key holder 结构。
#[derive(Debug)]
pub struct NoiseConfig {
    private_key: x25519::PrivateKey,
    public_key: x25519::PublicKey,
}

/// 这些字段含义请参考 Noise protocol framework 规范。
#[cfg_attr(test, derive(Clone))]
pub struct InitiatorHandshakeState {
    /// rolling hash。
    h: Vec<u8>,
    /// chaining key。
    ck: Vec<u8>,
    /// ephemeral key。
    e: x25519::PrivateKey,
    /// 使用的 remote static key。
    rs: x25519::PublicKey,
}

/// 这些字段含义请参考 Noise protocol framework 规范。
#[cfg_attr(test, derive(Clone))]
pub struct ResponderHandshakeState {
    /// rolling hash。
    h: Vec<u8>,
    /// chaining key。
    ck: Vec<u8>,
    /// 收到的 remote static key。
    rs: x25519::PublicKey,
    /// 收到的 remote ephemeral key。
    re: x25519::PublicKey,
}

impl NoiseConfig {
    /// peer 必须先通过此函数创建 NoiseConfig，才能连接其他 peer。
    pub fn new(private_key: x25519::PrivateKey) -> Self {
        // 这里也可以接收 public key 作为参数，那样更快，但当前写法更清晰。
        let public_key = private_key.public_key();
        Self {
            private_key,
            public_key,
        }
    }

    /// 访问配置 public key 的便捷 getter。
    pub fn public_key(&self) -> x25519::PublicKey {
        self.public_key
    }

    //
    // Initiator
    // ---------

    /// initiator 可用此函数与已知 responder 发起 handshake。
    pub fn initiate_connection(
        &self,
        rng: &mut (impl rand::RngCore + rand::CryptoRng),
        prologue: &[u8],
        remote_public: x25519::PublicKey,
        payload: Option<&[u8]>,
        response_buffer: &mut [u8],
    ) -> Result<InitiatorHandshakeState, NoiseError> {
        // 检查。
        let payload_len = payload.map(<[u8]>::len).unwrap_or(0);
        let buffer_size_required = handshake_init_msg_len(payload_len);
        if buffer_size_required > MAX_SIZE_NOISE_MSG {
            return Err(NoiseError::PayloadTooLarge);
        }
        if response_buffer.len() < buffer_size_required {
            return Err(NoiseError::ResponseBufferTooSmall);
        }
        // 初始化。
        let mut h = PROTOCOL_NAME.to_vec();
        let mut ck = PROTOCOL_NAME.to_vec();
        let rs = remote_public; // for naming consistency with the specification
        mix_hash(&mut h, prologue);
        mix_hash(&mut h, rs.as_slice());

        // -> e
        let e = x25519::PrivateKey::generate(rng);
        let e_pub = e.public_key();

        mix_hash(&mut h, e_pub.as_slice());
        let mut response_buffer = Cursor::new(response_buffer);
        response_buffer
            .write(e_pub.as_slice())
            .map_err(|_| NoiseError::ResponseBufferTooSmall)?;

        // -> es
        let dh_output = e.diffie_hellman(&rs);
        let k = mix_key(&mut ck, &dh_output)?;

        // -> s
        let aead = aes_key(&k[..]);
        let mut in_out = self.public_key.to_bytes();
        let nonce = aead::Nonce::assume_unique_for_key([0u8; AES_NONCE_SIZE]);

        aead.seal_in_place_append_tag(nonce, Aad::from(&h), &mut in_out)
            .map_err(|_| NoiseError::Encrypt)?;

        mix_hash(&mut h, &in_out[..]);
        response_buffer
            .write(&in_out[..])
            .map_err(|_| NoiseError::ResponseBufferTooSmall)?;

        // -> ss
        let dh_output = self.private_key.diffie_hellman(&rs);
        let k = mix_key(&mut ck, &dh_output)?;

        // -> payload
        let aead = aes_key(&k[..]);
        let mut in_out = payload.unwrap_or(&[]).to_vec();
        let nonce = aead::Nonce::assume_unique_for_key([0u8; AES_NONCE_SIZE]);

        aead.seal_in_place_append_tag(nonce, Aad::from(&h), &mut in_out)
            .map_err(|_| NoiseError::Encrypt)?;

        mix_hash(&mut h, &in_out[..]);

        response_buffer
            .write(&in_out[..])
            .map_err(|_| NoiseError::ResponseBufferTooSmall)?;

        // return
        let handshake_state = InitiatorHandshakeState { h, ck, e, rs };
        Ok(handshake_state)
    }

    /// client 在收到 server 响应后，可调用此函数 finalize connection。
    pub fn finalize_connection(
        &self,
        handshake_state: InitiatorHandshakeState,
        received_message: &[u8],
    ) -> Result<(Vec<u8>, NoiseSession), NoiseError> {
        // 检查。
        if received_message.len() > MAX_SIZE_NOISE_MSG {
            return Err(NoiseError::ReceivedMsgTooLarge);
        }
        // 取回 handshake state。
        let InitiatorHandshakeState {
            mut h,
            mut ck,
            e,
            rs,
        } = handshake_state;

        // <- e
        let mut re = [0u8; x25519::PUBLIC_KEY_SIZE];
        let mut cursor = Cursor::new(received_message);
        cursor
            .read_exact(&mut re)
            .map_err(|_| NoiseError::MsgTooShort)?;
        mix_hash(&mut h, &re);
        let re = x25519::PublicKey::from(re);

        // <- ee
        let dh_output = e.diffie_hellman(&re);
        mix_key(&mut ck, &dh_output)?;

        // <- se
        let dh_output = self.private_key.diffie_hellman(&re);
        let k = mix_key(&mut ck, &dh_output)?;

        // <- payload
        let offset = cursor.position() as usize;

        let aead = aes_key(&k[..]);
        let mut in_out = cursor.into_inner()[offset..].to_vec();
        let nonce = aead::Nonce::assume_unique_for_key([0u8; AES_NONCE_SIZE]);
        let plaintext = aead
            .open_in_place(nonce, Aad::from(&h), &mut in_out)
            .map_err(|_| NoiseError::Decrypt)?;

        // split。
        let (k1, k2) = hkdf(&ck, None)?;
        let session = NoiseSession::new(k1, k2, rs);

        //
        Ok((plaintext.to_vec(), session))
    }

    //
    // Responder
    // ---------
    // 此 API 有两种使用方式：
    // - 先使用 `parse_client_init_message()`，再调用 `respond_to_client()`
    // - 或使用一站式 `respond_to_client_and_finalize()`
    //
    // 第一种拆分 API 的原因是，调用方可能需要对收到的 initiator public key
    // 做额外验证；Noise 的结构验证不替代业务上下文校验。
    //

    /// responder 可以先解析 initiator message 来接受连接。
    /// 通常随后调用 respond_to_client 来响应 initiator。
    pub fn parse_client_init_message(
        &self,
        prologue: &[u8],
        received_message: &[u8],
    ) -> Result<
        (
            x25519::PublicKey,       // initiator 的 public key
            ResponderHandshakeState, // respond_to_client 中要使用的 state
            Vec<u8>,                 // 收到的 payload
        ),
        NoiseError,
    > {
        // 检查。
        if received_message.len() > MAX_SIZE_NOISE_MSG {
            return Err(NoiseError::ReceivedMsgTooLarge);
        }
        // 初始化。
        let mut h = PROTOCOL_NAME.to_vec();
        let mut ck = PROTOCOL_NAME.to_vec();
        mix_hash(&mut h, prologue);
        mix_hash(&mut h, self.public_key.as_slice());

        // 缓冲收到的消息。
        let mut cursor = Cursor::new(received_message);

        // <- e
        let mut re = [0u8; x25519::PUBLIC_KEY_SIZE];
        cursor
            .read_exact(&mut re)
            .map_err(|_| NoiseError::MsgTooShort)?;
        mix_hash(&mut h, &re);
        let re = x25519::PublicKey::from(re);

        // <- es
        let dh_output = self.private_key.diffie_hellman(&re);
        let k = mix_key(&mut ck, &dh_output)?;

        // <- s
        let mut encrypted_remote_static = [0u8; x25519::PUBLIC_KEY_SIZE + AES_GCM_TAGLEN];
        cursor
            .read_exact(&mut encrypted_remote_static)
            .map_err(|_| NoiseError::MsgTooShort)?;

        let aead = aes_key(&k[..]);
        let mut in_out = encrypted_remote_static.to_vec();
        let nonce = aead::Nonce::assume_unique_for_key([0u8; AES_NONCE_SIZE]);
        let rs: &[u8] = aead
            .open_in_place(nonce, Aad::from(&h), &mut in_out)
            .map_err(|_| NoiseError::Decrypt)?;

        let rs = x25519::PublicKey::try_from(rs).map_err(|_| NoiseError::WrongPublicKeyReceived)?;
        mix_hash(&mut h, &encrypted_remote_static);

        // <- ss
        let dh_output = self.private_key.diffie_hellman(&rs);
        let k = mix_key(&mut ck, &dh_output)?;

        // <- payload
        let offset = cursor.position() as usize;
        let received_encrypted_payload = &cursor.into_inner()[offset..];

        let aead = aes_key(&k[..]);
        let mut in_out = received_encrypted_payload.to_vec();
        let nonce = aead::Nonce::assume_unique_for_key([0u8; AES_NONCE_SIZE]);
        let received_payload = aead
            .open_in_place(nonce, Aad::from(&h), &mut in_out)
            .map_err(|_| NoiseError::Decrypt)?;
        mix_hash(&mut h, received_encrypted_payload);

        // return
        let handshake_state = ResponderHandshakeState { h, ck, rs, re };
        Ok((rs, handshake_state, received_payload.to_vec()))
    }

    /// responder 调用 parse_client_init_message 后，可用获得的 state 调用此函数响应 initiator。
    pub fn respond_to_client(
        &self,
        rng: &mut (impl rand::RngCore + rand::CryptoRng),
        handshake_state: ResponderHandshakeState,
        payload: Option<&[u8]>,
        response_buffer: &mut [u8],
    ) -> Result<NoiseSession, NoiseError> {
        // 检查。
        let payload_len = payload.map(<[u8]>::len).unwrap_or(0);
        let buffer_size_required = handshake_resp_msg_len(payload_len);
        if buffer_size_required > MAX_SIZE_NOISE_MSG {
            return Err(NoiseError::PayloadTooLarge);
        }
        if response_buffer.len() < buffer_size_required {
            return Err(NoiseError::ResponseBufferTooSmall);
        }

        // 取回 handshake state。
        let ResponderHandshakeState {
            mut h,
            mut ck,
            rs,
            re,
        } = handshake_state;

        // -> e
        let e = x25519::PrivateKey::generate(rng);
        let e_pub = e.public_key();

        mix_hash(&mut h, e_pub.as_slice());
        let mut response_buffer = Cursor::new(response_buffer);
        response_buffer
            .write(e_pub.as_slice())
            .map_err(|_| NoiseError::ResponseBufferTooSmall)?;

        // -> ee
        let dh_output = e.diffie_hellman(&re);
        mix_key(&mut ck, &dh_output)?;

        // -> se
        let dh_output = e.diffie_hellman(&rs);
        let k = mix_key(&mut ck, &dh_output)?;

        // -> payload
        let aead = aes_key(&k[..]);
        let mut in_out = payload.unwrap_or(&[]).to_vec();
        let nonce = aead::Nonce::assume_unique_for_key([0u8; AES_NONCE_SIZE]);
        aead.seal_in_place_append_tag(nonce, Aad::from(&h), &mut in_out)
            .map_err(|_| NoiseError::Encrypt)?;

        mix_hash(&mut h, &in_out[..]);

        response_buffer
            .write(&in_out[..])
            .map_err(|_| NoiseError::ResponseBufferTooSmall)?;

        // split。
        let (k1, k2) = hkdf(&ck, None)?;
        let session = NoiseSession::new(k2, k1, rs);

        //
        Ok(session)
    }

    /// 此函数是单次调用版本，用于替代连续调用 parse_client_init_message 与 respond_to_client。
    pub fn respond_to_client_and_finalize(
        &self,
        rng: &mut (impl rand::RngCore + rand::CryptoRng),
        prologue: &[u8],
        received_message: &[u8],
        payload: Option<&[u8]>,
        response_buffer: &mut [u8],
    ) -> Result<
        (
            Vec<u8>,      // initiator 发送的 payload
            NoiseSession, // 创建出的 session
        ),
        NoiseError,
    > {
        let (_, handshake_state, received_payload) =
            self.parse_client_init_message(prologue, received_message)?;
        let session = self.respond_to_client(rng, handshake_state, payload, response_buffer)?;
        Ok((received_payload, session))
    }
}

//
// Post-Handshake
// --------------

/// Noise handshake 成功后会产生 NoiseSession，可用于加密发往对端的消息并解密来自对端的消息。
#[cfg_attr(test, derive(Clone))]
pub struct NoiseSession {
    /// session 在遇到解密失败后可被标记为无效。
    valid: bool,
    /// 对端 peer 的 public key。
    remote_public_key: x25519::PublicKey,
    /// 用于加密发往对端消息的 key。
    write_key: Vec<u8>,
    /// 关联 nonce（实践中不会达到 u64 最大值）。
    write_nonce: u64,
    /// 用于解密来自对端消息的 key。
    read_key: Vec<u8>,
    /// 关联 nonce（实践中不会达到 u64 最大值）。
    read_nonce: u64,
}

impl NoiseSession {
    fn new(write_key: Vec<u8>, read_key: Vec<u8>, remote_public_key: x25519::PublicKey) -> Self {
        Self {
            valid: true,
            remote_public_key,
            write_key,
            write_nonce: 0,
            read_key,
            read_nonce: 0,
        }
    }

    /// 创建使用 0 key 的 dummy session。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn new_for_testing() -> Self {
        Self::new(
            vec![0u8; 32],
            vec![0u8; 32],
            [0u8; x25519::PUBLIC_KEY_SIZE].into(),
        )
    }

    /// 获取 remote static public key。
    pub fn get_remote_static(&self) -> x25519::PublicKey {
        self.remote_public_key
    }

    /// 为对端加密消息（post-handshake）。
    /// 此函数原地加密，并返回 authentication tag。
    pub fn write_message_in_place(&mut self, message: &mut [u8]) -> Result<Vec<u8>, NoiseError> {
        // 检查。
        if !self.valid {
            return Err(NoiseError::SessionClosed);
        }
        if message.len() > MAX_SIZE_NOISE_MSG - AES_GCM_TAGLEN {
            return Err(NoiseError::PayloadTooLarge);
        }

        // 原地加密。
        let write_key = aes_key(&self.write_key[..]);

        let mut nonce = [0u8; 4].to_vec();
        nonce.extend_from_slice(&self.write_nonce.to_be_bytes());
        assert_eq!(nonce.len(), 12);
        let nonce = aead::Nonce::assume_unique_for_key(
            nonce.try_into().expect("Incorrect AES256-GCM nonce length"),
        );

        let authentication_tag = write_key
            .seal_in_place_separate_tag(nonce, aead::Aad::empty(), message)
            .map_err(|_| NoiseError::Encrypt)?;

        // 递增 nonce。
        self.write_nonce = self
            .write_nonce
            .checked_add(1)
            .ok_or(NoiseError::NonceOverflow)?;

        // 返回不包含 authentication tag 的子 slice。
        Ok(authentication_tag.as_ref().into())
    }

    /// 解密来自对端的消息（post-handshake）。
    /// 此函数原地解密，并返回不包含 auth tag 的子 slice。
    pub fn read_message_in_place<'a>(
        &mut self,
        message: &'a mut [u8],
    ) -> Result<&'a [u8], NoiseError> {
        // 检查。
        if !self.valid {
            return Err(NoiseError::SessionClosed);
        }
        if message.len() > MAX_SIZE_NOISE_MSG {
            self.valid = false;
            return Err(NoiseError::ReceivedMsgTooLarge);
        }
        if message.len() < AES_GCM_TAGLEN {
            self.valid = false;
            return Err(NoiseError::ResponseBufferTooSmall);
        }

        // 原地解密。
        let read_key = aes_key(&self.read_key[..]);

        let mut nonce = [0u8; 4].to_vec();
        nonce.extend_from_slice(&self.read_nonce.to_be_bytes());
        assert_eq!(nonce.len(), 12);
        let nonce = aead::Nonce::assume_unique_for_key(
            nonce.try_into().expect("Wrong AES256-GCM nonce length"),
        );

        read_key
            .open_in_place(nonce, aead::Aad::empty(), message)
            .map_err(|_| {
                self.valid = false;
                NoiseError::Decrypt
            })?;

        let (buffer, _authentication_tag) = message.split_at_mut(message.len() - AES_GCM_TAGLEN);

        // 递增 nonce。
        self.read_nonce = self
            .read_nonce
            .checked_add(1)
            .ok_or(NoiseError::NonceOverflow)?;

        // 返回表示已解密 plaintext 的 buffer 子 slice。
        Ok(buffer)
    }
}

impl std::fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NoiseSession[...]")
    }
}
