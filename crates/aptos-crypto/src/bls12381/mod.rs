// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 该模块在 Barreto-Lynn-Scott BLS12-381 elliptic curves 之上提供
//! Boneh-Lynn-Shacham (BLS) aggregate signatures API，包括普通（non-aggregated）
//! signatures 和 multisignatures。该模块封装 [blst](https://github.com/supranational/blst) 库。
//!
//! multisignature 和 aggregate signature 实现由 [^BLS04]、[^Bold03] 描述；不同之处在于，
//! 这里使用 [^RY07] 的 proof-of-possession (PoP) 方案来防止 rogue-key attacks [^MOR01]。
//! 在这类攻击中，恶意 signer 会对抗性地选择 public key，以伪造 multisignature 或
//! aggregate signature。
//!
//! 普通（non-aggregated）signature 实现需要开发者谨慎使用，以防止 small-subgroup attacks。
//! 具体来说，开发者必须始终把 `bls12381::PublicKey` 对象包装为
//! `Validatable::<bls12381::PublicKey>`，并通过 `Validatable::<bls12381::PublicKey>::valid()`
//! 访问 public key。下面给出示例。
//!
//! 这里实现 BLS IETF draft standard [^bls-ietf-draft] 中的 `Minimal-pubkey-size` 变体：
//! signature 位于 $\mathbb{G}_2$，public key 位于 $\mathbb{G}_1$。选择该变体的原因是
//! public key 会发布到链上，因此需要最小化 public key 大小。
//!
//! # 普通 Boneh-Lynn-Shacham (BLS) signatures 概览
//!
//! 在 _normal signature scheme_ 中，单个 _signer_ 会生成自己的 key-pair：一个 _private-key_
//! 以及对应的 _public key_。signer 可以用 private-key 对 _message_ `m` 生成 _signature_。
//! 任何拥有该 public key 的 _verifier_ 都可以检查 `m` 上的 signature 是否由该 signer 生成。
//!
//! # Boneh-Lynn-Shacham (BLS) multisignatures 概览
//!
//! 在 _multisignature scheme_ 中，有 `n` 个 signer。每个 signer `i` 拥有自己的 key-pair
//! `(sk_i, pk_i)`。任意 `k` 个 signer 的子集可以协作，为*同一*消息 `m` 生成简洁的
//! _multisignature_。
//!
//! 通常，`k` 个 signer 会先通过某个协议就消息 `m` 达成一致（例如，`m` 是区块链协议中的
//! 最新 block header）。随后，每个 signer 使用自己的 private key `sk_i` 在 `m` 上生成
//! _signature share_ `s_i`。之后，每个 signer `i` 将其 signature share `s_i` 发送给
//! _aggregator_：一个专门的、不受信任的参与方，负责把 signature share 聚合为最终的
//! multisignature。例如，某个 signer 自身也可以担任 aggregator。
//!
//! 最后，aggregator 可以采用两种方式：
//!
//! 1. 悲观地验证每个 signature share，丢弃无效 share，然后聚合最终 multisignature。
//!
//! 2. 乐观地聚合所有 signature share，但最后验证最终 multisignature，确保没有包含坏的
//!    signature share。若 multisignature 验证失败，则回退到悲观模式（或考虑 [^LM07] 中的
//!    其他方法）。
//!
//! 无论哪种方式，最终结果（假设部分 signature share 有效）都会是 `m` 上的有效
//! multisignature，并可用参与 signer 的 _aggregate public key_ 验证。
//!
//! 具体而言，任何知道“哪些 signer 的 share 被聚合进 multisignature”的 verifier，都可以先基于
//! 这些 public key 计算 _aggregate public key_，然后在该 aggregate public key 下验证
//! multisignature。
//!
//! 安全上极其重要的一点是：verifier 必须先确保这些 public key 带有有效的
//! proofs-of-possession (PoPs)。否则，multisignature 可能通过 _rogue-key attacks_ [^MOR01]
//! 被伪造。
//!
//! # Boneh-Lynn-Shacham (BLS) aggregate signatures 概览
//!
//! 在 _aggregate signature scheme_ 中，`n` 个 signer 中任意 `k` 个 signer 的子集可以协作，
//! 为（可能）不同的消息生成简洁的 _aggregate signature_。具体而言，这样的 aggregate signature
//! 是 `k` 个普通 signature 的简洁表示，其中第 `i` 个 signer 的第 `i` 个 signature 位于某条
//! 消息 `m_i` 上。重要的是，`m_i` 可能不同于其他 signer 签名的另外 `k-1` 条消息。
//!
//! 注意，如果 aggregate signature 中所有被签名消息 `m_i` 都相同，那么它就是一个
//! multisignature。
//!
//! 与 multisignature scheme 一样，aggregate signature scheme 中也有 _aggregator_。aggregator
//! 接收每个 signer `i` 在其*自己的*消息 `m_i` 上生成的 _signature share_ `s_i`，并把有效的
//! signature share 聚合为 aggregate signature。（对比 multisignature scheme，其中每个
//! signer `i` 签的是同一条消息 `m`。）
//!
//! 聚合流程与 multisignature scheme 相同（见上一节说明）。
//!
//! # 关于 subgroup checks
//!
//! 该库的设计目标是让不了解 _small subgroup attacks_ [^LL97], [^BCM+15e] 的用户也不必担心它们，
//! **前提是库用户满足以下任一要求**：
//!
//!  1. 对普通（non-aggregated）signature verification，使用 `Validatable<PublicKey>` 包装
//!     `PublicKey` 对象。
//!
//!  2. 对 multisignature、aggregate signature 和 signature share verification，库用户在把
//!     public key 与其他 PK 聚合之前，以及在用它验证 signature share 之前，始终验证该
//!     public key 的 proof-of-possession (PoP)。
//!
//! 即便如此，仍为 `PublicKey` 和 `Signature` 结构提供 `subgroup_check` 方法，以备确实需要
//! 手动验证 subgroup membership 的场景使用。
//!
//! # 关于 domain separation tags (DSTs)
//!
//! 该 wrapper 的实现内部（以及底层 blst 库内部）会按照 BLS IETF draft standard
//! [^bls-ietf-draft] 谨慎使用 domain separation tags (DSTs)。
//!
//! 具体来说，**签名消息** `m` 时，库并不是签 `H(m)^sk`（其中 `sk` 是 secret key），而是实际签
//! `H(sig_dst | m)^sk`，其中 `sig_dst` 是 message signing 使用的 DST。
//!
//! 相比之下，**计算 proof-of-possesion (PoP)** 时，库并不是把 public key 签为 `H(pk)^sk`，
//! 而是实际签 `H(sig_pop | pk)^sk`，其中 `sig_pop` 是 PoP 创建期间 signature 使用的 DST。
//!
//! 这样可以清晰分离 secret key `sk` 在这两种用例中的消息空间。
//!
//! # 如何使用该模块创建并验证单条消息上的普通（non-aggregated）signatures
//!
//! 普通（non-aggregated）signature 库的典型用法如下。
//!
//! 对 signer：
//!
//! ```
//! use std::iter::zip;
//! use aptos_crypto::test_utils::{KeyPair, TestAptosCrypto};
//! use aptos_crypto::{bls12381, Signature, SigningKey, Uniform};
//! use aptos_crypto::bls12381::bls12381_keys::{PrivateKey, PublicKey};
//! use aptos_crypto::bls12381::ProofOfPossession;
//! use aptos_crypto_derive::{CryptoHasher, BCSCryptoHash};
//! use rand_core::OsRng;
//! use serde::{Serialize, Deserialize};
//!
//! let mut rng = OsRng;
//!
//! // signer 通过如下方式在本地生成自己的 BLS key-pair：
//! let kp = KeyPair::<PrivateKey, PublicKey>::generate(&mut rng);
//!
//! // 只要结构正确 "derived"，任意 struct 都可以被签名：
//! //
//! //   #[derive(CryptoHasher, BCSCryptoHash, Serialize, Deserialize)]
//! //   struct Message(String);
//! //
//! // 这里签名 `crates/aptos-crypto/src/test_utils.rs` 中已有的测试结构：
//! //
//! //   #[derive(Debug, Serialize, Deserialize)]
//! //   pub struct TestAptosCrypto(pub String);
//!
//!
//! // signer 在消息上计算普通 signature。
//! let message = TestAptosCrypto("test".to_owned());
//! let sig = kp.private_key.sign(&message).unwrap();
//! ```
//!
//! 对 verifier：
//!
//! ```
//! use std::convert::TryFrom;
//! use std::iter::zip;
//! use aptos_crypto::test_utils::{KeyPair, TestAptosCrypto};
//! use aptos_crypto::{bls12381, Signature, SigningKey, Uniform};
//! use aptos_crypto::bls12381::bls12381_keys::{PrivateKey, PublicKey};
//! use aptos_crypto::bls12381::{ProofOfPossession, UnvalidatedPublicKey};
//! use aptos_crypto_derive::{CryptoHasher, BCSCryptoHash};
//! use rand_core::OsRng;
//! use serde::{Serialize, Deserialize};
//! use aptos_crypto::validatable::Validatable;
//!
//! // NOTE: 这些值通过在 `crates/aptos-crypto/` 中运行
//! // `cargo test -- doc_test --ignored --nocapture` 生成。
//! let sk_bytes = hex::decode("65e0c364e0cc27ae4e90cb28059677c36fd11b47cbbab48a9cca3c34e92eefbb").unwrap();
//! let pk_bytes = hex::decode("99ad6adb0a8b9a8c44dbf643a3ad6d11ff1fe90138db857382a8fc202334e6f8842e04055a729e4a4ba5b08161e7abd6").unwrap();
//! // TestAptosCrypto("test".to_owned()) 上的 signature。
//! let sig_bytes = hex::decode("b266e156091c1d621304861654bae748cb3534bef86eb6ca1d482148ba7b1e3530eca47790a98971f421fe2d55f9d9af047807b5698cf559441b81288a022812d58669fee2d30b4c7bd86706c6a2128fd5b0c44c4bc171ca6e9d4c89196cac85").unwrap();
//!
//! // verifier 通常会以某种方式获得 signer 的 public key 并反序列化它。
//!
//! ///////////////////////////////////////////////////////////////////////////////////////////////
//! // WARNING: 在依赖任何 public key 验证 signature 前，verifier 必须先按如下方式使用       //
//! // `Validatable::<PublicKey>` wrapper 验证它：                                             //
//! ///////////////////////////////////////////////////////////////////////////////////////////////
//!
//! // 第一步，构造 UnvalidatedPublicKey 结构。
//! let pk_unvalidated = UnvalidatedPublicKey::try_from(pk_bytes.as_slice());
//! if pk_unvalidated.is_err() {
//!     println!("ERROR: Could NOT deserialize unvalidated PK");
//!     return;
//! }
//!
//! // 第二步，基于这个 UnvalidatedPublicKey 结构构造 Validatable::<PublicKey>。
//! let pk_validatable = Validatable::<PublicKey>::from_unvalidated(pk_unvalidated.unwrap());
//!
//! // 第三步，对它调用 validate()，获得已完成 subgroup-check 的 PK。
//! //
//! // IMPORTANT NOTE: 该验证结果会缓存在 OnceCell 中，因此后续调用该函数会很快返回。
//! //
//! let pk = pk_validatable.validate();
//!
//! if pk.is_err() {
//!     println!("ERROR: Public key was either accidentally-corrupted or maliciously-generated.");
//!     println!("Specifically, the public key is NOT a prime-order point.");
//!     println!("As a result, this public key CANNOT be relied upon to verify any signatures!");
//!     return;
//! }
//!
//! let pk = pk.unwrap();
//! let message = TestAptosCrypto("test".to_owned());
//!
//! // 反序列化 `message` 上的 signature 并验证它。
//! let sig = bls12381::Signature::try_from(sig_bytes.as_slice());
//! if sig.is_err() {
//!     println!("ERROR: Could NOT deserialize signature");
//!     return;
//! }
//!
//! // 任何拥有 signer public key 的 verifier 都可按如下方式验证 `(message, sig)` 对：
//! let sig = sig.unwrap();
//! if sig.verify(&message, &pk).is_ok() {
//!     println!("Signature verified successfully!");
//! } else {
//!     println!("Signature did NOT verify!");
//! }
//!
//! // 如果验证通过，则 verifier 可确信 signer 签署了 `message`。
//! ```
//!
//! # 如何使用该模块聚合并验证 multisignatures
//!
//! multisignature 库的典型用法如下：
//!
//! ```
//! use std::iter::zip;
//! use aptos_crypto::test_utils::KeyPair;
//! use aptos_crypto::{bls12381, Signature, SigningKey, Uniform};
//! use aptos_crypto::bls12381::bls12381_keys::{PrivateKey, PublicKey};
//! use aptos_crypto::bls12381::ProofOfPossession;
//! use aptos_crypto_derive::{CryptoHasher, BCSCryptoHash};
//! use rand_core::OsRng;
//! use serde::{Serialize, Deserialize};
//!
//! // 每个 signer 在本地生成自己的 BLS key-pair 及 proof-of-possesion (PoP)。
//! // 这里通过把每个 signer 的 key-pair 存入向量来模拟该过程。
//! let mut rng = OsRng;
//!
//! let num_signers = 1000;
//!
//! let mut key_pairs = vec![];
//! let mut pops = vec![];
//! for _ in 0..num_signers {
//!     let kp = KeyPair::<PrivateKey, PublicKey>::generate(&mut rng);
//!     pops.push(ProofOfPossession::create_with_pubkey(&kp.private_key, &kp.public_key));
//!     // 也可以选择不提供 PK，让函数内部计算它；这样更慢。
//!     // pops.push(ProofOfPossession::create(&kp.private_key));
//!     key_pairs.push(kp);
//! }
//!
//! // 只要结构正确 "derived"，任意 struct 都可以被签名。
//! #[derive(CryptoHasher, BCSCryptoHash, Serialize, Deserialize)]
//! struct Message(String);
//!
//! // 随后每个 signer 在消息上计算 signature share。这里同样用向量模拟。
//! let mut sigshares = vec![];
//! let message = Message("test".to_owned());
//! for kp in key_pairs.iter() {
//!     let sig = kp.private_key.sign(&message).unwrap();
//!     sigshares.push(sig);
//! }
//!
//! // 然后，aggregator 接收其中一些 signature share，并尝试将它们聚合为 multisig。
//! // aggregator 可以按如下方式 _optimistically_ 执行：
//!
//! // 第一步，aggregator 启动时必须验证每个 signer 的 public key 都有有效的
//! // proof-of-possession (PoP)！
//!
//! ///////////////////////////////////////////////////////////////////////////////////////////////
//! // WARNING: 在依赖 public key 验证 multisignature 或 signature share 前，必须先验证该       //
//! // public key 的 PoP。                                                                       //
//! //                                                                                           //
//! //                  这一步的重要性再怎么强调都不为过！                                      //
//! //                                                                                           //
//! // 换句话说，未验证 PoP 的 public key 不能安全地用于任何 signature verification。           //
//! // 因此下面的代码会先验证之后用于验证 multisignature 的全部 public key 的 PoP。              //
//! ///////////////////////////////////////////////////////////////////////////////////////////////
//! for i in 0..pops.len() {
//!     assert!(pops[i].verify(&key_pairs[i].public_key).is_ok());
//! }
//!
//! // 第二步，既然 aggregator 已信任这组 public key，就可以安全地把 signature share
//! // _optimistically_ 聚合为一个期望可验证通过的 multisignature。为简单起见，本例假设
//! // aggregator 从每三个 signer 中收到一个 signature share。
//!
//! // 这里模拟 aggregator 接收若干 signature share。
//! let mut sigshares_received = vec![];
//! for sigshare in sigshares.into_iter().step_by(3) {
//!     sigshares_received.push(sigshare);
//! }
//!
//! // 这里 aggregator 将收到的 signature share 聚合为 multisignature。
//! let multisig = bls12381::Signature::aggregate(sigshares_received.clone()).unwrap();
//!
//! // 第三步，aggregator 通过验证 multisig 检查上面的 _optimistic_ 聚合是否成功。
//! // 为此，aggregator 需要知道哪些 signer 的 signature share 被聚合，以便聚合对应 public key。
//! let mut pubkeys_to_agg = vec![];
//! for kp in key_pairs.iter().step_by(3) {
//!     pubkeys_to_agg.push(&kp.public_key);
//! }
//!
//! let aggpk = PublicKey::aggregate(pubkeys_to_agg.clone()).unwrap();
//!
//! // 最后，aggregator 检查聚合后的 multisig 是否验证成功。
//! assert!(multisig.verify(&message, &aggpk).is_ok());
//!
//! // 如果 multisig 验证失败，aggregator 可以逐个验证 signature share，识别并排除无效 share。
//! // 当坏 signature share 的相对频率较低时，也存在更快识别它们的优化方法 [^LM07]。
//! // 但这里暂不实现这些方法。
//! for (sigshare, pk) in zip(sigshares_received, pubkeys_to_agg) {
//!     assert!(sigshare.verify(&message, &pk).is_ok());
//! }
//! ```
//!
//! # 如何使用该模块聚合并验证 aggregate signatures
//!
//! aggregate signature 库的典型用法如下：
//!
//! ```
//! use std::iter::zip;
//! use aptos_crypto::test_utils::KeyPair;
//! use aptos_crypto::{bls12381, Signature, SigningKey, Uniform};
//! use aptos_crypto::bls12381::bls12381_keys::{PrivateKey, PublicKey};
//! use aptos_crypto::bls12381::ProofOfPossession;
//! use aptos_crypto_derive::{CryptoHasher, BCSCryptoHash};
//! use rand_core::OsRng;
//! use serde::{Serialize, Deserialize};
//!
//! // 每个 signer 在本地生成自己的 BLS key-pair 及 proof-of-possesion (PoP)。
//! // 这里通过把每个 signer 的 key-pair 存入向量来模拟该过程。
//! let mut rng = OsRng;
//!
//! let num_signers = 1000;
//!
//! let mut key_pairs = vec![];
//! let mut pops = vec![];
//! for _ in 0..num_signers {
//!     let kp = KeyPair::<PrivateKey, PublicKey>::generate(&mut rng);
//!     pops.push(ProofOfPossession::create_with_pubkey(&kp.private_key, &kp.public_key));
//!     // 也可以选择不提供 PK，让函数内部计算它；这样更慢。
//!     // pops.push(ProofOfPossession::create(&kp.private_key));
//!     key_pairs.push(kp);
//! }
//!
//! // 只要结构正确 "derived"，任意 struct 都可以被签名。
//! #[derive(CryptoHasher, BCSCryptoHash, Serialize, Deserialize)]
//! struct Message(String, usize);
//!
//! // 随后每个 signer `i` 在自己的消息 `m_i` 上计算 signature share；该消息可能不同于其他
//! // signer 的消息 `m_j`。这里同样用向量模拟。
//! let mut sigshares = vec![];
//! let mut messages = vec![];
//! for i in 0..num_signers {
//!     let message = Message("different message".to_owned(), i);
//!     let sig = key_pairs[i].private_key.sign(&message).unwrap();
//!
//!     messages.push(message);
//!     sigshares.push(sig);
//! }
//!
//! // 然后，aggregator 接收其中一些 signature share，并尝试将它们聚合为 aggregate signature。
//! // aggregator 可以按如下方式 _optimistically_ 执行：
//!
//! // 第一步，aggregator 启动时必须验证每个 signer 的 public key 都有有效的
//! // proof-of-possession (PoP)！
//!
//! ///////////////////////////////////////////////////////////////////////////////////////////////
//! // WARNING: 在依赖 signer 的 public key 验证 aggregate signature 或 signature share 前，      //
//! // 必须先验证*每个* signer 的 PoP。                                                          //
//! //                                                                                           //
//! //                  这一步的重要性再怎么强调都不为过！                                      //
//! //                                                                                           //
//! ///////////////////////////////////////////////////////////////////////////////////////////////
//! for i in 0..pops.len() {
//!     assert!(pops[i].verify(&key_pairs[i].public_key).is_ok());
//! }
//!
//! // 第二步，既然 aggregator 已信任这组 public key，就可以安全地把 signature share
//! // _optimistically_ 聚合为一个期望可验证通过的 aggregate signature。为简单起见，本例假设
//! // aggregator 收到每个 signer 的 signature share。
//!
//! // 这里模拟 aggregator 收到全部 signature share。
//! let sigshares_received = sigshares;
//!
//! // 这里 aggregator 将收到的 signature share 聚合为 aggregate signature。
//! let aggsig = bls12381::Signature::aggregate(sigshares_received.clone()).unwrap();
//!
//! // 第三步，aggregator 通过验证 aggregate signature 检查上面的 _optimistic_ 聚合是否成功。
//! // 为此，aggregator 需要知道哪些 signer 的 signature share 被聚合。
//! let msgs_refs = messages.iter().map(|m| m).collect::<Vec<&Message>>();
//! let pks_refs = key_pairs.iter().map(|kp| &kp.public_key).collect::<Vec<&PublicKey>>();
//! assert!(aggsig.verify_aggregate(&msgs_refs, &pks_refs).is_ok());
//!
//! // 如果 aggregate signature 验证失败，aggregator 可以逐个验证 signature share，识别并排除
//! // 无效 share。当坏 signature share 的相对频率较低时，也存在更快识别它们的优化方法 [^LM07]。
//! // 但这里暂不实现这些方法。
//! for i in 0..num_signers {
//!     let (msg, sigshare, pk) = (msgs_refs[i], &sigshares_received[i], pks_refs[i]);
//!     assert!(sigshare.verify(msg, pk).is_ok());
//! }
//! ```
//!
//! References:
//!
//! [^bls-ietf-draft]: BLS Signatures; by D. Boneh, S. Gorbunov, R. Wahby, H. Wee, Z. Zhang; <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature>
//! [^Bold03]: Threshold Signatures, Multisignatures and Blind Signatures Based on the Gap-Diffie-Hellman-Group Signature Scheme; by Boldyreva, Alexandra; in PKC 2003; 2002
//! [^BLS04]: Short Signatures from the Weil Pairing; by Boneh, Dan and Lynn, Ben and Shacham, Hovav; in Journal of Cryptology; 2004; <https://doi.org/10.1007/s00145-004-0314-9>
//! [^BCM+15e] Subgroup security in pairing-based cryptography; by Paulo S.  L.  M.  Barreto and Craig Costello and Rafael Misoczki and Michael Naehrig and Geovandro C.  C.  F.  Pereira and Gustavo Zanon; in Cryptology ePrint Archive, Paper 2015/247; 2015; <https://eprint.iacr.org/2015/247>
//! [^LL97] A key recovery attack on discrete log-based schemes using a prime order subgroup; by Lim, Chae Hoon and Lee, Pil Joong; in Advances in Cryptology --- CRYPTO '97; 1997
//! [^LM07]: Finding Invalid Signatures in Pairing-Based Batches; by Law, Laurie and Matt, Brian J.; in Cryptography and Coding; 2007
//! [^MOR01]: Accountable-Subgroup Multisignatures: Extended Abstract; by Micali, Silvio and Ohta, Kazuo and Reyzin, Leonid; in Proceedings of the 8th ACM Conference on Computer and Communications Security; 2001; <https://doi-org.libproxy.mit.edu/10.1145/501983.502017>
//! [^RY07]: The Power of Proofs-of-Possession: Securing Multiparty Signatures against Rogue-Key Attacks; by Ristenpart, Thomas and Yilek, Scott; in Advances in Cryptology - EUROCRYPT 2007; 2007

/// 签名消息前对消息做哈希时使用的 domain separation tag (DST)。
pub const DST_BLS_SIG_IN_G2_WITH_POP: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

pub mod bls12381_keys;
pub mod bls12381_pop;
pub mod bls12381_sigs;
pub mod bls12381_validatable;

pub use bls12381_keys::{PrivateKey, PublicKey};
pub use bls12381_pop::ProofOfPossession;
pub use bls12381_sigs::Signature;
pub use bls12381_validatable::UnvalidatedPublicKey;
