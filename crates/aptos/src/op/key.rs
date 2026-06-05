// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{
        types::{
            account_address_from_public_key, CliError, CliTypedResult, EncodingOptions, KeyType,
            PrivateKeyInputOptions, RngArgs, SaveFile,
        },
        utils::{
            append_file_extension, check_if_file_exists, generate_vanity_account_ed25519,
            write_to_file,
        },
    },
    CliCommand, CliResult,
};
use aptos_config::config::{Peer, PeerRole};
use aptos_crypto::{
    bls12381, ed25519, ed25519::Ed25519PrivateKey, encoding_type::EncodingType, x25519, PrivateKey,
    ValidCryptoMaterial,
};
use aptos_genesis::config::HostAndPort;
use aptos_types::account_address::{
    create_multisig_account_address, from_identity_public_key, AccountAddress,
};
use async_trait::async_trait;
use clap::{Parser, Subcommand};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

pub const PUBLIC_KEY_EXTENSION: &str = "pub";

/// 用于生成、检查和操作密钥的工具
///
/// 此工具允许用户为 Aptos 区块链使用的所有 key 类型生成和提取相关信息。
#[derive(Debug, Subcommand)]
pub enum KeyTool {
    Generate(GenerateKey),
    ExtractPublicKey(ExtractPublicKey),
    ExtractPeer(ExtractPeer),
}

impl KeyTool {
    pub async fn execute(self) -> CliResult {
        match self {
            KeyTool::Generate(tool) => tool.execute_serialized().await,
            KeyTool::ExtractPeer(tool) => tool.execute_serialized().await,
            KeyTool::ExtractPublicKey(tool) => tool.execute_serialized().await,
        }
    }
}

/// 提取 upstream peer 的完整 peer 信息
///
/// 此命令会构建一个可复制到用户网络配置中的 YAML blob。
/// 构建连接使用的 network address 需要 host，
/// 标识 peer 需要 network key。
///
/// 可以在命令行中提供已编码的 `private-network-key` 或 `public-network-key`，
/// 也可以提供 `private-network-key-file` 或 `public-network-key-file` 以便读取。
/// `output-file` 会是 YAML 序列化后的 peer 信息，用于 network config。
#[derive(Debug, Parser)]
pub struct ExtractPeer {
    /// 该 full node 的 host 和 port
    ///
    /// 例如 127.0.0.1:6180 或 my-awesome-dns.com:6180
    #[clap(long)]
    pub(crate) host: HostAndPort,

    #[clap(flatten)]
    pub(crate) network_key_input_options: NetworkKeyInputOptions,
    #[clap(flatten)]
    pub(crate) output_file_options: SaveFile,
    #[clap(flatten)]
    pub(crate) encoding_options: EncodingOptions,
}

#[async_trait]
impl CliCommand<HashMap<AccountAddress, Peer>> for ExtractPeer {
    fn command_name(&self) -> &'static str {
        "ExtractPeer"
    }

    async fn execute(self) -> CliTypedResult<HashMap<AccountAddress, Peer>> {
        // 根据 public 或 private 输入加载 key
        let public_key = self
            .network_key_input_options
            .extract_public_network_key(self.encoding_options.encoding)?;

        // 检查 output 文件是否存在
        self.output_file_options.check_file()?;

        // 构建 peer 信息
        let peer_id = from_identity_public_key(public_key);
        let mut public_keys = HashSet::new();
        public_keys.insert(public_key);

        let address = self.host.as_network_address(public_key).map_err(|err| {
            CliError::UnexpectedError(format!("Failed to build network address: {}", err))
        })?;

        let peer = Peer::new(vec![address], public_keys, PeerRole::Upstream);

        let mut map = HashMap::new();
        map.insert(peer_id, peer);

        // 保存到文件
        let yaml = serde_yaml::to_string(&map)
            .map_err(|err| CliError::UnexpectedError(err.to_string()))?;
        self.output_file_options
            .save_to_file("Extracted peer", yaml.as_bytes())?;
        Ok(map)
    }
}

#[derive(Debug, Default, Parser)]
pub struct NetworkKeyInputOptions {
    /// 输入文件名，用于 x25519 Private key
    #[clap(long, group = "network_key_input", value_parser)]
    private_network_key_file: Option<PathBuf>,

    /// 以 `encoding` 所示类型编码的 x25519 Private key
    #[clap(long, group = "network_key_input")]
    private_network_key: Option<String>,

    /// 输入文件名，用于 x25519 Public key
    #[clap(long, group = "network_key_input", value_parser)]
    public_network_key_file: Option<PathBuf>,

    /// 以 `encoding` 所示类型编码的 x25519 Public key
    #[clap(long, group = "network_key_input")]
    public_network_key: Option<String>,
}

impl NetworkKeyInputOptions {
    pub fn from_private_key_file(file: PathBuf) -> Self {
        Self {
            private_network_key_file: Some(file),
            private_network_key: None,
            public_network_key_file: None,
            public_network_key: None,
        }
    }

    pub fn extract_public_network_key(
        self,
        encoding: EncodingType,
    ) -> CliTypedResult<x25519::PublicKey> {
        // 上面的分组会阻止出现多个输入，这里仍做兜底检查
        match (self.public_network_key, self.public_network_key_file, self.private_network_key, self.private_network_key_file) {
            (Some(public_network_key), None, None, None) => Ok(encoding.decode_key("--public-network-key", public_network_key.as_bytes().to_vec())?),
            (None, Some(public_network_key_file), None, None) => Ok(encoding.load_key("--public-network-key-file", public_network_key_file.as_path())?),
            (None, None, Some(private_network_key), None) => {
                let private_network_key: x25519::PrivateKey = encoding.decode_key("--private-network-key", private_network_key.as_bytes().to_vec())?;
                Ok(private_network_key.public_key())
            }
            (None, None, None, Some(private_network_key_file)) => {
                let private_network_key: x25519::PrivateKey = encoding.load_key("--private-network-key-file", private_network_key_file.as_path())?;
                Ok(private_network_key.public_key())
            }
            _ => Err(CliError::CommandArgumentError("Must provide exactly one of [--public-network-key, --public-network-key-file, --private-network-key, --private-network-key-file]".to_string()))
        }
    }
}

/// 生成 `x25519`、`ed25519` 或 `bls12381` key。
///
/// 这可用于生成 identity。会创建两个文件：`output_file` 和 `output_file.pub`。
/// `output_file` 包含用 `encoding` 编码的 private key，
/// `output_file.pub` 包含用 `encoding` 编码的 public key。
#[derive(Debug, Parser)]
pub struct GenerateKey {
    /// 要生成的 key type。必须是 [x25519, ed25519, bls12381] 之一
    #[clap(long, default_value_t = KeyType::Ed25519)]
    pub(crate) key_type: KeyType,
    /// 生成的 account address 应以该 vanity prefix 开头，例如 0xaceface 或 d00d。
    /// 每增加一个字符，生成地址的计算难度都会乘以 16，
    /// 因此应先尝试更短的 prefix，并准备为更长的 prefix 等待更久。
    #[clap(long)]
    pub vanity_prefix: Option<String>,
    /// 当 vanity prefix 用于 multisig account 时使用此 flag。
    /// 这会为单 signer account 挖掘 private key，使其可在第一笔交易中创建带有
    /// 给定 vanity prefix 的 multisig account。
    #[clap(long)]
    pub vanity_multisig: bool,
    #[clap(flatten)]
    pub rng_args: RngArgs,
    #[clap(flatten)]
    pub(crate) save_params: SaveKey,
}

#[async_trait]
impl CliCommand<HashMap<&'static str, PathBuf>> for GenerateKey {
    fn command_name(&self) -> &'static str {
        "GenerateKey"
    }

    async fn execute(self) -> CliTypedResult<HashMap<&'static str, PathBuf>> {
        if self.vanity_prefix.is_some() && !matches!(self.key_type, KeyType::Ed25519) {
            return Err(CliError::CommandArgumentError(format!(
                "Vanity prefixes are only accepted for {} keys",
                KeyType::Ed25519
            )));
        }
        if self.vanity_multisig && self.vanity_prefix.is_none() {
            return Err(CliError::CommandArgumentError(
                "No vanity prefix provided".to_string(),
            ));
        }
        self.save_params.check_key_file()?;
        let mut keygen = self.rng_args.key_generator()?;
        match self.key_type {
            KeyType::X25519 => {
                let private_key = keygen.generate_x25519_private_key().map_err(|err| {
                    CliError::UnexpectedError(format!(
                        "Failed to convert ed25519 to x25519 {:?}",
                        err
                    ))
                })?;
                self.save_params.save_key(&private_key, "x25519")
            },
            KeyType::Ed25519 => {
                // 如果没有指定 vanity prefix，则生成标准 Ed25519 private key。
                let private_key = if self.vanity_prefix.is_none() {
                    keygen.generate_ed25519_private_key()
                } else {
                    // 如果指定了 vanity prefix，则据此生成 vanity Ed25519 account。
                    generate_vanity_account_ed25519(
                        self.vanity_prefix.clone().unwrap().as_str(),
                        self.vanity_multisig,
                    )?
                };
                // 保存 key 写入操作的 CLI 结果，以便按需追加 vanity address。
                let mut result_map = self.save_params.save_key(&private_key, "ed25519").unwrap();
                if self.vanity_prefix.is_some() {
                    let account_address = account_address_from_public_key(
                        &ed25519::Ed25519PublicKey::from(&private_key),
                    );
                    // 将 account address 存入 PathBuf，以便显示在 CLI 结果中。
                    result_map.insert(
                        "Account Address:",
                        PathBuf::from(account_address.to_hex_literal()),
                    );
                    if self.vanity_multisig {
                        let multisig_account_address =
                            create_multisig_account_address(account_address, 0);
                        result_map.insert(
                            "Multisig Account Address:",
                            PathBuf::from(multisig_account_address.to_hex_literal()),
                        );
                    }
                }
                return Ok(result_map);
            },
            KeyType::Bls12381 => {
                let private_key = keygen.generate_bls12381_private_key();
                self.save_params.save_bls_key(&private_key, "bls12381")
            },
        }
    }
}

impl GenerateKey {
    /// 便于测试的 x25519 typed key 生成接口。
    pub async fn generate_x25519(
        encoding: EncodingType,
        key_file: &Path,
    ) -> CliTypedResult<(x25519::PrivateKey, x25519::PublicKey)> {
        let args = format!(
            "generate --key-type {key_type:?} --output-file {key_file} --encoding {encoding:?} --assume-yes",
            key_type = KeyType::X25519,
            key_file = key_file.display(),
            encoding = encoding,
        );
        let command = GenerateKey::parse_from(args.split_whitespace());
        command.execute().await?;
        Ok((
            encoding.load_key("private_key", key_file)?,
            encoding.load_key(
                "public_key",
                &append_file_extension(key_file, PUBLIC_KEY_EXTENSION)?,
            )?,
        ))
    }

    /// 便于测试的 e25519 typed key 生成接口。
    pub async fn generate_ed25519(
        encoding: EncodingType,
        key_file: &Path,
    ) -> CliTypedResult<(ed25519::Ed25519PrivateKey, ed25519::Ed25519PublicKey)> {
        let args = format!(
            "generate --key-type {key_type:?} --output-file {key_file} --encoding {encoding:?} --assume-yes",
            key_type = KeyType::Ed25519,
            key_file = key_file.display(),
            encoding = encoding,
        );
        let command = GenerateKey::parse_from(args.split_whitespace());
        command.execute().await?;
        Ok((
            encoding.load_key("private_key", key_file)?,
            encoding.load_key(
                "public_key",
                &append_file_extension(key_file, PUBLIC_KEY_EXTENSION)?,
            )?,
        ))
    }
}

/// 从 PrivateKey 提取 public key 以及相应的 proof of possession
///
/// 可以使用与 Generate 相同类型的输入直接运行此命令
///
/// ```bash
/// aptos key extract-public-key --private-key-file ./path-to-key --output-file ./path-to-output --key-type bls12381
/// ```
#[derive(Debug, Parser)]
pub struct ExtractPublicKey {
    /// 要生成的 key type。必须是 [x25519, ed25519, bls12381] 之一
    #[clap(long, default_value_t = KeyType::Ed25519)]
    pub(crate) key_type: KeyType,
    #[clap(flatten)]
    pub(crate) private_key_params: PrivateKeyInputOptions,
    #[clap(flatten)]
    pub rng_args: RngArgs,
    #[clap(flatten)]
    pub(crate) save_params: SaveKey,
}

#[async_trait]
impl CliCommand<HashMap<&'static str, PathBuf>> for ExtractPublicKey {
    fn command_name(&self) -> &'static str {
        "ExtractPublicKey"
    }

    async fn execute(self) -> CliTypedResult<HashMap<&'static str, PathBuf>> {
        let private_key_bytes = self
            .private_key_params
            .extract_private_key_input_from_cli_args()?;
        let files = match self.key_type {
            KeyType::Ed25519 => {
                let key = self
                    .save_params
                    .encoding_options
                    .encoding
                    .decode_key::<Ed25519PrivateKey>("ed25519 private key", private_key_bytes)?;
                vec![self.save_params.save_material(
                    &key.public_key(),
                    "ed25519 public key",
                    PUBLIC_KEY_EXTENSION,
                )?]
            },
            KeyType::X25519 => {
                let key = self
                    .save_params
                    .encoding_options
                    .encoding
                    .decode_key::<x25519::PrivateKey>("ed25519 private key", private_key_bytes)?;
                vec![self.save_params.save_material(
                    &key.public_key(),
                    "x25519 public key",
                    PUBLIC_KEY_EXTENSION,
                )?]
            },
            KeyType::Bls12381 => {
                let key = self
                    .save_params
                    .encoding_options
                    .encoding
                    .decode_key::<bls12381::PrivateKey>(
                        "bls12381 private key",
                        private_key_bytes,
                    )?;
                vec![
                    self.save_params.clone().save_material(
                        &key.public_key(),
                        "bls12381 public key",
                        PUBLIC_KEY_EXTENSION,
                    )?,
                    self.save_params.save_material(
                        &bls12381::ProofOfPossession::create(&key),
                        "bls12381 proof of possession",
                        "pop",
                    )?,
                ]
            },
        };
        Ok(HashMap::from_iter(files))
    }
}

#[derive(Debug, Parser, Clone)]
pub struct SaveKey {
    #[clap(flatten)]
    pub(crate) file_options: SaveFile,
    #[clap(flatten)]
    pub(crate) encoding_options: EncodingOptions,
}

impl SaveKey {
    /// 该 public key 文件名
    fn public_key_file(&self) -> CliTypedResult<PathBuf> {
        append_file_extension(
            self.file_options.output_file.as_path(),
            PUBLIC_KEY_EXTENSION,
        )
    }

    /// 该 public key 文件名
    fn proof_of_possession_file(&self) -> CliTypedResult<PathBuf> {
        append_file_extension(self.file_options.output_file.as_path(), "pop")
    }

    /// 检查 key 文件是否已存在
    pub fn check_key_file(&self) -> CliTypedResult<()> {
        // 检查文件是否已存在
        self.file_options.check_file()?;
        check_if_file_exists(&self.public_key_file()?, self.file_options.prompt_options)
    }

    /// 将 key 以字符串编码形式保存到文件
    pub fn save_key<Key: PrivateKey + ValidCryptoMaterial>(
        self,
        key: &Key,
        key_name: &'static str,
    ) -> CliTypedResult<HashMap<&'static str, PathBuf>> {
        let encoded_private_key = self.encoding_options.encoding.encode_key(key_name, key)?;
        let encoded_public_key = self
            .encoding_options
            .encoding
            .encode_key(key_name, &key.public_key())?;

        // 将 private 和 public key 写入文件
        let public_key_file = self.public_key_file()?;
        self.file_options
            .save_to_file_confidential(key_name, &encoded_private_key)?;
        write_to_file(&public_key_file, key_name, &encoded_public_key)?;

        let mut map = HashMap::new();
        map.insert("PrivateKey Path", self.file_options.output_file);
        map.insert("PublicKey Path", public_key_file);
        Ok(map)
    }

    /// 将 material 保存到编码后的文件
    pub fn save_material<Key: ValidCryptoMaterial>(
        self,
        material: &Key,
        name: &'static str,
        extension: &'static str,
    ) -> CliTypedResult<(&'static str, PathBuf)> {
        let encoded_material = self.encoding_options.encoding.encode_key(name, material)?;
        let file = append_file_extension(self.file_options.output_file.as_path(), extension)?;
        write_to_file(&file, name, &encoded_material)?;
        Ok((name, file))
    }

    /// 将 key 以字符串编码形式保存到文件
    pub fn save_bls_key(
        self,
        key: &bls12381::PrivateKey,
        key_name: &'static str,
    ) -> CliTypedResult<HashMap<&'static str, PathBuf>> {
        let encoded_private_key = self.encoding_options.encoding.encode_key(key_name, key)?;
        let encoded_public_key = self
            .encoding_options
            .encoding
            .encode_key(key_name, &key.public_key())?;
        let encoded_proof_of_posession = self
            .encoding_options
            .encoding
            .encode_key(key_name, &bls12381::ProofOfPossession::create(key))?;

        // 将 private 和 public key 写入文件
        let public_key_file = self.public_key_file()?;
        let proof_of_possession_file = self.proof_of_possession_file()?;
        self.file_options
            .save_to_file_confidential(key_name, &encoded_private_key)?;
        write_to_file(&public_key_file, key_name, &encoded_public_key)?;
        write_to_file(
            &proof_of_possession_file,
            key_name,
            &encoded_proof_of_posession,
        )?;

        let mut map = HashMap::new();
        map.insert("PrivateKey Path", self.file_options.output_file);
        map.insert("PublicKey Path", public_key_file);
        map.insert("Proof of possession Path", proof_of_possession_file);
        Ok(map)
    }
}
