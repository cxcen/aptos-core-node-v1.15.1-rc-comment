// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod diag;

use anyhow::{Context, Result};
use aptos_logger::{Level, Logger};
use aptos_transaction_emitter_lib::{
    create_accounts_command, emit_transactions, Cluster, ClusterArgs, CreateAccountsArgs, EmitArgs,
};
use aptos_transaction_workloads_lib::args::EmitWorkloadArgs;
use clap::{Parser, Subcommand};
use diag::diag;

#[derive(Parser, Debug)]
struct Args {
    #[clap(subcommand)]
    command: TxnEmitterCommand,
}

#[derive(Subcommand, Debug)]
enum TxnEmitterCommand {
    /// transaction emitter 的主要模式。
    ///
    /// 该模式会先准备/充值大量测试账户，再向目标 peer 持续提交交易，并在过程中统计提交、
    /// commit、过期和延迟数据。
    EmitTx(EmitTx),

    /// 创建供 `EmitTx` 后续复用的测试账户。
    CreateAccounts(CreateAccounts),

    /// 以 diag 模式运行 emitter。
    ///
    /// 该模式侧重 FullNode 而不是 ValidatorNode，仅做简单健康检查和连通性排障。
    Diag(Diag),

    /// ping 一组 endpoint，检查它们是否可达且 ledger 信息是否足够新。
    PingEndPoints(PingEndPoints),
}

#[derive(Parser, Debug)]
struct EmitTx {
    #[clap(flatten)]
    cluster_args: ClusterArgs,

    #[clap(flatten)]
    emit_args: EmitArgs,

    #[clap(flatten)]
    emit_workload_args: EmitWorkloadArgs,
}

#[derive(Parser, Debug)]
struct CreateAccounts {
    #[clap(flatten)]
    cluster_args: ClusterArgs,

    #[clap(flatten)]
    create_accounts_args: CreateAccountsArgs,
}

#[derive(Parser, Debug)]
struct PingEndPoints {
    #[clap(flatten)]
    cluster_args: ClusterArgs,
}

#[derive(Parser, Debug)]
struct Diag {
    #[clap(flatten)]
    cluster_args: ClusterArgs,
}

#[tokio::main]
pub async fn main() -> Result<()> {
    Logger::builder().level(Level::Info).build();
    env_logger::init();

    let args = Args::parse();

    // TODO: 检查错误路径是否需要 DisplayChain。
    match args.command {
        TxnEmitterCommand::EmitTx(args) => {
            let stats = emit_transactions(
                &args.cluster_args,
                &args.emit_args,
                args.emit_workload_args.args_to_transaction_mix_per_phase(),
            )
            .await
            .map_err(|e| panic!("Emit transactions failed {:?}", e))
            .unwrap();
            println!("Total stats: {}", stats);
            println!("Average rate: {}", stats.rate());
            Ok(())
        },
        TxnEmitterCommand::CreateAccounts(args) => {
            create_accounts_command(&args.cluster_args, &args.create_accounts_args)
                .await
                .map_err(|e| panic!("Create accounts failed {:?}", e))
                .unwrap();
            Ok(())
        },
        TxnEmitterCommand::Diag(args) => {
            let cluster = Cluster::try_from_cluster_args(&args.cluster_args)
                .await
                .context("Failed to build cluster")?;
            diag(&cluster).await.context("Diag failed")?;
            Ok(())
        },
        TxnEmitterCommand::PingEndPoints(args) => {
            Cluster::try_from_cluster_args(&args.cluster_args)
                .await
                .context("Failed to build cluster")?;
            Ok(())
        },
    }
}

#[test]
fn verify_tool() {
    use clap::CommandFactory;
    Args::command().debug_assert()
}
