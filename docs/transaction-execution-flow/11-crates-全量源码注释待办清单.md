# Aptos crates 全量中文源码注释 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 继续补齐 `crates/` 目录中尚未系统覆盖的 Rust 支撑包中文注释，解释 CLI、运维服务、telemetry、DKG/JWK、交易压测、并发基础设施和小型工具库的边界。

**Architecture:** 本计划作为 `10-全量源码注释待办清单.md` 的 crates 专项续表，避免重复已完成的 `aptos-crypto`、REST client、OpenAPI、keygen 和 transaction filters 主体任务。执行时按 crate 功能域拆分，优先处理高风险密码学/共识辅助包、异步并发包和线上运维入口，再处理 CLI、工具和小型 helper crate。

**Tech Stack:** Rust、Tokio、Aptos CLI、DKG/PVSS、batch encryption、JWK consensus、telemetry/logging/metrics、faucet、Rosetta、transaction emitter/generator、bounded executor、aptos channel。

---

## 范围边界

本清单覆盖 `crates/` 中未在上一版清单里完整系统覆盖的 Rust crate。当前盘点基线：

- `crates/` 下 `Cargo.toml` crate：`66` 个。
- `crates/` 下 Rust 文件：`662` 个。
- 排除 `tests/`、`test.rs`、`*_test.rs`、`benches/`、`fuzzing/`、`unit_tests/` 后的候选 Rust 文件：约 `546` 个。
- 已在 `10-全量源码注释待办清单.md` 的 `Task 23` 到 `Task 26` 标记完成：`crates/aptos-crypto`、`crates/aptos-keygen`、`crates/aptos-openapi`、`crates/aptos-rest-client`、`crates/aptos-transaction-filters`。

默认不改：

- `tests/`、`src/tests/`、`src/**/tests.rs`、`*_test.rs`、`benches/`、`fuzzing/` 和生成夹具。
- 错误字符串、命令名、CLI flag、Prometheus metric 名、JSON 字段名、OpenAPI schema 名、链上协议固定常量。
- 运行时行为、API、feature gate、依赖、格式化配置和示例输出。

执行时必须重新展开文件：

```bash
rg --files crates -g '*.rs' \
  | rg -v '(^|/)(tests?|benches|fuzzing)/|(^|/)(test|tests|mock|mocks|fuzzing)\.rs$|_test\.rs$|/unit_tests/'
```

## 注释硬约束

- 只改注释和 rustdoc；不改代码语义。
- 新增解释性文本使用中文；符号名、包名、CLI flag、metric label、HTTP path、错误字符串和协议名保留原文。
- 被编辑文件中的英文解释性注释或英文 rustdoc 必须删除并改写为更完整的中文说明。
- 模块注释说明：该 crate 维护什么状态、被谁调用、是否在线上热路径、失败如何暴露给调用方。
- 公开 API 注释说明：输入约束、所有权、异步取消、超时、重试、背压、metrics、错误分类和安全边界。
- 高风险密码学、DKG、JWK、签名、证明、随机性、加密参数附近必须解释数学/协议前置条件，不能把 helper 注释成“自动保证安全”。
- 异步并发、channel、bounded executor、drop helper、time service、token bucket、runtime helper 必须说明 `poll`、wake、drop、取消、队列容量和 backpressure 语义。
- proc macro crate 的注释重点解释生成代码的语义和限制，不要改宏输出。

## 状态标记

- `[ ]`：未完成，需要补齐中文注释。
- `[x]`：已完成并通过本任务验收命令。
- `高风险`：密码学、共识辅助、随机性、并发调度、队列背压或线上运维入口，执行后需要更严格复核。

## Task 27: CLI、节点运维命令、localnet 和 admin/inspection 服务

**目标：** 补齐 Aptos CLI、local testnet、genesis/op/update/governance 命令和线上 admin/inspection/network-checker 工具的中文注释，解释命令入口与节点运行时、配置文件、REST、faucet、进程管理和运维排障之间的边界。

**Files:**

- [x] `crates/aptos/src/main.rs`
- [x] `crates/aptos/src/lib.rs`
- [x] `crates/aptos/src/aptos_context.rs`
- [x] `crates/aptos/src/account/**/*.rs`
- [x] `crates/aptos/src/common/**/*.rs`
- [x] `crates/aptos/src/config/**/*.rs`
- [x] `crates/aptos/src/genesis/**/*.rs`
- [x] `crates/aptos/src/governance/**/*.rs`
- [x] `crates/aptos/src/node/**/*.rs`
- [x] `crates/aptos/src/op/**/*.rs`
- [x] `crates/aptos/src/stake/**/*.rs`
- [x] `crates/aptos/src/update/**/*.rs`
- [x] `crates/aptos/src/workspace/**/*.rs`
- [x] `crates/aptos-cli-common/src/**/*.rs`
- [x] `crates/aptos-localnet/src/**/*.rs`
- [x] `crates/aptos-genesis/src/**/*.rs`
- [x] `crates/aptos-node-identity/src/**/*.rs`
- [x] `crates/aptos-admin-service/src/**/*.rs`
- [x] `crates/aptos-inspection-service/src/**/*.rs`
- [x] `crates/aptos-network-checker/src/**/*.rs`
- [x] `crates/aptos-debugger/src/**/*.rs`
- [x] `crates/aptos-profiler/src/**/*.rs`
- [x] `crates/aptos-ledger/src/**/*.rs`
- [x] `crates/aptos-github-client/src/**/*.rs`

**注释重点：**

- CLI context 如何解析 profile、node URL、faucet URL、encoding、ledger version 和 transaction options。
- account/fund/transfer/key rotation/multisig/resource account 命令只是客户端构造与提交路径，不替代链上验证。
- localnet 进程、Docker、Postgres、faucet、indexer API、ready server 的生命周期和 shutdown 边界。
- genesis、node identity、validator config、governance/op/update 工具中哪些是离线文件生成，哪些会发交易或访问 REST。
- admin service 和 inspection service 暴露线上排障接口，注释必须区分只读诊断、malloc/metrics、consensus/mempool 状态和危险操作。

**验收命令：**

```bash
cargo check -p aptos -p aptos-cli-common -p aptos-localnet -p aptos-genesis -p aptos-node-identity -p aptos-admin-service -p aptos-inspection-service -p aptos-network-checker -p aptos-debugger -p aptos-profiler -p aptos-ledger -p aptos-github-client
```

## Task 28: Faucet、Rosetta 和 API 测试工具

**目标：** 补齐 faucet、Rosetta 和 API tester 注释，解释认证、限流、bypasser/checker、funding、OpenAPI、Rosetta 表示和端到端测试工具与生产交易执行路径的区别。

**Files:**

- [x] `crates/aptos-faucet/core/src/**/*.rs`
- [x] `crates/aptos-faucet/cli/src/**/*.rs`
- [x] `crates/aptos-faucet/service/src/**/*.rs`
- [x] `crates/aptos-faucet/metrics-server/src/**/*.rs`
- [x] `crates/aptos-rosetta/src/**/*.rs`
- [x] `crates/aptos-rosetta-cli/src/**/*.rs`
- [x] `crates/aptos-api-tester/src/**/*.rs`

**注释重点：**

- faucet checker/bypasser 的顺序、失败分类、IP allow/block list、auth token、captcha、referer 和 rate limit 边界。
- funder 的 fake/mint/transfer 路径，说明何时只是测试注资，何时会提交真实交易。
- middleware、metrics、error converter、server args 和 config validation 的请求生命周期。
- Rosetta account/operation/transaction/block/network 类型是外部 API 表示层，不等价于内部 VM 或 storage 类型。
- API tester 的场景生成、断言和 client 调用是测试工具，不改变 REST server 行为。

**验收命令：**

```bash
cargo check -p aptos-faucet-core -p aptos-faucet-cli -p aptos-faucet-service -p aptos-faucet-metrics-server -p aptos-rosetta -p aptos-rosetta-cli -p aptos-api-tester
```

## Task 29: Telemetry、logging、metrics、runtime 和资源采集

**目标：** 补齐 telemetry pipeline、logger、metrics core、push metrics、node resource metrics、runtime/build info/web server 支撑包注释，解释日志/指标采集、远端配置、鉴权、采样、backpressure 和异步 runtime 边界。

**Files:**

- [x] `crates/aptos-telemetry/src/**/*.rs`
- [x] `crates/aptos-telemetry-service/src/**/*.rs`
- [x] `crates/aptos-telemetry-service/e2e-test/test-client/src/**/*.rs`
- [x] `crates/aptos-logger/src/**/*.rs`
- [x] `crates/aptos-metrics-core/src/**/*.rs`
- [x] `crates/aptos-push-metrics/src/**/*.rs`
- [x] `crates/node-resource-metrics/src/**/*.rs`
- [x] `crates/aptos-build-info/src/**/*.rs`
- [x] `crates/aptos-runtimes/src/**/*.rs`
- [x] `crates/aptos-warp-webserver/src/**/*.rs`

**注释重点：**

- telemetry service auth、JWT、custom contract ingest、allowlist/cache、remote config 和 rate limiter 的状态边界。
- Humio、Loki、Prometheus remote write、VictoriaMetrics、GCP logger client 的重试、批量、错误处理和数据丢弃语义。
- logger macro、security event、sample、metadata、tracing adapter、telemetry log writer 的调用开销和采样含义。
- metrics registry、counter/gauge/histogram helper、push metrics 和 resource collector 只提供观测能力，不参与共识或执行正确性。
- runtime helper 需要解释线程池用途、blocking task 边界和 drop 后任务的存活/取消语义。

**验收命令：**

```bash
cargo check -p aptos-telemetry -p aptos-telemetry-service -p telemetry-test-client -p aptos-logger -p aptos-metrics-core -p aptos-push-metrics -p aptos-node-resource-metrics -p aptos-build-info -p aptos-runtimes -p aptos-warp-webserver
```

## Task 30: DKG、PVSS、batch encryption 和 JWK consensus `高风险`

**目标：** 补齐 DKG/PVSS、batch encryption、JWK consensus 和 JWK utility 注释，说明数学参数、证明、share/transcript、weighted aggregation、网络观察和更新证书的协议前置条件。

**Files:**

- [x] `crates/aptos-dkg/src/lib.rs` `高风险`
- [x] `crates/aptos-dkg/src/dlog/**/*.rs` `高风险`
- [x] `crates/aptos-dkg/src/pcs/**/*.rs` `高风险`
- [x] `crates/aptos-dkg/src/pvss/**/*.rs` `高风险`
- [x] `crates/aptos-dkg/src/range_proofs/**/*.rs` `高风险`
- [x] `crates/aptos-dkg/src/sigma_protocol/**/*.rs` `高风险`
- [x] `crates/aptos-dkg/src/utils/**/*.rs` `高风险`
- [x] `crates/aptos-dkg/src/weighted_vuf/**/*.rs` `高风险`
- [x] `crates/aptos-batch-encryption/src/**/*.rs` `高风险`
- [x] `crates/aptos-jwk-consensus/src/**/*.rs` `高风险`
- [x] `crates/jwk-utils/src/**/*.rs`

**注释重点：**

- DKG/PVSS 中 player index、权重、threshold、domain separator、Fiat-Shamir、transcript 和 public parameters 的一致性。
- PCS/KZG/SHPLONK/Zeromorph、sigma protocol、range proof、weighted VUF 的数学假设和调用方必须校验的输入。
- batch encryption 的 ciphertext、digest、key derivation、FPTX/fptx succinct/weighted scheme 与 TypeScript 兼容路径。
- JWK observer、network interface、epoch manager、per-key/per-issuer mode、observation aggregation 和 update certifier 的状态机边界。
- 注释不能把证明 helper 描述为“自动保证协议安全”，必须说明它只验证局部数学关系。

**验收命令：**

```bash
cargo check -p aptos-dkg -p aptos-batch-encryption -p aptos-jwk-consensus -p aptos-jwk-utils
```

## Task 31: 交易压测、交易生成、workload 和 tracing 工具

**目标：** 补齐 transaction generator/emitter/workloads/tracing 和 validator transaction pool 注释，解释账户池、批量生成、模块发布、worker、统计指标、提交/等待确认和 tracing 采集的工具层语义。

**Files:**

- [x] `crates/transaction-generator-lib/src/**/*.rs`
- [x] `crates/transaction-emitter-lib/src/**/*.rs`
- [x] `crates/transaction-emitter/src/**/*.rs`
- [x] `crates/transaction-workloads-lib/src/**/*.rs`
- [x] `crates/aptos-transaction-tracing/src/**/*.rs`
- [x] `crates/validator-transaction-pool/src/**/*.rs`

**注释重点：**

- account generator、accounts pool、batch transfer、bounded batch wrapper、workflow delegator 的并发和账户复用边界。
- module publishing、custom module call、prebuild package、entry point trait 和 transaction mix 的 payload 构造语义。
- emitter worker、submission worker、transaction executor、stats、cluster/instance wrapper 的 backpressure、超时和成功率统计含义。
- transaction tracing 是排障/分析工具，不改变 VM 执行结果或链上提交。
- validator transaction pool 与真实 mempool 的边界，避免误导为生产 mempool 替代实现。

**验收命令：**

```bash
cargo check -p aptos-transaction-generator-lib -p aptos-transaction-emitter-lib -p aptos-transaction-emitter -p aptos-transaction-workloads-lib -p aptos-transaction-tracing -p aptos-validator-transaction-pool
```

## Task 32: 并发、通道、时间、重试和基础 runtime utility

**目标：** 补齐 bounded executor、aptos channel、infallible/fallible、drop helper、time service、token bucket、id generator、in-memory cache、retrier、compression 和 speculative state helper 注释，重点说明并发、安全封装和错误恢复边界。

**Files:**

- [x] `crates/bounded-executor/src/**/*.rs` `高风险`
- [x] `crates/channel/src/**/*.rs` `高风险`
- [x] `crates/aptos-infallible/src/**/*.rs`
- [x] `crates/fallible/src/**/*.rs`
- [x] `crates/aptos-drop-helper/src/**/*.rs`
- [x] `crates/aptos-time-service/src/**/*.rs`
- [x] `crates/aptos-token-bucket/src/**/*.rs`
- [x] `crates/aptos-id-generator/src/**/*.rs`
- [x] `crates/aptos-in-memory-cache/src/**/*.rs`
- [x] `crates/aptos-speculative-state-helper/src/**/*.rs`
- [x] `crates/aptos-retrier/src/**/*.rs`
- [x] `crates/aptos-compression/src/**/*.rs`
- [x] `crates/aptos-bcs-utils/src/**/*.rs`

**注释重点：**

- bounded executor 的任务排队、并发上限、stream adapter、blocking map、drop 后任务状态。
- aptos channel 的 queue style、key、KLAST/LIFO/FIFO、pending metrics、wake 和 receiver drop 语义。
- infallible/fallible wrapper 说明 panic/poison/error 分类，避免把错误吞掉解释成业务成功。
- time service/mock time、sleep、interval、token bucket refill、retry/backoff 的时间推进和测试控制。
- compression、BCS utils 和 cache helper 是编码/性能辅助，不改变上层协议或执行正确性。

**验收命令：**

```bash
cargo check -p aptos-bounded-executor -p aptos-channels -p aptos-infallible -p aptos-fallible -p aptos-drop-helper -p aptos-time-service -p aptos-token-bucket -p aptos-id-generator -p aptos-in-memory-cache -p aptos-speculative-state-helper -p aptos-retrier -p aptos-compression -p aptos-bcs-utils
```

## Task 33: proc macro、小型数据结构和平台工具 crate

**目标：** 补齐 derive/proc-macro、小型数据结构、路径/系统工具和平台相关 crate 注释，说明生成代码、序列化/显示 helper、临时目录、系统命令、jemalloc 和 crash handler 的适用边界。

**Files:**

- [x] `crates/aptos-crypto-derive/src/**/*.rs`
- [x] `crates/aptos-log-derive/src/**/*.rs`
- [x] `crates/aptos-enum-conversion-derive/src/**/*.rs`
- [x] `crates/num-variants/src/**/*.rs`
- [x] `crates/short-hex-str/src/**/*.rs`
- [x] `crates/aptos-bitvec/src/**/*.rs`
- [x] `crates/aptos-collections/src/**/*.rs`
- [x] `crates/aptos-temppath/src/**/*.rs`
- [x] `crates/aptos-system-utils/src/**/*.rs`
- [x] `crates/aptos-jemalloc/src/**/*.rs`
- [x] `crates/crash-handler/src/**/*.rs`
- [x] `crates/aptos-proptest-helpers/src/**/*.rs`

**注释重点：**

- proc macro 说明输入 attribute、生成 impl、错误诊断和调用方约束，不改变生成代码行为。
- bitvec、collections、short-hex-str、num-variants 解释编码、索引、显示截断和 trait impl 语义。
- temppath/system-utils/crash-handler/ jemalloc 说明平台差异、进程级副作用和测试/生产差异。
- proptest helpers 只服务测试生成，生产路径不依赖其随机数据正确性。

**验收命令：**

```bash
cargo check -p aptos-crypto-derive -p aptos-log-derive -p aptos-enum-conversion-derive -p aptos-num-variants -p aptos-short-hex-str -p aptos-bitvec -p aptos-collections -p aptos-temppath -p aptos-system-utils -p aptos-jemalloc -p aptos-crash-handler -p aptos-proptest-helpers
```

## Task 34: 已完成 crates 的增量复核和防回退

**目标：** 对上一版清单已标记完成的 crates 做增量复核，确保后续 diff 中没有“删除英文注释但未补中文注释”的回退，并补齐新增文件或新增英文说明。

**Files:**

- [x] `crates/aptos-crypto/src/**/*.rs`
- [x] `crates/aptos-keygen/src/**/*.rs`
- [x] `crates/aptos-openapi/src/**/*.rs`
- [x] `crates/aptos-rest-client/src/**/*.rs`
- [x] `crates/aptos-transaction-filters/src/**/*.rs`

**注释重点：**

- 只处理新增或变更位置，不重复改写已经完成的中文注释。
- 对 `git diff -U3` 中纯删除英文注释的 hunk 必须补中文说明。
- `aptos-crypto` 下的高风险数学/密码学注释只做准确性补强，不扩大安全承诺。

**验收命令：**

```bash
cargo check -p aptos-crypto -p aptos-keygen -p aptos-openapi -p aptos-rest-client -p aptos-transaction-filters
```

## 全局复核清单

- [x] **英文注释删除防回退：** 每批执行后运行以下扫描，结果必须为空：

```bash
git diff -U3 -- 'crates/**/*.rs' | awk '
function flush(){ if (del && !add) { pure[file] += 1 } del=0; add=0 }
/^diff --git /{ flush(); file=$4; sub(/^b\//,"",file); next }
/^@@/{ flush(); next }
{ if ($0 ~ /^-[[:space:]]*(\/\/\/|\/\/!|\/\/)/) del=1; if ($0 ~ /^\+[[:space:]]*(\/\/\/|\/\/!|\/\/)/) add=1 }
END{ flush(); for (f in pure) print pure[f], f }
' | sort -nr
```

- [x] **格式和空白：**

```bash
git diff --check -- crates
cargo +nightly fmt --check --all
```

- [x] **任务内编译：** 每个 task 运行对应 `cargo check -p ...` 命令，记录失败 crate 和首个真实错误。

- [x] **高风险复核：** 对 `Task 30` 和 `Task 32` 标记 `高风险` 的文件，额外检查注释是否准确描述输入不变量、异步取消、drop、backpressure 和错误恢复。

- [x] **文档同步：** 每完成一个 task，把本文件对应 checkbox 从 `[ ]` 改为 `[x]`，并在最终摘要中记录已执行的验收命令。

## 执行顺序建议

1. [x] 先执行 `Task 30`，处理 DKG/JWK/batch encryption 高风险协议支撑包。
2. [x] 再执行 `Task 32`，处理 channel/bounded executor/time/token bucket 等并发基础设施。
3. [x] 并行执行 `Task 27`、`Task 28`、`Task 29`，分别覆盖 CLI/运维、faucet/Rosetta、telemetry/metrics。
4. [x] 执行 `Task 31`，覆盖交易压测和 tracing 工具。
5. [x] 执行 `Task 33`，收尾小型 helper/proc macro/platform crate。
6. [x] 执行 `Task 34`，对上一版已完成 crates 做增量复核。
