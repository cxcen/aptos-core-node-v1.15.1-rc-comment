// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    log::{CallFrame, ExecutionAndIOCosts, ExecutionGasEvent, StorageFees},
    render::Render,
};
use inferno::flamegraph::{color::BasicPalette, Options, Palette, TextTruncateDirection};
use move_core_types::gas_algebra::InternalGas;
use regex::Captures;

/// 用给定标题创建默认 flamegraph 选项。
fn flamegraph_options(title: String) -> Options<'static> {
    let mut options = Options::default();
    options.flame_chart = true;
    options.text_truncate_direction = TextTruncateDirection::Right;
    options.color_diffusion = false;
    options.colors = Palette::Basic(BasicPalette::Aqua);
    options.title = title;
    options
}

/// 根据 folded stack 行生成 flamegraph SVG，并对输出中的样本单位做正则替换。
///
/// `inferno` 使用 samples 展示权重；这里在生成后把 samples 文案替换成 gas units 或
/// Octa，保持图形权重来自 profiler 日志，而不是重新采样执行过程。
fn generate_flamegraph(
    lines: Vec<String>,
    title: String,
    replace_samples: impl Fn(&Captures) -> String,
) -> anyhow::Result<Option<Vec<u8>>> {
    if lines.is_empty() {
        return Ok(None);
    }

    let mut options = flamegraph_options(title);
    let mut graph_content = vec![];
    inferno::flamegraph::from_lines(
        &mut options,
        lines.iter().rev().map(|s| s.as_str()),
        &mut graph_content,
    )?;

    let graph_content = String::from_utf8_lossy(&graph_content);
    let re = regex::Regex::new("([1-9][0-9]*(,[0-9]+)*) samples")
        .expect("should be able to build regex successfully");
    let graph_content = re.replace_all(&graph_content, replace_samples);

    Ok(Some(graph_content.as_bytes().to_vec()))
}

#[derive(Debug)]
struct LineBuffer(Vec<String>);

impl LineBuffer {
    fn new() -> Self {
        Self(vec![])
    }

    fn push(&mut self, item: impl AsRef<str>, count: impl Into<u64>) {
        let count: u64 = count.into();

        if count > 0 {
            self.0.push(format!("{} {}", item.as_ref(), count));
        }
    }

    fn into_inner(self) -> Vec<String> {
        self.0
    }
}

impl StorageFees {
    /// 将 storage fee 日志转换为 folded stack 行，供 flamegraph 生成使用。
    ///
    /// storage fee 使用 `Fee`/Octa 维度，和 execution gas 的内部 gas 单位分开展示。
    fn to_folded_stack_lines(&self) -> Vec<String> {
        let mut lines = LineBuffer::new();

        lines.push("transaction", self.txn_storage);

        for item in &self.write_set_storage {
            lines.push(
                format!("write_set;{}<{}>", Render(&item.op_type), Render(&item.key)),
                item.cost,
            )
        }

        for event in &self.events {
            // TODO: 处理 event storage discount 的展示。
            lines.push(
                format!("events;{}", event.ty.to_canonical_string()),
                event.cost,
            )
        }

        lines.into_inner()
    }

    /// 尝试从 storage fee 日志生成 flamegraph。
    ///
    /// 如果日志为空则返回 `None`。
    pub fn to_flamegraph(&self, title: String) -> anyhow::Result<Option<Vec<u8>>> {
        generate_flamegraph(self.to_folded_stack_lines(), title, |caps| {
            let count: u64 = caps[1]
                .replace(',', "")
                .parse()
                .expect("should be able parse count as u64");
            format!("{} Octa", count)
        })
    }
}

impl ExecutionAndIOCosts {
    /// 将 execution/IO gas 日志转换为 folded stack 行，供 flamegraph 生成使用。
    ///
    /// 调用栈路径来自 profiler 记录的 `CallFrame` 栈；依赖、intrinsic、IO transient 和
    /// ledger write 成本作为同一张图中的独立分支展示。
    fn to_folded_stack_lines(&self) -> Vec<String> {
        let mut lines = LineBuffer::new();

        lines.push("intrinsic", self.intrinsic_cost);

        lines.push("keyless", self.keyless_cost);

        lines.push("slh_dsa_sha2_128s", self.slh_dsa_sha2_128s_cost);

        lines.push(
            "encrypted_txn_decryption",
            self.encrypted_txn_decryption_cost,
        );

        let mut path = vec![];

        struct Rec<'a> {
            lines: &'a mut LineBuffer,
            path: &'a mut Vec<String>,
        }

        for dep in &self.dependencies {
            lines.push(
                format!("dependencies;{}", dep.render().trim_start(),),
                dep.cost,
            )
        }

        impl Rec<'_> {
            fn visit(&mut self, frame: &CallFrame) {
                self.path.push(format!("{}", frame.name));

                let mut frame_cost = InternalGas::new(0);

                for event in &frame.events {
                    use ExecutionGasEvent::*;

                    match event {
                        Loc(_) => (),
                        Bytecode { cost, .. } | CreateTy { cost } => frame_cost += *cost,
                        Call(inner_frame) => self.visit(inner_frame),
                        CallNative {
                            module_id: module,
                            fn_name,
                            ty_args,
                            cost,
                        } => self.lines.push(
                            format!(
                                "{};{}",
                                self.path(),
                                Render(&(module, fn_name.as_ident_str(), ty_args.as_slice())),
                            ),
                            *cost,
                        ),
                        LoadResource { addr, ty, cost } => self.lines.push(
                            format!(
                                "{};load<{}::{}>",
                                self.path(),
                                Render(addr),
                                ty.to_canonical_string()
                            ),
                            *cost,
                        ),
                    }
                }

                self.lines.push(self.path(), frame_cost);
                self.path.pop();
            }

            fn path(&self) -> String {
                self.path.join(";")
            }
        }

        Rec {
            lines: &mut lines,
            path: &mut path,
        }
        .visit(&self.call_graph);

        if let Some(cost) = &self.transaction_transient {
            lines.push("ledger_writes;transaction", *cost)
        }
        for item in &self.events_transient {
            lines.push(
                format!("ledger_writes;events;{}", Render(&item.ty)),
                item.cost,
            )
        }
        for item in &self.write_set_transient {
            lines.push(
                format!(
                    "ledger_writes;state_write_ops;{}<{}>",
                    Render(&item.op_type),
                    Render(&item.key)
                ),
                item.cost,
            )
        }

        lines.into_inner()
    }

    /// 尝试从 execution/IO 日志生成 flamegraph。
    ///
    /// 内部 gas 会按 `gas_scaling_factor` 转换成用户可读的 gas units；日志为空时返回
    /// `None`。
    pub fn to_flamegraph(&self, title: String) -> anyhow::Result<Option<Vec<u8>>> {
        let scaling_factor = u64::from(self.gas_scaling_factor) as f64;
        generate_flamegraph(self.to_folded_stack_lines(), title, |caps| {
            let count: u64 = caps[1]
                .replace(',', "")
                .parse()
                .expect("should be able parse count as u64");
            let count_scaled = count as f64 / scaling_factor;
            format!(
                "{} gas units",
                crate::misc::strip_trailing_zeros_and_decimal_point(&format!(
                    "{:.8}",
                    count_scaled
                ))
            )
        })
    }
}
