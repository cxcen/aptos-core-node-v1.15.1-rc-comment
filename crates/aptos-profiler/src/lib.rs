// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{cpu_profiler::CpuProfiler, memory_profiler::MemProfiler};
use anyhow::Result;
use std::path::PathBuf;

mod cpu_profiler;
mod memory_profiler;
mod utils;

#[derive(Debug, Clone)]
pub struct ProfilerConfig {
    cpu_profiler_config: Option<CpuProfilerConfig>,
    mem_profiler_config: Option<MemProfilerConfig>,
}

impl ProfilerConfig {
    pub fn new_with_defaults() -> Self {
        Self {
            cpu_profiler_config: CpuProfilerConfig::new_with_defaults(),
            mem_profiler_config: MemProfilerConfig::new_with_defaults(),
        }
    }
}

#[derive(Debug, Clone)]
struct CpuProfilerConfig {
    frequency: i32,
    svg_result_path: PathBuf,
}

impl CpuProfilerConfig {
    pub fn new_with_defaults() -> Option<Self> {
        Some(Self {
            frequency: 100,
            svg_result_path: PathBuf::from("./profiling_results/cpu_flamegraph.svg"),
        })
    }
}

#[derive(Debug, Clone)]
struct MemProfilerConfig {
    txt_result_path: PathBuf,
    svg_result_path: PathBuf,
}

impl MemProfilerConfig {
    pub fn new_with_defaults() -> Option<Self> {
        Some(Self {
            txt_result_path: PathBuf::from("./profiling_results/heap.txt"),
            svg_result_path: PathBuf::from("./profiling_results/heap.svg"),
        })
    }
}

/// 定义调用方启动 profiling 所需的接口
pub trait Profiler {
    // 按 duration_secs 执行 profiling
    fn profile_for(&self, duration_secs: u64, binary_path: &str) -> Result<()>;
    // 开始 profiling
    fn start_profiling(&mut self) -> Result<()>;
    // 结束 profiling
    fn end_profiling(&mut self, binary_path: &str) -> Result<()>;
    // 将结果作为 JSON string 暴露，供可视化使用
    fn expose_text_results(&self) -> Result<String>;
    // 将结果作为 JSON string 暴露，供可视化使用
    fn expose_svg_results(&self) -> Result<String>;
}

pub struct ProfilerHandler {
    config: ProfilerConfig,
}

impl ProfilerHandler {
    pub fn new(config: ProfilerConfig) -> Self {
        Self { config }
    }

    pub fn get_cpu_profiler(&self) -> Box<dyn Profiler> {
        Box::new(CpuProfiler::new(
            self.config
                .cpu_profiler_config
                .as_ref()
                .expect("CPU profiler config is not set"),
        ))
    }

    pub fn get_mem_profiler(&self) -> Box<dyn Profiler> {
        Box::new(MemProfiler::new(
            self.config
                .mem_profiler_config
                .as_ref()
                .expect("Memory profiler config is not set"),
        ))
    }
}
