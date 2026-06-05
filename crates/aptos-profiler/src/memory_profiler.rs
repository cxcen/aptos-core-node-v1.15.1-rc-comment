// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{utils::convert_svg_to_string, MemProfilerConfig, Profiler};
#[cfg(unix)]
use anyhow::anyhow;
use anyhow::Result;
use std::path::PathBuf;
#[cfg(unix)]
use std::{process::Command, thread, time::Duration};

pub struct MemProfiler {
    txt_result_path: PathBuf,
    svg_result_path: PathBuf,
}

impl MemProfiler {
    pub(crate) fn new(config: &MemProfilerConfig) -> Self {
        Self {
            txt_result_path: config.txt_result_path.clone(),
            svg_result_path: config.svg_result_path.clone(),
        }
    }
}

impl Profiler for MemProfiler {
    #[cfg(unix)]
    fn profile_for(&self, duration_secs: u64, binary_path: &str) -> Result<()> {
        let mut prof_active: bool = true;

        let result = unsafe {
            jemalloc_sys::mallctl(
                c"prof.active".as_ptr() as *const _,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut prof_active as *mut _ as *mut _,
                std::mem::size_of::<bool>(),
            )
        };

        if result != 0 {
            return Err(anyhow!("Failed to activate jemalloc profiling"));
        }

        thread::sleep(Duration::from_secs(duration_secs));

        let mut prof_active: bool = false;
        let result = unsafe {
            jemalloc_sys::mallctl(
                c"prof.active".as_ptr() as *const _,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut prof_active as *mut _ as *mut _,
                std::mem::size_of::<bool>(),
            )
        };

        if result != 0 {
            return Err(anyhow!("Failed to deactivate jemalloc profiling"));
        }

        // 待办：在 Rust 内运行 jeprof 命令；当前尝试会出现 unresolved error
        Command::new("python3")
            .arg("./crates/aptos-profiler/src/jeprof.py")
            .arg(self.txt_result_path.to_string_lossy().as_ref())
            .arg(self.svg_result_path.to_string_lossy().as_ref())
            .arg(binary_path)
            .output()
            .expect("Failed to execute command");

        Ok(())
    }

    #[cfg(not(unix))]
    fn profile_for(&self, _duration_secs: u64, _binary_path: &str) -> Result<()> {
        Ok(())
    }

    /// 启用 memory profiling，直到被禁用
    #[cfg(unix)]
    fn start_profiling(&mut self) -> Result<()> {
        let mut prof_active: bool = true;

        let result = unsafe {
            jemalloc_sys::mallctl(
                c"prof.active".as_ptr() as *const _,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut prof_active as *mut _ as *mut _,
                std::mem::size_of::<bool>(),
            )
        };

        if result != 0 {
            return Err(anyhow!("Failed to activate jemalloc profiling"));
        }

        Ok(())
    }

    #[cfg(not(unix))]
    fn start_profiling(&mut self) -> Result<()> {
        Ok(())
    }

    /// 禁用 profiling 并运行 jeprof 获取结果
    #[cfg(unix)]
    fn end_profiling(&mut self, binary_path: &str) -> Result<()> {
        let mut prof_active: bool = false;
        let result = unsafe {
            jemalloc_sys::mallctl(
                c"prof.active".as_ptr() as *const _,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut prof_active as *mut _ as *mut _,
                std::mem::size_of::<bool>(),
            )
        };

        if result != 0 {
            return Err(anyhow!("Failed to deactivate jemalloc profiling"));
        }

        // 待办：在 Rust 内运行 jeprof 命令；当前尝试会出现 unresolved error
        Command::new("python3")
            .arg("./crates/aptos-profiler/src/jeprof.py")
            .arg(self.txt_result_path.to_string_lossy().as_ref())
            .arg(self.svg_result_path.to_string_lossy().as_ref())
            .arg(binary_path)
            .output()
            .expect("Failed to execute command");

        Ok(())
    }

    #[cfg(not(unix))]
    fn end_profiling(&mut self, _binary_path: &str) -> Result<()> {
        Ok(())
    }

    /// 以 TXT format 暴露结果
    fn expose_text_results(&self) -> Result<String> {
        convert_svg_to_string(self.txt_result_path.as_path())
    }

    /// 以 SVG format 暴露结果
    fn expose_svg_results(&self) -> Result<String> {
        convert_svg_to_string(self.svg_result_path.as_path())
    }
}
