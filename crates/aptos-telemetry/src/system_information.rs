// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::utils;
use aptos_infallible::Mutex;
use aptos_telemetry_service::types::telemetry::TelemetryEvent;
use once_cell::sync::Lazy;
use std::collections::BTreeMap;
use sysinfo::{CpuExt, DiskExt, System, SystemExt};

/// system information telemetry event name。
const APTOS_NODE_SYSTEM_INFORMATION: &str = "APTOS_NODE_SYSTEM_INFORMATION";

/// system information 字段 key。
const CPU_BRAND: &str = "cpu_brand";
const CPU_COUNT: &str = "cpu_count";
const CPU_CORE_COUNT: &str = "cpu_core_count";
const CPU_FREQUENCY: &str = "cpu_frequency";
const CPU_NAME: &str = "cpu_name";
const CPU_VENDOR_ID: &str = "cpu_vendor_id";
const DISK_AVAILABLE_SPACE: &str = "disk_available_space";
const DISK_COUNT: &str = "disk_count";
const DISK_FILE_SYSTEM: &str = "disk_file_system";
const DISK_NAME: &str = "disk_name";
const DISK_TOTAL_SPACE: &str = "disk_total_space";
const DISK_TYPE: &str = "disk_type";
const MEMORY_AVAILABLE: &str = "memory_available";
const MEMORY_TOTAL: &str = "memory_total";
const MEMORY_USED: &str = "memory_used";
const SYSTEM_HOST_NAME: &str = "system_host_name";
const SYSTEM_KERNEL_VERSION: &str = "system_kernel_version";
const SYSTEM_NAME: &str = "system_name";
const SYSTEM_OS_VERSION: &str = "system_os_version";

/// 全局 System 单例，避免每次采集都重新构造 sysinfo 状态。
pub static GLOBAL_SYSTEM: Lazy<Mutex<System>> = Lazy::new(|| Mutex::new(System::new_all()));

/// 创建 system information telemetry event。
pub(crate) async fn create_system_info_telemetry_event() -> TelemetryEvent {
    // 收集 system information；该数据只用于观测。
    let system_information = get_system_information();

    // 创建并返回 telemetry event。
    TelemetryEvent {
        name: APTOS_NODE_SYSTEM_INFORMATION.into(),
        params: system_information,
    }
}

/// 暴露当前系统信息快照。
pub fn get_system_information() -> BTreeMap<String, String> {
    let mut system_information: BTreeMap<String, String> = BTreeMap::new();
    collect_system_info(&mut system_information);
    system_information
}

/// 收集 system info 并追加到给定 map。
pub(crate) fn collect_system_info(system_information: &mut BTreeMap<String, String>) {
    // refresh_system/refresh_disks 可能较贵，应按较低频率执行。
    GLOBAL_SYSTEM.lock().refresh_system();
    GLOBAL_SYSTEM.lock().refresh_disks();

    // 收集可用且相关的系统信息。
    collect_cpu_info(system_information, &GLOBAL_SYSTEM);
    collect_disk_info(system_information, &GLOBAL_SYSTEM);
    collect_memory_info(system_information, &GLOBAL_SYSTEM);
    collect_sys_info(system_information, &GLOBAL_SYSTEM);
}

/// 收集 CPU 信息并追加到 map。
fn collect_cpu_info(
    system_information: &mut BTreeMap<String, String>,
    system: &Lazy<Mutex<System>>,
) {
    // 收集逻辑 CPU 数和物理核心数。
    let system_lock = system.lock();
    let cpus = system_lock.cpus();
    system_information.insert(CPU_COUNT.into(), cpus.len().to_string());
    utils::insert_optional_value(
        system_information,
        CPU_CORE_COUNT,
        system_lock
            .physical_core_count()
            .map(|count| count.to_string()),
    );

    // 收集整体 CPU 描述信息。
    let global_cpu = system_lock.global_cpu_info();
    system_information.insert(CPU_BRAND.into(), global_cpu.brand().into());
    system_information.insert(CPU_FREQUENCY.into(), global_cpu.frequency().to_string());
    system_information.insert(CPU_NAME.into(), global_cpu.name().into());
    system_information.insert(CPU_VENDOR_ID.into(), global_cpu.vendor_id().into());
}

/// 收集磁盘信息并追加到 map。
fn collect_disk_info(
    system_information: &mut BTreeMap<String, String>,
    system: &Lazy<Mutex<System>>,
) {
    // 收集磁盘数量。
    let system_lock = system.lock();
    let disks = system_lock.disks();
    utils::insert_optional_value(
        system_information,
        DISK_COUNT,
        Some(disks.len().to_string()),
    );

    // 未发现磁盘时无需继续读取最大磁盘信息。
    if disks.is_empty() {
        return;
    }

    // 找到容量最大的磁盘，用它代表节点主磁盘状态。
    let mut largest_disk_index = 0;
    let mut largest_disk_size = 0;
    for (index, disk) in disks.iter().enumerate() {
        let disk_size = disk.total_space();
        if disk_size > largest_disk_size {
            largest_disk_index = index;
            largest_disk_size = disk_size;
        }
    }

    // 收集最大磁盘的信息。
    let disk = &disks[largest_disk_index];
    system_information.insert(
        DISK_AVAILABLE_SPACE.into(),
        disk.available_space().to_string(),
    );
    system_information.insert(DISK_FILE_SYSTEM.into(), format!("{:?}", disk.file_system()));
    system_information.insert(DISK_NAME.into(), format!("{:?}", disk.name()));
    system_information.insert(DISK_TOTAL_SPACE.into(), disk.total_space().to_string());
    system_information.insert(DISK_TYPE.into(), format!("{:?}", disk.type_()));
}

/// 收集内存信息并追加到 map。
fn collect_memory_info(
    system_information: &mut BTreeMap<String, String>,
    system: &Lazy<Mutex<System>>,
) {
    // 收集当前内存用量快照。
    let system_lock = system.lock();
    system_information.insert(
        MEMORY_AVAILABLE.into(),
        system_lock.available_memory().to_string(),
    );
    system_information.insert(MEMORY_TOTAL.into(), system_lock.total_memory().to_string());
    system_information.insert(MEMORY_USED.into(), system_lock.used_memory().to_string());
}

/// 收集操作系统信息并追加到 map。
fn collect_sys_info(
    system_information: &mut BTreeMap<String, String>,
    system: &Lazy<Mutex<System>>,
) {
    utils::insert_optional_value(
        system_information,
        SYSTEM_HOST_NAME,
        system.lock().host_name(),
    );
    utils::insert_optional_value(
        system_information,
        SYSTEM_KERNEL_VERSION,
        system.lock().kernel_version(),
    );
    utils::insert_optional_value(system_information, SYSTEM_NAME, system.lock().name());
    utils::insert_optional_value(
        system_information,
        SYSTEM_OS_VERSION,
        system.lock().long_os_version(),
    );
}
