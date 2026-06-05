// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::{
    exponential_buckets, make_thread_local_histogram_vec, make_thread_local_int_counter_vec,
};

// SchemaDB 指标覆盖 seek、iterator、get 和 batch 提交路径，仅用于性能观测。
// 所有标签都使用 DB/CF 名称，避免把具体 key/value 内容暴露到指标系统。
make_thread_local_histogram_vec!(
    pub,
    APTOS_SCHEMADB_SEEK_LATENCY_SECONDS,
    // 指标名称。
    "aptos_schemadb_seek_latency_seconds",
    // 指标描述。
    "Aptos schemadb seek latency in seconds",
    // 指标标签（维度）。
    &["cf_name", "tag"],
    exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 22).unwrap(),
);

make_thread_local_histogram_vec!(
    pub,
    APTOS_SCHEMADB_ITER_LATENCY_SECONDS,
    // 指标名称。
    "aptos_schemadb_iter_latency_seconds",
    // 指标描述。
    "Aptos schemadb iter latency in seconds",
    // 指标标签（维度）。
    &["cf_name"],
    exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 22).unwrap(),
);

make_thread_local_histogram_vec!(
    pub,
    APTOS_SCHEMADB_ITER_BYTES,
    // 指标名称。
    "aptos_schemadb_iter_bytes",
    // 指标描述。
    "Aptos schemadb iter size in bytes",
    // 指标标签（维度）。
    &["cf_name"]
);

make_thread_local_histogram_vec!(
    pub,
    APTOS_SCHEMADB_GET_LATENCY_SECONDS,
    // 指标名称。
    "aptos_schemadb_get_latency_seconds",
    // 指标描述。
    "Aptos schemadb get latency in seconds",
    // 指标标签（维度）。
    &["cf_name"],
    exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 22).unwrap(),
);

make_thread_local_histogram_vec!(
    pub,
    APTOS_SCHEMADB_GET_BYTES,
    // 指标名称。
    "aptos_schemadb_get_bytes",
    // 指标描述。
    "Aptos schemadb get call returned data size in bytes",
    // 指标标签（维度）。
    &["cf_name"]
);

make_thread_local_histogram_vec!(
    pub,
    APTOS_SCHEMADB_BATCH_COMMIT_LATENCY_SECONDS,
    // 指标名称。
    "aptos_schemadb_batch_commit_latency_seconds",
    // 指标描述。
    "Aptos schemadb schema batch commit latency in seconds",
    // 指标标签（维度）。
    &["db_name"],
    exponential_buckets(/*start=*/ 1e-3, /*factor=*/ 2.0, /*count=*/ 20).unwrap(),
);

make_thread_local_histogram_vec!(
    pub,
    APTOS_SCHEMADB_BATCH_COMMIT_BYTES,
    // 指标名称。
    "aptos_schemadb_batch_commit_bytes",
    // 指标描述。
    "Aptos schemadb schema batch commit size in bytes",
    // 指标标签（维度）。
    &["db_name"]
);

make_thread_local_histogram_vec!(
    pub,
    APTOS_SCHEMADB_PUT_BYTES_SAMPLED,
    // 指标名称。
    "aptos_schemadb_put_bytes_sampled",
    // 指标描述。
    "Aptos schemadb put call puts data size in bytes (sampled)",
    // 指标标签（维度）。
    &["cf_name"]
);

make_thread_local_int_counter_vec!(
    pub,
    APTOS_SCHEMADB_DELETES_SAMPLED,
    "aptos_storage_deletes_sampled",
    "Aptos storage delete calls (sampled)",
    &["cf_name"]
);

make_thread_local_histogram_vec!(
    pub,
    TIMER,
    "aptos_schema_db_timer_seconds",
    "Various timers for performance analysis.",
    &["name", "sub_name"],
    exponential_buckets(/*start=*/ 1e-9, /*factor=*/ 2.0, /*count=*/ 32).unwrap(),
);
