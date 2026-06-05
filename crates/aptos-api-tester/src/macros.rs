// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#[macro_export]
macro_rules! time_fn {
    ($func:expr, $($arg:expr), *) => {{
        // 启动计时器。
        let start = tokio::time::Instant::now();

        // 调用测试流程。
        let result = $func($($arg),+).await;

        // 结束计时。
        let time = (tokio::time::Instant::now() - start).as_micros() as f64;

        // 返回结果和耗时。
        (result, time)
    }};
}
