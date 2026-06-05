// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::metrics::TIMER;
use aptos_infallible::Mutex;
use aptos_metrics_core::TimerHelper;
use once_cell::sync::OnceCell;
use rayon::ThreadPool;
use std::{ops::Deref, sync::mpsc::Receiver};

#[derive(Debug)]
/// 延迟计算的执行阶段产物。
///
/// `Planned` 用 `OnceCell` 保存最终值，用一次性 channel 连接后台 rayon 任务。
/// 读者第一次 `get()` 时如果值尚未准备好，会阻塞等待后台任务并把结果缓存下来；
/// 后续读取共享同一个不可变引用。它用于把执行输出中的事件等派生数据延后到
/// 真正需要时计算，同时保持输出对象自身的所有权边界不变。
pub struct Planned<T> {
    value: OnceCell<T>,
    rx: OnceCell<Mutex<Receiver<T>>>,
}

impl<T> Planned<T> {
    /// 创建尚未绑定计算任务的占位对象。
    pub fn place_holder() -> Self {
        Self {
            value: OnceCell::new(),
            rx: OnceCell::new(),
        }
    }

    /// 在给定线程池中安排一次计算；调用者之后通过 `get()` 取得并缓存结果。
    pub fn plan(&self, thread_pool: &ThreadPool, getter: impl FnOnce() -> T + Send + 'static)
    where
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();

        thread_pool.spawn(move || {
            tx.send(getter()).ok();
        });

        self.rx.set(Mutex::new(rx)).expect("Already planned.");
    }

    /// 创建已经就绪的值，适合空输出、测试输出或无需后台计算的路径。
    pub fn ready(t: T) -> Self {
        Self {
            value: OnceCell::with_value(t),
            rx: OnceCell::new(),
        }
    }

    /// 取得最终值；如果后台任务尚未完成，这里是提交工作流中的同步等待点。
    pub fn get(&self, name_for_timer: Option<&str>) -> &T {
        if let Some(t) = self.value.get() {
            t
        } else {
            let _timer = name_for_timer.map(|name| TIMER.timer_with(&[name]));

            let rx = self.rx.get().expect("Not planned").lock();
            if self.value.get().is_none() {
                let t = rx.recv().expect("Plan failed.");
                self.value.set(t).map_err(|_| "").expect("Already set.");
            }
            self.value.get().expect("Must have been set.")
        }
    }
}

impl<T> Deref for Planned<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.get(None)
    }
}

pub trait Plan {
    /// 在线程池上提交闭包并返回对应的 `Planned` 句柄。
    fn plan<T: Send + 'static>(&self, getter: impl FnOnce() -> T + Send + 'static) -> Planned<T>;
}

impl Plan for ThreadPool {
    fn plan<T: Send + 'static>(&self, getter: impl FnOnce() -> T + Send + 'static) -> Planned<T> {
        let planned = Planned::<T>::place_holder();
        planned.plan(self, getter);
        planned
    }
}
