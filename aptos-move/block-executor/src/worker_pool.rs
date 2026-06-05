// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 在普通 `std::thread` 上运行 BlockSTM worker 的线程池。
//!
//! 与 rayon 线程池不同，这里的线程不参与跨 scope work stealing。BlockSTM worker 等待交易依赖时
//! 可能停在 `Condvar` 上。如果 worker 跑在 rayon pool 里，一个在嵌套 `par_iter()` 中等待的
//! worker 会主动偷取其他 worker 生成的内部任务；该内部任务又可能停在 v1 依赖 `Condvar` 上，
//! 等待原本应由偷取线程执行的交易，从而死锁。普通 `std` 线程不会注册到 rayon，因此嵌套
//! `par_iter()` 会使用 rayon 全局池，而 BlockSTM worker 只是通过 OS 原语阻塞。

use crate::counters::PAR_EXEC_POOL_SIZE;
use aptos_logger::info;
use parking_lot::Mutex;
use std::sync::{Arc, Barrier};

type Task = Box<dyn FnOnce() + Send + 'static>;

struct State {
    // 所有正在执行的 `scope` 调用中 `num_tasks` 的总和。
    in_flight: usize,
    // 已创建的 worker 线程数量。
    spawned: usize,
}

pub(crate) struct WorkerPool {
    sender: crossbeam::channel::Sender<Task>,
    receiver: crossbeam::channel::Receiver<Task>,
    state: Mutex<State>,
}

impl WorkerPool {
    pub fn new() -> Self {
        let (sender, receiver) = crossbeam::channel::unbounded();
        Self {
            sender,
            receiver,
            state: Mutex::new(State {
                in_flight: 0,
                spawned: 0,
            }),
        }
    }

    /// 运行 `num_tasks` 次 `work`，每次接收 `0..num_tasks` 范围内的索引。
    ///
    /// 该方法会阻塞到所有调用返回或 panic。如果任一任务 panic，会在所有任务结束后，把捕获到的
    /// 第一个 panic 在调用线程中继续抛出。
    pub fn scope<F>(&self, num_tasks: usize, work: F)
    where
        F: Fn(usize) + Sync,
    {
        if num_tasks == 0 {
            return;
        }

        let _decrement = self.grow_and_bump_in_flight(num_tasks);

        // 安全性：这里手动把 `work_ref` 生命周期延长为 `'static`，以便发送给 worker 线程执行。
        // 这是安全的，因为本函数会一直阻塞，直到每个 worker 都完成并停止解引用它；之后 `work`
        // 才会被 drop。下面的 barrier 是该安全条件的一部分。
        let work_static: &'static (dyn Fn(usize) + Sync) = unsafe {
            let work_ref: &(dyn Fn(usize) + Sync) = &work;
            std::mem::transmute(work_ref)
        };

        let barrier = Arc::new(Barrier::new(num_tasks + 1));
        let panic_slot = Arc::new(Mutex::new(None));

        // 先构建全部任务，再发送任何任务。如果 `Box::new` 在循环中途 panic（例如分配器 OOM），
        // 部分 `Vec` 会直接 drop，不会有任务被发送。
        let mut tasks = Vec::with_capacity(num_tasks);
        for i in 0..num_tasks {
            let barrier = Arc::clone(&barrier);
            let panic_slot = Arc::clone(&panic_slot);
            tasks.push(Box::new(move || {
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work_static(i)));
                // 从这里到 `barrier.wait()` 的路径必须不 panic：如果某个 worker 跳过 barrier，
                // 调用方可能在我们仍持有 `work_static` 时 drop `work`。
                if let Err(p) = result {
                    let mut slot = panic_slot.lock();
                    if slot.is_none() {
                        *slot = Some(p);
                    }
                }
                barrier.wait();
            }));
        }

        // 不会失败：`self.receiver` 在 `&self` 生命周期内由 `WorkerPool` 持有，channel 不会断开。
        for task in tasks {
            self.sender
                .send(task)
                .expect("WorkerPool channel disconnected (unreachable)");
        }

        // 等到每个 worker 都到达自己的 `barrier.wait()`，即使其中有任务 panic；这样可保证没有
        // worker 仍在解引用 `work_static`。
        barrier.wait();

        if let Some(p) = panic_slot.lock().take() {
            std::panic::resume_unwind(p);
        }
    }

    /// 按新需求扩容线程池（少见），并预留 `num_tasks` 个 worker 槽位。
    /// 返回 RAII guard，在 drop 时回滚该预留。
    fn grow_and_bump_in_flight(&self, num_tasks: usize) -> InFlightDecrement<'_> {
        let mut state = self.state.lock();
        let target = state.in_flight + num_tasks;
        if state.spawned < target {
            info!(
                "Growing par_exec worker pool from {} to {} thread(s)",
                state.spawned, target
            );
            while state.spawned < target {
                let receiver = self.receiver.clone();
                let id = state.spawned;
                std::thread::Builder::new()
                    .name(format!("par_exec-{}", id))
                    .spawn(move || {
                        while let Ok(task) = receiver.recv() {
                            task();
                        }
                        info!("par_exec worker {} exiting (channel disconnected)", id);
                    })
                    .expect("Failed to spawn par_exec worker thread");
                state.spawned += 1;
            }
            PAR_EXEC_POOL_SIZE.set(state.spawned as i64);
        }
        state.in_flight += num_tasks;
        InFlightDecrement {
            state: &self.state,
            n: num_tasks,
        }
    }
}

struct InFlightDecrement<'a> {
    state: &'a Mutex<State>,
    n: usize,
}

impl Drop for InFlightDecrement<'_> {
    fn drop(&mut self) {
        self.state.lock().in_flight -= self.n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        panic::AssertUnwindSafe,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };

    fn snapshot(pool: &WorkerPool) -> (usize, usize) {
        let s = pool.state.lock();
        (s.spawned, s.in_flight)
    }

    #[test]
    fn scope_zero_tasks_is_noop() {
        let pool = WorkerPool::new();
        let called = AtomicUsize::new(0);
        pool.scope(0, |_| {
            called.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(called.load(Ordering::Relaxed), 0);
        // 不应创建 worker 线程，in_flight 也保持为 0。
        assert_eq!(snapshot(&pool), (0, 0));
    }

    #[test]
    fn scope_single_task_runs_once_with_index_zero() {
        let pool = WorkerPool::new();
        let seen = Mutex::new(Vec::new());
        pool.scope(1, |i| seen.lock().push(i));
        assert_eq!(*seen.lock(), vec![0]);
    }

    #[test]
    fn scope_calls_work_with_each_index_exactly_once() {
        let pool = WorkerPool::new();
        const N: usize = 8;
        let counts: Vec<AtomicUsize> = (0..N).map(|_| AtomicUsize::new(0)).collect();
        pool.scope(N, |i| {
            counts[i].fetch_add(1, Ordering::Relaxed);
        });
        for c in &counts {
            assert_eq!(c.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn scope_blocks_until_slowest_task_completes() {
        let pool = WorkerPool::new();
        let done = AtomicBool::new(false);
        pool.scope(4, |i| {
            if i == 3 {
                std::thread::sleep(Duration::from_millis(50));
                done.store(true, Ordering::Release);
            }
        });
        // scope 返回时，最慢任务也必须已经设置 `done`。
        assert!(done.load(Ordering::Acquire));
    }

    #[test]
    fn pool_grows_to_match_demand() {
        let pool = WorkerPool::new();
        assert_eq!(snapshot(&pool), (0, 0));
        pool.scope(4, |_| {});
        let (spawned, in_flight) = snapshot(&pool);
        assert_eq!(spawned, 4);
        assert_eq!(in_flight, 0);
    }

    #[test]
    fn pool_reuses_threads_for_smaller_or_equal_scope() {
        let pool = WorkerPool::new();
        pool.scope(6, |_| {});
        assert_eq!(snapshot(&pool).0, 6);
        // 更小或相同规模的 scope 不应创建更多线程。
        pool.scope(3, |_| {});
        pool.scope(6, |_| {});
        assert_eq!(snapshot(&pool).0, 6);
    }

    #[test]
    fn pool_grows_further_for_larger_scope() {
        let pool = WorkerPool::new();
        pool.scope(2, |_| {});
        assert_eq!(snapshot(&pool).0, 2);
        pool.scope(5, |_| {});
        assert_eq!(snapshot(&pool).0, 5);
    }

    #[test]
    fn in_flight_returns_to_zero_after_scope() {
        let pool = WorkerPool::new();
        pool.scope(4, |_| {});
        assert_eq!(snapshot(&pool).1, 0);
        pool.scope(8, |_| {});
        assert_eq!(snapshot(&pool).1, 0);
    }

    #[test]
    fn panic_in_task_propagates_to_caller() {
        let pool = WorkerPool::new();
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            pool.scope(4, |i| {
                if i == 2 {
                    panic!("boom from task {}", i);
                }
            });
        }));
        let err = result.expect_err("scope should have panicked");
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&'static str>().copied())
            .unwrap_or("");
        assert!(msg.contains("boom"), "unexpected panic payload: {msg:?}");
    }

    #[test]
    fn panic_does_not_skip_other_tasks() {
        // 所有没有 panic 的任务仍必须观察到自己的索引，证明即使某个任务 abort，barrier 也会等待
        // 其他任务。
        let pool = WorkerPool::new();
        const N: usize = 6;
        let observed: Vec<AtomicBool> = (0..N).map(|_| AtomicBool::new(false)).collect();
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
            pool.scope(N, |i| {
                observed[i].store(true, Ordering::Release);
                if i == 0 {
                    panic!("only task 0 panics");
                }
            });
        }));
        for (i, flag) in observed.iter().enumerate() {
            assert!(
                flag.load(Ordering::Acquire),
                "task {i} did not get a chance to run"
            );
        }
    }

    #[test]
    fn pool_is_usable_after_a_panicking_scope() {
        let pool = WorkerPool::new();
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
            pool.scope(3, |_| panic!("everyone panics"));
        }));
        // unwind 后 in_flight 必须回到 0，下一次 scope 必须能成功执行。
        assert_eq!(snapshot(&pool).1, 0);
        let counter = AtomicUsize::new(0);
        pool.scope(5, |_| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(counter.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn concurrent_scopes_share_a_pool() {
        // 两个线程同时调用 `scope`，合计需要 2*M 个 in-flight worker；线程池必须扩容以满足总需求。
        let pool = Arc::new(WorkerPool::new());
        const M: usize = 4;
        let start = Arc::new(Barrier::new(2));
        let entered = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Barrier::new(2 * M));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let pool = Arc::clone(&pool);
                let start = Arc::clone(&start);
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                std::thread::Builder::new()
                    .name("test-driver".into())
                    .spawn(move || {
                        start.wait();
                        pool.scope(M, |_| {
                            entered.fetch_add(1, Ordering::Relaxed);
                            // 阻塞每个 worker，直到全部 2*M 个任务并发运行。如果线程池无法扩到 M
                            // 以上，这里会挂住。
                            release.wait();
                        });
                    })
                    .unwrap()
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(entered.load(Ordering::Relaxed), 2 * M);
        let (spawned, in_flight) = snapshot(&pool);
        assert!(
            spawned >= 2 * M,
            "pool must grow to support concurrent demand, spawned={spawned}"
        );
        assert_eq!(in_flight, 0);
    }

    #[test]
    fn tasks_run_in_parallel() {
        // 除非全部 N 个任务并发运行，否则 `Barrier::new(N)` 会死锁。
        let pool = WorkerPool::new();
        const N: usize = 4;
        let rendezvous = Arc::new(Barrier::new(N));
        pool.scope(N, |_| {
            rendezvous.wait();
        });
    }

    #[test]
    fn worker_threads_carry_par_exec_name() {
        let pool = WorkerPool::new();
        let names = Mutex::new(Vec::new());
        pool.scope(3, |_| {
            let name = std::thread::current().name().unwrap_or_default().to_owned();
            names.lock().push(name);
        });
        let names = names.into_inner();
        assert_eq!(names.len(), 3);
        for n in &names {
            assert!(
                n.starts_with("par_exec-"),
                "worker thread name should start with 'par_exec-', got {n:?}"
            );
        }
    }

    #[test]
    fn many_tasks_complete_correctly() {
        let pool = WorkerPool::new();
        const N: usize = 64;
        let sum = AtomicUsize::new(0);
        pool.scope(N, |i| {
            sum.fetch_add(i, Ordering::Relaxed);
        });
        assert_eq!(sum.load(Ordering::Relaxed), (0..N).sum::<usize>());
    }

    #[test]
    fn scope_passes_borrowed_state_through_unsafe_lifetime_extension() {
        // 闭包借用了栈上的 `Vec`。如果 `scope` 在 worker 停止访问之前返回，就会发生
        // use-after-free；真正的检查依赖 Miri/ASAN，断言只验证数据能正确往返。
        let pool = WorkerPool::new();
        let inputs: Vec<usize> = (0..10).map(|i| i * 7).collect();
        let outputs: Vec<AtomicUsize> = (0..inputs.len()).map(|_| AtomicUsize::new(0)).collect();
        pool.scope(inputs.len(), |i| {
            outputs[i].store(inputs[i] + 1, Ordering::Relaxed);
        });
        for (i, out) in outputs.iter().enumerate() {
            assert_eq!(out.load(Ordering::Relaxed), inputs[i] + 1);
        }
    }

    #[test]
    fn back_to_back_scopes_share_the_same_workers() {
        // 当每个 scope 的需求都不超过已有容量时，spawn count 必须单调且保持稳定。
        let pool = WorkerPool::new();
        pool.scope(3, |_| {});
        let after_first = snapshot(&pool).0;
        for _ in 0..5 {
            pool.scope(3, |_| {});
        }
        assert_eq!(snapshot(&pool).0, after_first);
    }
}
