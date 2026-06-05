// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::state_store::state_value::StateValue;
use std::sync::{Arc, Condvar, Mutex};

#[derive(Clone)]
// 保存远端状态值的本地等待状态。
//
// 读取方在 `Waiting` 时通过 condvar 阻塞；发送方调用 `set_value` 后切换到 `Ready` 并唤醒所有等待者。
// 该结构只同步跨 shard 执行期间的值可见性，不承担提交或持久化职责。
pub struct RemoteStateValue {
    value_condition: Arc<(Mutex<RemoteValueStatus>, Condvar)>,
}

impl RemoteStateValue {
    pub fn waiting() -> Self {
        Self {
            value_condition: Arc::new((Mutex::new(RemoteValueStatus::Waiting), Condvar::new())),
        }
    }

    pub fn set_value(&self, value: Option<StateValue>) {
        let (lock, cvar) = &*self.value_condition;
        let mut status = lock.lock().unwrap();
        *status = RemoteValueStatus::Ready(value);
        cvar.notify_all();
    }

    pub fn get_value(&self) -> Option<StateValue> {
        let (lock, cvar) = &*self.value_condition;
        let mut status = lock.lock().unwrap();
        while let RemoteValueStatus::Waiting = *status {
            status = cvar.wait(status).unwrap();
        }
        match &*status {
            RemoteValueStatus::Ready(value) => value.clone(),
            RemoteValueStatus::Waiting => unreachable!(),
        }
    }

    pub fn is_ready(&self) -> bool {
        let (lock, _cvar) = &*self.value_condition;
        let status = lock.lock().unwrap();
        matches!(&*status, RemoteValueStatus::Ready(_))
    }
}

#[derive(Clone)]
pub enum RemoteValueStatus {
    /// 跨 shard 执行已经产出该状态值。
    Ready(Option<StateValue>),
    /// 仍在等待远端 shard 推送该状态值。
    Waiting,
}
