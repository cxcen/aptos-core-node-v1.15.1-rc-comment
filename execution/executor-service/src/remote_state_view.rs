// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use crate::{RemoteKVRequest, RemoteKVResponse};
use aptos_secure_net::network_controller::{Message, NetworkController};
use aptos_types::state_store::state_key::StateKey;
use aptos_vm::sharded_block_executor::remote_state_value::RemoteStateValue;
use crossbeam_channel::{Receiver, Sender};
use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
    thread,
};

extern crate itertools;
use crate::metrics::{REMOTE_EXECUTOR_REMOTE_KV_COUNT, REMOTE_EXECUTOR_TIMER};
use aptos_logger::trace;
use aptos_types::{
    block_executor::partitioner::ShardId,
    state_store::{
        state_storage_usage::StateStorageUsage, state_value::StateValue, StateViewResult,
        TStateView,
    },
};
use dashmap::DashMap;
use rayon::ThreadPool;

pub static REMOTE_STATE_KEY_BATCH_SIZE: usize = 200;

/// 执行 shard 本地的远程 state view 缓存。
///
/// map 中的每个 key 对应一个 `RemoteStateValue`，值可能已经就绪，也可能处于等待
/// coordinator 返回的状态。该结构只缓存当前 block 的状态访问结果，生命周期由
/// `RemoteStateViewClient::init_for_block` 重置。
pub struct RemoteStateView {
    state_values: DashMap<StateKey, RemoteStateValue>,
}

impl RemoteStateView {
    pub fn new() -> Self {
        Self {
            state_values: DashMap::new(),
        }
    }

    pub fn has_state_key(&self, state_key: &StateKey) -> bool {
        self.state_values.contains_key(state_key)
    }

    pub fn set_state_value(&self, state_key: &StateKey, state_value: Option<StateValue>) {
        self.state_values
            .get(state_key)
            .unwrap()
            .set_value(state_value);
    }

    pub fn insert_state_key(&self, state_key: StateKey) {
        self.state_values
            .entry(state_key)
            .or_insert(RemoteStateValue::waiting());
    }

    pub fn get_state_value(&self, state_key: &StateKey) -> StateViewResult<Option<StateValue>> {
        if let Some(value) = self.state_values.get(state_key) {
            let value_clone = value.clone();
            // 值可能还没准备好，`get_value()` 会阻塞等待 coordinator 响应。
            // 这里先 clone 再显式 drop map guard，避免等待期间持有 DashMap 读锁。
            drop(value);
            return Ok(value_clone.get_value());
        }
        Ok(None)
    }
}

/// 执行 shard 使用的远程 state view 客户端。
///
/// 它把本地 `TStateView` 读取转换成发往 coordinator 的 KV RPC。
/// 预取路径先建立 waiting 占位，执行路径读取时会在占位上阻塞直到响应到达；
/// 网络接收线程随 controller 通道关闭而退出。
pub struct RemoteStateViewClient {
    shard_id: ShardId,
    kv_tx: Arc<Sender<Message>>,
    state_view: Arc<RwLock<RemoteStateView>>,
    thread_pool: Arc<rayon::ThreadPool>,
    _join_handle: Option<thread::JoinHandle<()>>,
}

impl RemoteStateViewClient {
    pub fn new(
        shard_id: ShardId,
        controller: &mut NetworkController,
        coordinator_address: SocketAddr,
    ) -> Self {
        let thread_pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .thread_name(move |index| format!("remote-state-view-shard-{}-{}", shard_id, index))
                .num_threads(num_cpus::get())
                .build()
                .unwrap(),
        );
        let kv_request_type = "remote_kv_request";
        let kv_response_type = "remote_kv_response";
        let result_rx = controller.create_inbound_channel(kv_response_type.to_string());
        let command_tx =
            controller.create_outbound_channel(coordinator_address, kv_request_type.to_string());
        let state_view = Arc::new(RwLock::new(RemoteStateView::new()));
        let state_value_receiver = RemoteStateValueReceiver::new(
            shard_id,
            state_view.clone(),
            result_rx,
            thread_pool.clone(),
        );

        let join_handle = thread::Builder::new()
            .name(format!("remote-kv-receiver-{}", shard_id))
            .spawn(move || state_value_receiver.start())
            .unwrap();

        Self {
            shard_id,
            kv_tx: Arc::new(command_tx),
            state_view,
            thread_pool,
            _join_handle: Some(join_handle),
        }
    }

    pub fn init_for_block(&self, state_keys: Vec<StateKey>) {
        // 每个 block 使用全新的缓存，避免跨 block 复用旧 state value。
        *self.state_view.write().unwrap() = RemoteStateView::new();
        REMOTE_EXECUTOR_REMOTE_KV_COUNT
            .with_label_values(&[&self.shard_id.to_string(), "prefetch_kv"])
            .inc_by(state_keys.len() as u64);
        self.pre_fetch_state_values(state_keys, false);
    }

    fn insert_keys_and_fetch_values(
        state_view_clone: Arc<RwLock<RemoteStateView>>,
        thread_pool: Arc<ThreadPool>,
        kv_tx: Arc<Sender<Message>>,
        shard_id: ShardId,
        state_keys: Vec<StateKey>,
    ) {
        // 先插入 waiting 占位，再异步批量请求。这样执行线程可以在同一个 key 上等待值就绪。
        state_keys.clone().into_iter().for_each(|state_key| {
            state_view_clone.read().unwrap().insert_state_key(state_key);
        });
        state_keys
            .chunks(REMOTE_STATE_KEY_BATCH_SIZE)
            .map(|state_keys_chunk| state_keys_chunk.to_vec())
            .for_each(|state_keys| {
                let sender = kv_tx.clone();
                thread_pool.spawn(move || {
                    Self::send_state_value_request(shard_id, sender, state_keys);
                });
            });
    }

    fn pre_fetch_state_values(&self, state_keys: Vec<StateKey>, sync_insert_keys: bool) {
        let state_view_clone = self.state_view.clone();
        let thread_pool_clone = self.thread_pool.clone();
        let kv_tx_clone = self.kv_tx.clone();
        let shard_id = self.shard_id;

        let insert_and_fetch = move || {
            Self::insert_keys_and_fetch_values(
                state_view_clone,
                thread_pool_clone,
                kv_tx_clone,
                shard_id,
                state_keys,
            );
        };
        if sync_insert_keys {
            // 从 `get_state_value()` 缺页路径进入时必须同步插入占位，
            // 调用方随后会立即在表中等待远程值返回。
            insert_and_fetch();
        } else {
            self.thread_pool.spawn(insert_and_fetch);
        }
    }

    fn send_state_value_request(
        shard_id: ShardId,
        sender: Arc<Sender<Message>>,
        state_keys: Vec<StateKey>,
    ) {
        // KV 请求只携带请求方 shard_id 和 key 列表，响应路由由 coordinator 侧服务完成。
        let request = RemoteKVRequest::new(shard_id, state_keys);
        let request_message = bcs::to_bytes(&request).unwrap();
        sender.send(Message::new(request_message)).unwrap();
    }
}

impl TStateView for RemoteStateViewClient {
    type Key = StateKey;

    fn get_state_value(&self, state_key: &StateKey) -> StateViewResult<Option<StateValue>> {
        let state_view_reader = self.state_view.read().unwrap();
        if state_view_reader.has_state_key(state_key) {
            // key 已在缓存中，可能是预取命中，也可能正在等待预取响应。
            let _timer = REMOTE_EXECUTOR_TIMER
                .with_label_values(&[&self.shard_id.to_string(), "prefetch_wait"])
                .start_timer();
            return state_view_reader.get_state_value(state_key);
        }
        // key 不在缓存中，说明 hint 未覆盖该访问；同步插入占位并等待远程返回。
        let _timer = REMOTE_EXECUTOR_TIMER
            .with_label_values(&[&self.shard_id.to_string(), "non_prefetch_wait"])
            .start_timer();
        REMOTE_EXECUTOR_REMOTE_KV_COUNT
            .with_label_values(&[&self.shard_id.to_string(), "non_prefetch_kv"])
            .inc();
        self.pre_fetch_state_values(vec![state_key.clone()], true);
        state_view_reader.get_state_value(state_key)
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        unimplemented!("get_usage is not implemented for RemoteStateView")
    }
}

/// 接收 coordinator KV 响应并填充本地缓存的后台组件。
///
/// 该组件只拥有接收端和缓存引用，不决定 block 生命周期；缓存由
/// `RemoteStateViewClient::init_for_block` 在每个 block 开始时替换。
struct RemoteStateValueReceiver {
    shard_id: ShardId,
    state_view: Arc<RwLock<RemoteStateView>>,
    kv_rx: Receiver<Message>,
    thread_pool: Arc<rayon::ThreadPool>,
}

impl RemoteStateValueReceiver {
    fn new(
        shard_id: ShardId,
        state_view: Arc<RwLock<RemoteStateView>>,
        kv_rx: Receiver<Message>,
        thread_pool: Arc<rayon::ThreadPool>,
    ) -> Self {
        Self {
            shard_id,
            state_view,
            kv_rx,
            thread_pool,
        }
    }

    fn start(&self) {
        // 网络通道关闭时 recv 返回 Err，接收线程退出。
        while let Ok(message) = self.kv_rx.recv() {
            let state_view = self.state_view.clone();
            let shard_id = self.shard_id;
            self.thread_pool.spawn(move || {
                Self::handle_message(shard_id, message, state_view);
            });
        }
    }

    fn handle_message(
        shard_id: ShardId,
        message: Message,
        state_view: Arc<RwLock<RemoteStateView>>,
    ) {
        let _timer = REMOTE_EXECUTOR_TIMER
            .with_label_values(&[&shard_id.to_string(), "kv_responses"])
            .start_timer();
        let bcs_deser_timer = REMOTE_EXECUTOR_TIMER
            .with_label_values(&[&shard_id.to_string(), "kv_resp_deser"])
            .start_timer();
        let response: RemoteKVResponse = bcs::from_bytes(&message.data).unwrap();
        drop(bcs_deser_timer);

        REMOTE_EXECUTOR_REMOTE_KV_COUNT
            .with_label_values(&[&shard_id.to_string(), "kv_responses"])
            .inc();
        let state_view_lock = state_view.read().unwrap();
        trace!(
            "Received state values for shard {} with size {}",
            shard_id,
            response.inner.len()
        );
        response
            .inner
            .into_iter()
            .for_each(|(state_key, state_value)| {
                // 唤醒等待该 key 的执行线程；key 必须已由预取或缺页路径插入。
                state_view_lock.set_state_value(&state_key, state_value);
            });
    }
}
