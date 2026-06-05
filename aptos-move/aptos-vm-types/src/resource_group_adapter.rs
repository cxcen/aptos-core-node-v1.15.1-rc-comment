// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::resolver::{ResourceGroupSize, ResourceGroupView, TResourceGroupView, TResourceView};
use aptos_types::{
    error::code_invariant_error, serde_helper::bcs_utils::bcs_size_of_byte_array,
    state_store::state_key::StateKey,
};
use bytes::Bytes;
use move_binary_format::errors::{PartialVMError, PartialVMResult};
use move_core_types::{language_storage::StructTag, value::MoveTypeLayout, vm_status::StatusCode};
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    fmt::Debug,
};

/// 不同 gas feature 下 resource group 的 size 计量方式。
///
/// `None` 表示旧版本不对 group size 计费，始终返回 0；`AsBlob` 使用整个 group 对应
/// `BTreeMap` blob 的序列化长度；`AsSum` 把 group 内每个成员资源的 tag 和 blob 序列化大小相加。
/// `AsSum` 是拆分 resource group 写入所需的口径，因为 executor 需要在成员级更新后仍能推导
/// group 级 storage pricing。
#[derive(PartialEq, Eq, Clone, Debug)]
pub enum GroupSizeKind {
    None,
    AsBlob,
    AsSum,
}

impl GroupSizeKind {
    pub fn from_gas_feature_version(
        gas_feature_version: u64,
        resource_groups_split_in_vm_change_set_enabled: bool,
    ) -> Self {
        if resource_groups_split_in_vm_change_set_enabled {
            GroupSizeKind::AsSum
        } else if gas_feature_version >= 9 {
            // replay 需要保留旧缓存行为和旧 size 口径。
            GroupSizeKind::AsBlob
        } else {
            GroupSizeKind::None
        }
    }
}

pub fn group_tagged_resource_size<T: Serialize + Clone + Debug>(
    tag: &T,
    value_byte_len: usize,
) -> PartialVMResult<u64> {
    Ok((bcs::serialized_size(&tag).map_err(|e| {
        PartialVMError::new(StatusCode::VALUE_SERIALIZATION_ERROR).with_message(format!(
            "Tag serialization error for tag {:?}: {:?}",
            tag, e
        ))
    })? + bcs_size_of_byte_array(value_byte_len)) as u64)
}

/// 按 `GroupSizeKind::AsSum` 口径计算 group size。
pub fn group_size_as_sum<T: Serialize + Clone + Debug>(
    mut group: impl Iterator<Item = (T, usize)>,
) -> PartialVMResult<ResourceGroupSize> {
    let (count, len) = group.try_fold((0, 0), |(count, len), (tag, value_byte_len)| {
        let delta = group_tagged_resource_size(&tag, value_byte_len)?;
        Ok::<(usize, u64), PartialVMError>((count + 1, len + delta))
    })?;

    Ok(ResourceGroupSize::Combined {
        num_tagged_resources: count,
        all_tagged_resources_size: len,
    })
}

#[test]
fn test_group_size_same_as_bcs() {
    use aptos_types::PeerId;
    use move_core_types::identifier::Identifier;

    let reused_vec = Bytes::from(vec![5; 20000]);

    for i in [1, 2, 3, 5, 15, 100, 1000, 10000, 20000] {
        let mut map = BTreeMap::new();

        for j in 0..i {
            map.insert(
                StructTag {
                    address: PeerId::ONE,
                    module: Identifier::new("a").unwrap(),
                    name: Identifier::new(format!("a_{}", j)).unwrap(),
                    type_args: vec![],
                },
                reused_vec.slice(0..j),
            );
        }

        assert_eq!(
            bcs::serialized_size(&map).unwrap() as u64,
            group_size_as_sum(map.into_iter().map(|(k, v)| (k, v.len())))
                .unwrap()
                .get()
        );
    }
}

/// `ResourceGroupView` 接口的适配层。
///
/// 当 gas feature 已支持 `GroupSizeKind::AsSum` 且上层 resolver 声明自己具备 split change set
/// 能力时，读取会优先转发到 `maybe_resource_group_view`，由 BlockExecutor 提供可验证的成员级视图。
/// 若 feature 或 resolver 能力不足，则回退到普通 `TResourceView`，把整个 group blob 读入本地 cache。
/// 这个 cache 既是效率优化，也是旧版本 VM output 构造的一部分：旧路径需要把 group 的完整内容释放给
/// session，以便最终合并成单个 storage `WriteOp`。
pub struct ResourceGroupAdapter<'r> {
    maybe_resource_group_view: Option<&'r dyn ResourceGroupView>,
    resource_view: &'r dyn TResourceView<Key = StateKey, Layout = MoveTypeLayout>,
    group_size_kind: GroupSizeKind,
    group_cache: RefCell<HashMap<StateKey, (BTreeMap<StructTag, Bytes>, ResourceGroupSize)>>,
}

impl<'r> ResourceGroupAdapter<'r> {
    pub fn new(
        maybe_resource_group_view: Option<&'r dyn ResourceGroupView>,
        resource_view: &'r dyn TResourceView<Key = StateKey, Layout = MoveTypeLayout>,
        gas_feature_version: u64,
        resource_groups_split_in_vm_change_set_enabled: bool,
    ) -> Self {
        // 即使 `resource_groups_split_in_vm_change_set_enabled` 为 true，只要 resolver 不具备
        // `is_resource_groups_split_in_change_set_capable`，也不能使用 `GroupSizeKind::AsSum`。
        // 这意味着 resolver 能力会影响 gas charging；链上执行必须通过具备能力的 resolver。

        let group_size_kind = GroupSizeKind::from_gas_feature_version(
            gas_feature_version,
            // flag 开启但上下文不具备能力时，不能使用 AsSum，也不能在 `VMChangeSet` 中拆分
            // resource groups。常见非能力上下文包括：
            // - block 只包含单个 `PayloadWriteSet::Direct` 交易；
            // - 不在 live network 的 BlockExecutor gas charging 上下文中执行，例如单测、view
            //   functions 等。此时关闭能力可能带来不同 gas 行为，但这些上下文不依赖链上 gas 结果。
            resource_groups_split_in_vm_change_set_enabled
                && maybe_resource_group_view
                    .is_some_and(|v| v.is_resource_groups_split_in_change_set_capable()),
        );

        Self {
            maybe_resource_group_view: maybe_resource_group_view
                .filter(|_| group_size_kind == GroupSizeKind::AsSum),
            resource_view,
            group_size_kind,
            group_cache: RefCell::new(HashMap::new()),
        }
    }

    pub fn group_size_kind(&self) -> GroupSizeKind {
        self.group_size_kind.clone()
    }

    // 确保 `group_key` 对应的 resource group 已进入本地 cache。
    // `Ok(true)` 表示原本已缓存，`Ok(false)` 表示本次刚从 storage view 读取并缓存。
    fn load_to_cache(&self, group_key: &StateKey) -> PartialVMResult<bool> {
        let already_cached = self.group_cache.borrow().contains_key(group_key);
        if already_cached {
            return Ok(true);
        }

        let group_data = self.resource_view.get_resource_bytes(group_key, None)?;
        let (group_data, blob_len): (BTreeMap<StructTag, Bytes>, u64) = group_data.map_or_else(
            || Ok::<_, PartialVMError>((BTreeMap::new(), 0)),
            |group_data_blob| {
                let group_data = bcs::from_bytes(&group_data_blob).map_err(|e| {
                    PartialVMError::new(StatusCode::UNEXPECTED_DESERIALIZATION_ERROR).with_message(
                        format!(
                            "Failed to deserialize the resource group at {:? }: {:?}",
                            group_key, e
                        ),
                    )
                })?;
                Ok((group_data, group_data_blob.len() as u64))
            },
        )?;

        let group_size = match self.group_size_kind {
            GroupSizeKind::None => ResourceGroupSize::Concrete(0),
            GroupSizeKind::AsBlob => ResourceGroupSize::Concrete(blob_len),
            GroupSizeKind::AsSum => {
                group_size_as_sum(group_data.iter().map(|(t, v)| (t, v.len())))?
            },
        };
        self.group_cache
            .borrow_mut()
            .insert(group_key.clone(), (group_data, group_size));
        Ok(false)
    }

    // 提供一个不携带 layout 参数的内部 API；回退路径需要读整个 group blob，不依赖成员 layout。
    fn get_resource_from_group_impl(
        &self,
        group_key: &StateKey,
        resource_tag: &StructTag,
    ) -> PartialVMResult<Option<Bytes>> {
        // 只应在没有转发到 `ResourceGroupView` 的回退路径调用。
        assert!(self.maybe_resource_group_view.is_none());

        self.load_to_cache(group_key)?;
        Ok(self
            .group_cache
            .borrow()
            .get(group_key)
            .expect("Must be cached")
            .0 // 已缓存的 group BTreeMap。
            .get(resource_tag)
            .cloned())
    }
}

// TODO: Move VM 放宽 R-before-W 语义后，可以把 `resource_size_in_group` 和
// `resource_exists_in_group` 转发给 `maybe_resource_group_view`，并在 BlockExecutor 中补上实现。
impl TResourceGroupView for ResourceGroupAdapter<'_> {
    type GroupKey = StateKey;
    type Layout = MoveTypeLayout;
    type ResourceTag = StructTag;

    fn is_resource_groups_split_in_change_set_capable(&self) -> bool {
        self.group_size_kind == GroupSizeKind::AsSum
    }

    fn resource_group_size(
        &self,
        group_key: &Self::GroupKey,
    ) -> PartialVMResult<ResourceGroupSize> {
        if self.group_size_kind == GroupSizeKind::None {
            return Ok(ResourceGroupSize::zero_concrete());
        }

        if let Some(group_view) = self.maybe_resource_group_view {
            return group_view.resource_group_size(group_key);
        }

        self.load_to_cache(group_key)?;
        Ok(self
            .group_cache
            .borrow()
            .get(group_key)
            .expect("Must be cached")
            .1)
    }

    fn get_resource_from_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
        maybe_layout: Option<&MoveTypeLayout>,
    ) -> PartialVMResult<Option<Bytes>> {
        if let Some(group_view) = self.maybe_resource_group_view {
            return group_view.get_resource_from_group(group_key, resource_tag, maybe_layout);
        }
        self.get_resource_from_group_impl(group_key, resource_tag)
    }

    fn resource_size_in_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
    ) -> PartialVMResult<usize> {
        if let Some(group_view) = self.maybe_resource_group_view {
            return group_view.resource_size_in_group(group_key, resource_tag);
        }
        self.get_resource_from_group_impl(group_key, resource_tag)
            .map(|maybe_bytes| maybe_bytes.map_or(0, |bytes| bytes.len()))
    }

    fn resource_exists_in_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
    ) -> PartialVMResult<bool> {
        if let Some(group_view) = self.maybe_resource_group_view {
            return group_view.resource_exists_in_group(group_key, resource_tag);
        }
        self.get_resource_from_group_impl(group_key, resource_tag)
            .map(|maybe_bytes| maybe_bytes.is_some())
    }

    fn release_group_cache(
        &self,
    ) -> Option<HashMap<Self::GroupKey, BTreeMap<Self::ResourceTag, Bytes>>> {
        if self.group_size_kind == GroupSizeKind::AsSum {
            // 新 split 路径不把 cache 内容交还给 Move session，而是清空本地 cache。这样生成的
            // `VMChangeSet` 会保留成员级写入，BlockExecutor 在末端再把它组合为 group update。
            self.group_cache.borrow_mut().clear();
            None
        } else {
            // 旧路径把 cache 内容交还给调用方，用完整 group 内容准备向后兼容的 `VMChangeSet`，
            // 即 write set 中包含整个 group update。
            Some(
                self.group_cache
                    .borrow_mut()
                    .drain()
                    .map(|(k, v)| (k, v.0))
                    .collect(),
            )
        }
    }
}

// 这里使用 `SPECULATIVE_EXECUTION_ABORT_ERROR`，因为该错误可能来自并行执行中的 speculative reads。
// 在非 speculative 上下文（例如 commit）出现同样情况则更严重，BlockExecutor 负责把它解释为
// 需要中止 block execution 的错误边界。
fn group_size_arithmetics_error() -> PartialVMError {
    PartialVMError::new(StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR)
        .with_message("Group size arithmetics error while applying updates".to_string())
}

// 从 `ResourceGroupSize` 中扣除一个成员资源的 tag+blob 大小，得到删除该成员后的 group size。
// `ResourceGroupSize` 是可推导 BCS 序列化长度的抽象表示，错误通常意味着 speculative 估计失效。
pub fn decrement_size_for_remove_tag(
    size: &mut ResourceGroupSize,
    old_tagged_resource_size: u64,
) -> PartialVMResult<()> {
    match size {
        ResourceGroupSize::Concrete(_) => Err(code_invariant_error(format!(
            "Unexpected ResourceGroupSize::Concrete in decrement_size_for_add_tag \
	     (removing resource w. size = {old_tagged_resource_size})"
        ))
        .into()),
        ResourceGroupSize::Combined {
            num_tagged_resources,
            all_tagged_resources_size,
        } => {
            *num_tagged_resources = num_tagged_resources
                .checked_sub(1)
                .ok_or_else(group_size_arithmetics_error)?;
            *all_tagged_resources_size = all_tagged_resources_size
                .checked_sub(old_tagged_resource_size)
                .ok_or_else(group_size_arithmetics_error)?;
            Ok(())
        },
    }
}

// 向 `ResourceGroupSize` 增加一个成员资源的 tag+blob 大小，得到新增该成员后的 group size。
// `Concrete` 口径不能用于成员级增量更新；出现时表示调用路径和 gas feature 能力不匹配。
pub fn increment_size_for_add_tag(
    size: &mut ResourceGroupSize,
    new_tagged_resource_size: u64,
) -> PartialVMResult<()> {
    match size {
        ResourceGroupSize::Concrete(_) => Err(code_invariant_error(format!(
            "Unexpected ResourceGroupSize::Concrete in increment_size_for_add_tag \
		     (adding resource w. size = {new_tagged_resource_size})"
        ))
        .into()),
        ResourceGroupSize::Combined {
            num_tagged_resources,
            all_tagged_resources_size,
        } => {
            *num_tagged_resources = num_tagged_resources
                .checked_add(1)
                .ok_or_else(group_size_arithmetics_error)?;
            *all_tagged_resources_size = all_tagged_resources_size
                .checked_add(new_tagged_resource_size)
                .ok_or_else(group_size_arithmetics_error)?;
            Ok(())
        },
    }
}

// 检查 resource group 的存在性和 size 是否一致：存在当且仅当 size 大于 0。
// 在并行执行中不一致通常来自错误的 speculative 读取，返回可重试的执行错误。
pub fn check_size_and_existence_match(
    size: &ResourceGroupSize,
    exists: bool,
    state_key: &StateKey,
) -> PartialVMResult<()> {
    if exists {
        if size.get() == 0 {
            Err(
                PartialVMError::new(StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR).with_message(
                    format!(
                        "Group tag count/size shouldn't be 0 for an existing group: {:?}",
                        state_key
                    ),
                ),
            )
        } else {
            Ok(())
        }
    } else if size.get() > 0 {
        Err(
            PartialVMError::new(StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR).with_message(
                format!(
                    "Group tag count/size should be 0 for a new group: {:?}",
                    state_key
                ),
            ),
        )
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::utils::{mock_tag_0, mock_tag_1, mock_tag_2};
    use aptos_types::state_store::{
        errors::StateViewError, state_storage_usage::StateStorageUsage, state_value::StateValue,
        TStateView,
    };
    use claims::{assert_gt, assert_none, assert_ok_eq, assert_some, assert_some_eq};
    use std::cmp::max;
    use test_case::test_case;

    struct MockGroup {
        blob: Vec<u8>,
        contents: BTreeMap<StructTag, Vec<u8>>,
        size_as_sum: ResourceGroupSize,
    }

    impl MockGroup {
        fn new(contents: BTreeMap<StructTag, Vec<u8>>) -> Self {
            let size_as_sum =
                group_size_as_sum(contents.iter().map(|(tag, v)| (tag, v.len()))).unwrap();
            let blob = bcs::to_bytes(&contents).unwrap();
            assert_eq!(
                size_as_sum.get(),
                if contents.is_empty() {
                    0
                } else {
                    blob.len() as u64
                }
            );

            Self {
                blob,
                contents,
                size_as_sum,
            }
        }
    }

    struct MockStateView {
        group: HashMap<StateKey, MockGroup>,
    }

    impl MockStateView {
        fn new() -> Self {
            let mut group = HashMap::new();

            let key_0 = StateKey::raw(&[0]);
            let key_1 = StateKey::raw(&[1]);

            // for testing purposes, o.w. state view should never contain an empty map.
            group.insert(key_0, MockGroup::new(BTreeMap::new()));
            group.insert(
                key_1,
                MockGroup::new(BTreeMap::from([
                    (mock_tag_0(), vec![0; 1000]),
                    (mock_tag_1(), vec![1; 500]),
                ])),
            );

            Self { group }
        }
    }

    impl TStateView for MockStateView {
        type Key = StateKey;

        fn get_state_value(
            &self,
            state_key: &Self::Key,
        ) -> Result<Option<StateValue>, StateViewError> {
            Ok(self
                .group
                .get(state_key)
                .map(|entry| StateValue::new_legacy(entry.blob.clone().into())))
        }

        fn get_usage(&self) -> Result<StateStorageUsage, StateViewError> {
            unimplemented!();
        }
    }

    impl TResourceGroupView for MockStateView {
        type GroupKey = StateKey;
        type Layout = MoveTypeLayout;
        type ResourceTag = StructTag;

        fn is_resource_groups_split_in_change_set_capable(&self) -> bool {
            true
        }

        fn resource_group_size(
            &self,
            group_key: &Self::GroupKey,
        ) -> PartialVMResult<ResourceGroupSize> {
            Ok(self
                .group
                .get(group_key)
                .map(|entry| entry.size_as_sum)
                .unwrap_or(ResourceGroupSize::zero_combined()))
        }

        fn get_resource_from_group(
            &self,
            group_key: &Self::GroupKey,
            resource_tag: &Self::ResourceTag,
            _maybe_layout: Option<&Self::Layout>,
        ) -> PartialVMResult<Option<Bytes>> {
            Ok(self
                .group
                .get(group_key)
                .and_then(|entry| entry.contents.get(resource_tag).cloned().map(Into::into)))
        }

        fn resource_size_in_group(
            &self,
            _group_key: &Self::GroupKey,
            _resource_tag: &Self::ResourceTag,
        ) -> PartialVMResult<usize> {
            unimplemented!("Currently resolved by ResourceGroupAdapter");
        }

        fn resource_exists_in_group(
            &self,
            _group_key: &Self::GroupKey,
            _resource_tag: &Self::ResourceTag,
        ) -> PartialVMResult<bool> {
            unimplemented!("Currently resolved by ResourceGroupAdapter");
        }

        fn release_group_cache(
            &self,
        ) -> Option<HashMap<Self::GroupKey, BTreeMap<Self::ResourceTag, Bytes>>> {
            unimplemented!("Currently resolved by ResourceGroupAdapter");
        }
    }

    #[test]
    fn group_size_kind_from_gas_version() {
        for i in 0..9 {
            assert_eq!(
                GroupSizeKind::from_gas_feature_version(i, true),
                GroupSizeKind::AsSum
            );
            assert_eq!(
                GroupSizeKind::from_gas_feature_version(i, false),
                GroupSizeKind::None
            );
        }

        for i in 9..20 {
            assert_eq!(
                GroupSizeKind::from_gas_feature_version(i, true),
                GroupSizeKind::AsSum
            );
            assert_eq!(
                GroupSizeKind::from_gas_feature_version(i, false),
                GroupSizeKind::AsBlob
            );
        }
    }

    #[test]
    fn load_to_cache() {
        let state_view = MockStateView::new();
        let adapter = ResourceGroupAdapter::new(None, &state_view, 3, false);
        assert_eq!(adapter.group_size_kind, GroupSizeKind::None);

        let key_1 = StateKey::raw(&[1]);
        let tag_0 = mock_tag_0();

        assert_ok_eq!(adapter.load_to_cache(&key_1), false);
        let _ = adapter.get_resource_from_group(&key_1, &tag_0, None);
        assert_ok_eq!(adapter.load_to_cache(&key_1), true);
    }

    #[test]
    fn test_get_resource_by_tag() {
        let state_view = MockStateView::new();
        let adapter = ResourceGroupAdapter::new(None, &state_view, 5, false);
        assert_eq!(adapter.group_size_kind, GroupSizeKind::None);

        let key_0 = StateKey::raw(&[0]);
        let key_1 = StateKey::raw(&[1]);
        let key_2 = StateKey::raw(&[2]);
        let tag_0 = mock_tag_0();
        let tag_1 = mock_tag_1();
        let tag_2 = mock_tag_2();

        // key_0 / tag_0 does not exist.
        assert_none!(adapter
            .get_resource_from_group(&key_0, &tag_0, None)
            .unwrap());

        assert_some_eq!(
            adapter
                .get_resource_from_group(&key_1, &tag_0, None)
                .unwrap(),
            vec![0; 1000]
        );

        // key_2 / tag_1 does not exist.
        assert_none!(adapter
            .get_resource_from_group(&key_2, &tag_1, None)
            .unwrap());

        let key_1_blob = &state_view.group.get(&key_1).unwrap().blob;

        // Release the cache to test contents.
        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 3);
        assert!(cache.get(&key_0).expect("Must be Some(..)").is_empty());
        assert!(cache.get(&key_2).expect("Must be Some(..)").is_empty());
        let cache_key_1_contents = cache.get(&key_1).unwrap();
        assert_eq!(bcs::to_bytes(&cache_key_1_contents).unwrap(), *key_1_blob);

        assert_some_eq!(
            adapter
                .get_resource_from_group(&key_1, &tag_1, None)
                .unwrap(),
            vec![1; 500]
        );

        assert_none!(adapter
            .get_resource_from_group(&key_1, &tag_2, None)
            .unwrap());

        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 1);
        let cache_key_1_contents = cache.get(&key_1).unwrap();
        assert_eq!(bcs::to_bytes(&cache_key_1_contents).unwrap(), *key_1_blob);
    }

    #[test_case(9, false)]
    #[test_case(12, true)] // Without view, this falls back to as_blob
    fn size_as_blob_len(
        gas_feature_version: u64,
        resource_groups_split_in_vm_change_set_enabled: bool,
    ) {
        let state_view = MockStateView::new();
        let adapter = ResourceGroupAdapter::new(
            None,
            &state_view,
            gas_feature_version,
            resource_groups_split_in_vm_change_set_enabled,
        );
        assert_eq!(adapter.group_size_kind, GroupSizeKind::AsBlob);

        let key_0 = StateKey::raw(&[0]);
        let key_1 = StateKey::raw(&[1]);
        let key_2 = StateKey::raw(&[2]);

        let key_0_blob_len =
            ResourceGroupSize::Concrete(state_view.group.get(&key_0).unwrap().blob.len() as u64);
        let key_1_blob_len =
            ResourceGroupSize::Concrete(state_view.group.get(&key_1).unwrap().blob.len() as u64);

        assert_ok_eq!(adapter.resource_group_size(&key_1), key_1_blob_len);

        // Release the cache via trait method and test contents.
        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 1);
        assert_some!(cache.get(&key_1));

        assert_ok_eq!(adapter.resource_group_size(&key_0), key_0_blob_len);
        assert_ok_eq!(adapter.resource_group_size(&key_1), key_1_blob_len);
        assert_ok_eq!(
            adapter.resource_group_size(&key_2),
            ResourceGroupSize::Concrete(0)
        );

        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 3);
        assert_some!(cache.get(&key_0));
        assert_some!(cache.get(&key_1));
        assert_some!(cache.get(&key_2));
    }

    #[test]
    fn set_group_view_forwarding() {
        let state_view = MockStateView::new();
        let adapter = ResourceGroupAdapter::new(Some(&state_view), &state_view, 12, true);
        assert_some!(adapter.maybe_resource_group_view);
        let adapter_with_forwarding =
            ResourceGroupAdapter::new(Some(&adapter), &state_view, 12, true);
        assert_some!(adapter_with_forwarding.maybe_resource_group_view);
    }

    #[test]
    fn size_as_sum() {
        let state_view = MockStateView::new();
        let adapter = ResourceGroupAdapter::new(Some(&state_view), &state_view, 12, true);
        assert_eq!(adapter.group_size_kind, GroupSizeKind::AsSum);

        let key_0 = StateKey::raw(&[0]);
        let key_1 = StateKey::raw(&[1]);
        let key_2 = StateKey::raw(&[2]);

        let key_0_size_as_sum = state_view.group.get(&key_0).unwrap().size_as_sum;
        let key_1_size_as_sum = state_view.group.get(&key_1).unwrap().size_as_sum;

        assert_ok_eq!(adapter.resource_group_size(&key_1), key_1_size_as_sum);

        assert_eq!(adapter.group_cache.borrow().len(), 0);

        assert_ok_eq!(adapter.resource_group_size(&key_0), key_0_size_as_sum);
        assert_ok_eq!(adapter.resource_group_size(&key_1), key_1_size_as_sum);
        assert_ok_eq!(
            adapter.resource_group_size(&key_2),
            ResourceGroupSize::zero_combined()
        );

        assert_eq!(adapter.group_cache.borrow().len(), 0);

        // Sanity check the size numbers, at the time of writing the test 1587.
        let key_1_blob_size = state_view.group.get(&key_1).unwrap().blob.len() as u64;
        assert_eq!(
            key_1_size_as_sum.get(),
            key_1_blob_size,
            "size as sum must be equal to BTreeMap blob size",
        );
        assert_gt!(
            key_1_size_as_sum.get(),
            max(1000, key_1_blob_size - 100),
            "size as sum may not be too small"
        );
    }

    #[test]
    fn size_as_none() {
        let state_view = MockStateView::new();
        let adapter = ResourceGroupAdapter::new(None, &state_view, 8, false);
        assert_eq!(adapter.group_size_kind, GroupSizeKind::None);

        let key_0 = StateKey::raw(&[0]);
        let key_1 = StateKey::raw(&[1]);
        let key_2 = StateKey::raw(&[2]);

        assert_ok_eq!(
            adapter.resource_group_size(&key_1),
            ResourceGroupSize::Concrete(0)
        );
        // Test releasing the cache via trait method.
        let cache = adapter.release_group_cache().unwrap();
        // GroupSizeKind::None does not cache on size queries.
        assert_eq!(cache.len(), 0);

        assert_ok_eq!(
            adapter.resource_group_size(&key_0),
            ResourceGroupSize::Concrete(0)
        );
        assert_ok_eq!(
            adapter.resource_group_size(&key_1),
            ResourceGroupSize::Concrete(0)
        );
        assert_ok_eq!(
            adapter.resource_group_size(&key_2),
            ResourceGroupSize::Concrete(0)
        );

        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn exists_resource_in_group() {
        let state_view = MockStateView::new();
        let adapter = ResourceGroupAdapter::new(None, &state_view, 0, false);
        assert_eq!(adapter.group_size_kind, GroupSizeKind::None);

        let key_0 = StateKey::raw(&[0]);
        let key_1 = StateKey::raw(&[1]);
        let key_2 = StateKey::raw(&[2]);
        let tag_0 = mock_tag_0();
        let tag_1 = mock_tag_1();
        let tag_2 = mock_tag_2();

        assert_ok_eq!(adapter.resource_exists_in_group(&key_1, &tag_0), true);
        assert_ok_eq!(adapter.resource_exists_in_group(&key_1, &tag_1), true);
        assert_ok_eq!(adapter.resource_exists_in_group(&key_2, &tag_2), false);
        // Release the cache to test contents.
        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 2);
        assert_some!(cache.get(&key_1));
        assert_some!(cache.get(&key_2));

        assert_ok_eq!(adapter.resource_exists_in_group(&key_0, &tag_1), false);
        assert_ok_eq!(adapter.resource_exists_in_group(&key_1, &tag_2), false);

        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 2);
        assert_some!(cache.get(&key_0));
        assert_some!(cache.get(&key_1));
    }

    #[test]
    fn resource_size_in_group() {
        let state_view = MockStateView::new();
        let adapter = ResourceGroupAdapter::new(None, &state_view, 3, false);
        assert_eq!(adapter.group_size_kind, GroupSizeKind::None);

        let key_0 = StateKey::raw(&[0]);
        let key_1 = StateKey::raw(&[1]);
        let key_2 = StateKey::raw(&[2]);
        let tag_0 = mock_tag_0();
        let tag_1 = mock_tag_1();
        let tag_2 = mock_tag_2();

        let key_1_tag_0_len = adapter
            .get_resource_from_group(&key_1, &tag_0, None)
            .unwrap()
            .unwrap()
            .len();
        let key_1_tag_1_len = adapter
            .get_resource_from_group(&key_1, &tag_1, None)
            .unwrap()
            .unwrap()
            .len();

        assert_ok_eq!(
            adapter.resource_size_in_group(&key_1, &tag_0),
            key_1_tag_0_len
        );
        assert_ok_eq!(
            adapter.resource_size_in_group(&key_1, &tag_1),
            key_1_tag_1_len
        );
        assert_ok_eq!(adapter.resource_size_in_group(&key_2, &tag_2), 0);
        // Release the cache to test contents.
        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 2);
        assert_some!(cache.get(&key_1));
        assert_some!(cache.get(&key_2));

        assert_ok_eq!(adapter.resource_size_in_group(&key_0, &tag_1), 0);
        assert_ok_eq!(adapter.resource_size_in_group(&key_1, &tag_2), 0);

        let cache = adapter.release_group_cache().unwrap();
        assert_eq!(cache.len(), 2);
        assert_some!(cache.get(&key_0));
        assert_some!(cache.get(&key_1));
    }
}
