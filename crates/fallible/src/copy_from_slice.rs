// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use thiserror::Error;

/// `copy_from_slice` 的可失败封装。
///
/// 标准库 `copy_from_slice` 在源和目标长度不一致时会 panic；该 helper 将这种输入错误分类为
/// [`CopySliceError`]，由调用方显式处理，避免把失败拷贝误认为成功。
pub fn copy_slice_to_vec<T>(slice: &[T], vec: &mut [T]) -> Result<(), CopySliceError>
where
    T: Copy,
{
    if slice.len() != vec.len() {
        return Err(CopySliceError);
    }

    vec.copy_from_slice(slice);

    Ok(())
}

#[derive(Error, Debug)]
#[error("can't copy source slice into destination slice: sizes don't match")]
pub struct CopySliceError;
