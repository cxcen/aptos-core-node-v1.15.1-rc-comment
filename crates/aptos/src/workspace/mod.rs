// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// `WorkspaceCommand` 结构位于 `aptos-workspace-server`，并由 CLI 分发
// (`lib.rs`) 直接使用。这里不需要实现 `CliCommand`，因为 `lib.rs`
// 会直接调用 `workspace.run()`，而不是经过 `CliCommand` trait 分发。
