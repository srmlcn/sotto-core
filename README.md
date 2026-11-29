# sotto-core

Client-side Rust crates for Sotto, an end-to-end encrypted chat app whose promise is
"we run the servers and we provably can't read anything."

This repo holds the `sotto-core` facade: the single async API that every Sotto UI calls
(the [desktop app](https://github.com/srmlcn/sotto-desktop) today, iOS and Android
through uniffi later). All cryptography will live in client crates behind it; the
[server](https://github.com/srmlcn/sotto-server) never gets keys.

## Status: milestone 1 (stubbed core)

Every planned call exists with its final signature and returns
`CoreError::NotImplemented { feature, featureName, operation, milestone }`. UIs show that
as an alert, so the whole app can be clicked through and every gap is visible.

`Core::features()` is the one real call. It returns the feature registry
(`crates/core/src/features.rs`) with each feature's status:

| Status | Meaning |
| --- | --- |
| Not started | No API surface yet |
| Stub | API exists, returns `NotImplemented` |
| Working | Real implementation |
| Verified | Working, and an automated check proves its trust claim |

Each later milestone replaces stubs behind the same signatures and moves registry
entries forward. `crates/core/tests/facade.rs` fails if a feature marked Stub has no
stubbed call, or a call reports a feature the registry doesn't mark as Stub, so the
status screen can't drift from the code.

## Layout

```
crates/
  core/    # sotto-core: facade, feature registry, UI-facing types
```

The remaining client crates from the spec (`proto`, `identity`, `kt-verify`, `crypto`,
`net`, `store`, `community`, `files`, `media`, `ffi`) arrive with the milestones that
need them.

## Rules

- `unsafe_code` is forbidden workspace-wide (exceptions later: `ffi`, keystore impls).
- Types that can hold secrets redact `Debug`.
- Toolchain is pinned in `rust-toolchain.toml`; CI builds with `--locked`.

## Develop

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```
