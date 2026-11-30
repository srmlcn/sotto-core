# sotto-core

Client-side Rust crates for Sotto, an end-to-end encrypted chat app whose promise is
"we run the servers and we provably can't read anything."

This repo holds the `sotto-core` facade: the single async API that every Sotto UI calls
(the [desktop app](https://github.com/srmlcn/sotto-desktop) today, iOS and Android
through uniffi later). All cryptography lives in client crates behind it; the
[server](https://github.com/srmlcn/sotto-server) never gets keys.

## Status: milestone 2 (identity)

Identity is real. Everything else still exists with its final signature and returns
`CoreError::NotImplemented { feature, featureName, operation, milestone }`, which UIs show
as an alert, so every gap stays visible.

### Identity, in short

There is no login, phone number or email. An account is a public key.

- `create_identity` generates a 24-word BIP-39 recovery phrase, derives the root
  Ed25519 key from it, creates a P-256 device key and has the root key sign a device
  certificate. Nothing touches disk until `confirm_recovery_phrase` passes a 3-word quiz.
- The device stores only its device key, certificate and a random local key, sealed with
  XChaCha20-Poly1305 under an Argon2id key from the user's passphrase
  (`<data_dir>/identity.vault`). The phrase and the root private key are never stored.
- `restore_identity` rebuilds the same account and safety number from the phrase on any
  device, with a fresh device key. `crates/core/tests/identity.rs` checks the milestone's
  exit test: wipe app data, restore, same identity.
- The phrase → account derivation is frozen by a known-answer test
  (`crates/identity/src/root.rs`), cross-checked against an independent implementation.
- Hardware keystores (Secure Enclave, TPM, StrongBox) are next:
  `DeviceProtection::Platform` returns `NotImplemented` until they land.

`Core::features()` returns the feature registry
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
  core/      # sotto-core: facade, feature registry, UI-facing types
  identity/  # sotto-identity: recovery phrase, root and device keys, certificates, vault
```

The remaining client crates from the spec (`proto`, `kt-verify`, `crypto`,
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
