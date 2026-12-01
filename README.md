# sotto-core

Client-side Rust crates for Sotto, an end-to-end encrypted chat app whose promise is
"we run the servers and we provably can't read anything."

This repo holds the `sotto-core` facade: the single async API that every Sotto UI calls
(the [desktop app](https://github.com/srmlcn/sotto-desktop) today, iOS and Android
through uniffi later). All cryptography lives in client crates behind it; the
[server](https://github.com/srmlcn/sotto-server) never gets keys.

## Status: milestone 3 (local DMs)

Identity and direct messages are real. Everything else still exists with its final
signature and returns `CoreError::NotImplemented { feature, featureName, operation, milestone }`,
which UIs show as an alert, so every gap stays visible.

### Direct messages, in short

- Every conversation is an MLS group (OpenMLS, RFC 9420); a DM is a group of two. The
  ciphersuite is `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` because device keys are
  P-256. Each device's MLS leaf is signed with its device key, and its credential is
  its device certificate (`crates/mls`).
- `start_dm(account)` claims one key package per device of that account from the
  delivery server, and **checks every one against the account ID**: the certificate
  must verify under that account's root key and name the package's own signing key.
  The server can't hand out a substitute key for an account ID without that account's
  root key. (Mapping usernames to account IDs is what key transparency protects, in
  milestone 4.)
- Messages travel as MLS ciphertext to device mailboxes on
  [`sotto-server`](https://github.com/srmlcn/sotto-server). Queued entries carry no
  sender. The recipient's device sends back an encrypted receipt, so the sender sees
  **Sent → Delivered**. A message the server couldn't take, or with no receipt after
  30 days (when the server deletes undelivered mail), is **Failed**, and
  `retry_message` sends it again with the same ID.
- Conversations, history, settings and MLS state live in `<data_dir>/local.db`,
  encrypted with XChaCha20-Poly1305 under the vault's local key (`crates/core/src/store.rs`).
  It's one file rewritten atomically on each change; the spec's SQLCipher database
  replaces it when history gets big.
- `crates/core/tests/dm.rs` is the milestone's exit test: two devices, a real delivery
  service in-process, messages both ways, receipts, retry, and a check that the
  server's debug view and stored payloads contain no plaintext and no sender, and that
  the local database on disk is encrypted.
- Until usernames arrive with key transparency, people swap account IDs.
- Transport is QUIC (TLS 1.3, always encrypted). The default server is
  `sotto://127.0.0.1:8787` (run `sotto-server` locally). The client trusts a server by
  its key: Sotto's hosted server only by its two shipped pins (live and offline
  backup, `PRODUCTION_PINS`), any other server by a pin in its address
  (`sotto://host:port#pin`) or a public CA certificate, and a server on this machine
  on first use, pinned from then on. Anything else is refused.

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
  exit test: wipe app data, restore, same identity. History doesn't come back from the
  phrase (that's the encrypted backup, later).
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
  core/      # sotto-core: facade, feature registry, UI-facing types,
             #   messaging, delivery client (net.rs), encrypted local db (store.rs)
  identity/  # sotto-identity: recovery phrase, root and device keys, certificates, vault
  mls/       # sotto-mls: OpenMLS with Sotto identities as credentials
```

The remaining client crates from the spec (`kt-verify`, `community`, `files`, `media`,
`ffi`) arrive with the milestones that need them.

## Rules

- `unsafe_code` is forbidden workspace-wide (exceptions later: `ffi`, keystore impls).
- Types that can hold secrets redact `Debug`.
- Toolchain is pinned in `rust-toolchain.toml`; CI builds with `--locked`.

## Develop

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```
