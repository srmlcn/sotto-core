# sotto-core

Client-side Rust crates for Sotto, an end-to-end encrypted chat app whose promise is
"we run the servers and we provably can't read anything."

This repo holds the `sotto-core` facade: the single async API that every Sotto UI calls
(the [desktop app](https://github.com/srmlcn/sotto-desktop) today, iOS and Android
through uniffi later). All cryptography lives in client crates behind it; the
[server](https://github.com/srmlcn/sotto-server) never gets keys.

## Status: milestone 5 (friends, groups, sealed sender)

Identity, direct messages, key transparency, usernames, friends and groups are real.
Everything else still exists with its final signature and returns
`CoreError::NotImplemented { feature, featureName, operation, milestone }`, which UIs
show as an alert, so every gap stays visible.

### Friends, groups and sealed sender, in short

Spencer's rules (2026-12-02): friend requests only, so only friends can message each
other; groups hold at most 10 accounts; anyone in a group can rename it or add a friend
of theirs; nobody can remove anyone, members only leave.

- **Friend requests.** `send_friend_request(username)` creates the DM group and sends
  its Welcome plus this device's delivery token to `POST /v1/requests`, signed in, so
  the server can limit them (20 a day per sending device, 50 a day per recipient; over
  that is `CoreError::InvalidState`). Requests carry no text. `accept_friend_request`
  answers inside the DM; `decline_friend_request` forgets it and tells nobody. Two
  people who request each other become friends. `start_dm` and incoming texts need
  `FriendState::Friends`.
- **Groups** (`crates/mls`). Group IDs start with `sotto/group/v1:`; any other group is
  a DM and refuses membership changes. Every commit is checked before it's applied:
  only Add proposals (whose certificates must verify) and Remove proposals for the
  proposer's own account, at most 10 accounts afterwards, no leaf changing account. A
  commit that fails a check after merging is rolled back from a snapshot. Leaving is a
  proposal to remove all of my devices, which another member commits. Joining needs the
  Welcome to come from a friend.
- **One change per epoch.** Commits go out together with any Welcome; the server takes
  the first commit for each group epoch and answers later ones with 409. The loser
  drops its pending commit and is told to try again once it has caught up. A pending
  commit is saved in the local database, so a crash mid-send resumes on the next start.
  Each commit also shows the server the current epoch's key (an MLS exporter secret)
  and the hash of the next one's, and the server takes only a commit with the key it
  expects. Someone who has left never learns the new keys, so although they still hold
  delivery tokens they can't change or stall the group.
- **Sealed sender.** Each device makes a random delivery token, registers only its
  SHA-256 with the server (`PUT /v1/mailbox/token`), and shares the token with friends
  and group mates inside MLS. Everything except friend requests goes to
  `POST /v1/sealed` on a separate, unauthenticated QUIC connection, with only the
  recipient device, its token and the ciphertext. Devices whose token isn't known yet
  wait in the outbox; ones the server turns away (stale token, full mailbox) are
  retried with a backoff. Members a commit didn't reach get it from the outbox, ahead
  of anything sent in the new epoch.
- **Receipts** are per account: a message is Delivered once every other account in the
  conversation has sent one back, and Retry resends only to the ones still missing.
- `crates/core/tests/groups.rs` is the exit test: ten people in one group, an 11th
  refused, people offline during changes catching up in order, and a server whose
  queue and counters never name a sender.

Not yet: hiding the size and timing of traffic, and server-side persistence (queues
live in memory).

### Key transparency and usernames, in short

The server keeps a public, append-only log of every device certificate and username
claim ([`sotto-kt-log`](https://github.com/srmlcn/sotto-server)), and after each
change signs a tree head over the log's Merkle root and a map of every account's
current username and devices. `crates/kt` (`sotto-kt`) checks everything the server
says about it:

- **Proofs on every lookup.** `lookup_username` and `start_dm` get answers with map
  proofs against the signed head. `start_dm` only adds devices the log lists for that
  account; a device the server offers that isn't in the log is left out, with a warning.
- **The log only grows.** Every head must be signed by the log key first seen for that
  server and come with a consistency proof from the last head this device verified. A
  rolled-back or rewritten log, or a new log key, marks the server as caught: a
  `CoreEvent::TrustWarning`, and lookups on it fail with `CoreError::Trust` from then
  on. Existing conversations keep working (they're pinned to account keys).
- **Gossip.** Every text carries the sender's latest head; the receiver checks it is
  part of the log it sees, so the server can't show two people two logs.
- **Watching.** The sync loop checks this account (a device you didn't add, your
  username pointing elsewhere) and every contact (new devices and renames appear as
  system messages in the DM; a username pointing elsewhere is a warning).
- **Auditing.** `trust_checks()` reruns all of that on demand and replays the whole
  log with the rules, as an independent auditor would.
- **Usernames** (Spencer's rules, 2026-12-02): required before starting a DM; 3–32 of
  `a-z 0-9 _ .`; unique, exact-match lookup only; some names reserved; claims are
  signed by a logged device and can't be replayed; renames allowed, with the old name
  held for its owner for 30 days. DMs stay pinned to the account key, so a rename
  never redirects a conversation.
- `crates/core/tests/kt.rs` is the milestone's exit test: a server that gives
  `@bob` to another key, logs a device Bob didn't add, or rewrites its log is caught
  with a visible warning, by the people it could fool.

Not yet: privacy-preserving lookups (the server sees who looks up whom), and log
storage beyond one append-only file.

### Direct messages, in short

- Every conversation is an MLS group (OpenMLS, RFC 9420); a DM is a group of two. The
  ciphersuite is `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` because device keys are
  P-256. Each device's MLS leaf is signed with its device key, and its credential is
  its device certificate (`crates/mls`).
- `start_dm(account)` claims one key package per device of that account from the
  delivery server, and **checks every one against the account ID**: the certificate
  must verify under that account's root key and name the package's own signing key.
  The server can't hand out a substitute key for an account ID without that account's
  root key. Since milestone 4 they must also be in the key log (above).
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
  kt/        # sotto-kt: checks key log heads, consistency, map proofs, gossip; audits
  mls/       # sotto-mls: OpenMLS with Sotto identities as credentials
```

The remaining client crates from the spec (`community`, `files`, `media`,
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
