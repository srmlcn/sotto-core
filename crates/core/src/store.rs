//! The encrypted local database: settings, conversations, message history and MLS
//! state, in one file (`<data_dir>/local.db`) sealed with XChaCha20-Poly1305 under the
//! vault's local key. Without the passphrase (and so the local key) it is opaque.
//!
//! The whole file is rewritten atomically (temp file, then rename) after every change.
//! That is simple and crash-safe at milestone 3's sizes. The spec's SQLCipher database
//! replaces it once history grows large enough for whole-file rewrites to matter.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sotto_identity::vault::LocalKey;

use crate::error::{CoreError, Result};
use crate::types::{AccountId, ConversationId, Message, MessageId, Settings};

/// File name inside the data directory.
pub const STORE_FILE: &str = "local.db";

/// Lock file that keeps a second instance off the same local database.
const LOCK_FILE: &str = "local.db.lock";

/// Associated data: binds the ciphertext to its purpose and format version.
const AAD: &[u8] = b"sotto/local-db/v1";

/// A DM as this device remembers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredConversation {
    pub id: ConversationId,
    pub peer: AccountId,
    /// MLS groups that carry this DM. Normally one; two if both people started the DM
    /// at the same moment. Everyone sends on the smallest, so both sides converge.
    #[serde(with = "b64_list")]
    pub groups: Vec<Vec<u8>>,
    pub created_at_ms: u64,
    pub last_activity_ms: Option<u64>,
    pub unread: u32,
}

impl StoredConversation {
    /// The group new messages go to.
    pub fn send_group(&self) -> Option<&[u8]> {
        self.groups.iter().min().map(Vec::as_slice)
    }
}

/// Everything in the local database.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalData {
    pub settings: Settings,
    pub conversations: Vec<StoredConversation>,
    /// All messages, in the order this device learned of them.
    pub messages: Vec<Message>,
    /// OpenMLS key/value state: group secrets and unused key package secrets.
    #[serde(with = "b64_pairs")]
    pub mls: Vec<(Vec<u8>, Vec<u8>)>,
    /// Ciphertext waiting for the server to accept it, saved in the same write as the
    /// MLS state that produced it, so nothing is lost to a crash or a dropped request.
    #[serde(default)]
    pub outbox: Vec<Outbound>,
    /// Server keys trusted on first connection (servers on this machine only), by
    /// address without pin. A different key from the same address is refused.
    #[serde(default)]
    pub server_pins: Vec<(String, String)>,
    /// The last key log head this device verified, per server.
    #[serde(default)]
    pub key_logs: Vec<KeyLogView>,
    /// People this device has DMs with, as the key log last showed them.
    #[serde(default)]
    pub contacts: Vec<StoredContact>,
    /// This account as the key log last showed it.
    #[serde(default)]
    pub me: MyAccount,
    /// Trust warnings shown so far, oldest first (capped), so one isn't repeated.
    #[serde(default)]
    pub trust_warnings: Vec<TrustNote>,
}

/// What this device knows about one server's key log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyLogView {
    /// Server address without pin.
    pub server: String,
    /// The last head this device checked. `None` when the server was caught before
    /// any of its heads checked out.
    #[serde(default)]
    pub trusted: Option<sotto_kt::Trusted>,
    /// Set once the server is caught misbehaving; lookups are refused from then on.
    #[serde(default)]
    pub broken: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredContact {
    pub account: AccountId,
    pub username: Option<String>,
    /// Log hashes (base64) of the device certificates the log showed for them.
    pub devices: Vec<String>,
    pub verified: bool,
    /// Whether the last key log check of this contact passed.
    pub kt_ok: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyAccount {
    pub username: Option<String>,
    /// Log hashes (base64) of this account's devices already seen, so a new one stands
    /// out. Empty until the first check.
    pub known_devices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustNote {
    pub at_ms: u64,
    pub text: String,
}

impl LocalData {
    /// The key remembered for `address_base`, if any.
    pub fn server_pin(&self, address_base: &str) -> Option<String> {
        self.server_pins
            .iter()
            .find(|(a, _)| a == address_base)
            .map(|(_, p)| p.clone())
    }

    pub fn key_log(&self, server: &str) -> Option<&KeyLogView> {
        self.key_logs.iter().find(|k| k.server == server)
    }

    pub fn contact(&self, account: &AccountId) -> Option<&StoredContact> {
        self.contacts.iter().find(|c| &c.account == account)
    }
}

/// One payload for the delivery server, and what it's for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Outbound {
    /// Unique within the outbox.
    pub seq: u64,
    pub to: Vec<String>,
    #[serde(with = "b64_bytes")]
    pub payload: Vec<u8>,
    pub kind: OutboundKind,
    pub queued_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    tag = "type",
    rename_all_fields = "camelCase"
)]
pub enum OutboundKind {
    /// A new DM's Welcome to the other person's devices.
    Welcome,
    /// One of this device's text messages.
    Text { message: MessageId },
    /// A delivery receipt for messages this device received.
    Receipt,
}

/// Where the local database lives and the key that opens it.
#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    key: LocalKey,
}

impl Store {
    pub fn new(data_dir: &Path, key: LocalKey) -> Self {
        Self {
            path: data_dir.join(STORE_FILE),
            key,
        }
    }

    /// Reads the database, or an empty one if this device has none yet.
    pub fn load(&self) -> Result<LocalData> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(LocalData::default()),
            Err(e) => return Err(CoreError::storage(e.to_string())),
        };
        let plain = self.key.decrypt(AAD, &bytes).ok_or_else(|| {
            CoreError::storage("the local database is damaged or belongs to another identity")
        })?;
        serde_json::from_slice(&plain).map_err(|e| CoreError::storage(e.to_string()))
    }

    /// Encrypts and atomically replaces the database.
    pub fn save(&self, data: &LocalData) -> Result<()> {
        let plain = zeroize::Zeroizing::new(
            serde_json::to_vec(data).map_err(|e| CoreError::storage(e.to_string()))?,
        );
        let sealed = self.key.encrypt(AAD, &plain)?;
        write_atomic(&self.path, &sealed).map_err(|e| CoreError::storage(e.to_string()))
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    // A fresh, unpredictable name opened with `create_new`, so a file or symlink
    // planted at the temp path can't redirect the write.
    let mut suffix = [0u8; 8];
    sotto_identity::random_bytes(&mut suffix).map_err(std::io::Error::other)?;
    let tmp = dir.join(format!(
        ".{STORE_FILE}.{}.tmp",
        data_encoding::BASE32_NOPAD
            .encode(&suffix)
            .to_ascii_lowercase()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        // The rename itself is only durable once the folder is synced.
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Holds the data folder for one running Sotto. Two processes (or two `Core`s) working
/// on the same local database would each overwrite the other's history and MLS state,
/// so the second one is refused instead.
#[derive(Debug)]
pub struct DirLock {
    _file: std::fs::File,
}

impl DirLock {
    pub fn acquire(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir).map_err(|e| CoreError::storage(e.to_string()))?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(data_dir.join(LOCK_FILE))
            .map_err(|e| CoreError::storage(e.to_string()))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(CoreError::invalid_state(
                "Sotto is already open with this data folder",
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(CoreError::storage(e.to_string())),
        }
    }
}

mod b64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?)
            .map_err(serde::de::Error::custom)
    }
}

mod b64_list {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|b| STANDARD.encode(b)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| STANDARD.decode(s).map_err(serde::de::Error::custom))
            .collect()
    }
}

mod b64_pairs {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

    #[allow(clippy::ptr_arg)]
    pub fn serialize<S: Serializer>(v: &Pairs, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(
            v.iter()
                .map(|(k, v)| (STANDARD.encode(k), STANDARD.encode(v))),
        )
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Pairs, D::Error> {
        Vec::<(String, String)>::deserialize(d)?
            .iter()
            .map(|(k, v)| {
                Ok((
                    STANDARD.decode(k).map_err(serde::de::Error::custom)?,
                    STANDARD.decode(v).map_err(serde::de::Error::custom)?,
                ))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_holder_per_data_folder() {
        let dir = tempfile::tempdir().unwrap();
        let first = DirLock::acquire(dir.path()).unwrap();
        assert!(matches!(
            DirLock::acquire(dir.path()),
            Err(CoreError::InvalidState { .. })
        ));
        drop(first);
        DirLock::acquire(dir.path()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn saves_do_not_follow_planted_files() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        // The old fixed temp name, pointed somewhere else.
        std::os::unix::fs::symlink(&victim, dir.path().join("local.db.tmp")).unwrap();
        write_atomic(&dir.path().join(STORE_FILE), b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert_eq!(std::fs::read(dir.path().join(STORE_FILE)).unwrap(), b"new");
        assert!(!std::fs::symlink_metadata(dir.path().join(STORE_FILE))
            .unwrap()
            .file_type()
            .is_symlink());
    }
}
