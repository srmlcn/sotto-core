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
use crate::types::{AccountId, ConversationId, Message, Settings};

/// File name inside the data directory.
pub const STORE_FILE: &str = "local.db";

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
    let tmp = path.with_extension("db.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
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
