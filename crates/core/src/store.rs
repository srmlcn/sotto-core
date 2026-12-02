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
use crate::types::{
    AccountId, ConversationId, ConversationKind, FriendState, Message, MessageId, Settings,
};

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
    #[serde(default = "direct")]
    pub kind: ConversationKind,
    /// The other person, for a DM. Empty for a group.
    #[serde(default)]
    pub peer: AccountId,
    /// MLS groups that carry this DM. Normally one; two if both people started the DM
    /// at the same moment. Everyone sends on the smallest, so both sides converge.
    #[serde(with = "b64_list")]
    pub groups: Vec<Vec<u8>>,
    pub created_at_ms: u64,
    pub last_activity_ms: Option<u64>,
    pub unread: u32,
    /// A group's name, last writer wins.
    #[serde(default)]
    pub name: Option<GroupName>,
    /// This device asked to leave the group and waits for another member to commit it.
    /// The conversation is hidden meanwhile.
    #[serde(default)]
    pub leaving: bool,
}

fn direct() -> ConversationKind {
    ConversationKind::Direct
}

/// A group name and who set it when. Renames race; the latest `(set_at_ms, by)` wins
/// on every device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupName {
    pub set_at_ms: u64,
    /// Device ID of the member who set it.
    pub by: String,
    pub text: String,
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
    /// This device's delivery token (base64). Whoever has it can put mail in this
    /// device's mailbox without signing in; it's shared only inside MLS.
    #[serde(default)]
    pub token: Option<String>,
    /// Other devices' delivery tokens.
    #[serde(default)]
    pub tokens: Vec<StoredToken>,
    /// Sent messages still waiting for receipts, and from which accounts.
    #[serde(default)]
    pub awaiting: Vec<Awaiting>,
    /// A group change this device made that the server hasn't confirmed yet.
    #[serde(default)]
    pub pending_commit: Option<PendingCommit>,
    /// Data format version. 0: before friends (milestone 5).
    #[serde(default)]
    pub version: u32,
}

/// Current [`LocalData::version`].
pub const DATA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredToken {
    pub device: String,
    /// base64
    pub token: String,
    /// Sent by the device itself, rather than passed on by someone else. A device's own
    /// word always replaces a relayed one.
    pub own: bool,
    /// The server turned this token away (wrong token, or a full mailbox): don't try it
    /// again before this time. Cleared when the token changes.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub refused_until_ms: u64,
    /// How many times in a row the server turned it away, for the backoff.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub refusals: u32,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Awaiting {
    pub message: MessageId,
    pub accounts: Vec<AccountId>,
}

/// A commit waiting on the server, with where it goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingCommit {
    #[serde(with = "b64_bytes")]
    pub group: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub commit: Vec<u8>,
    /// Every other current member device.
    pub to: Vec<String>,
    #[serde(default, with = "b64_opt")]
    pub welcome: Option<Vec<u8>>,
    /// The devices the commit adds.
    #[serde(default)]
    pub added: Vec<String>,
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
    #[serde(default)]
    pub friend: FriendState,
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

    pub fn friend_state(&self, account: &AccountId) -> FriendState {
        self.contact(account)
            .map_or(FriendState::None, |c| c.friend)
    }

    /// The contact entry for `account`, made if there isn't one.
    pub fn contact_mut(&mut self, account: &AccountId) -> &mut StoredContact {
        if let Some(i) = self.contacts.iter().position(|c| &c.account == account) {
            return &mut self.contacts[i];
        }
        self.contacts.push(StoredContact {
            account: account.clone(),
            username: None,
            devices: Vec::new(),
            verified: false,
            kt_ok: true,
            friend: FriendState::None,
        });
        self.contacts.last_mut().expect("just pushed")
    }

    /// A device's delivery token, if known.
    pub fn token_of(&self, device: &str) -> Option<Vec<u8>> {
        use base64::Engine;
        self.tokens
            .iter()
            .find(|t| t.device == device)
            .filter(|t| t.refused_until_ms <= crate::core::now_ms())
            .and_then(|t| {
                base64::engine::general_purpose::STANDARD
                    .decode(&t.token)
                    .ok()
            })
    }

    /// Records a token. One a device sent for itself replaces anything; a relayed one
    /// only fills a gap.
    pub fn learn_token(&mut self, device: &str, token: &str, own: bool) -> bool {
        match self.tokens.iter_mut().find(|t| t.device == device) {
            Some(t) if t.token == token => {
                if own && !t.own {
                    t.own = true;
                }
                false
            }
            Some(t) if own || !t.own => {
                t.token = token.to_owned();
                t.own = own;
                t.refused_until_ms = 0;
                t.refusals = 0;
                true
            }
            Some(_) => false,
            None => {
                self.tokens.push(StoredToken {
                    device: device.to_owned(),
                    token: token.to_owned(),
                    own,
                    refused_until_ms: 0,
                    refusals: 0,
                });
                true
            }
        }
    }

    /// The server turned these devices' tokens away. Their mail stays queued and is
    /// tried again after a backoff (a minute, doubling up to an hour), or as soon as a
    /// new token arrives: a full mailbox drains, and a stale token gets replaced.
    pub fn token_refused(&mut self, devices: &[String]) {
        let now = crate::core::now_ms();
        for t in self
            .tokens
            .iter_mut()
            .filter(|t| devices.contains(&t.device))
        {
            let wait = (60_000u64 << t.refusals.min(6)).min(3_600_000);
            t.refusals = t.refusals.saturating_add(1);
            t.refused_until_ms = now.saturating_add(wait);
        }
    }

    /// The server took mail for these devices: their tokens work.
    pub fn token_worked(&mut self, devices: &[String]) {
        for t in self
            .tokens
            .iter_mut()
            .filter(|t| devices.contains(&t.device))
        {
            t.refused_until_ms = 0;
            t.refusals = 0;
        }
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
    /// More payloads for the same devices, sent in the same request after `payload`
    /// (a friend request's Welcome is followed by the requester's delivery token).
    #[serde(default, with = "b64_list", skip_serializing_if = "Vec::is_empty")]
    pub then: Vec<Vec<u8>>,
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
    /// A DM Welcome from before friend requests. Sent like a friend request.
    Welcome,
    /// A friend request to `account`: the one kind sent signed in (and rate-limited).
    Request { account: AccountId },
    /// This device's delivery token for a friend from before friend requests, who
    /// doesn't have it yet. Sent signed in, like a request.
    Introduce,
    /// One of this device's text messages.
    Text { message: MessageId },
    /// A delivery receipt for messages this device received.
    Receipt,
    /// Anything else for a conversation (tokens, renames, accepts, leaving), sealed.
    Control,
}

impl OutboundKind {
    /// Sent signed in, through the friend-request path, rather than sealed.
    pub fn signed_in(&self) -> bool {
        matches!(self, Self::Welcome | Self::Request { .. } | Self::Introduce)
    }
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

mod b64_opt {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&STANDARD.encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| STANDARD.decode(s).map_err(serde::de::Error::custom))
            .transpose()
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
    fn a_refused_token_rests_then_comes_back_or_is_replaced() {
        let mut d = LocalData::default();
        d.learn_token("dev", "AAAA", true);
        assert!(d.token_of("dev").is_some());
        d.token_refused(&["dev".to_owned()]);
        // Resting: mail for it stays queued but isn't tried.
        assert!(d.token_of("dev").is_none());
        let t = &d.tokens[0];
        assert_eq!(t.refusals, 1);
        assert!(t.refused_until_ms > crate::core::now_ms() + 50_000);
        // Refused again: the wait doubles.
        d.tokens[0].refused_until_ms = 0;
        d.token_refused(&["dev".to_owned()]);
        assert!(d.tokens[0].refused_until_ms > crate::core::now_ms() + 110_000);
        // A new token from the device itself is tried at once.
        d.learn_token("dev", "BBBB", true);
        assert!(d.token_of("dev").is_some());
        assert_eq!(d.tokens[0].refusals, 0);
        // And a token that works resets the backoff.
        d.token_refused(&["dev".to_owned()]);
        d.token_worked(&["dev".to_owned()]);
        assert!(d.token_of("dev").is_some());
    }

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
