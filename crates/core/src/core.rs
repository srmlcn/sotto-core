//! The facade. Every UI (desktop today, iOS / Android over `ffi` later) calls these
//! methods and nothing else. Milestone 1 shipped the full surface with stub bodies; each
//! later milestone replaces stubs with real code behind the same signatures, so UIs
//! rarely need rewiring. Milestone 2 made the identity calls real.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use sotto_identity::vault::{self, KdfCost, VaultContents};
use sotto_identity::{DeviceKey, RecoveryPhrase};
use std::sync::Arc;

use tokio::sync::{broadcast, Mutex, OwnedMutexGuard};

use crate::error::{CoreError, Result};
use crate::features::{all_features, Feature, FeatureInfo};
use crate::messaging::Messenger;
use crate::store::{DirLock, STORE_FILE};
use crate::types::*;

/// Capacity of the event channel each subscriber gets before it starts lagging.
const EVENT_CAPACITY: usize = 256;

/// The identity vault inside `data_dir`.
const VAULT_FILE: &str = "identity.vault";

/// Shortest passphrase the passphrase tier accepts.
pub const MIN_PASSPHRASE_CHARS: usize = 8;

/// How many words the confirmation quiz asks for.
const QUIZ_WORDS: usize = 3;

/// Configuration the host app passes at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreConfig {
    /// Where the identity vault, encrypted local database and caches live.
    pub data_dir: PathBuf,
    /// Shown in the device list, e.g. the computer's name.
    pub device_name: String,
    /// Argon2id cost for the passphrase tier. Leave at the default outside tests.
    pub kdf_cost: KdfCost,
}

impl CoreConfig {
    pub fn new(data_dir: impl Into<PathBuf>, device_name: impl Into<String>) -> Self {
        Self {
            data_dir: data_dir.into(),
            device_name: device_name.into(),
            kdf_cost: KdfCost::default(),
        }
    }
}

/// Handle to the client core. Cheap to share behind an `Arc`; all methods take `&self`.
#[derive(Debug)]
pub struct Core {
    config: CoreConfig,
    events: broadcast::Sender<CoreEvent>,
    /// Identity operations are serialized: one create / confirm / restore / unlock /
    /// remove at a time. Operations that touch disk move their guard into the blocking
    /// task, so a caller that gives up mid-write can't let another operation run until
    /// the write and the state change that follows it have both finished.
    session: Arc<Mutex<Session>>,
}

/// What the core holds in memory. Whether an identity exists on disk is read from the
/// vault file, never cached, so deleting app data is always reflected.
#[derive(Debug)]
enum Session {
    /// Nothing decrypted in memory (no identity, or locked).
    Empty,
    /// Created and shown, waiting for the confirmation quiz. Nothing on disk yet.
    Pending(Box<Pending>),
    Unlocked(Box<Unlocked>),
}

#[derive(Debug)]
struct Pending {
    phrase: RecoveryPhrase,
    positions: Vec<u8>,
    passphrase: Passphrase,
    contents: VaultContents,
}

#[derive(Debug)]
struct Unlocked {
    contents: VaultContents,
    safety_number: String,
    /// Conversations, settings and the sync task. Dropped (and sync stopped) on lock.
    messenger: Arc<Messenger>,
}

impl Unlocked {
    fn new(contents: VaultContents, messenger: Messenger) -> Self {
        let safety_number = contents.account_key.safety_number();
        Self {
            contents,
            safety_number,
            messenger: Arc::new(messenger),
        }
    }

    fn profile(&self) -> Profile {
        Profile {
            account: AccountId::new(self.contents.account_key.account_id()),
            username: self.messenger.username(),
            safety_number: self.safety_number.clone(),
        }
    }

    fn device(&self) -> Device {
        Device {
            id: DeviceId::new(self.contents.device_key.public().id()),
            name: self.contents.device_name.clone(),
            keystore: KeystoreKind::Passphrase,
            this_device: true,
            added_at_ms: self.contents.certificate.issued_at_ms,
        }
    }
}

fn stub<T>(feature: Feature, operation: &'static str) -> Result<T> {
    Err(CoreError::not_implemented(feature, operation))
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// `QUIZ_WORDS` distinct 1-based positions in the phrase, ascending.
fn quiz_positions() -> Result<Vec<u8>> {
    let mut picked = Vec::with_capacity(QUIZ_WORDS);
    let mut buf = [0u8; 1];
    while picked.len() < QUIZ_WORDS {
        sotto_identity::random_bytes(&mut buf)?;
        // Rejection sampling keeps every position equally likely (240 = 10 * 24).
        if buf[0] < 240 {
            let pos = buf[0] % 24 + 1;
            if !picked.contains(&pos) {
                picked.push(pos);
            }
        }
    }
    picked.sort_unstable();
    Ok(picked)
}

impl Core {
    pub fn new(config: CoreConfig) -> Self {
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Self {
            config,
            events,
            session: Arc::new(Mutex::new(Session::Empty)),
        }
    }

    pub fn config(&self) -> &CoreConfig {
        &self.config
    }

    /// Version of the core crate, shown in Settings and Project status.
    pub fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Stream of things that happen without the UI asking: incoming messages, delivery
    /// receipts, connection changes (and later transfer progress, trust warnings).
    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }

    // ---- Project status (working) ------------------------------------------------

    /// Every planned feature with its current status. This is real in milestone 1.
    pub fn features(&self) -> Vec<FeatureInfo> {
        all_features()
    }

    /// Automated trust checks, run now against the server: the key log only grows, it
    /// replays to its signed roots under the rules, this account is as you set it, and
    /// contacts' keys are in the log. A check that couldn't run (offline) is `NotRun`.
    pub async fn trust_checks(&self) -> Result<Vec<TrustCheck>> {
        Ok(self.messenger().await?.trust_checks().await)
    }

    // ---- Identity (milestone 2) ----------------------------------------------------

    pub async fn identity_state(&self) -> Result<IdentityState> {
        let session = self.session.lock().await;
        Ok(match *session {
            Session::Unlocked(_) => IdentityState::Unlocked,
            _ if self.vault_path().exists() => IdentityState::Locked,
            _ => IdentityState::None,
        })
    }

    /// Generates the root identity and its 24-word recovery phrase, plus this device's key
    /// and certificate. Nothing is written to disk until the user passes the confirmation
    /// quiz in [`Core::confirm_recovery_phrase`], so a phrase that was never written
    /// down never becomes the only key to an account.
    ///
    /// Calling it again before confirming replaces the pending identity.
    pub async fn create_identity(&self, protection: DeviceProtection) -> Result<NewIdentity> {
        let passphrase = Self::passphrase_tier(protection)?;
        let mut session = self.session.lock().await;
        self.ensure_no_identity(&session)?;

        let phrase = RecoveryPhrase::generate()?;
        let contents = self.certify_new_device(&phrase)?;
        let positions = quiz_positions()?;
        let new = NewIdentity {
            account: AccountId::new(contents.account_key.account_id()),
            recovery_phrase: phrase.words(),
            confirm_positions: positions.clone(),
        };
        *session = Session::Pending(Box::new(Pending {
            phrase,
            positions,
            passphrase,
            contents,
        }));
        Ok(new)
    }

    /// The confirmation quiz: `words` are the words at [`NewIdentity::confirm_positions`],
    /// in that order. On success the identity is saved and this device is unlocked.
    pub async fn confirm_recovery_phrase(&self, words: Vec<String>) -> Result<()> {
        if words.is_empty() {
            return Err(CoreError::invalid_input("no words given"));
        }
        let session = self.session.clone().lock_owned().await;
        let Session::Pending(pending) = &*session else {
            return Err(CoreError::invalid_state(
                "there is no new identity waiting to be confirmed",
            ));
        };
        if words.len() != pending.positions.len() {
            return Err(CoreError::invalid_input(format!(
                "expected {} words, got {}",
                pending.positions.len(),
                words.len()
            )));
        }
        for (pos, typed) in pending.positions.iter().zip(&words) {
            let expected = pending.phrase.word(usize::from(*pos)).unwrap_or_default();
            if !typed.trim().eq_ignore_ascii_case(expected) {
                return Err(CoreError::invalid_input(format!(
                    "word #{pos} doesn't match your recovery phrase"
                )));
            }
        }
        let contents = pending.contents.clone();
        let passphrase = pending.passphrase.clone();
        self.commit_vault(session, contents, passphrase).await?;
        Ok(())
    }

    /// Rebuilds the identity from its recovery phrase on this device: same account and
    /// safety number, a fresh device key and certificate. Refuses if this device already
    /// has an identity; remove it first with [`Core::remove_identity`].
    pub async fn restore_identity(
        &self,
        phrase: Vec<String>,
        protection: DeviceProtection,
    ) -> Result<Profile> {
        let phrase = RecoveryPhrase::from_words(&phrase)?;
        let passphrase = Self::passphrase_tier(protection)?;
        let session = self.session.clone().lock_owned().await;
        self.ensure_no_identity(&session)?;
        let contents = self.certify_new_device(&phrase)?;
        drop(phrase);
        self.commit_vault(session, contents, passphrase).await
    }

    /// Opens this device's identity. Today that takes the passphrase chosen at setup;
    /// hardware keystores (biometrics / PIN) arrive with [`Feature::HardwareDeviceKeys`].
    pub async fn unlock(&self, passphrase: Passphrase) -> Result<Profile> {
        let mut session = self.session.clone().lock_owned().await;
        if let Session::Unlocked(u) = &*session {
            return Ok(u.profile());
        }
        let path = self.vault_path();
        if !path.exists() {
            return Err(CoreError::invalid_state("this device has no identity yet"));
        }
        let data_dir = self.config.data_dir.clone();
        let events = self.events.clone();
        let rt = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || -> Result<Profile> {
            let bytes = std::fs::read(&path).map_err(sotto_identity::Error::from)?;
            let (contents, local_key) = vault::open_with_passphrase(&bytes, &passphrase)?;
            let messenger = Messenger::open(&contents, local_key, &data_dir, events, rt)?;
            let unlocked = Unlocked::new(contents, messenger);
            let profile = unlocked.profile();
            *session = Session::Unlocked(Box::new(unlocked));
            Ok(profile)
        })
        .await
        .map_err(|e| CoreError::storage(e.to_string()))?
    }

    /// Drops the decrypted keys from memory. A pending, unconfirmed identity is kept.
    pub async fn lock(&self) -> Result<()> {
        let mut session = self.session.lock().await;
        if matches!(*session, Session::Unlocked(_)) {
            if let Session::Unlocked(u) = std::mem::replace(&mut *session, Session::Empty) {
                u.messenger.close().await;
            }
        }
        Ok(())
    }

    /// Deletes this device's identity and its local database (conversations and
    /// history) and forgets everything in memory. The account itself survives in the
    /// recovery phrase; without the phrase it is gone for good, so UIs must make the
    /// user confirm. Works while locked, for a forgotten passphrase.
    pub async fn remove_identity(&self) -> Result<()> {
        let mut session = self.session.lock().await;
        if let Session::Unlocked(u) = std::mem::replace(&mut *session, Session::Empty) {
            // No write from a call still in flight can land after the delete below.
            u.messenger.close().await;
        }
        // Refused while another instance has this folder open, and held across both
        // deletes so none can open it halfway.
        let _folder = DirLock::acquire(&self.config.data_dir)?;
        remove_if_exists(&self.vault_path())?;
        remove_if_exists(&self.config.data_dir.join(STORE_FILE))?;
        Ok(())
    }

    pub async fn profile(&self) -> Result<Profile> {
        self.unlocked(|u| u.profile()).await
    }

    /// Claims a username in the key transparency log (or renames: the old name stays
    /// reserved for this account for 30 days). Usernames are required, so `None` is
    /// refused. Needs the server.
    pub async fn set_username(&self, username: Option<String>) -> Result<Profile> {
        let Some(username) = username.filter(|u| !u.trim().is_empty()) else {
            return Err(CoreError::invalid_input("everyone needs a username"));
        };
        self.messenger().await?.set_username(&username).await?;
        self.profile().await
    }

    // ---- Identity helpers ----------------------------------------------------------

    fn vault_path(&self) -> PathBuf {
        self.config.data_dir.join(VAULT_FILE)
    }

    fn passphrase_tier(protection: DeviceProtection) -> Result<Passphrase> {
        match protection {
            DeviceProtection::Passphrase(p) => {
                if p.char_len() < MIN_PASSPHRASE_CHARS {
                    return Err(CoreError::invalid_input(format!(
                        "use a passphrase of at least {MIN_PASSPHRASE_CHARS} characters"
                    )));
                }
                Ok(p)
            }
            DeviceProtection::Platform => {
                stub(Feature::HardwareDeviceKeys, "create_identity(Platform)")
            }
        }
    }

    fn ensure_no_identity(&self, session: &Session) -> Result<()> {
        if matches!(session, Session::Unlocked(_)) || self.vault_path().exists() {
            return Err(CoreError::invalid_state(
                "this device already has an identity; remove it first",
            ));
        }
        Ok(())
    }

    fn certify_new_device(&self, phrase: &RecoveryPhrase) -> Result<VaultContents> {
        let root = phrase.root_key();
        let device_key = DeviceKey::generate()?;
        let now = now_ms();
        Ok(VaultContents {
            account_key: root.public(),
            certificate: root.certify(&device_key.public(), now),
            device_key,
            device_name: self.config.device_name.clone(),
            created_at_ms: now,
        })
    }

    /// Seals and writes a new vault, then unlocks with it, all inside one blocking task
    /// that owns the session guard, so cancelling the caller can't interleave another
    /// operation with the write. Never replaces an existing
    /// vault, even one another `Core` on the same data directory just wrote.
    async fn commit_vault(
        &self,
        mut session: OwnedMutexGuard<Session>,
        contents: VaultContents,
        passphrase: Passphrase,
    ) -> Result<Profile> {
        let path = self.vault_path();
        let cost = self.config.kdf_cost;
        let data_dir = self.config.data_dir.clone();
        let events = self.events.clone();
        let rt = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || -> Result<Profile> {
            let (bytes, local_key) = vault::seal_with_passphrase(&contents, &passphrase, cost)?;
            vault::write_new_file(&path, &bytes)?;
            // A local database left behind by an earlier identity can't be opened with
            // the new key; it holds nothing this identity can use.
            remove_if_exists(&data_dir.join(STORE_FILE))?;
            let messenger = Messenger::open(&contents, local_key, &data_dir, events, rt)?;
            let unlocked = Unlocked::new(contents, messenger);
            let profile = unlocked.profile();
            *session = Session::Unlocked(Box::new(unlocked));
            Ok(profile)
        })
        .await
        .map_err(|e| CoreError::storage(e.to_string()))?
    }

    async fn messenger(&self) -> Result<Arc<Messenger>> {
        self.unlocked(|u| u.messenger.clone()).await
    }

    async fn unlocked<T>(&self, f: impl FnOnce(&Unlocked) -> T) -> Result<T> {
        match &*self.session.lock().await {
            Session::Unlocked(u) => Ok(f(u)),
            _ if self.vault_path().exists() => {
                Err(CoreError::invalid_state("unlock this device first"))
            }
            _ => Err(CoreError::invalid_state("this device has no identity yet")),
        }
    }

    // ---- Devices (v1) ------------------------------------------------------------

    /// This account's devices. Until multi-device linking lands, that's just this one.
    pub async fn devices(&self) -> Result<Vec<Device>> {
        self.unlocked(|u| vec![u.device()]).await
    }

    pub async fn start_device_link(&self) -> Result<LinkCode> {
        stub(Feature::MultiDevice, "start_device_link")
    }

    pub async fn complete_device_link(&self, code: String) -> Result<Device> {
        let _ = code;
        stub(Feature::MultiDevice, "complete_device_link")
    }

    /// Signs a revocation that is gossiped to contacts and removes the device from every group.
    pub async fn revoke_device(&self, device: DeviceId) -> Result<()> {
        let _ = device;
        stub(Feature::MultiDevice, "revoke_device")
    }

    // ---- Contacts and key transparency (milestone 4) --------------------------------

    /// The people this device has DMs with, as the key log last showed them.
    pub async fn contacts(&self) -> Result<Vec<Contact>> {
        Ok(self.messenger().await?.contacts().await)
    }

    /// Looks a username up (exact match; `@` and case don't matter) in the key
    /// transparency log and checks the proof. Fails with [`CoreError::Trust`] if the
    /// answer contradicts the log or a contact this device already knows by that name.
    pub async fn lookup_username(&self, username: String) -> Result<Contact> {
        if username.trim().is_empty() {
            return Err(CoreError::invalid_input("username is empty"));
        }
        self.messenger().await?.lookup_username(&username).await
    }

    /// The number two people compare in person to confirm they have each other's real
    /// keys: both accounts' safety numbers, in the same order on both sides.
    pub async fn safety_number(&self, contact: AccountId) -> Result<String> {
        let theirs = sotto_identity::RootPublicKey::from_account_id(contact.as_str())
            .ok_or_else(|| CoreError::invalid_input("that isn't an account ID"))?;
        self.unlocked(|u| {
            let mine = &u.contents.account_key;
            let (a, b) = if mine.account_id() <= theirs.account_id() {
                (mine.safety_number(), theirs.safety_number())
            } else {
                (theirs.safety_number(), mine.safety_number())
            };
            format!("{a} {b}")
        })
        .await
    }

    /// Records that you compared safety numbers with this contact in person.
    pub async fn mark_verified(&self, contact: AccountId) -> Result<()> {
        self.messenger().await?.mark_verified(&contact).await
    }

    // ---- Direct messages (milestone 3) ------------------------------------------------

    /// This device's DMs, most recently active first.
    pub async fn conversations(&self) -> Result<Vec<ConversationSummary>> {
        Ok(self.messenger().await?.conversations().await)
    }

    /// The DM with a friend. Anyone else needs a friend request first
    /// ([`Core::send_friend_request`]).
    pub async fn start_dm(&self, contact: AccountId) -> Result<ConversationSummary> {
        self.messenger().await?.start_dm(contact.as_str()).await
    }

    // ---- Friends (milestone 5) ------------------------------------------------------

    /// Asks an account to be friends: found by [`Core::lookup_username`], or pasted as
    /// an account ID. Only devices the key log lists for that account get the request.
    /// Needs a username of your own first. The server limits how many requests a device
    /// sends per day. If they already asked you, this accepts their request.
    pub async fn send_friend_request(&self, contact: AccountId) -> Result<Contact> {
        let m = self.messenger().await?;
        if m.username().is_none() {
            return Err(CoreError::invalid_state(
                "pick a username first (Settings → My account)",
            ));
        }
        m.send_friend_request(contact.as_str()).await
    }

    /// Accepts a friend request and opens the DM.
    pub async fn accept_friend_request(&self, contact: AccountId) -> Result<ConversationSummary> {
        self.messenger()
            .await?
            .accept_friend_request(&contact)
            .await
    }

    /// Declines a friend request. They aren't told.
    pub async fn decline_friend_request(&self, contact: AccountId) -> Result<()> {
        self.messenger()
            .await?
            .decline_friend_request(&contact)
            .await
    }

    /// Up to `limit` messages before `before` (or the newest), oldest first. Marks the
    /// conversation read.
    pub async fn messages(
        &self,
        conversation: ConversationId,
        before: Option<MessageId>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        self.messenger()
            .await?
            .messages(&conversation, before.as_ref(), limit)
            .await
    }

    /// Encrypts and sends a text message. If the server can't be reached the message is
    /// kept with [`DeliveryStatus::Failed`] rather than returning an error.
    pub async fn send_text(&self, conversation: ConversationId, text: String) -> Result<Message> {
        if text.trim().is_empty() {
            return Err(CoreError::invalid_input("message is empty"));
        }
        self.messenger().await?.send_text(&conversation, text).await
    }

    /// Sends a [`DeliveryStatus::Failed`] message again.
    pub async fn retry_message(&self, message: MessageId) -> Result<Message> {
        self.messenger().await?.retry(&message).await
    }

    // ---- Message extras and disappearing messages (v1) -----------------------------

    pub async fn react(&self, message: MessageId, emoji: String) -> Result<()> {
        let _ = (message, emoji);
        stub(Feature::MessageExtras, "react")
    }

    pub async fn edit_message(&self, message: MessageId, text: String) -> Result<Message> {
        let _ = (message, text);
        stub(Feature::MessageExtras, "edit_message")
    }

    pub async fn delete_message(&self, message: MessageId) -> Result<()> {
        let _ = message;
        stub(Feature::MessageExtras, "delete_message")
    }

    pub async fn set_disappearing_timer(
        &self,
        conversation: ConversationId,
        seconds: Option<u32>,
    ) -> Result<()> {
        let _ = (conversation, seconds);
        stub(Feature::DisappearingMessages, "set_disappearing_timer")
    }

    // ---- Groups (milestone 5) -------------------------------------------------------

    /// Creates a group with friends. At most ten people, you included.
    pub async fn create_group(
        &self,
        name: String,
        members: Vec<AccountId>,
    ) -> Result<ConversationSummary> {
        self.messenger().await?.create_group(&name, &members).await
    }

    /// Everyone in a group, you first.
    pub async fn group_members(&self, group: ConversationId) -> Result<Vec<Member>> {
        self.messenger().await?.group_members(&group).await
    }

    /// Adds a friend to a group. Any member can.
    pub async fn add_member(&self, group: ConversationId, member: AccountId) -> Result<()> {
        self.messenger().await?.add_member(&group, &member).await
    }

    /// Always refused: nobody can remove anyone from a group (Spencer's decision,
    /// 2026-12-02). Members leave on their own with [`Core::leave_group`].
    pub async fn remove_member(&self, group: ConversationId, member: AccountId) -> Result<()> {
        let _ = (group, member);
        Err(CoreError::invalid_state(
            "nobody can remove anyone from a group; members can leave on their own",
        ))
    }

    /// Leaves a group. It disappears from your list straight away; another member's
    /// device rotates the group's keys without you.
    pub async fn leave_group(&self, group: ConversationId) -> Result<()> {
        self.messenger().await?.leave_group(&group).await
    }

    /// Renames a group, for everyone in it. Any member can.
    pub async fn rename_group(
        &self,
        group: ConversationId,
        name: String,
    ) -> Result<ConversationSummary> {
        self.messenger().await?.rename_group(&group, &name).await
    }

    // ---- Communities (milestone 8) ---------------------------------------------------

    pub async fn communities(&self) -> Result<Vec<CommunitySummary>> {
        stub(Feature::Communities, "communities")
    }

    pub async fn create_community(&self, name: String) -> Result<CommunitySummary> {
        if name.trim().is_empty() {
            return Err(CoreError::invalid_input("community name is empty"));
        }
        stub(Feature::Communities, "create_community")
    }

    pub async fn join_community(&self, invite: String) -> Result<CommunitySummary> {
        let _ = invite;
        stub(Feature::Communities, "join_community")
    }

    pub async fn channels(&self, community: CommunityId) -> Result<Vec<Channel>> {
        let _ = community;
        stub(Feature::Communities, "channels")
    }

    pub async fn create_channel(
        &self,
        community: CommunityId,
        name: String,
        kind: ChannelKind,
        private: bool,
    ) -> Result<Channel> {
        let _ = (community, name, kind, private);
        stub(Feature::Communities, "create_channel")
    }

    pub async fn channel_messages(
        &self,
        channel: ChannelId,
        before: Option<MessageId>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let _ = (channel, before, limit);
        stub(Feature::Communities, "channel_messages")
    }

    pub async fn send_channel_text(&self, channel: ChannelId, text: String) -> Result<Message> {
        let _ = (channel, text);
        stub(Feature::Communities, "send_channel_text")
    }

    // ---- Files (milestone 6) ----------------------------------------------------------

    /// Encrypts, chunks and uploads a file, then sends its key to a text channel: a
    /// community text channel, or a DM's or group's `text_channel`.
    pub async fn send_file(&self, channel: ChannelId, path: PathBuf) -> Result<Transfer> {
        if path.as_os_str().is_empty() {
            return Err(CoreError::invalid_input("no file chosen"));
        }
        let _ = channel;
        stub(Feature::EncryptedFiles, "send_file")
    }

    pub async fn transfers(&self) -> Result<Vec<Transfer>> {
        stub(Feature::EncryptedFiles, "transfers")
    }

    pub async fn download_file(&self, transfer: TransferId, save_to: PathBuf) -> Result<Transfer> {
        let _ = (transfer, save_to);
        stub(Feature::EncryptedFiles, "download_file")
    }

    pub async fn pause_transfer(&self, transfer: TransferId) -> Result<()> {
        let _ = transfer;
        stub(Feature::EncryptedFiles, "pause_transfer")
    }

    pub async fn resume_transfer(&self, transfer: TransferId) -> Result<()> {
        let _ = transfer;
        stub(Feature::EncryptedFiles, "resume_transfer")
    }

    // ---- Calls and voice channels (milestone 7) ----------------------------------------

    /// Rings the other members of a DM or group and joins its `voice_channel`.
    pub async fn start_call(&self, conversation: ConversationId, video: bool) -> Result<CallInfo> {
        let _ = (conversation, video);
        stub(Feature::Calls, "start_call")
    }

    /// Joins a voice channel without ringing anyone: a community voice channel, or a
    /// DM's or group's `voice_channel` when a call is already running there.
    pub async fn join_voice_channel(&self, channel: ChannelId) -> Result<CallInfo> {
        let _ = channel;
        stub(Feature::VoiceChannels, "join_voice_channel")
    }

    pub async fn set_muted(&self, call: CallId, muted: bool) -> Result<()> {
        let _ = (call, muted);
        stub(Feature::Calls, "set_muted")
    }

    pub async fn leave_call(&self, call: CallId) -> Result<()> {
        let _ = call;
        stub(Feature::Calls, "leave_call")
    }

    // ---- Streaming (milestone 9) -----------------------------------------------------

    /// Goes live in a voice channel: a community voice channel, or a DM's or group's
    /// `voice_channel` during a call.
    pub async fn start_stream(
        &self,
        channel: ChannelId,
        source: StreamSource,
        max_layer: String,
    ) -> Result<StreamInfo> {
        let _ = (channel, source, max_layer);
        stub(Feature::Streaming, "start_stream")
    }

    /// Streams that are live in a voice channel.
    pub async fn live_streams(&self, channel: ChannelId) -> Result<Vec<StreamInfo>> {
        let _ = channel;
        stub(Feature::Streaming, "live_streams")
    }

    /// `layer: None` lets the client auto-adjust to bandwidth.
    pub async fn watch_stream(&self, stream: StreamId, layer: Option<String>) -> Result<()> {
        let _ = (stream, layer);
        stub(Feature::Streaming, "watch_stream")
    }

    pub async fn stop_stream(&self, stream: StreamId) -> Result<()> {
        let _ = stream;
        stub(Feature::Streaming, "stop_stream")
    }

    // ---- Settings and backup -----------------------------------------------------------

    /// This device's settings, from the encrypted local database.
    pub async fn settings(&self) -> Result<Settings> {
        Ok(self.messenger().await?.settings().await)
    }

    /// Saves settings. Changing the server reconnects.
    pub async fn update_settings(&self, settings: Settings) -> Result<Settings> {
        self.messenger().await?.update_settings(settings).await
    }

    /// Points this device at another delivery server, e.g. a self-hosted one:
    /// `sotto://host:port`, optionally `#<key pin>`.
    pub async fn set_server_url(&self, url: String) -> Result<()> {
        let m = self.messenger().await?;
        let mut settings = m.settings().await;
        settings.server_url = url;
        m.update_settings(settings).await.map(|_| ())
    }

    pub async fn export_history_backup(&self, path: PathBuf) -> Result<()> {
        let _ = path;
        stub(Feature::HistoryBackup, "export_history_backup")
    }

    pub async fn import_history_backup(&self, path: PathBuf) -> Result<()> {
        let _ = path;
        stub(Feature::HistoryBackup, "import_history_backup")
    }
}

fn remove_if_exists(path: &std::path::Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CoreError::storage(e.to_string())),
    }
}
