//! The facade. Every UI (desktop today, iOS / Android over `ffi` later) calls these
//! methods and nothing else. Milestone 1 ships the full surface with stub bodies; each
//! later milestone replaces stubs with real code behind the same signatures, so UIs
//! never need rewiring.

use std::path::PathBuf;

use tokio::sync::broadcast;

use crate::error::{CoreError, Result};
use crate::features::{all_features, Feature, FeatureInfo};
use crate::types::*;

/// Capacity of the event channel each subscriber gets before it starts lagging.
const EVENT_CAPACITY: usize = 256;

/// Configuration the host app passes at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreConfig {
    /// Where the encrypted local database and caches live.
    pub data_dir: PathBuf,
}

/// Handle to the client core. Cheap to share behind an `Arc`; all methods take `&self`.
#[derive(Debug)]
pub struct Core {
    config: CoreConfig,
    events: broadcast::Sender<CoreEvent>,
}

fn stub<T>(feature: Feature, operation: &'static str) -> Result<T> {
    Err(CoreError::not_implemented(feature, operation))
}

impl Core {
    pub fn new(config: CoreConfig) -> Self {
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Self { config, events }
    }

    pub fn config(&self) -> &CoreConfig {
        &self.config
    }

    /// Version of the core crate, shown in Settings and Project status.
    pub fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Stream of things that happen without the UI asking (incoming messages, transfer
    /// progress, trust warnings). Nothing is emitted until messaging lands.
    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }

    // ---- Project status (working) ------------------------------------------------

    /// Every planned feature with its current status. This is real in milestone 1.
    pub fn features(&self) -> Vec<FeatureInfo> {
        all_features()
    }

    /// Automated trust checks (for example "a swapped key triggers a warning").
    pub async fn trust_checks(&self) -> Result<Vec<TrustCheck>> {
        stub(Feature::KeyTransparency, "trust_checks")
    }

    // ---- Identity (milestone 2) ----------------------------------------------------

    pub async fn identity_state(&self) -> Result<IdentityState> {
        stub(Feature::RecoveryPhrase, "identity_state")
    }

    /// Generates the root identity and its 24-word recovery phrase, plus this device's
    /// hardware-backed key and certificate.
    pub async fn create_identity(&self) -> Result<NewIdentity> {
        stub(Feature::RecoveryPhrase, "create_identity")
    }

    /// The confirmation quiz after the phrase is shown once.
    pub async fn confirm_recovery_phrase(&self, words: Vec<String>) -> Result<()> {
        if words.is_empty() {
            return Err(CoreError::invalid_input("no words given"));
        }
        stub(Feature::RecoveryPhrase, "confirm_recovery_phrase")
    }

    pub async fn restore_identity(&self, phrase: Vec<String>) -> Result<Profile> {
        if phrase.len() != 24 {
            return Err(CoreError::invalid_input(format!(
                "a recovery phrase has 24 words, got {}",
                phrase.len()
            )));
        }
        stub(Feature::RecoveryPhrase, "restore_identity")
    }

    /// Unwraps the local database key with biometrics / PIN.
    pub async fn unlock(&self) -> Result<()> {
        stub(Feature::HardwareDeviceKeys, "unlock")
    }

    pub async fn lock(&self) -> Result<()> {
        stub(Feature::HardwareDeviceKeys, "lock")
    }

    pub async fn profile(&self) -> Result<Profile> {
        stub(Feature::AnonymousAccount, "profile")
    }

    pub async fn set_username(&self, username: Option<String>) -> Result<Profile> {
        let _ = username;
        stub(Feature::AnonymousAccount, "set_username")
    }

    // ---- Devices (v1) ------------------------------------------------------------

    pub async fn devices(&self) -> Result<Vec<Device>> {
        stub(Feature::MultiDevice, "devices")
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

    pub async fn contacts(&self) -> Result<Vec<Contact>> {
        stub(Feature::KeyTransparency, "contacts")
    }

    /// Looks a username up in the transparency log and checks the inclusion proof.
    pub async fn lookup_username(&self, username: String) -> Result<Contact> {
        if username.trim().is_empty() {
            return Err(CoreError::invalid_input("username is empty"));
        }
        stub(Feature::KeyTransparency, "lookup_username")
    }

    pub async fn safety_number(&self, contact: AccountId) -> Result<String> {
        let _ = contact;
        stub(Feature::KeyTransparency, "safety_number")
    }

    pub async fn mark_verified(&self, contact: AccountId) -> Result<()> {
        let _ = contact;
        stub(Feature::KeyTransparency, "mark_verified")
    }

    // ---- Direct messages (milestone 3) ------------------------------------------------

    pub async fn conversations(&self) -> Result<Vec<ConversationSummary>> {
        stub(Feature::DirectMessages, "conversations")
    }

    pub async fn start_dm(&self, contact: AccountId) -> Result<ConversationSummary> {
        let _ = contact;
        stub(Feature::DirectMessages, "start_dm")
    }

    pub async fn messages(
        &self,
        conversation: ConversationId,
        before: Option<MessageId>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let _ = (conversation, before, limit);
        stub(Feature::DirectMessages, "messages")
    }

    pub async fn send_text(&self, conversation: ConversationId, text: String) -> Result<Message> {
        if text.is_empty() {
            return Err(CoreError::invalid_input("message is empty"));
        }
        let _ = conversation;
        stub(Feature::DirectMessages, "send_text")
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

    pub async fn create_group(
        &self,
        name: String,
        members: Vec<AccountId>,
    ) -> Result<ConversationSummary> {
        if name.trim().is_empty() {
            return Err(CoreError::invalid_input("group name is empty"));
        }
        let _ = members;
        stub(Feature::Groups, "create_group")
    }

    pub async fn group_members(&self, group: ConversationId) -> Result<Vec<Member>> {
        let _ = group;
        stub(Feature::Groups, "group_members")
    }

    pub async fn add_member(&self, group: ConversationId, member: AccountId) -> Result<()> {
        let _ = (group, member);
        stub(Feature::Groups, "add_member")
    }

    /// Removal rotates the group's keys.
    pub async fn remove_member(&self, group: ConversationId, member: AccountId) -> Result<()> {
        let _ = (group, member);
        stub(Feature::Groups, "remove_member")
    }

    pub async fn leave_group(&self, group: ConversationId) -> Result<()> {
        let _ = group;
        stub(Feature::Groups, "leave_group")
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

    pub async fn settings(&self) -> Result<Settings> {
        stub(Feature::LocalStorage, "settings")
    }

    pub async fn update_settings(&self, settings: Settings) -> Result<Settings> {
        let _ = settings;
        stub(Feature::LocalStorage, "update_settings")
    }

    pub async fn set_server_url(&self, url: String) -> Result<()> {
        let _ = url;
        stub(Feature::SelfHosting, "set_server_url")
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
