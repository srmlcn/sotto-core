//! Plain data types the facade hands to UIs. Everything here is serializable so the
//! desktop shell and later the uniffi bindings can pass it across unchanged.
//! None of these types carry key material, with one exception: [`NewIdentity`]
//! serializes the recovery phrase in full so the UI can show it once. UIs must never
//! log, persist or cache it.

use serde::{Deserialize, Serialize};

macro_rules! id_type {
    ($($(#[$m:meta])* $name:ident;)*) => {$(
        $(#[$m])*
        #[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            pub fn new(s: impl Into<String>) -> Self { Self(s.into()) }
            pub fn as_str(&self) -> &str { &self.0 }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
        }
    )*};
}

id_type! {
    /// Pseudonymous account ID (derived from the root identity public key).
    AccountId;
    /// One device belonging to an account.
    DeviceId;
    /// A DM or group conversation (an MLS group).
    ConversationId;
    MessageId;
    CommunityId;
    ChannelId;
    TransferId;
    CallId;
    StreamId;
}

// ---- Identity -------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IdentityState {
    /// First launch: no identity on this device.
    None,
    /// Identity exists; the local database is locked until biometric / PIN unlock.
    Locked,
    Unlocked,
}

/// Returned once, on identity creation. The phrase is shown to the user and then dropped.
///
/// `Debug` is redacted, but `Serialize` includes `recovery_phrase`: the serialized value
/// is the root secret. Never log, persist or cache it.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewIdentity {
    pub account: AccountId,
    pub recovery_phrase: Vec<String>,
    /// 1-based positions of the words the confirmation quiz asks for, ascending.
    pub confirm_positions: Vec<u8>,
}

impl std::fmt::Debug for NewIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewIdentity")
            .field("account", &self.account)
            .field("recovery_phrase", &"<redacted>")
            .field("confirm_positions", &self.confirm_positions)
            .finish()
    }
}

pub use sotto_identity::Passphrase;

/// How this device protects its identity keys.
#[derive(Debug, Clone)]
pub enum DeviceProtection {
    /// Passphrase + Argon2id. Works everywhere; the weakest tier, so UIs should say so.
    Passphrase(Passphrase),
    /// The platform keystore (Secure Enclave, TPM, StrongBox) unlocked by biometrics or
    /// PIN. Not built yet: returns `NotImplemented` for [`Feature::HardwareDeviceKeys`].
    ///
    /// [`Feature::HardwareDeviceKeys`]: crate::Feature::HardwareDeviceKeys
    Platform,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub account: AccountId,
    pub username: Option<String>,
    /// Safety number computed from the root identity key.
    pub safety_number: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeystoreKind {
    SecureEnclave,
    Tpm,
    StrongBox,
    /// Passphrase + Argon2id. The weakest tier; UIs should warn.
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub id: DeviceId,
    pub name: String,
    pub keystore: KeystoreKind,
    pub this_device: bool,
    pub added_at_ms: u64,
}

/// A short-lived code a new device shows (or scans) to be certified by this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkCode {
    pub code: String,
    pub expires_at_ms: u64,
}

// ---- Contacts and key transparency -------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contact {
    pub account: AccountId,
    pub username: Option<String>,
    /// Whether this contact's keys were confirmed in person (safety number / QR).
    pub verified: bool,
    /// Whether the latest key-transparency proof for this contact checked out.
    pub kt_ok: bool,
    /// Where a friendship stands. Only friends can message each other (Spencer's
    /// decision, 2026-12-02); everyone else gets a friend request.
    #[serde(default)]
    pub friend: FriendState,
}

/// Friendship with one account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FriendState {
    /// Not friends: someone you share a group with, say.
    #[default]
    None,
    /// You sent a friend request; they haven't accepted it. (A declined request looks
    /// the same: declining is silent.)
    RequestSent,
    /// They sent you a friend request.
    RequestReceived,
    Friends,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckResult {
    Pass,
    Fail,
    NotRun,
}

/// One automated trust check surfaced on the Project status screen (milestone 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustCheck {
    pub name: String,
    pub claim: String,
    pub result: CheckResult,
    pub detail: Option<String>,
}

// ---- Conversations ------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConversationKind {
    Direct,
    Group,
}

/// A DM or group. Underneath, it is a private text channel plus a private voice
/// channel shared by its members, so anything a text channel supports (messages,
/// files) or a voice channel supports (calls, streams) works here too. Apps show it
/// as one conversation with both options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationSummary {
    pub id: ConversationId,
    pub kind: ConversationKind,
    pub title: String,
    pub member_count: u32,
    pub unread: u32,
    pub last_activity_ms: Option<u64>,
    /// Where its messages and files go.
    pub text_channel: ChannelId,
    /// Where its calls and streams happen.
    pub voice_channel: ChannelId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "type")]
pub enum MessageBody {
    Text {
        text: String,
    },
    File {
        transfer: TransferId,
        name: String,
        size: u64,
    },
    /// Membership and device changes. Always shown; no server path can add a member silently.
    System {
        text: String,
    },
}

/// Where a message this device sent stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeliveryStatus {
    /// Accepted by the server, waiting for the other side's device to fetch it.
    Sent,
    /// The recipient's device decrypted it and sent back an encrypted receipt.
    Delivered,
    /// Couldn't reach the server, or no receipt came back within 30 days (when the
    /// server deletes undelivered messages). [`Core::retry_message`] sends it again.
    ///
    /// [`Core::retry_message`]: crate::Core::retry_message
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub id: MessageId,
    pub conversation: ConversationId,
    /// `None` for system messages.
    pub sender: Option<AccountId>,
    pub sent_at_ms: u64,
    pub body: MessageBody,
    /// Set on messages this account sent; `None` on received and system messages.
    #[serde(default)]
    pub delivery: Option<DeliveryStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub account: AccountId,
    pub username: Option<String>,
    pub devices: u32,
}

// ---- Communities -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommunitySummary {
    pub id: CommunityId,
    pub name: String,
    pub member_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChannelKind {
    Text,
    Voice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Channel {
    pub id: ChannelId,
    pub community: CommunityId,
    pub name: String,
    pub kind: ChannelKind,
    /// Private channels are separate MLS groups.
    pub private: bool,
}

// ---- Files ------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransferState {
    Queued,
    Active,
    Paused,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transfer {
    pub id: TransferId,
    pub name: String,
    pub size: u64,
    pub transferred: u64,
    pub direction: TransferDirection,
    pub state: TransferState,
}

// ---- Calls and streaming -------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallInfo {
    pub id: CallId,
    pub participants: Vec<AccountId>,
    pub relayed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StreamSource {
    Screen,
    Window,
    Camera,
}

/// One simulcast layer a viewer can pick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualityLayer {
    pub label: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub kbps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamInfo {
    pub id: StreamId,
    pub channel: ChannelId,
    pub streamer: AccountId,
    pub layers: Vec<QualityLayer>,
}

// ---- Settings ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    /// Delivery server address, `sotto://host:port`, optionally with `#<key pin>`.
    /// Self-hosters point this at their own server.
    pub server_url: String,
    /// Off by default: when on, the sender's device fetches previews itself.
    pub link_previews: bool,
    /// Route 1:1 calls through the relay so the other person never sees your IP.
    pub always_relay_calls: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            // No hosted server yet: milestone 3 runs one locally (`sotto-server`).
            server_url: "sotto://127.0.0.1:8787".to_owned(),
            link_previews: false,
            always_relay_calls: false,
        }
    }
}

// ---- Events -----------------------------------------------------------------------

/// Pushed to UIs through [`Core::subscribe`](crate::Core::subscribe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "type")]
pub enum CoreEvent {
    MessageReceived {
        message: Message,
    },
    /// A message's delivery status changed (receipt arrived, send failed, retried).
    MessageUpdated {
        message: Message,
    },
    /// The connection to the delivery server came up or dropped. `detail` says why it
    /// dropped, in words a UI can show.
    ConnectionChanged {
        connected: bool,
        detail: Option<String>,
    },
    ConversationChanged {
        id: ConversationId,
    },
    /// A conversation went away: you declined a request or left a group.
    ConversationRemoved {
        id: ConversationId,
    },
    /// A friend request arrived or was answered, or a contact's details changed.
    ContactsChanged,
    TransferProgress {
        transfer: Transfer,
    },
    /// Key transparency found a device or key change you didn't make.
    TrustWarning {
        text: String,
    },
}
