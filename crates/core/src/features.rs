//! The feature registry: the single source of truth for what Sotto can do today.
//!
//! The desktop app's Project status screen renders this list as-is, so the UI never
//! hard-codes progress. When a milestone lands, its features move from `Stub` to
//! `Working` here, and to `Verified` once an automated trust check proves the claim.

use serde::{Deserialize, Serialize};

/// How far along a feature is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FeatureStatus {
    /// No API surface yet.
    NotStarted,
    /// The API exists and the UI is wired to it, but every call returns
    /// [`CoreError::NotImplemented`](crate::CoreError::NotImplemented).
    Stub,
    /// Real implementation behind the API.
    Working,
    /// Working, and an automated check proves the trust claim it makes.
    Verified,
}

impl FeatureStatus {
    /// Human-readable label used by the status screen.
    pub fn label(self) -> &'static str {
        match self {
            Self::NotStarted => "Not started",
            Self::Stub => "Stub",
            Self::Working => "Working",
            Self::Verified => "Verified",
        }
    }
}

/// Product phase from the spec's feature breakdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Mvp,
    V1,
    Later,
}

/// Every planned feature. The `id` strings are stable and appear in errors sent to UIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "&'static str", try_from = "String")]
pub enum Feature {
    ProjectStatus,
    RecoveryPhrase,
    HardwareDeviceKeys,
    AnonymousAccount,
    LocalStorage,
    KeyTransparency,
    DirectMessages,
    Groups,
    SealedSender,
    OfflineQueue,
    EncryptedFiles,
    ReproducibleBuilds,
    MultiDevice,
    Calls,
    Communities,
    VoiceChannels,
    Streaming,
    MessageExtras,
    DisappearingMessages,
    HistoryBackup,
    MobilePush,
    SelfHosting,
    TransparencyReport,
    RemoteAttestation,
    LargeCommunities,
}

/// Static description of one feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeatureInfo {
    pub id: Feature,
    pub name: &'static str,
    pub description: &'static str,
    pub phase: Phase,
    /// Roadmap milestone that delivers it (1-based), if it is on the roadmap.
    pub milestone: Option<u8>,
    pub status: FeatureStatus,
}

macro_rules! registry {
    ($( $id:ident => $str:literal, $name:literal, $phase:ident, $ms:expr, $status:ident, $desc:literal; )*) => {
        impl Feature {
            /// Every feature, in roadmap order.
            pub const ALL: &'static [Feature] = &[$(Feature::$id),*];

            /// Stable identifier, e.g. `"messaging.dm"`.
            pub fn id(self) -> &'static str {
                match self { $(Feature::$id => $str),* }
            }

            /// Static description, including current status.
            pub fn info(self) -> FeatureInfo {
                match self {
                    $(Feature::$id => FeatureInfo {
                        id: Feature::$id,
                        name: $name,
                        description: $desc,
                        phase: Phase::$phase,
                        milestone: $ms,
                        status: FeatureStatus::$status,
                    }),*
                }
            }
        }
    };
}

registry! {
    ProjectStatus        => "app.project-status",     "Project status",                 Mvp,   Some(1),  Working,
        "This screen: every feature and its status, read from sotto-core.";
    RecoveryPhrase       => "identity.recovery",      "Recovery phrase + root identity", Mvp,  Some(2),  Working,
        "24-word phrase generated on first launch; restores your identity anywhere.";
    HardwareDeviceKeys   => "identity.device-keys",   "Hardware device keys",           Mvp,   Some(2),  Stub,
        "P-256 device keys in Secure Enclave / TPM / StrongBox, unlocked by biometrics or PIN. Until then, keys are sealed with a passphrase (Argon2id).";
    AnonymousAccount     => "identity.anonymous",     "Anonymous account",              Mvp,   Some(2),  Working,
        "Account is a public key; no phone number or email. Usernames are registered in the key transparency log.";
    LocalStorage         => "storage.local-db",       "Encrypted local database",       Mvp,   Some(3),  Working,
        "Messages, settings and MLS state, encrypted on disk with this device's local key (XChaCha20-Poly1305).";
    DirectMessages       => "messaging.dm",           "Direct messages",                Mvp,   Some(3),  Working,
        "MLS-encrypted DMs (2-member groups) through the delivery service, with encrypted delivery receipts.";
    KeyTransparency      => "trust.key-transparency", "Key transparency",               Mvp,   Some(4),  Working,
        "Append-only key log of every device and username, with client proof checks, log gossip between contacts and self-monitoring; a swapped key shows a warning.";
    Groups               => "messaging.groups",       "Friends and groups (up to 10)",  Mvp,   Some(5),  Working,
        "Friend requests; MLS groups of up to ten friends that any member can rename or add to, and anyone can leave. Nobody can remove anyone.";
    SealedSender         => "delivery.sealed-sender", "Sealed sender",                  Mvp,   Some(5),  Working,
        "Messages carry no sender on the outside; the server can't name who sent them. Only friend requests are sent signed in.";
    OfflineQueue         => "delivery.offline-queue", "Offline queue",                  Mvp,   Some(5),  Working,
        "Ciphertext held per device mailbox until fetched or 30 days; offline members catch up on group changes and messages.";
    EncryptedFiles       => "files.transfer",         "Encrypted files",                Mvp,   Some(6),  Stub,
        "Large, resumable files; the server stores ciphertext and sees only sizes.";
    Calls                => "media.calls",            "Voice and video calls",          V1,    Some(7),  Stub,
        "1:1 calls, P2P when possible, relay otherwise; E2EE media frames.";
    VoiceChannels        => "media.voice-channels",   "Voice channels",                 V1,    Some(7),  Stub,
        "SFU forwards encrypted frames it cannot decode.";
    Communities          => "community.core",         "Communities",                    V1,    Some(8),  Stub,
        "Channels, roles, invites and private channels with encrypted community state.";
    Streaming            => "media.streaming",        "Screen share and streaming",     V1,    Some(9),  Stub,
        "Simulcast layers up to Source; each viewer picks a quality.";
    ReproducibleBuilds   => "trust.reproducible",     "Reproducible builds",            Mvp,   Some(10), NotStarted,
        "Published build instructions and hashes for every client release.";
    MobilePush           => "delivery.push",          "Mobile push",                    V1,    Some(10), NotStarted,
        "Content-free wake-ups via APNs / FCM.";
    TransparencyReport   => "trust.report",           "Transparency report + audit",    V1,    Some(10), NotStarted,
        "Published audit and government-request responses before public launch.";
    MultiDevice          => "identity.multi-device",  "Multi-device linking",           V1,    None,     Stub,
        "Each device is its own MLS member, shown to contacts; revoke from any device.";
    MessageExtras        => "messaging.extras",       "Replies, reactions, edits",      V1,    None,     Stub,
        "Replies, threads, reactions, mentions, edits and deletes as encrypted messages.";
    DisappearingMessages => "messaging.disappearing", "Disappearing messages",          V1,    None,     Stub,
        "Timers enforced by clients.";
    HistoryBackup        => "storage.history-backup", "Encrypted history backup",       V1,    None,     Stub,
        "History for new devices, encrypted with a key only your devices hold.";
    SelfHosting          => "server.self-hosting",    "Self-hosted server package",     V1,    None,     Working,
        "Point the app at any Sotto server. The server is one binary today; a Docker package comes later.";
    RemoteAttestation    => "trust.attestation",      "Remote attestation",             Later, None,     NotStarted,
        "Proves the delivery service runs the published code.";
    LargeCommunities     => "community.large",        "Large communities (1,000+)",     Later, None,     NotStarted,
        "MLS commit batching for very large groups.";
}

impl From<Feature> for &'static str {
    fn from(f: Feature) -> Self {
        f.id()
    }
}

impl TryFrom<String> for Feature {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Feature::ALL
            .iter()
            .copied()
            .find(|f| f.id() == s)
            .ok_or_else(|| format!("unknown feature id `{s}`"))
    }
}

impl std::fmt::Display for Feature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// The whole registry, in roadmap order.
pub fn all_features() -> Vec<FeatureInfo> {
    Feature::ALL.iter().map(|f| f.info()).collect()
}
