use serde::Serialize;

use crate::features::Feature;

/// Errors returned by the facade. Serializes to a tagged object so UIs can branch on
/// `kind` without parsing messages.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CoreError {
    /// The feature behind this call hasn't been built yet. UIs show this as an alert.
    #[error("{operation} is not implemented yet ({feature_name}, milestone {})", milestone_label(*.milestone))]
    NotImplemented {
        feature: Feature,
        feature_name: &'static str,
        operation: &'static str,
        milestone: Option<u8>,
    },
    /// The caller passed something the core refuses before doing any work.
    #[error("invalid input: {message}")]
    InvalidInput { message: String },
    /// The passphrase didn't unlock this device's identity.
    #[error("wrong passphrase")]
    WrongPassphrase,
    /// The call doesn't fit the current state, e.g. reading the profile while locked or
    /// creating an identity on a device that already has one.
    #[error("{message}")]
    InvalidState { message: String },
    /// Reading or writing local data failed, or the identity file is damaged.
    #[error("storage error: {message}")]
    Storage { message: String },
    /// Key transparency caught the server in a lie, or something about a contact's
    /// keys doesn't check out. UIs show it as a warning, never as a plain failure.
    #[error("{message}")]
    Trust { message: String },
    /// The delivery server couldn't be reached or refused the request.
    #[error("network error: {message}")]
    Network { message: String },
}

fn milestone_label(m: Option<u8>) -> String {
    m.map_or_else(|| "not yet scheduled".to_owned(), |m| m.to_string())
}

impl CoreError {
    pub fn not_implemented(feature: Feature, operation: &'static str) -> Self {
        let info = feature.info();
        Self::NotImplemented {
            feature,
            feature_name: info.name,
            operation,
            milestone: info.milestone,
        }
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::InvalidInput {
            message: message.into(),
        }
    }

    pub fn invalid_state(message: impl Into<String>) -> Self {
        Self::InvalidState {
            message: message.into(),
        }
    }

    pub fn storage(message: impl Into<String>) -> Self {
        Self::Storage {
            message: message.into(),
        }
    }

    pub fn trust(message: impl Into<String>) -> Self {
        Self::Trust {
            message: message.into(),
        }
    }

    pub fn network(message: impl Into<String>) -> Self {
        Self::Network {
            message: message.into(),
        }
    }

    /// The feature this error is about, when it is a `NotImplemented`.
    pub fn unimplemented_feature(&self) -> Option<Feature> {
        match self {
            Self::NotImplemented { feature, .. } => Some(*feature),
            _ => None,
        }
    }
}

impl From<sotto_identity::Error> for CoreError {
    fn from(e: sotto_identity::Error) -> Self {
        use sotto_identity::Error as E;
        match e {
            E::InvalidPhrase(m) => Self::invalid_input(m),
            E::WrongPassphrase => Self::WrongPassphrase,
            E::VaultExists => {
                Self::invalid_state("this device already has an identity; remove it first")
            }
            E::CorruptVault(_) | E::Io(_) | E::BadCertificate(_) | E::Random(_) => {
                Self::storage(e.to_string())
            }
        }
    }
}

pub type Result<T, E = CoreError> = std::result::Result<T, E>;
