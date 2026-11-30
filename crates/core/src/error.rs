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

    /// The feature this error is about, when it is a `NotImplemented`.
    pub fn unimplemented_feature(&self) -> Option<Feature> {
        match self {
            Self::NotImplemented { feature, .. } => Some(*feature),
            _ => None,
        }
    }
}

pub type Result<T, E = CoreError> = std::result::Result<T, E>;
