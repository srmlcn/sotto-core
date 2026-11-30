//! `sotto-core`: the one API every Sotto UI talks to.
//!
//! Milestone 1 shipped the whole surface as stubs; milestone 2 made identity real
//! (recovery phrase, root identity, device key and certificate, passphrase-sealed vault).
//! Every call that is still a stub returns [`CoreError::NotImplemented`] naming the
//! feature and milestone that will deliver it, and [`Core::features`] reports the status
//! of every planned feature so the app always shows where things stand.
//!
//! All cryptography lives in the client crates behind this facade (`sotto-identity`
//! today). The public types
//! carry no key material except [`types::NewIdentity`], which serializes the recovery
//! phrase so the UI can show it once. Secret-bearing types redact `Debug`.

mod core;
mod error;
mod features;
pub mod types;

pub use crate::core::{Core, CoreConfig, MIN_PASSPHRASE_CHARS};
pub use crate::error::{CoreError, Result};
pub use crate::features::{all_features, Feature, FeatureInfo, FeatureStatus, Phase};
pub use sotto_identity::vault::KdfCost;
