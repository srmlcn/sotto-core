//! `sotto-core`: the one API every Sotto UI talks to.
//!
//! Milestone 1 ships the whole surface as stubs. Each call returns
//! [`CoreError::NotImplemented`] naming the feature and milestone that will deliver it,
//! and [`Core::features`] reports the status of every planned feature so the app's
//! Project status screen is always accurate.
//!
//! All cryptography will live in the client crates behind this facade. The public types
//! carry no key material except [`types::NewIdentity`], which serializes the recovery
//! phrase so the UI can show it once. Secret-bearing types redact `Debug`.

mod core;
mod error;
mod features;
pub mod types;

pub use crate::core::{Core, CoreConfig};
pub use crate::error::{CoreError, Result};
pub use crate::features::{all_features, Feature, FeatureInfo, FeatureStatus, Phase};
