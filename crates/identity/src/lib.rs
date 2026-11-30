//! `sotto-identity`: the keys that make up a Sotto identity, and the vault that keeps a
//! device's share of them on disk.
//!
//! - [`RecoveryPhrase`]: 24 BIP-39 words (256 bits of entropy). The only backup of the
//!   root identity. Never written to disk by this crate.
//! - [`RootKey`]: Ed25519, derived deterministically from the phrase. It signs device
//!   certificates and is dropped right after; devices never store it.
//! - [`DeviceKey`]: P-256, one per device, generated fresh on every create or restore.
//! - [`DeviceCertificate`]: the root key's signature over "this device key belongs to
//!   this identity". Contacts will verify this chain once messaging lands.
//! - [`vault`]: the device key, certificate and a random local database key, encrypted
//!   under a key derived from the user's passphrase with Argon2id.
//!
//! The derivation from phrase to root key is a frozen format: changing it would give
//! every user a different identity for the same words. A known-answer test pins it.

mod device;
mod error;
mod phrase;
mod root;
mod secret;
pub mod vault;

pub use device::{DeviceCertificate, DeviceKey, DevicePublicKey};
pub use error::{Error, Result};
pub use phrase::{RecoveryPhrase, PHRASE_WORDS};
pub use root::{RootKey, RootPublicKey};
pub use secret::Passphrase;

/// Lowercase RFC 4648 base32 without padding: copyable, case-insensitive, no `0/O` or `1/l`
/// confusion in the alphabet.
pub(crate) fn base32(bytes: &[u8]) -> String {
    data_encoding::BASE32_NOPAD
        .encode(bytes)
        .to_ascii_lowercase()
}

/// Fills `buf` from the operating system's CSPRNG.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    random(buf)
}

pub(crate) fn random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|e| Error::Random(e.to_string()))
}
