use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::device::{DeviceCertificate, DevicePublicKey};

/// HKDF salt and info for phrase → root key. Frozen: changing either changes everyone's
/// identity.
const ROOT_SALT: &[u8] = b"sotto/root-identity/v1";
const ROOT_INFO: &[u8] = b"ed25519 signing key";

/// Iterations for the safety number hash (the same work factor Signal uses).
const SAFETY_ITERATIONS: usize = 5200;

/// The root identity key. Exists only in memory, only while certifying a device.
pub struct RootKey(SigningKey);

impl RootKey {
    /// `seed` is the 64-byte BIP-39 seed (PBKDF2 of the phrase, empty passphrase).
    pub(crate) fn from_bip39_seed(seed: &[u8; 64]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(ROOT_SALT), seed);
        let mut sk = Zeroizing::new([0u8; 32]);
        hk.expand(ROOT_INFO, sk.as_mut())
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        Self(SigningKey::from_bytes(&sk))
    }

    pub fn public(&self) -> RootPublicKey {
        RootPublicKey(self.0.verifying_key().to_bytes())
    }

    /// Signs "this device key belongs to this identity".
    pub fn certify(&self, device: &DevicePublicKey, issued_at_ms: u64) -> DeviceCertificate {
        let account_key = self.public();
        let msg = DeviceCertificate::signed_bytes(&account_key, device, issued_at_ms);
        let signature = self.0.sign(&msg).to_bytes();
        DeviceCertificate {
            account_key,
            device_key: device.clone(),
            issued_at_ms,
            signature: signature.to_vec(),
        }
    }
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("RootKey").field(&self.public()).finish()
    }
}

/// The root identity public key. An account *is* this key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RootPublicKey(pub(crate) [u8; 32]);

impl RootPublicKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn verifying_key(&self) -> Result<VerifyingKey, String> {
        VerifyingKey::from_bytes(&self.0).map_err(|e| e.to_string())
    }

    /// The account ID: the public key in lowercase base32 (52 characters).
    pub fn account_id(&self) -> String {
        crate::base32(&self.0)
    }

    /// Parses an account ID back into a key.
    pub fn from_account_id(s: &str) -> Option<Self> {
        let bytes = data_encoding::BASE32_NOPAD
            .decode(s.trim().to_ascii_uppercase().as_bytes())
            .ok()?;
        let key: [u8; 32] = bytes.try_into().ok()?;
        VerifyingKey::from_bytes(&key).ok()?;
        Some(Self(key))
    }

    /// This identity's half of a safety number: 30 digits in six groups of five, from an
    /// iterated SHA-512 of the root key. Comparing two people's halves in person confirms
    /// neither key was swapped. Adding a device doesn't change it.
    pub fn safety_number(&self) -> String {
        let mut digest = {
            let mut h = Sha512::new();
            h.update(b"sotto/safety-number/v1");
            h.update(self.0);
            h.update(self.0);
            h.finalize()
        };
        for _ in 1..SAFETY_ITERATIONS {
            let mut h = Sha512::new();
            h.update(digest);
            h.update(self.0);
            digest = h.finalize();
        }
        digest[..30]
            .chunks(5)
            .map(|c| {
                let n = c.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
                format!("{:05}", n % 100_000)
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A short fingerprint for logs and the UI (first 12 base32 chars of a hash).
    pub fn short(&self) -> String {
        crate::base32(&Sha256::digest(self.0)[..8])[..12].to_owned()
    }
}

impl std::fmt::Debug for RootPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RootPublicKey({})", self.account_id())
    }
}

impl From<RootPublicKey> for String {
    fn from(k: RootPublicKey) -> Self {
        k.account_id()
    }
}

impl TryFrom<String> for RootPublicKey {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Self::from_account_id(&s).ok_or_else(|| "not a Sotto account ID".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use crate::RecoveryPhrase;

    /// BIP-39's 24-word all-zero-entropy test vector.
    const ZERO_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon art";

    /// Pins the phrase → identity derivation. If this changes, every existing user's
    /// phrase restores a *different* account. Never update these values casually. They
    /// were cross-checked against an independent implementation (Python `hashlib` PBKDF2
    /// + `cryptography` HKDF and Ed25519).
    #[test]
    fn derivation_is_frozen() {
        let p = RecoveryPhrase::from_words(&[ZERO_PHRASE]).unwrap();
        let k = p.root_key().public();
        assert_eq!(k.account_id(), FROZEN_ACCOUNT_ID);
        assert_eq!(k.safety_number(), FROZEN_SAFETY_NUMBER);
    }

    const FROZEN_ACCOUNT_ID: &str = "m64d7r2ryxenooz2e5fd37fi4fzc6l5fpgwuyglsdqjgkln5ko5q";
    const FROZEN_SAFETY_NUMBER: &str = "69307 43244 58195 78515 14465 31641";

    #[test]
    fn same_words_same_identity_different_words_different_identity() {
        let a = RecoveryPhrase::generate().unwrap();
        let again = RecoveryPhrase::from_words(&a.words()).unwrap();
        assert_eq!(a.root_key().public(), again.root_key().public());
        let b = RecoveryPhrase::generate().unwrap();
        assert_ne!(a.root_key().public(), b.root_key().public());
    }

    #[test]
    fn account_id_round_trips_and_is_case_insensitive() {
        let k = RecoveryPhrase::generate().unwrap().root_key().public();
        let id = k.account_id();
        assert_eq!(id.len(), 52);
        assert_eq!(super::RootPublicKey::from_account_id(&id), Some(k));
        assert_eq!(
            super::RootPublicKey::from_account_id(&id.to_uppercase()),
            Some(k)
        );
        assert_eq!(super::RootPublicKey::from_account_id("nope"), None);
    }

    #[test]
    fn safety_number_shape() {
        let n = RecoveryPhrase::generate()
            .unwrap()
            .root_key()
            .public()
            .safety_number();
        let groups: Vec<_> = n.split(' ').collect();
        assert_eq!(groups.len(), 6);
        assert!(groups
            .iter()
            .all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit())));
    }
}
