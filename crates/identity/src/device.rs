use ed25519_dalek::Signature;
use p256::ecdsa::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::root::RootPublicKey;

/// Domain separator for device certificate signatures. Frozen.
const CERT_CONTEXT: &[u8] = b"sotto/device-certificate/v1";

/// This device's P-256 key. In the passphrase tier it lives in the vault; hardware tiers
/// will keep it inside the keystore and never expose the scalar.
#[derive(Clone)]
pub struct DeviceKey(SigningKey);

impl DeviceKey {
    pub fn generate() -> Result<Self> {
        // A uniformly random 32-byte string is a valid scalar with probability
        // 1 - 2^-32; retry on the rare miss.
        for _ in 0..8 {
            let mut bytes = Zeroizing::new([0u8; 32]);
            crate::random(bytes.as_mut())?;
            if let Ok(k) = SigningKey::from_slice(bytes.as_ref()) {
                return Ok(Self(k));
            }
        }
        Err(Error::Random("could not draw a valid P-256 scalar".into()))
    }

    pub fn public(&self) -> DevicePublicKey {
        DevicePublicKey(
            VerifyingKey::from(&self.0)
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        )
    }

    /// Signs `message` with ECDSA P-256 / SHA-256 and returns the DER-encoded signature
    /// (the encoding MLS and the delivery service expect). Callers prefix their own
    /// domain separator so a signature for one purpose can't be replayed for another.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::Signature = self.0.sign(message);
        sig.to_der().as_bytes().to_vec()
    }

    pub(crate) fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_bytes().to_vec())
    }

    pub(crate) fn from_secret_bytes(b: &[u8]) -> Result<Self> {
        SigningKey::from_slice(b)
            .map(Self)
            .map_err(|_| Error::CorruptVault("device key is not a valid P-256 scalar".into()))
    }
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("DeviceKey")
            .field(&self.public().id())
            .finish()
    }
}

/// A device public key: SEC1 compressed P-256 point (33 bytes).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DevicePublicKey(Vec<u8>);

impl DevicePublicKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The same key as an uncompressed SEC1 point (65 bytes), the form MLS leaf nodes use.
    pub fn to_uncompressed(&self) -> Vec<u8> {
        VerifyingKey::from_sec1_bytes(&self.0)
            .expect("checked on construction")
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    /// Whether `sec1` (compressed or uncompressed) is this same public key.
    pub fn matches_sec1(&self, sec1: &[u8]) -> bool {
        match (
            VerifyingKey::from_sec1_bytes(&self.0),
            VerifyingKey::from_sec1_bytes(sec1),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    /// Checks a DER-encoded ECDSA P-256 / SHA-256 signature by this key over `message`.
    pub fn verify(&self, message: &[u8], der_signature: &[u8]) -> bool {
        use p256::ecdsa::signature::Verifier;
        let (Ok(key), Ok(sig)) = (
            VerifyingKey::from_sec1_bytes(&self.0),
            p256::ecdsa::Signature::from_der(der_signature),
        ) else {
            return false;
        };
        key.verify(message, &sig).is_ok()
    }

    /// Device ID: base32 of the first 10 bytes of SHA-256 of the key (16 characters).
    pub fn id(&self) -> String {
        crate::base32(&Sha256::digest(&self.0)[..10])
    }
}

impl std::fmt::Debug for DevicePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DevicePublicKey({})", self.id())
    }
}

impl From<DevicePublicKey> for String {
    fn from(k: DevicePublicKey) -> Self {
        crate::base32(&k.0)
    }
}

impl TryFrom<String> for DevicePublicKey {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let bytes = data_encoding::BASE32_NOPAD
            .decode(s.to_ascii_uppercase().as_bytes())
            .map_err(|e| e.to_string())?;
        VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| "not a P-256 public key".to_owned())?;
        Ok(Self(bytes))
    }
}

/// "Device key D belongs to identity A", signed by A's root key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCertificate {
    pub account_key: RootPublicKey,
    pub device_key: DevicePublicKey,
    pub issued_at_ms: u64,
    #[serde(with = "b32")]
    pub signature: Vec<u8>,
}

impl DeviceCertificate {
    /// The exact bytes the root key signs. Frozen: context, account key, then the
    /// length-prefixed device key, then the big-endian issue time.
    pub(crate) fn signed_bytes(
        account: &RootPublicKey,
        device: &DevicePublicKey,
        issued_at_ms: u64,
    ) -> Vec<u8> {
        let dk = device.as_bytes();
        let mut m = Vec::with_capacity(CERT_CONTEXT.len() + 32 + 1 + dk.len() + 8);
        m.extend_from_slice(CERT_CONTEXT);
        m.extend_from_slice(account.as_bytes());
        m.push(u8::try_from(dk.len()).expect("device keys are 33 bytes"));
        m.extend_from_slice(dk);
        m.extend_from_slice(&issued_at_ms.to_be_bytes());
        m
    }

    /// Checks the root key's signature (strict Ed25519 verification).
    pub fn verify(&self) -> Result<()> {
        let vk = self
            .account_key
            .verifying_key()
            .map_err(Error::BadCertificate)?;
        let sig = Signature::from_slice(&self.signature)
            .map_err(|e| Error::BadCertificate(e.to_string()))?;
        let msg = Self::signed_bytes(&self.account_key, &self.device_key, self.issued_at_ms);
        vk.verify_strict(&msg, &sig)
            .map_err(|e| Error::BadCertificate(e.to_string()))
    }
}

mod b32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::base32(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        data_encoding::BASE32_NOPAD
            .decode(s.to_ascii_uppercase().as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecoveryPhrase;

    fn cert() -> DeviceCertificate {
        let root = RecoveryPhrase::generate().unwrap().root_key();
        let dev = DeviceKey::generate().unwrap();
        root.certify(&dev.public(), 1_700_000_000_000)
    }

    #[test]
    fn certificate_verifies_and_survives_serde() {
        let c = cert();
        c.verify().unwrap();
        let json = serde_json::to_string(&c).unwrap();
        let back: DeviceCertificate = serde_json::from_str(&json).unwrap();
        assert_eq!(back, c);
        back.verify().unwrap();
    }

    #[test]
    fn tampered_certificates_fail() {
        let c = cert();

        let mut t = c.clone();
        t.issued_at_ms += 1;
        assert!(t.verify().is_err());

        let mut t = c.clone();
        t.device_key = DeviceKey::generate().unwrap().public();
        assert!(t.verify().is_err());

        let mut t = c.clone();
        t.account_key = RecoveryPhrase::generate().unwrap().root_key().public();
        assert!(t.verify().is_err());

        let mut t = c;
        t.signature[0] ^= 1;
        assert!(t.verify().is_err());
    }

    #[test]
    fn device_key_round_trips_through_secret_bytes() {
        let k = DeviceKey::generate().unwrap();
        let back = DeviceKey::from_secret_bytes(&k.to_secret_bytes()).unwrap();
        assert_eq!(back.public(), k.public());
        assert_eq!(k.public().as_bytes().len(), 33);
        assert_eq!(k.public().id().len(), 16);
    }

    #[test]
    fn signatures_verify_and_key_forms_match() {
        use p256::ecdsa::signature::Verifier;
        let k = DeviceKey::generate().unwrap();
        let sig = k.sign(b"hello");
        let vk = VerifyingKey::from_sec1_bytes(k.public().as_bytes()).unwrap();
        let sig = p256::ecdsa::Signature::from_der(&sig).unwrap();
        vk.verify(b"hello", &sig).unwrap();
        assert!(vk.verify(b"hellO", &sig).is_err());
        let full = k.public().to_uncompressed();
        assert_eq!(full.len(), 65);
        assert!(k.public().matches_sec1(&full));
        assert!(!DeviceKey::generate().unwrap().public().matches_sec1(&full));
    }
}
