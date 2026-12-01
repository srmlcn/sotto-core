//! The vault: this device's identity material, encrypted at rest.
//!
//! Layout (JSON, one file):
//!
//! ```text
//! header   { format, version, protection, kdf { algorithm, memoryKib, iterations, lanes, salt } }
//! wrappedKey   XChaCha20-Poly1305( KEK, localKey )     KEK = Argon2id(passphrase, salt)
//! contents     XChaCha20-Poly1305( localKey, VaultContents )
//! ```
//!
//! The header is the associated data of both ciphertexts, so editing the KDF parameters
//! or protection tier makes the vault fail to open instead of silently weakening it. The
//! random `localKey` is the "local database key" from the spec: the encrypted database
//! will use it too, and changing the passphrase only re-wraps it.
//!
//! What is *not* in here: the recovery phrase and the root private key. A stolen,
//! decrypted vault lets an attacker act as this one device until it is revoked, but never
//! lets them certify new devices.

use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::device::{DeviceCertificate, DeviceKey};
use crate::error::{Error, Result};
use crate::root::RootPublicKey;
use crate::secret::Passphrase;

const FORMAT: &str = "sotto-vault";
const VERSION: u32 = 1;

/// Argon2id cost. The defaults follow RFC 9106's second recommended option (64 MiB, 3
/// passes), which takes well under a second on a desktop in release builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfCost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl Default for KdfCost {
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            lanes: 1,
        }
    }
}

impl KdfCost {
    /// Refuses absurd parameters read from disk: too weak to protect anything, or so large
    /// that opening the file would exhaust memory.
    fn check(&self) -> Result<()> {
        let ok = (8 * 1024..=1024 * 1024).contains(&self.memory_kib)
            && (1..=16).contains(&self.iterations)
            && (1..=16).contains(&self.lanes);
        if ok {
            Ok(())
        } else {
            Err(Error::CorruptVault(
                "unsupported key derivation settings".into(),
            ))
        }
    }
}

/// Decrypted vault contents. Secret fields are wiped on drop.
#[derive(Debug, Clone)]
pub struct VaultContents {
    pub account_key: RootPublicKey,
    pub device_key: DeviceKey,
    pub certificate: DeviceCertificate,
    pub device_name: String,
    pub created_at_ms: u64,
}

/// The local database key, unwrapped. Wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LocalKey([u8; 32]);

impl LocalKey {
    fn generate() -> Result<Self> {
        let mut k = [0u8; 32];
        crate::random(&mut k)?;
        Ok(Self(k))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encrypts local data (the message database) with XChaCha20-Poly1305 under this
    /// key: a random 24-byte nonce followed by the ciphertext. `aad` binds the bytes
    /// to their purpose so one file can't be swapped in for another.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let s = seal(&self.0, aad, plaintext)?;
        let mut out = s.nonce;
        out.extend_from_slice(&s.ciphertext);
        Ok(out)
    }

    /// Reverses [`LocalKey::encrypt`]. `None` if the bytes were changed, belong to
    /// another key or were encrypted for another purpose.
    pub fn decrypt(&self, aad: &[u8], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if data.len() < 24 {
            return None;
        }
        let (nonce, ciphertext) = data.split_at(24);
        open_sealed(
            &self.0,
            aad,
            &Sealed {
                nonce: nonce.to_vec(),
                ciphertext: ciphertext.to_vec(),
            },
        )
    }
}

impl std::fmt::Debug for LocalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalKey(<redacted>)")
    }
}

// ---- On-disk format ------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Header {
    format: String,
    version: u32,
    /// Only `"passphrase"` exists today; hardware tiers will add their own.
    protection: String,
    kdf: Kdf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Kdf {
    algorithm: String,
    #[serde(flatten)]
    cost: KdfCost,
    #[serde(with = "b64")]
    salt: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sealed {
    #[serde(with = "b64")]
    nonce: Vec<u8>,
    #[serde(with = "b64")]
    ciphertext: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultFile {
    header: Header,
    wrapped_key: Sealed,
    contents: Sealed,
}

/// Plaintext of `contents`. Kept separate from [`VaultContents`] so the secret scalar
/// only ever sits in a zeroizing buffer.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ContentsWire {
    #[zeroize(skip)]
    account_key: RootPublicKey,
    #[serde(with = "b64")]
    device_secret: Vec<u8>,
    #[zeroize(skip)]
    certificate: DeviceCertificate,
    device_name: String,
    created_at_ms: u64,
}

fn kek(passphrase: &Passphrase, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(
        kdf.cost.memory_kib,
        kdf.cost.iterations,
        kdf.cost.lanes,
        Some(32),
    )
    .map_err(|e| Error::CorruptVault(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.expose().as_bytes(), &kdf.salt, out.as_mut())
        .map_err(|e| Error::CorruptVault(e.to_string()))?;
    Ok(out)
}

fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
    let mut nonce = [0u8; 24];
    crate::random(&mut nonce)?;
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Random("encryption failed".into()))?;
    Ok(Sealed {
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

fn open_sealed(key: &[u8; 32], aad: &[u8], s: &Sealed) -> Option<Zeroizing<Vec<u8>>> {
    if s.nonce.len() != 24 {
        return None;
    }
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&s.nonce),
            Payload {
                msg: &s.ciphertext,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

fn aad(h: &Header) -> Vec<u8> {
    serde_json::to_vec(h).expect("header serializes")
}

/// Encrypts `contents` under `passphrase` and returns the file bytes, plus the new
/// local key so the caller can open the local database without deriving it again.
pub fn seal_with_passphrase(
    contents: &VaultContents,
    passphrase: &Passphrase,
    cost: KdfCost,
) -> Result<(Vec<u8>, LocalKey)> {
    cost.check()?;
    let mut salt = vec![0u8; 16];
    crate::random(&mut salt)?;
    let header = Header {
        format: FORMAT.into(),
        version: VERSION,
        protection: "passphrase".into(),
        kdf: Kdf {
            algorithm: "argon2id".into(),
            cost,
            salt,
        },
    };
    let ad = aad(&header);
    let local = LocalKey::generate()?;
    let wrapped_key = {
        let k = kek(passphrase, &header.kdf)?;
        seal(&k, &ad, &local.0)?
    };

    let wire = ContentsWire {
        account_key: contents.account_key,
        device_secret: contents.device_key.to_secret_bytes().to_vec(),
        certificate: contents.certificate.clone(),
        device_name: contents.device_name.clone(),
        created_at_ms: contents.created_at_ms,
    };
    let plain = Zeroizing::new(serde_json::to_vec(&wire).expect("contents serialize"));
    let sealed = seal(&local.0, &ad, &plain)?;

    let file = VaultFile {
        header,
        wrapped_key,
        contents: sealed,
    };
    Ok((
        serde_json::to_vec_pretty(&file).expect("vault serializes"),
        local,
    ))
}

/// Decrypts vault bytes with `passphrase`.
pub fn open_with_passphrase(
    bytes: &[u8],
    passphrase: &Passphrase,
) -> Result<(VaultContents, LocalKey)> {
    let file: VaultFile =
        serde_json::from_slice(bytes).map_err(|e| Error::CorruptVault(e.to_string()))?;
    let h = &file.header;
    if h.format != FORMAT || h.version != VERSION {
        return Err(Error::CorruptVault(format!(
            "unknown format {} v{}",
            h.format, h.version
        )));
    }
    if h.protection != "passphrase" || h.kdf.algorithm != "argon2id" {
        return Err(Error::CorruptVault(format!(
            "unsupported protection {}",
            h.protection
        )));
    }
    h.kdf.cost.check()?;
    let ad = aad(h);

    let local_bytes = {
        let k = kek(passphrase, &h.kdf)?;
        open_sealed(&k, &ad, &file.wrapped_key)
    }
    .ok_or(Error::WrongPassphrase)?;
    let local: [u8; 32] = local_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::CorruptVault("local key has the wrong length".into()))?;
    let local = LocalKey(local);

    let plain = open_sealed(&local.0, &ad, &file.contents)
        .ok_or_else(|| Error::CorruptVault("contents do not decrypt".into()))?;
    let wire: ContentsWire =
        serde_json::from_slice(&plain).map_err(|e| Error::CorruptVault(e.to_string()))?;
    let device_key = DeviceKey::from_secret_bytes(&wire.device_secret)?;

    // The vault must describe a coherent identity: the certificate verifies, and binds
    // this exact device key to this exact account.
    wire.certificate
        .verify()
        .map_err(|e| Error::CorruptVault(e.to_string()))?;
    if wire.certificate.account_key != wire.account_key
        || wire.certificate.device_key != device_key.public()
    {
        return Err(Error::CorruptVault(
            "certificate does not match this device".into(),
        ));
    }

    let contents = VaultContents {
        account_key: wire.account_key,
        device_key,
        certificate: wire.certificate.clone(),
        device_name: wire.device_name.clone(),
        created_at_ms: wire.created_at_ms,
    };
    Ok((contents, local))
}

/// Writes a new vault to `path`, refusing to replace one that already exists.
///
/// The bytes go to a uniquely named temp file created exclusively (owner-only on Unix),
/// so a file or symlink an attacker planted at a predictable name is never reused. The
/// temp file is then hard-linked into place, which fails atomically if `path` exists:
/// two app instances racing to create an identity can't overwrite each other's vault.
/// Returns [`Error::VaultExists`] in that case. The temp file is always cleaned up.
pub fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or_else(|| Error::Io("vault path has no parent directory".into()))?;
    std::fs::create_dir_all(dir)?;

    let mut suffix = [0u8; 8];
    crate::random(&mut suffix)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}.tmp", crate::base32(&suffix)));

    let result = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        match std::fs::hard_link(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::VaultExists),
            Err(e) => Err(e.into()),
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

mod b64 {
    use data_encoding::BASE64;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&BASE64.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        BASE64
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecoveryPhrase;

    /// The minimum the vault accepts; keeps tests fast.
    const CHEAP: KdfCost = KdfCost {
        memory_kib: 8 * 1024,
        iterations: 1,
        lanes: 1,
    };

    fn contents() -> VaultContents {
        let root = RecoveryPhrase::generate().unwrap().root_key();
        let device_key = DeviceKey::generate().unwrap();
        VaultContents {
            account_key: root.public(),
            certificate: root.certify(&device_key.public(), 42),
            device_key,
            device_name: "Test laptop".into(),
            created_at_ms: 42,
        }
    }

    #[test]
    fn round_trip() {
        let c = contents();
        let pass = Passphrase::new("correct horse battery staple");
        let (bytes, _) = seal_with_passphrase(&c, &pass, CHEAP).unwrap();
        let (back, _) = open_with_passphrase(&bytes, &pass).unwrap();
        assert_eq!(back.account_key, c.account_key);
        assert_eq!(back.device_key.public(), c.device_key.public());
        assert_eq!(back.certificate, c.certificate);
        assert_eq!(back.device_name, "Test laptop");
    }

    #[test]
    fn wrong_passphrase_is_reported_as_such() {
        let (bytes, _) = seal_with_passphrase(&contents(), &"right one!".into(), CHEAP).unwrap();
        assert_eq!(
            open_with_passphrase(&bytes, &"wrong one!".into()).unwrap_err(),
            Error::WrongPassphrase
        );
    }

    #[test]
    fn file_holds_no_plaintext_secrets() {
        let c = contents();
        let (bytes, _) = seal_with_passphrase(&c, &"a passphrase".into(), CHEAP).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains(&c.account_key.account_id()));
        assert!(!text.contains("Test laptop"));
        assert!(!text.contains(&String::from(c.device_key.public())));
    }

    #[test]
    fn weakening_the_kdf_breaks_the_vault() {
        let pass: Passphrase = "a passphrase".into();
        let (bytes, _) = seal_with_passphrase(&contents(), &pass, KdfCost::default()).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["header"]["kdf"]["iterations"] = 1.into();
        v["header"]["kdf"]["memoryKib"] = (8 * 1024).into();
        let edited = serde_json::to_vec(&v).unwrap();
        assert!(open_with_passphrase(&edited, &pass).is_err());
    }

    #[test]
    fn rejects_garbage_and_unknown_versions() {
        let pass: Passphrase = "a passphrase".into();
        assert!(matches!(
            open_with_passphrase(b"not json", &pass),
            Err(Error::CorruptVault(_))
        ));
        let (bytes, _) = seal_with_passphrase(&contents(), &pass, CHEAP).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["header"]["version"] = 99.into();
        assert!(matches!(
            open_with_passphrase(&serde_json::to_vec(&v).unwrap(), &pass),
            Err(Error::CorruptVault(_))
        ));
        v["header"]["version"] = 1.into();
        v["header"]["kdf"]["memoryKib"] = (64 * 1024 * 1024).into();
        assert!(matches!(
            open_with_passphrase(&serde_json::to_vec(&v).unwrap(), &pass),
            Err(Error::CorruptVault(_))
        ));
    }

    #[test]
    fn write_new_file_is_owner_only_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/identity.vault");
        write_new_file(&p, b"first").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(write_new_file(&p, b"second"), Err(Error::VaultExists));
        assert_eq!(std::fs::read(&p).unwrap(), b"first");
        // No temp files left behind, on success or failure.
        let names: Vec<_> = std::fs::read_dir(p.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("identity.vault")]);
    }

    #[cfg(unix)]
    #[test]
    fn planted_world_readable_temp_files_are_not_reused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("identity.vault");
        // The old fixed temp name, pre-created world-readable by someone else.
        let planted = dir.path().join("identity.tmp");
        std::fs::write(&planted, b"planted").unwrap();
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_new_file(&p, b"secret").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read(&planted).unwrap(), b"planted");
    }

    #[test]
    fn local_key_from_sealing_opens_local_data() {
        let pass: Passphrase = "a passphrase".into();
        let (bytes, local) = seal_with_passphrase(&contents(), &pass, CHEAP).unwrap();
        let (_, reopened) = open_with_passphrase(&bytes, &pass).unwrap();
        assert_eq!(local.as_bytes(), reopened.as_bytes());

        let blob = local.encrypt(b"purpose", b"secret").unwrap();
        assert_eq!(
            reopened.decrypt(b"purpose", &blob).unwrap().as_slice(),
            b"secret"
        );
        assert!(reopened.decrypt(b"other purpose", &blob).is_none());
        let mut tampered = blob.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(reopened.decrypt(b"purpose", &tampered).is_none());
        assert!(reopened.decrypt(b"purpose", &blob[..10]).is_none());
    }
}
