//! `sotto-mls`: Sotto's use of MLS (RFC 9420, via OpenMLS).
//!
//! Every conversation is an MLS group; a DM is a group of two. This crate is the only
//! place that touches OpenMLS, and it ties MLS to Sotto identities:
//!
//! - **Ciphersuite** `MLS_128_DHKEMP256_AES128GCM_SHA256_P256`, because device keys are
//!   P-256 (the only curve the Secure Enclave offers).
//! - **Signature key = device key.** Each device's MLS leaf is signed with its own P-256
//!   device key, so there is no separate MLS key to protect.
//! - **Credential = device certificate.** A leaf's credential is the root key's signed
//!   statement "this device key belongs to account A". Every leaf this client meets (in
//!   a key package, a Welcome, or as a message sender) must carry a certificate that
//!   verifies and names the leaf's own signature key. So whoever hands out keys (the
//!   server) can't substitute a key for an account ID: it would need that account's
//!   root key to certify it. (Mapping *usernames* to account IDs is what the key
//!   transparency log in milestone 4 protects.)
//!
//! State (group secrets, one-time key package secrets) lives in an in-memory store that
//! the caller snapshots with [`Client::state`] and persists encrypted.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use sotto_identity::{DeviceCertificate, DeviceKey, RootPublicKey};

/// The one ciphersuite Sotto speaks.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;

/// Application messages are padded to a multiple of this many bytes, so ciphertext
/// sizes say less about what's inside.
const PADDING: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Something from the network didn't check out: a bad key package, a credential
    /// that doesn't verify, a message for a group we're not in. Never fatal; the caller
    /// drops it.
    #[error("rejected: {0}")]
    Rejected(String),
    /// OpenMLS or its storage failed.
    #[error("MLS error: {0}")]
    Mls(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

fn mls(e: impl std::fmt::Display) -> Error {
    Error::Mls(e.to_string())
}

fn rejected(e: impl std::fmt::Display) -> Error {
    Error::Rejected(e.to_string())
}

/// OpenMLS needs crypto, randomness and storage from one provider.
#[derive(Default)]
struct Provider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Signs MLS structures with the device key.
struct DeviceSigner<'a>(&'a DeviceKey);

impl Signer for DeviceSigner<'_> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.0.sign(payload))
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
}

/// A key package that passed every check: valid MLS signature and lifetime, Sotto's
/// ciphersuite, and a device certificate for the expected account that names the
/// package's own signature key.
#[derive(Debug, Clone)]
pub struct VerifiedKeyPackage {
    key_package: KeyPackage,
    pub certificate: DeviceCertificate,
}

/// What came out of one incoming payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// Someone added this device to a group. `members` includes this device.
    Joined {
        group: Vec<u8>,
        members: Vec<DeviceCertificate>,
    },
    /// An application message, from a verified member.
    Application {
        group: Vec<u8>,
        sender: DeviceCertificate,
        plaintext: Vec<u8>,
    },
    /// A handshake message (commit or proposal) that was applied.
    Handshake { group: Vec<u8> },
}

/// One device's MLS client.
pub struct Client {
    provider: Provider,
    device_key: DeviceKey,
    certificate: DeviceCertificate,
    credential: CredentialWithKey,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("device", &self.device_key)
            .finish_non_exhaustive()
    }
}

/// Encodes a certificate as an MLS basic credential identity.
fn credential_for(cert: &DeviceCertificate) -> Credential {
    BasicCredential::new(serde_json::to_vec(cert).expect("certificates serialize")).into()
}

/// The certificate inside a credential, checked against the leaf's signature key.
pub fn certificate_of(credential: &Credential, signature_key: &[u8]) -> Result<DeviceCertificate> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(rejected)?;
    let cert: DeviceCertificate = serde_json::from_slice(basic.identity())
        .map_err(|_| rejected("credential is not a Sotto device certificate"))?;
    cert.verify().map_err(rejected)?;
    if !cert.device_key.matches_sec1(signature_key) {
        return Err(rejected("certificate is for a different key than the leaf"));
    }
    Ok(cert)
}

impl Client {
    /// `state` is a snapshot from [`Client::state`], or empty for a new device.
    pub fn new(
        device_key: DeviceKey,
        certificate: DeviceCertificate,
        state: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Self {
        let provider = Provider::default();
        {
            let mut values = provider
                .storage
                .values
                .write()
                .unwrap_or_else(|p| p.into_inner());
            values.extend(state);
        }
        let credential = CredentialWithKey {
            credential: credential_for(&certificate),
            signature_key: certificate.device_key.to_uncompressed().into(),
        };
        Self {
            provider,
            device_key,
            certificate,
            credential,
        }
    }

    /// Everything that must survive a restart: group secrets and unused key package
    /// secrets. It's secret material; persist it only encrypted.
    pub fn state(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let values = self
            .provider
            .storage
            .values
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<_> = values.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        out.sort();
        out
    }

    pub fn certificate(&self) -> &DeviceCertificate {
        &self.certificate
    }

    pub fn device_key(&self) -> &DeviceKey {
        &self.device_key
    }

    fn signer(&self) -> DeviceSigner<'_> {
        DeviceSigner(&self.device_key)
    }

    /// Makes `n` one-time key packages to publish. Their secrets are kept in the state.
    pub fn new_key_packages(&self, n: usize) -> Result<Vec<Vec<u8>>> {
        (0..n)
            .map(|_| {
                let bundle = KeyPackage::builder()
                    .build(
                        CIPHERSUITE,
                        &self.provider,
                        &self.signer(),
                        self.credential.clone(),
                    )
                    .map_err(mls)?;
                bundle.key_package().tls_serialize_detached().map_err(mls)
            })
            .collect()
    }

    /// Checks a key package fetched for `account`.
    pub fn verify_key_package(
        &self,
        bytes: &[u8],
        account: &RootPublicKey,
    ) -> Result<VerifiedKeyPackage> {
        let kp = KeyPackageIn::tls_deserialize_exact(bytes)
            .map_err(rejected)?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(rejected)?;
        if kp.ciphersuite() != CIPHERSUITE {
            return Err(rejected("key package uses another ciphersuite"));
        }
        let leaf = kp.leaf_node();
        let certificate = certificate_of(leaf.credential(), leaf.signature_key().as_slice())?;
        if &certificate.account_key != account {
            return Err(rejected("key package belongs to a different account"));
        }
        Ok(VerifiedKeyPackage {
            key_package: kp,
            certificate,
        })
    }

    /// Creates a group with this device and the given devices. Returns the group ID and
    /// the Welcome to deliver to each of them.
    pub fn create_group(&self, members: &[VerifiedKeyPackage]) -> Result<(Vec<u8>, Vec<u8>)> {
        if members.is_empty() {
            return Err(rejected("a group needs at least one other device"));
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .padding_size(PADDING)
            .build();
        let signer = self.signer();
        let mut group = MlsGroup::new(&self.provider, &signer, &config, self.credential.clone())
            .map_err(mls)?;
        let kps: Vec<KeyPackage> = members.iter().map(|m| m.key_package.clone()).collect();
        let (_commit, welcome, _info) = group
            .add_members(&self.provider, &signer, &kps)
            .map_err(mls)?;
        group.merge_pending_commit(&self.provider).map_err(mls)?;
        let welcome = welcome.tls_serialize_detached().map_err(mls)?;
        Ok((group.group_id().as_slice().to_vec(), welcome))
    }

    fn load(&self, group: &GroupId) -> Result<MlsGroup> {
        MlsGroup::load(self.provider.storage(), group)
            .map_err(mls)?
            .ok_or_else(|| rejected("not a member of this group"))
    }

    /// Every member's verified certificate, this device included.
    pub fn members(&self, group: &[u8]) -> Result<Vec<DeviceCertificate>> {
        let g = self.load(&GroupId::from_slice(group))?;
        g.members()
            .map(|m| certificate_of(&m.credential, &m.signature_key))
            .collect()
    }

    /// Encrypts an application message for the group.
    pub fn encrypt(&self, group: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut g = self.load(&GroupId::from_slice(group))?;
        let out = g
            .create_message(&self.provider, &self.signer(), plaintext)
            .map_err(mls)?;
        out.tls_serialize_detached().map_err(mls)
    }

    /// Handles one payload from this device's mailbox.
    pub fn receive(&self, bytes: &[u8]) -> Result<Received> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(rejected)?;
        match msg.extract() {
            MlsMessageBodyIn::Welcome(welcome) => self.join(welcome),
            MlsMessageBodyIn::PrivateMessage(m) => self.process(m.into()),
            MlsMessageBodyIn::PublicMessage(m) => self.process(m.into()),
            _ => Err(rejected("unexpected message type")),
        }
    }

    fn join(&self, welcome: Welcome) -> Result<Received> {
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .padding_size(PADDING)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .map_err(rejected)?;
        if staged.group_context().ciphersuite() != CIPHERSUITE {
            return Err(rejected("group uses another ciphersuite"));
        }
        // Check every member before accepting: no one joins us to a group with a leaf
        // whose certificate doesn't hold up.
        let members = staged
            .members()
            .map(|m| certificate_of(&m.credential, &m.signature_key))
            .collect::<Result<Vec<_>>>()?;
        let group = staged.into_group(&self.provider).map_err(mls)?;
        Ok(Received::Joined {
            group: group.group_id().as_slice().to_vec(),
            members,
        })
    }

    fn process(&self, msg: ProtocolMessage) -> Result<Received> {
        let gid = msg.group_id().clone();
        let mut g = self.load(&gid)?;
        let processed = g.process_message(&self.provider, msg).map_err(rejected)?;
        let sender = match processed.sender() {
            Sender::Member(index) => g
                .member_at(*index)
                .ok_or_else(|| rejected("sender is not in the group"))
                .and_then(|m| certificate_of(&m.credential, &m.signature_key))?,
            _ => return Err(rejected("only members may send")),
        };
        let group = gid.as_slice().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(Received::Application {
                group,
                sender,
                plaintext: app.into_bytes(),
            }),
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                g.merge_staged_commit(&self.provider, *commit)
                    .map_err(mls)?;
                Ok(Received::Handshake { group })
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                g.store_pending_proposal(self.provider.storage(), *p)
                    .map_err(mls)?;
                Ok(Received::Handshake { group })
            }
            _ => Ok(Received::Handshake { group }),
        }
    }
}

#[cfg(test)]
mod tests;
