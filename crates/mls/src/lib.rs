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
//! Groups (milestone 5) change membership, and every change is checked before it's
//! applied (Spencer's rules, 2026-12-02):
//!
//! - **At most [`MAX_ACCOUNTS`] people.** The cap counts accounts, not devices.
//! - **Any member may add people.** Every added device must carry a certificate that
//!   verifies.
//! - **Nobody removes anyone else.** A remove must come from the account being removed:
//!   members leave; they aren't kicked. Since the leaver can't commit its own removal,
//!   it proposes it and any other member commits it.
//! - **Nothing else.** No extension changes, pre-shared keys, re-inits or external joins.
//!
//! DMs stay at two people: a group's ID says whether it's a group ([`GROUP_ID_PREFIX`]),
//! and anything that isn't one refuses every membership change.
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

/// Most people (accounts) in a group. Spencer's decision: groups are small; bigger
/// conversations belong in communities.
pub const MAX_ACCOUNTS: usize = 10;

/// Group IDs of multi-person groups start with this. DM group IDs don't, and DMs never
/// change membership. The ID is part of the group context every member signs, so no one
/// can turn a DM into a group.
pub const GROUP_ID_PREFIX: &[u8] = b"sotto/group/v1:";

/// Epochs whose secrets are kept, so a message sent just before a membership change
/// still decrypts after it.
const PAST_EPOCHS: usize = 5;

/// Whether a group ID is a multi-person group's.
pub fn is_group(group: &[u8]) -> bool {
    group.starts_with(GROUP_ID_PREFIX)
}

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

/// MLS exporter label for [`Client::epoch_keys`].
const EPOCH_KEY_LABEL: &str = "sotto/epoch-key/v1";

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
    /// Someone added this device to a group. `members` includes this device;
    /// `welcomed_by` is the member who added it.
    Joined {
        group: Vec<u8>,
        members: Vec<DeviceCertificate>,
        welcomed_by: DeviceCertificate,
    },
    /// An application message, from a verified member.
    Application {
        group: Vec<u8>,
        sender: DeviceCertificate,
        plaintext: Vec<u8>,
    },
    /// A member proposed leaving. It waits for any other member to commit it (see
    /// [`Client::commit_pending`]).
    Proposal {
        group: Vec<u8>,
        sender: DeviceCertificate,
    },
    /// A checked commit was applied: the group is now at a new epoch.
    Changed {
        group: Vec<u8>,
        by: DeviceCertificate,
        added: Vec<DeviceCertificate>,
        removed: Vec<DeviceCertificate>,
        /// False if this device was removed (it left), so the group is gone for it.
        still_member: bool,
    },
}

/// A commit made locally and not yet applied: it must reach the server first, which
/// accepts one commit per epoch. Then [`Client::merge_pending`] applies it, or
/// [`Client::clear_pending`] drops it if another member's commit came first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub group: Vec<u8>,
    /// The commit, for every other current member.
    pub commit: Vec<u8>,
    /// The Welcome, for the devices being added (if any).
    pub welcome: Option<Vec<u8>>,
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
    let cert = certificate_in(credential)?;
    if !cert.device_key.matches_sec1(signature_key) {
        return Err(rejected("certificate is for a different key than the leaf"));
    }
    Ok(cert)
}

/// The verified certificate inside a credential. Only for a credential whose leaf key
/// was already checked against it (every leaf is, when it joins).
fn certificate_in(credential: &Credential) -> Result<DeviceCertificate> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(rejected)?;
    let cert: DeviceCertificate = serde_json::from_slice(basic.identity())
        .map_err(|_| rejected("credential is not a Sotto device certificate"))?;
    cert.verify().map_err(rejected)?;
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

    /// Creates a DM with the given devices (one person's). Returns the group ID and the
    /// Welcome to deliver to each of them.
    pub fn create_group(&self, members: &[VerifiedKeyPackage]) -> Result<(Vec<u8>, Vec<u8>)> {
        let accounts = accounts_of(members.iter().map(|m| &m.certificate));
        if members.is_empty() || accounts.len() != 1 || accounts[0] == self.certificate.account_key
        {
            return Err(rejected("a DM is with one other person"));
        }
        self.new_group(None, members)
    }

    /// Creates a multi-person group with this device and the given devices (one key
    /// package per device; up to [`MAX_ACCOUNTS`] accounts in all, this one included).
    /// Returns the group ID and the Welcome to deliver to each of them.
    pub fn create_multi_group(&self, members: &[VerifiedKeyPackage]) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut id = GROUP_ID_PREFIX.to_vec();
        let mut rand = [0u8; 16];
        sotto_identity::random_bytes(&mut rand).map_err(mls)?;
        id.extend_from_slice(&rand);
        let mut all: Vec<&DeviceCertificate> = members.iter().map(|m| &m.certificate).collect();
        all.push(&self.certificate);
        if accounts_of(all).len() > MAX_ACCOUNTS {
            return Err(rejected(format!(
                "a group can have at most {MAX_ACCOUNTS} people"
            )));
        }
        self.new_group(Some(GroupId::from_slice(&id)), members)
    }

    fn new_group(
        &self,
        id: Option<GroupId>,
        members: &[VerifiedKeyPackage],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        if members.is_empty() {
            return Err(rejected("a group needs at least one other device"));
        }
        let signer = self.signer();
        let mut builder = MlsGroup::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .padding_size(PADDING)
            .max_past_epochs(PAST_EPOCHS);
        if let Some(id) = id {
            builder = builder.with_group_id(id);
        }
        let mut group = builder
            .build(&self.provider, &signer, self.credential.clone())
            .map_err(mls)?;
        let kps: Vec<KeyPackage> = members.iter().map(|m| m.key_package.clone()).collect();
        let (_commit, welcome, _info) = group
            .add_members(&self.provider, &signer, &kps)
            .map_err(mls)?;
        group.merge_pending_commit(&self.provider).map_err(mls)?;
        let welcome = welcome.tls_serialize_detached().map_err(mls)?;
        Ok((group.group_id().as_slice().to_vec(), welcome))
    }

    /// Adds devices to a group: one key package per device, keeping the group within
    /// [`MAX_ACCOUNTS`] people. Any pending leave proposals are committed along with it.
    /// The commit is pending until the server takes it (see [`Commit`]).
    pub fn add_members(&self, group: &[u8], members: &[VerifiedKeyPackage]) -> Result<Commit> {
        if !is_group(group) {
            return Err(rejected("people can only be added to groups"));
        }
        if members.is_empty() {
            return Err(rejected("no one to add"));
        }
        let mut g = self.load(&GroupId::from_slice(group))?;
        let current: Vec<(usize, DeviceCertificate)> = g
            .members()
            .map(|m| {
                certificate_of(&m.credential, &m.signature_key).map(|c| (m.index.u32() as usize, c))
            })
            .collect::<Result<_>>()?;
        if members.iter().any(|m| {
            current
                .iter()
                .any(|(_, c)| c.device_key == m.certificate.device_key)
        }) {
            return Err(rejected("that device is already in the group"));
        }
        // Leaves that pending removals take out don't count toward the cap. Removals
        // name leaf indices, which have gaps once someone has left.
        let leaving = self.pending_removals(&g);
        let staying = current
            .iter()
            .filter(|(i, _)| !leaving.contains(i))
            .map(|(_, c)| c);
        if accounts_of(staying.chain(members.iter().map(|m| &m.certificate))).len() > MAX_ACCOUNTS {
            return Err(rejected(format!(
                "a group can have at most {MAX_ACCOUNTS} people"
            )));
        }
        let kps: Vec<KeyPackage> = members.iter().map(|m| m.key_package.clone()).collect();
        let (commit, welcome, _info) = g
            .add_members(&self.provider, &self.signer(), &kps)
            .map_err(mls)?;
        Ok(Commit {
            group: group.to_vec(),
            commit: commit.tls_serialize_detached().map_err(mls)?,
            welcome: Some(welcome.tls_serialize_detached().map_err(mls)?),
        })
    }

    /// Leaves a group: proposes removing every device of this account in it. Another
    /// member commits the proposal; until then this device is still a member, and if a
    /// different commit wins the epoch the proposal lapses and must be made again.
    pub fn propose_leave(&self, group: &[u8]) -> Result<Vec<Vec<u8>>> {
        if !is_group(group) {
            return Err(rejected("a DM can't be left"));
        }
        let mut g = self.load(&GroupId::from_slice(group))?;
        let mine: Vec<LeafNodeIndex> = g
            .members()
            .filter(|m| {
                certificate_of(&m.credential, &m.signature_key)
                    .is_ok_and(|c| c.account_key == self.certificate.account_key)
            })
            .map(|m| m.index)
            .collect();
        let signer = self.signer();
        let mut out = Vec::new();
        for index in mine {
            let msg = if index == g.own_leaf_index() {
                g.leave_group(&self.provider, &signer).map_err(mls)?
            } else {
                g.propose_remove_member(&self.provider, &signer, index)
                    .map_err(mls)?
                    .0
            };
            out.push(msg.tls_serialize_detached().map_err(mls)?);
        }
        Ok(out)
    }

    /// Whether this device has a removal of itself pending in the group's current epoch.
    pub fn leave_pending(&self, group: &[u8]) -> bool {
        self.load(&GroupId::from_slice(group)).is_ok_and(|g| {
            self.pending_removals(&g)
                .iter()
                .any(|i| *i == own_index(&g))
        })
    }

    /// Commits pending (leave) proposals that remove someone other than this device.
    /// `None` if there's nothing to commit. The commit is pending until the server
    /// takes it (see [`Commit`]).
    pub fn commit_pending(&self, group: &[u8]) -> Result<Option<Commit>> {
        let mut g = self.load(&GroupId::from_slice(group))?;
        let removals = self.pending_removals(&g);
        // A member can't commit its own removal: that's for the others.
        if removals.is_empty() || removals.contains(&own_index(&g)) || g.pending_commit().is_some()
        {
            return Ok(None);
        }
        let (commit, welcome, _info) = g
            .commit_to_pending_proposals(&self.provider, &self.signer())
            .map_err(mls)?;
        Ok(Some(Commit {
            group: group.to_vec(),
            commit: commit.tls_serialize_detached().map_err(mls)?,
            welcome: welcome
                .map(|w| w.tls_serialize_detached())
                .transpose()
                .map_err(mls)?,
        }))
    }

    /// Whether the group has leave proposals this device should commit (someone
    /// else's, and no commit of ours already pending). They're kept with the group's
    /// state, so this survives a restart.
    pub fn has_leaves_to_commit(&self, group: &[u8]) -> bool {
        self.load(&GroupId::from_slice(group)).is_ok_and(|g| {
            let removals = self.pending_removals(&g);
            !removals.is_empty()
                && !removals.contains(&own_index(&g))
                && g.pending_commit().is_none()
        })
    }

    /// Whether a commit made here is waiting on the server.
    pub fn has_pending_commit(&self, group: &[u8]) -> bool {
        self.load(&GroupId::from_slice(group))
            .is_ok_and(|g| g.pending_commit().is_some())
    }

    /// The keys of the epoch this device's pending commit moves the group from and to:
    /// secrets only members of each epoch can derive. The delivery server holds the
    /// hash of the current one and lets only a commit that shows it claim the group's
    /// next epoch, so someone who has left can't change or stall the group.
    pub fn epoch_keys(&self, group: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let g = self.load(&GroupId::from_slice(group))?;
        let staged = g
            .pending_commit()
            .ok_or_else(|| rejected("no change of this device's is waiting"))?;
        let crypto = self.provider.crypto();
        let now = g
            .export_secret(crypto, EPOCH_KEY_LABEL, &[], 32)
            .map_err(mls)?;
        let next = staged
            .export_secret(crypto, EPOCH_KEY_LABEL, &[], 32)
            .map_err(mls)?;
        Ok((now, next))
    }

    /// Applies this device's pending commit once the server has taken it.
    pub fn merge_pending(&self, group: &[u8]) -> Result<()> {
        let mut g = self.load(&GroupId::from_slice(group))?;
        if g.pending_commit().is_none() {
            return Ok(());
        }
        g.merge_pending_commit(&self.provider).map_err(mls)
    }

    /// Drops this device's pending commit: another member's commit came first.
    pub fn clear_pending(&self, group: &[u8]) -> Result<()> {
        let mut g = self.load(&GroupId::from_slice(group))?;
        g.clear_pending_commit(self.provider.storage()).map_err(mls)
    }

    /// The group's current epoch.
    pub fn epoch(&self, group: &[u8]) -> Result<u64> {
        Ok(self.load(&GroupId::from_slice(group))?.epoch().as_u64())
    }

    /// Whether this device is (still) in the group.
    pub fn is_member(&self, group: &[u8]) -> bool {
        self.load(&GroupId::from_slice(group))
            .is_ok_and(|g| g.is_active())
    }

    /// Deletes everything kept for a group this device has left.
    pub fn forget(&self, group: &[u8]) -> Result<()> {
        if let Ok(mut g) = self.load(&GroupId::from_slice(group)) {
            g.delete(self.provider.storage()).map_err(mls)?;
        }
        Ok(())
    }

    /// Leaf indices that pending remove proposals take out.
    fn pending_removals(&self, g: &MlsGroup) -> Vec<usize> {
        g.pending_proposals()
            .filter_map(|p| match p.proposal() {
                Proposal::Remove(r) => Some(r.removed().u32() as usize),
                _ => None,
            })
            .collect()
    }

    fn members_of(&self, g: &MlsGroup) -> Result<Vec<DeviceCertificate>> {
        g.members()
            .map(|m| certificate_of(&m.credential, &m.signature_key))
            .collect()
    }

    fn load(&self, group: &GroupId) -> Result<MlsGroup> {
        MlsGroup::load(self.provider.storage(), group)
            .map_err(mls)?
            .ok_or_else(|| rejected("not a member of this group"))
    }

    /// Every member's verified certificate, this device included.
    pub fn members(&self, group: &[u8]) -> Result<Vec<DeviceCertificate>> {
        let g = self.load(&GroupId::from_slice(group))?;
        self.members_of(&g)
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
            .max_past_epochs(PAST_EPOCHS)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .map_err(rejected)?;
        if staged.group_context().ciphersuite() != CIPHERSUITE {
            return Err(rejected("group uses another ciphersuite"));
        }
        // Check every member before accepting: no one joins us to a group with a leaf
        // whose certificate doesn't hold up, or to one over the size cap.
        let members = staged
            .members()
            .map(|m| certificate_of(&m.credential, &m.signature_key))
            .collect::<Result<Vec<_>>>()?;
        let group_id = staged.group_context().group_id().as_slice().to_vec();
        let accounts = accounts_of(members.iter());
        if is_group(&group_id) {
            if accounts.len() > MAX_ACCOUNTS {
                return Err(rejected("group is over the size cap"));
            }
        } else if accounts.len() != 2 {
            return Err(rejected("a DM is between two people"));
        }
        let sender = staged.welcome_sender().map_err(mls)?;
        let welcomed_by = certificate_of(sender.credential(), sender.signature_key().as_slice())?;
        let group = staged.into_group(&self.provider).map_err(mls)?;
        Ok(Received::Joined {
            group: group.group_id().as_slice().to_vec(),
            members,
            welcomed_by,
        })
    }

    fn process(&self, msg: ProtocolMessage) -> Result<Received> {
        let gid = msg.group_id().clone();
        let mut g = self.load(&gid)?;
        let processed = g.process_message(&self.provider, msg).map_err(rejected)?;
        // The sender as of the message's own epoch: a late message from someone who
        // has since left (or whose leaf was reused) is still theirs. OpenMLS verified
        // its signature with that epoch's leaf, whose key was checked against this
        // certificate when the leaf joined.
        let sender = match processed.sender() {
            Sender::Member(_) => certificate_in(processed.credential())?,
            _ => return Err(rejected("only members may send")),
        };
        let group = gid.as_slice().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(Received::Application {
                group,
                sender,
                plaintext: app.into_bytes(),
            }),
            // DMs never change membership. In groups, a member may only propose its own
            // account's removal (leaving).
            ProcessedMessageContent::ProposalMessage(p) => {
                if !is_group(&group) {
                    return Err(rejected("membership changes are not supported in DMs"));
                }
                let Proposal::Remove(r) = p.proposal() else {
                    return Err(rejected("only leaving can be proposed"));
                };
                self.check_own_removal(&g, &sender, r.removed())?;
                g.store_pending_proposal(self.provider.storage(), *p)
                    .map_err(mls)?;
                Ok(Received::Proposal { group, sender })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if !is_group(&group) {
                    return Err(rejected("membership changes are not supported in DMs"));
                }
                self.apply_commit(&mut g, group, sender, *staged)
            }
            _ => Err(rejected("unexpected message")),
        }
    }

    /// Checks that `removed` is one of the proposer's own account's devices.
    fn check_own_removal(
        &self,
        g: &MlsGroup,
        proposer: &DeviceCertificate,
        removed: LeafNodeIndex,
    ) -> Result<DeviceCertificate> {
        let m = g
            .member_at(removed)
            .ok_or_else(|| rejected("removal of a leaf that isn't there"))?;
        let cert = certificate_of(&m.credential, &m.signature_key)?;
        if cert.account_key != proposer.account_key {
            return Err(rejected("members can only remove themselves"));
        }
        Ok(cert)
    }

    /// Checks a commit against the group rules, applies it, then checks the result. If
    /// the result breaks a rule, the group is put back as it was.
    fn apply_commit(
        &self,
        g: &mut MlsGroup,
        group: Vec<u8>,
        by: DeviceCertificate,
        staged: StagedCommit,
    ) -> Result<Received> {
        let before: Vec<(u32, DeviceCertificate)> = g
            .members()
            .map(|m| certificate_of(&m.credential, &m.signature_key).map(|c| (m.index.u32(), c)))
            .collect::<Result<_>>()?;
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut removed_leaves: Vec<u32> = Vec::new();
        for p in staged.queued_proposals() {
            let proposer = match p.sender() {
                Sender::Member(i) => before
                    .iter()
                    .find(|(idx, _)| *idx == i.u32())
                    .map(|(_, c)| c.clone())
                    .ok_or_else(|| rejected("proposal from a non-member"))?,
                _ => return Err(rejected("proposal from a non-member")),
            };
            match p.proposal() {
                Proposal::Add(a) => {
                    let leaf = a.key_package().leaf_node();
                    added.push(certificate_of(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                    )?);
                }
                Proposal::Remove(r) => {
                    removed.push(self.check_own_removal(g, &proposer, r.removed())?);
                    removed_leaves.push(r.removed().u32());
                }
                _ => return Err(rejected("only adds and leaves are allowed")),
            }
        }
        let still_member = !staged.self_removed();
        let snapshot = self.state();
        g.merge_staged_commit(&self.provider, staged).map_err(mls)?;
        if still_member {
            // The committer's own leaf may change in the commit; it must still be a
            // valid device of the same account, and so must every other leaf.
            let after = g
                .members()
                .map(|m| {
                    certificate_of(&m.credential, &m.signature_key).map(|c| (m.index.u32(), c))
                })
                .collect::<Result<Vec<_>>>();
            let ok = after.as_ref().is_ok_and(|after| {
                accounts_of(after.iter().map(|(_, c)| c)).len() <= MAX_ACCOUNTS
                    && after.iter().all(|(i, c)| {
                        // A leaf freed by a removal in this commit may go to someone
                        // the commit adds.
                        removed_leaves.contains(i)
                            || before
                                .iter()
                                .find(|(j, _)| j == i)
                                .is_none_or(|(_, old)| old.account_key == c.account_key)
                    })
            });
            if !ok {
                self.restore(snapshot);
                return Err(rejected("commit breaks the group rules"));
            }
        }
        Ok(Received::Changed {
            group,
            by,
            added,
            removed,
            still_member,
        })
    }

    /// Puts the storage back to a snapshot from [`Client::state`].
    fn restore(&self, snapshot: Vec<(Vec<u8>, Vec<u8>)>) {
        let mut values = self
            .provider
            .storage
            .values
            .write()
            .unwrap_or_else(|p| p.into_inner());
        values.clear();
        values.extend(snapshot);
    }
}

fn own_index(g: &MlsGroup) -> usize {
    g.own_leaf_index().u32() as usize
}

/// The distinct accounts among some certificates.
fn accounts_of<'a>(certs: impl IntoIterator<Item = &'a DeviceCertificate>) -> Vec<RootPublicKey> {
    let mut out: Vec<RootPublicKey> = Vec::new();
    for c in certs {
        if !out.contains(&c.account_key) {
            out.push(c.account_key);
        }
    }
    out
}

#[cfg(test)]
mod tests;
