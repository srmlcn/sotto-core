//! `sotto-kt`: the client side of key transparency.
//!
//! The server keeps an append-only log of every device certificate and username
//! claim, and a map of each account's current state, and signs a tree head over both
//! after every change (sotto-server's `sotto-kt-log`). This crate checks everything the
//! server says about them, so a lying server is caught rather than believed:
//!
//! - [`check_view`]: a tree head is signed by the log key this client already trusts,
//!   and extends the last head it verified (no rewritten or rolled-back history).
//! - [`check_account`] / [`check_name`]: a lookup answer is proven against the head's
//!   map root, so the server can't give one person a different answer than the log.
//! - [`check_gossip`]: a head another person's app saw is part of the same log.
//! - [`audit`]: replay the whole log with the rules and recompute both roots, as an
//!   independent auditor would. Catches entries an honest server would have refused.
//!
//! Hash and byte layouts are frozen formats shared with the server, which implements
//! them separately; sotto-core's end-to-end tests run the two against each other.

pub mod wire;

use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};
use sotto_identity::{DeviceCertificate, RootPublicKey};

pub type Hash = [u8; 32];

/// How long a username someone renamed away from stays reserved for them (Spencer's
/// decision, 2026-12-02).
pub const USERNAME_HOLD_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// How far a claim's signing time may be from when the server logged it.
pub const CLAIM_CLOCK_SKEW_MS: u64 = 10 * 60 * 1000;
pub const MIN_USERNAME: usize = 3;
pub const MAX_USERNAME: usize = 32;
/// Names nobody can claim. Must match the server's list.
pub const RESERVED_USERNAMES: &[&str] = &[
    "admin",
    "administrator",
    "help",
    "mod",
    "moderator",
    "official",
    "root",
    "security",
    "sotto",
    "staff",
    "support",
    "system",
];

const HEAD_CONTEXT: &[u8] = b"sotto/kt/tree-head/v1";
const CLAIM_CONTEXT: &[u8] = b"sotto/username-claim/v1";

/// Something the server said that doesn't check out. The text is written for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KtError {
    /// The server signs its log with a different key than before.
    LogKeyChanged,
    /// A tree head's signature is wrong.
    BadSignature,
    /// The log is now shorter than a version this device already saw.
    RolledBack { seen: u64, now: u64 },
    /// The log no longer contains a version this device (or a contact) already saw.
    Forked,
    /// A lookup answer isn't backed by the signed map.
    BadProof(&'static str),
    /// The answer is malformed.
    Malformed(&'static str),
}

impl std::fmt::Display for KtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LogKeyChanged => f.write_str("the server's key log is now signed with a different key"),
            Self::BadSignature => f.write_str("the server's key log has an invalid signature"),
            Self::RolledBack { seen, now } => write!(
                f,
                "the server's key log went back from {seen} entries to {now}: its history was rewritten"
            ),
            Self::Forked => f.write_str(
                "the server's key log no longer contains a version that was seen before: its history was rewritten",
            ),
            Self::BadProof(what) => write!(f, "the server's answer about {what} isn't backed by its key log"),
            Self::Malformed(what) => write!(f, "the server sent a malformed {what}"),
        }
    }
}

impl std::error::Error for KtError {}

type Result<T> = std::result::Result<T, KtError>;

fn hash32(s: &str, what: &'static str) -> Result<Hash> {
    STANDARD
        .decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(KtError::Malformed(what))
}

// ---- Hashes ------------------------------------------------------------------------

pub fn log_leaf_hash(entry: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(entry);
    h.finalize().into()
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn map_leaf_hash(key: &Hash, value_hash: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(key);
    h.update(value_hash);
    h.finalize().into()
}

fn map_key(kind: u8, id: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(b"sotto/kt/map-key/v1");
    h.update([kind]);
    h.update(id);
    h.finalize().into()
}

pub fn account_map_key(account: &RootPublicKey) -> Hash {
    map_key(1, account.as_bytes())
}

pub fn name_map_key(username: &str) -> Hash {
    map_key(2, username.as_bytes())
}

/// The log's identifier for a device certificate.
pub fn cert_hash(c: &DeviceCertificate) -> Hash {
    let dk = c.device_key.as_bytes();
    let mut h = Sha256::new();
    h.update(b"sotto/kt/cert/v1");
    h.update(c.account_key.as_bytes());
    h.update([u8::try_from(dk.len()).unwrap_or(u8::MAX)]);
    h.update(dk);
    h.update(c.issued_at_ms.to_be_bytes());
    h.update(&c.signature);
    h.finalize().into()
}

pub fn account_value_hash(username: Option<&str>, device_hashes: &[Hash]) -> Hash {
    let mut h = Sha256::new();
    h.update(b"sotto/kt/account/v1");
    match username {
        Some(u) => {
            h.update([1u8, u8::try_from(u.len()).unwrap_or(u8::MAX)]);
            h.update(u.as_bytes());
        }
        None => h.update([0u8]),
    }
    h.update(
        u32::try_from(device_hashes.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for d in device_hashes {
        h.update(d);
    }
    h.finalize().into()
}

pub fn name_value_hash(account: &RootPublicKey, released_at_ms: u64) -> Hash {
    let mut h = Sha256::new();
    h.update(b"sotto/kt/name/v1");
    h.update(account.as_bytes());
    h.update(released_at_ms.to_be_bytes());
    h.finalize().into()
}

pub fn head_message(
    tree_size: u64,
    log_root: &Hash,
    map_root: &Hash,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut m = HEAD_CONTEXT.to_vec();
    m.extend_from_slice(&tree_size.to_be_bytes());
    m.extend_from_slice(log_root);
    m.extend_from_slice(map_root);
    m.extend_from_slice(&timestamp_ms.to_be_bytes());
    m
}

/// What a device signs to claim `username` for `account`.
pub fn claim_message(account: &RootPublicKey, username: &str, signed_at_ms: u64) -> Vec<u8> {
    let mut m = CLAIM_CONTEXT.to_vec();
    m.extend_from_slice(account.as_bytes());
    m.push(u8::try_from(username.len()).unwrap_or(u8::MAX));
    m.extend_from_slice(username.as_bytes());
    m.extend_from_slice(&signed_at_ms.to_be_bytes());
    m
}

// ---- Usernames ---------------------------------------------------------------------

/// Turns what someone typed (`@Bob `) into the canonical form (`bob`) and checks it:
/// 3 to 32 of `a-z 0-9 _ .`, not starting or ending with a dot, no two dots in a row,
/// and not reserved. The error is written for people.
pub fn normalize_username(input: &str) -> std::result::Result<String, String> {
    let name = input.trim().trim_start_matches('@').to_lowercase();
    check_username(&name)?;
    Ok(name)
}

pub fn check_username(name: &str) -> std::result::Result<(), String> {
    let n = name.chars().count();
    if !(MIN_USERNAME..=MAX_USERNAME).contains(&n) {
        return Err(format!(
            "usernames are {MIN_USERNAME} to {MAX_USERNAME} characters"
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
    {
        return Err("usernames use only letters, digits, _ and .".into());
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err("a username can't start or end with a dot, or have two in a row".into());
    }
    if RESERVED_USERNAMES.contains(&name) {
        return Err("that username is reserved".into());
    }
    Ok(())
}

// ---- The log tree ------------------------------------------------------------------

fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// RFC 6962 tree hash over already leaf-hashed entries.
pub fn log_root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&log_root(&leaves[..k]), &log_root(&leaves[k..]))
        }
    }
}

/// RFC 9162 section 2.1.4.2: is the tree of size `m` with root `old` a prefix of the
/// tree of size `n` with root `new`?
pub fn verify_consistency(m: u64, n: u64, old: &Hash, new: &Hash, proof: &[Hash]) -> bool {
    if m > n {
        return false;
    }
    if m == n {
        return proof.is_empty() && old == new;
    }
    if m == 0 {
        return proof.is_empty();
    }
    let mut path: Vec<Hash> = proof.to_vec();
    if m.is_power_of_two() {
        path.insert(0, *old);
    }
    let Some((first, rest)) = path.split_first() else {
        return false;
    };
    let (mut fn_, mut sn) = (m - 1, n - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (*first, *first);
    for c in rest {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && &fr == old && &sr == new
}

// ---- The map -----------------------------------------------------------------------

fn bit(key: &Hash, i: usize) -> bool {
    (key[i / 8] >> (7 - i % 8)) & 1 == 1
}

/// Checks a map proof for `key`, claimed to hold `value_hash` (`None`: absent).
pub fn verify_map(
    root: &Hash,
    key: &Hash,
    value_hash: Option<&Hash>,
    proof: &wire::MapProof,
) -> Result<bool> {
    let siblings: Vec<Hash> = proof
        .siblings
        .iter()
        .map(|s| hash32(s, "map proof"))
        .collect::<Result<_>>()?;
    let leaf = match &proof.leaf {
        Some(l) => Some((
            hash32(&l.key, "map proof")?,
            hash32(&l.value_hash, "map proof")?,
        )),
        None => None,
    };
    let depth = siblings.len();
    if depth > 256 {
        return Ok(false);
    }
    let mut node = match (leaf, value_hash) {
        (Some((k, v)), Some(want)) if &k == key && &v == want => map_leaf_hash(&k, &v),
        (Some((k, v)), None) if &k != key => {
            if (0..depth).any(|i| bit(&k, i) != bit(key, i)) {
                return Ok(false);
            }
            map_leaf_hash(&k, &v)
        }
        (None, None) => [0u8; 32],
        _ => return Ok(false),
    };
    for i in (0..depth).rev() {
        node = if bit(key, i) {
            node_hash(&siblings[i], &node)
        } else {
            node_hash(&node, &siblings[i])
        };
    }
    Ok(&node == root)
}

fn map_root(leaves: &[(Hash, Hash)], depth: usize) -> Hash {
    match leaves {
        [] => [0u8; 32],
        [(k, v)] => map_leaf_hash(k, v),
        _ => {
            let s = leaves.partition_point(|(k, _)| !bit(k, depth));
            node_hash(
                &map_root(&leaves[..s], depth + 1),
                &map_root(&leaves[s..], depth + 1),
            )
        }
    }
}

// ---- Checking what the server says ---------------------------------------------------

/// A tree head this device has verified, and the key that signed it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Trusted {
    pub log_key: String,
    pub head: wire::SignedHead,
}

impl Trusted {
    pub fn map_root(&self) -> Result<Hash> {
        hash32(&self.head.map_root, "tree head")
    }
}

/// Checks the head's signature by `log_key` (standard base64 Ed25519 key).
pub fn verify_head(log_key: &str, head: &wire::SignedHead) -> Result<()> {
    let key: [u8; 32] = STANDARD
        .decode(log_key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(KtError::Malformed("log key"))?;
    let vk =
        ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| KtError::Malformed("log key"))?;
    let sig = STANDARD
        .decode(&head.signature)
        .ok()
        .and_then(|s| ed25519_dalek::Signature::from_slice(&s).ok())
        .ok_or(KtError::Malformed("tree head"))?;
    let msg = head_message(
        head.tree_size,
        &hash32(&head.log_root, "tree head")?,
        &hash32(&head.map_root, "tree head")?,
        head.timestamp_ms,
    );
    vk.verify_strict(&msg, &sig)
        .map_err(|_| KtError::BadSignature)
}

/// Checks a server's view against what this device trusted before (`None`: first
/// contact, so the log key is trusted on first use). Returns the new trusted head.
pub fn check_view(before: Option<&Trusted>, view: &wire::View) -> Result<Trusted> {
    if let Some(b) = before {
        if b.log_key != view.log_key {
            return Err(KtError::LogKeyChanged);
        }
    }
    verify_head(&view.log_key, &view.head)?;
    if let Some(b) = before {
        let proof: Vec<Hash> = view
            .consistency
            .iter()
            .map(|s| hash32(s, "consistency proof"))
            .collect::<Result<_>>()?;
        check_extends(&b.head, &view.head, &proof)?;
    }
    Ok(Trusted {
        log_key: view.log_key.clone(),
        head: view.head.clone(),
    })
}

/// Does `new` extend `old`, given a consistency proof from `old` to `new`?
pub fn check_extends(old: &wire::SignedHead, new: &wire::SignedHead, proof: &[Hash]) -> Result<()> {
    if new.tree_size < old.tree_size {
        return Err(KtError::RolledBack {
            seen: old.tree_size,
            now: new.tree_size,
        });
    }
    let (o, n) = (
        hash32(&old.log_root, "tree head")?,
        hash32(&new.log_root, "tree head")?,
    );
    if new.tree_size == old.tree_size {
        return if o == n && old.map_root == new.map_root {
            Ok(())
        } else {
            Err(KtError::Forked)
        };
    }
    if verify_consistency(old.tree_size, new.tree_size, &o, &n, proof) {
        Ok(())
    } else {
        Err(KtError::Forked)
    }
}

/// A head someone else's app saw: signed by the same log key and part of the log this
/// device trusts. `proof` is the consistency proof from their head's size to
/// `mine.head`'s (when theirs is smaller), or from `mine` to theirs (when larger).
pub fn check_gossip(mine: &Trusted, theirs: &wire::SignedHead, proof: &[Hash]) -> Result<()> {
    verify_head(&mine.log_key, theirs).map_err(|_| KtError::Forked)?;
    if theirs.tree_size <= mine.head.tree_size {
        check_extends(theirs, &mine.head, proof)
    } else {
        check_extends(&mine.head, theirs, proof)
    }
}

/// An account as the checked map says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedAccount {
    pub username: Option<String>,
    /// Device certificates with their log hashes, in log order.
    pub devices: Vec<(DeviceCertificate, Hash)>,
}

/// Checks an account answer against the trusted head. `Ok(None)`: provably not in the
/// log.
pub fn check_account(
    trusted: &Trusted,
    expected: &RootPublicKey,
    p: &wire::AccountProof,
) -> Result<Option<CheckedAccount>> {
    if RootPublicKey::from_account_id(&p.account).as_ref() != Some(expected) {
        return Err(KtError::BadProof("the account"));
    }
    let root = trusted.map_root()?;
    let key = account_map_key(expected);
    let Some(rec) = &p.record else {
        return if verify_map(&root, &key, None, &p.proof)? {
            Ok(None)
        } else {
            Err(KtError::BadProof("the account"))
        };
    };
    let mut devices = Vec::with_capacity(rec.devices.len());
    for c in &rec.devices {
        if &c.account_key != expected || c.verify().is_err() {
            return Err(KtError::BadProof("the account's devices"));
        }
        devices.push((c.clone(), cert_hash(c)));
    }
    let hashes: Vec<Hash> = devices.iter().map(|(_, h)| *h).collect();
    let value = account_value_hash(rec.username.as_deref(), &hashes);
    if !verify_map(&root, &key, Some(&value), &p.proof)? {
        return Err(KtError::BadProof("the account"));
    }
    Ok(Some(CheckedAccount {
        username: rec.username.clone(),
        devices,
    }))
}

/// A username's owner as the checked map says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedName {
    pub account: RootPublicKey,
    /// 0 while in use.
    pub released_at_ms: u64,
}

/// Checks a username answer against the trusted head. `Ok(None)`: provably nobody has
/// ever had it.
pub fn check_name(
    trusted: &Trusted,
    username: &str,
    p: &wire::NameProof,
) -> Result<Option<CheckedName>> {
    if p.username != username {
        return Err(KtError::BadProof("the username"));
    }
    let root = trusted.map_root()?;
    let key = name_map_key(username);
    let Some(rec) = &p.record else {
        return if verify_map(&root, &key, None, &p.proof)? {
            Ok(None)
        } else {
            Err(KtError::BadProof("the username"))
        };
    };
    let account = RootPublicKey::from_account_id(&rec.account)
        .ok_or(KtError::Malformed("username record"))?;
    let value = name_value_hash(&account, rec.released_at_ms);
    if !verify_map(&root, &key, Some(&value), &p.proof)? {
        return Err(KtError::BadProof("the username"));
    }
    Ok(Some(CheckedName {
        account,
        released_at_ms: rec.released_at_ms,
    }))
}

// ---- Auditing ----------------------------------------------------------------------

#[derive(Debug, Default)]
struct Account {
    username: Option<String>,
    devices: Vec<(DeviceCertificate, Hash)>,
    last_claim_ms: u64,
}

/// What an audit found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// Entry `index` breaks the rules: an honest server would have refused it.
    BadEntry { index: usize, reason: String },
    /// The entries don't hash to the signed roots.
    RootMismatch(&'static str),
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadEntry { index, reason } => {
                write!(f, "key log entry {index} breaks the rules: {reason}")
            }
            Self::RootMismatch(which) => {
                write!(f, "the key log's entries don't match its signed {which}")
            }
        }
    }
}

/// Replays `entries` (the exact bytes the server hashed) with the log's rules and
/// checks the result against `head`: the log root over the entries and the map root
/// over the state they add up to. This is the independent auditor's check.
pub fn audit(entries: &[Vec<u8>], head: &wire::SignedHead) -> std::result::Result<(), AuditError> {
    let mut accounts: HashMap<RootPublicKey, Account> = HashMap::new();
    let mut names: HashMap<String, (RootPublicKey, u64)> = HashMap::new();
    for (index, bytes) in entries.iter().enumerate() {
        let bad = |reason: &str| AuditError::BadEntry {
            index,
            reason: reason.to_owned(),
        };
        let entry: wire::Entry =
            serde_json::from_slice(bytes).map_err(|_| bad("not a log entry"))?;
        match entry {
            wire::Entry::Device { certificate, .. } => {
                certificate
                    .verify()
                    .map_err(|_| bad("invalid device certificate"))?;
                let h = cert_hash(&certificate);
                let a = accounts.entry(certificate.account_key).or_default();
                if a.devices.iter().any(|(_, d)| *d == h) {
                    return Err(bad("device logged twice"));
                }
                a.devices.push((certificate, h));
            }
            wire::Entry::Username {
                logged_at_ms,
                claim,
            } => {
                let account = RootPublicKey::from_account_id(&claim.account)
                    .ok_or_else(|| bad("claim for a malformed account"))?;
                check_username(&claim.username).map_err(|e| bad(&e))?;
                let a = accounts
                    .get(&account)
                    .ok_or_else(|| bad("claim for an account with no device"))?;
                let device = a
                    .devices
                    .iter()
                    .find(|(c, _)| {
                        // The server reads keys case-insensitively; so does this check.
                        String::from(c.device_key.clone())
                            .eq_ignore_ascii_case(claim.device_key.trim())
                    })
                    .ok_or_else(|| bad("claim signed by a device not on the account"))?;
                let sig = STANDARD
                    .decode(&claim.signature)
                    .map_err(|_| bad("malformed claim signature"))?;
                if !device.0.device_key.verify(
                    &claim_message(&account, &claim.username, claim.signed_at_ms),
                    &sig,
                ) {
                    return Err(bad("invalid claim signature"));
                }
                if claim.signed_at_ms <= a.last_claim_ms {
                    return Err(bad("replayed claim"));
                }
                if claim.signed_at_ms.abs_diff(logged_at_ms) > CLAIM_CLOCK_SKEW_MS {
                    return Err(bad("claim signed too far from when it was logged"));
                }
                if a.username.as_deref() == Some(claim.username.as_str()) {
                    return Err(bad("claim repeats the current username"));
                }
                if let Some((owner, released)) = names.get(&claim.username) {
                    let free = owner == &account
                        || (*released != 0
                            && logged_at_ms >= released.saturating_add(USERNAME_HOLD_MS));
                    if !free {
                        return Err(bad(&format!(
                            "@{} was given away while someone else held it",
                            claim.username
                        )));
                    }
                }
                let old = a.username.clone();
                if let Some(old) = old {
                    names.insert(old, (account, logged_at_ms));
                }
                names.insert(claim.username.clone(), (account, 0));
                let a = accounts.get_mut(&account).expect("checked above");
                a.username = Some(claim.username);
                a.last_claim_ms = claim.signed_at_ms;
            }
        }
    }
    let leaves: Vec<Hash> = entries.iter().map(|e| log_leaf_hash(e)).collect();
    if entries.len() as u64 != head.tree_size || STANDARD.encode(log_root(&leaves)) != head.log_root
    {
        return Err(AuditError::RootMismatch("log root"));
    }
    let mut map: Vec<(Hash, Hash)> = Vec::new();
    for (acct, a) in &accounts {
        let hashes: Vec<Hash> = a.devices.iter().map(|(_, h)| *h).collect();
        map.push((
            account_map_key(acct),
            account_value_hash(a.username.as_deref(), &hashes),
        ));
    }
    for (name, (acct, released)) in &names {
        map.push((name_map_key(name), name_value_hash(acct, *released)));
    }
    map.sort();
    if STANDARD.encode(map_root(&map, 0)) != head.map_root {
        return Err(AuditError::RootMismatch("map root"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
