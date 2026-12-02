//! Direct messages: MLS groups of two, carried by the delivery service, remembered in
//! the encrypted local database.
//!
//! What travels inside MLS is a small JSON [`Envelope`]: a text message, or a delivery
//! receipt. The server sees neither; it sees MLS ciphertext addressed to device
//! mailboxes.
//!
//! Delivery status (Spencer's decision, 2026-11-30): the sender keeps every message.
//! It is `Sent` once the server accepts it and `Delivered` when the recipient's device
//! sends back an encrypted receipt. If no receipt arrives within 30 days (when the
//! server deletes undelivered mail), or the server couldn't be reached, it's `Failed`
//! and can be retried. A retry reuses the message ID, so a recipient who already has it
//! just sends the receipt again.

use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sotto_identity::vault::{LocalKey, VaultContents};
use sotto_identity::RootPublicKey;
use sotto_mls::Received;
use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;

mod trust;

pub use trust::display_name;

use crate::error::{CoreError, Result};
use crate::net::{check_server_url, is_refusal, Delivery};
use crate::store::{DirLock, LocalData, Outbound, OutboundKind, Store, StoredConversation};
use crate::types::*;

/// Messages with no receipt after this long are marked failed. Matches the server's
/// queue TTL.
pub const DELIVERY_TIMEOUT_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Keep at least this many key packages on the server; top up to `KEY_PACKAGE_TARGET`.
const KEY_PACKAGE_LOW: usize = 10;
const KEY_PACKAGE_TARGET: usize = 20;
/// How often a connected device checks its key-package stock on the server.
const KEY_PACKAGE_CHECK: Duration = Duration::from_secs(5 * 60);

/// Long-poll window for the mailbox.
const FETCH_WAIT: Duration = Duration::from_secs(25);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Longest text message, in bytes.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

/// The plaintext inside an MLS application message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    v: u32,
    body: Body,
    /// The sender's latest verified key log head, so the receiver can check both were
    /// shown the same log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    head: Option<sotto_kt::wire::SignedHead>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    tag = "type",
    rename_all_fields = "camelCase"
)]
enum Body {
    Text {
        id: String,
        sent_at_ms: u64,
        text: String,
    },
    Receipt {
        ids: Vec<String>,
    },
}

impl Envelope {
    fn new(body: Body) -> Self {
        Self {
            v: 1,
            body,
            head: None,
        }
    }

    fn with_head(mut self, head: Option<sotto_kt::wire::SignedHead>) -> Self {
        self.head = head;
        self
    }
    fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("envelopes serialize")
    }
}

fn new_message_id() -> Result<String> {
    let mut b = [0u8; 16];
    sotto_identity::random_bytes(&mut b)?;
    Ok(data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase())
}

pub fn dm_id(peer: &AccountId) -> ConversationId {
    ConversationId::new(format!("dm:{peer}"))
}

/// What a DM with no known username is called: the start of the other account's ID.
pub fn short_account(a: &AccountId) -> String {
    let s = a.as_str();
    if s.len() > 12 {
        format!("{}…", &s[..12])
    } else {
        s.to_owned()
    }
}

fn summary(c: &StoredConversation, data: &LocalData) -> ConversationSummary {
    ConversationSummary {
        id: c.id.clone(),
        kind: ConversationKind::Direct,
        title: data
            .contact(&c.peer)
            .and_then(|s| s.username.clone())
            .unwrap_or_else(|| short_account(&c.peer)),
        member_count: 2,
        unread: c.unread,
        last_activity_ms: c.last_activity_ms,
        text_channel: ChannelId::new(format!("{}/text", c.id)),
        voice_channel: ChannelId::new(format!("{}/voice", c.id)),
    }
}

/// Marks sent messages with no receipt after [`DELIVERY_TIMEOUT_MS`] as failed, and
/// gives up on anything that has sat in the outbox that long (the server would have
/// dropped it by now anyway). Returns the messages it changed, and whether anything
/// changed at all.
fn expire(data: &mut LocalData, now: u64) -> (Vec<Message>, bool) {
    let mut changed = Vec::new();
    for m in &mut data.messages {
        if m.delivery == Some(DeliveryStatus::Sent)
            && now.saturating_sub(m.sent_at_ms) > DELIVERY_TIMEOUT_MS
        {
            m.delivery = Some(DeliveryStatus::Failed);
            changed.push(m.clone());
        }
    }
    let before = data.outbox.len();
    data.outbox.retain(|o| match &o.kind {
        OutboundKind::Text { message } => !changed.iter().any(|m| &m.id == message),
        _ => now.saturating_sub(o.queued_at_ms) <= DELIVERY_TIMEOUT_MS,
    });
    let any = !changed.is_empty() || data.outbox.len() != before;
    (changed, any)
}

/// Marks a queued text failed (unless a receipt already says it arrived) and returns it.
fn fail_message(data: &mut LocalData, id: &MessageId) -> Option<Message> {
    let m = data.messages.iter_mut().find(|m| &m.id == id)?;
    if m.delivery == Some(DeliveryStatus::Sent) {
        m.delivery = Some(DeliveryStatus::Failed);
        return Some(m.clone());
    }
    None
}

/// State shared by the API calls and the background sync task.
struct Shared {
    state: Mutex<State>,
    delivery: StdMutex<Arc<Delivery>>,
    events: broadcast::Sender<CoreEvent>,
    /// One outbox flush at a time, so nothing is posted twice.
    flushing: Mutex<()>,
    /// This account's username, readable without waiting on the state lock.
    username: StdMutex<Option<String>>,
    /// Keeps other instances off this data folder. It lives as long as anything that
    /// can still write (the sync task included), unless [`Messenger::close`] takes it
    /// after closing the state.
    dir_lock: StdMutex<Option<DirLock>>,
    /// One key log round trip at a time: each request proves from the last trusted
    /// size, so two in flight would each be checked against a head the other moved.
    kt_turn: Mutex<()>,
}

struct State {
    data: LocalData,
    mls: sotto_mls::Client,
    store: Store,
    me: AccountId,
    my_device: String,
    /// Set when the device locks or the identity is removed. Nothing is written after.
    closed: bool,
}

impl State {
    fn persist(&mut self) -> Result<()> {
        if self.closed {
            return Err(CoreError::invalid_state("this device is locked"));
        }
        self.data.mls = self.mls.state();
        let saved = self.store.save(&self.data);
        if saved.is_err() {
            self.roll_back();
        }
        saved
    }

    /// Puts the in-memory state back to what's on disk after a failed save, so nothing
    /// unsaved (outbox entries, MLS epochs) can reach the network. If even that fails,
    /// closes, so nothing more happens until the device is unlocked again.
    fn roll_back(&mut self) {
        match self.store.load() {
            Ok(mut data) => {
                self.mls = sotto_mls::Client::new(
                    self.mls.device_key().clone(),
                    self.mls.certificate().clone(),
                    std::mem::take(&mut data.mls),
                );
                self.data = data;
            }
            Err(_) => self.closed = true,
        }
    }

    /// Adds a payload to the outbox. Saved with the next `persist`.
    fn queue(&mut self, to: Vec<String>, payload: Vec<u8>, kind: OutboundKind) {
        let seq = self
            .data
            .outbox
            .iter()
            .map(|o| o.seq)
            .max()
            .map_or(0, |s| s + 1);
        self.data.outbox.push(Outbound {
            seq,
            to,
            payload,
            kind,
            queued_at_ms: crate::core::now_ms(),
        });
    }

    fn conversation_mut(&mut self, id: &ConversationId) -> Result<&mut StoredConversation> {
        self.data
            .conversations
            .iter_mut()
            .find(|c| &c.id == id)
            .ok_or_else(|| CoreError::invalid_input("no such conversation"))
    }

    fn conversation_for_group(&mut self, group: &[u8]) -> Option<&mut StoredConversation> {
        self.data
            .conversations
            .iter_mut()
            .find(|c| c.groups.iter().any(|g| g == group))
    }

    /// Device mailboxes of everyone in `group` except this device.
    fn recipients(&self, group: &[u8]) -> Result<Vec<String>> {
        Ok(self
            .mls
            .members(group)
            .map_err(|e| CoreError::storage(e.to_string()))?
            .iter()
            .map(|c| c.device_key.id())
            .filter(|d| d != &self.my_device)
            .collect())
    }

    /// Encrypts `env` for the conversation's current group.
    fn seal(&self, conv: &StoredConversation, env: &Envelope) -> Result<(Vec<String>, Vec<u8>)> {
        let group = conv
            .send_group()
            .ok_or_else(|| CoreError::storage("conversation has no group"))?;
        let ct = self
            .mls
            .encrypt(group, &env.encode())
            .map_err(|e| CoreError::storage(e.to_string()))?;
        Ok((self.recipients(group)?, ct))
    }
}

/// The messaging half of an unlocked device. [`close`](Self::close) it on lock;
/// dropping it also stops background sync.
pub struct Messenger {
    shared: Arc<Shared>,
    sync: StdMutex<Option<JoinHandle<()>>>,
    rt: tokio::runtime::Handle,
}

impl std::fmt::Debug for Messenger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Messenger").finish_non_exhaustive()
    }
}

impl Drop for Messenger {
    fn drop(&mut self) {
        if let Some(h) = self.sync.lock().unwrap_or_else(|p| p.into_inner()).take() {
            h.abort();
        }
    }
}

impl Messenger {
    /// Opens the local database and starts syncing with the delivery server on `rt`.
    /// Runs blocking file I/O; call it from a blocking context.
    pub fn open(
        contents: &VaultContents,
        local_key: LocalKey,
        data_dir: &std::path::Path,
        events: broadcast::Sender<CoreEvent>,
        rt: tokio::runtime::Handle,
    ) -> Result<Self> {
        let dir_lock = DirLock::acquire(data_dir)?;
        let store = Store::new(data_dir, local_key);
        let mut data = store.load()?;
        let mls = sotto_mls::Client::new(
            contents.device_key.clone(),
            contents.certificate.clone(),
            std::mem::take(&mut data.mls),
        );
        // An address saved by an older build (http://...) falls back to the default.
        let server = check_server_url(&data.settings.server_url)
            .unwrap_or_else(|_| Settings::default().server_url);
        data.settings.server_url = server.clone();
        let delivery = new_delivery(
            &data,
            &server,
            contents.device_key.clone(),
            contents.certificate.clone(),
        )?;
        let username = data.me.username.clone();
        let state = State {
            data,
            mls,
            store,
            me: AccountId::new(contents.account_key.account_id()),
            my_device: contents.device_key.public().id(),
            closed: false,
        };
        let m = Self {
            shared: Arc::new(Shared {
                state: Mutex::new(state),
                delivery: StdMutex::new(Arc::new(delivery)),
                events,
                flushing: Mutex::new(()),
                username: StdMutex::new(username),
                dir_lock: StdMutex::new(Some(dir_lock)),
                kt_turn: Mutex::new(()),
            }),
            sync: StdMutex::new(None),
            rt,
        };
        m.restart_sync();
        Ok(m)
    }

    /// Stops sync, waits for any call that is mid-write, and refuses all writes after.
    /// A call still holding this messenger (say, waiting on the server) can finish its
    /// request but can no longer touch the local database. Then lets go of the data
    /// folder, so it can be deleted or opened again.
    pub async fn close(&self) {
        if let Some(h) = self.sync.lock().unwrap_or_else(|p| p.into_inner()).take() {
            h.abort();
        }
        self.shared.state.lock().await.closed = true;
        drop(
            self.shared
                .dir_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take(),
        );
    }

    fn restart_sync(&self) {
        let mut slot = self.sync.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = slot.take() {
            h.abort();
        }
        *slot = Some(self.rt.spawn(sync_loop(self.shared.clone())));
    }

    fn delivery(&self) -> Arc<Delivery> {
        self.shared.delivery()
    }

    // ---- Settings ---------------------------------------------------------------------

    pub async fn settings(&self) -> Settings {
        self.shared.state.lock().await.data.settings.clone()
    }

    pub async fn update_settings(&self, mut settings: Settings) -> Result<Settings> {
        settings.server_url = check_server_url(&settings.server_url)?;
        let mut st = self.shared.state.lock().await;
        let changed = st.data.settings.server_url != settings.server_url;
        st.data.settings = settings.clone();
        st.persist()?;
        if changed {
            let d = new_delivery(
                &st.data,
                &settings.server_url,
                st.mls.device_key().clone(),
                st.mls.certificate().clone(),
            )?;
            *self
                .shared
                .delivery
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Arc::new(d);
            drop(st);
            self.restart_sync();
        }
        Ok(settings)
    }

    // ---- Conversations ----------------------------------------------------------------

    pub async fn conversations(&self) -> Vec<ConversationSummary> {
        let st = self.shared.state.lock().await;
        let mut list: Vec<_> = st
            .data
            .conversations
            .iter()
            .map(|c| summary(c, &st.data))
            .collect();
        list.sort_by(|a, b| {
            b.last_activity_ms
                .unwrap_or(0)
                .cmp(&a.last_activity_ms.unwrap_or(0))
        });
        list
    }

    /// Opens (or returns the existing) DM with `account`: claims one key package per
    /// device of theirs, checks each against the account ID, creates the MLS group and
    /// sends each device its Welcome.
    pub async fn start_dm(&self, account: &str) -> Result<ConversationSummary> {
        let key = RootPublicKey::from_account_id(account).ok_or_else(|| {
            CoreError::invalid_input(
                "that isn't an account ID (52 letters and digits, from Settings → My account)",
            )
        })?;
        let peer = AccountId::new(key.account_id());
        {
            let st = self.shared.state.lock().await;
            if peer == st.me {
                return Err(CoreError::invalid_input(
                    "that's your own account ID; paste the other person's",
                ));
            }
            if let Some(c) = st.data.conversations.iter().find(|c| c.peer == peer) {
                return Ok(summary(c, &st.data));
            }
        }
        // Not holding the state lock while waiting on the server. Only devices the key
        // log lists for this account are messaged.
        let Some(logged) = self.shared.kt_account(&key).await? else {
            return Err(CoreError::invalid_state(
                "that account isn't in this server's key log yet. They need to open Sotto, connected to the same server, first",
            ));
        };
        let logged_hashes: Vec<String> = logged
            .devices
            .iter()
            .map(|(_, h)| trust::hash_b64(h))
            .collect();
        let packages = self.delivery().claim_key_packages(peer.as_str()).await?;
        let mut st = self.shared.state.lock().await;
        if st.closed {
            return Err(CoreError::invalid_state("this device is locked"));
        }
        // Opened meanwhile (by another call, or their Welcome arrived).
        if let Some(c) = st.data.conversations.iter().find(|c| c.peer == peer) {
            return Ok(summary(c, &st.data));
        }
        let mut events = Vec::new();
        let mut verified = Vec::new();
        for kp in &packages {
            let Ok(v) = st.mls.verify_key_package(kp, &key) else {
                continue;
            };
            if logged_hashes.contains(&trust::hash_b64(&sotto_kt::cert_hash(&v.certificate))) {
                verified.push(v);
            } else {
                let who = display_name(&peer, logged.username.as_deref());
                st.warn(
                    format!("The server offered a device for {who} that isn't in its key log. Sotto left it out of the conversation."),
                    None,
                    &mut events,
                );
            }
        }
        if verified.is_empty() {
            self.shared.commit(st, events).await?;
            return Err(CoreError::invalid_state(
                "that account has no devices on this server yet. They need to open Sotto, connected to the same server, first",
            ));
        }
        let devices: Vec<String> = verified
            .iter()
            .map(|v| v.certificate.device_key.id())
            .collect();
        let (group, welcome) = st
            .mls
            .create_group(&verified)
            .map_err(|e| CoreError::storage(e.to_string()))?;
        // The group, the conversation and the Welcome are saved together before
        // anything is sent; the outbox then delivers the Welcome, retrying if needed.
        st.queue(devices, welcome, OutboundKind::Welcome);
        let now = crate::core::now_ms();
        let conv = StoredConversation {
            id: dm_id(&peer),
            peer: peer.clone(),
            groups: vec![group],
            created_at_ms: now,
            last_activity_ms: Some(now),
            unread: 0,
        };
        st.data.contacts.retain(|c| c.account != peer);
        st.data.contacts.push(crate::store::StoredContact {
            account: peer.clone(),
            username: logged.username.clone(),
            devices: logged_hashes,
            verified: false,
            kt_ok: true,
        });
        let s = summary(&conv, &st.data);
        st.data.conversations.push(conv);
        st.persist()?;
        drop(st);
        for e in events {
            self.shared.emit(e);
        }
        self.shared
            .emit(CoreEvent::ConversationChanged { id: s.id.clone() });
        // If this fails the Welcome stays queued and sync sends it later.
        let _ = self.shared.flush().await;
        Ok(s)
    }

    pub async fn messages(
        &self,
        conversation: &ConversationId,
        before: Option<&MessageId>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let mut st = self.shared.state.lock().await;
        let conv = st.conversation_mut(conversation)?;
        let had_unread = conv.unread > 0;
        conv.unread = 0;
        let (_, expired) = expire(&mut st.data, crate::core::now_ms());
        let all: Vec<&Message> = st
            .data
            .messages
            .iter()
            .filter(|m| &m.conversation == conversation)
            .collect();
        let end = before
            .and_then(|b| all.iter().position(|m| &m.id == b))
            .unwrap_or(all.len());
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let out: Vec<Message> = all[end.saturating_sub(limit)..end]
            .iter()
            .map(|m| (*m).clone())
            .collect();
        if had_unread || expired {
            st.persist()?;
        }
        Ok(out)
    }

    pub async fn send_text(&self, conversation: &ConversationId, text: String) -> Result<Message> {
        if text.trim().is_empty() {
            return Err(CoreError::invalid_input("message is empty"));
        }
        if text.len() > MAX_TEXT_BYTES {
            return Err(CoreError::invalid_input(format!(
                "message is too long (over {} KB)",
                MAX_TEXT_BYTES / 1024
            )));
        }
        let id = new_message_id()?;
        let now = crate::core::now_ms();
        let mut st = self.shared.state.lock().await;
        let conv = st.conversation_mut(conversation)?.clone();
        let env = Envelope::new(Body::Text {
            id: id.clone(),
            sent_at_ms: now,
            text: text.clone(),
        })
        .with_head(Shared::gossip_head(&st));
        let (to, ct) = st.seal(&conv, &env)?;
        let message = Message {
            id: MessageId::new(id),
            conversation: conversation.clone(),
            sender: Some(st.me.clone()),
            sent_at_ms: now,
            body: MessageBody::Text { text },
            delivery: Some(DeliveryStatus::Sent),
        };
        st.data.messages.push(message.clone());
        st.conversation_mut(conversation)?.last_activity_ms = Some(now);
        st.queue(
            to,
            ct,
            OutboundKind::Text {
                message: message.id.clone(),
            },
        );
        st.persist()?;
        drop(st);
        self.deliver(&message.id).await
    }

    /// Sends a failed message again, with the same ID.
    pub async fn retry(&self, id: &MessageId) -> Result<Message> {
        let mut st = self.shared.state.lock().await;
        let mut message = st
            .data
            .messages
            .iter()
            .find(|m| &m.id == id && m.delivery.is_some())
            .cloned()
            .ok_or_else(|| CoreError::invalid_input("no such message of yours"))?;
        if message.delivery != Some(DeliveryStatus::Failed) {
            return Err(CoreError::invalid_state(
                "only failed messages can be retried",
            ));
        }
        let MessageBody::Text { text } = &message.body else {
            return Err(CoreError::invalid_state(
                "only text messages can be retried",
            ));
        };
        let conv = st.conversation_mut(&message.conversation)?.clone();
        let env = Envelope::new(Body::Text {
            id: id.to_string(),
            sent_at_ms: message.sent_at_ms,
            text: text.clone(),
        })
        .with_head(Shared::gossip_head(&st));
        let (to, ct) = st.seal(&conv, &env)?;
        // A retry restarts the 30-day clock from now.
        message.sent_at_ms = crate::core::now_ms();
        message.delivery = Some(DeliveryStatus::Sent);
        set_message(&mut st.data, &message);
        st.queue(
            to,
            ct,
            OutboundKind::Text {
                message: id.clone(),
            },
        );
        st.persist()?;
        drop(st);
        let m = self.deliver(id).await?;
        self.shared
            .emit(CoreEvent::MessageUpdated { message: m.clone() });
        Ok(m)
    }

    // ---- Key transparency --------------------------------------------------------------

    /// This account's username, as last confirmed by the key log.
    pub fn username(&self) -> Option<String> {
        self.shared.username()
    }

    pub async fn set_username(&self, username: &str) -> Result<String> {
        self.shared.set_username(username).await
    }

    pub async fn lookup_username(&self, username: &str) -> Result<Contact> {
        self.shared.lookup_username(username).await
    }

    pub async fn contacts(&self) -> Vec<Contact> {
        self.shared.contacts().await
    }

    pub async fn mark_verified(&self, account: &AccountId) -> Result<()> {
        self.shared.mark_verified(account).await
    }

    pub async fn trust_checks(&self) -> Vec<TrustCheck> {
        self.shared.trust_checks().await
    }

    /// Flushes the outbox (which marks the message failed if the server can't be
    /// reached), then returns the message as stored, so a receipt that raced the send
    /// is reflected.
    async fn deliver(&self, id: &MessageId) -> Result<Message> {
        let _ = self.shared.flush().await;
        let st = self.shared.state.lock().await;
        st.data
            .messages
            .iter()
            .find(|m| &m.id == id)
            .cloned()
            .ok_or_else(|| CoreError::storage("sent message went missing"))
    }
}

fn new_delivery(
    data: &LocalData,
    server: &str,
    device_key: sotto_identity::DeviceKey,
    certificate: sotto_identity::DeviceCertificate,
) -> Result<Delivery> {
    let base = crate::net::ServerAddress::parse(server)?.base();
    Delivery::new(server, data.server_pin(&base), device_key, certificate)
}

fn set_message(data: &mut LocalData, message: &Message) {
    if let Some(m) = data.messages.iter_mut().find(|m| m.id == message.id) {
        *m = message.clone();
    }
}

impl Shared {
    fn username(&self) -> Option<String> {
        self.username
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn set_username_cache(&self, name: Option<String>) {
        *self.username.lock().unwrap_or_else(|p| p.into_inner()) = name;
    }

    fn delivery(&self) -> Arc<Delivery> {
        self.delivery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn emit(&self, e: CoreEvent) {
        // No subscribers is fine.
        let _ = self.events.send(e);
    }

    /// Posts the outbox in order. A payload leaves the outbox only once the server has
    /// it (or has refused it for good). If the server can't be reached, queued texts
    /// are marked failed, as promised to the user, and can be retried; Welcomes and
    /// receipts stay queued for the next attempt.
    async fn flush(&self) -> Result<()> {
        let _one = self.flushing.lock().await;
        loop {
            let next = {
                let st = self.state.lock().await;
                if st.closed {
                    return Ok(());
                }
                st.data.outbox.first().cloned()
            };
            let Some(item) = next else {
                return Ok(());
            };
            let sent = self.delivery().send(&item.to, &item.payload).await;
            let mut st = self.state.lock().await;
            if st.closed {
                return Ok(());
            }
            let mut updated = Vec::new();
            // Matched on the whole item, not just its number: while the request was out
            // the item may have expired and a new one taken its number.
            let is_item = |o: &Outbound| o.seq == item.seq && o.payload == item.payload;
            let still_queued = st.data.outbox.iter().any(is_item);
            match &sent {
                _ if !still_queued => {}
                Ok(()) => st.data.outbox.retain(|o| !is_item(o)),
                Err(e) if is_refusal(e) => {
                    st.data.outbox.retain(|o| !is_item(o));
                    if let OutboundKind::Text { message } = &item.kind {
                        updated.extend(fail_message(&mut st.data, message));
                    }
                }
                Err(_) => {
                    let texts: Vec<MessageId> = st
                        .data
                        .outbox
                        .iter()
                        .filter_map(|o| match &o.kind {
                            OutboundKind::Text { message } => Some(message.clone()),
                            _ => None,
                        })
                        .collect();
                    st.data
                        .outbox
                        .retain(|o| !matches!(o.kind, OutboundKind::Text { .. }));
                    for id in &texts {
                        updated.extend(fail_message(&mut st.data, id));
                    }
                }
            }
            st.persist()?;
            drop(st);
            for message in updated {
                self.emit(CoreEvent::MessageUpdated { message });
            }
            if let Err(e) = sent {
                if !is_refusal(&e) {
                    return Err(e);
                }
            }
        }
    }

    /// Saves a server key trusted on first connection, so a different key from the same
    /// address is refused from now on.
    async fn remember_pin(&self, delivery: &Delivery) -> Result<()> {
        let Some(pin) = delivery.learned_pin() else {
            return Ok(());
        };
        let base = delivery.address_base();
        let mut st = self.state.lock().await;
        if st.data.server_pin(&base).is_none() {
            st.data.server_pins.push((base, pin));
            st.persist()?;
        }
        Ok(())
    }

    /// Local upkeep that doesn't depend on mail arriving: the 30-day delivery timeout.
    async fn maintain(&self) -> Result<()> {
        let mut st = self.state.lock().await;
        if st.closed {
            return Ok(());
        }
        let (changed, any) = expire(&mut st.data, crate::core::now_ms());
        if any {
            st.persist()?;
        }
        drop(st);
        for message in changed {
            self.emit(CoreEvent::MessageUpdated { message });
        }
        Ok(())
    }

    /// Tops up this device's key packages on the server. The new secrets are saved
    /// before the packages are published, so a crash can't strand a published package.
    async fn replenish(&self) -> Result<()> {
        let delivery = self.delivery();
        let have = delivery.key_package_count().await?;
        if have >= KEY_PACKAGE_LOW {
            return Ok(());
        }
        let packages = {
            let mut st = self.state.lock().await;
            let p = st
                .mls
                .new_key_packages(KEY_PACKAGE_TARGET - have)
                .map_err(|e| CoreError::storage(e.to_string()))?;
            st.persist()?;
            p
        };
        delivery.upload_key_packages(&packages).await?;
        Ok(())
    }

    /// Decrypts a batch from the mailbox and saves the result with the receipts it calls
    /// for in the outbox, then acknowledges the batch (so the server deletes it) and
    /// sends the receipts.
    async fn handle(&self, batch: Vec<crate::net::Incoming>) -> Result<()> {
        let mut events = Vec::new();
        let mut joined = false;
        let mut gossip: Vec<(ConversationId, sotto_kt::wire::SignedHead)> = Vec::new();
        let mut new_peers: Vec<(AccountId, Vec<sotto_identity::DeviceCertificate>)> = Vec::new();
        let ids: Vec<String> = batch.iter().map(|i| i.id.clone()).collect();
        {
            let mut st = self.state.lock().await;
            for item in batch {
                // Anything that doesn't decrypt or verify is dropped (and acknowledged):
                // replays, junk, or messages for groups this device isn't in.
                let Ok(received) = st.mls.receive(&item.payload) else {
                    continue;
                };
                match received {
                    Received::Joined { group, members } => {
                        joined = true;
                        if let Some((e, peer)) = on_joined(&mut st, group, &members) {
                            events.push(e);
                            let theirs = members
                                .iter()
                                .filter(|c| c.account_key.account_id() == peer.as_str())
                                .cloned()
                                .collect();
                            new_peers.push((peer, theirs));
                        }
                    }
                    Received::Application {
                        group,
                        sender,
                        plaintext,
                    } => {
                        if let Some(g) =
                            on_application(&mut st, &group, &sender, &plaintext, &mut events)
                        {
                            // Every distinct head: any one of them may be the
                            // evidence of a fork.
                            if !gossip.iter().any(|(_, h)| h == &g.1) {
                                gossip.push(g);
                            }
                        }
                    }
                }
            }
            for m in expire(&mut st.data, crate::core::now_ms()).0 {
                events.push(CoreEvent::MessageUpdated { message: m });
            }
            st.persist()?;
        }
        for e in events {
            self.emit(e);
        }
        self.delivery().ack(&ids).await?;
        self.flush().await?;
        if joined {
            // A Welcome used up one of our key packages.
            self.replenish().await?;
        }
        // Key log checks: who the new conversations are with, and whether the heads
        // people sent match this device's log. Problems surface as warnings, not as a
        // dropped connection.
        for (peer, devices) in new_peers {
            let _ = self.watch_contact(&peer).await;
            let _ = self.check_members(&peer, &devices).await;
        }
        for (conv, head) in gossip {
            let _ = self.check_gossip(&conv, &head).await;
        }
        Ok(())
    }
}

fn on_joined(
    st: &mut State,
    group: Vec<u8>,
    members: &[sotto_identity::DeviceCertificate],
) -> Option<(CoreEvent, AccountId)> {
    let mut peers: Vec<AccountId> = members
        .iter()
        .map(|c| AccountId::new(c.account_key.account_id()))
        .filter(|a| a != &st.me)
        .collect();
    peers.sort();
    peers.dedup();
    // Only DMs exist so far; groups of more people arrive in milestone 5.
    let [peer] = peers.as_slice() else {
        return None;
    };
    let now = crate::core::now_ms();
    let id = dm_id(peer);
    match st.data.conversations.iter_mut().find(|c| &c.peer == peer) {
        Some(c) => {
            if !c.groups.contains(&group) {
                c.groups.push(group);
            }
        }
        None => st.data.conversations.push(StoredConversation {
            id: id.clone(),
            peer: peer.clone(),
            groups: vec![group],
            created_at_ms: now,
            last_activity_ms: Some(now),
            unread: 0,
        }),
    }
    Some((CoreEvent::ConversationChanged { id }, peer.clone()))
}

fn on_application(
    st: &mut State,
    group: &[u8],
    sender: &sotto_identity::DeviceCertificate,
    plaintext: &[u8],
    events: &mut Vec<CoreEvent>,
) -> Option<(ConversationId, sotto_kt::wire::SignedHead)> {
    let env = serde_json::from_slice::<Envelope>(plaintext).ok()?;
    let from = AccountId::new(sender.account_key.account_id());
    if from == st.me {
        return None;
    }
    let conv = st.conversation_for_group(group)?;
    if conv.peer != from {
        return None;
    }
    let conv_id = conv.id.clone();
    let gossip = env.head.clone().map(|h| (conv_id.clone(), h));
    match env.body {
        Body::Text {
            id,
            sent_at_ms,
            text,
        } => {
            let already =
                st.data.messages.iter().any(|m| {
                    m.conversation == conv_id && m.id.as_str() == id && m.delivery.is_none()
                });
            if !already {
                let message = Message {
                    id: MessageId::new(id.clone()),
                    conversation: conv_id.clone(),
                    sender: Some(from),
                    sent_at_ms,
                    body: MessageBody::Text {
                        text: text.chars().take(MAX_TEXT_BYTES).collect(),
                    },
                    delivery: None,
                };
                st.data.messages.push(message.clone());
                if let Ok(c) = st.conversation_mut(&conv_id) {
                    c.unread = c.unread.saturating_add(1);
                    c.last_activity_ms = Some(crate::core::now_ms());
                }
                events.push(CoreEvent::MessageReceived { message });
            }
            // Receipt on the group it came in on, to everyone else in it.
            let receipt = Envelope::new(Body::Receipt { ids: vec![id] }).encode();
            if let (Ok(ct), Ok(to)) = (st.mls.encrypt(group, &receipt), st.recipients(group)) {
                st.queue(to, ct, OutboundKind::Receipt);
            }
        }
        Body::Receipt { ids } => {
            for m in st.data.messages.iter_mut().filter(|m| {
                m.conversation == conv_id
                    && m.delivery.is_some()
                    && m.delivery != Some(DeliveryStatus::Delivered)
                    && ids.iter().any(|i| i == m.id.as_str())
            }) {
                m.delivery = Some(DeliveryStatus::Delivered);
                events.push(CoreEvent::MessageUpdated { message: m.clone() });
            }
        }
    }
    gossip
}

/// What to tell the user about a connection problem: the network error's own words,
/// without the "network error:" prefix.
fn detail(e: &CoreError) -> String {
    match e {
        CoreError::Network { message } => message.clone(),
        other => other.to_string(),
    }
}

/// Keeps this device connected: signs in, keeps key packages topped up, long-polls the
/// mailbox, and reports connection changes. Retries with backoff forever; aborted
/// when the device locks.
async fn sync_loop(shared: Arc<Shared>) {
    let mut backoff = Duration::from_secs(1);
    let mut connected: Option<bool> = None;
    let mut set = |shared: &Shared, now: bool, detail: Option<String>| {
        if connected != Some(now) {
            connected = Some(now);
            shared.emit(CoreEvent::ConnectionChanged {
                connected: now,
                detail,
            });
        }
    };
    loop {
        let delivery = shared.delivery();
        let _ = shared.maintain().await;
        let result = async {
            delivery.connect().await?;
            shared.remember_pin(&delivery).await?;
            shared.replenish().await?;
            // Anything left over from before (a crash, a lock, being offline).
            shared.flush().await?;
            Ok::<_, CoreError>(())
        }
        .await;
        if let Err(e) = result {
            set(&shared, false, Some(detail(&e)));
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
            continue;
        }
        set(&shared, true, None);
        backoff = Duration::from_secs(1);
        // Key log problems are reported as warnings; they don't mean the connection
        // dropped.
        let _ = shared.watch().await;
        let mut stock_checked = tokio::time::Instant::now();
        loop {
            // Claims that never turned into a Welcome still use up key packages.
            if stock_checked.elapsed() >= KEY_PACKAGE_CHECK {
                stock_checked = tokio::time::Instant::now();
                if let Err(e) = shared.replenish().await {
                    set(&shared, false, Some(detail(&e)));
                    tokio::time::sleep(backoff).await;
                    break;
                }
                let _ = shared.watch().await;
            }
            let r = match delivery.fetch(FETCH_WAIT).await {
                Ok(batch) if batch.is_empty() => shared.flush().await,
                Ok(batch) => shared.handle(batch).await,
                Err(e) => Err(e),
            };
            // Expiry runs on a clock, not only when mail arrives.
            let _ = shared.maintain().await;
            if let Err(e) = r {
                set(&shared, false, Some(detail(&e)));
                tokio::time::sleep(backoff).await;
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_format_is_stable() {
        let e = Envelope::new(Body::Text {
            id: "abc".into(),
            sent_at_ms: 5,
            text: "hi".into(),
        });
        assert_eq!(
            String::from_utf8(e.encode()).unwrap(),
            r#"{"v":1,"body":{"type":"text","id":"abc","sentAtMs":5,"text":"hi"}}"#
        );
        let r = Envelope::new(Body::Receipt {
            ids: vec!["abc".into()],
        });
        assert_eq!(
            String::from_utf8(r.encode()).unwrap(),
            r#"{"v":1,"body":{"type":"receipt","ids":["abc"]}}"#
        );
    }

    #[test]
    fn sent_messages_fail_after_thirty_days_without_a_receipt() {
        let msg = |id: &str, at: u64, d: Option<DeliveryStatus>| Message {
            id: MessageId::new(id),
            conversation: ConversationId::new("dm:x"),
            sender: None,
            sent_at_ms: at,
            body: MessageBody::Text { text: "t".into() },
            delivery: d,
        };
        let now = DELIVERY_TIMEOUT_MS * 2;
        let mut data = LocalData {
            messages: vec![
                msg("old", 1, Some(DeliveryStatus::Sent)),
                msg("recent", now - 1000, Some(DeliveryStatus::Sent)),
                msg("delivered", 1, Some(DeliveryStatus::Delivered)),
                msg("received", 1, None),
            ],
            ..LocalData::default()
        };
        let (changed, any) = expire(&mut data, now);
        assert!(any);
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].id.as_str(), "old");
        assert_eq!(data.messages[0].delivery, Some(DeliveryStatus::Failed));
        assert_eq!(data.messages[1].delivery, Some(DeliveryStatus::Sent));
    }
}
