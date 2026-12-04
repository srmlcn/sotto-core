//! Conversations: DMs (MLS groups of two) and groups (up to ten people), carried by the
//! delivery service, remembered in the encrypted local database.
//!
//! What travels inside MLS is a small JSON [`Envelope`]: a text message, a delivery
//! receipt, delivery tokens, a group name, a friend-request accept. The server sees
//! none of it; it sees MLS ciphertext addressed to device mailboxes.
//!
//! **Friends** (Spencer's decision, 2026-12-02): only friends can message each other.
//! A friend request is a DM Welcome sent signed in, so the server can rate-limit it;
//! the DM opens when the other person accepts. Group invites are limited to friends.
//!
//! **Sealed sender**: everything else is sent without signing in, over a separate
//! connection, with each recipient device's delivery token. Devices share their tokens
//! inside MLS (a [`Body::Tokens`] message): with a friend when the request is made and
//! accepted, and with a group when they join (the member who adds someone also passes
//! on every member's token, so the newcomer can reach people who aren't its friends).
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

mod groups;
mod trust;

pub use trust::display_name;

use crate::error::{CoreError, Result};
use crate::net::{check_server_url, is_rate_limited, is_refusal, Delivery};
use crate::store::{
    DirLock, LocalData, Outbound, OutboundKind, Store, StoredConversation, DATA_VERSION,
};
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
    /// Delivery tokens: the sender's own, and (from a member who just added someone)
    /// every other member's it knows.
    Tokens {
        tokens: Vec<TokenEntry>,
    },
    /// The friend request this DM started with is accepted.
    Accept {},
    /// A group's name. `set_at_ms` and `by` (the renaming device) order renames; `by`
    /// is given when a member passes on someone else's name to a newcomer.
    GroupMeta {
        name: String,
        set_at_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenEntry {
    device: String,
    /// base64
    token: String,
}

/// Longest group name, in characters.
pub const MAX_GROUP_NAME: usize = 64;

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

/// What a conversation looks like in a list. Groups need the MLS state for who's in
/// them.
fn summary(c: &StoredConversation, st: &State) -> ConversationSummary {
    let data = &st.data;
    let (title, member_count) = match c.kind {
        ConversationKind::Direct => (
            data.contact(&c.peer)
                .and_then(|s| s.username.clone())
                .unwrap_or_else(|| short_account(&c.peer)),
            2,
        ),
        ConversationKind::Group => {
            let others = c
                .send_group()
                .map(|g| st.accounts_in(g))
                .unwrap_or_default();
            let title = match &c.name {
                Some(n) if !n.text.trim().is_empty() => n.text.clone(),
                _ => {
                    let names: Vec<String> = others.iter().take(3).map(|a| st.display(a)).collect();
                    if names.is_empty() {
                        "Group".to_owned()
                    } else {
                        names.join(", ")
                    }
                }
            };
            (title, u32::try_from(others.len() + 1).unwrap_or(u32::MAX))
        }
    };
    ConversationSummary {
        id: c.id.clone(),
        kind: c.kind,
        title,
        member_count,
        unread: c.unread,
        last_activity_ms: c.last_activity_ms,
        text_channel: ChannelId::new(format!("{}/text", c.id)),
        voice_channel: ChannelId::new(format!("{}/voice", c.id)),
    }
}

/// Whether a conversation shows in the list: a DM once you're friends and someone has
/// written in it (Spencer, 2026-12-02: no empty DMs for every friend), a group until
/// you leave it. `written` holds the conversations with at least one real message.
fn visible(
    c: &StoredConversation,
    data: &LocalData,
    written: &std::collections::HashSet<&ConversationId>,
) -> bool {
    match c.kind {
        ConversationKind::Direct => {
            data.friend_state(&c.peer) == FriendState::Friends && written.contains(&c.id)
        }
        ConversationKind::Group => !c.leaving,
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
    /// Group changes and incoming mail take turns: between the server taking this
    /// device's commit and the commit being applied here, nothing from the next epoch
    /// may be processed.
    group_turn: Mutex<()>,
    /// Friend requests the server turned down since last asked, and why.
    request_errors: StdMutex<Vec<(AccountId, String)>>,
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
        self.queue_with(to, payload, Vec::new(), kind);
    }

    /// Like [`State::queue`], with more payloads sent after the first in the same
    /// request.
    fn queue_with(
        &mut self,
        to: Vec<String>,
        payload: Vec<u8>,
        then: Vec<Vec<u8>>,
        kind: OutboundKind,
    ) {
        if to.is_empty() {
            return;
        }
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
            then,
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

    /// The other accounts in `group`.
    fn accounts_in(&self, group: &[u8]) -> Vec<AccountId> {
        let mut out: Vec<AccountId> = self
            .mls
            .members(group)
            .unwrap_or_default()
            .iter()
            .map(|c| AccountId::new(c.account_key.account_id()))
            .filter(|a| a != &self.me)
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// The devices `accounts` have in `group`.
    fn devices_of(&self, group: &[u8], accounts: &[AccountId]) -> Vec<String> {
        self.mls
            .members(group)
            .unwrap_or_default()
            .iter()
            .filter(|c| {
                accounts
                    .iter()
                    .any(|a| a.as_str() == c.account_key.account_id())
            })
            .map(|c| c.device_key.id())
            .filter(|d| d != &self.my_device)
            .collect()
    }

    /// This device's own delivery token entry.
    fn my_token(&self) -> TokenEntry {
        TokenEntry {
            device: self.my_device.clone(),
            token: self.data.token.clone().unwrap_or_default(),
        }
    }

    /// Encrypts `body` for `group` and queues it for `to`.
    fn send_in(
        &mut self,
        group: &[u8],
        to: Vec<String>,
        body: Body,
        kind: OutboundKind,
    ) -> Result<()> {
        if to.is_empty() {
            return Ok(());
        }
        let ct = self
            .mls
            .encrypt(group, &Envelope::new(body).encode())
            .map_err(|e| CoreError::storage(e.to_string()))?;
        self.queue(to, ct, kind);
        Ok(())
    }

    /// Every token this device knows for `group`'s members, its own included: what a
    /// member who just added someone passes on.
    fn directory(&self, group: &[u8]) -> Vec<TokenEntry> {
        let mut out = vec![self.my_token()];
        for c in self.mls.members(group).unwrap_or_default() {
            let d = c.device_key.id();
            if d == self.my_device {
                continue;
            }
            if let Some(t) = self.data.tokens.iter().find(|t| t.device == d) {
                out.push(TokenEntry {
                    device: d,
                    token: t.token.clone(),
                });
            }
        }
        out
    }

    /// Refuses to send in a DM before the friend request is accepted, or in a group
    /// this device is leaving.
    fn check_can_send(&self, conv: &StoredConversation) -> Result<()> {
        match conv.kind {
            ConversationKind::Direct => match self.data.friend_state(&conv.peer) {
                FriendState::Friends => Ok(()),
                _ => Err(CoreError::invalid_state(
                    "you can message them once you're friends",
                )),
            },
            ConversationKind::Group if conv.leaving => {
                Err(CoreError::invalid_state("you left this group"))
            }
            ConversationKind::Group => Ok(()),
        }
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
        let mut state = State {
            data,
            mls,
            store,
            me: AccountId::new(contents.account_key.account_id()),
            my_device: contents.device_key.public().id(),
            closed: false,
        };
        if state.data.token.is_none() || state.data.version < DATA_VERSION {
            upgrade(&mut state)?;
            state.persist()?;
        }
        let m = Self {
            shared: Arc::new(Shared {
                state: Mutex::new(state),
                delivery: StdMutex::new(Arc::new(delivery)),
                events,
                flushing: Mutex::new(()),
                username: StdMutex::new(username),
                dir_lock: StdMutex::new(Some(dir_lock)),
                kt_turn: Mutex::new(()),
                group_turn: Mutex::new(()),
                request_errors: StdMutex::new(Vec::new()),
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
        let written: std::collections::HashSet<&ConversationId> = st
            .data
            .messages
            .iter()
            .filter(|m| m.sender.is_some())
            .map(|m| &m.conversation)
            .collect();
        let mut list: Vec<_> = st
            .data
            .conversations
            .iter()
            .filter(|c| visible(c, &st.data, &written))
            .map(|c| summary(c, &st))
            .collect();
        list.sort_by(|a, b| {
            b.last_activity_ms
                .unwrap_or(0)
                .cmp(&a.last_activity_ms.unwrap_or(0))
        });
        list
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
            .map(|m| st.render((*m).clone()))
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
        st.check_can_send(&conv)?;
        let group = conv
            .send_group()
            .ok_or_else(|| CoreError::storage("conversation has no group"))?
            .to_vec();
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
        // Delivered once every other person in it has it.
        let accounts = st.accounts_in(&group);
        st.data.awaiting.push(crate::store::Awaiting {
            message: message.id.clone(),
            accounts,
        });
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

    /// Sends a failed message again, with the same ID, to the people who haven't
    /// confirmed they have it.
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
        st.check_can_send(&conv)?;
        let env = Envelope::new(Body::Text {
            id: id.to_string(),
            sent_at_ms: message.sent_at_ms,
            text: text.clone(),
        })
        .with_head(Shared::gossip_head(&st));
        let (mut to, ct) = st.seal(&conv, &env)?;
        let group = conv.send_group().unwrap_or_default().to_vec();
        let current = st.accounts_in(&group);
        // Only people still in the conversation, and only those without it yet.
        let waiting: Vec<AccountId> = match st.data.awaiting.iter().find(|a| &a.message == id) {
            Some(a) => a
                .accounts
                .iter()
                .filter(|x| current.contains(x))
                .cloned()
                .collect(),
            None => current,
        };
        if waiting.is_empty() {
            return Err(CoreError::invalid_state(
                "everyone still in this conversation already has that message",
            ));
        }
        let theirs = st.devices_of(&group, &waiting);
        to.retain(|d| theirs.contains(d));
        st.data.awaiting.retain(|a| &a.message != id);
        st.data.awaiting.push(crate::store::Awaiting {
            message: id.clone(),
            accounts: waiting,
        });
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

/// Gives a device its delivery token, and moves data from before friends: everyone
/// you already had a DM with is a friend, and gets this device's token (sent like a
/// friend request, since you don't have theirs yet).
fn upgrade(st: &mut State) -> Result<()> {
    use base64::Engine;
    if st.data.token.is_none() {
        let mut t = [0u8; 32];
        sotto_identity::random_bytes(&mut t)?;
        st.data.token = Some(base64::engine::general_purpose::STANDARD.encode(t));
    }
    if st.data.version < 1 {
        let dms: Vec<StoredConversation> = st
            .data
            .conversations
            .iter()
            .filter(|c| c.kind == ConversationKind::Direct)
            .cloned()
            .collect();
        for c in dms {
            st.data.contact_mut(&c.peer).friend = FriendState::Friends;
            if let Some(g) = c.send_group() {
                let to = st.recipients(g)?;
                let body = Body::Tokens {
                    tokens: vec![st.my_token()],
                };
                st.send_in(g, to, body, OutboundKind::Introduce)?;
            }
        }
    }
    st.data.version = DATA_VERSION;
    Ok(())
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
    /// it (or has refused it for good). Sealed payloads go only to devices whose
    /// delivery token this device knows; the rest of an item waits until their token
    /// arrives. If the server can't be reached, queued texts are marked failed, as
    /// promised to the user, and can be retried; everything else stays queued for the
    /// next attempt.
    async fn flush(&self) -> Result<()> {
        let _one = self.flushing.lock().await;
        // Items a rate limit held back this time round.
        let mut held: Vec<u64> = Vec::new();
        loop {
            let next = {
                let st = self.state.lock().await;
                if st.closed {
                    return Ok(());
                }
                st.data.outbox.iter().find_map(|o| {
                    if held.contains(&o.seq) {
                        return None;
                    }
                    if o.kind.signed_in() {
                        return Some((o.clone(), Vec::new()));
                    }
                    let ready: Vec<(String, Vec<u8>)> =
                        o.to.iter()
                            .filter_map(|d| st.data.token_of(d).map(|t| (d.clone(), t)))
                            .collect();
                    (!ready.is_empty()).then(|| (o.clone(), ready))
                })
            };
            let Some((item, ready)) = next else {
                return Ok(());
            };
            let delivery = self.delivery();
            let (sent, reached) = if item.kind.signed_in() {
                let mut payloads = vec![item.payload.clone()];
                payloads.extend(item.then.iter().cloned());
                (
                    delivery.send_request(&item.to, &payloads).await,
                    item.to.clone(),
                )
            } else {
                let items: Vec<_> = ready
                    .iter()
                    .map(|(d, t)| (d.clone(), t.clone(), item.payload.clone()))
                    .collect();
                // Devices the server turned away (a stale token, or a full mailbox)
                // keep the item; their token rests for a while (see `token_refused`).
                match delivery.send_sealed(&items, None).await {
                    Ok((rejected, _)) => {
                        let reached: Vec<String> = ready
                            .into_iter()
                            .map(|(d, _)| d)
                            .filter(|d| !rejected.contains(d))
                            .collect();
                        let mut st = self.state.lock().await;
                        st.data.token_refused(&rejected);
                        st.data.token_worked(&reached);
                        drop(st);
                        (Ok(()), reached)
                    }
                    Err(e) => (Err(e), Vec::new()),
                }
            };
            let mut st = self.state.lock().await;
            if st.closed {
                return Ok(());
            }
            let mut updated = Vec::new();
            let mut events = Vec::new();
            // Matched on the whole item, not just its number: while the request was out
            // the item may have expired and a new one taken its number.
            let is_item = |o: &Outbound| o.seq == item.seq && o.payload == item.payload;
            let still_queued = st.data.outbox.iter().any(is_item);
            let limited = sent.as_ref().is_err_and(is_rate_limited);
            match &sent {
                _ if !still_queued => {}
                Ok(()) => {
                    if let Some(o) = st.data.outbox.iter_mut().find(|o| is_item(o)) {
                        o.to.retain(|d| !reached.contains(d));
                    }
                    st.data.outbox.retain(|o| !(is_item(o) && o.to.is_empty()));
                }
                // An introduction can wait for tomorrow's allowance.
                Err(_) if limited && item.kind == OutboundKind::Introduce => held.push(item.seq),
                Err(e) if is_refusal(e) || limited => {
                    st.data.outbox.retain(|o| !is_item(o));
                    match &item.kind {
                        OutboundKind::Text { message } => {
                            updated.extend(fail_message(&mut st.data, message));
                        }
                        OutboundKind::Request { account } => {
                            groups::undo_request(&mut st, account, &mut events);
                            self.request_errors
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .push((account.clone(), groups::reason(e)));
                        }
                        _ => {}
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
            for e in events {
                self.emit(e);
            }
            if let Err(e) = sent {
                if !is_refusal(&e) && !limited {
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

    /// Decrypts a batch from the mailbox and saves the result with what it calls for
    /// (receipts, tokens) in the outbox, then acknowledges the batch (so the server
    /// deletes it) and sends what's queued. Proposals to leave a group are committed
    /// after, and key log checks run last.
    async fn handle(&self, batch: Vec<crate::net::Incoming>) -> Result<()> {
        let mut out = groups::Handled::default();
        let ids: Vec<String> = batch.iter().map(|i| i.id.clone()).collect();
        {
            // No group change of this device's is in flight while mail is processed.
            let _turn = self.group_turn.lock().await;
            // A commit whose answer got lost must be settled first: if the server took
            // it, this batch may already be in the new epoch. Until then the batch
            // stays on the server, unacknowledged.
            let pushed = self.push_commit().await;
            if self.state.lock().await.data.pending_commit.is_some() {
                return Err(pushed.err().unwrap_or_else(|| {
                    CoreError::invalid_state("a group change is still waiting on the server")
                }));
            }
            let mut st = self.state.lock().await;
            for item in batch {
                // Anything that doesn't decrypt or verify is dropped (and acknowledged):
                // replays, junk, or messages for groups this device isn't in.
                let Ok(received) = st.mls.receive(&item.payload) else {
                    continue;
                };
                groups::on_received(&mut st, received, &mut out);
            }
            for m in expire(&mut st.data, crate::core::now_ms()).0 {
                out.events.push(CoreEvent::MessageUpdated { message: m });
            }
            st.persist()?;
        }
        for e in std::mem::take(&mut out.events) {
            self.emit(e);
        }
        self.delivery().ack(&ids).await?;
        self.flush().await?;
        if out.joined {
            // A Welcome used up one of our key packages.
            self.replenish().await?;
        }
        // Leaves proposed in this batch (or left over from before) get committed.
        self.commit_waiting_leaves().await;
        // Key log checks: who's in the new conversations, and whether the heads people
        // sent match this device's log. Problems surface as warnings, not as a dropped
        // connection.
        for (conv, account, devices) in out.new_members {
            let _ = self.watch_contact(&account).await;
            let _ = self.check_members(&conv, &account, &devices).await;
        }
        for (conv, head) in out.gossip {
            let _ = self.check_gossip(&conv, &head).await;
        }
        Ok(())
    }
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
            shared.register_token(&delivery).await?;
            shared.replenish().await?;
            // Anything left over from before (a crash, a lock, being offline): first a
            // group change the server may or may not have, then the outbox.
            shared.resume_commit().await?;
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
