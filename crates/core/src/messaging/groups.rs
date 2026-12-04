//! Friends and groups (milestone 5).
//!
//! **Friend requests.** Asking someone to be friends opens a DM (an MLS group of two)
//! and sends them its Welcome, plus this device's delivery token, signed in so the
//! server can rate-limit requests. The DM stays hidden on both sides until they accept:
//! accepting sends back their token and an [`Body::Accept`], sealed. Declining is
//! silent: their side drops the DM, and the request just stays unanswered.
//!
//! **Groups** (Spencer's rules, 2026-12-02): at most ten people; any member can rename
//! the group or add a friend of theirs; nobody can remove anyone, but anyone can leave.
//! The MLS crate enforces the membership rules on every commit. A group Welcome is only
//! accepted from a friend.
//!
//! **Commits.** A group change (adding someone, or committing someone's leave) is a
//! commit, and only one commit per epoch can win. The server accepts the first it sees
//! for each epoch and turns the rest away (HTTP 409); the loser drops its commit and
//! processes the winner. A commit is applied here only after the server has it, and the
//! mailbox waits meanwhile (see `Shared::group_turn`), so nothing from the new epoch is
//! processed before this device is in it. A commit shows the server the current
//! epoch's key and the hash of the next one's (`sotto_mls::Client::epoch_keys`), so
//! only someone in the group now can claim its next epoch: not someone who has left.

use sotto_identity::DeviceCertificate;
use sotto_mls::{Commit, VerifiedKeyPackage};

use super::*;
use crate::net::is_conflict;
use crate::store::{GroupName, PendingCommit};

/// Group names dated further ahead than this are ignored.
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The words to show for a friend request the server turned down.
pub(super) fn reason(e: &CoreError) -> String {
    match e {
        CoreError::Network { message } => crate::net::refusal_reason(e)
            .or_else(|| message.split_once(": ").map(|(_, r)| r))
            .unwrap_or(message)
            .to_owned(),
        other => other.to_string(),
    }
}

/// A group conversation's ID.
pub fn group_conv_id(group: &[u8]) -> ConversationId {
    let tail = group
        .strip_prefix(sotto_mls::GROUP_ID_PREFIX)
        .unwrap_or(group);
    ConversationId::new(format!(
        "group:{}",
        data_encoding::BASE32_NOPAD
            .encode(tail)
            .to_ascii_lowercase()
    ))
}

/// Marks an account in a system note. Notes are stored with the marker and shown with
/// the account's current name, so a member whose username arrives later (from the key
/// log) is still named properly.
pub(super) fn mention(a: &AccountId) -> String {
    format!("{MENTION}{a}{MENTION}")
}

pub(super) const MENTION: char = '\u{2063}';

fn account_of(c: &DeviceCertificate) -> AccountId {
    AccountId::new(c.account_key.account_id())
}

fn mls_err(e: sotto_mls::Error) -> CoreError {
    match e {
        sotto_mls::Error::Rejected(why) => CoreError::invalid_state(why),
        sotto_mls::Error::Mls(why) => CoreError::storage(why),
    }
}

/// What processing a batch of mail left to do once it's saved.
#[derive(Default)]
pub(super) struct Handled {
    pub events: Vec<CoreEvent>,
    /// A Welcome used a key package.
    pub joined: bool,
    /// People to check in the key log: in which conversation, and their devices there.
    pub new_members: Vec<(ConversationId, AccountId, Vec<DeviceCertificate>)>,
    pub gossip: Vec<(ConversationId, sotto_kt::wire::SignedHead)>,
}

pub(super) fn on_received(st: &mut State, received: Received, out: &mut Handled) {
    match received {
        Received::Joined {
            group,
            members,
            welcomed_by,
        } => on_joined(st, group, &members, &welcomed_by, out),
        Received::Application {
            group,
            sender,
            plaintext,
        } => on_application(st, &group, &sender, &plaintext, out),
        // Stored with the group's MLS state; `commit_waiting_leaves` commits it.
        Received::Proposal { .. } => {}
        Received::Changed {
            group,
            by,
            added,
            removed,
            still_member,
        } => on_changed(st, &group, &by, &added, &removed, still_member, out),
    }
}

fn on_joined(
    st: &mut State,
    group: Vec<u8>,
    members: &[DeviceCertificate],
    welcomed_by: &DeviceCertificate,
    out: &mut Handled,
) {
    out.joined = true;
    let from = account_of(welcomed_by);
    if from == st.me {
        // Adding this account's other devices isn't supported yet.
        let _ = st.mls.forget(&group);
        return;
    }
    let now = crate::core::now_ms();
    if !sotto_mls::is_group(&group) {
        // A DM: a friend request, or a second DM group with a friend (both opened one
        // at once).
        let id = dm_id(&from);
        match st
            .data
            .conversations
            .iter_mut()
            .find(|c| c.kind == ConversationKind::Direct && c.peer == from)
        {
            Some(c) => {
                if !c.groups.contains(&group) {
                    c.groups.push(group.clone());
                }
            }
            None => st.data.conversations.push(StoredConversation {
                id: id.clone(),
                kind: ConversationKind::Direct,
                peer: from.clone(),
                groups: vec![group.clone()],
                created_at_ms: now,
                last_activity_ms: Some(now),
                unread: 0,
                name: None,
                leaving: false,
            }),
        }
        let contact = st.data.contact_mut(&from);
        match contact.friend {
            FriendState::Friends => {}
            FriendState::RequestSent => {
                // They asked too: that's a yes both ways.
                contact.friend = FriendState::Friends;
                let to = members
                    .iter()
                    .filter(|c| account_of(c) == from)
                    .map(|c| c.device_key.id())
                    .collect::<Vec<_>>();
                let tokens = Body::Tokens {
                    tokens: vec![st.my_token()],
                };
                let _ = st.send_in(&group, to.clone(), tokens, OutboundKind::Control);
                let _ = st.send_in(&group, to, Body::Accept {}, OutboundKind::Control);
            }
            FriendState::None | FriendState::RequestReceived => {
                contact.friend = FriendState::RequestReceived;
            }
        }
        let theirs = members
            .iter()
            .filter(|c| account_of(c) == from)
            .cloned()
            .collect();
        out.new_members.push((id.clone(), from, theirs));
        out.events.push(CoreEvent::ContactsChanged);
        out.events.push(CoreEvent::ConversationChanged { id });
        return;
    }
    // A group: only a friend may add you.
    if st.data.friend_state(&from) != FriendState::Friends {
        let _ = st.mls.forget(&group);
        return;
    }
    if st.conversation_for_group(&group).is_some() {
        return;
    }
    let id = group_conv_id(&group);
    st.data.conversations.push(StoredConversation {
        id: id.clone(),
        kind: ConversationKind::Group,
        peer: AccountId::default(),
        groups: vec![group.clone()],
        created_at_ms: now,
        last_activity_ms: Some(now),
        unread: 0,
        name: None,
        leaving: false,
    });
    // Everyone in the group gets this device's token (those whose tokens aren't known
    // yet get it once theirs arrive).
    if let Ok(to) = st.recipients(&group) {
        let tokens = Body::Tokens {
            tokens: vec![st.my_token()],
        };
        let _ = st.send_in(&group, to, tokens, OutboundKind::Control);
    }
    let who = mention(&from);
    st.note(
        &id,
        format!("{who} added you to the group."),
        &mut out.events,
    );
    let mut accounts: Vec<AccountId> = members.iter().map(account_of).collect();
    accounts.sort();
    accounts.dedup();
    for a in accounts.into_iter().filter(|a| a != &st.me) {
        let devices = members
            .iter()
            .filter(|c| account_of(c) == a)
            .cloned()
            .collect();
        out.new_members.push((id.clone(), a, devices));
    }
    out.events.push(CoreEvent::ConversationChanged { id });
}

fn on_application(
    st: &mut State,
    group: &[u8],
    sender: &DeviceCertificate,
    plaintext: &[u8],
    out: &mut Handled,
) {
    let Ok(env) = serde_json::from_slice::<Envelope>(plaintext) else {
        return;
    };
    let from = account_of(sender);
    if from == st.me {
        return;
    }
    let Some(conv) = st.conversation_for_group(group).cloned() else {
        return;
    };
    let is_dm = conv.kind == ConversationKind::Direct;
    if is_dm && conv.peer != from {
        return;
    }
    let conv_id = conv.id.clone();
    if let Some(h) = env.head.clone() {
        if !out.gossip.iter().any(|(_, g)| g == &h) {
            out.gossip.push((conv_id.clone(), h));
        }
    }
    match env.body {
        Body::Tokens { tokens } => {
            let members: Vec<String> = st
                .mls
                .members(group)
                .unwrap_or_default()
                .iter()
                .map(|c| c.device_key.id())
                .collect();
            let sender_device = sender.device_key.id();
            let mut learned = false;
            for t in tokens {
                // Only tokens for this group's members, and never one for this device.
                let valid = {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD
                        .decode(&t.token)
                        .is_ok_and(|b| b.len() == 32)
                };
                if !valid || t.device == st.my_device || !members.contains(&t.device) {
                    continue;
                }
                learned |= st
                    .data
                    .learn_token(&t.device, &t.token, t.device == sender_device);
            }
            let _ = learned;
        }
        Body::Accept {} => {
            if is_dm && st.data.friend_state(&from) == FriendState::RequestSent {
                st.data.contact_mut(&from).friend = FriendState::Friends;
                if let Ok(c) = st.conversation_mut(&conv_id) {
                    c.last_activity_ms = Some(crate::core::now_ms());
                }
                out.events.push(CoreEvent::ContactsChanged);
                out.events
                    .push(CoreEvent::ConversationChanged { id: conv_id });
            }
        }
        Body::GroupMeta {
            name,
            set_at_ms,
            by,
        } => {
            // A name dated more than a day ahead would win every later rename.
            if is_dm || set_at_ms > crate::core::now_ms().saturating_add(DAY_MS) {
                return;
            }
            let sender_id = sender.device_key.id();
            let forwarded = by.as_ref().is_some_and(|b| *b != sender_id);
            let candidate = GroupName {
                set_at_ms,
                by: by.unwrap_or(sender_id),
                text: name.trim().chars().take(MAX_GROUP_NAME).collect(),
            };
            let newer = conv.name.as_ref().is_none_or(|n| &candidate > n);
            if newer {
                let text = candidate.text.clone();
                if let Ok(c) = st.conversation_mut(&conv_id) {
                    c.name = Some(candidate);
                }
                // A name passed on to a newcomer isn't news.
                if !forwarded {
                    let who = mention(&from);
                    st.note(
                        &conv_id,
                        format!("{who} named the group “{text}”."),
                        &mut out.events,
                    );
                }
                out.events
                    .push(CoreEvent::ConversationChanged { id: conv_id });
            }
        }
        Body::Text {
            id,
            sent_at_ms,
            text,
        } => {
            // Only friends can message each other.
            if is_dm && st.data.friend_state(&from) != FriendState::Friends {
                return;
            }
            let already =
                st.data.messages.iter().any(|m| {
                    m.conversation == conv_id && m.id.as_str() == id && m.delivery.is_none()
                });
            if !already {
                let message = Message {
                    id: MessageId::new(id.clone()),
                    conversation: conv_id.clone(),
                    sender: Some(from.clone()),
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
                out.events.push(CoreEvent::MessageReceived { message });
            }
            // Receipt on the group it came in on, to the sender's devices.
            let to = st.devices_of(group, std::slice::from_ref(&from));
            let _ = st.send_in(
                group,
                to,
                Body::Receipt { ids: vec![id] },
                OutboundKind::Receipt,
            );
        }
        Body::Receipt { ids } => {
            for id in ids {
                settle(st, &conv_id, &MessageId::new(id), &from, &mut out.events);
            }
        }
    }
}

/// Records that `account` has message `id`. Once everyone it went to has it (or has
/// left), it's delivered.
fn settle(
    st: &mut State,
    conv: &ConversationId,
    id: &MessageId,
    account: &AccountId,
    events: &mut Vec<CoreEvent>,
) {
    let Some(m) = st
        .data
        .messages
        .iter()
        .position(|m| &m.conversation == conv && &m.id == id && m.delivery.is_some())
    else {
        return;
    };
    let done = match st.data.awaiting.iter_mut().find(|a| &a.message == id) {
        Some(a) => {
            a.accounts.retain(|x| x != account);
            a.accounts.is_empty()
        }
        // Sent before receipts were counted per person.
        None => true,
    };
    if done {
        st.data.awaiting.retain(|a| &a.message != id);
        let m = &mut st.data.messages[m];
        if m.delivery != Some(DeliveryStatus::Delivered) {
            m.delivery = Some(DeliveryStatus::Delivered);
            events.push(CoreEvent::MessageUpdated { message: m.clone() });
        }
    }
}

/// Someone left: their receipts are no longer waited for.
fn forget_receipts_from(
    st: &mut State,
    conv: &ConversationId,
    account: &AccountId,
    events: &mut Vec<CoreEvent>,
) {
    let ids: Vec<MessageId> = st
        .data
        .awaiting
        .iter()
        .filter(|a| a.accounts.contains(account))
        .map(|a| a.message.clone())
        .collect();
    for id in ids {
        settle(st, conv, &id, account, events);
    }
}

/// Removes a conversation and everything kept for it.
fn drop_conversation(st: &mut State, id: &ConversationId) {
    if let Some(c) = st.data.conversations.iter().find(|c| &c.id == id).cloned() {
        for g in &c.groups {
            let _ = st.mls.forget(g);
        }
    }
    st.data.conversations.retain(|c| &c.id != id);
    let gone: Vec<MessageId> = st
        .data
        .messages
        .iter()
        .filter(|m| &m.conversation == id)
        .map(|m| m.id.clone())
        .collect();
    st.data.messages.retain(|m| &m.conversation != id);
    st.data.awaiting.retain(|a| !gone.contains(&a.message));
}

fn on_changed(
    st: &mut State,
    group: &[u8],
    by: &DeviceCertificate,
    added: &[DeviceCertificate],
    removed: &[DeviceCertificate],
    still_member: bool,
    out: &mut Handled,
) {
    let Some(conv) = st.conversation_for_group(group).cloned() else {
        if !still_member {
            let _ = st.mls.forget(group);
        }
        return;
    };
    if !still_member {
        // Our leave went through.
        drop_conversation(st, &conv.id);
        out.events
            .push(CoreEvent::ConversationRemoved { id: conv.id });
        return;
    }
    let who = mention(&account_of(by));
    let mut added_accounts: Vec<AccountId> = added.iter().map(account_of).collect();
    added_accounts.sort();
    added_accounts.dedup();
    added_accounts.retain(|a| a != &st.me);
    for a in added_accounts {
        let name = mention(&a);
        st.note(&conv.id, format!("{who} added {name}."), &mut out.events);
        let devices = added
            .iter()
            .filter(|c| account_of(c) == a)
            .cloned()
            .collect();
        out.new_members.push((conv.id.clone(), a, devices));
    }
    let mut left: Vec<AccountId> = removed.iter().map(account_of).collect();
    left.sort();
    left.dedup();
    let still_there = st.accounts_in(group);
    for a in left.into_iter().filter(|a| !still_there.contains(a)) {
        let name = mention(&a);
        st.note(&conv.id, format!("{name} left the group."), &mut out.events);
        forget_receipts_from(st, &conv.id, &a, &mut out.events);
    }
    if conv.leaving && !st.mls.leave_pending(group) {
        // Another change won the epoch our leave was proposed in: propose it again.
        queue_leave(st, group);
    }
    out.events
        .push(CoreEvent::ConversationChanged { id: conv.id });
}

/// Proposes this account's removal from `group` and queues it to the other members.
fn queue_leave(st: &mut State, group: &[u8]) {
    let Ok(proposals) = st.mls.propose_leave(group) else {
        return;
    };
    let Ok(to) = st.recipients(group) else {
        return;
    };
    for p in proposals {
        st.queue(to.clone(), p, OutboundKind::Control);
    }
}

/// Takes back a friend request the server turned down.
pub(super) fn undo_request(st: &mut State, account: &AccountId, events: &mut Vec<CoreEvent>) {
    if st.data.friend_state(account) != FriendState::RequestSent {
        return;
    }
    st.data.contact_mut(account).friend = FriendState::None;
    let id = dm_id(account);
    drop_conversation(st, &id);
    events.push(CoreEvent::ContactsChanged);
}

/// What the device does once the server has its commit and it's applied: say who
/// joined or left, and give anyone just added every member's token and the group name.
fn after_commit(
    st: &mut State,
    pc: &PendingCommit,
    before: &[AccountId],
    events: &mut Vec<CoreEvent>,
) -> Result<()> {
    let Some(conv) = st.conversation_for_group(&pc.group).cloned() else {
        return Ok(());
    };
    let after = st.accounts_in(&pc.group);
    for a in before.iter().filter(|a| !after.contains(a)) {
        let name = mention(a);
        st.note(&conv.id, format!("{name} left the group."), events);
        forget_receipts_from(st, &conv.id, a, events);
    }
    for a in after.iter().filter(|a| !before.contains(a)) {
        let name = mention(a);
        st.note(&conv.id, format!("You added {name}."), events);
    }
    if !pc.added.is_empty() {
        let to = st.recipients(&pc.group)?;
        let tokens = Body::Tokens {
            tokens: st.directory(&pc.group),
        };
        st.send_in(&pc.group, to, tokens, OutboundKind::Control)?;
        if let Some(n) = &conv.name {
            let meta = Body::GroupMeta {
                name: n.text.clone(),
                set_at_ms: n.set_at_ms,
                by: Some(n.by.clone()),
            };
            st.send_in(&pc.group, pc.added.clone(), meta, OutboundKind::Control)?;
        }
    }
    events.push(CoreEvent::ConversationChanged { id: conv.id });
    Ok(())
}

impl Shared {
    /// Tells the server this device's delivery token (its hash), so sealed senders who
    /// have the token can reach it.
    pub(super) async fn register_token(&self, delivery: &Delivery) -> Result<()> {
        use base64::Engine;
        let token = {
            let st = self.state.lock().await;
            st.data.token.clone().unwrap_or_default()
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(token)
            .map_err(|e| CoreError::storage(e.to_string()))?;
        delivery.set_token(&bytes).await
    }

    /// Sends a commit this device made but couldn't confirm (a crash, a dropped
    /// connection), before any mail is processed.
    pub(super) async fn resume_commit(&self) -> Result<()> {
        {
            let _turn = self.group_turn.lock().await;
            self.push_commit().await?;
        }
        self.commit_waiting_leaves().await;
        Ok(())
    }

    /// Commits leave proposals waiting in any group. They're found from the MLS state
    /// rather than remembered separately, so one received just before a crash or a
    /// failed send still gets committed. Losing to another member's commit is fine:
    /// theirs covers it.
    pub(super) async fn commit_waiting_leaves(&self) {
        let groups: Vec<Vec<u8>> = {
            let st = self.state.lock().await;
            st.data
                .conversations
                .iter()
                .filter(|c| c.kind == ConversationKind::Group)
                .flat_map(|c| c.groups.iter().cloned())
                .filter(|g| st.mls.has_leaves_to_commit(g))
                .collect()
        };
        for group in groups {
            let _ = self.commit_proposals(&group).await;
        }
    }

    /// Sends the pending commit (and its Welcome) sealed. `Some(true)`: the server took
    /// it and it's applied. `Some(false)`: another member's commit came first, so it's
    /// dropped. `None`: there was none. A network failure leaves it pending. The
    /// caller holds `group_turn`.
    pub(super) async fn push_commit(&self) -> Result<Option<bool>> {
        let (pc, items, keys) = {
            let st = self.state.lock().await;
            if st.closed {
                return Ok(None);
            }
            let Some(pc) = st.data.pending_commit.clone() else {
                return Ok(None);
            };
            let mut items = Vec::new();
            // The server orders a commit (and moves the group's epoch key on) only if it
            // reaches someone. With nobody else left in the group, it goes to the people
            // being added, who drop it: they join from the Welcome.
            let commit_to = if pc.to.is_empty() { &pc.added } else { &pc.to };
            for d in commit_to {
                if let Some(t) = st.data.token_of(d) {
                    items.push((d.clone(), t, pc.commit.clone()));
                }
            }
            if let Some(w) = &pc.welcome {
                for d in &pc.added {
                    if let Some(t) = st.data.token_of(d) {
                        items.push((d.clone(), t, w.clone()));
                    }
                }
            }
            // Shows the server this device is in the group now. Missing only if the
            // commit was already merged, and then the server has it.
            let keys = st.mls.epoch_keys(&pc.group).ok();
            (pc, items, keys)
        };
        let unreachable = || {
            CoreError::invalid_state(
                "Sotto can't reach the other members of this group yet. Try again in a moment.",
            )
        };
        // With nobody to send it to, the server can't order it against others.
        let sent = if items.iter().any(|i| i.2 == pc.commit) {
            let keys = keys
                .as_ref()
                .map(|(now, next)| (now.as_slice(), next.as_slice()));
            self.delivery().send_sealed(&items, keys).await
        } else {
            Err(unreachable())
        };
        let mut st = self.state.lock().await;
        if st.closed {
            return Ok(None);
        }
        let mut events = Vec::new();
        // Every token for the commit was turned away: the server ordered nothing and
        // queued nothing, so the commit is dropped like any other that didn't go through.
        let sent = match sent {
            Ok(rejected)
                if items
                    .iter()
                    .filter(|i| i.2 == pc.commit)
                    .all(|i| rejected.contains(&i.0)) =>
            {
                st.data.token_refused(&rejected);
                Err(unreachable())
            }
            other => other,
        };
        let result = match sent {
            Ok(rejected) => {
                let before = st.accounts_in(&pc.group);
                st.mls.merge_pending(&pc.group).map_err(mls_err)?;
                st.data.pending_commit = None;
                // The server has ordered the commit. Members it didn't reach yet (no
                // token known, or turned away) get it, and newcomers their Welcome,
                // from the outbox: ahead of anything sent in the new epoch.
                let reached: Vec<String> = items
                    .iter()
                    .map(|i| i.0.clone())
                    .filter(|d| !rejected.contains(d))
                    .collect();
                st.data.token_refused(&rejected);
                st.data.token_worked(&reached);
                let missed = |ds: &[String]| -> Vec<String> {
                    ds.iter()
                        .filter(|d| !reached.contains(d))
                        .cloned()
                        .collect()
                };
                let commit_to = missed(&pc.to);
                st.queue(commit_to, pc.commit.clone(), OutboundKind::Control);
                if let Some(w) = &pc.welcome {
                    let welcome_to = missed(&pc.added);
                    st.queue(welcome_to, w.clone(), OutboundKind::Control);
                }
                after_commit(&mut st, &pc, &before, &mut events)?;
                Ok(Some(true))
            }
            Err(e) if is_conflict(&e) => {
                let _ = st.mls.clear_pending(&pc.group);
                st.data.pending_commit = None;
                Ok(Some(false))
            }
            Err(e) if is_refusal(&e) || matches!(e, CoreError::InvalidState { .. }) => {
                let _ = st.mls.clear_pending(&pc.group);
                st.data.pending_commit = None;
                Err(e)
            }
            Err(e) => return Err(e),
        };
        st.persist()?;
        drop(st);
        for e in events {
            self.emit(e);
        }
        result
    }

    /// Makes a group change (with `make`) and gets it to the server. Returns false if
    /// `make` had nothing to do.
    async fn change_group(
        &self,
        group: &[u8],
        make: impl FnOnce(&mut State) -> Result<Option<(Commit, Vec<String>)>>,
    ) -> Result<bool> {
        let _turn = self.group_turn.lock().await;
        // An earlier change still waiting goes first.
        self.push_commit().await?;
        {
            let mut st = self.state.lock().await;
            if st.closed {
                return Err(CoreError::invalid_state("this device is locked"));
            }
            if st.data.pending_commit.is_some() {
                return Err(CoreError::invalid_state(
                    "still sending your last change to a group; try again in a moment",
                ));
            }
            let Some((c, added)) = make(&mut st)? else {
                return Ok(false);
            };
            let to = st.recipients(group)?;
            st.data.pending_commit = Some(PendingCommit {
                group: group.to_vec(),
                commit: c.commit,
                to,
                welcome: c.welcome,
                added,
            });
            st.persist()?;
        }
        let r = match self.push_commit().await? {
            Some(true) => Ok(true),
            Some(false) => Err(CoreError::invalid_state(
                "someone else changed this group at the same moment; try again",
            )),
            None => Ok(false),
        };
        drop(_turn);
        let _ = self.flush().await;
        r
    }

    /// Commits leave proposals waiting in `group`.
    pub(super) async fn commit_proposals(&self, group: &[u8]) -> Result<bool> {
        self.change_group(group, |st| {
            Ok(st
                .mls
                .commit_pending(group)
                .map_err(mls_err)?
                .map(|c| (c, Vec::new())))
        })
        .await
    }

    /// Claims one key package per device of `key`'s account and keeps those that check
    /// out and that the key log lists. Returns them with the account's logged username
    /// and device hashes.
    async fn claim_verified(
        &self,
        key: &RootPublicKey,
    ) -> Result<(Vec<VerifiedKeyPackage>, Option<String>, Vec<String>)> {
        let peer = AccountId::new(key.account_id());
        let Some(logged) = self.kt_account(key).await? else {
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
        let mut st = self.state.lock().await;
        if st.closed {
            return Err(CoreError::invalid_state("this device is locked"));
        }
        let mut events = Vec::new();
        let mut verified = Vec::new();
        for kp in &packages {
            let Ok(v) = st.mls.verify_key_package(kp, key) else {
                continue;
            };
            if logged_hashes.contains(&trust::hash_b64(&sotto_kt::cert_hash(&v.certificate))) {
                verified.push(v);
            } else {
                let who = display_name(&peer, logged.username.as_deref());
                st.warn(
                    format!("The server offered a device for {who} that isn't in its key log. Sotto left it out."),
                    None,
                    &mut events,
                );
            }
        }
        self.commit(st, events).await?;
        if verified.is_empty() {
            return Err(CoreError::invalid_state(
                "that account has no devices on this server yet. They need to open Sotto, connected to the same server, first",
            ));
        }
        Ok((verified, logged.username.clone(), logged_hashes))
    }
}

fn parse_account(account: &str) -> Result<RootPublicKey> {
    RootPublicKey::from_account_id(account.trim()).ok_or_else(|| {
        CoreError::invalid_input(
            "that isn't an account ID (52 letters and digits, from Settings → My account)",
        )
    })
}

fn contact_view(st: &State, account: &AccountId) -> Contact {
    let s = st.data.contact(account);
    Contact {
        account: account.clone(),
        username: s.and_then(|s| s.username.clone()),
        verified: s.is_some_and(|s| s.verified),
        kt_ok: s.is_none_or(|s| s.kt_ok),
        friend: st.data.friend_state(account),
    }
}

fn check_group_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(CoreError::invalid_input("group name is empty"));
    }
    if name.chars().count() > MAX_GROUP_NAME {
        return Err(CoreError::invalid_input(format!(
            "group names are at most {MAX_GROUP_NAME} characters"
        )));
    }
    Ok(name.to_owned())
}

impl Messenger {
    /// The DM with a friend.
    pub async fn start_dm(&self, account: &str) -> Result<ConversationSummary> {
        let peer = AccountId::new(parse_account(account)?.account_id());
        let st = self.shared.state.lock().await;
        if st.data.friend_state(&peer) != FriendState::Friends {
            return Err(CoreError::invalid_state(
                "you can message them once you're friends: send a friend request first",
            ));
        }
        let c = st
            .data
            .conversations
            .iter()
            .find(|c| c.kind == ConversationKind::Direct && c.peer == peer)
            .ok_or_else(|| CoreError::storage("friend without a conversation"))?;
        Ok(summary(c, &st))
    }

    /// Asks `account` to be friends: opens a DM with their devices (only those the key
    /// log lists) and sends them its Welcome and this device's delivery token. The
    /// server rate-limits requests. If they already asked you, this accepts instead.
    pub async fn send_friend_request(&self, account: &str) -> Result<Contact> {
        let key = parse_account(account)?;
        let peer = AccountId::new(key.account_id());
        {
            let st = self.shared.state.lock().await;
            if peer == st.me {
                return Err(CoreError::invalid_input("that's you"));
            }
            match st.data.friend_state(&peer) {
                FriendState::Friends => {
                    return Err(CoreError::invalid_state("you're already friends"));
                }
                FriendState::RequestSent => return Ok(contact_view(&st, &peer)),
                FriendState::RequestReceived => {
                    drop(st);
                    self.accept_friend_request(&peer).await?;
                    let st = self.shared.state.lock().await;
                    return Ok(contact_view(&st, &peer));
                }
                FriendState::None => {}
            }
        }
        // Not holding the state lock while waiting on the server.
        let (verified, username, hashes) = self.shared.claim_verified(&key).await?;
        let mut st = self.shared.state.lock().await;
        if st.closed {
            return Err(CoreError::invalid_state("this device is locked"));
        }
        // Answered meanwhile: their request arrived while we waited, so this accepts it
        // (crossed requests make friends); anything else stands.
        match st.data.friend_state(&peer) {
            FriendState::None => {}
            FriendState::RequestReceived => {
                drop(st);
                self.accept_friend_request(&peer).await?;
                let st = self.shared.state.lock().await;
                return Ok(contact_view(&st, &peer));
            }
            _ => return Ok(contact_view(&st, &peer)),
        }
        let devices: Vec<String> = verified
            .iter()
            .map(|v| v.certificate.device_key.id())
            .collect();
        let (group, welcome) = st.mls.create_group(&verified).map_err(mls_err)?;
        let tokens = st
            .mls
            .encrypt(
                &group,
                &Envelope::new(Body::Tokens {
                    tokens: vec![st.my_token()],
                })
                .encode(),
            )
            .map_err(mls_err)?;
        // The group, the conversation and the request are saved together before
        // anything is sent; the outbox then sends it.
        st.queue_with(
            devices,
            welcome,
            vec![tokens],
            OutboundKind::Request {
                account: peer.clone(),
            },
        );
        let now = crate::core::now_ms();
        let id = dm_id(&peer);
        match st.data.conversations.iter_mut().find(|c| c.id == id) {
            Some(c) => c.groups.push(group),
            None => st.data.conversations.push(StoredConversation {
                id,
                kind: ConversationKind::Direct,
                peer: peer.clone(),
                groups: vec![group],
                created_at_ms: now,
                last_activity_ms: Some(now),
                unread: 0,
                name: None,
                leaving: false,
            }),
        }
        let c = st.data.contact_mut(&peer);
        c.friend = FriendState::RequestSent;
        c.username = username;
        c.devices = hashes;
        c.kt_ok = true;
        st.persist()?;
        drop(st);
        self.shared.emit(CoreEvent::ContactsChanged);
        // If the server can't be reached the request stays queued and goes later. If it
        // turns the request down (a rate limit), it's taken back.
        let _ = self.shared.flush().await;
        let refused = {
            let mut errs = self
                .shared
                .request_errors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let found = errs
                .iter()
                .find(|(a, _)| a == &peer)
                .map(|(_, r)| r.clone());
            errs.retain(|(a, _)| a != &peer);
            found
        };
        if let Some(why) = refused {
            return Err(CoreError::invalid_state(why));
        }
        let st = self.shared.state.lock().await;
        Ok(contact_view(&st, &peer))
    }

    /// Accepts a friend request: sends them this device's token and the accept, and
    /// the DM opens.
    pub async fn accept_friend_request(&self, account: &AccountId) -> Result<ConversationSummary> {
        let mut st = self.shared.state.lock().await;
        if st.data.friend_state(account) != FriendState::RequestReceived {
            return Err(CoreError::invalid_state(
                "there's no friend request from them",
            ));
        }
        let conv = st
            .data
            .conversations
            .iter()
            .find(|c| c.kind == ConversationKind::Direct && &c.peer == account)
            .cloned()
            .ok_or_else(|| CoreError::storage("friend request without a conversation"))?;
        st.data.contact_mut(account).friend = FriendState::Friends;
        // Every DM group they opened gets the answer.
        for g in &conv.groups {
            let to = st.recipients(g)?;
            let tokens = Body::Tokens {
                tokens: vec![st.my_token()],
            };
            st.send_in(g, to.clone(), tokens, OutboundKind::Control)?;
            st.send_in(g, to, Body::Accept {}, OutboundKind::Control)?;
        }
        if let Ok(c) = st.conversation_mut(&conv.id) {
            c.last_activity_ms = Some(crate::core::now_ms());
        }
        let s = summary(&conv, &st);
        st.persist()?;
        drop(st);
        self.shared.emit(CoreEvent::ContactsChanged);
        self.shared
            .emit(CoreEvent::ConversationChanged { id: conv.id });
        let _ = self.shared.flush().await;
        Ok(s)
    }

    /// Declines a friend request, silently: they aren't told.
    pub async fn decline_friend_request(&self, account: &AccountId) -> Result<()> {
        let mut st = self.shared.state.lock().await;
        if st.data.friend_state(account) != FriendState::RequestReceived {
            return Err(CoreError::invalid_state(
                "there's no friend request from them",
            ));
        }
        st.data.contact_mut(account).friend = FriendState::None;
        let id = dm_id(account);
        drop_conversation(&mut st, &id);
        st.persist()?;
        drop(st);
        self.shared.emit(CoreEvent::ContactsChanged);
        self.shared.emit(CoreEvent::ConversationRemoved { id });
        Ok(())
    }

    fn group_of(
        st: &mut State,
        conversation: &ConversationId,
    ) -> Result<(StoredConversation, Vec<u8>)> {
        let conv = st.conversation_mut(conversation)?.clone();
        if conv.kind != ConversationKind::Group {
            return Err(CoreError::invalid_input("that's not a group"));
        }
        if conv.leaving {
            return Err(CoreError::invalid_state("you left this group"));
        }
        let group = conv
            .send_group()
            .ok_or_else(|| CoreError::storage("group without an MLS group"))?
            .to_vec();
        Ok((conv, group))
    }

    /// Creates a group with friends (at most nine of them: ten people in all).
    pub async fn create_group(
        &self,
        name: &str,
        members: &[AccountId],
    ) -> Result<ConversationSummary> {
        let name = check_group_name(name)?;
        let mut members: Vec<AccountId> = members.to_vec();
        members.sort();
        members.dedup();
        {
            let st = self.shared.state.lock().await;
            members.retain(|m| m != &st.me);
            if members.is_empty() {
                return Err(CoreError::invalid_input("pick at least one friend"));
            }
            if members.len() + 1 > sotto_mls::MAX_ACCOUNTS {
                return Err(CoreError::invalid_input(format!(
                    "a group can have at most {} people",
                    sotto_mls::MAX_ACCOUNTS
                )));
            }
            if let Some(m) = members
                .iter()
                .find(|m| st.data.friend_state(m) != FriendState::Friends)
            {
                return Err(CoreError::invalid_input(format!(
                    "you can only add friends to a group, and {} isn't one yet",
                    st.display(m)
                )));
            }
        }
        let mut packages = Vec::new();
        for m in &members {
            let key = parse_account(m.as_str())?;
            packages.extend(self.shared.claim_verified(&key).await?.0);
        }
        let mut st = self.shared.state.lock().await;
        if st.closed {
            return Err(CoreError::invalid_state("this device is locked"));
        }
        let (group, welcome) = st.mls.create_multi_group(&packages).map_err(mls_err)?;
        let devices: Vec<String> = packages
            .iter()
            .map(|v| v.certificate.device_key.id())
            .collect();
        let now = crate::core::now_ms();
        let id = group_conv_id(&group);
        let conv = StoredConversation {
            id: id.clone(),
            kind: ConversationKind::Group,
            peer: AccountId::default(),
            groups: vec![group.clone()],
            created_at_ms: now,
            last_activity_ms: Some(now),
            unread: 0,
            name: Some(GroupName {
                set_at_ms: now,
                by: st.my_device.clone(),
                text: name.clone(),
            }),
            leaving: false,
        };
        st.data.conversations.push(conv.clone());
        // Welcome first, then everyone's tokens, then the name: each device's mailbox
        // keeps that order.
        st.queue(devices.clone(), welcome, OutboundKind::Control);
        let tokens = Body::Tokens {
            tokens: st.directory(&group),
        };
        st.send_in(&group, devices.clone(), tokens, OutboundKind::Control)?;
        let meta = Body::GroupMeta {
            name,
            set_at_ms: now,
            by: None,
        };
        st.send_in(&group, devices, meta, OutboundKind::Control)?;
        st.note(&id, "You created the group.".to_owned(), &mut Vec::new());
        let s = summary(&conv, &st);
        st.persist()?;
        drop(st);
        self.shared.emit(CoreEvent::ConversationChanged { id });
        let _ = self.shared.flush().await;
        Ok(s)
    }

    /// Everyone in a group, you first.
    pub async fn group_members(&self, conversation: &ConversationId) -> Result<Vec<Member>> {
        let mut st = self.shared.state.lock().await;
        let (_, group) = Self::group_of(&mut st, conversation)?;
        let certs = st.mls.members(&group).map_err(mls_err)?;
        let mut accounts: Vec<AccountId> = certs.iter().map(account_of).collect();
        accounts.sort();
        accounts.dedup();
        accounts.sort_by_key(|a| (a != &st.me, st.display(a).to_lowercase()));
        Ok(accounts
            .into_iter()
            .map(|a| Member {
                devices: u32::try_from(certs.iter().filter(|c| account_of(c) == a).count())
                    .unwrap_or(u32::MAX),
                username: if a == st.me {
                    st.data.me.username.clone()
                } else {
                    st.data.contact(&a).and_then(|c| c.username.clone())
                },
                account: a,
            })
            .collect())
    }

    /// Adds a friend to a group. Any member may; the group stays at ten people at most.
    pub async fn add_member(
        &self,
        conversation: &ConversationId,
        account: &AccountId,
    ) -> Result<()> {
        let key = parse_account(account.as_str())?;
        let group = {
            let mut st = self.shared.state.lock().await;
            let (_, group) = Self::group_of(&mut st, conversation)?;
            if st.data.friend_state(account) != FriendState::Friends {
                return Err(CoreError::invalid_input(
                    "you can only add your friends to a group",
                ));
            }
            let others = st.accounts_in(&group);
            if others.contains(account) {
                return Err(CoreError::invalid_input("they're already in the group"));
            }
            if others.len() + 2 > sotto_mls::MAX_ACCOUNTS {
                return Err(CoreError::invalid_state(format!(
                    "this group is full: a group can have at most {} people",
                    sotto_mls::MAX_ACCOUNTS
                )));
            }
            group
        };
        let (verified, _, _) = self.shared.claim_verified(&key).await?;
        let added: Vec<String> = verified
            .iter()
            .map(|v| v.certificate.device_key.id())
            .collect();
        self.shared
            .change_group(&group, |st| {
                Ok(Some((
                    st.mls.add_members(&group, &verified).map_err(mls_err)?,
                    added,
                )))
            })
            .await?;
        Ok(())
    }

    /// Leaves a group. Another member's device makes it final; the group disappears
    /// from your list straight away.
    pub async fn leave_group(&self, conversation: &ConversationId) -> Result<()> {
        let mut st = self.shared.state.lock().await;
        let (conv, group) = Self::group_of(&mut st, conversation)?;
        let alone = st.recipients(&group)?.is_empty();
        if alone {
            drop_conversation(&mut st, &conv.id);
        } else {
            queue_leave(&mut st, &group);
            st.conversation_mut(&conv.id)?.leaving = true;
        }
        st.persist()?;
        drop(st);
        self.shared
            .emit(CoreEvent::ConversationRemoved { id: conv.id });
        let _ = self.shared.flush().await;
        Ok(())
    }

    /// Renames a group, for everyone in it.
    pub async fn rename_group(
        &self,
        conversation: &ConversationId,
        name: &str,
    ) -> Result<ConversationSummary> {
        let name = check_group_name(name)?;
        let mut st = self.shared.state.lock().await;
        let (conv, group) = Self::group_of(&mut st, conversation)?;
        let now = crate::core::now_ms();
        let set_at_ms = conv
            .name
            .as_ref()
            .map_or(now, |n| now.max(n.set_at_ms.saturating_add(1)));
        let me = st.my_device.clone();
        st.conversation_mut(&conv.id)?.name = Some(GroupName {
            set_at_ms,
            by: me,
            text: name.clone(),
        });
        let to = st.recipients(&group)?;
        st.send_in(
            &group,
            to,
            Body::GroupMeta {
                name: name.clone(),
                set_at_ms,
                by: None,
            },
            OutboundKind::Control,
        )?;
        let mut events = Vec::new();
        st.note(
            &conv.id,
            format!("You named the group “{name}”."),
            &mut events,
        );
        let c = st.conversation_mut(&conv.id)?.clone();
        let s = summary(&c, &st);
        st.persist()?;
        drop(st);
        for e in events {
            self.shared.emit(e);
        }
        self.shared
            .emit(CoreEvent::ConversationChanged { id: conv.id });
        let _ = self.shared.flush().await;
        Ok(s)
    }
}
