//! Key transparency on this device: every key and username the server hands out is
//! checked against its signed key log (`sotto-kt`), and the log itself is watched.
//!
//! - Lookups (by username, or of an account before a DM starts) come with proofs; a
//!   device the log doesn't list is never messaged.
//! - Every head the server shows must extend the last one this device saw. A rewritten
//!   or rolled-back log, or a new log key, marks the server as caught: a warning is
//!   shown and lookups on it are refused from then on.
//! - Messages carry the sender's latest head, and the receiver checks it is part of the
//!   same log ("gossip"), so the server can't show two people two different logs.
//! - The sync loop watches this account (a device you didn't add, your username given
//!   to someone else) and your contacts (new devices, renames, a username pointing
//!   elsewhere). Changes show up as system messages in the conversation.
//! - [`Shared::trust_checks`] reruns all of it on demand, including a full replay of
//!   the log as an auditor would.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sotto_identity::RootPublicKey;
use sotto_kt::{wire as ktw, CheckedAccount, CheckedName, KtError, Trusted};

use super::*;
use crate::store::{KeyLogView, StoredContact, TrustNote};

/// Warnings remembered (so the same one isn't shown every few minutes).
const MAX_WARNINGS: usize = 200;

/// Entries fetched per request when auditing.
const AUDIT_PAGE: u64 = 1000;

pub fn hash_b64(h: &[u8; 32]) -> String {
    STANDARD.encode(h)
}

/// How a contact is named in messages: `@username`, or the start of the account ID.
pub fn display_name(account: &AccountId, username: Option<&str>) -> String {
    username.map_or_else(|| short_account(account), |u| format!("@{u}"))
}

impl State {
    /// Which key log this device's view belongs to: the server address, including a
    /// pin if it has one. Pinning a server's new key after a reset starts its log fresh.
    pub(super) fn server_base(&self) -> String {
        crate::net::ServerAddress::parse(&self.data.settings.server_url)
            .map(|a| a.to_url())
            .unwrap_or_default()
    }

    /// Adds a system message to a conversation and queues the event for it.
    pub(super) fn note(
        &mut self,
        conv: &ConversationId,
        text: String,
        events: &mut Vec<CoreEvent>,
    ) {
        if self.conversation_mut(conv).is_err() {
            return;
        }
        let Ok(id) = new_message_id() else {
            return;
        };
        let message = Message {
            id: MessageId::new(id),
            conversation: conv.clone(),
            sender: None,
            sent_at_ms: crate::core::now_ms(),
            body: MessageBody::System { text },
            delivery: None,
        };
        self.data.messages.push(message.clone());
        events.push(CoreEvent::MessageReceived { message });
    }

    /// Records a trust warning once: a [`CoreEvent::TrustWarning`], and a system
    /// message in `conv` if it concerns one conversation.
    pub(super) fn warn(
        &mut self,
        text: String,
        conv: Option<&ConversationId>,
        events: &mut Vec<CoreEvent>,
    ) {
        if self.data.trust_warnings.iter().any(|w| w.text == text) {
            return;
        }
        self.data.trust_warnings.push(TrustNote {
            at_ms: crate::core::now_ms(),
            text: text.clone(),
        });
        if self.data.trust_warnings.len() > MAX_WARNINGS {
            self.data.trust_warnings.remove(0);
        }
        if let Some(c) = conv {
            self.note(c, format!("⚠ {text}"), events);
        }
        events.push(CoreEvent::TrustWarning { text });
    }

    fn display(&self, account: &AccountId) -> String {
        display_name(
            account,
            self.data
                .contact(account)
                .and_then(|c| c.username.as_deref()),
        )
    }
}

fn caught_text(e: &KtError) -> String {
    format!(
        "Sotto caught your server misbehaving: {e}. Don't trust new contacts or username lookups on this server. Conversations you already have stay end-to-end encrypted."
    )
}

impl Shared {
    /// Saves `st` and emits `events` afterwards.
    async fn commit(
        &self,
        mut st: tokio::sync::MutexGuard<'_, State>,
        events: Vec<CoreEvent>,
    ) -> Result<()> {
        st.persist()?;
        drop(st);
        for e in events {
            self.emit(e);
        }
        Ok(())
    }

    /// The tree size to ask for a consistency proof from, or the reason this server
    /// is no longer trusted.
    async fn kt_since(&self) -> Result<u64> {
        let st = self.state.lock().await;
        match st.data.key_log(&st.server_base()) {
            Some(KeyLogView {
                broken: Some(why), ..
            }) => Err(CoreError::trust(why.clone())),
            Some(k) => Ok(k.trusted.head.tree_size),
            None => Ok(0),
        }
    }

    /// Marks the current server as caught lying, warns, and returns the error to give
    /// the caller.
    async fn kt_caught(&self, e: &KtError) -> CoreError {
        let text = caught_text(e);
        let mut st = self.state.lock().await;
        if st.closed {
            return CoreError::trust(text);
        }
        let base = st.server_base();
        if let Some(k) = st.data.key_logs.iter_mut().find(|k| k.server == base) {
            k.broken = Some(text.clone());
        }
        let mut events = Vec::new();
        st.warn(text.clone(), None, &mut events);
        let _ = self.commit(st, events).await;
        CoreError::trust(text)
    }

    /// Checks a view against the last head this device trusted for this server, and
    /// remembers it if it extends that head.
    async fn kt_accept(&self, view: &ktw::View) -> Result<Trusted> {
        let checked = {
            let mut st = self.state.lock().await;
            if st.closed {
                return Err(CoreError::invalid_state("this device is locked"));
            }
            let base = st.server_base();
            let before = st.data.key_log(&base).cloned();
            if let Some(why) = before.as_ref().and_then(|b| b.broken.clone()) {
                return Err(CoreError::trust(why));
            }
            match sotto_kt::check_view(before.as_ref().map(|b| &b.trusted), view) {
                Ok(t) => {
                    if before.as_ref().map(|b| &b.trusted) != Some(&t) {
                        st.data.key_logs.retain(|k| k.server != base);
                        st.data.key_logs.push(KeyLogView {
                            server: base,
                            trusted: t.clone(),
                            broken: None,
                        });
                        st.persist()?;
                    }
                    Ok(t)
                }
                Err(e) => Err(e),
            }
        };
        match checked {
            Ok(t) => Ok(t),
            Err(e) => Err(self.kt_caught(&e).await),
        }
    }

    async fn kt_lookup(&self, mut req: ktw::Lookup) -> Result<(Trusted, ktw::LookupResult)> {
        req.since = self.kt_since().await?;
        let r = self.delivery().kt_lookup(&req).await?;
        let t = self.kt_accept(&r.view).await?;
        Ok((t, r))
    }

    /// An account as the key log shows it, proof checked. `None`: not in the log.
    pub(super) async fn kt_account(
        &self,
        account: &RootPublicKey,
    ) -> Result<Option<CheckedAccount>> {
        let (t, r) = self
            .kt_lookup(ktw::Lookup {
                username: None,
                account: Some(account.account_id()),
                since: 0,
            })
            .await?;
        let p = r
            .account
            .ok_or(KtError::BadProof("the account"))
            .and_then(|p| sotto_kt::check_account(&t, account, &p));
        match p {
            Ok(a) => Ok(a),
            Err(e) => Err(self.kt_caught(&e).await),
        }
    }

    /// Who holds `username` (already normalized), proof checked, with their account.
    /// `None` when nobody holds it now (never claimed, or released and on hold).
    pub(super) async fn kt_name(
        &self,
        username: &str,
    ) -> Result<Option<(CheckedName, CheckedAccount)>> {
        let (t, r) = self
            .kt_lookup(ktw::Lookup {
                username: Some(username.to_owned()),
                account: None,
                since: 0,
            })
            .await?;
        let checked = (|| {
            let name = r.name.as_ref().ok_or(KtError::BadProof("the username"))?;
            let Some(owner) = sotto_kt::check_name(&t, username, name)? else {
                return Ok(None);
            };
            if owner.released_at_ms != 0 {
                return Ok(None);
            }
            let acct = r.account.as_ref().ok_or(KtError::BadProof("the account"))?;
            let a = sotto_kt::check_account(&t, &owner.account, acct)?
                .ok_or(KtError::BadProof("the account"))?;
            Ok(Some((owner, a)))
        })();
        match checked {
            Ok(v) => Ok(v),
            Err(e) => Err(self.kt_caught(&e).await),
        }
    }

    // ---- Usernames -----------------------------------------------------------------

    /// Looks a username up and checks the answer against the log and against the
    /// contacts this device already has.
    pub(super) async fn lookup_username(&self, input: &str) -> Result<Contact> {
        let name = sotto_kt::normalize_username(input).map_err(CoreError::invalid_input)?;
        let Some((owner, account)) = self.kt_name(&name).await? else {
            return Err(CoreError::invalid_input(format!(
                "nobody has the username @{name}"
            )));
        };
        let owner_id = AccountId::new(owner.account.account_id());
        let mut st = self.state.lock().await;
        let mut events = Vec::new();
        if account.username.as_deref() != Some(name.as_str()) {
            // The name says it's theirs, their account says otherwise.
            let text = format!(
                "The key log says @{name} belongs to an account that doesn't call itself @{name}. Sotto won't use that answer."
            );
            st.warn(text.clone(), None, &mut events);
            let _ = self.commit(st, events).await;
            return Err(CoreError::trust(text));
        }
        if let Some(prev) = st
            .data
            .contacts
            .iter()
            .find(|c| c.username.as_deref() == Some(name.as_str()) && c.account != owner_id)
            .cloned()
        {
            let text = format!(
                "@{name} now points to a different account than the @{name} you've been talking to. The server may be impersonating them. Check their safety number in person before trusting the new one."
            );
            st.warn(text.clone(), Some(&dm_id(&prev.account)), &mut events);
            if let Some(c) = st
                .data
                .contacts
                .iter_mut()
                .find(|c| c.account == prev.account)
            {
                c.kt_ok = false;
            }
            let _ = self.commit(st, events).await;
            return Err(CoreError::trust(text));
        }
        let stored = st.data.contact(&owner_id).cloned();
        Ok(Contact {
            account: owner_id,
            username: Some(name),
            verified: stored.as_ref().is_some_and(|c| c.verified),
            kt_ok: true,
        })
    }

    /// Claims `username` for this account in the key log.
    pub(super) async fn set_username(&self, input: &str) -> Result<String> {
        let name = sotto_kt::normalize_username(input).map_err(CoreError::invalid_input)?;
        // The log only takes claims from devices it lists; uploading key packages
        // logs this one.
        self.replenish().await?;
        // Already this account's (say, set from another device, or before a restore):
        // just remember it.
        let me_id = self.state.lock().await.me.clone();
        if let Some((owner, account)) = self.kt_name(&name).await? {
            if owner.account.account_id() == me_id.as_str() {
                let mut st = self.state.lock().await;
                st.data.me.username = Some(name.clone());
                if st.data.me.known_devices.is_empty() {
                    st.data.me.known_devices =
                        account.devices.iter().map(|(_, h)| hash_b64(h)).collect();
                }
                st.persist()?;
                drop(st);
                self.set_username_cache(Some(name.clone()));
                return Ok(name);
            }
        }
        let since = self.kt_since().await?;
        let (claim, me_key) = {
            let st = self.state.lock().await;
            let me_key = RootPublicKey::from_account_id(st.me.as_str())
                .ok_or_else(|| CoreError::storage("own account ID is malformed"))?;
            let now = crate::core::now_ms();
            let sig = st
                .mls
                .device_key()
                .sign(&sotto_kt::claim_message(&me_key, &name, now));
            (
                ktw::Claim {
                    account: st.me.to_string(),
                    username: name.clone(),
                    device_key: String::from(st.mls.device_key().public()),
                    signed_at_ms: now,
                    signature: STANDARD.encode(sig),
                },
                me_key,
            )
        };
        let r = match self
            .delivery()
            .kt_claim(&ktw::ClaimRequest { claim, since })
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return Err(match crate::net::refusal_reason(&e) {
                    Some(why) => CoreError::invalid_input(why.to_owned()),
                    None => e,
                })
            }
        };
        let t = self.kt_accept(&r.view).await?;
        let checked = (|| {
            let n = r.name.as_ref().ok_or(KtError::BadProof("the username"))?;
            let owner =
                sotto_kt::check_name(&t, &name, n)?.ok_or(KtError::BadProof("the username"))?;
            let a = r.account.as_ref().ok_or(KtError::BadProof("the account"))?;
            let a =
                sotto_kt::check_account(&t, &me_key, a)?.ok_or(KtError::BadProof("the account"))?;
            if owner.account != me_key
                || owner.released_at_ms != 0
                || a.username.as_deref() != Some(name.as_str())
            {
                return Err(KtError::BadProof("your new username"));
            }
            Ok(a)
        })();
        let account = match checked {
            Ok(a) => a,
            Err(e) => return Err(self.kt_caught(&e).await),
        };
        let mut st = self.state.lock().await;
        if st.closed {
            return Err(CoreError::invalid_state("this device is locked"));
        }
        st.data.me.username = Some(name.clone());
        if st.data.me.known_devices.is_empty() {
            st.data.me.known_devices = account.devices.iter().map(|(_, h)| hash_b64(h)).collect();
        }
        st.persist()?;
        drop(st);
        self.set_username_cache(Some(name.clone()));
        Ok(name)
    }

    // ---- Watching the log ------------------------------------------------------------

    /// Checks this account in the log: a device this device hasn't seen before, a
    /// username changed elsewhere, or this account's username given to someone else.
    /// Returns the problems found (already warned about).
    pub(super) async fn watch_self(&self) -> Result<Vec<String>> {
        let me = {
            let st = self.state.lock().await;
            st.me.clone()
        };
        let me_key = RootPublicKey::from_account_id(me.as_str())
            .ok_or_else(|| CoreError::storage("own account ID is malformed"))?;
        let Some(account) = self.kt_account(&me_key).await? else {
            // Not logged yet: the device logs itself with its first key packages.
            return Ok(Vec::new());
        };
        let mut problems = Vec::new();
        let mut events = Vec::new();
        let username = {
            let mut st = self.state.lock().await;
            if st.closed {
                return Ok(problems);
            }
            let hashes: Vec<String> = account.devices.iter().map(|(_, h)| hash_b64(h)).collect();
            if st.data.me.known_devices.is_empty() {
                st.data.me.known_devices = hashes;
            } else {
                let new: Vec<String> = hashes
                    .iter()
                    .filter(|h| !st.data.me.known_devices.contains(h))
                    .cloned()
                    .collect();
                if !new.is_empty() {
                    let text = if new.len() == 1 {
                        "A new device was added to your account. If you didn't set one up, someone has your recovery phrase.".to_owned()
                    } else {
                        format!("{} new devices were added to your account. If you didn't set them up, someone has your recovery phrase.", new.len())
                    };
                    problems.push(text.clone());
                    st.warn(text, None, &mut events);
                    st.data.me.known_devices.extend(new);
                }
            }
            // A rename from another of this account's devices.
            if account.username.is_some() && account.username != st.data.me.username {
                st.data.me.username = account.username.clone();
            }
            let u = st.data.me.username.clone();
            self.commit(st, std::mem::take(&mut events)).await?;
            u
        };
        self.set_username_cache(username.clone());
        if let Some(name) = username {
            let holder = self.kt_name(&name).await?;
            if holder.as_ref().map(|(o, _)| o.account) != Some(me_key) {
                let text = format!(
                    "Your username @{name} now points to another account in the key log. Someone may be posing as you; people who look you up could reach them instead."
                );
                problems.push(text.clone());
                let mut st = self.state.lock().await;
                st.warn(text, None, &mut events);
                self.commit(st, events).await?;
            }
        }
        Ok(problems)
    }

    /// Checks one contact in the log: devices added, a rename, and whether their
    /// username still points to them. Returns the problems found (already warned).
    pub(super) async fn watch_contact(&self, account: &AccountId) -> Result<Vec<String>> {
        let key = RootPublicKey::from_account_id(account.as_str())
            .ok_or_else(|| CoreError::storage("contact's account ID is malformed"))?;
        let conv = dm_id(account);
        let mut problems = Vec::new();
        let Some(acct) = self.kt_account(&key).await? else {
            let text = format!(
                "{} is no longer in the key log. The server may be hiding their keys.",
                self.state.lock().await.display(account)
            );
            problems.push(text.clone());
            let mut st = self.state.lock().await;
            let mut events = Vec::new();
            st.warn(text, Some(&conv), &mut events);
            if let Some(c) = st.data.contacts.iter_mut().find(|c| &c.account == account) {
                c.kt_ok = false;
            }
            self.commit(st, events).await?;
            return Ok(problems);
        };
        let hashes: Vec<String> = acct.devices.iter().map(|(_, h)| hash_b64(h)).collect();
        let mut events = Vec::new();
        {
            let mut st = self.state.lock().await;
            if st.closed {
                return Ok(problems);
            }
            let before = st.data.contact(account).cloned();
            let who_before = st.display(account);
            match before {
                None => st.data.contacts.push(StoredContact {
                    account: account.clone(),
                    username: acct.username.clone(),
                    devices: hashes.clone(),
                    verified: false,
                    kt_ok: true,
                }),
                Some(c) => {
                    let gone = c.devices.iter().any(|d| !hashes.contains(d));
                    let added = hashes.iter().filter(|h| !c.devices.contains(h)).count();
                    if gone {
                        let text = format!(
                            "A device {who_before} had is missing from the key log. The log should only ever grow."
                        );
                        problems.push(text.clone());
                        st.warn(text, Some(&conv), &mut events);
                    }
                    if added > 0 {
                        let who = display_name(account, acct.username.as_deref());
                        let text = if added == 1 {
                            format!("{who} added a new device.")
                        } else {
                            format!("{who} added {added} new devices.")
                        };
                        st.note(&conv, text, &mut events);
                    }
                    if c.username != acct.username {
                        if let Some(new) = &acct.username {
                            st.note(&conv, format!("{who_before} is now @{new}."), &mut events);
                        }
                    }
                    if let Some(s) = st.data.contacts.iter_mut().find(|x| &x.account == account) {
                        s.username = acct.username.clone();
                        s.devices = hashes.clone();
                        s.kt_ok = !gone;
                    }
                    if !events.is_empty() {
                        events.push(CoreEvent::ConversationChanged { id: conv.clone() });
                    }
                }
            }
            self.commit(st, std::mem::take(&mut events)).await?;
        }
        if let Some(name) = &acct.username {
            let holder = self.kt_name(name).await?;
            if holder.as_ref().map(|(o, _)| o.account) != Some(key) {
                let text = format!(
                    "@{name} now points to another account in the key log, though the person you talk to still uses it. The server may be impersonating them to people who look them up."
                );
                problems.push(text.clone());
                let mut st = self.state.lock().await;
                st.warn(text, Some(&conv), &mut events);
                if let Some(s) = st.data.contacts.iter_mut().find(|x| &x.account == account) {
                    s.kt_ok = false;
                }
                self.commit(st, events).await?;
            }
        }
        Ok(problems)
    }

    /// The periodic check: this account, then every contact.
    pub(super) async fn watch(&self) -> Result<()> {
        self.watch_self().await?;
        let contacts: Vec<AccountId> = {
            let st = self.state.lock().await;
            st.data
                .conversations
                .iter()
                .map(|c| c.peer.clone())
                .collect()
        };
        for c in contacts {
            self.watch_contact(&c).await?;
        }
        Ok(())
    }

    // ---- Gossip ------------------------------------------------------------------------

    /// This device's latest verified head on the current server, to send along with
    /// messages.
    pub(super) fn gossip_head(st: &State) -> Option<ktw::SignedHead> {
        st.data
            .key_log(&st.server_base())
            .filter(|k| k.broken.is_none())
            .map(|k| k.trusted.head.clone())
    }

    /// Checks a head a contact's app sent: it must be part of the log this device sees.
    pub(super) async fn check_gossip(
        &self,
        conv: &ConversationId,
        theirs: &ktw::SignedHead,
    ) -> Result<()> {
        let since = self.kt_since().await?;
        if since == 0 {
            // Nothing to compare yet; fetch a head first.
            let view = self.delivery().kt_head(0).await?;
            self.kt_accept(&view).await?;
        }
        let since = self.kt_since().await?;
        let view = self.delivery().kt_head(since).await?;
        let mine = self.kt_accept(&view).await?;
        if &mine.head == theirs {
            return Ok(());
        }
        let checked = if theirs.tree_size <= mine.head.tree_size {
            let proof = self
                .delivery()
                .kt_consistency(theirs.tree_size, mine.head.tree_size)
                .await?;
            sotto_kt::check_gossip(&mine, theirs, &proof)
        } else {
            // They saw a longer log than the server shows this device right now.
            Err(KtError::Forked)
        };
        if checked.is_ok() {
            return Ok(());
        }
        let mut st = self.state.lock().await;
        let who = st
            .data
            .conversations
            .iter()
            .find(|c| &c.id == conv)
            .map(|c| c.peer.clone())
            .map(|p| st.display(&p))
            .unwrap_or_else(|| "Someone".into());
        let text = format!(
            "{who}'s app and yours were shown different versions of the key log. The server may be showing people different keys."
        );
        let base = st.server_base();
        if let Some(k) = st.data.key_logs.iter_mut().find(|k| k.server == base) {
            k.broken = Some(caught_text(&KtError::Forked));
        }
        let mut events = Vec::new();
        st.warn(text.clone(), Some(conv), &mut events);
        self.commit(st, events).await?;
        Err(CoreError::trust(text))
    }

    // ---- Trust checks ------------------------------------------------------------------

    /// Replays the whole log and checks it against the current signed head.
    async fn audit(&self) -> Result<std::result::Result<u64, String>> {
        let since = self.kt_since().await?;
        let view = self.delivery().kt_head(since).await?;
        let t = self.kt_accept(&view).await?;
        let size = t.head.tree_size;
        let mut entries = Vec::new();
        while (entries.len() as u64) < size {
            let page = self
                .delivery()
                .kt_entries(
                    entries.len() as u64,
                    AUDIT_PAGE.min(size - entries.len() as u64),
                )
                .await?;
            if page.is_empty() {
                return Ok(Err("the server wouldn't hand over the whole key log".into()));
            }
            entries.extend(page);
        }
        entries.truncate(usize::try_from(size).unwrap_or(usize::MAX));
        Ok(sotto_kt::audit(&entries, &t.head)
            .map(|()| size)
            .map_err(|e| e.to_string()))
    }

    pub(super) async fn trust_checks(&self) -> Vec<TrustCheck> {
        fn check(
            name: &str,
            claim: &str,
            r: std::result::Result<Option<String>, String>,
        ) -> TrustCheck {
            let (result, detail) = match r {
                Ok(d) => (CheckResult::Pass, d),
                Err(d) => (CheckResult::Fail, Some(d)),
            };
            TrustCheck {
                name: name.into(),
                claim: claim.into(),
                result,
                detail,
            }
        }
        fn not_run(name: &str, claim: &str, e: &CoreError) -> TrustCheck {
            TrustCheck {
                name: name.into(),
                claim: claim.into(),
                result: CheckResult::NotRun,
                detail: Some(e.to_string()),
            }
        }
        fn outcome(
            r: Result<Vec<String>>,
        ) -> std::result::Result<std::result::Result<Option<String>, String>, CoreError> {
            match r {
                Ok(p) if p.is_empty() => Ok(Ok(None)),
                Ok(p) => Ok(Err(p.join(" "))),
                Err(e @ CoreError::Trust { .. }) => Ok(Err(e.to_string())),
                Err(e) => Err(e),
            }
        }
        const SKIPPED: &str = "Skipped: the check above caught this server misbehaving, so nothing else it says can be trusted.";
        let skipped = |name: &str, claim: &str| TrustCheck {
            name: name.into(),
            claim: claim.into(),
            result: CheckResult::NotRun,
            detail: Some(SKIPPED.into()),
        };
        let rest = [
            (
                "Key log follows its rules",
                "Replaying every entry gives the signed roots, and no entry breaks the rules (like giving away a username someone holds).",
            ),
            (
                "Your account is as you set it",
                "No device you didn't add, and your username points to you.",
            ),
            (
                "Contacts' keys are in the log",
                "Every device you message is in the key log, and each contact's username points to them.",
            ),
        ];
        let mut out = Vec::new();

        let (n, c) = (
            "Key log only grows",
            "The server can't rewrite or roll back the log of keys and usernames without this device noticing.",
        );
        let grows = async {
            let since = self.kt_since().await?;
            let view = self.delivery().kt_head(since).await?;
            self.kt_accept(&view).await
        }
        .await;
        out.push(match grows {
            Ok(t) => check(
                n,
                c,
                Ok(Some(format!(
                    "{} entries, consistent with every version seen",
                    t.head.tree_size
                ))),
            ),
            Err(e @ CoreError::Trust { .. }) => {
                out.push(check(n, c, Err(e.to_string())));
                out.extend(rest.iter().map(|(n, c)| skipped(n, c)));
                return out;
            }
            Err(e) => not_run(n, c, &e),
        });

        let (n, c) = rest[0];
        out.push(match self.audit().await {
            Ok(Ok(size)) => check(n, c, Ok(Some(format!("replayed all {size} entries")))),
            Ok(Err(why)) => check(n, c, Err(why)),
            Err(e @ CoreError::Trust { .. }) => check(n, c, Err(e.to_string())),
            Err(e) => not_run(n, c, &e),
        });

        let (n, c) = rest[1];
        out.push(match outcome(self.watch_self().await) {
            Ok(r) => check(n, c, r),
            Err(e) => not_run(n, c, &e),
        });

        let (n, c) = rest[2];
        let contacts: Vec<AccountId> = {
            let st = self.state.lock().await;
            st.data
                .conversations
                .iter()
                .map(|c| c.peer.clone())
                .collect()
        };
        let mut problems = Vec::new();
        let mut failed = None;
        for a in &contacts {
            match outcome(self.watch_contact(a).await) {
                Ok(Ok(_)) => {}
                Ok(Err(p)) => problems.push(p),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        out.push(match (failed, problems.is_empty()) {
            (Some(e), _) => not_run(n, c, &e),
            (None, true) => check(
                n,
                c,
                Ok(Some(match contacts.len() {
                    1 => "1 contact checked".to_owned(),
                    n => format!("{n} contacts checked"),
                })),
            ),
            (None, false) => check(n, c, Err(problems.join(" "))),
        });
        out
    }

    /// People this device has DMs with.
    pub(super) async fn contacts(&self) -> Vec<Contact> {
        let st = self.state.lock().await;
        st.data
            .conversations
            .iter()
            .map(|c| {
                let s = st.data.contact(&c.peer);
                Contact {
                    account: c.peer.clone(),
                    username: s.and_then(|s| s.username.clone()),
                    verified: s.is_some_and(|s| s.verified),
                    kt_ok: s.is_some_and(|s| s.kt_ok),
                }
            })
            .collect()
    }

    pub(super) async fn mark_verified(&self, account: &AccountId) -> Result<()> {
        let mut st = self.state.lock().await;
        let c = st
            .data
            .contacts
            .iter_mut()
            .find(|c| &c.account == account)
            .ok_or_else(|| CoreError::invalid_input("that isn't one of your contacts"))?;
        c.verified = true;
        st.persist()
    }
}
