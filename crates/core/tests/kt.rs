//! Milestone 4 exit test, through the facade the apps use: usernames live in the
//! server's key transparency log, and a server that swaps someone's key, gives their
//! username away, adds a device they didn't, or rewrites the log, is caught with a
//! visible warning.
//!
//! The "malicious server" is the real delivery service running in-process; the tests
//! reach into its key log the way a dishonest operator could.

mod common;

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::*;
use sotto_core::types::*;
use sotto_core::{Core, CoreConfig, CoreError};
use sotto_kt_log::{Entry, KtLog};

fn trust_err(r: &Result<impl std::fmt::Debug, CoreError>, needle: &str) -> bool {
    matches!(r, Err(CoreError::Trust { message }) if message.contains(needle))
}

async fn check(core: &Core, name: &str) -> TrustCheck {
    core.trust_checks()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no check named {name}"))
}

/// Every entry in the server's log, parsed.
fn log_entries(server: &Server) -> Vec<Entry> {
    server
        .service
        .kt()
        .entries(0, 1000)
        .iter()
        .map(|e| serde_json::from_slice(&STANDARD.decode(e).unwrap()).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn people_find_each_other_by_username() {
    let server = Server::start().await;
    let alice = person(&server, "alice").await;
    let bob = person(&server, "Bob").await;
    assert_eq!(
        bob.core.profile().await.unwrap().username.as_deref(),
        Some("bob")
    );

    // Exact match, with or without @, any case.
    let found = alice.core.lookup_username("@BOB".into()).await.unwrap();
    assert_eq!(found.account, bob.account);
    assert_eq!(found.username.as_deref(), Some("bob"));
    assert!(found.kt_ok);
    for (input, kind) in [("bo", "InvalidInput"), ("nobody_here", "InvalidInput")] {
        let r = alice.core.lookup_username(input.into()).await;
        assert!(
            matches!(r, Err(CoreError::InvalidInput { .. })),
            "{input}: {kind} expected, got {r:?}"
        );
    }

    // Names are unique and checked by the log's rules.
    let taken = alice.core.set_username(Some("bob".into())).await;
    assert!(
        matches!(&taken, Err(CoreError::InvalidInput { message }) if message.contains("taken")),
        "{taken:?}"
    );
    assert!(matches!(
        alice.core.set_username(Some("sotto".into())).await,
        Err(CoreError::InvalidInput { .. })
    ));
    assert!(alice.core.set_username(None).await.is_err());

    // A username is required before sending a friend request.
    let nameless = person_without_username(&server).await;
    assert!(matches!(
        nameless.core.send_friend_request(bob.account.clone()).await,
        Err(CoreError::InvalidState { .. })
    ));

    // DMs are titled by username on both sides.
    assert_eq!(found.account, bob.account);
    let conv = befriend(&alice, &bob).await;
    assert_eq!(conv.title, "bob");
    eventually("Bob sees Alice's DM, titled by her username", || async {
        bob.core
            .start_dm(alice.account.clone())
            .await
            .is_ok_and(|c| c.title == "alice")
    })
    .await;

    // Bob renames. "bob" is held for him, so nobody else can take it yet.
    bob.core.set_username(Some("robert".into())).await.unwrap();
    assert!(matches!(
        alice.core.lookup_username("bob".into()).await,
        Err(CoreError::InvalidInput { .. })
    ));
    assert!(nameless
        .core
        .set_username(Some("bob".into()))
        .await
        .is_err());
    // Alice's app notices on its next check, and says so in the conversation.
    for c in alice.core.trust_checks().await.unwrap() {
        assert_eq!(c.result, CheckResult::Pass, "{c:?}");
    }
    assert_eq!(
        alice
            .core
            .start_dm(bob.account.clone())
            .await
            .unwrap()
            .title,
        "robert"
    );
    assert!(system_notes(&alice.core, &conv.id)
        .await
        .contains(&"@bob is now @robert.".to_owned()));
    let contacts = alice.core.contacts().await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].username.as_deref(), Some("robert"));

    // Safety numbers match on both sides; verifying is remembered.
    let a = alice.core.safety_number(bob.account.clone()).await.unwrap();
    let b = bob.core.safety_number(alice.account.clone()).await.unwrap();
    assert_eq!(a, b);
    assert!(a.contains(&bob.core.profile().await.unwrap().safety_number));
    alice.core.mark_verified(bob.account.clone()).await.unwrap();
    assert!(alice.core.contacts().await.unwrap()[0].verified);
    server.task.abort();
}

/// The exit test: the server hands @bob to another key. Everyone who could be fooled
/// is warned: the person who already talks to Bob, Bob himself, and anyone auditing.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_swaps_bobs_key_is_caught() {
    let server = Server::start().await;
    let alice = person(&server, "alice").await;
    let bob = person(&server, "bob").await;
    let mallory = person(&server, "mallory").await;
    let conv = befriend(&alice, &bob).await;
    let mut alice_events = alice.core.subscribe();
    let mut bob_events = bob.core.subscribe();

    // The operator logs a claim giving "bob" to Mallory's key, which the rules forbid.
    let mallory_device = log_entries(&server)
        .into_iter()
        .find_map(|e| match e {
            Entry::Device { certificate, .. }
                if certificate.account_key == mallory.account.as_str() =>
            {
                Some(certificate.device_key)
            }
            _ => None,
        })
        .unwrap();
    server.service.kt().append_unchecked(Entry::Username {
        logged_at_ms: sotto_kt_log::now_ms(),
        claim: sotto_kt_log::Claim {
            account: mallory.account.to_string(),
            username: "bob".into(),
            device_key: mallory_device,
            signed_at_ms: sotto_kt_log::now_ms(),
            signature: STANDARD.encode([0u8; 70]),
        },
    });

    // Alice looks Bob up again: the log now says @bob is Mallory. She already knows
    // Bob's key, so the swap is refused and flagged in their conversation.
    let r = alice.core.lookup_username("bob".into()).await;
    assert!(trust_err(&r, "different account"), "{r:?}");
    let mut warned = Vec::new();
    drain_warnings(&mut alice_events, &mut warned);
    assert!(
        warned
            .iter()
            .any(|w| w.contains("@bob now points to a different account")),
        "{warned:?}"
    );
    assert!(system_notes(&alice.core, &conv.id)
        .await
        .iter()
        .any(|n| n.starts_with("⚠ @bob now points to a different account")));
    assert!(!alice.core.contacts().await.unwrap()[0].kt_ok);

    // Bob's own app watches his username and sees it given away.
    let mine = check(&bob.core, "Your account is as you set it").await;
    assert_eq!(mine.result, CheckResult::Fail);
    let detail = mine.detail.unwrap();
    assert!(
        detail.contains("@bob now points to another account"),
        "{detail}"
    );
    let mut bob_warned = Vec::new();
    drain_warnings(&mut bob_events, &mut bob_warned);
    assert!(
        bob_warned
            .iter()
            .any(|w| w.contains("Someone may be posing as you")),
        "{bob_warned:?}"
    );

    // Anyone replaying the log finds the forbidden entry.
    let audit = check(&alice.core, "Key log follows its rules").await;
    assert_eq!(audit.result, CheckResult::Fail);
    assert!(
        audit.detail.unwrap().contains("entry 6"),
        "the 7th entry is the forged claim"
    );

    // Messages to the real Bob still go to Bob's key, end to end.
    alice
        .core
        .send_text(conv.id.clone(), "is this really you?".into())
        .await
        .unwrap();
    eventually("Bob gets it", || async {
        bob.core
            .conversations()
            .await
            .unwrap()
            .first()
            .is_some_and(|c| c.unread > 0)
    })
    .await;
    server.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_you_did_not_add_is_reported() {
    let server = Server::start().await;
    let alice = person(&server, "alice").await;

    // Bob, keeping his recovery phrase.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = CoreConfig::new(dir.path(), "Bob's laptop");
    cfg.kdf_cost = CHEAP;
    let bob = Core::new(cfg);
    let new = bob
        .create_identity(DeviceProtection::Passphrase(pass()))
        .await
        .unwrap();
    let answers = new
        .confirm_positions
        .iter()
        .map(|p| new.recovery_phrase[usize::from(*p) - 1].clone())
        .collect();
    bob.confirm_recovery_phrase(answers).await.unwrap();
    bob.set_server_url(server.url.clone()).await.unwrap();
    bob.set_username(Some("bob".into())).await.unwrap();
    let conv = befriend_cores(&alice.core, &alice.account, &bob, &new.account).await;
    for c in bob.trust_checks().await.unwrap() {
        assert_eq!(c.result, CheckResult::Pass, "{c:?}");
    }
    let mut bob_events = bob.subscribe();
    let logged = server.service.kt().size();

    // Someone with Bob's phrase sets up a device of their own.
    let thief_dir = tempfile::tempdir().unwrap();
    let mut cfg = CoreConfig::new(thief_dir.path(), "not Bob");
    cfg.kdf_cost = CHEAP;
    let thief = Core::new(cfg);
    thief
        .restore_identity(
            new.recovery_phrase.clone(),
            DeviceProtection::Passphrase(pass()),
        )
        .await
        .unwrap();
    thief.set_server_url(server.url.clone()).await.unwrap();
    let s = server.service.clone();
    eventually("the new device is logged", || {
        let s = s.clone();
        async move { s.kt().size() == logged + 1 }
    })
    .await;

    // Restoring on a new device: claiming the account's own username just adopts it.
    thief.set_username(Some("bob".into())).await.unwrap();
    assert_eq!(
        thief.profile().await.unwrap().username.as_deref(),
        Some("bob")
    );

    // Bob's app sees a device he didn't add.
    let mine = check(&bob, "Your account is as you set it").await;
    assert_eq!(mine.result, CheckResult::Fail);
    assert!(mine
        .detail
        .unwrap()
        .contains("someone has your recovery phrase"));
    let mut warned = Vec::new();
    drain_warnings(&mut bob_events, &mut warned);
    assert!(warned
        .iter()
        .any(|w| w.contains("A new device was added to your account")));
    // Warned once, not on every check.
    let again = check(&bob, "Your account is as you set it").await;
    assert_eq!(again.result, CheckResult::Pass);

    // A second device added later is warned about too, though the text is the same.
    let second_dir = tempfile::tempdir().unwrap();
    let mut cfg = CoreConfig::new(second_dir.path(), "also not Bob");
    cfg.kdf_cost = CHEAP;
    let second = Core::new(cfg);
    second
        .restore_identity(
            new.recovery_phrase.clone(),
            DeviceProtection::Passphrase(pass()),
        )
        .await
        .unwrap();
    second.set_server_url(server.url.clone()).await.unwrap();
    let s = server.service.clone();
    eventually("the second device is logged", || {
        let s = s.clone();
        async move { s.kt().size() >= logged + 2 }
    })
    .await;
    let third = check(&bob, "Your account is as you set it").await;
    assert_eq!(third.result, CheckResult::Fail, "{third:?}");
    drain_warnings(&mut bob_events, &mut warned);
    assert_eq!(
        warned
            .iter()
            .filter(|w| w.contains("A new device was added to your account"))
            .count(),
        2,
        "{warned:?}"
    );

    // Alice sees it in the conversation, as every device change is shown.
    alice.core.trust_checks().await.unwrap();
    assert!(system_notes(&alice.core, &conv.id)
        .await
        .contains(&"@bob added 2 new devices.".to_owned()));
    server.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rewritten_log_is_caught() {
    let server = Server::start().await;
    let alice = person(&server, "alice").await;
    let bob = person(&server, "bob").await;
    let conv = befriend(&alice, &bob).await;
    let head_before = server.service.kt().head().clone();
    assert!(check(&alice.core, "Key log only grows").await.result == CheckResult::Pass);
    let mut events = alice.core.subscribe();

    // The operator swaps in a log with the same entries in another order: same size,
    // same signing key, different history.
    let mut forked = KtLog::in_memory(server.kt_key.clone());
    let entries = log_entries(&server);
    for e in entries.iter().rev() {
        if let Entry::Device { certificate, .. } = e {
            forked.add_device(certificate).unwrap();
        }
    }
    for e in entries {
        if matches!(e, Entry::Username { .. }) {
            forked.append_unchecked(e);
        }
    }
    assert_eq!(forked.size(), head_before.tree_size);
    assert_ne!(forked.head().log_root, head_before.log_root);
    *server.service.kt.lock().unwrap() = forked;

    let grows = check(&alice.core, "Key log only grows").await;
    assert_eq!(grows.result, CheckResult::Fail);
    assert!(grows.detail.unwrap().contains("history was rewritten"));
    // The other checks don't repeat it: they are skipped, since the server can't be
    // believed about anything else.
    let all = alice.core.trust_checks().await.unwrap();
    assert_eq!(all[0].result, CheckResult::Fail);
    assert!(
        all[1..].iter().all(|c| c.result == CheckResult::NotRun),
        "{all:?}"
    );
    let mut warned = Vec::new();
    drain_warnings(&mut events, &mut warned);
    assert!(
        warned
            .iter()
            .any(|w| w.starts_with("Sotto caught your server misbehaving")),
        "{warned:?}"
    );
    // From now on lookups on this server are refused...
    let r = alice.core.lookup_username("bob".into()).await;
    assert!(trust_err(&r, "caught your server"), "{r:?}");
    // ...but the conversation Alice already has keeps working, end to end.
    alice
        .core
        .send_text(conv.id.clone(), "still here".into())
        .await
        .unwrap();
    eventually("Bob gets it", || async {
        bob.core
            .conversations()
            .await
            .unwrap()
            .first()
            .is_some_and(|c| c.unread > 0)
    })
    .await;
    // Bob, whose app last saw the old log, catches it too: from his own check, or from
    // the head Alice's message carried.
    eventually("Bob is warned", || async {
        check(&bob.core, "Key log only grows").await.result == CheckResult::Fail
    })
    .await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    server.task.abort();
}
