//! Milestone 5 exit test, through the facade the apps use: a full group of ten works,
//! an eleventh person is refused, a member who was offline catches up on everything
//! (messages, a rename, someone leaving, someone joining), and the server can't name
//! who sent any of it: only friend requests are sent signed in.

mod common;

use common::*;
use sotto_core::types::*;
use sotto_core::CoreError;

async fn conv_title(p: &Person, id: &ConversationId) -> Option<String> {
    p.core
        .conversations()
        .await
        .unwrap()
        .into_iter()
        .find(|c| &c.id == id)
        .map(|c| c.title)
}

async fn has_text(p: &Person, conv: &ConversationId, text: &str) -> bool {
    just_texts(&p.core, conv)
        .await
        .iter()
        .any(|(_, t)| t == text)
}

#[tokio::test(flavor = "multi_thread")]
async fn ten_people_offline_catch_up_and_no_sender_on_the_server() {
    let server = Server::start().await;
    let alice = person(&server, "alice").await;
    let mut others = Vec::new();
    for i in 1..=10 {
        others.push(person(&server, &format!("friend{i}")).await);
    }
    for o in &others {
        befriend(&alice, o).await;
    }
    // Everything from here on is sealed.
    let signed_in_before = server.service.store.stats().requests;

    // Eleven people can't be one group.
    let all: Vec<AccountId> = others.iter().map(|o| o.account.clone()).collect();
    let err = alice
        .core
        .create_group("Too many".into(), all.clone())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("at most 10"), "{err}");
    // Nor can a stranger be added.
    let stranger = person(&server, "stranger").await;
    let err = alice
        .core
        .create_group("Strangers".into(), vec![stranger.account.clone()])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("only add friends"), "{err}");

    // Ten people: Alice and nine friends.
    let group = alice
        .core
        .create_group("Climbing".into(), all[..9].to_vec())
        .await
        .unwrap();
    assert_eq!(group.kind, ConversationKind::Group);
    assert_eq!(group.member_count, 10);
    for o in &others[..9] {
        eventually("everyone joins", || async {
            conv_title(o, &group.id).await.as_deref() == Some("Climbing")
        })
        .await;
    }
    assert_eq!(
        alice
            .core
            .group_members(group.id.clone())
            .await
            .unwrap()
            .len(),
        10
    );

    // Everyone talks, including people who aren't each other's friends.
    for (i, o) in others[..9].iter().enumerate() {
        o.core
            .send_text(group.id.clone(), format!("hi from {i}"))
            .await
            .unwrap();
    }
    let hello = alice
        .core
        .send_text(group.id.clone(), "hello all".into())
        .await
        .unwrap();
    for p in std::iter::once(&alice).chain(others[..9].iter()) {
        eventually("every message reaches everyone", || async {
            let t = just_texts(&p.core, &group.id).await;
            t.len() == 10
        })
        .await;
    }
    eventually("delivered once all nine have it", || async {
        alice
            .core
            .messages(group.id.clone(), None, 100)
            .await
            .unwrap()
            .iter()
            .any(|m| m.id == hello.id && m.delivery == Some(DeliveryStatus::Delivered))
    })
    .await;

    // An eleventh is refused, whoever asks.
    let err = alice
        .core
        .add_member(group.id.clone(), others[9].account.clone())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("at most 10"), "{err}");
    // Nobody can remove anyone.
    assert!(matches!(
        alice
            .core
            .remove_member(group.id.clone(), others[0].account.clone())
            .await,
        Err(CoreError::InvalidState { .. })
    ));

    // friend9 (others[8]) goes offline. While it's away: a message, a rename, someone
    // leaves, and Alice fills the free place with friend10.
    let offline = &others[8];
    offline.core.lock().await.unwrap();
    others[0]
        .core
        .send_text(group.id.clone(), "while you were out".into())
        .await
        .unwrap();
    others[1]
        .core
        .rename_group(group.id.clone(), "Climbing club".into())
        .await
        .unwrap();
    for p in [&alice, &others[2]] {
        eventually("the rename reaches the others", || async {
            conv_title(p, &group.id).await.as_deref() == Some("Climbing club")
        })
        .await;
    }
    others[7].core.leave_group(group.id.clone()).await.unwrap();
    assert!(conv_title(&others[7], &group.id).await.is_none());
    eventually("another member commits the leave", || async {
        alice
            .core
            .group_members(group.id.clone())
            .await
            .unwrap()
            .len()
            == 9
    })
    .await;
    eventually("the leaver's device lets go of the group", || async {
        !others[7]
            .core
            .messages(group.id.clone(), None, 1)
            .await
            .is_ok()
    })
    .await;
    alice
        .core
        .add_member(group.id.clone(), others[9].account.clone())
        .await
        .unwrap();
    let newcomer = &others[9];
    eventually("friend10 joins with the group's name", || async {
        conv_title(newcomer, &group.id).await.as_deref() == Some("Climbing club")
    })
    .await;
    // The newcomer isn't friends with friend1, but they reach each other in the group.
    newcomer
        .core
        .send_text(group.id.clone(), "thanks for having me".into())
        .await
        .unwrap();
    eventually("friend1 hears the newcomer", || async {
        has_text(&others[0], &group.id, "thanks for having me").await
    })
    .await;
    let err = alice
        .core
        .add_member(group.id.clone(), stranger.account.clone())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("friends"), "{err}");

    // friend9 comes back and catches up on all of it, in order.
    offline.core.unlock(pass()).await.unwrap();
    for text in ["while you were out", "thanks for having me"] {
        eventually("the offline member catches up", || async {
            has_text(offline, &group.id, text).await
        })
        .await;
    }
    eventually("and sees the rename", || async {
        conv_title(offline, &group.id).await.as_deref() == Some("Climbing club")
    })
    .await;
    let notes = system_notes(&offline.core, &group.id).await;
    assert!(
        notes.iter().any(|n| n == "@friend8 left the group."),
        "{notes:?}"
    );
    // Named once the key log has told this device who the newcomer is.
    eventually("the newcomer is named", || async {
        system_notes(&offline.core, &group.id)
            .await
            .iter()
            .any(|n| n == "@alice added @friend10.")
    })
    .await;
    // And can talk to everyone, the newcomer included.
    offline
        .core
        .send_text(group.id.clone(), "back now".into())
        .await
        .unwrap();
    for p in [&alice, newcomer] {
        eventually("everyone hears the returning member", || async {
            has_text(p, &group.id, "back now").await
        })
        .await;
    }
    let members: Vec<AccountId> = alice
        .core
        .group_members(group.id.clone())
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.account)
        .collect();
    assert_eq!(members.len(), 10);
    assert!(members.contains(&newcomer.account));
    assert!(!members.contains(&others[7].account));

    // The server never learned who sent any group traffic: no signed-in send since the
    // friend requests, and nothing queued names an account.
    let stats = server.service.store.stats();
    assert_eq!(
        stats.requests, signed_in_before,
        "group traffic went signed in"
    );
    assert!(stats.sealed > 100, "{stats:?}");
    let debug = server.debug_json().await;
    assert!(debug.contains("\"sealed\""));
    for p in std::iter::once(&alice).chain(others.iter()) {
        for q in server.queued_for(&p.device) {
            for who in std::iter::once(&alice).chain(others.iter()) {
                let id = who.account.as_str().as_bytes();
                assert!(
                    !q.windows(id.len()).any(|w| w == id),
                    "an account ID in the queue"
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_friends_message_and_requests_are_rate_limited_and_declined_silently() {
    let server = Server::start().await;
    let alice = person(&server, "alice").await;
    let bob = person(&server, "bob").await;
    let carol = person(&server, "carol").await;

    // No DM without being friends.
    assert!(matches!(
        alice.core.start_dm(bob.account.clone()).await,
        Err(CoreError::InvalidState { .. })
    ));
    alice
        .core
        .send_friend_request(bob.account.clone())
        .await
        .unwrap();
    eventually("Bob gets the request", || async {
        friend_state(&bob.core, &alice.account).await == FriendState::RequestReceived
    })
    .await;
    // Pending requests don't show as conversations on either side.
    assert!(alice.core.conversations().await.unwrap().is_empty());
    assert!(bob.core.conversations().await.unwrap().is_empty());
    // Bob declines; Alice isn't told.
    bob.core
        .decline_friend_request(alice.account.clone())
        .await
        .unwrap();
    assert_eq!(
        friend_state(&bob.core, &alice.account).await,
        FriendState::None
    );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        friend_state(&alice.core, &bob.account).await,
        FriendState::RequestSent
    );

    // Two requests that cross make friends.
    alice
        .core
        .send_friend_request(carol.account.clone())
        .await
        .unwrap();
    carol
        .core
        .send_friend_request(alice.account.clone())
        .await
        .unwrap();
    for (p, other) in [(&alice, &carol), (&carol, &alice)] {
        eventually("crossed requests make friends", || async {
            friend_state(&p.core, &other.account).await == FriendState::Friends
        })
        .await;
    }
    let dm = alice.core.start_dm(carol.account.clone()).await.unwrap();
    alice
        .core
        .send_text(dm.id.clone(), "hi carol".into())
        .await
        .unwrap();
    let carol_dm = carol.core.start_dm(alice.account.clone()).await.unwrap();
    eventually("Carol reads it", || async {
        has_text(&carol, &carol_dm.id, "hi carol").await
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn friend_requests_stop_at_the_daily_limit() {
    let server = Server::start_with(sotto_delivery::Config {
        requests_per_day: 1,
        ..sotto_delivery::Config::default()
    })
    .await;
    let alice = person(&server, "alice").await;
    let bob = person(&server, "bob").await;
    let carol = person(&server, "carol").await;
    alice
        .core
        .send_friend_request(bob.account.clone())
        .await
        .unwrap();
    let err = alice
        .core
        .send_friend_request(carol.account.clone())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("too many friend requests"),
        "{err}"
    );
    // Taken back, so it can be sent again tomorrow.
    assert_eq!(
        friend_state(&alice.core, &carol.account).await,
        FriendState::None
    );
}

/// Someone left alone in a group can still add people, one after another: each
/// commit reaches the server (it goes to the newcomers), so the group's epoch key
/// keeps up and the next change isn't turned away.
#[tokio::test]
async fn alone_in_a_group_you_can_still_add_people() {
    let server = Server::start().await;
    let alice = person(&server, "alice").await;
    let bob = person(&server, "bob").await;
    let carol = person(&server, "carol").await;
    let dave = person(&server, "dave").await;
    for p in [&bob, &carol, &dave] {
        befriend(&alice, p).await;
    }
    let group = alice
        .core
        .create_group("Two".into(), vec![bob.account.clone()])
        .await
        .unwrap();
    eventually("bob joins", || async {
        conv_title(&bob, &group.id).await.is_some()
    })
    .await;
    bob.core.leave_group(group.id.clone()).await.unwrap();
    eventually("alice commits bob's leave", || async {
        alice
            .core
            .group_members(group.id.clone())
            .await
            .unwrap()
            .len()
            == 1
    })
    .await;
    alice
        .core
        .add_member(group.id.clone(), carol.account.clone())
        .await
        .unwrap();
    alice
        .core
        .add_member(group.id.clone(), dave.account.clone())
        .await
        .unwrap();
    for p in [&carol, &dave] {
        eventually("both join", || async {
            p.core
                .group_members(group.id.clone())
                .await
                .is_ok_and(|m| m.len() == 3)
        })
        .await;
    }
    alice
        .core
        .send_text(group.id.clone(), "hi both".into())
        .await
        .unwrap();
    for p in [&carol, &dave] {
        eventually("the message arrives", || async {
            has_text(p, &group.id, "hi both").await
        })
        .await;
    }
}
