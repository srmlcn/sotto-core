//! Milestone 3 exit test, through the facade the apps use: two devices exchange
//! MLS-encrypted DMs through a real delivery service, and the server's debug view
//! shows only ciphertext.
//!
//! The delivery service (`sotto-delivery` from sotto-server) runs in-process on a
//! random local port, over QUIC with a self-signed key, as the real binary does. Its
//! debug view is served over plain HTTP on another local port.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sotto_core::types::*;
use sotto_core::{Core, CoreConfig, CoreError, KdfCost};
use sotto_delivery::quic::{self, Identity};
use sotto_delivery::{debug_router, router, Config, Service};

const CHEAP: KdfCost = KdfCost {
    memory_kib: 8 * 1024,
    iterations: 1,
    lanes: 1,
};

const CANARY: &str = "meet me at the old oak tree, 7pm, bring the map";

struct Server {
    url: String,
    debug_url: String,
    pin: String,
    service: Arc<Service>,
    endpoint: quinn::Endpoint,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start() -> Self {
        Self::start_on(
            "127.0.0.1:0".parse().unwrap(),
            Identity::generate().unwrap(),
        )
        .await
    }

    async fn start_on(addr: std::net::SocketAddr, id: Identity) -> Self {
        let service = Service::new(Config {
            debug_view: true,
            ..Config::default()
        });
        // A just-closed endpoint can take a moment to let go of its port.
        let mut tries = 0;
        let endpoint = loop {
            match quic::endpoint(addr, &id) {
                Ok(e) => break e,
                Err(_) if tries < 40 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("{e}"),
            }
        };
        let url = format!("sotto://{}", endpoint.local_addr().unwrap());
        let task = tokio::spawn(quic::serve(endpoint.clone(), router(service.clone())));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let debug_url = format!("http://{}", listener.local_addr().unwrap());
        let app = debug_router(service.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            url,
            debug_url,
            pin: id.pin.clone(),
            service,
            endpoint,
            task,
        }
    }

    /// Stops the server and tells connected clients.
    async fn stop(self) -> std::net::SocketAddr {
        let addr = self.endpoint.local_addr().unwrap();
        self.endpoint.close(0u32.into(), b"bye");
        self.endpoint.wait_idle().await;
        self.task.abort();
        let _ = self.task.await;
        drop(self.endpoint);
        addr
    }

    /// The debug view, as raw JSON text.
    async fn debug_json(&self) -> String {
        reqwest::get(format!("{}/debug.json", self.debug_url))
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }

    fn queued_for(&self, device: &str) -> Vec<Vec<u8>> {
        self.service
            .store
            .snapshot()
            .mailboxes
            .into_iter()
            .filter(|(d, _)| d == device)
            .flat_map(|(_, q)| q.into_iter().map(|m| m.payload))
            .collect()
    }
}

struct Person {
    core: Core,
    account: AccountId,
    device: String,
    _dir: tempfile::TempDir,
}

fn pass() -> Passphrase {
    "correct horse battery".into()
}

async fn person(server: &Server) -> Person {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = CoreConfig::new(dir.path(), "Test laptop");
    cfg.kdf_cost = CHEAP;
    let core = Core::new(cfg);
    let new = core
        .create_identity(DeviceProtection::Passphrase(pass()))
        .await
        .unwrap();
    let answers = new
        .confirm_positions
        .iter()
        .map(|p| new.recovery_phrase[usize::from(*p) - 1].clone())
        .collect();
    core.confirm_recovery_phrase(answers).await.unwrap();
    core.set_server_url(server.url.clone()).await.unwrap();
    let device = core.devices().await.unwrap()[0].id.to_string();
    // Online once the server has this device's key packages.
    let s = server.service.clone();
    let d = device.clone();
    eventually("key packages published", || {
        let s = s.clone();
        let d = d.clone();
        async move { s.store.key_package_count(&d) > 0 }
    })
    .await;
    Person {
        account: new.account,
        core,
        device,
        _dir: dir,
    }
}

async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..200 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn texts(
    core: &Core,
    conv: &ConversationId,
) -> Vec<(Option<AccountId>, String, Option<DeliveryStatus>)> {
    core.messages(conv.clone(), None, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|m| match m.body {
            MessageBody::Text { text } => (m.sender, text, m.delivery),
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_devices_message_and_the_server_sees_only_ciphertext() {
    let server = Server::start().await;
    let alice = person(&server).await;
    let bob = person(&server).await;

    // Alice opens a DM with Bob's account ID; Bob's device joins from the Welcome.
    let conv = alice.core.start_dm(bob.account.clone()).await.unwrap();
    assert_eq!(conv.kind, ConversationKind::Direct);
    eventually("Bob sees the conversation", || async {
        !bob.core.conversations().await.unwrap().is_empty()
    })
    .await;
    let bob_conv = bob.core.conversations().await.unwrap().remove(0);
    assert_eq!(
        bob_conv.id,
        ConversationId::new(format!("dm:{}", alice.account))
    );
    // Starting again returns the same DM.
    assert_eq!(
        alice.core.start_dm(bob.account.clone()).await.unwrap().id,
        conv.id
    );

    eventually("Bob's device acknowledges the Welcome", || async {
        server.queued_for(&bob.device).is_empty()
    })
    .await;

    // Bob goes offline, so Alice's message waits on the server where we can look at it.
    bob.core.lock().await.unwrap();
    let sent = alice
        .core
        .send_text(conv.id.clone(), CANARY.into())
        .await
        .unwrap();
    assert_eq!(sent.delivery, Some(DeliveryStatus::Sent));

    let queued = server.queued_for(&bob.device);
    assert_eq!(queued.len(), 1, "one ciphertext waiting for Bob");
    let debug = server.debug_json().await;
    assert!(
        debug.contains(&STANDARD.encode(&queued[0])),
        "debug view shows the payload"
    );
    for needle in [CANARY, "meet me", "old oak"] {
        assert!(!debug.contains(needle), "plaintext in the debug view");
        assert!(
            !queued[0]
                .windows(needle.len())
                .any(|w| w == needle.as_bytes()),
            "plaintext in the stored payload"
        );
    }
    // No sender either: neither account ID appears in what's queued for Bob.
    for who in [&alice.account, &bob.account] {
        assert!(!queued[0]
            .windows(who.as_str().len())
            .any(|w| w == who.as_str().as_bytes()));
    }

    // Bob comes back, gets it, and his device's encrypted receipt marks it delivered.
    bob.core.unlock(pass()).await.unwrap();
    eventually("Bob gets the message", || async {
        texts(&bob.core, &bob_conv.id)
            .await
            .iter()
            .any(|t| t.1 == CANARY)
    })
    .await;
    let got = texts(&bob.core, &bob_conv.id).await;
    assert_eq!(
        got,
        vec![(Some(alice.account.clone()), CANARY.to_owned(), None)]
    );
    eventually("Alice gets a delivery receipt", || async {
        texts(&alice.core, &conv.id).await[0].2 == Some(DeliveryStatus::Delivered)
    })
    .await;

    // And back the other way.
    bob.core
        .send_text(bob_conv.id.clone(), "got it 👍".into())
        .await
        .unwrap();
    eventually("Alice gets the reply", || async {
        texts(&alice.core, &conv.id).await.len() == 2
    })
    .await;
    assert_eq!(
        texts(&alice.core, &conv.id).await[1],
        (Some(bob.account.clone()), "got it 👍".to_owned(), None)
    );

    // Deleted on delivery: once everything is acknowledged, the server holds nothing.
    eventually("mailboxes empty", || async {
        server.service.store.snapshot().mailboxes.is_empty()
    })
    .await;

    // History survives a restart: a fresh Core on Alice's data directory.
    let dir = alice._dir.path().to_owned();
    drop(alice.core);
    let mut cfg = CoreConfig::new(&dir, "Test laptop");
    cfg.kdf_cost = CHEAP;
    let again = Core::new(cfg);
    again.unlock(pass()).await.unwrap();
    let history = texts(&again, &conv.id).await;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].1, CANARY);
    assert_eq!(history[0].2, Some(DeliveryStatus::Delivered));
    // The local database on disk is encrypted too.
    let raw = std::fs::read(dir.join("local.db")).unwrap();
    assert!(!raw.windows(7).any(|w| w == b"old oak"));
    assert!(!raw.windows(6).any(|w| w == b"got it"));

    server.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn unsent_messages_fail_and_can_be_retried() {
    let server = Server::start().await;
    let alice = person(&server).await;
    let bob = person(&server).await;
    let conv = alice.core.start_dm(bob.account.clone()).await.unwrap();
    eventually("Bob joins", || async {
        !bob.core.conversations().await.unwrap().is_empty()
    })
    .await;

    // Point Alice at a server that isn't there.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_url = format!("sotto://{}", dead.local_addr().unwrap());
    drop(dead);
    alice.core.set_server_url(dead_url).await.unwrap();
    let m = alice
        .core
        .send_text(conv.id.clone(), "are you there?".into())
        .await
        .unwrap();
    assert_eq!(m.delivery, Some(DeliveryStatus::Failed));

    // Only failed messages can be retried.
    alice.core.set_server_url(server.url.clone()).await.unwrap();
    let retried = alice.core.retry_message(m.id.clone()).await.unwrap();
    assert_eq!(retried.delivery, Some(DeliveryStatus::Sent));
    assert!(matches!(
        alice.core.retry_message(m.id.clone()).await,
        Err(CoreError::InvalidState { .. })
    ));
    eventually("delivered after retry", || async {
        texts(&alice.core, &conv.id).await[0].2 == Some(DeliveryStatus::Delivered)
    })
    .await;
    let bob_conv = bob.core.conversations().await.unwrap().remove(0);
    assert_eq!(texts(&bob.core, &bob_conv.id).await.len(), 1);
    server.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn start_dm_checks_who_you_mean() {
    let server = Server::start().await;
    let alice = person(&server).await;

    let bad = alice.core.start_dm(AccountId::new("not-an-account")).await;
    assert!(
        matches!(bad, Err(CoreError::InvalidInput { .. })),
        "{bad:?}"
    );
    let own = alice.core.start_dm(alice.account.clone()).await;
    assert!(
        matches!(own, Err(CoreError::InvalidInput { .. })),
        "{own:?}"
    );

    // A valid account that has never connected to this server.
    let other = tempfile::tempdir().unwrap();
    let mut cfg = CoreConfig::new(other.path(), "x");
    cfg.kdf_cost = CHEAP;
    let stranger = Core::new(cfg)
        .create_identity(DeviceProtection::Passphrase(pass()))
        .await
        .unwrap();
    let none = alice.core.start_dm(stranger.account).await;
    assert!(
        matches!(none, Err(CoreError::InvalidState { .. })),
        "{none:?}"
    );

    // Settings live in the encrypted local database. Addresses are sotto:// (QUIC).
    assert_eq!(alice.core.settings().await.unwrap().server_url, server.url);
    assert!(matches!(
        alice.core.set_server_url("http://example.org".into()).await,
        Err(CoreError::InvalidInput { .. })
    ));
    server.task.abort();
}

/// A valid account ID that no server has heard of.
async fn stranger() -> AccountId {
    let other = tempfile::tempdir().unwrap();
    let mut cfg = CoreConfig::new(other.path(), "x");
    cfg.kdf_cost = CHEAP;
    Core::new(cfg)
        .create_identity(DeviceProtection::Passphrase(pass()))
        .await
        .unwrap()
        .account
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_a_different_key_is_refused() {
    let server = Server::start().await;
    let alice = person(&server).await;
    let someone = stranger().await;

    // Same address, new key: an impostor, as far as Alice can tell.
    let addr = server.stop().await;
    let impostor = Server::start_on(addr, Identity::generate().unwrap()).await;
    let err = alice.core.start_dm(someone.clone()).await.unwrap_err();
    assert!(
        matches!(&err, CoreError::Network { message } if message.contains("key has changed") && message.contains(&impostor.pin)),
        "{err:?}"
    );
    // The first key was saved, so a restart doesn't forget it.
    alice.core.lock().await.unwrap();
    alice.core.unlock(pass()).await.unwrap();
    assert!(matches!(
        alice.core.start_dm(someone.clone()).await,
        Err(CoreError::Network { .. })
    ));

    // Pinning the new key in the address is how a person accepts it.
    alice
        .core
        .set_server_url(format!("{}#{}", impostor.url, impostor.pin))
        .await
        .unwrap();
    let r = alice.core.start_dm(someone).await;
    assert!(
        matches!(r, Err(CoreError::InvalidState { .. })),
        "reached the server, which has no devices for that account: {r:?}"
    );
    impostor.task.abort();
}
